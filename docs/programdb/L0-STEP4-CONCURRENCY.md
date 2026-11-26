# L0 步骤 4 · 并发缺陷修复与实证（DA35）

> 起因：用户指出两处并发设计缺陷（m11285），经核实**两条都真实存在**，且 G1–G5 全部漏检。
> 本文记录缺陷、根因、修法、红→绿证据、门禁结果与残余风险。

## 1. 缺陷（用户报告 → 代码核实）

### F1【高】`BufferMgr.releaseBuffer` native 分支无锁，且共用实例级平面

原始 Java 实现的锁序（`db.buffers.JavaBufferMgr`）：

| 路径 | 锁 |
| --- | --- |
| `releaseDirtyBuffer`（`JavaBufferMgr.java:1104`） | `synchronized (snapshotLock)` → `synchronized (this)` |
| `releaseCleanBuffer`（`JavaBufferMgr.java:1088`） | `synchronized (this)` |

新门面 native 分支（修复前 `BufferMgr.java:702-733`）**两把锁都没有**：

```java
public void releaseBuffer(DataBuffer buf) throws IOException {
    if (isNative()) {
        try {
            int id = buf.getId();
            boolean empty = buf.isEmpty();
            byte[] data = (empty && buf.length() == 0) ? null : planeOf(buf);   // ← 写共用 ioPlane
            nativeMgr.releaseBuffer(nativeHandle, id, empty ? 1 : 0, data);
            ...
```

`ioPlane` 是**实例级共用**数组（`BufferMgr.java:101`、`plane()` `:381-386`、`planeOf()` `:388-398`），
`getBuffer`（`:641`，`synchronized`）与 `createBuffer`（`:672-695`，`synchronized(snapshotLock){synchronized(this){`）
都在锁内使用它，只有 `releaseBuffer` 在锁外。

两种坏法：

1. 两个线程同时 release，或一个 release 一个 get → 互相覆盖 4 KB 平面 → **静默写坏数据，不报错**；
2. 两次调用同时进 Rust → 旧实现 `take_bm` 直接失败（见 F3）→ 门面 `catch (Exception)` → `handleNativeCorruption`
   （`:726-728`）→ `:450-462` 无条件 `corruptedState = true` + `setCorruptedState` → **瞬时错误永久毒化**实例。

### F3【中】Rust 端把"并发"变成"失败"，与冻结 ABI 草案矛盾

修复前 `native/ghidra-native/src/db/ffi_bmgr.rs:108` 的 `HANDLES` 与 `:146-160` 的 `take_bm`：

```rust
if slot.taken { set_err("handle is in use", GN_E_ILLEGAL_STATE); return ... }
let bm = slot.bm.take();   // 调用期间管理器被移出表
```

同一个句柄的第二次并发调用立刻拿到 `-7`，而不是排队等待。
这与 `docs/programdb/design/l0-abi-draft.md:227` 的冻结约定直接冲突：
"同一个句柄允许跨线程调用……Rust 内部对每个句柄加一把 Mutex"。

`ffi_bfile.rs:179` 的 `take_file` 有同一缺陷（`gn_bfile_*` 全部 21 个导出）。

### 为什么 G1–G5 没抓到

`:DB:test` 320 个用例**全部单线程**；headless E2E 的 11.46M 次 downcall 全在分析主线程。
并发回归门禁此前不存在——这是**门禁缺口**，不是运气问题。

## 2. 修法

### Rust：每句柄一把 `Arc<Mutex<Bm>>`，并发排队

`ffi_bmgr.rs`（+427）：

- `struct Slot { gen: u32, bm: Option<Arc<Mutex<Bm>>>, closed: bool }`
- `lookup_cell`：锁全局表 → 校验 `gen` → `Arc::clone` → **立刻放表锁**
- `with_bm`：`lookup_cell` → `lock_bm`（poison 恢复）→ `is_disposed()` 检查 → 执行 body
- 固定锁序：`global table mutex → gen 校验 → Arc::clone → 释放表锁 → per-handle mutex → body`
  → 不同句柄互不串行，无锁序反转
- `gn_bmgr_close` / `gn_bmgr_dispose`：表锁内置 `closed` / 取走 `Arc`，**表锁外** dispose
- 删除 `take_bm`/`put_bm`（并发失败的根源），错误码改为 `GN_E_CLOSED`（`"buffer manager is closed"`）与
  `GN_E_BAD_HANDLE`（`"bad handle"`）

`ffi_bfile.rs`（+389）：同形状改造（`Slot.file: Option<Arc<Mutex<BufferFile>>>`、`with_bf`），
删除 `take_file`/`put_file`/`with_file`，21 个导出全部改走 `with_bf`。

C ABI、`include/ghidra_native_db.h`、`GN_ABI_VERSION` 均未改动。

### Java：native 分支复刻 Java 锁序

`BufferMgr.java`：

```java
public void releaseBuffer(DataBuffer buf) throws IOException {
    if (isNative()) {
        try {
            // JavaBufferMgr.releaseBuffer() splits by dirtiness first: a dirty buffer goes
            // through releaseDirtyBuffer(), which locks snapshotLock and then this; a clean
            // buffer goes through releaseCleanBuffer(), which locks this only.  The whole
            // native body, including the shared ioPlane write in planeOf(), must run inside
            // those same locks (Java locks outside the Rust lock, l0-abi-draft.md:227).
            if (buf.isDirty()) {
                synchronized (snapshotLock) { synchronized (this) { releaseNativeBuffer(buf, true); } }
            }
            else {
                synchronized (this) { releaseNativeBuffer(buf, false); }
            }
        }
        catch (Exception e) { handleNativeCorruption(e, "BufferMgr buffer release failed"); }
        return;
    }
    javaMgr.releaseBuffer(buf);
}
```

原则：**Java 锁在外、Rust 锁在内**；`ioPlane` 的写入（`planeOf`）整个落在 Java 临界区内。
外层 `handleNativeCorruption` 的文本逐字保留（`BufferMgr buffer release failed`），异常类型/文案不变。

## 3. 红→绿证据

驱动 `docs/programdb/tools/BufferMgrConcurrencyTest.java`（协调者自写，无 package）：

- `NBUF=24, THREADS=4, ROUNDS=120`，`payload(id, round)` 确定性字节，步骤 `1.ctor → 2.seed → 3.clean → 4.dirty → 5.create → 6.health`；
- 打印格式 `MODE=<java|native>  <name>  PASS|FAIL  <detail>`，末行 `CONC RESULT: PASS|FAIL <fails>`，exit 0/1；
- `downcalls()` 反射 `db.buffers.NativeBufferMgrBackend.downcallCount`。

| 状态 | 组合 | 结果 |
| --- | --- | --- |
| 红 | HEAD 版 `BufferMgr.class`（编到 `%TEMP%\conc-red\out`，前置于 classpath）+ 修复后 DLL，native | `3.clean contentMismatch=1`、`4.dirty contentMismatch=1`、`5.create created=120 contentMismatch=10852`、`6.health finalMismatch=141`、`CONC RESULT: FAIL 4`、exit 1、`corrupted=false` |
| 绿 | 修复后 `BufferMgr` + 最终 DLL，native | 6/6 PASS、`corrupted=false lockCount=0 finalMismatch=0`、`CONC RESULT: PASS 0`、`downcalls=98682` |
| 绿 | java 模式对照 | `CONC RESULT: PASS 0` |

红态的 `corrupted=false` 是关键：**数据被写坏但实例没被毒化，也没有任何异常**——正是"静默写坏数据"。

Rust 侧红证明（两处独立）：

- bmgr：旧 `take_bm`/`put_bm` + 新测试 → 三条全 FAIL，payload `rc=-7 msg="handle is in use"`；还原后 84/84 绿（连跑 8 次无 flake）；
- bfile：HEAD `ffi_bfile.rs` + 仅追加两个新测试 → `test result: FAILED. 0 passed; 2 failed`，payload 同上；修复后 86/86 绿。

## 4. 门禁结果

最终产物：DLL 375,808 B，sha256 `9AF5B87FBE8CDA93517852BA0A9C31277EDB0C22767C172C7E9C04DE8122C8C7`，
与 `build/resources/main/ghidra_native_build.properties` 和 `DB.jar` 内嵌值三处一致
（`docs/programdb/tools/verify-native-consistency.ps1` → `SUMMARY: 12 pass, 0 fail, 1 warn`、`RESULT: CONSISTENT`）。

| 门禁 | 判据 | 结果 |
| --- | --- | --- |
| P-1 Rust 单测 | `cargo test --lib` | **86 passed, 0 failed**（基线 81 → bmgr 84 → bfile 86） |
| P-2 产物一致 | dll = props = jar | CONSISTENT（`9AF5B87F…`） |
| P-3 并发回归 | `BufferMgrConcurrencyTest` native + java | 双模式 `CONC RESULT: PASS 0` |
| P-4 双模式对拍 | `BufferMgrDualModeTest` | java `passes=22 fails=0 skips=4`；native `passes=23 fails=0 skips=3`，均 `PASS 0` |
| P-5 G2-sem | on vs off | `RESULT: PASS` `SECTIONS: 8/8` `FIRST_DIFFS: none` |
| P-6 G3 | 纯 Java 读 native 写（jread） | `RESULT: PASS` `SECTIONS: 8/8` |
| P-7 G1 | `:DB:test` native | 320 tests / 0 fail / 0 err / 0 skip，19 suites |
| P-8 G4 | 三模块 native，对比基线 | 0 new failures（SW/TM 9 个既有失败两侧相同；`RecoveryDBTest` 4 个已由 DA34 修复） |

G1/G4 的运行标记（确认 native 真的参与，不看报告是否全绿）：
`L0 native buffer manager ACTIVE` / `[L0] nativeBufferMgr downcalls=…` / `build-id mismatch=0`。
E2E（`%TEMP%\e2e-db5`）实测：`[L0] nativeBufferMgr downcalls=11462692`、`[L0] nativeBuffers downcalls=11933`，
三份 `state.json` 均 629,646 B，`on` 侧唯一 ERROR 是既有噪声 `WEVTResourceDataType.java:148`，无 `unexpected version`。

## 5. 残余风险

1. **`ffi_bfile` close 竞态的错误码漂移**：`BufferFile` 没有 `is_closed()`，`with_bf` 无法像 `with_bm` 那样
   在拿锁后复查；已进入队列、`gn_bfile_close` 先赢的调用会拿到 `GN_E_IO`(-1)/`"File is closed"` 而非
   `GN_E_CLOSED`(-3)。彻底修需要 `Slot` 加 `Arc<AtomicBool>`（偏离既定 `lookup_cell → lock_bf → body` 形状），本次未做。
2. **句柄代数 ABA**：`gen` 是 `u32`，同一 slot 插入 2^32 次后回绕才可能误认，实际不可达但未加宽。
3. **并发门禁目前只覆盖 BufferMgr/bfile 的取放路径**：`save`/`saveAs`/并行分析期间的并发模型仍未做压力测试
   （现有证据只有单线程 headless + 单线程 JUnit）。

## 6. 教训

- **门面 + 回退最容易"全绿但零并发覆盖"**：320 个单线程用例加 11.46M 次 downcall 全绿，掩盖了无锁共用平面。
  验收必须显式问"这个面有没有并发语义"，并为它写多线程门禁。
- **跨语言锁序必须写死在文档里**（本次是 Java 锁在外、Rust 锁在内）——`l0-abi-draft.md:227` 早已写对，
  实现却用了"取出-放回"的取巧形状，说明冻结的 ABI 约定需要**可执行的验证**（即本次的并发测试）。
- **红证明不可省**：只有"旧代码下测试真的失败、且失败形态与用户描述一致"才能证明修的不是别的东西。
  本次红态 `corrupted=false` + 141/144 内容错，与用户"静默写坏数据"的判断完全吻合。