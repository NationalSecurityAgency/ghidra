# L0 · BufferFile 句柄并发缺陷修复（Rust 侧）

日期：2026-11-27
范围：`native/ghidra-native/src/db/ffi_bfile.rs`（C ABI 与 `include/ghidra_native_db.h` 不变）
依据：`docs/programdb/design/l0-abi-draft.md:227`——"同一个句柄允许跨线程调用 … Rust 内部对每个句柄加一把 Mutex"

## 1. 修复前（before）

句柄表 `static HANDLES: LazyLock<Mutex<Table>>` 的每个 `Slot` 以 `Option<BufferFile>` 直接存值，`taken: bool` 标记"已被调用取走"。每个导出都用 `take_file(h)` / `put_file(h, file)` 成对包住调用体：

- `take_file`（:171）：锁表 → 校验 `slot_index(h)` + `handle_gen(h)` → 若 `slot.taken` 则 `set_err("handle is in use", GN_E_ILLEGAL_STATE)` 并返回 `Err`（:179-180，-7）；否则 `slot.file.take()`、`slot.taken = true`。
- `put_file`（:203）：把 `BufferFile` 放回并清 `taken`。
- `with_file`（:216）：`take_file` → 调用体 → `put_file` 的薄封装，21 处导出的唯一入口。

后果：调用期间 `BufferFile` 被**移出**槽位，同一句柄上的第二个并发调用不排队，而是立即 -7 `GN_E_ILLEGAL_STATE`。Java 侧把它映射成 `IOException`，上层随即把 buffer file 标成 corrupted（正是本缺陷的外部症状）。这与 ABI 草案要求的"per-handle mutex 排队"相反。

## 2. 修复后（after）

槽位改为共享、可加锁的句柄（`ffi_bfile.rs:125`）：

```rust
struct Slot {
    gen: u32,
    file: Option<Arc<Mutex<BufferFile>>>,
    closed: bool,   // gn_bfile_close 之后仍报 GN_E_CLOSED（替代原 take/put 的存在性语义）
}
```

新增/改写的内部函数：

| 符号 | 行 | 作用 |
|---|---|---|
| `lock_bf(&Mutex<BufferFile>) -> MutexGuard<BufferFile>` | 149 | 取每句柄锁，中毒恢复 `.unwrap_or_else(\|e\| e.into_inner())`，与 `lock_handles()` 一致 |
| `closed()` / `bad_handle()` | 155 / 161 | 保持本模块原有文案与错误码：`"file is closed"`/`GN_E_CLOSED`（既有文案，Java 侧不断言）、`"bad handle"`/`GN_E_BAD_HANDLE` |
| `insert_file` | 179 | 存 `Some(Arc::new(Mutex::new(file)))`，`closed: false` |
| `lookup_cell` | 200 | 锁表 → 校验 `gen` 与 `closed` → `Arc::clone` → **返回时表锁已释放** |
| `with_bf` | 219 | `lookup_cell` → `lock_bf` → 调用体 |

`take_file` / `put_file` / `with_file` 已删除（无残留引用），`const GN_E_ILLEGAL_STATE` 也已删除；21 处导出改为经由 `with_bf` 执行，签名、错误文案、`catch_unwind` 外层（`ffi_body!`）均未改动。

### 2.1 固定锁序

```
全局表锁(lock_handles) → 校验 slot/gen → Arc::clone → 释放表锁 → 每句柄锁(lock_bf) → 调用体
```

表锁**绝不**跨每句柄锁持有，也**绝不**在持有每句柄锁时回过头去取表锁。因此：不同句柄互不串行；两把锁不存在相反取序，不会锁序反转死锁；同句柄并发调用在 `lock_bf` 上排队。

### 2.2 dispose / close 语义

- `gn_bfile_close`（:378）：表锁内置 `closed = true` 并 `file.clone()`，释放表锁后 `lock_bf(&cell).close()`。`BufferFile::close()` 幂等（已关闭再调返回 `Ok`）。因此：在飞调用先做完才 close（close 也要拿同一把句柄锁）；之后的调用在 `lookup_cell` 就被 `closed` 拦住返回 `GN_E_CLOSED`；重复 close 仍返回 `GN_E_CLOSED`；未知/代际不符句柄返回 `GN_E_BAD_HANDLE`（与原 `take_file` 行为一致）。
- `gn_bfile_dispose`（:405）：表锁内**移除槽位**并取出 `Arc`（之后调用 `GN_E_BAD_HANDLE`）；释放表锁后 `drop(cell)`。正在执行的调用持有自己的 `Arc` 克隆，`BufferFile` 因此活到该调用返回——无 use-after-free；`Arc` 的最后一个引用释放时 `BufferFile` 只析构一次，且永远不在表锁内析构。
- `dispose` 保持幂等：句柄未知时仍返回 `GN_OK`。

## 3. 为什么 `"handle is in use"` 不再可达

该字符串与 `const GN_E_ILLEGAL_STATE` 的"句柄在用"分支已随 `take_file`/`put_file` 一起从 `ffi_bfile.rs` 删除，模块内不存在任何能产出 -7 的代码路径：句柄解析只有两条失败路径——`bad handle`（`GN_E_BAD_HANDLE` = -100）与 `file is closed`（`GN_E_CLOSED` = -3）；同句柄并发调用改为在 `lock_bf` 上排队。源码中仍能 grep 到字面量 `"handle is in use"`，但只出现在两个回归测试里——作为**断言旧文案不可再出现**的匹配串（`ffi_bfile.rs:1441`、`:1395`），不是错误产出点。

## 4. 回归测试

均在 `ffi_bfile.rs` 的 `#[cfg(test)] mod tests`（:852）：

| 测试 | 行 | 证明什么 | 旧实现 | 新实现 |
|---|---|---|---|---|
| `concurrent_calls_on_same_handle_queue` | 1399 | 4 线程 × 100 轮，`Barrier` 对齐，每轮 `gn_bfile_get_buffer_size` + `gn_bfile_get_index_count` 全 `GN_OK`（`bs == BS`、`count == 0`），且无 `"handle is in use"` / 无 `rc=-7 ` | FAILED（大量 `rc=-7 msg="handle is in use"`） | ok |
| `dispose_while_call_in_flight_is_safe` | 1466 | 两个线程持续调用同一句柄，主线程在累计 10000 次完成后 `gn_bfile_dispose`；在飞调用只能是 `GN_OK`/`GN_E_BAD_HANDLE`/`GN_E_CLOSED`，无 panic；之后调用返回 `GN_E_BAD_HANDLE`，再次 `dispose` 仍 `GN_OK` | FAILED（并发另一方 -7） | ok |

旧实现证据（临时把修改前的工作区版本 + 仅这两个新测试拼回，跑完已恢复修复版）：`test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 84 filtered out; finished in 0.03s`，失败信息为 `rc=-7 msg="handle is in use"`。

## 5. 门禁结果

- `cargo test --lib` → `test result: ok. 86 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.08s`（基线 84，新增 2 条）
- `cargo build --release` → exit 0，`Finished \`release\` profile [optimized] target(s) in 2.53s`
- 唯一 warning 仍是既有的 `unused variable: e`（`src/db/bmgr.rs:1601`，与本次改动无关；`ffi_bfile.rs` 零告警）
- `git status --short -- native/` → `M native/ghidra-native/src/db/ffi_bfile.rs`、`M native/ghidra-native/src/db/ffi_bmgr.rs`（后者是先前已完成的兄弟修复，非本次改动）

## 6. 残留风险

1. **close 与"已排队"调用的窄窗口**：`BufferFile` 没有公开的 `is_closed()` 访问器，本次又不允许改 `src/db/bfile.rs`，所以 `with_bf` 无法像 `with_bm` 那样做 `is_disposed()` 复查。一个已经通过 `lookup_cell`、正在 `lock_bf` 上排队的调用，会在 `gn_bfile_close` 的 `close()` 之后才执行，于是对上已关闭的文件：`bfile.rs` 的 io 辅助返回 `GbfError::Io("File is closed")`，经 `map_gbf` 变成 `GN_E_IO`(-1) 而非 `GN_E_CLOSED`(-3)（改动前该竞争者拿到的是 -7，同样不是 `GN_E_CLOSED`）。窗口要求调用恰在 `lookup_cell` 与 `lock_bf` 之间被抢占、且 close 抢到句柄锁；彻底消除的办法是给 `Slot` 加 `Arc<AtomicBool>` 关闭标志并让 `with_bf` 在拿到句柄锁后复查（本次按任务规定严格保持 `lookup_cell → lock_bf → body` 形状，未加）。
2. **`gen` 的 ABA**：`gen` 插入时固定为 1，`dispose` 只删槽位、不递增 `gen`，`next_index` 单调 `u32` 递增，仅在 2^32 次插入回绕后才可能复用同一 `(idx, gen)`。当前规模下不可达；若引入句柄回收/长生命周期进程，应在 `insert_file` 递增 `gen`。
3. **中毒恢复的语义**：`lock_bf` 用 `into_inner()` 继续，panic 过的调用可能留下半完成的 `BufferFile` 状态（与既有 `lock_handles` 策略一致，实测未出现）。
4. 每个句柄一把锁意味着**同句柄**调用完全串行（这是 ABI 要求的行为），吞吐依赖调用方不把长操作并发压在同一句柄上。
5. **进程级 `gn_last_error()`**：错误文案是全局槽，测试并行时文案可能被其它测试覆盖；因此断言以返回码为主、文案为辅。

## 7. 刻意未做

未改 `include/ghidra_native_db.h`（C ABI 与导出签名不变）；未动 `Ghidra/**` Java 侧（corrupted 标记的上层行为不在本次范围）；未改 `src/db/bfile.rs`（不引入 `is_closed()` 访问器，见残留风险 1）；未做 `gen` 递增/句柄回收（见残留风险 2）；未跑 gradle；未提交。