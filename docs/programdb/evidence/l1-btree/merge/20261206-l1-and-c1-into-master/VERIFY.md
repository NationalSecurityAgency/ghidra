# C1 M2 验收记录 — ChainedBuffer 结构操作下沉内核

- 判定：**READY**（可提交；`git status` 已干净，即本单元已提交，无需再提交任何路径）
- 提交：`10785afb2c13aefe54579edb267a46a856825104`，父 `9093c30992`
- 验收方式：独立复跑（本文所有数字来自本轮命令输出，不引用实施者日志）
- 验收人：verify-c1-m1（只读验收）；时间 2026-12-06 21:40–21:50 JST

## 1 工作树状态

`git status --porcelain` → 空（0 行）。`git log --oneline -3`：

```
10785afb2c feat(db): move chained buffer structural operations into the kernel (C1 M2)
9093c30992 docs(programdb): survey the memory slice and register the LS slice ids
5bbca271d1 docs(programdb): fix the M0 placeholder, pin the evidence provenance, index the naming rules
```

`git show --numstat 10785afb2c`（插入/删除）：

| 文件 | +/− | 属本单元 |
| --- | --- | --- |
| `Ghidra/Framework/DB/src/main/java/db/ChainedBuffer.java` | 152 / 75（净 **+77**） | 是（代理半侧） |
| `Ghidra/Framework/DB/src/main/java/db/NativeChainedBackend.java` | 190 / 1 | 是（`shape`/`tables`/`openCalls`） |
| `Ghidra/Framework/DB/src/test/java/db/ChainedBufferNativeDifferentialTest.java` | 383 / 2 | 是（随机序列） |
| `Ghidra/Framework/DB/src/test/java/db/ChainedBufferNativeTest.java` | 53 / 2 | 是（不重开用例） |
| `native/ghidra-native/src/db/chained.rs` | 875 / 5 | 是（内核四操作） |
| `native/ghidra-native/src/db/ffi_chained.rs` | 167 / 0 | 是（`set_size`/`split`/`append`/`shape`/`tables`） |
| `native/ghidra-native/src/db/bmgr.rs` | 13 / 0 | 是（`chained_absorb`） |
| `docs/programdb/design/rust-core-c1-m2-structural-ops.md` | 97 / 0 | 是（设计记录） |

**数字纠正**：实施者称「`ChainedBuffer.java` 净删 85 行」不成立。实测 `git show --numstat` 为
152 增 / 75 删，净值 **+77**；文件绝对行数 1842（父）→ 1915（HEAD），净 **+73**（差 4 行为无换行/计数细节）。
无论按哪种口径都不是 −85。下文第 2 节按「75 删除行」逐行核对，结论不受影响，但该表述需在汇报中更正。

M1 的两半已提交：内核 `3f77e82aa6` + 代理 `97775cbbab`（`git log --oneline -- Ghidra/Framework/DB/src/main/java/db/ChainedBuffer.java`）。

## 2 净删 75 行的语义核对（本轮最高风险点）

75 行全部归类，无剩余：

| 类别 | 行数 | 内容 |
| --- | --- | --- |
| 注释/Javadoc | 39 | M1 类注释里「每次结构操作要 close + 重读」那段（含被 M1 修正过的 O(nodes) 说明）+ 5 处 `// Structural in this milestone:` 注释 + 3 个方法的 Javadoc |
| 空行/右花括号 | 2 | `}` |
| 调用点 | 5 | `prepareStructuralChange();` ×4、`dbBuf.prepareStructuralChange();` ×1（setSize 两处、split、append、fill 流各一） |
| 代码 | 29 | 1 行 `putBytes(index, offset, data, 0, readLen);`（被 if/else 取代）+ `prepareStructuralChange()` 5 行 + `reloadNativeIdTables()` 13 行 + `dropUnaddressableNodes()` 10 行 |

逐点确认：

1. **`fill(InputStream)` 只换了写路径**（`ChainedBuffer.java:1331-1377`）。循环体、`readSpace/offset/length` 推进、
   `useXORMask` 的 `xorData` 分配与 `finally { xorData = null; }` 全部保留；唯一变化是
   `ChainedBuffer.java:1352-1359`：

   ```java
   if (nativeBackend != null) {
       nativePut((index * dataSpace) + offset, data, 0, readLen);
   }
   else {
       putBytes(index, offset, data, 0, readLen);
   }
   ```

   Java 分支与被删行逐字相同（含 `readLen` 而非 `cnt` 这一既有语义，未被「顺手修正」）。
2. **`getBufferCount()` 未被削弱**（`ChainedBuffer.java:383-386`）：仍是
   `dataBufferIdTable.length + (indexBufferIdTable != null ? indexBufferIdTable.length : 0)`；
   M2 只是把这两张表改成内核镜像（`adoptNativeStructure`，`ChainedBuffer.java:1856-1875`），方法本身未改。
3. **`delete()` 未被削弱**（`ChainedBuffer.java:946-981`）：native 分支（M1 已有）之后，Java 分支
   （逐 id `deleteBuffer`、再把两张表置 null、`size=0`、`firstBufferId=-1`）逐行保留。
4. **`close()`**：`ChainedBuffer` 无公开 `close()`；句柄释放路径为 `delete()` →
   `nativeDeleteChain()`（`ChainedBuffer.java:1906-1927`）与 `Cleaner` → `NativeRelease`
   （`ChainedBuffer.java:2087` `backend.close(...)`），两者均未被本提交改动。
5. 删除的三个方法自身没有「仍被 Java 路径调用」的内部依赖：`reloadNativeIdTables` 只被
   `prepareStructuralChange` 调用，`dropUnaddressableNodes` 只被 `reloadNativeIdTables` 调用（删除前的调用链
   与 `git show` 的删除顺序一致）。
6. 反向验证：全树 `grep -rn "prepareStructuralChange|reloadNativeIdTables|dropUnaddressableNodes" Ghidra/`
   仅剩 2 处**注释**——`NativeChainedBackend.java:373`、`ChainedBufferNativeTest.java:405`。

## 3 构建

`:DB:test` 会编译全部测试与主源码（本轮无编译失败），另 cargo 侧：

```
test result: ok. 418 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.16s
```

（`cargo test --release --offline --lib`，本机复跑，退出码 0；418 = 基线 408 + 新增 10 个内核用例。）

## 4 测试（全部本机复跑）

| 命令 | 结果 |
| --- | --- |
| `cargo test --release --offline --lib` | **418 passed / 0 failed**，1.16s |
| `:DB:test`（带 native 注入脚本） | **BUILD SUCCESSFUL in 3m 25s**，`:DB:test elapsed time: 0:03:07`，退出码 0；JUnit XML 汇总 **suites=31 tests=478 failures=0 errors=0 skipped=28** |
| `:DB:test --tests db.ChainedBufferNativeTest --tests db.ChainedBufferNativeDifferentialTest` | **BUILD SUCCESSFUL in 16s**；日志 `PASSED Test:` 计数 **30**（NativeTest **28**、DifferentialTest **2**），0 失败 0 跳过 |

native 而非 Java 回退的独立证据（本轮日志）：

```
21:41:17 INFO  L1 native chained buffer ACTIVE dll=D:\prog\github\ghidra-l1zc\Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll abi=0x10000   (NativeChainedBackend.java:204)
21:46:03 INFO  L1 native chained buffer ACTIVE ... abi=0x10000   (NativeChainedBackend.java:204)
```

全量日志中该行出现 2 次（两个 fork 的测试 JVM），无 `chained buffer ... JAVA/fallback` 形式的行。
差分类 `ChainedBufferNativeDifferentialTest` 本身就是「native 跑一遍、Java 跑一遍、逐字节比对」，它通过即证明
native 路径被真正执行。

与实施者声称的对照：内核 418 ✅、DB 478/0/0、28 skip ✅、NativeTest 28 ✅、差分 2 个用例 ✅、600 步随机
（`RANDOM_STEPS = 200`，`RANDOM_SEEDS = {0x5eed0001, 0x5eed0002, 0x5eed0003}`，`ChainedBufferNativeDifferentialTest.java:229-247`）✅。

### 「不再 close 重载」的反向验证

`openCalls` 计数器是真实实现，不是空壳：

```java
// NativeChainedBackend.java:362-366
void open(long manager, int id) throws IOException {
    check(callOpen(manager, id), "gn_chained_open");
    OPEN_CALLS.computeIfAbsent(openKey(manager, id),
        key -> new java.util.concurrent.atomic.AtomicInteger()).incrementAndGet();
}
```

用例真实断言该计数（`ChainedBufferNativeTest.java:412-451`）：先 `cb.getByte(0)` 让句柄处于打开态，
取 `before = NativeChainedBackend.openCalls(manager, id)`，再依次
`setSize(900,true)` / `setSize(300,true)` / `split(120)` / `append(tail)` / `fill(ByteArrayInputStream)`，
最后断言计数不变（`ChainedBufferNativeTest.java:439-440`，另在 442-443 重复了一次同样的断言）。
不是空实现，也不是只断言「调用不抛异常」。

## 5 挑刺

### 阻断级

无。

### 观察级

1. **`setSize(0)` 两实现行为不同，且随机差分测不到。**
   内核 `chained.rs:803-805` 对 `new_size == 0` 返回 `illegal_arg("Zero length buffer not permitted")`；
   Java 路径 `ChainedBuffer.setSize`（`ChainedBuffer.java:397-423`）无 0 值保护，会走 `shrink(0)` →
   `shrinkToSingleBuffer` 把首索引节点就地转成数据节点、删掉所有数据节点，**成功**返回一条 size=0 的链。
   差分测试的 `randomSize()`（`ChainedBufferNativeDifferentialTest.java:486-499`）六个分支全部
   `1 + rnd.nextInt(...)` 或 `(BUFFER_SIZE-5)+...`，**永不产生 0**，因此这条分歧未被覆盖。
   影响：native 下 `setSize(0)` 抛 `AssertException`，Java 下成功。内核的行为其实更接近构造函数的约定
   （`ChainedBuffer.java:168-170` 同样拒绝 size==0），所以更像是有意收紧，但它是「Java 为基准」这一前提下
   唯一被我找到的行为差，需要一行明确的注释或一个用例把它钉死。
2. **`append` 仍在页面上打开源链，`openCalls` 用例看不见这笔开销。**
   `ffi_chained.rs:405-418`：`gn_chained_append` 用 `ChainedBuffer::open(m, src_id)` 从页面重建源链
   （索引链要逐节点走），而不是复用注册表里的句柄；而代理侧 `nativeAppend` 在调用前已经
   `dbBuf.ensureNativeOpen()`（`ChainedBuffer.java:1826-1832`），于是同一个源链被打开两次，其中一次是
   O(索引节点) 的页访问。`testStructuralOperationsDoNotReopenTheChain` 断言的 `openCalls` 只在
   `gn_chained_open` 里自增，内核内部的 `ChainedBuffer::open` 不经过它，所以该用例无法证伪这一点。
   Java 的 `append` 本来也是 O(源链节点)，因此这不是回归，只是「结构操作零页访问」的说法对 append 不成立。
3. **`chained_absorb` 不会误伤别的链，也不会把 id 永久钉死。** `bmgr.rs:973-977` 只按**精确链头 id** 把
   注册表项标记 `expired`，不同链互不影响；陈旧项随后由 `with_chained`（`bmgr.rs:951-960`，取出后不回插）、
   `chained_close`（`bmgr.rs:986-994`）、`chained_ref`（`bmgr.rs:863-870`，陈旧即丢弃）和
   `chained_register`（`bmgr.rs:834-841`，陈旧项被覆盖）回收，不会出现「同一 id 的新链被判为 in use」。
   与 Java 语义一致：`append` 之后源链的节点全被删除，任何持有同一 id 的对象本就该失效。
   唯一残留：被 absorb 的注册表项在有人再次触碰该 id 前不会释放（每次 append 一项，含该链的 id 表 Vec），
   属有界的内存滞留，非正确性问题。
4. **`nativeClose()` 成了死代码。** `ChainedBuffer.java:1887-1899` 现在没有任何调用点（唯一的调用者
   `prepareStructuralChange` 已删除；`NativeRelease` 直接调 `backend.close`）。不影响行为（javac 不报错，
   构建通过），但建议后续删除或说明保留原因，否则读者会以为关闭路径还依赖它。
5. **`ChainedBuffer(ChainedBuffer owner, int bufferId)` 不复制 `uninitializedDataSource`。**
   `ChainedBuffer.java:1708-1724` 只继承 `bufferMgr/useXORMask/nativeBackend`，而 Java 路径的 `split`
   会把 `uninitializedDataSource` 与 `offset` 传给新链（`ChainedBuffer.java:686-687`）。当前安全，
   但这个安全性完全依赖一条隐式不变量：**未初始化数据源的链永不走 native**——
   构造路径 `ChainedBuffer.java:186`（新建）与 `ChainedBuffer.java:280-289`（重开时 `else` 分支才
   `attachNative`）确实保证了这点。建议在 owner 构造函数上补一句注释，否则将来一旦放宽该不变量，
   `split` 会静默产出「尾部读零而不是读未初始化源」的链。
6. **XOR 路径不是「只在测试里成立」**：重开已混淆的链时 `ChainedBuffer.java:283-289`
   会 `attachNative`（内核从页面上的 length 高比特读取遮蔽标志），因此 `create_with_xor` /
   `encode_data_length(size, true)` 在 `split` 的真实路径上可达；差分测试又以
   `rnd.nextBoolean()` 随机开关混淆（`ChainedBufferNativeDifferentialTest.java:328-329`）并逐字节比对
   saved `.gbf`，可认为该路径被覆盖。`set_size` 的 `preserve_data` 两个取值也被随机覆盖
   （`ChainedBufferNativeDifferentialTest.java:389-391`），不属于「恒为真」的测试专用实现。
7. **冗余断言**：`ChainedBufferNativeTest.java:439-443` 两条完全相同的 `assertEquals`，删一条即可。
8. **`writeOutcome`/异常类型比对**覆盖了 `delete`、`split`、`append` 的失败态（例如对只读缓冲、
   对同一缓冲 append），随机脚本第 9/10/default 分支还包含 checkpoint 间删除与「从 id 重开后删源」
   （`ChainedBufferNativeDifferentialTest.java:435-472`），这一块我认为覆盖充分。

## 6 结论

**READY**。理由：

1. 净删 75 行逐行可归类，全部属于「已下沉的结构操作 + 其私有辅助 + 注释 + 5 个调用点 + 1 行被 if/else 取代的
   `putBytes`」，Java 路径（`fill` 的 Java 分支、`getBufferCount`、`delete`、构造与重开）逐行仍在，
   没有削弱任何仍被 Java 使用的逻辑。
2. 本机复跑全部达标且全部走 native：内核 418/0、`:DB:test` 478/0/0/28skip、两个 native 类 30 PASS/0 失败、
   日志有 `L1 native chained buffer ACTIVE ... abi=0x10000`；`prepareStructuralChange|reloadNativeIdTables|
   dropUnaddressableNodes` 全树只剩注释，`openCalls` 是真实计数并被真实断言。
3. 挑刺无阻断项；4 处观察级（`setSize(0)` 分歧未被随机测试覆盖、`append` 仍从页面打开源链、死代码
   `nativeClose()`、owner 构造函数的隐式不变量）都属「记录在案即可」，不影响本次提交的正确性。

需要更正的事实：实施者「`ChainedBuffer.java` 净删 85 行」的说法与 `git show --numstat`（152/75，净 +77）
不符；本提交内容本身正确，只是该表述需要改。
