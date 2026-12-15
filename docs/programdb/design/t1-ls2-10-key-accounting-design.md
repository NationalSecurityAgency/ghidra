# T1 LS-2 #10 单元设计：记录键账目收口（UC-C2 残差）

状态：**设计草案（2026-12-15，DA181 已裁两项 owner 语义）**。实现未动。
上游：`docs/programdb/inventory/2026-12-14-ls2-listing.md`（#10）、`docs/programdb/design/uc-c2-record-keys.md`（D1/D2/D3 落点）、`docs/programdb/decision-log-da153-slices.md` DA181、契约 §10.2.1-5 订正注（`docs/programdb/rust-core-boundary-contract.md:434-435`）。

写作口径：`db/X.java` = `Ghidra/Framework/DB/src/main/java/db/X.java`；`native/…` = `native/ghidra-native/src/…`。

## 1 范围（DA181）

**只收 native 白名单表**：长键表且 `DBRecordCodec.isSupported(schema)`，排除 master schema（`db/NativeTableStorage.java:573-578`）。LS-2 的 Code Unit / Instruction / Comment History / Data 主表均落在其中。非白名单表（非长键表、索引表、主表）的记录键分配归各自片（LS-4 / LS-5c），本单元只在证据里登记「范围外」。

## 2 现状（读代码，非推测）

- 分配：`Table.getKey()`（`db/Table.java:892-917`）native 分支 → `storage.allocKey()`（`db/NativeTableStorage.java:960-973`）→ `gn_table_alloc_key`（`native/db/ffi_table.rs:1889-1907`）→ `alloc_key`（`native/db/btree/engine.rs:3006-3018`，**peek**，不改状态，发 `GN_EV_GET_KEY`）。
- 抬升：put 成功后 `note_key_used`（`native/db/btree/engine.rs:3087-3097`），已绑定 master 时 `persist_max_key`（`:3134-3155`）把 col7 写回 master 记录（同 key 同长度，`max_key_offset`/`patch_max_key` `:3166-3210`）。
- 回滚/重读：`reset_tables_on_bmgr`（`:417-442`）置 `max_key_dirty`，`refresh_max_key`（`:3060-3077`）从 master col7 重读。undo/redo/abort 走这条。
- **分叉点**：`Table.deleteAll()`（`db/Table.java:782-792`）native 分支 `deleteNativeAll`（`:1625-1637`）只把 Java 镜像 `maximumKey = Long.MIN_VALUE` 并 `tableRecord.setMaxKey(...)`（只改内存 `DBRecord`，`db/TableRecord.java:244-246`），**内核 `Engine.max_key` 缓存不清**（`max_key_dirty` 只在 undo/redo 置位）→ 下次 `getKey()` 内核仍返回旧高水位 +1，与 Java oracle（返回 0）分叉。
- 门禁过期：`docs/programdb/tools/verify-code-m1.ps1:217-234` 的 `rowcodec-key-allocation-single` 现判据（`gn_code_*key*` 零命中 + `Table.getKey()` 内含 `getMaxKey()`）已检不出问题：Java oracle 分支保留 `getMaxKey()` 即通过。
- 双事件源：`alloc_key` 发 `GN_EV_GET_KEY`（`engine.rs:3015`）+ Java `TraceSink.event("getKey", ...)`（`Table.java:913-915`）→ **本单元不动**，归 #17 统一派发。
- 测试洞：`native/ghidra-native/tests/key_reuse_ffi.rs` 只测 abort 复用；缺 undo/redo 复用、缺 `deleteAll` 清表重置、缺 put 与 col7 异常路径、缺 `i64::MAX` 回绕（`Table.java:911` / `next_key_after` `engine.rs:2970-2976`）。
- `getMaxKey()` 仍读 Java 镜像（`Table.java:883-885`）→ 维持 U0 裁定 D1 不切，本单元不改；`alloc_key` 保持 peek 不预留；多 handle 并发另立。

## 3 决定

- **D-10.1（DA181）** 新增内核清表重置导出：整表清空后高水位回到 `i64::MIN`（下次 `getKey()` 返 0），与 Java `deleteAll` 一致；不违反「删除单行不回退」（`engine.rs:2952-2955` 注释同步改）。
- **D-10.2** 清表重置 = 内核 `engine.max_key = i64::MIN` + 已绑定 master 时把 col7 写为 `i64::MIN`（走 `persist_max_key` 同一路径、同一 Bmgr 事务/journal）；未绑定表只清引擎缓存。
- **D-10.3** 导出 append-only：新符号追加在 `native/ghidra-native/include/ghidra_native_db.h` 尾部（现尾是 `gn_mem_event_detail` `:2438-2439`），不 bump `GN_ABI_VERSION`（仍 `0x0001_0002`），头声明数 = 导出数（header-check）。
- **D-10.4** Java `deleteNativeAll` 改走新导出，不再只写 Java 镜像；镜像同步写 `Long.MIN_VALUE` 使 `getMaxKey()` 仍一致。
- **D-10.5** 门禁 `rowcodec-key-allocation-single` 重定义（见 §5）。
- **D-10.6** 不改：`getMaxKey()` 归属（不切）、peek 语义、多 handle 并发、`GN_EV_GET_KEY`/TraceSink 双源、`.gbf` 格式。

## 4 单元拆解

### U10a 内核：清表重置导出 + 用例

文件：
- `native/ghidra-native/src/db/btree/engine.rs`：新增 `pub(crate) fn clear_keys(table: u64) -> Result<(), i32>`（长键表判定同 `key_state`；`refresh_max_key` 后设 `engine.max_key = i64::MIN; engine.max_key_dirty = false;`；若 `engine.master = Some((master_root, table_num))` 调 `persist_max_key(engine, master_root, table_num, i64::MIN)`；不发事件）。更新 `:2952-2955` 注释（「no deleteAll export」过期）。
- `native/ghidra-native/src/db/ffi_table.rs`：`pub extern "C" fn gn_table_clear_keys(table: u64) -> i32`（`ffi_body!` + `ensure_linked()`），紧邻 `gn_table_alloc_key` 之后或按既有段落放置；导出名进 `#[no_mangle]`。
- `native/ghidra-native/include/ghidra_native_db.h`：尾部追加 `GN_API int32_t gn_table_clear_keys(gn_handle table);` 与注释块（append-only，说明 ABI 不变）。
- 测试（`native/ghidra-native/tests/key_reuse_ffi.rs` 追加，或新 `tests/key_clear_ffi.rs`）：
  1. 写入键 5 → `gn_table_clear_keys` → `key_state` 返回 `(i64::MIN, 0)`、`alloc_key` 返回 0；
  2. 已绑定 master：clear 后 master col7 读回 `i64::MIN`（reopen/rebind 后仍 0）；
  3. 未绑定表：clear 只清缓存，不报错；
  4. undo/redo 键复用：事务内写入 → undo → `alloc_key` 回到旧值（若 harness 能驱动）；
  5. `i64::MAX` 回绕用例（写 MAX → 下一 key == `i64::MIN`）；
  6. 字段键表/坏 handle 返回既有错误码（`GN_E_ILLEGAL_ARG`/`-1`/`-3`）。
- 判据：`cargo test` 全量绿；`cargo fmt --check`；header-check（声明=导出）。

### U10b Java 接线 + 门禁重定义 + 证据

文件：
- `db/NativeTableStorage.java`：新增 `MethodHandle` 绑定 `gn_table_clear_keys`（在 Loader 绑定处紧邻 `allocKeyH` `:2025`；字段 `:1873` 附近）与 `void clearKeys() throws IOException`（`ensureOpen()` + `check(lib, rc, "gn_table_clear_keys")`）。
- `db/Table.java:1625-1637` `deleteNativeAll`：删除循环后调用 `storage.clearKeys()`；仍 `tableRecord.setRootBufferId(rootBufferId = -1)`、`setRecordCount(0)`；`maximumKey = Long.MIN_VALUE; tableRecord.setMaxKey(Long.MIN_VALUE);` 保持镜像一致（注意：`setMaxKey` 只改内存 DBRecord；内核对 master col7 的写入是唯一持久化点）。
- `docs/programdb/tools/verify-code-m1.ps1:217-234` 门禁 `rowcodec-key-allocation-single` 重定义：
  1. `Table.getKey()` native 分支必须调用 `storage.allocKey()`；
  2. `maximum + 1` / `getMaxKey() + 1` 只允许出现在 `storage == null` 分支；
  3. master col7 写入点全仓唯一（`engine.rs` `persist_max_key` 与 `clear_keys` 的 MIN 写复用同一函数）；
  4. `Table.deleteNativeAll` 必须调用 `storage.clearKeys()`；
  5. 变异红测：临时把 native 分支改成 `getMaxKey()+1` → 门禁必须失败（红证据）；恢复后绿。
- 测试（Java）：
  - 新测例落 `Ghidra/Framework/DB/src/test/java/db/TableStorageRoutingTest.java` 或新类 `db/NativeTableKeyAccountingTest.java`：
    1. native 表 `deleteAll` 后 `getKey()==0`、`getKey()` 连续两次同值（peek）；
    2. reload 后 `getKey()==0`（col7 持久化）；
    3. 非空表写入后 `getKey()==max+1`（既有行为不回归）；
    4. `deleteAll` 后插入新记录键为 0（与 Java oracle 一致）；
    5. undo `deleteAll` 后 `getKey()` 恢复旧高水位+1（若 Java 事务 harness 支持）。
  - 运行：`:DB:test` + `-I docs/programdb/tools/native-table.init.gradle`（参考 `L1-TABLE-FACADE-ACCEPTANCE.md:71/109`），只取 XML 四元组（tests/failures/errors/skipped）。
- 证据：`docs/programdb/evidence/l2-code/20261215-uc-c2-key-accounting/`：`report.md`、`unit10a-red.log`、`unit10a-green.log`、`unit10b-red.log`、`unit10b-green.log`、`gate-red.log`、`gate-green.log`、`regression.log`。

## 5 验收判据（要证明什么）

1. `deleteAll` 后 Java 与内核键账目一致（`getKey()==0`、reload 后仍 0、插入首条键=0）；红→绿两轮日志。
2. master col7 在 clear 后为 `i64::MIN`，undo/redo 后按 col7 重读正确。
3. 门禁 `rowcodec-key-allocation-single` 重定义生效，变异红测失败、恢复后通过。
4. 全量 `cargo test` 绿、fmt 绿、header-check 绿；Java 选中回归类（TableStorageRoutingTest + DBLongKeyTableTest 等）XML 四元组零失败。
5. 既有测试不回归；`.gbf` 字节格式、ABI 版本号、既有 1–17 事件类型不变。

## 6 风险与未决

- Java master 记录缓存（DBRecord）与内核 col7 双写顺序：需确认 `tableRecord.setMaxKey` 只改内存、不被后续 flush 覆盖成旧值（实现前核对 `db/TableRecord.java:244-246` 与 master 表写路径）。
- 若 `deleteNativeAll` 中「先删行 → clear → 再写 root/count」的顺序与 undo 日志交互产生字节差异，需按「语义视图等价」判据（不是 `.gbf` 逐字节）核对并在证据中说明。
- `getMaxKey()` 不切（U0 裁定），故 U10b 仍保留 Java 镜像一致性写（`tableRecord.setMaxKey(Long.MIN_VALUE)`）。
- 范围外：非白名单表键账目（LS-4/LS-5c）、双事件源（#17）、多 handle 并发。
