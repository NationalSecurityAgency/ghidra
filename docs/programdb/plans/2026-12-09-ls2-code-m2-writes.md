# `LS-2` code-M2：三主表写路径下沉（计划）

状态：**计划已作废一半（2026-12-10 回退）**。范围按 master `DA90`（2026-12-09）收窄。上游：`design/l2-slice-code.md`（§0 收窄裁定、§4 判据、§5 停车）、
`design/l2-slice-code-design.md`（本片设计）、`plans/2026-12-07-ls2-code-m1.md`（M1 只读投影，已落地并复核）。

> **2026-12-10 作废说明（先读这段，下面 Task 1/2/3 的原文保留作为教训）。**
> 本计划的 Task 1（行编码器）、Task 2（六个写导出）、Task 3（Java 侧写方法 + 开关路由）建立在一个**未核实的前提**上：
> 「三主表的写入目前仍由 Java 侧编码后直接落盘，需要把写路径下沉到 kernel」。该前提是错的。
>
> 核实结论（四条独立证据）：`db.Table.putRecord`（`Ghidra/Framework/DB/src/main/java/db/Table.java:1292-1310`）
> 早在 `003895bcc9`（2026-11-29，master 祖先）就已把写路由到 `putNativeRecord` → `NativeTableStorage.put` →
> `gn_table_put`，行体由 Java 侧 `DBRecordCodec.encode` 编好后传入；`deleteRecord`（`:1460`）同理走 `gn_table_delete`。
> `Instructions`/`Data`/`Comments` 三表在 `docs/programdb/evidence/l1-tables/20261208-0224-table-report-scale/tables.txt`
> 中已是 `native`。`db.NativeCodeViewTest`（10/10，`requireNative=true`）用普通 `table.putRecord(...)` 写入后
> 由内核 `gn_code_inst_get` 读回，证明既有路由就是 kernel 写。**即：写路径早已下沉，本计划在规划一条并行的第二写路径。**
>
> 若照原计划接线，会造出设计 §4.3 明令禁止的「native 开启时壳里仍有第二份存储语义」，且 adapter 侧写完不更新
> `Table` 的 `rootBufferId` / `recordCount` / `maximumKey`（由 `putNativeRecord` 在 `Table.java:1344-1355` 维护），
> Java 账目会立即失真。
>
> 处置（用户 2026-12-10 特批，明确豁免「ABI 只追加」不变量）：`40d3a71fe0`（六个 `gn_code_*_put/delete` 导出）
> 与 `aa077b36d6`（三个 `encode_*` 行编码器）**整笔回退**。回退后 `cargo test` 490 passed，`verify-code-m1.ps1`
> RESULT PASS（24 声明 = 24 导出，`abi-append-only` 以 `merge-base a3e4f4d3` 为基线通过）。
>
> **M2 的真实缺口不在写，而在写之后的语义**：Task 4（字节差分）与 Task 5（`-noanalysis` 基线 + 变更语料）才有验收价值，
> 它们仍然有效，且不依赖 Task 1–3。后续若重启 M2，从 Task 4 起做。

## 1. 目标与非目标

**目标**：开关 `-Dghidra.db.nativeTable.enabled=true` 时，`Instructions` / `Data` / `Comments` 三张主表的
**记录创建 / 更新 / 删除**经 kernel 完成；关掉开关后行为与改动前 100% 相同（Java 原路径）。

**非目标**（写清楚，防止范围漂移）：

- 不搬 `CodeManager` 的缓存（`CodeUnitCache`）、不搬事件编排（`CODE_ADDED/REMOVED/REPLACED` 仍由 Java 发，DA90 §一.3）。
- 不下沉 `Prototypes` / `ContextTable` 的**写**（只读依赖，所有权留 Java）。
- 不做 `Comment History`（已出片为 `LS-2b`）。
- 不承诺「无 JVM 可解 listing」（`Data Type ID` 指向 Java 的 `DataTypeManager`）。
- 不改 `.gbf` 布局。

## 2. 不变量（任何任务都不得破坏）

1. **ABI 只追加**：`gn_code_*` 现有 14 个导出一字不改，新导出追加在末尾；`tools/verify-code-m1.ps1` 的
   `abi-append-only` 与 `header-export-count` 两项必须保持 PASS。
2. **默认关闭**：`ghidra.db.nativeTable.enabled` 默认仍 `false`。
3. **字节等价**：kernel 写出的行体必须与 `DBRecord.write` 逐字节相同。格式权威是
   `native/ghidra-native/src/db/code.rs` 头部注释（big-endian；`STRING/BINARY` = `i32 len(-1=null) | bytes`；`BOOLEAN` = 1 字节）。
4. **可回退**：关开关即回到 Java 路径，且回退后必须仍过 `-noanalysis` 基线等价。
5. **undo/事务语义不变**：写必须走既有的 `gn_table_put` / `gn_table_delete` / `*_observed` 语义（undo 可见性、撤销记录），不得自建写入旁路。

## 3. 任务（每步先红后绿，可独立验证）

### Task 1：Rust 行编码器 + 往返单测

- 在 `native/ghidra-native/src/db/code.rs` 新增 `encode_instruction` / `encode_data` / `encode_comment`（以及 proto/context 如需），
  与现有 `decode_*` 严格互逆。
- 单测：随机/边界值 `encode → decode` 往返；与 `decode` 的 `Malformed` 分支对齐（截断、超长、null）。
- 验收：`cargo test -p ghidra-native code::` 全绿；**不触碰 FFI**。

### Task 2：Rust `ffi_code` 写导出（追加）

- 追加 `gn_code_inst_put` / `gn_code_inst_delete` / `gn_code_data_put` / `gn_code_data_delete` /
  `gn_code_comment_put` / `gn_code_comment_delete`（命名与参数风格对齐现有 `gn_table_put`）。
- 只做「编码 + 转调既有表写原语」，不复制事务逻辑。
- 验收：`ghidra_native_db.h` 与 Rust 导出数一致（门禁脚本），`cargo test` 绿。

### Task 3：Java 侧写方法 + 开关路由

- `NativeCodeAdapter` 增加 `put* / delete*`，仅经 `AddressMap` 换地址键。
- 路由点在 `InstDBAdapter` / `DataDBAdapter` / `CommentsDBAdapter` 的 `createRecord` / `putRecord` / `removeRecord`，
  以「开关 && 表已 native」为条件；不满足则原路径。
- 验收：开关 off 时 `:DB:test` / `:Base:test` 全绿（行为不变）。

### Task 4：字节差分钉住

- 用 `tools/` 既有快照手法：同一变更序列在 ON / OFF 下跑，比较 `.gbf` 字节与 `tables.txt`。
- 验收：同语料同变更序列，`.gbf` 逐字节相同（等价判据的最小可判形式）。

### Task 5：`-noanalysis` 基线 + 变更语料

- 两语料 `npp` / `shell32`（或新语料）跑 `run-l2-baseline-pair.ps1` 口径；ON 下做一组确定性的编辑动作
  （新增/修改/删除 instruction、data、comment 各若干），再比记录与表。
- 验收：全 SAME。

### Task 6：门禁扩展与文档

- `verify-code-m1.ps1` → 追加 M2 项（写导出数与头一致、无 `DBRecord` 直写回潮）。
- 文档：片设计补 M2 小节，master 记 DA（写路径关账）。
- 验收：门禁 RESULT PASS。

## 4. 验收（M2 出口）

1. Task 1–6 全绿。
2. 开关 ON：三主表写路径实测走 kernel（读计数器/日志可证）；OFF：全部走 Java。
3. 字节差分与 `-noanalysis` 基线均等价。
4. 回退演练：关开关 → 重跑基线 → 仍等价。

## 5. 停车条件

- 出现「必须改 `.gbf` 布局」才能等价 ⇒ 停，回 master 裁定。
- 出现 undo/撤销语义无法在 kernel 侧等价复现 ⇒ 停，登记债务，不硬做。
- `-noanalysis` 基线出现任何红 ⇒ 停（DA90 §一.2）。

## 6. 当前状态

- M1（只读投影）：**已落地并复核**（`:DB:test` 11/11、`:Base:test` 9/9、静态门禁 6/6，master DA90 §四）。
- M2：**Task 1–3 已作废并回退**（2026-12-10，见文件头「作废说明」）。`aa077b36d6` 与 `40d3a71fe0` 两笔已撤销，
  原因不是实现有缺陷，而是计划前提与既有代码冲突——写路径早已经 `Table.putRecord` → `gn_table_put` 下沉。
- M2 剩余有效部分：**Task 4**（字节差分钉住）与 **Task 5**（`-noanalysis` 基线 + 变更语料）**未开工**，
  Task 6（门禁扩展与文档）随二者一起做。重启 M2 时从 Task 4 起。
