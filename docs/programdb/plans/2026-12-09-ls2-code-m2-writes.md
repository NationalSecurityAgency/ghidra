# `LS-2` code-M2：三主表写路径下沉（计划）

状态：**Task 1–4 已作废/取消，Task 5–6 已完成（2026-12-10）；M2 关账**。范围按 master `DA90`（2026-12-09）收窄。上游：`design/l2-slice-code.md`（§0 收窄裁定、§4 判据、§5 停车）、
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
> 它们仍然有效，且不依赖 Task 1–3。后续若重启 M2，从 Task 4 起做。（此句已被下面一条取代：Task 4 取消、Task 5 完成。）
>
> **2026-12-10 续：Task 4 也已取消，Task 5 已完成。** Task 4 的两种形态都不成立——原形态（`.gbf` 字节相等）
> 违反 DA27 §4 且分辨不出差异；改写形态（`DBRecordCodec.encode` vs `DBRecord.write`）是同义反复，
> 因为 `encode` 内部就调用 `record.write`。其意图由 Task 5 的语义视图差分承担，并已通过。
> 详见 §3 Task 4 / Task 5 与 `evidence/l2-code/20261210-code-mutation/`。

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

### Task 4：字节差分钉住 —— **已取消（2026-12-10）**

原形态：同一变更序列在 ON / OFF 下跑，比较 `.gbf` 字节与 `tables.txt`。

**不成立**。`.gbf` 字节相等已被 **DA27 §4 永久废弃**为门禁：实测同一纯 Java 实现两次运行
相差 **27,387 B**（首差偏移 8，`fileId`），Java vs native 相差 **19,302 B**——同实现自身的
跨运行差异大于两实现之间的差异，判据分辨不出任何东西。

改写形态（对三张真实 schema 各跑一遍 `DBRecordCodec.encode` vs `DBRecord.write` 差分）
同样不成立，而且是**同义反复**：`DBRecordCodec.encode` 的三个重载全部委托 `record.write`——

- `DBRecordCodec.java:112`：`ByteArrayBuffer buf = ...; record.write(buf, 0);`
- `DBRecordCodec.java:145`：`SegmentWriteBuffer buf = ...; record.write(buf, 0);`

而 `DBRecord.write`（`DBRecord.java:458`）只是 `for (Field f : fieldValues) offset = f.write(buf, offset)`。
所以该差分比的是**同一段字段写代码 + 两个 Buffer 实现**，不是记录编码正确性；现有
`DBRecordCodecTest.testBodyMatchesRecordWrite`（`:169`，合成 `ALL_FIELDS` schema，8 种字段类型全覆盖）
已经做了这件事。三张真实表 schema 全是 `ALL_FIELDS` 子集（`InstDBAdapter.java:37` IntField+ByteField、
`DataDBAdapter.java:37` LongField、`CommentsDBAdapter.java:57` 5×StringField），再跑一遍新增覆盖率是零。

附带确认：`gn_table_put` 的 `body` 是不透明字节（`ghidra_native_db.h:879-881`），Rust `put_impl`
（`ffi_table.rs:606`）只做长度/空指针校验就转 `table::put_body`（`btree/engine.rs:797`）——
**内核从不解释行体**，行体编码始终在 Java 侧。所以「Rust 编码器是否与 Java 一致」这个问题本身不存在。

**裁定**：Task 4 取消，其意图由 Task 5 的语义视图差分承担。

### Task 5：`-noanalysis` 基线 + 变更语料 —— **已完成（2026-12-10）**

- 驱动 `Ghidra/Framework/DB/ghidra_scripts/CodeMutationDriver.java`：确定性代码表变更
  （建/删 instruction、建/删 typed data、五类注释全写 + 改 + 清），事务内 8 条 + 提交后 10 条断言。
- 判据：三张表的**语义视图**摘要（`Instructions` 用地址/助记符/长度/字节，`Data` 用地址/类型名/
  长度/字节，`Comments` 用原始行全列）+ 行数。引用键的表不比原始键（DA86）。
- 结果：`Instructions` 28 行 `56dc2b6ec7e1972f`、`Data` 45,907 行 `e2a810efe8a9d91f`、
  `Comments` 4,401 行 `037eac2ba3e858d6`，ON / OFF 两腿逐位相同，两对运行复现。
- **路径证据**（防假绿）：`COUNTERS` 显示 OFF 腿 `javaPoints=116,957 / nativePoints=0`，
  ON 腿 `javaPoints=0 / nativePoints=136,203 / nativeRows=45,964`——两腿确实走了不同代码路径。
- 证据：`evidence/l2-code/20261210-code-mutation/`（4 份日志 + README）。

**过程中发现的坑**（已修，但会复发）：`Ghidra/Features/Base/build/resources/main/ghidra_native_build.properties`
是 init 脚本写进 `build/resources/main` 的残留（`tools/native-code.init.gradle:71` 等），
`Base.jar` 把它打进包并在 headless 类路径上**先于** `DB.jar` 命中，于是 build-id 校验失败、
每一层 native 静默关闭。第一版「两腿摘要相同」正是这样产生的假绿。
凡走 headless 的手工验证都必须带 `COUNTERS` 这类路径证据，不能只看摘要相等。

### Task 6：门禁扩展与文档 —— **已完成（2026-12-10）**

- `verify-code-m1.ps1` 追加四项（不是原计划的两项，理由见下）：
  - `table-put-routes-to-native` / `table-delete-routes-to-native`：`Table.putRecord` / `deleteRecord`
    必须仍然分派到 `putNativeRecord` / `deleteNativeRecord`。这一半防的是「写路由被悄悄绕开」。
  - `code-no-write-exports`：头文件与 `ffi_code.rs` 两侧的 `gn_code_*_put/delete` 计数都必须为 **0**
    （断言为零而不是断言相等——半边落地正是回退时要清理的状态）。
  - `native-adapter-no-write-api`：`NativeCodeAdapter` 不得长出 `putRecord`/`deleteRecord`/`createRecord`。
    这一半防的是「第二写路径回潮」。
  - 原计划的「写导出数与头一致」被 `code-no-write-exports` 取代：M2 裁定后正确的数字是 0，
    比对「声明数 == 导出数」在两边都是 0 时也通过，但拦不住「两边一起长了 6 个」。
- **四项都做过红测**（变异体破坏 → FAIL → `git checkout` 还原），不是只跑一次绿：
  R1 删 `putRecord` 的 `putNativeRecord(storage, record);` → FAIL；R2 删 `deleteRecord` 的
  `return deleteNativeRecord(storage, key);` → FAIL；R3a 头文件单加 `gn_code_inst_put` → FAIL（header=1 rust=0）；
  R3b Rust 单加 `gn_code_inst_delete` → FAIL（header=0 rust=1）；R4 adapter 加 `deleteRecord(long)` → FAIL。
- **红测过程中修掉门禁自身两个缺陷**（都是「检查看着对、实际是假绿」）：
  ① `Test-Route` 的 40 行窗口把下方 `private void putNativeRecord(TableStorage storage, DBRecord record)`
  的**方法定义**也匹配了，删掉调用后仍然 PASS —— 改成只匹配调用形态 `putNativeRecord\(storage,\s*record\)`；
  ② R4 首版变异体叫 `deleteRecordStub`，正则要求 `deleteRecord` 紧跟 `(`，没匹配上 —— 改用真实签名重测。
- 文档：片设计 `l2-slice-code-design.md` 新增 **§3.4**（M2 裁定：写路径早已在 `Table`、`.gbf` 字节相等不可作判据、
  判据必须带路径证据、静态门禁钉住方向），并在 §3.3 的 M2 行标注「两处已推翻，见 §3.4」。
- master 记 DA：本分支按「DA 编号只在 master 分配」留 `DA-待定`，合 master 时发号。
- 验收：门禁 `RESULT PASS`，10 项全绿。

## 4. 验收（M2 出口）

1. Task 1–6 全绿。
2. 开关 ON：三主表写路径实测走 kernel（读计数器/日志可证）；OFF：全部走 Java。
3. `-noanalysis` 基线与变更语料的语义视图均等价（字节相等已由 DA27 §4 废弃，不作判据）。
4. 回退演练：关开关 → 重跑基线 → 仍等价。

## 5. 停车条件

- 出现「必须改 `.gbf` 布局」才能等价 ⇒ 停，回 master 裁定。
- 出现 undo/撤销语义无法在 kernel 侧等价复现 ⇒ 停，登记债务，不硬做。
- `-noanalysis` 基线出现任何红 ⇒ 停（DA90 §一.2）。

## 6. 当前状态

- M1（只读投影）：**已落地并复核**（`:DB:test` 11/11、`:Base:test` 9/9，master DA90 §四；静态门禁当时 6 项，现已扩到 10 项）。
- M2：**Task 1–3 已作废并回退**（2026-12-10，见文件头「作废说明」）。`aa077b36d6` 与 `40d3a71fe0` 两笔已撤销，
  原因不是实现有缺陷，而是计划前提与既有代码冲突——写路径早已经 `Table.putRecord` → `gn_table_put` 下沉。
- M2 剩余有效部分：**Task 4 已取消**（两形态均不成立，见上），**Task 5 已完成**（2026-12-10，
  三表语义视图 ON/OFF 逐位相同，带 `COUNTERS` 路径证据），**Task 6 已完成**（2026-12-10，
  门禁扩到 10 项且四项经变异体红测，片设计补 §3.4）。
- **M2 关账**：写路径的结论是「既有路由已经够用，不需要新增导出」。本片对 M2 的贡献是
  证据与门禁，不是代码。M2 出口四条验收的落点：① Task 1–6 —— 1–4 作废/取消、5–6 完成；
  ② ON 走 kernel —— Task 5 的 `COUNTERS`（`nativePoints=136,203 / javaPoints=0`）+
  `NativeCodeViewTest` 的 `putRecord` 后内核读回；③ 语义视图等价 —— Task 5（三表 12 个摘要全同）；
  ④ 回退演练 —— 同一份 Task 5 证据的 OFF 腿（`javaPoints=116,957 / nativePoints=0`，摘要与 ON 相同）。
- Task 5 的教训：`build/resources/main` 下的 build-id 残留会跨构建存活，使 headless 静默降级到
  Java 路径而不报错。任何「两腿摘要相同」的结论都必须附路径证据。
