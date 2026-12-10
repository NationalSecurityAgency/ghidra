# code-M3 第一批（三主表行编解码归内核）证据

**日期**：2026-12-11　**分支**：`l2/code`　**基线**：`5b74dd1bb7`（含 master 尖端 `8458e8f31c`）
**裁定**：DA107　**开关**：`-Dghidra.db.nativeCodeRowCodec.enabled`（默认 false；验收脚本置 true）
**范围**：M3-1a/1b/2a/2b/3a/3b。**不宣称 M3 完成**（见 §六）。

## 一、结论

三主表 `Instructions` / `Data` / `Comments` 的行体编码与解码由 `db/code.rs` 唯一实现；
`NativeTableStorage.put` 仍只经 `gn_table_put`，`gn_code_*_put/delete` 仍为 0；Java 只做
`Schema` 列序到 ABI 的字段搬运。默认关闭，关闭时回到 `DBRecordCodec`。

| 验证 | 命令 | 结果 |
|---|---|---|
| Rust | `cargo test --offline` | **565 passed / 0 failed**（全量：lib 526 + 8 个非空集成目标 39；doc-tests 0；`cargo-test.log`） |
| DB | `:DB:test -I docs\programdb\tools\native-code.init.gradle` | **522 tests / 0 failures / 0 errors / 8 skipped**（`db-test.log`） |
| Base | `:Base:test -I ... --tests ...CodeManagerTest --tests ...CodeManager64Test --tests ...ListingTest` | **44 tests / 0 failures / 0 errors / 0 skipped**（`base-test.log`，XML 见 `xml/`） |
| 静态门禁 | `verify-code-m1.ps1` | **13/13 PASS**（`gate.log`） |

DB 基线为 518/0/8，本批新增 4 条用例，故 522/0/8。

## 二、逐字节等价（权威 = Java `DBRecord.write`）

`db.NativeCodeRowCodecTest` 用与生产**完全相同**的 `Schema`（键名/列名/类型逐项取自
`InstDBAdapter` / `DataDBAdapter` / `CommentsDBAdapter`），对同一条 `DBRecord` 分别调用
`DBRecordCodec.encode` 与 `NativeCodeRowCodec.encode`，断言 `assertArrayEquals`：

| 表 | 取值覆盖 | 结果 |
|---|---|---|
| Instructions | proto ∈ {0,1,-1,MAX,MIN} × flags ∈ {0,1,0x40,0x7f,0x80,0xff}（30 组） | 全部逐字节相同 |
| Data | datatype ∈ {0,1,-1,MAX,MIN}（5 组） | 全部逐字节相同 |
| Comments | 5 字段中 eol/pre ∈ {null,"","hello","中文",4000×'a'}，其余固定含 null/空串（25 组） | 全部逐字节相同 |

用例名：`instructionKernelBodyEqualsJavaBody`、`dataKernelBodyEqualsJavaBody`、
`commentKernelBodyEqualsJavaBody`。

## 三、写后双路径可读 + 回滚/undo/redo（DA106 的坑）

`rollbackUndoRedoStayReadableThroughBothPaths`：

1. 提交内写 Instructions/Data/Comments 各一行；`Table.getRecord`（内核解码）读回字段一致；
   `NativeCodeView` 读回 `instGet` / `dataGet` / `commentGet` 一致（含 null/空串/UTF-8）。
2. `endTransaction(false)`：已提交行仍在、未提交行消失；视图重绑后可读（`ClosedException` 0 次）。
3. `undo()` 删除、`redo()` 恢复；两个边界后视图重绑仍可读且值正确。
4. `NativeCodeRowCodec.encodes() > 0`、`decodes() > 0`（路径计数）。

## 四、路径证据（防「假绿」）

- `base-test.log` 有 **135** 条 `code-M3 native row codec ACTIVE`，三张表均出现：
  `table=Instructions kind=INSTRUCTION`、`table=Data kind=DATA`、`table=Comments kind=COMMENT`。
  说明生产 `ProgramDB` 的这三张表确实命中内核 codec，而不是全部走 Java 兜底。
- 静态门禁 `rowcodec-single-decode-dispatch` 要求 `DBRecordCodec.decode(` 在
  `NativeTableStorage` 中**恰好 1 处**（唯一兜底）；`table-put-routes-code-rowcodec` 要求
  `put` 的第一分支是 `rowCodec.encode`；`rowcodec-single-boundary` 要求 code 包零直连。
- 三个门禁都做了真实形态变异体红测：
  1. 删除 `rowCodec.encode` 分支 → `table-put-routes-code-rowcodec` FAIL；
  2. 在 `decodeBody` 条件里插入 `DBRecordCodec.decode(...)` → `rowcodec-single-decode-dispatch` FAIL（2 处）；
  3. 在 `CodeManager.java` 追加 `// NativeCodeRowCodec` → `rowcodec-single-boundary` FAIL（1 hit）。

## 五、ABI 与不变量

- 头文件 30 声明 = 30 导出（新增 6 个：`gn_code_{inst,data,comment}_{encode,decode}` +
  `gn_code_comment_fields` 结构）。
- `code-no-write-exports`：`gn_code_*_put/delete` 两侧均为 0。
- `native-adapter-no-write-api`：`NativeCodeAdapter` 无写方法。
- `abi-append-only`：相对合并基 `8458e8f3` 只追加。

## 六、未完成 / 阻塞（不宣称 M3 完成）

| # | 状态 | 原因 |
|---|---|---|
| M3-4 | 未开始 | `Prototypes`/`ContextTable` 行所有权 + 键分配；C3/C4 已关账，可下一批做 |
| M3-5 | 阻塞 / 待裁决 | LS-1 M3 已于 2026-12-08 按 DA79 收口；mem 无地址集投影/键编码交付或计划，且与契约 §10.1-4 冲突（DA110） |
| M3-6 | 阻塞 | mem 无已初始化地址集投影交付或计划；另有 mem↔code 三路归并循环依赖 |
| M3-7 | 阻塞 | mem 无写事件时机交付或计划；`memoryChanged` 本为 Java→code 回调 |
| M3-8 | 待裁决 | `Property Map - Lengths` 共享属性表方案 |
| M3-9 | 待裁决 | `CommentHistory` 建议留 Java（契约 undo 留 Java），需 owner 确认 |
| M3-10 | 未开始 | 交叉打开矩阵；C4 已关账 |
| M3-11 | 未开始 | 契约 L2 条款与 ABI 补全 |

## 七、文件

- `cargo-test.log`：Rust 全量。
- `db-test.log`：`:DB:test` 全量（含 DLL 重建与 sha）。
- `base-test.log`：三个 Base 用例 + `ACTIVE` 选择证据。
- `gate.log`：13 项静态门禁。
- `xml/`：`NativeCodeRowCodecTest` 与三个 Base 类的 JUnit XML。
