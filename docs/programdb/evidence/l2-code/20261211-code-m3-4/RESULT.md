# LS-2 code-M3-4 结果（`Prototypes` / `ContextTable` 行所有权与键分配）

日期：2026-12-11　分支：`l2/code`　决策：DA108　计划：`docs/programdb/plans/2026-12-11-ls2-code-m3-4-proto-context.md`

## 1. 交付

| 项 | 结果 |
|---|---|
| Rust 行编码器 | `code.rs`：`prototype_body_len` / `encode_prototype` / `context_body_len` / `encode_context`，与既有 `decode_prototype` / `decode_context` 互逆 |
| ABI | 只追加 4 个导出：`gn_code_proto_encode/decode`、`gn_code_context_encode/decode`；头 **34 声明 = 34 导出** |
| Java | `NativeCodeRowCodec` 增 `PROTOTYPE`/`CONTEXT` 两个 `Kind` 与 schema 精确匹配；`NativeTableStorage.Loader` 增 4 个 `MethodHandle`。唯一编码点/唯一解码分发未改 |
| 写路径 | 未变：`Table.putRecord → putNativeRecord → gn_table_put`；`gn_code_*_put/delete` 计数 0 |
| 键分配 | 按 DA108 裁定**不搬入内核**；`Table.getKey() = getMaxKey() + 1`，用例 + 门禁钉住 |

提交：`c0221c51dd`（T1）、`00801a9577`（T2）、`2ecb9ffe86`（T3）、`b628775290`（T4）、本证据与文档（T5）。

## 2. 三套验证

| 套件 | 结果 | 来源 |
|---|---|---|
| `cargo test --offline` | **569 passed / 0 failed**（全量：lib 528 + 8 个非空集成目标 41；doc-tests 0） | `cargo-test.log` |
| `:DB:test`（native-code init） | **526 / 0 / 0 / 8**（tests/failures/errors/skipped），39 个 suite | `xml/db`、`db-test.log` |
| `:Base:test` 三用例（CodeManagerTest、CodeManager64Test、ListingTest） | **44 / 0 / 0 / 0** | `xml/base`、`base-test.log` |
| 静态门禁 `verify-code-m1.ps1` | **15/15 PASS** | `gate.log` |

基线对照（2026-12-11 上批）：`:DB:test` 522/0/0/8 → 526（本批新增 4 个用例）；门禁 13 → 15。

## 3. 用例（`db.NativeCodeRowCodecTest`，8/0/0/0）

- `prototypeKernelBodyEqualsJavaBody`：6 个 address（含 `Long.MIN/MAX_VALUE`）× 4 种 bytes
  （null / 空 / 2B / 4KB）× 2 种 delay = 48 组，内核输出与 `DBRecordCodec.encode` 逐字节相同。
- `contextKernelBodyEqualsJavaBody`：7 种值（null / 空 / `"0"` / 中文 / BigInteger 十进制 / 4000 字符）。
- `prototypeAndContextRowsRoundTrip`：同一提交内两表各写一行，`Table.getRecord` 读回字段一致，
  `NativeCodeRowCodec.encodes() >= 2`。
- `prototypeKeyAllocationIsMaxKeyPlusOne`：空表 0、插入 0/1/2 后 3、覆盖 1 仍 3、回滚 key=7 后回到 3、
  undo 后 3 / redo 后 4。
- 既有 `instruction/data/comment` 字节等价与 `rollbackUndoRedoStayReadableThroughBothPaths` 继续全绿。

## 4. 路径证据

`ghidra.db.nativeCodeRowCodec.enabled=true` 的 `:DB:test` 日志中，`code-M3 native row codec ACTIVE`
按 kind 计数：`PROTOTYPE` 17、`CONTEXT` 15、`COMMENT` 14（`db-test.log`）。门禁
`table-put-routes-code-rowcodec` 与 `rowcodec-single-decode-dispatch` 保证编码只有一处、Java 解码兜底只有一处。

变异体红测（每条均真变红后还原）：

1. 把 `"Bytes"` 列名匹配改坏 → `rowcodec-proto-context-schemas` FAIL；
2. 头文件追加一个 `gn_code_proto_key` 导出 → `rowcodec-key-allocation-single` FAIL（且 `header-export-count` FAIL）；
3. 把 `Table.getKey` 的 `getMaxKey()` 改成 `0` → `rowcodec-key-allocation-single` FAIL。

## 5. 未完成（不宣称 M3 / code 片完成）

| # | 状态 |
|---|---|
| M3-5 地址键编码 | 阻塞 / 待裁决：LS-1 M3 已按 DA79 收口；mem 无交付或计划，且与契约 §10.1-4 冲突（DA110） |
| M3-6 三路归并下沉 | 阻塞：mem 无已初始化地址集投影交付或计划 + mem↔code 循环依赖 |
| M3-7 `memoryChanged` 契约下沉 | 阻塞：mem 无写事件时机交付或计划；`memoryChanged` 本为 Java→code 回调 |
| M3-8 `Property Map - Lengths` | 已移出本片（owner 裁决），不计入未完成 |
| M3-9 `CommentHistory` | 本片不做（owner 裁决） |
| M3-10 交叉打开矩阵 + 旧工程开/存/重开 | 未开始 |
| M3-11 契约 L2 条款与 ABI 补全 | 未开始（本批 ABI 已 34 导出，条款待补） |

在 M3-5/6/7 就绪前，code 片**不能**宣称完成。
