# `LS-2b` M2 计划：`Comment History` 行编解码归内核（2026-12-11）

分支 `l2/ls2b`，worktree `D:\prog\github\ghidra-l2ls2b`。依据：`DA-待定-ls2b` M2 前置量测段（`evidence/ls2b-m2/20261211-write-census/`），勘察结论（2026-12-11，本计划 T0）。

## 0. 前置与量测（已齐）

- 量测：npp `import+analysis` 一轮，`CommentHistoryAdapterV0.createRecord` **52,563** 次，`updateRecord`/`deleteRecords`/`getRecordsByAddress`/`getAllRecords` 均为 0（探针临时注入、量毕回滚）。
- 裁定：写面只有 `createRecord → putRecord` 被真实负载调用；M2 范围 = CH 行编解码归内核，`update`/`delete` 面按 0 调用关闭、不建 ABI。CH 写发生在分析期，非 LS-4 M3「仅初始化期」口径——encode 归内核的收益面即 52,563 次/轮的 `putRecord` 编码，入口收敛在既有 `Table.putRecord → NativeTableStorage.put` 单点，没有新写路径。

## 1. 范围

| 做 | 不做 |
|---|---|
| 给 `NativeCodeRowCodec` 加 `Kind.HISTORY` 精确 schema 分支 + Rust `gn_code_history_encode/decode` 一对导出 | `updateRecord`/`deleteRecords` 归内核（0 调用，选型连带走同一 put 路径，字节逐字节同 Java，不建新 ABI） |
| encode/decode **配对落地**（选型 all-or-nothing，decode 面是被迫的对称面） | 不改 `CommentHistoryAdapterV0`/`CodeManager`/`StringDiff` 语义 |
| 开关复用 `ghidra.db.nativeCodeRowCodec.enabled` | 不新造开关、不默认开启 |

## 2. CH schema 的选型形态（与 code-M3 三表不同）

`COMMENT_HISTORY_SCHEMA = new Schema(0, "Key", [Long,Byte,Int,Int,String,String,Long], ["Address","Comment Type","Pos1","Pos2","String Data","User","Date"])`（`CommentHistoryAdapter.java:35-38`）。key 名是 `"Key"`（内部行 id），Address 是 fields[0] 的普通列；三主表是 key=Address 列、fields 不含 key。body 字节序=列序：i64 Address → i8 Comment Type → i32 Pos1 → i32 Pos2 → blob String Data → blob User → i64 Date。decode 产出的 Address 值填 col0。

`forSchema` HISTORY 分支：`fields.length==7 && "Key".equals(schema.getKeyName()) && fields[0]==LONG && fields[1]==BYTE && fields[2]==INT && fields[3]==INT && fields[4]==STRING && fields[5]==STRING && fields[6]==LONG` 且 7 个列名全等。

## 3. 任务

- **T1 Rust codec**：`native/ghidra-native/src/db/code.rs` 加 `HistoryBody{address:i64, comment_type:i8, pos1:i32, pos2:i32, data:Option<&[u8]>, user:Option<&[u8]>, date:i64}` + `history_body_len`/`encode_history`/`decode_history`，mirror `encode_comment` 的 -1/len 写法（标量大端、blob 为 i32be 长度前缀、-1=null）。
- **T2 Rust FFI**：`db/ffi_code.rs` 加 `gn_code_history_encode(addr,type,pos1,pos2,data_ptr/len,user_ptr/len,date,out,cap,used)` 与 `gn_code_history_decode(body,len,out_fields)`，复用 `blob_arg`/`blob_slice` 与 buffer-too-small 模式；头文件 `include/ghidra_native_db.h` 加 `gn_code_history_fields` 结构体与两函数声明（仿 proto/context 段）。
- **T3 Java 接线**：`NativeCodeRowCodec` 加 `Kind.HISTORY`、`forSchema` 分支、encode/decode 两 case、`Scratch` 加 historyFields 段；`NativeTableStorage.Loader` 加 `codeHistoryEncodeH/codeHistoryDecodeH` 两字段与 bind（仿 :1785-1787）。索引维护走 `Table.putRecord → putNativeRecord` 原路，Adapter 层禁直调 `gn_table_put`。
- **T4 证据**：Rust round-trip 三态（null/空串/正常）+ 截断拒绝；Java 单测（双路字节一致：开关 ON/OFF 同一 CH 写入后 body 逐字节相同）；门禁 `check-header-exports.ps1`（导出数 +2）与相关 Java 单测全绿。
- **T5 台账**：`DA-待定-ls2b` 补 M2 结果段、片设计 §0 现行态、STAGE-INDEX 证据路径（状态单元格不动）；合入 master 前置（master 工作区未提交增强已处置，`09a30facfe`）。

## 4. 验收口径

1. 字节等价：开关 ON 与 OFF 的 Java 编码 body 逐字节相同（含 `data=null` 的 -1 与 `data=""` 的 0 之分）。
2. 选型净化：非 CH schema 的行为逐字节不变（开关关 = Java 路径）。
3. 门禁：`check-header-exports.ps1` PASS（导出 228=228）；`cargo test --offline` 与相关 Java 单测全绿。
4. 索引不丢：CH 是 indexed table，二级索引经 observer 路径维护，M2 不绕 `Table.putRecord`。

## 5. 停车条件

- 发现需要改 `StringDiff` 语义或事件面 → 停，记 DA 回主会话裁决。
- decode 配对不可省：选型 all-or-nothing，做 encode-only 需拆分选型语义，超出本计划最小面 → 按配对落地，不拆。
- 旧 DLL 耦合：eager bind 缺符号→整个 loader 置 null 回退 Java（安全但静默）；要求 DLL 与 Java 同批重建。
