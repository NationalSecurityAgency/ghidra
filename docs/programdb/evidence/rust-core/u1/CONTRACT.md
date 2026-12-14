# T1 LS-1 U1（A02）：块表行写入与列编码证据

本记录覆盖 U1 的纯 Rust + C 头文件实现。Java oracle 只用于确定列义，未改 Java 产品代码或 `.gbf` 布局；未翻任何开关默认值，未引入第三方依赖，未提交 git。

## 实现要点

- 新模块 `native/ghidra-native/src/db/row_codec_memory.rs:1` 实现 V3 `Memory Blocks`（7 列）与 `Sub Memory Blocks`（6 列）行编解码，并在 `native/ghidra-native/src/db/mod.rs:47` 以 `pub mod` 登记。
- 块行 body（`:175-210` 编码、`:212-275` 解码）：三个 BE4 长度 + UTF-8 字节字符串（NULL/`len<0` → BE4 `-1`），`flags:u8`，`start`/`length` BE8，`segment` BE4；主键不在 body。解码校验 consumed==length，否则 `GN_MEM_BAD_ROW=-14`。
- 子块行固定 37 字节（`:277-370`）：`parent` BE8、`kind` u8、`length`/`start_offset`/`data2` BE8、`data1` BE4；持久化 `kind` 只允许 `0..=4`，FILE_BYTES 的 layered ID 仍写 4 字节（Java `getLongValue` 宽读不改变落盘宽度）。
- 子块切分计划（`:372-428`）：`num_full=total/max`、`last=total%max`、`count=num_full+(last>0)`，无零长尾块；`kind==2`（BUFFER）的 `data2=0`，其余类型透传 `data2_base`；`max<=0 || total<0` → `GN_MEM_ILLEGAL_ARG=-2`。
- 子块提交与列更新（`:430-569`）：`commit` 对每个 spec 调 `gn_table_alloc_key`（子表独立 key；父 ID 只写入 body 列 0），编码 37B 后 `gn_table_put`，并通过新增的 `out_keys` 回传实际 key；`update_columns` 按子块 key 读 37B，保留列 0/1（父 ID、类型），只替换列 2/3/4/5 并原位 `put`。
- 所有 FFI 顶层经 `catch_unwind`（`:85-96`）；NULL/负长度参数为 `GN_E_ILLEGAL_ARG=-4`，容量不足为 `GN_E_BUFFER_TOO_SMALL=-9` 并写准确所需长度/count。未触碰 `GnMemSub` 32B 结构与任何既有导出。
- 测试 `native/ghidra-native/tests/mem_row_codec_no_jvm.rs:1` 为新增无 JVM FFI 测试，含设计 §5 红1–红4 用例名，以及额外的 commit/update 端到端用例（`:424`）；用 `gn_bmgr_*`/`gn_table_open` 的真实表读写验证落盘字节。

## 钉住的不变量

- Java V3 schema：块列号 `Name=0, Comments=1, Source=2, Flags=3, Start=4, Length=5, Segment=6`；子块列号 `Parent=0, Type=1, Length=2, Offset=3, Data1=4, Data2=5`；类型码 `BIT=0, BYTE=1, BUFFER=2, UNINIT=3, FILE_BYTES=4`。
- `createMemoryBlockRecord` 只写列 0/3/4/5/6；列 1/2 留空即 BE4 `-1`，由调用方以 NULL/`len<0` 表达。编码函数本身也支持调用方显式写这两列，用于 `updateBlockRecord` 的整行重编码。
- FILE_BYTES Data1 只落 layered FileBytes 行 ID（4 字节 BE），不写 original 链；不写 `File Bytes` 表，不创建缓冲链。mapped 只落 scheme/encoded address，不做地址重入（U6 范围）。
- 子块 key 来自子表 `gn_table_alloc_key`，禁止 `(parent<<32)|index` 组合键；`gn_table_alloc_key` 是纯读，水位随 `put` 上升（R1），U1 不修改 master 水位或 U0 绑定语义。
- `gn_table_get(table,key,NULL,0,&len,&found)` 对已存在 body 返回 `-9` 且写准确 `len`、`found=1`；U1 测试按该既有容量协议探测读。
- ABI 版本只升 minor：`native/ghidra-native/src/lib.rs:43` `GN_ABI_VERSION=0x0001_0002`，文档注释 `:7,13-14,27-42`，单测 `:124-125`；Java 只校验 major，minor 升级安全。

## ABI 追加清单

- 新导出（`native/ghidra-native/include/ghidra_native_db.h:2040-2060`）：`gn_mem_encode_block_row_v3`、`gn_mem_decode_block_row_v3`、`gn_mem_encode_sub_row_v3`、`gn_mem_decode_sub_row_v3`、`gn_mem_sub_block_plan`、`gn_mem_sub_block_commit`、`gn_mem_sub_block_update_columns`。
- 新结构（头文件 `:2009-2038`）：`gn_mem_block_row_v3`、`gn_mem_sub_row_v3`、`gn_mem_sub_block_spec`（与 Rust `#[repr(C)]` 同名结构逐字段对齐）。
- 新增错误码：头文件注释 `:1995-1996`，Rust 常量 `native/ghidra-native/src/db/row_codec_memory.rs:23-25`。只为新增符号服务；既有导出/结构/错误码数值逐字节不变。
- 头文件仅在尾部追加新的 G8/内存块行区段；`check-header-exports.ps1` 校验 `declarations=280 exports=280`。

## 错误码

| 码 | 名称 | 使用点 |
| --- | --- | --- |
| `0` | `GN_OK` | 成功 |
| `-2` | `GN_MEM_ILLEGAL_ARG` | `plan` 的 `max<=0/total<0`（`:389-391`） |
| `-4` | `GN_E_ILLEGAL_ARG` | NULL 指针、负 cap/spec_count（如 `:184,220,308,324,385,460,516`） |
| `-9` | `GN_E_BUFFER_TOO_SMALL` | 编码/计划容量不足并写所需值（`:113-119,203-205,284-286,403-405`） |
| `-14` | `GN_MEM_BAD_ROW` | 坏 body、坏/越界 kind、consumed 不一致（`:108-111,240-258,281-282,330-341,393,533-535`） |
| `-15` | `GN_MEM_BAD_SUB_KEY` | 本单元登记并钉值，保留给后续子块 key 规则；U1 不触发（`:24-25,577-579`） |
| `-101` | `GN_E_INTERNAL` | `catch_unwind` panic 兜底（`:85-96`） |

## 测试与日志

| 命令（从 `native/ghidra-native` 执行，除 header-check） | `test result:` | 日志 |
| --- | --- | --- |
| `cargo test --offline --test mem_row_codec_no_jvm`（实现前，红） | 编译失败：`error[E0432]: unresolved import ghidra_native::db::row_codec_memory` | `logs/u1-red-before-impl.log` |
| `cargo test --offline --test mem_row_codec_no_jvm`（绿） | `test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s` | `logs/u1-green-target.log` |
| `cargo test --offline --lib` | `test result: ok. 625 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.18s` | `logs/u1-lib.log` |
| `cargo test --offline` | 所有 suite 通过（lib 625、新测试 5 等）；退出码 0 | `logs/u1-all.log` |
| `cargo fmt --check` | 退出码 0 | `logs/u1-fmt-check.log` |
| 仓库根 `powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-header-exports.ps1` | `declarations=280 exports=280` / `RESULT PASS: every export is declared and every declaration is exported` | `logs/u1-header-check.log` |

构建产物 `native/ghidra-native/target/debug/ghidra_native.dll` 的 SHA-256：`C54FD4BEE9459CCF92CA839FD5B24B7E0EBE7F08371514795CF02537A0BC7C3F`。

## 与设计文档的偏差 / 未覆盖项

- 偏差1：`gn_mem_sub_block_commit` 增加末尾出参 `int64_t *out_keys`（设计 §4.2 签名只有 `out_root`）。原因：`gn_table_alloc_key` 是纯读且水位随 `put` 上升，调用方若需要后续 split/delete 必须拿到实际写入 key；该出参属新增符号的一部分，不改变任何既有 ABI。
- 偏差2：子块提交是逐 spec 调用 `gn_table_put`，返回最后一个 root；没有在内存中先分配全部 key 再批量写（R1 使“先分配再写”的 key 语义失真）。测试因此只钉住父 ID 与写后读回，不断言“两次连续 alloc 的 key 必然不同”。
- 偏差3：设计 §4.2 把 `plan/commit` 落点建议为 `ffi_mem.rs`/`mem.rs`，本实现按 §4.1 建议与任务允许的“独立模块”统一放在 `row_codec_memory.rs`，避免改动冻结的 `GnMemSub` 32B 布局与既有导出。
- 未覆盖（明确归其他单元）：设计 §5 红5/红6/红7 的 Java 测试树 oracle、红8 Java 夹具 `.bin` 的无 JVM 交叉读（夹具生成属 U0/后续）；`dbdump --verify` CLI 复验；File Bytes 双链写入与缓冲链创建（LS-4/U5）；mapped 地址重入（U6）；master 水位/U0 bind 语义；delete/undo/回滚后 key 释放语义。
- 停车条件未触发：未改 `.gbf`、未做非 append-only ABI 变更、未改 Java 产品代码、未开默认开关、未引入第三方依赖、未 git commit。
