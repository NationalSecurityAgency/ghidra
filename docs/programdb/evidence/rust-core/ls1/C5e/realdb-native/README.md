# C5e D6 — 真实 `.gbf` 上的 native mapped 字节读（无 JVM）

关闭 C5e 的 D6 缺口：O2 的 native 字节读腿从「内核自建夹具」推进到「真实 `.gbf` 语料」。

- 测试：`native/ghidra-native/tests/mem_mapped_real_gbf_no_jvm.rs`（`c5e_real_gbf_mapped_reads_match_java_oracle`）
- 语料：`../project/c5e-mapped.rep/idata/00/~00000000.db/db.1.gbf`，425984 B，sha256 `508B888386429DE69EE8D47A899EB7042AFC7D94179FFD5DDBBF1292F68595DE`（与 CONTRACT §6 一致，测试不写库）
- 命令（cwd `native/ghidra-native`）：

```
cargo test --offline --test mem_mapped_real_gbf_no_jvm -- --nocapture
```

- 读数：`test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out`，exit 0，见 `cargo-test.log`。

## 路径选择

测试不复制 425984 B 的 `.gbf` 进仓库。定位顺序：

1. 环境变量 `GHIDRA_C5E_GBF` 指向 `db.1.gbf`（便于在别的签出/临时工程复跑）。
2. 默认相对路径 `<crate>/../../docs/programdb/evidence/rust-core/ls1/C5e/project/.../~00000000.db/db.1.gbf`。
3. 两者都不存在时打印 `SKIP:` 并返回（不失败），保证无证据树的克隆上 `cargo test` 仍绿。

## native 侧链路（不改产品码，读路径取自内核自己的表读取器）

`Database::open`（`db::native_reader`）打开真实 `.gbf` → 读 master → 逐行读三张表并用 `decode_columns` 解列：

- `Memory Blocks`（11 行）：`name/startKey/length`（`startKey` 是 AddressMapDB RELOCATABLE key：`(2 << 60) | (baseIndex << 32) | offset`；本库 `ADDRESS MAP` 只有一条 `ram` segment 0/offset 0，baseIndex=0，故偏移即低 32 位——测试对每行断言 type nibble=2、baseIndex=0）。
- `Sub Memory Blocks`（11 行）：`parentId/subType/length/startOffset/data1/data2`；mapped 行 `data1`=scheme，`data2`=源地址 key。
- `ADDRESS MAP`（1 行）：`ram/segment 0/deleted 0`。

再按壳侧 `MemoryBlockDB.buildNativeImage` / `pushNativeImage` / `pushNativeMappedSubs` 的输入语义注册到内核：

- 每个块 `gn_mem_attach`（mapped 子块 kind 0/1、chain `-1`；`C5E_SRC` 为 Buffer kind 2、chain = row `data1` = 23，即 `File Bytes` 行的原始链），随后 `gn_mem_set_block_addr(space=1, base, perm=5)`；
- 11 个块的地址索引 `gn_mem_set_addr_index`（mapped 块 flags=1，非 mapped flags=2，按 base 排序）；
- 9 个 mapped 块 `gn_mem_mapped_register`：byte-mapped `kind=1, sub_length=length, scheme=data1, length_bits=0`；bit-mapped `kind=0, sub_length=length, length_bits=length, scheme=0`（`BitMappedSubMemoryBlock.getLength()` 是位数，与 Java `pushNativeMappedSubs` 传入一致；`sub_offset`=0）。

`ram`（File Bytes，subType 4）只进地址索引、不 attach：本语料没有 mapped 源落在 `ram` 的 `0x0..0x40` 区间；它的层窗口需要 `File Bytes` 行的原始/分层 chain id（10/11），不在 mapped 读路径上，测试文档中已注明。

`space_id=1` 是 Ghidra 默认 RAM 空间 id，与 C5c 夹具一致；`.gbf` 行本身不存 space id。

测试还逐块断言了行里的事实（base/length/subType/data1/源地址偏移），与 `schema.json` 的 blocks/subBlocks 一致，防止语料与 oracle 错位。

## native vs Java oracle 对照（同一语料，`schema.json#javaReads`）

| 块 | 布局 | 注册参数 | native `gn_mem_mapped_get`（rc=读字节数） | Java oracle（`Memory.getBytes`） | 结论 |
|---|---|---|---|---|---|
| `C5E_BM_1_1` | 0x2000/0x40 | 129 | 64 B：`[1,8,15,22,...,186]` | 同左 | MATCH |
| `C5E_BM_1_2` | 0x2040/0x20 | 130 | 32 B：`[1,15,29,43,...,179]` | 同左 | MATCH |
| `C5E_BM_2_4` | 0x2080/0x20 | 260 | 32 B：`[1,8,29,36,...,172]` | 同左 | MATCH |
| `C5E_BM_127_127` | 0x20C0/0x40 | 16383 | 64 B，等于 1:1 序列 | 同左 | MATCH |
| `C5E_BIT` | 0x2100/8 | 0（bit，源 0x1080=0x81） | 8 B：`[1,0,0,0,0,0,0,1]`（LSB-first） | 同左 | MATCH |
| `C5E_NOSRC` | 0x2300/0x20 | 0，源 0x3000 | rc `-23`，消息 `mapped source base 12288 in space 1 is outside every source block`（无 JVM 独立读面） | 抛 `MemoryAccessException: Unable to read bytes at ram:00003000` | 语义对应（错误表示不同，见下） |
| `C5E_SELF` | 0x2200/0x20 | 0，源自映射 | rc `-21`：`cyclic mapped access through block 7` | 未读（oracle 递归） | O3 已登记差异 |
| `C5E_MUT_A` | 0x2400/0x20 | 0，源 0x2420 | rc `-21`：`cyclic mapped access through block 9` | 未读（oracle 递归） | O3 已登记差异 |
| `C5E_MUT_B` | 0x2420/0x20 | 0，源 0x2400 | rc `-21`：`cyclic mapped access through block 10` | 未读（oracle 递归） | O3 已登记差异 |

（完整字节列表见 `cargo-test.log`；表里用首尾节选。）

## 结论与剩余

- **D6 关闭（证据腿）**：真实 `.gbf` 经内核表读取 → 注册 → `gn_mem_mapped_get` 的字节读与 Java oracle 五个正例逐字节相等；缺源块与环块按 native 错误码/消息落定。
- 未变项：`C5E_NOSRC` 的 standalone 独立读面返回 `-23`（"outside every source block"），壳侧单块读路径才是 `-13`；这与 CONTRACT §4 D4 已登记的口径相同（Java 抛 `MemoryAccessException` vs native 错误码）。环 `-21` 仍是 O3 登记差异，未改 Java oracle。
- 未做/边界：未改产品 Java，未改 Rust 生产代码（仅在 `native_reader.rs` 加只读访问器 `Database::bmgr()` 供测试把真实 buffer-manager 句柄交给 `gn_mem_attach`，无所有权转移；见 CONTRACT §4 D6 说明）；`ram` 的 FileBytes 层未 attach（本语料 mapped 源不依赖它）；未 commit。
