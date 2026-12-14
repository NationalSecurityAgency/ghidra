# T1 LS-1 U5（A14/A15）`FileBytes` 分层写入实现契约

范围：`FileBytes` 写路径的 Rust 内核落点（设计
`docs/programdb/design/t1-ls1-u5-filebytes-layered-write-design.md`，任务 A14/A15）。
只改 Rust 与头文件；**未碰**任何 Java 文件、Gradle 脚本、开关默认、`.gbf` 布局，未 `git commit`，
`GN_ABI_VERSION` 仍是 `0x0001_0002`，**未新增错误码**（只用既有的 `-1/-2/-4/-7/-9/-12/-13/-100/-101`）。

## 1. 改动文件

| 文件 | 性质 | 内容 |
|---|---|---|
| `native/ghidra-native/src/db/ffi_mem.rs` | 就地扩展 + 尾部追加 | 尾部 U5 区段 `:3247-3864`（618 行：写目标/分层读写的全部 helper 与 2 个导出）；结构体 `GnMemFileBytesChain` + `MAX_FILE_BYTES_LAYERS` 在 `:259-287`；`MemStore.file_bytes_chains` 字段在 `:327-338`；既有函数就地修改 7 处（见 §2 的表）。文件 3864 行 |
| `native/ghidra-native/tests/mem_file_bytes_layered_no_jvm.rs` | 新增（664 行） | 9 个无 JVM 测试（R1×3、R2×1、R3×2、R4×3）；10 个 helper、`record` 构造器（`:101`）、`Dst<N>` 对齐缓冲 |
| `native/ghidra-native/include/ghidra_native_db.h` | 尾部追加 42 行（`:2352-2393`） | U5 声明块：1 个结构 + 2 个导出 + 注释；插在 `#ifdef __cplusplus }` 之前，既有声明与结构体一字节未动（2398 行） |

新增导出（2 个，声明与 `#[no_mangle] extern "C"` 一一对应）：

| 导出 | 位置 |
|---|---|
| `int32_t gn_mem_set_file_bytes_chains(gn_handle bm, int32_t block_id, const gn_mem_file_bytes_chain *chains, int32_t count)` | 头文件 `:2386`，`ffi_mem.rs:3831`（体 `set_file_bytes_chains` 在 `:3606`） |
| `int32_t gn_mem_has_file_bytes_chains(gn_handle bm, int32_t block_id)` | 头文件 `:2393`，`ffi_mem.rs:3847` |

新增结构体 / 常量（全部新建，未改写既有布局）：

| 名称 | sizeof / alignof | 用途 |
|---|---|---|
| `gn_mem_file_bytes_chain` / Rust `GnMemFileBytesChain`（`#[repr(C)]`） | 24 / 8（字段在 0/4/8/16，12..16 为隐式 padding） | 一层的双链记录：`layer`、`original_chain_id`、`layered_chain_id`、`layer_size` |
| `MAX_FILE_BYTES_LAYERS`（Rust 私有 `const`） | `1 << 16` | `count` 上界，读数组之前先检查 |

**没有新增宏常量、没有新增错误码、没有新增文件（`mod.rs` 未改）、没有新增 Java binding。**

## 2. 实现要点

- **判定规则（与 Java oracle 一致）**：`FileBytes` 块的读仍从镜像命名的 *original* 链取字节；写落在该层
  *layered* 链。读回按 **data node** 判定：layered 链里**已分配**的节点读到 layered 的内容，
  **未分配**（`-1`）的节点读 original（`ChainedBuffer.getBuffer` 对 shadow 的答案语义）；写时内核给
  自己将要分配的节点做 **pre-fill**（整节点从 original 拷一遍，再写本次载荷），对应 Java
  `ChainedBuffer.initializeAllocatedBuffer` —— 那是 Rust `chained.rs` 没有的能力，所以放在内核里做，
  `chained.rs` 未改。这是「last writer wins」的唯一落点：同层同节点后续写入直接覆盖 layered，
  original 从头到尾逐字节不变。
- **就地修改 7 处**（都在 `ffi_mem.rs`）：
  1. `plan_write`（`:853-896`）：返回类型由 `Vec<Span>` 改为 `Vec<WriteTarget>`（`span` + 可选
     `ShadowSource`）；`FileBytes` 段按 `record.original_chain_id == span.chain_id` 在 `block_file_bytes_chains`
     里找记录：命中 ⇒ 记 `ShadowSource`（写目标换 layered，保留层长）；未命中 ⇒ 逐字沿用 U4 的 `-12`
     文案（`"… is a file-bytes segment for N byte(s); its image names the original chain, but the shell
     writes that segment to its layered chain, so writing through this image would corrupt the original bytes"`）。
     `Uninitialized` 拒写（`-12`）保持，且先于记录查找。
  2. `put_spans`（`:911-948`）：签名 `(bm, targets: &[WriteTarget], src)`；`Some(shadow)` ⇒ `put_layered`，
     `None` ⇒ 原 U4 的 `with_chained` put（`-13` 文案不变）。
  3. `write_spans`（`:1061-…`）：签名新增 `block_id`；`FileBytes` 段先查 `shadow_source`，命中 ⇒
     `read_file_bytes_layer` 按节点读（否则仍是 U4 的单链读）。
  4. `write_spans` 调用点两处补 `block_id`：`get_into_checked`（`:1212`）与 `read_block_into`（`:1678`）。
  5. `put_spans` 调用点 `put_into_checked`（`:1028`）改用 `targets.iter().map(|t| t.span.len).sum()`。
  6. `put_image`（`:639`）与 `detach`（`:704`）在 `span_keys.remove` 后各加一行
     `store.file_bytes_chains.remove(&block_id);`：镜像或投影被替换/丢弃时记录同刻消失，
     不会有「新镜像 + 旧记录」这一档。
  7. 模块内两处文档（`put_into` 的拒写清单、`write_spans` 的读路径说明）补上分层语义。
- **`set` 的参数与校验次序（全部 `-2`，且任何拒绝都不动旧记录）**：① 句柄 `-1` → ② `count < 0` 或
  `count > MAX_FILE_BYTES_LAYERS` → ③ `count == 0`（清空，忽略指针，成功）→ ④ `chains` 为空/未按
  8 字节对齐 → ⑤ 逐条：`layer < 0`、`layer` 非严格递增、任一 chain id `< 0`、`original == layered`、
  `layer_size <= 0` 或 `> i32::MAX`、链 id 重复 → ⑥ 块必须已 attach，且该层每个 `FileBytes` 子段
  `chain_base + byte_len <= layer_size` → ⑦ 开链（`open_chains(layered_ids)`，失败/缺链 ⇒ 归还已取的 ref
  后 `-2`）→ ⑧ 两条链的 `length()` 都必须等于 `layer_size`（不符 ⇒ 归还 ref 后 `-2`）→ ⑨ 块仍 attach
  （期间被 detach 则归还并 `-2`）→ 写记录 + 把 layered 链 id 记入 `owned`（`detach`/`reload` 归还）
  + `generation += 1`。
- **计数口径**：`gn_mem_set_file_bytes_chains(count == 0)` 清空记录只在确有记录时递增 `generation`；
  接受新记录时递增；`has` 是纯查询，不改记录也不递增。
- **错误码只复用**：`0` 成功；`-1` 句柄非法；`-2` 参数/一致性拒绝；`-12` 无记录时的 FileBytes 拒写
  （U4 保真）；`-13` 链打不开/写不进/读不到（含 layered 链被外部 close 的情形）；`-101` panic 捕获
  （`ffi_body!`）。`-14`/`-15` 不是本单元引入的，本单元也不用。
- **兼容 U1–U4**：`gn_mem_get_bytes_at`、`mem_addr_index`、`mem_struct_*`、镜像解码 `decode_image`、
  `struct_image_subs`/`struct_attached_blocks` 全部未改；`GnMemSub` 32 字节布局、`spans` 的
  `chain_offset = chain_base + (block_offset − sub.block_offset)` 规则未改。

## 3. 与设计稿的偏差及理由

| 设计稿 | 实现 | 理由 |
|---|---|---|
| §4.2.1 「`image_chain_ids` 扩展为对双链段同时持有 original 与 layered 的 owner ref」 | 不改 `image_chain_ids`；layered 链的 owner ref 在 `gn_mem_set_file_bytes_chains` 里取（`open_chains`，已有句柄则 `chained_ref`，否则 `open` + 记 `owned`），失败归还 | layered id 不在镜像里（`GnMemSub` 每段只有一个 `chain_id`），记录是独立一次调用送来的；ref 只能在 id 到达的地方取。记录与镜像都在 `put_image`/`detach` 同刻清理，不会错位 |
| §4.2.2 「在 `BlockImage` 上加并行 `FileBytesChain` 记录」 | 记录放在 `MemStore.file_bytes_chains: HashMap<i32, Vec<GnMemFileBytesChain>>`，`mem.rs` 未改 | `mem.rs` 归 U2，改它会把本单元变更扩散到别人的结构体；按 `block_id` 并行存储语义等价，清理点与 `images` 一一对应（`:639`、`:704`） |
| §4.2.3/4 「写目标换 layered，写偏移 = `chain_base + 段内偏移`」 | 同规则；`Span.chain_offset`（U2 已含 `chain_base`）直接用，内核不感知 `maxBufferSize` | 与设计一致；跨层切分仍由壳推送多个 `FileBytes` 子段表达 |
| §2.4 的「写时更新分层链顺序」（原文针对 Java 缓冲池） | 内核口径：先整节点 pre-fill（original → layered），再写本次载荷；一次跨节点写按节点逐个做 | Rust 的 `ChainedBuffer` 没有 `setUnintializedDataSource`/`initializeAllocatedBuffer`，pre-fill 只能由写路径做；pre-fill 写的是 original 的原值，故中途失败留下的已分配节点读回仍等于 original（不产生垃圾字节） |
| §4.1.1 「字段与长度以最终头文件为准」 | 定为 24 字节（12..16 显式 padding，与既有 `gn_mem_sub` 同类风格），并在两处注释写明偏移 | 设计未钉死尺寸；测试 `r1_chain_record_layout_is_append_only` 钉住 |
| §4.1.2 `-1/-2` 两类错误 | 除 `-1/-2` 外，读/写链失败沿用 `-13`（不改文案风格），块未 attach / 链长不符 / 子段超出 `layer_size` 归 `-2` | 设计未枚举这些一致性情形；「链现在打不开」是 U2 既有的 `-13` 语义，保持一致 |
| §4.1.3 probe 只写「返回 int32_t」 | `has` 返回 `1`/`0`，句柄非法 `-1`；未 attach 的块是 `0` 而不是错误 | 与既有 `gn_mem_struct_*` 的 probe 风格一致；调用方（壳）不会因探测顺序不同而拿到错误 |
| §5 R1 里的 Java 断言（`NativeMemoryView` 的 `SUB_BYTES=32` 等） | 本单元未加 Java 断言 | 任务硬约束：不碰任何 Java 文件；Java 侧断言由接线单元做 |
| §5 R5/R6（Java 端到端差分）、R8（`dbdump --verify` + 无 JVM 读证据） | 本单元**未产出**完整 `.gbf/.prp` 对拍与 `--verify` 证据，只有内核级无 JVM 测试（R1–R4） | 需要 Java 侧接线先落地（设计 §4.3 自带「本轮不改」）；内核证据见 §5 |

## 4. 钉住的不变量

1. 无记录（或层号/原链 id 对不上）的 `FileBytes` 段写仍 `-12`，文案与 U4 逐字相同，original 链零改动（R2、`put_into_refuses_file_bytes_bytes` 仍绿）。
2. `set` 的任何拒绝（`-2`）都不改变已接受的记录：后续写仍按旧记录分层（测试逐条断言 8 类坏输入后继续写成功）。
3. 写只落 layered：original 链在所有测试里逐字节不变（R3、R4 的三处断言）。
4. 读只按节点 shadow：已分配节点读 layered、未分配节点读 original；读本身**不分配**节点（test `r4_layered_read_shadows_original_only_where_written` 断言未写节点整段仍是零）。
5. pre-fill 只补将要分配的节点，且补的是 original 的原值：写后 layered 层的可读内容 = original 之上叠加本次写入（跨节点写整层可读内容 = `original[0..1000] + written`）。
6. 记录与镜像同生共死：`detach`/`reload`/重 attach 之后 `has == 0`；记录依赖的 layered 句柄被外部 close 之后读/写都是 `-13`，绝不静默回落到 original（test `r4_a_closed_layered_chain_is_unavailable_not_a_silent_original_read`）。
7. `GN_ABI_VERSION` 不变、错误码集合不变、既有结构体与导出未改（头文件 290→292 全是新增）。
8. `cargo fmt --check` 退出 0；`check-header-exports.ps1` `declarations=292 exports=292 RESULT PASS`。

## 5. 测试与日志

命令（全部实际执行，日志在 `docs/programdb/evidence/rust-core/u5/logs/`，均为 PowerShell 5.1 `Tee-Object` 追加的原始输出）：

| 步骤 | 命令 | 结果 | 日志 |
|---|---|---|---|
| 红 | `cd native/ghidra-native; cargo test --offline --test mem_file_bytes_layered_no_jvm` | **失败**，`error[E0432]: unresolved imports ghidra_native::db::ffi_mem::gn_mem_has_file_bytes_chains, ghidra_native::db::ffi_mem::gn_mem_set_file_bytes_chains, ghidra_native::db::ffi_mem::GnMemFileBytesChain`，`error: could not compile ghidra_native (test "mem_file_bytes_layered_no_jvm")` | `logs/red.log` |
| 绿（U5） | `cargo test --offline --test mem_file_bytes_layered_no_jvm` | **ok. 9 passed; 0 failed**（0 ignored，0.01s），exit 0 | `logs/green.log` |
| lib | `cargo test --offline --lib` | **ok. 629 passed; 0 failed**，exit 0 | `logs/lib.log` |
| 全量 | `cargo test --offline` | exit 0；**812 passed**（629 lib + 183 集成；`mem_file_bytes_layered_no_jvm` 9、`mem_crossblock_read_no_jvm` 21、`mem_struct_no_jvm` 18、`mem_addr_index_no_jvm` 27、`abi_declarations` 1，其余套件全绿） | `logs/all.log` |
| 格式 | `cargo fmt --check` | 退出码 0 | `logs/fmt.log` |
| 头文件 | `powershell -NoProfile -File docs/programdb/tools/check-header-exports.ps1` | `declarations=292 exports=292`，`RESULT PASS: every export is declared and every declaration is exported`，exit 0（基线 290/290，+2） | `logs/header-check.log` |

用例 → R/O 判据（`tests/mem_file_bytes_layered_no_jvm.rs`，9 个）：

| 用例（:行） | 覆盖 | 判据 |
|---|---|---|
| `r1_chain_record_layout_is_append_only`（:204） | R1：`GnMemFileBytesChain` 24/8 与四处偏移、`GnMemSub` 32/8 与五处偏移逐条不变 | ABI append-only |
| `r1_chains_are_probed_set_cleared_and_dropped_by_detach`（:223） | R1：`has` 三态（无记录 0 / 未 attach 0 / 坏句柄 `-1`）、set 后 `has == 1`、`count == 0` 清空、detach 丢弃 | probe/生命周期 |
| `r1_set_chains_guards_its_arguments_and_keeps_the_old_record_on_refusal`（:269） | R1 校验次序：`-1` 先于 `-2`；负 count、null 数组、超限 count、未 attach 块；随后 8 类坏记录（同层重号、层乱序、负层号、负原链 id、负 layered id、两链相同、层长 0、子段窗口超出层长）+ 1 类链长不符共 9 次拒绝，全部 `-2` 且旧记录仍在（随后写仍成功） | 拒绝不留副作用 |
| `r2_image_without_records_still_refuses_file_bytes_writes`（:384） | R2：旧镜像 FileBytes 写 `-12`，文案含 `file-bytes segment`/`original chain`/`layered chain`，original 零改动 | U4 保真 |
| `r3_layered_write_spans_two_layers_and_leaves_both_originals`（:431） | R3：20 字节跨 2 层（层 0 链偏移 1100、层 1 链偏移 50）写入，返回 20；layered 两段命中写入、未写节点仍稀疏（零）、pre-fill 邻字节为 original；两条 original 链逐字节不变 | O1/O2 |
| `r3_mixed_image_writes_buffer_and_layered_spans_in_block_order`（:490） | R3：同块内 `Buffer` 段 + `FileBytes` 段按块序写（`MemoryBlockDB` 混合镜像）；读回逐字节等于写入 | O1/O2 |
| `r4_layered_read_shadows_original_only_where_written`（:535） | R4：只写 4 字节后读 20 字节 = 写入 + original 中段 + 另一层 original 末段；重复读稳定；读不分配节点 | O2 |
| `r4_write_crossing_a_layer_node_boundary_prefills_both_nodes`（:587） | R4/R6 内核侧：200 字节写从层内 1000 跨节点边界到层末（1200），被跨节点全部 pre-fill，整层 = `original[0..1000] + written`，original 不变 | O1/O2 |
| `r4_a_closed_layered_chain_is_unavailable_not_a_silent_original_read`（:625） | R4 失败面：layered 句柄被外部 close 后读/写均 `-13`，不回落 original、不写坏 original | 失败面保真 |

## 6. 未覆盖项 / 交接

1. **Java 接线未做**（任务硬约束：不碰 Java）：`NativeMemoryView` 的方法句柄表与
   `setFileBytesChains`/`hasFileBytesChains` 封装、`FileBytes.getLayeredChainId(int layer)`、
   `MemoryBlockDB.buildNativeImage` 推完镜像后调 `gn_mem_set_file_bytes_chains`、
   `canRouteWriteToNative` 放宽到 FileBytes 段，全部留给接线单元。没有它，产品路径不会走新写入
   （`NATIVE_MEM_PROPERTY` 默认 `false` 也不动）。
2. **记录生命周期归壳**：`gn_mem_reload`/`gn_mem_attach` 会清掉 `file_bytes_chains`（与 `images`
   同刻），壳在 reload 之后必须重推一次 records；否则该块退回 U4 的 `-12`（不会静默走错链）。
3. **旧记录的 owned ref 保留到 detach/reload**：用新 records 替换旧 records 时，旧 layered 链 id 仍留在
   `MemStore.owned` 里直到 `detach`/`reload` 归还（`count == 0` 清空同理）。这是「句柄没被提前关掉」的
   保守做法，代价是长命的 `retained` 引用；若 owner 要求「替换即归还」，需在 `set` 的接受分支里对
   旧 id 调 `release_chains`（一行改动，未做，等接线单元确认 Java 侧是否同时也放掉了旧缓冲）。
4. **没有 `.gbf/.prp` 级 O1 证据**（设计 §6 的 `dbdump --verify`、`verify-nojvm-read.ps1`）：需要先有
   Java 侧写出样本库的 R5 对拍；本单元只交了内核级无 JVM 证据（R1–R4）。
5. **原子性**：一次跨节点写不是「全成功或全不写」——失败的节点已 pre-fill（值等于 original），
   前一段已写入，返回 `-13` 而不是短计数（与 U4 的 `put_spans` 语义一致）。pre-fill 期间的中间态读回
   等于 original，故不会读到垃圾；但没有回滚语义，需要壳按「整段重写」处理（Java
   `MemoryBlockDB.java:819-824` 既有回落路径即此）。
6. **`layer` 语义只做一致性校验**：内核不把 `layer` 与 `GnMemSub` 的任何字段比（`GnMemSub` 无层号），
   `layer` 只用于升序/唯一性校验与记录排序；层的切分由壳推的多个 `FileBytes` 子段表达（每段一个
   `chain_base`）。因此 R6 的 `maxBufferSize` 语义在本单元只以「内核按 `Span` 逐段写、不感知层常量」
   为界，未被独立测量。
7. **未取证项**（沿用设计 §7.3 的形状）：`FileBytes` 的 `ConcurrentModificationException`/
   `IndexOutOfBoundsException` 路径属 Java oracle 侧，本单元没有对应内核逻辑（内核只按 span 写，
   越界由 `BlockImage::resolve` 的 clamp 与 `-12` 处理）。

## 7. owner 已知的小修（来自红→绿过程，供 review 对照）

- 测试里的节点边界一开始被硬编码成 `1023`（按「1024 字节页 ⇒ 索引链每节点 1023 字节」推的），实测
  本测试管理器 `gn_bmgr_open(null, 1024, 64*1024, 10, &mut bm)` 的 `buffer_size()` 是 **1019**
  （`bmgr.rs:72-78` 的 `get_recommended_buffer_size`），故索引链每节点 **1018** 字节、单节点链
  **1014** 字节（`chained.rs:107`、`:187`）。测试改为只断言「与边界无关的窗口」（1050..1200、0..1000、
  整层），并在文件头注释里写明这两个数；`r4` 跨节点用例改用「整层 = original + 写入」判据。
- `r1_set_chains_guards…` 里最初用 `gn_chained_close` 制造「layered 链打不开」的坏输入，`set` 随后
  改成先 `open_chains` 再校验层长 ⇒ 该类坏输入会先拿到一把新 ref 而「恢复可用」，因此该用例改为
  8 类纯参数坏记录 + 1 类链长不符；关闭句柄的情形由 `r4_a_closed_layered_chain_is_unavailable…` 覆盖
  （先 close 再 set，set 通过，之后二次 close 触发 `-13`）。
- `ffi_mem.rs` 的模块内两处既有文档（`put_into` 的「三段拒写」清单、`write_spans` 的读路径说明）
  随语义一起更新：FileBytes 段现在写 layered、读按节点 shadow；U4 的 `-12` 只剩「该层无记录」。
