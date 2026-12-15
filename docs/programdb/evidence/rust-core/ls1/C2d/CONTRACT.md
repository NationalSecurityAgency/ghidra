# T1 LS-1 C2d — FileBytes-live 镜像内核（Rust）证据 / CONTRACT

- 日期：2026-12-16
- 任务来源：lead 分派（T1 LS-1 收口，owner 裁决 DA186/DA187；C2a/C2c/C4 已在 HEAD 7916b632ca）
- 结论：C2d 内核侧完成；红→绿→全量回归通过；**未**做 Java 壳接线、ABI minor bump 或 DLL 重建（均由 lead 统一处理）。

## 1. 范围（本代理只做这些）

- Rust 内核：`native/ghidra-native/src/db/mem.rs`、`native/ghidra-native/src/db/ffi_mem.rs`。
- 头文件 append-only 声明：`native/ghidra-native/include/ghidra_native_db.h`（仅新增 kind 宏与注释，零结构体/导出变化）。
- Rust 测试：新增 `native/ghidra-native/tests/mem_file_bytes_live_no_jvm.rs`（9 测）。
- 证据：本目录（CONTRACT.md + logs/）。

未做且禁止：Java 产品/测试、`NativeMemoryView.java`、ABI minor 常量（`GN_ABI_VERSION` / `EXPECTED_MINOR`）、默认开关、`.gbf/.prp`、schema、WAL/第二写者、任何 git 写命令（commit/checkout/reset/stash/restore）、DLL 重建/拷贝、治理文档改动。原有 `mem_file_bytes_layered_no_jvm` 9 测一字未改且绿。

## 2. Wire 形态与 ABI 影响（DA187 D-1 方案 A：append-only）

- 新增 wire-only 子块 kind：`GN_MEM_KIND_FILE_BYTES_LIVE = 6`（头文件 mem 区末尾追加；Rust `SubKind::FileBytesLive = 6`）。kind 6 不落盘（`V3_SUB_TYPE` 仍只有 0/1/2/3/4），与 kind 5 `Unrouted` 一样仅为 FFI wire 值；kind 7 保持拒绝。
- `GnMemSub` 32 字节布局**不变**：kind 6 复用 kind 4 的字段语义——`chain_id` 指向该层的 original 链，`chain_base` 是该层内的偏移；`byte_len` / `block_offset` 同既有语义。未新增字段。
- layered 链定位**不改 ABI**：沿用 `gn_mem_set_file_bytes_chains` 的 `GnMemFileBytesChain` 记录（以 `original_chain_id` 为键）。该记录本来就承载 `(original_chain_id, layered_chain_id, layer_size)`，正好给出 kind 6 的 shadow 源；`set_file_bytes_chains` 的窗口适配校验现同样覆盖 kind 6。
- 新增导出：**0**。新增导出结构体：**0**。头文件声明/导出前后均为 `declarations=298 exports=298`。
- ABI 影响：仅 wire enum 枚举值追加，结构体与函数表无变化；按 DA187 D-1 仍需 lead 整合时统一 bump minor `0x0001_0003 → 0x0001_0004`（本代理未改任何版本常量，测试不断言具体 minor）。

内核语义（与 Java `FileBytes.getModifiedBytes` / `putBytes` 对齐）：

- `plan_read`：kind 6 计入 `file_bytes_hits`（与 kind 4 相同，在拒绝前计数）；随后要求同 block 存在一条覆盖该窗口的 layered-chain 记录，否则返回 `-12`（NOT_SERVED 语义，绝不回退读 original——写后层读 original 是静默错答，正是 Java 侧返回 null 的原因）。有记录时走 `read_file_bytes_layer`，逐节点从 layered/original 拼出权威字节，支持跨节点与跨块延续。
- `plan_write` / `put_spans`：kind 6 从 layered 记录派生 `ShadowSource`，经 `put_layered` 写 layered 链，首写节点从 original 预填；无记录同样 `-12`。`file_bytes_hits` 只计读，写命中计数不漂移。
- kind 5 `Unrouted` 优先级与拒绝语义不变；真正无链的 unrouted 仍处处拒绝。

## 3. 改动文件与关键行

| 文件 | 行段 | 内容 |
| --- | --- | --- |
| `native/ghidra-native/src/db/mem.rs` | :26-30, :61-73, :87, :431-434 | `SubKind::FileBytesLive = 6`、wire-only 文档、`from_u8` 6/7 分支与单测 |
| `native/ghidra-native/src/db/ffi_mem.rs` | :519-524, :536, :787, :812-836, :839-842, :907-933, :1154-1182, :1539-1542, :1867, :2451-2464, :3866 | image 过滤/链集合、plan_spans 计数+无记录拒绝、plan_write/put_spans shadow、write_spans 路由+防御分支、快照/跨读/链窗口校验/ffi 单测探针 |
| `native/ghidra-native/include/ghidra_native_db.h` | :765-784, :2406-2408 | append-only `GN_MEM_KIND_UNROUTED 5` / `GN_MEM_KIND_FILE_BYTES_LIVE 6` 宏与语义注释；U5 链结构注释补充 kind 6 规则 |
| `native/ghidra-native/tests/mem_file_bytes_live_no_jvm.rs` | :1-759（新增） | 9 个 no-jvm 测试：布局/kind7 拒绝、写后读回两层、镜像推送前已写层、边界重写、跨层写、跨块读、真 unrouted 拒绝、无记录拒绝、链窗口参数校验 |

（以上为 diff 行号；最终行号以工作树为准。）

## 4. 四元组（RED / GREEN / REGRESSION / 验证）

全部命令在仓库根 `D:\prog\github\ghidra` 的 PowerShell 执行，使用 `--offline`。

- **RED**：`cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --test mem_file_bytes_live_no_jvm`
  - `test result: FAILED. 1 passed; 8 failed; 0 ignored; 0 measured; 0 filtered out`；exit 101；8 个失败均为 `attach of block 1 failed: sub-block 0 has unknown kind 6`（唯一通过的 `c2d_true_unrouted_still_refused_everywhere` 是负向对照）。
  - 日志：`logs/c2d-kernel-red.log`
- **GREEN**（同命令）：`test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out`；exit 0。
  - 日志：`logs/c2d-kernel-green.log`
- **REGRESSION**：`cargo test --offline --manifest-path native/ghidra-native/Cargo.toml`（覆盖 `--lib` 与全部 test target，包含 `--test mem_file_bytes_layered_no_jvm --test mem_struct_no_jvm --test mem_crossblock_read_no_jvm`）
  - lib `635 passed; 0 failed`；数组测试 `mem_file_bytes_layered_no_jvm 9 passed`、`mem_file_bytes_live_no_jvm 9 passed`、`mem_struct_no_jvm 9 passed`、`mem_crossblock_read_no_jvm 10 passed`；其余全部 target 0 failed；doc-tests 0；exit 0。
  - 日志：`logs/c2d-kernel-regression.log`
- **fmt**：`cargo fmt --manifest-path native/ghidra-native/Cargo.toml --check` → exit 0（无 diff）。
- **header 检查**：`& docs/programdb/tools/check-header-exports.ps1` → `declarations=298 exports=298`、`RESULT PASS: every export is declared and every declaration is exported`、exit 0（改动前后数字一致；当前 DLL 仍是旧版，本任务未重建/拷贝 DLL，bump 后由 lead 复跑即可）。日志：`logs/c2d-kernel-header-check.log`。

编译告警均为既有 lib/test 告警（dead_code / private_interfaces 等），无新增测试告警。

## 5. 覆盖矩阵（新测试 → 要求）

| 要求 | 测试 |
| --- | --- |
| 写一层后读回（跨块 / `gn_mem_get_bytes_at` / layered 链直读） | `c2d_write_then_read_back_two_live_layers`、`c2d_cross_block_read_continues_from_live_block` |
| 写后再写；跨层、跨 data-node；`maxBufferSize` 边界 offset=0/1/last、len=1/max/max+1；逐字节 | `c2d_rewrite_after_write_at_layer_boundaries`、`c2d_cross_layer_write_after_write`（模型逐字节对比；越界写部分接受并核对） |
| `file_bytes_hits` 计数不漂移 | `c2d_write_then_read_back_two_live_layers`、`c2d_cross_block_read_continues_from_live_block`（每次读后显式断言） |
| 真无链 unrouted 仍拒绝 | `c2d_true_unrouted_still_refused_everywhere` |
| kind 6 无 layered 记录必须拒绝（显式失败过渡 D-5） | `c2d_live_without_record_refused_not_served_from_original` |
| 新 wire 形态参数校验/错误码 | `c2d_r0_live_kind_keeps_gnmemsub_layout_and_unknown_kinds_stay_refused`（kind 7 → -2）、`c2d_set_chains_validates_live_windows`（kind 6 窗口校验） |

## 6. 壳侧下一步接线（lead / 另一子代理）

1. `FileBytesSubMemoryBlock.getNativeSegments()`：当 `isShadowSparse(layer) == false`（层已写）时，不再返回 null；对覆盖该层的每个 segment 输出一个 `GnMemSub { kind: 6, chain_id: originalChain.getChainID(), chain_base: 该段在层内的起址, byte_len: 段长, block_offset: segment 的 block 内偏移 }`。kind 4 用法保持不变（未写层仍按 original 权威）。注意 C2d 不要求壳给“层是否已写”的额外位——该判定仍由壳在生成 segments 时做出；内核用 kind 6 本身表达“权威在 layered 链”。
2. `MemoryBlockDB.buildNativeImage()`：把上述 kind 6 segments 像现有 kind 4 一样并入 block image；不要将已写层降级为 `Unrouted`(5)，否则仍会被内核拒绝。
3. `pushNativeFileBytesChains()`：继续为每个 `FileBytes` 层推送既有 `GnMemFileBytesChain`（original/layered/chain/layer_size）。kind 6 依赖同一条记录定位 layered 链：记录键仍是 `original_chain_id`，**记录必须在含 kind 6 的 block image attach 之后重新推送**（`gn_mem_attach` 会清掉旧记录；现有 U5 测试已覆盖“re-attach 后未重推即拒绝”）。层大小须覆盖 kind 6 窗口 `[chain_base, chain_base+byte_len)`，否则 `set_file_bytes_chains` / `plan_spans` 会显式拒绝。
4. ABI minor：lead 整合时统一将 `GN_ABI_VERSION` 与 `NativeMemoryView.EXPECTED_MINOR` 从 `0x0001_0003` bump 到 `0x0001_0004`，重建并替换 DLL；本代理未触碰版本常量或 DLL。
5. 端到端验收：壳接线 + bump 后，Java 侧对“写后层”的读写应逐字节等同 `FileBytes.getModifiedBytes/putBytes`，且不再出现 `NOT_SERVED` / -12 过渡失败。

## 7. 偏差与未决

- **wire 形态抉择**：设计给“新 kind”与“`GnMemSub` 增字段”两种候选。按 DA187 D-1 方案 A 选最保守的 append-only 新枚举值 + 复用既有字段（零结构体变化、零导出变化），未新增末尾结构体/导出。若 lead 偏好其他宏名（例如 `GN_MEM_KIND_FILE_BYTES_WRITTEN`），可改名；语义与值 6 不变，改宏名需同步 Rust `SubKind` 文档即可。
- **shadow 源定义**：设计行 270 的“以 original 链为键重定义”采用既有 `GnMemFileBytesChain.original_chain_id` 键，不引入第二套映射；该记录由壳在 attach 后推送。若壳暂时无法重推，则按 D-5 显式失败（kind 6 无记录 → -12），不会静默读 original。
- **kind 6 落盘**：仅 wire 值，不写 `V3_SUB_TYPE`；与 kind 5 的处理一致。NVM/镜像重建时不持久化 kind 6，壳需每次构建 image 时重新输出。
- **跨层写边界**：Java 以 `maxBufferSize = layeredBuffers[0].length()`（层/节点长度）切写；内核按 data-node 粒度切（`put_layered` 语义），契约是逐字节相等；测试在 LAYER=1200（索引型稀疏链，节点 1024/512 边界）上覆盖 offset=0/1/last、len=1/max/max+1 与跨层写。
- 无其他未决；未修改任何既有测试断言，未删除未创建文件/untracked 运行产物。

## 8. 复跑命令（供 lead）

```powershell
# 内核新测试（红/绿同命令）
cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --test mem_file_bytes_live_no_jvm
# 回归（含 lib 与全部 test target）
cargo test --offline --manifest-path native/ghidra-native/Cargo.toml
# 既有关键回归
cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --lib
cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --test mem_file_bytes_layered_no_jvm --test mem_struct_no_jvm --test mem_crossblock_read_no_jvm
cargo fmt --manifest-path native/ghidra-native/Cargo.toml --check
& docs/programdb/tools/check-header-exports.ps1
```

证据文件：`docs/programdb/evidence/rust-core/ls1/C2d/CONTRACT.md`（本文）、`docs/programdb/evidence/rust-core/ls1/C2d/logs/c2d-kernel-{red,green,regression}.log`、`docs/programdb/evidence/rust-core/ls1/C2d/logs/c2d-kernel-header-check.log`。
