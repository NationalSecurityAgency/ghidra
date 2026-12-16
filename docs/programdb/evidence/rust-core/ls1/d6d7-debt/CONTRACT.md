# LS-1 D6/D7 收口残余债务 CONTRACT

- 日期：2026-12-16
- 范围：`docs/programdb/evidence/rust-core/ls1/CONTRACT.md` §4 D6/D7 残余项（§4.2 残余口径）
- 约束遵守：未 git add/commit；未改开关默认；未改 `.gbf` 布局；ABI 未新增导出（append-only 无变化）；未碰 `btree/*`、`c2` 等其它子代理范围。
- 结论速览：
  - **D6-a（`getKey` 调用顺序/缓存副作用不经 ABI 暴露）**：**仍开**——现有 ABI 无可观察面，需新增导出或设计裁定；本文只写方案，不实施。
  - **D6-b（Java `allAddrSet` 视图对象身份）**：**补证后关闭**——原注「由既有 Java 测试覆盖」经检索不成立（无既有 Java 测试引用 `allAddrSet`/`getMemoryAddressSetViews`）；新增壳侧测试钉住可观察身份语义。
  - **D7-a（写非跨节点原子，失败 `-13`）**：**补证后关闭**——既有口径（`-13` 显式失败、失败前已写 span 不回滚）由新内核测试取证；未改行为。
  - **D7-b（旧记录 refs 延至 detach/reload 释放）**：**补证后关闭**——由新内核测试取证：覆盖/清空记录不释放旧 layered chain 引用，`detach` 释放全部 block-owned 引用；未改行为。

## 1. D6 残余项

原文（`ls1/CONTRACT.md:62`）：**残余**：`getKey` 调用顺序/缓存副作用不经该 ABI 暴露（未申请新导出）；Java `allAddrSet` 视图对象身份属壳侧，由既有 Java 测试覆盖。

### 1.1 D6-a `getKey` 调用顺序 / 缓存副作用

**现状（代码证据）**

- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/map/AddressMapDB.java:546-559`：`getKey(addr, create)` 在 `nativeActive()` 时直接转 `nativeGetKey(addr, create)`，异常仅兜底 `INVALID_ADDRESS_KEY`。
- `AddressMapDB.java:348-359`：`nativeGetKey` 先按 `create ? OP_CREATE : OP_MATCH` 调内核 `encode`；若返回 `STATUS_NEED_CREATE`，再 `getBaseAddressIndex(checked, normalize, INDEX_CREATE)` → `reloadNativeSnapshot()` → 重试 `encode(OP_MATCH)`。**这段「MATCH 失败 → 建 base → 重推快照 → 再 MATCH」的调用顺序与快照重推副作用全在 Java 壳内，ABI 返回值只有最终 key（或 `INVALID_ADDRESS_KEY`），没有调用序/重试次数/缓存命中可观察量。**
- `AddressMapDB.java:519-528`：`invalidateCache()` 在 native 激活时 `reloadNativeSnapshot()`；同样没有 ABI 可观察计数。
- 既有测试的可观察面：
  - `native/ghidra-native/tests/addr_map_key_order_no_jvm.rs`（4 测，`d6/CONTRACT.md`）：只钉住 RAM key 跨 base 单调、范围键有序、register/stack 标签与解码往返、MATCH/CREATE 状态（`STATUS_INVALID` / `STATUS_NEED_CREATE`）；无调用序/缓存副作用断言。
  - `Ghidra/Features/Base/src/test/java/ghidra/program/database/map/AddressMapNativeDifferentialTest.java:88-114`：Java/native 逐点对比 `getKey(create/match)`、`getAbsoluteEncoding`、`decodeAddress`、`getKeyRanges` 的**结果**，不比调用序/缓存。
  - `Ghidra/Features/Base/src/test/java/ghidra/program/database/map/AddressMapBaseAddressCacheTest.java:91-151`：覆盖 base-address 表读缓存的 force-read 语义（`aChangedRecordCountForcesAReRead`、`anInPlaceEditIsNotPickedUpWithoutForceRead`、`aDeletionShrinksTheCache`、`nativeTableLayerIsLive`），不覆盖 `getKey` 的 MATCH→CREATE 重试顺序。

**判定**：**仍开**。现有 ABI 组合无法钉住「调用顺序/缓存副作用」——它不产生任何可观察输出，属于壳侧内部路径。要取证必须二选一：

- **方案 A（新增导出，append-only）**：在 `ghidra-native` ABI 追加只读诊断导出，例如
  - `gn_addr_map_stats(handle: u64, out: *mut GnAddrMapStats) -> i32`，输出 `match_ok / match_invalid / create / need_create_retry` 计数；或
  - 在既有 encode 的结果结构尾部追加 `flags` 位（`NEED_CREATE_RETRIED`）——但改结果结构布局须走 ABI append-only 规则（只能尾部追加、minor bump），且现有 `NativeAddressMap.KeyResult` 由 Rust 与 Java 共享，改动面跨壳。
  - 影响：Rust `src/db/ffi_addr_map.rs`（或等价文件）+ `Ghidra/Framework/DB/.../NativeAddressMap.java` 结果结构、ABI minor bump、`check-header-exports.ps1` 头文件同步、Java 差分测试补调用序断言。**本次未申请、未实施**。
- **方案 B（不改 ABI，Java 侧取证）**：用 Java 测试经 `AddressMapDB` 公开面断言可观察结果（如 `getKey(unmapped, false)` 返回 `INVALID_ADDRESS_KEY` 且不新增 base；`getKey(unmapped, true)` 返回 key 并新增 base），再结合 `AddressMapBaseAddressCacheTest` 的 force-read 语义。**局限**：仍不能证明内部 MATCH→CREATE 重试的调用顺序，只能证明结果与缓存语义；只能部分缓解，不能把残余关成「已取证调用序」。

**剩余归属**：D6-a 归 LS-1 后续/接口 owner（需 DA 裁定是否申请 append-only 导出）；本次不动代码。

### 1.2 D6-b Java `allAddrSet` 视图对象身份

**现状（代码证据）**

- `MemoryMapDB.java:566-576`：`addToAllAddressSet` / `removeFromAllAddressSet` 每次 `new AddressSet(allAddrSet)` 后替换 `allAddrSet = new AddressSetViewAdapter(...)`；适配器对象身份每次变化，但 `MemoryMapDB` 本身作为 `AddressSetView` 暴露给客户端的对象不变。
- `MemoryMapDB.java:548-564`：`getMemoryAddressSetViews()` 懒建视图；`buildMemoryAddressSetViews()` 当前直接 `return new MemoryAddressSetViews()`（`addrSetViews` 未被赋值，每次调用重建）。
- `MemoryMapDB.java:840-861`：`getAllInitializedAddressSet()` / `getExecuteSet()` 每次返回 `new AddressSetViewAdapter(localAddrSetViews.xxx)`——是当时快照，不是内部适配器。
- 内核侧 `addrSetRanges` 仅是镜像：`MemoryMapAddressIndexNativeTest.java:135-146` 明确「the coalesced view is the mirror, not the product path」。
- **检索结论**：在 `Ghidra/**/src/test*/**` 中 grep `allAddrSet` / `getMemoryAddressSetViews` / `AddressSetViewAdapter` 无既有 Java 测试引用；`ls1/CONTRACT.md:62` 的「由既有 Java 测试覆盖」**不成立**，因此补测试取证。

**实施（新增测试）**

- 新文件 `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemoryMapAddressSetViewNativeTest.java`（1 测，`testAllAddressSetViewIdentityIsShellOwned`，`:114`）。钉住壳侧可观察身份语义：
  1. 客户端持有的 `MemoryMapDB`（作为 `AddressSetView`）在加块后是**同一实例**且跟随块列表；
  2. 先取到的 `getAllInitializedAddressSet()` / `getExecuteSet()` 是**快照**，不跟随后续加块；
  3. 新调用反映新块；
  4. 再加一块，同一暴露实例继续跟随，旧快照仍只含最初内容。
- 备注：`removeBlock` 路径在开关开时需结构表投影（`MemoryMapDB.java:665-688`，`MemoryBlockDB.delete` → `tryNativeStructure`），本测试环境（`MemoryMapDBAdapterV3`，无 native table projection）会抛 `UnsupportedOperationException: T1: native structure runtime is not available (table projection missing)`，故未纳入移除断言；添加路径已足以证明内部 `allAddrSet` 适配器替换不可见。

**判定**：**补证后关闭**（壳侧身份语义已由 Java 测试钉住；内核 `addrSetRanges` 仍只是证据镜像）。

## 2. D7 残余项

原文（`ls1/CONTRACT.md:63-64`）：**残余**：写非跨节点原子（失败 `-13`）；旧记录 refs 延至 detach/reload 释放。

**现状（代码证据）**

- 写失败非原子：`native/ghidra-native/src/db/ffi_mem.rs:1089-1093` 文档明示多 span 写逐段执行，前段成功后后续失败不回滚、返回错误码；`put_spans_stack`（`:1110-1170`）顺序写、遇错返回 `-13`（`GN_MEM_UNAVAILABLE`）。`put_layered`（`:4234-4309`）先按 original 预填未分配节点再写 piece。Java `MemoryBlockDB` 写路径无回滚（C2e：单块写 `putInto`、跨块写 `setBytes`，失败状态显式映射），产品把「部分字节已改」按整次失败处理。
- 旧记录 refs：`set_file_bytes_chains`（`ffi_mem.rs:4401-4603`）成功路径只把新 layered id 并入 `store.owned`（`:4588-4592`）；`count == 0` 清空记录时不释放引用（`:4421-4430`）；被覆盖的旧记录引用同样保留。释放点：`gn_mem_detach`（`:716-743`）取走 `store.owned` 并 `release_chains`（`:734-740`）；`put_image`（attach/reload，`:628-670`）取走 previous owned（`:643`）、清 `file_bytes_chains`（`:660`）、在锁外 `release_chains(previous)`（`:668`），且新引用先取后放避免 reload 期间掉零（`:625-627`）。

**实施（新增内核测试，既有 ABI，无新导出）**

`native/ghidra-native/tests/mem_file_bytes_layered_no_jvm.rs`：

- `d7_failed_write_keeps_earlier_spans_and_reports_unavailable`（`:677`）：block 由 Buffer(16B@0) + FileBytes(8B@16, chain_base 1100) 组成；记录 layer 0 → layered 链，`set` 后关闭测试自身对 layered 的句柄（记录持有唯一引用）；写 24B 于 offset 0 → 返回 `-13`；断言：前段 Buffer span 已写入（读回 `written[0..16]`）、失败 span 的 original 未被改、读路径同样报 `-13`（不从 original 兜底）、重试仍 `-13` 且 Buffer 段保持已写——即「不回滚、显式失败」口径被钉住。
- `d7_old_layer_record_refs_are_released_only_at_detach`（`:745`）：记录先指向 layered0，再替换为 layered1 → 旧 layered0 仍可 `gn_chained_get`（引用保留）；`set_raw(..., 0)` 清空记录（`gn_mem_has_file_bytes_chains==0`）后 layered0 仍可读（引用仍保留）；`gn_mem_detach` 后 layered0 与 layered1 均 `gn_chained_get` 返回 `-7`（`GN_E_ILLEGAL_STATE`，`ffi_bmgr.rs:63-76` 的 `IllegalState` 映射），证明 detach 释放旧记录引用；测试自有的 original 链仍可读。

**判定**：两项均**补证后关闭**（按现行口径已取证，不改内核行为）。

- 说明（未实施的理由）：若要「写失败整体回滚」则是行为口径变更（Java 侧目前把 `-13` 当整次失败，但内核已写入的前段字节不会撤销）；这需要新的写事务/快照设计并另行裁定，本次不擅自实施。若后续要求原子回滚，归 LS-1 后续写路径 owner。

## 3. 测试与日志

| 项 | 命令 | 读数 | 日志 |
|---|---|---|---|
| Rust 集成（D7 新 2 测 + 既有 9 测） | `cargo test --offline --test mem_file_bytes_layered_no_jvm` | **11 passed; 0 failed; 0 ignored**（exit 0） | `logs/d6d7-rust-integration.log` |
| Rust lib | `cargo test --offline --lib` | **641 passed; 0 failed; 0 ignored**（exit 0） | `logs/d6d7-rust-lib.log` |
| `cargo fmt --check` | `cargo fmt --check` | exit 1，差异仅在 `native/ghidra-native/src/db/btree/tests.rs`（**不在本任务范围，工作树中其它子代理的未提交改动**）；本任务改动的 `tests/mem_file_bytes_layered_no_jvm.rs` 单独 `rustfmt --check --edition 2021` **exit 0** | `logs/d6d7-rust-fmt.log`、`logs/d6d7-rust-fmt-myfile.log` |
| Java 壳侧 D6-b | `.\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle :SoftwareModeling:test --tests ghidra.program.database.mem.MemoryMapAddressSetViewNativeTest` | XML 四元组 **tests=1 failures=0 errors=0 skipped=0**（gradle exit 0 仅作参考） | `logs/d6d7-java-alladdrset.log`、`logs/d6d7-java-alladdrset-xml.txt` |

- Java 测试运行环境：`L1 native memory view ACTIVE dll=Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll abi=0x10006`（取自测试 XML system-out）。
- 测试首轮红因：`getLanguage` 为同包测试类 `MemoryMapAddressIndexNativeTest` 的私有辅助，已在本类补同款 `getLanguage`（`DefaultLanguageService.getLanguage(new LanguageID(...))`）；`removeBlock` 触发结构表投影缺失（已改用再加一块断言，见 §1.2）。

## 4. 改动文件

- 新增：`Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemoryMapAddressSetViewNativeTest.java`（`testAllAddressSetViewIdentityIsShellOwned`，:114）。
- 修改：`native/ghidra-native/tests/mem_file_bytes_layered_no_jvm.rs`（新增 `GN_CHAINED_ILLEGAL_STATE` 常量与 2 个 `d7_*` 测试，:677、:745；+135 行）。
- 新增证据：本文件、`logs/` 下 5 个日志/XML 快照。
- 未改：任何产品 Java/Rust 代码、ABI 头文件、开关默认、`.gbf` 布局、`btree/*`。

## 5. 剩余归属

- **D6-a**：仍开。需新增 append-only ABI 导出或 DA 裁定（见 §1.1 方案 A/B）；归 LS-1 后续/接口 owner。当前无代码改动。
- **D6-b**：已关（新 Java 测试）。
- **D7-a / D7-b**：已关（新 Rust 测试取证现行口径）；若未来要求写失败回滚，属行为口径变更，另立单元。
- 备注：`cargo fmt --check` 整体仍因 `btree/tests.rs`（其它子代理在制改动）为 exit 1，本任务文件自身 fmt 通过。
