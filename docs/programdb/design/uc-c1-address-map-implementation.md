# UC-C1 `AddressMapDB` 下沉实现记录

状态：**已实现，开关默认关**。日期：2026-12-07。worktree `d:\prog\github\ghidra-l2code`，分支 `l2/code`，基线 `master@459cd0dfc5`。
上游：`design/l2-slice-code-design.md`（UC-C1 切片）、`decision-log.md` DA68（ABI 对齐）、`rust-core-boundary-contract.md`（D1–D4/O1–O5）。

本文只记录 UC-C1 的行为对照、实现切分、ABI 对齐、测试证据、磁盘兼容与未覆盖项；不涉及 code-M1 投影。

---

## 1. 范围

把 `AddressMapDB`（`ghidra.program.database.map`）的**地址 ↔ long 键映射算术**下沉到 Rust：

- 地址/范围如何编码为 long 键（含多级地址空间、分段、old namespace、特殊地址）；
- 键如何解码回地址（含 image base 归一、栈符号扩展与截断、跨段）；
- 范围如何拆成键区间。

**不做**：`ADDRESS MAP` 表的持久化、base 地址的创建落库、`checkAddressSpace`、`Address` 对象构造、`OldGenericNamespaceAddress` 的 old 编码（type 0）、segmented 归一。这些仍由 Java 壳负责（见 §4）。

磁盘格式**零变化**：Rust 只消费 Java 构造的内存快照，不写任何表行。

---

## 2. 行为对照表

键布局（与 Java 完全一致）：`key = (type<<60) | (baseIndex<<32) | offset`。
`type` 高 4 位；`baseIndex` 28 位（bits 59..32）；`offset` 低 32 位。`MAX_OFFSET=0xFFFF_FFFF`，`BASE_MASK=~MAX_OFFSET`，`INVALID_ADDRESS_KEY=-1`。

`type`（键 tag）与 `AddressSpace` 类型**不是同一个值**——这是本轮修掉的真实 bug（见 §7）：

| `AddressSpace` 类型 | 空间 | 键 tag |
|---|---:|---:|
| `TYPE_REGISTER=4` | register | `KIND_REGISTER=3` |
| `TYPE_STACK=5` | stack | `KIND_STACK=4` |
| `TYPE_EXTERNAL=10` | external | `KIND_EXTERNAL=5` |
| `TYPE_VARIABLE=11` | variable | `KIND_VARIABLE=6` |

| 输入/场景 | 期望键/结果 | Rust 对应 |
|---|---|---|
| 默认空间普通地址 `encodeRelative` | `(RELOC=2<<60)\|(baseIdx<<32)\|((offset-imgBase)&0xFFFF_FFFF)` | `Store::encode_relative` |
| 同上 `encodeAbsolute` | `ABS=1<<60` 同布局 | `Store::encode_absolute` |
| `getNormalizedOffset`（默认空间） | `offset-imgBase`；若 space.max>0 且结果<0 再加 `max+1`（wrap） | `wrap_offset` |
| base 精确命中 | `addrToIndexMap` 命中，index=baseIndex，offset 相对 base | `base_index` + `find_exact`（last-wins） |
| `INDEX_MATCH` 失败 | 直接 `INVALID_ADDRESS_KEY`（不回落二分） | `base_index` |
| `MATCH_OR_PREVIOUS/NEXT` | 返回 `-index-1` | `base_index` |
| `INDEX_CREATE` | `STATUS_NEED_CREATE`，键值 0 | `EncodeOutcome::NeedCreate` |
| register 地址 | `KIND_REGISTER`，低 32 位 offset | `encode_relative` |
| stack 地址 | `KIND_STACK`，低 32 位 offset | `encode_relative` |
| external 地址 | `KIND_EXTERNAL` | `encode_relative` |
| variable 地址 | `KIND_VARIABLE` | `encode_relative` |
| hash 空间 | `KIND_HASH` | `encode_relative` |
| `NO_ADDRESS` | `KIND_NO_ADDRESS=15` | `encode_relative` |
| `EXT_FROM_ADDRESS` | `KIND_NO_ADDRESS` + flags | `encode_relative` |
| old namespace（`OldGenericNamespaceAddress`） | 委托 Java `oldGetAddressFromLong`（type 0） | **不处理**（Java 壳） |
| `decode` ABS | `baseAddrs[i].add(offset)` | `Store::decode` |
| `decode` RELOC，base 在默认空间 | `offset += imageBase`，再 `addWrapSpace` | `Store::decode` |
| `decode` RELOC，baseIndex 越界 | `NO_ADDRESS` | `Store::decode` |
| `decode` STACK | `(int)offset` 符号扩展，按 stack min/max 截断 | `Store::decode` + `DECODE_FLAG_TRUNCATED` |
| `decode` REGISTER/EXTERNAL | 支持 old namespace 地址 | `Store::decode` |
| `decode` HASH/NO/EXT_FROM | 特判 | `Store::decode` |
| `getKeyRanges` memory | 默认空间先 `subtractWrapSpace`，再按 base 段拆分 | `Store::key_ranges` |
| `getKeyRanges` 非 memory | `encodeRelative(MATCH)` | `Store::key_ranges` |
| 跨 base 段的范围 | 拆成多段，段边界为 base 覆盖范围 | `add_normalized_range` |

---

## 3. 键编码/解码实现要点

- 排序语义对齐 Java `Address.compareTo`：先 rank，signed 空间按有符号比较、unsigned 空间按无符号比较（`binary_search_plain`）。
- 归一化二分：rank 相同后，以 `unsigned(mid.offset)` 对比 `unsigned(raw - imageBase)`（`binary_search_normalized`）。
- `find_exact` 反向扫描实现「last-wins」，与 Java `addrToIndexMap` 的覆盖行为一致。
- 栈解码后 Java 仍保留 `truncateStackOffset` 兜底；Rust 已返回 `DECODE_FLAG_TRUNCATED`，避免重复/不一致。
- old namespace 的键 tag 必须用**空间类型到 tag 的映射**，不能直接用空间类型（见 §7 红绿证据）。

---

## 4. Rust / Java 职责切分

Rust 拥有：快照解析、键算术、base 搜索、范围拆分、解码算术。

Java 壳（`AddressMapDB`）拥有：

- `Address` 对象构造（含 `OldGenericNamespaceAddress`）；
- `checkAddressSpace` / 默认空间判定；
- old 编码（type 0，`oldGetAddressFromLong`）；
- segmented 归一（`useMemorySegmentation`）；
- create 落库：Rust 返回 `NEED_CREATE` 时调用既有 `getBaseAddressIndex(..., INDEX_CREATE)` 持久化后 `reload` 再编码；
- range create=true 保留 Java 原路径，结束后 `reload`。

快照由 Java `buildNativeSnapshot` 构造（LE）：
`magic AMAP(0x50414D41)` + `version=1` + `header=48` + spaces 每项 32B + bases 每项 16B。
收集范围：默认空间、常量空间（`EXTERNAL/VARIABLE/HASH/NO_ADDRESS/EXT_FROM`）、factory 空间、base 空间，按 `AddressSpace.compareTo` 排序赋 rank。

开关：`ghidra.db.nativeAddressMap.enabled`（默认 `false`），DLL 属性 `ghidra.db.nativeAddressMap.dll`（优先），build-id 资源 `/ghidra_native_build.properties`（键 `ghidra.native.kernel.sha256`），测试覆盖 `ghidra.db.nativeAddressMap.expectedSha256`。FFM 全部使用 `Arena.ofConfined()` + `arena.allocate`（JDK 25 不允许堆段直传）。

---

## 5. ABI / DA68 对齐

| 项 | 落地 |
|---|---|
| family | `0x01`（`FAMILY_ADDR_MAP`）；句柄 `(0x01<<56)\|(slot<<32)\|gen` |
| slot | bits 32..55，掩码 `0x00ff_ffff`；gen 为低 32 位 |
| 错误码（A 方案） | `GN_OK=0`、`GN_E_ILLEGAL_ARG=-4`、`GN_E_ILLEGAL_STATE=-7`、`GN_E_BUFFER_TOO_SMALL=-9`、`GN_E_BAD_HANDLE=-100`、`GN_E_INTERNAL=-101`；无 `-12/-13` |
| 容量/部分写 | `gn_addr_map_key_range`：`out_pairs==NULL` 为探测（`0`，只写 `*out_count`）；`pair_cap` 不足 → `-9` 且写所需 count；成功无部分写 |
| upcall | 无（Java→Rust 单向） |
| 头文件 | `include/ghidra_native_db.h` 追加 9 个 `GN_API` 声明（只追加） |

9 个导出（头文件与 Rust 实现名 9/9 一致）：
`gn_addr_map_open`、`gn_addr_map_reload`、`gn_addr_map_encode`、`gn_addr_map_encode_absolute`、`gn_addr_map_decode`、`gn_addr_map_key_range`、`gn_addr_map_close`、`gn_addr_map_dispose`、`gn_addr_map_live_count`。

DA68 登记表已在 `decision-log.md`「UC-C1 `addr_map` 符号登记」登记：域/前缀、family、错误码范围、句柄域、容量/部分写、无 upcall、9 个符号、NativeDll 迁移与共享文件串行备注。

---

## 6. 改动文件

新增：

- `native/ghidra-native/src/db/address_map.rs`（纯逻辑 + 单元测试）
- `native/ghidra-native/src/db/ffi_address_map.rs`（9 个 C 导出 + 单元测试）
- `Ghidra/Framework/DB/src/main/java/db/NativeAddressMap.java`（FFM 封装 + Handle/Cleaner）
- `Ghidra/Framework/DB/src/test/java/db/NativeAddressMapTest.java`（11 个测试）
- `Ghidra/Features/Base/src/test/java/ghidra/program/database/map/AddressMapNativeDifferentialTest.java`（2 个差分测试）
- `docs/programdb/tools/native-address-map.init.gradle`（测试时注入 build-id 资源、开关、DLL 路径）

修改（追加式）：

- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/map/AddressMapDB.java`（+315，native 分支）
- `native/ghidra-native/include/ghidra_native_db.h`（+53，9 个声明）
- `native/ghidra-native/src/db/mod.rs`（`pub mod address_map;`、`pub mod ffi_address_map;`）
- `docs/programdb/decision-log.md`（DA68 UC-C1 登记表）

> 共享文件说明：`db/mod.rs` 的两行注册已被同 worktree 的 code-M1 会话在提交 `5249115e43` 中一并带入 HEAD（当时 `address_map.rs`/`ffi_address_map.rs` 尚未提交，HEAD 一度不可编译）；UC-C1 代码提交会补入这两个文件恢复可编译。头文件只做追加，未与对方冲突。

---

## 7. 测试结果（真实输出）

构建：`cargo build --offline --release` 成功后，DLL 复制到 `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`。

| 命令 | 结果 |
|---|---|
| `cargo test --offline --lib address_map` | `14 passed; 0 failed`（address_map + ffi_address_map） |
| `:DB:test --tests db.NativeAddressMapTest`（带 init gradle） | JUnit XML `tests=11 failures=0 errors=0 skipped=0` |
| `:Base:test --tests ...AddressMapNativeDifferentialTest` | JUnit XML `tests=2 failures=0 errors=0 skipped=0` |
| 头文件 vs Rust 导出名核对 | `HEADER_COUNT=9 RUST_COUNT=9`，无缺失/多余 |

> 全量 `cargo test --offline --lib` 当前有 1 个失败，位于**另一会话**的 `db::ffi_code::tests::data_get_and_malformed_body_reports_reason`（工作区未提交改动），与本任务无关，未改动其文件。

### TDD 红→绿证据

1. **Java 壳**：先写 `NativeAddressMapTest`，此时 `NativeAddressMap` 不存在 → 编译失败 42 个错误（红）；实现后 11/11 通过（绿）。
2. **差分测试**：先红出真实语义 bug——old namespace stack 期望 `0x4000_0005_FFFF_FFFF`，实际 `0x5000_0005_FFFF_FFFF`；根因是 `encode_old_namespace` 把 `AddressSpace` 类型当键 tag（`STACK=5`）而非 `KIND_STACK=4`。改为映射 register→3 / stack→4 / external→5，并补 Rust 单测 `old_namespace_uses_key_tags_not_space_types` 后绿。
3. **句柄**：DA68 对齐前 `parse_handle` 用 `0xffff_ffff` 取 slot，把 family 位带入 → `-100`（红）；改 slot 掩码 `0x00ff_ffff` 后绿，并新增 `cross_domain_and_stale_handles_are_rejected`。

---

## 8. 磁盘兼容验证

- Rust 只读 Java 传入的快照，**不写任何表行**；`ADDRESS MAP` 表仍由 Java 读写，格式未变。
- 等价性用**内容比对**（同一 64-bit `ProgramBuilder._TOY64_LE` 程序开关两次，逐入口比较）；不比较耗时。
- 差分覆盖：`getKey(create/match)`、`getAbsoluteEncoding`、`decodeAddress`（相对键与绝对键）、`getKeyRanges`（单段/跨 4GB/带 imageBase）、old namespace（stack/register/external）、`NO_ADDRESS`/`EXT_FROM`。
- 既有库无需迁移即可双向读写（开关默认关；打开时只改变计算路径，不改存储）。

---

## 9. 未覆盖项与风险

| 项 | 说明 |
|---|---|
| DA68「导出表 vs 头文件声明一致性测试」 | **未在本轮实现**，登记为待清偿项（共享 ABI 负责人）。本轮用脚本核对 9/9，但不是可运行/CI 门禁。 |
| `NativeAddressMap` 私有 Loader → `NativeDll` | DA68 Q7 步骤 6，UC-C1 合入后迁移，不阻塞交付。 |
| old 编码（type 0） | 仍委托 Java `oldGetAddressFromLong`。 |
| segmented 归一 | 仍由 Java 处理（`useMemorySegmentation`）。 |
| range create=true | 仍走 Java 原路径，结束后 `reload`；差分未覆盖 create=true 的范围（只覆盖 create=false）。 |
| create 路径 | Rust 返回 `NEED_CREATE`，Java 用既有 `INDEX_CREATE` 落库后 reload 重试；差分已覆盖 match/create 的 `getKey`。 |

---

## 10. 结论

UC-C1 的映射算术已下沉 Rust，Java 公开面不变、开关默认关、磁盘格式零变化；DA68 的 family/错误码/头文件/登记表四项已对齐；剩余待清偿项（一致性测试、NativeDll 折叠）已显式登记，不阻塞 code-M1 的前置条件。
