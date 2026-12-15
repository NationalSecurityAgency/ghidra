# T1 补片规格：LS-1 内存域收口（草案）

日期：2026-12-14（Asia/Tokyo）
状态：**已采纳（DA176，2026-12-14）；实现批次已收口（DA178，2026-12-15）**——`U0`–`U7` 全部落地，汇总证据 `../evidence/rust-core/ls1/CONTRACT.md`（残余债务见其 §4；**2026-12-16 DA185 订正**：D1 壳接线已闭环，现行残余 **D2–D8**，新增 D8 = A18 产品内显式失败未实施）。本文只定 LS-1 内存片的范围、单元划分与出口判据，**不改代码、不改任何开关默认、不改 `.gbf` 布局、不排期**。owner 于 2026-12-14 裁决本片 §6 三项问题并指示「按顺序推进，直到完成 LS-1 内存片」，裁决记录见 `../decision-log-da153-slices.md` DA176 与 `../decision-log.md` 索引行。
依据：DA171（T1 目标规格）、DA172（T1 §9.1 三项裁决）、DA173–DA175（T1 地基 G1–G7）、盘点记录 `../inventory/2026-12-14-ls1-memory.md`。
关系文档：`t1-target-spec.md`（§1.1 硬约束、§5.1 存储域、§6 可观察集、§9.2 终态归属登记）、`t1-foundation-spec.md`（地基单元 G1–G7 与已落地 ABI）、`../rust-core-boundary-contract.md`（§1.2 门槛、§1.4 引擎自足、§3 错误码、§10.6 本片条款）、`l2-slice-memory-design.md`（M1–M3 已完成阶段与 D1–D13）、`uc-c2-record-keys.md` §8、`../STAGE-INDEX.md` §4.1。
路径约定：`docs/...`、`Ghidra/...`、`native/...` 为仓库根相对；无前缀文件名指本目录（`docs/programdb/design/`）同级文档。

**已采纳的默认值**（owner，2026-12-14）：① 盘点粒度＝语义项；② 首轮范围＝七片＋存储内核；③ **阻塞门槛＝不设域豁免**（所有 `J` / `R?` / `J+R` / `—` 一律计阻塞）；④ 产出落点 `docs/programdb/inventory/` 作为长期目录；⑤ 终态归属登记每项必填（约束 5，§9.2）。默认值③直接决定本规格成立：LS-1 的 9 条阻塞必须补。

---

## 0 一句话

把 LS-1 内存域的 **9 条发行阻塞项**收口成 8 个可独立验收的单元（9 项 → L1–L8，其中 L1 为 G1 壳侧尾巴、L7 同时覆盖 A14 与 A15），使内存字节平面、地址映射与块事件语义全部由 Rust 拥有；不做已判 `R` 的项，不重做已关账的地基单元，不翻任何开关默认。

## 1 范围

### 1.1 纳入（LS-1 内存域 9 条发行阻塞项）

| 阻塞项 | 语义项 | 归属 | 归入单元 |
|---|---|---|---|
| A13 | 记录号分配与删除不回收（壳侧 bind/alloc 接线 + master 第 7 列双写定序） | J | L1 |
| A02 | 块表行写入与列编码（切子块、original/layered 链 ID 列） | J | L2 |
| A03 | 地址→块解析：`getBlock` 命中集、键序、`allAddrSet`、`invalidateCache` 失效时机 | J | L3 |
| A06 | 跨块 `getBytes(Address,…)` 短读与抛错时机 | J | L4 |
| A12 | 块结构操作：`split`/`join`/`convertToInitialized`/`convertToUninitialized`/`removeBlock` | J | L5 |
| A09 | `FileBytes` 分层写与 `maxBufferSize` 跨链切分 | J | L6 |
| A15 | `fireBytesChanged` 与 `MEMORY_BYTES_CHANGED` | J | L7 |
| A14 | `MEMORY_BLOCK_*` 事件类型/顺序/参数（`fireBlockMoved` 实发 `JOINED` 的现网保真） | J | L7 |
| A11 | mapped 子块（`ByteMapped`/`BitMapped`）的地址重入与映射公式 | J | L8 |

### 1.2 不纳入

- **已判 `R` 的 LS-1 项**：A01（块表行读与列解码）、A04（镜像推送与二分定位）、A05（`getByte`/`getBytes(long)`）、A07（`putByte`/`putBytes` Buffer 段）、A08（`FileBytes` 子块读）、A10（未初始化块读）、A16（闸门计数口径）。**不重做、不重新取证。**
- **A17 增量字节镜像：拆条**（DA176）。拆为两项：
  1. 「镜像更新语义」——结构变更后镜像路由与字节必须正确，已由 A04（镜像 build/reload）与 A12（结构操作）覆盖，不另计；
  2. 「增量 vs 全量 rebuild 的性能优化」——不是语义项，不属约束 5，不登记 §9.2；停车依据为 DA117/DA118（`GHIDRA_MIRROR_DEDUPE` 默认关、无提速），且其证据（40.3% 命中率）实为 `BufferFile::write_all` 载荷写入去重命中率、不是内存镜像增量收益，属证据错配，订正见 §5。
- **A18 `rebuild`**：**不能登记「终态留 Java」**（DA176）——终态归属登记为「产品内显式失败」，见 §1.3。
- **A19 字段键表（`key_type≠3`）**：**移出 LS-1 计数，归 `UC-C2`**（DA176）；能力已在 Rust，缺的是点查 ABI + 接线，残余与 G7 同片收口。
- **其余 LS 域阻塞项（53 条）**：`LS-2` 13、`LS-3` 13、`LS-4` 3、`LS-5a` 10、`LS-5b` 5、`LS-5c` 9；排在地基之后按盘点 §2.9 的依赖链接入。
- **开关去留与翻默认**：另立单（DA172 连带待办；盘点 §3 第 5 项）。

### 1.3 终态归属登记（约束 5；DA176 填入）

> 约束 5（`t1-target-spec.md:34`）要求：任何在 T1 阶段选择「先留 Java 实现、后补 Rust」的范围，必须在 §9.2 登记并给出终态归属。本节是 LS-1 在本规格中的登记面；全量登记面在 `t1-target-spec.md` §9.2「终态归属登记」。

| 项 | 原停车理由 | DA176 裁定 | 终态归属（产品行为） |
|---|---|---|---|
| A17 增量镜像 | DA117/DA118：40.3% 命中率无提速，开关默认关 | **拆条**、不登记、不阻塞（非语义项；证据错配已订正） | 非语义项，不适用约束 5；`gn_mem_reload` 全量重建为现状，增量镜像留作性能优化（若解冻另立单） |
| A18 `rebuild` | DA116：真实周期 0 调用，不实现内核 `rebuild` | 不能登记「终态留 Java」；判 **产品内显式失败** | 产品内 `DBHandle.rebuild` 与 `Table.rebuild` 显式失败（抛 `UnsupportedOperationException`，不降级到 Java 引擎）；`ConsistencyCheck` 脚本的 `isConsistent` 仍走内核 `gn_table_is_consistent`，不一致时报告「本构建不支持 rebuild」并停止、不提供 rebuild 分支；Java 引擎的 rebuild 只保留在测试树 oracle。**实施状态（2026-12-16，DA185）：未实施**——`Table.java:540`、`DBHandle.java:201`、`ConsistencyCheck.java:82` 三处均无显式失败守卫（HEAD `feae61c345`），登记为残余债务 **D8**（`../evidence/rust-core/ls1/CONTRACT.md` §4）；终态裁定不变 |
| A19 字段键表（`key_type≠3`） | DA115：收益 0.035% | **移出 LS-1 计数 → `UC-C2`**（归属错位；能力已在 Rust） | 终态归 `UC-C2`；G7 已交付字段键写形态，残余「点查 ABI + 接线」与 G7 同片收口 |
| A11 mapped 子块 | 语料 `mapped=0`（`mem-slice-on.json` observedSubTypes=2,4） | **进 T1 首版，两步**（DA176）：现在＝壳侧显式失败 + mapped=0 回归闸门；T1 收口前＝下沉内核 | 现在：`MemoryMapDB.createByteMappedBlock`/`createBitMappedBlock` 抛 `UnsupportedOperationException("T1: mapped sub-blocks are not supported in the product runtime (A11/U6)")`，`MemoryBlockDB` 单点读写抛 `MemoryAccessException("T1: mapped sub-block read|write is not served by the native memory runtime")`，内核 mapped span 仍 `-12`；闸门 `docs/programdb/tools/check-l1-mem-mapped-zero.ps1`；终态：`ByteMappingScheme` + 地址重入 + bit-mapped 逐位路径下沉内核（待排期） |

## 2 为什么是这一片

LS-1 的 9 条阻塞有一条共同的根：**块与地址的语义判断仍在 Java 壳**——块表行列义（A02）、地址→块（A03）、跨块读循环（A06）、结构操作（A12）、分层写（A09）、记录号（A13）、事件（A14/A15）、mapped 重入（A11）。地基 G1–G7 已把键分配器、事务/游标代际、事件产生与字段键写形态落进内核（`t1-foundation-spec.md` §3），LS-1 是第一个把「存储已就位 → 语义收口」连起来的 `LS` 片：后续 `LS-2`/`LS-3` 的地址与表语义直接复用 L3/L4（地址→块、跨块读循环）与 L2（块表行编解码）。

## 3 单元划分与依赖

| 单元 | 覆盖 | 内容 | 依赖 | 需 owner 先裁决 |
|---|---|---|---|---|
| **L1 G1 壳侧尾巴（A13 解除）** | A13 | 壳侧 `bind_master`/`alloc_key` 接线 + master 第 7 列（`maxKey`）双写定序；回滚后 key 复用语义挂 G2/G3（已关账）。判据：G1 已有 FFI 用例 + 一条 Java 端到端用例（bind → alloc → 写 → 存盘 → 重开 → 再 bind 读到同一 maxKey，且 master 行体长度不变） | G1、G2、G3（均已关账） | 已裁决（DA176；见 §6） |
| **L1 块表行与列义** | A02 | `Memory Blocks`（7 列 V3）/`Sub Memory Blocks`（6 列 V3）行写入与列编码：`createBlock`/`updateBlockRecord`/子块记录 CRUD、按 `maxSubBlockSize` 切子块、original/layered 链 ID 列落盘 | L1（键）、A01（已完成）、`UC-C1` | 否 |
| **L2 地址→块解析** | A03 | `getBlock(Address)` 命中集、`getKey` 键序、`allAddrSet` 视图、`invalidateCache(boolean all)` 唯一失效入口的时机（D1 的「块查找留 Java」作废） | A04（已完成） | 否 |
| **L3 跨块读取循环** | A06 | `getBytes(Address,…)` 逐块循环：null/未初始化（且非 mapped）静默 break、`AddressOverflowException` 亦 break、`numRead==0 && size>0` 抛 `MemoryAccessException` | L2、A05（已完成） | 否 |
| **L4 块结构操作** | A12 | `split`/`join`/`convertToInitialized`/`convertToUninitialized`/`removeBlock` 的行与字节重映射、子块合并条件、镜像更新；`initializeBlocks` 全量重建 | L1（L1 块表行）、L2、A04 | 否 |
| **L5 `FileBytes` 分层写** | A09 | 双链镜像（`original`/`layered`）ABI + `FileBytes` 分层写 + `maxBufferSize` 跨链切分；内核 `plan_write` 对 FileBytes 段的 `-12` 拒写语义保持 | A08（已完成）、L1（L1 块表行）、存储缺口（File Bytes 双链） | 否 |
| **L6 mapped 子块** | A11 | 两步（DA176）：**现在**——壳侧对 mapped 的创建/读写显式失败、不留 Java 语义，把「语料 mapped=0」固化成回归闸门，债务登记；**T1 收口前**——下沉 `ByteMappingScheme` 比例编码 + 地址重入 + bit-mapped 逐位路径（需扩 ABI） | L2、A05 | 已裁决（DA176；见 §6） |
| **L7 事件与字节变更** | A14、A15 | `MEMORY_BLOCK_*` 类型/顺序/参数（含 `fireBlockMoved` 实发 `JOINED` 的现网定调）；`fireBytesChanged` 打脏反汇编缓存与 `setChanged(MEMORY_BYTES_CHANGED)` 时机；读路径不加锁 | L4、A07 | 否 |

*> 注：L1 与 L2 的编号在本表按「L1 壳侧尾巴」= A13 解除、L1 块表行 = A02 出现重名风险——实际落地单元号以 `../STAGE-INDEX.md` 登记为准：**U0 = G1 壳侧尾巴（A13）；U1 = 块表行与列义（A02）；U2 = 地址→块解析（A03）；U3 = 跨块读取循环（A06）；U4 = 块结构操作（A12）；U5 = FileBytes 分层写（A09）；U6 = mapped 子块（A11）；U7 = 事件与字节变更（A14、A15）。**

**建议顺序（依赖序，不排期）**：U0 → U1 → U2 → U3；U1 → U4 → U7；U1 → U5；U2 → U6；U6 的「现在」一步（显式失败 + mapped=0 闸门）先于其它单元做。

## 4 出口判据（每个单元都必须满足）

1. **先红后绿**（契约 §1.2）：契约用例先失败、落地后转绿。
2. **可观察集**：该单元映射的 O 判据全绿——U0/U1 → O1/O2/O4；U2 → O2/O5；U3 → O2/O3；U4 → O1/O2/O6；U5 → O1/O2；U6 → O2/O3；U7 → O4/O6。
3. **不改 `.gbf` 字节布局**（规格 §1.1 硬约束 4）。需扩 ABI 一律 **append-only**（沿用既有结构与导出逐字节不变的纪律）。
4. **无 JVM 证据**：每单元至少一条不经 Java 的读取/执行用例，沿用 `dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1`。
5. **不得以 Java 侧实现充当产品能力**（DA172）：关开关回退只用于测试树对拍，不计入完成度。
6. **不翻任何开关默认**；开关去留与翻默认另立单。
7. **证据落盘**：`docs/programdb/evidence/rust-core/<unit>/CONTRACT.md`（契约 §7 第 5 条），记录搬运了什么、钉住哪些不变量、哪些未覆盖。
8. **终态归属登记**（约束 5）：本单元若选择「先留 Java、后补 Rust」，必须在本表 §1.3 与 `t1-target-spec.md` §9.2 有登记与终态归属；无登记不得开工。

## 5 与既有文档的关系

- **契约 §10.6**：本片对内核的接口义务条款（新增，随本规格落盘）。
- **`uc-c2-record-keys.md`**：§3 状态行与 §8 D1 行的阻塞点表述已按 DA176 订正（状态行：设计草案 → 已由 G1/G2/G3/G5/G6 关账；D1 阻塞点：master 表白名单排除 → 已解除，残余为壳侧 bind/alloc 接线 + master 第 7 列双写定序，独立小片）。
- **`t1-target-spec.md` §9.2**：新增「终态归属登记」类，逐项填入 A17/A18/A19（DA176）。
- **`../inventory/2026-12-14-ls1-memory.md`**：§3 三项已由 DA176 裁决，§6 计数按裁决改为 9 条阻塞（A11 进门）、待裁决 0 项；A17 拆条、A18/A19 终态登记照录。
- **盘点 §4 文档不一致登记**：继续沿用；本规格是这些冲突的现行口径，冲突项不再作为「待订正」在规格内重复。

## 6 需 owner 先裁决（阻塞对应单元）

> **状态（2026-12-14，DA176）**：LS-1 盘点 §3 三项**已全部裁决**，裁定结论见下表；U0/U6 的开工前置解除。

| # | 问题 | 阻塞单元 | 出处 | 裁定（DA176） |
|---|---|---|---|---|
| Q1 | A11 mapped 子块是否进 T1 首版范围 | U6 | 盘点 §3 第 1 项 | **进 T1 首版**，改判「T1 必迁」。两步：**现在**——壳侧对 mapped 创建/读写显式失败、不留 Java 语义，把「语料 mapped=0」固化成回归闸门，债务登记；**T1 收口前**——下沉 `ByteMappingScheme` 比例编码 + 地址重入 + bit-mapped 逐位路径，判据用现成 `ByteMappedMemoryBlockTest`（test.slow）+ 构造语料对拍，需扩 ABI；依赖 A03 与 A05 |
| Q2 | A17/A18/A19 三项「按收益停车」与约束 5 的冲突 | U0（A13 不带此项） | 盘点 §3 第 2 项 | **逐条登记**（§9.2 增设「终态归属登记」类）：**A17** 拆条、不登记 §9.2、不阻塞（非约束 5 冲突，证据错配已订正）；**A18** 不能登记「终态留 Java」，判**产品内显式失败**，同时定 `ConsistencyCheck` 脚本与 `DBHandle.rebuild` 在产品里的行为；**A19** 移出 LS-1 计数、归 `UC-C2`，残余与 G7 同片收口 |
| Q3 | A13 的跨域先后 | U0 | 盘点 §3 第 3 项 | 前两个子语义（分配、删除不回收）先由 G1 解除，第三个（回滚后 key 复用）挂 G2/G3；把壳侧 bind/alloc 接线 + master 第 7 列双写定序立成独立小片（G1 的壳侧尾巴），判据用 G1 已有 FFI 用例 + 一条 Java 端到端用例（bind → alloc → 写 → 存盘 → 重开 → 再 bind 读到同一 maxKey，且 master 行体长度不变）；同时订正 `uc-c2-record-keys.md` 状态行与 §8 D1 行 |

**已解除的开工限制**：U0–U7 现均可开工；顺序仍按 §3「U0 → U1 → U2 → U3；U1 → U4 → U7；U1 → U5；U2 → U6；U6 的『现在』一步先做」。

## 7 本规格自身的验收

- LS-1 内存域 9 条阻塞项**全部**有单元归属，无遗漏、无重复计入。
- 没有单元把已判 `R` 的项（A01/A04/A05/A07/A08/A10/A16）重新列为待做。
- 每个单元都能指到 O 判据、无 JVM 证据与 append-only ABI 三条硬要求。
- 终态归属登记（A17/A18/A19）逐条填齐，符合约束 5。
- 不含任何代码改动、开关默认改动、格式改动、发号或排期。

## 8 不动的东西

- 不改代码、不改任何开关默认、不改 `.gbf` 字节布局、不发号、不排期。
- 既有 `LS-n` 编号、`M1`→`M3` 阶段定义与各片的完成状态不变（`../STAGE-INDEX.md` §2 / §4.1）；本规格不改写任何片的完成状态。
- 各 `LS` 域的其余 53 条阻塞项不在本规格内，其顺序待本片收口后按盘点 §2.9 的依赖链排。

---

## 9 计量口径备注

本规格的「阻塞项」计数只按 `../inventory/2026-12-14-ls1-memory.md` §2 的**发行阻塞**表计算：A11 由 §3 待裁决改判进 §2 → 9 条；A17/A18/A19 按 DA176 分别拆条/终态登记/移出计数，不计入 9 条。
