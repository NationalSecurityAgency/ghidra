# ProgramDB Rust 内核边界契约（D 方案前置规范）

状态：生效（技术负责人拍板，2026-12-06）
> 本契约由 DA64 登记；单元编号统一写作 UC-C1…UC-C4（见 STAGE-INDEX.md）。
适用范围：把 ProgramDB 存储语义从 Java 迁入 `native/ghidra-native`（下称 L0）的全过程，以及与之配套的 Java 兼容壳（下称 L1）。
关系文档：`docs/programdb/g6-gate-redefinition-proposal.md`（度量口径）、`docs/programdb/evidence/l1-btree/zerocopy/20261206-zerocopy-probe/RESULT.md`（零拷贝实测）。

---

## 1. 硬性要求：与 Java 引擎兼容

### 1.1 兼容性的定义

**Java 引擎是规范。** L0 的每一次迁移都必须与 Java 引擎在「可观察集」上逐项等价：

| # | 可观察项 | 判定方式 |
|---|---|---|
| O1 | 文件字节 | 同输入、同操作序列（含中间 checkpoint 与 undo）产出的 `.prp`/`.gbf` **逐字节**相同 |
| O2 | API 返回内容与顺序 | 记录/键/行的返回值与**迭代顺序**逐条相同 |
| O3 | 异常类型与时机 | 同一非法输入在**同一步**抛出同类异常 |
| O4 | 版本与 undo 的可见效果 | checkpoint 边界、undo/redo 可见结果、`isChanged`/`hasUndo` 等状态相同 |
| O5 | 惰性 I/O 时机 | 何时触发磁盘读/写相同（影响失败注入与恢复行为） |

性能**不在**可观察集内，但受性能护栏约束（§6.5）。

### 1.2 判定与门槛

一个迁移单元只有在 O1–O5 全部通过、且契约用例**先红后绿**的情况下才算完成。任何一项不通过，该单元不得合入，也不得开下一个单元。

### 1.3 Java 引擎的定位：测试树内的 oracle（2026-12-14，DA172 修订）

Java 引擎保留，但**只存在于测试树，不进产品发行物**：

1. 它是差分 oracle（§6）；
2. ~~它是产品运行时的「兼容模式」（§4-D2）~~ —— 已作废：产品内不再有 Java 引擎可作兼容模式；
3. G6 的 OFF 基线依赖它（测试树内可用）。

原条款中「不得删除、不得降级为遗留代码」的**原意**（不得在没有替代 oracle 的情况下删除）继续有效；删除前提仍是用 §6 的契约测试替代其 oracle 角色并单独提案。

> **原文（2026-12-06）**：Java 引擎不得删除、不得降级为「遗留代码」：①它是差分 oracle（§6）；②它是产品运行时的「兼容模式」（§4-D2）；③G6 的 OFF 基线依赖它。「删除 Java 引擎」不在任何阶段的计划内；若将来考虑，前提是先把它的 oracle 角色用 §6 的契约测试替代，并单独提案。
>
> 修订理由（DA172，owner 裁定 oracle-only）：T1 终态是 Rust 拥有全部非 UI 语义、Java 只剩签名级薄壳；产品内保留第二套 Java 实现会让「一个语义两个真相」（§9 第 1 条）长期存在。`design/rust-engine-roadmap.md` §3 早已登记该冲突点（「走到 P 之后，Java 引擎的定位应改为测试树内的 oracle，可以不出现在产品发行物里」），本条即该次修订。

### 1.4 部署形态（终态）：引擎必须自足

最终目标（用户，2026-12-07）：**一个 Rust 版 Ghidra 引擎**，三种部署形态：

| # | 形态 | 阶段（DA72） | 宿主 | 兼容目标 |
|---|---|---|---|---|
| T1 | Rust 引擎 + Java 签名级镜像薄壳 | **过渡阶段（当前）** | Java 进程为主 | 原版 `GhidraScript` 与插件生态；**全部非 UI 语义在 Rust，Java 只保留签名与编组**（DA171 修订） |
| T2 | Rust 进程 + 内嵌 JVM | **最终目标** | Rust 进程为主 | 内嵌 JVM 仅用于跑 `GhidraScript`/兼容层 |
| T3 | 纯库 | **暂缓**（其「可打开原生库」的要求已并入 T2） | 无进程、无 JVM | 任意语言经 FFI/绑定调用 |

由此推出的硬约束（比 §1.1 更强，且**覆盖 §1 全文的解释口径**）：

1. **引擎自足**：任何正确性与持久化语义不得以「Java 侧在场」为前提。凡是今天由壳拥有的语义——记录号分配、游标失效、`schema_version` 校验、复合键比较——在终态都必须能在**没有 JVM** 的进程里正确工作。
2. **壳只做适配**：Java 层的角色从「拥有者」退化为「适配器 + oracle」。它仍是 oracle（§1.3），但不再是任何语义的唯一实现。
3. **形态可裁剪**：T3 不加载 JVM，故引擎 ABI 不得依赖 JVM、全局单例或 `Application`；句柄与回调必须自足。
4. **同一份库三种形态都能读写**：不得为形态差异引入格式分支（否则 O1 失效）。
5. **T1 不是终点**：把 T1 当作唯一目标会让「壳拥有」的语义被永久固化——这正是 §8 禁止清单里的「半混合」的变体。

**T1 只是过渡，终态是 T2**（DA72）：所以第 1 条「引擎自足」不是遥远的将来，而是终态本身的要求——差别只在 JVM 是否**始终在场**。若 JVM 只为跑脚本而存在，则引擎核心（打开库、读表、分析）必须无 JVM 也能工作。

现状与终态的差距逐条登记在 `design/uc-c2-record-keys.md` §8。

> **修订（2026-12-14，DA171）**：T1 行的兼容目标由「存储与核心逻辑在 Rust」改为「全部非 UI 语义在 Rust、Java 为签名级镜像薄壳」；T1→T2 的差异收敛为进程归属、JVM 生命周期、脚本宿主装载三项，语义零迁移。规格见 `design/t1-target-spec.md`（含 §9 裁决与未决）；该规格未决项裁决前，本节其余条款不变。
>
> **追加修订（2026-12-14，DA172）**：规格 §9.1 三项已裁决，其中「oracle-only」改写了 §1.3 与 §4-D1 / §4-D2；本节其余条款（引擎自足、壳只做适配、形态可裁剪、同一份库）不变。

---

## 2. 分层与所有权

| 层 | 拥有 | 不拥有 |
|---|---|---|
| **L0 Rust 内核** | ProgramDB 文件格式（`.prp`/`.gbf` 字节布局）、buffer manager、table storage、字段键表、索引页与 `AddressMapDB`、`ChainedBuffer`、undo journal、checkpoint、恢复 | Ghidra API 形状、Java 异常类型、Java 对象身份 |
| **L1 Java 壳** | `db.*` 公开类与接口、异常类型的对外表现、参数校验与适配、Ghidra 其余子系统的调用契约 | 存储语义、页字节推断、缓存策略 |

**判定规则**：答案取决于「文件里长什么样」或「顺序/版本/错误分类」→ L0；取决于「Java 调用方看到什么形状」→ L1。

> **修订（2026-12-14，DA171）**：本表只覆盖 L0/L1 存储面。T1 目标态把所有权扩展为四层（Rust 引擎 / Java 薄壳 / C++ 保持 / 数据），语义层与框架服务的归属判定规则见 `design/t1-target-spec.md` §3；owner 裁决该规格 §9 之前，本表不改。

### 2.1 单向边界规则

1. 语义只允许在 L0 增加。改 L1 语义须先提 RFC 并证明「这不是存储语义」。
2. L1 不得直读 `DataBuffer.data` 之类内部表示推断布局。现存 7 处直读 `.data` 记为待清偿债务，迁移对应结构时一并改为显式 API。
3. L1 不得把页指针/`MemorySegment` 存入长生命周期对象。唯一例外是零拷贝视图，规则见 §3.3。
4. L0 不得假设 Java 侧行为；只看 C ABI 入参出参，不回调 Java（无重入）。
5. 禁止用系统属性/开关切换**语义**；只允许切换**实现选择**，且切换后语义必须完全一致。

---

## 3. ABI 契约

### 3.1 句柄与版本

- 句柄一律 `u64` 不透明值，0 表示无效。
- `abi` 号（当前 `0x10000`）与 `ghidra.native.kernel.sha256`（build-id）双向校验；不匹配即拒绝启用该后端。
- 句柄单写者：跨线程共享由 L1 加锁，L0 内部用 per-handle 守卫。

### 3.2 错误分类（稳定，且与 Java 异常一一对应）

| L0 类别 | 语义 | L1 表现 |
|---|---|---|
| `invalid_argument` | 参数错（尺寸、越界、空指针） | `IllegalArgumentException` |
| `invalid_state` | 调用顺序错（视图未归还就 release/delete/dispose、id 正在视图中、pin 冲突） | `AssertException`（可重试） |
| `io` | 真实 I/O 失败或损坏 | `IOException`；仅损坏允许置粘性 `corruptedState` |
| `closed` | 句柄已 dispose | `ClosedException` |
| `unsupported` | 版本/abi 不匹配 | `IOException`，且后端不被启用 |
| `GN_E_SCHEMA_VERSION`（`-11`，专用错误码；G5/A09，DA175 登记） | schema 版本不匹配（判定在 adapter/壳侧；引擎只暴露存储的版本值，不改写 master 版本列） | `VersionException(gn_last_error)`；`isUpgradable` 由壳按 `OpenMode` 判定 |

规则：只有 `io` 允许把管理器置为不可恢复；参数错与顺序错必须保持管理器可用。

> **§3.3 第 4 条与本表的对应关系**：§3.3 第 4 条是壳层契约（客户端在换代后误用视图，属程序设计错误），
> 不是内核错误码映射路径；内核返回 `invalid_state` 时仍按本表映射为 `AssertException`（可重试）。

### 3.3 页视图契约（已实现，作为 D 的前置能力固化）

1. 视图由 `pin` 获得、由 `unpin(copied?, dirty, empty)` 归还；release/delete/dispose 路径对视图 id 一律拒绝（`invalid_state`，不置 corruption）。
2. 视图存续期间该页锁定：不可淘汰、不可移出、不可重分配；指针在 unpin 前稳定。
3. `getData()` 是唯一降级点：物化后视图仍「活着」（`hasView()==true`），归还时带字节回写一次。
4. 管理器换代（dispose/换 source file/恢复失败）前必须无未归还视图；换代后旧视图任何访问抛 `IllegalStateException`。
5. 视图与事务 pin 互斥：pin 被拒绝而非被吞；复用已回收 id 时必须先让位 pin。

### 3.4 链式缓冲句柄契约（C1 M1 内核半侧已实现）

1. `open` **可重入**：同一 `firstBufferId` 上的多个 Java `ChainedBuffer` 共享一个内核句柄，引用计数归零才摘表。排他会破坏 Java 现有的「编辑器 + 遍历器各持一个」用法。
2. 句柄缓存链的节点 id 表。任何使 buffer id 失效的操作（`undo`、`redo`、恢复导入的 `set_index_count`/`set_free_index_list`、`apply_recovery`）自增 `chained_epoch`，旧句柄下一次调用返回 `invalid_state`（`Chained buffer handle expired: <id>`）并**被移出表**，强制重开——绝不允许静默按旧表寻址。
3. 外部 `delete_buffer(id)` 定点失效：仅当被释放的 id 属于某打开句柄的链（首节点/数据节点/索引节点）时，该句柄过期；删除无关 id 不影响任何句柄。
4. `delete` 覆盖引用计数：链一旦删除对全体 owner 都不存在，其余 owner 下一次调用得到 `not open`。
5. Java 代理必须成对 `close`（`Cleaner` 或显式释放路径），漏关只会把句柄留到管理器 dispose，多关会让其他 owner 变成 `not open`。

### 3.5 数据契约

- 跨边界结构带显式 schema 与长度；禁止依赖结构体布局、禁止裸指针（视图指针例外）。
- 字节序：文件大端，边界按 schema 显式编码；L1 访问器语义与 Java 现行为逐位等价。

---

## 4. 已拍板的决定

### D1 后端不可用时：显式失败并报告（2026-12-14，DA172 修订；原口径为「默认降级到 Java 引擎」）

- 产品：DLL 缺失或 build-id 不匹配 → **不降级**（产品发行物不含 Java 引擎，§1.3），立即显式失败：`NativeAvailability`（`enabled/active/impl/reason`）+ 日志，调用方得到既有 Java 异常。
- 门禁与 CI：`-Dghidra.db.native.required=true` 时硬失败，避免「测的是 Java 却报绿」——不变。
- 理由：oracle-only 之后产品内无实现可降；静默换实现会把安装问题伪装成运行正常。

> **原文（2026-12-06）**：产品默认：DLL 缺失或 build-id 不匹配 → 按 Java 引擎运行，等同 OFF，并显式可见（`WARN` 日志 + `NativeAvailability` 状态查询）；门禁与 CI 加 `-Dghidra.db.native.required=true` 时硬失败。理由：Ghidra 面向最终用户，缺 DLL 直接崩会让安装问题变成产品不可用；但测试环境必须能区分「真跑 native」与「回退」。该「降级到 Java 引擎」的默认随 oracle-only（DA172）作废，测试树内仍可回退用于对拍。

### D2 Java 引擎的定位：测试树内的 oracle（2026-12-14，DA172 修订；原口径为「产品内兼容模式 + 永久测试 oracle」）

- Java 引擎只存在于测试树：差分 oracle、§6 的基准、G6 的 OFF 基线；**不进产品发行物**。
- 三个 `-Dghidra.db.native*.enabled` 开关在产品内不再表示「回退到 Java 实现」；其去留（删除或降级为测试树专用）以及当前默认关的片的翻默认，须在 T1 收口前**另立单**处置，本单不改代码、不改任何开关默认。
- 不得新增「混合模式」（部分结构 native、部分 Java 但共享文件写入），除非该结构已在 C1–C4 中完成迁移且契约测试通过——条款原文不变；oracle-only 之后该例外在产品内不再成立（产品内无 Java 实现可混），仅在测试树对拍时仍有意义。

> **原文（2026-12-06）**：Java 引擎的定位＝产品内「兼容模式」+ 永久测试 oracle；三个 `-Dghidra.db.native*.enabled` 保留，用于选择实现，不改变语义；不得新增混合模式。

### D3 错误码外露范围：不外露到插件层

- L0 错误码只在 L1 内翻译为 Java 异常；插件层看到的是既有 Java 异常类型。
- 诊断信息通过 `last_error()` 文本与 `NativeAvailability` 状态提供，不新增公共 API 面。

### D4 C1 的首个单元：`ChainedBuffer` 先行，随后 `AddressMapDB` 与索引页

- 理由：①页链语义面最小，逐字节比对最直接；②它是 C2 的前置（字段键表用 `ChainedBuffer` 存放溢出字段）；③它的失败模式是「读到错字节」，最容易用 golden 抓到。
- `AddressMapDB` 收益更大，但牵动地址空间语义，放在 C1 第二阶段。

---

## 5. 可观察行为清单（按单元）

| 级别 | 单元 | 必须钉死的不变量 | 契约用例形态 |
|---|---|---|---|
| C1 | `ChainedBuffer` | 页链拆分规则、`length()`、跨页拼接、跨页 `put/get` 边界、空缓冲 | 字节 golden + 边界用例表 |
| C1 | `AddressMapDB` / 索引页 | 地址→键映射结果、页内偏移、`getKey` 顺序 | 差分 trace（键序列逐条比较） |
| C2 | 字段键表 | 排序规则、迭代顺序、删除/复用、未定义键位置 | 差分 trace |
| C2 | record number 分配/回收 | 复用顺序、回收后可见性 | 差分 trace + 文件字节 |
| C3 | checkpoint / undo | **状态：DoD 已关闭（2026-12-08，DA84）**：`bmgr.rs` 的 `at_checkpoint`/`checkpoint`/`undo`/`redo`/`clear_checkpoints` 已落地并经 B1（DA53）逐字节 golden（含中间态）与 Java 对拍；证据 `evidence/rust-core/uc-c3/CONTRACT.md`。性能护栏（§7 第 4 项）未单独取证，G6 口径见 DA65。不变量：提交边界、undo 可见效果、锁计数交互 | 字节 golden（含中间态） |
| C4 | 恢复 / 崩溃一致性 | **状态：DoD 已关闭（2026-12-08，DA84）**：`ffi_recovery.rs` 的 `gn_recovery_*` 共 25 个导出 + 原生 `Bm` 恢复应用已落地；B2（DA54）G5 杀进程 10/10、语义对拍 8/8、86 exact；证据 `evidence/rust-core/uc-c4/CONTRACT.md`。`RecoveryMgr` 编排仍留 Java。不变量：恢复产出、粘性 corruption 的触发与解除 | 杀进程注入 + 字节比较 |
| LS | `LS-1` `program/database`（内存块字节与地址映射） | **状态：LS-1-M1 已交付**（2026-12-07，分支 `l1/mem`）：`getByte`/`getBytes` 读路径下沉 + `ghidra.db.nativeMem` 开关 + 回退计数；附带修复上游既有缺陷 `BitMappedSubMemoryBlock.getBytes` 的偏移错误一行；`M1c` 写路径差分与 `M2-lite` 双向读回已合入 master（`c135ceed55`）；**M3 已完成**（2026-12-08，DA79；`UC-C2` 已裁决，见 `design/uc-c2-record-keys.md`：D7 trace `3f59f73d11`、记录级差分 `3e3247d064`、双向读回 `dae1e289aa`、无 JVM 读库 `4bd99a58df`）。不变量：块字节的 clamp 与跨子块续读语义、地址→字节映射与 `getKey` 顺序（片内 `M1`/`M2` 分别钉死）；表行编码与迭代顺序留到 `M3` | 差分 trace + 字节 golden；形态见 `docs/programdb/design/l2-slice-memory.md` §4（O1–O5 逐条）、§7 |
| LS | `LS-3` `program/database.symbol.SymbolManager`（符号域） | **状态：`M1`/`M2` 已完成（2026-12-08，DA82）**：跨引擎读回与写后读回均逐字节一致（`Symbols` 五次观测同一摘要），`M3` 只剩债务记账（原生索引、`C2-b`、`UC-C5` → `T2` 前置）。范围 = `Symbols` / `Label History` / `Range Map - SCOPE ADDRESSES` / `Variable Storage` / `Equates` / `Equate References` 六张表（全分析语料实测均已由内核服务）+ `SymbolManager`/`NamespaceManager`/`VariableStorageManager`/`EquateManager` 与 `DbCache` 身份缓存。不变量：符号 id ↔ 行 key 的对应、`DbCache` 在写完成后的失效时机、改名/删除必须写 `Label History` | 差分 trace（D7 驱动）+ 记录级差分 + 无 JVM 读行；形态见 `docs/programdb/design/l2-slice-symbol-design.md` §5 |
| LS | `LS-2` `program/database/code`（Listing 记录） | **状态：已立项（2026-12-09，`DA90`；范围收窄，`Comment History` 出片为候选 `LS-2b`）；`M1` 只读投影已落地（2026-12-09，`l2/code`）；`M2` 行体编解码已关账（2026-12-11，`DA105`）；`M3` 已于 2026-12-11 关闭（`DA119`/`DA120`/`DA125`/`DA126`，见 §10.2.1；DA111「M2 停放」已被 DA127 作废）**
| LS | `LS-4` 索引表 + `File Bytes` 行（`STAGE-INDEX.md` §4 第 1 行） | **状态：已立项（2026-12-10，DA101）；`M1` 只读路径已验收（2026-12-10）；`M2` 有界区间/反向起点 2026-12-10 落地（DA104），写侧同停车（DA109）；`M3` 读侧 2026-12-11 收口（DA110，写留 Java 仅初始化期）**：范围 = `ADDRESS MAP`（V1）行 + `File Bytes`（V0）行 + 45 张 `0x33`/`0x34` 索引 backing table 的**读**；**阻塞在存储侧**——内核 `reader_can_open` 要求 `key_type == 3`，npp 工程 100 张表里 51 张打不开（其中 46 张是索引表：`0x33`×37、`0x34`×8、`0x36`×1）。**（订正 2026-12-14，DA173：本句已被 §10.1 第 5 条落地取代——`key_shape` 判定后 100 张表全部 `reader=ok`、34 张非空索引表逐字节对拍 PASS；原文保留作立项期记录，依据 `docs/programdb/inventory/2026-12-14-SUMMARY.md` §4 第 3 行。）**不变量：两表摘要逐字节相同、索引字段流/主键流顺序与 `db.IndexTable` 一致、`getBaseAddresses(false)` 的 `recordCount` 语义、两 id 数组保序 | 差分 trace（键序列逐条） + 双引擎 `dbdump --digest`（两语料 n≥8）；形态见 `docs/programdb/design/l2-slice-index-filebytes.md` §4 |
| LS | `LS-5a` DataType 脊梁（`program.database.data` a 子拆分；`STAGE-INDEX.md` §4 第 4 行） | **状态：已立项（2026-12-13，DA157；a 脊梁先行，b 叶类型/c 签名簇后续各自发号）；M1 骨架 DA160、删除收紧 DA161/DA162、五表编解码 DA163/DA164、M3 出口五条全绿 DA165（DT 开关默认关，翻默认另立单待裁决）；七项待勘定全关账（DA159/DA161/DA162，片设计 §8）；LS-5b 叶类型子片已发号立项（DA167，2026-12-14，见下行）**：范围 = 脊梁六表（Composite/Component/`DT_PARENT_CHILD`/Categories/Archive IDs/版本表）行体编解码 + datatype_id 分配/解析归属 + 跨片拒绝删除契约。片设计 `docs/programdb/design/l2-slice-datatype-design.md`，摸底底稿 `docs/programdb/design/l2-slice-datatype.md`。不变量见 §10.3 | 差分 trace（键序列逐条） + 逐表 digest 差分对（两语料）+ 无 JVM 读回逐字节相同；形态见片设计 §5 |
| LS | `LS-5b` DataType 叶类型（`program.database.data` b 子拆分；`STAGE-INDEX.md` §4 第 4 行） | **状态：已立项（2026-12-14，DA167；片设计 `docs/programdb/design/l2-slice-datatype-leaf-design.md` + 契约 §10.4 落盘）；M1/M2/M3 已关账（DA168/DA169，出口判据五条全绿）；Typedefs 两语料零行按兜底口径处理（片设计 §8 第 1 项，`DataTypeLeafAdapterOracleTest` 双引擎 4/4 绿）；独立回退开关 `nativeDataTypeLeafRowCodec` 默认关（M2 已落地），与 DT 脊梁开关互不牵连，翻默认另立单待裁决**：范围 = 叶类型六表（Typedef/Pointer/Array/Enum/Enum Values/Built-in）行体编解码 + 叶内四引用列归属；跨片拒绝/替换契约直接继承 §10.3，叶内级联 M1 勘定（片设计 §8 第 3 项）。不变量见 §10.4 | 差分 trace（键序列逐条） + 逐表 digest 差分对（五表两语料 + Typedefs 兜底口径）+ 无 JVM 读回逐字节相同；形态见片设计 §5 |
| LS | `LS-5c` DataType 签名簇（`program.database.data` c 子拆分；`STAGE-INDEX.md` §4 第 4 行） | **状态：已立项（2026-12-14，DA170；片设计 `docs/programdb/design/l2-slice-datatype-signature-design.md` + 契约 §10.5 落盘）；M0 内核前置已完成（非长键表读对取证双语料 PASS，2026-12-14）；M1/M2/M3 未开工；三表两语料 `-noanalysis` 基线均 0 行，行编解码须兜底构造负载（片设计 §5 第 2 条/§7）**：范围 = `Function Definitions`/`Function Parameters`/`Calling Conventions` 三表行体编解码 + `Call Conv ID` 跨表引用口径 + 单字节键编码。不变量见 §10.5 | 差分 trace（键序列逐条） + 三表构造负载 digest 差分对 + 无 JVM 读回逐字节相同；形态见片设计 §5 |

> **`UC-*` 是内核单元，`LS-*` 是业务切片，两者不互替**：上表前 6 行的 `UC-C1`…`UC-C4` 是 L0 内核的迁移单元（按存储结构切，
> 用例见 §6）；末四行 `LS-1`/`LS-3`/`LS-2`/`LS-4` 是 L2 的业务切片编号（按业务域切，编号体系见 `STAGE-INDEX.md` §2 与 §4.1，DA67），
> 一个 LS 片内部再分 `M1`→`M2`→`M3`，并会同时用到多个 UC 单元。引用时不得互相代替。

> **UC-C2 的设计正文**：docs/programdb/design/uc-c2-record-keys.md（DA69）：记录号仍归 Java、删除不回收、字段键表不迁移、schema_version 暂不校验、差分 trace 记事件而非字节。UC-C2 是 LS-1-M3 的硬前置。

> **任何 LS 片的 O1–O5 解释写在片设计文档里，不在本契约里逐片复制。** 上表对 `LS-*` 只登记编号与当前状态，
> 不构成本契约对 L2 的条款覆盖（L2 条款是否写入本契约，仍按 `STAGE-INDEX.md` §5① 判定）；
> 片内对 §1.1 的逐条解释与验收以片设计文档为准（`LS-1` 见 `docs/programdb/design/l2-slice-memory.md` §4）。

> **更新（DA67 追记）**：本表末行状态原为「**状态：M1 骨架已落、未接线**（2026-12-06）」。
> 用户改口径「L2 先摸底，不着急动手」、实施者已回退骨架（`MemoryBlockDB.java` 已 `git checkout --`、`NativeMemoryBackend.java` 已删除），
> 故改为「状态：已立项、摸底中（代码零改动）」。原句保留于此以便取证。

---

## 6. 差分测试矩阵（合入门槛）

1. **逐字节 golden**：同输入 + 同操作序列（含中间 checkpoint、undo），两引擎产出的 `.prp`/`.gbf` 完全相同。
2. **差分 trace**：同一操作脚本在两引擎上执行，逐条比较返回值、异常类型、迭代顺序、键序列；任一差异即失败。
3. **恢复一致性**：「写到一半杀进程」，两引擎恢复结果逐字节比较。
4. **异常分类对照表**：L0 每个错误码 ↔ L1 异常 ↔ 触发条件，作为**可执行用例**，不是文档。
5. **性能护栏**：每次迁移后 ON/OFF import 比值不得回退超过阈值。当前探针口径（notepad++ 全分析）ON/OFF ≈ 1.05–1.09×；单元迁移后该比值不得高于基线 +0.02，或该单元不算完成。

---

## 7. 单元完成定义（DoD）

1. §6 的 1–4 全绿，且用例先红后绿；
2. diff 中无 L1 语义新增；
3. 错误分类未变（§3.2 对照表用例通过）；
4. 性能护栏通过（§6.5）；
5. 独立 PR + `docs/programdb/evidence/rust-core/<unit>/CONTRACT.md`：记录搬运了什么、钉住了哪些不变量、哪些未覆盖。

---

## 8. 禁止清单

- 在 L1 补语义、双写、把缓存回迁到壳（E 方案）；
- 用开关切换语义；
- 以「兼容」为名在壳里复制一份 Rust 已实现的行为；
- 没有差分 oracle 就搬 C2 以上单元；
- 把未归还视图交给 dispose 并静默清场；
- 新增「部分 native、部分 Java 但共享文件写入」的混合模式。

---

## 9. 已知风险（迁移期间需持续评估）

1. **一个语义两个真相**：迁移单元在 native 落地后，Java 侧仍保留旧实现作为 oracle，必须保证「产物开关」只影响被测实现，不影响落盘内容。
2. **壳的并发过渡态**：`doSetSourceFile` 一类换源操作在守卫后仍可能与并发 `BufferMgr` 调用交错（TOCTOU），需引入 opened→new 过渡态或把守卫移入 `nativeMgr` 锁内。
3. **脏页遇顶层 checkpoint 静默新建节点**：语义上等价，但会让 undo 链更长；迁移 `UC-C3` 时必须与原实现逐字节比对——**该项已在 B1（DA53）完成并关账（DA84，证据 `evidence/rust-core/uc-c3/CONTRACT.md`）；如将来再变更 C3，本约束继续有效**。
4. **pin 上限缩小时无淘汰推进**：若 C2 依赖 pin 收缩即时释放，需要单独修正并加用例。

---

## 10. L2 条款（业务切片对内核的接口义务）

本节起，L2 切片若要动内核侧，必须在此登记**该片对内核的接口义务**（`STAGE-INDEX.md` §3 第 4 条
的「契约 L2 条款」即指本节）。条款只写义务与不变量，不写实现方案；实现方案在片设计文档里。

共同的不变量（对每一片 L2 都成立，不必逐片重复）：

1. **不改 `.gbf` 字节布局**；关掉该片开关后，产物必须能被纯 Java 引擎直接打开。
2. **不改事件面**：`ProgramEvent` / `DomainObjectEvent` 的发出仍由 Java 侧负责；内核只回报「改了什么」。
   > **订正（2026-12-14，DA174；Q1 已裁）**：按 DA171 §5.3 与「事件严格逐事件顺序」裁决，事件的产生规则、类型、顺序与参数归 Rust，Java 侧只做派发；内核向壳回报的「改了什么」是派发输入，不再是事件面的归属声明。原文其余部分保留。
3. **不引入第二条写者**：任何「部分 native、部分 Java 共享文件写入」的混合模式仍然禁止（§8）。
4. **降级必须可观察**：内核侧不可用时按 D1 降级并显式报告，门禁内硬失败。

> **注（2026-12-14，DA172）**：D1 修订后产品内不再降级到 Java 引擎（改为显式失败）；本节及各 §10.x 的「回退」条款自此指**测试树内的对拍回退**（关开关后由 Java 路径产出对照产物），不再构成产品运行时的降级路径。

### 10.1 `LS-4`：索引表 + `File Bytes` 行

片设计：`design/l2-slice-index-filebytes.md`。

**内核必须提供**

1. **地址键范围流（两种，不能合并成一种）**：
   1. **索引流**：给定调用方表的索引列与 `[minKey, maxKey]` 区间、排序方向，返回
      `(indexValue, primaryKey)` 有序二元组流。它读的是 **索引 backing table**（key 类型
      `0x33`/`0x34`/`0x36`，即低半字节=索引列类型、高半字节=主键类型的复合编码），
      **不是** `ADDRESS MAP`，**也不是**主表记录。
   2. **主表键流**：给定主表 `[minKey, maxKey]` 与方向，返回主键流或记录流；空区间边界由
      `firstKeyInRange`/`lastKeyInRange` **探针**回答，不得为判空而先开游标。
   两种流都不得要求调用方持有全量键集合；分页/租约语义与 `CC-C1` 的只读游标一致。
2. **`Address Map` 行的读/写原语**：行 = `(Space Name, Segment, Deleted)`，
   键编码 `(spaceId << ADDR_OFFSET_SIZE) | segment`；「已删除空间」的命名规则（`Deleted_<name>[_<segment>]`）
   属**语义层**，内核只保证三个字段的原值往返。
3. **`File Bytes` 行的读/写原语**：行 = `(Filename, Offset, Size, Chain Buffer IDs[], Layered Chain Buffer IDs[])`；
   两个 id 数组必须保序往返（顺序即字节顺序）。
4. **缓存失效信号**：`Address Map` 的表级 `recordCount` 变化必须可被 Java 侧观察到，
   以维持 `getBaseAddresses(forceRead=false)` 的现有语义（现行 `gn_table_get_statistics` 只给
   node/buffer 计数，没有行数）。
   **形态已定（2026-12-09 追加，用户选 b）**：新增结构 `gn_table_shape`（五个节点计数字段 + `int64_t record_count`）
   与新增导出 `gn_table_get_shape`；`gn_table_statistics` 及其结构体**逐字节不变**（append-only ABI）。
   义务：①`record_count` 是**行数**（Java `Table.getRecordCount()` 的口径），不是叶子数；②每次调用反映
   调用时刻的已提交状态（树不存行计数器，实现是叶子全遍历，代价 O(行数)，与既有 `statistics` 一次遍历同时给出）；
   ③行内增删（同叶子内）也必须让该数变化 —— 这是它区别于 `record_node_count` 的唯一理由。
5. **索引 backing table 的 reader**（2026-12-09 追加，`LS-4` 与 `LS-3` 共用前置）：
   必须能打开 key 类型 `0x33`/`0x34`/`0x36` 的表并读其 `(indexValue, primaryKey)` 流；
   现行 `reader_can_open` 要求 `key_type == 3`，npp `-noanalysis` 工程 100 张表里 51 张因此打不开，
   其中 46 张是索引表（`0x33`×37、`0x34`×8、`0x36`×1）。列序与 `db.IndexField`/`LegacyIndexField`
   编码必须逐字节一致。
   **落地（2026-12-09，`LS-4` `M1`）**：`reader_can_open` 改由 `fieldkey::key_shape` 按 `key_type` 判定，
   100 张表全部 `reader=ok`：46 张索引表之外，`0x00`（`ByteField` 键，1 张）与 `0x04`（`StringField` 键，4 张：
   `Program`/`DataTypeManager`/`Properties`/`Property Table`）也已能按原始字节读——但这 5 张**没有**进对拍，
   「能读」不等于「读对了」；其中 `0x00` 那张（`Calling Conventions`）已于 2026-12-14 补齐对拍口径并双语料 PASS
   （`LS-5c` `M0`，DA170，§10.5），余下 4 张 `0x04` 已于 2026-12-15 补齐逐字节对拍——非空 3 张 PASS（`Properties` 0 行无正证据除外），oracle 见 `evidence/ls4-a18/20261215-rawtable/`（`TableRawRowDigest.java` 已修 StringField 键为 BE4 前缀 + UTF-8）。`0x05`（`BinaryField` 键）之类的键仍按 `GN_E_ILLEGAL_ARG` 拒绝，不硬解。
   npp 基线库的非空索引表 34 张（`0x33`×26、`0x34`×7、`0x36`×1）与 Java 逐字节对拍 PASS，
   90,007 个索引键的键摘要一致；证据 `docs/programdb/evidence/ls4-m1/20261209-rawkey-oracle/npp-java-oracle/`。

6. **只读字节键遍历**（2026-12-09 追加，`LS-4` `M1` 已实现）：新增 `gn_table_raw_iter_open` 与
   `gn_table_raw_iter_next_page`（游标仍由既有 `gn_table_iter_close` 关闭）。键是 backing table 页上的
   **不透明字节串**（`IndexField` 编码原样，`uint32` 长度前缀 + 字节），体是记录字节，全部大端；
   分页是两阶段的：一个条目装不下时什么都不写，`*out_bytes` 报该条尺寸并返回 `GN_E_BUFFER_TOO_SMALL`，
   放大页后重试看到同一条。long-key 入口对非 long 键表一律 `GN_E_ILLEGAL_ARG`，判定只在统一入口做，
   不允许各入口自行解释键宽。**非 long 键的写路径仍不支持**：写仍只走 Java `BTree`；本条只承诺
   「读回来的字节与库里的字节相同」，不承诺内核理解索引语义（排序规则、`IndexField` 截断、
   `LegacyIndexField` 变体都留在 Java）。

7. **原始键反向迭代与范围定位**（2026-12-10 追加，`LS-4` `M1` 已实现）：在第 6 条之上补两个入口 ——
   `gn_table_raw_iter_open_reverse(table, out_cursor)` 与
   `gn_table_raw_iter_open_range(table, min, min_len, min_flags, max, max_len, max_flags, direction, out_cursor)`，
   `flags` 取 `0=无该边界 / 1=含 / 2=不含`；`direction` 必须与该游标自身方向一致（对前向游标传 `1`
   返回 `GN_E_ILLEGAL_ARG`），不允许方向错位静默走反；关闭口仍只有 `gn_table_iter_close`。
   义务：①区间定位是**树的定位**（从根按分隔键二分下降，反向取最右子，进叶后再二分起点），
   不是整叶扫描；②空区间或越界区间立即 `GN_E_EXHAUSTED`，不读叶；③同一游标多次 `next_page`
   跨叶连续、不重不漏；④**只对定长键开放**：变长键（`0x04`/`0x34` 之类）带边界即 `GN_E_ILLEGAL_ARG`。


**2026-12-10 第三轮追加**：数值边界改由内核换算，`LS-4` `M1` 因此不再收窄到无界扫描。
`KeyOrder::Signed` 对 `0x03`/`0x33`（`LongField` 索引）家族翻转首字节符号位，其余字节无符号比较，
即二补码数值序的单调变换；`min`/`max` 边界由 Java 的 `NativeIndexFieldIterator.bounds` 换算成一条
字节边界（下界取最小主键、上界取最大主键的编码，主键极值必须用 `Field.setBinaryData` 造，不能用
整数常量）。仍回 Java 的只有 `startField`（位置不是边界）与 `before=false`（反向起点）。
残留口径（`M2`）：`compare_keys` 只翻转首个键字节，复合键里主键分量仍按无符号字节序 —— 主键为正时
与 Java 一致，主键为负且并列时必须逐分量翻转符号位或改由 Java 传比较器。
   禁令对照：边界比较是**字节序**，内核仍不理解 `Field.compareTo` 的数值语义 —— 索引表里 `LongField`
   的负值按朴素补码编码（`LongField.java:174-179`），字节序与数值序相反，因此需要数值序边界的地方
   一律由 Java 侧换算或直接退回 Java（`LS-4` 行流只服务无界前向扫描的理由，见第 8 条）。
**2026-12-10 第四轮追加（`D8` 兑现 + `M2` 有界/反向）**：`KeyOrder` 改为**逐分量**符号感知 ——
`0x03`→`[(8,有符号)]`、`0x33`→`[(8,有符号),(8,有符号)]`、`0x36`→`[(1,无符号),(8,有符号)]`、
`0x00`→`[(1,无符号)]`，其余键型退回无符号比较。起点语义同时进了 Java 侧：
`NativeIndexFieldIterator` 在**尚未发出任何行**时，对「起始端」那一侧报 false ——
`before=true` 的 `hasPrevious()`、`before=false` 的 `hasNext()` —— 因为
`AddressIndexKeyIterator.hasNext()` 推进 keyRange 时用 `if (it.hasPrevious()) { it.previous(); }`
把游标摆到区间首行之前；缺了这条语义，每个 keyRange 都会被吃掉最后一行并从此返回空流。
换向的实现是「以最后发出的键为**排他锚点**重开游标」，因此**会重发中间行**（`servedRows` 可明显大于行数，
并计 `turnarounds`）——本迭代器不是可随机游走的全序游标，调用方只应单向消费。
`startField` 仍留 Java（带 `startField` 的 `indexFieldIterator` 重载全仓无调用点，见片设计 §4.1「不迁移」）；变长索引（`0x34`）**两侧同拒** —— `FieldIndexTable.java:252-254`/`:301-303` 自身抛 `UnsupportedOperationException`，内核不迁，迁了即超出 Java 语义。

8. **Java 侧行流开关**（2026-12-10 追加，`LS-4` `M1`）：属性 `ghidra.db.nativeL2IndexRow.enabled`
   （2026-12-13 DA158 翻默认后默认开，进程内一次性读取）；开时 `db.FieldIndexTable` 的三个 `indexIterator` 重载先试内核，
   **变长索引（`0x34`）与 `start` 起点**记 `unsupportedIterators` 后回 Java（`0x34` 与 Java 同拒）；`min`/`max` 边界与 `before=false` 的反向起点自 2026-12-10 起由内核区间游标服务。
   计数义务：`servedRows`（内核给出的索引项）、`unsupportedIterators`、`fallbackWarnings`（开关开却回退，
   门禁要求为 0）、`deleteRefused`。原生行流**只读**：`delete()` 记 `deleteRefused` 后抛
   `UnsupportedOperationException`；反向遍历（`hasPrevious`/`previous`）自 `M2` 起由内核服务（换向实现见 2026-12-10 第四轮追加），
   Java 侧不再抛 `UnsupportedOperationException`；`delete()` 仍只读并计 `deleteRefused`。

**内核不得**

1. 自行构造/解析 `Address` 对象（`AddressFactory` 归 Java）；
2. 自行合并或拆分 `Chain Buffer IDs` 与 `Layered Chain Buffer IDs`（层化是语义决策，不是存储优化）；
3. 对该片两表发事件（**2026-12-15 订正**：按 §10 共同不变量 2 的 2026-12-14 DA174 订正，事件的产生规则、类型、顺序与参数归 Rust、Java 侧只做派发；本句为 2026-12-09 旧口径，现行语义以 DA174 为准）。
4. 复制 `AddressMapDB` 的地址键算术（`encodeRelative`/`encodeAbsolute`/`getBaseAddressIndex`/
   `getKeyRanges` 的归一化与合成）——2026-12-09 裁定：这些留在 Java，内核只做行与流；
   否则会出现第二套地址语义。

**验收口径**：片设计 §4 的 `M1`/`M2`/`M3` 判据；其中「双引擎 `dbdump --digest` 两表摘要一致」
是 `M1` 的硬门槛（复用 DA82 工具链）。

**前置依赖（2026-12-09 勘定，DA89 / `l2/mem` 的 `DA-待定 mem-row1`）**：上面第 1 条只对**主表主键流**成立。
凡走二级索引的行流（索引 backing table，键类型 `0x33`/`0x34`/`0x36`）在当期内核里**是待建能力、不是既有
能力**——`native_reader.rs:125-129` 只接受 `key_type == 3`，两语料实测 46/50 张索引表 `reader=unsupported`。
本片因此卡在前置①（索引页读路径）；补法见片设计 §8，**不属本片范围、可独立立项**。

### 10.2 `LS-2`：`program/database/code`（Listing 记录）

片设计：`design/l2-slice-code.md`。状态：**已立项（2026-12-09，`DA90`，范围收窄）**——`Comment History` 出片为候选 `LS-2b`；条款本身由 `DA96`（原 `l2/code` 分支 `DA-待定`）
裁定，`DA90` 裁定的是立项范围。

**范围（内核可以拿走的）**

1. 五张表的行读写原语：`Instructions`（`Proto ID` int、`Flags` byte）、`Data`（`Data Type ID` long）、
   `Comments`（5 × String）、`Prototypes`（`Bytes` binary、`Address` long、
   `InDelaySlot` bool）、`ContextTable`（按需存在）。
   **2026-12-11 修订（DA119/DA120）**：`Comment History` 由 owner 裁定**本片不做**（与事务/edit 日志
   共享同一份真相）；其余五表的**行体编解码**已归内核，见本节末「落地状态」。**本片口径为五表**；
   下文判据与回退中的「六表」为立项时（2026-12-09）原始口径，已按相同收窄规则读作「本片五表」
   （`Comment History` 的行数/内容基线由候选 `LS-2b` 认领，不在本片等价判据内）。
2. 地址 → 记录键的编解码原语：**与 §10.1 第 2 条是同一个原语**，本片不另立一套。
3. 表内迭代顺序：按记录键序，不得依赖 `CodeUnitCache` 的加载顺序。
4. 变更回报三件（added / removed / replaced）：`CodeManager` 现有 6 处 `ProgramEvent.CODE_*`
   发点（`CodeManager.java`：`CODE_ADDED` ×3、`CODE_REMOVED` ×2、`CODE_REPLACED` ×1）
   仍由 Java 发，内核只回报「哪一行变了」（**2026-12-15 订正**：按 §10 共同不变量 2 的 2026-12-14 DA174 订正，事件的产生规则、类型、顺序与参数归 Rust、Java 侧只做派发；本句为 2026-12-09 旧口径，现行语义以 DA174 为准。§10.2 不变量 1「不持有/不构造/不缓存 CodeUnit」仍成立：详情只带键/打包地址，对象由 Java 壳构造。）。

**不变量（内核不得越界）**

1. 不持有、不构造、不缓存 `CodeUnit` / `Instruction` / `Data` 对象；`CodeUnitCache` 的语义留 `CodeManager`。
2. 不解释 `Proto ID` 与 `Data Type ID` 两个外键：跨表（`Prototypes.Keys`）与跨管理器
   （`DataTypeManager`）的语义归 Java。
3. 不做注释历史的文本差分（`StringDiff` / `StringDiffUtils` 留 Java）；内核只做 5 列的行往返
   （7 列注释历史出片至候选 `LS-2b`，不在本片内核义务内）。
4. 不替 Java 决定 `ContextTable` 是否存在：该表按需 `createTable`，存在与否是 Java 侧语义。

**证据口径（这是本片唯一可判的口径）**

1. 门槛 = **`-noanalysis` 基线等价**：同语料 `-import -noanalysis` 后，本片五表逐表行数与逐行内容
   两腿（L2 前后 / ON-OFF）完全一致；引用 datatype 记录键的 `Data` 按 DA86 的**名字级**比较，
   不做字节级比较。（`Comment History` 行数/内容基线由候选 `LS-2b` 认领，不在本片判据内；
   M3 双语料 -noanalysis 基线在 M3 开关组合下重跑的证据见 `evidence/l2-code/`，基线行数以
   `tools/compare-code-rows.ps1` 的期望值钉死为准。）
2. 记录级双向互读：`(地址键, 解析后的 Proto 名 / Data Type 名, Flags, 5 列注释)` 逐字段相等。
3. **全分析口径不作判据**：8 轮里 2 轮偏离（`instructions` +10,515 / −403，`functions` 恒 8,811），
   偏离不走异常路径，日志级 `ConcurrentModificationException` 8/8 为 0 次 —— 故「日志无异常」是**假绿**，
   只能作为失败形态随片上报（`k/n 轮偏离 {instructions ±N}`），不得写进门槛。

**停车条件**

1. `-noanalysis` 基线出现任何一项不等 ⇒ 停；先回退开关再定位，不得带着红基线扩片。
2. 全分析偏离落在本片自己的表（`Instructions` / `Data` / `Comments`）⇒ 停；落在
   `symbols` / `references` 属已知的分析顺序效应（`DecompilerSwitchAnalyzer` 的 switch 恢复），可继续。
3. 新语料出现 `ContextTable` ⇒ 停并复核：该表在本语料不存在，说明上下文覆盖路径从未被测过。
4. 记录键编号随引擎变化 ⇒ 停并先按 DA88 的查法定位（`HashMap<无 hashCode 对象,…>` 的迭代序
   泄漏成持久化编号），不得把它当成本片实现错误。

**回退**

开关 `-Dghidra.db.nativeTable.enabled=false`（表存储面）、`-Dghidra.db.nativeCodeRowCodec.enabled=false`
（行编解码面）、`-Dghidra.db.nativeCode.enabled=false`（M3 投影面）三开关独立回退到 Java 路径。依据 §10 共同不变量第 1 条：
本片不改 `.gbf` 字节布局（本片五表 schema 与列类型不动），故回退后产物仍可被纯 Java 引擎打开；
回退路径自证 = 关开关重跑上述 `-noanalysis` 基线等价。

### 10.2.1 `LS-2` 落地状态（2026-12-11，DA119/DA120）

**行体所有权（已落地）**

1. 五张表（`Instructions`/`Data`/`Comments`/`Prototypes`/`ContextTable`）的行体编码与解码各有**唯一**
   实现（`native/ghidra-native/src/db/code.rs`）；Java 侧 `db.NativeCodeRowCodec` 只按 `Schema` 列序搬运
   字段值，不知道字节布局。
2. 接入点唯一：`NativeTableStorage.put` 的 `rowCodec.encode` 与四个解码点共用的 `decodeBody`；
   Java `DBRecordCodec` 仍是唯一兜底。写仍只有 `Table.putRecord → putNativeRecord → gn_table_put`。
3. ABI：`gn_code_*` 在 M1 的 24 个导出之上追加 6 个行编解码导出（DA119）与 4 个
   `Prototypes`/`ContextTable` 导出（DA120），头文件 **34 声明 = 34 导出**；`gn_code_*_put/delete` 恒为 0。
4. 开关：`-Dghidra.db.nativeCodeRowCodec.enabled`（2026-12-13 DA158 翻默认后默认开）。关闭时 `rowCodec == null`，
   五表全部回 `DBRecordCodec`，字节不变。
5. 键分配**不属内核义务**：`Table.getKey() = TableRecord.maxKey + 1`，`putNativeRecord` 维护同一笔账；
   内核不得引出第二个分配器（门禁 `rowcodec-key-allocation-single`）。（**2026-12-15 订正**：G1/U0 已落地，记录键分配归内核 `gn_table_alloc_key`/`gn_table_key_state`/`gn_table_bind_master`，高水位来自 master 行 col7；Java `Table.getKey()` 只是壳侧调用与镜像；本句为 2026-12-09 旧口径。）

**仍待内核交付（不属已落地条款）**

1. 地址键编解码（M3-5）已由 DA123 裁决**取消出片**（选项 B）：地址键算术继续且唯一由 Java
   `AddressMapDB` 实现，§10.1-4 不修订，不建 `gn_mem_key_*`；不计入本片未完成项。
2. 三路归并（M3-6）已按 DA123 的 C 路线完成（DA126）：投影（DA125）+ `gn_code_unit_merge_page`
   三路起始行合并，地址行走与对象创建留 Java；反向/多区间走旧合并整条回退。
   `memoryChanged` 失效契约（M3-7）已按 DA124 收口为「入口留 Java」。
3. `Property Map - Lengths` 已由 owner 移出本片（多消费者共享属性表，独立切片）。
4. 交叉打开矩阵与旧工程开/存/重开（M3-10）是验收证据，不是内核能力；已完成（DA121，
   `evidence/l2-code/20261211-code-m3-10/`）。

### 10.3 `LS-5a`：DataType 脊梁（`program.database.data` a 子拆分）

片设计：`design/l2-slice-datatype-design.md`。状态：**已立项（2026-12-13，DA157）**；
用户裁定三子片分开立项（a 脊梁先行、b 叶类型与 c 签名簇后续各自发号），跨片删除策略取「拒绝删除」。
`LS-5` 登记于 DA148；本节只覆盖 a 子拆分六表，b/c 不在本节义务内、后续各立 §10.x 条款。

**范围（内核可以拿走的）**

1. 脊梁长键五表的行读写原语（行数取自 npp `-noanalysis` 基线，`evidence/l2-mem/20261209-n8/npp-n9/tables.txt:39-76`）：
   `Composite Data Types`（13 列，`CompositeDBAdapterV5V6.java:58-65`，ver 6）、
   `Component Data Types`（7 列，`ComponentDBAdapterV0.java:33-41`）、
   `DT_PARENT_CHILD`（Parent/Child 均 Long，`ParentChildDBAdapterV0.java:36-38,56`）、
   `Categories`（2 列，`CategoryDBAdapterV0.java:31-33`，根类别固定 0）、
   `Data Type Archive IDs`（5 列，`SourceArchiveAdapterV0.java:40-43`）。物理主表共 19 张的口径在片设计 §1，本片取其中六张（含版本表）。
2. **datatype_id 的分配与解析原语**：合成 `createKey(种类, tableKey) = (tableID << 56) | tableKey`
   （`DataTypeManagerDB.java:3337-3340`，种类常量 `:85-94`：BUILT_IN=0、COMPOSITE=1、COMPONENT=2、
   ARRAY=3、POINTER=4、TYPEDEF=5、FUNCTION_DEF=6、PARAMETER=7、ENUM=8、BITFIELD=9）、
   解码 `getTableID :2597-2598`（`>> 56`）、记录键分配仍归 `Table.getKey()`（`db/Table.java:862-869`，
   maxKey+1、空表返 0、删除不回收）——**内核不得引第二个分配器**（与 §10.2.1 第 5 条同口径）。（**2026-12-15 订正**：记录键分配已归内核（G1/U0，见 §10.2.1 第 5 条订正注），Java `Table.getKey()` 为壳侧入口；本句为 2026-12-09 旧口径。）
   哨兵语义（`DataTypeManager.java:52,57,62`：DEFAULT=0、NULL=-1、BAD=-2）与 `getDataType(long)` 解析分发
   （`DataTypeManagerDB.java:2038-2055`）由内核保证原值往返；`Built-in datatypes` 表行本身归 b 子片，
   BUILT_IN 种类参与合成/解码在本片钉死。
3. **跨片存在性扫描只读原语（M2，DA162 已落地）**：供 Java 壳在删除入队前查三处跨片引用——LS-2 `Data` 表
   `DATA_TYPE_ID_COL=0`（`DataDBAdapter.java`；探针 `CodeManager.hasDataTypeReference`，`CodeManager.java:3395-3410`）、
   LS-3 `Symbols` 稀疏 `SYMBOL_DATATYPE_COL`（`SymbolDatabaseAdapter`；
   探针 `SymbolManager.hasDataTypeReference`，`SymbolManager.java:2270-2305`，类型过滤三类 + 外部 LABEL）、Functions 返回类型列
   `RETURN_DATA_TYPE_ID_COL`（`FunctionAdapter`；探针 `FunctionManagerDB.hasDataTypeReference`，`FunctionManagerDB.java:1147-1167`，跳过 thunk 记录）。
   三处探针只读、短路、不复用改写/清除实现，编排（顺序 LS-2→LS-3→Functions）归 `ProgramDataTypeManager.crossSliceReferenceExists`（`ProgramDataTypeManager.java:255-266`）；
   入队门在 `DataTypeManagerDB.addDataTypeToDelete`（`:2496-2519`）。thunk 跳过口径与既有 `replaceDataTypes` 一致（thunk 记录不独立持久化返回类型使用），DA162 已定夺（片设计 §6 风险 1 关闭）。
   同命中顺序（片设计 §8 第 4 项）：BAD 直删 > id≤0 拒绝 > 跨片入队前拒绝（序 3）> 位域排空期保留（序 4，`blockedRemovalsByID` 兜底）；跨片拒绝经级联通知链时，依赖链经 `drainChildSnapshot` 边快照 + 停排取闭包保留，被拒保留的 CHILD 边在排空末尾按快照恢复（`DataTypeManagerDB.java:2245-2250`），保证保留对象日后删除时依赖方仍会被通知；位域保留路仅涉 root 内置基元（边丢失不影响 —— 持有者自删回收，无通知依赖）。见 DA161/DA162。
4. **结构化变更流**：内核只回报 `(kind, datatype_id, 旧id→新id 映射)`，映射形状沿用 `Map<Long,Long>`；
   13 种 `ProgramEvent` 的发出仍归 Java 壳的翻译层（`ProgramDataTypeManager.java:89,157-166,169-175,178-184,187-220,223-247`）。

**不变量（内核不得越界）**

1. 不持有、不构造、不缓存 `DataType` 对象；`dtCache` 与 builtin 双向映射留 `DataTypeManagerDB` 壳侧。
2. 不解释跨片列的值语义：LS-2 `Data`、LS-3 `Symbols`、Functions 三列只存 long，
   编排留 Program 层壳；跨片列只许存本地 id，**禁止存 UniversalID**（片设计 §9.2）。
3. **拒绝删除是壳侧契约、不是内核写路径**：删除拦截点在 `DataTypeManagerDB.addDataTypeToDelete`
   （`:2496-2519`，`deleteStarted()` 信号前；单删/批量入队 `:2149/:2185` 共用此门），不在 `deleteDataTypesUsed` 钩子处（彼时 `notifyDeleted` 副作用已发生）；拒绝以返回 false/逐项跳过表达，不抛现签名未声明的受检 `DataTypeDependencyException`
   （`DataTypeManager.java`）。例外三处按序豁免：BAD 直删、id≤0、位域阻塞保留跳删（`blockedRemovalsByID`，排空期兜底）；位域登记只在通知回调中产生；
   与跨片引用同命中时的处置顺序已钉死（DA161/DA162，同命中序见范围第 3 条）。
4. 替换路径保留全表扫描改写语义（三方并列改列 `ProgramDataTypeManager.java:255-259`），内核不代行跨片改写。
5. **版本表（`DataTypeManager`，key=4 StringField）单列**：由 `DBStringMap` 管理
   （`DataTypeManagerDB.java:98-102,477-519`）、非 adapter 直管，不沿长键行编解码路线；M1 只做
   `DB Version`/`GHIDRA Version` 两条记录的读回对拍（DA158 回填：不进本片行编解码，
   出片后另立；两键对拍须新写小 oracle——`TableDigest.java:70` 对 StringField 键调
   `getLongValue()` 与 Rust 原始字节 hash 无法对齐，不得用逐表 digest 冒充对拍）。**2026-12-15 回填：该小 oracle 已由 `TableRawRowDigest.java` 承担且已修 StringField 键为 BE4 前缀 + UTF-8（与 Rust `rows_raw` 字节一致），`DataTypeManager` 两键行随 A18 对拍 PASS（见 `evidence/ls4-a18/20261215-rawtable/`），不再是待写项。**
6. `getID` 宽容语义（`DataTypeManagerDB.java:2019-2027`，注释 `:2020-2022` 自认存疑）是否保留须在本片 M1 钉死，
   不得在内核侧默认沿用或默认收紧；BUILT_IN 种类 0 与 DEFAULT=0 的碰撞
   （`createKey(0, tableKey)=tableKey`，空表首键=0 即与 DEFAULT 重合）**已举证不可达（DA159）**：
   `BuiltinDBAdapterV0.java:92-96` 建行前钳制 `if (tableKey<=100) tableKey=100`，故所有 builtin id 恒 ≥100，
   空表首键 0 永不落入 builtin 行键空间；M2 可直接采用 `tableKey>=100` 不变量。停车条件第 5 条保留为护栏
   （语料首键经验佐证仍缺 `dbdump --rows` 主键列输出，仅作佐证不阻塞本裁定）。

**证据口径**

1. 门槛 = **`-noanalysis` 基线等价（逐表 digest 差分对，两语料 n≥8 容忍）**：脊梁长键五表逐表行数与
   逐行内容两腿（L2 前后 / ON-OFF）完全一致；引用 datatype 记录键的记录按 DA86 的**名字级**比较，
   不做字节级比较（与 §10.2 证据口径第 1 条同口径）。逐表对的工具链与基线在 M1 出口前钉死（片设计 §5 第 2 条、§8 第 2 项）。
2. 两引擎存盘文件互相读回相等；**无 JVM 读脊梁长键五表行**与 Java oracle 逐字节相同（版本表只认两键对拍口径，不宣称整表等价）。
3. `:SoftwareModeling:test` 与 `:DB:test` 非退化（基线在 M1 动工前复跑钉死，片设计 §5 第 5 条）；G6 回归护栏沿用 DA65 口径，不得退化。

**停车条件**

1. `-noanalysis` 基线任一脊梁表行数或内容不等 ⇒ 停；先关开关回退再定位，不得带红基线扩片。
2. 记录键编号随引擎变化 ⇒ 停并按 DA88 查法定位，不得当本片实现错误归因。
3. 合成语料触发跨片拒绝删除而误拒/漏拒（三方口径任一不等）⇒ 停；拒绝语义未钉死前不得进 M2。
4. 版本表读路径未钉死 ⇒ M1 不得宣称完成；非长键 reader 未就绪 ⇒ 本片不得扩围到 c 子片（Calling Conventions key=0）。
5. BUILT_IN 首键=0 碰撞已证不可达（不变量第 6 条，DA159）；保留为护栏：若语料中出现 `tableKey<100` 的
   builtin 行键 ⇒ 停并裁定处置后方可继续。

**回退**

开关 `-Dghidra.db.nativeDataTypeRowCodec.enabled`（示例名，最终以 M2 落地为准，默认关）独立回退到 Java 路径；
关闭时字节不变。依据 §10 共同不变量第 1 条：本片不改 `.gbf` 字节布局（六表 schema 与列类型不动），
故回退后产物仍可被纯 Java 引擎打开；回退路径自证 = 关开关重跑 `-noanalysis` 基线等价。

### 10.4 `LS-5b`：DataType 叶类型（`program.database.data` b 子拆分）

片设计：`design/l2-slice-datatype-leaf-design.md`。状态：**已立项（2026-12-14，DA167），M1/M2/M3 已关账（DA168/DA169，出口判据五条全绿，叶开关保持默认关、翻默认另立单待裁决）**；
用户裁定三子片分开立项（a 脊梁 DA165 已关账、b 叶类型本节、c 签名簇后续各自发号）。
`LS-5` 登记于 DA148；本节只覆盖 b 子拆分叶类型六张物理表，c/Settings 不在本节义务内、后续各立 §10.x 条款。

**范围（内核可以拿走的）**

1. 叶类型六表的行读写原语（行数取自 npp `-noanalysis` 基线，`evidence/l2-mem/20261209-n8/npp-n9/tables.txt:39-76`）：
   `Typedefs`（8 列，`TypedefDBAdapterV2.java:34-48`，ver 2）、
   `Pointers`（3 列，`PointerDBAdapter.java:33-35`）、
   `Arrays`（4 列，`ArrayDBAdapterV1.java:40-44`，ver 1）、
   `Enumeration Data Types`（8 列，`EnumDBAdapterV1.java:43-48`，ver 1）、
   `Enumeration Values`（4 列，`EnumValueDBAdapterV1.java:32-34`，ver 1，行键裸分配 `:68`）、
   `Built-in datatypes`（3 列，`BuiltinDBAdapterV0.java:35-37`，ver 0）。Enum 与 Enum Values 分列两表。
2. **叶内引用列的行体归属（id 定义归 §10.3，本节只取行）**：Pointer→base `Data Type ID`
   （`PointerDBAdapter.java:37` `PTR_DT_ID_COL=0`）、Array→element（`ArrayDBAdapter.java:33`）、
   Typedef→base（`TypedefDBAdapterV2.java:34` `V2_TYPEDEF_DT_ID_COL=0`）、EnumValue→Enum
   `Enum ID` 索引列（`ENUMVAL_ID_COL`）——四列均只存 long，由内核保证原值往返；种类合成/解码与
   解析分发沿用 §10.3 范围第 2 条（种类常量 `DataTypeManagerDB.java:85-94`：BUILT_IN=0、ARRAY=3、
   POINTER=4、TYPEDEF=5、ENUM=8），本节不另立合成口径。
3. **结构化变更流**：与 §10.3 范围第 4 条同口径——内核只回报 `(kind, datatype_id, 旧id→新id 映射)`；
   13 种 `ProgramEvent` 的发出仍归 Java 壳翻译层（`ProgramDataTypeManager.java:89,157-166,169-175,178-184,187-220,223-247`）；
   叶类型触发的 `DATA_TYPE_CHANGED`（Typedef 改基、Enum 值变）同走翻译层，本节不新增事件类型。
4. **删除/替换契约直接继承 §10.3**：跨片拒绝删除（不变量第 3 条）、替换全表扫描改写（不变量第 4 条）
   对叶类型 id 作为被引用方同等适用；叶内级联（基类型删除时 Pointer/Array/Typedef 父行处置）
   须在 M1 勘定落字（片设计 §8 第 3 项）后方可进入 M2，不得在本节默认沿用脊梁口径。

**不变量（内核不得越界）**

1. 不持有、不构造、不缓存 `DataType` 对象；`dtCache`、builtin 双向映射（`builtIn2IdMap`）、
   `enumValueMap` 留 `DataTypeManagerDB` 壳侧（与 §10.3 不变量第 1 条同口径）。
2. 不解释跨片列的值语义：LS-2 `Data`、LS-3 `Symbols`、Functions 三列只存 long（与 §10.3 不变量第 2 条同口径）；
   叶内四引用列只许存本地 id，禁止存 UniversalID。
3. **Typedefs 零行不冒充通过**：两语料 `-noanalysis` 基线 Typedefs 恒 0 行（摸底稿 §2/§5），
   该表证据口径为兜底构造测试或含 typedef 语料对拍（片设计 §8 第 1 项，M1 钉死）；在兜底口径落字前，
   不得宣称 M3 出口判据第 2/4 条对 Typedefs 通过。
4. **BUILT_IN 钳制不变量直接继承**：`BuiltinDBAdapterV0.java:92-96` 建行前钳制
   `tableKey>=100`（DA159 举证，§10.3 不变量第 6 条），本表行编解码不得绕过该钳制；
   内核侧若出现 `tableKey<100` 的 builtin 行键视为违规行（停车条件第 4 条）。
5. 内核不得引第二个记录键分配器：五表（EnumValue 除外）行键经 `createKey(种类, Table.getKey())`
   合成，EnumValue 行键裸 `Table.getKey()`（`EnumValueDBAdapterV1.java:68`），仍归 `Table.getKey()`
   单一分配器（与 §10.2.1 第 5 条、§10.3 范围第 2 条同口径）。
6. `getID` 宽容语义（`DataTypeManagerDB.java:2019-2027`）维持 LS-5a M1 勘定现状（DA160），
   本节不另行收紧或放宽；叶内引用面出现新的宽容读路径须登记为风险并在本片裁定。

**证据口径**

1. 门槛 = **`-noanalysis` 基线等价（逐表 digest 差分对，两语料 n≥8 容忍）**（Typedefs 除外，见不变量第 3 条）：
   Built-in/Arrays/Pointers/Enum/Enum Values 五表逐表行数与逐行内容两腿完全一致；
   引用 datatype 记录键的记录（叶内四引用列）按 DA86 的**名字级**比较，不做字节级比较
   （与 §10.2 证据口径第 1 条同口径）。工具链与基线在 M1 出口前钉死（片设计 §5 第 2 条、§8 第 2 项）。
2. 两引擎存盘文件互相读回相等；**无 JVM 读叶类型五表行**与 Java oracle 逐字节相同
   （Typedefs 按不变量第 3 条兜底口径，不宣称两语料基线等价）。
3. `:SoftwareModeling:test` 与 `:DB:test` 非退化（基线在 M1 动工前复跑钉死，片设计 §5 第 5 条）；G6 回归护栏沿用 DA65 口径，不得退化。

**停车条件**

1. `-noanalysis` 基线任一叶类型表（Typedefs 按兜底口径计）行数或内容不等 ⇒ 停；先关开关回退再定位，不得带红基线扩片。
2. 记录键编号随引擎变化 ⇒ 停并按 DA88 查法定位，不得当本片实现错误归因。
3. Typedef 兜底口径未钉死（片设计 §8 第 1 项）⇒ M1 不得宣称完成；兜底构造测试双引擎不等 ⇒ 停。
4. BUILT_IN 表出现 `tableKey<100` 的行键（钳制外，片设计 §8 第 4 项复核门）⇒ 停并裁定处置后方可继续。
5. 叶内级联口径未钉死（片设计 §8 第 3 项）⇒ 不得进 M2 写路径。

**回退**

开关 `-Dghidra.db.nativeDataTypeLeafRowCodec.enabled`（默认关，与 §10.3 的 DT 脊梁开关相互独立、互不牵连）
独立回退到 Java 路径；关闭时字节不变（M2 已落地，DA169）。依据 §10 共同不变量第 1 条：本片不改 `.gbf` 字节布局
（六表 schema 与列类型不动），故回退后产物仍可被纯 Java 引擎打开；
回退路径自证 = 关开关重跑 `-noanalysis` 基线等价。

### 10.5 `LS-5c`：DataType 签名簇（`program.database.data` c 子拆分）

片设计：`design/l2-slice-datatype-signature-design.md`。状态：**已立项（2026-12-14，DA170）；`M0` 内核前置已完成（`Calling Conventions` 非长键读对取证，双语料 PASS）；`M1`/`M2`/`M3` 未开工**；
用户裁定三子片分开立项（a 脊梁 DA165 已关账、b 叶类型 DA169 已关账、c 签名簇本节）。`LS-5` 登记于 DA148；
本节只覆盖 c 子拆分三张主表，Settings 四表（含两个 `* Names` 伴随表）归属未定，不在本节义务内。

**范围（内核可以拿走的）**

1. 签名簇三表行读写原语（行数取 2026-12-14 实测 npp `db.4.gbf` / shell32 `db.1.gbf` 的 `-noanalysis` 基线，两语料三表均 **0 行 `root=-1`**）：
   `Function Definitions`（10 列，`FunctionDefinitionDBAdapterV2.java:41-46`，key `0x03` LongField）、
   `Function Parameters`（6 列，`FunctionParameterAdapterV1.java:39-43`，key `0x03` LongField）、
   `Calling Conventions`（1 列 `V0_CALLING_CONVENTION_NAME_COL=0` STRING，`CallingConventionDBAdapterV0.java:43-44`，key **`0x00` ByteField**）。
   三表各自带少量 `0x33` 索引 backing table（`Function Definitions#2`/`#7`、`Function Parameters#0`），沿用 LS-4 `M1` 证据，本节不重复取证。
2. **非长键主表读路径前置已完成（本节 `M0`，DA170）**：`Calling Conventions` 是域内唯一非长键主表，`reader_can_open`→`fieldkey::key_shape`
   的 `0x00 → Fixed(1)` 判定在 LS-4 `M1` 后即成立（§10.1 第 5 条注记），本轮补的是「读对」的对照口径：构造语料 + `TableRawRowDigest.java`
   oracle + `dbdump --verify`，两语料 `DIGEST Calling Conventions count=3 keyfnv=f91a401be4107d65 bodyfnv=7eddb2c8812a9911` PASS。
   `M1` 起对签名簇的行编解码须落在独立开关之后，不得改动长键路径语义。
3. **`Call Conv ID` 跨表引用列的行体归属（id 定义归 §10.3）**：`Function Definitions` 的 `CALL_CONV_ID_COL` 只存 `Calling Conventions`
   行键原值（ByteField 原始字节），内核保证原值往返；规范化/解析（`CallingConventionDBAdapterV0` 的 `0x00→__stdcall` 等）与 13 种 `ProgramEvent` 仍归 Java 翻译层。
4. **结构化变更流与删除/替换契约直接继承 §10.3/§10.4**：跨片拒绝删除（§10.3 不变量第 3 条）、替换全表扫描改写（同节第 4 条）对签名簇同等适用；
   `Call Conv ID` 被引用方删除时的传播口径须在 `M1` 勘定落字（片设计 §7 第 2 项），不得默认沿用脊梁口径。

**不变量（内核不得越界）**

1. 不持有、不构造、不缓存 `Function`/`FunctionDefinition`/`FunctionParameter`/`CallingConvention` 等 Java 对象；
   名称/注释的规范化与 map 留 adapter 壳侧（与 §10.3 不变量第 1 条同口径）。
2. 不解释跨片列的值语义：`Category ID`/`Return Type ID`/`Source Archive ID`/`Source Data Type ID`/`Function Parameters` 的 `ParentId`/`DtId`
   只存 long，禁止存 UniversalID（与 §10.3 不变量第 2 条同口径）。
3. **三表零行不冒充通过**：两语料 `-noanalysis` 基线三表恒 0 行（2026-12-14 实测），`M3` 出口判据的行等价只能由兜底构造负载背
   （片设计 §5 第 1/2 条、§7 第 4 项）；兜底口径落字前不得宣称判据第 1/3/4 条对签名簇通过。
4. **键序有符号/无符号差异为 `M1` 前置风险**：Java `db/ByteField.java:132/:144` 用有符号 byte 比较（`0xff` 排最前），
   Rust `KeyOrder::for_key_type(0x00)` 声明无符号 `(1,false)`；顺序读走叶链（实测两语料行序 `ff,02,03` 与 Java 同、摘要同值），
   故当前读路径无差，`M1` 若改用 bounds 界读必须先修该声明或证明界路径不经该比较（片设计 §2.3、停车条件第 1 条）。
5. 内核不得引第二个记录键分配器：三表行键仍归 `Table.getKey()` / `CallingConventionDBAdapterV0.removeFirstAvailableKey`（上限 127），
   内核不得自行分配（与 §10.3 范围第 2 条同口径）。

**证据口径**

1. **门槛 = 构造负载 digest 差分对**（两语料三表 0 行，行等价只能靠构造负载，与 §10.4 不变量第 3 条 Typedefs 同型兜底）：
   构造 `Function Definitions`→`Function Parameters` 父子 + `Call Conv ID` 回指 `Calling Conventions` 行，两腿逐字节同；
2. 空表形状等价（`ver` / `root=-1` / `rows=0`）三表两语料逐表一致——`M0` 已实测（`reader=ok`、`rows=0`）；
3. 两引擎存盘文件互相读回相等；**无 JVM 读签名簇三表行**与 Java oracle 逐字节相同（`Calling Conventions` 已 `M0` 达标，
   证据 `evidence/ls5c-prereq/20261214-rawtable/`）；
4. `:DB:test` 与 `:SoftwareModeling:test` 非退化（基线随 `M1` 动工前复跑钉死，片设计 §5 第 5 条）。

**停车条件**

1. 非长键 `KeyOrder` 无符号声明在界读上与 Java 树序不一致且本轮无法修 ⇒ `M1` 不得用界读。
2. `Calling Conventions` 行编解码需要扩 ABI（既有键形状以外的语义）⇒ 停。
3. 任何要求改 `.gbf` 布局、翻已有开关默认、或动 `DataTypeManager` 版本表 / Settings 四表的设计 ⇒ 停。
4. `Call Conv ID` 引用完整性口径未落字（片设计 §7 第 2 项）⇒ 不得进 `M2` 写路径。

**回退**

独立开关 `-Dghidra.db.nativeDataTypeSignatureRowCodec.enabled`（示例名，最终以 `M1`/`M2` 落地为准，默认关；与 §10.3 DT 脊梁开关、
§10.4 叶开关相互独立、互不牵连）回退到 Java 路径；关闭时字节不变（本片不改 `.gbf` 字节布局，三表 schema 与列类型不动，
`M0` 只新增 Ghidra 脚本与工具链，未动内核源码与生产语义）。依据 §10 共同不变量第 1 条：回退后产物仍可被纯 Java 引擎打开；
回退路径自证 = 关开关重跑 `-noanalysis` 基线等价。

### 10.6 `LS-1`：`MemoryManager` / `MemoryMapDB` 内存域收口（T1 补片）

片规格：`design/t1-ls1-memory-spec.md`（DA176，已采纳）。状态：**实现批次已收口（2026-12-15，DA178）——`U0`–`U7` 全部落地**（组合复核：lib 633 / 全量 829 passed、`fmt` 0、header 293/293、ABI `0x0001_0002`；汇总 `evidence/rust-core/ls1/CONTRACT.md`，单元证据 `u0`–`u7`）；残余债务 D1–D7（壳接线、U4 ByteMapped 1:1 split、A11 终态、文件字节级对拍、U7 事件边界、U2 未取证项、U5 记录生命周期）登记于该汇总 §4 与 `l2-slice-memory-design.md` §11.10，不阻塞本次收口。**订正（2026-12-16，DA185）**：**D1 壳接线已闭环**（2026-12-15，单元 0–8 全绿并提交，证据 `evidence/rust-core/ls1/D1-shell-wiring/CONTRACT.md`），现行残余为 **D2–D8**；新增 **D8 = A18 `rebuild` 产品内显式失败未实施**（下文第 9 条），D4/D5/D7 随 D1 批次部分闭环。订正日复核：lib 634 / 全量 843 passed、`fmt` 0、header 298/298、mapped 闸门 PASS（`evidence/rust-core/ls1/recheck-20261216/`）；ABI 现值 `0x0001_0003` 由 LS-2 E1（DA182）bump，非本片。`M1`/`M1b`/`M2-lite`/`M3` 的已完成阶段不变（`l2-slice-memory-design.md` §10/§11，DA79/DA113–DA118），本节是把 `LS-1` 剩余 9 条发行阻塞（`inventory/2026-12-14-ls1-memory.md` §2，A11 已按 DA176 入列）按 T1 口径收进内核的接口义务。

**内核必须提供**

1. **A02 块表行写入与列编码**：`Memory Blocks`（V3 7 列）与 `Sub Memory Blocks`（V3 6 列）的行写/更新编码、按 `maxSubBlockSize` 切子块、original/layered 链 ID 列落盘；`createBlock`/`updateBlockRecord`/子块记录 CRUD。
2. **A03 地址→块解析**：`getBlock(Address)` 命中集与 `getKey` 键序对内核可见；`allAddrSet` 视图与 `invalidateCache(boolean all)` 的唯一失效入口归 Rust（单测 `MirrorReloadTest` 不得迁就 Java `D1`「块查找留 Java」）。
3. **A06 跨块读取循环**：`getBytes(Address,…)` 的逐块循环、null/未初始化（且非 mapped）静默 break、`AddressOverflowException` break、`numRead==0 && size>0` 抛 `MemoryAccessException` 的时机。
4. **A12 块结构操作**：`split`/`join`/`convertToInitialized`/`convertToUninitialized`/`removeBlock` 的行与字节重映射、镜像更新；`initializeBlocks` 全量重建。
5. **A09 `FileBytes` 分层写**：双链镜像（`original`/`layered`）ABI、`FileBytes` 分层写与 `maxBufferSize` 跨链切分；内核 `plan_write` 对 FileBytes 段的 `-12` 拒写语义保持。
6. **A13 记录号**：壳侧 `bind_master`/`alloc_key` 接线 + master 第 7 列（`maxKey`）双写定序（G1 ABI 已备，壳侧不得再有 `getKey()` 唯一实现）；回滚后 key 复用语义以 G2/G3 为准。
7. **A14/A15 事件与字节变更**：`MEMORY_BLOCK_*` 类型/顺序/参数、`fireBytesChanged`/`MEMORY_BYTES_CHANGED` 时机归 Rust；Java 只派发（§10 共同不变量 2 的 DA174 订正）。
8. **A11 mapped 子块**：**产品路径（C8 恢复，DA195）**——mapped 建块回到上游形态（`createMemoryBlockRecord` / `createSubBlockRecord` / `memBlockTable.putRecord` 行写 + `updateAddressMapForAllAddresses` 注册 + `createBitMappedBlock`/`createByteMappedBlock` 委托），读写由内核经「Mapped Records」派生与源块镜像服务；`-13`/`-23` 等显式码继续是终端答案。终态仍归 Rust：建块行写本身由 `gn_mem_struct_add_block` 承接（A02 登记 §9.2.1，后续 C11），比例编码下沉 `ByteMappingScheme` 属 U6 续项。
9. **终态归属登记**（§10 约束 5 的落点）：A18 `rebuild` 产品内显式失败（不登记「终态留 Java」）；A19 字段键表移出 LS-1 归 `UC-C2`；A17 拆条、不登记；A02 建块行写登记为**终态 Rust**（解除条件 `gn_mem_struct_add_block`，后续 C11）。**实施状态（2026-12-16，DA185）**：A18 的三处产品行为（`Table.rebuild`、`DBHandle.rebuild` 抛 `UnsupportedOperationException`；`ConsistencyCheck` 不一致时报告「本构建不支持 rebuild」并停止、不提供 rebuild 分支）**截至 HEAD `feae61c345` 未实施**，登记为残余债务 **D8**（`evidence/rust-core/ls1/CONTRACT.md` §4）；终态裁定不变，实施另立单元。

10. **A16 多字节读与搜索（DA199，2026-12-17）**：`MemoryMapDBBase` 的 `findBytes`（`getLoadedAndInitializedAddressSet` 与 `getAllInitializedAddressSet`×`endAddr` 两个重载）、`match`（掩码/前向跳步）、`getShorts`/`getInts`/`getLongs`（含显式 big/little endian 重载）语义归 Rust。内核复用 `gn_mem_get_bytes_at`（`include/ghidra_native_db.h:2200`）取字节，新增 append-only 导出 `gn_mem_search_open` / `gn_mem_search_step` / `gn_mem_search_close`（预算步进、返回 `out_skipped` 供 `TaskMonitor` 进度、游标绑定线程）与 `gn_mem_get_multibyte`（宽度 2/4/8、`big_endian` 由壳传入、内核组装、短读不补零）。**硬阻断 H1**：`t1-target-spec.md` §4.5 禁止 proxy 体循环，而取消需步进循环——裁定在 C9 角色表新增 `cursor-driver`（只允许 step+monitor 单层预算循环），本轮不改门禁脚本，列为 DA199 前置。终态=Rust；解除条件=导出落地、Java 体删除、对拍与门禁通过。
11. **线程与 FFI 模型（DA200，2026-12-17）**：所有 `gn_*` 同步运行在调用方 Java 线程；T1 不引入 Rust worker/线程池/异步队列；本工程为 FFM downcall（`db/buffers/NativeBufferMgrBackend.java` 的 `Linker`/`SymbolLookup`），**无 JNI attach/detach**；`gn_last_error` 为 `thread_local!`，返回值与错误须同线程读取；native handle 非线程安全，跨线程共享由 Java 锁串行化（`DBHandle` synchronized），L0 per-handle `Arc<Mutex<_>>` 只排队不损坏；锁序 Java→native 单向；T1 无 Rust→Java 回调，事件由 `dispatchNativeEvents` 轮询；搜索游标与 `close/free` 绑定线程，不得在 cleaner/finalizer 线程调用 native。

**回退处置与后续片登记（DA186，2026-12-16；DA198–DA202 追补，2026-12-17）**

1. **A 类 Java 回退通道终态（Q1=a）**：产品壳内六处回退通道（`MemoryMapDB.getBytesJava` 循环、`tryNativeStructure` false 分支、`getBlockDBNative` 交回 Java、结构操作 Java oracle、写路由 Java 分发；默认 false 开关翻另立单）语义彻底归 Rust，C2 逐条下沉，**不登记** T1 例外。
2. **D2 overlay 1:1 split（Q2=a）**：内核补 overlay 链编码接受 1:1 split（C4），产品与 oracle 归一。
3. **后续片依赖登记（Q3=b）**：O7（分析产出）归分析调度/内置分析器片；事件 11（`BLOCK_ADDED` 无生产者）归 `addBlock` 内核路径（C6 后续）；事件 14（`MOVED` 永不发，现网实发 `JOINED`，改判须单独定调）归事件模型片。三者均不阻断 LS-1 收口；终态归属与解除条件见 `design/t1-target-spec.md` §9.2.2。
4. **D4 对拍口径（Q4=a）**：全库 `.gbf`/`.prp` 逐字节对拍＝**掩码**墙钟时间戳、随机 fileId、程序 id、日期文本等已知非确定字段后逐字节比较；实测差异归因见 `evidence/rust-core/ls1/d4/CONTRACT.md`。
5. **多字节读/搜索（DA199）**：迁 Rust，不登记终态 Java；方案与 H1 见上文第 10 条与 `design/t1-ls1-closeout-spec.md` §9.1。
6. **线程模型（DA200）**：按上文第 11 条执行；`t1-target-spec.md` §9.2 第 7 项据此关闭。
7. **DA194 重号（DA198）**：保留 `DA194=C10`，T3 路线改号 `DA198`；T3 文档同步改号并保留原号注记；`AbiVerifier.java` 注释为工具源码，本轮不改，登记残余。
8. **C2 577 与 DBIndexedTableTest（DA201/DA202）**：C2 577 接受为登记债务（owner 6 项与 C2i–C2m 见收口单 §9.4）；`DBIndexedTableTest` 22/24 定性为 Binary indexed key `0x35` 不支持（`key_shape` 返回 `-4`），登记修复单元 DBK-1（收口单 §9.3），不阻断 LS-1。

**不变量（内核不得越界）**

1. 不改 `.gbf` 字节布局（§10 共同不变量 1）；需扩 ABI 一律 append-only。
2. 不引入第二写者、不引入 WAL（G4 口径，DA174/DA175）。
3. 事件产生、类型、顺序、参数归 Rust；Java 只派发（§10 共同不变量 2）。
4. 产品内不可用一律**显式失败**，不降级到 Java 引擎（§10 共同不变量 4 注记，DA172）。**读路径同样不得静默回退**（C7/DA196）：跨块读、块内读、mapped 读、结构操作只要内核给不出答案就抛异常，不得二次进 Java 重读；`-12`（uninitialized span）是 Java 子块走读拥有的**定义域分工**，不是回退。
5. 「语料 mapped=0」是闸门不是许可：A11 已改判 T1 必迁，C8 起 mapped 建块走产品路径，不得以语料为据保留 Java 语义。
6. 不翻任何开关默认；开关去留与翻默认另立单。**产品无 switch-off 路径**（C7/DA196）：`ghidra.db.nativeMem.enabled` 仅保留常量名，显式 `false` 在 `MemoryMapDB` 构造期抛 `UnsupportedOperationException`（compatibility mode removed）；`manager==0 || view==null` 同样构造期显式失败。
7. **测试 hook 包内可见**（C10/DA194）：`Table.setRebuildOracleForTests`、`MemoryMapDB.setMappedOracleForTests` 及（C7 前存在的）`setStructureOracleForTests` 只能包内可见并注明 test-tree only；门禁 R8 对 `public static void set*Oracle` / `public void setStructureOracle` 命中即 FAIL。残余风险：反射 `setAccessible(true)` 仍可绕过，源码级不可达是裁决边界。
8. **线程与 FFI（DA200）**：`gn_*` 同步运行在调用方 Java 线程，T1 无 Rust worker/线程池/异步队列；FFM downcall 而非 JNI，`gn_last_error` 为 thread_local 且须同线程读取；native handle 非线程安全，跨线程共享由 Java 锁串行化；锁序 Java→native 单向；T1 无 Rust→Java 回调；搜索游标与 `close/free` 绑定线程。详见 `design/t1-target-spec.md` §9.2.4 与本文第 11 条。

**证据口径**

1. 每单元先红后绿（§1.2），O 判据按单元映射（U0/U1 → O1/O2/O4；U2 → O2/O5；U3 → O2/O3；U4 → O1/O2/O6；U5 → O1/O2；U6 → O2/O3；U7 → O4/O6）。
2. 无 JVM 证据沿用 `dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1`；每单元至少一条不经 Java 的读取/执行用例。
3. **A13 判据**：G1 已有 FFI 用例 + 一条 Java 端到端用例（bind → alloc → 写 → 存盘 → 重开 → 再 bind 读到同一 `maxKey`，且 master 行体长度不变）。
4. **A11 判据**：`ByteMappedMemoryBlockTest`（`test.slow`）+ 构造语料对拍；`mapped` 存在性与 `ByteMappingScheme` 调用方按盘点 §5 未取证口径补齐。
5. 证据落盘 `docs/programdb/evidence/rust-core/<unit>/CONTRACT.md`（§7 第 5 条）。

**停车条件**

1. 任何要求改 `.gbf` 布局、翻已有开关默认，或改动 `M1`–`M3` 已关账阶段语义的设计 ⇒ 停。
2. 任何要求把事件产生/类型/顺序/参数留在 Java 的设计 ⇒ 停（DA174）。
3. 任何以 Java 侧实现充当产品能力的单元 ⇒ 停（DA172）。
4. 要求把 mapped 退回 Java 语义，或把 A18 登记为「终态留 Java」 ⇒ 停（DA176）。
5. 需要扩 ABI 但非 append-only ⇒ 停（§1.1 硬约束 4）。

**回退**

独立开关命名以各单元落地为准（默认关；与既有 `ghidra.db.nativeMem.*` 开关相互独立）；回退指**测试树内对拍回退**（§10 前言注，DA172），不构成产品运行时降级路径；关闭时字节不变、产物仍可被纯 Java 引擎打开（§10 共同不变量 1）。
