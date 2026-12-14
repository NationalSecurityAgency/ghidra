# ProgramDB 决策日志分片 — DA120–DA152（LS 各片推进）

> 本片由原 `decision-log.md` 于 2026-12-13 按方案 B 重构拆分（DA 号升序）；条目正文逐字搬运，例外见索引存根的迁移说明。返回索引：[decision-log.md](decision-log.md)

## DA120 `l2/code`：`Prototypes`/`ContextTable` 行编解码归内核；键分配留 `Table`（code-M3-4）（2026-12-11）

**日期**：2026-12-11　**分支**：`l2/code`（HEAD `b628775290` 起，未 push）
**状态**：已落库。关闭 M3-4；M3 整体仍**未完成**（M3-5/6/7 阻塞，M3-10/11 未做）。

### 一、范围与口径

沿用 DA119 §一 的正式口径：公开 `Schema`/`DBRecord` 留 Java，行体字节布局归内核，写唯一走
`gn_table_put`。本批把同一口径套到 `Prototypes`（`Bytes` BINARY / `Address` LONG / `InDelaySlot`
BOOLEAN）与 `ContextTable`（`Register Context` STRING）：

1. `code.rs`：新增 `prototype_body_len`/`encode_prototype`/`context_body_len`/`encode_context`，
   与 M1 的 `decode_prototype`/`decode_context` 互逆；golden 用 M1 已采得的 Java 字节。
2. ABI：只追加 4 个导出——`gn_code_proto_encode`/`gn_code_proto_decode`/
   `gn_code_context_encode`/`gn_code_context_decode`，新增 `gn_code_proto_fields`、
   `gn_code_context_fields`；头 30 → 34 声明 = 34 导出。
3. `db.NativeCodeRowCodec`：`Kind` 增 `PROTOTYPE`/`CONTEXT`，schema 精确匹配（键名 `Keys` + 列名 +
   列类型）；复用 M3 的唯一编码点与唯一解码分发，未改 `NativeTableStorage` 结构。

### 二、键分配的裁定：不搬进内核

`PrototypeManager.getID` 经 `protoAdapter.getKey()` 落到 `Table.getKey()`，即
`tableRecord.getMaxKey() + 1`；native 写在 `putNativeRecord` 里维护同一笔账（`Table.java:1344-1355`）。
若在内核再存一份 `maxKey`：会与 `TableRecord` 的回滚/undo 分叉（第二份真相）、每次 `getKey()` 变成一次
下行调用、且键不属于行体字节，搬走无等价性收益。因此本批的「键分配」交付物是用例与门禁，不是新代码：
`prototypeKeyAllocationIsMaxKeyPlusOne` 钉住空表 0、插入后 max+1、覆盖不移动、回滚不吃号、
undo/redo 随行移动；静态门禁 `rowcodec-key-allocation-single` 禁止 `gn_code_*key*` 导出并要求
`Table.getKey` 仍读 `getMaxKey()`。

### 三、门禁与证据

- **字节等价**：Prototypes 6×4×2 = 48 组（address 含 `Long.MIN/MAX_VALUE`，bytes 含 null/空/2B/4KB，
  delay 两态）；ContextTable 7 组（null/空/BigInteger 十进制/UTF-8/4000 字符）；内核输出与
  `DBRecordCodec.encode`（=`DBRecord.write`）逐字节相同。
- **写后双路径可读**：同一提交内两表各写一行，`Table.getRecord` 读回字段一致，`encodes() >= 2`。
- **回滚/undo/redo**：键分配用例覆盖 `endTransaction(false)`、`undo()`、`redo()` 三个边界。
- **静态门禁 13 → 15**：新增 `rowcodec-proto-context-schemas`、`rowcodec-key-allocation-single`，
  均做真实形态变异体红测（删 schema 匹配、"加一个 key 导出"、"`getKey` 不读 `getMaxKey`"）。
- 回归：Rust 569/0（全量：lib 528 + 8 个非空集成目标 41）；`:DB:test` 526/0/0/8；Base 三用例 44/0/0/0。
- 证据目录：`docs/programdb/evidence/l2-code/20261211-code-m3-4/`。

### 四、M3-11：契约 L2 条款与 ABI 补全（同批完成）

- `docs/programdb/rust-core-boundary-contract.md` 新增 §10.2.1「落地状态」：五表行体所有权、唯一接入点、
  开关、ABI 34 导出、`gn_code_*_put/delete` 恒 0、键分配不属内核义务；仍待内核交付的 M3-5/6/7 单列。
- §10.2 范围第 1 条按 owner 裁决修订：`Comment History` 本片不做。
- ABI 全集交叉核对：`check-header-exports.ps1` → `declarations=216 exports=216` PASS。

### 五、未完成（不宣称 M3 完成）

M3-5（地址键）/M3-6（三路归并）/M3-7（`memoryChanged` 契约）仍阻塞于 mem M3；M3-10（交叉打开矩阵）
未开始；M3-8 已移出本片；M3-9 本片不做。
〔更正（DA122）：LS-1 M3 已按 DA79 收口；真实原因为 mem 无地址集投影/事件时机的交付或计划，
M3-5 另与契约 §10.1-4 冲突，待 owner 裁决。〕

---

## DA121 `l2/code`：交叉打开矩阵与旧工程开/存/重开（code-M3-10）（2026-12-11）

**日期**：2026-12-11　**分支**：`l2/code`（HEAD `209b510f50`，未 push）
**状态**：已落库。关闭 M3-10；M3 整体仍**未完成**（M3-5/6/7 阻塞）。
**证据**：`docs/programdb/evidence/l2-code/20261211-code-m3-10/`（`RESULT.md` + `summary.txt`）。

### 一、交付

1. `docs/programdb/tools/run-code-m3-cross-open.ps1`：三条腿的矩阵runner——`java-built`
   （全 Java 开关建库 → Rust 开/改/存/重开）、`rust-built`（native table + row codec 建库 →
   Java 与 pre-M3 master 读、master 存、Rust 重开）、`old-project`（M1 期 Java 工程 → Rust 开/存/重开）。
2. `docs/programdb/tools/CodeCrossOpenMutate.java`：断言调用方预期的 row codec / native table 状态，
   在最小地址写 EOL/PRE 注释、提交并 `save`，打印 `gn_code_*_encode` 计数器增量。
3. `CodeRowSnapshot.java` 只追加 `rowCodecDecodes`/`rowCodecEncodes` 两个 COUNTERS 字段，
   用于证明读路径确实走内核；旧字段与行格式未动。

### 二、结果（WinHelloCPP；旧工程 `build/ls2-code-m1/projects/winhello`）

| 比较点 | 规模 | 结果 |
|---|---|---|
| java-built：Java 建库 → Rust 存 → Java/Rust 重开 | 69,084 行 / 16,140 行记录 | `EQUAL=true` |
| rust-built：Rust 建库 → pre-M3 master 读 | 69,083 行 / 16,139 行记录 | `EQUAL=true` |
| rust-built：pre-M3 master 存 → Rust 重开 | 69,084 行 / 16,140 行记录 | `EQUAL=true` |
| old-project：M1 Java 工程 → Rust 读 | 67,618 行 / 4,878 行记录 | `EQUAL=true` |
| old-project：Rust 存 → Java 重开 | 67,619 行 / 4,879 行记录 | `EQUAL=true` |

五表行数逐表一致（`SECTION TABLE` 与 `ROWS` 两段均相等）；`Data` 以
`LDATA <addr>/<len>/<DataType.getName()>` 的类型名参与比较，不只比类型 ID。

### 三、防假绿（COUNTERS 是判据）

- Rust 腿：`active=true`、`javaPointReads=0`、`fallbackWarnings=0`、`rowCodecDecodes>0`
  （实测 6,032～17,314）。
- Java 腿（同构建开关全关）：`active=false`、`javaPointReads>0`、`rowCodecEncodes=rowCodecDecodes=0`。
- pre-M3 master（`8458e8f31c` 构建，`DB.jar` 无 `db/NativeCodeRowCodec`）：`rowCodecDecodes=-1`。
- 写入路径：ON 腿 `M3_CROSS_MUTATE ... encodes=2`；pre-M3 master 腿 `encodes=0`。
  写仍只有 `Table.putRecord → gn_table_put`，未新增写导出。

### 四、范围与不改变

- 本批不改产品代码（只增/改 tools 与文档），`gn_code_*` ABI、开关默认值、五表 schema 均未动。
- 旧版 Java 腿只运行 master 的 headless（读/存工程副本），**未覆盖或修改 master 构建产物与源码**。
- M3-5/6/7 仍阻塞于 mem M3；在它们就绪前 code 片不能宣称完成。
  〔更正（DA122）：LS-1 M3 已按 DA79 收口；真实原因为 mem 无地址集投影/事件时机的交付或计划，
  M3-5 另与契约 §10.1-4 冲突，待 owner 裁决。〕

---

## DA122 `l2/code`：M3-5 地址键所有权与契约 §10.1-4 冲突（待 owner 裁决）（2026-12-11）

**日期**：2026-12-11　**分支**：`l2/code`　**状态**：**待 owner 裁决**；裁决前 M3-5 不开工、
不造占位。

### 一、冲突原文

- 契约 §10.1「内核不得」第 4 条：内核不得复制 `AddressMapDB` 的地址键算术
  （`encodeRelative`/`encodeAbsolute`/`getBaseAddressIndex`/`getKeyRanges` 的归一化与合成）——
  2026-12-09 裁定：这些留在 Java，内核只做行与流；否则会出现第二套地址语义。
- code-M3-5 规格（`design/l2-code-m3-mem-interface.md` §1.2）要求 mem 提供
  `gn_mem_key_encode(handle, space_id, offset, out_key)` / `gn_mem_key_decode(...)`，code 侧
  `NativeCodeAdapter` 的键参数改由它产出、`CodeManager` 不再调用 `AddressMapDB.encodeAddress`。
  两者不可能同时成立。

### 二、事实（2026-12-11 核对）

- `LS-1`（mem）的 M3 已于 2026-12-08 按 DA79 收口；`l2-slice-memory.md:97` 原「M3 未开工」
  是过时表述（已更正），不能作为阻塞依据。
- `l2/mem`（HEAD `c68daae7cd`，工作区干净）没有地址集投影或 `memoryChanged` 事件时机的交付或
  计划；仓库内无 `gn_mem_key_*`、`gn_mem_initialized_*`、`gn_mem_view_*` 符号。
- `memoryChanged` 在 mem 设计中本就是 Java→code 回调（`l2-slice-memory.md:55`）；M3-7 要下沉的
  是「失效时机」，不是把回调搬进内核。

### 三、可选项与代价

| 选项 | 做法 | 代价 / 风险 |
|---|---|---|
| A. 放开键算术进内核 | 修订契约 §10.1-4，由 mem 提供 `gn_mem_key_encode/decode` 与视图代次；code 按 M3-5 规格接入 | 撤销 2026-12-09 裁定；内核获得第二套地址语义的风险，必须用「单一实现 + 键逐一相等 + 交叉打开矩阵」门禁兜住；mem 需新增 ABI 与排期 |
| B. 取消 M3-5、移出本片 | 地址键继续留 Java；code 只保留行体/主键流所有权 | 少一条内核能力；M3 完成度按「除地址键外完成」表述；无契约冲突，改动最小 |
| C. 折中：键算术留 Java，mem 只提供已初始化地址段原始投影 | 不做 `gn_mem_key_*`；mem 只交付 `gn_mem_initialized_iter/generation` 等只读投影，供 M3-6 归并使用 | 保留契约 §10.1-4；M3-5 降级为「键语义仍由 Java 自证」，M3-6/7 可独立推进；需要 owner 明确 M3-5 是否算完成 |

### 四、裁决前口径

- M3-5/6/7 不开工、不写占位；本文只登记事实与选项，不改设计口径，裁决后另立 DA 落实。
- code 片完成度按「**除本条（M3-5 及其连带的 M3-6/7 mem 前置）外已完成**」表述；不得宣称
  code 片完成。
〔裁决（DA123）：M3-5 取消出片（选项 B），M3-6 走只读投影路线（选项 C），见 DA123。〕

---

## DA123 `l2/code`：M3-5 地址键裁决取消出片（B）+ M3-6 只读投影路线（C）（2026-12-11）

**日期**：2026-12-11　**分支**：`l2/code`（合并 master `b8ff7592` 后接续；mem 片 DA113–DA118 已入 canonical log，
本分支四条顺次改为 DA119–DA122）　**状态**：已落库。落实 DA122 三选项中的 **B+C 组合**：
M3-5 正式取消、移出本片（不计未完成）；M3-6 按 C 路线定义投影坐标并继续实施；M3-7 的降级细则另见 DA124。

### 一、前置事实更新（DA122 之后的变化）

- mem 片已合入 master（尖端 `b8ff7592`，含 T1 `gn_mem_put_into`、T2 `gn_table_mod_count`/`view_epoch`
  回灌、T5 增量镜像默认关，DA113–DA118）；其收口范围从未包含 `gn_mem_key_*`，仓库内无该符号。
  继续等待不会产生键编码交付——B 由「建议」变为必然项，A（放开键算术入内核）须重开已收口分片，排除。
- `l2/code` 已合并 master（`7d69664982`）：双侧自动合并无损（`NativeTableStorage` 的 rowCodec 分发与
  mem 的 `kernelModCount` 双比并存，唯一 `DBRecordCodec.decode` 兜底仍恰 1 处）；头文件 221=221；
  `verify-code-m1.ps1` 15/15 PASS；Rust 全量 591 passed / 0 failed（合并后复跑）。

### 二、裁决一（B）：M3-5 取消出片

- 地址键算术继续且唯一由 Java `AddressMapDB` 实现；契约 §10.1-4 **不修订**，不建 `gn_mem_key_*`。
- M3-5 不再计入 code 片未完成项；接口规格 `design/l2-code-m3-mem-interface.md` §1 作废（保留备查），
  §2/§3 按本条与 DA124 修订后继续有效。
- 代价登记：Rust 侧只见不透明 long 键，无法自证 `key → address`；与 mem 共享同一份 `AddressMap`
  映射这一现状保留。将来若需键内核化，另立独立切片走 A 路线，不回填本片。

### 三、裁决二（C）：M3-6 投影坐标定义

mem 已收口，投影 ABI 由 code 片在统一 cdylib 的 `ffi_mem` 模块代为交付（属 C 路线的 mem 侧义务，
不再假定 mem 侧另有排期）：

- `gn_mem_initialized_iter` 返回**已初始化区间**，每项 `{key_lo: i64, key_hi: i64（不含）, space_id: u32,
  off_lo: u64, off_hi: u64（不含）, perm: u8, block_id: u32}`，按 `key_lo` 升序。
- 键区间由 Java 在 block 镜像推送（attach/reload）时以唯一实现（`AddressMapDB.encodeAddress`）算好
  随 span 附带；内核只排序/比较 long，不复制任何键算术——A 路线禁止的能力不借道引入。
  `space_id/off_*` 供 Java 侧重构地址与日志，不参与内核比较。
- `gn_mem_initialized_generation` 随 attach/reload/detach 递增（模式同 T2 的 `view_epoch`）。
- 门禁（M3-6 实施时）：投影区间与 Java `Memory` 初始化地址集逐段相等；内核归并序列与 Java
  `CodeUnitRecordIterator` 的 `(address, kind)` 序列逐条相等；完成后复跑 M3-10 交叉打开矩阵。

### 四、裁决三（原则）：M3-7 不建写事件订阅面

`memoryChanged` 回调入口按契约留 Java（细则与证据见 DA124）；table 平面写新鲜度由 T2 的
`view_epoch`/`gn_table_mod_count` + DA106 事务边界重绑保证，不新建 `gn_mem_subscribe_writes`。

### 五、不改变什么

五表行编解码所有权、唯一写路径（`gn_table_put`）、`gn_code_*_put/delete=0`、两个默认关开关、
六表 schema 与 `.gbf` 字节布局均不变；M3-6/7 完成前仍不得宣称 code 片完成。

---

## DA124 `l2/code`：M3-7 `memoryChanged` 失效契约按契约边界收口（2026-12-11）

**日期**：2026-12-11　**分支**：`l2/code`　**状态**：已落库。关闭 M3-7（降级收口形态：
入口留 Java、时机语义定格、不建写事件订阅 ABI）。

### 一、现状事实（代码为准）

1. 触发点唯一且同步：`MemoryBlockDB.putByte`/`putBytes` 写完成后在持 `memMap` 写锁内调用
   `MemoryMapDB.fireBytesChanged`（`MemoryBlockDB.java:434`、`:453`），后者同步调用
   `CodeManager.memoryChanged(addr, end)` 并发 `MEMORY_BYTES_CHANGED` 事件
   （`MemoryMapDB.java:551-563`）。语义只有 AFTER 一种，无 BEFORE。
2. 失效实现不消费区间：`CodeManager.memoryChanged`（`CodeManager.java:3039-3041`）忽略
   `addr/end`，在写锁内 `cache.invalidate()` 全量失效。区间精确失效只有潜在性能收益，
   本片无任何量测显示其为热点。
3. `gn_code_invalidate` 在 native 与 Java 代码中**不存在**（全仓检索 0 命中；设计稿「M1 已存在」
   为误记，已在本条更正）。新建它只能原样转发「全量失效」语义，无语义增量。
4. 写事件平面无源头：Java 块写走 pin/unpin + `ChainedBuffer`，`gn_mem_put_into` 无 Java 调用方
   （mem T1 census：`putByte/putBytes` 0 次/0 B）。在无人写入的内核平面上建
   `gn_mem_subscribe_writes`（BEFORE/AFTER 回调）只新增重入面，与既有「禁止回调内重入 Rust」约束冲突。
5. table 平面新鲜度已有保障：T2 的 `gn_table_mod_count`/`Engine.view_epoch` 回灌（DA114）+
   `NativeTableStorage` 双比、DA106 事务边界重绑、M3 的回滚/undo/redo 可读门禁。

### 二、裁决

- 回调入口留 Java（契约 §4.1 与片设计 §4.1 原裁定，本条予以确认而非新开工）；
  时机语义定格为「写完成、同步 AFTER、全量失效」。
- 不建 `gn_mem_subscribe_writes` / `gn_mem_write_generation` / `gn_code_invalidate`。
- 复测触发条件（与 mem T1/T3 同款处置）：出现经 `gn_mem_put_into` 的 Java 写流量，
  或量测显示 `memoryChanged` 频次构成热点时，重开为事件面建设。
- 规格备查：`design/l2-code-m3-mem-interface.md` §3 保留原文并标注本裁定，不实施。

### 三、证据

新增用例 `CodeManagerTest.testMemoryChangedInvalidatesCachedInstruction`
（`:Base:test -I docs/programdb/tools/native-code.init.gradle` 跑通，2026-12-11）：
同一指令两次取用返回同一缓存实例 → 在无关地址 `setShort(0xf400)` 写字节（经
`fireBytesChanged`→`memoryChanged`）→ 再取为新实例且助记符不变（全量失效语义钉住）→
被写字节解析为 `RefType.TERMINATOR` 流指令。行为与裁定前逐字一致，无产品代码改动。

### 四、不改变什么

`memoryChanged` 签名与语义、`CodeUnitCache`、任何 ABI、开关默认值均不变。
DA123 裁决二（M3-6 投影）不在本条范围。

---

## DA125 `l2/code`：M3-6 只读投影交付（DA123 路线 C 落地）（2026-12-11）

**日期**：2026-12-11　**分支**：`l2/code`　**状态**：已落库。交付 DA123 裁决二定义的投影
ABI 与 Java 推送/消费绑定；归并消费（`gn_code_unit_merge`）未实施，M3-6 整体仍未完成。

### 一、交付

- ABI 只追加 4 个导出：`gn_mem_set_block_addr` / `gn_mem_set_span_keys` /
  `gn_mem_initialized_generation` / `gn_mem_initialized_iter`；头文件 221 → **225 声明 = 225 导出**。
  结构体 `GnMemSpanKey`（16 B）与 `GnMemInitSeg`（48 B，space_id@32/perm@36/block_id@40），
  两侧布局由 Rust 与 Java 各一例测试钉住。
- 内核：`MemStore` 新增 `generation`（attach/reload/有效 detach/投影推送时递增）、
  `block_addr`、`span_keys`；`put_image`/`detach` 清除被替换块的投影事实，reload 后未重推的块
  直接缺席投影，不出陈旧区间。迭代按 `(key_lo, block_id, off_lo)` 全量排序，
  count-only（cap=0）与 fetch 两段式由代次守卫对账，无游标。
- 键边界（DA123 裁决二的硬约束）：键区间只由 Java 以 `AddressMapDB.getKey` 算出
  （首字节、末字节 +1），在 `MemoryBlockDB.pushNativeImage` 成功后随镜像推送；
  内核只存储/排序/比较，无键算术、无 `gn_mem_key_*`。
- 已初始化口径：只出 Buffer/FileBytes span；BitMapped/ByteMapped/Uninitialized 不出
  （与读路径拒绝 mapped span 同口径，见证据 §3 限制登记）。
- Java：`NativeMemoryView` 新增 `InitSegment` 与四个绑定；`initializedSegments` 做
  代次守卫的 count→fetch（3 次重试、100 万段防腐上限）。验收 init 脚本补
  `ghidra.db.nativeMem.enabled=true`——投影登记随原生读推送发生，缺此开关时程序级
  镜像永不推送（首跑时代次为 0，由此定位）。

### 二、证据（2026-12-11 当场复跑）

- Rust：`cargo test --offline` **595 passed / 0 failed**（lib 551；新增 4 例：布局、
  排序服务 Buffer+FileBytes 并排除 Uninitialized、代次递增与 reload 清键、拒绝路径）。
- 静态门禁：`check-header-exports.ps1` 225=225 PASS；`verify-code-m1.ps1` 15/15 PASS。
- Java：`:DB:test` 全量 **548/0/0/8**（新增投影布局与服务/清除 2 例）；
  `:Base:test` 三类 **46/0/0/0**，含程序级等价用例
  `testInitializedProjectionMatchesAddressMapKeys`（段集合首尾键值与
  `getKey(0x1000)`/`getKey(0x2fff)+1` 一致、升序不重叠、键跨度与偏移跨度相等、spaceId 一致）。
- 证据目录：`docs/programdb/evidence/l2-code/20261211-code-m3-6-projection/`。

### 三、未完成（不宣称 M3-6 完成）

`gn_code_unit_merge` 与 `CodeUnitRecordIterator` 退化、归并序列等价门禁、M3-10 矩阵复跑
归下一批（接口规格 §2.3/§2.4）。投影本身对读路径零影响：推送失败只吞异常，
最坏后果是块缺席投影，由归并门禁在实施时暴露。

---

## DA126 `l2/code`：M3-6 归并消费落地，code 片按修订范围收口（2026-12-11）

**日期**：2026-12-11　**分支**：`l2/code`　**状态**：已落库。关闭 M3-6 的归并消费；
M3 全部 14 条至此收口，code 片按 DA123 修订后范围**完成**（限制登记见 §三）。

### 一、交付形态（与早期规格的差异及理由）

- 内核：`gn_code_unit_merge_page`（追加 1 个导出，头 226=226、`gn_code_*` 35=35）无状态分页：
  每行以三个流的表头候选（`read_one` 定位读）+ DA125 投影段快照按
  `(key, rank)` 挑取，rank 指令 < 数据 < 内存；resume=(key,rank) 唯一定位。
  代次守卫钉住投影快照，变动整页拒绝、调用方整条回退。
- Java：`CodeUnitRecordIterator` 的合并行走只替换「两路定义流的归并」一环——
  地址集行走（`addrIt`）、contains 跳过、缓存未定义回退、对象创建（cache）全部原样复刻。
  长度/外延留在 Java 对象上（指令长度源于原型、数据长度源于 DataType，均为 Java 语义），
  这是与早期规格 §2.3「内核一次产出全行」的核对后修正，写在此处备查。
- 入口守卫：仅 forward + 单区间地址集 + 无跨界条目 + 合并取数全程成功时走合并路径；
  反向、多区间、跨界、任何失败一律整条旧路径。内存行本代不发射单元（成员仍来自
  `addrIt`），故 mapped span 不进投影不影响本代 walk 正确性。

### 二、证据（2026-12-11 当场复跑）

- Rust 604/0（纯逻辑 4 例 + FFI 集成 1 例：真表真投影合并/分页续传/代次拒绝/bm=0 退化）。
- 静态门禁：header 226=226、`verify-code-m1.ps1` 15/15（含 `native-view-single-adapter`：
  合并行类型以适配器自有 `MergedRow` 暴露，未泄漏）。
- Java：`:DB:test` 548/0/0/8；`:Base:test` 三类 47/0/0/0，含等价用例
  `testMergedCodeUnitSequenceMatchesLegacyMerge`（旧合并 vs 合并路径逐条相等，
  含长度与跨界回退序列）。
- 交叉打开矩阵复跑 RESULT PASS（native 腿补 `nativeMem.enabled=true`）；
  证据 `evidence/l2-code/20261211-code-m3-6-merge/`（复跑 summary 另存，
  DA121 证据原样保留）。

### 三、完成宣告与限制登记

M3 的 14 条：完成 10（1a/1b/2a/2b/3a/3b/4/6/10/11）、取消 1（5，DA123）、
降级收口 1（7，DA124）、移出本片 2（8/9，DA119）。按 DA67「片不算完成直到 M3 落地」
与 DA79 的收口形态，**code 片按 DA123 修订后范围完成**。限制登记（不阻塞收口，
再现流量时重开）：反向/多区间走旧合并；内存行不发射单元；无状态探针每行 3 定位读；
mapped span 不进投影；`nativeCodeRowCodec` 默认仍关（翻默认另行裁决，本批不决定）。

### 四、下一步

本分支合入 master（合入后于 master 侧更新 `STAGE-INDEX` 的 LS-2 状态格）；
下一 DA 号从 DA127 起。

---

## DA127 登记清理：阶段 A 复核清单与 STAGE-INDEX 注记的两处过期条目（2026-12-11）

**日期**：2026-12-11　**状态**：已落库（纯文档，无代码改动）。清理对象为评审时点之后已被
后续裁定取代、但仍挂在未闭清单上的两条登记，历史表述保留备查，只更正复核口径：

1. `docs/programdb/L2-STAGE-A-EXIT-REVIEW.md` §5 第 1 项（LS-1 四笔债务）：已按 T1–T5 处置
   （DA113 落地、DA117/DA118 门控、DA116/DA115 停车），终态见片设计 §11.11；不再作为
   阶段 B 未闭项，停车触发条件照常有效。
2. 同文件 §5 第 4 项与 `STAGE-INDEX.md` §4.1 注记中的「code-M2 停放（DA111，前置 UC-C2/C3/C4）」：
   已由 M2 关账（DA105）与 M3 收口（DA126）取代，作废。

另记：片设计 §11.10 `rebuild` 行登记的 `db/Table.java:529-531` maxKey 扫描方向偏离
不随本条处理，解耦单独修复（下一批）。

---

## DA128 `db/Table`：rebuild 取最大键而非最小键（§11.10 已知偏离修复）（2026-12-11）

**日期**：2026-12-11　**状态**：已落库。修复 LS-1 片设计 §11.10 `rebuild` 行登记的已知偏离，
与内核 `rebuild` 的停车裁定（DA116）解耦：Java 侧偏离单独修，停车结论不变。

- 缺陷：`Table.rebuild` 维护 `maxKey` 时比较写反（`maxKey.compareTo(key) > 0` 时替换，
  留下的是最小键）；收尾处的守卫只允许抬高存储值，而算出的最小值永不大于存储值，
  于是重建永远修不好陈旧偏低的存储 `maxKey`，`getKey()` 可重发在用键。
- 修复：比较改 ` < 0`（保留最大者）+ 一行注释说明原错误形态。
- 证据：新增 `TableTest.testRebuildRestoresStaleMaxKey`——回退修复时红
  （`expected:<90> but was:<10>`），修复后绿；`db.TableTest` 全类 3/0。
  夹具：键 0..90 步长 10 十条，反射压低 `tableRecord.maxKey`/`maximumKey` 至 10 后 rebuild，
  断言存储最大值恢复 90 且 `getKey()==91`。

---

## DA129 `LS-3` T2 开工：原生索引执行序列立项 + C2-b 认定 + Phase 1 点查原生化（2026-12-11）

**日期**：2026-12-11　**分支**：`ls3/t2-native-index`（独立 worktree，自 master `0e84acc1f8` 起）
**状态**：已落库。落实 DA111 登记的三笔 T2 前置中可开工部分；执行计划见
`docs/programdb/plans/2026-12-11-ls3-t2-native-index.md`。

### 一、C2-b 认定：视为满足

记录号分配留 Java（`Table.getKey()`，code 片 DA120 同一裁定先例）；写代次计数已下沉
（DA114 `gn_table_mod_count`/`Engine.view_epoch`）；Symbols 主表计数账目由既有原生写路径
同一笔维护（DA82 写后读回证据）。不再单列为前置。

### 二、Phase 1 交付：固定宽索引点查原生化

- `FieldIndexTable.findPrimaryKeys` 新增原生路线：单值字节区间
  `[value+minPk, value+maxPk]`（复用 `NativeIndexFieldIterator.bounds`）+
  `NativeRawKeyCursor` 直读逐行解码取主键。扫描迭代器按值去重、不能服务点查，
  故直用裸键游标并在 `NativeIndexFieldIterator` 新增 `pointQueries()` 计数。
- 拒绝面：变长（0x34）、截断值、内核不可用——全部计数（`recordUnsupported`/
  `recordFallback`）后整查回退 Java B-tree，永不逐条混用；开关沿用
  `ghidra.db.nativeL2IndexRow.enabled`（默认关）。`getKeyCount` 经 `findPrimaryKeys` 自动受益。
- 证据：`NativeIndexRowStreamTest` 新增 3 例当场绿——同值多行点查与 Java 逐条相等
  且计数器递增、负值点查一致、变长点查正确且 unsupported +1/point 不动。
  （命令：`:DB:test -I docs/programdb/tools/native-code.init.gradle --tests db.NativeIndexRowStreamTest（点查 3 例）`，3/0/0/0。）

### 三、未完成（不宣称 T2 完成）

- Phase 2：变长索引点查（`getSymbols(String)`）与迭代 startField/反向形态补全。
- Phase 3：索引维护原生化（UC-C5 写侧：字段键节点写路径 + 表打开语义 + 路由），
  双向互读门禁是硬条件。
- Phase 4：查询面审计、开关 A/B 与默认裁决（与 code rowCodec 默认打包裁决）、收口。

UC-C5 读侧已由 LS-4 交付（裸键迭代），本条不重复计功；原文 §9.2「符号查询脱离 JVM」
的终态判据在 Phase 4 审计前继续保持不宣称。

附带修复（同批）：全局计数器（unsupported/fallback）的既有绝对零断言改为增量断言——
新点查拒绝计数使旧断言顺序敏感而失败，根因是断言形态而非产品行为；索引四类
（NativeIndexRowStream 17 + DBIndexed 24 + DBFixedKeyIndexed 23 + Sparse 5）全绿。

---

## DA130 `LS-3` T2 Phase 2：变长索引点查原生化（2026-12-11）

**日期**：2026-12-11　**分支**：`ls3/t2-native-index`　**状态**：已落库。关闭执行计划
（`plans/2026-12-11-ls3-t2-native-index.md`）的 Phase 2；Phase 3（维护原生化）与
Phase 4（查询面审计、默认裁决）未开工。

### 一、交付

- 内核：`fieldkey::compare_var_keys` 按 Java 语义比较变长键——字符串部分按
  UTF-16 码元序（与标量序在星平面字符上不同，已有针对性用例）、null 最小、
  主键部分按签名序；`KeyOrder` 新增 `var_pk` 通道，`for_key_type(0x34/0x84)`
  接入；引擎 `open_raw_iter` 放行该 family 的界（其余非固定宽形状拒绝不变）。
- 格式统一（本批核心修正）：`FieldLeaf::key`/`FieldInterior::key` 改回全存储
  编码。此前剥掉长度前缀与界格式不一致，且 null/空串在剥离后不可分
  （空串点查的定位单调性在 null 共存时不成立）。消费者同步更新：
  fieldnode/field_iter 单测期望、raw 有界集成测试期望。Fixed 形状行键不变。
- Java：`NativeIndexFieldIterator.bounds` 变长分支补长度前缀（`getBinaryData`
  对 StringField 不含前缀，与存储格式对齐）；`findPrimaryKeys` 变长/截断均走原生：
  截断值保留主表复核（与 Java 路径同逻辑）。扫描迭代的变长拒绝维持（Java 自身拒绝，
  无差距）；`startField` 四参形态全仓无生产调用方，不立项。
- 开关不变：`ghidra.db.nativeL2IndexRow.enabled` 默认关，拒绝/回退全程计数。

### 二、证据（2026-12-11 当场复跑）

- Rust：`cargo test --offline` **606 passed / 0 failed**（含变长比较 1 例、
  bounded var 扫描 1 例、`raw_key_ffi` 更新后全绿；`dbdump_verify`/
  `mem_rows_no_jvm` 未受格式变更影响）。
- Java：索引四套件 **69/0/0/0**（`NativeIndexRowStreamTest` 17 例含变长点查：
  前缀碰撞行只回精确值、70 字符与 69+`y` 双截断行各回其一且计数器证明内核服务；
  夹具用 4096 缓冲独立 DBHandle，共享 256 缓冲放不下截断键长 72）。
- 静态门禁在本批提交前复跑（见提交记录）。

### 三、未完成

Phase 3（索引维护原生化：字段键节点写路径 + 双向互读门禁）与 Phase 4
（查询面对账 + 默认开关 A/B 与裁决）未开工，按计划顺序推进。

---

## DA131 `LS-3` T2 Phase 3 探针：变长叶内核写格式与 Java 逐字节对拍（2026-12-11）

**日期**：2026-12-11　**分支**：`ls3/t2-native-index`　**状态**：已落库（探针批次；
Phase 3 主体未开工，不宣称维护原生化完成）。

### 一、交付

- 内核单叶写：`fieldnode::insert_var_key`/`delete_var_key` 镜像 Java
  `VarKeyRecordNode.insertRecord`/`remove` 的尾部打包布局（记录逆序打包、
  入口表原位移位、绝对偏移），按 `compare_var_keys` 定位插入点。
  探针范围外明确拒绝：满叶（`Full`，Java 走分裂）、重复键（`Exists`）、
  超限体（`TooLarge`，Java 走 chained）、间接体（`Indirect`）、非变长序（`Unsupported`）。
- 格式统一：`FieldLeaf::key`/`FieldInterior::key` 改回全存储编码（长度前缀在内）。
  此前剥前缀与界格式不一致，且 null 与空串在剥离后不可分（定位单调性在
  null 共存时不成立）。消费者同步：fieldnode/field_iter 单测期望、
  `raw_key_ffi` 集成期望；`native_reader`/`dbdump` 不经该 API，不受影响
  （cargo 全量含 `dbdump_verify`、`mem_rows_no_jvm` 绿为证）。

### 二、证据（2026-12-11 当场复跑）

- 黄金对拍：Java 侧临时探针抓取真实叶字节（4096 缓冲 DBHandle 写 alpha1000/
  beta1001/alpha1002 三条索引记录，根叶 4091 字节，条目偏移 4074/4057/4041），
  Rust 侧从空叶按同序插入后逐字节相等（`var_leaf_insert_matches_the_java_produced_bytes`）。
  字节相等 ⇒ Java 读取器按构造可读（Java 读逻辑对字节确定）。
- Rust：`cargo test --offline` **609 passed / 0 failed**（lib 561；新增写入 3 例：
  黄金对拍、乱序插入/删除经 `FieldLeaf` 回读、满叶拒绝）。
- Java：索引四套件 **69/0/0/0**（格式变更后复跑全绿，含 DA130 变长点查端到端）。
- 静态门禁在本批提交前复跑（见提交记录）。

### 三、未完成（Phase 3 主体）

引擎集成（`gn_table_open` 字段键表打开语义、`NativeTableStorage` 白名单扩展）、
分裂/合并与 chained 体、更新就地改写、Java `IndexTable` 路由与开关、
双向互读全文件门禁（Java 开/存/重开内核维护的索引）。按计划顺序另批推进，
每批补 DA。

---

## DA132 `LS-3` T2 Phase 3 第一步：字段键引擎写入口（单叶根，探针级）（2026-12-11）

**日期**：2026-12-11　**分支**：`ls3/t2-native-index`　**状态**：已落库。接 DA131 探针：
把单叶写格式接进持久引擎的 FFI 面（仍不宣称 Phase 3 主体完成）。

### 一、交付

- ABI 只追加 2 个导出：`gn_table_put_fieldkey` / `gn_table_delete_fieldkey`
  （头文件 226 → **228 声明 = 228 导出**）。键为完整存储编码
  `[len][value][primaryKey]`，与读侧裸键游标同格式。
- 引擎：`put_fieldkey_body`/`delete_fieldkey_body`（`view_epoch` 按 DA114 语义递增；
  flat 引擎为明确拒绝存根）。范围：根为单变长叶才写；内部分裂、就地更新、
  chained 体、非变长序一律拒绝（错误信息点名待办项）。新建根缓冲跳过 id 0
  （长键打开路径先消耗系统缓冲、字段键打开尚未注册，见 §三）。
- 附带修复（集成测试逼出）：`fieldkey_write` 的失败路径曾漏释放
  `get_buffer` 的锁，重复键拒绝后整表 "Locked buffer: 0" 楔死；现失败与
  NotFound 早返回统一释放（dirty=false），后续同类引擎路径须照此办理。

### 二、证据（2026-12-11 当场复跑）

- Rust：`cargo test --offline` **610 passed / 0 failed**（lib 561 + 集成 49；
  新增 `fieldkey_put_delete_roundtrip_survives_reopen`：文件型 bmgr 上
  put×3/重复拒绝/delete×2/精确范围读回全绿——文件重开段已按 §三移出本批，
  测试名保留历史命名）。
- Java：索引四套件 **69/0/0/0**（DLL 含新导出，存量路径未变）。
- 头文件：`check-header-exports.ps1` **228=228 PASS**；`verify-code-m1.ps1` 静态门禁复跑见提交记录。

### 三、未完成（Phase 3 主体，下一批）

1. **打开路径注册**：字段键表打开时分配系统缓冲并在主表登记（现直写根缓冲
   在文件缓冲表外，重开不可见——探针测试已为此移出重开断言并留 NOTE）；
   这是 Java 路由的前置。
2. 分裂/合并与内部分支（变长 interior 节点写）、chained 体、更新就地改写。
3. Java `IndexTable.addEntry/deleteEntry` 路由（开关默认关、整表回退）+
   双向互文件门禁（Java 开/存/重开内核维护过的索引）。
4. Phase 4 查询面对账与默认裁决不变。

---

## DA133 `LS-3` T2 Phase 3：字段键分裂与内部分支引擎落地（2026-12-11）

**日期**：2026-12-11　**分支**：`ls3/t2-native-index`　**状态**：已落库。接 DA132：
字段键写路径从单叶探针升级为整树（下降、叶分裂、内部分裂上行、根替换），
save 重开持久化打通。不宣称 Phase 3 完成（见 §三）。

### 一、交付

- 纯函数（镜像 Java 算法逐行对照）：`split_var_leaf`（`getSplitIndex` 字节中点 +
  `splitData` 搬运与偏移修正）、`insert_var_interior_entry`/`update_var_interior_key`
  （`insertEntry`/`updateKey`）、`split_var_interior`（`getOffsetIndex` +
  `moveKeysRight`）、`build_var_interior`（新根两子）、`var_interior_lower_bound`。
- 引擎：`fieldkey_write` 改为暂存事务——下降收集祖先链，叶插入满则分裂并把新兄弟
  条目上行插入（内节点满则再分裂，根可替换）；sependor 更新沿 idx==0 链上传播
  （放不下时拒绝，见 §三）。全部镜像先算完再一次释放写回，拒绝路径零写入；
  所有经手缓冲（含失败路径）均释放，DA132 的锁泄漏教训已成默认结构。
- 持久化定性（本批实测澄清）：内核 Bm 的跨关持久化契约是 `gn_bmgr_save` →
  开存档文件（smoke 测试同 modelo），同路径 close/reopen 不保证新缓冲落盘；
  这与 Java 侧由事务 checkpoint 驱动落盘的模型一致。探针测试的
  重开段已按此模型恢复（save→open saved→按 root 打开读回）。

### 二、证据（2026-12-11 当场复跑）

- Rust：`cargo test --offline` **612 passed / 0 failed**（lib 563；新增纯函数 2 例
  ——叶分裂保序、内节点建/插/改/分裂往返；集成新增多叶树 200 键灌入逼出
  内部分裂、删 1/3、save 重开全量对拍）。
- Java：索引四套件 **69/0/0/0**（DLL 含新引擎逻辑，存量路径未变）。
- 头文件/静态门禁在本批提交前复跑见提交记录。

### 三、未完成（Phase 3 余项）

- 更新就地改写（`Exists` 仍拒绝）、chained 体（超限体仍拒绝）、非根叶摘除
  （删空叶时拒绝）、separator 放不下时的内部分裂更新（`keyChanged` 分裂形态）。
- Java 路由（`IndexTable.addEntry/deleteEntry` 开关路由 + 双向互读全文件门禁）：
  下一批；路由前的打开路径主表登记沿用长键通道（字段键表经 Java Table 打开）。

---

## DA134 `LS-3` T2 Phase 3：变长索引维护路由（Java 接线第一批）（2026-12-11）

**日期**：2026-12-11　**分支**：`ls3/t2-native-index`　**状态**：已落库。接 DA133：
变长（0x34/0x84）索引的维护从 Java B-tree 切到内核（开关默认关）。

### 一、交付

- `db.NativeFieldKeyTable`：按根 id 打开字段键表的内核句柄（复用
  `NativeRawKeyCursor` 的 Loader/loadLib 形态），put/delete 后回传新根。
- `FieldIndexTable.addEntry/deleteEntry` 路由：开关开 + 变长索引时走内核，
  成功后经新增的 `Table.updateRootBufferIdFromNative` 同步持久根（与
  `putNativeRecord` 的两字段同步同形）；句柄按根缓存，根不一致（分裂后根变化、
  Java 回退写、回滚恢复）时重开，Java TableRecord 始终是根权威。
  任何失败计数（`recordFallback` + warn）后整条回退 Java 写，绝不逐条混用。
- 维护计数独立于点查/扫描：`maintenanceWrites()`。
- 键字节按存储格式组装（`Field.write`），与 DA130 的界格式一致。

### 二、证据（2026-12-11 当场复跑）

- 新增端到端用例 `NativeIndexRowStreamTest.testNativeMaintenanceVariableIndexRoundtrip`：
  开关开时经主表写 5 条 → 维护全走内核（计数 +5）；同值点查内核与 Java 两路一致；
  删除后维护计数再 +1 且两路点查皆空。插曲：首跑红在计数断言，根因是测试辅助
  `primaryKeys()` 把开关关掉导致删除走 Java——已修正用例顺序（保留诊断痕迹于用例注释）。
- Java 全量：`:DB:test`（init 脚本）**557/0/0/8**；索引四套件含新用例 **72/0**。
- Rust 全量 **610/0**（DLL 含 DA133 引擎逻辑，Java 侧无回归）；静态门禁复跑见提交记录。

### 三、未完成

- 固定宽（0x33 等）索引维护：内核固定键叶写路径未做，路由只认变长（C2 下一批）。
- 更新就地改写、chained 体、删空叶摘除仍拒绝（索引维护路径走删+加，不受影响）。
- 全文件双向互读（Java 开/存/重开内核维护过的索引表、Symbols 语料对拍）：
  下一批随固定宽路由一起做；Phase 4 查询面对账与默认裁决不变。

---

## DA135 `LS-3` T2 Phase 3：固定宽索引维护原生化（2026-12-11）

**日期**：2026-12-11　**分支**：`ls3/t2-native-index`　**状态**：已落库。接 DA134：
固定宽索引（0x33/0x36）的维护同样切到内核（开关同 DA134，默认关）。

### 一、交付

- 纯函数（镜像 `FixedKeyFixedRecNode`/`FixedKeyInteriorNode`）：type 7 叶
  内联条目插入/删除/分裂（分裂点 `count/2`）、type 5 内节点插入/分裂/新建，
  叶子条目布局与 Java 抓获字节逐字节对拍（4091 字节黄金叶：头 07|count=4|
  prev/next=-1，条目 stride 16 按序）。
- 引擎：`fieldkey_write` 泛化为模式分发（变长 `Var` / 固定 `Fixed{key_size,
  record_length}` 共用下降、暂存提交与 separator 传播骨架）；固定模式要求
  `KeyOrder` 带整数分量（0x33/0x36），type 6 叶（固定键变长体）仍拒绝。
  索引表 `fixed_length=None` 时记录长按 0 取（索引记录恒空体）。
- Java：`FieldIndexTable.nativeWriter()` 门控放宽到 0x33/0x36（与 0x34/0x84 并列），
  其余不变（整表回退、计数、根同步）。

### 二、证据（2026-12-11 当场复跑）

- Rust：`cargo test --offline` 全量绿（lib 含固定黄金对拍与分裂往返；
  集成新增 `fixedkey_tree_grows_across_splits_and_survives_save_reopen`：
  200 键多叶灌入、删 1/3、save 重开全量对拍）。
- Java：索引四套件含新增端到端用例
  `testNativeMaintenanceFixedIndexRoundtrip`（开关开时主表写入维护全走内核、
  两路点查一致、删除路由计数 +1）全绿；DB 全量回归见提交记录。
- 头文件/静态门禁在本批提交前复跑见提交记录。

### 三、未完成

- 全文件双向互读门禁（Java 开/存/重开内核维护过的索引表 + Symbols 语料对拍）：
  下一批；Java 路由已切换维护面，该门禁是切换默认开的前置而非正确性补丁
  （同 DBHandle 内互读已证，跨文件重开由 save 模型在 Rust 侧已证）。
- 更新就地改写、chained 体、删空叶摘除：索引维护路径恒为删+加、索引体恒空，
  不必需；通用字段键表（非索引）写入需要时再立项。
- Phase 4（查询面对账、开关 A/B 与打包默认裁决）不变。

---

## DA136 `LS-3` T2 Phase 3 收口：全文件双向互读门禁（2026-12-11）

**日期**：2026-12-11　**分支**：`ls3/t2-native-index`　**状态**：已落库。Phase 3 关闭。

### 一、交付

- 全文件互读用例 `testKernelMaintainedIndexSurvivesSaveReopenBothDirections`：
  固定宽 + 变长两张索引表在开关开时经内核维护 → `saveAs` 落盘 → 关库重开后
  Java B-tree 逐项读出（方向一：Java 读内核写的）；再开开关在重开的文件上
  内核继续维护（add×2 + delete×1）→ 再次 saveAs → Java 复验终态（方向二）。
  两次保存用不同 db 名（BufferFileManager 文件编号按管理器重启，复用同名必撞，
  沿 DBFixedKeyIndexedTableTest 既有模式）。
- 至此 Phase 3 的维护面（0x33/0x34/0x36/0x84 形状）全部走通：读（DA129/DA130）+
  写（DA131–DA135）+ 文件互读（本条）。

### 二、证据（2026-12-11 当场复跑）

- 新增用例单独运行绿；索引四套件与 DB 全量回归在本批提交前复跑见提交记录。

### 三、收口与余项

- Phase 3 关闭。更新就地改写、chained 体、删空叶摘除确认为索引维护路径
  不必需项（维护恒为删+加、索引体恒空），按通用字段键表写入需求另立项，
  不再挂在本计划下。
- Phase 4（查询面对账、开关 A/B 性能与默认裁决）未开工，与 code rowCodec
  默认裁决打包进行。

---

## DA137 `LS-1` mem 评审三 Blocker 裁定落地（2026-12-11）

- **背景**：六维度评审（`docs/programdb/design/ls1-mem-rust-review-2026-12-11.md`）定三 Blocker；
  裁定见 `docs/programdb/design/ls1-mem-blocker-adjudication-2026-12-11.md`（优先级 B2→B1→B3）。
- **B2（P0，覆盖率判据盲区）**：`run-l1-mem-slice.ps1` 加两条硬门——开档
  `nativeBytes == bytesRead` 与 `fileBytesSkipped == 0` 任一不满足即 throw，gate 表达式同步；
  `MemSliceOracle` 新增 `fileBytesSkipped` 前后差计数（`MEMSLICE_FILEBYTES_SKIPPED` 标记），
  把「期望间隙」由豁免变可审计计数。主设计 D7 与 `mem-slice-export.md` §8 回写。
- **B1（P1，写错层 + 测试假绿）**：Rust `plan_write` 对 `FileBytes` span 拒绝 `-12`
  （镜像给 original 链、Java 写 layered 链，写穿即腐败；接线待 T5 双链镜像）；
  Rust 测试改写为 `put_into_refuses_file_bytes_bytes`（断言 -12 且 original 链零变动）；
  `MemoryBlockWriteEquivalenceTest` 加真门禁——无 kernel/无 native manager 整类 skip 不假绿；
  写后重开读回断言 `fileBytesSkipped` 增长且 fallback 为 0，另加 untouched 腿断言
  `getNativeServedReads` 增量 > 0。主设计 §10.6/§11.11 回写。
- **B3（P2，填零表述三方不一致）**：Rust 读 `Uninitialized` 保留填零（存储层语义）；
  `mem.rs` 与 `ffi_mem.rs` 两处注释及两测试头注改准「壳层政策不下沉 ABI」；
  M1 计划 `2026-12-07-ls1-mem-m1.md` 两处加 2026-12-11 口径注记。Java 代码不动。
- **证据**：Rust `cargo test --offline --lib ffi_mem` 30 passed（含改写拒绝测试）；
  Java 定向三类经 `native-managed.init.gradle` 真跑全绿——NativeRead 10/0、WriteEq 3/0、
  MemSliceOracle 5/0（skipped=0）；无 DLL 时 WriteEq/NativeRead 整类 skip（JUnit XML skipped=1）。
  脚本解析 `[scriptblock]::Create` OK；完整 npp/shell32 两语料闸门未在本批重跑。
- **未做（另行排期）**：R-M1 `gn_mem_set_span_keys` 先拷后验长、J-M6 `buildNativeImage`
  伪造条目、T-M1/T-M2 覆盖率监控与 Assume 跳过看守；`gn_mem_put_into` 的 Java 接线待 T5。

---

## DA138 `LS-1` mem 评审残余收尾：J-M3/J-M6 落地、T-M1 闸门、T-M2 等式断言与 280B 标注（2026-12-11）

- **背景**：DA137 的「未做」清单本批处理两项——J-M6（`buildNativeImage` 伪造条目）与
  T-M1/T-M2（覆盖率监控与 Assume 跳过看守）。依据仍是
  `docs/programdb/design/ls1-mem-rust-review-2026-12-11.md` 与三 Blocker 裁定稿
  `ls1-mem-blocker-adjudication-2026-12-11.md`。
- **J-M3（伪 kind 收口，DA137 未单列、本批一并）**：Rust 新增 `Unrouted = 5`（`mem.rs`），
  既有 kind 数值不变；`ffi_mem.rs` span-keys 校验接受 0..=5；`MemoryBlockDB.java` 新增
  `SUB_KIND_UNROUTED = 5`，`buildNativeImage` 对超出已路由数组的 kind 一律填 Unrouted
  标记（不再按 kind 合并/伪造条目，J-M6 同一改动点）；`NativeMemoryView.java` 注册表
  `.check(4, ...)` 改 `.check(5, ...)`；Rust `mem` 测试 45 passed。旧 DLL 无 Unrouted
  分支，Java 只填标记、从不下发，跨版本 fail-closed 不变。
- **J-M6（`setStartAddress` 标脏）**：`moved` 时在 `oldStart` 处追加 `unrouted` 脏区间，
  `markDirty(..., false)`。分拆保留 `first`/`second` 两半的用户标志，供
  `splitBlock` 的 `orMerge` 合并（`first.unrouted` 不携带方向是既有行为，本批不改）。
- **T-M1（Assume 跳过看守）**：新建 `docs/programdb/tools/run-l1-mem-gate.ps1`——构建
  release DLL（同步模块副本，哈希校验）、`cargo test --lib mem`、再逐套件跑六类 Java
  测试（`native-mem.init.gradle`），每套件断言 `failures==0 && errors==0 && skipped==0 &&
  tests >= 基线`，基线取自 2026-12-11 JUnit XML 实测（NativeRead 10 / WriteEq 3 /
  Differential 3 / FileBytesWritePath 3 / MemSliceOracle 5 / NativeMemoryView 13）；
  finally 按字节恢复 build-id 属性并校验模块 DLL 哈希（沿用 `run-l1-btree-gate.ps1`
  范式）。ChainedBuffer（3）/ TableKeyPolicy（1）同批跑绿，但护的是 buffer/table 层，
  不纳入本闸门。
- **T-M2（弱 PASS 判据）**：`MemSliceOracleTest` 新增等式断言
  `bytesRead == nativeServedBytes` 与 `fileBytesSkipped == 0`（强断言保留 `served > 0`）；
  `evidence/l1-mem/20261207-mem-slice-oracle/` 新增 `README-weak-pass.md`，把该次
  `nativeBytes=280`（覆盖率 0.003 %）的 PASS 标注为「弱 PASS（旧判据）」——不回改原
  `run-summary.json`，留作判据盲区的不可变证据。
- **证据（2026-12-11 真跑）**：`cargo test --offline --lib mem` 45 passed；release DLL
  重建并同步模块副本（SHA256 `66EBEC41DFBD5098D84C71D5EA5E5798BFDBB8B3F5F1C10ECAF7E396B91ED24A`，
  双份一致）；Java 定向三类 NativeRead 10/0、WriteEq 3/0、MemSliceOracle 5/0（skipped=0）；
  补跑 Differential 3/0、FileBytesWritePath 3/0、NativeMemoryView 13/0、ChainedBuffer 3/0、
  TableKeyPolicy 1/0；`MemSliceOracleTest` 新等式断言定向重跑 5/0 通过；新闸门脚本首跑
  PASS（`build/l1-mem-gate/gate-summary.txt`，cargo mem 45 passed，DLL 哈希同上）。
- **未做（仍另行排期）**：R-M1（`gn_mem_set_span_keys` 先拷后验长）、
  `gn_mem_put_into` 的 Java 接线（T5）；完整 npp/shell32 两语料闸门未在本批重跑
  （`run-l1-mem-slice.ps1` 的等式/`fileBytesSkipped` 硬门为 DA137 已落地，本批未改）。

> **状态订正（DA139，2026-12-12）**：上行已过期——T5 接线与两语料闸门均已于 DA139 落地，
> 仅 R-M1 仍另行排期。

---

## DA139 `LS-1` T5 块级写接线与两语料闸门重跑（2026-12-12）

- **背景**：DA138 未做清单三项——R-M1（`gn_mem_set_span_keys` 先拷后验长）、
  `gn_mem_put_into` Java 接线（T5）、npp/shell32 两语料闸门。本批处理后两项。
- **T5 接线**（DA137 裁定：双链镜像契约推迟为按收益停车、不作接线前置）：
  `NativeMemoryView` 新增 `putInto`/`callPutInto` 绑定 `gn_mem_put_into`
  （Scratch 拷贝、`count>len` 拒收、零长臂）；`MemoryBlockDB` 新增独立写计数
  `getNativeServedWrites()`/`getNativeServedWriteBytes()` 与门控
  `canRouteWriteToNative`（逐子块仅 `BufferSubMemoryBlock` 且 `getNativeSegments()!=null`
  合格；FileBytes/Uninitialized/mapped/Unrouted 一律 Java 分发），
  `putNative` 三态（SERVED 计写计数 / GAP 整段回退 Java 不计数 / FAULT latch），
  私有 `putBytes`/`putByte` 整段接入。kernel `plan_write` 对 FileBytes/Uninitialized
  段整笔拒写 `-12`（全有全无、零写）语义不变。
- **验证**：`MemoryBlockWriteEquivalenceTest` 5/0（新增 Buffer 段 kernel-served 与
  FileBytes 段零写两守卫）；读侧基线 NativeRead 10 / MemSliceOracle 5 /
  Differential 3 / FileBytesWritePath 3 / NativeMemoryView 13 全绿 skipped=0。
  六类闸门 PASS（`build/l1-mem-gate/gate-summary.txt`，cargo mem 45 passed；
  release DLL SHA256 变更为 `2F3A54D8CF5CB08114B5C4747BBC965D832B068A1710240F74B88F065331ED24`，
  双份一致，闸门仅 WARNING）；基线 `minimum` 3→5 两处对齐。
- **两语料重跑**（单树自复制守卫修复后，以 DA137 等式硬门）：
  npp `evidence/l1-mem/20261212-mem-slice-oracle-npp/` 8 块 / 8,566,392 B 全经 kernel
  （servedReads=61，normalizedIdentical=true）；
  shell32 `evidence/l1-mem/20261212-mem-slice-oracle-shell32/` 10 块 / 8,176,272 B 全经 kernel
  （servedReads=54，normalizedIdentical=true）。替代 280B 弱 PASS（DA138 标注作废）。
- **工具**：`run-l1-mem-slice.ps1` 交换段加自复制守卫（`Worktree==MainRepo` 单树运行，
  PowerShell 拒绝源=目标）；脚本原 `Restore-Runtime` 已自带哈希校验，两语料跑完
  build 目录已清理、运行时哈希不变。
- **未做**：R-M1 仍另行排期（`ffi_mem.rs:1235` 先拷后验，唯一越界读面，评审建议最先修）；
  双链镜像 / 增量镜像（D13）停车不变。

---

## DA140 `LS-3` T2 Phase 4 审计：0x32 路由补齐 + 查询面对账 + 默认不翻（2026-12-11）

**日期**：2026-12-11　**分支**：`ls3/t2-native-index`　**状态**：已落库（本地分支；
master 合入待工作树空闲后做）。Phase 4 审计批次；不宣称 T2 完成、不翻默认。

### 一、交付

- 0x32/0x31/0x30 与 legacy 0x80–0x82 分量序入 `KeyOrder`，路由门控放宽到全部分量序形状
  （Symbols locator-hash 索引 0x32 自此维护走内核）。端到端用例
  `testNativeMaintenanceIntIndexRoundtrip`（含负值序、路由计数、删除路由）绿。
- 静态对账：`getPrimarySymbol`/`getSymbols(AddressSet)`/按地址迭代走 0x33 扫描（LS-4 原生）；
  `getSymbolIDs/hasSymbol/moveAddress` 走 0x33 点查（DA129）；按名走 0x34 点查（DA130）
  与变长扫描拒绝（Java 自身拒绝同型，parity）；按命名空间走 0x33 点查/扫描；
  locator（name,addr,ns）走 0x32 范围扫描（固定宽原生）+ 维护（本批）。
  维护面：ADDR/PRIMARY/NAME/PARENT/HASH 五索引的 add/delete 全路由（DA134/DA135/本批）。

### 二、证据（2026-12-11 当场复跑）

- 读侧决定性实验（同 JVM 同库翻转开关逐符号对拍，WinHelloCPP 已分析工程，
  724 个主符号 × 按地址/主符号/按名/locator 四类查询）：**0 不一致**。
- 写侧收敛实验（同 JVM 双库同序 600 操作、1024 小缓冲逼分裂，终局索引内容
  Java 维护 vs 内核维护全等）：通过（`testMaintenanceWriteSideConvergesWithJava`）。
- 语料审计（WinHelloCPP 导入+全分析，`nativeL2IndexRow` 开/关双腿各两跑，
  `SymbolTraceDriver` digest 对比 + `AuditPrint` 计数）：
  开计数 servedRows≈33–38k、pointQueries≈42–43k、maintenanceWrites≈163k、
  fallbackWarnings=0；唯一拒绝为变长扫描 7522 次（Symbols#0/#9，parity 项）。
  **但 digest 系统性分歧未归因**：OFF 两跑行数稳定 1674（fnv 内容仍逐跑不同——
  分析本身非确定）、ON 两跑 1239/1300 系统性偏少 ~400 行。读/写两侧隔离实验均绿，
  分歧只在全分析交错读写下出现，嫌疑为交错期间的缓存一致性或分析时序；
  归因前禁止翻默认（见 §三）。A/B 单跑耗时 ON 45.8s vs OFF 47.3s 仅供参考（单跑含方差）。
- 回归：Rust 全量绿、DB 全量 **561/0/0/8**（索引开关在 init 脚本中默认关、
  用例自切换；全局开启会使 DBIndexedTableTest 等 Java 迭代器语义用例失败——
  turnaround 差异为已知故意分歧，见 DA129 期内注记，故 init 脚本不全局开启）。

### 三、裁决

- **默认不翻**（`nativeL2IndexRow` 与 code `nativeCodeRowCodec` 打包待后续裁决）：
  覆盖度已满但语料级分歧未归因，翻默认的风险面不为零、收益仍为零（字节等价）。
- 解禁条件：分歧归因（建议下一步：按分析器分段对比创建打标数，或同 JVM 交错
  读写压力实验定位一致性窗口）+ 正式 A/B 性能数据。
- Phase 4 余项（分歧归因、正式 A/B、STAGE-INDEX LS-3 行更新）留待后续批次。

---

## DA141 `LS-2` code 评审加固收口：游标代次、迭代器失败态、硬门堵漏（2026-12-12，commit `2e105bb4c4`）

**日期**：2026-12-12　**分支**：`master`　**状态**：已落库（`2e105bb4c4`，父 `571fbe0b0a`）。本条为该提交补记台账，不改任何产品行为口径。

### 一、交付

- Rust：游标代次校验（stale snapshot 独立状态 `-10`）、`MalformedOut` 与小缓冲失败分离、blob 长度 `<-1` 拒绝、page 游标 drop 时 close、range_count 上限、layout 断言锁定（`code.rs` / `ffi_code.rs` / 头文件）。
- Java（DB）：成功才计 downcalls、loadAttempted 仅成功闩锁 + 一次性 WARN、`BAD_HANDLE → ClosedException`、双门面 `-10` 消息含导出名与 lastError、`checkBlobRange` 四调用点收口、溢出安全区间检查；校验失败日志补齐（DLL/build-id）。
- Java（SoftwareModeling）：迭代器失败态（`UncheckedIOException` 包装、关游标、suppressed 链）、`noteNativeFallback` 统一记账（首次 WARN 其后 DEBUG 防洪泛）、merged-unit 计数仅整页成功后提交（`NativeCodeAdapterFailureTest` 4 用例）。
- 门禁/脚本：`native-code.init.gradle` 硬门修兼容（`XmlParser` 导入、`outputLocation`），skipped==0 硬门真正执行；`verify-code-m1.ps1` 导出名称集合对账、无 merge-base 不再静默 PASS、`-ExpectRows` 基线钉死；`run-code-m1-snapshots.ps1` 零腿守卫。

### 二、证据（2026-12-12 当场复跑）

- DB 套件（`NativeCodeRowCodecTest` 14 + `NativeCodeViewIsolationTest` 1 + `NativeCodeViewTest` 12 = 27，failures/errors/skipped 全 0，`native-code acceptance gate: 0 skipped cases`）。
- SoftwareModeling `ghidra.program.database.code.*`（含新增 `NativeCodeAdapterFailureTest` 4 用例全 PASSED）。
- Rust `cargo test --offline db::code` 23 passed；`verify-code-m1.ps1` 15 项全 PASS（含导出 35=35 名称对账）。
- `git diff --check` 干净；提交 17 文件 +1422/−114。

### 三、裁决与限制

- 评审残余两项已知限制：① `NativeCodeAdapterFailureTest` 因本机 DLL build-id mismatch 采用注入式失败替身，其 RED 证据弱于生产缺陷直测，后续 review 重点仍在失败处理段；② 两门面 `ILLEGAL_STATE` 异常型差异（code view = `AssertException`、table = `IllegalStateException`）为有意设计，已在两处 switch 上方注释登记。开关默认关不变，翻默认仍受 DA140 解禁条件约束。

---

## DA142 `LS-3` T2 Phase 4 digest 分歧复现与差分归因：尾段整段缺失、默认不翻不变（2026-12-12）

**日期**：2026-12-12　**分支**：`master`　**状态**：复现完成、归因未闭（不得据此翻默认）。承 DA140 §三解禁条件之第一项（分歧归因）。

### 一、交付

- 四腿复现（WinHelloCPP 导入+全分析，每腿全新工程、`SymbolTraceDriver` 收尾，ON 腿经 `GHIDRA_HEADLESS_JAVA_OPTIONS` 加 `-Dghidra.db.nativeL2IndexRow.enabled=true`）：OFF 两跑行数稳定 1674（fnv 逐跑不同，与 DA140 一致）；ON 两跑 1150/1397 系统性偏少（各少 524/277 行），腿间跨度 247 行远大于 OFF 的 0 行——分歧在 ON 侧引入、随交错时序/缓存窗口而变。
- 逐行差分（OFF-1 vs ON-2 按 key）：common=1391、leftOnly=280、rightOnly=3、contentDifferent=906。整段缺失集中在 key 尾段 1494–1770（约 277 行）+ 748/751/755 三个零散点（rightOnly 749/752/756 与之相邻，疑序号错位）；同 key 内容不同 906 行覆盖 422–1493 大部分区间，但 OFF 双跑 fnv 不同已证分析非确定性存在，须按列拆分并以 OFF-OFF 对照为基线才能定性。
- 证据：`docs/programdb/evidence/ls3-t2-phase4-closeout/20261212-digest-repro/`（四腿日志、逐行 dump、差分原文与脚本、`ANALYSIS.md` 归因小结）。注：dump-on-1 腿出现 `NoClassDefFoundError: DataTypeArchiveMergeManagerFactory` 启动期异常（该腿 classpath 问题），主腿 `on-1` DIGEST 1150 仍有效；`DigestAuditPrint` 计数在部分腿不完整。

### 二、归因判断（假设，非定论）

- 尾段整段缺失 + ON 两跑间缺失量大幅波动（524 vs 277），支持「交错读写期间读视图滞后 → 后段分析器基于不完整视图做决策 → 尾段符号未创建」的窗口假说（与 DA140 嫌疑一致）；「读视图滞后导致后续写入决策变化」比「尾段未落盘」更能解释波动性。
- 906 行同 key 内容不同暂不归因于 ON。

### 三、裁决与下一步

- **默认不翻继续有效**：本轮仅复现与差分定位，未完成归因实验三步（列级拆分以 OFF-OFF 为基线、按分析器 pass 分段打标计数定位首偏离 pass、同 JVM 交错读写压力实验）；正式 A/B 性能数据仍缺。不构成 DA140 解禁依据。
- STAGE-INDEX §4.1 `LS-3` 行同步更新（本提交）。

---

## DA143 `LS-2b` M3 收口：非表所有权口径、四重载接线、台账发号（2026-12-12）

**日期**：2026-12-12　**分支**：`master`　**状态**：M3 收口（非表所有权口径，见计划 `docs/programdb/plans/2026-12-12-ls2b-m3-closeout.md`）。本条为 `DA-待定-ls2b`（:3775 起）的正式发号与 M3 结果段；原条目 M1/M2 内容不动。

### 一、M3 口径（owner 裁决，承接 M3-9）

- LS-2 的裁决（`l2-slice-code-design.md:135-137`）：`CommentHistory` 与事务、edit 日志共享同一份真相，迁出产生第二真相，本片不做。故 LS-2b M3 收窄定义为：四/五重载接线 + 写路径收益论证收口 + 台账发号；**表所有权明确不做**（与 LS-4 M3「读归内核、写留 Java」同款停车口径）。
- 写路径收益论证：`createRecord → putRecord` 52,563 次/轮（`DA-待定-ls2b（旧 decision-log.md:3797）` 量测）的编解码面已由 M2 归内核，写编排/索引维护留在 `Table.putRecord` 账目内，M3 不另建 `gn_code_history_put`；`update`/`delete` 面量测 0 调用，M2 已按 0 调用关闭，M3 不重开。
- 开关不新造：读主键流复用 `nativeL2IndexRow`、行编解码复用 `nativeCodeRowCodec`；翻默认仍受 DA140 解禁条件统一裁决，LS-2b 无独立翻默认动作。

### 二、交付（代码，本提交）

- `FieldIndexTable` `keyIteratorBefore/After` 四重载（单参/双参）+ 五参 `keyIterator(min,max,start,before)`：开关开且非变量长时返回 `NativePrimaryKeyIterator`，语义（开/闭边界、null、极值、含 primaryKey tie-break）以 Java `PrimaryKeyIterator` 现行行为逐条对齐；失败走 `recordFallback` 计数回退 Java，与既有 `nativePrimaryKeyIterator` 同款；开关关行为与现行逐字节不变。
- `NativePrimaryKeyIterator`：新增中间起点（start key）支持——fresh 迭代器在 before/after 方向上的首窗打开用 start 作 inclusive/exclusive 边界（纯 Java 侧游标打开参数）；原有构造与行为不变性由既有 16 用例覆盖。
- 测试：`NativeIndexRowStreamTest` 新增 3 用例（单参 before/after × 正反向与 Java 逐项相等且 servedRows 增、fallbackWarnings 不增；双参含缺失 pk；变量长拒绝走 Java），复跑门禁 `NativeIndexRowStreamTest` / `NativeCodeRowCodecTest` / `NativeCodeViewTest` 全绿（`BUILD SUCCESSFUL`，三新用例 PASSED）。注：子代理执行中断于 RED 记录前，RED 证据以「旧实现下 servedRows 断言必失败」结构性论证替代，未单独留存旧实现失败日志（登记为已知证据弱点）。

### 三、已知限制与台账订正

- `key_type != 3` 走 Java 的债务归 LS-1 四笔债务处置线，不阻塞本片收口，登记为已知限制（同 LS-2 DA126 §三限制登记款）。
- 订正（本轮已落）：`decision-log.md` M2 结果段开关名笔误 `nativeCodeRow` → `nativeCodeRowCodec`（代码实证 `NativeCodeRowCodec.java:43`）；STAGE-INDEX LS-2b 行「唯一写入者在 UserDB 域」与代码实证不符（写入者在本包 `CodeManager.java:3270-3298`），已订正。STAGE-INDEX §4.1 LS-2b 行状态同步更新为 M3 收口（本提交）。

---

## DA144 `LS-3` T2 Phase 4 列级归因：系统性行缺失（非列值损坏）、存量行列值完好、归因未闭（2026-12-12）

**日期**：2026-12-12　**分支**：`master`　**状态**：列级归因完成、机制未区分（仍不得翻默认）。承 DA142 归因三步的第一、二步（列级拆分以 OFF-OFF 为基线）；第三步（分段打标/interleave 压力）未执行。

### 一、方法与两个陷阱（承重）

- **key 是槽位编号，不是符号身份**：整行 key 差分下 OFF-OFF 基线本身大额漂移（Name 172、Address 308、Namespace 343、Datatype 184 行列差 /1671），key 分配顺序逐跑漂移。DA142「common=1391、contentDifferent=906」的不对称主要由此解释，不可当作宿主损坏证据。
- **(Name,Address) 首胜匹配不足**：OFF dump 1671 行仅 931 个唯一内容键（740 行重复，空名参数/局部符号在此聚集），故改用多重集差分（逐内容键比对行数多重性）。

### 二、裁决性结果（多重集差分，证据 `20261212-column-diff/multiset-diff.txt`）

- OFF-1 vs OFF-2（基线）：左多 42 / 右多 42，双边均衡、4 键——同内容键计数漂移，无系统缺失。
- OFF-1 vs ON-2：左多 328 / 右多 51（58 键）；OFF-1 vs ON-1：左多 416 / 右多 52（112 键）；ON-1 vs ON-2：左多 16 / 右多 103。ON 造成 277–364 行系统性行缺失（与 DA142 行数差吻合），ON 内部自身亦大幅漂移。
- 缺失行刻画（OFF-1 vs ON-2 的 328 行）：SymbolType 06=159、07=167、05=2；Flags 02=325。样本为 Name 空的 type07 行（Datatype=0x78、Namespace=0、VariableOffset=0）——函数参数/局部变量符号簇；OFF-1 vs ON-1 另带 type00=88/flags00=103（LABEL 主符号簇，集中于尾段）。
- 存量行列值：内容键匹配后 SymbolType/Flags/VariableOffset/Primary 列 diff=0；ExtProgAddr/LibraryId 整行列差 125 行在内容键口径下为 0（纯槽位漂移）。Namespace/LocatorHash/Datatype 的 diff 系 ID 逐跑漂移（OFF-OFF 基线本身 Namespace 124、LocatorHash 117、Datatype 6），ON 腿 Datatype 70/72 超基线部分与尾段缺失连带相关。
- **核心归因：差分是「系统性行缺失 + 少量 ID 漂移」，不是「存量列值大面积损坏」**——无 idx 错位取列/编解码越界/部分写读残缺的宿主通路证据。

### 三、裁决与未闭合项

- 与 DA142 窗口假说相容但未证实机制：行缺失集中于分析尾段的参数/局部符号与 LABEL 簇，既相容「后程 analyzer 在不完整读视图上决策、符号从未创建」，也相容「native 索引迭代漏行、已建符号读不到」——本数据不可区分。
- **默认不翻继续有效（DA140 解禁条件不变）**：归因未闭合（须 interleave 压力测试区分两种滞后机制）+ 正式 A/B 性能数据仍缺。本轮附带完成 OFF-OFF 基线与两条新腿（OFF-2/ON-1）的 dump 与 DIGEST，证据在 `docs/programdb/evidence/ls3-t2-phase4-closeout/20261212-column-diff/`（`ANALYSIS-2.md`、`multiset-diff.txt`、五组整行列差原文、脚本；`build/` 两腿 .gbf 工程为本地产物已删除不提交，raw 日志依惯例不提交，关键 DIGEST 行摘录于 `ANALYSIS-2.md` §5）。
- 下一步（未执行，登记）：同 JVM 交错读写压力实验（`NativeIndexRowStreamTest` 落点侦察因子代理中断未交付）与按 analyzer pass 分段打标计数；正式 A/B 性能数据。

---

## DA145 `LS-3` T2 Phase 4 同 JVM 交错压力实验：机制 A 排除、机制 B 为唯一剩余机制、归因仍未闭合（2026-12-12）

**日期**：2026-12-12　**分支**：`master`　**状态**：交错实验完成（代码 + 证据）、机制 A 排除；归因未整体闭合（仍不得翻默认）。承 DA142 三实验的第三步与 DA144 未闭合项。

### 一、交付（代码，本提交）

- `NativeIndexRowStreamTest.testInterleavedWritesAndKernelJavaReadbackAgree`（声明 `NativeIndexRowStreamTest.java:1006`，辅助 `readInterleaveView:1086`/`expectedInterleaveView:1107`/`assertInterleaveView:1158`/`difference:1179`）：单 JVM 同一 DBHandle 同一 0x33 定宽 Long 索引表，种子 20261212L，40 轮×50 操作=2000 次交错 put/delete/update（256B 小缓冲逼分裂），每轮提交后翻转 `ghidra.db.nativeL2IndexRow.enabled` 双读回，校验面五面（全量去重扫、[2,8] 界域扫、[1,10] 反向扫、12 点查、记录级升/降序），与纯 Java `TreeMap` 期望模型三方对照；instrument 断言 `maintenanceWrites`/`servedRows`/`pointQueries` 真增长且 `fallbackWarnings` 不变（排除静默回退假绿）。
- 证据：`docs/programdb/evidence/ls3-t2-phase4-closeout/20261212-interleave/ANALYSIS-3.md`；正式 A/B 协议草稿 `docs/programdb/evidence/ls3-t2-phase4-closeout/AB-PROTOCOL-DRAFT.md`（本提交）。

### 二、证据（lead 复跑）

- `:DB:test --tests db.NativeIndexRowStreamTest`：tests=28 skipped=0 failures=0 errors=0，新用例 PASS 0.75s，`BUILD SUCCESSFUL`，native-code gate 0 skipped（JUnit XML 复核）。

### 三、判读与裁决

- **机制 A（native 索引迭代写后漏已写行）被排除**：2000 次写后交错读回三方逐轮逐面一致。同向旁证：`SymbolTraceDriver` READBACK 四腿全等（写后读回探针一致）。
- 剩余唯一机制 B（宿主一致、分歧来自上层分析时序决策）——但 B 只是把风险定位到上层，**不是可接受性结论**：哪个 analyzer pass 首偏离、分歧是否可接受，仍须分段打标实验论证。
- **默认不翻继续有效（DA140 解禁条件不变）**：归因未整体闭合（A 排除、B 待定位）+ 正式 A/B 数据仍缺（协议草稿已备，按 `AB-PROTOCOL-DRAFT.md` 执行）。
- 已知缺口登记：① 本实验仅覆盖 0x33 形，0x32/0x34 交错面未测（各自已有维护/点查独立用例）；② `SymbolTraceDriver` READBACK 中 `rolledBack=1` 四腿皆然（事务回滚后仍可查到，ON/OFF 无关）——既有行为缺口，另案处置，不阻塞本判定；③ READBACK 探针信号弱（coarse），仅作旁证。
- 下一步（未执行，登记）：按 analyzer pass 分段打标计数定位首偏离 pass；按 `AB-PROTOCOL-DRAFT.md` 执行正式 A/B（ON×3/OFF×3 交替）。

---

## DA146 `LS-3` T2 Phase 4 正式 A/B（同字节只读重开）：六腿计数全等、零回退、性能噪声级（2026-12-12）

**日期**：2026-12-12　**分支**：`master`　**状态**：正式 A/B 只读遍历完成（证据齐）；默认不翻继续（归因 B 未定位 + 写路径 A/B 未测）。承 DA145 与 `AB-PROTOCOL-DRAFT.md`。

### 一、交付（证据，本提交）

- 证据目录 `docs/programdb/evidence/ls3-t2-phase4-closeout/20261213-formal-ab/`：`SUMMARY.md`（结论）、`AbReopenTraversal.java`（探针）、`run-formal-ab.ps1`/`run-base.ps1`（runner）、`command.txt`（命令/DLL sha `356187c7...e5`）、`legresults.txt`（六腿）、`leg-*.log`（原始日志）、`base-leg.txt`（基线 digest 对拍）、`symbols-base.txt`/`labelhistory-base.txt`（基线 dump）。`build/`（~3MB 工程）已删不入库，复现走 `run-base.ps1`。
- 子代理 `ls3-formal-ab` 中途死亡，lead 接管重跑并修正探针（列选择、真实字段值区间）；透明登记于 `SUMMARY.md`。

### 二、证据（lead 复跑 run4）

- 六腿 OFF×3/ON×3 交替（仅 `nativeL2IndexRow.enabled` 不同），exit=0、无 SCRIPT ERROR；计数六腿全等：`allSymbols=2654 fullIndexDistinct=763 rangeIndex=383 reverseIndex=383 pointLookups=16`；ON 腿 `servedDelta=2666 pointDelta=8 fallbackDelta=0 unsupportedDelta=0`（真服务、零回退）。
- 独立对拍：`symbols-base.txt` 1671 行唯一编码地址 763 = 六腿 `fullIndexDistinct`；DLL sha 复算与 `command.txt` 一致；基线 digest `Symbols rows=1674 fnv=63df411d2cfa0014`、`Label History rows=1881 fnv=4b904f056d4b9e24`。
- 中位数：wall OFF 10.2s / ON 10.3s（噪声级）；script OFF 149ms / ON 205ms（n=3 不作判据）。

### 三、判读与裁决

- 同字节只读重开下宿主读通路等价（与 DA145 交错实验、DA140 隔离实验互证：读对拍 0 不一致）。ON 2666 行真服务排除「静默回退 Java」假绿。
- 本 A/B 是只读遍历，**不覆盖 import+analysis 写路径**；DA142 全分析 digest 分歧仍归机制 B，首偏离 pass 定位未做。
- **默认不翻继续有效（DA140 解禁条件不变：归因闭合 + 正式 A/B）**：只读半边已满足并留证，剩 B 定位与写路径 A/B。
- 已知缺口：① 有界窗取真实字段值中段 25%-75%，非全边界形（边界形已有 DA145/DA129 用例覆盖）；② n=3 不作性能判据，只登记无回归信号；③ run1/run2/run3 的 0 命中是探针窗错误，已留档不入正式结论。
- 下一步（未执行，登记）：按 analyzer pass 分段打标定位首偏离 pass；补 import+analysis 写路径 A/B 后再议翻默认。

---

## DA147 `LS-3` T2 Phase 4 机制 B 首偏离 pass 定位：Stack + Decompiler Parameter ID 双 pass（2026-12-12）

**日期**：2026-12-12　**分支**：`master`　**状态**：定位完成（证据 `20261214-pass-bisect/`）；不翻默认（机理未明 + 写路径 A/B 未测 + Locked buffer 残余）。承 DA145（机制 A 排除）与 DA146。

### 一、交付（证据，本提交）

- per-analyzer-off 二分：语料 WinHelloCPP 全分析，每腿全新工程；`SetAnalyzer.java` preScript 关单个分析器（写 `Program.ANALYSIS_PROPERTIES` + `initializeOptions()`）；`run-bisect-leg.ps1` runner；`segment-diff.ps1`/`segment-diff.txt` (Type,Flags) 分段多重集对比（Name|Address 内容键）；`SUMMARY-BISECT.md` 全量腿表与判读；`leg-*.log`/`symbols-*.txt` 留盘。DLL sha256 全腿 `356187c7dfc8a2ea1f9355d3322bb910445285b557e4819e5d91fda5df15a2e5`，各腿 exit=0、无 SCRIPT ERROR。

### 二、证据（分段 excess，左对右）

- OFF-OFF 基线（off1 vs off2）：42/42，07/02 对称 4 键（栈变量并发抖动量级）。
- 全量基线（off1 vs on2）：328/51，06/02=156、07/02=167、05/02=2、06/01=3。
- 关 Stack 同条件（off-stackoff vs on-stackoff）：168/0，07 段消失、仅剩 06/02=155（+00/00=8、05/02=2、06/01=3）。
- 关 Decompiler Parameter ID 同条件（off-decompidoff vs on-decompidoff）：156/52，06 段消失、仅剩 07/02=155（+05/02=1）。
- 双关同条件（off-both-off vs on-both-off）：1/0，仅 05/02=1；复跑（off-both-off2 vs on-both-off2）同为 1/0；同条件 OFF-OFF 双跑（off-both-off2 vs off-both-off）0/0。
- 符号类型对账：07=LOCAL_VAR、06=PARAMETER（`SymbolType.java:168,188`）；Stack 注册名 `Stack`（`StackVariableAnalyzer.java:33`），Decompiler PID 注册名 `Decompiler Parameter ID`（`DecompilerFunctionAnalyzer.java:30`）。

### 三、判读与限制

- 机制 B 首偏离 pass = {Stack, Decompiler Parameter ID}：单关各塌一段（LOCAL_VAR/PARAMETER），双关塌缩至基线内噪声（1 行 < 基线 42），分歧不来自其他分析器。DA145 已排除机制 A（native index 丢行）；本轮定位闭合「分歧出现在哪两个 pass 的创建决策」，机理（时序/缓存窗口）与可接受性未裁决——**默认不翻继续有效**（DA140 解禁条件：归因闭合 + 正式 A/B；归因机理未明，写路径 A/B 未测）。
- 残余项：① ON 腿 Locked buffer 异常（`gn_table_open failed: error -101: Locked buffer: 68`）多腿复现、OFF 腿零出现；均可恢复 ERROR、exit=0，作为独立残余在翻默认前追踪。② 残余 05/02=1 单行属基线噪声量级，不另立项。③ digest fnv 逐跑不同（分析非确定性），判读以多重集分段 excess 为准。
- 下一步（登记，未执行）：机理追踪（两 pass 读视图滞后窗口的形成条件）；import+analysis 写路径正式 A/B；Locked buffer 根因。满足后按 DA140 解禁条件议 `nativeL2IndexRow` 与 `nativeCodeRowCodec` 打包翻默认。

---

## DA148 未登记业务域 L2 登记裁决：七片发号（LS-5～LS-11）、一立一项、三不独立成片（2026-12-12）

**日期**：2026-12-12　**分支**：`master`　**状态**：已登记；`STAGE-INDEX.md` §2 消歧表增 LS-5～LS-11 七行、§4 候选清单增第 4–10 行、§4.1 编号表增 LS-5～LS-11 七行。承 `STAGE-INDEX.md:77-86` 六条判据（②按 DA85 放宽、③按 DA65 全局结论）。原拟 DA147 与并发提交的 LS-3 机制 B 条目（commit `dc2cfeeaef`）撞号，本条改发 DA148。

### 一、评估范围与方法

- 对 `program.database` 17 个子包逐一实读评估（code/mem/symbol/util/map/oldfunction 已登记或属基础设施/升级专用，不在本次范围）；data 域、function+references、bookmark/external/module/reloc/properties/register、sourcemap 四份只读评估。
- 证据基线：2026-12-09 `-noanalysis` 基线（npp 9 对 + shell32 8 对，17/17 PASS，`STAGE-INDEX.md:151-153`）；快照中索引 backing table 的 `reader=unsupported` 是 LS-4 M1 补齐前状态（后已 46/46 `reader=ok`，`STAGE-INDEX.md:188`），① 按「快照证据」判，注明补齐后可升档者须复跑 dbdump 举证。

### 二、裁决

| 域 | 分类 | 编号 | 硬证据/阻断（一句话） |
|---|---|---|---|
| reloc | ✅ 直接登记立项 | `LS-8` | 两语料 13,234/36,700 行 `reader=ok`、单表单事件、导入期真实批量写入（与 DA109 的 1 行正相反）；仅差索引 reader 复跑取证，不标 M1/M2/M3 进度 |
| data | 候选（提案态） | `LS-5` | 92 文件/28,845 行（2.3× LS-2）；native 仅 CompositeDataTypeRow 接线（`rust-core-boundary-contract.md:271`）；Calling Conventions/DataTypeManager reader 不支持；含 a 脊梁/b 叶类型/c 签名簇子拆分，须先写片设计+契约条款 |
| function | 候选 | `LS-6` | 四表封闭、坐 LS-3 上（`FunctionManagerDB.java:492-500`）；尚无逐表 digest 差分对（同 DA89 缺口）、无契约 §10.x 条款；排 LS-7 前（写路径依赖方向） |
| references | 候选 | `LS-7` | FROM/TO 两语料 52k/128k 行 ok；动态 BigRefList 所有权须先裁定、事件面 9 类最宽，须在 LS-6 后 |
| bookmark | 候选 | `LS-9` | 闭合干净但写流量≈0（DA109 同型）、语料仅 8/10 行 |
| module | 候选 | `LS-10` | 五表与 LS-2 Listing 同对象图（`ListingDB.java:49`），宜作 LS-2 后续扩展 |
| sourcemap | 候选 | `LS-11` | 判据⑤硬阻断：两语料两表不存在（惰性建表）；`SourceFiles#0` 0x34 两侧同拒（`rust-core-boundary-contract.md:314,318`）；`deleteAddressRange` 事件死代码（`SourceFileManagerDB.java:107,164-165`）迁移前须钉住 |
| external | ❌ 不独立成片 | — | 无自有存储的门面，全读写委托 LS-3 SymbolManager（`ExternalManagerDB.java:283-286`），并入 LS-3 |
| properties | ❌ 不独立成片 | — | 注册表 key=4 不可读、动态表集无界、ObjectPropertyMapDB Java 序列化不可迁，并入 LS-2 消费面 |
| register | ❌ 不独立成片 | — | 与 LS-2 解码共写面、共用通用 AddressRangeMapDB，两语料零样本，并入 LS-2 ContextTable 邻域 |

### 三、登记口径（本提交）

- **编号**：`LS-5`（data）/`LS-6`（function）/`LS-7`（references）/`LS-8`（reloc）/`LS-9`（bookmark）/`LS-10`（module）/`LS-11`（sourcemap）；external/properties/register 不发号。
- **状态**：`LS-8` 标「已立项登记」（六条 ②③④⑤⑥满足、①满足*，唯一待补项为索引 reader 复跑取证），**不标 M1/M2/M3 进度**（片设计尚未写，M1 须待片设计与契约条款成文后另行开工）；其余六片标「候选」或「提案态候选」，不构成开工授权。
- **同步**：`STAGE-INDEX.md` §2 消歧表增 LS-5～LS-11 七行、§4 候选清单增第 4–10 行、§4.1 编号表增 LS-5～LS-11 七行；§6.1 并行场域表不增行（各片开工时再补 worktree/分支）。

### 四、后续补齐路径（每片立项前各自完成，不等全局前置）

- `LS-5`：写片设计三类清单 + 契约 §10.x 条款（含与 LS-2/LS-3 的 datatype_id 边界裁定）+ 逐表 digest 差分对；Calling Conventions/DataTypeManager 两表 reader 支持为内核前置任务。
- `LS-6`/`LS-7`：补逐表 digest 差分对（含 BigRefList 动态表、Tags 表在有标签语料上的采集）+ 片级停车条件成文 + 与 LS-3 边界裁定（Variable Storage、SCOPE ADDRESSES 归属）。
- `LS-8`：复跑 dbdump 取证索引兄弟表（LS-4 M1 已补齐 reader=ok，须新证据目录举证），据此升 ① 为满足后写片设计开工 M1。
- `LS-9`：复跑 dbdump 取证索引兄弟表 + 旧 properties 升级路径单列；写侧按 LS-4 形态停车（读归内核、写留 Java）。
- `LS-10`：盘 DbCache 身份对象与区段表升级路径，待 LS-2 收口后以扩展片开工。
- `LS-11`：先补 DWARF 或 PDB 行号导入语料（tables.txt/行数/写计数）+ DA109 式写流量探针，再写片设计；迁移前先钉住 `deleteAddressRange` 死代码语义。
- external 并入 LS-3、properties/register 并入 LS-2 消费面扩展片，不再单独评审。

---

## DA149 LS-3 T2 写路径正式 A/B 与单线程判据腿（2026-12-12）

**日期**：2026-12-12　**分支**：master　**状态**：证据落盘、判读登记；**默认不翻继续有效**。承 DA147（首偏离 pass = Stack + Decompiler Parameter ID）§三三项收尾之二：写路径正式 A/B 与 Locked buffer 机理判据。证据：evidence/ls3-t2-phase4-closeout/20261215-write-ab/SUMMARY-WRITE-AB.md 与同目录 legresults.txt/leg-*.log/symbols-*.txt/labelhistory-*.txt/两脚本/AuditCounters.java。

### 一、协议与腿表

- 唯一变量仍为 -Dghidra.db.nativeL2IndexRow.enabled=true；每腿全新工程导入 + 全分析（写路径，非 DA146 只读重开）；DLL sha256 全腿 356187c7dfc8a2ea1f9355d3322bb910445285b557e4819e5d91fda5df15a2e5；8 腿均 exit=0、无 SCRIPT ERROR。
- 写路径正式 A/B 六腿交替（OFF-1,ON-1,OFF-2,ON-2,OFF-3,ON-3）：wall 中位数 OFF 36.3s / ON 41.6s（ON 慢约 15%，n=3 仅登记不作判据）；Symbols digest 行数 OFF 三跑恒 1674、ON 1247/1302/1231（少 372-443 行，与 DA140/DA147 基线同量级）；Label History OFF 1881 恒定、ON 1436-1508。
- 单线程判据两腿（-max-cpu 1，预登记判据：分歧塌缩 ⇒ 并发时序机理；保持 ⇒ 与并行无关的读视图滞后）：ON wall 60.1s、Symbols 1540 行、Locked buffer 4；OFF wall 32.7s、Symbols 1674 行、Locked 0。ON 进程内审计：servedRows=40752 pointQueries=42921 maintenanceWrites=164299 fallbackWarnings=0 unsupportedIterators=7522（7522 为变长拒绝 parity 项，与 DA140 一致，单列不入回退）；READBACK 闸门（on-1）A2=1 A1=0 atRemovedAddress=0 rolledBack=1 primaryName=SYMTRACE_A2 与基线一致。

### 二、判读

- 写路径正确性闸门全过（READBACK、零回退、真服务、写计数 164299 可达），但 ON 仍系统性少行且中位数更慢。
- 单线判据：行数分歧未塌缩（ON 单线 1540 vs OFF 1674，仍少 134 行；并行少 372-443）⇒ **纯 ConcurrentQ 并行时序假说被否证**；残余量级差异（单线分歧小于并行）说明时序仍有放大贡献，但主因不在调度并发。
- Locked buffer（error -101: Locked buffer: 68）在 ON 单线腿复现 4 次，与并行腿同型（on-1=3/on-3=7/on-stackoff=8/on-both-off=4；on-2=0；OFF 恒 0）⇒ **不是跨线程借出冲突**，单线程可达借出/重入路径。触发栈两型均经 NativeRawKeyCursor.open → FieldIndexTable.nativePrimaryKeyIterator → SymbolDatabaseAdapterV6.getPrimarySymbol，分别落在 ConstantPropagationAnalyzer.analyzeLocation:524 与 NewFunctionStackAnalysisCmd.createStackPointerVariables:362（Stack pass 本身）——与 DA147 双 pass 定位同源。

### 三、限制与下一步

- 限制：n=3 中位数仅登记；fnv 逐跑不同，判读以行数/分段为准；子代理机理追踪本轮中断无回传（透明登记），本条以一手日志与栈为准。
- 下一步（登记，未执行）：① NativePrimaryKeyIterator 游标生命周期逐行审计（open/close/异常路径/同线程重入与借出粒度，对照 OFF 腿 Java 短借语义）；② 修复后双 pass 分段复跑（DA147 配方）验证塌缩；③ 写路径 A/B 中位数与计数复测后，再按 DA140 解禁条件议翻默认。机理未闭合前 `nativeL2IndexRow` 与 `nativeCodeRowCodec` 默认保持关。

---

## DA150 `LS-3` T2 构造期急切 prime 修复：单线程分歧完全塌缩、并行少行机理未闭（2026-12-12）

**日期**：2026-12-12　**分支**：master　**状态**：代码已落盘未 commit（4 文件，`git diff --stat` 226+/8-）；证据落盘未跟踪（`*-da150*`）；**默认不翻继续有效**。承 DA149 §三下一步①「NativePrimaryKeyIterator 游标生命周期审计」。证据：`evidence/ls3-t2-phase4-closeout/20261215-write-ab/`（`da150-green-final.log`、`leg-on-1cpu-da150b.log`、`symbols-on-1cpu-da150b.txt`、`labelhistory-on-1cpu-da150b.txt`、`leg-on-1-da150.log`、`symbols-on-1-da150.txt`、`legresults-da150-round1.txt`、单线 OFF 对照 `symbols-off-1cpu.txt`）。

### 一、修复（构造期急切 prime，失败构造期回退 Java）

- `NativeIndexFieldIterator.prime()`（`NativeIndexFieldIterator.java:321`）与 `NativePrimaryKeyIterator.prime()`（`NativePrimaryKeyIterator.java:144`）：构造后立即 `advance(before)` 打开内核游标取首行，再 `closeCursor` 复位（`opened=false, pending=null`），使根页借出冲突在**构造点**暴露而非首行消费期。
- `FieldIndexTable` 三构造点（`FieldIndexTable.java:376/:656/:774`，分别 `nativeIndexIterator`/`nativeSingleValueKeyIterator`/`nativePrimaryKeyIterator`）改为构造→`iterator.prime()`，`catch` 由 `RuntimeException` 扩为 `IOException | RuntimeException`（:379/:659/:777），仍 `recordFallback` + WARN 后返回 null 走 Java 回退。
- 测试：`NativeIndexRowStreamTest` 新增三条 DA150 用例（PK/IndexField/SingleValue 构造期借根页失败回退，断言 `fallbackWarnings` 恰增 1 且关开关重建 Java 流行序不变），全套 31 用例通过、门禁 0 skipped（`da150-green-final.log`）。

### 二、判读（复验三腿）

- 单线 ON 腿 `-da150b`（有效腿；`-da150` 首跑作废，见下）：Symbols 1674 行、Label History 1881 行，与 OFF 单线基线一致，内容键（Name|Address）多重集完全相等（excessLeft=excessRight=0）；`gn_table_open` 失败 0 次；审计 `servedRows=58795 pointQueries=44026 maintenanceWrites=164844 fallbackWarnings=0 unsupportedIterators=7522`；exit=0。**单线分歧完全塌缩。**
- 并行 ON 腿第 1 轮（`legresults-da150-round1.txt`）：OFF Symbols 1674/Label 1881 无异常；ON Symbols 约 1413 行、Label 约 1618 行，`gn_table_open` 失败 0、`ExecutionException` 0、exit=0，但内容键差分仍单边缺失（excessLeft=313、excessRight=52，集中 type06/07、Flags02）——**并行独有静默少行机理仍成立，机理未完全闭合**。
- 残余 `gn_table_raw_iter_open failed: Locked buffer: 68`（单线 1 次、并行 2 次，均经 `NativeRawKeyCursor.open` 文案统一掩盖无界/区间/反向分支，栈落 `SleighInstructionPrototype:1033/:1077` Pcode 错误）为独立路径残余，与 Symbols 少行是否同源待机理追踪结论；`gn_table_open` 型 Locked 已清零。
- **订正 DA149 §二**：「单线分歧未塌缩 ⇒ 纯 ConcurrentQ 并行时序假说被否证」须修正——未塌缩主因系构造期借出失败延迟到首行消费期暴露、构造点无回退机会；修复后单线完全塌缩。DA149 的 Locked 单线复现登记（同型栈、非跨线程借出冲突）仍成立，但归因以本条为准。
- 透明登记两点：① 单线首跑 `-da150`（Symbols 1526、Locked 10）系 headless 走旧 `DB.jar`（15:22 无 prime 字节）而非新 classes（17:47）的无效腿，已以 `:DB:jar` 重建后 `-da150b` 复验替代，旧腿日志留存备查；② 并行第 1 轮脚本覆盖 DA149 已跟踪证据后，已保全 `*-da150*` 副本并 `git checkout` 恢复已跟踪文件（`leg-on-1.log` 原件不在 git 不可恢复，DA149 行数以 `SUMMARY-WRITE-AB.md`/DA149 条为准）。

### 三、限制与下一步

- 限制：并行仅 1 轮（n=1），少行量级登记不作统计判据；`gn_table_raw_iter_open` 文案三分支不分，残余路径未定位到具体 open 分支。
- 下一步（登记）：① 并行少行机理追踪（prime 开-关-重开窗口二次 open 在 advance 期失败是否被上层吞为迭代结束、Java 回退机会、共享状态可见性）结论回收后定修复；② 修复单线+并行双判据腿复验塌缩；③ 写路径 A/B 中位数复测后，再按 DA140 解禁条件议翻默认。机理全闭合前 `nativeL2IndexRow` 与 `nativeCodeRowCodec` 默认保持关。

---

## DA151 `LS-3` T2 消费期回退修复：并行少行机理闭合，行数缺口塌缩、翻默认待正式 A/B（2026-12-12）

**日期**：2026-12-12　**分支**：`master`　**状态**：代码已落盘未 commit（DA150 三文件 + 新增 `NativeFallbackFieldIterator.java` + `FieldIndexTable.java` 三构造点包装 + `NativeIndexRowStreamTest.java` 两条 wrapper 用例与 managed 开关自足修复）；证据落盘未跟踪（`*-da151*`）；**默认不翻继续有效**（正式 A/B 性能与多轮复测未完，见 §三）。承 DA150 §三下一步①②。证据：`evidence/ls3-t2-phase4-closeout/20261215-write-ab/`（`leg-on-da151b.log` 决定性栈、`symbols-on-da151b.txt`、`leg-on-da151c/d/f.log` + 对应 symbols/labelhistory、`leg-on-1cpu-da151e.log`、`leg-off-da151b.log`、`run-parallel-probe.ps1`）。

### 一、机理（消费期重开失败直达 dbError 并整批中断 analysis pass）

- DA150 prime 只证明游标**能开一次**（开-取首行-关复位）；首次真实 advance 在 `position()` 重开游标，若根页恰被他线程 zero-copy view/pin 持锁 → `IOException: gn_table_raw_iter_open failed: error -101: Locked buffer: 68` 在调用方首行消费期抛出 → `dbError` 必抛 `DomainObjectException`（`SymbolManager.java:1578`→`DomainObjectAdapterDB.java:208`→`fatalErrorOccurred` throw）→ ConcurrentQ 任务失败 → Stack pass 整批 locations 中断 → type06 PARAMETER / type07 LOCAL_VAR 系统性少行落盘。此即 DA149/DA150 并行静默少行（Symbols 约 1413（DA150 并行轮）/1307（探针腿B 1674-367，dump 1304 行））的根因，属**非静默**失败：日志必留 caught exception 栈（腿B 栈 `NativeRawKeyCursor.check:381→open:191→FieldIndexTable:766→NativePrimaryKeyIterator.position:230→advance:174→hasNext:92→AddressIndexPrimaryKeyIterator.hasNext:192→SymbolDatabaseAdapterV6.getPrimarySymbol:225→SymbolManager.getPrimarySymbol:1197→dbError→DomainObjectAdapter.fatalErrorOccurred:520→ConcurrentQ→SymbolicPropagator.getFunctionAt:829/flowConstants:559→NewFunctionStackAnalysisCmd.createStackPointerVariables:362→StackVariableAnalyzer.analyzeLocation:82`，`StackVariableAnalyzer.java:67` added catch 记 ERROR 后 `return true`，Analysis/Save 照常完成）。

### 二、修复（FieldIndexTable 层消费期包装回退，不改 dbError/fatal 语义）

- 新增 `NativeFallbackFieldIterator.java`（`db` 包 final class）：仅拦截 delegate 的 `IOException`（`RuntimeException` 原样上抛）；首次失败 → `recordFallback` + 单行 WARN `native stream failed mid-scan, falling back to Java: ...`（:176）→ 按原查询参数懒构建 Java 迭代器（工厂至多调一次）→ 按已发事件序回放校验 `Field.equals`（含 null 哨兵）→ 一致后在 Java delegate 上重试同一次调用一次，不循环；回放不一致 / 回放 IO·`NoSuchElementException` / 工厂构建失败 → 抛回**原始** native `IOException`（不吞错续跑残缺流）。已知角落（类 javadoc :54-59 登记）：turnaround 后 native 发邻行而 Java `IndexFieldIterator` 重复当前行 → 回放不一致按契约抛回原始错；主导工况零行已发时回放为空、天然连续。`delete()` 不触发回退（native 只读拒绝不变；回退后 replay 已置 `lastKey`，委托目标正确）。
- `FieldIndexTable` 三构造点 prime 成功后返回包装器：`nativeIndexIterator`（工厂 `new IndexFieldIterator(minField,maxField,before)`）、`nativeSingleValueKeyIterator`（`primaryKey==null` → `new PrimaryKeyIterator(startField,!before)`，否则五参形）、`nativePrimaryKeyIterator`（抄 `keyIterator(startField,endField,atStart)` 表达式）。
- 测试：`NativeIndexRowStreamTest` 新增 `ScriptedFailingIterator` stub + `testWrapperFallsBackMidStreamAndSkipsHandedOutRows` / `testWrapperZeroRowsFailureFallsBack`（集成 DOWN 路径无法在构造借根页与真实消费期失败间同时刻兼得，由探针双腿作集成证据）。全套 **33/33 裸调用转绿**（`BUILD SUCCESSFUL`，JUnit XML tests=33 failures=0 errors=0 skipped=0）：此前唯一失败 `testKernelMaintainedIndexSurvivesSaveReopenBothDirections` 定性为既有自足性缺陷（裸调用未设 `ghidra.db.nativeManaged.enabled` → 重开 `LocalManagedBufferFile` 不 eligible → kernel index table 开为 null → `tryNativeMaintain` 静默 `return false`、维护增量 0；DA150 绿跑系 init 脚本同时供给该开关）——已在测试 `@BeforeClass` 补设并保存/恢复该属性（`BufferMgr` 常量包私有，测试以本地字面量镜像），非本修复引入，干净 HEAD 同样失败已复核。DLL sha256 全程 `356187c7dfc8a2ea1f9355d3322bb910445285b557e4819e5d91fda5df15a2e5` 不变。

### 三、复验（DB.jar 重建后探针腿，判读以行数 + 多重集 + OFF-OFF 基线为准）

- 并行 ON 腿c（`-da151c`，48s）：Symbols 1674 / Label 1881，`fallbackWarnings=0`、无 ExecutionException/DomainObjectException 栈，审计 `servedRows=63741 pointQueries=44025 maintenanceWrites=164844 unsupportedIterators=7522`；vs OFF 腿 `-off-da151` 内容键多重集 common=1527、onlyOff=144/onlyOn=144（对称双边）。
- 并行 ON 腿d/f（`-da151d` 47.3s / `-da151f` 59.3s）：Symbols 1674 / Label 1881；审计 `fallbackWarnings=4` 且日志留 4 条 wrapper WARN（`NativeFallbackFieldIterator.java:176`，Locked buffer: 68）——回退路径真实触发且续行成功；vs OFF 腿 `-off-da151b` 分别 onlyOff/onlyOn=113/113（腿d）、128/128（腿f）。单线 ON 腿 `-on-1cpu-da151e`（46.8s）：1674/1881、`fallbackWarnings=0`、Locked 0。
- **OFF-OFF 基线噪声不低于 ON-OFF 残差**：`symbols-off-da151` vs `symbols-off-da151b`（两次 OFF 并行）common=1488、onlyOff 各 183——大于任一 post-wrapper ON 腿 vs OFF 的对称差（113–217）。残差内容经逐行核查为分析非确定性漂移（switchD/caseD 地址 ±数字节、type07 空名参数 offset 微差、父 ID 逐跑漂移），非系统性行缺失；行数缺口（DA149 并行少 372-443 行、DA150 并行约 1413 行）**完全塌缩**。`fnv` 逐跑不同与 DA140/DA142 旧登记一致（分析本身非确定），判读不以 fnv 相等为准。
- 性能旁证（单跑含方差，仅登记）：并行 OFF 44.9s、单线 ON 46.8s、并行 ON 47.3–59.3s；DA149「中位数慢约 15%」未在本轮复测，须正式 A/B 多轮中位数定论。

### 四、裁决与限制

- **机理闭合，行数缺口塌缩**（DA140 解禁条件第一项「分歧归因」达成）；但 **`nativeL2IndexRow` 与 `nativeCodeRowCodec` 默认仍保持关**：解禁条件第二项「正式 A/B 性能数据」尚未以中位数与多轮复测补齐（本轮为探针腿 n=3 并行 + n=1 单线，写计数 164844 与 DA149 164299 同量级已旁证、无性能定论），按「翻默认须以归因证据为前提、不可绕过」纪律，待正式 A/B 后另行裁决打包翻默认。
- 限制：wrapper 回放正确性由 stub 两用例 + 探针腿集成证据覆盖，turnaround 中途回退角落尚无真实 workload 触发样本（契约上抛回原始错，失败可见、不静默）；残余 `gn_table_raw_iter_open Locked` 仍经 `NativeRawKeyCursor.open` 文案统一掩盖无界/区间/反向分支，分支级定位未细分。
- 下一步（登记，未执行）：① 正式 A/B 多轮（写路径中位数 + 计数复测）补齐性能定论；② 按 DA140 解禁条件议 `nativeL2IndexRow` 与 `nativeCodeRowCodec` 打包翻默认；③ DA150+DA151 代码与证据一并 commit（本条随之落库）。

---

## DA152 `LS-3` T2 Phase 4 正式 A/B 收口：ON 中位慢 29.4%、行数复原，裁决不翻默认（2026-12-12）

**日期**：2026-12-12　**分支**：`master`　**状态**：正式 A/B 数据已补齐（n=3 交错六腿）；机理已闭合（DA150/DA151），**`nativeL2IndexRow` 与 `nativeCodeRowCodec` 默认续关、不翻**。承 DA140 §三解禁条件、DA151 §四下一步①②。证据：`evidence/ls3-t2-phase4-closeout/20261215-write-ab/legresults-da152-formal.txt`（六腿 LEGRESULT/AUDIT/DIGEST）、同目录 `symbols-{off,on}-d152-{1,2,3}.txt` 与 `labelhistory-{off,on}-d152-{1,2,3}.txt`；段探针证据 `20261214-segment/`（`SUMMARY-SEG.md`、`SegmentDigest.java`、`run-segment.ps1`、`command.txt`、`leg-off-smoke.log`，RAW/PATH/IDX 三路计数与机制 B 判读，冒烟工程非 formal 基线）随本条一并落库。

### 一、正式 A/B 数据（WinHelloCPP 导入+全分析，每腿全新工程，交错 OFF/ON×3，DLL sha256=`356187c7dfc8a2ea1f9355d3322bb910445285b557e4819e5d91fda5df15a2e5`）

- 墙钟：OFF 45.8/45.6/45.0s（中位 45.6），ON 59.1/59.0/58.7s（中位 59.0）；成对差 +13.3/+13.4/+13.7s，**中位 ON 慢 +13.4s（+29.4%）**，三腿方向一致、方差小（ON 极差 0.4s、OFF 极差 0.8s）。
- 正确性：六腿 exit=0、`scriptErrors=0`；Symbols 1674 / Label History 1881 行数全等（dump 1671/1874 行含 3 行表头差，见 DA151）；ON 腿 `ExecutionException`/`DomainObjectException` 命中 0（DA151 腿B 决定性栈不再出现）。
- ON 审计（三腿同型，OFF 全 0）：`maintenanceWrites=164844` 恒定（与 DA151 复验同值、DA149 164299 同量级）、`pointQueries=44026-44027`、`servedRows=55151-63065`、`unsupportedIterators=7522`（变长扫描 parity 拒绝，DA140 同值）；`fallbackWarnings=2/4/1` 与 `lockedBuffer=2/4/1` 逐腿同值，日志 wrapper WARN（`NativeFallbackFieldIterator.java:176`，Locked buffer: 68）条数一致——消费期回退真实触发且续行成功，不再整批中断 pass。
- 内容键多重集（去列0 id+列6 hash）：OFF-ON 对称差 off-d152-1 vs on-d152-{1,2,3} = 195/195、176/176、147/147；OFF-OFF 基线 off1 vs off2 = 28/28、off1 vs off3 = 212/212（基线噪声宽，不低于 ON-OFF 残差）；残差为 switchD/caseD 地址与 type07 offset 的分析非确定性漂移（DA151 同型核查），非系统性行缺失。`fnv` 逐跑不同与 DA140/DA142 一致，判读不以 fnv 相等为准。

### 二、裁决（DA140 解禁条件核对）

- 解禁条件第一项「分歧归因」：**达成**（DA150 构造期 prime + DA151 消费期回退，行数缺口完全塌缩，见 DA151 §三）。
- 解禁条件第二项「正式 A/B 性能数据」：**数据已补齐但为负收益**——ON 中位慢 29.4%（+13.4s），且含 wrapper 回退成本（fallbackWarnings 1-4 次/腿）与常态 ON 路径开销；字节等价已证（DA140 §三登记收益为零字节差），现性能为负，故**`nativeL2IndexRow`（`NativeIndexFieldIterator.java:52/:73`，默认 false）与 `nativeCodeRowCodec`（`NativeCodeRowCodec.java:43/:60`，默认 false）两开关默认续关、不翻**（打包翻默认否决，待性能优化后另行议）。
- DA149 旧批（`legresults.txt`：OFF 36.6/36.3/36.2、ON 41/41.8/41.6，慢约 15% 且缺行 1247/1302/1231）与现行不可直接比：机理已变（DA150/DA151 修复），现行 ON 行数复原而慢速扩大，登记为历史对照，不得冒充现行性能。

### 三、限制与下一步

- 限制：n=3 交错中位数（方向一致、极差小）可定性为负收益，但未做多机/多语料复测；wrapper 回放正确性仍以 stub 两用例 + 探针/正式腿集成证据覆盖，turnaround 中途回退角落无真实 workload 触发样本（契约上抛回原始错，失败可见、不静默，DA151 §四限制续存）；`gn_table_raw_iter_open Locked` 文案三分支不分（DA150 §三限制续存）。
- 下一步（登记，未执行）：① ON 慢速归因（常态路径 per-row/per-call 开销 vs 回退重建成本拆分）与优化候选评估，再议翻默认；② 翻默认代码改动须另立单（改两开关默认值为 true 并跑全门禁），本条不改代码。
- 订正（本轮已落）：DA149 §三末句行首 `` `n `` 在落盘时丢失（`ativeL2IndexRow`/`ativeCodeRowCodec` 残字），已修复为完整开关名；STAGE-INDEX `LS-3` 行同步本条（正式 A/B 定论 + 不翻裁决）。

---

## DA153 `L1` G6 门禁口径漂移订正（DA65 基数已过期）：master 双周期复跑 r2 import 绝对差 FAIL、均值 +1.6%，open 两轮显著更快（2026-12-13）

**日期**：2026-12-13　**分支**：`master`（HEAD `ffa577ccbb`）　**状态**：订正落条，G6 硬门禁本身不改；本次双周期 import 逐周期判定 FAIL（噪声不可分辨），open PASS。承 DA63（G6 目标口径）/DA65（门限 6.0 s / 10%）。证据：`evidence/l1-btree/g6/20261212-master-g6-npp-rerun/RESULT.md`。

### 一、漂移订正（DA65 基数已过期）

DA65 的门限依据记录（2026-12-06）用 notepad++.exe 8,546,288 B、decompiled 8811、导出计数 symbols 61647 / instructions 363996 / references 138277，import OFF 约 98 s（旧引擎）。2026-12-12/13 在 master 复跑时实测同一语料（SHA256 `C52C9ED2…B3CF`，`x86:LE:64:default`）当前总量已变为 decompiled 9576、symbols 155959、instructions 1097204、references 504316、dataTypes 1195；旧 ExportCaps（81647/400396/158277/21192）按旧总量定制，现必然截断 golden。`run-l1-btree-g6.ps1` 已改为真实总量 caps 并参数化语料（`-ExportCaps`/`-ExpectedDecompiled`），DA65 的 8811/旧计数仅作历史基数，不得再作当前门限依据；门限数值（6.0 s / 10%）本身不变。

### 二、复跑结果（Rounds=2，runner 墙钟秒）

| 周期 | OFF import | ON import | OFF open | ON open |
|---|---|---|---|---|
| r1 | 399.515 | 394.560 | 705.462 | 622.977 |
| r2 | 371.351 | 388.524 | 673.204 | 628.021 |

- 语义：五份 state.json（golden + 四腿，各 186,513,610 B，不入 git）SHA256 全同 `C4EAEC4A…2732`，8/8 段 PASS、KNOWN-ND=0、fallbackWarnings=0；native 流量 import handleCalls≈26.6M/tableCalls≈33.9M（61/61 表）、open handleCalls=1004（62/62 表）。
- 门限判定（`Assert-CycleGate`，逐周期 + 均值）：r1 import −4.955 s（−1.24%）PASS、r1 open −82.485 s（−11.69%）PASS、**r2 import +17.173 s（+4.62%）FAIL**（绝对值 >6.0 s）、r2 open −45.183 s（−6.71%）PASS；均值 import **+6.109 s（+1.58%）FAIL**（仅超 0.109 s，临界）、均值 open −63.834 s（−9.26%）PASS。runner 因 r2 import 失败未写 `summary.json`，逐腿数据齐全（见 RESULT.md）。

### 三、判读与限制

- r2 import 的 FAIL 不能单独读作 L1 回归：同为 OFF 两轮 import 差 28.164 s（7.1%）、open 差 32.258 s，OFF–OFF 漂移远大于 6.0 s 绝对门限，与 DA65「MDE 5.8 s、门限须可分辨」同源；ON 两轮差 import 5.964 s、open 5.044 s。open 两轮 native 均显著更快（−11.7% / −6.7%）。
- DA65 时 import OFF 97.978 s / ON 159.292 s（1.63×，旧引擎）与本次约 385 s 均值、ON/OFF +1.6% 基本持平属不同量级与构成，不可直接比。
- 运行期两次失败重跑（caps 截断、postScript 绝对路径翻倍）为 runner 缺陷，已修（裸文件名传脚本，commit `ffa577ccbb`）；失败现场保留于 `evidence/l1-btree/g6/20261212-master-g6-npp-rerun-rawpath-fail/`。finally 阶段 `Assert-MainTrackedClean` 报错为 decision-log 分片重构在途未提交所触发，非本跑污染；主 runtime 哈希跑后与跑前一致。
- 未决：6.0 s 绝对门限在本机对约 400 s 级 import 周期的可分辨性（建议后续以相对门限或多轮中位数复议，非本条裁决）；`nativeL2IndexRow`/`nativeCodeRowCodec` 默认开关不受本条影响（DA152 已裁续关）。

---

## DA154 `LS-3` T2 Perfopt 第三刀：维护写 Arena 复用 + 点查表句柄复用，A/B +28.3%（与第二刀 +19.2% 无分辨差），per-call 开销被噪声淹没（2026-12-13）

**日期**：2026-12-13　**分支**：`master`　**状态**：第三刀两项改动已落盘（未提交）并完成正式 A/B 复测；`nativeL2IndexRow`/`nativeCodeRowCodec` 默认续关（目标 ≤+10% OFF 未达）。承 DA152 §三下一步①（慢速归因与优化）。证据：`evidence/ls3-t2-phase4-closeout/20261215-write-ab/legresults.txt`（本轮六腿）、`legresults-invalid-confinedarena.txt`（首跑作废轮留证）、`SUMMARY-WRITE-AB.md` Perfopt 第三刀补遗。

### 一、改动

- 维护写：`NativeFieldKeyTable.put/delete` 复用共享 Arena scratch（`scratch`/`keySeg`/`outRoot`/`outResult`），替代每写 `Arena.ofConfined()` 三次分配（165k 次维护写）。`Arena.ofShared()` 而非 confined：维护路径跨分析线程（首跑 confined 版在 on 腿触发 719-1056 次 `WrongThreadException` 回退，墙钟 60.3/59.2/59.3s，该轮作废留证 `legresults-invalid-confinedarena.txt`）。
- 点查：`FieldIndexTable.findPrimaryKeysNative` 复用表句柄——`NativeRawKeyCursor.openTableHandle`（`gn_table_open`）缓存于 `nativePointQueryTable`（按 backing root 键控，与 `nativeWriter` 同守卫：root 移动/失败即弃）、`openForTable` 省每点查的 open/close/dispose 与 Arena 重建（44k 次点查）。`NativeRawKeyCursor` 新增 `sharedTable` 路径，close 只释放游标。
- 生命周期：`FieldIndexTable.releaseNativeHandles()` 统一释放两句柄；因 `FieldIndexTable` 非 `Table`，`DBHandle` close/reload 无法直达——实际保障为 per-use root 键控校验（root 不符先弃后开）+ 失败即弃，与既有 `nativeWriter` 守卫同型。同口径复跑前单测 `NativeIndexRowStreamTest` 33/33 全过。

### 二、复测数据（同口径：WinHelloCPP 导入+全分析、n=3 交错六腿，DLL sha256=`be7f8bade6f9018ad7dad92499bf61083adf65aa403cdbacaa4d2ef4b81e25cd`，与第二刀同 DLL）

- 墙钟（前两刀基线：DA152 +29.4%、第二刀 +19.2% OFF 45.2/ON 53.9）：OFF 45.7/45.3/45.3s（中位 45.3），ON 58.7/58.2/58.5s（中位 58.5）；成对差 +13.0/+12.9/+13.2s，**ON 慢 +28.3%**——与第二刀 +19.2% 相比**无可分辨改善**（ON 极差 0.5s、OFF 极差 0.4s，方向一致但量级纹丝未动；第二刀 ON 中位 53.9 与本轮 58.5 之差落在两批间漂移内，不作「第三刀变慢」读法，仅登记）。
- 正确性：六腿 exit=0、`scriptErrors=0`、`lockedBuffer=0`、`fallbackWarnings=0`；日志零 `native point query unavailable`/`native index maintenance unavailable` 警告；Symbols 1674 / Label History 1881 行数全等。ON 审计：`maintenanceWrites=164844` 恒定、`pointQueries=44026-44027`、`servedRows=60756-61749`、`unsupportedIterators=7522`。

### 三、判读与限制

- 外部审计诚实性：第三刀为自审（子代理审计在用户指令打断下中断、无回传），逐行核查本轮以一手代码与日志为准；本条结论不依赖子代理。
- 归因更新：第二刀（prime 保留游标，省构造期开-关-重开）把 +29.4% 压到 +19.2%；第三刀（per-call Arena/句柄复用）同口径复测无分辨差 ⇒ **per-call 开销（Arena 分配、点查 open/close FFI）已被 ±1s 级噪声淹没，不是 +19% 缺口的大头**。剩余 ON 中位约 +13s 的构成未拆分（wrapper 回退成本已测为 0），候选：构造期/prime 与游标打开的冷路径成本、逐行 FFI 往返频次（servedRows≈61k + 点查 44k 次页级 fetch）、Rust 侧 `validate_bm`/open 路径审计。须逐项归因后另立刀，不得凭直觉继续堆 per-call 微优化。
- 目标状态：**≤+10% OFF 未达**（+28.3%），`nativeL2IndexRow`（`NativeIndexFieldIterator.java:52/:73`）与 `nativeCodeRowCodec` 默认续关、不翻。第三刀改动本身已验证正确（33/33 + 六腿零回退/行数全等），保留在工作区待提交（连同第一、二刀，见 DA153 后续登记状态：工作区改动未提交）。
- 未决：① 剩余 +13s 逐项归因（per-row vs per-call vs 构造冷路径 vs Rust 审计）；② `releaseNativeHandles()` 当前无真实调用点（仅定义），若后续接 `DBHandle` close/reload 钩子须补专门单测；③ n=3 对约 1s 级改动的不可分辨性——后续刀须选预期收益 ≫2s 的切口或改判据口径（多轮中位数/相对门限，承 DA153 未决）。

---

## DA155 `LS-3` T2 Perfopt 第四刀：扫描改共享表句柄懒打开、删构造期 `prime()`（2026-12-13）

**日期**：2026-12-13　**分支**：`master`　**状态**：改动已落盘并随 DA156 一并正式 A/B 复测达标（见 DA156 §二）；`nativeL2IndexRow`/`nativeCodeRowCodec` 默认续关。承 DA154 §三未决①③。证据：`evidence/ls3-t2-phase4-closeout/20261215-write-ab/legresults-da155-da156.txt`（第四刀+第五刀合并六腿）、`SUMMARY-WRITE-AB.md` Perfopt 第四/五刀补遗。

### 一、改动

- 共享表句柄：`FieldIndexTable.sharedCursorOpener()`（`FieldIndexTable.java`）在首次真实推进时才经 `nativePointQueryTable()`（按 backing root 键控，root 不符先弃后开）取缓存表句柄，再 `NativeRawKeyCursor.openForTable` 只开游标，省每扫描一次 `gn_table_open` 与对应 close/dispose；开游标失败即 `closeNativePointQueryTable()` 弃句柄后重抛，不毒化后续扫描（同 `findPrimaryKeysNative` 契约）。旧 `cursorOpener()`（每次新开表）删除，只剩这一条 opener 路径。
- 删构造期 `prime()`：三构造点不再预取首行/首页，构造但未推进的迭代器零开销；`prime()` 本体保留（测试与潜在回退路径仍可能引用）。构造期回退随之收窄：三构造点 `try` 不再抛受检 `IOException`，catch 相应由 `IOException | RuntimeException` 收窄为 `RuntimeException`；借用根页（Locked buffer）改在首次推进时经 `NativeFallbackFieldIterator`（DA151 wrapper）暴露——零行已发时回退重演连续。测试口径同步订正（构造成功且回退计数未动；借用页跨首次推进抛 `Locked buffer` 且恰记一次回退；释放后关开关重建得原行序）。

### 二、判读

- 本刀与 DA156（Rust 侧 field-key 事务零拷贝借用）合并复测（理由：DA154 已证 per-call 微优化被 ±1s 噪声淹没，单刀收益不可分辨，合并复测一次定论），六腿数据与判读见 DA156 §二。归因定位：DA154 剩余约 +13s 的大头不在 per-call，而在构造冷路径（每扫描 `gn_table_open`+`prime` 预取往返）与 Rust 侧每写整页克隆。

---

## DA156 `LS-3` T2 Perfopt 第五刀：field-key 事务零拷贝借用，六腿中位 +3.5%（达标 ≤+10%）、默认续关（2026-12-13）

**日期**：2026-12-13　**分支**：`master`　**状态**：第四、五刀代码已提交（`e123103cbb`，含第一至三刀，master，未 push；前置证据提交 `4769439bc4`）；`nativeL2IndexRow`/`nativeCodeRowCodec` 默认续关、不翻。承 DA155。证据：`evidence/ls3-t2-phase4-closeout/20261215-write-ab/legresults-da155-da156.txt`、`SUMMARY-WRITE-AB.md` Perfopt 第四/五刀补遗。

### 一、改动（Rust 侧）

- `FieldkeyTxn::load` 改为借用镜像：新增 `TxnImage::Borrowed(&mut Vec<u8>)`（`native/ghidra-native/src/db/btree/engine.rs`），调用方就地改写后 `stage_image` 只记脏；此前 `load`/`stage` 对对整页克隆两次，稳态写约付 `2d+1` 次整页拷贝（d 为层深）。`image()` 保留克隆借用供只读场景；下降沿仅借用镜像，落点叶镜像仅为分裂重试克隆一次。父镜像借用改写、兄弟镜像借用读取，commit/abort 经 `release_buffer_owned` 原地移交镜像。

### 二、复测数据（同口径：WinHelloCPP 导入+全分析、n=3 交错六腿，DLL sha256=`3418651b9aae95defdbae9967b73f1f65957e05a809c5d044c25fdac923b7707`）

- 墙钟：OFF 46.0/46.1/45.5s（中位 46.0s），ON 47.7/47.2/47.6s（中位 47.6s）；成对差 +1.7/+1.1/+2.1s，**中位 ON 慢 +1.6s（+3.48%，比值 1.0348）**，达标判据 ≤+10% OFF（阈值 50.6s）。相对 DA152 基线 +29.4%（+13.4s）已优化约 11.8s。
- 正确性：六腿 exit=0、`scriptErrors=0`、`lockedBuffer=0`；ON 腿 `fallbackWarnings=0`；Symbols 1674 / Label History 1881 行数六腿全等。ON 审计：`maintenanceWrites=164844` 恒定、`pointQueries=44026-44027`、`servedRows=61273-63644`、`unsupportedIterators=7522`；OFF 审计全 0。
- 归因收束：DA152 +29.4% 的构成可拆为构造冷路径（`gn_table_open`+`prime`，DA155 消除）与 Rust 侧每写整页克隆（DA156 消除），per-call 的 Arena/句柄开销（DA154）已被证明被噪声淹没，wrapper 回退成本测为 0（`fallbackWarnings=0`）。剩余 +1.6s 中位差在 n=3 噪声带内，不再逐项拆分。

### 三、裁决与未决

- 目标状态：**≤+10% OFF 达标**（+3.48%）。但默认开关仍续关：`nativeL2IndexRow`（`NativeIndexFieldIterator.java:52/:73`，`Boolean.getBoolean` 默认 false）与 `nativeCodeRowCodec`（`NativeCodeRowCodec.java:43/:60`，默认 `"false"`）——翻默认须另立单裁决，本条不改代码。
- 未决续存：① `releaseNativeHandles()` 仍无真实调用点（DA154 未决②），若接 `DBHandle` close/reload 钩子须补专门单测；② `prime()` 本体保留（当前无生产调用点，若测试外无引用可另行单删）；③ 剩余 +3.5% 未拆分，n=3 对 1s 级改动不可分辨。

---

## DA157 `LS-5a` DataType 脊梁子片正式立项：片设计 + 契约 §10.3 落盘，M1 未开工（2026-12-13）

**日期**：2026-12-13　**分支**：`master`　**状态**：已立项；片设计、契约 §10.3、`STAGE-INDEX.md` 三处回填与本条同步落盘并提交；**未进 M1 代码开工**。承 DA148（LS-5 七片发号登记）与摸底底稿 `design/l2-slice-datatype.md`（9108e1c6de）；用户 2026-12-13 裁定「三子片分开立项」+「拒绝删除」。

### 一、裁决

- **子片形态**：`LS-5a` 脊梁先行（Composite/Component/`DT_PARENT_CHILD`/Categories/Archive IDs/版本表六表），b 叶类型与 c 签名簇后续各自发号（LS-5b/LS-5c 待定，本片不预占）；Settings 四表归属未定、单列。
- **删除策略**：跨片被引用即拒绝删除——拦截点前移至 `DataTypeManagerDB` 入队前
  （`:2117` 单删 / `:2136` 批量之前），拒绝以返回 false/逐项跳过表达，不抛现签名未声明的受检
  `DataTypeDependencyException`；例外三处按序豁免：BAD 直删（`:2105-2108`）、id≤0（`:2111-2114`）、
  位域阻塞保留跳删（`:2158-2163`）。三处跨片只读存在性扫描在 M2 新写，骨架分别复用
  `CodeManager.java:2636-2644`、`SymbolManager.java:2261-2286`（须复刻类型过滤 `:2268-2285`）、
  `FunctionManagerDB.java:1139-1148`（thunk 漏检须单独定夺）。细节见片设计 §4 M2、§9.3 与契约 §10.3 不变量第 3 条。
- **登记订正**（以代码树为准）：物理主表 **19 张**（15 adapter 管 18 张：Settings 一 adapter 管 4 张含两个
  `* Names` 伴随表；版本表由 `DBStringMap` 管理，不属 adapter），旧登记「18 张」差 1 张伴随表合并项；
  「native 仅 `CompositeDataTypeRow` 接线」全仓 grep 零命中、契约 :271 现为 LS-4 M1 索引 reader 条款，已更正。

### 二、三处登记落盘（本提交）

- 片设计：`docs/programdb/design/l2-slice-datatype-design.md`（M1/M2/M3、子片范围、前置六项、退出判据与停车条件、待勘定七项）；摸底稿保留不改作证据链。
- 契约：`docs/programdb/rust-core-boundary-contract.md` §5 新增 `LS-5a` 行；新增 §10.3 条款（范围 1-4、不变量 1-6、证据口径、停车条件、回退）。
- `STAGE-INDEX.md`：§2 消歧表 `:50` LS-5 行、§4 第 4 行、§4.1 `:203` LS-5 行三处同口径回填（19 张表口径、前置六项、验收口径）。
- 本条：`decision-log-da120-152-slices.md` 尾部追加 + `decision-log.md` 索引增 DA157 行。

### 三、限制与下一步（未执行，登记在案）

- M1 开工前须先回答片设计 §8 待勘定七项（版本表读路径口径、逐表 digest 差分对、拒绝删除承接面、位域与跨片引用同命中处置顺序、悬空 id 读路径兜底、BUILT_IN 首键碰撞举证、NativeCodeView 平面一致性复核）；其中版本表口径须回填契约 §10.3 第 5 条后方可开工 M1。
- 本提交不改代码、不跑测试；`:SoftwareModeling:test` 与 `:DB:test` 基线数随 M1 动工前复跑钉死（片设计 §5 第 5 条）。

---

## DA158 翻默认收口：两开关默认 true + 点查 Java BufferMgr 回退缺陷修复，六腿中位 0.0%（2026-12-13）

**日期**：2026-12-13　**分支**：`master`　**状态**：已翻默认并收口。承 DA156（六腿 +3.48% 达标、默认续关须另立单）与 L2-PERF-RECORD §6.3 翻默认判据（DB 全量 + 写路径六腿复测仍 ≤+10% OFF + `NativeIndexRowStreamTest` 全绿，任一不满足即回退）。

### 一、裁决与改动面（5 文件）

- `NativeIndexFieldIterator.java:72-74`：`Boolean.getBoolean(ENABLED_PROPERTY)` → `Boolean.parseBoolean(System.getProperty(ENABLED_PROPERTY, "true").trim())`；注释改「On by default (DA158)」。
- `NativeCodeRowCodec.java:59-61`：默认 `"false"` → `"true"`（同 `parseBoolean` 口径）；注释同步。
- `NativeRawKeyCursor.java:186-196`（翻默认暴露的真缺陷）：`openTableHandle` 在 DLL 不可用或无 native handle 时由抛 `IOException` 改为返 0，与 `NativeFieldKeyTable.open`（:88-97）同构门控；`findPrimaryKeysNative`（`FieldIndexTable.java:152-168`）的 `handle==0 → 返 null` 既有分支自此可达，整条回退 Java。`open()`（全表扫描）保持抛错——它无「返 0=降级」调用方契约，扫描 wrapper 已在外层接住。
- `NativeIndexRowStreamTest.java`：setUp/tearDown 由 `clearProperty` 改 `setProperty(false)`（防 OFF 基线腿被默认 true 污染）；新增 `testFindPrimaryKeysFallsBackOnJavaBufferMgr`（先红后绿：纯翻默认代码下 FAILED → 修复后 PASSED）。
- 证据脚本同步：`run-write-ab.ps1`、`run-index-stream-cycle.ps1` 两腿显式钉开关（默认开后 OFF 腿靠不传参即失效，同病同治）。

### 二、三项登记口径（翻默认前钉清）

1. **turnaround 故意分歧**：DA145 同 JVM 交错实验的分歧已于 DA150/DA151 闭合为借出失败通路、并由 wrapper 消费期回退接住；翻默认后无新分歧面，六腿行数全等即据（见复测）。
2. **`releaseNativeHandles()` 无调用点**：`FieldIndexTable.java:374` 仍仅定义。处置=不接 `DBHandle` 钩子（接钩子须补专门单测，另行排期）；现保障为 per-use root 键控 + 失败即弃，与既有 `nativeWriter` 守卫同型，翻默认不扩大该面（句柄仍在 root 变更/失败时退休）。
3. **`nativeCodeRowCodec` 无独立写路径 A/B 数字**：维持 L2-PERF-RECORD §首既定口径「不单独记性能」；翻默认以六腿打包覆盖（六腿 ON 腿两开关同开，见复测 `maintenanceWrites=164844` 恒定），正面登记、不默默打包。

### 三、复测数据（同口径：WinHelloCPP 导入+全分析、n=3 交错六腿，DLL sha256=`3418651b9aae95defdbae9967b73f1f65957e05a809c5d044c25fdac923b7707`，证据 `20261215-write-ab/legresults.txt`）

- 墙钟：OFF 55.2/37.5/41.8s（中位 41.8s），ON 38.5/44.5/41.8s（中位 41.8s）；成对差 -16.7/+7.0/0.0s，**中位差 0.0s（0.0%）**，判据 ≤+10% OFF（阈值 46.0s）达标。与 DA156 的 +3.48% 同口径不可直接相减（DA158 轮 OFF 中位为本机器本轮分布），结论以本轮相对门限为准。
- 正确性：六腿 exit=0、`scriptErrors=0`、`lockedBuffer=0`；Symbols 1674 / Label History 1881 行数六腿全等。ON 审计：`maintenanceWrites=164844` 恒定、`pointQueries=44026`、`servedRows=60679–62206`、`unsupportedIterators=7522`；OFF 审计全 0；ON 腿 `fallbackWarnings=0`。fnv 每腿不同系分析非确定，按既定口径以行数+多重集为准（DA156 同）。
- DB 全量：565 tests（原 564 + 新增回归 1），failures=0 errors=0 skipped=61；`NativeIndexRowStreamTest` 34/34 全绿（原 33 + 新回归）、`NativeCodeRowCodecTest` 14 tests skipped=10 不变。
- 翻默认前基线：纯翻默认两开关后 DB 全量曾 17 failed（16× `native raw-key cursor needs a native buffer manager` + 1× 一致性断言同源），即上文修复点所指缺陷；修复后归零。

### 四、未决续存

- ① `releaseNativeHandles()` 接 `DBHandle` close/reload 钩子（须补专门单测）——现保障为 root 键控退休，翻默认不扩大面。【2026-12-14 复核（DA166）：全仓仍仅定义（`FieldIndexTable.java:374`）零调用点，处置维持「不接钩子」（§二.2 理由不变）；接钩子须补单测另行排期，本轮不动。】
- ② `prime()` 本体保留（无生产调用点，若测试外无引用可另行单删）。【2026-12-14 订正（DA166）：`prime()` 定义仍在 `NativeIndexFieldIterator.java:335` 与 `NativePrimaryKeyIterator.java:154`，但 `FieldIndexTable` 三构造点自 DA155 起已不再调用（注释 `:456/:744/:853`「no eager prime」），即「无生产调用点」成立、本体未删（DA155 删的是构造期调用而非定义）；若单删须同步处理定义、`primed` 字段与 `advance` fresh 分支，属独立小单，本轮不删。】
- ③ LS-5a 七项勘定与 M1–M3 门控（DA157 后续，见本次回填：契约 §10.3 第 5 条已回填「不进本片行编解码」）。【注：本条为 DA158 下笔时口径；七项已由 DA159 关账，见下条。】
- ④ `run-l2-code-ab.ps1` 仍以 `nativeCode.enabled` 切 code 层（与本两开关正交，未动）。

## DA159 `LS-5a` 七项待勘定关账：第 1/2 项关账、M1 只读投影开工门满足；第 3/4/6 项口径定稿待 M2 落地（2026-12-13）

**日期**：2026-12-13　**分支**：`master`　**状态**：已落字、已勘定。承 DA157 立项与片设计 §8 待勘定顺序：**第 1/2 项关账 ⇒ M1 只读投影代码门控开启**（本条仅登记与开工门，不预占吉时、不在此条内动代码）；**第 3/4/6 项口径定稿，等第 3/4/6 项关账（M2 落地验收）后再进 M2**；**M3 等出口判据全绿**。不预占 LS-5b/c、不动 C2-b/master 表迁移、不提前阶段 B/C/D 代码。

### 一、第 1 项（版本表口径）关账

- **结论**：`DataTypeManager` 版本表（key=4 StringField）**不进本片行编解码，仅做 `DB Version`/`GHIDRA Version` 两键读回对拍**，出片后另立；对拍须新写小 oracle（`TableDigest.java:70` 对 StringField 键调 `getLongValue()` 与 Rust 原始字节 hash 无法对齐，不得用逐表 digest 冒充对拍）。
- **落点**：契约 `rust-core-boundary-contract.md` §10.3 不变量第 5 条（DA158 已回填）；片设计 §8 第 1 项、§3 前置 1/5、§4 M1 首 bullet 三处同口径。

### 二、第 2 项（逐表 digest 差分对）关账

- **工具与钉法**：`docs/programdb/tools/run-l2-baseline-pair.ps1`（DA158 钉两开关后两腿显式同值：java 腿 `nativeL2IndexRow/nativeCodeRowCodec=false`、native 腿 `=true`，否则 OFF 腿靠不传参即失效）；行级掩码用 `dbdump --raw --limit 1000` 输出逐字节对位（不带 `--limit` 默认仅 5 行）。
- **判据口径**：`-noanalysis` 基线逐表 `COUNT+KEYFN` 两腿全同为硬门；`BODYFN` 差异须逐表行级掩码归因后方判同型等价。版本表不计入 `COUNT+KEYFN+BODYFN` 判据（按第 1 项两键对拍另办）。
- **双语料证据**（DLL sha256=`3418651b9aae95defdbae9967b73f1f65957e05a809c5d044c25fdac923b7707`）：
  - **npp**（`20261213-npp-r2/`，rowdiff `20261213-npp-r2-rowdiff/masked-diff-v2.txt`）：五表 `COUNT+KEYFN` 全同；Component(197)/DT_PARENT_CHILD(59)/Categories(2) `BODYFN` 同；Composite(26)/Archive IDs(1) `BODYFN` 异，行级核对证实差异全在墙钟/`UniversalID` 轴（Composite 每行 11B 异、恰 3 组 5B+3B+3B，落在 col7/col9/col10）。
  - **shell32**（`20261213-shell32-r1/`，rowdiff `20261213-shell32-r1-rowdiff/masked-diff.txt`）：五表 `COUNT+KEYFN` 全同；Component(427)/DT_PARENT_CHILD(63)/Categories(4) `BODYFN` 同；Composite(131)/Archive IDs(1) `BODYFN` 异，行级掩码统计 `rowsTotal=131 rowsClean3Groups=131 anomalies=0`，Archive 仅末 3B 墙钟异（`diffBytes=14,15,16`）。两语料同型结论成立。
- **基线复测**：`:SoftwareModeling:test` BUILD SUCCESSFUL in 13m 13s，104 suites / **1066 tests / failures=3 / errors=0 / skipped=10**。3 例既存失败与 DataType 无关、代码树无改动（`git diff Ghidra/` 为空）：`ghidra.app.plugin.assembler.sleigh.parse.ParserTest` 2 例（`testLALRWithEpsilon37`、`testEndsOptionalWhitespaceEpsilon`，空白/Epsilon 文本比对）、`ghidra.sleigh.grammar.SleighPreprocessorTest` 1 例（`testExternal`，Found 0 test input files）。日志 `evidence/ls5a-spine-digest/20261213-softwaremodeling-test.log`。基线以此 3 失败登记，**不得宣称全绿**；M1 验收按非退化判据（失败类与数不增）。

### 三、第 3/4/6 项口径定稿（已落字，相关代码落地等 M2）

- **第 3 项（拒绝删除承接面）**：维持现有 `boolean false` / 批量逐项跳过，**不改签名、不登记跨模块变更**（单删 `DataTypeManager.java:341` 无 throws、批量 `:356` 仅 `CancelledException`；改受检 `DataTypeDependencyException`（`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/data/DataTypeDependencyException.java`，非 `DataTypeManager.java:25`）须动接口+全部实现+全部调用方，与现有 false/跳过先例不一致）。落字承接面定稿：单删在 `DataTypeTreeDeleteTask.removeNode`（`:175-187`）接 `:180` 返回值、`!removed` 时 `getTool().setStatusInfo` 状态栏提示；批量在 `DataTypeManagerDB.removeInternal(List)`（`:2123-2140`）收集跳过项循环末一条 `Msg.warn` 汇总、`remove(List)`（`:2201-2220`）跨 chunk 只发一条（`removeInternal` 改返私有结果不改 public 接口）、UI `run()` 累计一条状态栏；**`CategoryDB.removeCategory`（`:278-314`）须补删空门禁**（`:304` 前确认删空才删类别记录，否则 `return false`，并修正 `:291` 递归忽略返回值）；批量路径无 BAD 分支（BAD 落 `:2131-2133` id≤0 跳过，与单删 `:2105-2108` 直删不一致）M2 统一。已知局限登记：`boolean false` 不能区分原因，须在拒绝点 `Msg.warn` 记录；精确原因表达若产品要求须另行登记签名变更（触动面清单见勘定底稿，此条不预占）。
- **第 4 项（同命中顺序）**：**全局序 `BAD 直删 > id≤0 拒绝 > 跨片引用拒绝（入队前）> 位域保留（排空期）`**。机制已核：位域登记只在排空期通知回调链产生（`blockDataTypeRemoval:2082-2092` 懒建集合，唯一调用 `StructureDB:1796`/`UnionDB:697`，经 `notifyDeleted:2332-2355`→`:2341`），入队前集合恒 `null` 不可得、无预登记入口——跨片胜时位域登记根本不产生，位域仅作后置兜底；级联漏检（`TypedefDB:341`/`ArrayDB:389`/`PointerDB:387` 经 `addDataTypeToDelete:2307-2312`）须集中做入队前预检。同命中表：BAD 胜 id≤0（批量例外见第 3 项）、BAD 与位域互斥、BAD 胜跨片豁免、id≤0 胜位域/跨片、跨片 > 位域。另登记 `:2166` 集合清空不在 `finally`——若 `delete`（:2164）抛异常则脏集合残留，建议 M2 一并收进 `finally`。
- **第 6 项（BUILT_IN 首键碰撞）**：**不可达，举证链闭合**。`BuiltinDBAdapterV0.java:92-96` 建行前钳制 `if (tableKey<=100) tableKey=100`，所有 builtin id 恒 ≥100，空表首键 0 永不落入；唯一建行入口 `createRecord`（`DataTypeManagerDB.java:3072/3080` + `BuiltInDtArchiveDB.java:41-45,87-98` 单例播种，先于用户创建）。契约不变量第 6 条已改为「已举证不可达」，停车条件第 5 条保留为护栏（出现 `tableKey<100` ⇒ 停）；语料首键经验佐证仍缺 `dbdump --rows` 主键列输出，仅佐证不阻塞。
- **第 5/7 项（随批已钉）**：第 5 项实际表现已钉（`getDataType(long)` 悬空 id 统一返 `null`；Variables 无条件 storage 兜底、Functions 条件兜底；现有测试未覆盖删除后跨片悬空读，M1 须新增存量悬空用例）；第 7 项一致、差异清单空（只钉口径不扩片）。

### 四、M1 开工门与未决续存

- **M1 门控开启**：第 1/2 项关账 ⇒ 按片设计 §4 M1 开工（只读投影代码：版本表两键对拍小 oracle、存量悬空 id 用例、逐表 digest 差分对作 M1 出口证据口径）。本条不预占吉时、不在此条内落 M1 代码。
- **M2 门控**：等第 3/4/6 项关账（承接面/同命中顺序代码落地 + CategoryDB 门禁 + 批量 BAD 统一 + 集合 `finally` 清理一并验收）；**M3 等出口判据全绿**（片设计 §5 五条）。两开关默认 true 后 `run-l2-code-ab.ps1` 仍以 `nativeCode.enabled` 切 code 层一节（DA158 ④）未动。
- **证据**：`docs/programdb/evidence/ls5a-spine-digest/`（npp-r2、shell32-r1 双语料 summary + rowdiff 掩码 + `:SoftwareModeling:test` 日志）；改动面：契约 §10.3 不变量第 6 条与停车第 5 条、片设计 §8 第 2–4 项与 §9.3 增补、`run-l2-baseline-pair.ps1` DA158 后钉两开关。


## DA160 `LS-5a` M1 开工（只读投影骨架 + 两键对拍/悬空 oracle）：开关默认关、七测全绿（2026-12-13）

**日期**：2026-12-13　**分支**：`master`　**状态**：M1 代码骨架已落、测试全绿。承 DA159 关账（第 1/2 项关账 ⇒ M1 门开启）：本里程碑仅交付「开关 + 绑定点 + 两项 oracle」，**无原生行编解码**（脊梁五表行编解码属 M2，等第 3/4/6 项代码落地验收）、无 `.gbf` 字节变化。不预占 LS-5b/c、不动 C2-b/master 表迁移、不提前阶段 B/C/D 代码。

### 一、交付面（3 文件，TDD：先失败测试后最小生产代码）

- `DataTypeVersionPairingTest.java`（新，2 例）：在纯内存 `DBHandle` 上经 `DBStringMapAdapter` 建 `DataTypeManager` 版本表（`DBStringMapAdapter.java:32-35` schema），钉「两键 `DB Version`/`GHIDRA Version` 逐字往返、覆写更新、缺键返 null、缺键 `getInt` 返默认、非数值存储 `getInt` 吞解析异常返默认」——即 DA159 第 1 项「两键读回对拍」Java 侧读取面口径（契约 §10.3 不变量第 5 条：不进本片行编解码、不得用逐表 digest 冒充对拍，因 `TableDigest.java:70` 对 StringField 键调 `getLongValue()` 与原生原始字节 hash 不可对齐）。
- `DataTypeDanglingIdTest.java`（新，2 例）：经 `TransientDataTypeManager` 活管理器钉 DA159 第 5 项存量悬空语义——未分配 id（9,999,999）经 `getDataType(j)`→`DbCache.getCachedInstance`→`DtFactory.createObject` 四适配器全缺行返 null；新建结构删除后同 id 再读返 null（不返被删实例）。即只读投影落地后须保持的悬空兜底口径（含缓存副作用）。
- `DataTypeNativeRowSwitch.java`（新）+ `DataTypeNativeRowSwitchTest.java`（新，3 例）：开关名 `ghidra.db.nativeDataTypeRowCodec.enabled`，默认 **false**（契约 §10.3 示例名与「默认关」回退口径），空白修剪后 `parseBoolean`、`yes` 等非布尔值返 false（与 LS-2 `NativeCodeRowCodec.java:59-61` 同口径，仅默认值不同）。开关为 M2 内核编解码的唯一接线缝：在此之前恒走 Java 读取路径，字节不变。

### 二、验证据

- `:SoftwareModeling:test` 定向三类（新 7 例）：**BUILD SUCCESSFUL**，`DataTypeVersionPairingTest` 2/2、`DataTypeDanglingIdTest` 2/2、`DataTypeNativeRowSwitchTest` 3/3 全过（swrun 日志含 `✓ PASSED` 四例可见于尾部，另三例在全输出中）。RED 经 `cannot find symbol DataTypeNativeRowSwitch` 5 errors 实证（先红后绿）。
- 非退化判据（DA159 基线）：`:SoftwareModeling:test` 全量 3 例既存失败（ParserTest×2、SleighPreprocessorTest×1，与 DataType 无关）不变；M1 收口时按「失败类与数不增」复核。

### 三、门控与未决续存

- **M2 门控**：等第 3/4/6 项代码落地验收（拒绝删除承接面/同命中顺序/CategoryDB 删空门禁/批量 BAD 统一/集合 `finally` 清理，见 DA159 §三）；**M3 等出口判据全绿**（逐表 digest 差分对作 M1 出口证据口径）。
- **代码树更正**：旧登记「native 仅 `CompositeDataTypeRow` 接线」与代码树不符（全仓 grep 零命中 `nativeDataType/NativeDataType/DataTypeRowCodec` 生产代码），DA160 起以代码树为准（STAGE-INDEX §6 LS-5 行已同步）。
- 未动：`NativeCodeView` 大模板不整复制（1474 行 FFM）——M1 只交付上述三件可验证最小件；实际原生投影读取在有原生句柄时走内核、无时回退 Java 的绑定点即本开关缝，M2 接入。


## DA161 `LS-5a` 第 3/4/6 项代码关账（拒绝删除承接面 + 同命中顺序 + BUILT_IN 举证闭合）：两准入测试全绿（2026-12-13）

**日期**：2026-12-13　**分支**：`master`　**状态**：第 3/4/6 项代码落地并验收，M2 门开启。本条不预占 LS-5b/c、不动 C2-b/master 表迁移、不提前阶段 B/C/D 代码。

### 一、代码交付（3 文件）

- 单删诚实返回值：`DataTypeManagerDB.removeInternal(DataType)`（`:2100-2124`）排空后以 `!contains(dataType)` 报告真实结果（位域保留返 false，不再恒返 true）；BAD 直删（order 1）与 id≤0 拒绝前置不变。
- 批量承接面：`removeInternal(List)`（`:2126-2150`）收集跳过计数（`!contains` 与 id≤0），`remove(List)`（`:2218-2259`）跨 chunk 累计后循环末一条 `Msg.warn("N datatype(s) could not be removed")` 汇总；批量 BAD 统一为直删（same-hit order 1，与单删同口径，不再落 id≤0 跳过）。
- drain 集合 `finally` 清理：`removeQueuedDataTypes`（`:2152-2186`）try/finally 置 `blockedRemovalsByID = null`，抛异常不再残留脏集合（DA159 §三登记项收口）；返回 `deletedIds` 供调用方判据。
- CategoryDB 删空门禁：`CategoryDB.java:292-294` 修正递归忽略返回值（子类别删失败即返 false 上报）；`:306-311` bulk 删完后复查 `c.getDataTypes().length != 0`，非空则 `Msg.warn` 并 `return false`，类别记录存活（不误删壳）。
- UI 状态栏承接：`DataTypeTreeDeleteTask.removeNode`（`:175-195`）接单删与删类别返回值，`!removed` 时 `getTool().setStatusInfo("Could not remove datatype/category '…'")`。
- BUILT_IN 首键碰撞（第 6 项）代码侧无改动：`BuiltinDBAdapterV0.java:92-96` 建行前钳制 `tableKey<=100→100`，首键 0 永不落入 builtin 表（DA159 举证链闭合，本条仅登记确认）。

### 二、准入测试（新 2 例，全绿）

- `DataTypeRemovalAdmissionTest.testBitfieldRetainedSingleRemoveReportsFalse`（`:66-96`）：结构位域保留基元 int 时单删返 false 且基元存活；复删仍 false（菜单层同口径）；删 holder 释放后删 int 真删返 true（保留非永久锁死）。
- `DataTypeRemovalAdmissionTest.testCategoryRemovedWhenEmptiedDespiteBitfieldUser`（`:110-154`，owner 2026-12-13 裁决「改测门禁不误拦」）：类别内仅 typedef 被类别外位域依赖，bulk 删后 typedef 消失、位域回退基元 int、类别正常删除返 true（门禁不误拦真删空类别）。门禁的「拦住」分支今日不可达：唯一保留登记的是基元 id，而基元恒为 root 内置、无法物化进受害类别（`resolve` 返回等价 root 实例、`moveDataType` 对 contained 内置为 no-op，两构造均已 RED 证伪，见 `docs/programdb/evidence/` 勘定底稿）；该分支以「保留路径由单删测试覆盖 + 门禁代码在场」登记，不虚报覆盖。

### 三、验证据与门控

- `:SoftwareModeling:test --tests ghidra.program.database.data.*`（含准入 2 例 + 既有 DB 全类）：**BUILD SUCCESSFUL**，无新增失败（基线 3 例既存失败与 DataType 无关，见 DA159 §二）。
- `:Base:compileJava`：BUILD SUCCESSFUL（UI 承接面编译通过）。
- **M2 门开启**：第 3/4/6 项关账 ⇒ 按片设计 §4 开 M2 脊梁五表原生行编解码（接 DA160 开关缝 `ghidra.db.nativeDataTypeRowCodec.enabled`，默认关口径不变）；M3 等出口判据全绿（片设计 §5 五条）。

## DA162 `LS-5a` M2 跨片只读探针 + 同命中序序 3 落地（契约 §10.3 第 3 条关账）：六测全绿（2026-12-13）

**日期**：2026-12-13　**分支**：`master`　**状态**：第 3 项（拒绝删除承接面）序 3 跨片面与第 4 项（同命中顺序）序 3 代码关账；M2 脊梁编解码未动工（见 §三）。本条不预占 LS-5b/c、不动 C2-b/master 表迁移、不提前阶段 B/C/D 代码。

### 一、代码交付（8 文件 + 新测试）

- 三探针只读实现（复刻各自 `replaceDataTypes` 列口径，不写回）：`CodeManager.hasDataTypeReference`（`CodeManager.java:3395-3410`，扫 `DATA_TYPE_ID_COL`）；`SymbolManager.hasDataTypeReference`（`SymbolManager.java:2270-2305`，PARAMETER/LOCAL_VAR/GLOBAL_VAR + 外部 LABEL 过滤，与 replace 同口径）；`FunctionManagerDB.hasDataTypeReference`（`FunctionManagerDB.java:1147-1167`，查 `RETURN_DATA_TYPE_ID_COL`，跳过 thunk 记录——与 replace 同口径，片设计 §6 风险 1 定夺关闭）。
- 编排与入队门：`ProgramDataTypeManager.crossSliceReferenceExists`（`ProgramDataTypeManager.java:255-266`，LS-2→LS-3→Functions 短路）；`DataTypeManagerDB.addDataTypeToDelete`（`:2496-2519`）为单删/批量/级联共用的中央门，拒绝时 `deleteStarted()` 未信号、什么都不入队，`Msg.warn` 诚实提示「retained for use by program records」；基类默认实现返 false（base/archive 域无跨片记录）。
- 级联通知守卫：`TypedefDB.java:343`、`PointerDB.java:389`、`ArrayDB.java:391` 改为 `if (dataMgr.addDataTypeToDelete(...)) { deleting = true; }`，拒绝时保留自身标记不置位（实例保持完全可用）。
- 级联保留闭包（排空期）：`computeCascadeRetainedClosure`（`:2281-2308`）以被拒种子沿依赖方向闭包，保留整条依赖链不留悬空引用；边快照 `drainChildSnapshot`（`:2314-2324` + 字段声明）在每次出队前与被拒种子入册时拍取 `DT_PARENT_CHILD` 子集（`removeUseOfDataType` 先删 CHILD 行，故活适配器状态不可用）；闭包内 id 在删除循环跳过并计数（`cascadeRetainedCount`，`:2234-2251`），批量跳过计数统一汇总（DA161 口径）；保留对象的 CHILD 边按快照恢复（`:2245-2250`）——否则依赖方日后删基时永不被通知（级联腿红测实证）；`finally` 清 `drainChildSnapshot/inRemovalDrain` 两字段（`:2263-2264`），显式拒绝不登记种子、绝不泄漏到后续排空（红测：释放引用后必须真删）。
- 同命中序（片设计 §8 第 4 项，DA161/DA162 合并钉死）：BAD 直删 > id≤0 拒绝 > 跨片入队前拒绝（序 3）> 位域排空期保留（序 4，`blockedRemovalsByID` 兜底）。位域保留路不恢复边：保留对象恒为 root 内置基元，退出靠持有者自身删除回收，无通知依赖（与跨片路场景不同——保留的基经级联通知删除），2026-12-13 复核登记，不扩修。
- 附带修正：`computeCascadeRetainedClosure` 注释方向订正（原误写 `getParentIds`「upwards」，实现沿快照 child 边）；契约 §10.3 第 3 条（范围）与不变量第 3 条行号/口径回填为已落地态。

### 二、准入测试（新 1 类 4 例 + DA161 2 例，全绿）

- `DataTypeCrossRefRejectTest.testDeletionRejectedWhenDataReferences`：LS-2 `Data` 记录引用基型 → 拒删（false + 基型存活）；引用释放后真删（true）。
- `testDeletionRejectedWhenFunctionReturnTypeReferences`：Functions 返回类型引用 → 拒删；改返回类型后真删。
- `testDeletionRejectedWhenVariableSymbolReferences`：LS-3 变量符号引用 → 拒删。
- `testCascadeDeletionRejectedWhenDerivedReferenced`：基型经 typedef 派生被引用（级联通知命中跨片门）→ 基型与派生 typedef 双保留（闭包）；释放引用后删基型真删且派生 typedef 不再悬空（null）。
- DA161 两准入例（位域序 4 + CategoryDB 门禁面）继续全绿。

### 三、验证据与门控

- `:SoftwareModeling:test --tests ghidra.program.database.data.DataTypeCrossRefRejectTest` + `DataTypeRemovalAdmissionTest`：**BUILD SUCCESSFUL**，6 测全绿（2026-12-13 复跑）。
- `:SoftwareModeling:test` 全量：1079 测，3 失败（`ParserTest` ×2、`SleighPreprocessorTest` ×1，DA159 基线同三例，与 DataType 无关），10 跳过，13m8s。
- **M2 进度**：序 3 跨片面关账 ⇒ 契约 §10.3 第 3 条（范围）与停车条件第 3 条（拒绝语义未钉死不得进 M2）解除；下一步按片设计 §4 开 M2 脊梁五表原生行编解码（接 DA160 开关缝 `ghidra.db.nativeDataTypeRowCodec.enabled`，默认关口径不变）；M3 等出口判据全绿（片设计 §5 五条）。

## DA163 `LS-5a` M2 首腿开工（脊梁三表原生行编解码 + 开关默认关）：字节等价/跨路互读六测全绿、DB 全量回归绿（2026-12-13）

**日期**：2026-12-13　**分支**：`master`　**状态**：M2 首腿三表（ParentChild/Categories/ArchiveIDs）原生行编解码落地，开关默认关（`ghidra.db.nativeDataTypeRowCodec.enabled`，与 DA160 `DataTypeNativeRowSwitch` 同口径）；已建 DLL 重编入库（sha256 `d2853ad9…`）。本条不预占 LS-5b/c、不动 C2-b/master 表迁移、不提前阶段 B/C/D 代码。**修正 DA162 §三「脊梁编解码未动工」**：首腿三表已动工并关账，第二腿（Composite/Component）仍未开（见 §四）。

### 一、代码交付（4 改 + 2 新）

- `db.NativeDataTypeRowCodec`（新，331 行）：`forSchema` 三表精确匹配（key 名 + 列类型 + 列名三元组；PARENT key `"KEY"` / CATEGORY key `"Category ID"` / ARCHIVE key `"Archive ID"`，对照 `ParentChildDBAdapterV0.java:36-38`、`CategoryDBAdapterV0.java:31-33`、`SourceArchiveAdapterV0.java:40-43`）；`isEnabled()` 默认 `"false"`（`:83-85`，parseBoolean 修剪口径，仅字面 true 开）；畸形经 `IOException` 拒绝、无逐条回退；`checkBlobRange` 复用 `NativeCodeRowCodec` 同静态方法（未改模板）。ARCHIVE 字段 struct 总长 **40B**（`last_sync@24`、`dirty@32`，`pad0[7]`/`pad1[7]`，布局常量 `ARCHIVE_FIELDS_INTERFACE` 驱动分配与偏移解析；初版规格 32B 与自然对齐矛盾，以 Rust `dt_fields_layout_is_pinned` 实测为定本）。
- `db.NativeTableStorage`（改，+45/-1）：`dtRowCodec` 字段 `:435`、构造器选型 `:452-456`（`Msg.debug` `datatype-M2 native row codec ACTIVE`）、put 三路 `:1227-1240`（dtCodec 优先 → codeCodec → Java 基线，均核 `encoded==bodyLength`）、`decodeBody` 三路 `:1551-1560`（非 native segment 先拷 Scratch 再下调）、Loader 六句柄 `dt*H` 字段 `:1754-1760` + bind `:1858-1869`（签名与 `gn_dt_*` 逐项对齐）。严格 bind 降级口径：Loader 构建在 `:709-745` 大 try 内，缺符号随 build-id 一并 warn 返 null 走 Java 路径，不拖崩已开 DB（与 CODE 腿一致，无软绑定裁定需求）。
- Rust：`code.rs` +173（`decode/encode_parent` 16B 纯标量、`CategoryBody/category_body_len`、`ArchiveBody/archive_body_len`、BOOLEAN `dirty!=0` 宽容口径与 `decode_prototype` 同项）；`ffi_code.rs` +290（`GnDtCategoryFields` 16B、`GnDtArchiveFields` 40B、六 `gn_dt_*` FFI、布局单测 `dt_fields_layout_is_pinned`）；helper 复用既有 `out_slice/require_out/body_arg/blob_slice/malformed_body`，单文件未拆。线格式与 Java `DBRecord.write` 逐字节同源（大端、`i32` 长度前缀 blob、BOOLEAN 单字节、`finish()` trailing 校验）。
- C 头 `ghidra_native_db.h` +44（`:1364-1407`）：`gn_dt_category_fields`/`gn_dt_archive_fields` typedef 与六函数声明（`gn_dt_parent_encode/decode`、`gn_dt_category_encode/decode`、`gn_dt_archive_encode/decode`），插于 `gn_code_history_decode` 之后；构建管线 `cargoBuild` inputs 含该头（`native/ghidra-native/build.gradle:19`），声明到位后 cargo 重编自动带入。
- `db.NativeDataTypeRowCodecTest`（新，426 行，6 例）：三表字节等价（Java `DBRecordCodec.encode` 为权威，含极值/null/空串/中文/emoji/4000 字符矩阵）、`dtRowsRoundTripThroughKernel`（往返 + `encodes()>=9`/`decodes()>0` 计数器）、开关语义（关时三表恒 null）、`javaWrittenRowsReadBackThroughKernel`（写关读开跨路互读；选型是开表快照，须 `resetNativeStorage()` + `nativeProjectionHandle()` 强制重选并断言句柄非 0 防 Java 路径假绿，首跑一例失败即此口径已修）。测试自带三开关 + DT 开关，`requireNative` 用 DT 专用 prop。

### 二、验证据

- `:DB:test --tests db.NativeDataTypeRowCodecTest`：**6/6 全绿，skipped=0**（DLL 已重编入库，Assume 门未触发）。
- `:DB:test` 全量：**BUILD SUCCESSFUL**（4m15s，EXIT=0）；`:SoftwareModeling:test --tests ghidra.program.database.data.*`：**BUILD SUCCESSFUL**（1m41s，EXIT=0）——DA161/DA162 探针与拒绝删除链无回归。
- native 重编：`cargo exit=0`；`build-id resource … sha256=d2853ad9c5f7444df01627aef5ad2b19e0a3318323cd91e4827b1747293d5d34`；`Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll` 副本 SHA 与 `Ghidra/Framework/DB/build/resources/main/ghidra_native_build.properties` 一致。根下 `ghidra_native_build.properties`（未跟踪噪声，旧 sha `5701aa70…`）未同步，测试口径走 DB classpath 资源即可，不阻塞。
- 开关默认关 ⇒ 存量 `.gbf` 字节不变；新表开表快照选型，进程内翻开关须重开表方生效（与 LS-2 同口径）。

### 三、形状登记（第二腿前须复核）

- 三表 schema 精确匹配已按源码常量对齐；`CompositeDBAdapterV5V6.java:58-65`（13 列：String/String/Boolean/Long/Int×3/Long×3/Long/Int×2，键 `"Data Type ID"`，含 `:82-83` 双索引）与 `ComponentDBAdapterV0.java:41-45`（7 列：Long/Int/Long/String/String/Int/Int，键 `"Data Type ID"`；OFFSET 列 quirk：写入填 `setLongValue` 入 Int 列）为第二腿靶面，X2 混合标量 + 双字符串，体量大于首腿，须单独钉长度核算与极值矩阵；Component 的 OFFSET quirk 不得顺手改写，须原样复刻（Java 写入侧决定 body 字节，kernel 只复刻既有字节）。

### 四、门控与未决续存

- **M2 第二腿未开**：开工前须先定 ① Composite 13 列与 Component 7 列 schema 常量对齐（键名/列序/类型逐项核源码，不得凭登记转述）；② 六腿写路径复测是否覆盖 DT 三表（`run-l2-baseline-pair.ps1` 现仅钉 `nativeL2IndexRow`/`nativeCodeRowCodec` 双开关，DT 开关默认关不进其口径 —— 翻默认须另立单经六腿复测，见 DA158 先例）；③ 计数器/活性日志口径与 `run-l2-code-ab.ps1` 一致性。
- **M3 等出口判据全绿**（片设计 §5 五条）；不预占 LS-5b/c。
- 已知陈旧登记（不阻塞，待顺手订正）：`rust-core-boundary-contract.md:410`、`L2-PERF-RECORD.md:4,38-40` 仍写双开关默认 false（DA158 前快照）；`DA158` 条为定本。

## DA164 `LS-5a` M2 第二腿开工（Composite/Component 原生行编解码）：字节等价/跨路互读十一测全绿、DB 全量回归绿（2026-12-13）

**日期**：2026-12-13　**分支**：`master`　**状态**：M2 第二腿两表（Composite Data Types / Component Data Types）原生行编解码落地，沿用 DA163 首腿开关（`ghidra.db.nativeDataTypeRowCodec.enabled` 默认关）与三路分发口径；已建 DLL 重编入库（sha256 `81925d85…`）。**修正 DA163 §三「第二腿仍未开」与 §四第二腿门控**：两表已动工并关账，脊梁五表（ParentChild/Categories/ArchiveIDs/Composite/Component）行编解码齐备；M3 仍等出口判据全绿，不预占 LS-5b/c、不动 C2-b/master 表迁移。

### 一、代码交付（6 改 +1441/−7，另加本登记）

- `db.NativeDataTypeRowCodec`（改，+247/−6，现 572 行）：`Kind` 加 COMPOSITE/COMPONENT；`forSchema` 精确三元组——Composite（13 列，键 `"Data Type ID"`，对照 `CompositeDBAdapterV5V6.java:58-65`）、Component（7 列，键 `"Data Type ID"`，对照 `ComponentDBAdapterV0.java:41-45`）；encode/decode switch 各加两路，计数器口径不变（裸 long `encodes`/`decodes`），双字符串经 `copyBlob`/`len` 保 null(−1)/empty(0)；`checkBlobRange` 复用 `NativeCodeRowCodec` 同静态方法未改模板；畸形经 `IOException` 拒绝、无逐条回退。Component Offset quirk 原样复刻（写入 `getIntValue(1)`、解码 `setIntValue(1,…)`），adapter 未碰。
- `db.NativeTableStorage`（改，+16/−1）：Loader 新增四字段 `dtCompositeEncodeH`/`dtCompositeDecodeH`/`dtComponentEncodeH`/`dtComponentDecodeH` 及四对 bind（四句柄签名 `:1875-1884` 与 `gn_dt_*` 逐参对齐）；`put`/`decodeBody` 三路分发零改动，`dtRowCodec` 优先结构不变，未加新字段。
- Rust：`code.rs` +375（`CompositeFields/CompositeBody` + `decode_composite`/`composite_body_len`/`encode_composite`；`ComponentFields/ComponentBody` + `decode_component`/`component_body_len`/`encode_component`；13 列顺序 Name/Comment/IsUnion/CategoryID/Length/Alignment/NumComponents/SrcArchive/SrcDataType/SrcSync/LastChange/Pack/MinAlign，7 列顺序 Parent/Offset/DataTypeID/FieldName/Comment/Size/Ordinal；BOOLEAN `!=0` 宽容口径同 `decode_prototype`，`finish` trailing 校验，畸形经 `malformed_body` 拒绝不 panic）；`ffi_code.rs` +335（`GnDtCompositeFields` 88B、`GnDtComponentFields` 48B repr(C) 字段序=body 列序、显式 pad；四 `gn_dt_composite/component_encode/decode` `#[no_mangle] pub extern "C"` 于 `:2569/2640/2695/2754`；与 Java `FunctionDescriptor` 逐参核对一致）。Composite 固定部分长度 **61**（列序宽度求和 1+8+12+32+8；初版规格称 69 与 `CompositeDBAdapterV5V6.java:58-65` 列宽矛盾，以源码列宽为定本，`composite_body_len` 按 61+两 blob 定形，code.rs 注释已注明）；Component 固定部分 28（8+4+8+4+4）无矛盾。
- C 头 `ghidra_native_db.h` +67（第二腿段，紧随 DA163 首腿段之后）：`gn_dt_composite_fields` 88B（name pair@0/4、comment pair@8/12、is_union@16、pad0[7]、category_id@24、length@32、alignment@36、num_components@40、pad1[4]、source_archive_id@48、source_data_type_id@56、source_sync_time@64、last_change_time@72、pack@80、min_align@84）与 `gn_dt_component_fields` 48B（parent@0、offset@8、pad0[4]、data_type_id@16、field_name pair@24/28、comment pair@32/36、component_size@40、ordinal@44）typedef 与四函数声明；布局由 Rust 侧 `dt_composite_fields_layout_is_pinned`/`dt_component_fields_layout_is_pinned` 单测钉死（size_of=88/48、align=8）。
- `db.NativeDataTypeRowCodecTest`（改，+401，426→827 行）：新增 5 例——开关选型（关时五表恒 null、开时 Composite/Component 选中）、Composite 13 列 v6 / Component 7 列 v0 Schema 常量逐字复制（键均为 `"Data Type ID"`）、`compositeKernelBodyEqualsJavaBody`（6×4 字符串矩阵 null/空串/ASCII/中文/emoji/4000 × isUnion 两值，标量极值轮转覆盖每列）、`componentKernelBodyEqualsJavaBody`（5×5 字符串矩阵 × 极值轮转；Offset 仍经 `setIntValue`、quirk 原样保留并注释钉死）、`compositeComponentRoundTripThroughKernel`（DBHandle 建两表各 4 行，`hasNativeStorageForTest()` 断言、encodes≥8、decodes>0）、`javaWrittenRowsReadBackThroughKernelCompositeComponent`（关写开读，`resetNativeStorage()`+`nativeProjectionHandle()!=0` 强制重选防 Java 路径假绿）。既有 6 例与 `@Before`/`@After` 开关管理未改。

### 二、验证据

- `:DB:test --tests db.NativeDataTypeRowCodecTest`：**11/11 全绿，skipped=0**（Assume 门未触发，native 真实加载；新增 5 例 + 既有 6 例回归全绿）；`cargo check` exit 0（16 条既有预存 warning，新代码无新增）；`cargo test --lib code::` 58 passed（含新增 7 测：三态往返两例、BOOLEAN 宽容、坏长度前缀拒绝两例、两布局钉测）。
- `:DB:test` 全量：**BUILD SUCCESSFUL**（强制重跑 `--rerun-tasks` 7m35s，118 tasks 全执行，EXIT=0；43 XML 共 576 例，skipped=61 系既有 Assume 门常态，failures+errors=0）；`:SoftwareModeling:test --tests ghidra.program.database.data.*`：**BUILD SUCCESSFUL**（1m38s，EXIT=0；13 XML 共 169 例全绿）——DA161/DA162 探针与拒绝删除链无回归。
- native 重编：`:ghidra-native:cargoBuild` + `generateNativeBuildIdResource` + `copyNativeToModule` + `:DB:processResources` exit 0；新 DLL sha256 `81925d852620de7c2d1a0a5c071ba124738fbeebcef74011838d83a203ff7e79` 三方一致（release DLL / DB classpath DLL `build/os/win_x86_64/ghidra_native.dll` / DB classpath `build/resources/main/ghidra_native_build.properties` 的 `ghidra.native.kernel.sha256`）。根下 `ghidra_native_build.properties`（未跟踪噪声）未同步，与 DA163 同口径不阻塞。
- 开关默认关 ⇒ 存量 `.gbf` 字节不变；新表开表快照选型，进程内翻开关须重开表方生效（与 LS-2/DA163 同口径）。

### 三、形状登记（脊梁五表全齐，后续腿前须复核）

- 脊梁五表行编解码已齐（ParentChild 16B 纯标量、Categories 16B、ArchiveIDs 40B、Composite 88B、Component 48B）；线格式与 Java `DBRecord.write` 逐字节同源（大端、`i32` 长度前缀 blob、BOOLEAN 单字节、`finish()` trailing 校验），以 Java `DBRecordCodec` 为权威。Offset quirk 仅存在于 Component 写入侧（`setLongValue` 入 Int 列），kernel 只复刻既有字节、不改写该 quirk。

### 四、门控与未决续存

- **M3 等出口判据全绿**（片设计 §5 五条）；不预占 LS-5b/c。翻默认（开关默认开）须另立单经六腿复测后行（`run-l2-baseline-pair.ps1` 现仅钉 `nativeL2IndexRow`/`nativeCodeRowCodec` 双开关，DT 开关默认关不进其口径，见 DA163 §四与 DA158 先例）；计数器/活性日志口径与 `run-l2-code-ab.ps1` 一致性待翻默认单复核。（**DA165 订正**：`run-l2-baseline-pair.ps1` 已加第三开关钉法，见 DA165 §一。）
- 已知陈旧登记（不阻塞，待顺手订正）：`rust-core-boundary-contract.md:410`、`L2-PERF-RECORD.md:4,38-40` 仍写双开关默认 false（DA158 前快照）；`DA158` 条为定本。

## DA165 `LS-5a` M3 取证关账（判据 #1–#4 补齐证据，#5 引 DA164）：DT 开关保持默认关、翻默认另立单（2026-12-14）

**日期**：2026-12-14　**分支**：`master`　**状态**：M3 出口判据五条逐条有据（#1/#2/#3/#4 本单取证、#5 引 DA164）；`ghidra.db.nativeDataTypeRowCodec.enabled` 默认仍关，本条不翻默认、不预占 LS-5b/c。取证单：`docs/superpowers/plans/2026-12-13-ls5a-m3-forensic-evidence.md`；证据根：`docs/programdb/evidence/ls5a-spine-digest/20261213-m3/`。

### 一、判据 #2（腿 A）：baseline-pair 钉三开关双语料复跑，硬门全同、BODY 异全归因掩码列

- `run-l2-baseline-pair.ps1` 改 6 处（+14/−2）：java 腿追加 `-Dghidra.db.nativeDataTypeRowCodec.enabled=false`、native 腿追加 `=true`（与 `nativeL2IndexRow`/`nativeCodeRowCodec` 同形态，:124/:130），native 腿活性增检新增 `datatype-M2 native row codec ACTIVE` 自报行断言（:207/:215/:225-227）；未改判读/退出码逻辑，无只读开关清单常量表需同步。DLL sha256 `5F657B78…`（clean 重编值，根下 `ghidra_native_build.properties` 仍旧 `5701aa…` 未动），三 codec 均 ACTIVE（datatype 命中 npp=110、shell32=525；java 腿 0；`abi_ok=True, buildid_warn=0, fallback=0`）。
- notepad++.exe：五表 COUNT+KEYFN 两腿全同（26/197/59/2/1）；BODYFN 异仅 Composite（26/26 行，约 10B/行：col8 SourceDataTypeID UnID 4B + col9 SourceSyncTime 3B + col10 LastChangeTime 3B，260/260B 归因、unattributedRows=0）与 ArchiveIDs（1 行 3B → col3 LastSyncTime），余三表 BODYFN 直同。shell32.dll 同形态（131/427/63/4/1；Composite 131/131 行 11B/行共 1441/1441B 归因，unattributedRows=0）。结论按 DA159 口径记 **PASS-WITH-ATTRIBUTION**；脚本原生 `verdict=FAIL mismatches=2` 是裸 BODYFN 口径（未放宽判读）。证据：`legA-baseline/{notepad++,shell32}/` 各 16 文件（summary/digest×2/import×2/masked-diff/raw×10）。
- **列号订正**：DA159 原文写 Composite 差异落「col7/col9/col10」，本单逐字节解码（`CompositeDBAdapterV5V6.java:51-54` 列序）显示变化的 UniversalID 物理落在 **col8 SourceDataTypeID**，col7 SourceArchiveID 两腿均为 0；同属 UnID 掩码轴，不影响归因结论，后续掩码列清单以 col8 为准（腿 B/C 测内 `isMasked` 口径同含 col7——col7 恒 0 时掩码与否不改变相等性，测已绿，不回改）。

### 二、判据 #3（腿 B）：跨引擎文件互读测新建并绿

- 新建 `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/data/DataTypeRecordDiffTest.java`（429 行），`testEitherEngineReadsTheOthersFile` 双向互读（Java 写→Native 读、Native 写→Java 读），四路 dump（`table|key|col…`，DA159 掩码 Composite col7/9/10、ArchiveIDs col3）逐行相等、四路各 10 行（五表 × 2）；workload 含 isUnion 两值、Component Offset quirk 行（`setLongValue` 入 Int 列）、ParentChild Long.MIN/MAX 边、Categories Long.MIN/MAX、ArchiveIDs byte −128/127，每表 ≥2 行下限断言防空表假绿。
- 防假绿：SWITCH 外另钉 `nativeTable`/`nativeBufferMgr`/`nativeManaged` 三 gate（`NativeTableStorage.isRequested()` 前置门）；DM 侧经反射适配 `resetNativeStorage()`/`nativeProjectionHandle()!=0`/`hasNativeStorageForTest()`/`NativeDataTypeRowCodec.forSchema` 非空断言，Java 腿反断 handle==0 且 codec==null，断言未放宽。结果：`tests=1 skipped=0 failures=0 errors=0`（BUILD SUCCESSFUL）。过程坑：陈旧 build-id（旧 `5701aa…` ≠ DLL `81925d…`）致前两次 native 腿按设计 assume 跳过（skipped=1），`clean` 重编（DLL sha `5f657b78…`）后 skipped=0；并发构建互踩曾致 `:DB:compileJava` 假红（`DBInitializer.java` 找不到 `ghidra.framework.ModuleInitializer`，clean 后消失，非代码缺陷）。

### 三、判据 #1（腿 C）：DT 确定性 trace 双引擎逐行全同

- 新建同包 `DataTypeOperationTraceTest.java`（423 行）：双引擎各建独立临时 DB，对五长键表各执行 create/update/delete，输出 `表|事件|键|字段值序列`（墙钟 col9/col10、UnID col7/col8、ArchiveIDs LastSync 以 MASKED 占位）。三派 subagent（探索式两派耗尽零落盘、实现导向第三派落盘骨架后耗尽）后由主控直跑收口：`tests=1 skipped=0 failures=0 errors=0`，两 trace 各 15 行、1649B，`Compare-Object` 差异 0 行。证据：`legC-trace/trace-{java,native}.txt`。

### 四、判据 #4（腿 D）：同库无 JVM 逐字节核两语料全绿

- 两语料各取单个 `.gbf`（npp `db.2.gbf` 19922944B sha `BEC96210…`；shell32 35028992B sha `EE8935EE…`），同库 oracle + `dbdump --verify` 五长键表：`verify.txt` 均 `exit: 0 / RESULT: PASS`，行数与 DA159 基线全等（npp 26/197/59/2/1、shell32 131/427/63/4/1），无空表假绿。dbdump 钉死脚本默认路径 `native\ghidra-native\target\release\dbdump.exe`（sha `4AF39A4A…`，549376B；并存的 `build\rust-target\release\dbdump.exe` sha `4837B3BF…` 未被选中——路径不一致就此钉死）。证据：`legD-verify-{notepad++,shell32}/{oracle,verify}.txt`。
- 工具怪癖（未改脚本）：`verify-nojvm-read.ps1` :47 硬编码工程名 `verify-nojvm`（须与 `-process` 模式一致）、:62 `^DIGEST ` 过滤对本机 log4j 前缀行失效，故改走脚本官方 `-Oracle` 路径（同库 headless DIGEST + `--identity`/sha256 打戳），provenance 校验已实测执行；`verify.txt` 中 `db-sha256:`/`db-bytes:` 两行在 `-Oracle` 分支为空，sha 实际记于 `oracle.txt` 首行与 dbdump `ORACLE` 行。版本表维持两键边界（不进 `--verify`，两键对拍在案 DA160 `DataTypeVersionPairingTest`），未以 digest 冒充整表等价。

### 五、门控（M3 五条齐了，仍不自动翻默认）

- #1 trace 逐行同 ✅、#2 逐表 digest 差分对（硬门同 + BODY 全归因）✅、#3 双向互读相等 ✅、#4 无 JVM 同库逐字节 ✅、#5 非退化引 DA164（DB 576 例/SM 169 例全绿）✅。**M3 出口判据五条全绿**。
- 翻默认（`ghidra.db.nativeDataTypeRowCodec.enabled` 默认开）须另立单：六腿复测 + 计数器/活性日志口径复核（DA164 §四续存）；本单未动任何默认与生产语义。不预占 LS-5b/c。

## DA166 `LS-5a` M3 关账复核 + 登记漂移回填与 symbol（`LS-3`）遗留债务清单收口（2026-12-14）

**日期**：2026-12-14　**分支**：`master`　**状态**：目标①②③逐项复核通过（证据见 §一–三）；本条只回填登记快照（5 文件 + 本条），不动任何代码与开关默认。不预占 LS-5b/c、不动 C2-b/master 表迁移、不提前阶段 B/C/D 代码。

### 一、① DA158 翻默认复核

- 代码实测：两开关默认均为 `"true"`——`NativeIndexFieldIterator.java:74`、`NativeCodeRowCodec.java:60`（`Boolean.parseBoolean(System.getProperty(..., "true").trim())` 口径）；DA158 登记的三项钉清（turnaround 故意分歧、releaseNativeHandles 无调用点、codeRowCodec 无独立写路径 A/B）与复测数据（六腿中位 0.0%、DB 565 全绿、`NativeIndexRowStreamTest` 34/34）见 DA158 §二/§三，本条复核不重跑。
- symbol 分片（`LS-3`）遗留处置（回答「symbol 分片还有未完成的任务或遗留债务吗」）：
  - **片内无未完成任务**：M1/M2 已完成（DA82）、M3 债务记账完成（DA111，片设计 §4/§5；T2 前置三笔：原生索引、`C2-b`、`UC-C5` 在阶段 B 门槛清单统一复核，片内不再有工作）。契约 §5 LS-3 行与此口径一致，未动。
  - **T2 后续已全部闭合（曾有开放机理，现已收口）**：机制 B 首偏离 pass 定位（DA147）→ 写路径 A/B + Locked buffer 判据（DA149）→ 构造期 prime 修复（DA150）→ 消费期回退修复（DA151，机理闭合）→ 正式 A/B 裁决不翻（DA152）→ Perfopt 五刀至 ≤+10% 达标（DA154–DA156）→ 翻默认落地（DA158）。DA147「机理未闭」属历史中间态，随 DA151 闭合、DA158 翻默认而终结，不再是现行未决项。
  - **仍存的登记残余（非功能缺口，未决续存）**：① `releaseNativeHandles()`（`FieldIndexTable.java:374`）全仓仍零调用点——是否接 `DBHandle` close/reload 钩子（须补专门单测）另行排期，DA158 口径「root 键控退休兜底」维持；② `prime()` 定义仍在（`NativeIndexFieldIterator.java:335`、`NativePrimaryKeyIterator.java:154`，`primed` 字段与当前 `advance` fresh 分支耦合），但 `FieldIndexTable` 三构造点已不再调用（DA155「no eager prime」）——若单删须连同 `primed` 语义一并处理，属独立小单，本条只订正登记。

### 二、② LS-5a 七项复核

- 七项全关账：版本表口径（§8-1，契约 §10.3 第 5 条，DA159 一）、逐表 digest 差分对（§8-2，DA159 二 + DA165 一复跑三开关钉法）、拒绝删除承接面（§8-3，DA161 代码关账 + DA162 序 3 跨片面）、同命中顺序（§8-4，DA162 序 3 落地）、悬空 id 兜底（§8-5，DA159 五 + DA160 `DataTypeDanglingIdTest`）、BUILT_IN 首键碰撞（§8-6，DA159 不可达举证 + DA161 确认）、NativeCodeView 一致性（§8-7，DA159 五，差异清单空）。片设计 §8 七项均已回填为「已勘定」态。

### 三、③ M1/M2/M3 阶段门复核

- M1（DA160）：开关缝 + 版本两键对拍 + 悬空 oracle 七测全绿；M2 前置三项（第 3/4/6 项）由 DA161/DA162 关账后开工。M2：脊梁五表行编解码齐备（DA163 三表 + DA164 Composite/Component，开关 `ghidra.db.nativeDataTypeRowCodec.enabled` 默认关，字节等价/跨路互读测试全绿、DB 全量 576 例绿）。M3：出口判据五条全绿（DA165：#1 trace 双引擎逐行全同、#2 双语料 digest 差分对硬门同且 BODY 差异 100% 归因墙钟/UnID 掩码列、#3 双向跨引擎互读相等、#4 无 JVM 同库逐字节两语料 PASS、#5 非退化引 DA164）。片设计 §4 三阶段头与 §5 五判据据此回填（见 §四）。
- DT 开关翻默认仍须另立单（六腿复测 + 计数器/活性日志口径复核，DA164 §四 / DA165 §五），不在本目标范围内，本条不预占。

### 四、本条回填面（登记订正，不改语义）

- `STAGE-INDEX.md`：§4 第 4 行 LS-5 状态更新至 DA165（M3 关账）；§4.1 LS-3 行尾「达标 ≠ 翻默认…源码缺省仍为 false」快照回填 DA158 翻默认已落地、现行默认 `"true"`（代码行号为准）；§4.1 LS-5 行同步。
- `rust-core-boundary-contract.md`：§5 LS-5a 行状态由「已立项；M1 未开工」回填至 DA165 关账态；§10.1 第 8 条「默认关」与 §10.2.1 第 4 条「默认 false」回填 DA158 翻默认后默认开。
- `L2-PERF-RECORD.md`：头部与 §1.2「两开关默认仍关/仍为 false」加 DA166 回填注（正文保留作 DA158 前快照史，权威以 DA158/代码树为准；该文件原声明「只汇总、不另立裁决」不变）。
- `design/l2-slice-datatype-design.md`：§4 三阶段头「（未开工）」回填为对应 DA 关账态。
- 本文件（decision-log）：DA158 §四①②加【DA166 复核/订正】注（见 §一末条）；DA163/DA164「已知陈旧登记」两项（契约 :410、PERF :4/:38-40）就此收口。
- 未动：任何代码、开关默认、生产语义；LS-5b/c 不预占；C2-b/`UC-C5` 阶段 B 复核点不变。

## DA167 `LS-5b` 叶类型子片正式发号立项：片设计 + 契约 §10.4 + STAGE-INDEX 回填（2026-12-14）

**日期**：2026-12-14　**分支**：`master`　**状态**：已立项，M1 未开工。依据 DA148（登记）、DA157（a 立项/三子片分开发号裁定）、DA165（a 关账）、DA166（登记回填）、用户 2026-12-14 裁定「直接发号 LS-5b，建立目标，开工」。

### 一、裁决

- **三子片分开发号的第二号**：LS-5b = DataType 叶类型子片（`program.database.data` b 子拆分）。
  a 子片（脊梁）已于 DA165 关账，本号独立立项；c 签名簇（FuncDef/FuncParam/Calling Conventions）与
  Settings 四表不预占、维持待发号。
- **范围**：五表 / 六张物理表行体编解码——`Typedefs`（8 列，`TypedefDBAdapterV2.java:34-48`）、
  `Pointers`（3 列，`PointerDBAdapter.java:33-35`）、`Arrays`（4 列，`ArrayDBAdapterV1.java:40-44`）、
  `Enumeration Data Types`（8 列，`EnumDBAdapterV1.java:43-48`）、`Enumeration Values`（4 列，
  `EnumValueDBAdapterV1.java:32-34`，行键裸分配 `:68`）、`Built-in datatypes`（3 列，
  `BuiltinDBAdapterV0.java:35-37`）；叶内四引用列（Pointer→base、Array→element、Typedef→base、
  EnumValue→Enum）行体归属本片，datatype_id 合成/解码/解析分发归 LS-5a（契约 §10.3 范围第 2 条）。
- **删除/替换契约不另立**：跨片拒绝删除与替换全表扫描改写直接继承契约 §10.3 不变量第 3/4 条
  （DA161/DA162 已落地）；叶内级联（基类型被删时 Pointer/Array/Typedef 父行处置）列为 M1 待勘定
  （片设计 §8 第 3 项），口径未钉死前不得进 M2。
- **停车与回退预登记**：独立回退开关 `ghidra.db.nativeDataTypeLeafRowCodec.enabled`（默认关，
  最终以 M2 落地为准）与 DT 脊梁开关互不牵连；Typedefs 兜底口径未钉死 ⇒ M1 不得宣称完成
  （片设计 §5/§10.4 停车条件第 3 条）。

### 二、前置六条对 b 范围重判（片设计 §3）

- ① reader 就绪 ✔（五表长键/裸键同 LS-5a 路线；版本表 StringField 键问题不涉本片）；
  ② id 归属已钉 ✔（LS-5a，契约 §10.3）；③ 删除/替换契约已立 ✔（继承 §10.3）；
  ④ 三类清单齐备 ✔（片设计 §1 代码面/事件面/编码面 + 契约 §10.4）；
  ⑤ 大语料判据 **△ 部分可用**——Built-in(17)/Arrays(13)/Pointers(3)/Enum(2)/Values(53) 两语料均有行
  可建差分对，但 **Typedefs 两语料恒 0 行**（摸底稿 §2/§5，`-noanalysis` 导入不写 typedef 行），
  该表须兜底口径（构造测试或含 typedef 语料），M1 动工前钉死（片设计 §8 第 1 项）；
  ⑥ 回滚/停车已写明 ✔（片设计 §5 + 契约 §10.4 停车条件五条）。

### 三、三处登记落点（本单同步完成）

1. 新建片设计 `docs/programdb/design/l2-slice-datatype-leaf-design.md`（§0 一句话 / §1 范围三类清单 /
   §2 依赖理由 / §3 六条重判 / §4 三阶段 / §5 出口判据与停车 / §6 风险五条 / §8 待勘定四项 / §9 侦察）。
2. `rust-core-boundary-contract.md`：§5 新增 LS-5b 行（状态已立项 DA167）；新增 §10.4 条款
   （范围 4 条 / 不变量 6 条 / 证据口径 3 条 / 停车条件 5 条 / 回退）；§5 LS-5a 行尾补 b 发号注记。
3. `STAGE-INDEX.md`：§2 消歧 LS-5 行状态更新（a/b 双立项、c 待发号）；§4 第 4 行首句回填
   LS-5b 已立项 DA167；§4.1 LS-5 行尾回填 b 立项注记与材料落点。
4. 本文件（decision-log）追加本条（DA167）；摸底稿 `l2-slice-datatype.md` 与 LS-5a 片设计保留不改（证据链）。

### 四、未决与后续

- M1 未开工：独立开关骨架、Typedefs 兜底口径、逐表 digest 差分对、叶内级联勘定、Built-in 播种双引擎复核
  （片设计 §4 M1 四项），基线数随 M1 动工前复跑钉死。
- DT 脊梁开关（`ghidra.db.nativeDataTypeRowCodec.enabled`）翻默认仍另立单待裁决（DA164 §四 / DA165 §五），
  本单不预占、不动任何开关默认；不动 C2-b/master 表迁移；不提前阶段 B/C/D 代码。
- 本单只改文档（片设计新建 + 契约/STAGE-INDEX/decision-log 回填），未动任何代码与生产语义。

## DA169 `LS-5b` M2+M3 关账：叶类型六表行编解码下沉内核，出口判据五条全绿（2026-12-14）

**日期**：2026-12-14　**分支**：`master`　**状态**：M2/M3 完成并关账。依据 DA167（LS-5b 发号）、DA168（M1 开关骨架+四项待勘定落字）、用户 2026-12-14 目标单（「完成 LS-5b 叶类型子片 M2+M3 关账」）。

### 一、裁决

- **M2 叶类型六表行编解码下沉内核（形态对齐 LS-5a spine codec）**：`Typedefs`/`Pointers`/`Arrays`/`Enumeration Data Types`/`Enumeration Values`/`Built-in datatypes` 六表行体编解码归内核（Java `db.NativeDataTypeLeafRowCodec` 壳 + Rust `native/ghidra-native/src/db/code.rs`/`ffi_code.rs` + 头文件 `include/ghidra_native_db.h`），`NativeTableStorage.java` 接线（`put()` 编码分支、`decodeBody` 解码分支在 spine 与 rowCodec 之间）；独立开关 `ghidra.db.nativeDataTypeLeafRowCodec.enabled` 默认关（`DataTypeLeafNativeRowSwitch.java:32` 与 codec 类注释双证），关时字节不变，与 DT 脊梁开关互不牵连。datatype_id 种类合成/解析分发仍归 LS-5a 壳侧（契约 §10.3 范围第 2 条），叶 codec 不引 typeId 逻辑（grep 零命中）。
- **M2 接线纠错（本单实证）**：`NativeTableStorage.put()` 曾缺 dtLeafRowCodec 编码分支，叶行静默走 Java `DBRecordCodec.encode`（`encodes()=0`）；补分支后 `NativeDataTypeLeafRowCodecTest` 10/0/0/0、`:DB:test` 全量 586/0 非退化。
- **M3 出口判据五条全绿**：#1 腿 C trace PASS（`DataTypeLeafOperationTraceTest` 双引擎 18 行逐条同，`evidence/ls5b-leaf-digest/20261214-m3/legC-trace/`）；#2 腿 A digest PASS-WITH-ATTRIBUTION（五表两语料：Pointers/Arrays/EnumValues/Builtin 双腿 SAME，Enum 仅 bodyfnv 异、keyfnv 同，列级归因仅 col5 SourceDataTypeID/UnID、col6 SourceSyncTime、col7 LastChangeTime 墙钟轴，cols0-4 字节同；Typedefs 双腿 count=0 同空，`legA-{notepad++,shell32}/summary.txt`+`masked-diff-enum.txt`）；#3 腿 B 跨引擎互读 PASS（`DataTypeLeafRecordDiffTest` 1/0/0/0，四方相等）；#4 腿 D 无 JVM PASS（Java-oracle 口径双语料五表逐字节同：npp `db.4.gbf` sha256=581FAAC1…、shell32 `db.1.gbf` sha256=23B3A9A1…，证据 `legD-verify-{notepad++,shell32}/`；先行 dbdump 自比版归档 `legD-selfcompare-*/` 保留审计链）；#5 非退化 PASS（`:SoftwareModeling:test` 1091/3 与基线 1089/3 失败集全同、新增 2 例；`:DB:test` 586/0，基线 576/0 新增 10 例）。
- **Typedef 兜底双引擎复跑**：`DataTypeLeafAdapterOracleTest`（4 tests）开关开（`docs/programdb/tools/ls5b-native.init.gradle` 全开关+requireNative 模式）/关各 4/4 绿 0 skip；工具链 `docs/programdb/tools/run-l2-baseline-pair.ps1` 已补第四开关双腿钉法与活性自证（查 `datatype-leaf-M2 native row codec ACTIVE`）。

### 二、三处登记落点（本单同步完成）

1. 片设计 `docs/programdb/design/l2-slice-datatype-leaf-design.md`：头部状态行、§4 三阶段标题（M1 DA168 / M2·M3 DA169）、§5 五条判据全绿注记回填。
2. 契约 `docs/programdb/rust-core-boundary-contract.md`：§5 LS-5b 行状态与 §10.4 状态行/回退段回填为已关账（叶开关保持默认关、翻默认另立单待裁决）。
3. `STAGE-INDEX.md`：§2 消歧 LS-5 行（DA169 关账注记+出处列补 DA169）、§4 第 4 行首句与 ⑤ 项（补 ⑦ LS-5b 子片范围项）、§4.1 LS-5 行尾回填 M2+M3 关账与证据落点。
4. 本文件追加本条（DA169）；证据全套落 `docs/programdb/evidence/ls5b-leaf-digest/20261214-m3/`（`legA-*`/`legC-trace`/`legD-verify-*`/`legD-selfcompare-*`）；M3 取证计划 `docs/superpowers/plans/2026-12-14-ls5b-m3-forensic-evidence.md` 入版控；双引擎门工具 `docs/programdb/tools/ls5b-native.init.gradle`（原 `build/ls5b-native.init.gradle`，内 Usage 路径已同步订正）。

### 三、未决与后续

- 叶开关（`nativeDataTypeLeafRowCodec`）翻默认另立单待裁决（与 DT 脊梁开关翻默认同单或分单，由 owner 裁决）；本单不动任何开关默认，不预占 LS-5c/Settings，不动 C2-b/master 表迁移。
- Enum Values 孤儿行缺口（Enum 整行删除后 Values 行无清理落点，片设计 §6 风险 6 / DA168）不在本单修复，另立单登记；本片编解码只复刻现行落点。
- 本单代码面：`NativeTableStorage.java`（put 接线补分支）、`NativeDataTypeLeafRowCodec.java`（新）、`NativeDataTypeLeafRowCodecTest.java`（新）、`DataTypeLeafOperationTraceTest.java`/`DataTypeLeafRecordDiffTest.java`（新）、`code.rs`/`ffi_code.rs`/`ghidra_native_db.h`（叶 Kind 与 FFI）、`run-l2-baseline-pair.ps1`（第四开关）；DLL sha256=8fe47176…（构建产物不入库，入库面为源码+build-id 机制）。
## DA170 `LS-5c` 发号 + 内核前置：非长键表（`Calling Conventions`）「打开」早已具备、「读对」口径补齐并双语料 PASS（2026-12-14）

**日期**：2026-12-14　**分支**：`master`　**状态**：M0（内核前置）完成；M1/M2/M3 未开工。依据 DA148（LS-5 七片发号、§1010 行前置任务）、DA157（三子片分开立项）、DA165（LS-5a 关账）、DA169（LS-5b 关账）、用户 2026-12-14 裁定（「发号 LS-5c 签名簇，但先只做内核前置（非长键表打开）」）。

### 一、裁决

- **发号 `LS-5c` 签名簇子片**（`Function Definitions` / `Function Parameters` / `Calling Conventions` 三表）；Settings 四表仍归属未定、本片不预占。
- **本轮只做内核前置（M0）**：不做行编解码下沉、不写 codec、不动任何开关默认、不改 `.gbf` 布局。
- **前置勘定推翻原假设**：契约 §495 所述「非长键 reader 未就绪 ⇒ 不得扩围到 c」已被 LS-4 `M1` 解决——`reader_can_open` 现由 `fieldkey.rs:93 key_shape` 判定，`0x00`（ByteField）与 `0x04`（StringField）均 `reader=ok`，两语料实测 `Calling Conventions ver=0 root=-1 key=0x00 rows=0 reader=ok`（旧证据 `evidence/l2-mem/20261209-n8/*/tables.txt:39` 的 `reader=unsupported` 是 M1 前快照，已过期）。
- **真缺口是「读对」无对照口径**：Rust `native_reader.rs:430 digest()` 的非长键分支从未对拍（LS-4 `M1` 只对拍了次级索引复合键）；Java `TableDigest.java` 用 `DBRecord.getKey()`，对非长键会静默哈希成 0。本轮补口径并取证：
  - 新增 Java oracle `Ghidra/Framework/DB/ghidra_scripts/TableRawRowDigest.java`（键取 `DBRecord.getKeyField().getBinaryData()`，体哈希与 `TableDigest.java` 同形；对长键表是同一语义的超集）。
  - 新增构造语料 `Ghidra/Framework/DB/ghidra_scripts/MakeCallingConventionCorpus.java`（`ls5c_alpha:2,ls5c_beta:3,ls5c_high:255`；0 行表不证 reader；`0xff` 行用于暴露字节序）。
  - 新增编排 `docs/programdb/tools/run-ls5c-rawtable-pair.ps1`（复制工程→构造→取最新 `.gbf`→Java oracle→`dbdump --verify`，判定只在 Rust）。
- **取证结果 PASS（双语料）**：npp `db.5.gbf`（19939328 B）与 shell32 `db.2.gbf`（35045376 B）双双
  `DIGEST Calling Conventions count=3 keyfnv=f91a401be4107d65 bodyfnv=7eddb2c8812a9911`，两语料同值；原始行序同为 `ff,02,03`。`Function Definitions`/`Function Parameters` 仍 0 行，脚本按其 `count=0` 丢弃并记入报告。
- **键序裁定（登记为风险，本单不改代码）**：`db/ByteField.java:132/:144` 是**有符号** byte 比较，Java 树把 `0xff` 排最前；Rust `table.rs:90 KeyOrder::for_key_type(0x00)` 声明 **无符号** `(1,false)`。顺序读走叶链、实测同序同摘要，故当前无差；但 M1 若引入界读（`bounds` 定位）必须先修该声明，否则错行。

### 二、三处登记落点（本单同步完成）

1. 新建片设计 `docs/programdb/design/l2-slice-datatype-signature-design.md`（§0 一句话 / §1 三类清单 / §2 前置实测含键序裁定 / §3 依赖理由 / §4 三阶段 / §5 出口判据与停车 / §6 风险 / §7 待勘定 / §8 侦察）。
2. `rust-core-boundary-contract.md`：§5 新增 LS-5c 行（已立项 DA170、M0 完成）；新增 §10.5 条款（范围 3 条 / 不变量 4 条 / 证据口径 3 条 / 停车条件 4 条 / 回退）；§10.1 第 5 条后补「非长键主表读对已完成」注记。
3. `STAGE-INDEX.md`：§2 消歧 LS-5 行状态更新（a/b/c 三立项、Settings 待定）；§4 第 4 行首句回填 LS-5c 已立项 DA170。
4. 本文件追加本条（DA170）；证据落 `docs/programdb/evidence/ls5c-prereq/20261214-rawtable/{npp,shell32}/`。

### 三、未决与后续

- M1 未开工：c 三表行编解码骨架、`Calling Conventions` 单字节键编码与键序落地、`Call Conv ID` 跨表引用口径、零行兜底构造负载（片设计 §7 四项须先落字）。
- 键序风险（§一末条）待 M1 处置：改 `KeyOrder::for_key_type(0x00)` 为有符号，或证明界路径不经该比较。
- 不动任何开关默认（DT 脊梁 / 叶类型翻默认仍另立单待裁决）；不预占 Settings 四表；不动 `DataTypeManager` 版本表与 C2-b/master 表迁移。
- 本单代码面仅两个 Ghidra 脚本 + 一个 PowerShell 编排脚本（均在 `Ghidra/Framework/DB/ghidra_scripts/`、`docs/programdb/tools/`），未动内核源码与生产语义。

---

## DA171 T1 目标规格立项：Rust 拥有全部非 UI 语义、Java 保留签名级镜像薄壳（2026-12-14）

**日期**：2026-12-14　**分支**：`master`　**状态**：规格草案已落库；§9 九项未决待 owner 裁决。本单不改代码、不改开关默认、不改 `.gbf` 布局、不排期。

### 一、背景

- 用户 2026-12-14 要求为 T1 制定覆盖「整个 Ghidra（UI 除外）」的完整规格：Rust 侧逻辑完整、保留 Java 对象模型、兼容壳要薄、便于过渡到 T2。
- 现行 DA70/DA72 把 T1 定为「引擎 + Java 兼容壳、Java 进程为主」；`semantic-boundary.md` §5 判定「Rust 重写语义层不可行」；`api-bridge-notes.md` §1/§3 把「Rust 拥有对象模型」归为重写级（T2-b / P 代理）。本次口径与之冲突，故修订 T1 定义。
- 用户三项裁定：① 修订 T1 定义并覆盖 DA72；② 分工取**签名级镜像 proxy（最薄）**；③ 规格四个面全写（分析器与自动分析、脚本宿主与 Java API 兼容面、导入导出/headless/SLEIGH/反汇编、事件/undo/事务/框架服务）。

### 二、决定

- **T1 新定义**：Rust 引擎拥有除 UI 外的全部语义（存储、程序模型、分析、框架服务）；Java 保留签名级镜像薄壳（签名、字段、注解、异常声明保留，实现体只做编组与转发）；JVM 在 T1 仍是宿主进程。
- **T1→T2 只允许改三项**：进程归属、JVM 生命周期、脚本宿主装载；语义零迁移。
- **新增硬约束**（契约 §1.4 四条之外）：语义一次性到位——T1 完成后不得再有「语义从 Java 搬进 Rust」的迁移，否则 T2 退化为第二次重写。
- **新增可观察项**：O6 事件序列、O7 分析产出等价；O2/O3 扩展到语义层与受检异常控制流。
- **薄壳门禁（方向）**：proxy 方法体白名单 = 参数编组 / 空值与边界检查 / 一次 FFI 调用 / 错误码→异常映射 / 返回拆箱 / 句柄记账；禁止语义分支、循环、`db.*` 内部实现引用、表名与字段名常量、跨方法可变状态。具体规则与豁免清单待裁决。
- **roadmap 映射**：`rust-engine-roadmap.md` 的 A（存储）→ B（程序模型）→ C（分析）→ D（脚本宿主）四阶段全部属 T1 范围。
- **范围**：排除 UI 层、反编译器 C++ 本体（DA73 不变）、语言定义数据文件；`Debug/*`、`VersionTracking`、`BSim`、`GhidraServer`、`Extensions/*` 建议不纳入，待裁决。

### 三、落点

1. 新建规格 `docs/programdb/design/t1-target-spec.md`（§0 一句话 / §1 T1 定义 / §2 范围与实测锚点 / §3 四层所有权 / §4 薄壳规格 / §5 七域规格 / §6 可观察集与验收 / §7 T2 过渡 / §8 差异登记 / §9 未决九项 / §10 依赖顺序）。
2. 本条（DA171）追加于末分片；`decision-log.md` 全局索引增行。
3. 修订注记：DA70、DA72 标题下加注记；契约 §1.4 T1 行与 §2 分层表加注记；`design/semantic-boundary.md`、`design/api-bridge-notes.md`、`design/rust-engine-roadmap.md` 标题下加注记。
4. `STAGE-INDEX.md` §2 消歧表增「部署形态 T1/T2/T3」一行（按该文件 §6「改动 §2 编号表须留 DA」）。

### 四、证据

- 规格内的规模锚点为本轮实测（统计口径见规格 §2.4）：`ghidra.program.model` 695 文件 / 124,229 行 / 176 个 public interface；`ghidra.program.database` 386 / 112,464 / 12；`Framework/DB` 127 / 54,101 / UI 耦合 0；`Features/Base` 3,500 / 701,950 / 1,416 个含 UI import；`core.analysis` 54 / 16,367；`app.util.bin` 899 / 134,370；Rust 内核 `native/ghidra-native/src` 38 个 `.rs` / 55,803 行 / 244 处 `#[no_mangle]`。
- 内核缺口原文：`native/ghidra-native/src/db/btree/fieldnode.rs:22-23`（非长键写路径未实现）、`fieldkey.rs:23-24`（写路径仅支持长键）、`cursor.rs:6-7`（游标不跨 ABI 调用保留 pin，仅操作级 `OpJournal`）、`recovery.rs:1-3`（恢复为 `.grf` 快照）。
- 既有判定出处：`design/semantic-boundary.md` §5、`design/api-bridge-notes.md` §1/§3/§5、`design/rust-engine-roadmap.md` §1、`rust-core-boundary-contract.md` §1.3/§1.4/§2/§6。

### 五、未决（九项，详见规格 §9）

1. proxy 生成工具链（签名清单来源 / 代码生成 vs 手写 / 生成物是否入库）；2. 契约 §1.3 的 Java 引擎去向（oracle-only vs 仍进发行物）；3. 脚本 API 兼容边界（全量 vs 常用子集）；4. 范围外延（`Debug/*`、VersionTracking、BSim、GhidraServer、Extensions）；5. 事件派发粒度（O6 严格顺序 vs 批边界合并）；6. 薄壳门禁规则与豁免清单；7. JNI 线程模型；8. 性能护栏阈值（另立单，本文不写任何性能数字）；9. 第三方 Java `Analyzer` 的跨语言驱动协议。

### 六、不动的东西

- 不改任何代码、不改任何开关默认、不改 `.gbf` 字节布局、不排期。
- DA73（反编译器保持 C++）不变；契约 §1.3（Java 引擎保留为 oracle）本轮不动，其处置待 §9 第 2 项裁决；`LS-n` 编号与 `M1`→`M3` 阶段、`STAGE-INDEX.md` §4.1 片表不变。

---

## DA172 T1 规格 §9.1 三项裁决：proxy 工具链定案、Java 引擎 oracle-only、API 全量生成分批开通（2026-12-14）

**日期**：2026-12-14　**分支**：`master`　**状态**：owner 裁定已落字。本单不改代码、不改任何开关默认、不改 `.gbf` 布局、不排期。

### 一、背景

- DA171 规格 §9 留九项未决，其中前三项会改写规格骨架：proxy 生成工具链、契约 §1.3 的 Java 引擎去向、脚本 API 兼容边界。
- 用户 2026-12-14 裁定：第 2 项取 **oracle-only**；第 3 项同意「全量生成 + 按脚本触达频次分批开通与验收」；第 1 项授权由实施者定夺。
- 契约 §1.3 / §4-D1 / §4-D2 与 `design/rust-engine-roadmap.md` §3 的冲突点随之失效，须同步修订。

### 二、决定

1. **proxy 生成工具链（实施者定夺，用户授权）**
   - 签名清单来源＝**编译后字节码**（ASM 读 `.class`：方法描述符、泛型 `Signature` 属性、`throws`、注解、`MethodParameters`）；Java 源码只作人工复核与参数名补充。理由：清单须与原版逐字一致，源码侧多行签名、泛型与注解的解析易错；字节码是编译器归一化后的确定形态。
   - **全量代码生成，不手写**签名镜像的方法体；手写只允许出现在编组工具类（缓冲读写、句柄表、错误码映射表）。
   - **生成物入库**（清单快照 + 生成脚本 + 生成物同库）；薄壳门禁须含「重跑生成器后 diff 为空」，禁止手改生成物。
   - 开通顺序不构成发行状态：产品内未开通的签名只能显式失败，不得静默回退；发行前全量签名必须全部开通。

2. **Java 引擎 oracle-only（owner 裁定）**
   - Java 引擎保留为差分 oracle 与 G6 的 OFF 基线，但**只存在于测试树，不进产品发行物**；产品内不再有「兼容模式」。
   - 后端不可用时**显式失败**，不再降级到 Java 引擎（契约 §4-D1）。
   - 三个 `-Dghidra.db.native*.enabled` 在产品内不再表示「回退到 Java 实现」；开关去留（删除或降级为测试树专用）与当前默认关的片的翻默认**另立单**，本单不动。
   - 「不得删除 Java 引擎」的原意（不得在没有替代 oracle 的情况下删除）继续有效；删除前提仍是用 §6 的契约测试替代 oracle 角色并单独提案。

3. **兼容边界＝原版 API 全量签名镜像，按触达频次分批开通（owner 裁定）**
   - 不裁子集；全量骨架一次生成，按 top200 → 1,065 个脚本触达名字 → 全量 的顺序开通与验收，基准＝仓库内 346 个含 API 调用的脚本逐步变绿。
   - 理由（实测见四）：子集省不到一半（脚本触达面对应 9,846 条签名 ≈ 全量的 40%），且没有安全中间档；oracle-only 之后子集会从「降级」变成「硬断崖」。

### 三、落点

1. `docs/programdb/design/t1-target-spec.md`：§4.6 改写为已定；§5.5 兼容边界改写；§6.2 差分基准改写（oracle 只在测试树）；§6.5 增分批基准；§8 差异登记「契约 §1.3」行改为已裁决；§9 拆为 §9.1 已裁决（含实测表）/ §9.2 仍未决（4–9 项）；§1.1、§4.4、§4.5、§5.4 的交叉引用同步。
2. `docs/programdb/rust-core-boundary-contract.md`：§1.3 改写（原文保留注记）；§4-D1、§4-D2 改写（原文保留注记）；§1.4 修订注记追加 DA172；§10 共同不变量第 4 条加注（各 §10.x 的「回退」＝测试树内的对拍回退）。
3. `docs/programdb/design/rust-engine-roadmap.md`：§3 冲突点第 1 条标记已关闭；§2 第 4 条限定 oracle 在测试树。
4. 本条（DA172）追加；`decision-log.md` 全局索引增行，漂移登记注记同步为「本轮补 DA171/DA172」。

### 四、证据（本轮单机正则实测，不作为永久规则）

- 全量面（7 个包：`ghidra.program.model` / `ghidra.program.database` / `ghidra.util` / `ghidra.framework.model` / `ghidra.app.util` / `ghidra.app.cmd` / `ghidra.app.script`）：≈24,800 条 public 声明行（构造器 2,362；可提取方法名 21,383；约 1,000 条泛型/跨行签名本轮正则未提取）；去重方法名 7,138。
- 脚本语料：仓库内 347 个 `ghidra_scripts/*.java` / 74,910 行，其中 346 个含 API 调用；18,181 个 API 调用点命中 1,065 个 API 名字（占 7,138 的 14.9%），对应 9,846 条签名（占可提取声明的 46%）。
- 覆盖：按调用点 top50 60.7% / top200 83.3% / top500 95.2%；按「脚本能否完整跑通」top200 → 43/346、top500 → 141/346、取满 1,065 → 346/346。
- 口径与限制：名称级匹配（`名字(` 形式），通用名（`run` / `toString` / `getName` / `add` / `size` 等）会混入、同名重载折叠为一次，故「名字数」偏乐观、「签名条数」才是生成成本口径；仓库内脚本不代表用户自有脚本，插件 / `Analyzer` 实现的触达面本轮未普查，故「全量」实际大于上表。
- 复现（Git Bash，仓库根）：声明面用 `grep -rhE '^\s*public\s' --include='*.java' <包路径> | grep -E '\(' | grep -vE '\b(class|interface|enum|record|@interface)\b' | grep -oP '^\s*public\s+(?:static\s+|final\s+|abstract\s+|default\s+|synchronized\s+|native\s+)*[\w$<>\[\],.\s?]+?\s+\K\w+(?=\s*\()'`；脚本触达用 `find Ghidra -path '*ghidra_scripts*' -name '*.java' -print0 | xargs -0 grep -oHP '\b\w+(?=\s*\()'`，与声明名集合求交后按出现次数降序取 top-N，再对每个脚本求「是否存在未覆盖调用」。
- 既有冲突出处：`design/rust-engine-roadmap.md` §3 第 1 条（早已登记该修订需求）、契约 §1.3 / §4-D1 / §4-D2、`design/api-bridge-notes.md` §2。

### 五、连带待办（不在本单处置）

1. native 开关去留（删除或降级为测试树专用）与当前默认关的片的翻默认——另立单，且须跑全门禁。
2. 发行前全量签名必须全部开通；未开通签名在产品内只能显式失败。
3. 薄壳门禁须新增「生成物重跑 diff 为空」一条（规则与豁免清单仍属规格 §9.2 第 6 项未决）。
4. 契约 §6 差分矩阵扩展到语义层与 API 面（规格 §8 已登记）。
5. 各 `LS-n` 片设计里的「回退到 Java 路径」表述按契约 §10 共同不变量第 4 条的 DA172 注记解释（测试树内对拍回退）；如需逐片补注，另行处置，本单不逐片改写。

### 六、不动的东西

- 不改任何代码、不改任何开关默认、不改 `.gbf` 字节布局、不排期。
- DA73（反编译器保持 C++）不变；「不得删除 Java 引擎」的原意不变；`LS-n` 编号与 `M1`→`M3` 阶段、`STAGE-INDEX.md` §4.1 片表不变；规格 §9.2 第 4–9 项仍未决。

---

## DA173 T1 补地基规格采纳：存储内核 10 条阻塞收口为 G1–G7（2026-12-14）

**日期**：2026-12-14　**分支**：`master`　**状态**：owner 采纳已落字；本单不改代码、不改任何开关默认、不改 `.gbf` 布局、不排期；`Q1`/`Q2`/`Q3` 三项裁决在途，分别阻塞 `G6`/`G4`/`G5`。

### 一、背景

- 盘点（`docs/programdb/inventory/2026-12-14-SUMMARY.md`）实测 140 条语义项、71 条发行阻塞；存储内核域 10 条位于盘点 §2.9 六条主干依赖链中五条的根部，故先补地基。
- 规格草案 `docs/programdb/design/t1-foundation-spec.md`（2026-12-14）已含 owner 四项默认值：①盘点粒度＝语义项；②首轮范围＝七片＋存储内核；③**阻塞门槛＝不设域豁免**（所有 `J`/`R?`/`J+R`/`—` 一律计阻塞）；④产出落点 `docs/programdb/inventory/` 为长期目录。
- 用户 2026-12-14 指示「按 t1-foundation-spec.md，建立目标，持续推进」＝采纳草案并开工。

### 二、决定

1. **采纳** `t1-foundation-spec.md`：存储内核 10 条阻塞（`A02`/`A04`/`A05`/`A06`/`A07`/`A09`/`A10`/`A11`/`A12`/`A13`）收口为 7 个可独立验收单元 `G1`–`G7`，按规格 §3 的依赖序推进，出口判据按规格 §4 七条：先红后绿、O 判据全绿、`.gbf` 布局不变且 ABI append-only、无 JVM 证据（`dbdump --verify` / `docs/programdb/tools/verify-nojvm-read.ps1`）、不得以 Java 侧实现充当产品能力、不翻任何开关默认、证据落 `docs/programdb/evidence/rust-core/<unit>/CONTRACT.md`。
2. **范围边界**：不含各 `LS` 域 61 条阻塞（按盘点 §2.9 依赖链在地基之后接入）；不含已判 `R` 的 `A01`/`A03`/`A08`/`A14`/`A15`（不重做、不重新取证）；不含开关去留与翻默认（DA172 连带待办，另立单）。
3. **前置订正已就地执行**（规格 §5「开工前必须先订正的冲突」，引用即错）：①`t1-target-spec.md` §5.1 缺口表 #1/#5/#6 订正（字段键写路径主体已落地、复合键比较已覆盖、游标措辞按 `last_key` 续读改述）；②契约 §5 `LS-4` 行「51 张打不开」加订正注记（以 §10.1 第 5 条为准）。③契约 §10 共同不变量第 2 条「事件发出仍由 Java 负责」与目标规格 §5.3「产生规则与顺序归 Rust」的冲突**留待 `Q1` 裁决后随 `G6` 开工订正**——其改写内容取决于事件粒度口径，先改会二次返工。
4. **ABI 纪律**：`G1` 的记录号自持以「新增导出 + 壳侧只读」形态追加，既有结构与导出逐字节不变（沿用 `gn_table_get_shape` 既有纪律）。

### 三、落点

1. `docs/programdb/design/t1-foundation-spec.md` 状态由「草案」改为「已采纳（DA173，2026-12-14）」。
2. 本条追加于末分片 `decision-log-da120-152-slices.md`；`decision-log.md` 全局索引增行。
3. `docs/programdb/design/t1-target-spec.md` §5.1 缺口表就地订正并加订正注记。
4. `docs/programdb/rust-core-boundary-contract.md` §5 `LS-4` 行加订正注记（原文保留作立项期记录）。

### 四、证据（本轮直读代码）

- 字段键写路径已落地：`native/ghidra-native/src/db/ffi_table.rs:889`（`gn_table_put_fieldkey`）、`:944`（`gn_table_delete_fieldkey`），`:883-885` 注释记「splits, updates and chained bodies refuse for now」；`native/ghidra-native/src/db/btree/engine.rs:1091`（`fn fieldkey_write(table: u64, key: &[u8], body: Option<&[u8]>) -> Result<(i32, bool), i32>`）。DA131–DA136 已对拍（盘点 `storage-kernel` `A01` 与其 §4 第 1 行）。
- 复合键比较已覆盖：`native/ghidra-native/src/db/table.rs:90-149`；契约 §10.1 第 5 条（`docs/programdb/rust-core-boundary-contract.md:284-295`）记 34 张非空索引表逐字节对拍 PASS。
- 游标现状：分页迭代靠 `last_key` 续读（`native/ghidra-native/src/db/table.rs:239-249`、`:683-685`；导出 `ffi_table.rs:1545` `gn_table_last_key_in_range`），无 Java `modCount` 等价代际 ⇒ `C6` 缺口成立（盘点 `A10`=`J`）。
- 过期注释仍在原文件：`native/ghidra-native/src/db/btree/fieldnode.rs:21-22`、`fieldkey.rs:23-24` 仍写「写路径未实现」——本轮只订正引用它的文档，注释本身待 `G7` 落地时一并更新（避免同一事实两处再分叉）。

### 五、未决（阻塞对应单元，规格 §6）

| # | 问题 | 阻塞单元 |
|---|---|---|
| `Q1` | O6 事件粒度：严格逐事件顺序 vs 批边界合并 | `G6`（并影响 `G3` 判据形态） |
| `Q2` | 崩溃恢复以 `.grf` 为准还是补 WAL；A/B 编排是否下沉 Rust | `G4` |
| `Q3` | `schema_version` 不匹配的错误码与旧库策略 | `G5` |

裁决前可先动：`G7`（`A02` 写形态补对拍）与 `G1` 的 ABI 形状设计（只出设计，不落地）。

### 六、不动的东西

- 不改代码、不改任何开关默认、不改 `.gbf` 字节布局、不排期。
- `LS-n` 编号、`M1`→`M3` 阶段定义与 `STAGE-INDEX.md` §4.1 片状态不变；各 `LS` 域 61 条阻塞项不在本单范围。
- DA172 的五条连带待办（开关去留、全量签名开通、薄壳门禁新规则、契约 §6 差分矩阵扩展、逐片回退注记）仍各归各单。

---

## DA174 T1 补地基四项裁决：事件严格逐事件、恢复以 `.grf` 为准、schema 版本对齐 Java、G3 取引擎自证（2026-12-14）

**日期**：2026-12-14　**分支**：`master`　**状态**：owner 裁定已落字；本单不改代码、不改任何开关默认、不改 `.gbf` 布局、不排期。

### 一、背景

- DA173 采纳地基规格后，规格 §6 的四项问题（`Q1`/`Q2`/`Q3` + `G3` 判据形态）分别阻塞 `G6`/`G4`/`G5`/`G3`。
- 用户 2026-12-14 逐项裁定，四项均取建议选项。

### 二、决定

1. **`Q1` 事件粒度（`G6`，并影响 `G3`）**：O6 判据取**严格逐事件顺序**——事件类型、顺序、参数逐条与 Java oracle 可比；批边界合并只作后续性能优化，且优化不得改变可观察事件序列。批量禁事件沿用 `setEventsEnabled` 既有语义（批内不产生事件）。
2. **`Q2` 崩溃恢复（`G4`）**：恢复语义**以 `.grf` 快照为准**；A/B 两份快照的选取与逐页应用编排下沉 Rust，不引入 WAL（补 WAL 会改文件布局，违反硬约束 4，并让 C4/DA84 的对拍证据失效）。与 Java `RecoveryMgr` 编排逐行为对照，O4/O5 判据不变。
3. **`Q3` `schema_version`（`G5`）**：**对齐 Java 语义**——版本不匹配即显式失败并给专用错误码（`GN_E_SCHEMA_VERSION`，数值在 `G5` 片设计里按既有 GN 错误码段规则钉死），旧库走既有 adapter 升级路径、不静默改写；废止「只做 `u8` 越界检查」的现状。
4. **`G3` 判据形态**：`G6` 完成前，`A11`（回滚后复用已发 key）接受「页级 undo 已随 C3 关账（DA53/DA84）+ 引擎自证用例」作为判据；`G6` 完成后可追加事件序列一致性作为增强判据，但不作为 `G3` 前置。

### 三、落点

1. `docs/programdb/design/t1-foundation-spec.md` §6 四项标注「已裁决（DA174）」并写入裁定结论；§3「需 owner 先裁决」列同步。
2. `docs/programdb/rust-core-boundary-contract.md` §10 共同不变量第 2 条加订正注记（原文保留）：事件产生规则、类型、顺序与参数归 Rust，Java 侧只做派发。
3. 本条追加于末分片；`decision-log.md` 全局索引增行。

### 四、理由

- `Q1`：O6 是判据，逐事件可比才能与 oracle 差分；批合并是性能手段，不能反过来定义判据强度。
- `Q2`：改格式的代价落在硬约束 4 与已关账证据上，恢复点粒度不属 T1 可观察集（O4/O5 只要求可见效果与惰性 I/O 时机一致）。
- `Q3`：O3 要求异常类型与时机同 Java；自创错误码会让「旧库打开」行为分叉。
- `G3`：`A11` 的可观察面是键序列与可见效果，页级 undo 已提供；以事件 trace 作前置会让 `G3` 被 `G6` 反向阻塞。

### 五、未决（不变）

- 规格 §9.2 第 4–9 项（范围外延、薄壳门禁规则与豁免、JNI 线程模型、性能护栏阈值、第三方 Java 分析器驱动协议、事件派发粒度细节）仍未决；开关去留与翻默认另立单（DA172 连带待办）。

### 六、不动的东西

- 不改代码、不改任何开关默认、不改 `.gbf` 字节布局、不排期；各 `LS` 域 61 条阻塞项不在本单。

---

## DA175 T1 补地基三项修订：Q3 引擎只暴露版本值、Q1 事件队列不丢事件、Q2 理由改写（2026-12-14）

**日期**：2026-12-14　**分支**：`master`　**状态**：owner 修订已落字；本单不改代码、不改任何开关默认、不改 `.gbf` 布局、不排期。

### 一、背景

- DA174 之后 `G5` 把 schema 版本比对搬进内核 `bind_master` 并新增 `GN_E_SCHEMA_VERSION`；owner 复核认为**判定与升级属 adapter/壳侧策略**，内核只应提供事实（存储的版本值）。
- 同时补齐 `Q1` 的队列溢出口径、改写 `Q2` 的驳回理由，避免后续以“改格式代价”作为不引 WAL 的首因。

### 二、决定（三项修订 + 错误码登记）

1. **`Q3` 修订（`G5`，A09）**：**引擎只暴露存储的版本值**（只读版本入口），**判定与升级留在 adapter/壳侧**。版本不匹配的判定、`VersionException` 抛出、`OpenMode.UPGRADE` 的旧库升级与只读回退均由 adapter/壳执行；内核不得据传入版本改写或按传入版本解释行体。`G5` 已落地的「`bind_master` 比对 + 返回 `GN_E_SCHEMA_VERSION`」被本条取代，按后续片单收口。
2. **`Q1` 补句（`G6`，A13）**：在「严格逐事件顺序」之外补一条硬要求——**事件队列不得丢事件**；队列溢出必须**显式失败**（返回错误码）或**扩容**，禁止静默丢弃、覆盖或忽略；`dropped` 一类计数只能作诊断，不得作为正常路径。现有 `EventQueue` 的溢出行为按本条核对。
3. **`Q2` 理由改写（`G4`，A05）**：裁定结论不变（以 `.grf` 快照为准、A/B 选取与逐页应用编排下沉 Rust、**不引入 WAL**）；理由改述为「**Java 无 WAL，且恢复点粒度不在可观察集**」——不引 WAL 的首因是 Java 本身没有 WAL，而非“改格式会破布局”；恢复点粒度不属 T1 可观察集（O4/O5 只看可见效果与惰性 I/O 时机）。
4. **错误码登记**：`GN_E_SCHEMA_VERSION`（`-11`）登记进契约 §3.2（专用错误码，L1 映射 `VersionException`；`isUpgradable` 由壳按 `OpenMode` 判定，native 不改写 master 版本列）。该码只由壳侧判定路径使用，不再由内核 `bind_master` 比对产生。

### 三、落点

1. `docs/programdb/design/t1-foundation-spec.md` §6 表「裁定」列四项标注 DA175 修订；§3 表「需 owner 先裁决」列同步为「已裁决（DA174/DA175）」。
2. `docs/programdb/design/t1-target-spec.md` §5.1 缺口表按 DA175 口径同步（崩溃恢复行按 Q2 理由改写、schema 版本与事件队列口径加注）。
3. `docs/programdb/rust-core-boundary-contract.md` §3.2 增 `GN_E_SCHEMA_VERSION` 登记行。
4. 本条追加于末分片；`decision-log.md` 全局索引增行。
5. `G5`/`G6` 的 CONTRACT 与实现按本条的差异（内核比对、队列溢出）留作后续片单待办，不在本单改代码。

### 四、理由

- `Q3`：schema 版本是数据模型/升级策略的职责；内核只提供存储事实，判定与升级留在 adapter/壳侧，避免把策略与升级路径塞进内核（`docs/programdb/design/l1-table-dbrecord-design.md` §7.5 的 `VersionException` 映射仍由壳持有）。
- `Q1`：事件是 O6 判据的输入，队列静默丢事件会让「严格逐事件顺序」失真；溢出必须可观察。
- `Q2`：不引 WAL 的根因是 Java 无 WAL；恢复点粒度不在 T1 可观察集，格式代价是第二层理由而非首因。

### 五、未决（不变）

- 规格 §9.2 第 4–9 项仍未决；开关去留与翻默认另立单（DA172 连带待办）。

### 六、不动的东西

- 不改代码、不改任何开关默认、不改 `.gbf` 字节布局、不排期；各 `LS` 域 61 条阻塞项不在本单。
