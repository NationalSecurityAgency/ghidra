# L1 第 1 步 · 里程碑 B1 详细设计（已实现）

> 状态：**已实现并通过 B1 功能验收（DA53，2026-11-28）**；ChainedBuffer 按 DA52 口径完成全格式骨架与 ChangeMapFile exercised 子集，其余节点操作留 L2；生产开关仍默认关闭，native managed 无崩溃恢复的限制由 B2 补齐。
> 权威依据：DA51 / DA50 / DA32 / DA34 / DA27（`docs/programdb/decision-log.md`）、
> `docs/programdb/design/l1-design.md`、`docs/programdb/design/l1-step1-cost-estimate.md`、
> 侦察报告 `FMT.md` / `FLOW.md`（`C:\Users\qiang\AppData\Local\Temp\l1-cost\`）。
> 纪律：本文所有技术论断附 `file:line` 证据；与 DA 冲突处以 DA 为准并标注；
> 拿不准的一律进 §8 开放问题，不擅自发明决策。本文不含产品代码改动。

## 0. 证据与路径约定

- 工作目录 `D:\prog\github\ghidra`。下文 Java 路径若未写全，默认前缀
  `Ghidra/Framework/DB/src/main/java/`；Rust 路径默认前缀 `native/ghidra-native/src/db/`；
  头文件默认 `native/ghidra-native/include/`。每个 `file:line` 均可在仓库内 grep/定位。
- 行号以本次只读核对时的源码为准（核对点见各节）。若后续源码变动，行号需重核。
- 「权威」= DA 决策 / l1-design / cost-estimate / FMT / FLOW；「推断」= 本设计基于权威做出的
  工程判断，未经运行验证；「开放」= 需协调者/用户拍板，见 §8。三者分别标注。
- B1 范围由 DA51 锁定，本文不扩大/缩小。（原注 `decision-log.md:897-920` 在迁移前版本中落于 DA44/DA43 段、行号已错位，2026-12-13 订正为 DA 号引用。）
- 本文不写产品代码、不做 git/构建/测试；所有「改后逻辑」均为设计描述，供实现者落地。

## 1. 目标与非目标

### 1.1 背景（为什么要 B1）

DA32 事实（保留，决策部分已被 DA50-A1 推翻）：打开周期程序库时，程序库主 `BufferMgr`
实例 `impl=JAVA`、`sourceClass=LocalManagedBufferFile`、`handleCalls=0`
（迁移前单文件 `decision-log.md:249-273`，见 `ffa577ccbb`，落于 DA57/DA56 段）。根因是资格闸门对 managed 源返回 false：

- `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java:251-259` `isNativeEligible`：
  `null→true`；`instanceof LocalManagedBufferFile→false`；否则 `instanceof LocalBufferFile`。
- 闸门注释（`BufferMgr.java:244-247`）：S1 native kernel 只服务「完整/plain」buffer 文件，
  「no change-map support」，故 versioned/managed 源不能交给它。
- 回退 WARN 文案（`BufferMgr.java:300-309`）：`"L0 native BufferMgr: " + simpleName +
  " sources are not supported by the S1 native kernel (no change-map support) - this
  instance falls back to Java BufferMgr"`。

B1 的任务（DA51）：**把 ChangeMap + ChangeMapFile 迁到 Rust，并放开 native 资格闸门**，
让程序库主实例能走 native。这是 L1「删除 Java 存储双实现」的第一块拼图。

### 1.2 目标（B1 做什么）

1. **资格闸门放开**：在新测试开关下，`isNativeEligible` 接受 `LocalManagedBufferFile` 源，
   使程序库主 `BufferMgr` 实例 `impl=NATIVE`（详见 §2）。**默认关**；L1 G6 通过前生产不开（DA51）。
2. **ChangeMap → Rust**：内存 LSB-first bitmap 语义在 Rust 实现（`changemap.rs`），
   对齐 `ChangeMap.java:98-105`（越界 index 视为已改）。
3. **ChangeMapFile → Rust**：`changemap.gbf` 的 `~MF.*` 参数表 + ChainedBuffer bitmap +
   尾部位 + tmp+rename close 语义在 Rust 实现（`changemap.rs` + `chained.rs`），
   magic `0x73D9A3BC`（`ChangeMapFile.java:34`）。
4. **ChainedBuffer 全格式**：`chained.rs` 实现 node 类型 8/9 + XOR 混淆的**完整**磁盘格式
   （DA51 采纳建议 1，因 L2 要迁 NodeMgr，不能只做 ChangeMapFile 用到的子集）。

> **收编（DA66 → DA64）**：`chained.rs` 必须实现 `ChainedBuffer` **完整**磁盘格式这一技术结论**不变**；
> 但归属改写为**契约单元 `UC-C1`**（`rust-core-boundary-contract.md:132`）——`NodeMgr` / 节点格式属
> **L0 存储内核**，不属于 L2。L2 的定义见 `docs/programdb/STAGE-INDEX.md` 与 DA64。原文保留以便取证。

5. **FFI + Java 门面**：新增 `gn_changemap_*` 导出（§4），Java `ChangeMapFile`（及 ChangeMap
   的处置，见 §8-Q1）做成门面接线（§5）。
6. **永久按实例可观测性**：为程序库主实例补 `impl/sourceClass/handleCalls` 观测点
   （l1-design §2.1 要求，现有仅进程级 DOWNCALLS，见 §7.1）。
7. **保存/换源压平 checkpoint 语义等价**：native 路径必须与
   `JavaBufferMgr.doSetSourceFile:2054-2082`「save = 压平全部 undo」等价（§5.4）。

### 1.3 非目标（B1 明确不做）

- **RecoveryFile / RecoveryMgr 不迁**（B2，DA51）。
- **VersionFile / VersionFileHandler 不迁**（B3）。
- **编排留 Java**：`DBHandle.save`、`PreSaveTask`、`DBChangeSet`、签入快路径
  `createNewVersion`、`updateFrom` 的编排逻辑不动（DA51；l1-design §3）。
- **远程路径 (b) 暂缓**：客户端远程源继续 `JavaBufferMgr`，B1 不碰
  （`ManagedBufferFileAdapter` 非 `LocalBufferFile`，天然回退；DA51 (b)）。
- **不做 linux/mac 适配**（DA50-A3 推迟）。
- **不设 G6 功能门禁之外的生产开关**：B1 只在测试开关下启用（§7）。

### 1.4 已知限制（必须响亮 WARN，对齐 DA34 不静默回归）

> ⚠️ **已知限制：程序库走 native 后，B1 阶段暂无崩溃恢复（crash recovery）。**
> native 路径的 recovery 目前是 noop / 抛错（`BufferMgr.java:1338-1351` takeRecoverySnapshot
> 返回 false；`:1381-1386` recover(monitor) 返回 false；`:1396-1404`
> recover(RecoveryFile,int,monitor) 抛 `IllegalStateException("L0 native BufferMgr: recovery
> write is not supported (S4)")`）。真正的恢复能力要等 **B2** 迁 RecoveryFile/RecoveryMgr 才补上。

- 依据 DA34「不静默回归」原则（迁移前单文件 `decision-log.md:310-343`，见 `ffa577ccbb`）：此限制**必须**在启用 native
  managed 时以**响亮的 WARN** 告知，不得静默。建议文案（实现时定稿，见 §8-Q7）：
  `"L1-B1 native managed BufferMgr: crash recovery is NOT available yet (RecoveryFile/Mgr
  land in B2) - data written since last save is lost on crash. Test-switch only."`
- 因无崩溃恢复，**B1 绝不能默认开**（l1-design §2.2：no crash recovery → must not default on）。
- `canRecover` 仍须看磁盘而非运行模式（DA34）：`BufferMgr.canRecover` 静态委托
  `JavaBufferMgr.canRecover`（`BufferMgr.java:1417-1422`），B1 不改这一语义。
- 签入守卫 `!canRecover()` 会挡签入（`GhidraFileData.java:1657`）；B1 需确认 native managed
  实例下该守卫的行为与 Java 一致（见 §8-Q5）。

## 2. 资格闸门改法（isNativeEligible + 测试开关）

### 2.1 现状（精确 file:line）

- L0 总开关：`BufferMgr.java:56` `NATIVE_ENABLED_PROPERTY = "ghidra.db.nativeBufferMgr.enabled"`；
  判定 `isNativeRequested()` `BufferMgr.java:234-241`（`"true"`/`"1"`，忽略大小写，null→false）。
- 资格闸门 `isNativeEligible(BufferFile)` `BufferMgr.java:251-259`：
  ```java
  if (sourceFile == null) return true;
  if (sourceFile instanceof LocalManagedBufferFile) return false;   // ← B1 要改的就是这一行
  return sourceFile instanceof LocalBufferFile;
  ```
- 构造期选择（一次性，整实例）`BufferMgr.java:160-230`：
  `isNativeRequested()`（:170）→ `isNativeEligible(sourceFile)`（:171，不合格则
  `logIneligibleOnce` :172）→ `NativeBufferMgrBackend.tryLoad()`（:175）→
  `backend.open(nativePath, sourceFile==null?requestedBufferSize:0, approxCacheSize, maxUndos)`
  （:181-183）→ 尺寸校验（:185-188，不符抛 `"buffer size mismatch (native=..., source=...)"`）
  → 失败 dispose+回退（:190-202）。成功则 `impl=NATIVE` + `seedParameters`（:214-216）+
  `logNativeActiveOnce`（:217）+ `addNativeInstance`（:218）；否则 `impl=JAVA`（:220-229）。
- **关键**：`impl` 只在构造期定一次（l1-design §3「整实例回退，不做按方法/按层混用」）。

### 2.2 新测试开关（命名与理由）

**建议名：`-Dghidra.db.nativeManaged.enabled`，默认 `false`。**（命名由本设计定，理由如下；
最终名可由协调者改，见 §8-Q7。）

- 理由 1（独立闸门）：B1 的 managed 放开必须**独立于** L0 总开关
  `ghidra.db.nativeBufferMgr.enabled`。若复用同一开关，则任何开了 L0 native 的环境都会
  顺带把程序库 managed 源放开——违反「B1 只在测试开关下、默认关、G6 前生产不开」（DA51）。
  独立开关保证「L0 native 开 ≠ managed 开」。
- 理由 2（命名一致性）：沿用现有 `ghidra.db.*` 前缀与 `*.enabled` 后缀（对齐 :56），
  `nativeManaged` 明确表达「managed/versioned 源的 native 资格」这一 B1 专属语义。
- 理由 3（可 grep / 可负向验证）：单一布尔属性，便于 §7 负向验证「关掉即回 Java」。
- 判定函数（新增，仿 `isNativeRequested` :234-241）：
  ```java
  private static final String NATIVE_MANAGED_ENABLED_PROPERTY = "ghidra.db.nativeManaged.enabled";
  private static boolean isNativeManagedRequested() {
      String v = System.getProperty(NATIVE_MANAGED_ENABLED_PROPERTY);
      if (v == null) return false;                 // 默认关
      v = v.trim();
      return "true".equalsIgnoreCase(v) || "1".equals(v);
  }
  ```

### 2.3 改后逻辑（设计描述，非产品代码）

`isNativeEligible` 仅改 managed 分支（`BufferMgr.java:255-257`）：
```java
private static boolean isNativeEligible(BufferFile sourceFile) {
    if (sourceFile == null) return true;
    if (sourceFile instanceof LocalManagedBufferFile) {
        return isNativeManagedRequested();   // B1：测试开关，默认 false → 仍回 Java
    }
    return sourceFile instanceof LocalBufferFile;
}
```
- **双开关与关系**：managed 源走 native 需 `isNativeRequested()`（L0，:170）**且**
  `isNativeManagedRequested()`（B1，经 :255-257）同时为真。任一为假 → 整实例回退 Java。
- 其余分支（null / plain LocalBufferFile / 远程 adapter）行为**完全不变**。
- 闸门注释（:243-247「no change-map support」）需同步更新为「B1 起 managed 源在测试开关下
  可走 native；change-map 由 Rust 承担（§3/§4），崩溃恢复仍待 B2（§1.4）」。
- `logIneligibleOnce`（:300-309）文案在 managed 且开关关时仍会打印——这是**预期**的
  「默认关」表现；§7 判据③要求的是「开关**开**时 change-map 回退 WARN=0」，不是消灭所有 WARN。

### 2.4 生产默认关 / G6 前不开（DA51 硬约束）

- 默认 `false`；CI/验收用 `-Dghidra.db.nativeManaged.enabled=true` 显式开启。
- **L1 G6 通过前，生产构建不得默认开启**（DA51；l1-design §2.2）。
- 开关是**临时测试开关**，l1-design §3 要求「day 1 就标注临时」；本文在此标注：
  `ghidra.db.nativeManaged.enabled` 为 B1 临时闸门，G6 后由协调者决定去留/转正。
- 启用时必须伴随 §1.4 的「无崩溃恢复」响亮 WARN（DA34 不静默回归）。

## 3. Rust 侧设计（changemap.rs + chained.rs）

### 3.1 模块布局与 L0 复用

- 新增模块（注册进 `native/ghidra-native/src/db/mod.rs`，现 13 行仅
  `pub mod bfile/bmgr/ffi_bfile/ffi_bmgr/gbf`）：
  - `changemap.rs`：ChangeMap 内存 bitmap + ChangeMapFile（`changemap.gbf`）语义。
  - `chained.rs`：ChainedBuffer **全格式**（node 8/9 + XOR）。
  - `ffi_changemap.rs`：`gn_changemap_*` 导出（§4）。
- **复用 L0 容器栈**：`.gbf` 编解码已在 `gbf.rs`（`decode_header:199`/`encode_header:265`/
  `decode_block_prefix:322`/`build_free_chain:382` 等），文件层在 `bfile.rs`
  （`BufferFile` struct :56-76，`create:83`/`open:130`/`get_buffer:312`/`put_buffer:352`/
  `set_param:504`/`set_param_order:533`/`clone_to:538`），buffer 管理在 `bmgr.rs`
  （`Bm` struct :346-387，`open:416`/`get_buffer:1063`/`create_buffer:1107`/
  `release_buffer:1141`/`save_as:1636`）。B1 **不重写**这些，只在其上搭 changemap/chained。
- 容器选型（changemap.gbf 用 `Bm` 还是裸 `BufferFile`）见 §3.5 与 §8-Q2；**推荐复用 `Bm`**。

### 3.2 changemap.rs — ChangeMap（内存 bitmap，对齐 ChangeMap.java）

Java 参照 `Ghidra/Framework/DB/src/main/java/db/buffers/ChangeMap.java:24-113`（113 行纯位运算）：
`byte[] mapData`；`maxIndex = len*8 − 1`（:35）；LSB-first `bitMask = 1 << (index % 8)`（:102-104）；
`hasChanged`：`mapData == null || index > maxIndex → true`（:98-105）；
`containsIndex`：`index <= maxIndex`（:110-112）；`addChangeMapData` 逐字节 OR、取最小长度（:51-59）；
`setChangedIndexes`（:66-75）/`setUnchangedIndexes`（:82-91）跳过 `index > maxIndex`。

Rust 数据结构与关键签名（设计）：
```rust
pub struct ChangeMap {
    map_data: Option<Vec<u8>>,   // None ≙ Java mapData == null
    max_index: i64,              // map_data.len()*8 - 1；None 时为 -1
}
impl ChangeMap {
    pub fn new(map_data: Option<Vec<u8>>) -> Self;
    pub fn get_data(&self) -> Option<&[u8]>;                 // ChangeMap.java:42-44
    pub fn has_changed(&self, index: i64) -> bool;           // :98-105 越界/None → true
    pub fn contains_index(&self, index: i64) -> bool;        // :110-112
    pub fn add_change_map_data(&mut self, other: &[u8]);     // :51-59 逐字节 OR，min-len
    pub fn set_changed_indexes(&mut self, indexes: &[i32]);  // :66-75 置位，越界跳过
    pub fn set_unchanged_indexes(&mut self, indexes: &[i32]);// :82-91 清位，越界跳过
}
```
- 位序**必须** LSB-first：byte 偏移 `index / 8`，掩码 `1u8 << (index % 8)`。
- `has_changed` 的「越界视为已改」是**语义关键**（copyFile 据此把超出 bitmap 的新块也拷走），
  不可改成越界返回 false。
- **Java `ChangeMap` 类的去留**（值对象 vs FFI 门面）是开放问题 §8-Q1：因 copyFile/updateFrom/
  createNewVersion 编排留 Java 且逐 index 调 `hasChanged`，本设计**倾向** bitmap 格式逻辑在
  Rust 实现供 ChangeMapFile 用，而 Java `ChangeMap` 作为轻量值对象保留（避免百万级 downcall）；
  但 DA51 字面是「迁 ChangeMap」，需协调者确认边界。

### 3.3 changemap.rs — ChangeMapFile（changemap.gbf，对齐 ChangeMapFile.java）

Java 参照 `db/buffers/ChangeMapFile.java:32-286`（286 行）。常量：
`MAGIC_NUMBER = 0x73D9A3BC`（:34）；`CACHE_SIZE = 64*1024`（:35）；
`BufferMgr(16384, CACHE_SIZE, 1)`（:72，DEFAULT_BUFFER_SIZE=16384、maxUndos=1）。
参数键（:39-44）：`~MF.ModMapFile` / `~MF.BufferId` / `~MF.TargetIdHi` / `~MF.TargetIdLow` /
`~MF.IndexCnt` / `~MF.InitialVersion`。

Rust 数据结构与关键签名（设计）：
```rust
pub const CHANGEMAP_MAGIC: i32 = 0x73D9A3BC_u32 as i32;   // ChangeMapFile.java:34
pub const CHANGEMAP_CACHE_SIZE: i64 = 64 * 1024;          // :35
pub const CHANGEMAP_BUFFER_SIZE: i32 = 16384;             // :72

pub struct ChangeMapFile {
    container: Bm,            // changemap.gbf 的 buffer 管理（推荐，见 §3.5/Q2）
    chained: ChainedBuffer,   // bitmap 存储（chained.rs）
    index_cnt: i64,           // ~MF.IndexCnt
    read_only: bool,
    file: PathBuf,            // changemap.gbf 路径
}
impl ChangeMapFile {
    // 写构造（ChangeMapFile.java:60-141）：new/existing 两分支
    pub fn create(target: &TargetInfo, file: &Path) -> Result<Self, CmError>;
    // 读构造（:148-191）：readOnly=true，对 targetFile 校验
    pub fn open_read(target: &TargetInfo, file: &Path) -> Result<Self, CmError>;
    pub fn buffer_changed(&mut self, index: i64, empty: bool) -> Result<(), CmError>; // :258-275
    pub fn get_mod_data(&mut self) -> Result<Vec<u8>, CmError>;   // :282-284 buffer.get(0,len)
    pub fn is_valid_for(&self, target: &TargetInfo) -> bool;      // :197-201
    pub fn close(&mut self) -> Result<(), CmError>;               // :219-251 tmp+rename
    pub fn abort(&mut self);                                      // :209-214 = dispose
}
```
关键语义（逐点对齐，异常文案逐字见 §6）：
- **写构造·新文件**（:70-95）：`indexCnt = oldFile.getIndexCount()`（:70）；
  参数写入序 magic→InitialVersion(=oldFile.getVersion())→IndexCnt（:73-76）→BufferId（:81）；
  bitmap `size = ((indexCnt − 1) / 8) + 1`（:79）；`ChainedBuffer(size, bufMgr)`（:80）；
  **尾部位循环**（:86-95）：`lastByteOffset = (indexCnt-1)/8`，从 `index = indexCnt` 起
  `while index % 8 != 0` 把 spare bit OR 置 1 后 `putByte`。
- **写构造·已存在**（:100-119）：`LocalBufferFile(file, true)` 只读打开（:100）；magic 校验
  （:101-102）；`targetId = (hi << 32) | (low & 0xffffffffL)` 对比 `oldFile.getFileId()`（:105-108）；
  `newFile.getIndexCount() < indexCnt → AssertException`（:114-115）；`ChainedBuffer(bufMgr, id)`（:118-119）。
- **两分支共同**（:122-124）：`TargetIdHi/Low = newFile.getFileId()`。
- `bufferChanged(index, empty)`（:258-275）：`index >= indexCnt → return`；
  `empty → getByte & ~(1 << (index%8))`，否则 `|`；`putByte(index/8, b)`。
- `close`（:219-251）：tmp+rename 舞步（§6.4），`CancelledException` 吞掉（:239）。
- `getModData`（:282-284）= `buffer.get(0, buffer.length())`。

### 3.4 chained.rs — ChainedBuffer 全格式（DA51 采纳建议 1）

Java 参照 `db/ChainedBuffer.java`（1483 行，约 600 行磁盘 I/O）。**全格式**= 不只做
ChangeMapFile 用到的子集，因 L2 要迁 NodeMgr（DA51；l1-design §3 约束）。

磁盘格式（`ChainedBuffer.java:37-55` 注释；类型常量 `NodeMgr.java:113,119` = 8/9）：
- data 节点·非索引：`|9(1)|Obf/DataLength(4)|data|`
- data 节点·索引：`|9(1)|data|`
- index 节点：`|8(1)|Obf/DataLength(4)|NextIndexId(4)|DataBufId(4)...|`
- buffer id `-1` = 未分配；`DataLength` 仅首个 index buffer 有效；XOR = length 的 MSB。
- 偏移（:83-94）：`NODE_TYPE_OFFSET=0`、`DATA_LENGTH_OFFSET=1`、`NEXT_INDEX_ID_OFFSET=5`、
  `INDEX_BASE_OFFSET=9`、`DATA_BASE_OFFSET_NONINDEXED=5`、`DATA_BASE_OFFSET_INDEXED=1`。
- `XOR_MASK_BYTES` 128 字节（:62-80，首字节 `0x59,0xea,0x67,0x23,...`）——**逐字保留**。
- 读构造（:203-235）：`size = getInt(1)`；`size < 0 → useXORMask=true, size &= MAX_VALUE`（:209-213）；
  type 8 → buildIndex，type 9 → `dataSpace = len − 5`，否则 `IOException("Invalid Buffer")`（:229）。
- `getObfuscationDataLengthFieldValue`（:247-250）= `size | (useXORMask ? MIN_VALUE : 0)`。
- ChangeMapFile 走 `ChainedBuffer(int, BufferMgr)`（:188-190）→ `obfuscation=false`。

Rust 数据结构与关键签名（设计）：
```rust
pub const NODE_TYPE_INDEX: u8 = 8;   // NodeMgr.java:113
pub const NODE_TYPE_DATA: u8 = 9;    // NodeMgr.java:119
pub const XOR_MASK_BYTES: [u8; 128] = [ /* ChainedBuffer.java:62-80 逐字 */ ];

pub struct ChainedBuffer {
    size: i32,
    first_buffer_id: i32,
    use_xor_mask: bool,
    index_buffer_id_table: Vec<i32>,
    data_buffer_id_table: Vec<i32>,
    indexes_per_buffer: i32,
    data_base_offset: i32,
    data_space: i32,
}
impl ChainedBuffer {
    pub fn new(size: i32, mgr: &mut Bm) -> Result<Self, CmError>;      // :188-190 obf=false
    pub fn open(mgr: &mut Bm, buffer_id: i32) -> Result<Self, CmError>;// :203-235 / :243-245
    pub fn get_id(&self) -> i32;                                       // :855
    pub fn length(&self) -> i32;                                       // :1113
    pub fn get_byte(&mut self, mgr: &mut Bm, offset: i32) -> Result<u8, CmError>;  // :981
    pub fn put_byte(&mut self, mgr: &mut Bm, offset: i32, b: u8) -> Result<(), CmError>; // :1288
    pub fn get(&mut self, mgr: &mut Bm, off: i32, len: i32) -> Result<Vec<u8>, CmError>;
    pub fn put(&mut self, mgr: &mut Bm, off: i32, data: &[u8]) -> Result<(), CmError>;
    // 全格式还需：index 节点链 buildIndex/扩展、data 节点分配、XOR 读写、getInt/putInt 等
}
```
- **全格式工作量**显著大于 FMT 按子集估的 3 人日（见 §8-Q4、§9）：需实现 index 节点链
  （NextIndexId 串联）、索引/非索引 data 节点、XOR 混淆读写、节点增长/分配，约 600 行磁盘 I/O
  等价，而非子集的 300–400 行。
- ChangeMapFile 实际只调 `getId/getByte/putByte/length/get/put` 子集，但 `chained.rs` 必须
  把全格式做出来（L2 NodeMgr 复用），B1 验收至少覆盖子集路径 + 全格式单元 fixture。

### 3.5 容器选型（推荐 + 开放）

- Java `ChangeMapFile` 内部用 `BufferMgr`（:72/:111）且 close 用 `bufMgr.saveAs`（:226）。
- **推荐**：Rust `ChangeMapFile` 持有一个 `Bm`（`bmgr.rs`），复用 `Bm::save_as:1636` 得到
  saveAs 语义；`ChainedBuffer` 操作 `Bm::get_buffer/create_buffer/release_buffer`。
  `Bm` 内部即用 `bfile.rs`/`gbf.rs`，符合「复用 L0 容器」。Rust 侧直接构造 `Bm`，**不经**
  Java `BufferMgr` 门面，故不受 §2 资格闸门影响。
- **备选**（更轻）：裸 `BufferFile`（`bfile.rs`）+ 自实现 tmp+rename saveAs。bitmap 很小
  （indexCnt/8 字节，如 33000 块≈4KB），或可省掉 cache/checkpoint。但需自行对齐 saveAs 与
  ChainedBuffer 期望的 BufferMgr 语义，等价性风险更高。
- 选型最终拍板见 §8-Q2。本文其余小节按「推荐 = Bm」展开。

## 4. FFI 面（gn_changemap_*）

### 4.1 为什么新增导出面，而非复用 gn_bmgr_*（论证）

- `ChangeMapFile` 有**独立语义**，无法用通用 `gn_bmgr_*` 表达：`~MF.*` 参数模式、
  尾部位初始化（`ChangeMapFile.java:86-95`）、target-id 校验（:105-108/:161-164）、
  `bufferChanged` 位操作（:258-275）、tmp+rename close（:219-251）。这些是 changemap 专属。
- changemap 句柄生命周期独立于程序库主 `Bm`（Java 里本就是嵌套的独立 `BufferMgr`，:72/:111）。
- **结论**：新增 `gn_changemap_*` 导出面（`ffi_changemap.rs`），**内部复用 `Bm`**（§3.5）。
  即「独立导出面 + 共享内核」，不重复造 buffer 管理轮子。

### 4.2 ABI 约定（对齐 ghidra_native.h / ghidra_native_db.h）

- 错误码：基础枚举 `ghidra_native.h:32-39`（`GN_OK=0`、`GN_E_IO=-1`、`GN_E_ILLEGAL_ARG=-4`、
  `GN_E_BAD_HANDLE=-100`、`GN_E_INTERNAL=-101`、`GN_E_ABI=-102`）；DB 扩展
  `ghidra_native_db.h`（`GN_E_EOF=-2`、`GN_E_CLOSED=-3`、`GN_E_NO_SUCH_ELEMENT=-5`、
  `GN_E_CANCELLED=-6`、`GN_E_ILLEGAL_STATE=-7`、`GN_E_FILE_NOT_FOUND=-8`）。
  **无独立 corrupt 码**：损坏文件用 `GN_E_IO` + last_error 文案（对齐 L0）。
- 句柄：`gn_handle = uint64` slot-map（hi32 slot、lo32 generation，永不 0），同 L0。
- 错误文案：`gn_last_error()` thread_local UTF-8，同线程下一次 `gn_*` 调用前有效
  （`ghidra_native.h:45-49`）。**异常字面量在 Rust 侧生成**，经 `gn_last_error` 传回，
  Java 门面据此抛对应异常（§4.4）。
- 取消：`gn_monitor{is_cancelled:fn(ctx)->i32, ctx}`，回调在调用线程（close 用）。
- 出缓冲：两段式协商（NULL/不足 → `GN_OK` + 所需长度），同 L0 `gn_buf` 约定。
-  threading：每句柄一把 mutex；**Java 锁先于 Rust 锁，绝不反向**（对齐 L0）。
- **无 upcall**：跨 FFI 只传标量/路径（对齐 `nativePath` `BufferMgr.java:261-266` 无 upcall）。

### 4.3 函数签名（设计，C 原型）

写构造对应 `ChangeMapFile(File, LocalManagedBufferFile oldFile, LocalManagedBufferFile newFile)`
（`ChangeMapFile.java:60`）；读构造对应 `ChangeMapFile(File, LocalBufferFile targetFile)`（:148）。
所需标量：oldFile 的 `getIndexCount()/getVersion()/getFileId()`，newFile 的
`getFileId()/getIndexCount()`（:114 AssertException 校验），targetFile 的 `getFileId()/getIndexCount()`。

```c
/* 写构造：file 不存在则新建，存在则更新（ChangeMapFile.java:68 分支由 Rust 判存在性）。*/
GN_API int32_t gn_changemap_create_write(
    uint64_t *out_handle, const char *file_path,
    int64_t old_file_id, int64_t old_index_cnt, int32_t old_version,
    int64_t new_file_id, int64_t new_index_cnt);

/* 读构造：readOnly=true（ChangeMapFile.java:148-191）。*/
GN_API int32_t gn_changemap_open_read(
    uint64_t *out_handle, const char *file_path,
    int64_t target_file_id, int64_t target_index_cnt);

/* bufferChanged(index, empty)（:258-275）；empty!=0 → 清位，否则置位。*/
GN_API int32_t gn_changemap_buffer_changed(uint64_t handle, int64_t index, int32_t empty);

/* getModData（:282-284）；两段式出缓冲。*/
GN_API int32_t gn_changemap_get_mod_data(
    uint64_t handle, uint8_t *out_data, int64_t out_cap, int64_t *out_len);

/* isValidFor(targetFile)（:197-201）；*out_valid = 0/1。*/
GN_API int32_t gn_changemap_is_valid_for(uint64_t handle, int64_t target_file_id, int32_t *out_valid);

/* close（:219-251）tmp+rename；成功后句柄失效（Java close 内 dispose :227）。*/
GN_API int32_t gn_changemap_close(uint64_t handle, const gn_monitor *monitor);

/* abort（:209-214）= dispose，不做 tmp+rename。*/
GN_API int32_t gn_changemap_abort(uint64_t handle);

/* 释放句柄（幂等）。*/
GN_API int32_t gn_changemap_dispose(uint64_t handle);
```

### 4.4 错误码 ↔ Java 异常映射（文案逐字，见 §6.3）

| Rust 返回码 | Rust last_error 文案 | Java 门面抛出 |
|---|---|---|
| `GN_E_IO` | `"Bad modification map file: " + file` | `IOException`（同文案） |
| `GN_E_IO` | `"Modification map file does not correspond to target: " + file` | `IOException`（同文案） |
| `GN_E_IO` | `"Failed to update file: " + file`（close rename 失败） | `IOException`（同文案） |
| `GN_E_NO_SUCH_ELEMENT` | `"Required modification map paramater (" + msg + ") not found: " + file` | `IOException`（同文案，**typo "paramater" 逐字**） |
| `GN_E_ILLEGAL_STATE` | （无文案，对应 `AssertException()`） | `AssertException`（indexCnt 校验 :114-115/:170-171） |
| `GN_E_CANCELLED` | — | close 内**吞掉** `CancelledException`（:239），不外抛 |
| `GN_E_CLOSED`/`GN_E_BAD_HANDLE` | — | `IllegalStateException`/`AssertException`（门面防误用） |

- Java 门面职责：把 Rust 码 + `gn_last_error()` 翻成**与纯 Java 路径完全一致**的异常类型与文案；
  这是 §7 语义门禁的一部分（异常文案也是行为）。
- `ChangeMap`（内存 bitmap）若按 §8-Q1 保留为 Java 值对象，则**无** `gn_changemap_map_*` 导出；
  若拍板做门面，再补 `gn_changemap_has_changed` 等（本设计暂不列，避免擅自扩大）。

## 5. Java 门面接线点

> 前提（§3.5 推荐）：`ChangeMapFile` 做成门面，内部持 `gn_changemap_*` 句柄；编排留 Java。
> 下列接线点多数**已被 L0 铺好**（nativeBufferWritten / doSaveNative / seedParameters），
> B1 的工作是「放开闸门 + 把 changeMap 换成 Rust 门面 + 验证等价」，而非新造编排。

### 5.1 bufferChanged 钩子 → Rust

- 钩子源头（编排留 Java，不改）：
  - `LocalManagedBufferFile.put` `db/buffers/LocalManagedBufferFile.java:315-333`：
    readOnly→`IOException("File is read-only")`；`versionBufferIfNeeded`（:324）；
    `super.put`（:328）；`if (changeMap != null) changeMap.bufferChanged(index, empty)`（:330-331）。
  - `putFreeBlock` `LocalManagedBufferFile.java:264-273`：`changeMap.bufferChanged(index, true)`。
  - `nativeBufferWritten` `LocalManagedBufferFile.java:347-352`：
    `if (changeMap != null) { versionBufferIfNeeded(index); changeMap.bufferChanged(index, false); }`。
- **B1 路由**：`changeMap` 仍是 `ChangeMapFile` 类型，但其 `bufferChanged(index, empty)`
  改为 downcall `gn_changemap_buffer_changed(handle, index, empty?1:0)`（§4.3）。
  Java 钩子调用点（:330-331/:272/:350）**一行不改**，只换 `ChangeMapFile` 内部实现。
- `versionBufferIfNeeded`（`LocalManagedBufferFile.java:359-372`）属 **VersionFile（B3）**，
  B1 不动；它经 Java `get` 读旧块（跨界读，FLOW 选项 1 风险，次数≈本轮修改块数，未实测）。
- **关键事实**：源文件（sourceFile）的 `changeMap`/`versionOutFile` 为 null，只有 saveFile
  在 `getSaveFile` 时才被赋值（`LocalManagedBufferFile.java:663/:670`）。故正常编辑期写源文件
  **不触发** change-map；钩子只在写 saveFile 时触发（见 §5.3）。

### 5.2 open 时参数 / freeList 播种（FMT quirk）

- **参数播种**：native 构造成功即 `seedParameters(sourceFile)`（`BufferMgr.java:214-216` →
  `:268-280`），遍历 `src.getParameterNames()` 填 `parameters`（LinkedHashMap，:98）。
  **参数写入序 = Hashtable 迭代序**（FMT quirk）：L0 机制是门面把序喂给 Rust
  （`bfile.rs::set_param_order:533` / `gn_bfile_set_param_order`，头文件 :220），
  **Rust 绝不自行推导序**。B1 managed 源沿用同一机制，须验证 managed 源参数集
  （含版本相关参数）播种/写回序与 Java 一致。
- **freeList 播种 / 分配序**：`IndexProvider.allocateIndex()`
  `db/buffers/IndexProvider.java:71-76`：
  ```java
  if (freeIndexStack.isEmpty()) return nextIndex++;
  return freeIndexStack.pop().intValue();   // 栈序（LIFO）
  ```
  native 侧对应 `bmgr.rs::IndexProvider:179`（`allocate_index:212`/`free_index:251`）。
  内核 open 时从文件头读 free 链（`gbf.rs::build_free_chain:382`）重建 IndexProvider。
  **B1 须验证**：managed 源 open 后 native 的 free 链/分配序与 Java `JavaBufferMgr` 一致，
  否则受控小文件字节级 fixture 会因分配序不同而 diff（DA27：字节级只在受控小文件上做）。
- 尺寸校验（`BufferMgr.java:185-188`）对 managed 源同样生效：native bufferSize 必须等于
  `sourceFile.getBufferSize()`，不符抛 `"buffer size mismatch (native=..., source=...)"` 并回退。

### 5.3 写 saveFile 的三条路径（change-map 喂给谁）

1. **native save（B1 主路径）**：`BufferMgr.save:1066-1129` → `getSaveFile(monitor)`（:1092）→
   `doSaveNative(outFile, false, monitor)`（:1107）。`doSaveNative:1199-1251`：
   `gn_bmgr_save/saveAs` 直接写盘（:1216/:1219）→ `localOut.reloadFileState()`（:1226）→
   **managed 目标循环**（:1228-1241）：`free[]` 来自 `nativeMgr.getFreeIndexes(bm)`（:1231），
   对每个非 free id 调 `managed.nativeBufferWritten(id)`（:1238）→ 喂 changeMap（§5.1）→
   参数回推（:1248-1250）。随后 changeSet 以嵌套 DBHandle 写（:1109-1118，留 Java）、
   `saveCompleted(success)`（:1123）、`doSetSourceFile(outFile)`（:1126，见 §5.4）。
2. **Java doSave 流式（开关关 / 回退时）**：`JavaBufferMgr.doSave:1982-2052` 逐块 `outFile.put`
   → §5.1 钩子。写块判据 `id>=preSaveCnt || node.checkpoint!=0 || node.modified`（:2003）。
3. **copyFile（updateFrom / createNewVersion，编排留 Java）**：经
   `LocalManagedOutputBlockStream.writeBlock`（`LocalManagedBufferFile.java:988-1004`）触发
   `versionBufferIfNeeded` + `changeMap.bufferChanged`。B1 下 changeMap 是 Rust 门面，同样路由。

> ⚠️ **语义差异（必须验证，§8-Q5）**：路径 1 的 `nativeBufferWritten` 对**每个非 free 已分配块**
> 都置位（保守，`LocalManagedBufferFile.java:347-352` 注释声称等价「entry 表示该块须从本文件读」）；
> 路径 2 的 Java doSave 只对**写过/改过**的块置位（:2003）。两者 change-map **字节必然不同**，
> 语义是否等价（对 copyFile/恢复读块的结果一致）需专门验证，不能想当然。

### 5.4 保存 / 换源「压平 checkpoint」语义等价（逐点 file:line）

**Java 权威语义**（`JavaBufferMgr.doSetSourceFile:2054-2082`）——**save = 压平全部 undo**：
- `setMaxUndos(0)`（:2064，注释「pack all versions into baseline checkpoint」）；
- `currentCheckpointHead = null`（:2065）；restore（:2066）；
- baseline 节点 `modified=false / checkpoint=0`（:2069-2074）；
- `currentCheckpoint=0`、`hasNonUndoableChanges=false`、`recoveryMgr.clear()`（:2079-2081）。
- 调用点：`JavaBufferMgr.save` 末尾 `doSetSourceFile(outFile)`（:1913）；
  换源 `setDBVersionedSourceFile`（`JavaBufferMgr.java:1795-1830`，clearCheckpoints :1818、
  重建 IndexProvider/bufferTable :1824-1825）。

**native 对应**（`BufferMgr.doSetSourceFile:1261-1325`）：S1 ABI 无「replace source」导出，
故**在新路径上重新 open 一个全新 `Bm`**（:1273-1274）→ 尺寸校验（:1275-1279）→
失败 `corruptedState=true`，**绝不静默回退**（:1291-1295/:1299-1305）→ dispose 旧句柄（:1308-1316）
→ `nativeHandle=newHandle; sourceFile=newFile`（:1317-1318）。注释（:1253-1256）声称
「all buffers at baseline, no undo history, clean」与 Java doSetSourceFile 可观测态一致。
- native save 末尾同样 `doSetSourceFile(outFile)`（`BufferMgr.java:1126`）；
  saveAs 且 associate 时 likewise（:1177-1179）。
- 换源 native `setDBVersionedSourceFile`（`BufferMgr.java:1429-1457`）：源须 LMBF 否则
  `UnsupportedOperationException`；`lockCount==0` 否则 `IOException("Attempted checkout update
  while buffers are locked")`；clearCheckpoints→doSetSourceFile→snapshotLock→this 下 seedParameters。

**B1 等价性论断（推断，需验证）**：重新 open 得到的全新 `Bm`（全 baseline、无 undo、clean）
在**可观测态**上应等于 Java 的「压平全部 undo」。但这是**构造性等价**而非逐字段等价，
必须用 §7 的语义门禁 + 受控字节 fixture 验证（尤其 managed 源带版本/参数时）。
验证手段与残留风险见 §8-Q9。**不得**仅凭注释就认定等价（DA34 不静默回归）。

## 6. 必须逐字保留的 quirk

> 来源 FMT（权威）。下列每一项在 Rust 实现 + Java 门面中**逐字/逐序**保留；
> 任何「顺手规范化」都算回归（DA27/DA34）。

### 6.1 参数写入序（Hashtable 迭代序）

- `.gbf` 参数表写入序 = `Hashtable` 迭代序（非排序、非插入序）。Java 侧
  `LocalBufferFile.writeHeader:897-906` 按 `getParameterNames()` 迭代序写。
- L0 机制：门面把序显式喂给 Rust（`bfile.rs::set_param_order:533` /
  `gn_bfile_set_param_order`），**Rust 绝不自行推导**（`ghidra_native_db.h:220`）。
- B1：`changemap.gbf` 的 `~MF.*` 参数写入序必须对齐 `ChangeMapFile` 的 `setParameter` 调用序：
  新文件 magic→InitialVersion→IndexCnt（`ChangeMapFile.java:73-76`）→BufferId（:81）→
  TargetIdHi→TargetIdLow（:123-124）。**注意**：这是「调用序」，落盘序仍由容器参数表迭代序决定；
  实现时须以 Java 实际落盘序为准做字节 fixture 对齐（见 §8-Q6）。

### 6.2 free 链分配序（IndexProvider 栈序）

- `IndexProvider.allocateIndex()`（`db/buffers/IndexProvider.java:71-76`）：
  `freeIndexStack` 非空 → `pop()`（LIFO 栈序）；否则 `nextIndex++`。
- `allocateIndex(int)`（:84+）把跳过的 index 压栈。free 链在文件头以 `nextFree(4)` 串联，
  `-1` 结尾（`LocalBufferFile.java:82-86`，`buildFreeIndexList:912-937`）。
- B1：native `bmgr.rs::IndexProvider:179` 的分配/回收序必须与 Java 栈序一致，
  否则受控小文件字节 fixture 因分配序不同而 diff（DA27 字节级仅受控小文件）。

### 6.3 异常文案字面量（逐字，含 typo）

| 文案（逐字） | 出处 |
|---|---|
| `"Bad modification map file: " + file` | `ChangeMapFile.java:102,158` |
| `"Modification map file does not correspond to target: " + file` | `ChangeMapFile.java:108,164` |
| `"Required modification map paramater (" + msg + ") not found: " + file` | `ChangeMapFile.java:129,179`（**typo "paramater" 逐字保留**） |
| `"Failed to update file: " + file` | `ChangeMapFile.java:231` |
| `"Invalid Buffer"` | `ChainedBuffer.java:229` |
| `"File is read-only"` | `LocalManagedBufferFile.java`（put，readOnly 分支） |
| `"Saved change data file not found"`（FileNotFoundException） | `LocalManagedBufferFile.java:523` |
| `"Failed to update change data"` | `LocalManagedBufferFile.java:534` |
| `"Failed to update change data - file may be in use"` | `LocalManagedBufferFile.java:550` |
| `"File error during save"` | `LocalManagedBufferFile.java`（saveCompleted 失败分支） |
| `"Save already in progress"` | `LocalManagedBufferFile.java`（getSaveFile） |
| `"Unexpected state for check-in file"` | `LocalManagedBufferFile.java:586-595`（createNewVersion） |
| `"ERROR! Unexpected condition detected in LocalBufferFile.versionBufferIfNeeded"`（Msg.error） | `LocalManagedBufferFile.java:359-372` |
| `"Save not allowed"` / `"Corrupted BufferMgr state"` / `"Attempted save while buffers are locked"` / `"Empty buffer file must be provided"` | `BufferMgr.java:1077,1080,1083,1153` |
| `"buffer size mismatch (native=" + size + ", source=" + ... + ")"` | `BufferMgr.java:186-187`（换源版 :1277-1278 用 `manager=`） |
| `"Attempted checkout update while buffers are locked"` | `BufferMgr.java:1429-1457` |
| `"Can't save during transaction"`（AssertException） | `DBHandle.java:790` |

- Rust 侧生成这些文案经 `gn_last_error` 传回，Java 门面抛**同类型同文案**异常（§4.4）。
- `AssertException()`（`ChangeMapFile.java:115,171`）**无文案**，门面须抛无参 `AssertException`。

### 6.4 tmp + rename + .bak 回滚舞步（非原子，Windows 尤甚）

**ChangeMapFile.close**（`ChangeMapFile.java:219-251`，写模式）逐序：
1. `tmpFile = new File(file.getParentFile(), file.getName() + LocalBufferFile.TEMP_FILE_EXT)`
   （:224；`TEMP_FILE_EXT = ".tmp"`，`LocalBufferFile.java:41`）；
2. `mapFile = new LocalBufferFile(tmpFile, bufMgr.getBufferSize())`（:225）；
3. `bufMgr.saveAs(mapFile, true, null)`（:226）；
4. `bufMgr.dispose(); bufMgr = null`（:227-228）；
5. `file.delete()`（:229）；
6. `if (!tmpFile.renameTo(file)) throw new IOException("Failed to update file: " + file)`（:230-231）；
7. `catch (CancelledException e) {}` **吞掉**（:239-240）；
8. `finally`：`!success` → `mapFile.delete()` + `bufMgr.dispose()`（:242-248）。
- 读模式 close 仅 `bufMgr.dispose()`（:234-237）。`abort()`（:209-214）= dispose，不 rename。
- **非原子**：delete→rename 之间崩溃会丢文件；Windows rename 到已存在目标失败。Rust 必须
  复刻此舞步（含吞 CancelledException），**不得**擅自换成原子 replace（会改变可观测行为/文案）。

**comitSaveChangeDataFile 的 .bak 舞步**（`LocalManagedBufferFile.java:519-552`，编排留 Java，B1 不动，
但 native save 会经 `saveCompleted` 触发它，故须保证触发时序不变）：
1. `saveChangeFile == null || !exists` → `FileNotFoundException("Saved change data file not found")`（:522-523）；
2. 若旧 `cfile` 存在 → `bakFile = cfile.getName() + ".bak"`；`cfile.renameTo(bakFile)` 失败 →
   `IOException("Failed to update change data")`（:530-535）；
3. `changeFile.renameTo(cfile)` 成功 → `bakFile.delete()`（:539-543）；
4. 失败 → `bakFile.renameTo(cfile)` 回滚 + `IOException("Failed to update change data - file may be in use")`（:545-550）。

## 7. 验收（按实例三判据 + 负向验证 + 功能门禁）

> 依据 l1-design §2.1（按实例三判据 + 永久观测）、§2.2（B1 测试开关、功能门禁）、
> DA51（B1 不设 G6；语义级门禁 + 字节级 fixture，建议 2）、DA27（字节级仅受控小文件）。

### 7.1 按实例三判据（对「程序库主实例」，非进程级）

对打开周期程序库时的**主 `BufferMgr` 实例**（source=LocalManagedBufferFile），开关开时须同时满足：
1. **身份 native**：该实例 `impl == Impl.NATIVE`（`BufferMgr.java:369-370` `isNative()`）。
2. **该实例 handleCalls > 0**：该实例真实发生过 native downcall（不是只构造了句柄）。
3. **change-map 回退 WARN = 0**：开关开时不再出现
   `"L0 native BufferMgr: LocalManagedBufferFile sources are not supported ... falls back to Java"`
   （`BufferMgr.java:300-309`）。注意 §1.4 的「无崩溃恢复」WARN 是**另一条**、预期存在，不在此判据内。

**永久产品观测点（l1-design §2.1 硬要求，禁止临时探针）**：
- 现状缺口：仅有**进程级** `DOWNCALLS`（`NativeBufferMgrBackend.java:89` 注释、
  `downcallCount():600-601`、shutdown 日志 `"[L0] nativeBufferMgr downcalls="` :503），
  **无按实例 handleCalls**（grep 确认 `BufferMgr.java` 无此计数）。
- B1 须新增**永久**按实例观测：建议每实例一个 `handleCalls` 计数（在 `handle()`
  `BufferMgr.java:373` 或每次 downcall 处自增），并在 `dispose()`（`BufferMgr.java:586/:594`）
  时以 debug 级输出 `impl / sourceClass / handleCalls`。此观测点**进产品代码、长期保留**，
  供判据①②与负向验证读取；不是验收后即删的临时探针。
- 判据②的「>0」必须读**该实例**计数，不能用进程级 DOWNCALLS 顶替（DA32 教训：
  import 场景进程级 downcalls=11,140,827 但 open 周期库主实例 handleCalls=0）。

### 7.2 负向验证（关掉开关必须回 Java 且行为不变）

- 关 `ghidra.db.nativeManaged.enabled`（或不设）→ 程序库主实例 `impl=JAVA`、
  `sourceClass=LocalManagedBufferFile`、该实例 `handleCalls=0`，且出现 §7.1-③ 的回退 WARN。
- **负向验证必须「能失败」**（l1-design §2.1）：若强制回退后判据①②仍「通过」，说明观测点
  或判据写错了。验收脚本须断言「开关关 → 判据①②为假」。
- 行为不变：开关关时所有读写/save/签入/换源路径与 B1 前**逐字节/逐语义**一致
  （用同一组 Java 基线 fixture 对比，见 §7.4）。

### 7.3 功能门禁（B1 不设 G6，DA51）

- B1 只过**功能门禁**，**不设 G6**（G6 属 L1 后段，DA51 / l1-design §2.2）。
- 功能门禁建议覆盖（实现时细化为测试清单）：
  - 打开周期程序库 → 主实例 native（§7.1）→ 正常读/写/undo/redo。
  - save（含 changeSet）→ changemap.gbf 正确生成/更新，`~MF.*` 参数齐全、magic 正确。
  - 签入快路径 `createNewVersion`（`LocalManagedBufferFile.java:563-624`）与
    `updateFrom`（:1056-1108）在 native changemap 下结果与 Java 一致。
  - 换源 `setDBVersionedSourceFile`（`BufferMgr.java:1429-1457`）压平等价（§5.4）。
  - 异常路径：损坏 changemap（magic 错/target 不符/缺参数）抛对应文案（§6.3）。
  - **无崩溃恢复**限制被响亮 WARN（§1.4），且 `canRecover` 语义不变（DA34）。
- G5（save/签入/换源 kill 用例）与 G3（真实 checkout 样本）是 L1 门禁，B1 为它们铺路但不在 B1 验收内
  （l1-design §2.2；G3 是 B3 前置）。

### 7.4 fixture 策略（Java 生成；语义级门禁 + 字节级 fixture）

- **语料无 changemap 样本**：`D:\prog\github\ghidra-corpus` 只有 `db.1.gbf`，无 ver/changemap/snapshot
  （FMT）。故 fixture **由 Java 测试生成**（DA51 建议 2）：
  - `VersionFileTest.java`（171 行，`testVersionFile:49`）、
    `VersionedLocalBufferFileTest.java`（1280 行）、`BufferMgrTest.java`（877 行）
    （均在 `Ghidra/Framework/DB/src/test/java/` 对应包）。
  - 用**纯 Java 路径**（开关关）跑这些测试，dump 出 changemap.gbf / 受控小 .gbf 作为基线字节 fixture。
- **语义级门禁**（主）：native 与 Java 在「读块结果 / copyFile 选块 / save 后可观测态 / 异常文案」
  上一致。尤其 §5.3 的保守置位 vs 精确置位差异，须用「读回结果一致」而非「bitmap 字节一致」来判。
- **字节级 fixture**（辅，仅受控小文件，DA27）：对齐 `LocalBufferFileDualModeTest` 的做法，
  只在**确定性小文件**上要求 native==Java 字节一致；**不**对大程序库做字节级断言
  （G2-byte 已永久废除：Java 自 diff 27,387B > Java-vs-native 19,302B，DA27）。
- changemap.gbf 字节 fixture 的重点：`~MF.*` 参数表（含写入序 §6.1）、bitmap LSB-first、
  尾部位（§3.3）、free 链（§6.2）。ChainedBuffer 全格式另需 index/data/XOR 节点单元 fixture（§3.4）。

## 8. 风险与开放问题

> 纪律：下列均为本设计**拿不准、需协调者/用户拍板或需实现期验证**的点，不擅自发明决策。
> 标注【拍板】= 需协调者/用户定；【验证】= 实现期用测试/fixture 确认。

### 8.1 开放问题清单

- **Q1【拍板】Java `ChangeMap` 类的去留。** DA51 字面「迁 ChangeMap」，但 copyFile/updateFrom/
  createNewVersion 编排留 Java 且逐 index 调 `hasChanged`（`ChangeMap.java:98-105`）。
  若 Java `ChangeMap` 也做 FFI 门面，copyFile 全块迭代可能百万级 downcall
  （528MB 程序≈33000 块，DA42 单次 downcall≈1.26µs → 单次 copyFile≈42ms，仅签入/更新路径）。
  本设计倾向：bitmap 格式逻辑在 Rust 供 ChangeMapFile 用，Java `ChangeMap` 保留为轻量值对象。
  **边界需协调者确认**（影响 §3.2、§4.3 是否补 `gn_changemap_map_*`）。
- **Q2【拍板】Rust ChangeMapFile 容器选型**：`Bm`（复用 save_as，推荐）vs 裸 `BufferFile`（更轻、
  需自实现 tmp+rename saveAs）。见 §3.5。影响等价性风险与工作量。
- **Q3【验证】双 native 句柄协调**：程序库主 `Bm` 经路径 open 源文件
  （`BufferMgr.java:181-183`），而 `LocalManagedBufferFile` 自身文件层在 L0 文件开关下也可能有
  native 句柄。同一文件两个 native 句柄的写/读协调（谁持有写权、reload 时机）需确认不冲突。
  L0 对 plain 文件已如此运作，但 managed 源带版本/参数，须专门验证。
- **Q4【拍板+验证】ChainedBuffer 全格式工作量**：DA51 采纳全格式（L2 NodeMgr 复用），
  但 FMT 的 3 人日是按**子集**（300–400 行等价）估的；全格式约 600 行磁盘 I/O
  （index 节点链 + 索引/非索引 data + XOR）。**4–5 人日是否够需重估**（见 §9）。
- **Q5【验证】保守置位 vs 精确置位语义等价**：`nativeBufferWritten` 对每个非 free 已分配块置位
  （`LocalManagedBufferFile.java:347-352`），Java doSave 只对写过/改过块置位
  （`JavaBufferMgr.java:2003`）。bitmap 字节必然不同；须验证「读回/copyFile 选块结果」一致。
  这是 B1 最大的语义风险点。
- **Q6【验证】参数落盘序对齐**：§6.1 的 `setParameter` 调用序 ≠ 必然的落盘迭代序。
  须以 Java 实际落盘序为准做字节 fixture，确认 Rust `set_param_order` 喂的序正确。
- **Q7【拍板】开关命名 + 无崩溃恢复 WARN 文案定稿**：本文建议
  `-Dghidra.db.nativeManaged.enabled`（§2.2）与 §1.4 WARN 文案均为**建议**，最终名/文案由协调者定。
- **Q8【拍板+验证】按实例 handleCalls 观测点设计**：现无按实例计数（§7.1）。
  计数位置（`handle()` vs 每次 downcall）、dispose 日志格式、是否进产品常驻，需定方案。
  l1-design §2.1 要求永久观测，禁止临时探针。
- **Q9【验证】save 压平等价的验证手段**：native 重新 open（`BufferMgr.java:1261-1325`）vs
  Java 显式压平（`JavaBufferMgr.java:2054-2082`）是构造性等价，需设计具体断言
  （save 后 undo 深度=0、全 baseline、读回一致、受控字节 fixture）。不能仅凭注释认定（DA34）。
- **Q10【验证】bitmap indexCnt 与增长文件索引一致性**：changemap 的 `indexCnt` 在建图时固定
  （`ChangeMapFile.java:70`），`bufferChanged` 对 `index>=indexCnt` 直接 return（:259-260）。
  native save 后若文件新增块（index 超出 indexCnt），changemap 不追踪——须确认这与 Java 行为一致
  （新块由 `hasChanged` 越界→true 兜底，`ChangeMap.java:98-105`），且 copyFile 仍正确拷新块。

### 8.2 其它风险（非开放问题，实现期注意）

- **跨界读性能**：native save 期间 `versionOutFile.putOldBuffer` 经 Java `get` 读旧块
  （FLOW 选项 1），次数≈本轮修改块数，未实测；B1 留 Java（B3 才迁 VersionFile），需关注但不阻塞。
- **tmp+rename 非原子**（§6.4）：Windows 崩溃窗口丢文件风险与 Java 相同；B1 不改进（改进=改行为）。
- **整实例回退纪律**（l1-design §3）：不得按方法/按层混用 native/Java；闸门只在构造期定一次。
- **远程路径**（DA51 (b)）：B1 不碰；`ManagedBufferFileAdapter` 非 LocalBufferFile 天然回退，
  须确认 §2 改动不意外影响远程判定。
- **DLL 不可复现**（DA27）：28B PE TimeDateStamp 差异；字节级验收不对 DLL 做断言，build-id 校验序不变。

## 9. 人日复核（对照 cost-estimate B1 = 4–5 人日）

> 对照 `docs/programdb/design/l1-step1-cost-estimate.md` §5 表、§6 选项 A（≈4–5）、§8 DA51（B1=4–5）。
> 口径：§5 各块人日**已含每块对拍测试**；**+30–50% 验证预算是追加项**（全门禁重跑/取证，§5 口径），
> 不在 B1 的 4–5 之内，本文不重复计入。

### 9.1 本设计分解

| 工作块 | 人日 | 依据 / 对应节 |
|---|---|---|
| ChangeMap 内存 bitmap（Rust + 门面处置 + 对拍） | 0.5 | cost-estimate §5；§3.2（Q1 影响门面量） |
| ChangeMapFile（Rust `~MF.*` + spare bits + tmp+rename close + 门面 + 对拍） | 1.0–1.5 | §3.3、§4、§5.1、§6.4 |
| ChainedBuffer **子集**（ChangeMapFile 实际用到的 getId/getByte/putByte/length/get/put） | 1.5–2.0 | cost-estimate §5「+ChainedBuffer 子集 ~300–400 行当量」 |
| 资格闸门放开 + 测试开关 + 参数/freeList 播种验证 | 0.5 | §2、§5.2 |
| 按实例 handleCalls 永久观测点 | 0.25–0.5 | §7.1（Q8） |
| 语义门禁 + 受控字节 fixture + 负向验证（B1 范围内） | 0.5–0.75 | §7（每块对拍已含，此处为跨块集成） |
| **小计（ChainedBuffer 按子集）** | **≈4.25–5.25** | |

### 9.2 与 4–5 人日是否吻合

- **若 ChainedBuffer 按子集**：小计 ≈4.25–5.25，**与 4–5 基本吻合**（上限略超）。
- **关键张力（必须上报，Q4）**：cost-estimate §5 的 3 人日明确是「ChangeMapFile **+ ChainedBuffer
  子集**」；但 §7 建议 1（DA51 已采纳）要求 **ChainedBuffer 全格式**（node 8/9 + XOR，L2 NodeMgr 复用）。
  全格式约 600 行磁盘 I/O，比子集（300–400 行当量）多 ~1–1.5 人日。
  **若 B1 必须完整实现全格式所有节点操作**，B1 实际 ≈ **5.5–6 人日，超出 4–5**。
- **结论（DA52 已拍板）**：按 DA51 原意——**按全格式设计**（数据结构/节点布局/元数据不留返工坑），**B1 只实现 ChangeMapFile exercised 的操作 + 全格式读写骨架**，其余节点操作（index 节点链增长、data 节点分配等）**留 L2**。B1 守住 4–5 人日；若日后要求 B1 完整实现全格式，须回来修订 DA51 的 4–5 数字。原「不擅自选边」的开放状态已关闭。





### 9.3 复核判定

- **吻合（有条件）**：在「ChainedBuffer 按子集实现 / 全格式仅设计到位」口径下，本设计分解 ≈4.25–5.25，
  与 cost-estimate B1=4–5 吻合。
- **不吻合风险**：若「全格式 = B1 完整实现」，则 +1–1.5 人日，需修订预算（Q4）。
- 无论哪种口径，**+30–50% 验证追加预算**（DA51）独立于 B1 块内人日，另行计列。
