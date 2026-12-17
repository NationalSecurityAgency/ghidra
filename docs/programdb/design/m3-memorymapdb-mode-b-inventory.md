# M3 只读盘点与设计：MemoryMapDB（Mode B 前置）

- 基线：`287108da`（产品树已切到 MemoryBlockDB Mode B），`docs/programdb/proxy/manifest/ls1-memory-v1.json`（manifest sha `f96af10d…`），proxygen/1.0.0（含 M2 扩展：plan `constructors`、super 投影、`--verify-classes --plan --type-map`）。
- 本轮性质：**只读盘点 + 设计**。产品代码未改；本轮唯一的代码改动是 `MemoryBlockSerializationTest` 的刻画化（mem 套件 147/0/0/0）。
- 证据来源：`javap -p`（`build/classes/java/main`）、manifest JSON、源码 grep、Python 块扫描；命令见文末。

## 1. 类型形态

| 项 | 值 |
|---|---|
| 声明 | `public class MemoryMapDB implements Memory, ProgramDBModule` |
| 父类 | `java.lang.Object` |
| 类级泛型签名 | 无 |
| 子类 | 无（`grep 'extends MemoryMapDB'` 的 4 处均为 `extends MemoryMapDBAdapter*`） |
| `Serializable` | 未实现（与 `MemoryBlock` 不同，无序列化话题） |
| 包 | `ghidra.program.database.mem` |

## 2. 成员面（manifest 口径：public/protected）

| 类别 | 数量 | 说明 |
|---|---|---|
| 构造器 | 1 | `public (DBHandle, AddressMapDB, OpenMode, boolean, Lock, TaskMonitor) throws IOException, VersionException` |
| 方法 | 94 | 92 实例 + 2 `public static`；其中 `final` ×1、`synchronized` ×1、bridge/synthetic ×1 |
| 字段 | 0 | 清单里没有 public/protected 字段（与 MemoryBlockDB 的 2 个 protected 字段不同） |
| 嵌套类型成员 | 0 | manifest 无 `NESTED` 成员，生成器 `nested()` 分支不会被触发 |

**面内静态方法（新情况）**：

```
public static long getMemFallbackWarnings();
public static void resetMemFallbackWarnings();
```

M2 的 46 个成员里没有 public static；这两个方法不能走「handle + helper 实例方法」的既有通路，见 B1。

## 3. 非面成员（Base 侧要接住的）

- **构造器**：`MemoryMapDB(DBHandle, AddressMapDB, boolean, Lock)`（包可见，「for testing」），15 处测试直接调用。
- **包可见方法 30 个**：`init(MemoryMapDBAdapter, FileBytesAdapter)`、`fileBytesModified(FileBytes)`、`refreshFileBytesAfterNativeWrite`、`getMemoryAddressSetViews()`、`getBlockDB`、`getBlockById`、`setMappedOracleForTests`/`isMappedOracleForTests`、native 计数器的 get/reset（`getNativeCrossReads`/`resetNativeCrossReads` 等）、`runStructure`、`blockExecuteChanged`、`dbError`、`getAddressFactory`、`getAddressMap`、`pushNativeAddrIndex` 等。
- **private 方法 45 个**（`checkBlock*`、`fire*`、`initializeBlocks`、`buildFullMemoryAddressSetView`、`ensureNativeReadImages`、`resolveBlockNative` 等）。
- **字段 28 个：14 实例 + 14 静态**。实例字段全部 private，**唯一例外**是包可见的 `Lock lock;`；静态字段含 5 个计数器、`nativeView`、oracle 开关、`BIG/LITTLE_ENDIAN`、private 的 `NoBlock` 等。静态方法 16 个（get/reset 计数器、oracle 开关、`getNativeView` 等），合计 30 个静态成员。
- **嵌套类 3 个**：
  - `MemoryMapDB$MemoryAddressSetViews`：**非静态内部类**（有 `this$0`，包可见）；
  - `MemoryMapDB$1`：方法内匿名 `InputStream`（包可见）；
  - `MemoryMapDB$NativeBlockLookup`：包可见 `final` 静态嵌套类。
  - 公开/受保护签名引用嵌套类型的数量：**0**（`grep '^  public.*MemoryMapDB\$'` 为空）。

## 4. 构造器与生命周期

公开构造器（[MemoryMapDB.java#L149](file:///workspace/ghidra-y616v1ci/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java#L149-L173)）：

```
checkRetiredNativeMemSwitch();
this.addrMap = addrMap; this.lock = lock; defaultEndian = ...; dbHandle = handle;
adapter = MemoryMapDBAdapter.getAdapter(handle, openMode, this, monitor);   // this 外泄
fileBytesAdapter = FileBytesAdapter.getAdapter(handle, openMode, monitor);
fileBytesAdapter.memMap = this;
initializeBlocks();                    // blocks = adapter.getMemoryBlocks(); addrMap.memoryMapChanged(this)
allAddrSet = buildFullMemoryAddressSetView();   // 只遍历 blocks，无公开自调用
requireNativeMemRuntime();
```

- 4 参测试构造器不建 adapter，测试随后调用包可见 `init(adapter, bytesAdapter)`；`init` 内部调 `pushNativeAddrIndex()`。
- `setDomainObject(ProgramDB)`（`@Override`，面成员）设置 `program` 并 `reloadAll()`；`domainObjectReady(OpenMode,int,TaskMonitor)`（面成员）在 UPGRADE 时补 key。
- **构造期间没有公开方法自调用**（已核对 `initializeBlocks`、`buildFullMemoryAddressSetView`、`pushNativeAddrIndex`），但有两次 `this` 外泄：`getAdapter(..., this, ...)` 与 `memoryMapChanged(this)`。

## 5. 调用点与协作者

| 项 | 数量/说明 |
|---|---|
| 构造调用点 | **16**：1 个产品点（`ProgramDB:1887`，6 参公开构造器）+ **15 个测试点全部用 4 参包构造器** |
| 引用 `MemoryMapDB` 的源文件 | 44（含测试） |
| 包成员跨界使用（示例） | `MemoryBlockDBBase` 调 `authorityMemMap.lock.write()`（8+ 处）与 `getMemoryAddressSetViews()`；测试调 `init(...)`、`setMappedOracleForTests(...)`、native 计数器 |
| 事件回调 | `fireBlockAdded/Changed/Removed/Moved/Split/Joined/BlocksJoined/...` 把 shell 交给 `program` 的监听器；监听器再调公开方法会多一跳 wire（与 M2 同型） |

**自调用（Base 内部必须改为 `*Body` 的调用点）**：块扫描得到 **35 处 / 12 个方法名**（M2 是 13 处）：

```
getBytes 14, setBytes 7, getBlocks 4, getBlock 2,
createInitializedBlock 1, getLoadedAndInitializedAddressSet 1,
getAllInitializedAddressSet 1, getShorts 1, getInts 1, getLongs 1,
getAddressRanges 1, getNumAddresses 1
```

漏改的直观后果是编译失败（Base 里不存在原名方法），不是静默成环——与 M2 相同的安全属性。

## 6. 与已验证机制（MemoryBlockDB Mode B）的差异

| 维度 | MemoryBlockDB（已验证） | MemoryMapDB |
|---|---|---|
| 面成员 | 46（2 字段 + 44 方法） | 95（1 构造器 + 94 方法，0 字段） |
| 面内静态方法 | 0 | **2**（`getMemFallbackWarnings`/`resetMemFallbackWarnings`） |
| 构造器 | 1 个包构造器，9 处调用点 | **2 个**：6 参 public + 4 参包可见；16 处调用点 |
| 接口 | `MemoryBlock` | `Memory`（60 方法，4 个 default）+ `ProgramDBModule`（`deleteAddressRange`/`moveAddressRange` + `DomainObjectDbModule` 的 `setDomainObject`/`domainObjectReady`/`invalidateCache`） |
| 修饰符 | 0 `final` / 0 `synchronized` | 1 `final` / 1 `synchronized` |
| 嵌套类 | 0 | **3**（1 内部类、1 匿名、1 静态嵌套） |
| 自调用 | 13 | **35** |
| 面字段 | 2 个 protected（壳声明 + 镜像） | 0 个（`lock` 是包字段，留 Base） |
| 协作者 | 9 个构造点 + mem 包内 | 16 个构造点 + 44 个文件 |
| 序列化 | 名义 `Serializable`、实际不可写（已刻画） | 不适用 |

## 7. 阻断清单

> 每条给「现状 / 影响 / 现有工具是否覆盖 / 最小设计」。M3 实施前需要逐条勾掉。

**B1 面内 public static（2 个）**
- 现状：`getMemFallbackWarnings()`/`resetMemFallbackWarnings()` 是公开静态，读取/清零进程级计数器。
- 影响：不能传 handle；现有手写 helper 的「handle + 实例转发」模式不适用。
- 工具：`JavaBackend` 的 wire 对 static 已经不拼 handle（`return helper.name(args)`），shell 侧可用；缺的是 helper 的静态形态与 selftest 用例。
- 最小设计：helper 增加无 handle 静态方法 → `MemoryMapDBBase.getMemFallbackWarningsBody()`；plan 路由仍为 `wire`；C1 用 `*Body` 保证不同名。需补 selftest 正例（static wire）与负例（static 配 `unsupported`/签名不符）。

**B2 35 处自调用**
- 影响：任何一处保留原名都会在 Base 里「找不到符号」；`this.` 限定调用同样要改。
- 最小设计：按名统一改 `*Body`（`getBytes`/`setBytes`/`getBlocks`/`getBlock` 等 12 个名字），逐名 review；编译失败即漏改。

**B3 两个构造器（含包可见）**
- 现状：15 个测试点用 4 参包构造器；**构造器不被继承**，壳必须自己声明。
- 影响：只声明 6 参公开构造器会让 15 个测试点编译失败。
- 工具：M2 已把构造器纳入 plan（access/route/parameters，`delegate`）并做全量字节码校验；4 参构造器不在 manifest，但全量扫描能校验。
- 最小设计：plan `constructors` 两条：6 参 `public`、4 参 `package`，均 `delegate`；Base 保留同描述符构造器；壳由生成器声明 `super(...)`。

**B4 构造期 `this` 外泄**
- 现状：`getAdapter(..., this, ...)`、`memoryMapChanged(this)`，以及 `initializeBlocks()` 期间创建 `MemoryBlockDB` 并写入 `memMap = this`（壳）。
- 影响：若 Base 构造器在设置 handle 之前被回调，wire 会拿到未初始化的句柄。
- 最小设计：Base 构造器**第一行**创建 handle；构造期只调用 `*Body`/private；保持现有「构造期无公开自调用」不变（本次已核对）。

**B5 嵌套类型归属**
- 现状：`MemoryAddressSetViews` 是非静态内部类（`this$0`），`$1` 是匿名类，`NativeBlockLookup` 是静态嵌套类；均包可见/私有，公开签名引用数 0。
- 影响：若随方法体迁入 Base，二进制名变为 `MemoryMapDBBase$...`；包方法 `getMemoryAddressSetViews()` 的返回类型描述符随之变化。
- 工具：manifest 不含这些类型（非 public/protected），生成器不会为它们生成壳内嵌套类，也不做嵌套校验。
- 最小设计：嵌套类整体留在 Base；`MemoryBlockDBBase` 对 `getMemoryAddressSetViews()` 的调用只忽略返回值（已核对），源码层不受影响。需在验收里加一条「无公开/受保护签名引用 `MemoryMapDB$*`」的扫描。

**B6 包成员与 `lock` 字段**
- 现状：30 个包方法、1 个包构造器、1 个包字段 `lock`；`MemoryBlockDBBase` 直接写 `authorityMemMap.lock.write()`。
- 影响：Base 拆分后这些成员由壳继承；同包内通过壳引用访问继承成员在 Java 里合法，但需要整模块编译证明。
- 先例：M2 的 `getID/refresh/getMappedBlocks/...` 包方法已用同样方式通过。
- 最小设计：成员全部留 Base（包可见），壳不重复声明；验收加「`lock` 经壳访问」的编译点（mem 套件本身覆盖）。

**B7 静态状态与测试钩子（30 个静态成员）**
- 现状：计数器、`nativeView`、oracle 开关、`NoBlock`、`BIG/LITTLE_ENDIAN` 都是静态，且被测试按 `MemoryMapDB.xxx()` 调用。
- 影响：静态成员可被继承，按子类名访问合法；但需要确认没有反射式 `getDeclaredField`。
- 先例：M2 的 native 计数器（`MemoryBlockDB.getNativeServedReads()`）切壳后 146 条测试全绿，证明该模式可行。
- 最小设计：静态成员留 Base；壳不声明；新增一条 `javap`/grep 检查确认测试无 `getDeclared*` 依赖。

**B8 两个接口与生命周期**
- 现状：`Memory`（60 方法，4 default）+ `ProgramDBModule`；`setDomainObject`/`domainObjectReady` 由 `ProgramDB` 在打开流程中调用。
- 影响：`@Override` 只能对可达父类型成员输出（M2 已实现）；default 方法若未被类覆盖则不进 manifest，壳直接从接口继承，无需 wire。
- 最小设计：沿用 M2 的 `overriddenKeys` 逻辑；生命周期方法按普通 wire 路由；`setDomainObject` 在壳构造完成后调用（`ProgramDB` 现有顺序），无需特殊处理。

**B9 `synchronized`/`final` 修饰符**
- 现状：各 1 个面方法。
- 影响：`synchronized` 壳方法锁的是壳对象（与 Base 内部 `synchronized(this)` 同一监视器，可重入）；`final` 壳方法不可被覆盖。
- 最小设计：壳按 manifest 修饰符原样输出（生成器已按 `javaModifiers` 输出）；验收用 `javap` 核对 flags。

**B10 类型表**
- 现状：M3 需要 35 个描述符类型；现有 `ls1-memory-v1.json` 缺 **18** 个：

```
Ldb/DBHandle;                         Lghidra/framework/data/DomainObjectAdapterDB;
Lghidra/framework/data/OpenMode;      Lghidra/program/database/ProgramDB;
Lghidra/program/database/map/AddressMapDB;
Lghidra/program/database/mem/AddressSourceInfo;
Lghidra/program/database/mem/ByteMappingScheme;
Lghidra/program/database/mem/FileBytes;
Lghidra/program/model/address/AddressIterator;
Lghidra/program/model/address/AddressRangeIterator;
Lghidra/program/model/address/AddressSet;
Lghidra/program/model/address/AddressSetView;
Lghidra/program/model/lang/Language;
Lghidra/program/model/listing/Program;
Lghidra/util/Lock;                    Lghidra/util/task/TaskMonitor;
Ljava/lang/Object;                    Ljava/util/Iterator;
```

- 影响：缺一项即 `E_TYPE_UNMAPPED`，属失败关闭。
- 最小设计：新增 `docs/programdb/proxy/typemap/ls1-memory-map-v1.json`（或扩展现有表），只为 M3 面成员补齐。

**B11 验证与规模**
- 现状：面 95 vs M2 的 46；协作者 44 个文件；自调用 35。
- 影响：生成/校验成本上升，但机制同型：`--check`×2、`--verify-classes --delta --plan --type-map`（super 投影到 Base、C1、base 可见性）。
- 最小设计：沿用 M2 门禁，追加三条：Base 零 public/protected、无公开签名引用 `MemoryMapDB$*`、静态 wire 用例。

**B12 包可见性的可证明性**
- 现状：manifest 只覆盖 public/protected；「31 个包方法 + `lock` 是否都能经壳访问」无法由清单单独证明。
- 最小设计：以「全模块 `compileJava` + mem 套件 + 44 个协作者文件重编译」作为证据；不引入额外工具。

## 8. 最小实施设计（下一轮，不在本轮执行）

1. **工具层**（先自检绿）：helper 静态转发 + selftest（static 正例、签名不符负例、package 构造器正例/漂移负例）。
2. **plan**：`MemoryMapDB` 置 `mode=proxy`；`base=ghidra.program.database.mem.MemoryMapDBBase`、`helper=ghidra.program.database.mem.MemoryMapDBWire`、`handle=MemoryMapHandle`；94 条路由（92 实例 + 2 静态 `wire`）；`constructors` 两条（6 参 public、4 参 package，均 `delegate`）。
3. **类型表**：补齐 B10 的 18 项。
4. **Base**：原 94 个方法体迁入并改名 `*Body`（包可见）；35 处自调用改 `*Body`；构造器首行建 handle；嵌套类留在 Base；`lock` 与包方法留在 Base。
5. **壳**：生成 94 个 wire（含 2 个静态）+ 2 个构造器；`handle` 由 Base 持有，helper 只接收 `MemoryMapHandle`（内含 Base 引用），不接受壳。
6. **切产品类**：`MemoryMapDB` 壳 + Base + Handle + Wire 进 `src/main`；16 个构造点零改动（4 参包构造器由壳声明）。
7. **门禁**：proxygen selftest 全绿；`--check`×2 一致；`--verify-classes --delta --plan --type-map` drift=0；mem 套件 147/0/0/0；`javap` Base 零 public/protected；静态计数器仍按 `MemoryMapDB.*` 可调；混合块/mapped/FileBytes 行为不变。

**Handle 形态**：`MemoryMapHandle` 只需要 `base()`（无 blockId/map 语义），不复用 `MemoryBlockHandle`，避免把块级语义带进 map。

## 9. 未决问题（实施前需确认）

1. 静态面方法走 helper 静态转发，还是允许壳直接调 `Base.*Body`（前者保持「壳只调 helper」的单一形态，推荐）。
2. 4 参包构造器是否也进 `--check` 的确定性输出（应在，生成器已支持 package 访问）。
3. `getMemoryAddressSetViews()` 的返回类型改为 `MemoryMapDBBase$MemoryAddressSetViews` 是否可接受（源码层无引用，仅二进制名变化）。
4. `synchronized` 面方法切壳后锁对象仍是同一个 `this`（壳），但监视器归属从原类变为壳类——语义等价，需在验收里显式记录。
5. 是否把 `MemoryMapDB` 的 44 个协作者文件纳入「重编译即证据」的清单（建议按包 + 关键类列举）。

## 10. 本轮未做

- 未改产品代码；未生成 `MemoryMapDB` 的 proxy/Base/壳；未改 plan/type-map；未提交。
- M3 实施、M4、内核改动均未触碰。

## 附：证据命令（只读）

```
/tmp/tools/jdk-25.0.5.1+2/bin/javap -p -classpath Ghidra/Framework/SoftwareModeling/build/classes/java/main ghidra.program.database.mem.MemoryMapDB
python3  # 解析 manifest 成员/构造器/字段计数；描述符类型集合与 type-map 差集；块扫描自调用
grep -rn 'new MemoryMapDB(' --include=*.java Ghidra/Framework/SoftwareModeling/src
grep -rn 'extends MemoryMapDB' --include=*.java Ghidra
grep -E '^  public.*MemoryMapDB\$' /tmp/mapdb.txt
```
