# M4：`MemoryMapDBAdapterV3` Mode B 只读盘点与设计

- 状态：只读盘点，**未改产品代码、未生成产品 proxy、未提交**
- 依赖基线：M2（`MemoryBlockDB`）与 M3（`MemoryMapDB`）已切产品，mem 套件 147/0
- 对象：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDBAdapterV3.java`（586 行）

## 0. 结论摘要

1. **继承链与任务描述不同**：`MemoryMapDBAdapterV3` 直接继承 `MemoryMapDBAdapter`，**不是** V3 → V2。`MemoryMapDBAdapterV2` 是 V3 的兄弟类（同样直接继承 `MemoryMapDBAdapter`）；V0/V1 是另一条支线。M4 没有多级 Base 问题。
2. 面极小：清单只有 **4 个成员**（1 个 public 构造器 + 3 个 protected 方法），其余 **35 个方法**、**32 个字段**都不进清单。
3. **没有 protected 字段**，V3 与 `MemoryMapDBAdapter` 都没有实例字段被 peer 读取；跨类共享的只有包可见静态常量/`Schema`。
4. **C8 的 mapped 创建路径可以原样保留在 Base**：`MemoryBlockDB` 与各 `SubMemoryBlock` 的构造器参数类型都是 `MemoryMapDBAdapter`（不是 V3），所以 Base 里的 `this` **不需要任何强转**——这是与 M3 最大的差异（M3 需要 `(MemoryMapDB) this`）。
5. 主要新阻断只有三个：**Base 必须是 abstract**、**plan.base 必须指向插入的 Base（不能指向 Adapter，否则 C1 会命中 3 个 protected override）**、**类型表缺 `MemoryBlockDB`/`SubMemoryBlock` 两项**。
6. `MemoryMapDBAdapter` 的静态初始化引用 `MemoryMapDBAdapterV3.V3_BLOCK_SCHEMA` / `V3_SUB_BLOCK_SCHEMA`，Mode B 下这两个字段在 Base；源码编译靠继承解析、运行期 `getstatic` 走父类解析，需在 staging 编译显式验证。

## 1. 面成员盘点（清单口径）

| 项 | 数量 | 明细 |
|---|---|---|
| 构造器 | 1 | `public (Ldb/DBHandle;Lghidra/program/database/mem/MemoryMapDB;JZ)V` |
| 方法 | 3 | `protected createBlock(String, Address, long, int, List<SubMemoryBlock>)`；`protected createFileBytesBlock(String, Address, long, FileBytes, long, int)`；`protected updateSubBlockRecord(DBRecord)` |
| 字段 | 0 | 无 public/protected 字段 |
| 嵌套 | 0 | 无内部类/枚举/record |
| bridge | 0 | —— |
| 泛型签名 | 1 | `createBlock` 的 `List<SubMemoryBlock>` |

`--verify-classes` 对 V3 只需比对这 4 项，面漂移风险很低；风险集中在继承/编译。

## 2. 非面成员盘点（Mode B 全部留在 Base）

| 类别 | 数量 | 代表 |
|---|---|---|
| 包可见 `@Override` | 18 | `deleteTable`、`refreshMemory`、`getMemoryBlocks`、`createInitializedBlock`（InputStream / DBBuffer 两个）、`createBlock(MemoryBlockType,…)`、`deleteMemoryBlock`、`deleteSubBlock`、`updateBlockRecord`、`getBuffer`、`getMemoryMap`、`createSubBlockRecord`、`createBuffer(int,byte)`、`nativeBlocksTableHandle`、`nativeSubsTableHandle`、`nativeSubBlockTableRoot`、`nextNativeBlockKey`、`nextNativeSubKey` |
| 包可见具体方法 | 3 | `createUninitializedBlock`、`createBitMappedBlock`、`createByteMappedBlock` |
| private 方法 | 13 | `cacheNewBlock`、`removeCachedBlock`、`createMappedBlock`、`nativeRowCodec`、`verifyBlockRow`、`verifySubBlockRow`、`createMemoryBlockRecord`、`getSubBlockMap`、`getSegment`、`updateAddressMapForAllAddresses`、`createSubBlock`、`createBufferSubBlock`、`createBuffer(long,InputStream)` |
| 字段 | 32 | 3 个 private static final（`V3_VERSION`/两个表名）；13 个包可见 `static final int V3_*_COL`；5 个包可见 `static final byte V3_SUB_TYPE_*`；2 个包可见 `static Schema`（`V3_BLOCK_SCHEMA`/`V3_SUB_BLOCK_SCHEMA`）；2 个包可见 `static final String[]`（两张表的列名）；7 个 private 实例字段（`handle`、`memBlockTable`、`subBlockTable`、`memMap`、`addrMap`、`memoryBlocks`、`maxSubBlockSize`） |
| 方法合计 | 38 | 1 构造器 + 3 protected + 21 包可见 + 13 private |
| 静态方法 | 0 | —— |
| 嵌套 | 0 | —— |
| 包构造器 | 0 | 只有 public 4 参构造器 |

自调用：3 个面方法在 V3 内部**没有调用者**；内部调用都落在包/private 方法之间（`createBlock` → `createBitMappedBlock`/`createByteMappedBlock`/`createInitializedBlock`/`createUninitializedBlock`，`createMappedBlock` → `updateAddressMapForAllAddresses`/`createMemoryBlockRecord`/`createSubBlockRecord`/`cacheNewBlock` 等）。因此 **不需要 M2/M3 式的自调用改名**，只需把 3 个面方法声明改成 `*Body`。

## 3. 继承链与类型层次

实际层次（源码与清单 `super` 一致）：

```
MemoryMapDBAdapterV3 (public)  →  MemoryMapDBAdapter (package, abstract)
MemoryMapDBAdapterV2 (package) →  MemoryMapDBAdapter          // V3 的兄弟，不是父类
MemoryMapDBAdapterV1 (package) →  MemoryMapDBAdapterV0 (package) → MemoryMapDBAdapter
```

`MemoryMapDBAdapter`：
- `abstract class`，**无字段、无显式构造器**（隐式 `super()`）；
- 17 个抽象方法：14 个包可见 + 3 个 protected（正是 V3 的 3 个面方法）；
- 静态初始化引用 V3 的静态字段：`static Schema BLOCK_SCHEMA = MemoryMapDBAdapterV3.V3_BLOCK_SCHEMA;`（`SUB_BLOCK_SCHEMA` 同理），另有 `NAME_COL` 等常量委托。

Mode B 的层次设计：

```
MemoryMapDBAdapterV3Base (package, abstract)  extends MemoryMapDBAdapter
    └─ 18 个包 @Override + 3 个包具体 + 13 个 private + 30 个字段
    └─ 3 个面方法改名 *Body（包可见）
MemoryMapDBAdapterV3 (public, 生成壳)  extends MemoryMapDBAdapterV3Base
    └─ public 4 参构造器（delegate）+ 3 个 protected 方法（wire）
```

- 壳仍是 `MemoryMapDBAdapter` 的子类，`instanceof`/工厂返回类型/测试强转语义不变。
- Base 不实现 3 个 protected 抽象方法（它们由壳实现），所以 **Base 必须声明为 `abstract`**；壳实现后是具体类。
- Base 包可见、零 public/protected，满足 Mode B 可见性门禁。

## 4. 构造器语义

- V3 只有 1 个 public 构造器：`(DBHandle, MemoryMapDB, long maxSubBlockSize, boolean create)`；不显式调用 `super(...)`，走 Adapter 的隐式无参构造器。
- 生成壳：`public MemoryMapDBAdapterV3(...) { super(handle, memMap, maxSubBlockSize, create); }`。
- Base：同描述符的**包可见**构造器，体内保留原构造器体（按 `create` 建表/取表 + 字段赋值），首行建句柄 `this.handle = new MemoryMapAdapterHandle(this);`（helper 只拿句柄，不拿壳）。
- 调用点（5 处，**零改动**）：
  - `MemoryMapDBAdapter.getAdapter` 内 3 处 `new MemoryMapDBAdapterV3(...)`（CREATE / 非 CREATE / 升级）；
  - 测试 2 处：`MemoryMapAddressSetViewNativeTest`、`MemBlockDBTest`。
- 构造期没有 `this` 外泄：构造器只调用 `memMap.getAddressMap()` 与 `handle` 的建表/取表，不把 `this` 传给协作者。

## 5. 包/保护成员与 peer 读取

`protected` 实例字段：**无**。V3 的字段全部 private；Adapter 无字段。因此不存在“peer 直接读 Base 字段”的问题。

peer 通过**方法**访问 V3（Mode B 后由壳继承 Base 提供）：
- `MemoryBlockDB` / `SubMemoryBlock` 子类：`createSubBlockRecord`、`updateSubBlockRecord`、`deleteSubBlock`、`getBuffer`、`nextNativeSubKey` 等；
- `MemoryMapDBBase`：`createInitializedBlock`、`createBlock(MemoryBlockType,…)`、`createFileBytesBlock`、`getMemoryBlocks`、`refreshMemory`、`deleteMemoryBlock`、`nativeBlocksTableHandle`、`nativeSubsTableHandle`、`nativeSubBlockTableRoot`、`nextNativeBlockKey`；
- 测试：`createSubBlockRecord`、`MemoryMapDBAdapter.SUB_TYPE_*` 常量等。

这些调用在**源码编译**期通过继承解析、在**运行期**通过 `invokevirtual` 的父类解析命中 Base；对象仍是壳实例。

## 6. 静态成员

- `static final int/byte` 常量会在编译期内联，值不变；
- `V3_BLOCK_SCHEMA` / `V3_SUB_BLOCK_SCHEMA` 是**非 final** `static Schema`，peer 以 `getstatic MemoryMapDBAdapterV3.V3_BLOCK_SCHEMA` 访问：
  - 源码编译：字段从 Base 继承（同包可见），`MemoryMapDBAdapter` 的静态初始化可编译；
  - 运行期：`getstatic` 解析沿父类找到 Base 的字段；
  - 类初始化：加载 Adapter 的 `<clinit>` 触发壳/Base 的 `<clinit>`，Base 初始化两个 Schema（不反向引用 Adapter 常量），无环。
- 风险点：生成壳本身**不声明**这些字段；staging 编译必须把 Base 与壳一起编译，否则 `MemoryMapDBAdapter` 的静态初始化会找不到字段。

## 7. C8 mapped 创建路径

当前源码（C8 已合入）路径：

```
MemoryMapDB.createBlock(BIT_MAPPED/BYTE_MAPPED)      [M3 壳 wire → MemoryMapDBBase]
  → adapter.createBlock(MemoryBlockType,…)           [包方法，Base]
  → createBitMappedBlock / createByteMappedBlock     [包方法，Base]
  → createMappedBlock(type,…)                        [private，Base]
       updateAddressMapForAllAddresses(start, length) // 映射块自身区间先登记
       createMemoryBlockRecord(...)                   // NativeMemoryView.encodeBlockRowV3
       addrMap.getKey(mappedAddress, true)            // encoded 源地址
       createSubBlockRecord(..., type, scheme, encoded)
       memBlockTable.putRecord(blockRecord)
       new MemoryBlockDB(this, blockRecord, subBlocks)
       cacheNewBlock(newBlock)
```

- 关键点：`new MemoryBlockDB(this, …)` 与 `new BitMappedSubMemoryBlock(this, …)` 的参数类型是 `MemoryMapDBAdapter`（不是 V3），Base 的 `this` 直接可用，**无需强转**；运行期 `this` 就是壳实例，`SubMemoryBlock.adapter` 字段也持有壳，后续 `adapter.createSubBlockRecord`/`updateSubBlockRecord` 的虚分派命中 Base/壳。
- 因此 C8 的建块行写、Address Map 预登记、bit/byte 委托、源地址编码全部原样留在 Base；Mode B 不改变 mapped 创建行为。
- 读路径不受影响（`SubMemoryBlock` 子类自己的 `getByte/getBytes` 逻辑），M4 只动 adapter 的创建/刷新/删除。

## 8. 与 M2/M3 已验证机制的差异

| 维度 | M2 `MemoryBlockDB` | M3 `MemoryMapDB` | M4 `MemoryMapDBAdapterV3` |
|---|---|---|---|
| 面成员 | 46 | 108 | **4** |
| 构造器 | 1 包构造器 | 2（public 6 参 + 包 4 参） | **1 public 4 参** |
| 包成员 | 少量 | 30 方法 + `lock` 字段 | **18+3 方法，无字段** |
| 静态面成员 | 0 | 2 | 0（静态字段都不进面） |
| 自调用改名 | 13 处 | 35 处 | **0 处** |
| `this` 强转 | 有（`(MemoryBlockDB) this`） | 有（`(MemoryMapDB) this`） | **无**（协作者参数是 Adapter） |
| 嵌套类型 | 无 | 3（内部/匿名/静态） | **无** |
| Base 抽象 | 具体 | 具体 | **必须 abstract** |
| 真实父类 | `Object` | `Object` | **`MemoryMapDBAdapter`（抽象、包可见）** |
| plan.base | 插入 Base | 插入 Base | 插入 Base（不能是 Adapter） |
| 类型表缺口 | —— | +19 | **+2**（`MemoryBlockDB`、`SubMemoryBlock`） |
| 静态初始化耦合 | 无 | 无 | **Adapter `<clinit>` 引用 V3 的 Schema 字段** |

## 9. 阻断点与最小方案

| # | 阻断 | 影响 | 最小方案 | 验收 |
|---|---|---|---|---|
| B1 | Base 未实现 3 个 protected 抽象方法 | 壳是具体类、Base 不能是具体类 | Base 声明为 `abstract class` | staging `javac` 通过；`javap` Base 无 public/protected |
| B2 | plan.base 若指向 `MemoryMapDBAdapter`，C1 会命中 3 个同名同描述符的 protected override | `E_BASE_MEMBER_OVERLAP` | plan.base 指向插入的 `MemoryMapDBAdapterV3Base`；manifest 的 `super` 由 `--plan` 投影到 plan.base（沿用 M2/M3 口径） | `--verify-classes` drift=0 |
| B3 | 类型表缺 `Lghidra/program/database/mem/MemoryBlockDB;`、`Lghidra/program/database/mem/SubMemoryBlock;` | 发射期 `E_TYPE_UNMAPPED` | 类型表补 2 项 | `--emit` 成功 |
| B4 | `MemoryMapDBAdapter` 静态初始化引用 V3 的 `V3_BLOCK_SCHEMA`/`V3_SUB_BLOCK_SCHEMA` | 单独编译壳会找不到字段 | 壳 + Base + Adapter 同一轮 `javac`；Base 保留字段 | staging 编译通过；运行期 `getstatic` 解析到 Base |
| B5 | 3 个 protected 方法在壳上、`*Body` 在 Base | 若 Base 仍声明原名会触发 C1 | Base 改名为 `createBlockBody`/`createFileBytesBlockBody`/`updateSubBlockRecordBody` | C1 扫描通过 |
| B6 | 包方法/静态常量由壳继承 | peer 源码/字节码解析 | 不做改名；`MemoryMapDBBase`、`MemoryBlockDB`、`SubMemoryBlock` 不动 | 整包编译 + 147/0 |
| B7 | `getAdapter` 返回 `MemoryMapDBAdapter`，测试直接 `new MemoryMapDBAdapterV3` | 构造器必须保留 public 4 参 | 壳构造器 public delegate | 5 个调用点零改动 |

**不构成阻断**（已核实）：
- `MemoryBlockDB`/`SubMemoryBlock` 构造器参数是 `MemoryMapDBAdapter`，无强转；
- 无 protected 字段、无嵌套类、无静态方法、无包构造器、无 bridge；
- 3 个面方法无内部调用者，无自调用环；
- C8 mapped 路径全在包/private 方法内。

## 10. 建议实施顺序（下一轮，不在本轮）

1. 类型表 +2；plan 增 `MemoryMapDBAdapterV3`（`mode=proxy`、`base=…V3Base`、`helper=…V3Wire`、`handle=MemoryMapAdapterHandle`、1 个 `delegate` 构造器、3 条 `wire` 路由）。
2. 手写 `MemoryMapDBAdapterV3Base`（abstract，从现类机械迁移：字段原样、3 个面方法改 `*Body`、构造器首行建句柄、无强转/无自调用改名）。
3. 手写 `MemoryMapAdapterHandle` + `MemoryMapAdapterV3Wire`（3 个实例转交）。
4. `--emit` → staging `javac`（壳 + Base + Wire + Handle + Adapter 同轮）→ `--check` ×2 → `--verify-classes`（带/不带 delta）→ `javap` Base 零 public/protected。
5. 切产品、整包重编译、mem 套件 147/0（重点 `MappedBlockExplicitFailureTest` 9、`MemoryMapStructureNativeTest` 6、`MemBlockDBTest` 37、`MemoryBlockWriteEquivalenceTest` 5），混合块/mapped 行为不变。
6. 不提交、不改内核、不进 M5。

## 11. 裁决结果（用户确认，2026-12-17）

1. **继承链按代码事实**：`MemoryMapDBAdapterV3 → MemoryMapDBAdapter`；`MemoryMapDBAdapterV2` 是兄弟（非父类）。上游“V3 → V2 → …”的表述作废，以 §3 为准。
2. **plan.base 指向插入的 `MemoryMapDBAdapterV3Base`**，manifest 的 `super` 由 `--plan` 做 super 投影（沿用 M2/M3 口径）。
3. **Base 声明为 `abstract`**；壳是唯一具体类。
4. **类型表补 2 项**：`Lghidra/program/database/mem/MemoryBlockDB;`、`Lghidra/program/database/mem/SubMemoryBlock;`。
5. **B4 静态 Schema 耦合**：接受“同轮编译 + 父类解析”，**不在壳上发射静态字段转发**。

## 12. 盘点轮未做（历史记录）

- 盘点轮未改任何产品源码/plan/类型表/生成器；
- 盘点轮未生成 V3 proxy、未建 staging、未跑 `--check`/`--verify`；
- 未提交、未改内核、未进 M5。

## 13. M4 实施记录（staging → 门禁 → 切产品）

### 13.1 输入与生成物

| 项 | 值 |
|---|---|
| manifest | `docs/programdb/proxy/manifest/ls1-memory-v1.json`，sha `f09cedafb0a6a75417bd8d7c3127673a7add830c74afb6876c0f9156e529e5da` |
| plan | `docs/programdb/proxy/proxy-plan.json`，sha `44b3f901e90eaceb9b2415194c7cd4ec8f65765601f549bb9e843028c5d67657`（V3 翻 `mode=proxy`，3 条 `wire` + 1 条 `delegate`） |
| type-map | `docs/programdb/proxy/typemap/ls1-memory-v1.json`，sha `62f5965f7119d2f3562197bcab51afeb55221b7de68de276469bee05b10e9d79`（44 项） |
| emit | `files=3`：`MemoryBlockDB.java`、`MemoryMapDB.java`（仅六元组头随 plan/type-map sha 更新）、`MemoryMapDBAdapterV3.java`（新增） |
| 手写 staging | `MemoryMapDBAdapterV3Base.java`（abstract，588 行）、`MemoryMapAdapterHandle.java`、`MemoryMapDBAdapterV3Wire.java` |

### 13.2 门禁

| 门禁 | 命令 | 结果 |
|---|---|---|
| 同轮编译（B4） | `javac -Xlint:all`：产品 `MemoryMapDBAdapter.java` + 壳 + Base + Wire + Handle | 退出 0、无告警；`Adapter` 的 `<clinit>` 经父类解析到 `Base.V3_BLOCK_SCHEMA`/`V3_SUB_BLOCK_SCHEMA` |
| 确定性/产物一致 | `--check --manifest --plan --type-map --out --classes …` ×2 | 两次均 `check: files=3 … determinism=identical drift=0` |
| 声明面（M3 口径） | `--verify-classes --delta --plan --type-map --include 'ghidra.program.database.mem.**,ghidra.program.model.mem.**'` | `entries=26 members=524 drift=0`；`approvedClasses=2 approvedMembers=13 outOfScope=114` |
| 声明面（无 delta，精确定界 26 类型 + 3 个 plan base） | `--verify-classes --plan --type-map --include <清单 fqn 列表>` | `entries=26 members=524 drift=0` |
| Base 可见性 | `javap -p MemoryMapDBAdapterV3Base`（staging 与产品各一次） | `abstract class … extends MemoryMapDBAdapter`；public/protected 声明数 **0** |
| Base 危险成员重叠（C1） | `--verify-classes --plan` 内置 | 通过（3 个面方法在壳上，Base 为 `*Body`） |

说明：无 delta 且用整包 glob 时会多出 2 条 `class only in bytecode: MemSliceOracle(.Result)`。该类由 M3 之后的提交 `82e9273a` 新增，不在 `ls1-memory` 清单覆盖范围内，与 M4 无关；按清单 fqn 精确定界后为 `drift=0`。

### 13.3 结构等价（原 V3 vs Base）

`diff -u`（原 `27f3b582:…/MemoryMapDBAdapterV3.java` vs 新 Base）共 **9 个 hunk**，全部是计划内的机械迁移，无逻辑改动：

1. 类名 → `MemoryMapDBAdapterV3Base`、加 `abstract`、插入 `final MemoryMapAdapterHandle handle;`；
2. 私有字段 `DBHandle handle` → `dbHandle`（6 处使用同步改名：`createTable`×2、`getTable`×3、`getBuffer`×1、`createBuffer`×2 —— 均在同一 hunk 组内）；
3. 构造器改名/包可见，首行 `this.handle = new MemoryMapAdapterHandle(this);`，随后 `this.dbHandle = dbHandle;`；
4. `createBlock`/`createFileBytesBlock`/`updateSubBlockRecord` → `*Body`，去掉 `@Override`；
5. 其余 30 个方法与 32 个字段原样保留（含 C8 mapped 路径 `createBlock`→`createFileBytesBlock` 调用链）。

### 13.4 产品切替与字节码核对

- 产品源码：`MemoryMapDBAdapterV3.java` 换为生成壳；新增 `MemoryMapDBAdapterV3Base.java`、`MemoryMapDBAdapterV3Wire.java`、`MemoryMapAdapterHandle.java`（均在 `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/`）。
- 产品类目录：同轮 `javac` 写入 `Ghidra/Framework/SoftwareModeling/build/classes/java/main`。
- `javap` 产品字节码：壳 `public class … extends MemoryMapDBAdapterV3Base`，4 个面成员（1 public 构造器 + 3 protected）；Base 零 public/protected。
- 测试二进制零改动：`MemoryMapDBAdapterV3.V3_BLOCK_SCHEMA` 等 14 个包静态字段按 JVM 字段解析规则沿父类命中 Base；5 处 `new MemoryMapDBAdapterV3(...)` 继续走 public 构造器。

### 13.5 全量 mem 套件（21 类，每类独立 JVM，对应 Gradle `forkEvery=1`）

| 测试类 | tests | failures | errors | skipped |
|---|---:|---:|---:|---:|
| CrossBlockWriteNativeTest | 8 | 0 | 0 | 0 |
| FileBytesTest | 10 | 0 | 0 | 0 |
| FileBytesWritePathTest | 7 | 0 | 0 | 0 |
| MappedBlockExplicitFailureTest | 9 | 0 | 0 | 0 |
| MemBlockDBTest | 37 | 0 | 0 | 0 |
| MemoryBlockNativeDifferentialTest | 3 | 0 | 0 | 0 |
| MemoryBlockNativeOutcomeTest | 5 | 0 | 0 | 0 |
| MemoryBlockNativeReadTest | 14 | 0 | 0 | 0 |
| MemoryBlockRecordDiffTest | 7 | 0 | 0 | 0 |
| MemoryBlockSerializationTest | 1 | 0 | 0 | 0 |
| MemoryBlockWriteEquivalenceTest | 5 | 0 | 0 | 0 |
| MemoryEventDispatchNativeTest | 7 | 0 | 0 | 0 |
| MemoryMapAddressIndexNativeTest | 5 | 0 | 0 | 0 |
| MemoryMapAddressSetViewNativeTest | 1 | 0 | 0 | 0 |
| MemoryMapStructureNativeTest | 6 | 0 | 0 | 0 |
| MemoryOracleVisibilityTest | 3 | 0 | 0 | 0 |
| MemSliceOracleTest | 5 | 0 | 0 | 0 |
| NativeCodeEventDifferentialTest | 1 | 0 | 0 | 0 |
| NativeCodeEventInstructionGateTest | 4 | 0 | 0 | 0 |
| NativeCodeEventWiringTest | 5 | 0 | 0 | 0 |
| NativeEventDispatcherTest | 4 | 0 | 0 | 0 |
| **合计** | **147** | **0** | **0** | **0** |

失败清单：无。运行环境：JDK 25，native DLL `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`，`forkEvery=1` 等价的分类 JVM。

### 13.6 边界

- 未提交（工作区改动保持未暂存）；
- 未改内核（`db.*` / native C++ 未动）、未改生成器与清单、未进 M5；
- 唯一非 M4 相关的已知偏差：整包 glob 下 `MemSliceOracle` 不在清单内（见 §13.2 说明）。
