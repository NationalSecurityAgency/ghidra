# M2 `MemoryBlockDB` Mode B：4 个结构阻断的最小设计

- 日期：2026-12-17
- 状态：**设计稿**。本文不写产品代码、不生成 proxy、不提交。
- 基线：M2 前置的 mem 套件已绿（20 个测试类，146 tests / 0 failures / 0 errors / 0 skipped）。
- 范围：只设计 `ghidra.program.database.mem.MemoryBlockDB` 一个类进入 Mode B 所需的 4 处结构调整；
  不动 `MemoryMapDB` / `MemoryMapDBAdapterV3` 的既有语义，不重冻 manifest，不改 baseline.lock。

## 0. 输入与现状

| 输入 | 位置 | 现状 |
|---|---|---|
| 冻结清单 | [ls1-memory-v1.json](../proxy/manifest/ls1-memory-v1.json) | `MemoryBlockDB` 46 个 public/protected 成员（2 个 protected 字段，0 个构造器），`super=java.lang.Object` |
| 迁移计划 | [proxy-plan.json](../proxy/proxy-plan.json) | `mode=conform`，`base=MemoryBlockDBBase` 已登记，无 `helper`/`handle` 覆盖 |
| 已批 delta | [t1-delta.json](../proxy/t1-delta.json) | `origin` 只有 `new-class` / `added-member` 两种 |
| 生成器 | [ProxyGen.java](../tools/proxygen/ProxyGen.java) | `--emit/--check` 读 plan；`--verify-classes` **不读 plan** |
| 生成后端 | [JavaBackend.java](../tools/proxygen/emit/JavaBackend.java) | 构造器只支持"恰好 1 个 handle 参数 → `super(handle)`" |
| Mode B 规则 | [t1-target-spec.md](t1-target-spec.md) §4.5/§4.6 | proxy 体只做编组+一次 FFI+错误映射；Base 零 public/protected |

M2 对 plan 的动作很小：该条目已经是 `mode=conform`、`migrateTo=proxy`、`flipAfter=M2`、`base=MemoryBlockDBBase`，
切到 Mode B 只需把 `mode` 翻成 `proxy`，再按本文补 `constructors` / `helper` / `handle` 三项。

决策摘要：

| # | 阻断 | 采用的最小方案 | 产品代码改动 | 生成器改动 |
|---|---|---|---|---|
| 1 | package 构造器 | plan 增 `constructors` 数组（`access=package`，`route=delegate`），生成器按描述符原样生成 | 0（9 处调用点不动） | `Plan` / `JavaBackend` / `JavaBytecodeSource` |
| 2 | protected 字段 | 字段放**壳**（ABI 声明面），Base 构造期与 `refresh` 写镜像 | Base 内 2 处赋值 | 0（字段声明本就从清单生成） |
| 3 | wire 目标 | `handle` 是 Base 持有的 `MemoryBlockHandle`（map+blockId），**不是 `this`**；Base 不得与壳的同名同描述符成员共存 | 0 | `JavaBytecodeSource` 全量扫描 + 门禁 |
| 4 | super 漂移 | **plan 记录 base**，`--verify-classes` 对 `mode=proxy` 的类把期望 super 投影为 `plan.base` | 0 | `ProxyGen`（verify 接 `--plan`）+ `Manifest` |

## 1. 事实基线（证据）

1. `MemoryBlockDB` 的构造器是包可见、三参数：
   `MemoryBlockDB(MemoryMapDBAdapter adapter, DBRecord record, List<SubMemoryBlock> subBlocks)`
   （[MemoryBlockDB.java:84](../../../Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java#L84)）。
   清单只采 public/protected 声明（[JavaBytecodeSource.java:222-225](../tools/proxygen/source/JavaBytecodeSource.java#L222-L225)），
   所以构造器不进清单；生成器因此**一个构造器都不生成**，壳会退化成隐式 `super()`（Base 无无参构造器时编译失败）。
2. 构造器的 9 处调用点全部在同一个包内、3 个适配器类：
   `MemoryMapDBAdapterV0:149`、`MemoryMapDBAdapterV2:115`、`MemoryMapDBAdapterV3:136,191,240,257,275,308,330`。
   全部形如 `new MemoryBlockDB(this, blockRecord, subBlocks)`。
3. 两个 protected 字段是清单成员：
   [record:39](../../../Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java#L39)、
   [memMap:43](../../../Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java#L43)；
   `--verify-classes` 比较的是**壳自己声明的**成员（继承来的不算），所以字段必须在壳里声明。
4. 包内对 `MemoryBlockDB.record` 的读取为 **0 处**（`other.record`/`block.record` 的 4 处命中都是 `SubMemoryBlock.record`）；
   对 `MemoryBlockDB.memMap` 的读取为 **2 处**：`MemoryMapDB:1575`（`blockDB.memMap != this`）、`NativeImageSources:35`（`block.memMap`）。
   `memMap` 只在构造器赋值一次；`record` 在构造器（:86）与 `refresh`（:165）赋值。
5. `refresh` 的调用点只有两个：构造器自身（:89）与适配器重载 `MemoryMapDBAdapterV3:133`；后者发生在块重新发布之前。
6. 生成器的 wire 形态是 `return <helper>.<method>(handle, args...)`（[JavaBackend.java:255-279](../tools/proxygen/emit/JavaBackend.java#L255-L279)）；
   `handle` 不是参数也不是声明，只能是 Base 里的字段（fixture 先例：[SampleApiBase.java:10](../tools/proxygen/fixture/src/proxygen/fixture/v1/SampleApiBase.java#L10)）。
7. `Manifest.diff` 比较整类 JSON，其中含 `super`（[Manifest.java:293-334](../tools/proxygen/model/Manifest.java#L293-L334)），
   而外壳 `extends MemoryBlockDBBase` 会把 `super` 从 `java.lang.Object` 改掉；
   `Delta` 只认 `new-class` / `added-member`（[Delta.java:111-126](../tools/proxygen/verify/Delta.java#L111-L126)），无法表达"改 super"。
8. `--verify-classes` 当前不接受 plan（[ProxyGen.java:363-374](../tools/proxygen/ProxyGen.java#L363-L374)），
   所以"plan 里登记的 base"对校验侧不可见。

## 2. 阻断 1：package 构造器

### 2.1 最小方案

plan 的类条目新增 `constructors` 数组（与 `members` 平行，**不进清单成员校验**）：

```json
{
  "fqn": "ghidra.program.database.mem.MemoryBlockDB",
  "mode": "proxy",
  "base": "ghidra.program.database.mem.MemoryBlockDBBase",
  "helper": "ghidra.program.database.mem.MemoryBlockDBWire",
  "handle": "MemoryBlockHandle",
  "constructors": [
    {
      "descriptor": "(Lghidra/program/database/mem/MemoryMapDBAdapter;Ldb/DBRecord;Ljava/util/List;)V",
      "access": "package",
      "route": "delegate",
      "parameters": ["adapter", "record", "subBlocks"]
    }
  ]
}
```

语义（三种，最小集合）：

| route | 生成体 | 适用 | 约束 |
|---|---|---|---|
| `delegate` | `super(<同名参数列表>);` | 包可见构造器（本类唯一形态） | base 必须声明同描述符、同访问级别的构造器 |
| `wire` | `super(handle);` | 清单里声明的 public/protected 构造器 | 参数必须恰好 1 个且类型等于类条目的 `handle` |
| `unsupported` | 构造器体内 `throw` | 清单声明但本轮不接线的构造器 | 不允许包可见构造器用（会破坏 9 处调用点） |

校验（fail-closed，全部在 `Plan.validate` 内）：

1. `access` 只允许 `package` / `public` / `protected`；`public|protected` 必须能在清单里找到同名同描述符构造器，否则 `E_PLAN_INCOMPLETE`。
2. `package` 构造器的描述符必须真实存在于该类的**全量**构造器集合（需要新的 `JavaBytecodeSource` 全量读取），否则 `E_PLAN_INCOMPLETE`；访问级别按字节码核对，不得放宽。
3. `route=delegate` 时，base 的全量构造器里必须有同描述符、**包可见**的构造器。
4. 生成器按描述符排序输出构造器（去 JSON 顺序依赖），参数名取 `parameters`，缺省 `argN`。
5. `members` 的孤儿校验不变：构造器不得写进 `members`（会被判 stale）。

生成器的当前限制（[JavaBackend.java:189-206](../tools/proxygen/emit/JavaBackend.java#L189-L206)）正是 `params.size() != 1` 直接失败，
所以本类今天无法生成任何构造器；上述扩展示意最小闭环。

### 2.2 9 处调用点为什么不用改

生成物保留**完全相同的描述符、包可见、同 FQN**：

- 描述符不变 → `MemoryMapDBAdapterV0/V2/V3` 的 `new MemoryBlockDB(this, record, subs)` 逐字不变；
- 包可见不变 → 3 个适配器与壳同包，访问合法；
- 泛型擦除后 `List<SubMemoryBlock>` 仍是 `List`；
- 类名/FQN 不变 → `MemoryBlockDB` 类型的所有使用点（`instanceof`、`MemoryBlockDB::getID`、集合泛型）不变。

### 2.3 影响面

- 生成器：`plan/Plan.java`（+解析/校验，约 40 行）、`emit/JavaBackend.java`（+构造器发射与排序，约 30 行）、
  `source/JavaBytecodeSource.java`（+全量成员/构造器读取，约 25 行）。
- 计划文本：`proxy-plan.json` 的 `MemoryBlockDB` 条目新增 `constructors`；`planSha` 变化会改生成头注释（本类当前无生成物，无漂移）。
- 产品代码：**0**。清单、delta、baseline.lock：**不改**。

### 2.4 验收判据

1. `--check` 连跑两次：`files=<n> determinism=identical drift=0`，两次字节一致。
2. `javap -p` 生成壳：存在 `MemoryBlockDB(ghidra.program.database.mem.MemoryMapDBAdapter, db.DBRecord, java.util.List<ghidra.program.database.mem.SubMemoryBlock>)`，
   **无** `public/protected` 标志；不存在其它构造器。
3. `--verify-classes` 对生成壳目录 drift=0（包构造器不进声明面）。
4. 编译夹具：3 个适配器源文件对着生成壳原样编译通过（0 行改动）。
5. 负例：把 `delegate` 改成 `wire` → `E_PLAN_INCOMPLETE`；把 `access` 改 `public` → `E_PLAN_INCOMPLETE`（清单无该构造器）；
   描述符改一位 → `E_PLAN_INCOMPLETE`（字节码无此构造器）。

### 2.5 被否方案

- **改 9 处调用点为 `new MemoryBlockDB(handle)` + `init(...)`**：9 处改动 + 对象在 `init` 前不可用 + 破坏"构造即完整"的发布语义。
- **给 Base 加无参构造器、壳隐式 `super()`**：状态只能懒初始化，等于把 `init` 问题挪到运行时。
- **把构造器塞进 `members`**：`Plan.validate` 的孤儿校验会判 stale（`members` 只对清单成员生效）。

## 3. 阻断 2：manifest 的 protected 字段归属

### 3.1 约束

- 清单声明面 = **壳自己声明**的 public/protected 成员；继承来的字段不算。
  因此 `protected DBRecord record` / `protected MemoryMapDB memMap` 必须声明在**壳**里。
- Mode B 要求 Base 零 public/protected；把两个字段放 Base 既违反规则，也不会被壳的声明面看见（直接 `E_SIGNATURE_DRIFT: member only in manifest`）。
- 两个字段都在清单里，所以壳的字段声明是生成器现成能力（`JavaBackend.field`），**不需要新语法**。

### 3.2 最小方案

- **壳**：只声明 `protected DBRecord record;`、`protected MemoryMapDB memMap;`（无初始化器）。
- **Base**：持有权威状态（`adapter`、`subBlocks`、`id`、`private DBRecord record`、`private MemoryMapDB memMap`），
  并在两个赋值点把壳字段同步为同一引用：
  - Base 构造器：`this.record = record; this.memMap = adapter.getMemoryMap(); ((MemoryBlockDB) this).record = record; ((MemoryBlockDB) this).memMap = this.memMap;`
  - Base `refresh`：`this.record = lRecord; ((MemoryBlockDB) this).record = lRecord;`
- 依据：Base 与壳同包，`protected` 对同包等价于包可见，所以向下转型写字段合法，且**是字段写、不是虚调用**，不产生 §4 的回调环。

### 3.3 为什么 peer 不会读到未赋值字段

1. **发布前完成**：两个字段在构造器内、`super(...)` 返回前后由 Base 一次性写入；壳对象只在 `createBlock` 返回后才交给适配器/上层，
   构造器返回前没有任何 `this` 逃逸（现有构造器体只做字段赋值与 `refresh`，无外部回调）。
2. **唯一变更点同步**：`record` 的唯一二次赋值在 `refresh`；它只被构造器与 `MemoryMapDBAdapterV3.init()` 调用，
   后者在块重新发布之前执行；镜像与权威值在同一条语句序列里更新，不存在"权威已换、镜像未换"的可观察窗口。
3. **读取面已知**：`record` 的 peer 读取 = 0；`memMap` 的 peer 读取 = 2，且 `memMap` 构造后不再变化。
   即使将来新增 peer 读取，读到的也是构造期写入的同一个引用。

### 3.4 影响面

- Base：构造器 +2 行、`refresh` +1 行（手写胶水，不是自动生成）。
- 壳：字段声明由生成器输出，0 行手写。
- 语义/行为：0 变化（同引用、同生命周期）。清单/delta：不改。

### 3.5 验收判据

1. `javap -p` 生成壳：两个字段均为 `protected`，描述符与清单一致；Base 中**没有**同名同描述符字段（避免双份状态）。
2. 构造夹具：对 9 处调用点各建一个块，构造返回后立即反射读 `record`/`memMap`，断言非空且 `record == 适配器当前记录`、`memMap == adapter.getMemoryMap()`。
3. 重载夹具：触发 `MemoryMapDBAdapterV3.init()` 的 refresh 分支，断言壳的 `record` 已等于新记录（镜像已更新）。
4. 静态门禁：包内对 `MemoryBlockDB.record` 的读取保持 0（或进豁免表）；`memMap` 读取限定在已知 2 处。

### 3.6 被否方案

- **字段放 Base**：违反"Base 零 public/protected"，且壳声明面缺成员 → `E_SIGNATURE_DRIFT`。
- **壳与 Base 各声明一份**：两份状态，`refresh` 后就地漂移，正是要避免的"peer 读到未赋值/过期字段"。
- **只让壳持字段、Base 全部走 `((MemoryBlockDB) this).record`**：Base 内 ~40 处引用都要改写，改动面远大于镜像两行。

## 4. 阻断 3：wire 目标与 Base/handle 关系

### 4.1 事实

- wire 模板是 `return <helper>.<method>(handle, args...)`，`handle` 是一个**字段名**，不是参数、也不能是 `this`。
- 本类的内核调用需要两样东西：buffer manager 句柄与块 id（`view.getInto(mgr, blockId, ...)`）；
  `mgr` 在源文件切换后会被替换，不能在任何构造期快照里长期保存。
- 生成器的 `handle` 字段名来自类条目的 `handle`（默认 `long`，见 [Plan.java:113-115](../tools/proxygen/plan/Plan.java#L113-L115)），
  当前后端根本没用它的**类型**，只用了字面量 `handle`。

### 4.2 最小方案

- 新增**包可见** `final class MemoryBlockHandle`（同包、非 public → 不进签名面、不需 delta）：
  - `MemoryMapDB map()`、`int blockId()`；
  - `long manager()` **每次现取** `map.getNativeBufferMgrHandle()`，与 `readNative` 今天的取法一致，因此永不因换 manager 而失效。
- **Base** 声明 `final MemoryBlockHandle handle;`（包可见，非 public/protected），在构造器里由 `(memMap, (int) record.getKey())` 创建。
  壳的 wire 方法直接引用继承来的 `handle`（同包可见）。
- plan 的类条目把 `handle` 写成 `"MemoryBlockHandle"`（文档 + 校验用），并给 type-map 加
  `"Lghidra/program/database/mem/MemoryBlockHandle;": "...MemoryBlockHandle"`。
- wire 方法体保持生成器模板：`return MemoryBlockDBWire.getBytes(handle, offset, b, off, len);`

### 4.3 为什么不能是 `this`（回调环）

现状里 Base 的内部逻辑大量调用**壳的同名 public 方法**：

- `isNativeReadAvailable()` 调 `isInitialized()` / `isMapped()`（[MemoryBlockDB.java:664-667](../../../Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java#L664-L667)）；
- `readNative()` / `storeSingleBlockNative()` 调 `isMapped()`（读路径 :762、:789；写路径 :848、:856、:882、:889）；
- `getByte/getBytes/putBytes(Address,...)` 调 `getBlockOffset(addr)` 与本类的 `getByte/getBytes`（:429-443 等）。

如果 wire 把 `this` 交给 helper，helper 回调 `block.isMapped()` → 命中壳的 `@Override` → 又是一次 wire → 环；
如果 Base 保留这些同名方法，Base 内部的一次 `isMapped()` 也会动态分派到壳，同样成环。因此需要三条不变量：

| 不变量 | 内容 | 检查方式 |
|---|---|---|
| C1 | **Base 不得声明**与壳清单成员同名同描述符的成员 | 全量字节码扫描：`members(Base) ∩ members(shell manifest) = ∅` |
| C2 | 壳的 wire 方法只调 helper（或按路由抛 `UnsupportedOperationException`）；不调 `super.<面成员>`，也不调 `this.<面成员>` | 生成物源码/字节码扫描（模板只有三种形态） |
| C3 | helper 只接受 `MemoryBlockHandle` + 入参，**不接受** `MemoryBlockDB`，也不回调壳 | helper 签名白名单扫描 |

M2 的可行组合：方法路由只用 `wire|unsupported`（Base 直接**不带**这 46 个面成员体），
于是 C1 在**面成员**上由构造保证。Base 保留的**非面 helper** 里仍有 13 处对壳面成员的自调用，必须改成内部形态：

| 位置 | 自调用 | 改写为 |
|---|---|---|
| `rejectMappedSideState` :538 | `isMapped()` | `subBlocks.get(0).isMapped()` |
| `isNativeReadAvailable` :664、:667 | `isInitialized()`、`isMapped()` | `subBlocks.get(0).…` |
| `readNative` :762、:789 | `isMapped()` | 同上 |
| `storeSingleBlockNative` :848、:856、:882、:889 | `isMapped()` | 同上 |
| `pushNativeProjectionKeys` :1005 | `isRead()`、`isWrite()`、`isExecute()` | 直接读 `record` 的 F 标志位 |

这 13 处是枚举集（6 个方法内）。Base 删体后这些调用**无法编译**（Base 已无同名成员），编译器会强制暴露，
逐条改写即可；改完 Base 只剩不撞名的 helper（`ensureNativeImage`、`hasMappedSubBlocks`、`readNative`、
`buildNativeImage`…），C1 全量成立。

> 若 M2 之后要给方法加 `delegate`（壳调 `super.<name>Body(...)` 保留今天 Java 语义），
> 则必须把 Base 的面成员体改名为 `<name>Body` 并把 Base 内的自调用改到新名 —— 这是 §7 的不可自动化项。

### 4.4 影响面

- 新增 1 个包可见类 `MemoryBlockHandle`（不进清单、不进 delta）。
- Base：+1 字段、构造器 +1 行；面成员体在 M2 删除（wire|unsupported）。
- helper `MemoryBlockDBWire` 为手写编组类（§4.6.2 允许），不生成方法体。
- 产品代码：0（M2 生成物不入产品树）。

### 4.5 验收判据

1. `javap -c` 每个 wire 方法体：恰好一次 `invokestatic <helper>.<m>`；无对 `this` 的 `invokevirtual/invokeinterface`；
   无 `invokespecial super.<面成员>`。
2. C1 门禁：Base 全量成员与清单成员（名+描述符）交集为空；Base 零 public/protected。
3. helper 的每个导出方法第一参数类型是 `MemoryBlockHandle`，不存在 `MemoryBlockDB` 参数。
4. 切换时的运行时证据（本阶段只登记）：一条 wired 读使 `getNativeServedReads()` +1、`getMemFallbackWarnings()==0`。

### 4.6 被否方案

- **`handle = this`**：helper 持有公开壳对象，任何回调都命中 `@Override`，形成 wire↔override 环；
  且 `this` 无法传给 `super(...)`，构造器路线不可用。
- **`handle` 是 `(mgr<<32|blockId)` 的 long 快照**：源文件切换后 manager 被替换，快照立即过期。
- **`long` blockId + 静态注册表**：在壳里引入跨方法可变状态（§4.5 明令禁止），且与 `memMap` 的持有关系重复。

## 5. 阻断 4：super 漂移

### 5.1 事实

- 清单记录 `super=java.lang.Object`；外壳 `extends MemoryBlockDBBase` 后，`Manifest.diff` 的整类 JSON 比较必然不等，
  报 `class differs: ...MemoryBlockDB`（且**没有成员级差异行**，因为 46 个成员逐字一致）。
- `Delta` 只能放行整类（`new-class`）或新增成员（`added-member`），没有类级属性变更的表达位。
- `--verify-classes` 当前不接 plan，因此 plan 里的 `base` 对校验不可见。

### 5.2 方案 A（推荐）：plan 记录 base，校验侧投影

- `--verify-classes` 增加可选 `--plan` / `--type-map`（两者同时给才生效）。
- 对计划里 `mode=proxy` 且 `base != null` 的类，比较前把**期望侧** `super` 投影为 `plan.base`；
  `mode=conform|mirror` 一律不投影。
- 附加断言：
  1. 清单原 super ≠ 投影值（否则投影无意义，报 `E_PLAN_INCOMPLETE`）；
  2. base 不在本次 bytecode 的签名面条目里（即 Base 必须包可见，满足"无清单外 public 继承"）；
  3. 投影后仍逐字比较 `interfaces`/`modifiers`/`signature`/`members`，其它漂移照常失败。
- 批准载体：`proxy-plan.json` 本身（入库、评审、可追溯），`planSha` 进生成物六元组。

### 5.3 方案 B：Delta 增 `origin=super-changed`

```json
{ "class": "...MemoryBlockDB", "member": "<super>", "origin": "super-changed",
  "from": "java.lang.Object", "to": "...MemoryBlockDBBase" }
```

- `Delta.parse` 增加 origin 分支；`compare` 对期望侧做同样的投影；stale 检查要求实际 super == `to`。
- 代价：扩展已冻结的 delta 口径（新增类级 origin、`member` 语义变成伪成员），且 delta 是全局 API 差量表，
  与"某个类进入 Mode B"这一**按类**决定并不对齐。

### 5.4 对比与结论

| 维度 | A：plan 投影 | B：delta 新 origin |
|---|---|---|
| 批准位置 | 与生成/切换决策同一个文件（plan） | 全局 API 差量表 |
| 代码量 | verify 接 2 个参数 + 一次期望侧投影（约 25 行） | delta 格式 + 解析 + 比较 + stale（约 45 行） |
| 误放行风险 | 低：只对 `mode=proxy` 投影，且校验 base 不在签名面 | 中：任何类都能登记 class 级变更 |
| 与 M2 既有产物 | 不动 delta/manifest | 动 delta |
| 结论 | **采用** | 保留为备选 |

### 5.5 影响面

- `ProxyGen.java`：verify 分支可选读 plan，调用一次投影；负例沿用 `E_SIGNATURE_DRIFT`。
- `Manifest.java`：+一个"类级 super 投影"纯函数（不改 `diff` 语义）。
- 计划/清单/delta：manifest、delta、baseline.lock **不改**；plan 增加 `constructors`（§2）与既有 `base`。

### 5.6 验收判据

1. 正例：对"生成壳 + Base + helper"的编译目录跑
   `--verify-classes --manifest ... --classes ... --plan ... --type-map ...` → `drift=0`。
2. 负例 1：同样输入去掉 `--plan` → 恰好 1 条 `class differs: ...MemoryBlockDB`，**无**成员级差异行
   （证明漂移只是 super）。
3. 负例 2：把 plan 的 `base` 改成另一个类（或不存在）→ `E_SIGNATURE_DRIFT` 且诊断指向 super。
4. 负例 3：`mode=conform` 的类即使 plan 里有 `base` 也不投影，其 super 必须与清单逐字相等。
5. Base 可见性：`base` 出现在签名面条目里时（即 Base 为 public）→ 失败，报"out-of-manifest public super"。

## 6. 最小工具链改动清单

| 文件 | 改动 | 服务于 |
|---|---|---|
| `plan/Plan.java` | `ClassPlan` + `constructors`；解析与 5 条校验；`handle` 类型校验 | 阻断 1 |
| `emit/JavaBackend.java` | 构造器发射（`delegate` → `super(args)`，`wire` → `super(handle)`）；按描述符排序；访问级别严格按 plan | 阻断 1 |
| `source/JavaBytecodeSource.java` | 新增全量读取（含包可见类型/成员/构造器），供 plan 校验、C1 门禁、Base 可见性检查 | 阻断 1/3/4 |
| `model/Manifest.java` | 期望侧 super 投影纯函数 | 阻断 4 |
| `ProxyGen.java` | verify 接 `--plan/--type-map`；C1 门禁；Base 零 public/protected；base 不在签名面 | 阻断 3/4 |

不改：manifest 快照、`t1-delta.json`、`baseline.lock`、`ProxyGen` 的 `--emit-manifest` 口径、产品代码。

## 7. 仍无法自动化的部分

1. **Base 面成员体的去留与内部自调用改写**。M2 用"删体 + wire|unsupported"绕开大部分，
   但 §4.3 的 13 处非面 helper 自调用必须人工改写（编译器能强制暴露漏改，不能自动选对内部形态）；
   一旦要 `delegate`，还要把 46 个面成员体改名为 `*Body` 并把 Base 内所有自调用改到新名 ——
   这是保持语义的源级重写，生成器（只做签名镜像）不做，需 AST 级变换或人工。
2. **wire helper 的方法体**。§4.6.2 明确"真逻辑手写在桩后"；生成器只出骨架，错误码映射与编组顺序由人写。
3. **逐成员 `wire|unsupported` 裁决**。可自动校验"是否有缺失路由"，但"该不该 wire"依赖内核能力与行为证据，属裁决。
4. **`record` 镜像的生命期论证**。类型系统不能证明 `refresh` 只在发布前发生；只能靠"两个调用点 + 夹具 + 读取面门禁"共同保证。
5. **Base 包可见带来的工具副作用**。`javap`/Javadoc/模块导出会看到不可命名的父类；
   当前门禁不检查这一点，需要人工确认可接受。

## 8. 验收矩阵（汇总）

| 判据 | 命令/证据 | 通过标准 |
|---|---|---|
| 生成确定性 | `--check` ×2 | 两次一致、`drift=0` |
| 包构造器 | `javap -p` | 3 参包可见构造器存在，无 public/protected 构造器 |
| 9 处调用点 | 编译 3 个适配器类 | 0 行改动编译通过 |
| 字段归属 | `javap -p` | 壳两字段 protected；Base 无同名字段；Base 零 public/protected |
| 镜像不空 | 9 站点夹具 + refresh 夹具 | 构造后非空且等值；refresh 后等于新记录 |
| 无回调环 | 字节码扫描 | wire 体一次 `invokestatic`；Base∩清单=∅；helper 无 `MemoryBlockDB` 参数 |
| super 漂移 | `--verify-classes --plan` | `drift=0`；去 plan 时恰好 1 条类级差异 |
| 无清单外 public 继承 | 签名面扫描 | `base` 不在条目里 |

## 9. 本轮不做

- 不写产品代码、不生成 proxy、不改 manifest/delta/baseline.lock、不提交。
- 不进入 M3/M4；`delegate` 方法路由与 flip 顺序留待后续按本设计的扩展位落地。
