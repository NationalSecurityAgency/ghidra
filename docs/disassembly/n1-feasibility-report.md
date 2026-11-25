# N1 混合落地机制可行性评估（协调者自查，file:line 证据）

## 决定性事实（已实证）

1. `SleighInstructionPrototype` **非 final，可子类化**：
   `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighInstructionPrototype.java:44`
   `public class SleighInstructionPrototype implements InstructionPrototype {`

2. `length` 是私有字段、无 setter，由 `cacheInfo` 填充：
   - `:95 private int length;`
   - `:395-402 void cacheInfo(...) { length = rootState.getLength(); cacheTreeInfo(); cacheMnemonicState(); ... }`
   - `:118 public int getLength() { return length; }`（public，可覆写）

3. 关键 getter 全是 public 非 final，**可覆写**、不是存储字段：
   - `getLength()` :118
   - `getMnemonic(InstructionContext)` :1335（每次用 ParserWalker 现算，非存储；delay-slot 加 `_` 前缀 :1342-1344）
   - `getFlowType(InstructionContext)` :443
   - `getFlows(InstructionContext)` :701
   - `getPcode(InstructionContext, PcodeOverride)` :1002
   - `getInstructionMask()` :430

4. hashCode 缓存语义：`hashCode()` :417 返回构造时算好的 `hashcode`（:1425 `hashcode = rootState.hashCode();`），`equals()` :422-426 "Trust entirely in hash"。**缓存 key 来自 Java SLEIGH 决策树**，与 native 无关。

## 三条机制评估

| 机制 | 可行性 | 改动量 | 风险 | 证据 |
|---|---|---|---|---|
| A. 反射/setter 写字段 | ✗ 不可行 | — | — | length 私有无 setter；mnemonic/flow/pcode 根本不是存储字段而是现算方法，无字段可写。反射改私有字段也改不了"现算"方法。 |
| B. 子类 `FfiBackedInstructionPrototype` 覆写 getter | ✓ **可行** | 中（1 新类 + parse 分支改造） | 中（p-code Varnode 构造需仔细） | 类非 final；getter 全 public 非 final 可覆写；super() 仍算 Java hash，缓存 key 一致。 |
| C. 只覆写 p-code + flow，保留 Java mnemonic/operand | ✓ 可行（B 的子集） | 小 | 低 | mnemonic/operand 由 Java 树产出，x86-32 已 E2E 8/8 等价；只覆写已验证等价的 native 字段。 |

## 推荐：B，但分两阶段落地

- **阶段 1（本次）**：子类覆写 `getLength()` / `getMnemonic()` / `getFlowType()` / `getFlows()` —— 这四个 native 字段在 x86-32 已 E2E 8/8 等价（flow 见 DA12、mnemonic 见 firstToken 修复）。operand 渲染仍走 Java 树（bytes/context 相同则树相同）。这是可证伪、可回滚的最小"native 真写入"。
- **阶段 2（后续）**：覆写 `getPcode()` —— native `PcodeOpRawFlat` 需转成 Ghidra `PcodeOp`/`Varnode`（涉及 AddressFactory 取 space、SeqNum、output/inputs）。风险最高，且 B1 已记录跨架构 const-size 差距，不宜与阶段 1 捆绑。

## 关键障碍与处理

1. **构造 bootstrapping**：子类 `super()` 会跑 Java SLEIGH 解析并 `cacheInfo`。x86-32 golden 路径本就能解析成功（E2E 8/8），故构造安全。若 native 成功但 Java 解析失败，无法构造子类 → 保留 fallback（native 不落地）。
2. **hashCode/缓存一致性**：子类不覆写 `hashCode`/`equals`，复用 super 的 Java-tree hash → `computeIfAbsent(hashcode, ...)` 的 key 与纯 Java 路径一致，不破坏 `instructProtoMap`。同一 JVM 内 native-on/off 共享缓存条目，但字段等价，安全；应用默认 off。
3. **p-code 暂不落地**：Listing 的 p-code 仍来自 Java。阶段 1 的"native 生效"证据集中在 length/mnemonic/flow，须如实记录 p-code 仍 Java。

## 对验收门禁的重要修正（设计缺陷）

我在 `n1-hybrid-design.md` 初稿写的 G7'「native on vs off 的 dump **必须不同**」**逻辑错误**：正确性目标正是 native 产出与 Java 等价，等价时 dump **本就应相同**，强求不同会逼出错误结果。

正确的三条门禁：
1. **P1' 写入证明**：临时插桩统计 `native_applied_calls > 0`（native 结果确实写入 proto，而非仅校验）。这证明写入路径活着——不同于 G7 只证明"native 跑了"。
2. **P1'' 路径证明（扰动探针，负向测试）**：**验收期内临时**把一个 native 字段（如 mnemonic 或 length）注入一个可辨识的错误值，确认 dump 随之改变；证明 dump 确实由 native 写入的字段驱动，而非计数器自欺。验收后立即删除探针。
3. **P2' 正确性**：撤销扰动后，E2E oracle x86-32 golden/candidate 全 PASS、无 crash/fallback —— native 等价 Java。

三条同时成立 = native 真生效且正确。缺 P1'' 则无法区分"写入了等价字段"与"根本没写入"。
