# T1 S-1 Proxy 开发前裁决

日期：2026-12-17（Asia/Shanghai）
状态：**开发前裁决（待 C7–C10 落地后复核）**。本文只做分析与裁决，不改代码；不触碰正在实施的 C7–C10 会话。
依据：`t1-target-spec.md`（T1 规格）、`t1-s1-generative-proxy-design.md`（S-1 设计）、`t1-ls1-closeout-spec.md`（C7–C10 裁决）、当前 HEAD `31b779fb` 的工作树。
关系：本文是 S-1 §6/§7 的**开工前置裁决**；C7–C10 落地后按 §8 检查单逐条复核，再启动 M0。

---

## 0 结论摘要

1. **基线必须先冻结**：清单只能采自**未打 T1 补丁的上游 12.3 DEV 字节码**，不能采自当前工作树。当前 `MemoryMapDB` 已有 11 个 T1 新增 public 成员、`MemSliceOracle` 是 T1 新增 public 类；从工作树采集会把内部接线冻成"Ghidra API"。
2. **MVP 先做工具链，不换产品类**：M0＝生成器＋fixture 包；M1＝LS-1 清单冻结＋全部 `conform`/`mirror`；M2 才做第一个 Mode B，且选 `MemoryBlockDB`，不选 `MemoryMapDB`。
3. **迁移顺序由"语义是否已归 Rust"决定**，不由"签名多少"决定：只有 C7 已落地、类内无 Java 回退的类才允许 `conform → Mode B`；因此 `MemoryMapDB` 必须排在 C7/C10 与 API 面清理之后。
4. **门禁分两次接入**：清单冻结后先上 `--verify-classes`（签名漂移），首个生成物入库后再上 `--check`（重跑 diff）；`generated` 零容忍随 C9 规则定稿接入，未定稿前用独立 `-GeneratedOnly` 步骤。
5. **新增一个前置缺口（不在 C7–C10 内）**：T1 新增的 public 接线成员/类必须先做 API 面清理或登记 `t1-delta.json`，否则 `--verify-classes` 要么永久红，要么把内部 API 冻进清单。

---

## 1 T1 对 proxy 的硬约束与成功判据

### 1.1 硬约束（逐条引用）

| # | T1 条款 | 对 proxy 的直接约束 |
|---|---|---|
| 1 | §1.1-1 引擎自足（[L30](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L30)） | 生成 proxy 不得成为正确性前提；每域须有无 JVM 证据（§6.3） |
| 2 | §1.1-2 壳只做适配（[L31](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L31)） | 生成方法体只允许编组、一次 FFI、错误码→异常、句柄记账（§4.5-1） |
| 3 | §1.1-3 形态可裁剪（[L32](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L32)） | 生成桩不得依赖 JVM/全局单例/`Application`；句柄与回调自足 |
| 4 | §1.1-4 同一份库同一格式（[L33](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L33)） | 生成器不得引入形态分支或格式分支 |
| 5 | §1.1-5 语义一次性到位（[L34](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L34)） | 不得用生成壳掩盖"语义仍在 Java"；未开通成员只能显式失败 |
| 6 | §4.1 签名面（[L123-126](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L123-L126)） | 176 个 `program.model` interface、`program.database` public 类/接口、字段、泛型、注解、`throws`、迭代器外观、扩展点；`GhidraScript` 注入字段要求 proxy 是**真类** |
| 7 | §4.3 身份与生命周期（[L134-137](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L134-L137)） | 实体＝句柄 `u64`+epoch；同一句柄同一 Java 对象；epoch 失效映射为既有异常；壳只允许弱映射 |
| 8 | §4.4 跨界协议（[L141-145](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L141-L145)） | 四类回调白名单、批边界重入、异常五类映射、遍历必须批量/游标、线程模型须落字 |
| 9 | §4.5 薄壳门禁（[L149-154](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L149-L154)） | 方法体白名单；禁语义分支/循环（编组除外）/`db.*`/表名常量/跨方法可变状态；禁新增缓存/策略类 |
| 10 | §4.6 生成方式（[L158-163](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L158-L163)） | 签名取自**编译后字节码**；全量生成不手写镜像体；生成物入库；重跑 diff 为空；未开通显式失败 |
| 11 | §5.5 兼容边界（[L236](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L236)） | 原版 API **全量签名镜像，不裁子集**；开通按脚本触达频次分批，但分批不是发行状态 |
| 12 | §6.1 可观察集（[L260-266](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L260-L266)） | O1 文件字节、O2 返回内容/顺序、O3 异常类型/时机、O4 版本/undo、O5 惰性 I/O、O6 事件序列、O7 分析产出 |
| 13 | §6.3–§6.5（[L274-282](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L274-L282)） | 每域一条无 JVM 证据；薄壳门禁进 CI；346 个含 API 调用脚本逐步变绿 |
| 14 | §7 T2 就绪（[L300-305](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L300-L305)） | 壳不持有语义状态；ABI 不依赖 JVM；T2 形态下门禁仍通过 |

### 1.2 proxy 的成功判据

一条 proxy 迁移只有同时满足以下 7 条才算完成：

1. **签名相等**：编译后 `declared public/protected` 面 == 上游基线清单（加已批 `t1-delta.json`），逐字包含泛型 `Signature`、`throws`、注解、参数名、字段与默认方法标记。
2. **生成体薄**：生成文件在薄壳门禁下 R1–R7 全 0；无手改（重跑 diff 为空）。
3. **确定性**：任意机器、任意两次运行逐字节相同；JDK/清单/plan/type-map/模板/生成器版本六元组锁定。
4. **失败显式**：未 wire 成员抛 `UnsupportedOperationException("T1 proxy not wired: <id>")`；不得静默走 Java，不得返回空/假值。
5. **行为等价**：`conform` 阶段 O1–O7 与迁移前基线一致；Mode B 后逐成员补 O2/O3，域级 O1/O4/O5/O6/O7 不回退。
6. **域证据**：该域无 JVM 读取/分析用例通过；遍历型 API 走批量/游标（§4.4）。
7. **API 面干净**：生成类不继承任何清单外的 public/protected 成员；T1 内部接线成员已降级、移包或登记终态。

---

## 2 当前实现与目标的差距

以本沙箱 HEAD `31b779fb` 为准（工作树干净）。若 C7–C10 在其他沙箱实施，需以合并后的 HEAD 复核 §8。

### 2.1 已确认的差距

| 差距 | 证据 | 影响 |
|---|---|---|
| 无生成器、无清单、无生成物 | `docs/programdb/tools/proxygen` 不存在；`docs/programdb/proxy` 不存在；无 `src/proxyGen` | S-1 尚未开工 |
| 签名面只在源码里 | 176 个 `program.model` interface（[t1-target-spec.md:81](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L81)）；脚本触达 1,065 个名字 / 9,846 条签名（[:341](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L341)） | 无机器可读快照，无法判"逐字一致" |
| LS-1 壳仍手写 | `MemoryMapDB` 3,215 行、`MemoryBlockDB` 1,456 行；`mem` 包 24 文件 / 9,858 行 | 生成器没有可对照的产物 |
| 默认仍走 Java（C7 未落地） | `sampleNativeMemSwitch` 默认 `"false"`（[MemoryMapDB.java:408-415](file:///workspace/ghidra-0bty0uh9/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java#L408-L415)） | 现在切 Mode B 会把 Java 回退路径藏进 Base |
| 测试旁路仍 public（C10 未落地） | `Table.java:83`、`MemoryMapDB.java:111`、`:145` | 生成类可能继承测试开关，违反"无 public 语义开关" |
| 薄壳门禁只扫 5 文件（C9 未落地） | [check-thin-shell.ps1:43-47](file:///workspace/ghidra-0bty0uh9/docs/programdb/tools/check-thin-shell.ps1#L43-L47) | 生成物零容忍规则无落点 |
| **T1 新增 public 成员污染 API 面** | `MemoryMapDB` 的 `getNativeBufferMgrHandle`(:321)、`getNativeViewHandle`(:344)、`isNativeMemEnabled`(:349)、`decodeNativeEventAddressForDispatch`(:354)、`fireBlock{Changed,Removed,Split,Joined}FromNative`(:364-379)、`get/resetMemFallbackWarnings`(:424/:431)、`setMappedOracleForTests`(:111)、`setStructureOracleForTests`(:145)；`MemSliceOracle` 是 T1 新增 public 类（MemSliceOracle.java:59） | 从当前工作树采集清单会把内部接线冻成 API；`--verify-classes` 也会因这些 extra 永久红 |
| 无上游基线锚点 | `application.version=12.3` / `DEV`，仓库历史已压缩，无上游 commit/tag 记录 | 无法证明"清单＝原版签名" |

### 2.2 待 C7–C10 实施结果确认的结论

| 待确认项 | 当前状态 | 若实施结果不同，裁决如何调整 |
|---|---|---|
| C7 是否删除 `ghidra.db.nativeMem.enabled` 产品路径 | 默认 `"false"`，仍可关 | 若保留为"测试树专用开关"：M2 验收仍只跑原生态，但 `isNativeMemEnabled` 需留在 `t1-delta`；若彻底删除：delta 条目删除，清单更干净 |
| C7 是否把 `getBytesJava`/`setBytesJava`/`JavaMemBlockStructureOracle` 移出 `src/main` | 仍在 main | 若仅改显式失败而未迁出：清单排除表保留，Base 中不得出现 Java walk；否则 M2 不准开工 |
| C7 的初始化顺序（eager push index/显式失败） | 未落地 | 若 `init` 期仍有读操作：生成构造器必须复刻 post-C7 顺序，M3 需加"构造期不读"用例 |
| C8 mapped 创建是否恢复 | 仍硬拒 | 若按裁决恢复：`MemoryMapDB` 生成用例加"创建成功＋缺源显式失败"；若维持拒绝：用例改为"显式拒绝"，与 T1 兼容目标冲突需 owner 重裁 |
| C9 最终规则 ID/角色/棘轮基线 | 仍 5 文件、无角色 | 若角色规则集未按裁决落地：生成器模板以**最终 R1–R7**为准重跑；`generated` 零容忍暂用独立扫描 |
| C10 可见性范围 | 3 个 setter 仍 public | 若只降这 3 个：§2.1 最后一行其余 public 成员仍需 `t1-delta` 或降级；若扩展到全部接线成员：delta 大幅缩小 |
| C7/C8 是否改动 `MemoryMapDB` public 签名 | 不应改 | 若改了（增/删 public 成员）：清单冻结必须等改动完成，且 `t1-delta` 重新生成 |
| `DBIndexedTableTest` 22/24 失败是否影响 CI | 仍在 | 若 CI 同时启用 native-table：conform 的 O-baseline 会被污染；本裁决的 proxygen job 不依赖该开关 |

---

## 3 裁决

### R0（新增，阻塞清单冻结）：基线锚定与 T1 delta

**裁决**：清单来源固定为**上游 pristine 12.3 DEV 字节码**；当前工作树字节码只用于 `--verify-classes` 的漂移校验。开工前产出两个入库文件：

1. `docs/programdb/proxy/baseline.lock`：`{upstream_version:"12.3-DEV", upstream_commit, source_archive_sha256, jdk:"25"}`；commit 与归档 hash 必须由 owner 确认（仓库历史已压缩，不能以本地 HEAD 充当基线）。
2. `docs/programdb/proxy/t1-delta.json`：逐条列出当前 public/protected 面中**不在基线**的类/成员，字段 `{class, member, kind, visibility, disposition: demote|move|terminal-public, owner, terminal, removal}`；`stale` 条目即失败。

**理由**：§4.1 要求镜像"原版"签名；当前 `MemoryMapDB` 已有 11 个 T1 新增 public 成员、`MemSliceOracle` 是 T1 新增 public 类。若用工作树采集，清单会把内部接线与证据工具冻成 API，且 `--verify-classes` 无法区分"上游漏镜像"与"T1 多加"。

**处置顺序**：
- 能降级/移包的先做（同包调用者可降为 package-private；T1 新增 helper 类可移包或移测试树）；
- 不能立即降级的（如跨包的 `fireBlock*FromNative`，调用方在 `ghidra.program.database`）登记 `terminal-public`，终态归属＝事件片/`addBlock` 内核路径，解除条件写入 §9.2.1；
- `MemSliceOracle` 与诊断计数器：优先移测试树或降为包内；若必须留在产品，登记 `terminal-public` 并注明"非 API、发行前移除"。

### R1（MVP 范围）：先工具链，再 conform，最后才 Mode B

| 阶段 | 范围 | 产物 | 不改什么 |
|---|---|---|---|
| **M0 工具链** | `ProxyGen` 三模式 + `CallableEntity`/backend/verifier SPI + fixture 包（覆盖泛型、`throws`、注解、重载、字段、默认方法、嵌套类） | 生成器、fixture 生成物、确定性测试 | 不碰产品源码、不建清单 |
| **M1 清单与 conform** | LS-1 内存域（`program.model.mem.*` 接口 + `program.database.mem` public 类） | `ls1-memory-v1.json`、`baseline.lock`、`t1-delta.json`、`proxy-plan.json`（全部 `conform`/`mirror`） | 不生成产品类、不改行为 |
| **M2 首个 Mode B** | **`MemoryBlockDB`**（1,456 行） | `MemoryBlockDBBase`（纯搬移）＋生成 `MemoryBlockDB`＋Rust 桩 | 不动 `MemoryMapDB` |
| **M3 第二个 Mode B** | `MemoryMapDB`（3,215 行），前提是 C7/C10 + R0 清理完成 | 生成 `MemoryMapDB`＋Base | 不动 adapter |
| **M4** | `MemoryMapDBAdapterV3`，前提是 C8/C11（建块行写下沉） | 生成 adapter | V0–V2 保持 conform |

**不纳入 MVP**：`GhidraScript` 字段注入、四类回调/扩展点、全量 176 interface、`program.util`/`ghidra.util`/`framework.model`/`app.*`；这些是二期/三期，按 §5.5 触达频次推进。值对象（`Address`/`Scalar`/`Register`）按 §4.3 保留 Java 语义，只 `mirror`/`conform`，不生成。

**为什么首个 Mode B 不是 `MemoryMapDB`**：它同时叠加 C7（开关/回退删除）、C8（mapped 创建）、C10（旁路可见性）与 R0（11 个 public 接线成员），且构造路径多、包内协作广；此时切 Mode B 等于在移动靶上做结构搬运。`MemoryBlockDB` 规模小、读写路径清晰，足以验证 Mode B 的全部难点（`throws`、批量、子块协作、句柄记账）。

### R2（迁移顺序）

1. **接口 `mirror`**（零行为风险）：只冻结与校验，不生成。
2. **存量类 `conform`**：`--verify-classes` 绿即"现状＝权威签名"；此阶段手写壳继续受 C9 治理。
3. **按 LS 顺序切 Mode B**，且必须满足"该域语义单元已完成"（§1.1-5）：LS-1 内存 → `LS-4` map → `LS-2` Listing → `LS-3` Symbol → 后续；不得跨域抢跑。
4. **类内按触达频次 wire**：先 top50 → top200 → top500 → 1,065（§5.5），但**全量成员先声明为 `unsupported`**，不得只生成常用子集。
5. **Mode A（整类生成）只用于无状态新类**；LS-1 没有这种类，故一期不用。

### R3（conform → proxy 切换条件）

`conform → Mode B` 必须**同时**满足：

1. 该类的 C7（或对应语义单元）已落地：类内无 Java 回退、无 oracle 分支、无 `nativeMem.enabled` 语义分支；以 `grep` + 对拍用例双证。
2. `--verify-classes` 绿：declared 面 == 基线清单 + 已批 `t1-delta`；无未登记 extra，无缺失成员。
3. `proxy-plan.json` 完整：每个清单成员都有 `route ∈ {wire, unsupported}`，无缺项；构造器、静态成员、字段齐全。
4. `conform` 阶段该类所在域的 O1–O7 基线已绿，并留证。
5. `XxxBase` 满足：零 public/protected API 成员；只允许句柄记账/空值/epoch 检查；无 `db.*`、无表名常量、无缓存/策略；以 `internal` 角色进 C9 扫描（不是豁免）。
6. `--check` 空 diff、两次 `--emit` 互比一致；生成文件 R1–R7 全 0。
7. R0 清理完成：生成类不会继承清单外的 public/protected 成员。

任一不满足 → 留在 `conform`，**不得以"先生成再补"绕过**；例外只能进 `proxy-exceptions.json`，且必须有 owner/终态/解除条件。

**逐成员 wire 条件**：O2/O3 用例绿；遍历型成员走批量/游标；错误映射同型同时机；无 Java 回退。未 wire 成员保持 `UnsupportedOperationException`。

**回退触发**：O1–O3 任一回归、C7/C8 证据失效、C9 红、或 Base 需要语义分支 → 该类立即退回 `conform`（恢复手写类，plan 改回 `conform`）。

### R4（门禁接入时点）

| 时点 | 门禁 | 是否 required | 说明 |
|---|---|---|---|
| **T0（现在）** | 无 CI 变更 | 否 | 只在本地跑 fixture 的 `--check` 与确定性测试 |
| **T1（M1 清单冻结）** | `proxygen-verify`：基线清单 + `t1-delta` vs 当前编译产物 | **是** | 不等生成物；先锁签名漂移。`delta` 未审完前可先 non-required |
| **T2（M2 首个生成物入库）** | `proxygen-check`：`--emit` 两次 + 与入库逐字节 diff | **是** | 生成物入库使回滚是普通 revert |
| **T3（C9 规则定稿）** | `generated` 角色零容忍（R1–R7=0；不进棘轮基线） | **是** | 若 C9 未定稿，先用 `check-thin-shell.ps1 -Mode Strict -GeneratedOnly` 独立 required |
| **T4（T2 形态）** | 上述门禁在 Rust 主进程 + 内嵌 JVM 下复跑 | **是** | proxygen 只在构建期用 JDK，运行期不依赖 JVM |

**不要做**：在首个生成物之前把 `--check` 设为 required（空跑无意义）；把生成文件加进 C9 豁免/基线；用 `--verify` 的 delta 当"免死金牌"（delta 条目必须带终态）。

### R5（验收判据）

| 阶段 | 判据 |
|---|---|
| M0 | fixture 在三种 locale/timezone/文件遍历顺序下三次输出逐字节相同；全部 `E_*` 负例非零退出；生成体 R1–R7=0 |
| M1 | `baseline.lock` 含上游 commit+归档 hash；`--verify-classes` exit 0；`t1-delta` 每条有 owner/终态/解除条件且 `stale=0`；接口 `mirror` 的 declared 面相等 |
| M2 | `MemoryBlockDB` 生成类 `javap` 面 == 清单；`--check` 空 diff；conform 基线与 proxy 基线的 O1–O7 逐项相同；每个 wire 成员有 O2/O3 用例；未 wire 成员抛带 `id` 的 `UnsupportedOperationException`；无 Java 回退；内存域无 JVM 用例绿；相关脚本子集绿 |
| M3 | 同 M2，加"生成类不继承清单外 public/protected 成员"反射断言；构造期行为与 post-C7 一致 |
| 发行前 | 7 个包全量清单；346/346 脚本绿；无未 wire 成员；`t1-delta` 为空或仅剩已批终态；无 public 测试旁路；C9 在 T2 形态下仍 PASS |

---

## 4 风险与回滚

| 风险 | 触发信号 | 缓解 | 回滚 |
|---|---|---|---|
| 基线取错（用工作树当上游） | 清单出现 `getNativeViewHandle`/`MemSliceOracle` 等 T1 成员 | R0 的 `baseline.lock` + `t1-delta` 机械 diff；owner 确认上游 commit | 恢复上一版清单 hash 并重生成；`delta` 版本回退 |
| T1 public 接线成员无法降级 | `fireBlock*FromNative` 跨包调用 | 登记 `terminal-public` + 终态（事件片）；生成类不声明它，由 Base 继承但清单不含 | 若 owner 拒绝登记 → 该类不切 Mode B，保持 conform |
| C7–C10 仍在动，Mode B 返工 | `MemoryMapDB` 行号/结构频繁变化 | M2 选 `MemoryBlockDB`；M3 等 C7/C10 证据；M1 只做 conform | 该类退回 conform，删除生成物（普通 revert） |
| Mode B 的 Base 成为语义藏身处 | Base 出现分支/循环/`db.*`/表名 | Base 以 `internal` 角色进 C9；零 public 成员；评审逐方法看 | 退回 conform；Base 与生成类一并撤销 |
| 生成桩与既有 `gn_*` 冲突 | `E_EXPORT_COLLISION` | 生成前扫描 `#[no_mangle]` 与头文件；独立 `ghidra_native_proxy.h` | 删除生成桩与头文件，ABI 不变 |
| 确定性漂移 | 两次 `--emit` 不同、JDK 不同 | 六元组锁、canonical JSON、`E_JDK_MISMATCH` | 锁回清单记录的 JDK/模板；重生成 |
| 门禁误红导致绕过 | 开发者手改生成物/加豁免 | 生成物入库、required check、禁止改生成物；例外只进 exceptions 且 stale 失败 | 恢复生成物；对生成器修模板，不改产物 |
| 性能反噬（逐对象 downcall） | 遍历 API 每对象一次 FFI | 计划阶段强制批量/游标；验收含批量形态 | 该成员不 wire，保持显式失败 |
| `conform` 永久停车 | 长期无类切 Mode B | 每类登记 owner/切换单元；按 LS 顺序推进；覆盖率进汇报 | 不涉及代码回滚；重排计划 |

**总体回滚原则**：一个类＝一个独立提交；回滚＝恢复手写 `Xxx`、删除生成 `Xxx`、`proxy-plan.json` 改回 `conform`。清单按版本回滚；不提供运行时"关生成器"开关（那会变成兼容模式）。

---

## 5 开工前置检查单（C7–C10 落地后逐条确认）

1. `git rev-parse HEAD` 记录；确认 C7–C10 已合并，工作树干净。
2. `grep -n 'NATIVE_MEM_PROPERTY' MemoryMapDB.java`：确认产品路径无 switch，或仅测试树可达。
3. `grep -n 'public static void set.*ForTests\|public .*FromNative\|public .*Native.*Handle'`：确认 R0 的 `t1-delta` 与代码一致，且无未登记 public 成员。
4. `pwsh check-thin-shell.ps1 -Mode Strict`：确认 A 类=0；`generated` 规则集已定稿。
5. `ls docs/programdb/proxy`：确认 `baseline.lock`、`t1-delta.json`、`ls1-memory-v1.json` 尚不存在（M1 才建）。
6. 确认 `MemoryMapDB`/`MemoryBlockDB` 在 C7/C8 后 public 签名未变；若有变化，先重生成 `t1-delta`，再冻结清单。
7. 确认 `DBIndexedTableTest` 的 22/24 失败不进入 proxygen CI 的必跑集（或另立单修）。
8. 以上全绿后启动 M0；M2 之前再复核一次 C7 的 `getBytesJava`/`JavaMemBlockStructureOracle` 是否已离开 `src/main`。

---

## 6 与既有裁决的关系

- 不推翻 C7–C10：C7 决定"何时可切 Mode B"，C8 决定 mapped 创建用例，C9 决定 `generated` 零容忍落点，C10 决定测试旁路不可继承。
- 不推翻 S-1：M0/M1 严格按 S-1 §3–§7 执行；本文只补"基线锚定（R0）、MVP 顺序（R1）、首类选择（M2）、两次门禁接入（R4）"。
- 不推翻 DA198（原 DA194，因与 LS-1 C10 重号改号）：proxygen 内核保持 source-kind/backend 可扩展，本文不产出 T3 制品。
