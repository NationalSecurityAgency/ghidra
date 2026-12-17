# T1 目标规格：Rust 拥有全部非 UI 语义，Java 保留签名级镜像薄壳

日期：2026-12-14（Asia/Tokyo）
状态：**草案**——由 DA171 登记；§9.1 三项已由 owner 于 2026-12-14 裁决（DA172），其余未决。本文只定规格与判据，**不排期、不改代码、不改任何开关默认**。
依据：DA70（三种部署形态）、DA71（原生库兼容是硬要求）、DA72（T1/T2/T3 定位，**本条修订其 T1 表述**）、DA73（反编译器保持 C++）、DA74（承诺无 JVM 依赖 + A→B→C→D 路线）。
关系文档：`../rust-core-boundary-contract.md`（§1.4 形态、§2 所有权、§3 ABI、§6 差分矩阵）、`rust-engine-roadmap.md`、`api-bridge-notes.md`、`semantic-boundary.md`、`../STAGE-INDEX.md`（编号唯一权威）。
路径约定：本文内 `docs/...` 与 `Ghidra/...`、`native/...` 均为仓库根相对路径；无前缀的文件名指本目录（`docs/programdb/design/`）同级文档。

---

## 0 一句话

T1 的终态形状是：**Rust 引擎拥有 Ghidra 除 UI 外的全部语义**（存储、程序模型、分析、框架服务），**Java 侧保留签名级镜像的对象模型作为薄壳**（保留类/接口/字段/注解/异常签名，实现体只做编组与转发，不含算法、表所有权与缓存策略），JVM 在 T1 仍是宿主进程。T2 相对 T1 只更换「谁起进程、JVM 何时在场」，**不再迁移任何语义**。

---

## 1. T1 的定义（修订 DA70/DA72）

| 项 | DA70/DA72 原表述 | T1 新定义（DA171） |
|---|---|---|
| T1 定位 | 过渡阶段：引擎 + Java 兼容壳，Java 进程为主 | 过渡阶段，**语义归属已到位**：Rust 拥有全部非 UI 语义，Java 只剩薄壳；Java 进程仍为主机 |
| 语义归属 | 存储与核心逻辑在 Rust，语义层「保留 Java」 | Rust 拥有存储 + 程序模型 + 分析 + 框架服务语义；Java 保留**签名**、不保留**实现** |
| 壳的职责 | 兼容宿主 | 签名级镜像 proxy + 编组/异常映射/句柄身份/回调派发；无算法 |
| 兼容目标 | 原版 `GhidraScript` 与插件生态 | 不变（脚本与插件零改代码可跑） |
| 与 T2 的差 | T1→T2 是形态切换 | T1→T2 只剩三项：进程归属、JVM 生命周期、脚本宿主装载；**语义零迁移** |
| T3 | 暂缓 | 不变（暂缓；「能打开原生库」的要求已并入 T2） |

### 1.1 硬约束（继承契约 §1.4 四条 + 新增一条）

1. **引擎自足**：任何正确性与持久化语义不得以「Java 侧在场」为前提；T1 阶段即须可验证（每域一条无 JVM 证据，§6.3）。
2. **壳只做适配**：量化判据见 §4.5 薄壳门禁。
3. **形态可裁剪**：ABI 不得依赖 JVM、全局单例、`Application`；句柄与回调自足。
4. **同一份库、同一格式**：不得为形态差异引入格式分支（否则 O1 失效）。
5. **（新增）语义一次性到位**：T1 完成后不得再有「把语义从 Java 搬进 Rust」的迁移，否则 T2 退化为第二次重写。任何在 T1 阶段选择「先留 Java 实现、后补 Rust」的范围，必须在 §9.2 登记并给出终态归属。

### 1.2 与 roadmap A/B/C/D 的关系

`rust-engine-roadmap.md` 的 A（存储）→ B（程序模型）→ C（分析）→ D（脚本宿主）**四阶段全部属于 T1 范围**；T1 达成 = A+B+C+D 的出口判据全部满足。roadmap 的阶段划分与依赖顺序不变（§10），改的是「T1 只含 A」这一隐含读法（差异登记见 §8）。

---

## 2. 范围

### 2.1 纳入（T1 必须覆盖）

| 面 | 模块 / 包 | 规模（口径见 §2.4） | T1 归属 |
|---|---|---|---|
| 存储与文件格式 | `Ghidra/Framework/DB`（`db`、`db.buffers`） | 127 文件 / 54,101 行 / UI 耦合 0 | Rust 拥有全部语义；Java 保留 `db.*` 公开签名 |
| 程序模型（接口树） | `ghidra.program.model` | 695 文件 / 124,229 行 / 176 个 public interface | Java 保留签名；语义归 Rust |
| 程序模型（实现树） | `ghidra.program.database` | 386 文件 / 112,464 行 / 12 个 public interface | 实现体归 Rust；Java 保留签名与扩展点 |
| 程序工具 / 反汇编 / p-code | `ghidra.program.util`、`ghidra.program.disassemble`、`ghidra.pcode`、`ghidra.pcodeCPort` | `program.util` 114 文件 / 16,477 行；`disassemble` 6 / 3,669；`pcodeCPort` 144 / 18,752（子代理实测，未逐项复核） | 语义归 Rust；Java 保留签名 |
| 分析器与自动分析 | `ghidra.app.plugin.core.analysis` + `ghidra.app.services` 分析相关 | `core.analysis` 54 文件 / 16,367 行 | 调度与内置分析器归 Rust；`Analyzer` 扩展点签名留 Java |
| 命令层 | `ghidra.app.cmd` | 126 文件 / 19,083 行 | 语义归 Rust；Java 保留签名 |
| 脚本宿主 | `ghidra.app.script` | 24 文件 / 8,036 行 | 宿主装载留 Java；脚本所见 API 为薄壳 |
| 导入 / 导出 / headless | `ghidra.app.util.{bin,opinion,importer,exporter,headless}` | `bin` 899 文件 / 134,370 行；`opinion` 72 文件；`importer` 19；`exporter` 17；`headless` 8 | 逻辑归 Rust；`Loader`/`Exporter` 扩展点签名留 Java |
| SLEIGH / 语言 | `ghidra.pcodeCPort.slgh_compile`、`ghidra.app.plugin.processors.sleigh`、`Ghidra/Processors` 数据 | Java 编译器 23 文件 / 6,233 行；语言定义本体为数据文件 | 见 §5.6 |
| 反编译器 | `Ghidra/Features/Decompiler`（Java API 面）+ `src/decompile/cpp` | C++ 232 个源文件；Java 面 207 文件 / 34,798 行（子代理实测，未复核） | C++ 保持（DA73）；Java API 面为薄壳；Rust 经 FFI |
| 框架服务 | `Framework/Project`（非 UI）、`Framework/Generic`（非 UI） | Project 367 文件 / 66,380 行；Generic 439 / 76,253（子代理实测，未复核） | 见 §5.7 |

### 2.2 排除（明确不在 T1）

- **UI 层**：`Framework/Docking`、`Framework/Gui`、`Framework/Graph` 的 UI 部分，以及 `Features/Base` 中 UI 耦合部分（3,500 个主源文件中 1,416 个含 UI import）。
- **反编译器 C++ 本体**：保持 C++，Rust 经 FFI 调用（DA73 不变）。
- **语言定义数据文件**：`.slaspec` / `.sinc` / `.sla` / `.pspec` / `.cspec` / `.ldefs` 不迁移、不改格式。

### 2.3 待裁决（本文只给建议，不代裁决）

| 项 | 建议 | 理由 |
|---|---|---|
| `Ghidra/Debug/*`（Debugger、TraceModeling 等） | T1 不纳入，只登记接口边界 | 与 UI 耦合面大（Debugger 435 文件中 314 个含 UI import，子代理实测未复核），且不属「打开库→分析→存盘」主链 |
| `Features/VersionTracking`、`Features/BSim` | T1 不纳入 | 依赖分析产物的二次功能，主链完成后可作为薄壳消费者 |
| `Features/GhidraServer` / `ghidra.framework.protocol` | T1 不纳入，但 ABI **不得**假设单进程独占文件 | 多用户语义会反向约束引擎自足 |
| `Features/PDB`、`Features/FileFormats`、`Extensions/*` | 不排除，按导入链排后 | 属导入面，判据随 §5.6 |

### 2.4 规模锚点（实测）

统计口径：`find <路径> -name '*.java'`，仅 `src/main/java`，排除 `src/test*`、`ghidra_scripts`、`data`；行数为物理行（含注释与空行）。UI 耦合 = 含 `^import (javax\.swing|java\.awt|docking\.|ghidra\.app\.plugin)` 的文件数。

| 锚点 | 值 | 复核 |
|---|---|---|
| `ghidra.program.model` | 695 文件 / 124,229 行 / 176 个 public interface | 本轮实测 |
| `ghidra.program.database` | 386 文件 / 112,464 行 / 12 个 public interface | 本轮实测 |
| `Framework/DB` | 127 文件 / 54,101 行 / UI 耦合 0 | 本轮实测 |
| `Features/Base` | 3,500 文件 / 701,950 行 / 1,416 个含 UI import | 本轮实测 |
| `ghidra.app.plugin.core.analysis` | 54 文件 / 16,367 行 | 本轮实测 |
| `ghidra.app.util.bin` | 899 文件 / 134,370 行 | 本轮实测 |
| `AutoAnalysisManager.java` | 1,801 行 | 本轮实测 |
| Rust 内核 `native/ghidra-native/src` | 38 个 `.rs` / 55,803 行 / 244 处 `#[no_mangle]` | 本轮实测 |
| Rust 集成测试 `native/ghidra-native/tests` | 8 个 `.rs` / 2,245 行 | 本轮实测 |

> 表中标注「子代理实测，未复核」的数字来自本轮调研子代理，未由主 agent 逐项重跑统计；引用为判据前须复核。

---

## 3. 架构与所有权

### 3.1 四层

| 层 | 拥有 | 不拥有 |
|---|---|---|
| **Rust 引擎**（`native/ghidra-native` 扩展） | 文件格式与页/缓冲/表/索引/事务/恢复；地址、内存、Listing、符号、函数、数据类型、引用等对象模型语义；undo/redo 与变更集；事件**产生规则与顺序**；分析调度与内置分析器；导入导出与 headless 逻辑 | Java 类/接口签名、Java 异常类型、Java 对象身份、脚本注入字段 |
| **Java 薄壳** | 公开类/接口/字段/注解/泛型/异常声明的**签名**；参数编组与拆箱；错误码→异常映射；句柄表与对象身份；监听器 / `TaskMonitor` / `MessageLog` 回调派发；扩展点装载 | 任何算法、语义判断、表所有权、记录编解码、缓存策略、版本迁移、undo 语义、事件产生 |
| **C++ 保持层** | 反编译器本体（DA73）；SLEIGH 运行时（现有 `ghidra_disasm` 切片） | — |
| **数据层** | `.slaspec`/`.sinc`/`.sla`/`.pspec`/`.cspec`/`.ldefs`；`.gbf`/`.prp` 格式 | — |

### 3.2 判定规则（在契约 §2 的规则上扩展）

- 答案取决于「文件里长什么样」「顺序/版本/错误分类」→ **Rust**（契约 §2 原规则）。
- 新增：答案取决于「语义上发生了什么」（函数是否被创建、符号是否被移动、数据类型是否解析成功、事件是否应该发）→ **Rust**。
- 答案取决于「Java 调用方看到什么形状」（签名、字段、注解、异常类型、回调到达顺序）→ **Java 薄壳**。

### 3.3 边界规则（继承契约 §2.1 五条 + 新增两条）

6. 壳**不得持有语义状态**：除句柄表与「同一句柄 ↔ 同一 Java 对象」的弱引用映射外，壳内不得有决定可见性的缓存（`DbCache` 之类身份缓存的真相在 Rust，见 §4.3）。
7. Rust **不得回调 Java**，除 §4.4 白名单四类；回调只能发生在批边界，不得在持有可变遍历时发生。

---

## 4. Java 薄壳规格

### 4.1 必须保留的签名面（镜像）

- `ghidra.program.model` 的 176 个 public interface 与 `ghidra.program.database` 的 public 类/接口：方法签名、泛型、字段、注解、`throws` 声明、默认方法体（默认方法体属签名面，但**不得**承载语义分支，见 §4.5）。
- `GhidraScript` 的注入字段（`Ghidra/Features/Base/src/main/java/ghidra/app/script/GhidraScript.java:143` `protected GhidraState state;`、`:147` `protected Address currentAddress;`）——字段不是方法，proxy 必须是真类。
- 迭代器/集合外观（`Iterator`/`Iterable`/`List` 返回类型）与 `TaskMonitor` / `MessageLog` / `DomainObjectListener` 接口。
- 扩展点接口：`Analyzer`、`Loader`、`Exporter` 与 `ExtensionPoint` 体系，供第三方插件实现。

### 4.2 必须离开 Java 的东西

算法与语义判断、表所有权与记录编解码、缓存策略与失效规则、`*AdapterV0..Vn` 版本迁移逻辑、undo/redo 与 `ProgramChangeSet` 语义、事件产生规则与顺序、锁与事务真相、导入导出与 headless 的业务逻辑。

### 4.3 对象身份与生命周期

- **值对象**（`Address`、`Register`、`Scalar` 等不可变值）：Java 侧可保留为值对象或轻量 proxy，语义（`equals`/`hashCode`/比较/编码）必须与 Java 引擎逐项一致。
- **实体对象**（`Symbol`、`Function`、`DataType`、`CodeUnit`、`Reference` 等）：Java 对象 = Rust 句柄（`u64`）+ epoch；同一句柄在同一 epoch 内必须映射到同一 Java 对象（身份稳定，脚本可把对象存进集合再取出）。
- **失效**：undo/redo、事务回滚、表所有权变更、恢复导入 → Rust 递增 epoch；旧句柄下一次调用返回 `invalid_state`（与契约 §3.4 第 2 条同构），壳必须映射为 Java 侧既有异常，**不得**静默按旧句柄继续。
- **身份缓存**：`program/database/DbCache.java`（`WeakReferenceCache` + `Lock`）的**真相**归 Rust；壳侧只允许「句柄→Java 对象」的弱映射，不得用它决定「对象是否存在 / 是否最新」。

### 4.4 跨界协议

- **回调白名单（四类）**：① `DomainObjectListener` 事件派发；② `TaskMonitor` 进度与取消；③ `MessageLog`；④ 扩展点装载结果（`ClassSearcher` / `ExtensionPoint`）。除此之外 Rust 不回调 Java。
- **重入规则**：回调只能发生在批边界；Rust 在回调前必须释放可变借用；取消检查点设在批边界与长循环内；回调抛出的异常按异常映射表跨回。
- **异常映射**：沿用契约 §3.2 五类（`invalid_argument` / `invalid_state` / `io` / `closed` / `unsupported`），并为语义层补齐 O3 所需的映射表；受检异常表达的正常控制流（`MemoryAccessException`、`DataTypeConflictException` 等）必须在同一步抛出。
- **批量与游标**：任何遍历型 API 必须走批量行流/游标（沿用 `gn_table_raw_iter_*` 与 LS-3/LS-4 已落地的索引行流形态），**禁止**逐对象 downcall。这是 `api-bridge-notes.md` §2.7「性能反噬」的直接对策，属规格硬要求。
- **线程**：JNI 线程附着/解附与 Rust 线程池的对应规则须在实现前落字（§9.2 第 7 项）。

### 4.5 薄壳门禁（可验证）

「薄」必须可机械检查，而不是口头承诺。建议门禁（具体规则与豁免清单待裁决，§9.2 第 6 项）：

1. proxy 方法体只允许：参数编组、空值/边界检查、一次 FFI 调用（或一次批量调用）、错误码→异常映射、返回拆箱、句柄记账。
2. proxy 方法体**不得**出现：语义分支（空值与错误码分支除外）、循环（纯编组循环除外）、对 `db.*` 内部实现的引用、表名/字段名常量、跨方法的可变状态。
3. 壳层**不得**新增「缓存/策略」类；新增壳类只能是签名镜像或编组工具。
4. 门禁实现建议：字节码或源码静态扫描 + 白名单豁免表，落在 `docs/programdb/tools/`，与既有门禁脚本并列。

### 4.6 生成方式（已定，2026-12-14，DA172）

proxy 由工具链**全量生成**，不手写签名镜像的方法体：

1. **签名清单来源＝编译后字节码**（ASM 读 `.class`：方法描述符、泛型 `Signature` 属性、`throws`、注解、`MethodParameters`）；Java 源码只作人工复核与参数名补充。理由：清单必须与原版逐字一致，源码侧的多行签名、泛型与注解的解析易错；字节码是编译器归一化后的确定形态。
2. **代码生成，不手写**：生成器同时产出 Java 壳与 Rust 侧 `extern "C"` 桩、句柄类型、编解码骨架，真逻辑手写在桩后。手写只允许出现在**编组工具类**（缓冲读写、句柄表、错误码映射表），不允许出现在签名镜像的方法体里。
3. **生成物入库**：清单快照 + 生成脚本 + 生成物同库入库；薄壳门禁须含「重跑生成器后 diff 为空」，禁止手改生成物。
4. **开通顺序不等于发行状态**：全量骨架一次生成，按 §5.5 的触达频次顺序分批开通与验收；因产品发行物不含 Java 引擎（§9.1 第 2 项），**未开通的签名在产品内只能显式失败，不得静默回退**；发行前全量签名必须全部开通。

---

## 5. 域规格

### 5.1 存储与文件格式（roadmap A）

**现状**：Rust 内核 `native/ghidra-native/src` 38 个 `.rs` / 55,803 行 / 244 处 `#[no_mangle]`（本轮实测）。页/缓冲管理（`db/bmgr.rs` 4,985 行）、`ChainedBuffer`（`db/chained.rs` 2,394）、长键 B+ 树表存储（`db/btree/engine.rs` 2,887、`db/table.rs` 1,147）、change-map（`db/changemap.rs` 923）、`.grf` 恢复（`db/recovery.rs` 1,676）、无 JVM 读取（`db/native_reader.rs` 1,084 + `src/dbdump.rs` 375）各模块均在场（文件与行数本轮实测）；**各模块的实现完备度未逐项复核**，下表只列有原文证据的「已知未实现」缺口。

**缺口（T1 必须补齐）**：

| 缺口 | 证据 | T1 目标 |
|---|---|---|
| 字段键表（非长键）写路径 | **已部分落地**：`native/ghidra-native/src/db/ffi_table.rs:889`（`gn_table_put_fieldkey`）、`:944`（`gn_table_delete_fieldkey`）、`native/ghidra-native/src/db/btree/engine.rs:1091`（`fn fieldkey_write(table: u64, key: &[u8], body: Option<&[u8]>) -> Result<(i32, bool), i32>`），DA131–DA136 已对拍双向互读；**未覆盖**就地改写、chained 体写与分裂——`ffi_table.rs:883-885` 原文「splits, updates and chained bodies refuse for now」（盘点 `A02`=`R?`）**【2026-12-15 回填：T1 G7 已收口，`A02` 已转 `R`（更新就地改写与 chained 体写已对拍），本行「未覆盖」为 DA173 时快照；证据见 `docs/programdb/evidence/rust-core/g7/CONTRACT.md`】** | 补齐 `A02`：更新就地改写与 chained 体写形态，与 Java 逐字节对拍（地基单元 `G7`） |
| 跨调用事务 | `native/ghidra-native/src/db/btree/cursor.rs:6-7`：游标不跨 ABI 调用保留 pin，只有操作级 `OpJournal` | 引擎自持事务（开始/提交/回滚/同线程重入计数），不依赖 Java 侧 pin |
| 崩溃恢复 | `native/ghidra-native/src/db/recovery.rs:1-3`：实现的是 `.grf` 恢复快照 | **已裁决（DA174，理由经 DA175 改写）**：以 `.grf` 快照为准，A/B 选取与逐页应用编排下沉 Rust，**不引入 WAL**（Java 无 WAL，且恢复点粒度不在可观察集）；口径须与 Java 引擎一致（O4/O5）；地基单元 `G4` |
| 记录号分配（C2-b） | 契约 §1.4 第 1 条、`uc-c2-record-keys.md` §8 | 引擎自持 master 表与记录号计数器 |
| 复合键比较（C5） | **已覆盖**（盘点 `A08`=`R`，不再列为缺口）：`native/ghidra-native/src/db/table.rs:90-149` 按列符号与 Java `String` 顺序编码键分量；契约 §10.1 第 5 条记 34 张索引表逐字节对拍 PASS（`docs/programdb/rust-core-boundary-contract.md:284-295`） | 不重做、不重新取证 |
| 游标失效（C6） | 分页迭代靠 `last_key` 续读（`native/ghidra-native/src/db/table.rs:239-249`、`:683-685`，导出 `native/ghidra-native/src/db/ffi_table.rs:1545` `gn_table_last_key_in_range`），无 Java `modCount` 等价代际（盘点 `A10`=`J`） | 引擎侧游标失效代际（地基单元 `G2`） |

> **订正（2026-12-14，DA173）**：①「写路径未实现」原以 `native/ghidra-native/src/db/btree/fieldnode.rs:21-22`、`fieldkey.rs:23-24` 的模块注释为证据，该注释已过期——写路径主体（insert/delete）已落地并对拍，剩余只是就地改写/chained 体/分裂（见 #1 行）；⑤ 复合键比较已由 `table.rs:90-149` 覆盖。两项订正依据 `../inventory/2026-12-14-SUMMARY.md` §4 第 1–2 行与 `../inventory/2026-12-14-storage-kernel.md`。⑥ 原措辞「只有操作级 `OpJournal`」按实测改为「靠 `last_key` 续读」，缺口本身成立。

> **同步（2026-12-14，DA175）**：① 崩溃恢复行按 `Q2` 收口：以 `.grf` 快照为准、A/B 编排下沉 Rust、不引 WAL，理由为「Java 无 WAL + 恢复点粒度不在可观察集」（地基单元 `G4`）；② schema 版本（`G5`）：引擎只暴露存储的版本值（只读版本入口），判定与升级留在 adapter/壳侧，`GN_E_SCHEMA_VERSION`（`-11`）登记契约 §3.2；③ 事件（`G6`）：严格逐事件顺序之外，队列不得丢事件，溢出须显式失败或扩容（`Q1` 补句）。

> **同步（2026-12-15，G1–G7 收口）**：本表 §5.1「缺口」六行均为立项期（2026-12-14）快照；T1 地基已全部落地提交——字段键写形态 `G7`（A02→R）、事务与游标代际 `G2`、崩溃恢复 `G4`、记录键计数器与 master 绑定 `G1`、schema 版本 `G5`、事件 `G6`（含 DA175 修订），证据 `docs/programdb/evidence/rust-core/g*/CONTRACT.md`。§5.1 第 171 行的文件/行数/导出数计数同为立项期实测，不等于当前值。

**判据**：沿用契约 §5/§6/§7 的 UC-C1…UC-C4 单元完成定义与 O1–O5；每片 `M3` 留无 JVM 读证据（roadmap §2 第 3 条）。

### 5.2 程序模型（roadmap B）

按 `../STAGE-INDEX.md` §4.1 的 `LS-n` 业务域推进，**每域终态是「语义在 Rust、签名在 Java」**：

| 域 | `program.database` 子包 | 规模（子代理实测，未逐项复核） | 语义归属后的要点 |
|---|---|---|---|
| 内存 | `mem` | 22 文件 / 8,167 行 | 块字节平面与地址映射归 Rust（`LS-1` 已完成 M3） |
| Listing / 代码单元 | `code` | 33 文件 / 12,351 行 | 指令/数据/注释语义归 Rust（`LS-2` / `LS-2b`） |
| 符号 | `symbol` | 45 文件 / 12,551 行 | 符号/命名空间/历史/equate（`LS-3`） |
| 函数 | `function` | 23 文件 / 7,691 行 | `LS-6`（候选） |
| 数据类型 | `data` + `dtarchive` | 94 文件 / 29,159 行 + 11 文件 / 3,187 行 | `LS-5a/b/c`，含版本迁移 adapter |
| 引用 | `references` | 22 文件 / 5,498 行 | `LS-7`（候选） |
| 地址映射 | `map` | 13 文件 / 4,370 行 | `LS-4` |
| 模块 / 树 | `module` | 13 文件 / 3,453 行 | `LS-10`（候选） |
| 书签 / 重定位 / 源映射 / 属性 / 外部 / 寄存器 | `bookmark` / `reloc` / `sourcemap` / `properties` / `external` / `register` | 14 / 9 / 10 / 11 / 4 / 6 文件 | `LS-8` / `LS-9` / `LS-11` 等 |

**三条域级硬要求**：

1. **版本迁移 adapter**（`*AdapterV0..Vn`）的迁移逻辑归 Rust；Java 保留类签名与「升级入口」外观。理由：迁移是持久化语义，按 §3.2 判定规则属 Rust 侧。
2. **记录编码**（`Address` / `DataType` 编进 `db.Record` 的部分）归 Rust。这是 `semantic-boundary.md` §5 第 3 条障碍的正面处置——不是「不可行」，而是「必须连同 adapter 一起下沉」。
3. **每域出口判据** = O1–O5 + O6/O7（§6.1）+ 无 JVM 证据 + 薄壳门禁；缺一不得记为该域完成。

### 5.3 事务、undo/redo、事件、锁

| 项 | 现状锚点 | T1 归属 |
|---|---|---|
| 事务 | `db/DBHandle.java:480`（`synchronized` 单活）、`:507` `endTransaction` | 引擎拥有事务真相（开始/提交/回滚/同线程重入计数）；Java 保留 `db.Transaction` 外观 |
| undo/redo 与变更集 | `program/database/ProgramDB.java:802` `getChanges()`；`ProgramDBChangeSet` | 语义级反向操作归 Rust；Java 保留 API 与事件参数外观 |
| 事件 | `DomainObjectAdapter.java:320-325`（`fireEvent` 受 `eventsEnabled` 控制，`:57`、`:332`）；`ProgramDB` 各 `fireEvent` 重载 | **产生规则与顺序归 Rust**（新增 O6，§6.1）；**派发到 Java 监听器归壳**；批量操作期间禁用事件、结束后统一 fire 的语义必须逐项等价 |
| 锁 | `ghidra.util.Lock`（`ReentrantReadWriteLock` 包装） | 引擎拥有读写锁真相；Java 保留外观 |

### 5.4 分析器与自动分析（roadmap C）

- **调度归 Rust**：`AutoAnalysisManager`（`Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/analysis/AutoAnalysisManager.java`，1,801 行）的任务队列、优先级、依赖、增量分析、取消与确定性顺序在 Rust 侧实现；Java 保留 API 外观（headless 与插件调用点不改）。
- **内置分析器归 Rust**：`core.analysis` 54 文件 / 16,367 行及各处理器自带的分析器实现迁 Rust。
- **扩展点必须继续可用**：`Analyzer`（`ghidra/app/services/Analyzer.java`，13 个抽象方法 + 1 个 default 方法；类名必须以 `Analyzer` 结尾才会被 `ClassSearcher` 发现，见 `:30-31`）由第三方实现时必须零改代码可跑——它们拿到的是**薄壳 `Program`**，经 §4.4 的批量/游标接口访问引擎。因此：
  - 调度器必须能跨语言驱动 Java 分析器（`added` / `removed` 回调进 Rust 队列，属 §4.4 回调白名单的扩展项，须在实现前落字，§9.2 第 9 项）；
  - 分析器常用的遍历型调用必须有批量形态，否则 `api-bridge-notes.md` §2.7 的性能反噬会直接落在分析热路径上。
- **判据**：全量分析产出与 Java 引擎逐项等价（roadmap 阶段 C 原判据 `state.json`），并补 O6 事件序列与 O7 分析产出等价（§6.1）。

### 5.5 脚本宿主与 Java API 兼容面（roadmap D）

- 原版 `GhidraScript` 零改代码可跑；字段注入、反射、受检异常控制流必须成立（`api-bridge-notes.md` §2.1 / §2.5 / §2.6）。
- JVM 约束沿用既有结论：一个进程只能建一次 JVM；`JNI_CreateJavaVM` 必须带 `-Djava.system.class.loader=ghidra.GhidraClassLoader`（`Ghidra/RuntimeScripts/support/launch.properties:8`）。T1 阶段 JVM 常驻；T2 改为延迟/按需——这是 T1→T2 的主要差异之一（§7）。
- **兼容边界（已定，2026-12-14，DA172）**：取**原版 API 全量签名镜像**，不裁子集。依据见 §9.1 第 3 项实测——仓库内 347 个脚本触达 1,065 个 API 名字（对应 9,846 条签名），裁到最常用的 500 个名字仍有 205 个脚本会踩到未镜像方法；且 oracle-only 之后产品内无 Java 引擎可退，子集会变成硬断崖。**开通与验收按触达频次分批**（top200 → 1,065 → 全量），验收基准＝仓库内脚本逐步变绿；分批只是开发与验收顺序，不得作为发行状态。

### 5.6 导入/导出、headless、SLEIGH/反汇编、反编译器桥

| 面 | 现状 | T1 处置 |
|---|---|---|
| 导入 / 导出 | `app.util.bin` 899 文件 / 134,370 行；`opinion` 72 文件；`importer` 19；`exporter` 17 | 解析与业务逻辑归 Rust；`Loader`/`Exporter` 扩展点签名留 Java，第三方实现零改代码可跑 |
| headless | `app.util.headless` 8 文件 | 编排逻辑归 Rust；CLI 参数与输出形态不变 |
| SLEIGH / 语言 | Java 编译器 `pcodeCPort.slgh_compile` 23 文件 / 6,233 行；C++ 运行时 + `.sla` 数据 | 语言定义数据不动；C++ 运行时保持；Java 编译器与 `SleighLanguage` 的**语义**归 Rust（反汇编切片已有 C++ FFI 基础，见 `docs/disassembly/`） |
| 反汇编 | `ghidra_disasm.dll` FFI 切片，默认关闭（2026-12-11 撤销默认开启，见 `docs/FOLLOW-UPS.md`） | T1 目标态：反汇编语义归 Rust（经 C++ SLEIGH 运行时），Java 保留 `SleighLanguage` 签名；开关默认现状不变 |
| 反编译器 | C++ 232 个源文件保持（DA73）；Java API 面（`DecompInterface` 等）已由 `docs/stage2/` 冻结 | Java API 面为薄壳；Rust 经 FFI 调 C++；**不重写反编译器** |

### 5.7 框架服务

`Application`、`TaskMonitor`、`Options`、`MessageLog`、`ClassSearcher` / `ExtensionPoint`、`Lock`、`DomainObject` / `Project` 生命周期：语义归 Rust，Java 保留签名与装载职责（扩展点发现仍是 Java 侧能力，属 §4.4 回调白名单第 ④ 类）。

---

## 6. 可观察集与验收

### 6.1 可观察集（在契约 O1–O5 上扩展）

| # | 可观察项 | 判定 |
|---|---|---|
| O1 | 文件字节 | 同输入、同操作序列产出的 `.prp`/`.gbf` 逐字节相同（不变） |
| O2 | API 返回内容与顺序 | 记录/键/行/对象返回值与迭代顺序逐条相同（扩展到语义层 API） |
| O3 | 异常类型与时机 | 同一非法输入在同一步抛同类异常（扩展到语义层与受检异常控制流） |
| O4 | 版本与 undo 可见效果 | checkpoint、undo/redo、`isChanged`/`hasUndo` 相同（扩展到 `ProgramChangeSet`） |
| O5 | 惰性 I/O 时机 | 何时触发磁盘读写相同 |
| **O6（新增）** | 事件序列 | 事件类型、顺序、参数、批量禁事件行为相同 |
| **O7（新增）** | 分析产出 | 全量分析后的表内容/状态与 Java 引擎逐项等价 |

### 6.2 差分基准

Java 引擎是 oracle，但自 DA172 起**只存在于测试树**、不进产品发行物（契约 §1.3 已修订）。T1 的差分对象是「Rust 引擎 + Java 薄壳」整体，对照测试树内的「纯 Java 引擎」。契约 §6 差分矩阵需扩展到语义层与 API 面（§8）；各片的「回退到 Java 路径」自此指**测试树内的对拍回退**，不再是产品运行时的降级路径。

### 6.3 每域一条无 JVM 证据

沿用 `dbdump --verify` + `docs/programdb/tools/verify-nojvm-read.ps1`（DA83 已工具化）。T1 要求**每个业务域**至少一条不经 Java 的读取/分析用例，否则该域不算完成。

### 6.4 薄壳门禁

§4.5 的静态判据必须进 CI；未通过不得合入壳层改动。

### 6.5 脚本集回归

原版脚本集在 T1 下跑通，输出与纯 Java 引擎一致（roadmap 阶段 D 判据）。按 §5.5 的分批顺序，开通进度以**仓库内 346 个含 API 调用的脚本逐步变绿**为可数基准（top200 开通后 43 个、1,065 个名字开通后 346 个）；发行前须全量开通。

### 6.6 性能护栏

本文**不写任何性能数字**。口径：与同机 Java 引擎做成对 A/B，阈值与豁免另立单裁决；测量纪律沿用 `docs/programdb/evidence/PERF-MEASUREMENT-GOVERNANCE-CHECKLIST.md`（`GR-C1`…`GR-C9`）与 DA65 的 G6 口径。跨界粒度要求见 §4.4（批量/游标）——那是结构性要求，不是阈值。

---

## 7. T1 → T2 过渡要求

**T2 相对 T1 只允许改三件事**：

1. 进程归属：Rust 起主进程，JVM 由 Rust 装载；
2. JVM 生命周期：按需/延迟（一个进程只能建一次 JVM，`JNI_DestroyJavaVM` 实践上不可靠）；
3. 脚本宿主装载：内嵌 JVM 的 `GhidraClassLoader` 与脚本类加载路径。

**T1 阶段必须满足的 T2 就绪约束**（否则 T2 会被迫返工）：

- 引擎核心在无 JVM 进程里可完成「打开库 → 全量分析 → 存盘 → 重开」（每域证据，§6.3）；
- 薄壳不持有语义状态（§3.3 第 6 条）；
- ABI 不依赖 JVM / 全局单例 / `Application`（契约 §1.4 第 3 条）；
- 无格式分支（契约 §1.4 第 4 条）。

**T2 就绪判据**：① 无 JVM 进程完成主链；② Rust 主进程内嵌 JVM 跑原版脚本集，输出与 T1 一致；③ 薄壳门禁在 T2 形态下仍然通过。

---

## 8. 与既有决策/文档的差异登记

| 文档 | 原表述 | T1 新口径 | 处置 |
|---|---|---|---|
| DA70（`../decision-log-da064-091-l2-definition.md:232`） | T1 = 引擎 + Java 兼容壳，Java 进程为主 | 语义归属已到位，Java 只剩签名级薄壳 | 标题下加修订注记（DA171） |
| DA72（同上 `:301`） | T1 过渡、T2 终态、T3 暂缓 | T1 仍为过渡，但**语义不再在 T1→T2 之间迁移** | 同上 |
| DA73（同上 `:330`） | 反编译器保持 C++ | 不变 | 无需改 |
| DA74（同上 `:351`） | 承诺无 JVM 依赖；A→B→C→D 路线 | 不变；四阶段全部属 T1 范围 | roadmap 加注记 |
| 契约 §1.3 | Java 引擎不得删除、不降级 | **已裁决（DA172）**：Java 引擎保留为 oracle，但只进测试树、不进产品发行物；产品内不再有「兼容模式」 | 契约 §1.3 / §4-D1 / §4-D2 改写 + 原文保留注记；roadmap §3 冲突点关闭 |
| 契约 §1.4 | T1 行写「存储与核心逻辑在 Rust」 | 改为「全部非 UI 语义在 Rust，Java 为签名级薄壳」 | 修订 T1 行 + 加注记 |
| 契约 §2 | 分层只有 L0/L1 | 扩展为 Rust 引擎 / Java 薄壳 / C++ 保持 / 数据 四层 | 修订 |
| `semantic-boundary.md` §5 | 「Rust 重写语义层不可行」 | T1 以「签名留 Java、语义归 Rust」绕开三大障碍，判定改为「可行，但属重写级工程」 | 标题下加修订注记 |
| `api-bridge-notes.md` §1/§3/§5 | T2-a 镜像（工程量≈0）vs T2-b 真桥（重写级）；P 代理为重写级 | T1 明确采用**签名级镜像 proxy**（即 T2-b/P 形状），并接受「Java 侧仍有对象与 GC 开销」这一代价 | 标题下加修订注记 |
| `rust-engine-roadmap.md` | A→B→C→D 逐块下沉 | 阶段划分不变，但四阶段全部属 T1 | 加注记 |
| `../STAGE-INDEX.md` §2 | 未登记 T1/T2/T3 | 登记「部署形态 T1/T2/T3」一行，出处契约 §1.4 + DA70/DA72/DA171 | 增行（§6 要求同步留 DA） |

---

## 9. 裁决与未决

### 9.1 已裁决（2026-12-14，owner 裁定；DA172）

1. **proxy 生成工具链**（原 §9 第 1 项）：签名清单取**编译后字节码**；**全量代码生成、不手写**签名镜像方法体；**生成物入库**并由门禁禁止手改。详见 §4.6。
2. **契约 §1.3 的去向**（原 §9 第 2 项）：**oracle-only**——Java 引擎保留为差分 oracle 与 G6 的 OFF 基线，但只存在于测试树，**不进产品发行物**；产品内不再有「兼容模式」，后端不可用时显式失败而非降级（契约 §1.3 / §4-D1 / §4-D2 已改写）。
3. **兼容边界**（原 §9 第 3 项）：**原版 API 全量签名镜像，不裁子集**；开通与验收按脚本触达频次分批（top200 → 1,065 → 全量），分批不构成发行状态。详见 §5.5。

**第 3 项的实测依据**（本轮单机正则实测，口径见下，不作为永久规则）：

| 项 | 值 |
|---|---|
| 全量面（7 个包：`program.model` / `program.database` / `ghidra.util` / `framework.model` / `app.util` / `app.cmd` / `app.script`） | ≈24,800 条 public 声明行（构造器 2,362；可提取方法名 21,383；约 1,000 条泛型/跨行签名本轮正则未提取）；去重方法名 7,138 |
| 脚本语料 | 仓库内 347 个 `ghidra_scripts/*.java` / 74,910 行；346 个含 API 调用 |
| 脚本触达 | 18,181 个 API 调用点 → 命中 1,065 个 API 名字（占 7,138 的 14.9%），对应 9,846 条签名（占可提取声明的 46%） |
| 按调用点覆盖 | top50 名字 60.7%；top200 83.3%；top500 95.2% |
| 按「脚本能否完整跑通」 | top200 → 43/346 无未覆盖调用；top500 → 141/346；取满 1,065 → 346/346 |

口径与限制：名称级匹配（`名字(` 形式），通用名（`run`/`toString`/`getName`/`add`/`size` 等）会混入，同名重载被折叠成一次——故「名字数」偏乐观，「签名条数」才是生成成本口径；仓库内脚本不代表用户自有脚本，插件/`Analyzer` 实现的触达面本轮未普查，故「全量」实际大于上表。复现命令见 DA172 四、证据。

### 9.2 仍未决（需 owner 裁决，本文不代裁）

4. **范围外延**：`Debug/*`、`VersionTracking`、`BSim`、`GhidraServer`、`Extensions/*` 是否纳入 T1（§2.3 建议不纳入）。
5. **事件派发粒度**：O6 严格顺序 vs 批边界合并（与性能直接冲突）。（**2026-12-15 回填：已裁，DA174-Q1（2026-12-14）**——O6 取**严格逐事件顺序**；批量禁事件沿用 `setEventsEnabled` 既有语义（批内不产生事件）；队列不丢事件按 DA175（溢出显式失败或扩容）。本项不再未决。）
6. **薄壳门禁规则与豁免清单**：§4.5 的具体静态规则、豁免表与 CI 落点。
7. ~~**线程模型**：JNI 附着/解附与 Rust 线程池的对应规则。~~ **2026-12-17 回填：已裁，DA200**——T1 采用「native 调用同步运行在调用方 Java 线程、不引入 Rust worker/线程池、无 JNI（FFM downcall）、无 Rust→Java 回调、句柄非线程安全并由 Java 锁串行化、锁序 Java→native 单向」的最小模型；落字 §9.2.4 与 `rust-core-boundary-contract.md` §10.6 不变量 8。本项不再未决。
8. **性能护栏阈值**：另立单，不在本文固化。
9. **第三方 Java 分析器的驱动协议**：调度器跨语言驱动 `Analyzer` 的具体协议（§5.4）。

#### 9.2.1 终态归属登记（约束 5 要求；DA176 填入）

约束 5（§1.1 第 5 条）要求「任何在 T1 阶段选择『先留 Java 实现、后补 Rust』的范围，必须在 §9.2 登记并给出终态归属」。2026-12-14 复核 LS-1 内存域的三项「按收益停车」并逐条填入下表（原登记面为空）：

| 项 | 原停车理由 | 裁定（DA176） | 终态归属（产品行为） |
|---|---|---|---|
| A17 增量字节镜像 | DA117/DA118：40.3% 命中率无提速，`GHIDRA_MIRROR_DEDUPE` 默认关 | **拆条**；不属约束 5 冲突（证据错配已订正）；**不登记、不阻塞** | 不适用（非语义项）：镜像语义由 A04/A12 覆盖；增量镜像留作性能优化，解冻另立单 |
| A18 `rebuild` | DA116：真实周期 0 调用，内核未实现 rebuild | **不能登记「终态留 Java」**；判 **产品内显式失败** | 产品内 `DBHandle.rebuild` / `Table.rebuild` 抛 `UnsupportedOperationException`（不降级到 Java 引擎）；`ConsistencyCheck` 脚本的 `isConsistent` 仍走内核 `gn_table_is_consistent`，不一致时报告「本构建不支持 rebuild」并停止、不提供 rebuild 分支；Java 引擎的 rebuild 只保留在测试树 oracle |
| A19 字段键表（`key_type≠3`） | DA115：收益 0.035%，点查 ABI 未实现 | **移出 LS-1 计数 → `UC-C2`**（能力已在 Rust，缺的是点查 ABI + 接线） | 终态归 `UC-C2`；残余「点查 ABI + 接线」与 G7 同片收口 |
| A02 建块行写（V3 `Memory Blocks` / `Sub Memory Blocks` 行编码与写入） | C8 恢复 mapped 子块创建后，建块行（`createMemoryBlockRecord` / `createSubBlockRecord` / `memBlockTable.putRecord`）仍由 Java 壳侧写入；内核只做 `decodeBlockRowV3` / `encodeBlockRowV3` 编解码对拍 | **登记为终态 Rust**（不判「终态留 Java」）：C8 只恢复产品行为与上游逐字节对齐，不改写路径归属 | 终态＝内核 `gn_mem_struct_add_block` 承接建块行写（含 mapped 子块行与块自身 Address Map 注册）；解除条件＝该导出落地并逐字节对拍通过；后续单元 **C11** |

> 口径：进入本登记的是「T1 阶段先留 Java、后补 Rust」的语义项；被判「T1 必迁」的语义项不入本表（A11 按 DA176 改判「T1 必迁」，归属 `t1-ls1-memory-spec.md` U6；A13 由 G1 解除、壳侧尾巴为 `t1-ls1-memory-spec.md` U0）。对照口径与逐项说明见该规格 §1.3 与 DA176。

> **实施状态（2026-12-16，DA185）**：A18 的终态行为截至 HEAD `feae61c345` **未实施**——`Ghidra/Framework/DB/src/main/java/db/Table.java:540`、`db/DBHandle.java:201`、`Ghidra/Features/Base/developer_scripts/ConsistencyCheck.java:82` 三处均无显式失败守卫，脚本仍调 `dbh.rebuild(monitor)`。现登记为 LS-1 残余债务 **D8**（`../evidence/rust-core/ls1/CONTRACT.md` §4）；**裁定不变**（不得改登记为「终态留 Java」），实施另立单元并按契约 §1.2 先红后绿取证。A17/A19 的登记口径不变。

#### 9.2.2 LS-1 收口裁决（DA186，2026-12-16）

owner 对 `design/t1-ls1-closeout-spec.md` §5 三问及 D4 对拍口径的裁决，落字如下：

| 问 | 裁决 |
|---|---|
| **Q1** 产品壳内 Java 回退通道（收口单 §1.2 A 类六处）终态 | **下沉内核**：语义彻底归 Rust；不登记「终态留 Java」T1 例外。C2 按此逐条处置（`getBytesJava` 循环、`tryNativeStructure` false 分支、`getBlockDBNative` 交回 Java、结构操作 Java oracle、写路由 Java 分发）；默认 false 开关翻另立单。 |
| **Q2** D2 语义分叉（`native/ghidra-native/src/db/mem_struct.rs:909-912` ByteMapped 1:1 split 返回 -2） | **补 overlay 链编码**：内核接受 1:1 split，产品与 oracle 归一（C4）。 |
| **Q3** O7 与事件 11/14 是否在 LS-1 内覆盖 | **登记后续片依赖**（按 DA184 同型口径），不阻断 LS-1 收口。 |
| **Q4** D4 全库 `.gbf`/`.prp` 逐字节对拍口径（与 DA27 冲突） | **掩码后逐字节比较**：掩码墙钟时间戳、随机 fileId、程序 id、日期文本等已知非确定字段后逐字节比较。 |

约束 5 登记（Q3=b，后续片依赖）：
- **O7（分析产出）**：终态归属＝分析调度/内置分析器片（T1 分析流水线）；解除条件＝该片落地 O7 判据并取证。LS-1 收口不依赖。
- **事件 11（`BLOCK_ADDED` 无生产者）**：终态归属＝`addBlock` 内核路径（C6 后续或事件模型片）；解除条件＝addBlock 接内核并产生事件 11、补齐树投影与对象型 old/new 还原。
- **事件 14（`MOVED` 永不发，现网实发 `JOINED`）**：现网保真项，改判须单独定调；登记为后续事件模型片依赖，解除条件＝owner 单独定调。

#### 9.2.3 LS-1 收口实施裁决（DA194–DA197，2026-12-17）

owner 对 `t1-ls1-closeout-spec.md` 的实施单元 C7–C10 逐条裁决并落地，本文只登记口径：

| 单元 | 裁决 | 落地要点 |
|---|---|---|
| **C10** 测试旁路降为包内可见 | 三个测试钩子（`Table.setRebuildOracleForTests`、`MemoryMapDB.setMappedOracleForTests`、`setStructureOracleForTests`）一律去掉 `public`，只允许测试树同包调用；门禁新增 R8（`public static void set\w*Oracle` / `public void setStructureOracle` 命中即 FAIL，不可豁免） | 产品 `src/main` 调用点为零（原跨包测试调用已删除）；反射 `setAccessible(true)` 仍可绕过，本裁决只保证**源码级不可达**，作为残余风险登记 |
| **C8** 恢复 mapped 子块创建 | mapped 建块回到上游形态：删掉 `MemoryMapDBAdapterV3.createBlock/createMappedBlock` 两处 `isMappedOracleForTests()` 守卫，恢复 `updateAddressMapForAllAddresses(startAddress, length)` 与 `createBitMappedBlock`/`createByteMappedBlock` 委托 | `mappedOracleForTests` 不再控制创建，只保留「强制 Java 读」（C7 后写 Java 路径已删）；建块行写仍由 Java，登记 §9.2.1 A02（终态 `gn_mem_struct_add_block`，后续 C11） |
| **C7** 产品默认切原生、删除 switch-on Java 回退 | 开关退休：`ghidra.db.nativeMem.enabled` 常量名保留，显式 `false` 在构造期抛 `UnsupportedOperationException`（compatibility mode removed）；`manager==0 \|\| view==null` 抛 `UnsupportedOperationException`（native memory runtime unavailable） | `getBytesJava` / `setBytesJava` / `tryNativeStructure` / `getBlockDBNative` / `putByteJava` / `putBytesJava` / `nativeMemEnabled` 采样在产品源码中为 0；`tryNativeStructure` → `runStructure(op)`（void，成功返回/失败抛）；Java 结构算法与读写 Java 语义移入测试树（`JavaMemBlockStructureOracle` / `JavaMemoryWalk`）；读路径同样不得静默回退 |
| **C9** 双层门禁 + CI | 扫描集合目录级（`mem/**/*.java` + 3 个 DB 桥类，另加 `db.Table` 仅供 R8/Scope-A）；角色 proxy/marshalling/value/evidence/l0-guard，未分类新文件直接 FAIL；Scope-A 符号白名单恒 0，Scope-B 用 `thin-shell-baseline.json` 棘轮（新命中/同键增长/条目失效均 FAIL） | `.github/workflows/thin-shell-gate.yml` 串起 `cargo fmt --check` → `cargo test --offline` → `check-header-exports.ps1` → `check-thin-shell.ps1 -Mode Ratchet` → C10 R8 扫描，并设为 required check；跨平台路径改为正斜杠，避免 Linux 下扫描集合为空假 PASS |

#### 9.2.4 LS-1 收口裁定（DA198–DA202，2026-12-17）

| 项 | 裁决 | 落字 |
|---|---|---|
| **DA198** DA194 重号 | 保留 `DA194 = C10`；T3 路线改号 **DA198**，T3 文档/契约注记同步改号并保留「原 DA194 因重号改号」注；`AbiVerifier.java` 注释不改（工具源码），登记残余 | `t1-ls1-closeout-spec.md` §9.0 |
| **DA199** 多字节读/搜索 | **迁 Rust**（不登记终态 Java）：复用 `gn_mem_get_bytes_at`，新增 append-only `gn_mem_search_open/step/close` 与 `gn_mem_get_multibyte`；端序由壳传布尔值、内核组装；搜索游标绑定线程。**硬阻断 H1**＝§4.5 proxy 体禁循环 vs 取消需步进循环，裁定在 C9 角色表新增 `cursor-driver`（本轮不改脚本，列为前置） | 收口单 §9.1；契约 §10.6 第 10/11 条 |
| **DA200** 线程模型 | 同步调用在调用方 Java 线程；T1 无 Rust worker/线程池/异步；无 JNI attach/detach（FFM downcall，`gn_last_error` thread_local）；句柄非线程安全，Java 锁串行化；锁序 Java→native 单向；无 Rust→Java 回调，事件轮询；搜索游标绑定线程并显式 close | 本节第 7 项；契约 §10.6 不变量 8 |
| **DA201** `DBIndexedTableTest` 22/24 | 定性为内核 `key_shape` 不支持 **Binary indexed key（`0x35` = Long primary / Binary indexed）**，`-4=GN_E_ILLEGAL_ARG`；登记修复单元 **DBK-1**（owner=native field-key，终态=支持 `BINARY_OBJ(5)` Var key，解除=24/24 绿），**不声称已修、不阻断 LS-1** | 收口单 §9.3 |
| **DA202** C2 577 与 owner 6 项 | 577 接受为**登记债务**；owner 6 项逐项给 owner/终态/解除条件；#4 新导出授权由 DA199 解除；#1/#3 门禁口径未校准，阻断「零债务」声明；A 桶剩余归 C2i–C2m/C11/A3，无登记项才是阻断 | 收口单 §9.4 |

---

## 10. 依赖顺序（不排期）

1. 存储收口（§5.1 六项缺口）——其余全部依赖它；
2. 程序模型逐域（沿用 `../STAGE-INDEX.md` §4.1 的 `LS-n` 顺序与既有判据）；
3. 分析调度与内置分析器（依赖 2 的对象模型）；
4. 脚本宿主与 API 兼容面验证（可与 1/2 并行，尽早拿到「薄壳 + Rust 引擎」的端到端验证）。

**T1 达成** = §6 全部判据通过，且 §7 的 T2 就绪约束全部满足。
