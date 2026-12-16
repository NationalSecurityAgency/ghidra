# LS-1 D5 事件边界残余：盘点与证据（2026-12-16）

> 状态：只读盘点 + Java 测试证据补强（新增 3 例）。**无产品码改动**（无 Java 主代码、无 Rust、无 ABI、无 `.gbf` 布局、无开关默认）。归属按 DA186 Q3=b 执行，不作改判。
> 口径：Gradle 退出码不可信，以 `Ghidra/Framework/SoftwareModeling/build/test-results/test/TEST-*.xml` 的 tests/failures/errors/skipped 四元组为准；XML 会被后续运行覆盖。

## 1 D5 各项的当前真实状态

| 项 | 现状（代码证据） | 缺口 | 本批判定 |
|---|---|---|---|
| 事件 11（ADDED）生产者 | 内核常量 `native/ghidra-native/src/db/events.rs:51`（`GN_EV_MEM_BLOCK_ADDED: i32 = 11`）；`mem_struct.rs:81-85` 只有 5 个结构操作（SPLIT/JOIN/TO_INITIALIZED/TO_UNINITIALIZED/REMOVE），**没有 add-block 操作**；全 crate 无 `record_event(..., 11, ...)` 生产点（`events.rs:589/667` 仅测试用值）。Java 侧 `NativeEventDispatcher.java:95-99` 只注册 12/13/15/16/17，`:59-60` javadoc 明示 11 无生产者、无 handler。add-block 现有 6 个 Java 入口（`MemoryMapDB.java:1321-1325`、`:1365`、`:1414`、`:1444`、`:1485`、`:1529`）都走 `fireBlockAdded`（`MemoryMapDB.java:1112-1118`）直接发 Java 事件，不经内核事件面。 | 生产者缺失 | **不实施**：归属 addBlock 内核路径（DA186），需要新内核操作/事件事实与新 ABI，越片越权；方案见 §3.1。 |
| 事件 14（MOVED）永不发 | 内核 `events.rs:54-58` 注释 MOVED reserved；移动现以 kind 16 JOINED 发（`mem_struct.rs:1300-1308`）。Java `MemoryMapDB.fireBlockMoved:1130-1133` 发的是 `ProgramEvent.MEMORY_BLOCKS_JOINED`（`:1131`）；`ProgramEvent.java:29` 定义 `MEMORY_BLOCK_MOVED`，全产品代码只有监听器与 `ChangeManager.java:150` 别名，无任何 `setChanged/fireEvent` 生产点；dispatcher 不注册 14。 | 无生产者（现网保真语义） | **不改**：改判须 owner 单独定调（DA186），归属事件模型片；见 §3.3。 |
| Java 派发 | `MemoryMapDB.dispatchNativeEvents:1184-1192` → `ProgramDB` 委托；`NativeEventDispatcher.java:95-99` 注册 12/13/15/16/17；块处理器 `:296-336`；按内核 id 还原对象 `MemoryMapDB.java:359-361/1203-1209`；visible 位权威 `NativeEventDispatcher.java:38-42`；RESTORED 去重 `:46-49, 90-91, 107-109`。D1 单元 8 已闭环，本次新增测试再证。 | 无（本片范围） | 已闭环。 |
| fireBlockAdded 树投影 | `MemoryMapDB.fireBlockAdded:1112-1118`：树投影 `:1114`（`getTreeManager().addMemoryBlock`）→ `setChanged(ADDED)` `:1115-1116` → `RESTORED` `:1117`。native 侧无对应桥：`MemoryMapDB.java:359-381` 只有 changed/removed/split/joined，**无 `fireBlockAddedFromNative`**；dispatcher 无 11 handler。 | native 路径树投影未接（依赖 11 生产者） | **不实施**：等 11 生产者落地；设计 §4.4:187 要求先树投影再 emit 11，§4.5:194 要求 RESTORED 只由门控产生，将来 handler 不得重复发 RESTORED（方案见 §3.2）。 |
| 对象型 old/new 还原 | 派发器按内核 id 还原：13 用 `event.tableNum()`（`NativeEventDispatcher.java:306-314`），15/16 用 `detail.blockIdOld/New`（`:316-335`），12/16 用 `detail.addr1`（`:296-304, :327-334`），经 `MemoryMapDB` 的 `findBlockByIdForDispatch/getBlockById`（`:359-361, :1203-1209`）。本次新增测试断言：13 的 old 是当前 `MemoryBlock` 对象、12 的 old 是起始 `Address`、15 的 old/new 是两个块对象、16 的 old 是 `Address` 且 new 是合并后的块对象。 | nameBlockMap 缓存失效仍未在 native CHANGED 路径验证（见 §4） | 现状满足；**无需产品改动**。 |
| O7 | 无 O7 证据：`docs/programdb/evidence/rust-core/u7/CONTRACT.md:94`、`docs/programdb/design/t1-ls1-u7-events-bytes-changed-design.md:255`、`docs/programdb/evidence/rust-core/t1-inventory/t1-inventory.md:77`。DA186 `docs/programdb/design/t1-target-spec.md:381-384` 指定归属分析调度/内置分析器片；O7 定义 `t1-target-spec.md:266`，未覆盖见 `t1-ls1-closeout-spec.md:96`。 | 未覆盖 | **不实施**，仅登记解除条件（见 §4）。 |

## 2 本批实施（仅测试证据）

产品文件：无改动。改动文件：`Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemoryEventDispatchNativeTest.java`（新增 3 例，4 例 → 7 例；文件现 527 行；另在 `assertSameValue` :205-221 的兜底分支消息中加入对象类名以便诊断）。

| 新测试 | 行 | 断言（契约口径） |
|---|---|---|
| `testConvertEventsCarryBlockObject` | :359-412 | kind 13/17：`MEMORY_BLOCK_CHANGED` 的 oldValue 是当前块对象（`assertSame`，非值相等），newValue 为 null；两次 convert-only 各 1 条；与 JDK oracle 事件同序（`assertSameEvents`）；visible 计数 0。 |
| `testRemoveEventCarriesOldStartAddress` | :414-443 | kind 12：oldValue 是 `Address` 0x5000，newValue null；oracle 同序（只比较 `events(ProgramEvent.MEMORY_BLOCK_REMOVED)` 子表，见“红”说明）。 |
| `testSplitAndJoinEventsCarryBlockObjects` | :445-481 | kind 15：`MEMORY_BLOCK_SPLIT` 1 条，oldValue/`newValue` 分别是 0x1000 原块对象与 0x1020 新块对象（`assertSame` 于 `env.mem.getBlock`）；kind 16：`MEMORY_BLOCKS_JOINED` 1 条，oldValue 是 Address 0x1020，newValue 是 0x1000 合并块对象（`assertSame`）。 |

红/绿：

- **红（测试假设错，非产品缺陷）**：新测试首轮 `tests="7" ... failures="1" errors="0" skipped="0"`（完整类首轮日志已被后一次绿运行覆盖，保留的失败证据为单测重跑日志），失败在 `testRemoveEventCarriesOldStartAddress`：`removeBlock event[0] old (ghidra.program.database.module.ModuleDB vs ghidra.program.database.module.ModuleDB) expected:<Oracle> but was:<Native>`（单测重跑日志 `logs/event-dispatch-debug-remove.log`，`tests="1" failures="1" errors="0" skipped="0"`）。原因：`removeBlock` 在 `setEventsEnabled(false)` 窗口内 `fireEvent` 的模块/树变更记录也被 `RecordingProgram.fireEvent`（测试重写 :68-74）记录下来，其 oldValue 是 `ModuleDB`（每程序不同、不具可比性）；整表 `assertSameEvents` 因此撞上 ModuleDB。修复：测试只比较 `events(ProgramEvent.MEMORY_BLOCK_REMOVED)` 子表（:434-435），并在 `assertSameValue` 兜底分支打印类名（:205-221）。这是测试断言收窄，不是产品行为改动。
- **绿**：`logs/event-dispatch-green.log` + `logs/test-results-quartet.txt`；XML 四元组：**tests="7" skipped="0" failures="0" errors="0"**（`TEST-ghidra.program.database.mem.MemoryEventDispatchNativeTest.xml`，`timestamp="2026-12-16T13:19:11.720Z"`，`gradle-exit=0`；命令 `.\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle :SoftwareModeling:test --tests ghidra.program.database.mem.MemoryEventDispatchNativeTest`）。
- **首轮命令失败（不计红）**：并发文件编译错，`logs/event-dispatch-first.log`，`gradle-exit=1`，`:SoftwareModeling:compileTestJava FAILED`，`MemoryMapAddressSetViewNativeTest.java:70: error: cannot find symbol`（该文件由 d6d7-debt3 当时在建），XML 仍为旧 `tests="4" ... failures="0" errors="0" skipped="0"`。

补充事实（诊断所得）：`DomainObjectAdapter.fireEvent:320-328` 在 `eventsEnabled=false` 时不派发，但测试子类覆写仍会记录调用；`setEventsEnabled(true):331-343` 直接发 `DomainObjectEvent.RESTORED`（:335-336）。这与设计 §4.5 的 RESTORED 规则一致。

## 3 未实施项：判定理由与将来方案（不构成新承诺）

### 3.1 事件 11 生产者（DA186：addBlock 内核路径）

判定：**不动**。当前 add-block 是 Java/适配器 writer（`AdapterManager` + `.gbf` 块记录 + `initializeBlocks`），内核 `mem_struct` 无 ADD 操作，任何“在壳侧补发 11”的做法都会让事件来源与提交来源分裂（第二写者），并把 11 的真实性建立在壳的判断上；要真正来自内核，需：

1. 内核新增 add-block 结构操作及 `GN_EV_MEM_BLOCK_ADDED` 记录（事件字段按设计 §4.2：`table_num`=新块 id、`key`=新块起始、`len`=块大小）；新增操作枚举值必须追加、不改既有 ABI、不改 `.gbf`。
2. 壳侧 `NativeEventDispatcher` 注册 11 handler，按 `findBlockByIdForDispatch` 还原新块对象。
3. addBlock 迁移本身（写者从适配器迁到内核）由对应片承担。

以上触碰 ABI 与跨片设计，按任务约束只写方案、不实施。

### 3.2 fireBlockAdded 树投影（依赖 11）

判定：**不动**。将来 11 handler 落地后，建议的 SHELL 形态（草案，未应用）：

```java
// MemoryMapDB.java（草案，未应用）
private void fireBlockAdded(MemoryBlock newBlock, boolean fireRestored) {
    // :1114 getTreeManager().addMemoryBlock(...) 先做树投影
    // :1115-1116 setChanged(MEMORY_BLOCK_ADDED, ...)
    if (fireRestored) {
        program.fireEvent(new DomainObjectChangeRecord(DomainObjectEvent.RESTORED)); // 仅 Java 路径
    }
}
public void fireBlockAddedFromNative(MemoryBlock newBlock) { fireBlockAdded(newBlock, false); }
```

- 顺序约束：设计 §4.4:187——先驱动树投影所需块信息，再 emit 11。
- RESTORED 约束：设计 §4.5:192-194——RESTORED 唯一来源是 `gn_events_set_enabled(false→true)` 的门控导出；native handler 走 `fireBlockAddedFromNative` 不得重发；现有 Java 的 `fireBlockAdded(newBlock)` 行为保持不变。
- 该改动只有在 11 handler 存在时才有意义，单独改是死代码，故本批不做。

### 3.3 事件 14（MOVED）

判定：**不改**。现网 `MEMORY_BLOCK_MOVED` 是 Java 侧的公开事件类型（GUI 监听器依赖它），内核与壳均不产生；若将来要让 14 由内核产生，需在内核 `mem_struct` 新增 move 事实（或明确 16 与 14 的替代关系）、Java handler 与 oracle 补齐，且须 owner 先定调（DA186 明示事件 14 保真改判须单独定调）。解除条件：owner 给出定调；否则保持永不发。

### 3.4 O7

判定：**不实施**。归属分析调度/内置分析器片（DA186 `t1-target-spec.md:381-384`）；O7＝“全量分析后的表内容/状态与 Java 引擎逐项等价”（`t1-target-spec.md:266`），需该片按 O7 判据取证。

## 4 剩余项与归属

| 项 | 归属 | 解除条件 | 备注 |
|---|---|---|---|
| 事件 11 生产者 | addBlock 内核路径（C6 后续/事件模型片） | addBlock 接内核并产生 11 | 需追加 ABI 操作枚举，无 `.gbf` 改动 |
| fireBlockAdded 树投影（native 路径） | 同上 | 11 handler 存在后按 §3.2 落地 | 同时不得重复发 RESTORED |
| 事件 14 | 事件模型片 | owner 单独定调 | 现网保真不改 |
| nameBlockMap 缓存失效（native CHANGED） | 壳侧可判定小项，未验证 | 补 1 例断言（见下） | 不在 D5 残余原文，但 u7 CONTRACT:93 列为未验证项 |
| O7 | 分析调度/内置分析器片 | O7 判据取证 | — |

nameBlockMap 说明：`MemoryMapDB.fireBlockChanged:1146-1153` 在 :1152 清空 `nameBlockMap`；native 路径经桥 `:364-366` 调用它。本次未加断言（需在内核提交改名事件后验证 `getBlock(name)` 走缓存刷新），留作后续小项。

## 5 红线与并发核对

- 无产品码、无 Rust、无 ABI、无 `.gbf`、无开关默认改动；未违反 DA186/DA180。Rust 侧未改动，故本批未重跑 `cargo test --offline --lib`（内核事件面现状由 §1 常量/操作证据与既有 u7 证据给出）。
- 仅改 `MemoryEventDispatchNativeTest.java` + 本目录。未碰 `native/ghidra-native/src/db/btree/*`、`docs/programdb/evidence/rust-core/c2/*`、`MemoryMapAddressSetViewNativeTest.java`。
- 未执行 `git add/commit`。

## 6 证据索引

- `logs/event-dispatch-first.log`：首次官方命令，并发编译错（不计红），`gradle-exit=1`。
- `logs/event-dispatch-debug-remove.log`：红（测试假设错）单测重跑，`tests=1 failures=1 errors=0 skipped=0`。
- `logs/event-dispatch-green.log`：绿运行日志（官方完整命令，7 例）。
- `logs/test-results-quartet.txt`：绿 XML 四元组快照（避免后续运行覆盖）。
