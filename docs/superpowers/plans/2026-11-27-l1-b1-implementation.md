# L1 B1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 按 DA52 完成 ProgramDB L1 B1，使打开周期的程序库主 `BufferMgr` 实例可在默认关闭的测试开关下走 native，并通过按实例三判据、负向验证和 B1 功能门禁。

**Architecture:** Rust 侧新增 `ChangeMap`、`ChainedBuffer` 全格式骨架和 `ChangeMapFile`，通过独立 `gn_changemap_*` ABI 暴露；Java 侧保留编排和 `ChangeMap` 值对象，把 `ChangeMapFile` 改为门面，并在 `BufferMgr` 构造期按双开关决定整实例 native/Java。B1 只实现 ChangeMapFile exercised 的 ChainedBuffer 子集和全格式读写骨架，其余节点操作留 L2。

**Tech Stack:** Rust（现有 `ghidra-native`）、C ABI、Java 25 FFM、Gradle/JUnit、Ghidra headless、PowerShell/Java 对拍工具。

**Spec:** `docs/programdb/design/l1-b1-design.md`（DA52 有条件通过）；`docs/programdb/decision-log.md` DA51/DA52；`docs/programdb/design/l1-design.md` §2.1/§2.2。

## Global Constraints

- 实施 worktree：`D:\prog\github\ghidra-l1b1`，分支 `l1/b1`；主仓库 `D:\prog\github\ghidra` 产品代码零改动。
- 协调者只写文档、派发、核验、决策；产品代码由 subagent 落地。
- B1 范围锁定为 `ChangeMap` + `ChangeMapFile` + `isNativeEligible` 放开；不做 RecoveryFile/RecoveryMgr（B2）、VersionFile/Handler（B3）、B+ 树/Table 主体。
- `ChainedBuffer` 按全格式设计，B1 只实现 `new/open/getId/length/getByte/putByte/get/put` 与节点 8/9、XOR、布局/元数据读写骨架；index 链增长、data 节点分配等留 L2，不留公开 stub。
- 测试开关精确为 `-Dghidra.db.nativeManaged.enabled`，默认 `false`；managed 源走 native 还需 L0 总开关 `ghidra.db.nativeBufferMgr.enabled=true`。
- B1 native managed 无崩溃恢复，启用时必须输出 DA52 认可的响亮 WARN；`canRecover` 仍始终只看磁盘。
- 保持 `.gbf` V1 格式和 Java 公开 API/异常类型/文案兼容；逐字保留 `paramater` typo 等 quirk，不得顺手规范化。
- `handleCalls` 按实例统计真实数据面 downcall：native open 成功后从 0 开始，不在 `handle()`、构造器、open 或属性探测处计数；dispose 时 debug 输出 `impl/sourceClass/handleCalls`。
- B1 只设功能门禁，不设 G6；生产开关在 L1 G6 通过前不得默认开启。
- 实现 subagent 串行派发，避免同写域冲突；每次任务必须经独立 reviewer 检查 spec compliance 与 code quality。
- 所有完成声明必须有可复跑命令和 captured output；字节级断言仅用于受控小文件，大程序库以语义级对拍为准。

## Review Focus

- change-map 保守置位与 Java 精确置位是否导致 `copyFile`/读回选块差异——Task 2/4 用语义 fixture 验证。
- ChainedBuffer 节点 8/9、XOR mask、长度字段和偏移是否逐字对齐——Task 1 用格式单测和受控字节 fixture 验证。
- 主 `Bm` 与 `LocalManagedBufferFile` 文件层双 native 句柄的读写/换源协调——Task 4 用真实打开周期验证。
- 参数落盘序与 freeList LIFO 分配序是否与 Java 一致——Task 2/4 用受控小文件字节 fixture 验证。
- save/换源后 undo 深度、baseline、clean 状态及 `indexCnt` 越界新块行为是否等价——Task 3/4 验证。

---

### Task 1: Rust ChangeMap 与 ChainedBuffer 全格式骨架

**Files:**
- Create: `native/ghidra-native/src/db/changemap.rs`
- Create: `native/ghidra-native/src/db/chained.rs`
- Modify: `native/ghidra-native/src/db/mod.rs`

**Interfaces:**
- Consumes: 现有 `Bm`、`BufferFile`、`gbf` API；Java 参照 `ChangeMap.java`、`ChainedBuffer.java`。
- Produces:
  - `ChangeMap::{new,get_data,has_changed,contains_index,add_change_map_data,set_changed_indexes,set_unchanged_indexes}`
  - `ChainedBuffer::{new,open,get_id,length,get_byte,put_byte,get,put}`
  - `NODE_TYPE_INDEX=8`、`NODE_TYPE_DATA=9`、`XOR_MASK_BYTES`、节点偏移常量与格式编解码原语。

- [ ] **Step 1: 写 ChangeMap 失败测试**
  - LSB-first 置位/清位；`map_data=None` 与越界 `has_changed=true`；`contains_index` 边界；`add_change_map_data` 逐字节 OR 且取最小长度；changed/unchanged 越界跳过。
- [ ] **Step 2: 写 ChainedBuffer 失败测试**
  - `new` 后 `getId/length`；`putByte/getByte/get/put` 往返；节点 8/9 头部解析；XOR mask 与长度字段编解码 round-trip；非法节点类型返回 `Invalid Buffer` 语义。
- [ ] **Step 3: 运行测试确认失败**
  - Run: `cargo test --lib db::changemap db::chained`
  - Expected: 编译/测试失败，证明测试确实覆盖待实现 API。
- [ ] **Step 4: 实现 `changemap.rs` 与 `chained.rs` 并注册模块**
  - 严格对齐 Java 位序、越界语义、节点布局和 XOR 常量；只实现 B1 子集与全格式骨架，不实现 L2 节点增长/分配。
- [ ] **Step 5: 运行 Rust 测试确认通过**
  - Run: `cargo test --lib`
  - Expected: 88 个基线测试 + 新增测试全部通过，0 failed。
- [ ] **Step 6: Commit**
  - `git add native/ghidra-native/src/db/changemap.rs native/ghidra-native/src/db/chained.rs native/ghidra-native/src/db/mod.rs`
  - `git commit -m "feat(programdb): add Rust change map and chained buffer skeleton"`

---

### Task 2: Rust ChangeMapFile 与 `gn_changemap_*` ABI

**Files:**
- Modify: `native/ghidra-native/src/db/changemap.rs`
- Create: `native/ghidra-native/src/db/ffi_changemap.rs`
- Modify: `native/ghidra-native/src/db/mod.rs`
- Modify: `native/ghidra-native/include/ghidra_native_db.h`

**Interfaces:**
- Consumes: Task 1 的 `ChangeMap`/`ChainedBuffer`；现有 `Bm::save_as`、句柄表、错误码和线程局部 `gn_last_error`。
- Produces:
  - `ChangeMapFile::{create,open_read,buffer_changed,get_mod_data,is_valid_for,close,abort}`
  - `gn_changemap_create_write/open_read/buffer_changed/get_mod_data/is_valid_for/close/abort/dispose`
  - 两段式 `get_mod_data` 出缓冲；每句柄 mutex；`GN_E_CANCELLED` 在 close 内吞掉。

- [ ] **Step 1: 写 ChangeMapFile 失败测试**
  - 新文件创建：magic、`~MF.*` 参数、尾 spare bits；已存在文件更新；读构造 target-id 校验；缺参数异常文案含 `paramater`；`bufferChanged` 清/置位；`getModData`；`close` tmp+rename；`abort` 不 rename。
- [ ] **Step 2: 写 FFI 失败测试**
  - create/open/buffer_changed/get_mod_data 两段式/is_valid_for/close/abort/dispose；bad/closed/stale handle 错误码；同句柄并发排队。
- [ ] **Step 3: 运行测试确认失败**
  - Run: `cargo test --lib db::changemap db::ffi_changemap`
  - Expected: FAIL，证明待实现。
- [ ] **Step 4: 实现 ChangeMapFile 与 FFI**
  - 容器使用 `Bm`；参数顺序由 Java 侧显式喂入，Rust 不自行推导；逐字复刻异常文案和 tmp+rename 舞步。
- [ ] **Step 5: 运行 Rust 测试与 ABI 检查**
  - Run: `cargo test --lib`
  - Run: `cargo build --release`
  - Expected: 全部通过；`ghidra_native_db.h` 导出声明与 Rust `#[no_mangle]` 一致。
- [ ] **Step 6: Commit**
  - `git add native/ghidra-native/src/db/changemap.rs native/ghidra-native/src/db/ffi_changemap.rs native/ghidra-native/src/db/mod.rs native/ghidra-native/include/ghidra_native_db.h`
  - `git commit -m "feat(programdb): add native change-map file ABI"`

---

### Task 3: Java 门面、双开关、按实例观测与集成测试

**Files:**
- Create: `Ghidra/Framework/DB/src/main/java/db/buffers/NativeChangeMapBackend.java`
- Modify: `Ghidra/Framework/DB/src/main/java/db/buffers/ChangeMapFile.java`
- Modify: `Ghidra/Framework/DB/src/main/java/db/buffers/NativeBufferMgrBackend.java`
- Modify: `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java`
- Create: `Ghidra/Framework/DB/src/test/java/db/buffers/ChangeMapFileNativeTest.java`
- Modify: `docs/programdb/tools/BufferMgrDualModeTest.java`（如现有工具可扩展）

**Interfaces:**
- Consumes: Task 2 的 `gn_changemap_*` ABI；现有 `NativeBufferMgrBackend` FFM 绑定和错误归一化模式。
- Produces:
  - `NativeChangeMapBackend`：`createWrite/openRead/bufferChanged/getModData/isValidFor/close/abort/dispose`
  - `ChangeMapFile` 内部持 native handle，原有包内方法签名不变。
  - `BufferMgr.NATIVE_MANAGED_ENABLED_PROPERTY`、`isNativeManagedRequested()`、更新后的 `isNativeEligible()`。
  - `NativeBufferMgrBackend.handleCalls(long bm)` 与按 handle 计数；`BufferMgr.dispose` debug 日志 `impl/sourceClass/handleCalls`。

- [ ] **Step 1: 写 Java 失败测试**
  - 开关默认关时 managed 源回 Java；双开关开时 managed 源 `impl=NATIVE`；仅 L0 开关开时仍回 Java；关闭 B1 开关时回退 WARN 存在。
  - `ChangeMapFile` native 路径与纯 Java 路径在读回、异常文案、save 后参数上语义一致。
  - open-only 实例 `handleCalls==0`；发生 get/create/release 等数据调用后 `handleCalls>0`。
- [ ] **Step 2: 运行测试确认失败**
  - Run: `./gradlew :DB:test --tests db.buffers.ChangeMapFileNativeTest`（使用项目现有 Windows/Gradle 入口）
  - Expected: FAIL，证明门面/开关/观测尚未实现。
- [ ] **Step 3: 实现 NativeChangeMapBackend 与 ChangeMapFile 门面**
  - 复用现有 FFM 绑定、Arena/scratch、`gn_last_error` 和异常映射；Java `ChangeMap` 值对象保持不动。
- [ ] **Step 4: 实现 BufferMgr 双开关与按实例 handleCalls**
  - managed 资格仅在 `ghidra.db.nativeManaged.enabled=true` 时放开；启用时输出无崩溃恢复 WARN。
  - 在 backend 低层实际 FFI 数据调用处按 handle 计数，open 成功后初始化，dispose 前读取并输出。
- [ ] **Step 5: 运行 Java 与 Rust 回归**
  - Run: `./gradlew :DB:test --tests db.buffers.ChangeMapFileNativeTest --tests db.buffers.BufferMgrTest`
  - Run: `cargo test --lib`
  - Expected: 全部通过；native 关闭时既有测试不回归。
- [ ] **Step 6: Commit**
  - `git add Ghidra/Framework/DB/src/main/java/db/buffers/NativeChangeMapBackend.java Ghidra/Framework/DB/src/main/java/db/buffers/ChangeMapFile.java Ghidra/Framework/DB/src/main/java/db/buffers/NativeBufferMgrBackend.java Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java Ghidra/Framework/DB/src/test/java/db/buffers/ChangeMapFileNativeTest.java docs/programdb/tools/BufferMgrDualModeTest.java`
  - `git commit -m "feat(programdb): gate native managed buffers behind B1 switch"`

---

### Task 4: B1 验收取证、负向验证与文档收口

**Files:**
- Create: `docs/programdb/L1-B1-ACCEPTANCE.md`
- Modify: `docs/programdb/design/l1-b1-design.md`（状态与实现结果）
- Modify: `docs/programdb/decision-log.md`（新增 DA53）
- Create/Modify: `docs/programdb/tools/` 下必要的 B1 验收驱动

**Interfaces:**
- Consumes: Task 1–3 的最终代码与测试。
- Produces: B1 验收报告、DA53、按实例三判据/负向验证/功能门禁的 captured evidence。

- [ ] **Step 1: 运行 Rust 全量测试并留存输出**
  - Run: `cargo test --lib`
  - Expected: 0 failed，输出写入验收报告。
- [ ] **Step 2: 运行 DB 相关 JUnit 双模式回归**
  - Run: native managed 开关关闭与开启两组 `:DB:test`。
  - Expected: 关闭组与基线一致；开启组新增测试通过且无既有回归。
- [ ] **Step 3: 运行真实打开周期按实例三判据**
  - 使用现有真实工程/headless 流程打开程序库，采集主实例 `impl/sourceClass/handleCalls` 与 WARN。
  - Expected: `impl=NATIVE`、该实例 `handleCalls>0`、change-map 回退 WARN=0；无崩溃恢复 WARN 存在。
- [ ] **Step 4: 运行负向验证**
  - 关闭 `ghidra.db.nativeManaged.enabled` 重跑同一打开周期。
  - Expected: 主实例 `impl=JAVA`、`handleCalls=0`、change-map 回退 WARN 存在，证明判据有鉴别力。
- [ ] **Step 5: 运行 B1 功能门禁**
  - 覆盖打开读写、undo/redo、save、签入快路径、updateFrom、换源、损坏 changemap 异常、参数/freeList 顺序、checkpoint 压平、indexCnt 越界新块。
  - Expected: 全部 PASS；语义级对拍一致，受控小文件字节 fixture 一致。
- [ ] **Step 6: 写验收报告与 DA53，更新设计状态**
  - 记录命令、环境、输出、残留风险；明确 B1 不含 G6、生产开关仍默认关闭。
- [ ] **Step 7: Commit**
  - `git add docs/programdb/L1-B1-ACCEPTANCE.md docs/programdb/design/l1-b1-design.md docs/programdb/decision-log.md docs/programdb/tools/`
  - `git commit -m "docs(programdb): record L1 B1 acceptance and DA53"`
