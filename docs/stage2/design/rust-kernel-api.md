# Rust 内核对外原生 API 契约设计（阶段 2 / B 路线解耦点）

> 状态：阶段 2 接口冻结调查文档。**仅冻结接口设计，不实现、不替换协议、不改产品代码。**
> 本文所有事实用于 **D6 决策**。

## 一句话结论

阶段 2 应冻结 **C 形态（管道字节协议作为跨语言契约）** 作为对外 API 基线——它与阶段 1 "进程边界 Rust 化、协议不变" 的成果完全一致且零 Java 改动；A（gRPC/protobuf）与 B（扩展进程内 extern "C" FFI）作为**未来演进方向预留在分层接口中**，本阶段仅冻结其接缝边界与升级路径，不实现、不替换协议。

## 现状基线（阶段 1 已交付）

- **进程边界 Rust 化、协议不变**：Rust 二进制（`docs/stage1/impl/rust-decompile/target/release/rust-decompile.exe`）拥有 `main`/参数/退出码，通过单一 `extern "C"` 接缝调用内嵌 C++ 引擎静态库 `ghidra_decomp_ffi`（产物目录 `docs/stage1/impl/cpp-ffi/out/`）。来源：`docs/stage1/decision-log.md:13`、`:20-29`；`docs/stage1/impl/rust-decompile/src/main.rs:43-76`。
- **冻结的 4 函数 ABI 接缝（D1 冻结条款，`docs/stage1/decision-log.md:20-29`）**：
  - 不透明句柄 `GhidraDecompSession`（`main.rs:10`）；
  - `int ghidra_decomp_init(int argc, char **argv, GhidraDecompSession **out)`（`decision-log.md:22`；`main.rs:15-19,56`）；
  - `int ghidra_decomp_run(GhidraDecompSession *)`（`:23`；`main.rs:20,73`）；
  - `void ghidra_decomp_shutdown(GhidraDecompSession *)`（`:24`；`main.rs:21,74`）；
  - `const char *ghidra_decomp_last_error(GhidraDecompSession *)`（`:25`；`main.rs:22,59`）；
  - 调用序列严格 init → run → shutdown 各一次；`run` 阻塞至 Java 断开；Rust 只写 stderr、绝不写 stdout（`:28`；`main.rs:73-76`）。
- **对外协议仍是 `decompile.exe` 的二进制管道**：`DecompileProcess` 读写 stdin/stdout，哨兵 `00 00 01 02..0F` 分帧，多字节小端，无长度前缀。来源：`docs/stage0/protocol-java.md:9-45`（command_start/end、query_response_start/end、exception、byte、string 各哨兵及 奇/偶 type 语义）。
- **C++ 侧保留全部协议职责**：`ghidra_process.cc` 的 `readCommand` 主循环、7 个文本动词分发（`registerProgram`/`deregisterProgram`/`flushNative`/`decompileAt`/`structureGraph`/`setAction`/`setOptions`，`ghidra_process.cc:492-499`，见 `docs/stage0/protocol-cpp.md:14-16`）、反向回调（query）与全部 stdout 格式化。来源：`docs/stage1/decision-log.md:13`；`docs/stage1/impl/cpp-ffi/README.md:10-11`。
- **含义**：阶段 1 交付的是"进程边界（who owns main）"的解耦，**不是**"对外 API 形态"的解耦；四函数接缝是 Rust→C++ 的内部 ABI，尚不是 CLI/Java/GUI 可消费的对外 API。这正是阶段 2 要解决的解耦点。
- **D1 明确排除**：A 式 Rust 重写帧协议（逻辑 port，字节一致性风险高，`ffi-seam.md` §1）与"薄代理"变体（仍交付 C++ exe）。来源：`docs/stage1/decision-log.md:14-15`。

## 三方案对比

三种候选形态均把 Rust 内核当作中心，差别只在"消费者如何与内核对话"：

- **A. 协议升级为 gRPC/protobuf**：Rust 内核做 gRPC server，Java/CLI/GUI 做 client，强类型 IDL 定义消息。
- **B. 扩展进程内 extern "C" API**：在现有 4 函数基础上丰富为按能力暴露的 C ABI（示例：`decompileFunction(programHandle, funcAddr, options) -> C 字符串`），CLI/GUI 直接 FFI 调用，Java 经 JNI/FFI 调用。
- **C. 保持管道协议、仅固化文档为契约**：Rust 内核仍以 exe + 管道对外，把阶段 0 捕获的字节协议正式文档化为跨语言契约，任何消费者按契约实现客户端。

| 维度 | A. gRPC/protobuf | B. 扩展 extern "C" FFI | C. 固化管道字节契约 |
|---|---|---|---|
| **Java 改动量** | 高——Java 侧客户端要从 `DecompileProcess` 换成 stub，违背"Java 零改动" | 中高——需新写 JNI/FFI 适配层（`DecompileCallback` 反向回调也须跨 JNI），Java 侧必然改动 | **零**——`DecompileProcess` 原样复用，阶段 1 已按字节一致验收 |
| **复用阶段 1 成果** | 低——推翻"字节一致"成果，协议层整体重写 | 中——复用 4 函数 FFI 机制，但 ABI 面从 4 扩到 N，且要把 readCommand 循环拆成逐能力函数 | **高**——完全复用 Rust 进程壳 + 4 函数接缝 + 7 动词分发 + 全部 stdout 格式化 |
| **跨语言友好度** | 高——IDL 强类型，多语言自动生成 stub，契约自描述 | 低——C ABI 跨语言需各语言手写绑定，指针/生命周期/结构体布局是负担 | 中——语言无关字节流，但无类型、需手写编解码，size/哨兵解析易错 |
| **演进空间** | 高——schema 可扩展、版本兼容规则成熟 | 中——加函数可行，但 ABI 变更易破坏消费者，无内建协商 | 低——无长度前缀、无版本号字段，扩展只能靠新哨兵/新动词，兼容性靠文档自律 |
| **风险** | 高——独立大工程；反向回调语义（query 内联交错，`rust-protocol-spec.md:56`）在 RPC 化后要重设计，死锁风险回归 | 中高——ABI 管理复杂（结构体对齐/所有权/线程），反向回调跨 JNI 的调用方向反转易错 | **低**——阶段 0/1 已逐字节验证，无新协议面 |
| **工作量** | 大——proto 设计 + server/client + Java 改造 + 反向回调重设计 | 中——逐能力拆函数 + JNI 适配 + ABI 治理 | **小**——仅需把已捕获字节协议整理成契约文档 |
| **与阶段 2 约束的契合** | 差——本阶段"不替换协议"，A 正是替换协议 | 差——本阶段"只冻结接口设计、不实现"，B 的实现量大；且要改 Java | **好**——正是"冻结接口设计"的最小动作，不改产品代码、不替换协议 |

> 关键取舍：A/B 都能把"平等消费者"做成真正的原生调用，但都要求**改 Java**（违背用户 B 路线中"Java 退到兼容壳、阶段 1 零改动"的既定前提）且在本阶段引入实现与协议风险。C 不追求"原生 API"的字面形态，而是先把**事实标准**冻成契约，让 CLI/Java/GUI 在契约层成为平等消费者。

## 推荐

**阶段 2 冻结基线选 C，分层冻结、分层演进。**

- **现在冻结（阶段 2 唯一动作）**：把阶段 0 已捕获的管道字节协议正式文档化为跨语言契约，作为 CLI/Java/GUI 平等消费 Rust 内核的**唯一现行接口**。Java 的 `DecompileProcess` 是该契约的既有参考实现（零改动）；CLI/GUI 按同一契约实现客户端即可，无需经过 Java。
- **未来预留（本阶段只冻结边界，不实现）**：在接口契约中显式标注两个升级接缝——
  - **B 预留**：4 函数 `extern "C"` 接缝保持为内核内部稳定 ABI，并在文档里约定"若未来新增按能力的原生函数，从该接缝扩展"，为 CLI/GUI 的进程内 FFI 调用留位置；同时记录 Java JNI 适配是 B 的必付代价。
  - **A 预留**：契约文档以版本化、IDL 可抽取的结构描述消息（动词、哨兵、字段），为未来映射到 protobuf/IDL 留出语义对应，不在本阶段引入任何 gRPC 依赖。
- **理由**：
  1. 阶段 2 的硬约束是"只冻结接口设计、不实现、不替换协议、不改产品代码"，C 是唯一完全满足该约束的形态；A/B 都触碰实现或 Java 改动。
  2. 用户 B 路线要求"Java 退到兼容壳"且阶段 1 已达成字节一致零改动，C 延续该成果，风险最低、工作量最小。
  3. "平等消费者"在契约层即可成立：CLI/Java/GUI 都只是管道契约的一个客户端，不再以 Java 为唯一入口；这是解耦点，而 gRPC/FFI 是后续的**传输/性能升级**，不是解耦的前提。
  4. 分层冻结避免把 A/B 的复杂度提前背进阶段 2，同时用"预留接缝"防止未来演进时契约无处安放。

## 接口冻结要素清单（interface-freeze.md）

无论最终演进到 A/B/C 哪一形态，契约必须在 `interface-freeze.md` 冻结以下五类要素，任一变更须经协调者更新（参照 D1 冻结条款的不可单方改动原则，`docs/stage1/decision-log.md:20`）：

1. **函数/消息签名**
   - C 基线：7 个动词的确切文本与参数个数/顺序（当前 6 个明文动词，见 `docs/stage0/protocol-cpp.md:14`）、命令帧结构；
   - 内部 ABI：`ghidra_decomp_init/run/shutdown/last_error` 四函数签名与不透明句柄 `GhidraDecompSession`（`docs/stage1/decision-log.md:20-27`）；
   - 未来 B 扩展函数的命名/参数/返回约定（本阶段仅留位置，不冻结具体函数）。
2. **数据格式**
   - 帧哨兵字面值（`00 00 01 02..0F`，见 `docs/stage0/protocol-java.md:13-24`）、小端多字节整数、无长度前缀的奇/偶 type 分帧语义（`:26-41`）；
   - 字符串/字节块/异常包编码（`PatchPackedEncode`/`PackedFormat`，含未决的 PackedFormat 负数编码问题 #5）；
   - ElementId→回调映射问题 #3（query 回查的服务端语义，`docs/stage1/design/rust-protocol-spec.md:71`）。
3. **错误模型**
   - ABI 层：`init/run` 的非零返回码语义、`last_error()` 字符串指针的所有权/生命周期；
   - 协议层：异常包 `exception_start/end`（type 10/11）的结构与 Java `generateException` 的映射；Rust 只写 stderr、错误不上 stdout（`docs/stage1/decision-log.md:28`）。
4. **生命周期**
   - ABI 调用序列 init → run → shutdown 各一次，`run` 阻塞至 Java 断开；argv 指针在 init 内的有效期约束（`main.rs:51-52`）；静态库全局初始化顺序（`/WHOLEARCHIVE` 修复，D4／`decision-log.md:49-52`）；
   - 协议层会话的 establish/terminate 边界（registerProgram/deregisterProgram/flushNative）。
5. **版本策略**
   - 契约版本号与兼容性规则：当前协议无版本字段，须约定"新增动词/哨兵为前向兼容、改动既有帧为破坏性变更须升主版本"；
   - 声明 A/B 演进的升级路径与触发条件（何时从 C 迁到 B/A），以及变更冻结条目的审批流程（协调者更新，禁止单方改动）。
   - 明确阶段 2 只冻结上述"接口形状"，不冻结实现细节（具体库名/产物路径作为阶段 1 既有事实记录，不作对外承诺）。

## 供 D6 的决策输入

> 以下事实用于 **D6 决策**（对外 API 形态与冻结范围）。

- **现状不可回避的事实**：阶段 1 已交付并逐字节验收的是"Rust 进程壳 + 4 函数 FFI + 不变的管道协议"，对外消费者仍是 `DecompileProcess`（`docs/stage1/decision-log.md:13,20-29`；`docs/stage0/protocol-java.md:9-45`）。任何替换协议的方案都推翻这批成果。
- **用户前提**：目标是 Rust-native 为主、Java 退到兼容壳，CLI/Java/GUI 成为平等消费者；阶段 2 只冻结接口设计，docs-only、不实现、不替换协议、不改产品代码。"Java 零改动"是阶段 1 的既有约束。
- **三形态结论**：A 跨语言与演进最好但工作量/风险最大且改 Java（违背前提）；B 性能最好但 ABI 复杂且改 Java；C 零改动、风险最低、与阶段 1 一致，但表达力有限、非字面"原生 API"。详见上表。
- **推荐输入**：阶段 2 冻结 C 为基线契约（管道字节协议文档化），CLI/Java/GUI 在契约层平等消费；A/B 作为未来演进方向，仅冻结接缝边界与升级路径、本阶段不实现。
- **冻结范围输入**：`interface-freeze.md` 需冻结 5 类要素（函数/消息签名、数据格式、错误模型、生命周期、版本策略），并沿用 D1 的"协调者审批、禁止单方改动"治理原则。
- **D6 需裁定的开放项**：确认 C 为阶段 2 基线；确认 A/B 仅作预留不实现；确认 `interface-freeze.md` 的冻结清单粒度；是否将未决问题 #3/#5 列为契约冻结的前置阻塞项。

## 遗留问题

- **#3 ElementId→回调映射**：query `ElementId` 到 Java 方法的映射不在帧字节内（`docs/stage1/design/rust-protocol-spec.md:71`）；若要把契约完整文档化，需补一次强制 `getPcodeInject`/`getDataType`/`getRegister` 的抓包解码。此项来自阶段 1，不阻塞 D1，但是 C 契约"完全可复现"的前置。
- **#5 PackedFormat 负数编码**：`BUFFER_SIZE` 与负整数编码未决（同上）；影响数据格式条目的完整性。
- **协议表达力上限**：C 的管道协议无长度前缀、无版本号字段，演进空间受限；未来从 C 迁往 B/A 的触发条件与迁移成本未在本文量化（需后续阶段评估）。
- **"平等消费者"的验收定义**：本文在契约层定义平等（CLI/GUI 可按契约直连内核，不经 Java），但尚未定义阶段 2 是否要求一个 CLI/GUI 客户端的最小示例来证明契约可用（docs-only 约束下示例也须为文档形态）。
- **B 的反向回调方向**：若未来选 B，query 回调的调用方向反转（内核主动调消费者）跨 JNI/FFI 的实现复杂度未在本文展开，仅记录为必付代价。