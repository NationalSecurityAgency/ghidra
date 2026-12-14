# API 级桥的难点（T2/T3 的 API 面）

> 触发：用户 2026-12-07 定「T3 必须能打开原生库；分阶段开发，当前阶段目标是存储」，并问「API 级桥有什么难点」。
> 本文只做难点盘点与路线区分，不排期、不改代码。
>
> **修订（2026-12-14，DA171）**：§1 的 T2-a / T2-b 之分与 §3「T2-b 只有在明确接受重写 + 长期双实现时才值得做」已被 T1 目标规格覆盖——T1 明确采用**签名级镜像 proxy**（即 T2-b / P 形状），并接受「Java 侧仍有对象与 GC 开销」这一代价。§2 的八个难点全部继续有效，作为该规格 §4（薄壳）与 §6（验收）的约束来源。原文保留以便取证。

## 0 前提

- 终态三种形态见 `rust-core-boundary-contract.md` §1.4：**T1** 引擎 + Java 壳、**T2** Rust 进程内嵌 JVM、**T3** 纯库。
- **T3 打开的是 Ghidra 原生工程库**（用户 2026-12-07 确认）⇒ 格式兼容是**引擎级**硬要求，不是库自带格式。
- 当前阶段只做存储；API 桥不在本阶段范围内，但它的形状会反过来约束 ABI 设计，所以现在必须想清楚。

## 1 先分清两种「桥」

| 路线 | 谁拥有对象模型 | 跨界的物 | 脚本兼容性 | 工程量 |
|---|---|---|---|---|
| **T2-a 镜像** | Java（`ProgramDB`/`Listing`/`SymbolTable`… 全保留） | 存储原语（页/缓冲/表行） | 原样，脚本跑的就是原版 API | ≈0（桥就是 T1 已有的 FFI） |
| **T2-b 真桥** | Rust（对象模型也在 Rust） | 每个 API 调用 | 需要 Java 侧生成同签名的 proxy 类 | 重写级 |

判断标准只有一条：**Java 对象模型要不要重写**。T2-a 不重写，脚本兼容性天然成立，代价是 JVM 与 Java 堆照旧存在；T2-b 重写，才有下面 8 个难点，收益是「没有 Java 对象模型」。

**结论先行**：当前存储阶段只需要 T2-a 那层（已存在）；T2-b 不是「桥」，是重写 Ghidra 的对象层。

## 2 八个难点（按先撞到的顺序）

### 2.1 面积：API 面比存储面大两个量级

粗计（`Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\program\model` 与 `…\program\database`，正则数 `public` 方法声明行）：

| 包 | 文件 | public 方法声明（粗计） |
|---|---|---|
| `ghidra.program.model` | 695 | ≈7,200 |
| `ghidra.program.database` | 383 | ≈3,600 |

这还只是 `Program` 的一个框架模块，不含 Decompiler/PDB/DWARF 等。proxy 必须**逐签名**对齐，否则脚本编译失败；且要覆盖 `GhidraScript` 的注入字段（`Ghidra\Features\Base\src\main\java\ghidra\app\script\GhidraScript.java:143` `protected GhidraState state;`、`:147` `protected Address currentAddress;`）——这些是字段，不是方法，proxy 也得是「真类」。

### 2.2 类加载器：Ghidra 要求启动期指定 `java.system.class.loader`

`Ghidra\RuntimeScripts\support\launch.properties:8`：`VMARGS=-Djava.system.class.loader=ghidra.GhidraClassLoader`。

这是 **JVM 启动期属性**（创建后无法更改）。含义有三条：

1. Rust 进程若内嵌 JVM，必须在 `JNI_CreateJavaVM` 时就带上这个属性；
2. 该 JVM 从此是 Ghidra 专用——不能与宿主自己想要的 JVM（比如别的嵌入式脚本引擎）共用一个；
3. 一个进程只能有一个 JVM（JNI 的限制），所以 T2 里「宿主 JVM + Ghidra JVM」这条路不存在。

### 2.3 对象身份与生命周期

脚本里 `Address`、`DataType`、`Variable`、`Register` 会跨调用、跨变量、存进集合再拿出来。proxy 要有 handle 表、引用计数、失效检测与跨线程规则——C1 的 `ChainedHandle{refs, epoch, expired}` 是同构问题的**小号版本**，1 个结构 vs 上千个类型。

### 2.4 回调与重入

Ghidra 的常态是「边遍历边改」：`DomainObjectListener` 在写入时回调，`TaskMonitor` 可以在任意点检查取消，反编译器回调也是 Java 对象。跨语言重入的难点：

- Rust 侧正在 `&mut` 遍历，Java 回调进来要求改同一个结构；
- JNI 线程附着/解附（attach/detach）与 Rust 线程池不天然对应；
- 回调里抛异常要跨回 Rust 再跨回 Java。

### 2.5 异常语义：O3 要求「同类异常、同一步」

契约 O3 是逐项等价判据（`rust-core-boundary-contract.md:18`）。而：

- JNI 异常是 pending 状态，需要手动 `ExceptionCheck`/搬运，不能自然展开；
- Rust panic 跨 FFI 是未定义行为（必须 `catch_unwind` 且不能带非 `UnwindSafe` 载荷）；
- Ghidra API 大量用受检异常表达**正常控制流**（`MemoryAccessException`、`IOException`、`DataTypeConflictException`），每一步都可能抛。

要把「哪一行抛、抛什么」对齐到 O3，等于给每个方法写一份异常时序规范。

### 2.6 反射与动态性

脚本生态用反射、`Class.forName`、`getDeclaredMethod`、脚本类动态加载。proxy 必须是 Java 侧真实存在的类（有字段、有注解、能被反射看到），不能是「不透明句柄 + 少量转接方法」。这一条实际上把 T2-b 的 proxy 逼成「完整镜像类库」。

### 2.7 性能反噬

C1 实测（12-06）：typed `invokeExact` **6.5 ns**、`invokeWithArguments` **87.4 ns**——那是无参、同进程、热路径的最乐观值；带对象参数、字符串、数组、异常检查会到几十 ns 至 µs。

脚本遍历 10 万条指令 ⇒ 百万级跨界 ⇒ **秒级**。这正是 12-06 归因的「跨界粒度」问题（`docs/programdb/evidence/l1-btree/.../face-*.md` 的结论：冲突不在 FFI 速度，在粒度），只是从**页粒度**降到了**调用粒度**。所以 T2-b 若不配套批量/游标接口，性能会比 T1 更差。

### 2.8 可观测性

跨语言栈不可读（Java→JNI→Rust→JNI→Java）；`Msg` 日志体系、`TaskMonitor` 取消传播、调试器断点全部要跨边界重新设计。

## 3 一条容易忽略的中间路线

T2-b 的收益是「去掉 Java 对象模型」。但如果 Java 侧只留一层 proxy，**对象模型的开销仍在 Java 侧**（`Address` 对象、集合、GC 照旧）——花重写代价却拿不到主要收益。

要真省，得连对象模型一起搬走，那就是**重写 Ghidra**，不是「桥」。所以 T2-b 只有在明确接受「重写 + 长期双实现」时才值得做。

## 4 与当前阶段的关系

1. **存储阶段不需要 API 桥**：T1 的 FFI 边界就是全部。
2. **但 ABI 设计要提前避坑**：契约 §1.4 的「引擎自足」正是为此——ABI 不得依赖 JVM、全局单例、`Application`，否则将来 T3 要被这层依赖拖住。
3. **触发条件**：存储全部下沉 + 出现「必须无 JVM 跑脚本」的硬需求，才立项 T2-b。在那之前 T2-a（Rust 主进程 + 内嵌 JVM 跑完整 Java API + 底层走 Rust 存储）已经能满足「Rust 为主进程、能跑 GhidraScript」。

## 5 JVM 的四种摆放方式（DA73 的判据来源）

先说一个硬约束：**一个进程只能创建一次 JVM**，`JNI_DestroyJavaVM` 在实践中不可靠（线程、类加载器、`GhidraClassLoader` 都会让它失败）。所以「按需」不可能是「JVM 反复出现又消失」，只能是下列四种之一：

| 摆放 | 对象模型归谁 | 引擎核心能否无 JVM 工作 | 跨界的物 | 工程量 |
|---|---|---|---|---|
| **R 常驻**（进程启动即建 JVM） | Java | 否 | 存储原语（即 T1 边界） | 小——就是现在这条路的镜像 |
| **L 延迟**（首次跑脚本才建，之后常驻） | Java | 否 | 同上 | 小 |
| **S 子进程**（脚本在子进程 JVM 里跑） | Java（子进程内） | 是（父进程纯 Rust） | 每个 API 调用 + 对象图 | 中（协议、对象图、事务跨进程） |
| **P 代理**（对象模型在 Rust，Java 只留 proxy） | Rust | 是 | 每个 API 调用 | **重写级**（`api-bridge-notes.md` §2 的 8 个难点） |

**判据不是「JVM 在不在」，而是「对象模型归谁」。** R/L/S 都是 Java 拥有对象模型，Rust 只是存储后端；只有 P 是 Rust 拥有语义。R 与 L 的差别只在首启时机；S 与 P 的差别在跨界粒度（IPC vs 调用）与崩溃隔离。

**渐进路径**：R/L 是必经的中间态——存储先归 Rust，之后可以逐块把对象模型下沉（`Listing` → `SymbolTable` → …），Java 侧缩成 shim。P 不是一次性重写，而是这条路走到底的形状。所以现在需要定的不是施工方案，而是**是否承诺「最终无 JVM 依赖」这个方向**（只影响 ABI 要不要为自足留口）。
