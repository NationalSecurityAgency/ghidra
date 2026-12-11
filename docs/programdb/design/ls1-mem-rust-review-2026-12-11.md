# LS-1 mem 分片转 Rust 设计与源码评审报告

- 评审日期：2026-12-11，基线提交 `191ebc1756b071ac2f42d69dd33a12bfa1590517`（master）
- 评审范围：设计文档群（`l2-slice-memory-design.md` 434 行、`l2-slice-memory.md` 109 行、`l2-slice-memory-inventory.md` 331 行、`mem-slice-export.md` 122 行、`l2-code-m3-mem-interface.md` 131 行、`rust-core-boundary-contract.md` mem 相关条目、M1 计划 294 行）与实现源码（Rust `mem.rs` 406 行 + `ffi_mem.rs` 2,640 行；Java `NativeMemoryView.java` 906 行、`MemoryBlockDB.java` 1,183 行、各子块类；测试十余类）
- 评审方法：计划先行（`docs/superpowers/plans/2026-12-11-ls1-mem-rust-review-plan.md`），六维度并行独立评审（设计完整性 / Rust 核心 / Java 桥与集成 / 测试与证据 / 边界矩阵·并发·异常 / 一致性与债务），主代理对高严重度条目抽验复核后裁定合并。

## 总体判定

**结论：有条件收口维持成立，但设计层与测试层存在必须先关闭的缺口；未发现现行生产读路径上的确定性错字节路径。**

- 核心读路径（`MemoryBlockDB.getBytes(long)` → `canRouteToNative` 门控 → `NativeMemoryView.getInto` → `gn_mem_get_into`）的**字节正确性在现行调用纪律下成立**：三路独立评审（Rust/Java/边界）在该路径上未发现 Blocker；差分测试（固定种子、精确命中计数模型、防空转下限）+ 语料闸门关键数字（61 次读、8,566,392 B、fallback=0、trace 116 行）全部可溯源复算，判定真钉。Rust lib 层 mem 相关测试 44/44 通过（`cargo test --offline --lib mem`，全量套件退出码未能归因，不声称全量绿）。
- 但收口声明的三条支柱各有一处硬伤：**判据**（D7 `fallbackWarnings==0` 有结构性盲区）、**写路径**（M2-lite"双向等价"改由跨引擎文件互读冒名 + WriteEquivalence 纯 Java 假绿通道）、**ABI 语义**（Uninitialized 填零与 Java 契约相反，靠 Java 门控单点遮蔽）。
- 一项新发现的**潜在内存安全缺陷**：`gn_mem_set_span_keys` 先按调用方给出的 `count` 从裸指针建切片整体拷贝、后校验——`count` 无上限、无与镜像条目数的前置比对（实测 `ffi_mem.rs:1235`，注释 `:1232-1234` 与代码不符）。当前 Java 调用方恒传精确长度，但该入口是模块内唯一防御顺序写反的 unsafe。
- 契约合规面：全局边界契约 `rust-core-boundary-contract.md` §10 无 LS-1 接口义务条目（登记规则 :227-228，§10 仅 LS-4/LS-2），LS-1 动了 ABI 却未登记；错误码映射全文未钉死。
- 性能声明引用合规：五条量测（块级写 0 次、链级写 169–267 MB、增量镜像 40.3%、字段键 0.035%、重建 0 次）证据目录全部存在，"没测到→证明更快/无收益"的危险外推未发生——停车结论均以"本语料/单轮/收益上界"措辞。唯 99.63% 分母口径与 632 B 归因、§11.11 长表限定语易被摘引漂移。

严重度分布（去重合并后）：Blocker 3 条（设计层 2：B1 判据冒名、B2 放行盲区；测试层 1：B3 WriteEquivalence 假绿）、Major 若干（Rust 侧 R-M1–R-M7、Java 侧 J-M1–J-M6、设计侧 D-M1–D-M10、测试侧 T-M1–T-M5）、Minor/Nit 若干。各问题给出文件:行证据，合并条目注明多维度交叉确认。

## Blocker

### B1 双向等价判据冒名 + WriteEquivalence 纯 Java 假绿通道（设计 B1 + 测试 B1 合并）

- 出处：主设计 :75（D9 双向等价：Rust 写 → Java 读）、:83（§6 M2 行）、:188-195（§10.6）、:424（§11.11：写 ABI 落地、Java 不接线）；`MemoryBlockWriteEquivalenceTest.java` :89-92、:320-333、:223-249。
- 问题：§10.6 明确 `gn_mem_put_into` 在 M2-lite 不实现、`MemoryBlockDB` 分发循环不迁移（:195），所谓"native 写 → 存盘 → 关开关读回"走的必然是 C1 链级写——测的是"两引擎文件互读"，不是 D9:75 的"Rust 写 → Java 读"。2026-12-11 ABI 补上后 :424 自承 Java 不接线，原始交付物至今无生产调用方，放行条件 1（:177）在 M2-lite 形态下可被无关路径满足，证伪性丧失。更严重的是，三例 `@BeforeClass` 仅记下 ambient 开关（:89-92，:19 未用的 assumeTrue 死导入更强化误读），无任何 `assumeTrue`、不查 manager/served/fallback；`open(nativeOn)` 仅在构造期设属性后立即 clear（:320-333），DLL 缺失或 build-id 不匹配时 nativeOn=true 一侧实际跑 Java 引擎、字节仍然相等 → **纯 Java 下照样全绿，连 skipped 都不是**。这正是设计 §11.6（:266）点名批评的"Java 对 Java 空测量"在写路径上的存活形态；:188-190 把这三例计入"1072 tests 全量同绿"，全量跑法不带 `-I native-mem.init.gradle` 时该结论无凭据。
- 影响：M2 收口判定与"写路径已验证"的可审计性；§11.11 收口声明。
- 建议：判据改名"跨引擎文件互读"，明确标注 D9 双向判据的已裁定替代方式（或补一条真正经 `gn_mem_put_into` 的用例，哪怕只在测试内）；`open(true)/readBack(true)` 加硬断言（native mgr != 0 且一轮读后 served>0），或至少 `assumeTrue(mgr!=0)`，并补一条"开关开但 DLL 不可用必须红"的负向自检。

### B2 放行判据 `fallbackWarnings==0` 存在结构性盲区（设计 B2）

- 出处：主设计 :33（反目标）、:70（D4 计数器）、:73（D7）、:130（自承盲区：未完全命中的块读回退 Java 不计 warning）；`mem-slice-export.md:87-88,92-94`。
- 问题：计数只覆盖"镜像被拒"一类回退；`canRouteToNative` 为假、native 部分服务后整读回退 Java（现行 `MemoryBlockDB.java:542-546`）均静默。§9.1 语料闸门用 `nativeBytes==bytesRead` 补上了语料场景，但 D7 原文与单测/其他语料的放行口径未同步修订——D7 判据可以在"大量读走 Java"的同时为绿，正是 :33 定义的假绿。
- 影响：M1、M1b 及所有引用 D7 的后续门禁。
- 建议：修订 D7 为"`fallbackWarnings==0` 且 `nativeBytes == bytesRequested`（或等价覆盖率断言）"，并要求门禁同时输出 `memFileBytesSkipped`；在 §5-D7 原文旁加取代标注（现仅 §9.1 散文）。

### B3 M1 计划的 Uninitialized/FileBytes 读语义与 Java 规范直接冲突（设计 B3）

- 出处：M1 计划 :28、:210（"未初始化子块：读到全零，不是异常"、填零表述）；对照 `UninitializedSubMemoryBlock.java:53-55`（`getBytes` 抛 `MemoryAccessException`）、inventory :239、`mem-slice-export.md:42-47`（读失败置 `readable=false`、不补零、不跳过）、契约 O3（`rust-core-boundary-contract.md:20`）。
- 问题：计划要求 native 读 Uninitialized 段返回全零字节，既改变异常类型/时机，又会被导出工具记为"可读的零块"——与导出工具 §4 明文禁止正面冲突。FileBytes 填零更是静默错字节（设计 :34 反目标）。错误在计划层而非主设计，但计划是执行权威，照字面实施即破坏等价。实现侧 `MemoryBlockNativeReadTest.testUninitializedSpanNeverReachesTheKernel`（:307，现树实存）证明实现已偏离计划字面——缺陷主要在计划文档卫生。
- 影响：M1（Task3）；后续计划模板。
- 建议：回写计划 Task3 删除填零表述，注明 Java 层拦截为权威口径；复核时确认实现已偏离计划字面（在 Java 层拦截）。

## Major

### Rust 与 ABI 层

**R-M1 `gn_mem_set_span_keys` 先建切片后验计数（潜在越界读/巨量分配）。** `ffi_mem.rs:1229-1248`：在 :1235 直接 `slice::from_raw_parts(keys, count as usize).to_vec()`，长度匹配校验在 :1246（拷贝之后）；`count` 无上限（对比 `decode_image` 在 :400-411 先查 `count<=MAX_SUBS(1<<20)`）。注释 :1232-1234 声称"bounded by the image-entry check below before the slice is trusted beyond copying"，与代码不符。主代理实开 :1213-1261 确认。触发需调用方先行出错（现 Java 调用恒精确长度，`pushNativeProjectionKeys`，`MemoryBlockDB.java:831-841`），但这是本模块唯一防御顺序写反的 unsafe。建议：锁内先取镜像条目数比对 `count`，或最低限度加与 `MAX_SUBS` 一致的先行上限。

**R-M2 `gn_mem_put_into` 三处语义与 Java 写不对偶（FileBytes 写错链层）。** `ffi_mem.rs:787-799`（拒 Uninitialized、FileBytes 放行）、:814-847（按 span `chain_id` 直写，FileBytes 段即 Java 推的 original 链）、:809-813（中途失败前缀已写、只报失败码）。对照 `FileBytes.java:278/:338`（Java 只写 layered 链）、`MemoryBlockDB.putBytes:944-954`（逐子块写、失败留前缀并返回已写数）。Rust 内部测试（含 `put_into_rebases_a_file_bytes_segment…` 断言写入落进了被当作 original 的链，:2541-2554）只证明 ABI 自洽。一旦按字面接线，FileBytes 段将覆盖不可变的 original 链，破坏 `getOriginalByte` 与版本/undo 前提——正是设计 §2 反目标点名禁止的"静默读到旧字节"。缺测试：尾部 clamp、mapped 写 -12、链中途 -13、零长/越界=0（r-m4）。建议：接线前逐条裁定；`plan_write` 对 FileBytes 返 -12 或改造为写 layered 链（需 Java 推另一 `chain_id` 并重算窗口）；现 ABI 在头文件标注"仅语义验证用，禁接生产写路径"，并把现有测试改断言"拒绝"而非"写进 original"。

**R-M3 ABI 层 clamp/零长/负 len 与 Java 抛异常分歧（端到端被 Java 门控兜住，裸调用面分歧）。** `mem.rs:211-213`、`ffi_mem.rs:1065-1068/:907-911`；头文件 `ghidra_native_db.h:747-749` 把分歧写死为契约。Java `getBytes(long):536-538` 在调 native 前已抛 `IndexOutOfBoundsException`（分层合成成立，边界维度确认），但 `nativeOutcome:715-719` 把短读判为 FAULT 并 latch，"Java 从短计数合成异常"（`ffi_mem.rs:77-81` 文档）并无现成实现。负 len：Java `Math.min` 静默返 0（:540/:941）vs Rust -2（`ffi_mem.rs:1048-1050/:896-898`），且 `NativeMemoryView.getInto:437-440` 又对 byte[] 入口本地返 -2 —— 同一 `len=-1` 经块层返 0、经 `getInto` 返 -2，两条入口行为分叉，且 Java 侧此格无测试钉住。建议：文档三段式语义表（offset 越界抛 / 负 len / 块尾 clamp）；Java 块层给负 len 格补显式检查或登记测试。负 len -2 比 Java 严格，属可接受偏离，头文件注明即可。

**R-M4 Uninitialized ABI 填零语义是偏离 Java 契约的活口。** `mem.rs:35`、`ffi_mem.rs:938-939/:987` 填零成功 vs Java `UninitializedSubMemoryBlock:43-55` 抛 `MemoryAccessException`。被 Java 三重门遮蔽（块首 initialized `:580`、`canRouteToNative:615-617` 逐段、地址层 initialized/mapped 过滤）且有双套测试钉死（`testUninitializedSpanNeverReachesTheKernel`、差分测试），故非现行可见 bug；但 ABI 裸调用面（未来非 Java 调用方、直调 FFI、`gn_mem_put_into` 对偶面）无任何保护，与 `mem-slice-export.md:44-47` 自述原则直接冲突。建议：ABI 层对 Uninitialized 改 -12（与 mapped 同级"本路径不服务"），或在契约头显式登记"调用方必须自滤"，二选一并补 Rust 测试。

**R-M5 `MemStore` 注册表永不回收，进程内单调泄漏。** `ffi_mem.rs:314-321`（`STORES` 全局表，全文无按 `bm` 删除点；:38-43 自陈 O(opens × sub-blocks)）。句柄槽位不复用（gen 恒 1）保无串话，但长进程反复开/关 program DB（save-as 换句柄、headless 连开多库）镜像 Vec 永久驻留；Java 侧 detach 只删 image 不删 store 条目。附带：`gn_mem_file_bytes_hits(死句柄)` 返 0（:1103-1116）使诊断静默归零，Java `fileBytesHits` 调用点可能误判覆盖。建议：`gn_bmgr_close/dispose` 加 mem 侧回收钩子（或引用计数/上限淘汰），至少头文件写明"镜像存活至进程结束"。

**R-M6 计划-拷贝两段锁窗口：detach/reload 后在途读以 -13 收场，无并发测试。** `ffi_mem.rs:121-127`（自陈窗口）、:709-768（计划后释放注册表锁）、:949-995（拷贝期逐 span 取 Bm 锁）；detach 放锁后释链（:668-669）。镜像替换在锁内整体完成、不撕裂；但在途读者最坏抄到旧 span、链已关 → -13 → Java 整段回退（正确性靠"负码即整段重读"兜底）。-13 的 undef `dst` 契约无 Java 见证用例（测试注释 :356-358 自认"无可达触发器"），diag 计数与实际拷贝可能不一致。Rust 镜像的并发正确性整体强于 Java 读路径（Java 读无 `memMap.lock`、写有 `lock.write()`，mem 层不加锁是存量）。建议：补 reader×detach/reload 并发冒烟测试，钉"只许成功或 -13，不许错字节/不许 panic"。

**R-M7 回滚/undo 对 mem 镜像无感知，靠 Java reload 级联兜底，无测试钉住。** 设计 §10.3（:154）称字节写不分配 record number 故无关——record 层成立；但镜像按 `chain_id` 持 ref（`ffi_mem.rs:278-279`），undo/recovery 使链句柄过期（`NativeChainedBackend.java:39-44` 明说 undo/redo 使缓存 id 表失效）而 MemStore 无失效钩子（ffi_mem.rs 全文无 undo）。安全性全靠 `DBHandle.reloadTables:1119-1160` → `invalidateCache:197-201` 整表重建 → `refresh:161` 标脏重推。`FileBytesTest:202-230` 测 Java undo 读回、`MemoryBlockRecordDiffTest:180` 测回滚后表行，均无"undo 后走 native 读"用例。建议：补一条 undo 后 native 读测试，或在设计中显式登记"镜像失效依赖 Java 整表 reload 级联"。

### Java 桥与集成层

**J-M1 `lastError` 进程级全局可变状态，多线程串扰，故障码可被覆盖。** `NativeMemoryView.java:177-178`（`volatile int lastErrorCode; volatile String lastErrorText`，非 ThreadLocal；主代理实开确认同类 `scratch` 是 ThreadLocal 而此二者不是）。消费点 `MemoryBlockDB.java:668` 在 push 失败后读 `view.lastErrorCode()`；:691-694 注释自认"latching drops the image, and dropping the image overwrites the kernel's last-error slot"，故另存 `nativeFaultCode`。触发：两线程并发读不同块，一方失败后另一方成功调用 `succeed()`（:768-771 清零）或失败覆写。后果：`getNativeFaultCode()` 可能记错码、文本张冠李戴（字节路径不受影响——latch 动作不依赖码值本身，`nativeOutcome` 用返回值）。建议：改为 ThreadLocal（内核文本本身就是线程本地的，:784-802），或把 code/text 作为返回值结构返回，废弃全局状态。

**J-M2 写后镜像失效（D12）代码未做，正确性靠"读时重查"兜底。** `MemoryBlockDB.putByte/putBytes:922-957` 无 detach、无 `markNativeImageDirty()`、无注释；实际护栏在读侧 `canRouteToNative:604-622` + `FileBytesSubMemoryBlock.java:74-78`（任一层非稀疏整子块返 null）+ `FileBytes.java:147-149`（`countAllocatedDataNodes()==0`）。当前安全（写后层链节点数 >0，下次读现算即拒路由并计数 `memFileBytesSkipped`），但 Buffer 子块安全依赖"Java 与内核读写同一 `chain_id`"的隐含事实；两条不变量均未在写点声明，任何一处被优化（缓存 segments 结果、buildNativeImage 结果复用）即读到旧 original 链字节，失败模式升级为 Blocker。建议：在 `putBytes` 处补注释点名这两条不变量；或 FileBytes 写成功后显式 `markNativeImageDirty()`（代价仅一次懒 reload），把安全从"隐式重查"变为"显式失效"，与 D12 对齐。

**J-M3 `buildNativeImage` 对不可路由子块伪造 `chainBase=0` 条目，门槛一旦失守即静默读错窗口。** `MemoryBlockDB.java:863-879`（主代理实开确认：segments 为 null 时用 `subBlock.getNativeChainId()` + `0L` 拼条目；注释 :857-859 称"no read ever reaches that entry because the gate keeps reads of it in Java"）。若 `canRouteToNative:604-625` 与 `buildNativeImage` 对 null 的判定未来不一致（例如有人改 `getNativeSegments` 使某类子块返回非 null 但语义不同），内核按伪造窗口（chain 起点）静默返错字节（-12/-13 均不触发），失败模式从"拒绝回退"变成"错答"。建议：伪造条目用不可服务的表达（`chainId=-1` 让内核走 unavailable），或至少加断言测试锁死"canRoute=false ⟺ buildNativeImage 该段为占位"。

**J-M4 `-1` 句柄死（含正常关闭）被 Java 当 FAULT 锁存，与 Rust"closed 是可预期态"冲突。** Rust 把 closed/disposed/未知/gen 不符全塌成 -1（`ffi_mem.rs:378-383`→:17-21，注释自述压过一切参数错误）；Java `nativeOutcome:711-725` 除 -12 外一律 FAULT→锁存+警告一次（:749）。换库/saveAs 靠 refresh 清锁存（:161）+ 换句柄重推（:782）间接自愈，但 manager 正常关闭窗口内的读会把块无辜锁到下一次结构变更。-13 的"right now"临时性被同样永久化（`ffi_mem.rs:133-134` vs 锁存），且 Java 无见证用例（测试注释自认）。建议：-1 归 GAP 类不锁存（下次读自然换新句柄重试），-2 可 latch 但单独计数；-13 区分临时/永久或补见证用例。

**J-M5 覆盖率计数双向失真：`file_bytes_hits` 拒判前计数虚高 + 护栏整子块粒度低估。** Rust `plan_spans` 先累加 FileBytes 字节（`ffi_mem.rs:727-736`）再判 mapped(-12)/unavailable(-13)/超 i32(-12)（:737-766），注释自述有意（:92-94 "counted for what it would have served"），测试 :2348-2352 明断链不可用时计数仍 +8；但 `gn_mem_file_bytes_hits` 文档 :1094-1097 写 "counts the bytes a read actually produced"，与实现不符。Java 覆盖率判据用 `getNativeServedBytes` 差（只在 SERVED 时累加，`MemoryBlockDB.java:675-676`）未被污染，故现行判据安全；但 Rust 计数器若被将来任何覆盖率断言直接引用即假绿。反方向：`FileBytesSubMemoryBlock.java:74-78` 以整子块粒度判定（任一层非稀疏即整子块不路由），大子块只写过尾部层时头部未写区间也走 Java，`memFileBytesSkipped` 按子块计数 → 覆盖率被低估，两者叠加使覆盖率指标更难解释（现行 Java 路径下 canRoute 本应预过滤 mapped，故虚高罕见；测试以 hits 不变断言门拦截是经前拦截、计数根本不进 `plan_spans`，不受影响）。建议：计数移到 mapped/不可用检查之后（或逐 span 拷贝成功后回补），文档明示口径；护栏改区间层级判定或固化粗粒度预期。

**J-M6 投影懒推送与异常风格分裂。** 新建块对象不主动 attach（`pushNativeImage:780-804` 仅由读路径触发），DA123 投影（`setSpanKeys`/`initializedSegments`）对"从未被读过的块"缺席 —— LS-2 消费者迭代 initialized 投影时会漏块，直到有人读它。`NativeMemoryView` 投影面四个入口 catch 后抛 `IllegalStateException`（:562-564、:603-605、:627-629、:702-704），而读面 catch 后返码（:477-481、:503-507），调用方 `pushNativeProjectionKeys` 只能靠宽泛 `catch(RuntimeException)` 吞掉。另 `setStartAddress:1001-1017` 自身不 markDirty/detach，单点依赖唯一调用方随后 `reloadAll()`（`MemoryMapDB.java:926-927` → `refresh:161`），新增第二个调用方忘记 reloadAll 即地址投影与块错位。建议：投影消费方要求完备则在块创建/refresh 后补主动 best-effort push（或文档写明"以读为触发"契约）；`setStartAddress` 内直接 `markNativeImageDirty()` 与 split/join 同构。

### 设计一致性层

**D-M1 M1 原始门禁无覆盖率下限（280 B 全零尾段即可"三级全绿"）。** 设计 :82（§6 M1 条件只有等价性 + 测试全绿 + `fallbackWarnings==0`，无最小 native 服务量）；对照 `mem-slice-export.md:109-114`（自承闸门"近乎空转"，全零字节）。等价性在"内核只读了零字节"时平凡成立。D4 的 `memFileBytesHits==0` 本是覆盖率下限的替代物，但该语料 FileBytes 占 99.63%（:102），条件在真实语料上不可满足、遂被 M1b 绕过——门禁设计未预见"排除类恰是语料主体"。建议：§6 M1 行加注覆盖率判据以 §9.1 的 `nativeBytes/bytesRead` 为准，280 B 证据降级为"回归哨兵"（导出文档 :114 已如此自述，主设计 §6 应同步标注）。

**D-M2 D4 被 M1b 推翻但原文未标取代，与 §2 非目标、§8 风险项口径打架。** 设计 :27（非目标"FileBytes 两族链 M1 不覆盖"）、:70（D4 + 放行条件 `hits==0`）、:95（§8 风险1 缓解"M3 里独立追"）均成悬空旧账；§9（:100-102）以实测推翻是正当演进，但未按本文 D8/D13 处自用体例（:150、:152-154、:175 显式标注被修正章节与理由）标注。建议给 D4 与 :27 各加一行取代指针指向 §9；§8 风险1 改为已兑现动作的指针。

**D-M3 D6"越界静默 clamp 不抛异常"表述过宽。** 设计 :46/:72 一句带过；Java 实际三段（`off+len` 超目标数组抛、offset 越界抛 `IndexOutOfBoundsException` 现行 :533-538、仅块内剩余截断 clamp :540）。计划 R3（计划 :292）已打补丁但未回写主设计；O3（契约 :20,190）是硬可观察项。建议 D6 改写为三段式语义表，注明 clamp 只作用于 `len`、offset 合法性由 Java 守卫在调用前判定（与 R-M3 同源）。

**D-M4 §2 总目标与最终交付 scope 漂移，无回指。** 设计 :20-23（M2 起写/结构操作归内核、M3 三表所有权归内核）按字面一条未以"mem 片搬动"方式达成：写实际由 C1 链级承担、结构操作仍 Java + reload、表所有权基线实测从未离开过内核（:209）。收口结论依赖 DA68/DA79 等设计外决策日志（:154,:354），§2 无一字回指修正章节——只读 §2 的评审者会得出"未完成"结论，与 §11.11"收口"冲突。建议在 §2 目标后加最终态引用块，逐条指向 §9/§10.6/§11 的取代章节（D8/D13 已有此体例）。

**D-M5 增量镜像最终态三处互斥，且 40.3% 与镜像增量的对应关系未定义。** 设计 :69（D3）、:150（D13："M2 保留 reload，增量单独立项"）、:360（§11.10"增量未做/仍走全量 reload"）、:425（§11.11"机制就位、默认关闭"）四处口径不一致。证据 `ls1-t5/RESULT.md` 的 `MIRROR` 计数描述的是链级 `write_all` 签名跳过（`bfile.rs:54`，Rust 全仓唯一定义点，Java 侧零命中），与子块镜像 `BlockImage` 的增量更新是否同一物设计全文无定义——若同物 D13 结论应被取代登记，若不同物 §11.11 表格属张冠李戴。另 40.3% 分母定义（writes=80000 skips=54010，54010/80000=67.5%）为字节加权结果，证据未写明。建议在 :425 表后补机制定义与关闭方证据口径，明确 D13 是否被取代。

**D-M6 `l2-code-m3-mem-interface.md` §4 接入顺序与同文件顶部裁定冲突 + 镜像新增字段无主设计登记。** 接口文档 :130 仍推荐 M3-5→M3-7→M3-6，与同文件 :11-13 DA123 更新、:29/:98 作废头注直接冲突——本片按接口文档真正承诺的仅剩"镜像携带 Java 预计算键区间 + 代次单调"（:78-79），此字段（Rust `gn_mem_set_span_keys`）未进入主设计 D1/D2 镜像定义（:67-68），属跨片新增承诺无母文档登记；:6-7"当前无 mem 交付"未删。另 §2.1（:70-72）以"O2 必须同一内核"（`gn_code_unit_merge`/`gn_code_invalidate`，:83/:115）立论，易蔓延为 mem 片义务——code 片能力 mem 评审不应背书。与契约 §10.1-4（:329-331 禁地址键算术）及 §10.2.1 收口状态（:410-414）の对应已基本对齐，冲突已登记 DA122/DA123（接口文档 :19-21），此点处理规范。建议：§4 删除或加作废注；`gn_mem_initialized_*` 两字段回写主设计 D2 并注明 DA123 来源。

**D-M7 契约 §10 无 LS-1 接口义务条目，违反契约自订登记规则；错误码映射未钉死。** `rust-core-boundary-contract.md:227-228`（"动内核侧必须在此登记接口义务"），§10 仅 LS-4（:237）、LS-2（:341）；LS-1 动了 `gn_mem_*` ABI（含 `chain_base` v2，卡 ABI 0x00010001）却只有 §5 状态行 :164。§3.2 错误分类（:91-104）+ 契约 :190 要求 L0 错误码与 Java 异常一一对应并有可执行用例，而 mem 负数码→异常映射全文未钉死（计划内部 -1/-2/-3 三套约定 :133/:210-211，主设计 :89"留给实现者"）。另契约 §2 表格称 L0 拥有 `AddressMapDB`（:68）与 D1"地址解析留 Java"及 §10.1-4 裁定方向相反，未注取代关系。建议补 §10.3 LS-1 条目（镜像 ABI、append-only、`chain_base` 语义、不做地址算术）+ 错误码对照表并回写 D6/D7。

**D-M8 M3 退出判据时序语句自相矛盾、trace 判据收窄未登记、D5 判据二选一可假绿。** 设计 :242（"五条现已全部满足"）vs :254（"尚未做：第 3、4 项"）vs :268（"只剩第 4 项…第 3、5 项已由 §11.7 闭环"）三段不同时点快照并置于同一节无标注，顺序读必困惑；§11.4 第 1 条（:236"trace 逐行等价"未指明工作负载）实际以 driver 级 116 行代替 import 级（:249-250，import 级 2,969,339 事件同引擎差 6,988 行、跨引擎差 6,791 行"不能当判据"——收窄有合理理由但未按体例登记为对 §11.4 的修正）；D5 判据（:262"要么抛异常要么继续可用"）二选一通过，使跨引擎迭代器语义分歧也可假绿，与契约 O2/O3（:19-20）相悖。建议：§11.4 加注各条满足时点；trace 判据写明工作负载为 driver 级并登记收窄裁定；D5 判据收敛为"两引擎行为一致"单条件。

**D-M9 §11.10 债务表未随 §11.11 同步回填（2 处行内矛盾）+ §12 混编。** :359 gn_mem_put_into 行现状列仍写"没有按块批量写字节的 ABI"与依据列 DA113 落地互斥（:424 为正确终态）；:360 增量镜像行仍写"未做/全量 reload"与 :425"机制就位"矛盾（put_into/rebuild/modCount 行均已回填，唯增量行与字段键行未回填）。另 §12（LS-4）整节混入 LS-1 主设计（:366-434，含 34 张索引表/90,007 键 :377），且 §11.11 编号倒置于 §12 之后（:418，层级回跳易误读为遗漏）。`STAGE-INDEX.md:191` 旧态残留（四笔债务旧结论与同文件 :292"LS-1 收口"新态并存；`L2-STAGE-A-EXIT-REVIEW.md:41` 同型但 :70 已加同日更正注，处理优于前者）。建议：§11.10 两行回填；§12 只保留指针正文移回 LS-4 设计（`l2-slice-index-filebytes.md`）；:191 加"已被 :292 取代"指针。

**D-M10 字段键表停车依据已随 LS-3 落地失效。** 设计 :362 称"内核 `gn_table_open` 只认 `key_type==3`（`ffi_table.rs:94-96`）"：主代理实开确认现为 `field_length` match（`ffi_table.rs:89-99`，`3 => Some(8)`），`gn_table_open:211-264` 走 `parse_schema`+`open_table_typed` 无此硬拒，:116-118 对 fieldkey 表放行；同文 §12（:372-382）又自称字段键表读侧已松动——同一文件内 §11.10 与 §12 互斥。LS-3 已落地 `gn_table_put_fieldkey/delete_fieldkey`（`ffi_table.rs:889/:944`，DA132），Java 绑定仍为 0。数字（5,174,966 点查 / StringField 1,827 次 ≈0.035%）在设计、裁定、证据 `RESULT.md` 三方一致，但 §11.10/§11.11 未同步，读者会误以为字段键写路径仍无内核能力。建议改为"LS-1 停车结论不变；LS-3 已补写 ABI（DA132），Java 未接线"。

**D-M11 设计引用的代码行号已大面积漂移，证据不可按图索骥。** 一致性维度行号抽查 23 组：精确 9 组、基本准 Minor 6 组、Major 指错 8 组（§3 约束表 :41/:43/:46/:47 与 §11.10 字段键行集中；§9.1 与 §11.4–§11.8 质量高，抽查 22-23 组全准）。例：设计 :41 `MemoryBlockDB.java:330/337/342` 现为 isExecute 尾/blockExecuteChanged/setPermissions（真身 getByte:513、getBytes:531）；:46 clamp :456 现为 putBytes 收尾（真 clamp :540）；`DBHandle.java:1026-1030` 现为 createBuffer javadoc；`MemoryMapDB.java:377-426` 现为 checkMemoryWrite 系列（allAddrSet 真身 :70/:203-209）。全部行号是 2026-12-07 实施前树的状态，native 接线插入后整体后移 80+ 行。inventory §6（inventory:286-299）曾认真逐条订正行号漂移并注明一手命令复现法（inventory:304-329），团队已知此风险，但主设计/计划未锚定提交号亦未给符号名兜底。建议所有行号引用改"文件:符号"形式，行号仅作当时快照并标注基线提交。

### 测试层

**T-M1 Assume 跳过是全类性的、且无人看守 skipped 计数。** `MemoryBlockNativeDifferentialTest.java:143-166`（@BeforeClass tryLoad 为 null 整类跳、@Before mgr==0 每测跳）、`MemoryBlockNativeReadTest.java:73-95`、`FileBytesWritePathTest.java:83-103`、`NativeMemoryViewTest.java:83-93`（其注释 :79 自承"skips this class instead of failing it"）、`MemSliceOracleTest.java:213-215`。Assume 本身计 skipped 不算造假，但 `native-mem.init.gradle` 只在被显式 `-I` 时生效（脚本 :34-36 三开关、:42-57 哈希写入），普通 `./gradlew :SoftwareModeling:test` 不带它时若 DLL 缺失/构建产物不匹配，四类整体静默 skipped、退出码仍为 0，skipped 计数之外无人把关；设计 :190/:278 声称"3 skipped"基线却无脚本断言不增长。建议：闸门命令里加 skipped 预算断言（native 类出现 skipped 即红）；或在普通构建里让这四类在 DLL 缺失时 fail 而非 assume（代价权衡，但闸门跑法必须带断言）。

**T-M2 闸门脚本 PASS 不等于 100% 覆盖——280B 时同样 PASS。** `run-l1-mem-slice.ps1:188-197/:275/:320`：判据是"on.servedReads>0 且 nativeBytes>0 且 fallback==0 且归一相同"（:191-192、:195-196、:275），从不要求 `nativeBytes==bytesRead`。M1 那次只有 280B（覆盖率 0.003%）的运行在同一脚本下同样 PASS 并留了 PASS 证据（`20261207-mem-slice-oracle/run-summary.json` on 档 served=21、nativeBytes=280、gate=PASS）。100% 是人读 `run-summary.json` 手算的，不被脚本强制；将来 FileBytes 路由回退到 buffer-only 服务时脚本不会红。建议：PASS 条件改为 `on.nativeBytes==on.bytes`（或显式阈值）并写进 `gate` 判定；M1 的 280B 证据目录标注"弱 PASS（旧判据）"。

**T-M3 D5 游标失效断言有一条恒真式、CME 分支直接 return 放行。** `MemoryBlockRecordDiffTest.java:145-158`：:156 `assertTrue(served >= 0)`——`served` 是计数器恒 ≥0，永远绿、什么都没钉住；:153-154 捕获 `ConcurrentModificationException` 后直接 `return`，连后面"fresh iterator 可见改名"的检查都不走。于是 D5 的实际钉力只剩 :157-158"改名后 `getBlock("ITER_RENAMED")` 非空"——那是走 `nameBlockMap` 缓存的平凡事实，与旧迭代器到底看到旧行、新行还是抛错无关。设计 :237/:262 声称 D5 已钉，与代码不符（与 D-M8 的判据二选一叠加）。建议：二选一钉死——迭代器继续则必须断言能读到改名后的行（或新行出现），迭代器拒绝则必须断言 CME 发生且 fresh iterator 见新行；删掉 :156 恒真断言。

**T-M4 Rust 无-JVM 测试未设环境变量即绿、fixture .bin 不入库。** `mem_rows_no_jvm.rs:22-27` 未设 `MEMROWS_FIXTURE` 时打印一行即 return（:24-26），cargo test 报 passed（0 断言）；fixture 的 `db-xread-{java,native}.bin` 被 `.gitignore:105` 忽略（`git check-ignore` 已验），`git ls-files` 只跟踪两个 `.dump.txt` 和 README——新鲜 clone 上该测试永远走跳过分支。现存证据靠磁盘未跟踪文件 + `20261208-nojvm-verify-tool/run-{1..4}` 日志（run-3 篡改 FAIL/exit 1 真实，但那是 `dbdump --verify` 工具证据，非本测试本体的篡改反证；本测试文件内没有篡改用例，设计 :324-325 的"改一字节即红"无代码对应物）。设计 :280 称两份 `.bin` 各 5,324,800 B，实测均为 5,373,952 B。建议：在 CI 中以必需环境变量方式运行（或加 `#[ignore]` 显式标记使跳过可见）；把篡改反证写进测试（改 oracle 首字节断言 should_panic，Rust 侧已用 `native_reader.rs:409-411` 对空表 Err 堵了空表护栏）；fixture 生成 + Rust 读取绑成一条门禁命令。

**T-M5 632B 归因写错——不是"64×8 head/tail"，含 120B 的 source edges。** 设计 :130 与 `20261207-filebytes-native-gate/summary.md`"多 632B = 64×8"；代码 `MemSliceOracle.java:277-288`（head/tail 采样）、:304-307/:340（每 source first4+last4 计入 bytesRead）。实数复算（`mem-slice-on.json`）：8 块 sumLength=8,565,760，bytesRead=8,566,392，差 632 = head/tail 8×64=**512** + 15 个 sources × 8B edges=**120**。数字 632 对得上、结论（`nativeBytes==bytesRead` 仍证明全部实际读取含重复采样都被服务）不变，但"全是 head/tail 采样"的归因漏了 edges 的 120B（512+120=632 与 64×8 同值，纯属巧合误导）。建议设计与 summary.md 改为"512B head/tail + 120B source edges"。

## 数字溯源汇总（六维度交叉核对）

| 数字 | 出处 | 判定 |
|---|---|---|
| 61 次读 / 8,566,392 B / 100.00%（M1b 语料闸门） | 设计 :127-129；`evidence/l1-mem/20261207-filebytes-native-gate/run-summary.json`、on-run.txt | **对得上**（限定"受测读路径"，设计 :129 自承）；计数器实现（`getNativeServedBytes()` 差）需实现侧复核口径 |
| 99.63%（8,534,016/8,566,392） | 设计 :102；`20261207-filebytes-sparseness/probe.txt` | 分子成立（子块长度求和实测吻合）；分母含 632 B 重复采样，与 :130 自订口径冲突——用 distinct 总长 8,565,760 才恰成立；632 B 归因错误见 T-M5 |
| 280 B → ×30,594 | 设计 :129；`mem-slice-export.md:109-110` | 算术成立（8,566,392/280≈30,594）；M1 的 280B 证据在 §6 无覆盖率下限约束（D-M1）、脚本在该形态下同样 PASS（T-M2） |
| 链级写 169,692,584 B（18,083 次）/ 267,491,098 B（28,140 次）、块级写 0 次 | 设计 :162-165；`20261207-mem-write-probe/*/writeprobe.json` | **设计自述成立**（实测吻合：18,083 次 / 169,692,584 B / 13,698 次 putByte）；"0 次"范围明确限定目标语料 import+全分析，未外推为普适；但"8.5 MB 语料被链级写入上传（在 169 MB 里）"（:167）措辞不准——计数含重复覆写与表节点写，非上传字节量 |
| layered 0/522、original 522/522、layeredId=533、非零基址 7/8 | 设计 :108-111；`20261207-filebytes-sparseness/probe.txt:10-12` | 成立（实测逐字吻合） |
| 116 行 trace、sha256 前16 `5BEE42627EE20A18` | 设计 :250；`20261207-m3-trace-pair/driver-{off,on}.jsonl` | **对得上**：两文件各 116 行、全哈希 `5BEE42627EE20A1821E4690A...`、逐字节相同；测试维度 `Get-FileHash` 复算验过，非抄录。import 级 2,969,339 事件、差 6,988/6,791 行（`run-*.txt` 实存）需逐行复核计数 |
| 324 行逐字节相同（3+320+1） | 设计 :307-313；fixture | 行数成立（实测 324 行，两份 dump 哈希均为 `75629EAFD77F...` 相同）；"逐字节相同"实为 dump 文本行比对（:301-303，StringField null 空值打印约定自订），非 DBRecord 字节，表述易误读（见 Minor m-4） |
| 40.3% 增量镜像命中 | 设计 :425；`evidence/ls1-t5/20261211-mirror-hit-rate/RESULT.md` | 数字成立（writes=80000 skips=54010 hit=40.3pct）；54010/80000=67.5%，40.3% 为字节加权结果，证据未写明分母定义；与子块镜像增量是否同一机制设计无定义（D-M5）；单轮单语料，墙钟差在噪声内，保守结论（默认不开）可接受 |
| 5,174,966 点查 / StringField 1,827 次（0.035%）| 设计 :427；`evidence/ls1-t3/20261211-fieldkey-census/` | 数字成立（5,173,139 Long + 1,827 String + 0 Byte）；但停车依据已失效（D-M10）；RESULT 自述单轮 + 探针入口五方法 + 自纠编译坑 |
| rebuild npp 0 次 | 设计 :426；`evidence/ls1-t4/20261211-rebuild-census/RESULT.md` | 证据学瑕疵登记：以"探针输出文件缺失"证 0 调用（仅首次命中注册），RESULT 自述可加载（同流程在 T3 出数）自洽但非直证；§11.11 表格内未加"单轮语料"限定语 |
| 1072 → 1077 测试计数、`mem.*` 76→80→81 | 设计 :190/:240/:264/:271/:278 | **证据缺失**：l1-mem 证据目录内无 JUnit XML 原文（grep 零命中），仅设计/决策日志自述，且为旧 head 历史数，现基线未经复跑；1072→1077 的 +5 无逐项说明 |
| 34 张索引表 / 90,007 键 | 设计 :377 | 属 §12 LS-4 内容混编（D-M9），其证据 `ls4-m1/20261209-rawkey-oracle/npp-java-oracle/report.md` 本次未核 |
| Rust 测试 44/44 | `cargo test --offline --lib mem`（本评审 Rust 维度实跑） | 过滤口径全绿；全量 `cargo test --offline mem` 退出码为 1 且输出截断，未能归因到具体套件，不声称全量绿 |

## 正面确认（已核对无问题 / 处理规范的维度）

1. **清点-修正闭环**：inventory §6（inventory:286-299）逐条订正摸底文档的行号错误（clamp :436→456、setByte/setBytes 位置互换、6,780 vs 5,975 行、三处造链→四处、`layered` 永不接入 native），以代码为准并注明一手命令复现法（inventory:304-329）——行号漂移问题本身处理得当，缺陷只在主设计与计划未采用同一锚定法（D-M11）。
2. **M1b 自曝闸门盲区**：设计 :129-130 主动写明 100% 只覆盖受测读路径、未采样 `FILE_BYTES_SKIPPED`、632 B 口径陷阱，并给出 `nativeBytes/bytesRead` 的正确分母——与 B2 的批评并存：揭露到位，但判据原文未同步修订是缺口所在。
3. **写流量探针先行**：M2 前先量（:156-172），证据目录实存且数据与正文吻合（已 spot-check）；"量测决定做多大"避免无收益原语空转，D11（:148）的判据改写有据。
4. **M3 基线推翻前提**：先实测三表已在内核（:204-211，判定谓词出处 `NativeTableStorage.java:548-553`、`MemoryMapDBAdapterV3.java:60-71` 引用明确）再收敛范围——比按原文"搬行"高明且诚实。✅
5. **反空对空加固**：无 JVM 证据要求三表各 ≥1 行、篡改 oracle 反证失败（:316-325），与"假绿禁止"反目标（:33）一致；Rust 库层 `native_reader.rs:387-411` 对空表直接 Err（三表各至少一行由库层保证，File Bytes 的 1 行真实存在）；`20261208-nojvm-verify-tool` run-3 篡改 FAIL（exit 1）证明比对工具反证通道是活的（只是未进本测试本体，见 T-M4）。Java 侧 oracle 生成本身缺非空断言（见测试 Minor t-m2）。
6. **契约冲突登记-裁决链**：M3-5 与契约 §10.1-4 的冲突登记为 DA122（接口文档 :19-21），DA123 选项 B 取消并回写契约 §10.2.1（契约 :410-411）"不计入未完成项"——边界处置规范（残留问题仅 §4 接入顺序未同步，D-M6）。
7. **D8/D13 取代标注体例**：设计 :150、:152-154、:175 的修正均显式标注被修正章节与理由，是全文最佳实践；问题只是 D4 与 §2 未用同一体例（D-M2）。
8. **便利方法非目标自洽**：D10（:76）、§2（:26）、inventory §4.2（:246）、导出工具 §9（`mem-slice-export.md:121`）四处口径一致，未见便利方法下沉的蔓延；仅"零中转"收益论证丢失（Minor m-6）。
9. **FileBytes 护栏设计**（不论证据完备性）：稀疏层读 original、非稀疏不路由并显式计数 `memFileBytesSkipped`（:115-118），比 M1 的"排除+计数"更可观测；判据单点（`FileBytes.java:147-149`）、唯一生产调用（`FileBytesSubMemoryBlock.java:75`）、非稀疏→null→计数→Java 链条闭环；跨层切分逐层查 `getOriginalChainId` + `chainBase=withinLayer`（:83-95）与 Rust 侧 `chain_offset = chain_base + local`（:246-248）严丝合缝；写即变非稀疏（`FileBytes.putBytes→layered.put:342`），设计 D12 担心的窗口被"每读重查"覆盖（语义更强，实现与 D12 字面不同形，见 J-M2）。
10. **offset≥block_len 的 0 字节返回确有 Java 侧合成**（正面确认，非问题）：合成点在 `MemoryBlockDB.getBytes(long):536-538`（及 put `:937-939`），位于 native 门**之前**——设计 R3 的"Java 边界合成"在现树真实存在，不是注释空话。地址层另有 `MemoryAccessException` 合成（`MemoryMapDB.java:1363-1365`），两层异常类型不同是存量接口语义。
11. **clamp 静默一致**：块层 `Math.min`（:540）与 `resolve` clamp（`mem.rs:220`）双侧钉死（Java `testArgumentChecksAreUnchanged`、Rust `resolve_clamps_at_block_end`）。
12. **Uninitialized 在 Java 可见面零偏离**：三重门（块首 initialized、逐段检查、地址层过滤）+ 两套 Java 测试（`testUninitializedSpanNeverReachesTheKernel:307-344`、差分测试）钉死"抛异常"语义；`mem-slice-export.md §4` 的"不补零"在导出工具面成立（R-M4 仅指 ABI 裸面）。
13. **mapped 双类一致回退**：Rust -12 零写入不计数（`plan_spans:737-745`，测试 `mapped_spans_are_refused_without_counting`），Java 门双拒，差分测试随机段覆盖。
14. **FileBytes 稀疏判据双向闭合**：小层结构性不可路由已在设计与差分测试双面声明（见 j-m3）；跨层子块切段双侧钉（Rust `resolve_restarts_the_chain_base_at_each_file_bytes_segment` `mem.rs:377-386`）。
15. **错误码命名空间隔离真实落地**：Rust 拒泄漏 crate 码（`ffi_mem.rs:145-155`）、Java 自有 `describe` 表（`NativeMemoryView.java:740-758`，注释 :734-736 点明 -1 双义冲突）、未知码默认 FAULT、短读判 FAULT（`nativeOutcome:715-719`，接受短读会留 dst 未写的尾巴）、count>len 拒为 INTERNAL（:463-470）——四个方向全对（处置过重见 J-M4；-5 泄漏误判风险当前无泄漏路径，登记即可）。
16. **锁存防刷屏**：FAULT 只警告一次、结构变更解锁（`latchNativeUnusable:734-750` + `testDetachedImageLatchesAfterOneWarning`），避免"每读一次 doomed attach + 一次警告"。句柄替换处理：save-as 换 manager 后 `pushNativeImage:782` 以 `nativeImageHandle==mgr` 区分 attach/reload，`releaseNativeImage:767` 用原句柄 detach；`testSaveAsReattachesUnderTheLiveManager` 断言旧句柄镜像重推、警告 0。
17. **join 防陈旧镜像有测**：`testJoinReloadsThePushedImage`（旧 16 B 镜像不得截断 32 B 读）。结构操作触发点全集（split/join/initialize/uninitialize/create/delete/move）除 putByte/putBytes 外均有覆盖（见 J-M2/m1 例外）。
18. **`BlockImage::new` 不变量完整**：排序（`mem.rs:129`）、首偏移=0（:150）、逐段连续（:156，同时抓空洞/重叠/重复偏移）、`byte_len>0`（:132）、`chain_base≥0` 与加法不溢出（:138-149）、块总长累积 checked（:162-167）；空图像合法对应零长块（Rust 侧，Java 空块行为见 e-m4）。`resolve` 二分查找（:224-235）与 Java `indexOfSubBlockAt/findBlock` 等价；负数先拒、零长/越界返空在纯逻辑层自洽（与 Java 的差异见 R-M3）；`resolve` 不计算 `offset+len`（先 `min`，:220），span 求和不超过块长，`chain_base+local` 由 `new` 的 checked 校验封顶。
19. **SubKind 编码单源一致**：持久化常量 `MemoryMapDBAdapterV3.java:54-58`（0 BitMapped/1 ByteMapped/2 Buffer/3 Uninitialized/4 FileBytes）→ 别名 `MemoryMapDBAdapter.java:73-77` → 各子块 `getNativeSegments` 传别名常量 → `buildNativeImage:874-875` 直填 `SubSpec.kind`（主代理实开 :874-875 确认）；无第二张编码表。与 Rust `SubKind::from_u8`（`mem.rs:44-53`）判别式同序；`from_u8` 与 wire 端 u32 解码拒绝 >255 不截断（`ffi_mem.rs:431`，逻辑正确，测试只测了 5 未测 256，见 r-m6）。
20. **全部 `gn_mem_*` 入口有 panic 守卫**（`ffi_body!` 或手写 `catch_unwind`，:622,633,648,875,1027,1104,1176,1219,1270,1357）；全局表/句柄锁毒化可恢复（:319-321、`ffi_bmgr.rs:151-153`）；内核错误码封闭在 {0,-1,-2,-12,-13} 内映射为 -13（:825-828,962-965），不泄漏 crate 级代码；句柄先验顺序一致（死句柄恒 -1 压过参数错误，有测试 :2154-2158、:2609-2613）；链所有权对称（attach 每链取一份引用、detach/reload 精确归还 :507-554,:565-601，refcount 测试 :2178-2324 齐全）；refcount/`with_chained` 取出-归还模式的过期拒绝被正确转成 -13 而非错页数据。
21. **差分测试防空转是真的**：固定种子 `new Random(20261207L)`（`MemoryBlockNativeDifferentialTest.java:85-87/:196`）、300 轮，收尾硬断言每 kind ≥20 轮、outOfRange ≥10、uninitializedRefused ≥20、双向 fileBytes 各 ≥20、`pastEnd/dstTooSmall/zero/clamped` 恰等于 300（:504-524）；主读口径 `min(len, blockLen-offset)` 于 :257/:277 双边钉，越界/零长/太小 dst/末尾 clamp 均有数（:246-301、:310-367、:376-396、:404-420）；收尾精确模型 `expectedFileBytesHits` 与内核实测逐一相等、gap 精确等于 skips（:303-304、:431-446）；fault 轮 detach 后一次警告加锁存、第二次不增（:448-491）。字符串含 kind 轮次 lower-bound 的有意设计使"空转"在数学上不可能通过。
22. **D2/D6 的钉法是真的**：D2 删 split 后半后断言新 key > deletedKey 且 ≠（`MemoryBlockRecordDiffTest.java:115-125`）；D6 回滚后断言 `getMaxKey()==afterFirst+1`（:174-187）。
23. **NativeRead/FileBytesWritePath/NativeMemoryView 有精确计数钉**：fileBytesHits 精确增量（如 20000 B 读 hits==20000、getByte +1）、写后 hits 冻结 + gap 恰 +1、NativeMemoryView 的 -1/-2/-12/-13 命名空间与 handle-gate 优先于长度检查（`NativeMemoryViewTest.java:293-295`）。
24. **计数器口径是正确实现**：`MemSliceOracle.java:212-214` 导出前快照、:243-245 取差值而非绝对值（防进程累计误报），:340 bytesRead 含 head/tail/edges 重复采样——口径本身诚实，错的只是设计对 632 的归因（T-M5）。
25. **闸门脚本的还原与判据代码真实存在**：`run-l1-mem-slice.ps1:106-118` 备份逐件哈希校验还原、:325-330 finally 还原运行时+环境变量+删 build；:190 off 档 served 必须为 0、:191-192 on 档 served/nativeBytes 必须 >0、:195-196 fallback 必须为 0、:165-171 三个 marker 正则缺一即 throw。init 脚本模块副本哈希写入（:49-56）+ DLL 缺失 fail-loud（:45-48）确实修了旧脚本"拿 target-l1table DLL 哈希比模块副本"的静默降级缺陷——这一项正面确认，但仅在用了 `-I` 时成立（见 T-M1）。脚本自身的问题见 t-m4（开头即删证据目录）。
26. **`gn_mem_put_into` 的 ABI 语义文档自洽**：clamp、拒 uninit（结构变更）、-13 不报短计数，均与 Rust 测试一一对应；问题只在其 Java 写语义对偶性未经接线验证（R-M2）。`gn_mem_*` 符号面干净：Java 绑定与 Rust 导出差集恰为设计明言"不接线"的 `gn_mem_put_into` 一项，无隐藏幽灵；`gn_mem_key_*` 在头文件（`ghidra_native_db.h:778-779`）与 DA123 中明言故意不存在，属否定性一致；反向滞后三项（代码有、LS-1 设计未提）：`gn_mem_set_span_keys`/`gn_mem_initialized_*`（LS-2 DA123 引入，Rust+Java 齐全）、`gn_table_put_fieldkey/delete_fieldkey`（LS-3 DA132，Java 未绑定）、`GHIDRA_MIRROR_DEDUPE` 仅 Rust `bfile.rs:54` 一处（设计未误称 Java 有）。
27. **§9.1 口径段行号质量高**：抽查 22-23 组（`MemSliceOracle.java` 四处、`MemoryBlockDB.java:542-554/:678-682`）全准；四笔债务终态（§11.11）与 DA113/DA114/DA115/DA116/DA117/DA118/DA128 的 decision-log 条目、Rust/Java 代码三方对齐到行（`gn_mem_put_into` `ffi_mem.rs:866` + Java 零调用、`gn_table_mod_count` `ffi_table.rs:2045` + `NativeTableStorage.java:1713/:2156` 双比、rebuild 内核无 ABI + Java 已修、字段键数字三处逐字一致）；探测类裁定（DA68 §10.4、DA115/DA116/DA117 量测）均有对应证据目录且内容可复核；`ls1-t1` 不存在的更正经全仓 grep 确认无残留误引（仅更正注本身 + 本评审计划 2 命中）。
28. **布局逐字段对齐**：Rust `GnMemSub`（`ffi_mem.rs:249-257`，`#[repr(C)]`：`kind:u32@0, chain_id:i32@4, byte_len:i64@8, block_offset:u64@16, chain_base:u64@24`，32B/align8——文档 :224-248 与结构体一致，且 :229-231 解释了 v1.1 由 u8+pad 扩为 u32 的原因，chain_id 偏移保持 4）与 Java 常量（`NativeMemoryView.java:123-135`）逐字段相同。ABI 版本精确比较（:255，修掉了 1.0/1.1 布局不一致时错位解码的隐患，注释 :93-98 点明），stale DLL 在加载期即拒；描述符签名十个绑定与 Rust `extern "C"` 一一对应（attach/reload 返回 i32、参数 `u64,int,*const,int`；get_into 返回 i64；detach 两参；file_bytes_hits 返回 u64）；符号缺失→构造抛 IllegalState→`load():267-271` catch Throwable 关 arena 返 null→纯 Java，失败模式干净（:239-272）。Arena 生命周期正确：`putImage:372` confined arena 只活调用期，内核在返回前已把数组拷贝为自有 `BlockImage`（`ffi_mem.rs:565-601` put_image 先 decode 再替换存储，校验失败不触碰旧镜像——"refused reload leaves previous image in place"与 Java :350-351 注释一致）。`getInto:463-472` 对 count>len 拒绝（防越界读 scratch）、count>0 才 `MemorySegment.copy` 出 scratch 到调用方数组（方向正确）；负码直接返回不拷贝，-13 半写前缀被整段丢弃后由 Java 全量重读（`readNative` 返 -1 → 调用方 :543-545 / :516-518 落回 Java 循环），与 Rust R13 约定（:135-137）对齐。len==0 走 NULL 平面但仍真实调用内核（:441-449），保留句柄/块门槛的错误码——细节考究（生产路径不可达，见 j-N4）。
29. **OOM/链不存在/invalid handle 三面已核对一致**：OOM 无专门码——分配失败在 Rust 侧为 `Vec::with_capacity` panic → -101（读面）/`set_err`（生命周期面，`ffi_body!`），Java 一律 FAULT 回退 Java 读（Java 侧有数组必能服务，方向安全）；链不存在：attach 时记 `unavailable`（`open_chains:524-526`）→ 读 prescan -13（:746-757），attach 本身不失败；invalid handle：-1 全入口优先（handle 先查，参数后查，钉于 Rust `bad_arguments…` 尾断言）。三面仅 -1 的 Java 侧处置过重（J-M4）。
30. **>2 GiB 单子块方向正确**：Rust -12 整段拒绝、**计数先行**（`ffi_mem.rs:758-766`，FileBytes 账在 i32 检查前 :727-736）把 Java 的静默截断错读（`BufferSubMemoryBlock.java:55,64` `(int)` 截断）改成回退 Java——是修复不是偏离（两侧皆无测，见 e-m2）。

**已核对维度声明**：A1（D1–D13、R1–R5 逐条出处/推翻/最终态——见 D-M2/D-M3/D-M5/m-7/m-9 与数字汇总）、A2（方案取舍与 DA64 自洽性、分期可证伪性——m-1、D-M4）、A3（非目标/反目标自洽性——B1/B2/B3、D-M3、m-6；实现代码行号复核清单见 D-M11 与 B3）、A4（l2-code 接口边界——D-M6，正面确认 6）、A5（证据数字——数字溯源汇总）、B（Rust 核心——R-M1–R-M7、r-m1–r-m7、正面确认 18–20/28–30，`cargo test --offline --lib mem` 44/44）、C（Java 桥——J-M1–J-M6、j-m2–j-m9、正面确认 28）、D（测试证据——B1、T-M1–T-M5、t-m1–t-m6、正面确认 21–25）、E（边界矩阵/并发/异常——R-M3/R-M4/R-M6/R-M7、J-M4/J-M5、e-m1–e-m6、正面确认 10–15）、F（一致性债务——D-M9/D-M10/D-M11、m-5、正面确认 27）。除上述问题外，相关维度未发现其他自相矛盾。

## Minor 与 Nit（按维度归并）

### 设计层

- **m-1（设计 Minor-1）方案 C 成本论证双重计数、方案 A 否决理由与 B 的分期交付不自洽。** 设计 :53（A 违反 DA64 被否）、:61（C 吞 6,780 行 + Memory 接口）、:63；`l2-slice-memory.md:94-95`（裁定② D2 例外脚注，方案分期合法性实际依据）。问题：6,780 已含 `MemoryMapDB` 2,156 行（inventory:23），C 是"子集+便利方法"而非"6,780 再加"。更重要的是 A 以"半搬违反 DA64"被否，但被选中的 B 本身也是三期分摊的半搬，其合法性来自摸底 :95 的 D2 例外裁定，主设计 §4 未引用该例外——否决与放行用同一把尺却只提一半。建议：§4 选择段补引裁定②；C 的行数改为构成说明。
- **m-2（设计 Minor-2）99.63% 分母口径与本文自订警告相悖。** 设计 :102 对照 :130。修法见数字汇总与 T-M5（归因一并修正）。
- **m-3（设计 Minor-3）无 JVM 测试在环境变量未设时直接跳过，默认 CI 不执行。** 设计 :339。M3 第4项是片级完成判据的一条，却无常驻回归门禁，fixture 缺失即静默略过——与本文反复强调的假绿警戒（:33）不一致（虽非静默判绿，但等于可长期不跑）。建议：在 CI 门禁脚本中以 fixture 存在为前置条件显式纳入，跳过时输出告警计数而非静默（与 T-M4 同源，此处为设计判据层）。
- **m-4（设计 Minor-4）"324 行逐字节相同"的表述口径。** 设计 :301-313。实际比对对象是 Java 列格式 dump 文本与 Rust 按同格式打印的文本（:301-303，尤其空值打印约定 `StringField: null` 自行定义），非行体原始字节。判据本身有效，但标题级数字易被误引为字节级 golden。建议正文写明"文本行级"。
- **m-5（设计 Minor-5）§11.11 节号倒置于 §12 之后、LS-4 内容混编进 LS-1 主设计。** 设计 :366-434（§12 LS-4 M1 落地全文）、:418（随后回落"11.11 LS-1 收口")。主设计标题为 LS-1 详细设计，§12 却整节属于 LS-4（其正主文档为 `l2-slice-index-filebytes.md`，契约 :239），且编号上 12 先于 11.11。建议：§12 只保留指针，正文移回 LS-4 设计；11.11 归位。（§11.10 回填问题见 D-M9，此处为章节组织。）
- **m-6（设计 Minor-6）inventory"数组读调用点必须消灭中转"的验收条件未进入主设计决定列表。** inventory:220（"LS-1 批量原语必须以直填 dest、零中转为验收条件"）对照设计 :56（B 优点称总拷贝下降）、:72（D6 只有原语形态）、:76（D10 便利方法留 Java）。若便利方法（D10 留 Java）仍以临时 `byte[]` 中转调用块级 `getBytes`，零中转验收无从达成；B 方案"总拷贝不升反降"（:56）在 Java API 边界为 `byte[]` 时只省段循环拷贝不省中转。该验收条件在设计链上丢失。建议：或把零中转换成 D11 或补一条 D14 明言验收对象，或修订 inventory:220 为候选优化。
- **m-7（设计 Minor-7）D5 mapped 存在性条件至今未闭合。** 设计 :71、:97（风险3"验证期暴露"）、inventory:273-274（待测/待查）、设计 :129（闸门不证明 mapped）。"只保留断言与文档记录"的断言清单全文未见；收口时 mapped 是否在任何真实语料出现无结论。设计对未知诚实登记，故仅 Minor，但阶段 B 触及 mapped 时需重开此账。建议补一条以 `Sub Memory Blocks` 表 `SUB_TYPE∈{0,1}` 计数为据的静态检索结论，附语料范围。
- **m-8（设计 Minor-8）D9 抽样口径与导出实现漂移。** 设计 :75（"边界两侧各 64 字节"）对照 `mem-slice-export.md:29-36`（块首尾各 32 B、段首尾各 4 B）。整块 sha256 覆盖更强，判据实质不弱，但 D9②"子块边界 64 B"在实现中被段级 4 B + 整块 digest 替代，未登记。建议 D9 加注实现映射。
- **m-9（设计 Minor-9）计划内部示例与 R1 编码相反、空镜像规则自相矛盾。** 计划 :46（`new()` 要求首偏移 0、拒空洞）对照计划 :157（`count==0` 合法空镜像）；计划 :141、:184-185、:200 对照计划 :290（R1）。Rulings 段（计划 :288）自声明覆盖冲突，但 Task 代码块是执行者最可能照抄的部分，两处示例编码恰与自身一切换后的真值相反，属高风险残留。建议：计划已执行完毕仅需勘误注记；后续计划模板应把 Rulings 回写正文示例。
- **N-1（设计 Nit-1）** 设计 :14"FileBytes 那条链已经跨过边界"表述过宽——`layered` 链依 attachNative 条件永不接入 native（:43 自述、inventory:261）。建议限定为 original/非影子链。
- **N-2（设计 Nit-2）** 设计 :167"8.5 MB 语料是被链级写入上传的（在 169 MB 里）"——169 MB 含大量覆写计数与表节点写，非上传字节量（见数字汇总）。
- **N-3（设计 Nit-3）** 计划 :133、:210、:229 三处错误码约定（-1/-2/-3 与 Java 侧统一 -1）并存未统一（后果已在 D-M7 登记，此为文本 Nit）。

### 一致性层（F 维度 Minor/Nit，除 D-M9/D-M10/D-M11 已列 Major 外）

- **F-m1** §11.11 更正注悬空引用（设计 :432-434）：称"上表 T1 行的证据列写成了 `ls1-t1/`"，但现表 :424 已改为"无独立证据目录"，全仓 grep `ls1-t1` 仅更正注本身 + 本评审计划 2 命中——更正本身真实（目录确不存在、T1 证据确为 DA68 §10.4 探针），但注记所指对象已不存在，建议改"原稿 T1 行"并删注或直接改表。
- **F-m2** §11.4/§11.5/§11.6 时序自洽瑕疵（设计 :242/:254/:268 已在 D-M8 登记时序部分；此处补充 §11.5、§11.6 本节内未加"后已闭环"注记，三处均为不同写作时点——12-07 → 12-08 00:15/01:20——的回填痕迹，事实链可追但顺读矛盾）。
- **F-m3** `STAGE-INDEX.md:191` 旧态残留与 `L2-STAGE-A-EXIT-REVIEW.md:41` 同型问题（已在 D-M9 登记处理建议；此处登记为 Minor 而非 Major 的部分：两文件同文件新旧并存本身不误读代码事实，仅误读文档状态）。
- **F-N1** §5-D8 原文（设计 :74）无"见 §10.3"指针；§10.3 裁定本身留痕完整（:152-154 与 `decision-log.md` DA68 一致）。§6 原 M2 行（:83）行内无取代标注，取代链靠 §10.2-D13（:150)+ §10.5 标题"替换 §6 的 M2 行"（:175)+ DA68 三处留痕——合格但单读 §6 会误读。
- **F-N2** `decision-log.md:3674` DA113 债务状态句以逗号残缺收尾（"§11.10 的 T1 行据此改写，"）。
- **F-N3** 编号重号混用：§11.10:362"字段键表留 Java（D3）"的 D3 是 C2 决定编号，与 §5-D3（结构变化/reload）同号异义，且此处无"C2 的"前缀；§11.2"C2 的 D2/D5/D6"同理靠上下文区分。M1c 仅在 §10.1/§10.3 提及，本文无 M1c 节定义。
- **F-N4** `mem-slice-export.md` 的 M1 闸门口径（仅 280 B 内核服务）为 M1b 之前语料，与 §9.1 的 M1b 后口径靠日期区分，无显式 superseded 标注（与 D-M2 同源，此处为导出文档侧）。

### Rust 层 Minor/Nit

- **r-m1** 错误码注释把 -12 说成与 crate 全局表冲突，与事实不符。`ffi_mem.rs:145-153` 称"`-12` is also `GN_E_NO_SUCH_ELEMENT`（`ffi_bmgr.rs:27-31`）"：实际 `ffi_bmgr.rs:27-36` 定义 -1/-6/-3/-7/-100；`GN_E_NO_SUCH_ELEMENT` 是 **-5**（`ffi_bfile.rs:53`、`ffi_recovery.rs:21`），crate 全局表并无 -12。`-1=GN_E_IO`、`-2=GN_E_EOF` 两项成立（后者在 `ffi_bfile.rs:49`，引用行号也不准）；:191-194 的 -3..-8 列表顺序亦含混。影响：误导维护者以为 -12 需双义翻译；Java 侧实为按入口点翻译（`NativeMemoryView.java:744-753`），统一按入口点翻译是双保险而非必需，行为不受影响。建议更正注释。
- **r-m2** `file_bytes_hits` 是"计划计数"而非文档声称的"实际产出计数"。`ffi_mem.rs:727-736`（`plan_spans` 内先加计数），后续 mapped(-12, :737-745)/unavailable(-13, :746-757)/超 i32 偏移(-12, :758-766) 仍可能发生；测试 :2348-2352 明断链不可用时计数仍 +8。`gn_mem_file_bytes_hits` 文档 :1094-1097 写"counts the bytes a read actually produced"与实现不符。按字节、按重叠长度、饱和累加（:735 `saturating_add`，不回绕）口径本身正确。处置见 J-M5。
- **r-m3** `BlockImage::new` 不验 `chain_id>=0`，错误被推迟到读时 -13/-12。`mem.rs:128-167`（只验布局、`byte_len>0`、`chain_base>=0` 及不溢出）；文档 :118-127 已诚实声明无法验窗口越链。Buffer 段 `chain_id=-1` 或 `chain_base=i64::MAX-4` 的图像能 attach 成功（测试 `mem.rs:402-404` 断言接受后者），读时才分别以 -13（开链失败，`ffi_mem.rs:507-537`）或 -12（链偏移超 i32，:758-766）拒绝，不会截断误读。建议：`decode_image` 对 Buffer/FileBytes 校验 `chain_id>=0`，把 attach 期错误提前到 -2，确定性更好；窗口越链一侧维持现状（Java 切段时已保证，`FileBytesSubMemoryBlock.java:70-73,89-91`）。
- **r-m4** `gn_mem_put_into` 行为面只到跨缝/Rebase/Uninit/坏参数，尾部 clamp 与中途失败无测试、无 Java 差分。测试 `ffi_mem.rs:2493-2639`。缺：越尾写返回尾部计数、mapped 写 -12、链中途死亡 -13（及其"已写前缀"语义，见 `put_spans` 文档 :809-813）、零长/越界起始=0。建议与 R-M2 一并处理；接线前补这四项和 Java 差分。
- **r-m5** `GHIDRA_MIRROR_DEDUPE`：开关在 Rust 侧（`bfile.rs:53-55`，`var_os(...).is_some()`，`=0` 也开）、关时遥测仍计数打日志。`:738-766`（签名/映射表确实同关）、:768-777（`MIRROR_WRITES`/`MIRROR_BYTES` 与每 2 万次的 `eprintln` 无条件执行，关时日志打出 `hit=0.0pct`）。DA118"记账与开关同关"对签名表成立、对计数器/日志不成立。FNV-1a 64 位签名相等即跳写（:59-66、:744）有理论碰撞跳写风险，默认关闭已缓解。建议：开关解析值（`!="0"`），遥测一并装进 `mirror_dedupe` 分支，或文档注明遥测恒开。
- **r-m6** 测试缺口清单（现有断言不放水，缺的是边界与并发）。`mem.rs:260-406`、`ffi_mem.rs:1392-2640`。无 `#[ignore]`，运行 0 ignored，未见空断言或放宽迹象（普遍断言精确字节、精确计数与 0xAA 未触碰哨兵）。缺口：`offset/len` 取 i64::MAX 级别的溢出探针；`subs` 数组未对齐拒绝（仅测了 dst 未对齐，:2141-2146）；`block_offset`/`chain_base` 超 i64::MAX 的 u64 解码拒绝（`ffi_mem.rs:442-459` 未测）；空图像 FFI 级读；同镜像多线程并发读写与 attach/detach 竞态（见 R-M6）；put 的 clamp/mapped/-13（见 r-m4）；`kind=256` 不截断只测了 5（`ffi_mem.rs:1799-1803`，本身逻辑在 :431 正确）。同源假绿排查结论为否：读测试多以字面字节序列为期望（非经同一 resolver 反推），写 FileBytes 一项用 `gn_chained_get` 直读底层链验证（:2541-2554）——但该非同源验证恰好把"写错层"（R-M2）钉成了期望行为；其余如 `stored_image`（:1438-1449）属白盒结构断言，用途合理。
- **r-N1** `generation` 用 `wrapping_add`（`ffi_mem.rs:595,660,1202,1258`），2^64 次变异回绕的 ABA 概率可忽略，仅备忘。
- **r-N2** 句柄表槽位 u32 回绕后与 `STORES` 旧键同值（`ffi_bmgr.rs:183-184,191-193`，gen 恒 1）存在理论串扰，需 2^32 次 open 才触发，文档 :35-37 已警告，维持备忘级。
- **r-N3** `resolve` 二分比较器（`mem.rs:224-235`）做 `block_offset+byte_len` 未显式 checked，靠 `new` 的累积 `checked_add`（:162-167）与 `chain_base` 校验维持不变量；若将来放宽构造入口需同步改此处。未命中时返回空（:234）与 Java `findBlock` 抛 `IllegalArgumentException`（`MemoryBlockDB.java:972`）不同，但入口守卫 `offset<byte_len`（:211）使该支不可达。

### Java 层 Minor/Nit

- **j-m2** FileBytes 护栏粒度是"整子块"，任一层非稀疏即整子块不路由（`FileBytesSubMemoryBlock.java:74-78` 循环所有层，任一层 `!isShadowSparse` 返回 null），而非按读区间命中的层判定。大子块只写尾层时头部也走 Java；`canRouteToNative:618-621` 按子块计数，覆盖率被低估（与 J-M5 虚高方向相反，两者叠加使指标更难解释）。建议：`canRouteToNative` 改区间层级判定，或在子项武装测试中固化当前粗粒度为预期行为。
- **j-m3** 小层（≤16379 B）恒为分配态，永不走 native，且阈值在代码中无显式常量。机理：`ChainedBuffer.java:94-95` `DATA_BASE_OFFSET_NONINDEXED = NODE_TYPE_SIZE + DATA_LENGTH_SIZE = 1+4 = 5`；默认缓冲 `16384`（`JavaBufferMgr.java:43` `DEFAULT_BUFFER_SIZE = 16*1024`，经 `BufferMgr.java:51` 转出）→ 单节点容量 `16379B`；链构造时小尺寸即分配首节点（`ChainedBuffer.java:201-207` 非索引分支），`countAllocatedDataNodes()`（`ChainedBuffer.java:388-416`）恒 ≥1 → `FileBytes.java:147-149` 判据恒假 → `getNativeSegments` 恒 null → 永不路由（设计 :135 明记此事实；Rust 侧无对应代码，判据全在 Java；差分测试以小文件形状断言"must stay in Java"）。行为本身合理（省去镜像收益极低），但 16379 这个数字只存在于推导中，注释与代码无锚点，重构 `DATA_BASE_OFFSET` 时易漂移。建议在 `FileBytes.java:147` 附近注释写明阈值来源公式，或提取常量并加断言测试。
- **j-m5** `isNativeReadAvailable` 只看首子块类型，混合块的门槛语义误导。`MemoryBlockDB.java:580`（`!isInitialized() || isMapped()`），而 `isInitialized/isMapped` 定义在 :460、:464-465，均为 `subBlocks.get(0)`。首子块 Buffer、后有 mapped/Uninitialized 子块时门槛放行，靠 `canRouteToNative:615` 逐区间拦截 + 内核 -12 兜底。功能正确，但门槛函数名不副实，排障时误读。建议注释点明"仅为快速门槛，逐区间判定在 canRouteToNative"，或改为全子块扫描（块子块数通常很小，开销可忽略）。
- **j-m6** 瞬时性错误码（-1 句柄失效/-2 参数）也走 FAULT 并 latch 整块，与"永久形态"假设不匹配。`MemoryBlockDB.java:711-725` `nativeOutcome`（除 -12 外所有负码与短读一律 FAULT）；:683-686 latch；latch 注释 :728-732 以"-13 永久不可用"为前提。触发：save-as 换 manager 的竞态窗口内发生读（handle 已替换但 `readNative:664` 取到旧值），或一次 -2 参数错误（不应发生，但一旦发生）。后果：该块在下一次结构变更（`markNativeImageDirty:896-901` 清 latch）前永久走 Java——正确性无损，性能与覆盖率受损且无告警区分。建议：-1 时不 latch（句柄问题不是块形状问题），下次读自然换新句柄重试；-2 可 latch 但应单独计数。（与 J-M4 同源，此处为处置粒度。）
- **j-m7** `fallbackWarnings` 每块每形状只计一次，指标语义与名字不符。唯一递增点 `MemoryMapDB.java:187-189` 定义、由 `MemoryBlockDB.java:749` 在 `latchNativeUnusable:734-750` 首犯时调用（:744-747 `nativeUnusable` 已置位直接 return）。后果：`getMemFallbackWarnings()` 实为"曾 latch 的块-形状组合数"，不是回退读次数；测试若按"每次回退 +1"断言会误判。设计意图（避免每读一警告）在 :728-732 已写明。建议：改名或在 `getMemFallbackWarnings` 文档中明示语义（现 :169-175 文档含糊）。
- **j-m8** Scratch 平面 Arena 按线程永不关闭、只增不减。`NativeMemoryView.java:895-905`（`Arena arena = Arena.ofConfined()`，`outAtLeast` 换更大 segment 时旧 segment 不回收——confined arena 内分配不可单放）。每线程泄漏至历史最大单次读长度量级的 native 内存，线程池长寿命场景下累积。建议可接受但应在类注释声明上限；或周期性重建 Arena（需保证无在途 downcall）。
- **j-m9** 开关采样时机不一致：`nativeMem` 在 MemoryMap 创建时冻结，`nativeBufferMgr/nativeManaged` 每次读属性。`MemoryMapDB.java:107,120` 构造时 `sampleNativeMemSwitch()`，:160-167 静态缓存文本后比对；`BufferMgr.java:284-291` `isNativeRequested()` 每次 `System.getProperty`；:293-300 managed 同理。同一进程内运行时改 `ghidra.db.nativeMem.enabled` 不生效（新开 program 才生效——且静态缓存使同进程后续 MemoryMap 跟随第一次的文本，需等文本变化才重 parse，:162-165），而另两个开关即时生效。排障时易产生"改了没反应"的错觉。建议：在两个开关的文档中互相点名采样语义差异。（四开关真值表见附一：nativeMem/nativeBufferMgr/nativeManaged/nativeTable；"on+on+off+LocalBufferFile 源+ABI 1.1 → 走 native 候选"；nativeTable 单独开不影响 mem；运行时改 nativeMem 不重开 program 不变。）
- **j-N1** `delete()` 双重 detach：`MemoryBlockDB.java:992-999` 先 `detachNativeImage()`，末尾又 `invalidate()`（:987-990 再次 detach）。因 `releaseNativeImage:762` 有 `nativeImageAttached` 守卫，第二次为 Java 侧空转，不发 downcall。无害，建议注释标明或去掉冗余。
- **j-N2** `getNativeView()` 无同步懒加载：`MemoryBlockDB.java:903-909` 双 volatile 分离快检。`NativeMemoryView.tryLoad()` 内部有类锁去重（:227-237），并发重复调用至多多一次已缓存的 load 尝试，良性。建议改 holder 模式或加注释。
- **j-N3** encode 用 UNALIGNED 写布局，而内核要求数组基址 8 对齐：`NativeMemoryView.java:828-833`（`JAVA_INT_UNALIGNED`/`JAVA_LONG_UNALIGNED` 按偏移写）vs `ffi_mem.rs:420-422`（基址不对齐即 -2）。当前 `encode:821` 以 `SUB_ALIGN` 分配保证基址对齐，逐字段正确；在非 x86 严格对齐平台上 UNALIGNED 写会慢但不错。另 :825-827 注释解释了 kind 占位旧 pad 的历史，属好注释。
- **j-N4** `getInto` 的 len==0 分支为死路径：`NativeMemoryView.java:441-449,493-508` 专门处理零长（传 NULL 仍调内核以保留句柄/块错误码），但生产调用方 `MemoryBlockDB.java:542` 有 `len > 0` 守卫、`getByte` 恒 len=1，本应答 -2 的语义无从触发。保留无害，但建议标注为 ABI 契约测试专用。
- **j-N5** `kernelText()` 对内核返回指针 `reinterpret(4096)`：`NativeMemoryView.java:791-796`。内核侧为线程本地静态缓冲，实践安全；若未来内核改为短缓冲贴页尾则有跨页读风险。属跨边契约类 Nit。
- **j-N6** `markNativeImageDirty` 未同步而 `pushNativeImage/detachNativeImage` 同步：`MemoryBlockDB.java:896-901` vs :781、:889。lost-update 窗口（push 进行中 dirty 被后置的 `nativeImageStale=false`（:794）覆盖）存在，但结构变更须持 `memMap.lock.write()` 且既有 Java 读路径在同一纪律下运行，实际风险被外层锁吸收。建议在 markDirty 处补一行"调用方须持 memMap 写锁"的约束注释。

### 边界层 Minor

- **e-m1** `-13` 临时性被锁存永久化，且 Java 无见证用例（`MemoryBlockNativeReadTest.java:356-358` 注释自认）。与 J-M4 同源，此处登记为代码见证缺口。
- **e-m2** >2 GiB 单子块：Rust -12 回退是改进（`ffi_mem.rs:758-766`，计数先行 :727-736），但 Java `(int)` 截断（`BufferSubMemoryBlock.java:55,64`）格两侧皆无测；`initializeBlock` 按 GB 切分（`:1067-1076`），单 buf 可达 GB 级使此格实际可达。Java 侧存量上限与 Rust 拒绝的语义差方向正确，但两边行为均未钉。
- **e-m3** `file_bytes_hits` 拒判前计数（见 J-M5 / r-m2）。
- **e-m4** 空块：Rust 合法空镜像（`gn_mem_attach(count=0)` 可、resolve 恒空 → 读返 0，`ffi_mem.rs:412-415`）vs Java `subBlocks.get(0)`（`MemoryBlockDB.java:460,465`）空列表时崩（IndexOutOfBoundsException 来自 get(0) 本身），Java 空块（length=0 且无子块）无测试——真实 `MemoryBlockDB` 由 adapter 构造是否可能交付空列表未在矩阵内证伪。若 Java 永不造空列表则无害，但"空块"格在 Java 侧实际行为是未定义/异常，非 0 字节。
- **e-m5** 证据口径脆弱性登记：99.63% 分子口径（见数字汇总）、40.3% 单轮噪声（RESULT 仅 11 行、单轮单语料，墙钟差在噪声内却称"无提速"——方向保守，代码注释 `bfile.rs:52` 明说限定语料，未把没测到提速写成证明更慢）、rebuild"输出文件不存在"证 0 调用（依赖探针钩子注册逻辑，仅首次命中注册；同流程在 T3 出数自洽但非直证）。三项均已在设计/RESULT 自注，本评审确认存在且自洽，仅登记脆弱性：§11.11 四行表把限定语压缩进单元格，长表易被后续引用摘掉限定（P2 口径、P6 限定语）。唯一系统性记法风险列 Minor，非声明错误。
- **e-m6** `NativeMemoryView` 投影面抛异常 vs 读面返码的风格分裂（:562-564 等四处，与 j-N4/投影部分同源）。投影面失败语义上是"投影缺失可容忍"却抛异常，调用方 `pushNativeProjectionKeys` 只能靠宽泛 `catch(RuntimeException)`（`MemoryBlockDB.java:843-846`）吞掉。与字节读路径无关，但同类不一致。（已在 J-M6 登记，此处为边界维度观察。）

### 测试层 Minor/Nit

- **t-m1** init 脚本有一条死属性：`native-mem.init.gradle:51` 设置 `ghidra.db.native.buffers.dll`/`ghidra.db.native.kernel.dll` 指向模块副本（:49-50）是对的，但 :51 的 `ghidra.db.native.buffers.buildId=''` 全仓无消费者（grep `native.buffers.buildId` 在 `Ghidra/Framework/DB/src/main/java` 零命中；真正的守卫走 classpath 资源经 `NativeDll.java:117-120` 比对，空期望值即 false fail-closed，这部分是对的）。死属性易误导读者以为还有第二重开关。建议删 :51 或注释其为保留位。模块副本哈希逻辑（:52-56 写 `build/resources/main/ghidra_native_build.properties`）+ DLL 缺失时 :45-48 抛 GradleException，确实修了旧脚本"拿 target-l1table DLL 哈希比模块副本"的静默降级——仅在用了 `-I` 时成立（见 T-M1）。
- **t-m2** RecordDiff 的 dump 跳过缺失表：`MemoryBlockRecordDiffTest.java:289-291` 表为 null 时 `continue`；测试名（:206-211 `testEitherEngineReadsTheOthersFile`）无行数下限，空表对空表可绿（仅 `testTwoEnginesLeaveTheSameMemoryRows:91` 有 ≥12 行护栏）。Rust 侧已用 `native_reader.rs:409-411` 堵了空表，但 Java 侧 oracle 生成本身没堵。建议 dump 对三表做非空断言。
- **t-m3** WriteEq 用相对路径 `build/m2-gate`：`MemoryBlockWriteEquivalenceTest.java:196`，依赖 CWD、并发不安全、四场景文件互相覆盖；且文件名与场景的映射靠 `nativeOn/split` 拼接（:199-200），失败时难以定位是哪一轮的产物。建议用 JUnit TemporaryFolder。
- **t-m4** ps1 开头即删证据目录：`run-l1-mem-slice.ps1:24` 无条件 `Remove-Item -Recurse -Force $Evidence`，中途失败会毁掉上一轮好证据；且 `finally`（:325-330）的还原只在进入 try（:126）后才有意义，`finally` 里 `Restore-Runtime` 依赖备份已建齐。哈希逐件校验还原（:106-118）与环境变量还原（:327-328）本身是对的。建议先写临时目录、成功后替换。
- **t-m5** 设计 §11.8 的 fixture 大小已过期：`l2-slice-memory-design.md:280` 称两份 `.bin` 各 5,324,800 B，实测均为 5,373,952 B；且 :280 的路径写 `db-xread-{java,native}.bin` 与实际 `20261208-nojvm-fixture/db-xread-*.bin` 一致、大小不一致。Minor 文档漂移（与 T-M4 同源，此处为文档数字）。
- **t-m6** Differential 的 corpus 经 adapter 直建、非公共路径：块经 `adapter.createSubBlockRecord/createBlock` 物化而非生产 reader 的 join 路径，注释自承 join 拒 mixed——形状与生产读入的 sub-block 表一致性靠人工保证。已在测试注释声明，可接受，但"与生产同构"不应过度声称。
- **测试 Nit**：`MemoryBlockWriteEquivalenceTest.java:19` 导入 `assumeTrue` 但全文件未用（死导入，反而强化 B1 的误读：看起来像有跳过保护）；`MemoryBlockRecordDiffTest.java:319-327` 的 `keyOf` 定义后未被调用（死代码）；`MemBlockDBTest.java`（1027 行）grep native/Assume 零命中——纯 Java 上游回归，不能计作任何 native 证据，溯源时勿引用；`FileBytesTest.java` 同为上游尺寸测试，未设 native 开关，与 LS-1 无关紧要。任务描述的行数与实测不符（Differential 实测 1201 行非 1102、NativeRead 598 行非 530、mem_rows_no_jvm.rs 仅 56 行），后续评审引用以实测为准。

## 修复优先级建议

1. **R-M1（`gn_mem_set_span_keys` 先拷贝后校验）** —— 唯一内存安全类问题，改动最小（锁内先比对 count 或加 MAX_SUBS 先行上限），应最先修。
2. **B1 / T-M1 / T-M2（写路径假绿 + skipped 无人看守 + 闸门 PASS 不强制覆盖率）** —— 直接影响收口可审计性；补 mgr/served 硬断言、skipped 预算、PASS 改 `nativeBytes==bytes` 三处即可闭合。
3. **R-M2（`gn_mem_put_into` 语义裁定）** —— 接线前必须逐条裁定：FileBytes 写错层是最危险项，在裁定前头文件标注实验/禁接生产，并把现有断言"写进 original"的测试改断言拒绝。
4. **B2 / D-M1 / D-M3（判据修订）** —— D7 原文补覆盖率条件、§6 M1 降级 280 B 证据、D6 三段式表述，均文档级修订；同时修 T-M5 的 632B 归因与 D-M2 的取代标注、D-M5 的机制定义。
5. **J-M1（lastError 线程串扰）→ J-M3（伪造条目）→ J-M2（D12 显式失效）** —— 都是"当前安全但脆弱"的一类，按改动成本由低到高；J-M4（-1 不锁存）可与 J-M6 一并处理错误处置粒度。
6. **D-M7（契约 §10 LS-1 条目）/ D-M2（D4 取代标注）/ D-M9（§11.10 回填）/ D-M10（字段键同步）/ D-M11（行号锚定）** —— 文档一致性补登，成本低、收益在可审计性；D-M6 的 §4 作废注与 D-M8 的时序标注一并。
7. **R-M4 / R-M5 / R-M7 / T-M4** —— ABI 契约与测试基础设施的长期项（填零改 -12 或登记自滤、注册表回收钩子、undo 后 native 读测试、无 JVM 测试 CI 化 + 篡改反证入测试）。
8. **Minor 清扫**：r-m1 注释纠错、r-m5 开关解析、j-m3 阈值常量、j-m7 指标命名、t-m1 死属性、t-m3 TemporaryFolder、t-m4 ps1 临时目录、m-6 零中转验收去向了结（或修订 inventory:220）。

## 附一：开关组合真值表（mem 读路径）

四开关分别指：`ghidra.db.nativeMem.enabled`（mem 桥采样，`MemoryMapDB.java:160-167`，默认 `"false"`）、`ghidra.db.nativeBufferMgr.enabled`（`BufferMgr.java:56`，默认 false，:284-291）、`ghidra.db.nativeManaged.enabled`（`BufferMgr.java:58`，默认 false，:293-300）、`ghidra.db.nativeTable.enabled`（`NativeTableStorage.java:100`，文档 :65 明示默认 false）。加两个非开关条件：DLL 可用且 ABI 精确 1.1（`NativeMemoryView.java:255`，minor 不符即拒载）、本块首犯未 latch 且逐区间 `canRouteToNative` 放行。

| nativeMem | nativeBufferMgr | nativeManaged / 源类型 | nativeTable | DLL/ABI | mem 读实际路径 |
|---|---|---|---|---|---|
| off（默认） | 任意 | 任意 | 任意 | 任意 | 纯 Java（:574 短路） |
| on | off（默认） | — | 任意 | 任意 | 纯 Java（handle==0，:577；`DBHandle.java:393-395` 转发 BufferMgr） |
| on | on | off + LocalBufferFile 源 | 任意 | ABI 1.1 | **走 native 候选**（逐块再经门槛/区间判定） |
| on | on | off + LocalManagedBufferFile 源 | 任意 | 任意 | 纯 Java（`BufferMgr.java:316` managed 未开，句柄为 0） |
| on | on | on + managed 源、无版本处理器 | 任意 | ABI 1.1 | **走 native 候选**（:310-316 两条件同真） |
| on | on | on + managed 源、有版本处理器 | 任意 | 任意 | 纯 Java（`BufferMgr.java:313-314`） |
| on | on | 非 Local* 源类型 | 任意 | 任意 | 纯 Java（`isNativeEligible:318` 的 else 分支） |
| on | on | 合格 | on/off | DLL 缺失/ABI≠0x00010001 | 纯 Java（`tryLoad:239-271` 返回 null，:583 门槛假）——静默降级仅 debug 日志（:244） |
| 任意 | 任意 | 任意 | **on 单独开** | 任意 | mem 仍纯 Java（nativeTable 只影响 Table 存储层，与 mem 桥无关） |
| 运行时改 nativeMem 后不重开 program | — | — | — | — | 不变（构造时采样并静态缓存，`MemoryMapDB.java:107,160-167`，见 j-m9） |

"走 native 候选"之后仍有三级静态过滤：`isNativeReadAvailable:573-584`（latch/开关/句柄/首子块类型/view 非空）→ `canRouteToNative:604-625`（逐区间：mapped 或未初始化整段拒绝；FileBytes 段为 null 则拒绝并计 `memFileBytesSkipped`，不计 fallbackWarning，见 :592-598 注释）→ 内核负码分流（-12 静默回退不计数不 latch，:678-682；短读/其它负码 latch 并计唯一一次 fallbackWarning，:683-686、:749）。

## 附二：镜像触发点清单（reload / detach / markDirty 全集）

机制共三层：结构变更只置 `nativeImageStale=true` 并清 latch（`markNativeImageDirty:896-901`），实际 attach/reload 懒发生在下一次 native 读的 `pushNativeImage:780-804`（同句柄→`reload`，异句柄/首次→`attach`，同步在 `synchronized(this)` 内，push 成功后 :795 顺手推 DA123 投影）；显式 detach 在失效点；`setBlockAddr/setSpanKeys` 只随 push 发生。

| 操作 | 落点 | 动作 |
|---|---|---|
| 块初始加载 / refresh（reloadAll、invalidateCache） | `refresh:161`（经 `MemoryMapDB.java:253-261` reloadAll） | markDirty（懒 reload） |
| split | `MemoryBlockDB.java:1021` | markDirty；新块对象等首次读懒 attach |
| join | :1091（自身）+ :1098 `memBlock2.detachNativeImage()` | 自身 markDirty，被吞块显式 detach |
| initializeBlock | :1061 | markDirty |
| uninitializeBlock | :1122 | markDirty |
| moveBlock | `MemoryMapDB.java:926-927` setStartAddress 后 reloadAll | 间接 refresh→markDirty（见 J-M6 关于 setStartAddress 本身无动作） |
| removeBlock | `MemoryMapDB.java:1811` → `delete():993` | detach（+ :998 invalidate 再 detach 一次，见 j-N1） |
| invalidate（块作废） | :987-990 | detach |
| latchNativeUnusable（首犯故障） | :740 经 `releaseNativeImage:761-769` | 按原句柄 detach 后丢弃镜像并 latch |
| putByte/putBytes | :922-957 | **无 detach、无 markDirty**（见 J-M2） |
| 新建块（adapter.createBlock） | 构造路径无 push | 等首次读懒 attach（见 J-M6） |

结论：结构操作集合（split/join/convert 的子块转换/initialize/uninitialize/create/delete/move）中，**只有 putByte/putBytes 按设计不触发**（正确性靠 J-M2 所述重查），其余均有覆盖；唯一"靠调用方约定"的缺口是 `setStartAddress`（J-M6）。

## 附三：各维度对同名现象的定级差异裁定

- **Uninitialized 填零**：设计维 B3（计划字面），Rust 维 Major（ABI 活口），边界维 Major（设计风险非可见 bug），测试维确认 Java 侧双钉存在。合并裁定：实现侧已由 Java 门控+测试钉死（B3 仅计划文档错），ABI 裸调用面风险记为 R-M4 Major。
- **`gn_mem_put_into` 写 FileBytes 错层**：Rust R-M2、边界 M3、C4、Java M2 三向独立发现同问题，定级一致 Major；设计 B1 侧重判据冒名，与测试 B1 假绿通道合并为 B1 Blocker（两者使 M2 收口声明在判据与证据双面不成立）。
- **`file_bytes_hits` 拒判前计数**：Rust m2 Minor、Java M4（原 M4）Major、边界 C3 Minor。裁定：当前 Java 覆盖率判据未受污染，但计数器语义与文档矛盾、未来直引即假绿且修复成本低，记 J-M5 Major（文档+口径修订）。
- **负 len 分歧**：Rust R-M3、边界 M2 同发现；Java `NativeMemoryView.getInto:437-440` 本地返 -2 与块层返 0 的入口分叉由边界维度补充。记 R-M3 Major。
- **M1 判据/280B**：设计 D-M1（Major-2）、边界正面确认（读路径成立）、测试 T-M2。合并：读路径结论成立，但 §6 门禁设计与脚本 PASS 判据需修订（D-M1 + T-M2）。
- **`-1`/`-13` 锁存**：Java M6、边界 E3-M1/E3-m2 同发现；Rust 侧 -1"可预期态"注释与 -13"right now"语义为对照证据。记 J-M4 Major（含 -13 部分）。
- **行号漂移**：设计 Major-10、一致性抽查（三方行号表）同发现；Java/Rust/边界维度的现树校正行号为一手证据。记 D-M11 Major（证据可复核性），§3 约束表集中区为重点。

