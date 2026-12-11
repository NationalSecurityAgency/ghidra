# LS-1 mem 分片：三 Blocker 裁定记录（2026-12-11）

> 来源：评审 `docs/programdb/design/ls1-mem-rust-review-2026-12-11.md`（六维度并行评审 +
> 主代理抽验复核）。本文件是三 Blocker 的裁定与优先级，修复落地时回写 `decision-log.md`
> 新条目并更新本文件状态列。
>
> **状态（2026-12-11）**：三项均已修复并验证，裁定落 `decision-log.md` **DA137**（原 DA134，2026-12-12 改号：LS-1 三条顺延至 DA137–DA139，LS-3 保留 DA134–DA136）——B2 脚本硬门 +
> oracle 交叉计数、 B1 Rust 拒写 + Java 真门禁（untouched 腿 served>0 / 写后腿 fileBytesSkipped）、
> B3 文档统一。证据：Rust ffi_mem 30 passed；Java NativeRead 10/0、WriteEq 3/0、MemSliceOracle 5/0
> （native-managed init、skipped=0）。完整两语料闸门未重跑。

## 0. 裁定依据（最终目标 × mem 分片目标）

| 依据 | 内容 | 对裁定的约束 |
|---|---|---|
| `decision-log.md:1691` DA74 | 路线确认：承诺无 JVM 依赖；阶段 A 附加约束——ABI 不得写死壳拥有语义、ABI 须自足、无 JVM 证据、oracle 仍 Java | kernel ABI 是终态契约，不能把 Java 壳的当前分层（layered/original）写进 ABI 语义；也不能以「Java 不接线」作为 ABI 行为的正当性 |
| `decision-log.md:1641` DA72 | T1 过渡、T2 终态（Rust 语义拥有者）、T3 暂缓 | 过渡期允许 Java 壳存在，但内核语义必须按终态形状自洽；「现在没人调」不豁免语义错误 |
| `decision-log.md:3668-3676` DA113 | `gn_mem_put_into` 落地、Java 不接线；`FileBytes` 段写到 `chain_base + 偏移`；理由：块级写消费者量测 0 次/0B，第二消费者（T5 增量镜像）出现时再接线 | DA113 是 B1 的直接成因：它把「写进镜像给定的链」定为 ABI 语义，而镜像给 `FileBytes` 段的是 original 链 id——与 Java「写必进 layered」的生产语义相反 |
| `docs/programdb/design/l2-slice-memory-design.md:20-23`（§2 目标） | M2 起写/结构操作归内核、M3 三表归内核；读路径是第一刀 | 写路径归内核是既定终态目标，裁定不能以「不接线」了事；但接线时机服从消费者量测（DA113） |
| `l2-slice-memory-design.md:33-34`（反目标） | 防覆盖率假绿、防 layered/original 混用 | B1 的写错层与 B2 的覆盖率假绿恰是两个反目标点名的失败模式，优先级据此定 |
| `l2-slice-memory-design.md:73` D7 | 开关默认 `false`、`fallbackWarnings == 0` 放行、1 分钟回退 | B2 修的是 D7 判据的执行侧（脚本+oracle 交叉），不改 D7 本身的开关/回退语义 |
| `l2-slice-memory-design.md:129-130` §9.1 | 已写明 `nativeBytes == bytesRead` 双口径、未完全命中回退不计 warning | B2 文档侧已正确，缺口在 `run-l1-mem-slice.ps1` 未把 §9.1 落成硬门 |

## 1. B2 裁定：覆盖率盲区（优先级 P0，第一修）

**问题**：放行判据 `fallbackWarnings == 0` 结构盲区——未完全命中回退 Java 不产生 warning，
`file_bytes_hits` 按构造必然非零又被豁免，两个最该被拦下的降级在计数口径上不可见。
闸门脚本 `docs/programdb/tools/run-l1-mem-slice.ps1:188-197` 与最终 gate `:275-276` 均不含
`nativeBytes == bytesRead` 比较。

**裁定**：

1. **闸门脚本加硬门**：在 `:192` 后加 `if ($on.nativeBytes -ne $on.bytes) { throw ... }`；
   `:275` 的 `$gate` 表达式同步加 `-and $on.nativeBytes -eq $on.bytes`（两处一致）。
   `bytes` 已在 `:179` 采集、`:292` 入 summary，零新增采集。
2. **Oracle 补 fileBytesSkipped 前后差**（交叉证据）：`MemSliceOracle.java` 照
   `fallbackWarnings` 之式在 `export()`（`:212-215` 采集、`:243-245` 差值）加一对
   `getFileBytesSkipped()` 前后差，`Result` 加字段与 getter。脚本侧读取并在
   `fallbackWarnings==0 && fileBytesSkipped!=0` 时 throw，使「期望间隙」从豁免变为
   可审计计数——保留 100% 覆盖率硬门，同时让间隙原因可查。
3. **主设计回写**：`l2-slice-memory-design.md:73` D7 与 §9.1 `:129-130` 补一句：
   闸门脚本已把 `nativeBytes == bytesRead` 与 `fileBytesSkipped == 0` 落成 throw（引脚本行）。

**为什么排第一**：B2 攻击的是「收口判据本身可信」，且修复面最小（脚本 2 处 + oracle 1 对计数），
零生产代码语义变化，风险最低、当轮可验。B1/B3 都要动 Rust/Java 语义，先把判据钉死再改语义，
否则改语义期间的证据链不可信。

## 2. B1 裁定：`gn_mem_put_into` 写错层 + 等价测试假绿（优先级 P1，第二修）

**问题**：Rust 已导出 `gn_mem_put_into`，测试直调 FFI 验写并把 `V3FileBytes` 写进
**original** 层（`ffi_mem.rs:787-800` 的 `plan_write` 只拒绝 `Uninitialized`，不拒绝
`FileBytes`）；Java 侧没有任何调用方（`NativeMemoryView.java:184-212` 只有读绑定）。
`MemoryBlockWriteEquivalenceTest`（`:89-92`、`:320-333`、`:223-249`）无 `assumeTrue`、
不查 manager/served，DLL 缺失时纯 Java 照样全绿——测的是无消费者、无守卫的跨引擎
文件互读，却冒名「双向等价」已证。Java 生产语义相反：`FileBytes.java:263-279,309-348`
写永远进 layered，native 若按现测试接线会写 original，静默分叉。

**裁定**（综合 DA74 + DA113 + 分片目标）：

1. **Rust 侧收口 `plan_write`：`FileBytes` span 拒绝，返回 `-12`**（与 `Uninitialized`
   对称，`ffi_mem.rs:787-800`）。理由：DA74 要求 ABI 不得写死壳拥有语义——「`FileBytes`
   写的落点是 layered 还是 original」是壳的分层政策，kernel 写不进 layered（它没有
   layered 链的句柄来源，镜像只给了 original），就不能假装写对了层。拒绝是唯一诚实的
   终态形状：kernel 只写它能证明写对的层（Buffer 链）；`FileBytes` 写入归 Java，
   直到 T5 镜像能给出 layered chain_id 为止。**不选「改镜像推 layered chain_id」**：
   那会要求镜像同时持有两条链并按读写分别选链，超出当前镜像契约（读用 original），
   且无第二消费者（DA113 量测 0 次/0B），是为一个不存在的调用方改契约。
2. **Rust 测试 `put_into_rebases_a_file_bytes_segment_onto_its_chain_base`
   （`:2528-2555`）改写**为期望 `-12` 且 original 链不变（照
   `put_into_refuses_uninitialized_bytes:2560-2578` 模板）。其断言对象
   （`gn_chained_get` 验 original 链字节）随之作废——它钉的正是错误语义。
3. **`MemoryBlockWriteEquivalenceTest` 加真门禁**（比照
   `MemoryBlockNativeReadTest.java:73-95`）：`@BeforeClass` 加
   `assumeTrue(view != null)`；nativeOn 腿断言 served 增量 > 0、fallback == 0；
   `readBack(nativeOn=true)` 同样断言。缺 DLL 时整类 skip 而非纯 Java 假绿。
   同时修订测试类头注释（`:39-56`）：明确当前测的是「跨引擎文件互读等价」
   （save→reopen→read 字节相等），不是「块级写 ABI 双向等价」；块级写等价待
   `gn_mem_put_into` 接线（T5）后另立。
4. **主设计回写**：§10.6 `:184-195` 与 §11.11 `:424` 的「M2-lite 不实现
   `gn_mem_put_into`、Java 不接线」表述与实现矛盾处改准：ABI 存在但 `FileBytes`
   段拒写 `-12`、Java 不接线（理由引 DA113 量测）；§10 `:143-150` M2 计划保留，
   但标注「写路径归内核」待 T5 镜像契约扩展（双链镜像）后落地，当前状态为
   Buffer 段可写、FileBytes 段拒写。

**为什么排第二**：B1 是语义错误而非判据错误，但当前无 Java 调用方，生产读路径不受影响；
且修复依赖 B2 的可信判据先就位（改语义后用同一闸门验收）。P0 判据先行，P1 语义随后。

## 3. B3 裁定：`Uninitialized` 填零三方表述（优先级 P2，第三修）

**问题**：Rust 读 `Uninitialized` 段填 0（`ffi_mem.rs:987`，测试 `:1953`、`:2422` 钉为
API 语义）；Java 对外抛 `MemoryAccessException`（`UninitializedSubMemoryBlock.java:43-55`）；
M1 计划 `docs/superpowers/plans/2026-12-07-ls1-mem-m1.md:28,210` 写「读到全零，不是异常」、
「`Uninitialized` 填 0」。三方各说各话，靠 Java 三重门控（`MemoryBlockDB.java:573-584`
块首门控 + `:604-625` 逐段门控）使填零不可达——生产无泄漏，但门控一开即端点不一致。

**裁定**：

1. **Rust 读路径保留填零，但文档改准**（不选「`plan_read` 拒 `Uninitialized`」）。
   理由：DA74 要求 ABI 自足、不得写死壳语义——kernel 层「未初始化段读为 0」是自洽的
   存储语义（该段无数据，读出零是唯一诚实的字节答案）；「对外抛异常」是 Java 壳的
   API 政策（上层不该静默拿到零冒充真数据），属壳层职责，不应下沉进 ABI，
   否则 ABI 被壳语义绑死，违背 DA74。`plan_read` 加拒绝会让 kernel 在「字节确实
   不在链上」与「字节是零」之间失去区分，且与读路径「结构化拒绝 mapped、数值化服务
   其余」的现有分工冲突。
2. **Rust 文档三处改准**：`mem.rs:35-36` 注释由「Reads return zero bytes」展开为
   「kernel 内部读语义为零字节；Java 壳永不把此段路由到 kernel（见
   `MemoryBlockDB.canRouteToNative`），对外政策为抛异常」；`ffi_mem.rs:938-940`
   `write_spans` 注释同步；测试 `get_into_fills_uninitialized_with_zeros`（`:1953`）
   与 `uninitialized_then_file_bytes_serves_zeros_then_bytes`（`:2422`）保留断言，
   头注释加「此为 kernel 存储层语义，非 Java 对外语义」限定。
3. **Java 侧不动代码，仅确认门控注释已准确**：`MemoryBlockDB.java:587-590` 已明写
   「the kernel answers an uninitialized span with zeros, which is not what the Java
   path reports」——与本裁定一致，无需改。
4. **M1 计划两处改口径**（`2026-12-07-ls1-mem-m1.md:28,210`）：由「读到全零，不是异常」
   改为「kernel 存储层读为零；Java 对外语义为抛 `MemoryAccessException`，生产读经
   `canRouteToNative` 永不抵达此处」。计划是历史文档，改的是口径注记而非验收事实，
   加日期标注说明 2026-12-11 裁定。

**为什么排第三**：B3 无生产泄漏（门控完好、测试 `:307-344` 已断言跨段抛异常不返回零填充），
是文档/语义层面的三方不一致，风险低于 B1 的错层写与 B2 的判据盲区。排最后做文档统一，
并作为 `decision-log.md` 新条目 DA119 的组成部分落袋。

## 4. 优先级与执行顺序

| 序 | Blocker | 优先级 | 修复面 | 验收 |
|---|---|---|---|---|
| 1 | B2 覆盖率盲区 | P0 | `run-l1-mem-slice.ps1:192,275` 硬门 + `MemSliceOracle` fileBytesSkipped 交叉计数 + 主设计 D7/§9.1 回写 | 脚本 throw 路径走读确认；oracle 单测/导出计数自洽 |
| 2 | B1 写错层 + 测试假绿 | P1 | `plan_write` 拒 `FileBytes` `-12` + Rust 测试改写 + Java 测试真门禁 + 主设计 §10.6/§11.11 回写 | `cargo test ffi_mem` 全绿；Java 定向测试 native 腿真跑（served>0）或整类 skip |
| 3 | B3 填零表述 | P2 | Rust 文档三处 + M1 计划两处口径注记 | 文档 diff 走读；Rust 测试断言不变仍绿 |

## 5. 不在本裁定范围（评审其余 Major/Minor 另行排期）

- **R-M1** `gn_mem_set_span_keys` 先拷贝后验长（越界读面）——安全面 Major，紧随三 Blocker 后修。
- **J-M6** `buildNativeImage` 不可路由子块伪造 `chainBase=0` 条目——依赖注释的门控假设。
- **T-M1/T-M2** 覆盖率监控与 `Assume` 跳过看守——与 B2 同族，随 B1 验证层一并观察。

## 6. 落盘约定

三项修复全部落地并验证通过后，在 `docs/programdb/decision-log.md` 追加 **DA119**
（LS-1 三 Blocker 裁定落地），并回写本文件状态列（待修 → 已修，附验证命令与结果）。
