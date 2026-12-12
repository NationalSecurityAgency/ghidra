# LS-3 T2 Phase 4 同 JVM 交错读写压力实验（2026-12-12）

承 DA144：ON 造成系统性行缺失（277-364 行），但机制未区分——(A) native 索引迭代写后漏已写行，还是 (B) 宿主通路一致、分歧仅来自上层分析时序决策。本实验判定 A 是否成立。

## 实验（testInterleavedWritesAndKernelJavaReadbackAgree，NativeIndexRowStreamTest.java:1006）

- 单 JVM、同一 DBHandle、同一张 0x33 定宽 Long 索引表（256B 小缓冲 fixtures 逼分裂）。
- 种子 20261212L；40 轮 x 50 操作 = 2000 次交错 put/delete/update；键空间 400、值空间 12。
- 每轮提交后同 JVM 内翻转 ghidra.db.nativeL2IndexRow.enabled 做双读回（Java/key 视图），并与纯 Java TreeMap 期望模型三方对照；校验面：全量去重扫 + [2,8] 界域扫 + [1,10] 反向扫 + 12 点查 + 记录级迭代升/降序。
- instrument 断言：maintenanceWrites/servedRows/pointQueries 真增长、fallbackWarnings 不变（排除静默回退 Java 的假绿）。
- 不覆盖：0x32 Int / 变长 String 索引（实验只关 0x33 形通用性缺口；0x32/0x34 维护与点查已有独立用例）。

## 结果

- :DB:test db.NativeIndexRowStreamTest tests=28 skipped=0 failures=0 errors=0；新用例 PASS 0.75s；native-code gate 0 skipped cases（lead 复跑确认）。

## 判读

- **机制 A 被排除**：2000 次写后交错读回中 kernel 读视图与 Java 读视图、期望模型逐轮逐面一致；写后立刻可见，无漏行。
- 余机制 B：分歧来自上层（分析器时序/决策/缓存面）。但 B 仍不是可解禁的风险面结论——「宿主一致」只把风险定位到上层，未证明上层分歧可接受。
- 另见两处同级证据：(1) SymbolTraceDriver READBACK 四腿全等（A2=1 A1=0 atRemovedAddress=0 primaryName=SYMTRACE_A2），写后读回探针信号一致；follow-up 复核中 dispatcher 报告该失败，备注 rolledBack=1 四腿皆然（事务回滚后仍可查到，与 ON/OFF 无关，登记为既有行为缺口待另案）；(2) DA140 隔离实验（读对拍 0 不一致、写侧双库收敛）。
- 收敛结论：两种候选机制中 A 已排除，B 为唯一剩余机制；B 的定位（哪个分析器 pass 首偏离）与可接受性论证仍须 analyzer 分段打标实验完成。归因未闭合，DA140 解禁条件不变（仍需归因闭合 + 正式 A/B）。

## 复现命令

    .\gradlew.bat --offline --configure-on-demand -I docs/programdb/tools/native-code.init.gradle :DB:test --tests db.NativeIndexRowStreamTest --console=plain
