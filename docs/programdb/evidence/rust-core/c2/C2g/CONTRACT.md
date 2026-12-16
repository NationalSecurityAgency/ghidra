# T1 LS-1 C2g：DA188 开关关 Java 结构路径恢复（关闭 C2b 导入回归）

日期：2026-12-16
仓库：`D:\prog\github\ghidra`，HEAD `533b9ff22f`（工作树含其它子代理未提交改动）
范围：owner 裁定 DA188（`docs/programdb/decision-log-da153-slices.md`）——C2b 开关关结构回归 →
恢复开关关的 Java 结构路径。未 commit；未翻开关默认（`ghidra.db.nativeMem.enabled` 默认 `false`）；
未动 `.gbf/.prp` 布局、Rust、ABI。

## 0. 结果摘要

| 项 | 结果 |
| --- | --- |
| 开关关（默认）结构操作 | `MemoryMapDB.requireStructureOracle()` 返回产品 Java 实现 `JavaMemBlockStructureOracle.INSTANCE`；`tryNativeStructure` 开关关返回 `false`；MemoryBlockDB 五个结构入口走 Java |
| 开关开结构操作 | `tryNativeStructure` 仍走内核；`nativeStructureUnusable` / manager / view / table projection 缺失等分支显式抛 `UnsupportedOperationException`；无 Java 回退（`requireStructureOracle` 在开关开且无注入 oracle 时抛 `"T1: native structure runtime is unavailable and no Java oracle is installed"`） |
| 测试树 oracle | `MemBlockStructureOracle` 改为委托产品 `JavaMemBlockStructureOracle.INSTANCE`，`MemoryMapDB.setStructureOracleForTests` 仍可用 |
| mapped 语义 | C5 的 mapped 创建守卫在 AdapterV3/创建路径上不受结构路径影响；`MappedBlockExplicitFailureTest` 5/5 通过（开关关 mapped 读取保持 Java 基线 `served=0`，开关开走内核 `served>0`；mapped 创建在两种开关下都显式拒绝） |
| 8 类回归 XML 四元组 | 全部 failures=0 errors=0 skipped=0（见 §2） |
| D4 开关关全负载 | 恢复：目标 `.data start=140044000 size=0x1d000 fileBytes=true`、split/join 成功、`MEMD4_DONE blocks=10 bytesChanged=64`、`MEMD4_FILEBYTES true` |
| D4 开关关 vs 旧基线 | 文件级 `identical=5 differing=5`；98 表 digest `identical=89 differing=9`（差异全部在 7 张已知非确定表）；`mask-check-baseline.txt` `RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0` |
| PE 导入探针（开关关） | `Memory Blocks` 单块 `.data key=4 name=.data start=0x44000 size=0x1d000 fileBytes=true`，`.data` 行数=1（C2f 时 key4/key5 双块已消失） |
| 门禁 | `total=824 exempted=220 unexempted=604 files=5 registerEntries=10 staleEntries=0`，`RESULT FAIL`（exit 1，剩余为既有残留）；`R1=296 R2=91 R3=117 R4=44 R5=48 R7=228`；`BY_FILE JavaMemBlockStructureOracle.java=33 MemoryBlockDB.java=220 MemoryMapDB.java=311 MemoryMapDBAdapterV3.java=46 NativeMemoryView.java=214` |
| 门禁自检 | 故意违规探针使 `unexempted 604→606`，抓到 `[R3] DBRecord` 与 `[R2] loop` 两条新命中（未被 C2-10 宽泛豁免） |

## 1. 实现

### 1.1 新文件 `JavaMemBlockStructureOracle.java`

路径：`Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/JavaMemBlockStructureOracle.java`（259 行）。

- `final class JavaMemBlockStructureOracle implements MemoryMapDB.StructureOracle`
- `static final JavaMemBlockStructureOracle INSTANCE = new JavaMemBlockStructureOracle();`，私有构造。
- 五方法：`delete(MemoryBlockDB)`、`split(MemoryBlockDB, Address)`（返回 `Address`）、
  `initializeBlock(MemoryBlockDB, int)`、`join(MemoryBlockDB, MemoryBlockDB)`、
  `uninitializeBlock(MemoryBlockDB)`；私有辅助 `getIndexOfSubBlockToSplit`、
  `createBufferSubBlock`、`sequenceSubBlocks`、`possiblyMergeSubBlocks`。
- 算法为 C2b 前产品 Java 结构算法原文（由测试树 `MemBlockStructureOracle` 迁回）；含旧 mapped 块处理。
- javadoc 明确：仅 `nativeMemEnabled=false` 时 `requireStructureOracle()` 返回本实现；开关开不调用本类。

### 1.2 `MemoryMapDB.java`

- `StructureOracle requireStructureOracle()`：

```java
StructureOracle oracle = structureOracle;
if (oracle != null) {
    return oracle;
}
if (!nativeMemEnabled) {
    return JavaMemBlockStructureOracle.INSTANCE;
}
throw new UnsupportedOperationException(
    "T1: native structure runtime is unavailable and no Java oracle is installed");
```

- `boolean tryNativeStructure(NativeMemoryView.StructOp op) throws IOException`：
  - 开头 `if (!nativeMemEnabled) { return false; }`
  - `if (nativeStructureUnusable) throw new UnsupportedOperationException("T1: native structure runtime is not available (kernel handle latched unusable)")`
  - 其余空前缀分支保留（`(no native buffer manager)`、`(native memory view missing)`、`(table projection missing)`）
  - 正常执行后 `return true`。
- 说明：开关开时的结构不可用错误由 `tryNativeStructure` 对应分支抛出（保持 C2b 的显式失败语义）；
  `requireStructureOracle` 的 `no Java oracle` 消息只在开关开且未注入 oracle、直接调用该入口时可见。

### 1.3 `MemoryBlockDB.java`

五个结构入口（`delete`/`split`/`initializeBlock`/`join`/`uninitializeBlock`）统一为：
`if (memMap.tryNativeStructure(new NativeMemoryView.StructOp(...))) { ... return ...; }`
然后 `memMap.requireStructureOracle().<op>(...)`。
即：开关开内核成功即返回（无 Java）；开关开内核不可用由 `tryNativeStructure` 显式抛错（无 Java）；
开关关 `tryNativeStructure` 返回 false，落到 `requireStructureOracle()` → 产品 Java 实现。

### 1.4 测试树 `MemBlockStructureOracle.java`

`Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemBlockStructureOracle.java`
重写为委托包装：保留 `INSTANCE`，五方法转发 `JavaMemBlockStructureOracle.INSTANCE`；仍是
`MemoryMapDB.setStructureOracleForTests(...)` 的注入类型。测试树不再持有第二份算法。

### 1.5 mapped 语义核对

- C5 的 mapped 创建守卫位于 `MemoryMapDB`/`MemoryMapDBAdapterV3` 的创建路径（`isMappedOracleForTests`），
  与 `tryNativeStructure`/`requireStructureOracle` 无关；本次改动不触碰这些守卫。
- `MappedBlockExplicitFailureTest` 用直接建块辅助方法绕过创建守卫来构造 mapped 块，再验证：
  - mapped 创建在开关关/开关开都持久化失败（守卫保持）；
  - mapped 读取开关关走 Java 基线（`served=0`）、开关开走内核（`served>0`）；
  - 开关关结构路径恢复后，Java 实现的旧 mapped 分支可达但只会在存在 mapped 块的测试/旧数据上使用，
    不与 C5 守卫冲突。
- 结论：MappedBlockExplicitFailureTest 5/5 通过（见 §2）。

## 2. 回归测试（XML 四元组）

命令：

```
.\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle
  :SoftwareModeling:test
  --tests ghidra.program.database.mem.MemBlockDBTest
  --tests ghidra.program.database.mem.MemoryBlockNativeReadTest
  --tests ghidra.program.database.mem.FileBytesWritePathTest
  --tests ghidra.program.database.mem.MappedBlockExplicitFailureTest
  --tests ghidra.program.database.mem.MemoryMapStructureNativeTest
  --tests ghidra.program.database.mem.MemoryEventDispatchNativeTest
  --tests ghidra.program.database.mem.MemoryBlockRecordDiffTest
  --tests ghidra.program.database.mem.MemoryMapAddressIndexNativeTest
```

XML 目录：`Ghidra/Framework/SoftwareModeling/build/test-results/test/TEST-ghidra.program.database.mem.*.xml`
（副本 `docs/programdb/evidence/rust-core/c2/C2g/tests/`，日志 `tests/gradle-test.log`，gradle 退出 0）。

| 测试类 | tests | failures | errors | skipped |
| --- | ---: | ---: | ---: | ---: |
| MemBlockDBTest | 37 | 0 | 0 | 0 |
| MemoryBlockNativeReadTest | 14 | 0 | 0 | 0 |
| FileBytesWritePathTest | 7 | 0 | 0 | 0 |
| MappedBlockExplicitFailureTest | 5 | 0 | 0 | 0 |
| MemoryMapStructureNativeTest | 6 | 0 | 0 | 0 |
| MemoryEventDispatchNativeTest | 4 | 0 | 0 | 0 |
| MemoryBlockRecordDiffTest | 7 | 0 | 0 | 0 |
| MemoryMapAddressIndexNativeTest | 5 | 0 | 0 | 0 |

## 3. D4 开关关逐字节回归

### 3.1 原全负载开关关腿（`docs/programdb/tools/MemD4Workload.java` 原样）

命令：

```
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\run-ls1-d4-bytecompare.ps1
  -EvidenceDir docs\programdb\evidence\rust-core\c2\C2g\d4 -WorkDir build\ls1-d4-c2g
```

- 开关关（false）腿：import 与 mutate 均成功，markers（`d4/false-import.txt`、`d4/false-mutate.txt`）：

```
MEMD4_SWITCH nativeMem=false onMap=false
MEMD4_OP target name=.data start=140044000 size=0x1d000 fileBytes=true
MEMD4_OP split at=+1000 second=.data.split size=0x1c000 fileBytes=false
MEMD4_OP join name=.data size=0x1d000
MEMD4_OP putBytes bytes=64 at=+20 readback=ok
MEMD4_OP createUninitializedBlock name=d4_gap start=14006f000 size=0x800 init=false
MEMD4_DONE blocks=10 bytesChanged=64
MEMD4_FILEBYTES true
```

与旧基线（HEAD `feae61c345` 的 `full-db-bytecompare` false-mutate markers）一致：单块 `.data`
（0x1d000）、split/join 均成功、blocks=10、FileBytes=true。C2f 的双 `.data`（key5 @0x45000）已消失。

- 开关开（true）腿：import 后目标为 `.data start=140045000 size=0x1c000 fileBytes=false`（导入期
  padding `join` 在内核 table projection 缺失下失败被 PeLoader catch，留下两个 `.data` 块），mutate 的
  `split` 显式失败：

```
ERROR REPORT SCRIPT ERROR:  java.lang.UnsupportedOperationException: T1: native structure runtime is not available (table projection missing)
at ghidra.program.database.mem.MemoryMapDB.tryNativeStructure(MemoryMapDB.java:686)
at ghidra.program.database.mem.MemoryBlockDB.split(MemoryBlockDB.java:1473)
at ghidra.program.database.mem.MemoryMapDB.split(MemoryMapDB.java:1600)
```

这是 DA188 要求的开关开纯内核、显式失败、无 Java 回退语义（C2b 后同）；D4 工具因此在 true-mutate
处 exit 1，未生成 bytecompare。开关关腿证据完整（`false-import.txt`/`false-mutate.txt`）。
（旧基线 true 腿在 C2b 前能 split/join，是因为当时产品 Java oracle 可用；DA188 明确不恢复开关开 Java 回退。）

### 3.2 开关关新结果 vs 旧基线（HEAD `feae61c345`）

新工程：`build\ls1-d4-c2g\false\project`；旧工程：`build\ls1-d4-bytecompare\false\project`。

- 文件级（`d4/baseline-compare-old-false-vs-new-false.txt`，10 个文件）：
  `RESULT: DIFF identical=5 differing=5`；相同的 5 个为 `d4proj.gpr`、`project.prp`、`user/~index.dat`、
  `versioned/~index.bak`、`versioned/~index.dat`；不同的 5 个为已知非确定文件
  `~index.bak`、`~index.dat`、`db.1.gbf`、`db.2.gbf`、`00000000.prp`（首差偏移/count 见文件）。
- 表级 digest（`d4/digest-compare-old-false-vs-new-false.txt`，db.1 全 98 表）：
  `RESULT: identical=89 differing=9`。9 行全部属于 7 张已知非确定表：
  `Comment History`、`Label History`、`Composite Data Types`(+`#8`)、`Enumeration Data Types`(+`#5`)、
  `Data Type Archive IDs`、`Property Table`、`Metadata`。`Memory Blocks`、`Sub Memory Blocks` digest 相同
  （C2f 时的 9→10 双块差异已消除）。
- 掩码政策 DA186 Q4=a（`docs/programdb/tools/ls1-d4-mask-check.ps1`，对 7 表逐行、掩蔽已知随机字段后
  逐字节比较；旧/新工程通过 junction `build\ls1-d4-c2g-baselinecmp` 挂成工作目录）：
  `RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0`（`d4/mask-check-baseline.txt`）。
- 原始字节范围（`d4/byte-ranges-old-false-vs-new-false-db.{1,2}.gbf.txt`）：db.1/db.2 均
  `diffBytes=9571 diffRanges=2364`，长度不变（2457600/2473984）。该差异量完全落在上述 7 张非确定表
  的行体随机字段内（mask-check `unmaskedRows=0`），并含文件/page 头的随机标识。**无 Memory Blocks /
  Sub Memory Blocks 语义差异，无超随机字段差异。**

### 3.3 PE 导入探针（开关关，纯导入无 mutate）

命令（`GHIDRA_JAVA_OPTIONS` 含 nativeBufferMgr/nativeManaged enabled，`ghidra.db.nativeMem.enabled=false`；
`analyzeHeadless ... -import C:\Windows\System32\cmd.exe -noanalysis`）：
- 工作目录 `build\ls1-d4-c2g-probe`，日志 `d4/import-probe-false.log`（`REPORT: Import succeeded`）。
- dbdump raw（`--limit 50`）：`d4/raw-probe-false-Memory_Blocks.txt` 共 9 行，`key=4` 为唯一 `.data`：
  `RAW Memory Blocks key=4 body=000000052e646174610000000000000000062000000000044000000000000001d00000000000`
  （name `.data`、start 0x44000、size 0x1d000），`.data` 行数=1；C2f 的 `key=5 .data @0x45000 size 0x1c000`
  不再出现。`Sub Memory Blocks` 10 行（`d4/raw-probe-false-Sub_Memory_Blocks.txt`）。

## 4. 薄壳门禁

### 4.1 新增源与豁免

- `docs/programdb/tools/check-thin-shell.ps1` 的 `DefaultSources` 加入
  `JavaMemBlockStructureOracle.java`（4→5 个源）。C2f 的 owner 边界修复（嵌套类括号计数）保留。
- `docs/programdb/tools/thin-shell-exemptions.md`：
  - 新增 `C2-10`：`JavaMemBlockStructureOracle.java | delete;split;initializeBlock;join;uninitializeBlock;getIndexOfSubBlockToSplit;createBufferSubBlock;sequenceSubBlocks;possiblyMergeSubBlocks;<class> | ALL | 22-259 | DA188：开关关 Java 结构路径（原测试树 MemBlockStructureOracle 五个结构算法迁回产品码；MemoryMapDB.requireStructureOracle 仅在 nativeMemEnabled=false 时返回本实现，开关开不调用本类） | 终态保留（开关关专用）：C2b 前产品 Java 结构语义原样；开关开为纯内核、tryNativeStructure 显式失败，无 Java 回退 | 后续 owner 裁定删除开关关 Java 结构路径（或内核覆盖且开关关逐字节对拍不再需要 Java 结构算法）后删除本文件并复扫无此符号命中`。
  - 修正 `C2-04` 落点/终态说明为「开关关产品 Java 实现（C2g/DA188 回迁 JavaMemBlockStructureOracle；测试树 oracle 委托它），产品 MemoryBlockDB 仅保留子块记录薄包装」。
  - 表尾增加 C2g/DA188 复核说明；无其它新增豁免、无整文件豁免。

### 4.2 读数（命令：`powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\check-thin-shell.ps1 -ReportPath ...`）

- 加源后、登记 C2-10 前（`thin-shell-before.log`）：
  `SUMMARY total=824 exempted=187 unexempted=637 files=5 registerEntries=9 staleEntries=0`
  `BY_RULE R1=296 R2=91 R3=117 R4=44 R5=48 R7=228`
  `BY_FILE JavaMemBlockStructureOracle.java=33 MemoryBlockDB.java=220 MemoryMapDB.java=311 MemoryMapDBAdapterV3.java=46 NativeMemoryView.java=214`
- 登记 C2-10 后（`thin-shell-after.log`，最终）：
  `SUMMARY total=824 exempted=220 unexempted=604 files=5 registerEntries=10 staleEntries=0`
  `BY_RULE R1=296 R2=91 R3=117 R4=44 R5=48 R7=228`
  `BY_FILE JavaMemBlockStructureOracle.java=33 MemoryBlockDB.java=220 MemoryMapDB.java=311 MemoryMapDBAdapterV3.java=46 NativeMemoryView.java=214`
  `RESULT FAIL: 604 unexempted thin-shell hit(s)`（exit 1，剩余为既有残留；C2f 的 602 因新增 Java 类 33 命中、C2-04 行号变化重匹配，净 +2）。
- 新文件 33 命中：2 个 import 的 `<class>` owner（R3）+ 31 个方法内 R1/R2/R3，符号级登记 C2-10，未整文件豁免。

### 4.3 门禁自检（证明仍能抓违规）

- 临时根 `%TEMP%\c2g-gate-selftest` 复制 5 个源 + 豁免表，在 `JavaMemBlockStructureOracle.java` 末尾追加
  故意违规方法：

```java
void selfCheckViolationProbe(DBRecord record) throws IOException {
    for (int i = 0; i < 2; i++) {
        if (record != null) return;
    }
}
```

- 读数 `selftest-violation.log`：`SUMMARY total=826 exempted=220 unexempted=606 files=5 registerEntries=10 staleEntries=0`，
  未被豁免的新命中两条：

```
[R3] JavaMemBlockStructureOracle.java:258 owner=selfCheckViolationProbe role=shell-proxy :: R3 unqualified DBRecord :: void selfCheckViolationProbe(DBRecord record) throws IOException {
[R2] JavaMemBlockStructureOracle.java:259 owner=selfCheckViolationProbe role=shell-proxy :: R2 loop x1 :: for (int i = 0; i < 2; i++) {
```

即 C2-10 只按符号登记、不覆盖新增方法，门禁仍 FAIL 且能定位违规。

## 5. 改动文件清单（本单元）

- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/JavaMemBlockStructureOracle.java`（新增）
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java`
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java`
- `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemBlockStructureOracle.java`
- `docs/programdb/tools/thin-shell-exemptions.md`
- `docs/programdb/tools/check-thin-shell.ps1`（C2f 的 owner 修复保留 + 新源加入 DefaultSources）
- `docs/programdb/evidence/rust-core/c2/C2g/**`（新增：本 CONTRACT、tests、d4、自检日志、门禁前后日志）
- `docs/programdb/evidence/rust-core/c2/C2f/CONTRACT.md`（C2g 关闭注记：D4 回归已关闭）
- 未改 `ghidra.db.nativeMem.enabled` 默认；未改 Rust/ABI/.gbf/.prp 布局；未 commit。
- 注：工作树中其它并发改动（`docs/programdb/tools/ls1-d4-mask-check.ps1`、`run-ls1-d4-bytecompare.ps1`、
  `MemD4ReducedWorkload.java` 等）非本单元所改。

## 6. 剩余项与归属

1. 门禁 `unexempted=604`：仍为 C2f 所列真实残留（产品壳读写/查询/事件语义、V3 适配器 schema、
   NativeMemoryView 编组工具），按原分类保留 FAIL；后续单元关闭。
2. 开关开 D4 全负载仍因内核 table projection 缺失在导入 `join`/mutate `split` 显式失败（纯内核、无 Java
   回退，DA188 语义）；是否/如何让内核在导入期拥有 table projection 属后续纯内核单元，不在 C2g 范围。
3. D4 减负工作负载（C2f 临时方案）不再需要；正式工具 `run-ls1-d4-bytecompare.ps1` 已跑原负载开关关腿。
4. `requireStructureOracle` 的 `no Java oracle` 消息在开关开正常结构入口不可达（`tryNativeStructure`
   先抛对应显式错误）；如需要该消息作为统一开关开错误文本，属后续口径调整。

## 7. 证据索引

| 路径 | 内容 |
| --- | --- |
| `C2g/tests/TEST-*.xml`、`C2g/tests/gradle-test.log` | 8 类回归 XML 四元组与 gradle 日志 |
| `C2g/thin-shell-before.log` | 新增 Java 类后、未登记 C2-10 前门禁读数（637） |
| `C2g/thin-shell-after.log` | 最终门禁读数（604） |
| `C2g/selftest-violation.log` | 故意违规探针自检（606，命中 DBRecord/loop） |
| `C2g/d4/false-import.txt`、`false-mutate.txt` | D4 原负载开关关腿 markers（单块 .data、split/join、blocks=10） |
| `C2g/d4/true-import.txt`、`true-mutate.txt` | D4 开关开腿（纯内核 projection 缺失显式失败，DA188 语义） |
| `C2g/d4/baseline-compare-old-false-vs-new-false.txt` | 旧基线 vs 新开关关文件级比较（identical=5 differing=5） |
| `C2g/d4/digest-compare-old-false-vs-new-false.txt`、`digest-{old,new}-false.txt` | 98 表 digest 比较（89 同 9 异，9 行均属 7 张非确定表） |
| `C2g/d4/mask-check-baseline.txt`、`rawall-baseline-*.txt` | DA186 Q4=a 掩码检查（MASKED-IDENTICAL unmaskedRows=0） |
| `C2g/d4/byte-ranges-old-false-vs-new-false-db.{1,2}.gbf.txt` | db.1/db.2 原始字节差异范围（diffBytes=9571） |
| `C2g/d4/import-probe-false.log`、`raw-probe-false-Memory_Blocks.txt`、`raw-probe-false-Sub_Memory_Blocks.txt` | 开关关 PE 导入探针（单块 .data @0x44000 0x1d000） |
| `C2f/CONTRACT.md` | 已加 C2g 关闭注记（C2b join 回归由 C2g 关闭） |
