# T1 LS-1 U6（A11）mapped 子块「现在」一步 — 壳侧显式失败 + mapped=0 闸门

- 设计稿：`docs/programdb/design/t1-ls1-u6-mapped-design.md`（§4 现在一步；§5「T1 收口前」一步未实施）
- 规格：`docs/programdb/design/t1-ls1-memory-spec.md` U6 行；`docs/programdb/rust-core-boundary-contract.md` §10.6
- 裁决：`docs/programdb/decision-log-da153-slices.md` DA176 + DA177 第 5 条
- 状态：现在一步完成并绿；「T1 收口前」一步（`GnMemMapped*` ABI）未开始，债务已登记

## 1. 改动文件

| 文件 | 内容 |
| --- | --- |
| `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java` | `createBitMappedBlock`/`createByteMappedBlock` 入口守卫；`createBlock` 克隆路径守卫；测试树 oracle 开关 `setMappedOracleForTests(boolean)`（默认 false） |
| `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDBAdapterV3.java` | `createBlock(BIT_MAPPED/BYTE_MAPPED)` 与 `createMappedBlock` 兜底守卫；开关打开时恢复旧 `createMappedBlock` 委托 |
| `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java` | `rejectMappedRead`/`rejectMappedWrite`（`getByte`/`getBytes`/`putByte`/`putBytes` 入口） |
| `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MappedBlockExplicitFailureTest.java` | 新建，4 个用例（R1–R4 的对拍形态） |
| `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemBlockDBTest.java` | 测试树 oracle 开关 setUp/tearDown（37 用例回归） |
| `Ghidra/Features/Base/src/test.slow/java/.../ByteMappedMemoryBlockTest.java`、`BitMappedMemoryBlockTest.java`、`MemoryManagerTest.java`、`MemoryWriteCheckTest.java`、`app/plugin/core/memory/AddBlockModelTest.java`、`MemoryMapProvider1Test.java`、`program/database/map/AddressKeyIteratorTest.java`、`AddressIndexPrimaryKeyIteratorTest.java` | 同上，setUp/tearDown 开关（Oracle 测试保持可运行） |
| `Ghidra/Features/Sarif/src/test/java/sarif/MemoryMapSarifTest.java` | 两个 mapped 系用例在体内打开/关闭开关 |
| `docs/programdb/tools/native-mem.init.gradle` | 对 `MappedBlockExplicitFailureTest` 不注入 `ghidra.db.nativeMem.enabled`（开关 on/off 两态都在同一次跑里断言） |
| `docs/programdb/tools/check-l1-mem-mapped-zero.ps1` | 新建 mapped=0 回归闸门（`-SelfTest` 负控可跑） |

未触碰：`.gbf` 布局、开关默认值、Rust 源、头文件、ABI 版本/错误码。

## 2. 显式失败语义（O3）

| 失败点 | 异常 / 消息 |
| --- | --- |
| `MemoryMapDB.createBitMappedBlock` / `createByteMappedBlock` / `createBlock(clone)` | 默认拒绝：`UnsupportedOperationException("T1: mapped sub-blocks are not supported in the product runtime (A11/U6)")` |
| `MemoryMapDBAdapterV3.createBlock(BIT_MAPPED/BYTE_MAPPED)` / `createMappedBlock` | 同上消息（兜底，先于任何 DB 写入） |
| `MemoryBlockDB.getByte/getBytes`（`rejectMappedRead`） | `MemoryAccessException("T1: mapped sub-block read is not served by the native memory runtime")` |
| `MemoryBlockDB.putByte/putBytes`（`rejectMappedWrite`） | `MemoryAccessException("T1: mapped sub-block write is not served by the native memory runtime")` |

判断均在写/读发生之前；不改开关默认；两条路径（native 开关 on/off）行为一致。

## 3. 测试树 oracle 开关（实现偏差，已登记 DA177 第 5 条）

产品路径没有「允许 mapped」的开关：`MemoryMapDB.mappedOracleForTests` 是进程内静态位，默认 `false`，只有测试树显式调用 `MemoryMapDB.setMappedOracleForTests(true)` 时旧 Java 映射体（`MemoryMapDB` 两个 create 的旧体、`MemoryMapDBAdapterV3.createMappedBlock` 旧体）才可达；`MemoryBlockDB` 的两个守卫读同一静态位。测试类在 setUp/`@Before` 打开、tearDown/`@After` 复位。原因：Oracle 测试（`test.slow` 与既有 `MemBlockDBTest`、`MemoryMapSarifTest`）依赖 Java 映射语义，设计稿要求「Oracle 只保留在测试树」。

## 4. 验证

- U6 用例（`MappedBlockExplicitFailureTest`，4 个，开关 on/off 双态）：4 passed / 0 failed — `logs/u6-green-junit.xml`、`logs/u6-green4-gradle.log`
- Oracle 回归（`MemBlockDBTest`，37 个）：37 passed / 0 failed — `logs/u6-oracle-memblock-junit.xml`
- 红跑（首版）：`logs/u6-green-gradle.log` 历史记录含失败运行；最终绿跑命令：
  `.\gradlew.bat --offline --console=plain -x :ghidra-native:cargoBuild -I docs/programdb/tools/native-mem.init.gradle :SoftwareModeling:test --tests ghidra.program.database.mem.MappedBlockExplicitFailureTest --tests ghidra.program.database.mem.MemBlockDBTest`
  （`-x cargoBuild` 仅因并行 Rust 单元 U4 编译进行中；Java-only 验证不依赖 Rust 源改动，DLL 为 ABI 0x10002）
- mapped=0 闸门：`docs/programdb/tools/check-l1-mem-mapped-zero.ps1 -SelfTest` → `SELF-TEST PASS: clean corpus passes, subType=0/1 corpus fails`；真实语料 → `RESULT PASS: mappedSubBlocks=0 blocks=8 observedSubTypes=2,4`（`logs/mapped-gate.json`）
- 债务登记：`l2-slice-memory-design.md` §11.10 新增 A11/U6 行；`t1-ls1-memory-spec.md` §1.3 A11 行；DA177 落字；`STAGE-INDEX.md` 更新段

## 5. 未开始 / 风险

- 「T1 收口前」一步：`GnMemMappedSub`、`-20..-23` 错误码、`gn_mem_mapped_*` ABI、`plan_read` mapped 路由、无 JVM mapped 语料三方对拍（设计稿 §5–§7）均未开始，按 DA177 待排期。
- 闸门只证明当前语料 mapped=0（负向），不证明映射能力。
- 测试树静态开关在异常中断后可能残留为 true；各测试 tearDown 复位。
