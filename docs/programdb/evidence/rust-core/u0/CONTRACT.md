# T1 LS-1 U0（A13 壳侧尾巴）CONTRACT

状态：实现完成；Java 端到端红→绿通过；G1 Rust FFI 复用通过；无 JVM 读取证据已落盘。未提交 git；未改 Rust/ABI 头/`.gbf` 布局/开关默认值。

## 1. 搬运了什么

依据 `docs/programdb/design/t1-ls1-u0-g1-shell-tail-design.md` §4，只做 G1 导出的 Java 薄壳接线，不把 key 计算搬进 Java：

1. `Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java`
   - `:415` 新增 `keyBindingBound` 状态；`:942-953` `bindMaster(int masterRoot, long tableNum)` 调用 `gn_table_bind_master`，`:946` 用 `invokeExact`，`:949` linkage 失败转 `abiFailure`，`:951` 走 `check(lib, rc, "gn_table_bind_master")`，成功后置绑定位；`:959-973` `allocKey()` 调用 `gn_table_alloc_key`，同样显式 `check`；`:980-994` `keyState()` 调用 `gn_table_key_state` 供测试/诊断；`:996-999` 测试钩子；`:1551` close 清绑定位；`:1871-1874` 三个新 `MethodHandle` 字段；`:2022-2029` 三个导出描述符。
   - 三个导出均来自既有 G1 ABI：`native/ghidra-native/include/ghidra_native_db.h:1840-1842`，本单元未改 Rust 或头文件。

2. `Ghidra/Framework/DB/src/main/java/db/TableStorage.java`
   - `:51-53` `bindMaster(...)默认空实现保持 Java 后端语义；`:61-63` `allocKey()` 默认仅对 native 有意义，避免 Java 后端误用。

3. `Ghidra/Framework/DB/src/main/java/db/Table.java`
   - `:117-148` `selectNativeStorage()` 在 native handle open 成功后、以 `DBParms.MASTER_TABLE_ROOT_BUFFER_ID_PARM` 与 `getTableNum()` 绑定 master；`:136` `masterRoot < 0` 显式抛 `IOException("master root unavailable for native key binding")`；bind 失败按既有纪律关闭半开 native handle 并抛错，不静默回退；`:170` reset 后惰性重选会重新 bind，覆盖 save/reopen 与 reload 场景。
   - `:234-239` 测试钩子 `keyBindingBoundForTest()`。
   - `:892-917` `getKey()`：native 后端委托 `storage.allocKey()`（`:903`），仅 Java 后端保留原 oracle 表达式（`:911`）；native 错误显式包装为 `IllegalStateException`，不吞。

4. `Ghidra/Framework/DB/src/main/java/db/MasterTable.java`
   - `:151` 新增包内测试钩子 `tableRecordForTest(long tableNum)`，仅用于读取 master 行体长度，不改变 master 行为。

5. `Ghidra/Framework/DB/src/test/java/db/NativeTableKeyWiringTest.java`
   - `:118` `testBindAllocWriteSaveReopenRebindSameMaxKey`：按设计 §5.1 先写红线，验证 native 绑定、空表 sentinel、kernel peek 不改 maxKey、put 后 Java/master 镜像、saveAs/reopen/rebind 后 maxKey 与下一 key、master 行体长度不变。
   - `:191` `testMasterRowBodyLengthUnchanged`：乱序/重复 key 写入后 maxKey 单调不降且 master body 长度不变，最终 34/35。

6. 证据与工具（本单元落盘，未改现有开关）：`docs/programdb/evidence/rust-core/u0/`、`logs/u0-*`；`docs/programdb/tools/native-table-real.init.gradle` 只作为测试开关使用，未修改。

## 2. 钉住的不变量

1. 内核写在前、Java 镜像写在后：`Table.putNativeRecord()` 中 `storage.put()`（`Ghidra/Framework/DB/src/main/java/db/Table.java:1403-1414`）先完成内核 put/col7 persist，Java 镜像抬升 `maximumKey = recKey; tableRecord.setMaxKey(maximumKey)` 在 `:1420-1422`。Java 只写本次 `recKey`，不自行 `maximumKey+1`，不让旧 body 覆盖内核已抬升值。
2. 同值、同长度：`TableRecord.MAX_KEY_COLUMN=7` 的 8 字节原地更新（`Ghidra/Framework/DB/src/main/java/db/TableRecord.java:35,244-245`）；`MasterTable.flush()`（`Ghidra/Framework/DB/src/main/java/db/MasterTable.java:215-221`）把同一长值写回同 key master 行；测试逐次断言 `masterRowBodyLength` 不变。
3. 只升不降：Java 镜像 `if (maximumKey < recKey)`（`Table.java:1420`）；测试用 `{7,21,9,34,34}` 钉住回退禁止与峰值保留。
4. 错误显式：三个新导出统一走 `NativeTableStorage.check()`（`:1666-1694`）与 `abiFailure()`（`:1706`）；bind 是 open 失败；masterRoot<0 明确 IOException；无 DLL/开关关时 `tryOpen()` 返回 null 属测试对拍路径，不计入产品能力。
5. ABI 只读复用：导出签名已在 G1 头 `native/ghidra-native/include/ghidra_native_db.h:1840-1842`；本单元无新增/删改 ABI、无 `.gbf` 布局变化、无 Rust 改动。

## 3. 取证

- 红（接线前先写测试）：`logs/u0-red-before-wiring.log`、`logs/u0-red-junit.xml`；`NativeTableKeyWiringTest > testBindAllocWriteSaveReopenRebindSameMaxKey FAILED`，失败断言 `native master binding must be observable`；XML 四元组 `tests=2 failures=1 errors=0 skipped=0`。
- 绿（接线后）：`logs/u0-green-junit.log`、`logs/u0-green-junit.xml`；两个设计 §5 用例均 PASSED；XML 四元组 `tests=2 failures=0 errors=0 skipped=0`。聚合见 `logs/u0-junit-aggregate.txt`。Gradle 因 `ignoreFailures=true` 不作为判据；判据取自 `Ghidra/Framework/DB/build/test-results/test/TEST-db.NativeTableKeyWiringTest.xml` 归档。
- 测试命令：`.\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-table-real.init.gradle :DB:test --tests db.NativeTableKeyWiringTest`。该 init 脚本打开 `ghidra.db.nativeBufferMgr.enabled`、`ghidra.db.nativeManaged.enabled`、`ghidra.db.nativeTable.enabled` 三个开关（`:30-35`），并校验/写入 build-id 资源（`:49-55`）；脚本本身未修改。
- Rust 复用：`cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --test raw_key_ffi` → `logs/u0-cargo-raw-key-ffi.log`；`key_state_tracks_max_key_and_survives_save_reopen ... ok`；`test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out`；`CARGO_EXIT=0`（仅既有 warning）。
- 无 JVM 证据：`docs/programdb/evidence/rust-core/u0/nojvm/`。`U0OracleGen.java` 用当前已编译 Java 类 + native 开关生成 `u0-nojvm.gbf`（`generator.log` 前缀显示 `L0 native buffer manager ACTIVE`、`L1 native table ACTIVE abi=0x10002`、`U0GEN maxKey=34 nextKey=35`、`L1-B1 BufferMgr dispose impl=NATIVE`、`GEN_EXIT=0`）。`u0-nojvm-oracle.txt`、`dbdump-digest-U0Keys.txt`、`dbdump-raw-U0Keys.txt`、`dbdump-verify.txt`（`VERIFY U0Keys PASS count=7`/`RESULT: PASS`/`VERIFY_EXIT=0`）；`verify-nojvm-read.log` 与 `verify-evidence/verify.txt` 记录仓库脚本 `docs/programdb/tools/verify-nojvm-read.ps1` 退出码 0。说明：证据 DB 由 Java oracle 生成，但读取/校验全程不经 JVM（dbdump 原生读取）。
- 相关回归探针：`logs/u0-related-junit-attempt.log`（`db.TableKeyPolicyDifferentialTest`、`db.NativeTableStorageTest`）；`BUILD SUCCESSFUL`，但未作为本单元主判据。

## 4. 未覆盖项 / 边界

1. 未改 Rust/头文件；若未来需要新导出，按停车条件先反馈 owner。
2. 未改 `.gbf` 字节布局；无新增字段/列。
3. 未改任何开关默认值；所有 native 开关仅由 init 脚本或命令行设置并在测试后恢复。
4. 未覆盖 undo/redo 与 G3 `max_key_dirty` 跨页平面收敛（设计 §4.3 第 4 条明确归 G3）；本单元只保证正常 put/flush/save/reopen 定序。
5. 未提交 git；其它代理并发修改的 U1/U6-now 文件未触碰、未 reformat。
