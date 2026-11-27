# L0 第 4 步 · S3 验收记录：save / saveAs / 参数面迁 native

日期：2026-11-26
代码提交：`a856bb39fe feat(db): L0 step4 S3 - native save/saveAs (path ABI, free-index query, facade switch)`
方案：`docs/programdb/design/l0-step4-s3-plan.md`

## 1. 交付内容

| 侧 | 文件 | 变化 |
|---|---|---|
| Rust | `native/ghidra-native/src/db/bmgr.rs` | 新增 `save`(:1543) / `save_as`(:1561) / `transfer_to_out_file`(:1580)，替换原 `BmError::unsupported` stub；新增 3 个单测（`save_only_streams_the_modified_buffers`、`save_as_requires_an_empty_target`、`save_as_creates_the_header_of_a_fresh_empty_file`、`save_as_writes_buffers_free_chain_and_parameters`、`save_restarts_a_target_that_is_not_a_buffer_file_yet`） |
| Rust | `native/ghidra-native/src/db/ffi_bmgr.rs` | `gn_bmgr_can_save`(:844) / `gn_bmgr_save`(:866) / `gn_bmgr_save_as`(:888) 落地；新增 FFI 单测（含取消路径 `GN_E_CANCELLED`、空目标、往返读回） |
| ABI | `native/ghidra-native/include/ghidra_native_db.h` | 保存面签名 + 空闲索引查询等新增导出（+34/−改动），同步 `docs/programdb/design/l0-abi-draft.md` |
| Java | `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java` | 门面保存面切 native；Java 侧兜底枚举路径只在 JAVA 模式保留 |
| Java | `.../NativeBufferMgrBackend.java` | 新 ABI 绑定（+66 行） |
| Java | `.../LocalBufferFile.java`、`.../LocalManagedBufferFile.java` | 保存面需要的访问器（+16 / +19） |

## 2. 门禁证据

| 门禁 | 命令 | 结果 |
|---|---|---|
| Rust 单测 | `cargo test --lib`（`native\ghidra-native`） | **`test result: ok. 74 passed; 0 failed`**（S2 基线 64 + S3 新增 10），`CARGO_EXIT=0` |
| 构建 + build-id 不变量 | `.\gradlew.bat :ghidra-native:cargoBuild :DB:processResources :DB:jar`（`$env:JAVA_HOME` = jdk-25.0.5.8） | `BUILD SUCCESSFUL in 9s`，`GRADLE_EXIT=0` |
| 三方一致性 | `powershell -File docs\programdb\tools\verify-native-consistency.ps1` | `RESULT: CONSISTENT`，dll=props=jar=`72ac4d90bb191f7951c474002eca53a03fb28b2b4da728c1de9ea13457c18af3`（12 pass / 0 fail / 1 warn） |
| JUnit（native 开） | `.\gradlew.bat -I %TEMP%\l0native.init.gradle :DB:test --tests db.buffers.BufferMgrTest` | **9 tests / 0 failures / 0 errors**，含 `testSave` PASS、`testSaveAs` PASS。日志：`L0 native buffer manager ACTIVE … abi=0x10000`、`L0 native BufferMgr ACTIVE (Java-side planes: parameters, pre-cache, recovery, change-map sources stay in Java)`（**save 已不在 Java 侧清单里**） |
| JUnit（native 关） | `.\gradlew.bat :DB:test --tests db.buffers.LocalBufferFileTest --tests 'db.buffers.*BufferMgr*'` | `BufferMgrTest tests=9 fail=0 err=0` + `LocalBufferFileTest tests=3 fail=0 err=0` = **12 passed / 0 failed** |
| 双模式对拍（java） | `java -Dghidra.db.nativeBufferMgr.enabled=false BufferMgrDualModeTest` | `DUAL RESULT: PASS 0`，`passes=22 fails=0 skips=4`；`8.save PASS expected="Save not allowed" observed=IOException:"Save not allowed"`、`8.saveAs PASS file=dual-saveas.gbf bytes=2048 indexCount=3 isChanged=false` |
| 双模式对拍（native） | `java --enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true …` | `DUAL RESULT: PASS 0`，`passes=23 fails=0 skips=3`、`downcalls=151`；`8.save`/`8.saveAs` 同样 PASS（**从 S2 的 SKIP 转为 PASS**） |
| **G2-sem**（headless） | native ON vs OFF 各自 import+全分析+`ExportStateScript`，`compare-db.ps1` | **7/7 PASS**，两侧 `state.json` 均 475,670 B |
| **G3**（.gbf 双向兼容） | native ON 写出的工程，用 **native OFF（纯 Java）** 重新打开 + `-noanalysis` 导出，再与 ON 导出比对 | **7/7 PASS**，`state.json` 均 475,670 B，jread 日志里 native 标记数 **0** |
| P1（native 真在跑） | ON 日志 | `L0 native buffer manager ACTIVE`、`L0 native buffers ACTIVE`、`L0 native BufferMgr ACTIVE` 三行齐全；`[L0] nativeBufferMgr downcalls=11208664`；OFF 侧标记数 **0** |
| 残余 ERROR | ON 日志 | 唯一 `DEBUG Error processing Provider Element. (WEVTResourceDataType.java:148)`——既有噪声（S2/步骤3 同样存在），无 `unexpected version` |
| P2（save 路径扰动） | — | **本轮不重复做**：native 写字节面的 P2 已在步骤 3（`bfile.rs::put_buffer`，7 次运行）与步骤 4 S2（`bmgr.rs::release_dirty_buffer`，7 次运行）证明；保存面扰动按 `docs/programdb/design/l0-step5-mvp-acceptance-plan.md` 在 MVP 级统一执行一次 |

### 2.1 "save 真的走 native"的直接证据链

1. 门面 ACTIVE 行里的 Java 侧清单已不含 save（S2 时是 `save/saveAs, parameters, pre-cache, recovery`）。
2. S1/S2 期间 `gn_bmgr_save` 是 stub，返回 `GN_E_ILLEGAL_STATE`；若保存仍走 native stub，任何保存都会响亮失败。本轮 native ON 的工程**保存成功且纯 Java 可读**（G3 7/7）。
3. 双模式对拍里 `8.save`/`8.saveAs` 在 native 模式由 SKIP 变 PASS，走的正是门面的 native 分支。

## 3. 与 S3 方案的偏差

1. **ABI 形态**：`gn_bmgr_save` 走"路径 + 由内核对源文件做写回"，而不是把 Java 的 `BufferFile` 对象跨语言传过去；配套加了空闲索引查询，避免门面再用"逐 id 探测 + 靠错误文案判断空闲"。已在 `l0-abi-draft.md` 记录。
2. **`LocalManagedBufferFile` 源仍回退 Java**（WARN 固定文案）：这是 S4 的收口项，不是 S3 遗漏。
3. **P2 顺延到步骤 5**（见上表末行）。

## 4. 遗留

1. `LocalManagedBufferFile` 源（change-map/版本化）→ S4 收口为固定回退文案或显式 `UnsupportedOperationException`。
2. 参数面：保存时参数落盘已由 native 完成，但 `getSaveParameter`/`setSaveParameter` 的 ABI 归属仍在 Java（S4 决定是否迁）。
3. ~~拆桥（删 `JavaBufferMgr`）→ S5，方案见 `docs/programdb/design/l0-step4-s4-s5-plan.md`。~~ **已被 DA32 取代**：拆桥/删 `JavaBufferMgr` **暂缓**，`JavaBufferMgr` **长期保留**为 change-map 源；打开工程周期走 `JavaBufferMgr`（`JavaBufferMgr` 只服务 change-map 源），native BufferMgr 只服务 import 周期。原 S5 计划保留在 `docs/programdb/design/l0-step4-s4-s5-plan.md` §2 作历史记录。
4. 进程被杀的恢复语义（G5）→ 步骤 5 MVP 验收，方案见 `docs/programdb/design/l0-step5-mvp-acceptance-plan.md`。