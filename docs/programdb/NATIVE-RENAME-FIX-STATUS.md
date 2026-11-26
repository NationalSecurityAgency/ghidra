# native 缓冲文件 rename 修复 — 进度记录（2026-11-27）

跟踪 `docs/programdb/NATIVE-RENAME-FIX.md` 的执行状态；每步完成即更新本文件。

| 步 | 内容 | 状态 |
|---|---|---|
| 1 | 红测试：`docs/programdb/tools/LocalBufferFileRenameTest.java` 在 native 模式复现 `os error 2`，Java 模式 PASS | 完成（红：native `RESULT FAIL FAILURES=1`，java `RESULT PASS`） |
| 2 | Rust：`BufferFile::set_path` + `set_read_only` 失败不改状态；ABI `gn_bfile_set_path`；CI 头文件 | 完成 |
| 3 | Java：`NativeBufferBackend.setPath`（可选绑定）+ `LocalBufferFile.renameFile` 通知 native / 失败降级 | 完成 |
| 4 | Rust 单测 + FFI 测试（7 条新用例） | 完成（`81 passed; 0 failed`，原 74） |
| 5 | 红→绿：同一驱动 native 模式 `RESULT PASS FAILURES=0 downcalls=47` | 完成 |
| 6 | 端到端：`%TEMP%\e2e-rename\on`（`e2e-db4\on` 的副本）headless 重新打开 + 保存 | 完成（EXIT=0，写出 `db.3.gbf` 2195456 B，0 条 `os error`/`Native delete failed`，export 对拍 7/7 PASS） |
| 7 | 门禁：`cargo test --lib`、`BufferMgrTest`、`LocalBufferFileTest + *BufferMgr*`、一致性校验 | 完成（81 / 9/9 / 12 passed 0 failed / CONSISTENT） |
| 8 | 文档：`NATIVE-RENAME-FIX.md` + DA31 | 完成 |

## 进度日志

- 2026-11-27 00:35 红测试复现（native 模式 1-set-readonly-after-rename FAIL，`系统找不到指定的文件。(os error 2)`；java 模式全 PASS）。
- 2026-11-27 00:41 Rust/Java/ABI 修复完成，`cargo test --lib` 81 passed；重建 DLL + DB.jar，`verify-native-consistency.ps1` → `RESULT: CONSISTENT`（dll=props=jar=`b4d9df30…48f9`，`gn_bfile_* present (27 occurrences)`）。
- 2026-11-27 00:43 驱动 native 全 PASS（`RESULT PASS FAILURES=0`），java 全 PASS。
- 2026-11-27 00:44 提交 `53531585b4 fix(db): native buffer file must follow renames`。
- 2026-11-27 00:47 端到端保存 EXIT=0，`db.3.gbf` 写出，export 与 golden 7/7 PASS。
- 2026-11-27 00:50 门禁全绿（`BufferMgrTest` 9/9、`LocalBufferFileTest` 3/3 + `BufferMgrTest` 9/9 = 12 passed / 0 failed）。
- 2026-11-27 00:52 文档 + DA31 提交。

## 未做（有意）

- 未升 ABI 版本（纯新增入口，门面可选绑定；见 `NATIVE-RENAME-FIX.md` §5）。
- `ChangeMapFile` / `saveChangeFile` 的磁盘改名（`ChangeMapFile.java:230`、`LocalManagedBufferFile.java:533-548`）未加 native 通知：这些文件属 change-map 平面，始终由 Java 实现持有，没有 native 句柄（DA30 已裁决）。