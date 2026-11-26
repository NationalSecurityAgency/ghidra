# native 缓冲文件 rename 修复（DA31）

日期：2026-11-27
提交：`53531585b4 fix(db): native buffer file must follow renames`
相关：`docs/programdb/design/l0-abi-draft.md` §1.3b、§5；`docs/programdb/decision-log.md` DA31

## 1. 结论

native 缓冲文件后端（`-Dghidra.db.nativeBuffers.enabled=true`）保存时，`LocalBufferFile.renameFile` 只改了磁盘上的名字，没有通知仍持有旧路径的 native 句柄。于是 `saveCompleted` 随后的 `setReadOnly` 按旧路径重开 → `ENOENT`（中文环境 `系统找不到指定的文件。(os error 2)`），保存中止、项目停留在旧版本。

修复：新增 ABI `gn_bfile_set_path`，Java 改名成功后把新路径告诉句柄；同时修正 Rust `set_read_only` 在重开失败前就改写 `read_only` 的顺序缺陷。修复后：同一驱动全绿，headless 重新打开既有项目并保存成功（`EXIT=0`、写出 `db.3.gbf`、无 `os error 2` / `Native delete failed`、export 对拍 7/7 PASS）。

## 2. 现象（修复前基线日志）

`%TEMP%\reopenprobe2.log`（既有项目 `%TEMP%\e2e-db4\on`，两个 native 开关全开，`-process WinHelloCPP.exe -noanalysis`）：

```
93: WARN  Native delete failed for C:\Users\qiang\AppData\Local\Temp\e2e-db4\on\proj1.rep\idata\00\~00000000.db\db.3.gbf; falling back to deleting the file: java.io.IOException: File is read-only   (LocalBufferFile.java:1334)
94: ERROR /WinHelloCPP.exe Error during analysis: 系统找不到指定的文件。 (os error 2) java.io.IOException: 系统找不到指定的文件。 (os error 2)
95: 	at db.buffers.NativeBufferBackend.check(NativeBufferBackend.java:979)
96: 	at db.buffers.NativeBufferBackend.setReadOnly(NativeBufferBackend.java:666)
97: 	at db.buffers.LocalBufferFile.setReadOnlyNative(LocalBufferFile.java:511)
98: 	at db.buffers.LocalBufferFile.setReadOnly(LocalBufferFile.java:1239)
99: 	at db.buffers.LocalManagedBufferFile.setReadOnly(LocalManagedBufferFile.java:394)
100: 	at db.buffers.LocalManagedBufferFile.saveCompleted(LocalManagedBufferFile.java:728)
101: 	at db.buffers.JavaBufferMgr.save(JavaBufferMgr.java:1909)
```

保存失败后磁盘上只剩 `db.1.gbf`/`db.2.gbf`，`db.3.gbf` 被清理掉，项目静默停留在上一版本。

## 3. 机制（file:line）

保存收尾顺序（`Ghidra/Framework/DB/src/main/java/db/buffers/LocalManagedBufferFile.java`）：

1. `:715` `saveFile.renameFile(newFile)` —— 把临时保存文件改名成正式 `db.N.gbf`；
2. `:728` `saveFile.setReadOnly()` —— 把该版本置为只读；
3. `:735` 失败时 `saveFile.delete()` —— 清掉未完成的版本。

`LocalBufferFile.renameFile`（`Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java:757-777`）只做 `file.renameTo(newFile)` 并重开 Java `RandomAccessFile`，**从不通知 native 句柄**。native 侧 `BufferFile` 自带一个 `path: PathBuf`（`native/ghidra-native/src/db/bfile.rs:56-76`），仍指向旧名字。

`setReadOnly` 走 native 分支：`LocalBufferFile.java:1252-1267` → `setReadOnlyNative()` `:507-516` → `nativeBackend.setReadOnly`（`NativeBufferBackend.java`）→ Rust `BufferFile::set_read_only`（`bfile.rs:252-288`），后者按 `self.path` 重新 `OpenOptions::new().read(true).open(...)`。旧路径已不存在 ⇒ `ENOENT` ⇒ `NativeBufferBackend.check` 抛 `IOException`。

次生缺陷：旧实现先 `self.file = None; self.read_only = read_only;` 再尝试重开（原 `bfile.rs:230-262`），重开失败时 `read_only` 已被置 true，而错误处理路径仍要 `delete()`；`delete()` 见 `read_only` 直接返回 `GbfError::Io("File is read-only")`（`bfile.rs:294-296`）⇒ 日志里的 `Native delete failed … File is read-only`，真正原因（ENOENT）被这层错误掩盖。

## 4. 红测试（先红）

驱动：`docs/programdb/tools/LocalBufferFileRenameTest.java`（`package db.buffers`，`main run <workDir>`，失败 `System.exit(1)`）。两个场景覆盖 `LocalBufferFile` 平面的可观察契约：

- 场景 1（`saveCompleted` 同序）：create → put 两块 → `renameFile(new)` → `setReadOnly()` → `get` 两块 → close → 以新路径只读重开 → `get` 两块；
- 场景 2：create → put → `renameFile` → `get` → `put` → `delete()`，要求删除成功且新旧路径都不存在。

修复前（native ON，旧 DLL）：

```
STEP 1-rename-into-place PASS renamed=true oldExists=false newExists=true
STEP 1-set-readonly-after-rename FAIL java.io.IOException: 系统找不到指定的文件。 (os error 2)
STEP 1-reopen-new-path PASS
STEP 2-rename PASS
STEP 2-get-after-rename PASS
STEP 2-put-after-rename PASS
STEP 2-delete-after-rename PASS
RESULT FAIL
FAILURES=1
```

同一驱动、`-Dghidra.db.nativeBuffers.enabled=false`（纯 Java 对照）：全部 PASS，说明断言本身与 native 无关，红点确实来自 native 句柄的旧路径。场景 2 在修复前之所以"通过"，是因为 native `delete()` 按旧路径找不到文件返回 false，Java 兜底删掉了新名字——掩盖了同一根因，这也是 §7 里保留 `set_path` 存在性校验的理由之一。

## 5. 修复

### 5.1 新增 ABI（`ghidra_native_db.h:168`，草案 §1.3b）

```c
GN_API int32_t gn_bfile_set_path(gn_handle f, const char *path_utf8);
```

- 只改 `path`：打开句柄、内存头状态、`read_only` 标志都不变；
- 新路径必须已经存在（`is_file()`），否则 `GN_E_IO`；已 close 的句柄 `GN_E_CLOSED`；`NULL` 路径 `GN_E_ILLEGAL_ARG`；
- 实现：`native/ghidra-native/src/db/bfile.rs:177-189`（`BufferFile::set_path`）、`native/ghidra-native/src/db/ffi_bfile.rs:418-429`（`gn_bfile_set_path`）。

### 5.2 Java 门面

- `NativeBufferBackend.java:112` 新字段 `setPathH`，`:169` **可选绑定** `bindOptional(..., "gn_bfile_set_path", ...)`；`:682-690` `setPath(long f, Path path)`。旧 DLL 没有该符号时，`need()` 抛错 → 走下面的降级路径，不会让整个 native 后端失效。
- `LocalBufferFile.renameFile`（`LocalBufferFile.java:757-777`）：`renameTo` 成功后，若 `nativeHandle != 0` 调 `nativeBackend.setPath(nativeHandle, file.toPath())`；任何 `Throwable` 都交给 `nativeFailure("renameFile", t)`，即**释放 native 句柄、该实例退回 Java 实现**并继续返回 `true`。理由：数据已经在新路径上，此时让保存失败是最坏结果；而继续用旧路径的 native 句柄则必然在下一步 `setReadOnly` 炸掉。这是有意的、可观察的降级（会打 WARN），不是把异常吞掉。

### 5.3 Rust 状态顺序

`BufferFile::set_read_only`（`bfile.rs:252-288`）：写头/flush → 释放旧句柄 → 重开；只在 `Ok(file)` 分支里更新 `read_only`；`Err` 分支只置 `closed = true` 并返回原始 IO 错误。这样失败后 `read_only` 仍描述最后一次成功打开的状态，`delete()` 不会再把 ENOENT 包装成 `File is read-only`。

### 5.4 为什么选"显式 set_path"而不是"每次打开时懒解析路径"

懒解析看似更省事，但 `BufferFile` 在许多操作里并不重开文件（`get/put` 用已打开的句柄），改名后到下一次重开之间没有任何事件可以触发"重新解析"；更关键的是，懒解析只能拿到一个路径字符串，无法判断"这个路径是否就是我原来那个文件"——如果名字被别的文件复用，句柄会静默指向错误的文件（比 ENOENT 更糟，可能把数据写进别人的版本）。显式 `set_path` 由唯一知道"我刚把它改名到哪"的 Java 门面提供，并在 Rust 侧做存在性校验，语义边界清楚。

### 5.5 其它"在磁盘上移动文件"的位置（已排查，无需通知）

| 位置 | 结论 |
|---|---|
| `ChangeMapFile.java:230` `tmpFile.renameTo(file)` | change-map 平面，始终 Java 实现，无 native 句柄 |
| `LocalManagedBufferFile.java:533/539/548` `comitSaveChangeDataFile` | `saveChangeFile` 是 Java `BufferFile`（change-map 平面），无 native 句柄 |
| `LocalManagedBufferFile.java:715` `saveFile.renameFile(newFile)` | 已修复的路径，`saveFile` 可能是 native 句柄 |
| `LocalBufferFile.java:513/1263` `new RandomAccessFile(file, "r")` | 同一路径的只读重开，不改名 |

## 6. 门禁证据（全部实测）

| 门 | 命令 | 结果 |
| --- | --- | --- |
| 红→绿驱动（native） | `LocalBufferFileRenameTest run <dir>` + `-Dghidra.db.nativeBuffers.enabled=true` | 修前 `RESULT FAIL FAILURES=1`；修后 `RESULT PASS FAILURES=0`（`downcalls=47`） |
| 对照（纯 Java） | 同上 + `-Dghidra.db.nativeBuffers.enabled=false` | `RESULT PASS`（`NATIVE_BACKED_*=false`） |
| Rust | `cargo test --lib` | `81 passed; 0 failed`（原 74 + 新增 7） |
| JUnit native | `-I %TEMP%\l0native.init.gradle :DB:test --tests db.buffers.BufferMgrTest` | `tests=9 failures=0 errors=0` |
| JUnit java | `:DB:test --tests db.buffers.LocalBufferFileTest --tests 'db.buffers.*BufferMgr*'` | `BufferMgrTest 9/9` + `LocalBufferFileTest 3/3` = 12 passed / 0 failed |
| 一致性不变式 | `verify-native-consistency.ps1` | `SUMMARY: 12 pass, 0 fail, 0 warn` / `RESULT: CONSISTENT`（dll=props=jar=`b4d9df30…48f9`，`gn_bfile_* present (27 occurrences)`） |

Rust 新增用例（`bfile.rs`）：`set_path_then_set_read_only_uses_new_path`、`failed_reopen_keeps_read_only_state`、`rename_then_get_put_delete`、`set_path_rejects_missing_path`、`set_path_on_closed_file_is_rejected`；FFI 用例（`ffi_bfile.rs`）：`set_path_then_set_read_only_via_ffi`、`set_path_error_codes_via_ffi`（NULL → `GN_E_ILLEGAL_ARG`、不存在 → `GN_E_IO`、closed → `GN_E_CLOSED`）。

## 7. 端到端前后对比

fixture：`%TEMP%\e2e-db4\on`（project `proj1`，`WinHelloCPP.exe`，native 写入，磁盘上只有 `db.1.gbf`/`db.2.gbf`）复制到 `%TEMP%\e2e-rename\on` 后执行：

```
analyzeHeadless.bat <dir>\on proj1 -process WinHelloCPP.exe -noanalysis ^
  -scriptPath docs\programdb\tools -postScript ExportStateScript.java <dir>\state.json
GHIDRA_HEADLESS_JAVA_OPTIONS="-Dghidra.db.nativeBuffers.enabled=true -Dghidra.db.nativeBufferMgr.enabled=true --enable-native-access=ALL-UNNAMED"
```

| | 修复前（`reopenprobe2.log`） | 修复后（`%TEMP%\e2e-rename\run.log`） |
| --- | --- | --- |
| 退出码 | 非 0（`Error during analysis`） | `EXIT=0` |
| `os error 2` | 1 条（`ERROR /WinHelloCPP.exe …`） | 0 条 |
| `Native delete failed` | 1 条（`File is read-only`） | 0 条 |
| 保存结果 | `db.3.gbf` 被删，项目停留旧版本 | `db.3.gbf` = 2195456 B 落盘（`db.1.gbf` 作为旧版本被清理） |
| 导出 | 失败前未完成 | `EXPORT_DONE`；与 golden `e2e-db4\on\state.json` 对拍 `RESULT: PASS`（7/7：program/functions/symbols/instructions/references/dataTypes/definedData） |
| native 活性 | `nativeBuffers downcalls=874` | `nativeBuffers downcalls=891`（多出的 downcall 即 `gn_bfile_set_path`），`L0 native buffers ACTIVE … abi=0x10000` |

修复后日志关键行：

```
50: INFO  L0 native buffers ACTIVE dll=D:\prog\github\ghidra\Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll abi=0x10000
63: INFO  ExportStateScript.java> EXPORT_DONE C:\Users\qiang\AppData\Local\Temp\e2e-rename\state.json
72: [L0] nativeBuffers downcalls=891
```

## 8. ABI 版本与兼容性取舍

`GN_ABI_VERSION` 保持 `0x00010000`（`native/ghidra-native/src/lib.rs:25`）。理由：这是**纯新增**入口（草案 §5：主版本变化才是破坏性变更），并且 Java 侧是**可选绑定**——旧 DLL 没有 `gn_bfile_set_path` 时 `renameFile` 仅降级该实例到 Java 平面，不会让整个 native 后端失效，也不会让应用失败。若把版本升次版本，反而需要所有消费方同时理解"次版本可以忽略"，而当前门面只校验主版本。

## 9. 遗留 / 有意不做

- 未改 `ChangeMapFile` / `saveChangeFile` 的磁盘改名（§5.5）：它们属 change-map 平面，始终由 Java 实现持有。
- 未给 `LocalBufferFile.clone` / `peek` / `poke` 增加路径相关行为：它们按传入路径即时打开，不持有跨调用路径。
- 头文件与草案的注释保持英文/中文各自风格，未同步改写既有章节号。