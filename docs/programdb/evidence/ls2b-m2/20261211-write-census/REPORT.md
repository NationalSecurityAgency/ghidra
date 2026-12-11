# LS-2b M2 前置量测：Comment History 写路径调用普查（2026-12-11）

分支 `l2/ls2b`，worktree `D:\prog\github\ghidra-l2ls2b`，HEAD `b2ee880579`（含 master 同步合并）。
语料：`C:\Program Files\Notepad++\notepad++.exe`，全新项目 `build\ls2b-m2-probe\project`，
`analyzeHeadless.bat <project> p -import <corpus>`（真实分析路径，未加 `-noanalysis`），
Java 引擎腿（原生关，`GHIDRA_JAVA_OPTIONS=-Xmx4g --enable-native-access=ALL-UNNAMED`）。

## 探针形态

在 `CommentHistoryAdapterV0` 五个方法入口各加一个静态 `AtomicLong` 计数（`createRecord` /
`updateRecord` / `deleteRecords` / `getRecordsByAddress` / `getAllRecords`），另加 `dataLen`
（`createRecord` 的 `data` 形参长度和，null 记 0）。静态块注册 shutdown hook 往 stderr 打印
`LS2B-PROBE ...` 一行。量测后探针已整文件回滚（`git checkout HEAD -- …`），工作区干净；
探针原文见 `RESULT.md` 同附录。`.class` 编入已核（`SoftwareModeling.jar` 内字符串命中）；
首轮 `compileJava` 未打 jar 致假阴性，第二轮 `:SoftwareModeling:jar` 后命中。

## 读数（一轮 import+analysis）

```
LS2B-PROBE create=52563 update=0 delete=0 byAddress=0 all=0 dataLen=0
```

- `createRecord` **52,563** 次——写路径在真实路径上量大可达，与 M1 §0 既有量测
  （56,512 次，`CommentHistoryAdapterV0.createRecord` / `CodeManager.createCommentHistoryRecord`）
  同量级；
- `updateRecord` / `deleteRecords` / `getRecordsByAddress` / `getAllRecords` **均为 0**；
- `dataLen=0`：删除型 diff 主导。`CodeManager.addCommentHistoryRecord`（:3405–3411）调
  `createCommentHistoryRecord(addr, type, comment, "")`（旧注释→空），`StringDiffUtils.getLineDiffs`
  的删除路径产出 `textDeleted`（`text=null`，探针记 0）。此项单列、不入裁定。

运行日志尾行：`Total Time 214 secs`、`Analysis succeeded`、`Save succeeded`、exit 0
（全文 `probe-run.log` 在本机 `build\ls2b-m2-probe\probe-run.log`，按仓内 `.gitignore` 的
`*.log` 口径不入库；证据以 `LS2B-PROBE` 原文行与本报告摘录为准）。

## 裁定（先量后做，沿 DA104/DA105 口径）

写面只有 `createRecord → putRecord` 一条路在真实负载下被调用（52,563 次/轮），`update`/`delete`
在 import+analysis 路径上为 0。M2 若立项，范围只能是 `createRecord` 的 CH 行编解码归内核
（表有 StringField 两列、diff 文本可为 null），不做 update/delete 面。

与 LS-4 M3「写留 Java 仅初始化期」的口径不同：CH 的写发生在分析期（plate/eol/pre 注释写入，
`CodeManager.createCommentHistoryRecord` :3256–3278 逐 `StringDiff` 调 `historyAdapter.createRecord`），
不是仅初始化期。故 M2 立项时须单独论证 `putRecord` 在写路径上的占比收益再做；本轮只落量测与裁定，
不动产品代码。
