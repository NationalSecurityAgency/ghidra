# 本次运行作废（不是等价证据）

`summary.txt` 里的 `verdict=PASS` **无效**，请勿引用为 `LS-2` 的 ON/OFF 等价证据。

## 为什么

| 检查项 | 实测 |
| --- | --- |
| native 腿日志里的 `ACTIVE` 行 | **0** |
| native 腿日志里的 `build-id resource` 警告 | **211** |
| java 腿日志里的 `ACTIVE` 行 | 0 |

`-Dghidra.db.native*.enabled=true` 只是「允许用」，真正启用还要 `NativeTableStorage`
通过 `verifyBuildId`（`Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java:687`：
`if (dll == null || !verifyBuildId(dll)) { return null; }`）。当时 `DB.jar` 不在
classpath 里带与 DLL 一致的 build-id 资源，于是**每一条** native 开关都被静默关掉：
只留 WARN，退出码仍是 0。两腿实际都在 java 引擎上跑，摘要当然逐表相同。

## 现在怎么挡

`docs/programdb/tools/run-l2-baseline-pair.ps1` 加了活性自检：

- 跑之前：`DB.jar` 内的 `ghidra_native_build.properties` 必须带
  `ghidra.native.kernel.sha256`，且与磁盘上 DLL 的 SHA256 相等，否则直接失败；
- 跑之后：native 腿日志必须出现 `L1 native table ACTIVE ... abi=0x10001`，
  且 `build-id` 警告与 `falling back` 均为 0；java 腿必须一条 `ACTIVE` 都没有。

带活性自检后 npp 的通过样例见 `../20261209-2354/`（`native table ACTIVE=1`、
`abi_ok=True`、6/6 表 `SAME`）。

## 想要这份 shell32 结论怎么办

修好 build-id 之后重跑一次，不要拿本目录的摘要下结论。
