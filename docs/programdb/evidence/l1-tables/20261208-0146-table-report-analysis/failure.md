# 20261208-0146 运行失败记录

探针第一次调用失败，留证不删：

- 语料路径未加引号：`-import C:\Program Files\Notepad++\notepad++.exe` → `InvalidInputException: C:\Program is not a valid directory or file`
- 修法：脚本里对含空格的参数统一加引号（见 `docs/programdb/tools/run-l1-table-report.ps1`）。

`headless.log` 为当次完整输出。