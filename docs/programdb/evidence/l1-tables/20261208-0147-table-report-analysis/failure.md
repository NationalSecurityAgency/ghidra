# 20261208-0147 运行失败记录

探针第二次调用失败，留证不删：

- 项目目录未预先创建：`ERROR Abort due to error: Directory not found: …\proj-xxxx`
  （`analyzeHeadless` 会打印 "Creating temporary project"，但不建父目录）
- 修法：`New-Item -ItemType Directory -Force -Path $project` 之后再调用。

`headless.log` 为当次完整输出。