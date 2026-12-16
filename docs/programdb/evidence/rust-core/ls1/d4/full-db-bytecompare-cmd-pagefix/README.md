# LS-1 D4 cmd.exe 语料：内核页差修复后回归复跑

- 目的：内核 `engine.rs` 变长 B-tree 更新路径修复后的 cmd.exe 语料回归（两腿等长、行级内容口径不变）。
- 命令：`run-ls1-d4-bytecompare.ps1 -Corpus 'C:\Windows\System32\cmd.exe' -EvidenceDir ...\full-db-bytecompare-cmd-pagefix -WorkDir build\ls1-d4-bytecompare-cmd-pagefix -Workload MemD4Workload.java -Dbdump native\ghidra-native\build\rust-target\release\dbdump.exe`（`run.log`，`exit 1` 为预期内容 DIFF）；db.2 digest 用 `logs\c3-impl-digestcompare-db2.ps1`；mask-check db.1 / db.2（`-Tag db2`，`-Limit 20000`）。
- 读数：`bytecompare.txt` `RESULT: DIFF identical=5 differing=5`；db.1 **2457600 = 2457600**、db.2 **2473984 = 2473984**；`digestcompare.txt` 101 行/腿 `differingDigestLines=9`、`digestcompare-db2.txt` 98 行/腿 `9 DIFF`；`mask-check.txt`/`mask-check-db2.txt` 均 `RESULT: MASKED-IDENTICAL tables=7 unmaskedRows=0 lenDiff=0`。
- 与 C2g 证据（`../full-db-bytecompare-c2g/`）同口径（尺寸相等、9 表已知随机字段 DIFF、mask PASS）；sha 不同来自每次运行的随机 fileId/墙钟。
