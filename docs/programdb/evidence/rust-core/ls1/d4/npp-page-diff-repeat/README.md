# LS-1 D4 notepad++.exe 页差修复后确定性复跑

- 命令同 `../npp-page-diff/README.md`，仅换 `-WorkDir build\ls1-d4-bytecompare-npp-page-diff-repeat -EvidenceDir ...\npp-page-diff-repeat`（`run.log` 为本次输出；`exit 1` 为预期内容 DIFF）。
- 读数：`bytecompare.txt` `RESULT: DIFF identical=5 differing=5`；db.1 **20267008 = 20267008**、db.2 **20283392 = 20283392**（两腿等长，确定性）；`digestcompare.txt` 103 行/腿 `differingDigestLines=9`。
- 证据：`README.md`、`bytecompare.txt`、`digestcompare.txt`、`dbdump-{false,true}.txt`、`{false,true}-import.txt`、`{false,true}-mutate.txt`、`rawall-{false,true}-*.txt`、`run.log`。
