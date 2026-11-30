@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1btree\build\l1-btree-recovery\matrix-work\source-switch-attempt1\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1btree\Ghidra\Framework\DB\ghidra_scripts;D:\prog\github\ghidra-l1btree\docs\programdb\tools" "-postScript" "BTreeRecoveryDriver.java" "-mode" "verify" "-expectedFixedRoot" "138" "-expectedVariableRoot" "143"
exit /b %errorlevel%
