@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1btree\build\l1-btree-recovery\self-test-work\prepared\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1btree\Ghidra\Framework\DB\ghidra_scripts;D:\prog\github\ghidra-l1btree\docs\programdb\tools" "-process" "WinHelloCPP.exe" "-postScript" "ExportStateScript.java" "-jsonOut" "D:\prog\github\ghidra-l1btree\build\l1-btree-recovery\evidence\self-test\golden-state.json"
exit /b %errorlevel%
