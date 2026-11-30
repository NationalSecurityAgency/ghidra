@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1btree\docs\programdb\evidence\l1-btree\recovery\source-switch-attempt1\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1btree\Ghidra\Framework\DB\ghidra_scripts;D:\prog\github\ghidra-l1btree\docs\programdb\tools" "-process" "WinHelloCPP.exe" "-postScript" "ExportStateScript.java" "-jsonOut" "D:\prog\github\ghidra-l1btree\docs\programdb\evidence\l1-btree\recovery\source-switch-attempt1\verify\state.json"
exit /b %errorlevel%
