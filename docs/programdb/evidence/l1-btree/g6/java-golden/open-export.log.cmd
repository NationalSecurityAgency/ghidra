@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1btree\build\l1-btree-g6\java-golden\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1btree\Ghidra\Framework\DB\ghidra_scripts;D:\prog\github\ghidra-l1btree\docs\programdb\tools" "-process" "WinHelloCPP.exe" "-postScript" "B1OpenCycleScript.java" "-expectNative" "false" "-expectNativeTable" "false" "-postScript" "ExportStateScript.java" "-jsonOut" "D:\prog\github\ghidra-l1btree\docs\programdb\evidence\l1-btree\g6\java-golden\state.json"
exit /b %errorlevel%
