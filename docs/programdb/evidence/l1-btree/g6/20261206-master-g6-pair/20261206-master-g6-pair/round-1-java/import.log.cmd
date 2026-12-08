@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra\build\l1-btree-g6\round-1-java\project" "proj1" "-scriptPath" "D:\prog\github\ghidra\Ghidra\Framework\DB\ghidra_scripts;D:\prog\github\ghidra\docs\programdb\tools" "-import" "C:\Program Files\Notepad++\notepad++.exe" "-processor" "x86:LE:64:default" "-postScript" "B1OpenCycleScript.java" "-expectNative" "false" "-expectNativeTable" "false" "-importPhase" "true"
exit /b %errorlevel%
