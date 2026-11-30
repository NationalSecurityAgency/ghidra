@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1btree\build\l1-btree-programdb\native-run-1\project" "proj1" "-scriptPath" "D:\prog\github\ghidra-l1btree\Ghidra\Framework\DB\ghidra_scripts;D:\prog\github\ghidra-l1btree\docs\programdb\tools" "-import" "D:\prog\github\ghidra\GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe" "-processor" "x86:LE:32:default" "-postScript" "B1OpenCycleScript.java" "-expectNative" "true" "-expectNativeTable" "true" "-importPhase" "true"
exit /b %errorlevel%
