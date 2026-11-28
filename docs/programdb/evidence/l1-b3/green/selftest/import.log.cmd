@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1b3\build\b3-gate\prepared\project" "proj1" "-scriptPath" "D:\prog\github\ghidra-l1b3\Ghidra\Framework\DB\ghidra_scripts;D:\prog\github\ghidra-l1b3\docs\programdb\tools" "-import" "D:\prog\github\ghidra\GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe"
exit /b %errorlevel%
