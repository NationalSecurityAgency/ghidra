@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1b2\build\b2-g5\prepared\project" "proj1" "-scriptPath" "D:\prog\github\ghidra-l1b2\docs\programdb\tools" "-import" "D:\prog\github\ghidra\GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe" "-commit" "v1"
exit /b %errorlevel%
