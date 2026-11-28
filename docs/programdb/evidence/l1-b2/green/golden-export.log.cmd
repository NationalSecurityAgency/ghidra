@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1b2\build\b2-g5\prepared\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1b2\docs\programdb\tools" "-process" "WinHelloCPP.exe" "-postScript" "ExportStateScript.java" "-jsonOut" "D:\prog\github\ghidra-l1b2\docs\programdb\evidence\l1-b2\green\golden-state.json"
exit /b %errorlevel%
