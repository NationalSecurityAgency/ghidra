@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1b2\docs\programdb\evidence\l1-b2\green\change-data-attempt1\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1b2\docs\programdb\tools" "-process" "WinHelloCPP.exe" "-postScript" "ExportStateScript.java" "-jsonOut" "D:\prog\github\ghidra-l1b2\docs\programdb\evidence\l1-b2\green\change-data-attempt1\verify\state.json"
exit /b %errorlevel%
