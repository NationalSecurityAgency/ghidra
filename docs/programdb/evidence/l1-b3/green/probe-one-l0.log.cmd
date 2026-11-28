@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1b3\build\b3-gate\prepared\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1b3\Ghidra\Framework\DB\ghidra_scripts;D:\prog\github\ghidra-l1b3\docs\programdb\tools" "-process" "WinHelloCPP.exe" "-postScript" "B3VersionedProgramDriver.java" "-mode" "probe-one" "-store" "D:\prog\github\ghidra-l1b3\build\b3-gate\store-b3gate-20261129002248-1df8c72e" "-version" "1"
exit /b %errorlevel%
