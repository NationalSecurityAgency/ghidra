@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1b2\docs\programdb\evidence\l1-b2\green\b-write-attempt1\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1b2\docs\programdb\tools" "-process" "WinHelloCPP.exe" "-postScript" "B2CrashRecoveryDriver.java" "-runDir" "D:\prog\github\ghidra-l1b2\docs\programdb\evidence\l1-b2\green\b-write-attempt1" "-mode" "ab-write" "-comment" "B2-E1" "-expectNative" "true" "-slot" "B"
exit /b %errorlevel%
