@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1b2\docs\programdb\evidence\l1-b2\green\red-mutation\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1b2\docs\programdb\tools" "-postScript" "B2CrashRecoveryDriver.java" "-runDir" "D:\prog\github\ghidra-l1b2\docs\programdb\evidence\l1-b2\green\red-mutation" "-mode" "snapshot" "-comment" "B2-RED" "-expectNative" "true"
exit /b %errorlevel%
