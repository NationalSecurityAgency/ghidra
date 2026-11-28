@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1b2\docs\programdb\evidence\l1-b2\green\green-mutation\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1b2\docs\programdb\tools" "-postScript" "B2CrashRecoveryDriver.java" "-runDir" "D:\prog\github\ghidra-l1b2\docs\programdb\evidence\l1-b2\green\green-mutation" "-mode" "snapshot" "-comment" "B2-E1" "-expectNative" "true"
exit /b %errorlevel%
