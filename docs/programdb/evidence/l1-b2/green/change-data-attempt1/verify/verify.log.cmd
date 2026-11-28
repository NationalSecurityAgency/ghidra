@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1b2\docs\programdb\evidence\l1-b2\green\change-data-attempt1\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1b2\docs\programdb\tools" "-postScript" "B2CrashRecoveryDriver.java" "-runDir" "D:\prog\github\ghidra-l1b2\docs\programdb\evidence\l1-b2\green\change-data-attempt1\verify" "-mode" "verify" "-expectNative" "true" "-expectRecovery" "true" "-expectedVersion" "2" "-comment" "B2-E1"
exit /b %errorlevel%
