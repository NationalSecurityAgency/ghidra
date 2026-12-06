@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1btree\build\l1-btree-recovery\self-test-work\prepared\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1btree\Ghidra\Framework\DB\ghidra_scripts;D:\prog\github\ghidra-l1btree\docs\programdb\tools" "-process" "WinHelloCPP.exe" "-postScript" "B2CrashRecoveryDriver.java" "-runDir" "D:\prog\github\ghidra-l1btree\build\l1-btree-recovery\evidence\self-test" "-mode" "prepare" "-comment" "B2-PREPARED-v2" "-expectNative" "true" "-commit" "v2"
exit /b %errorlevel%
