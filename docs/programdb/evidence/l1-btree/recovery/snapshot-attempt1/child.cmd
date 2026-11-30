@echo off
call "D:\prog\github\ghidra\Ghidra\RuntimeScripts\support\analyzeHeadless.bat" "D:\prog\github\ghidra-l1btree\docs\programdb\evidence\l1-btree\recovery\snapshot-attempt1\project" "proj1" "-noanalysis" "-scriptPath" "D:\prog\github\ghidra-l1btree\Ghidra\Framework\DB\ghidra_scripts;D:\prog\github\ghidra-l1btree\docs\programdb\tools" "-process" "WinHelloCPP.exe" "-postScript" "B2CrashRecoveryDriver.java" "-runDir" "D:\prog\github\ghidra-l1btree\docs\programdb\evidence\l1-btree\recovery\snapshot-attempt1" "-mode" "snapshot" "-comment" "B2-E1" "-expectNative" "true"
exit /b %errorlevel%
