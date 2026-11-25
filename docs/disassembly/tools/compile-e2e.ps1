$ErrorActionPreference = 'Stop'
$src = 'D:\prog\github\ghidra'
$jdk = 'C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot\bin'

# Build classpath: all module build/classes/java/main dirs + all jars
$classDirs = Get-ChildItem -Path "$src\Ghidra" -Recurse -Directory -Filter 'java' -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -like '*\build\classes\java\main' } |
    ForEach-Object { $_.FullName }
$jars = @()
$jars += Get-ChildItem -Path "$src\Ghidra" -Recurse -File -Filter '*.jar' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }
$jars += Get-ChildItem -Path "$src\dependencies\flatRepo" -File -Filter '*.jar' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }
$cp = ($classDirs + $jars) -join ';'

$out = "$env:TEMP\e2e-compile-check"
New-Item -ItemType Directory -Force -Path $out | Out-Null

$backend = "$src\docs\disassembly\tools\ghidra\app\plugin\processors\sleigh\FfiDisassemblerBackend.java"
$hook = "$src\docs\disassembly\tools\DisasmOracleCaptureScript.java"

Write-Host "Classpath entries: $($classDirs.Count) dirs + $($jars.Count) jars"
& "$jdk\javac.exe" -proc:none -encoding UTF-8 -d $out -cp $cp $backend $hook 2>&1
Write-Host "JAVAC_EXIT=$LASTEXITCODE"
