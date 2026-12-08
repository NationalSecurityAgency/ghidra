<#
.SYNOPSIS
  Import one corpus file twice (once per storage engine) with the composite datatype
  creation hook enabled, and keep only the DTM-CREATE lines.

.DESCRIPTION
  The hook lives in DataTypeManagerDB.createStructure and is activated by the system
  property ghidra.dtm.trace.  It prints, in creation order, the record key the store
  handed out, the type name, its category id, and the immediate caller.  Comparing the
  two sequences answers "do the engines see the same creation order?" without touching
  any product semantics.

  Everything is a throw-away project under build/; only the filtered trace lands in the
  evidence directory.

.EXAMPLE
  ./run-dtm-creation-trace.ps1
  ./run-dtm-creation-trace.ps1 -Corpus D:\prog\github\ghidra\build\corpus\shell32.dll
#>
[CmdletBinding()]
param(
    [string]$Corpus = 'C:\Windows\System32\shell32.dll',
    [string]$Repo = 'D:\prog\github\ghidra',
    [string]$Evidence = 'D:\prog\github\ghidra\docs\programdb\evidence\l2-baseline\20261208-2145-dtm-trace'
)

$ErrorActionPreference = 'Stop'

$headless = Join-Path $Repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$dll = Join-Path $Repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$work = Join-Path $Repo 'build\l2-baseline\dtmtrace'

foreach ($p in @($headless, $dll, $Corpus)) {
    if (-not (Test-Path -LiteralPath $p)) { throw "missing: $p" }
}
New-Item -ItemType Directory -Force -Path $Evidence, $work | Out-Null

$engineBase = @{
    java   = '-Xmx4g --enable-native-access=ALL-UNNAMED'
    native = ("-Xmx4g -Dghidra.db.nativeBufferMgr.dll={0} -Dghidra.native.kernel.dll={0} " +
        "--enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true " +
        "-Dghidra.db.nativeManaged.enabled=true -Dghidra.db.nativeTable.enabled=true " +
        "-Dghidra.db.nativeMem.enabled=true") -f $dll
}

foreach ($engine in @('java', 'native')) {
    $projectName = 'proj-' + $engine
    $project = Join-Path $work $projectName
    if (Test-Path -LiteralPath $project) { Remove-Item -LiteralPath $project -Recurse -Force }
    $traceFile = Join-Path $work ('dtm-trace-' + $engine + '.txt')
    if (Test-Path -LiteralPath $traceFile) { Remove-Item -LiteralPath $traceFile -Force }
    $engineOptions = $engineBase[$engine] + ' -Dghidra.dtm.trace="' + $traceFile + '"'
    $log = Join-Path $work ("import-" + $engine + ".txt")
    $env:GHIDRA_JAVA_OPTIONS = $engineOptions
    Write-Host ("== import (" + $engine + ", -noanalysis, dtm trace)")
    $argList = @($work, $projectName, '-import', $Corpus, '-noanalysis')
    $eap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $headless @argList *> $log
    $code = $LASTEXITCODE
    $ErrorActionPreference = $eap
    $env:GHIDRA_JAVA_OPTIONS = ''
    if ($code -ne 0) { throw ("headless failed for " + $engine + " (exit " + $code + ") see " + $log) }

    $filtered = Join-Path $Evidence ("dtm-creation-" + $engine + ".txt")
    if (-not (Test-Path -LiteralPath $traceFile)) {
        throw ("no trace file written for " + $engine + " (" + $traceFile + ")")
    }
    Get-Content -LiteralPath $traceFile |
        Where-Object { $_ -like 'DTM-CREATE *' } | Set-Content -LiteralPath $filtered -Encoding utf8
    $n = (Get-Content -LiteralPath $filtered).Count
    Write-Host ("   " + $n + " creations -> " + $filtered)
}

$javaFile = Join-Path $Evidence 'dtm-creation-java.txt'
$nativeFile = Join-Path $Evidence 'dtm-creation-native.txt'
$java = Get-Content -LiteralPath $javaFile
$native = Get-Content -LiteralPath $nativeFile
Write-Host ''
Write-Host ('java   lines: ' + $java.Count)
Write-Host ('native lines: ' + $native.Count)

$javaLen = ($java | ForEach-Object { ($_ -split 'cat=')[0] }).Count
Write-Host ''
Write-Host 'first divergence (name sequence):'
$limit = [Math]::Min($java.Count, $native.Count)
$first = -1
for ($i = 0; $i -lt $limit; $i++) {
    if ($java[$i] -ne $native[$i]) { $first = $i; break }
}
if ($first -lt 0) {
    Write-Host '  none - identical creation sequence'
}
else {
    Write-Host ('  index ' + $first)
    Write-Host ('  java  : ' + $java[$first])
    Write-Host ('  native: ' + $native[$first])
}
