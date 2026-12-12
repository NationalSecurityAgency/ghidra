param(
    [string]$Repo = 'D:\prog\github\ghidra',
    [string[]]$Tags = @('off-1', 'off-2', 'on-1', 'on-2')
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Repo).Path
$evidence = Join-Path $repo 'docs\programdb\evidence\ls3-t2-phase4-closeout\20261212-digest-repro'
$headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$scriptPath = $evidence
$utf8 = [Text.UTF8Encoding]::new($false)

foreach ($tag in $Tags) {
    $projectDir = Join-Path $evidence ('build\proj-{0}' -f $tag)
    if (-not (Test-Path -LiteralPath $projectDir)) {
        "SKIP $tag (missing $projectDir)"
        continue
    }
    $argLine = @(
        ('"{0}"' -f $projectDir), 'p',
        '-process', 'WinHelloCPP.exe',
        '-noanalysis',
        '-readOnly',
        '-scriptPath', ('"{0}"' -f $scriptPath),
        '-postScript', ('SymbolsDump.java {0}' -f $tag)
    ) -join ' '
    $saved = $env:GHIDRA_JAVA_OPTIONS
    $env:GHIDRA_JAVA_OPTIONS = "-Ddump.dir=$evidence"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ErrorActionPreference = 'Continue'
    $out = & cmd.exe /d /s /c "`"$headless`" $argLine"
    $exit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    $sw.Stop()
    if ($null -eq $saved) { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
    else { $env:GHIDRA_JAVA_OPTIONS = $saved }
    $log = Join-Path $evidence ('dump-{0}.log' -f $tag)
    [IO.File]::WriteAllText($log, (($out -join "`r`n") + "`r`n"), $utf8)
    "DUMP tag=$tag exit=$exit wallSeconds=$([Math]::Round($sw.Elapsed.TotalSeconds,1))"
    foreach ($line in $out) {
        if ($line -match 'DUMP ') { "  " + ($line -replace '^.*(DUMP )', '$1') }
        if ($line -match 'SCRIPT ERROR') { "  " + $line }
    }
}
