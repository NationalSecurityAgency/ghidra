# validate-replay.ps1 — Stage 0 G3 replay harness
#
# Given a captured session (stdin-<stamp>.bin + stdout-<stamp>.bin), run a candidate
# decompiler backend with the recorded stdin and verify its stdout is byte-identical
# to the recorded golden. Establishes the baseline that the future Rust backend must match.
#
# Usage:
#   .\validate-replay.ps1 -Backend 'D:\...\decompile.exe' -CaptureDir "$env:TEMP\cp-stage0-captures"
#   .\validate-replay.ps1 -Backend <rust-backend.exe> -CaptureDir <dir> -Session <stamp>
#   .\validate-replay.ps1 -CaptureDir <dir> -List        # list available sessions
#
# No -Backend => defaults to the real C++ decompile.exe (baseline self-check).

param(
    [string]$Backend = '',
    [Parameter(Mandatory=$true)][string]$CaptureDir,
    [string]$Session = '',
    [int]$TimeoutMs = 90000,
    [switch]$List
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $CaptureDir)) {
    Write-Error "capture dir not found: $CaptureDir"
}

$ins = Get-ChildItem -LiteralPath $CaptureDir -Filter 'stdin-*.bin' | Sort-Object Name
$outs = Get-ChildItem -LiteralPath $CaptureDir -Filter 'stdout-*.bin' | Sort-Object Name

if ($List) {
    "Available sessions ($($ins.Count) stdin / $($outs.Count) stdout):"
    foreach ($f in $ins) {
        $stamp = $f.BaseName -replace '^stdin-',''
        $g = Join-Path $CaptureDir "stdout-$stamp.bin"
        $gs = if (Test-Path -LiteralPath $g) { (Get-Item -LiteralPath $g).Length } else { 'MISSING' }
        "$stamp  stdin=$($f.Length)  stdout=$gs"
    }
    return
}

if ($Backend -eq '') {
    $Backend = 'D:\prog\github\ghidra\Ghidra\Features\Decompiler\build\os\win_x86_64\decompile.exe'
}
if (-not (Test-Path -LiteralPath $Backend)) { Write-Error "backend not found: $Backend" }

if ($Session -ne '') { $ins = $ins | Where-Object { $_.BaseName -eq "stdin-$Session" } }
if ($ins.Count -eq 0) { Write-Error "no sessions selected" }

$pass = 0; $fail = 0; $timeouts = 0; $knownNd = 0
$tmpPrefix = "cp-replay-$([System.Guid]::NewGuid().ToString('N').Substring(0,8))"
$knownNondeterministic = @('1795512574121')  # C++ backend itself varies; see golden-manifest.json

foreach ($f in $ins) {
    $stamp = $f.BaseName -replace '^stdin-',''
    $gold = Join-Path $CaptureDir "stdout-$stamp.bin"
    if (-not (Test-Path -LiteralPath $gold)) { "SKIP $stamp (no golden stdout)"; continue }
    $rp = Join-Path $env:TEMP "$tmpPrefix-$stamp.out"
    $re = Join-Path $env:TEMP "$tmpPrefix-$stamp.err"
    if (Test-Path -LiteralPath $rp) { Remove-Item -LiteralPath $rp -Force }
    if (Test-Path -LiteralPath $re) { Remove-Item -LiteralPath $re -Force }

    try {
        $p = Start-Process -FilePath $Backend -RedirectStandardInput $f.FullName `
             -RedirectStandardOutput $rp -RedirectStandardError $re -PassThru -NoNewWindow
        if (-not $p.WaitForExit($TimeoutMs)) {
            $p.Kill(); $p.WaitForExit(5000) | Out-Null
            "TIMEOUT $stamp (killed)"; $timeouts++; continue
        }
        $gh = (Get-FileHash -LiteralPath $gold -Algorithm SHA256).Hash
        $rh = (Get-FileHash -LiteralPath $rp -Algorithm SHA256).Hash
        $gl = (Get-Item -LiteralPath $gold).Length
        $rl = (Get-Item -LiteralPath $rp).Length
        if ($gh -eq $rh -and $gl -eq $rl) {
            "PASS $stamp  ($rl bytes)"; $pass++
        } elseif ($knownNondeterministic -contains $stamp) {
            "KNOWN-ND $stamp  gold=$gl got=$rl (C++ backend nondeterministic; see golden-manifest.json)"; $knownNd++
        } else {
            "FAIL $stamp  gold=$gl/$gh  got=$rl/$rh  stderr=$((Get-Item -LiteralPath $re).Length)B"; $fail++
        }
    } catch {
        "ERROR $stamp : $($_.Exception.Message)"; $fail++
    }
}

"--- summary: PASS=$pass KNOWN-ND=$knownNd FAIL=$fail TIMEOUT=$timeouts TOTAL=$($ins.Count) ---"
if ($fail -gt 0 -or $timeouts -gt 0) { exit 1 }
