# capture-golden.ps1 — disassembly oracle golden/candidate capture (skeleton)
#
# Launches Ghidra headless twice with the same sample set:
#   1. FFI disabled -> Java baseline golden (backend=java, recordKind=golden)
#   2. FFI enabled  -> native candidate (backend=ffi,  recordKind=candidate)
#
# The JSON export hook is a GhidraScript / test-class hook that does NOT yet
# exist; see docs/disassembly/tools/README.md. This script therefore specifies
# the command lines, parameters and output-directory convention only. The
# -HookReady switch is the explicit gate: without it the script prints the
# intended commands and exits without touching Ghidra.
#
# Source anchors:
#   - FFI flags / archList ........ docs/disassembly/design/oracle-schema.md:218,225
#   - headless + postScript ....... docs/stage0/tools/golden-manifest.json:25 (Stage0DecompileTrigger.java)
#   - analyzeHeadless location .... Ghidra/support/analyzeHeadless (standard install layout)
#   - DLL target (DA7) ............ docs/disassembly/impl/cpp-dll/out/ghidra_disasm.dll
#   - over-read 16 / batch 4096 ... oracle-schema.md:220, decision-log.md:66 (DA6)
#   - archId conflict ............. oracle-schema.md:212 / golden-manifest.json:4 / SS8 item 1

param(
    [Parameter(Mandatory=$true)][string]$GhidraInstallDir,
    [Parameter(Mandatory=$true)][string]$ProjectDir,
    [Parameter(Mandatory=$true)][string]$ProjectName,
    [string]$ScriptDir = '',
    [string]$HookScriptName = 'DisasmOracleCaptureScript.java',
    [string]$SampleList = '',
    [string]$OutRoot = (Join-Path $PSScriptRoot 'captures'),
    [string]$ArchId = 'x86:LE:32:default',
    [switch]$HookReady,
    [switch]$GoldenOnly,
    [switch]$CandidateOnly
)

$ErrorActionPreference = 'Stop'

$headless = Join-Path $GhidraInstallDir 'support/analyzeHeadless'
if (-not (Test-Path -LiteralPath $headless)) {
    Write-Error "analyzeHeadless not found: $headless"
}

$goldenDir = Join-Path $OutRoot 'golden'
$candidateDir = Join-Path $OutRoot 'candidate'
foreach ($d in @($goldenDir, $candidateDir)) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

# The hook (when implemented) must accept these parameters via analyzeHeadless
# -postScript args. Output file naming convention:
#   <sourceLabel>+<start>+<end>+<bytesSha256[:12]>.json  (oracle-schema.md:214)
# inside the corresponding golden/ or candidate/ directory.
$hookArgs = @("-sampleList", $SampleList, "-archId", $ArchId, "-jsonDir")

function Invoke-Capture {
    param([string]$Mode, [string]$JsonDir)
    $ffiEnabled = if ($Mode -eq 'golden') { 'false' } else { 'true' }
    $psiArgs = @(
        $ProjectDir, $ProjectName,
        '-import', $SampleList,
        '-postScript', $HookScriptName,
        $hookArgs + $JsonDir
    )
    if ($ScriptDir -ne '') { $psiArgs += @('-scriptPath', $ScriptDir) }

    $env:GHIDRA_HEADLESS_JAVA_OPTIONS = "-Dghidra.disassembly.ffiBackend.enabled=$ffiEnabled"
    if ($Mode -eq 'candidate') {
        # DA7: FFM loads docs/disassembly/impl/cpp-dll/out/ghidra_disasm.dll.
        # Native library path is resolved by the Java mount; no separate env var
        # is set here. archList must include $ArchId (oracle-schema.md:225).
        $env:GHIDRA_HEADLESS_JAVA_OPTIONS += " -Dghidra.disassembly.ffiBackend.archList=$ArchId"
    }

    if (-not $HookReady) {
        "DRY-RUN [$Mode] $headless $($psiArgs -join ' ')"
        "       env GHIDRA_HEADLESS_JAVA_OPTIONS=$env:GHIDRA_HEADLESS_JAVA_OPTIONS"
        "       -> JSON output convention: $JsonDir/<sourceLabel>+<start>+<end>+<bytesSha256[:12]>.json"
        return
    }
    & $headless @psiArgs
    if ($LASTEXITCODE -ne 0) { Write-Error "headless $Mode capture failed (exit $LASTEXITCODE)" }
}

if (-not $GoldenOnly)  { Invoke-Capture -Mode 'golden'    -JsonDir $goldenDir }
if (-not $CandidateOnly) { Invoke-Capture -Mode 'candidate' -JsonDir $candidateDir }

if (-not $HookReady) {
    "SKELETON ONLY: capture hook not implemented. Pass -HookReady once DisasmOracleCaptureScript.java lands."
}
