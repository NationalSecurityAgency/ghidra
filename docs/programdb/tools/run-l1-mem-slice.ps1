param(
    [string]$Worktree = 'D:\prog\github\ghidra-l1mem',
    [string]$MainRepo = 'D:\prog\github\ghidra',
    [string]$Corpus = 'C:\Program Files\Notepad++\notepad++.exe',
    [string]$Evidence = ''
)

# Memory slice oracle gate (L1/M1): import one real program twice, once with the native
# memory switch off and once with it on, and require the two block-level exports to be equal.
#
# The two runs differ in exactly one setting, -Dghidra.db.nativeMem.enabled.  The native
# buffer manager switches are on in BOTH runs, so the database backend is the same and the
# memory switch is the only variable.  The switch-on run additionally has to report that the
# kernel really served reads; a switch-on run that reports zero served reads has proven
# nothing and fails the gate.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Worktree).Path
$main = (Resolve-Path $MainRepo).Path
if (-not $Evidence) {
    $Evidence = Join-Path $repo 'docs\programdb\evidence\l1-mem\20261207-mem-slice-oracle'
}
$Evidence = [IO.Path]::GetFullPath($Evidence)
if (Test-Path $Evidence) { Remove-Item -Recurse -Force $Evidence }
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null

$build = Join-Path $repo 'build\l1-mem-slice'
$headless = Join-Path $main 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$scripts = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
$wtJar = Join-Path $repo 'Ghidra\Framework\DB\build\libs\DB.jar'
$wtModelingJar = Join-Path $repo 'Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar'
$wtDll = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$mainJar = Join-Path $main 'Ghidra\Framework\DB\build\libs\DB.jar'
$mainModelingJar = Join-Path $main 'Ghidra\Framework\SoftwareModeling\build\libs\SoftwareModeling.jar'
$mainDll = Join-Path $main 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$backup = Join-Path $build 'runtime-backup'
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Write-Text([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, $utf8)
}

function Invoke-Logged([string]$Log, [string]$Exe, [string[]]$Arguments, [string]$WorkDir = $repo) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Exe
    $info.Arguments = ($Arguments -join ' ')
    $info.WorkingDirectory = $WorkDir
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($info)
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $text = $stdoutTask.Result + $stderrTask.Result
    Write-Text $Log $text
    if ($process.ExitCode -ne 0) { throw "command failed exit=$($process.ExitCode): $Exe log=$Log" }
    return $text
}

# ---------------------------------------------------------------- provenance

$head = (& git -C $repo rev-parse HEAD).Trim()
$branch = (& git -C $repo branch --show-current).Trim()
$corpusItem = Get-Item -LiteralPath $Corpus
$corpusHash = (Get-FileHash -LiteralPath $Corpus -Algorithm SHA256).Hash
$runtime = @()
foreach ($file in @($wtJar, $wtModelingJar, $wtDll)) {
    $item = Get-Item -LiteralPath $file
    $runtime += [pscustomobject]@{
        path = $item.FullName
        length = $item.Length
        sha256 = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    }
}
Write-Text (Join-Path $Evidence 'gate-command.txt') ''
[pscustomobject]@{
    schemaVersion = 1
    generatedAtUtc = [DateTime]::UtcNow.ToString('o')
    worktree = $repo
    branch = $branch
    head = $head
    corpus = [pscustomobject]@{
        path = $corpusItem.FullName
        length = $corpusItem.Length
        sha256 = $corpusHash
    }
    runtime = $runtime
} | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 (Join-Path $Evidence 'source-hashes.json')

# ---------------------------------------------------------------- runtime swap

if (-not (Test-Path $wtJar)) { throw "DB.jar missing: $wtJar" }
if (-not (Test-Path $wtModelingJar)) { throw "SoftwareModeling.jar missing: $wtModelingJar" }
if (-not (Test-Path $wtDll)) { throw "native DLL missing: $wtDll" }
if (Test-Path $backup) { Remove-Item -Recurse -Force $backup }
New-Item -ItemType Directory -Force -Path $backup | Out-Null
foreach ($pair in @(
        @{ Source = $mainJar; Backup = (Join-Path $backup 'DB.jar') },
        @{ Source = $mainModelingJar; Backup = (Join-Path $backup 'SoftwareModeling.jar') },
        @{ Source = $mainDll; Backup = (Join-Path $backup 'ghidra_native.dll') }
    )) {
    Copy-Item -LiteralPath $pair.Source -Destination $pair.Backup -Force
}

function Restore-Runtime {
    foreach ($pair in @(
            @{ Target = $mainJar; Backup = (Join-Path $backup 'DB.jar') },
            @{ Target = $mainModelingJar; Backup = (Join-Path $backup 'SoftwareModeling.jar') },
            @{ Target = $mainDll; Backup = (Join-Path $backup 'ghidra_native.dll') }
        )) {
        Copy-Item -LiteralPath $pair.Backup -Destination $pair.Target -Force
        if ((Get-FileHash -LiteralPath $pair.Backup).Hash -ne
            (Get-FileHash -LiteralPath $pair.Target).Hash) {
            throw "runtime restore mismatch: $($pair.Target)"
        }
    }
}

$common = "-Xmx2g -Dghidra.db.nativeBufferMgr.dll=$mainDll -Dghidra.native.kernel.dll=$mainDll " +
    "--enable-native-access=ALL-UNNAMED -Dghidra.db.nativeBufferMgr.enabled=true " +
    "-Dghidra.db.nativeManaged.enabled=true"
$oldOptions = $env:GHIDRA_JAVA_OPTIONS
$hadOptions = Test-Path Env:\GHIDRA_JAVA_OPTIONS
$summary = [ordered]@{}
try {
    # Self-copy guard: when Worktree == MainRepo (single-tree gate) the source and target are
    # the same file and Copy-Item refuses to overwrite a file with itself. Skipping is safe
    # because the bytes are already in place; the runtime swap only exists to inject a
    # worktree's artifacts into a distinct main tree.
    foreach ($pair in @(
            @{ Source = $wtJar; Target = $mainJar },
            @{ Source = $wtModelingJar; Target = $mainModelingJar },
            @{ Source = $wtDll; Target = $mainDll }
        )) {
        if ([IO.Path]::GetFullPath($pair.Source) -ne [IO.Path]::GetFullPath($pair.Target)) {
            Copy-Item -LiteralPath $pair.Source -Destination $pair.Target -Force
        }
    }

    $runs = @()
    $commands = @()
    foreach ($mode in @('off', 'on')) {
        $runDir = Join-Path $Evidence $mode
        if ($mode -eq 'off') {
            $env:GHIDRA_JAVA_OPTIONS = "$common -Dghidra.db.nativeMem.enabled=false"
        }
        else {
            $env:GHIDRA_JAVA_OPTIONS = "$common -Dghidra.db.nativeMem.enabled=true"
        }
        $runDir = Join-Path $build $mode
        Remove-Item -Recurse -Force $runDir -ErrorAction SilentlyContinue
        $project = Join-Path $runDir 'project'
        New-Item -ItemType Directory -Force -Path $project | Out-Null
        $json = Join-Path $Evidence "mem-slice-$mode.json"
        # The repository ignores *.log (.gitignore:83), so the transcripts are written as
        # .txt: they are evidence and have to be committable, not ephemeral.
        $log = Join-Path $Evidence "$mode-run.txt"
        $arguments = @(
            '"' + $project + '"', 'proj1',
            '-import', '"' + $corpusItem.FullName + '"',
            '-noanalysis',
            '-scriptPath', '"' + $scripts + '"',
            '-postScript', 'MemSliceExport.java', '-out', '"' + $json + '"',
            '-deleteProject'
        )
        $cmdFile = Join-Path $runDir 'run.cmd'
        Write-Text $cmdFile ("@echo off`r`ncall `"$headless`" " + ($arguments -join ' ') +
            "`r`nexit /b %errorlevel%`r`n")
        $commandLine = "`"$headless`" " + ($arguments -join ' ')
        $commands += "[$mode] `$env:GHIDRA_JAVA_OPTIONS = '$($env:GHIDRA_JAVA_OPTIONS)'" + "`n"
        $commands += "[$mode] $commandLine" + "`n"
        $text = Invoke-Logged $log 'cmd.exe' @('/d', '/c', "`"$cmdFile`"") $repo

        $done = [regex]::Match($text, 'MEMSLICE_DONE (.+?) (\d+) (\d+)')
        if (-not $done.Success) { throw "missing MEMSLICE_DONE marker in $log" }
        $native = [regex]::Match($text, 'MEMSLICE_NATIVE (\w+) served=(\d+) nativeBytes=(\d+)')
        if (-not $native.Success) { throw "missing MEMSLICE_NATIVE marker in $log" }
        $fallback = [regex]::Match($text, 'MEMSLICE_FALLBACK (\d+)')
        if (-not $fallback.Success) { throw "missing MEMSLICE_FALLBACK marker in $log" }
        $skipped = [regex]::Match($text, 'MEMSLICE_FILEBYTES_SKIPPED (\d+)')
        if (-not $skipped.Success) { throw "missing MEMSLICE_FILEBYTES_SKIPPED marker in $log" }
        if ($text -match 'REPORT SCRIPT ERROR') { throw "script error in $log" }
        $runs += [pscustomobject]@{
            mode = $mode
            switchState = $native.Groups[1].Value
            servedReads = [long]$native.Groups[2].Value
            nativeBytes = [long]$native.Groups[3].Value
            fallbackWarnings = [long]$fallback.Groups[1].Value
            fileBytesSkipped = [long]$skipped.Groups[1].Value
            blocks = [int]$done.Groups[2].Value
            bytes = [long]$done.Groups[3].Value
            json = $json
            done = $done.Value
            fallbackLine = $fallback.Value
        }
    }

    $off = $runs[0]
    $on = $runs[1]
    if ($off.switchState -ne 'off') { throw "switch-off run reported '$($off.switchState)'" }
    if ($on.switchState -ne 'on') { throw "switch-on run reported '$($on.switchState)'" }
    if ($off.servedReads -ne 0) { throw "switch-off run read $($off.servedReads) times through the kernel" }
    if ($on.servedReads -le 0) { throw 'switch-on run never reached the kernel: no proof' }
    if ($on.nativeBytes -le 0) { throw 'switch-on run served no native bytes: no proof' }
    # D7: a release run reports zero memory fallbacks.  The switch-off run never asks the
    # kernel, so it cannot fall back and the requirement applies to the switch-on run only.
    if ($on.fallbackWarnings -ne 0) {
        throw "switch-on run raised $($on.fallbackWarnings) memory fallback warning(s): D7 violated"
    }
    # Coverage must be total, not merely fault-free (l2-slice-memory-design.md SS9.1): a read
    # the kernel does not fully serve falls back to Java without a warning, so fallback == 0
    # alone cannot see partial coverage.  The gate head asserts nativeBytes == bytesRead;
    # fileBytesSkipped is the cross-check that names the expected gap when it is not.
    if ($on.nativeBytes -ne $on.bytes) {
        throw "switch-on run served $($on.nativeBytes) of $($on.bytes) bytes through the kernel: partial coverage (fileBytesSkipped=$($on.fileBytesSkipped))"
    }
    if ($on.fileBytesSkipped -ne 0) {
        throw "switch-on run kept $($on.fileBytesSkipped) read(s) in Java over written file-bytes layers: coverage gap (nativeBytes=$($on.nativeBytes) bytesRead=$($on.bytes))"
    }

    # ------------------------------------------------------------ normalized diff

    function Read-Normalized([string]$Path) {
        $doc = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $blocks = @()
        foreach ($block in $doc.blocks) {
            $sources = @()
            foreach ($source in $block.sources) {
                $sources += [pscustomobject][ordered]@{
                    index = $source.index
                    offset = $source.offset
                    length = $source.length
                    subType = $source.subType
                    first = if ($null -eq $source.first) { $null } else { $source.first.sha256 }
                    last = if ($null -eq $source.last) { $null } else { $source.last.sha256 }
                }
            }
            $blocks += [pscustomobject][ordered]@{
                name = $block.name
                start = $block.start
                length = $block.length
                initialized = $block.initialized
                subType = $block.subType
                readable = $block.readable
                sha256 = $block.sha256
                head = if ($null -eq $block.head) { $null } else { $block.head.sha256 }
                tail = if ($null -eq $block.tail) { $null } else { $block.tail.sha256 }
                sources = $sources
            }
        }
        $sorted = $blocks | Sort-Object -Property @{ Expression = { $_.start } },
            @{ Expression = { $_.name } }
        return ($sorted | ConvertTo-Json -Depth 8)
    }

    $offText = Read-Normalized $off.json
    $onText = Read-Normalized $on.json
    $offPath = Join-Path $Evidence 'normalized-off.json'
    $onPath = Join-Path $Evidence 'normalized-on.json'
    Write-Text $offPath ($offText + "`n")
    Write-Text $onPath ($onText + "`n")

    $identical = ($offText -eq $onText)
    $diffLines = @()
    if (-not $identical) {
        $offLines = $offText -split "`r?`n"
        $onLines = $onText -split "`r?`n"
        $max = [Math]::Max($offLines.Count, $onLines.Count)
        for ($i = 0; $i -lt $max; $i++) {
            $a = if ($i -lt $offLines.Count) { $offLines[$i] } else { '<missing>' }
            $b = if ($i -lt $onLines.Count) { $onLines[$i] } else { '<missing>' }
            if ($a -ne $b) { $diffLines += "line $($i + 1): off=$a | on=$b" }
        }
    }
    $diffText = if ($identical) {
        "MEMSLICE_DIFF identical=yes blocksOff=$($off.blocks) blocksOn=$($on.blocks)" + "`n"
    }
    else {
        "MEMSLICE_DIFF identical=no differing=$($diffLines.Count)" + "`n" +
        (($diffLines -join "`n") + "`n")
    }
    Write-Text (Join-Path $Evidence 'normalized-diff.txt') $diffText

    # ------------------------------------------------------------ per-block digest list

    $doc = Get-Content -LiteralPath $off.json -Raw -Encoding UTF8 | ConvertFrom-Json
    $listing = foreach ($block in ($doc.blocks | Sort-Object -Property start)) {
        "{0} {1,-24} {2,10} {3} {4}" -f $block.start, $block.name, $block.length,
            $block.subType, ($(if ($null -eq $block.sha256) { '<unreadable>' } else { $block.sha256 }))
    }
    $listingText = "# start name length subType sha256 (switch-off run, normalized order)" + "`n" +
        ($listing -join "`n") + "`n"
    Write-Text (Join-Path $Evidence 'block-sha256.txt') $listingText

    # ------------------------------------------------------------ gate result

    $gate = if ($identical -and $on.servedReads -gt 0 -and $on.fallbackWarnings -eq 0 -and
        $on.nativeBytes -eq $on.bytes -and $on.fileBytesSkipped -eq 0) { 'PASS' }
        else { 'FAIL' }
    $summary = [ordered]@{
        schemaVersion = 1
        gate = $gate
        head = $head
        corpusSha256 = $corpusHash
        corpusLength = $corpusItem.Length
        off = [pscustomobject]@{
            blocks = $off.blocks
            bytesRead = $off.bytes
            servedReads = $off.servedReads
            nativeBytes = $off.nativeBytes
            fallbackWarnings = $off.fallbackWarnings
            fileBytesSkipped = $off.fileBytesSkipped
        }
        on = [pscustomobject]@{
            blocks = $on.blocks
            bytesRead = $on.bytes
            servedReads = $on.servedReads
            nativeBytes = $on.nativeBytes
            fallbackWarnings = $on.fallbackWarnings
            fileBytesSkipped = $on.fileBytesSkipped
        }
        normalizedIdentical = $identical
        diffLines = $diffLines.Count
        offDone = $off.done
        onDone = $on.done
        offFallback = $off.fallbackLine
        onFallback = $on.fallbackLine
    }
    Write-Text (Join-Path $Evidence 'run-summary.json') (($summary | ConvertTo-Json -Depth 5) + "`n")
    # gate-command.txt records the two commands that actually produced the evidence, plus the
    # provenance needed to re-run them.  It is written last on purpose: the commands only exist
    # once both runs have been assembled.
    $gateCommand = @(
        '# mem slice oracle gate: one corpus imported twice, differing only in the memory switch',
        "# worktree : $repo",
        "# branch   : $branch",
        "# head     : $head",
        "# corpus   : $($corpusItem.FullName) len=$($corpusItem.Length) sha256=$corpusHash",
        "# runtime  : DB.jar, SoftwareModeling.jar and ghidra_native.dll copied from the worktree",
        "#            into $main (see source-hashes.json for lengths and hashes)",
        '# shell    : powershell -NoProfile -File docs\programdb\tools\run-l1-mem-slice.ps1',
        ''
    ) + $commands -join "`n"
    Write-Text (Join-Path $Evidence 'gate-command.txt') ($gateCommand + "`n")
    if ($gate -ne 'PASS') { throw "MEM SLICE GATE FAILED: identical=$identical servedReads=$($on.servedReads)" }
    Write-Host "MEM SLICE GATE PASS blocks=$($on.blocks) bytes=$($on.bytes)"
    Write-Host $off.done
    Write-Host $on.done
}
finally {
    Restore-Runtime
    if ($hadOptions) { $env:GHIDRA_JAVA_OPTIONS = $oldOptions }
    else { Remove-Item Env:\GHIDRA_JAVA_OPTIONS -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force $build -ErrorAction SilentlyContinue
}
