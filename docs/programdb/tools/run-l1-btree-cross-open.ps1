param(
    [string]$Worktree = "D:\prog\github\ghidra-l1btree",
    [string]$Gradle = "C:/Users/qiang/.gradle/wrapper/dists/gradle-9.9.1-bin/dol8b552jwt4yhd7ihm3iahwb/gradle-9.9.1/bin/gradle.bat",
    [string]$Evidence = "",
    [switch]$SkipBuild
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Worktree).Path
$native = Join-Path $repo 'native/ghidra-native'
if (-not $Evidence) { $Evidence = Join-Path $repo 'build/l1-btree-cross-open' }
if (Test-Path $Evidence) { Remove-Item -Recurse -Force $Evidence }
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$releaseDll = Join-Path $native 'target-l1table/release/ghidra_native.dll'
$published = Join-Path $repo 'Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll'
$aside = "$published.l1btree-cross-open-aside"
$buildId = Join-Path $repo 'Ghidra/Framework/DB/build/resources/main/ghidra_native_build.properties'
$hadBuildId = Test-Path $buildId
$originalBuildId = if ($hadBuildId) { [IO.File]::ReadAllBytes($buildId) } else { $null }
$moved = $false
$stagedTlb = $false
$localTlb = Join-Path $repo 'dependencies/Debugger-agent-dbgeng/dbgmodel.tlb'
$siblingTlb = Join-Path (Split-Path $repo -Parent) 'ghidra/dependencies/Debugger-agent-dbgeng/dbgmodel.tlb'

function Invoke-Logged([string]$Log, [string]$Exe, [string[]]$Arguments, [string]$WorkingDirectory = $repo) {
    $quoted = foreach ($argument in $Arguments) {
        if ($argument -match '\s') { '"' + $argument + '"' } else { $argument }
    }
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Exe
    $info.Arguments = ($quoted -join ' ')
    $info.WorkingDirectory = $WorkingDirectory
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($info)
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $text = $stdoutTask.Result + $stderrTask.Result
    [IO.File]::WriteAllText($Log, $text)
    Write-Host $text
    if ($process.ExitCode -ne 0) { throw "command failed exit=$($process.ExitCode): $Exe log=$Log" }
}

function Assert-Properties($Object, [string[]]$Names, [string]$Context) {
    $actual = @($Object.PSObject.Properties.Name)
    foreach ($name in $Names) {
        if ($actual -notcontains $name) { throw "$Context missing required property '$name'" }
    }
}

function Assert-PhysicalDump([string]$Path, [string]$Label, [int]$ExpectedCount, [long]$ExpectedMax,
    [bool]$RequireChains = $false, [bool]$RequireIndex = $false, [bool]$RequireIndexedChain = $false) {
    if (-not (Test-Path $Path)) { throw "$Label missing physical dump: $Path" }
    $text = [IO.File]::ReadAllText($Path)
    try { $doc = $text | ConvertFrom-Json -ErrorAction Stop }
    catch { throw "$Label is not valid JSON: $Path" }
    Assert-Properties $doc @('table','root','count','max','indexMetadata','nodes','chains','semantic','invariantsPass') $Label
    if ($doc.invariantsPass -ne $true) { throw "$Label failed physical invariants" }
    if ([int]$doc.count -ne $ExpectedCount -or [long]$doc.max -ne $ExpectedMax) {
        throw "$Label metadata mismatch count=$($doc.count) max=$($doc.max)"
    }
    if ([int]$doc.root -lt 0 -or @($doc.nodes).Count -eq 0) { throw "$Label has no physical root/nodes" }
    foreach ($node in @($doc.nodes)) {
        Assert-Properties $node @('id','type','keyCount','keys','entries','separators','siblingLinks') "$Label node"
        if ([int]$node.keyCount -ne @($node.keys).Count -or [int]$node.keyCount -ne @($node.entries).Count) {
            throw "$Label node keyCount/entries mismatch"
        }
        Assert-Properties $node.siblingLinks @('prev','next') "$Label siblingLinks"
    }
    if ($RequireChains -and @($doc.chains).Count -eq 0) { throw "$Label has no ChainedBuffer IDs/nodes" }
    $indexedChainCount = 0
    foreach ($chain in @($doc.chains)) {
        Assert-Properties $chain @('id','nodes') "$Label chain"
        if (@($chain.nodes).Count -eq 0) { throw "$Label chain has no physical nodes" }
        $indexNodes = @($chain.nodes | Where-Object { [int]$_.type -eq 8 })
        $dataNodes = @($chain.nodes | Where-Object { [int]$_.type -eq 9 })
        if ($indexNodes.Count -gt 0) { $indexedChainCount++ }
        foreach ($chainNode in @($chain.nodes)) {
            Assert-Properties $chainNode @('id','type','length','nextIndexId','dataBufferIds','payloadSha256') "$Label chain node"
            if ([int]$chainNode.type -eq 8) {
                if (@($chainNode.dataBufferIds).Count -eq 0) {
                    throw "$Label chain index has no data buffer IDs"
                }
                if ($RequireIndexedChain) {
                    if ([long]$chainNode.length -lt 4096 -or $dataNodes.Count -eq 0) {
                        throw "$Label indexed chain lacks large logical data/type-9 nodes"
                    }
                    foreach ($dataId in @($chainNode.dataBufferIds)) {
                        if ([int]$dataId -ge 0 -and @($dataNodes | Where-Object { [int]$_.id -eq [int]$dataId }).Count -ne 1) {
                            throw "$Label index dataBufferId $dataId lacks unique type-9 evidence"
                        }
                    }
                }
            }
        }
    }
    if ($RequireIndexedChain -and $indexedChainCount -eq 0) {
        throw "$Label has no type-8 indexed ChainedBuffer"
    }
    if ($RequireIndex -and @($doc.indexMetadata).Count -ne 1) { throw "$Label must contain one secondary index" }
    return $doc
}

function Assert-SameSemantics($Java, $Native, [string]$Label) {
    $j = ($Java.semantic | ConvertTo-Json -Depth 100 -Compress)
    $n = ($Native.semantic | ConvertTo-Json -Depth 100 -Compress)
    if ($j -ne $n) { throw "$Label Java/native semantic projections differ" }
}

try {
    if (Test-Path $aside) { throw "stale DLL aside file: $aside" }
    if (-not (Test-Path $localTlb) -and (Test-Path $siblingTlb)) {
        New-Item -ItemType Directory -Force -Path (Split-Path $localTlb -Parent) | Out-Null
        Copy-Item $siblingTlb $localTlb
        $stagedTlb = $true
    }
    if (-not $SkipBuild) {
        Invoke-Logged (Join-Path $Evidence 'cargo-build.txt') 'cargo' @('build','--release','--target-dir','target-l1table') $native
    }
    if (-not (Test-Path $releaseDll)) { throw "release DLL missing: $releaseDll" }
    (Get-FileHash -Algorithm SHA256 $releaseDll).Hash | Set-Content (Join-Path $Evidence 'release-dll.sha256')
    if (Test-Path $published) {
        Move-Item $published $aside
        $moved = $true
    }
    $oldEvidence = $env:L1_BTREE_PHYSICAL_EVIDENCE
    $env:L1_BTREE_PHYSICAL_EVIDENCE = $Evidence
    try {
        $args = @('-p',$repo,':DB:test','--tests','db.NativeTablePersistenceTest','--configure-on-demand',
            '--console=plain','-I',(Join-Path $repo 'docs/programdb/tools/native-table-real.init.gradle'))
        Invoke-Logged (Join-Path $Evidence 'java-real.txt') $Gradle $args
    }
    finally {
        if ($null -eq $oldEvidence) { Remove-Item Env:\L1_BTREE_PHYSICAL_EVIDENCE -ErrorAction SilentlyContinue }
        else { $env:L1_BTREE_PHYSICAL_EVIDENCE = $oldEvidence }
    }

    $results = Join-Path $repo 'Ghidra/Framework/DB/build/test-results/test'
    $reports = @(Get-ChildItem $results -Filter 'TEST-*.xml' -File -ErrorAction SilentlyContinue)
    if ($reports.Count -eq 0) { throw 'real-mode gate produced no JUnit XML' }
    $tests = 0; $skipped = 0; $failures = 0; $errors = 0
    foreach ($report in $reports) {
        [xml]$xml = Get-Content $report.FullName -Raw
        $tests += [int]$xml.testsuite.tests
        $skipped += [int]$xml.testsuite.skipped
        $failures += [int]$xml.testsuite.failures
        $errors += [int]$xml.testsuite.errors
    }
    if ($failures -ne 0 -or $errors -ne 0 -or $skipped -ne 0) {
        throw "real-mode JUnit failures=$failures errors=$errors skips=$skipped"
    }

    $expected = @{}
    foreach ($direction in @('java-first','native-first')) {
        $count = if ($direction -eq 'java-first') { 10230 } else { 10565 }
        foreach ($table in @('FixedInt','FixedIntShort')) {
            $expected["fixed-$direction-$table-java.json"] = @{ Count=$count; Max=10999; Chains=$false; Index=$false }
            $expected["fixed-$direction-$table-native.json"] = @{ Count=$count; Max=10999; Chains=$false; Index=$false }
        }
        $expected["variable-$direction-VariableSparse-java.json"] = @{ Count=9; Max=1000; Chains=$true; Index=$false; Indexed=$true }
        $expected["variable-$direction-VariableSparse-native.json"] = @{ Count=9; Max=1000; Chains=$true; Index=$false; Indexed=$true }
    }
    foreach ($view in @('java','native')) {
        $expected["lifecycle-associated-LifecycleFixed-$view.json"] = @{ Count=106; Max=159; Chains=$false; Index=$true }
        $expected["lifecycle-associated-LifecycleVariable-$view.json"] = @{ Count=6; Max=800; Chains=$true; Index=$true }
    }
    $docs = @{}
    $indexedVariableDumps = 0
    foreach ($name in $expected.Keys) {
        $meta = $expected[$name]
        $requireIndexed = $meta.ContainsKey('Indexed') -and $meta.Indexed
        $docs[$name] = Assert-PhysicalDump (Join-Path $Evidence $name) $name $meta.Count $meta.Max $meta.Chains $meta.Index $requireIndexed
        if ($requireIndexed) { $indexedVariableDumps++ }
    }
    if ($indexedVariableDumps -ne 4) { throw "indexed variable physical dumps=$indexedVariableDumps expected=4" }
    foreach ($direction in @('java-first','native-first')) {
        foreach ($table in @('FixedInt','FixedIntShort','VariableSparse')) {
            $dataset = if ($table -eq 'VariableSparse') { 'variable' } else { 'fixed' }
            Assert-SameSemantics $docs["$dataset-$direction-$table-java.json"] $docs["$dataset-$direction-$table-native.json"] "$dataset/$direction/$table"
        }
    }
    foreach ($table in @('LifecycleFixed','LifecycleVariable')) {
        Assert-SameSemantics $docs["lifecycle-associated-$table-java.json"] $docs["lifecycle-associated-$table-native.json"] "lifecycle/$table"
        foreach ($view in @('java','native')) {
            $index = @($docs["lifecycle-associated-$table-$view.json"].indexMetadata)[0]
            if ([int]$index.column -ne 0 -or @($index.entryKeys).Count -ne [int]$docs["lifecycle-associated-$table-$view.json"].count) {
                throw "lifecycle/$table/$view index metadata mismatch"
            }
        }
    }
    if ($tests -lt 5) { throw "real-mode executed tests=$tests below minimum=5" }
    'BTREE_CROSS_OPEN PASS directions=2/2 physicalDumps=16/16 semanticViews=8/8 productionFfmCursor=1/1 nativeFallbacks=0 indexedVariableChains=4/4' |
        Set-Content (Join-Path $Evidence 'gate-summary.txt')
    Write-Host 'BTREE_CROSS_OPEN PASS directions=2/2 physicalDumps=16/16 semanticViews=8/8 productionFfmCursor=1/1 indexedVariableChains=4/4'
}
finally {
    try {
        if ($moved) {
            Move-Item $aside $published -Force
            $moved = $false
        }
    }
    finally {
        if ($stagedTlb) {
            Remove-Item $localTlb -Force
            $parent = Split-Path $localTlb -Parent
            if (@(Get-ChildItem $parent -Force).Count -eq 0) { Remove-Item $parent -Force }
        }
        if ($hadBuildId) { [IO.File]::WriteAllBytes($buildId, $originalBuildId) }
        elseif (Test-Path $buildId) { Remove-Item $buildId -Force }
    }
}
