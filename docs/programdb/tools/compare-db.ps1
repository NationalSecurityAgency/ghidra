# compare-db.ps1 -- compare two ExportStateScript.java JSON dumps.
#
# Usage:
#   powershell -File compare-db.ps1 -Golden <json> -Candidate <json> [-OutJson <json>]
#
# Normalization rules (HARD -- do not add more):
#   N1  functions[].bodyMin / bodyMax compared exactly.
#   N2  instruction length and flowType exact; mnemonic trimmed + case-insensitive.
#   N3  symbol name exact, EXCEPT switchD_/LAB_ names whose only difference is the
#       trailing hex/decimal suffix number -> reported as KNOWN-ND, not a failure.
#   N4  if BOTH sides report truncated=true the arrays compare as sets, else sequences.
#   N5  program.name ignored; every other program field compared.
#
# Exit: 0 = all sections PASS (KNOWN-ND allowed), 1 = any FAIL, 2 = usage/parse error.

param(
    [string]$Golden,
    [string]$Candidate,
    [string]$OutJson,
    [int]$MaxDiffs = 5
)

$ErrorActionPreference = 'Stop'

function Write-Usage([string]$Message) {
    Write-Output "ERROR: $Message"
    Write-Output "RESULT: FAIL"
    Write-Output "SECTIONS: 0/7"
    Write-Output "FIRST_DIFFS: $Message"
    exit 2
}

function Format-Short([string]$Text, [int]$Limit = 120) {
    if ($null -eq $Text) { return '' }
    if ($Text.Length -le $Limit) { return $Text }
    return $Text.Substring(0, $Limit) + '...'
}

function Format-Diff([string]$Section, [int]$Index, [string]$G, [string]$C) {
    return ("{0}[{1}] golden={2} candidate={3}" -f $Section, $Index, (Format-Short $G), (Format-Short $C))
}

function Test-KnownNdName([string]$A, [string]$B) {
    if ($A -eq $B) { return $false }
    $prefixes = @('switchD_', 'LAB_')
    foreach ($p in $prefixes) {
        if ($A.StartsWith($p) -and $B.StartsWith($p)) {
            $ta = $A.Substring($p.Length)
            $tb = $B.Substring($p.Length)
            if ($ta -ne $tb -and $ta -match '^[0-9A-Fa-f]+$' -and $tb -match '^[0-9A-Fa-f]+$') {
                return $true
            }
        }
    }
    return $false
}

# Returns @{ Missing; Count; Truncated; Keys; Base; Names } for one section.
function Get-SectionData($Doc, [string]$Name) {
    $res = @{
        Missing   = $false
        Count     = [int64]0
        Truncated = $false
        Keys      = @()
        Base      = @()
        Names     = @()
    }
    if ($null -eq $Doc) { $res.Missing = $true; return $res }
    $sec = $null
    try { $sec = $Doc.$Name } catch { $sec = $null }
    if ($null -eq $sec) { $res.Missing = $true; return $res }

    if ($Name -eq 'program') {
        $keys = New-Object System.Collections.ArrayList
        if ($null -ne $sec.languageID) { [void]$keys.Add('languageID|' + [string]$sec.languageID) }
        if ($null -ne $sec.compilerSpecId) { [void]$keys.Add('compilerSpecId|' + [string]$sec.compilerSpecId) }
        if ($null -ne $sec.imageBase) { [void]$keys.Add('imageBase|' + [string]$sec.imageBase) }
        if ($null -ne $sec.minAddress) { [void]$keys.Add('minAddress|' + [string]$sec.minAddress) }
        if ($null -ne $sec.maxAddress) { [void]$keys.Add('maxAddress|' + [string]$sec.maxAddress) }
        foreach ($b in @($sec.memoryBlocks)) {
            if ($null -eq $b) { continue }
            [void]$keys.Add((@('block', [string]$b.name, [string]$b.start, [string]$b.end,
                        [string]$b.permissions, [string]$b.initialized) -join '|'))
        }
        $res.Keys = @($keys.ToArray())
        $res.Count = [int64]$res.Keys.Count
        return $res
    }

    $res.Count = [int64]$sec.count
    $res.Truncated = ($sec.truncated -eq $true)

    if ($Name -eq 'definedData') { return $res }

    if ($Name -eq 'dataTypes') {
        $keys = New-Object System.Collections.ArrayList
        foreach ($n in @($sec.names)) {
            if ($null -ne $n) { [void]$keys.Add([string]$n) }
        }
        $res.Keys = @($keys.ToArray())
        return $res
    }

    $items = @($sec.items)
    $keys = New-Object System.Collections.ArrayList
    $bases = New-Object System.Collections.ArrayList
    $names = New-Object System.Collections.ArrayList
    foreach ($it in $items) {
        if ($null -eq $it) { continue }
        if ($Name -eq 'functions') {
            [void]$keys.Add((@([string]$it.entry, [string]$it.name, [string]$it.bodyMin,
                        [string]$it.bodyMax, [string]$it.isThunk, [string]$it.callingConvention) -join '|'))
        }
        elseif ($Name -eq 'instructions') {
            $mn = ([string]$it.mnemonic).Trim().ToLowerInvariant()
            [void]$keys.Add((@([string]$it.address, $mn, [string]$it.length, [string]$it.flowType) -join '|'))
        }
        elseif ($Name -eq 'references') {
            [void]$keys.Add((@([string]$it.from, [string]$it.to, [string]$it.type) -join '|'))
        }
        elseif ($Name -eq 'symbols') {
            [void]$bases.Add((@([string]$it.address, [string]$it.type, [string]$it.namespace,
                        [string]$it.isPrimary) -join '|'))
            [void]$names.Add([string]$it.name)
            [void]$keys.Add((@([string]$it.address, [string]$it.name, [string]$it.type,
                        [string]$it.namespace, [string]$it.isPrimary) -join '|'))
        }
    }
    $res.Keys = @($keys.ToArray())
    if ($Name -eq 'symbols') {
        $res.Base = @($bases.ToArray())
        $res.Names = @($names.ToArray())
    }
    return $res
}

function Compare-FlatKeys([string[]]$G, [string[]]$C, [bool]$SetMode, [string]$Section) {
    $diffs = New-Object System.Collections.ArrayList
    if ($SetMode) {
        $gs = @($G | Sort-Object)
        $cs = @($C | Sort-Object)
        $n = [Math]::Max($gs.Count, $cs.Count)
        for ($i = 0; $i -lt $n; $i++) {
            $gv = '<missing>'
            $cv = '<missing>'
            if ($i -lt $gs.Count) { $gv = [string]$gs[$i] }
            if ($i -lt $cs.Count) { $cv = [string]$cs[$i] }
            if ($gv -ne $cv) { [void]$diffs.Add((Format-Diff $Section $i $gv $cv)) }
        }
        return @($diffs.ToArray())
    }
    $n = [Math]::Max($G.Count, $C.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $gv = '<missing>'
        $cv = '<missing>'
        if ($i -lt $G.Count) { $gv = [string]$G[$i] }
        if ($i -lt $C.Count) { $cv = [string]$C[$i] }
        if ($gv -ne $cv) { [void]$diffs.Add((Format-Diff $Section $i $gv $cv)) }
    }
    return @($diffs.ToArray())
}

function Compare-Symbols($G, $C, [bool]$SetMode) {
    $diffs = New-Object System.Collections.ArrayList
    $known = 0
    if ($SetMode) {
        $cby = @{}
        for ($i = 0; $i -lt $C.Base.Count; $i++) {
            $b = [string]$C.Base[$i]
            if (-not $cby.ContainsKey($b)) { $cby[$b] = New-Object System.Collections.ArrayList }
            [void]$cby[$b].Add([string]$C.Names[$i])
        }
        for ($i = 0; $i -lt $G.Base.Count; $i++) {
            $b = [string]$G.Base[$i]
            $gname = [string]$G.Names[$i]
            if ($cby.ContainsKey($b) -and $cby[$b].Count -gt 0) {
                $list = $cby[$b]
                $hit = -1
                for ($k = 0; $k -lt $list.Count; $k++) {
                    if ($list[$k] -eq $gname) { $hit = $k; break }
                }
                if ($hit -lt 0) {
                    for ($k = 0; $k -lt $list.Count; $k++) {
                        if (Test-KnownNdName $gname $list[$k]) { $hit = $k; $known++; break }
                    }
                }
                if ($hit -ge 0) {
                    $list.RemoveAt($hit)
                }
                else {
                    [void]$diffs.Add((Format-Diff 'symbols' $i ($b + '|' + $gname) ($b + '|<none>')))
                }
            }
            else {
                [void]$diffs.Add((Format-Diff 'symbols' $i ($b + '|' + $gname) '<missing>'))
            }
        }
        foreach ($b in @($cby.Keys)) {
            foreach ($n in $cby[$b]) {
                [void]$diffs.Add(("symbols extra candidate={0}|{1}" -f $b, (Format-Short $n)))
            }
        }
        return @{ Diffs = @($diffs.ToArray()); KnownNd = $known }
    }

    $n = [Math]::Max($G.Base.Count, $C.Base.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $gb = '<missing>'
        $cb = '<missing>'
        if ($i -lt $G.Base.Count) { $gb = [string]$G.Base[$i] }
        if ($i -lt $C.Base.Count) { $cb = [string]$C.Base[$i] }
        if ($gb -ne $cb) {
            [void]$diffs.Add((Format-Diff 'symbols' $i $gb $cb))
            continue
        }
        $gn = [string]$G.Names[$i]
        $cn = [string]$C.Names[$i]
        if ($gn -ne $cn) {
            if (Test-KnownNdName $gn $cn) { $known++ }
            else { [void]$diffs.Add((Format-Diff 'symbols' $i ($gb + '|' + $gn) ($cb + '|' + $cn))) }
        }
    }
    return @{ Diffs = @($diffs.ToArray()); KnownNd = $known }
}

# ------------------------------------------------------------------ main

if ([string]::IsNullOrWhiteSpace($Golden) -or [string]::IsNullOrWhiteSpace($Candidate)) {
    Write-Usage 'usage: compare-db.ps1 -Golden <json> -Candidate <json> [-OutJson <json>]'
}
if (-not (Test-Path -LiteralPath $Golden)) { Write-Usage ("golden file not found: " + $Golden) }
if (-not (Test-Path -LiteralPath $Candidate)) { Write-Usage ("candidate file not found: " + $Candidate) }

try {
    $goldenDoc = Get-Content -LiteralPath $Golden -Raw -Encoding UTF8 | ConvertFrom-Json
}
catch { Write-Usage ("golden JSON parse error: " + $_.Exception.Message) }
try {
    $candidateDoc = Get-Content -LiteralPath $Candidate -Raw -Encoding UTF8 | ConvertFrom-Json
}
catch { Write-Usage ("candidate JSON parse error: " + $_.Exception.Message) }

$sectionNames = @('program', 'functions', 'symbols', 'instructions', 'references', 'dataTypes', 'definedData')
$knownSections = @{}
foreach ($s in $sectionNames) { $knownSections[$s] = $true }

$extra = New-Object System.Collections.ArrayList
$metaKeys = @{}
foreach ($m in @('schema', 'truncatedSections')) { $metaKeys[$m] = $true }
foreach ($prop in $goldenDoc.PSObject.Properties) {
    if (-not $knownSections.ContainsKey($prop.Name) -and -not $metaKeys.ContainsKey($prop.Name)) { [void]$extra.Add($prop.Name) }
}
foreach ($prop in $candidateDoc.PSObject.Properties) {
    if (-not $knownSections.ContainsKey($prop.Name) -and -not $metaKeys.ContainsKey($prop.Name) -and -not $extra.Contains($prop.Name)) {
        [void]$extra.Add($prop.Name)
    }
}

$summary = New-Object System.Collections.ArrayList
$passCount = 0
$failCount = 0
$allDiffs = New-Object System.Collections.ArrayList
$totalKnownNd = 0

$index = 0
foreach ($name in $sectionNames) {
    $index++
    $g = Get-SectionData $goldenDoc $name
    $c = Get-SectionData $candidateDoc $name
    $problems = New-Object System.Collections.ArrayList

    if ($g.Missing -and $c.Missing) {
        [void]$problems.Add("section missing on both sides")
    }
    elseif ($g.Missing) {
        [void]$problems.Add("section missing in golden")
    }
    elseif ($c.Missing) {
        [void]$problems.Add("section missing in candidate")
    }

    $setMode = ($g.Truncated -and $c.Truncated)
    $diffs = @()
    $known = 0

    if (-not ($g.Missing -or $c.Missing)) {
        if ($g.Count -ne $c.Count) {
            [void]$problems.Add(("count golden={0} candidate={1}" -f $g.Count, $c.Count))
        }
        if ($g.Truncated -ne $c.Truncated) {
            [void]$problems.Add(("truncated golden={0} candidate={1}" -f $g.Truncated, $c.Truncated))
        }
        if ($name -eq 'symbols') {
            $sr = Compare-Symbols $g $c $setMode
            $diffs = @($sr.Diffs)
            $known = [int]$sr.KnownNd
        }
        else {
            $diffs = @(Compare-FlatKeys $g.Keys $c.Keys $setMode $name)
        }
    }

    $totalKnownNd += $known
    $status = 'PASS'
    if ($problems.Count -gt 0 -or $diffs.Count -gt 0) {
        $status = 'FAIL'
        $failCount++
    }
    else {
        $passCount++
    }

    foreach ($d in $diffs) { [void]$allDiffs.Add($d) }
    foreach ($p in $problems) { [void]$allDiffs.Add(($name + ': ' + [string]$p)) }

    $detailParts = New-Object System.Collections.ArrayList
    foreach ($p in $problems) { [void]$detailParts.Add([string]$p) }
    if ($diffs.Count -gt 0) { [void]$detailParts.Add(("{0} diff(s)" -f $diffs.Count)) }
    if ($known -gt 0) { [void]$detailParts.Add(("{0} KNOWN-ND" -f $known)) }
    $detail = (@($detailParts.ToArray()) -join '; ')
    if ($detail -eq '') { $detail = 'counts and entries match' }

    Write-Output ("[{0}/{1}] {2} {3}  {4}" -f $index, $sectionNames.Count, $name.PadRight(13), $status, $detail)
    $show = [Math]::Min($diffs.Count, $MaxDiffs)
    for ($i = 0; $i -lt $show; $i++) {
        Write-Output ("    " + $diffs[$i])
    }
    if ($diffs.Count -gt $show) {
        Write-Output ("    ... {0} more diff(s) suppressed" -f ($diffs.Count - $show))
    }
    if ($known -gt 0) {
        Write-Output ("    KNOWN-ND {0} {1} (allowed, not a failure)" -f $name, $known)
    }

    [void]$summary.Add(@{
            name   = $name
            status = $status
            detail = $detail
        })
}

$result = 'PASS'
if ($failCount -gt 0) { $result = 'FAIL' }

if ($extra.Count -gt 0) {
    Write-Output ("NOTE: ignored extra section(s): " + (($extra.ToArray()) -join ', '))
}

Write-Output ("RESULT: " + $result)
Write-Output ("SECTIONS: {0}/{1}" -f $passCount, $sectionNames.Count)
if ($allDiffs.Count -eq 0) {
    Write-Output "FIRST_DIFFS: none"
}
else {
    $n = [Math]::Min($allDiffs.Count, $MaxDiffs)
    $head = @()
    for ($i = 0; $i -lt $n; $i++) { $head += $allDiffs[$i] }
    Write-Output ("FIRST_DIFFS: " + ($head -join ' ; '))
}

if (-not [string]::IsNullOrWhiteSpace($OutJson)) {
    $counts = @{}
    foreach ($name in $sectionNames) {
        $g = Get-SectionData $goldenDoc $name
        $c = Get-SectionData $candidateDoc $name
        $counts[$name] = @{ golden = $g.Count; candidate = $c.Count }
    }
    $outObj = @{
        result   = $result
        sections = @($summary.ToArray())
        counts   = $counts
    }
    try {
        $outObj | ConvertTo-Json -Depth 6 -Compress | Set-Content -LiteralPath $OutJson -Encoding UTF8
    }
    catch { Write-Output ("ERROR: could not write OutJson: " + $_.Exception.Message); exit 2 }
}

if ($failCount -gt 0) { exit 1 }
exit 0