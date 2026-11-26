# compare-db.ps1 -- compare two ExportStateScript.java JSON dumps.
#
# Usage:
#   powershell -File compare-db.ps1 -Golden <json> -Candidate <json> [-OutJson <json>]
#                                   [-MaxDiffs 5] [-KnownNdPatterns '<regex>[;<regex>...]']
#
# Normalization rules (HARD -- do not add more):
#   N1  functions[].bodyMin / bodyMax compared exactly.
#   N2  instruction length and flowType exact; mnemonic trimmed + case-insensitive.
#   N3  symbol name exact, EXCEPT switchD_/LAB_ names whose only difference is the
#       trailing hex/decimal suffix number -> reported as KNOWN-ND, not a failure.
#   N4  if BOTH sides report truncated=true the arrays compare as sets, else sequences.
#   N5  program.name ignored; every other program field compared.
#   N6  decompiled[].c is a SEMANTIC gate, not a byte gate. The decompiler C text is
#       not byte-deterministic (the Stage 0 protocol capture found C++ unordered-map
#       iteration non-determinism), so before comparison each function's C text is
#       normalized line-by-line:
#         N6a drop volatile decompiler comment lines:
#             "/* Function: ... */" header, "/* WARNING: ... */" lines (header and
#             body), and "/* ... at 0x00xx */" address-comment lines;
#         N6b drop separator lines made only of dashes (optionally "/* ---- */");
#         N6c strip trailing whitespace from every line;
#         N6d collapse runs of blank lines to one and trim leading/trailing blanks.
#       After N6, entry order, name and the remaining C text are compared exactly.
#       A function that still differs is FAIL unless EVERY differing line pair is
#       matched by the KNOWN-ND whitelist (-KnownNdPatterns); such a function is
#       reported as KNOWN-ND instead. The whitelist is EMPTY by default on purpose:
#       widening it to turn failures green defeats the gate.
#
# Exit: 0 = all sections PASS (KNOWN-ND allowed), 1 = any FAIL, 2 = usage/parse error.

param(
    [string]$Golden,
    [string]$Candidate,
    [string]$OutJson,
    [int]$MaxDiffs = 5,
    [string[]]$KnownNdPatterns = @()
)

$ErrorActionPreference = 'Stop'

# -KnownNdPatterns may be passed as several elements, or as one ';'-separated
# string (powershell -File cannot deliver arrays; it joins them with ',').
$script:KnownNdPatterns = @($KnownNdPatterns |
        ForEach-Object { ([string]$_) -split ';' } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

function Write-Usage([string]$Message) {
    Write-Output "ERROR: $Message"
    Write-Output "RESULT: FAIL"
    Write-Output "SECTIONS: 0/8"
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

# N6: normalize one function's decompiler C text to its semantic form.
# The rules are deliberately narrow (see header). Line joining is "\n".
function Get-NormalizedC([string]$C) {
    if ($null -eq $C) { return '' }
    $lines = $C -split "\r?\n"
    $kept = New-Object System.Collections.ArrayList
    foreach ($ln in $lines) {
        $t = $ln.TrimEnd()                                    # N6c trailing whitespace
        if ($t -match '^\s*/\*\s*Function:.*\*/\s*$') { continue }        # N6a header
        if ($t -match '^\s*/\*\s*WARNING:') { continue }                  # N6a warnings
        if ($t -match '^\s*/\*.*\bat\s+(0x)?[0-9a-fA-F]{4,}\s*\*/\s*$') { continue } # N6a addr comment
        if ($t -match '^\s*-{2,}\s*$') { continue }                       # N6b dash rule
        if ($t -match '^\s*/\*\s*-{2,}\s*\*/\s*$') { continue }           # N6b wrapped dash rule
        [void]$kept.Add($t)
    }
    # N6d: collapse blank-line runs, then trim leading/trailing blank lines.
    $collapsed = New-Object System.Collections.ArrayList
    $prevBlank = $false
    foreach ($t in $kept) {
        $blank = ($t.Trim().Length -eq 0)
        if ($blank -and $prevBlank) { continue }
        [void]$collapsed.Add($t)
        $prevBlank = $blank
    }
    $start = 0
    $end = $collapsed.Count - 1
    while ($start -le $end -and $collapsed[$start].Trim().Length -eq 0) { $start++ }
    while ($end -ge $start -and $collapsed[$end].Trim().Length -eq 0) { $end-- }
    $body = New-Object System.Collections.ArrayList
    for ($i = $start; $i -le $end; $i++) { [void]$body.Add([string]$collapsed[$i]) }
    return (@($body.ToArray()) -join "`n")
}

# A differing line pair is KNOWN-ND only when BOTH sides match a whitelist pattern
# (or the only side present on an added/removed line does). Anything else is a FAIL.
function Test-Whitelisted([string]$Line) {
    if ($Line -eq '<missing>') { return $false }
    foreach ($p in $script:KnownNdPatterns) {
        if ($Line -match $p) { return $true }
    }
    return $false
}

# Compare the decompiled sections function by function, line by line after N6.
# Returns @{ Diffs; KnownNd; FailFunctions; DiffLines; Exact }
function Compare-Decompiled($G, $C, [bool]$SetMode) {
    $diffs = New-Object System.Collections.ArrayList
    $known = 0
    $failedFuncs = 0
    $diffLines = 0
    $exact = 0

    if ($SetMode) {
        # Truncated exports: compare the entry sets first, then the C text of the
        # entries present on both sides. Entries are unique by construction.
        $cmap = @{}
        for ($i = 0; $i -lt $C.Entries.Count; $i++) { $cmap[[string]$C.Entries[$i]] = $i }
        $matched = @{}
        for ($i = 0; $i -lt $G.Entries.Count; $i++) {
            $e = [string]$G.Entries[$i]
            if (-not $cmap.ContainsKey($e)) {
                [void]$diffs.Add(("decompiled entry {0} ({1}) missing in candidate" -f $e, [string]$G.Names[$i]))
                $failedFuncs++
                continue
            }
            $matched[$e] = $true
            $k = $cmap[$e]
            $r = Compare-DecompiledOne $e ([string]$G.Names[$i]) ([string]$C.Names[$k]) ([string]$G.Texts[$i]) ([string]$C.Texts[$k])
            $known += $r.Known
            $failedFuncs += $r.Fail
            $diffLines += $r.DiffLines
            $exact += $r.Exact
            foreach ($d in $r.Diffs) { [void]$diffs.Add($d) }
        }
        for ($i = 0; $i -lt $C.Entries.Count; $i++) {
            $e = [string]$C.Entries[$i]
            if (-not $matched.ContainsKey($e)) {
                [void]$diffs.Add(("decompiled entry {0} ({1}) extra in candidate" -f $e, [string]$C.Names[$i]))
                $failedFuncs++
            }
        }
        return @{ Diffs = @($diffs.ToArray()); KnownNd = $known; FailFunctions = $failedFuncs;
            DiffLines = $diffLines; Exact = $exact
        }
    }

    $n = [Math]::Max($G.Entries.Count, $C.Entries.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $ge = '<missing>'
        $ce = '<missing>'
        if ($i -lt $G.Entries.Count) { $ge = [string]$G.Entries[$i] }
        if ($i -lt $C.Entries.Count) { $ce = [string]$C.Entries[$i] }
        if ($ge -ne $ce) {
            [void]$diffs.Add((Format-Diff 'decompiled' $i ("entry|" + $ge) ("entry|" + $ce)))
            $failedFuncs++
            continue
        }
        $gn = '<missing>'
        $cn = '<missing>'
        if ($i -lt $G.Names.Count) { $gn = [string]$G.Names[$i] }
        if ($i -lt $C.Names.Count) { $cn = [string]$C.Names[$i] }
        $r = Compare-DecompiledOne $ge $gn $cn ([string]$G.Texts[$i]) ([string]$C.Texts[$i])
        $known += $r.Known
        $failedFuncs += $r.Fail
        $diffLines += $r.DiffLines
        $exact += $r.Exact
        foreach ($d in $r.Diffs) { [void]$diffs.Add($d) }
    }
    return @{ Diffs = @($diffs.ToArray()); KnownNd = $known; FailFunctions = $failedFuncs;
        DiffLines = $diffLines; Exact = $exact
    }
}

# Compare one function. Returns @{ Diffs; Fail; Known; DiffLines; Exact }.
function Compare-DecompiledOne([string]$Entry, [string]$GName, [string]$CName, [string]$GText, [string]$CText) {
    $diffs = New-Object System.Collections.ArrayList
    if ($GName -ne $CName) {
        [void]$diffs.Add(("decompiled[{0}] name golden={1} candidate={2}" -f $Entry, (Format-Short $GName), (Format-Short $CName)))
        return @{ Diffs = @($diffs.ToArray()); Fail = 1; Known = 0; DiffLines = 0; Exact = 0 }
    }
    if ($GText -eq $CText) {
        return @{ Diffs = @(); Fail = 0; Known = 0; DiffLines = 0; Exact = 1 }
    }
    $gl = @($GText -split "`n")
    $cl = @($CText -split "`n")
    $m = [Math]::Max($gl.Count, $cl.Count)
    $hard = New-Object System.Collections.ArrayList
    for ($k = 0; $k -lt $m; $k++) {
        $gv = '<missing>'
        $cv = '<missing>'
        if ($k -lt $gl.Count) { $gv = [string]$gl[$k] }
        if ($k -lt $cl.Count) { $cv = [string]$cl[$k] }
        if ($gv -eq $cv) { continue }
        $gw = Test-Whitelisted $gv
        $cw = Test-Whitelisted $cv
        $softHit = (($gw -and $cw) -or (($gv -eq '<missing>') -and $cw) -or (($cv -eq '<missing>') -and $gw))
        if ($softHit) { continue }
        [void]$hard.Add(("decompiled[{0} {1}] line {2}: golden={3} candidate={4}" -f
                    $Entry, $GName, ($k + 1), (Format-Short $gv 160), (Format-Short $cv 160)))
    }
    if ($hard.Count -eq 0) {
        return @{ Diffs = @(); Fail = 0; Known = 1; DiffLines = 0; Exact = 0 }
    }
    return @{ Diffs = @($hard.ToArray()); Fail = 1; Known = 0; DiffLines = $hard.Count; Exact = 0 }
}

# Returns @{ Missing; Count; Truncated; Keys; Base; Names; Entries; Texts } for one section.
function Get-SectionData($Doc, [string]$Name) {
    $res = @{
        Missing   = $false
        Count     = [int64]0
        Truncated = $false
        Keys      = @()
        Base      = @()
        Names     = @()
        Entries   = @()
        Texts     = @()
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

    if ($Name -eq 'decompiled') {
        $items = @($sec.items)
        $entries = New-Object System.Collections.ArrayList
        $names = New-Object System.Collections.ArrayList
        $texts = New-Object System.Collections.ArrayList
        foreach ($it in $items) {
            if ($null -eq $it) { continue }
            [void]$entries.Add([string]$it.entry)
            [void]$names.Add([string]$it.name)
            if ($null -ne $it.error) {
                [void]$texts.Add('ERROR|' + [string]$it.error)
            }
            else {
                [void]$texts.Add((Get-NormalizedC ([string]$it.c)))
            }
        }
        $res.Entries = @($entries.ToArray())
        $res.Names = @($names.ToArray())
        $res.Texts = @($texts.ToArray())
        $res.Keys = @($entries.ToArray())
        return $res
    }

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

$sectionNames = @('program', 'functions', 'symbols', 'instructions', 'references', 'dataTypes', 'definedData', 'decompiled')
$knownSections = @{}
foreach ($s in $sectionNames) { $knownSections[$s] = $true }
Write-Output ("SECTION_LIST: " + ($sectionNames -join ', '))
if ($script:KnownNdPatterns.Count -gt 0) {
    Write-Output ("WHITELIST (decompiled KNOWN-ND): " + ($script:KnownNdPatterns -join ' ; '))
}
else {
    Write-Output "WHITELIST (decompiled KNOWN-ND): none"
}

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
    $decompExact = 0
    $decompFail = 0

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
        elseif ($name -eq 'decompiled') {
            $dr = Compare-Decompiled $g $c $setMode
            $diffs = @($dr.Diffs)
            $known = [int]$dr.KnownNd
            $decompExact = [int]$dr.Exact
            $decompFail = [int]$dr.FailFunctions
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
    if ($name -eq 'decompiled') {
        if ($diffs.Count -gt 0) { [void]$detailParts.Add(("{0} diff line(s)" -f $diffs.Count)) }
        if (-not ($g.Missing -or $c.Missing)) {
            [void]$detailParts.Add(("functions golden={0} candidate={1} exact={2} KNOWN-ND={3} FAIL={4}" -f
                    $g.Count, $c.Count, $decompExact, $known, $decompFail))
        }
    }
    else {
        if ($diffs.Count -gt 0) { [void]$detailParts.Add(("{0} diff(s)" -f $diffs.Count)) }
        if ($known -gt 0) { [void]$detailParts.Add(("{0} KNOWN-ND" -f $known)) }
    }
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