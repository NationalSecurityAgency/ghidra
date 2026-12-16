# C2 product fallback-path disposition: thin-shell static scan gate (LS-1 closeout).
#
# Implements docs/programdb/design/t1-target-spec.md §4.5 item 4 (source scan +
# exemption register), aligned with §4.5 items 1-3 and §4.6.2/§4.6.4.
#
# Read-only over product sources. It scans the LS-1 memory native proxy/shell
# source set, compares every hit with the C2 exemption register, and returns
# non-zero when an unregistered hit remains. The register is never inferred
# from code: every row must state the C2 channel landing point, final owner,
# and release condition.
#
# Usage (repository root, Windows PowerShell 5.1+):
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-thin-shell.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-thin-shell.ps1 `
#       -ReportPath docs/programdb/evidence/rust-core/c2/logs/thin-shell-scan.log
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-thin-shell.ps1 -ListRules
#
# Exit codes: 0 = PASS (no unexempted hits);
#             1 = FAIL (unexempted thin-shell hit, i.e. baseline still open);
#             2 = tooling error (missing source/register, invalid register row).
#
# Bytecode tradeoff: source scanning is the mechanical baseline. javap is not a
# declared dependency; §4.6.4 "no silent fallback" and table/field constants
# are visible in source. See the C2 CONTRACT.md for the recorded tradeoff and
# the optional javap cross-check command.

[CmdletBinding()]
param(
    [string]$Root = '',
    [string]$Exemptions = 'docs\programdb\tools\thin-shell-exemptions.md',
    [string]$ReportPath = '',
    [switch]$ListRules
)

$ErrorActionPreference = 'Stop'

if (-not $Root) {
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $Root = (Resolve-Path (Join-Path $here '..\..\..')).Path
}

$DefaultSources = @(
    'Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\program\database\mem\MemoryMapDB.java',
    'Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\program\database\mem\MemoryBlockDB.java',
    'Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\program\database\mem\MemoryMapDBAdapterV3.java',
    'Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\program\database\mem\JavaMemBlockStructureOracle.java',
    'Ghidra\Framework\DB\src\main\java\db\NativeMemoryView.java'
)

$Rules = @(
    @{ Id = 'R1'; Text = '语义分支：if/else if/switch/三元，不含纯空值/错误码/边界检查' },
    @{ Id = 'R2'; Text = '循环：for/while/do（纯编组循环除外；本基线全部报出，需按登记行/编组工具类角色人工判定）' },
    @{ Id = 'R3'; Text = 'db.* 内部实现引用（含 import db.<type> 与 db.<type> 限定名）' },
    @{ Id = 'R4'; Text = '表名/字段名/列号常量（*_COL、*_TABLE、*_SCHEMA、表名字符串）' },
    @{ Id = 'R5'; Text = '跨方法可变状态：非 final 实例/静态字段' },
    @{ Id = 'R6'; Text = '缓存/策略类：class/interface/enum/record 名含 Cache/Policy/Strategy' },
    @{ Id = 'R7'; Text = 'Java 回退：*Java 方法、原生路由/失效标志、原生方法内 return false/null/-1' }
)

if ($ListRules) {
    foreach ($r in $Rules) { Write-Output ("{0}  {1}" -f $r.Id, $r.Text) }
    exit 0
}

function Resolve-RepoPath([string]$rel) {
    if ([System.IO.Path]::IsPathRooted($rel)) { return $rel }
    return [System.IO.Path]::GetFullPath((Join-Path $Root $rel))
}

function Get-MaskedSource([string]$text) {
    # code: comments and string/char bodies replaced by spaces (keeps newlines).
    # noComment: comments masked, string bodies preserved (for table literals).
    $codeChars = $text.ToCharArray()
    $ncChars = $text.ToCharArray()
    $state = 'code'
    $i = 0
    while ($i -lt $text.Length) {
        $c = $text[$i]
        $n = if ($i + 1 -lt $text.Length) { $text[$i + 1] } else { [char]0 }
        switch ($state) {
            'code' {
                if ($c -eq '/' -and $n -eq '/') {
                    $codeChars[$i] = ' '; $codeChars[$i + 1] = ' '
                    $ncChars[$i] = ' '; $ncChars[$i + 1] = ' '
                    $state = 'line'; $i += 2; continue
                }
                if ($c -eq '/' -and $n -eq '*') {
                    $codeChars[$i] = ' '; $codeChars[$i + 1] = ' '
                    $ncChars[$i] = ' '; $ncChars[$i + 1] = ' '
                    $state = 'block'; $i += 2; continue
                }
                if ($c -eq '"' -or $c -eq "'") {
                    $codeChars[$i] = ' '
                    $state = if ($c -eq '"') { 'string' } else { 'char' }
                    $i++; continue
                }
                $i++
            }
            'line' {
                if ($c -eq "`r" -or $c -eq "`n") { $state = 'code'; $i++; continue }
                $codeChars[$i] = ' '; $ncChars[$i] = ' '
                $i++
            }
            'block' {
                if ($c -eq '*' -and $n -eq '/') {
                    $codeChars[$i] = ' '; $codeChars[$i + 1] = ' '; $ncChars[$i] = ' '; $ncChars[$i + 1] = ' '
                    $state = 'code'; $i += 2; continue
                }
                if ($c -ne "`r" -and $c -ne "`n") { $codeChars[$i] = ' '; $ncChars[$i] = ' ' }
                $i++
            }
            'string' {
                if ($c -eq '\') {
                    $codeChars[$i] = ' '
                    if ($i + 1 -lt $text.Length) { $codeChars[$i + 1] = ' ' }
                    $i += 2; continue
                }
                if ($c -eq '"') { $codeChars[$i] = ' '; $state = 'code'; $i++; continue }
                if ($c -ne "`r" -and $c -ne "`n") { $codeChars[$i] = ' ' }
                $i++
            }
            'char' {
                if ($c -eq '\') {
                    $codeChars[$i] = ' '
                    if ($i + 1 -lt $text.Length) { $codeChars[$i + 1] = ' ' }
                    $i += 2; continue
                }
                if ($c -eq "'") { $codeChars[$i] = ' '; $state = 'code'; $i++; continue }
                if ($c -ne "`r" -and $c -ne "`n") { $codeChars[$i] = ' ' }
                $i++
            }
        }
    }
    return @{ Code = (-join $codeChars); NoComment = (-join $ncChars) }
}

function Get-MethodName([string]$header) {
    $h = $header -replace '\s+', ' '
    # Last identifier followed by '(' before the first method-ish parenthesis.
    $h = [regex]::Replace($h, '<[^>]*>', ' ')
    $ms = [regex]::Matches($h, '([A-Za-z_$][\w$]*)\s*\(')
    if ($ms.Count -eq 0) { return '' }
    $excluded = @('if', 'else', 'for', 'while', 'switch', 'catch', 'synchronized', 'new', 'return', 'throw')
    for ($i = $ms.Count - 1; $i -ge 0; $i--) {
        $name = $ms[$i].Groups[1].Value
        if ($excluded -notcontains $name) { return $name }
    }
    return ''
}

function Get-FieldInfo([string]$line) {
    if ($line -notmatch '^\s*(private|protected|public|static|volatile|transient|synchronized|final|abstract|strictfp|native)\b') { return $null }
    if ($line -notmatch ';\s*$') { return $null }
    $m = [regex]::Match($line, '([A-Za-z_$][\w$]*)\s*(?:\[\s*\])*\s*(?:=|;)')
    if (-not $m.Success) { return $null }
    $name = $m.Groups[1].Value
    if (@('return', 'throw', 'new', 'class', 'interface', 'enum') -contains $name) { return $null }
    $mutable = ($line -notmatch '(?<![\w])final(?![\w])')
    return [pscustomobject]@{ Name = $name; Mutable = $mutable }
}

function Get-BalancedCondition([string]$text, [int]$openIndex) {
    $depth = 0
    for ($i = $openIndex; $i -lt $text.Length; $i++) {
        if ($text[$i] -eq '(') { $depth++ }
        elseif ($text[$i] -eq ')') {
            $depth--
            if ($depth -eq 0) { return $text.Substring($openIndex + 1, $i - $openIndex - 1) }
        }
    }
    return $text.Substring($openIndex + 1)
}

function Get-ConditionAfterKeyword([string]$text, [string]$keyword) {
    $idx = $text.IndexOf($keyword, [System.StringComparison]::Ordinal)
    if ($idx -lt 0) { return '' }
    $p = $idx + $keyword.Length
    while ($p -lt $text.Length -and [char]::IsWhiteSpace($text[$p])) { $p++ }
    if ($p -lt $text.Length -and $text[$p] -eq '(') { return Get-BalancedCondition $text $p }
    return $text.Substring($p)
}

function Test-AllowedBranch([string]$condition) {
    $c = $condition -replace '\s+', ' '
    if ([string]::IsNullOrWhiteSpace($c)) { return $true }
    # Error-code branches are explicitly allowed by §4.5 item 1.
    if ($c -match 'GN_[A-Z0-9_]+|status\(\)|\.ok\(\)|lastError|nativeOutcome|NATIVE_OUTCOME_') { return $true }
    # Pure null / numeric-boundary checks: no method calls, comparisons only.
    if ($c -match '[A-Za-z_$][\w$]*\s*\(') { return $false }
    if ($c -notmatch '(==|!=|<=|>=|<|>)') { return $false }
    if ($c -match '"|''') { return $false }
    if ($c -notmatch '^([\w$.\[\]]+|null|\d+|\([^()]*\))(\s*(\+|-|\*|/|%|&|\||==|!=|<=|>=|<|>)\s*([\w$.\[\]]+|null|\d+|\([^()]*\)))*\s*$') { return $false }
    return $true
}

function Split-CellList([string]$value) {
    if (-not $value) { return @() }
    return @($value -split '[,;/]' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne '-' })
}

function Read-ExemptionRegister([string]$path) {
    $full = Resolve-RepoPath $path
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw " exemption register not found: $path" }
    $lines = @(Get-Content -LiteralPath $full -Encoding UTF8)
    $headerIdx = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*\|' -and $lines[$i] -match 'C2\s*通道落点' -and $lines[$i] -match '终态归属' -and $lines[$i] -match '解除条件') { $headerIdx = $i; break }
    }
    if ($headerIdx -lt 0) { throw " register header missing (need ID/文件/方法符号/规则/登记行/C2 通道落点/终态归属/解除条件): $path" }
    $headers = @($lines[$headerIdx].Trim().Trim('|').Split('|') | ForEach-Object { $_.Trim() })
    $entries = @()
    for ($i = $headerIdx + 1; $i -lt $lines.Count; $i++) {
        $row = $lines[$i]
        if ($row -notmatch '^\s*\|') {
            if ($entries.Count -gt 0) { break } else { continue }
        }
        $cells = @($row.Trim().Trim('|').Split('|') | ForEach-Object { $_.Trim() })
        if ($cells.Count -ne $headers.Count) { throw " register row $($i + 1): expected $($headers.Count) columns, got $($cells.Count)" }
        $obj = @{}
        for ($j = 0; $j -lt $headers.Count; $j++) { $obj[$headers[$j]] = $cells[$j] }
        $id = $obj['ID']
        if (-not $id -or $id -eq '---') { continue }
        $landing = $obj['C2 通道落点']
        $terminal = $obj['终态归属']
        $release = $obj['解除条件']
        if (-not $landing -or -not $terminal -or -not $release) {
            throw " register row ${id}: C2 通道落点 / 终态归属 / 解除条件 must all be non-empty"
        }
        $ruleText = $obj['规则']
        $ruleSet = if ($ruleText -eq 'ALL') { @('ALL') } else { @(Split-CellList $ruleText) }
        if ($ruleSet.Count -eq 0) { throw " register row ${id}: empty rule set" }
        $entry = [pscustomobject]@{
            Id            = $id
            File          = $obj['文件']
            Symbols       = @(Split-CellList $obj['方法/符号'])
            Rules         = $ruleSet
            RegisteredAt  = $obj['登记行']
            Landing       = $landing
            Terminal      = $terminal
            Release       = $release
            Used          = 0
        }
        if ($entry.Symbols.Count -eq 0) { throw " register row ${id}: empty symbol set" }
        $entries += $entry
    }
    if ($entries.Count -eq 0) { throw " register has no data rows: $path" }
    return $entries
}

$report = New-Object System.Collections.Generic.List[string]
function Add-Report([string]$line = '') { $script:report.Add($line) }

$exitCode = 0
try {
    $exEntries = @(Read-ExemptionRegister $Exemptions)
    $allHits = @()
    $fileStats = @()

    foreach ($rel in $DefaultSources) {
        $full = Resolve-RepoPath $rel
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw " source file not found: $rel" }
        $raw = [System.IO.File]::ReadAllText($full)
        $mask = Get-MaskedSource $raw
        $codeLines = @($mask.Code -split "`r?`n")
        $noCommentLines = @($mask.NoComment -split "`r?`n")
        $fileName = [System.IO.Path]::GetFileName($rel)
        $role = if ($fileName -eq 'NativeMemoryView.java') { 'marshalling-tool' } else { 'shell-proxy' }

        # Method ranges + class-level fields.
        $methods = @()
        $fields = @{}
        $depth = 0
        $header = ''
        $headerStart = 0
        $currentMethod = $null
        for ($i = 0; $i -lt $codeLines.Count; $i++) {
            $line = $codeLines[$i]
            $depthAtStart = $depth
            $skipHeaderLine = $false
            if (-not $currentMethod -and $depthAtStart -eq 1) {
                if ($line -match '^\s*@') { $header = ''; $skipHeaderLine = $true }
                elseif ($line -match '^\s*(?:(?:private|protected|public|static|final|abstract|strictfp)\s+)*(?:class|interface|enum|record)\b') { $header = ''; $skipHeaderLine = $true }
                elseif ($line -match ';\s*$') {
                    $fi = Get-FieldInfo $line
                    if ($fi) { $fields[$i] = $fi }
                    $header = ''; $skipHeaderLine = $true
                }
                if (-not $skipHeaderLine) {
                    if ($header -eq '') { $headerStart = $i + 1 }
                    $header += ' ' + $line.Trim()
                }
            }
            $braceOpenIndex = -1
            for ($k = 0; $k -lt $line.Length; $k++) {
                if ($line[$k] -eq '{') { $braceOpenIndex = $k; $depth++ }
                elseif ($line[$k] -eq '}') { $depth-- }
            }
            if ($braceOpenIndex -ge 0 -and $depthAtStart -eq 1 -and -not $currentMethod -and $header) {
                $mname = Get-MethodName $header
                if ($mname) {
                    $currentMethod = [pscustomobject]@{ Name = $mname; Start = $headerStart; End = -1 }
                    $methods += $currentMethod
                }
                $header = ''
            }
            if ($currentMethod -and $depth -le 1) {
                $currentMethod.End = $i + 1
                $currentMethod = $null
            }
        }
        if ($currentMethod) { $currentMethod.End = $codeLines.Count }

        # Imported db types (wildcard import is detected but unresolved usage is a limitation).
        $dbImports = @()
        foreach ($line in $codeLines) {
            $m = [regex]::Match($line, '^\s*import\s+db\.([A-Za-z_$][\w$]*)\s*;')
            if ($m.Success) { $dbImports += $m.Groups[1].Value }
        }
        $wildcardImport = @($codeLines | Where-Object { $_ -match '^\s*import\s+db\.\*\s*;' }).Count -gt 0

        for ($i = 0; $i -lt $codeLines.Count; $i++) {
            $lineNo = $i + 1
            $code = $codeLines[$i]
            if ([string]::IsNullOrWhiteSpace($code)) { continue }
            $owner = '<class>'
            foreach ($m in $methods) {
                if ($lineNo -ge $m.Start -and $lineNo -le $m.End) { $owner = $m.Name; break }
            }
            if ($owner -eq '<class>' -and $fields.ContainsKey($i)) { $owner = 'field:' + $fields[$i].Name }

            $lineRules = @()
            $evidence = @()

            # R1 semantic branch.
            $conds = @()
            foreach ($kw in @('if', 'switch')) {
                if ($code -match "\b$kw\s*\(") { $conds += Get-ConditionAfterKeyword $code $kw }
            }
            if ($code -match 'else\s+if\s*\(') { $conds += Get-ConditionAfterKeyword $code 'if' }
            # Ternary: exclude Java generics by requiring a ':' after '?'.
            $q = $code.IndexOf('?')
            if ($q -ge 0 -and $code.IndexOf(':', $q) -gt $q) {
                $from = [Math]::Max(0, $q - 120)
                $conds += $code.Substring($from, [Math]::Min($q, $code.Length) - $from)
            }
            $badConds = @($conds | Where-Object { -not (Test-AllowedBranch $_) })
            if ($badConds.Count -gt 0) {
                $lineRules += 'R1'
                $evidence += 'R1 cond=' + (($badConds | Select-Object -First 1) -replace '\s+', ' ').Trim()
            }

            # R2 loop.
            $loopCount = ([regex]::Matches($code, '\b(for|while|do)\s*[\(\{]')).Count
            if ($loopCount -gt 0) { $lineRules += 'R2'; $evidence += "R2 loop x$loopCount" }

            # R3 db.* references.
            if ($code -match '\bdb\.[A-Za-z_$][\w$]*') {
                $lineRules += 'R3'; $evidence += 'R3 ' + ([regex]::Match($code, '\bdb\.[A-Za-z_$][\w$]*').Value)
            }
            elseif ($code -match '^\s*import\s+db\.\*\s*;') {
                $lineRules += 'R3'; $evidence += 'R3 import db.*'
            }
            else {
                foreach ($imp in $dbImports) {
                    if ($code -match "\b$imp\b" -and $code -notmatch '^\s*import\s') {
                        $lineRules += 'R3'; $evidence += "R3 unqualified $imp"; break
                    }
                }
            }

            # R4 table/field constants.
            if ($owner -like 'field:*') {
                $fn = $owner.Substring(6)
                if ($fn -match '(?i)(_col|_table|_schema|_name|_field|_key)') {
                    $lineRules += 'R4'; $evidence += "R4 const $fn"
                }
            }
            foreach ($sm in [regex]::Matches($noCommentLines[$i], '"([^"\\]|\\.)*"')) {
                if ($sm.Value -match '(?i)memory\s+blocks') {
                    $lineRules += 'R4'; $evidence += 'R4 literal ' + $sm.Value; break
                }
            }

            # R5 mutable class-level state.
            if ($fields.ContainsKey($i) -and $fields[$i].Mutable) {
                $lineRules += 'R5'; $evidence += 'R5 mutable ' + $fields[$i].Name
            }

            # R6 cache/policy classes.
            if ($code -match '\b(class|interface|enum|record)\s+\w*(Cache|Policy|Strategy)\w*') {
                $lineRules += 'R6'; $evidence += 'R6 cache/policy class'
            }

            # R7 Java fallback.
            $fallbackTokens = @('getBytesJava', 'getBlockDBNative', 'tryNativeStructure',
                'nativeMemEnabled', 'nativeStructureUnusable', 'nativeCrossReadUnusable',
                'isNativeWriteAvailable', 'canRouteWriteToNative', 'canRouteToNative',
                'putNative', 'nativeFaultCode', 'nativeUnusable', 'GN_CROSS_READ_NOT_SERVED',
                'GN_MEM_UNAVAILABLE', 'GN_MEM_NOT_IN_BLOCK', 'GN_MEM_BAD_HANDLE', 'gn_mem_')
            $fb = @()
            foreach ($tok in $fallbackTokens) { if ($code -like "*$tok*") { $fb += $tok } }
            if ($owner -match '^(tryNative|getBlockDBNative|putNative|canRoute|pushNative|isNative|ensureNative)' -and
                $code -match '^\s*return\s+(false|null|-1)\s*;') { $fb += 'native-return-fallback' }
            if ($fb.Count -gt 0) {
                $lineRules += 'R7'
                $evidence += 'R7 ' + (($fb | Select-Object -First 3) -join ',')
            }

            $lineRules = @($lineRules | Select-Object -Unique)
            foreach ($rule in $lineRules) {
                $allHits += [pscustomobject]@{
                    File     = $rel
                    FileName = $fileName
                    Line     = $lineNo
                    Rule     = $rule
                    Owner    = $owner
                    Role     = $role
                    Evidence = ($evidence | Where-Object { $_ -like "$rule*" } | Select-Object -First 1)
                    ExemptId = ''
                    Text     = $code.Trim()
                }
            }
        }
        $fileStats += [pscustomobject]@{ File = $rel; Role = $role; Lines = $codeLines.Count }
    }

    # Match hits to register entries; first matching row wins (one exemption per hit).
    foreach ($hit in $allHits) {
        foreach ($e in $exEntries) {
            $fileMatch = ($e.File -eq '*' -or $e.File -eq $hit.FileName)
            if (-not $fileMatch) { continue }
            $symbolMatch = $false
            foreach ($s in $e.Symbols) {
                if ($s -eq '*' -or $s -eq $hit.Owner -or ($hit.Owner -like 'field:*' -and $s -eq $hit.Owner.Substring(6))) {
                    $symbolMatch = $true; break
                }
            }
            if (-not $symbolMatch) { continue }
            $ruleMatch = ($e.Rules -contains 'ALL' -or $e.Rules -contains $hit.Rule)
            if (-not $ruleMatch) { continue }
            $hit.ExemptId = $e.Id
            $e.Used = [int]$e.Used + 1
            break
        }
    }

    $exempted = @($allHits | Where-Object { $_.ExemptId })
    $unexempted = @($allHits | Where-Object { -not $_.ExemptId })
    $stale = @($exEntries | Where-Object { $_.Used -eq 0 })
    if ($unexempted.Count -gt 0) { $exitCode = 1 }

    Add-Report 'THIN-SHELL STATIC SCAN (C2 / LS-1 closeout)'
    Add-Report ("Root: {0}" -f $Root)
    Add-Report ("Sources: {0} files" -f $fileStats.Count)
    foreach ($f in $fileStats) { Add-Report ("  [{0}] {1} ({2} lines)" -f $f.Role, $f.File, $f.Lines) }
    Add-Report ("Register: {0} ({1} entries)" -f $Exemptions, $exEntries.Count)
    Add-Report 'Rules: R1 semantic-branch  R2 loop  R3 db.*  R4 schema-constant  R5 mutable-state  R6 cache-policy-class  R7 java-fallback'
    Add-Report ''
    Add-Report ("SUMMARY total={0} exempted={1} unexempted={2} files={3} registerEntries={4} staleEntries={5}" -f `
        $allHits.Count, $exempted.Count, $unexempted.Count, $fileStats.Count, $exEntries.Count, $stale.Count)
    $byRule = @($allHits | Group-Object Rule | Sort-Object Name)
    Add-Report ('BY_RULE ' + (($byRule | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '))
    $byFile = @($allHits | Group-Object FileName | Sort-Object Name)
    Add-Report ('BY_FILE ' + (($byFile | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '))

    Add-Report ''
    Add-Report 'EXEMPTIONS USED (id x hits):'
    foreach ($e in @($exEntries | Where-Object { $_.Used -gt 0 })) {
        Add-Report ("  {0}  x{1}  landing={2}  terminal={3}  release={4}" -f $e.Id, $e.Used, $e.Landing, $e.Terminal, $e.Release)
    }
    if ($stale.Count -gt 0) {
        Add-Report 'STALE EXEMPTIONS (no matching hit; review register drift):'
        foreach ($e in $stale) { Add-Report ("  {0}  {1}  {2}" -f $e.Id, ($e.Symbols -join ','), ($e.RegisteredAt)) }
    }

    Add-Report ''
    Add-Report ("UNEXEMPTED HITS ({0}):" -f $unexempted.Count)
    foreach ($h in @($unexempted | Select-Object -First 250)) {
        Add-Report ("  [{0}] {1}:{2} owner={3} role={4} :: {5} :: {6}" -f `
            $h.Rule, $h.FileName, $h.Line, $h.Owner, $h.Role, $h.Evidence, $h.Text)
    }
    if ($unexempted.Count -gt 250) { Add-Report ("  ... {0} more hits omitted; see -ReportPath for the summary counts." -f ($unexempted.Count - 250)) }

    Add-Report ''
    foreach ($e in $exEntries) {
        Add-Report ("REGISTER {0} | file={1} | symbols={2} | rules={3} | lines={4} | landing={5} | terminal={6} | release={7}" -f `
            $e.Id, $e.File, ($e.Symbols -join ','), ($e.Rules -join ','), $e.RegisteredAt, $e.Landing, $e.Terminal, $e.Release)
    }

    Add-Report ''
    if ($exitCode -eq 0) {
        Add-Report 'RESULT PASS: no unexempted thin-shell hit; §4.5 gate closed for the scanned set.'
    }
    else {
        Add-Report ("RESULT FAIL: {0} unexempted thin-shell hit(s); C2 baseline remains open (no silent exemption)." -f $unexempted.Count)
    }
}
catch {
    Add-Report ''
    Add-Report ("RESULT ERROR: {0}" -f $_.Exception.Message)
    $exitCode = 2
}

$reportText = ($report -join "`r`n") + "`r`n"
Write-Output $reportText.TrimEnd()
if ($ReportPath) {
    $rp = Resolve-RepoPath $ReportPath
    $dir = Split-Path -Parent $rp
    if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    $enc = New-Object System.Text.UTF8Encoding -ArgumentList $false
    [System.IO.File]::WriteAllText($rp, $reportText, $enc)
}
exit $exitCode
