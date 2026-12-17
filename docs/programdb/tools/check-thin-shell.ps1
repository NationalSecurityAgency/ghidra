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
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-thin-shell.ps1 `
#       -Mode Ratchet -RefreshBaseline -BaselineOwner <owner> -BaselineReason <why the baseline moves>
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-thin-shell.ps1 `
#       -Mode Generated -GeneratedDir docs/programdb/proxy/generated
#
# Mode Generated is the S-1 generated-artifact gate (t1-target-spec.md §4.6 item 3): the
# proxygen output under -GeneratedDir is scanned with R1-R7/R8 and can never be exempted or
# ratcheted. Generated files are signature mirrors, so R3 (db.*) only fires outside a
# declaration/header line and R5 (mutable field) is not applied to their mirrored fields;
# every executable line is held to the same rules as product source.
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
    [string]$Exemptions = 'docs/programdb/tools/thin-shell-exemptions.md',
    [string]$ReportPath = '',
    # C9: two-layer gate. Full = scan + register (default); ScopeA = symbol whitelist must be
    # zero; Ratchet = compare the unexempted hits with the checked-in baseline (new/stale fail);
    # Generated = zero tolerance over the S-1 generated proxy artifacts only (never exemptible,
    # never in the ratchet baseline).
    [ValidateSet('Full', 'ScopeA', 'Ratchet', 'Generated')]
    [string]$Mode = 'Full',
    [string]$Baseline = 'docs/programdb/tools/thin-shell-baseline.json',
    # S-1 generated artifacts (proxygen output). They are product source that must not be
    # hand-edited, so they get their own scan and are excluded from the ratchet baseline.
    [string]$GeneratedDir = 'docs/programdb/proxy/generated',
    [string]$JsonOut = '',
    # C9/M5: regenerate the ratchet baseline from the current unexempted hits. Only valid with
    # -Mode Ratchet; refuses to run while Scope-A hits, unclassified files or R8 hooks exist, so a
    # bad state can never be baked into the baseline. Owner/Reason are recorded in the file.
    [switch]$RefreshBaseline,
    [string]$BaselineOwner = '',
    [string]$BaselineReason = '',
    [switch]$ListRules
)

$ErrorActionPreference = 'Stop'

if ($RefreshBaseline -and $Mode -ne 'Ratchet') {
    throw " -RefreshBaseline requires -Mode Ratchet (it rewrites the ratchet baseline)"
}
if ($RefreshBaseline -and (-not $BaselineOwner -or -not $BaselineReason)) {
    throw " -RefreshBaseline requires -BaselineOwner and -BaselineReason so the baseline records why it moved"
}

if (-not $Root) {
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $Root = (Resolve-Path (Join-Path $here '../../..')).Path
}

# C9: the scan set is directory level. Every Java file of the mem package is scanned, plus the
# two DB bridge classes. A new file in the package is therefore scanned automatically, and an
# unclassified file fails the gate instead of being skipped.
$MemSourceDir = 'Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem'
$BridgeSources = @(
    'Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java',
    'Ghidra/Framework/DB/src/main/java/db/NativeMemBindings.java',
    'Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/NativeEventDispatcher.java'
)

# C10: the rebuild-oracle hook lives in db.Table, which is neither a mem source nor a native
# bridge. It is scanned for the R8 rule (and the Scope-A symbols) only, so the hook cannot come
# back as a public method without dragging the whole DB core into the thin-shell baseline.
$R8OnlySources = @(
    'Ghidra/Framework/DB/src/main/java/db/Table.java'
)

# C9 role table. proxy/marshalling/value/evidence/l0-guard only; anything else is unclassified.
$RoleByFile = @{
    'NativeMemoryView.java'         = 'marshalling'
    'NativeMemBindings.java'        = 'marshalling'
    'MemSliceOracle.java'           = 'evidence'
    'ByteMappingScheme.java'        = 'value'
    'AddressSourceInfo.java'        = 'value'
    'MemoryBlockSourceInfoDB.java'  = 'value'
    'MemoryMapDB.java'              = 'l0-guard'
    'MemoryBlockDB.java'            = 'l0-guard'
    'MemoryMapDBAdapter.java'       = 'l0-guard'
    'MemoryMapDBAdapterV0.java'     = 'l0-guard'
    'MemoryMapDBAdapterV1.java'     = 'l0-guard'
    'MemoryMapDBAdapterV2.java'     = 'l0-guard'
    'MemoryMapDBAdapterV3.java'     = 'l0-guard'
    'FileBytes.java'                = 'l0-guard'
    'FileBytesAdapter.java'         = 'l0-guard'
    'FileBytesAdapterNoTable.java'  = 'l0-guard'
    'FileBytesAdapterV0.java'       = 'l0-guard'
    'NativeImageSources.java'       = 'l0-guard'
    'MemoryBlockInputStream.java'   = 'proxy'
    'NativeEventDispatcher.java'    = 'proxy'
    'SubMemoryBlock.java'           = 'proxy'
    'BitMappedSubMemoryBlock.java'  = 'proxy'
    'BufferSubMemoryBlock.java'     = 'proxy'
    'ByteMappedSubMemoryBlock.java' = 'proxy'
    'FileBytesSubMemoryBlock.java'  = 'proxy'
    'UninitializedSubMemoryBlock.java' = 'proxy'
    # Mode B 迁移（M2/M3/M4）新增的 Base/Wire/Handle：M5 登记时补齐，扫描集合不再有未分类文件。
    # Base 承接原壳的 l0-guard 语义体，Wire/Handle 只做转交与句柄记账。
    'MemoryBlockDBBase.java'        = 'l0-guard'
    'MemoryBlockDBWire.java'        = 'marshalling'
    'MemoryBlockHandle.java'        = 'marshalling'
    'MemoryMapDBBase.java'          = 'l0-guard'
    'MemoryMapDBWire.java'          = 'marshalling'
    'MemoryMapHandle.java'          = 'marshalling'
    'MemoryMapDBAdapterV3Base.java' = 'l0-guard'
    'MemoryMapDBAdapterV3Wire.java' = 'marshalling'
    'MemoryMapAdapterHandle.java'   = 'marshalling'
}

# C9 Scope-A symbol whitelist: these symbols must not exist in product source at all.
$ScopeASymbols = @(
    'getBytesJava', 'setBytesJava', 'tryNativeStructure', 'getBlockDBNative',
    'putByteJava', 'putBytesJava', 'nativeMemEnabled',
    'requireStructureOracle', 'JavaMemBlockStructureOracle'
)

$Rules = @(
    @{ Id = 'R1'; Text = '语义分支：if/else if/switch/三元，不含纯空值/错误码/边界检查' },
    @{ Id = 'R2'; Text = '循环：for/while/do（纯编组循环除外；本基线全部报出，需按登记行/编组工具类角色人工判定）' },
    @{ Id = 'R3'; Text = 'db.* 内部实现引用（含 import db.<type> 与 db.<type> 限定名）' },
    @{ Id = 'R4'; Text = '表名/字段名/列号常量（*_COL、*_TABLE、*_SCHEMA、表名字符串）' },
    @{ Id = 'R5'; Text = '跨方法可变状态：非 final 实例/静态字段' },
    @{ Id = 'R6'; Text = '缓存/策略类：class/interface/enum/record 名含 Cache/Policy/Strategy' },
    @{ Id = 'R7'; Text = 'Java 回退：*Java 方法、原生路由/失效标志、原生方法内 return false/null/-1' },
    @{ Id = 'R8'; Text = '测试旁路公开：public static void set*Oracle / public void setStructureOracle（包内可见才合格；命中即 FAIL，不可豁免）' }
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

# S-1 generated-artifact gate: the proxygen output is product source that must never be
# hand-edited (t1-target-spec.md §4.6 item 3: re-running the generator must produce an empty
# diff). It is scanned with the same R1-R7/R8 vocabulary, but it is never matched against the
# exemption register and never enters the ratchet baseline: any hit is a hard FAIL. Because the
# generator emits the mirrored declarations (fields, parameter and return types), R3 only fires
# on executable lines and R5 is not applied to those declaration-only fields.
function Invoke-GeneratedScan {
    $dir = Resolve-RepoPath $GeneratedDir
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
        throw " generated artifact directory not found: $GeneratedDir"
    }
    $files = @(Get-ChildItem -LiteralPath $dir -Recurse -Filter '*.java' -File |
        Sort-Object FullName)
    if ($files.Count -eq 0) {
        throw " no generated .java artifacts under $GeneratedDir; refusing a vacuous green"
    }

    $hits = @()
    $fileStats = @()
    foreach ($full in $files) {
        $rel = [System.IO.Path]::GetFullPath($full).Substring($Root.Length).TrimStart('\', '/') -replace '\\', '/'
        $mask = Get-MaskedSource ([System.IO.File]::ReadAllText($full))
        $codeLines = @($mask.Code -split "`r?`n")
        $noCommentLines = @($mask.NoComment -split "`r?`n")
        for ($i = 0; $i -lt $codeLines.Count; $i++) {
            $code = $codeLines[$i]
            if ([string]::IsNullOrWhiteSpace($code)) { continue }
            $lineNo = $i + 1
            # Declaration/header lines mirror the original signature surface; generated methods
            # are emitted one per line, so a header is a line that closes with ") {".
            $isHeader = ($code -match '\)\s*(throws\s+[\w$.,\s]+)?\{\s*$') -or
                ($code -match '^\s*(?:(?:public|protected|private|static|final|abstract)\s+)*(?:class|interface|enum|record)\b')
            $isField = ($code -match '^\s*(?:public|protected|private)\b') -and
                ($code -match ';\s*$') -and ($code -notmatch '=') -and ($code -notmatch '\(')
            $isDeclaration = $isHeader -or $isField -or ($code -match '^\s*(?:package|import)\b') -or
                ($code -match '^\s*@')

            $lineRules = @()
            $evidence = @()

            # R1 semantic branch.
            $conds = @()
            foreach ($kw in @('if', 'switch')) {
                if ($code -match "\b$kw\s*\(") { $conds += Get-ConditionAfterKeyword $code $kw }
            }
            if ($code -match 'else\s+if\s*\(') { $conds += Get-ConditionAfterKeyword $code 'if' }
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

            # R3 db.* in executable code (declarations are the mirrored surface).
            if (-not $isDeclaration -and $code -match '\bdb\.[A-Za-z_$][\w$]*') {
                $lineRules += 'R3'; $evidence += 'R3 ' + ([regex]::Match($code, '\bdb\.[A-Za-z_$][\w$]*').Value)
            }

            # R4 table/field constants.
            if ($isField -and $code -match '(?i)[A-Za-z_$][\w$]*(_col|_table|_schema|_name|_field|_key)[\w$]*\s*[;=]') {
                $lineRules += 'R4'; $evidence += 'R4 const'
            }
            foreach ($sm in [regex]::Matches($noCommentLines[$i], '"([^"\\]|\\.)*"')) {
                if ($sm.Value -match '(?i)memory\s+blocks') {
                    $lineRules += 'R4'; $evidence += 'R4 literal ' + $sm.Value; break
                }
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
            if ($fb.Count -gt 0) {
                $lineRules += 'R7'
                $evidence += 'R7 ' + (($fb | Select-Object -First 3) -join ',')
            }

            # R8 public test-bypass hook.
            if ($code -match 'public\s+static\s+void\s+set\w*Oracle|public\s+void\s+setStructureOracle') {
                $lineRules += 'R8'; $evidence += 'R8 public oracle hook'
            }

            foreach ($rule in @($lineRules | Select-Object -Unique)) {
                $hits += [pscustomobject]@{
                    File     = $rel
                    FileName = [System.IO.Path]::GetFileName($full)
                    Line     = $lineNo
                    Rule     = $rule
                    Evidence = ($evidence | Where-Object { $_ -like "$rule*" } | Select-Object -First 1)
                    Text     = $code.Trim()
                }
            }
        }
        $fileStats += [pscustomobject]@{ File = $rel; Lines = $codeLines.Count }
    }

    Add-Report 'GENERATED ARTIFACT ZERO-TOLERANCE SCAN (S-1 proxygen output)'
    Add-Report ("Mode: {0}" -f $Mode)
    Add-Report ("Dir: {0}" -f $GeneratedDir)
    Add-Report ("Files: {0}" -f $fileStats.Count)
    foreach ($f in $fileStats) { Add-Report ("  [generated] {0} ({1} lines)" -f $f.File, $f.Lines) }
    Add-Report 'Rules: R1 semantic-branch  R2 loop  R3 db.*(executable lines)  R4 schema-constant  R6 cache-policy-class  R7 java-fallback  R8 public-oracle-hook; R5 not applied to mirrored declarations'
    Add-Report ("SUMMARY generatedFiles={0} hits={1} exemptible=no ratchet=no" -f $fileStats.Count, $hits.Count)
    $byRule = @($hits | Group-Object Rule | Sort-Object Name)
    Add-Report ('BY_RULE ' + (($byRule | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '))
    foreach ($h in $hits) {
        Add-Report ("  [{0}] {1}:{2} :: {3} :: {4}" -f $h.Rule, $h.FileName, $h.Line, $h.Evidence, $h.Text)
    }
    Add-Report ''
    if ($hits.Count -eq 0) {
        Add-Report 'RESULT PASS: generated artifacts carry no semantic/loop/table/db/fallback/oracle hit; regenerate instead of editing.'
        return 0
    }
    Add-Report ("RESULT FAIL: {0} generated-artifact hit(s); generated files are never exemptible - fix the generator or its inputs, never the output." -f $hits.Count)
    return 1
}

if ($Mode -eq 'Generated') {
    $generatedExit = 0
    try {
        $generatedExit = Invoke-GeneratedScan
    }
    catch {
        Add-Report ''
        Add-Report ("RESULT ERROR: {0}" -f $_.Exception.Message)
        $generatedExit = 2
    }
    $generatedText = ($report -join "`r`n") + "`r`n"
    Write-Output $generatedText.TrimEnd()
    if ($ReportPath) {
        $rp = Resolve-RepoPath $ReportPath
        $rpDir = Split-Path -Parent $rp
        if (-not (Test-Path -LiteralPath $rpDir)) { [void](New-Item -ItemType Directory -Path $rpDir -Force) }
        $enc = New-Object System.Text.UTF8Encoding -ArgumentList $false
        [System.IO.File]::WriteAllText($rp, $generatedText, $enc)
    }
    exit $generatedExit
}

$exitCode = 0
try {
    $exEntries = @(Read-ExemptionRegister $Exemptions)
    $allHits = @()
    $fileStats = @()
    $scopeAHits = @()
    $sources = @()

    $memFull = Resolve-RepoPath $MemSourceDir
    if (-not (Test-Path -LiteralPath $memFull -PathType Container)) {
        throw " mem source directory not found: $MemSourceDir"
    }
    foreach ($f in @(Get-ChildItem -LiteralPath $memFull -Recurse -Filter '*.java' -File |
            Sort-Object FullName)) {
        $sources += $f.FullName
    }
    foreach ($rel in $BridgeSources) {
        $full = Resolve-RepoPath $rel
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw " source file not found: $rel" }
        $sources += $full
    }
    if ($sources.Count -eq 0) { throw " the scan set is empty; refusing to report a green gate" }

    foreach ($full in $sources) {
        $rel = [System.IO.Path]::GetFullPath($full).Substring($Root.Length).TrimStart('\', '/') -replace '\\', '/'
        $raw = [System.IO.File]::ReadAllText($full)
        $mask = Get-MaskedSource $raw
        $codeLines = @($mask.Code -split "`r?`n")
        $noCommentLines = @($mask.NoComment -split "`r?`n")
        $fileName = [System.IO.Path]::GetFileName($full)
        $role = if ($RoleByFile.ContainsKey($fileName)) { $RoleByFile[$fileName] } else { 'unclassified' }
        if ($role -eq 'unclassified') {
            $allHits += [pscustomobject]@{
                File = $rel; FileName = $fileName; Line = 0; Rule = 'ROLE'; Owner = '<file>'
                Role = $role; Evidence = 'unclassified file'; ExemptId = ''; Text = ''
            }
        }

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

            # R8 public test-bypass hook (C10): a public oracle setter would make the test-tree
            # bypass reachable from product source, so the hit is a hard FAIL and is never
            # matched against the exemption register.
            if ($code -match 'public\s+static\s+void\s+set\w*Oracle|public\s+void\s+setStructureOracle') {
                $lineRules += 'R8'
                $evidence += 'R8 public oracle hook'
            }

            foreach ($sym in $ScopeASymbols) {
                if ($code -like "*$sym*") {
                    $scopeAHits += [pscustomobject]@{
                        File = $rel; FileName = $fileName; Line = $lineNo; Symbol = $sym
                        Owner = $owner; Text = $code.Trim()
                    }
                }
            }

            # C9 role allowances: marshalling may keep error-code branches, wire offsets, pure
            # marshalling loops and handle-generation fields; value objects may keep
            # equals/hashCode/compare branches and their fields.
            if ($role -eq 'marshalling') {
                $lineRules = @($lineRules | Where-Object { @('R1', 'R2', 'R5') -notcontains $_ })
            }
            elseif ($role -eq 'value') {
                $lineRules = @($lineRules | Where-Object { $_ -ne 'R5' })
                if ($owner -match '^(equals|hashCode|compareTo|compare)$') {
                    $lineRules = @($lineRules | Where-Object { $_ -ne 'R1' })
                }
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

    foreach ($rel in $R8OnlySources) {
        $full = Resolve-RepoPath $rel
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw " source file not found: $rel" }
        $mask = Get-MaskedSource ([System.IO.File]::ReadAllText($full))
        $fileName = [System.IO.Path]::GetFileName($full)
        $lines = @($mask.Code -split "`r?`n")
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $code = $lines[$i]
            if ([string]::IsNullOrWhiteSpace($code)) { continue }
            if ($code -match 'public\s+static\s+void\s+set\w*Oracle|public\s+void\s+setStructureOracle') {
                $allHits += [pscustomobject]@{
                    File = $rel; FileName = $fileName; Line = $i + 1; Rule = 'R8'; Owner = '<r8-only>'
                    Role = 'db-bridge'; Evidence = 'R8 public oracle hook'; ExemptId = ''; Text = $code.Trim()
                }
            }
            foreach ($sym in $ScopeASymbols) {
                if ($code -like "*$sym*") {
                    $scopeAHits += [pscustomobject]@{
                        File = $rel; FileName = $fileName; Line = $i + 1; Symbol = $sym
                        Owner = '<r8-only>'; Text = $code.Trim()
                    }
                }
            }
        }
        $fileStats += [pscustomobject]@{ File = $rel; Role = 'db-bridge(r8-only)'; Lines = $lines.Count }
    }

    # Match hits to register entries; first matching row wins (one exemption per hit).
    # R8 (public test-bypass hook) is a hard FAIL: it is never matched, so no register row can
    # silence it.
    foreach ($hit in @($allHits | Where-Object { $_.Rule -ne 'R8' })) {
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
    $r8Hits = @($allHits | Where-Object { $_.Rule -eq 'R8' })
    $roleHits = @($allHits | Where-Object { $_.Rule -eq 'ROLE' })
    $stale = @($exEntries | Where-Object { $_.Used -eq 0 })

    # C9 layer A: the symbol whitelist must be empty in every mode. Any hit is a product Java
    # path or a test hook reachable from product source -> FAIL.
    $scopeACount = $scopeAHits.Count
    if ($scopeACount -gt 0) { $exitCode = 1 }

    # C9 layer B: ratchet against the checked-in baseline. Only Ratchet mode enforces it; Full
    # mode reports the same numbers and keeps the historical "unexempted means FAIL" rule.
    $ratchetNew = @()
    $ratchetGrown = @()
    $ratchetStale = @()
    $baselineCount = 0
    if ($Mode -eq 'Ratchet') {
        $baselinePath = Resolve-RepoPath $Baseline
        $currentMap = @{}
        # S-1 generated artifacts are governed by -Mode Generated (zero tolerance), never by the
        # ratchet: they are filtered out here so a generated file can neither create a baseline
        # entry nor be ratcheted into legitimacy.
        $generatedFull = [System.IO.Path]::GetFullPath((Resolve-RepoPath $GeneratedDir))
        $generatedPrefix = $generatedFull.Substring($Root.Length).TrimStart('\', '/') -replace '\\', '/'
        if ($generatedPrefix) { $generatedPrefix = $generatedPrefix.TrimEnd('/') + '/' }
        # R8 is a hard fail of its own; keeping it out of the ratchet map avoids a phantom
        # "new key" and keeps the baseline keyed on the thin-shell rules only.
        foreach ($h in @($unexempted | Where-Object {
                    $_.Rule -ne 'R8' -and
                    (-not $generatedPrefix -or -not $_.File.StartsWith($generatedPrefix, [System.StringComparison]::OrdinalIgnoreCase))
                })) {
            $key = '{0}|{1}|{2}' -f $h.FileName, $h.Owner, $h.Rule
            if (-not $currentMap.ContainsKey($key)) { $currentMap[$key] = 0 }
            $currentMap[$key] = [int]$currentMap[$key] + 1
        }
        if ($RefreshBaseline) {
            # Never bake a broken state: the refresh is only allowed once the hard fails are gone.
            if ($scopeACount -gt 0 -or $roleHits.Count -gt 0 -or $r8Hits.Count -gt 0) {
                throw (" refusing to refresh the baseline: scopeA={0} unclassified={1} r8={2}; fix them first" -f `
                    $scopeACount, $roleHits.Count, $r8Hits.Count)
            }
            $priorByKey = @{}
            if (Test-Path -LiteralPath $baselinePath -PathType Leaf) {
                $priorObj = Get-Content -LiteralPath $baselinePath -Raw -Encoding UTF8 | ConvertFrom-Json
                foreach ($b in @($priorObj.entries)) {
                    $priorByKey[('{0}|{1}|{2}' -f $b.file, $b.owner, $b.rule)] = $b
                }
            }
            $entries = @()
            foreach ($key in @($currentMap.Keys | Sort-Object)) {
                $parts = $key -split '\|', 3
                $prior = $priorByKey[$key]
                $terminal = ''
                $release = ''
                if ($prior) {
                    $terminal = $prior.terminal
                    $release = $prior.releaseCondition
                }
                $entries += [pscustomobject]@{
                    file = $parts[0]; owner = $parts[1]; rule = $parts[2]
                    count = [int]$currentMap[$key]
                    terminal = $terminal; releaseCondition = $release
                }
            }
            $payload = [pscustomobject]@{
                schema = 't1-thin-shell-baseline/1'
                unit = 'LS-1 C9/M5'
                generatedAt = (Get-Date -Format 'yyyy-MM-dd')
                sourceCommand = 'pwsh -File docs/programdb/tools/check-thin-shell.ps1 -Mode Ratchet -RefreshBaseline'
                note = ('M5 基线重生成：owner={0}；reason={1}；Scope-A=0/unclassified=0/R8=0；键为 file|owner|rule，计数为该键的未豁免命中数；生成物（{2}）由 -Mode Generated 零容忍扫描，不入基线。' -f $BaselineOwner, $BaselineReason, $GeneratedDir)
                entryCount = $entries.Count
                entries = $entries
            }
            $enc = New-Object System.Text.UTF8Encoding -ArgumentList $false
            [System.IO.File]::WriteAllText($baselinePath, ($payload | ConvertTo-Json -Depth 8), $enc)
            $baselineCount = $entries.Count
            Add-Report ("BASELINE REFRESHED: {0} ({1} entries) owner={2}" -f $baselinePath, $entries.Count, $BaselineOwner)
        }
        else {
            if (-not (Test-Path -LiteralPath $baselinePath -PathType Leaf)) {
                throw " baseline not found: $Baseline (-Mode Ratchet needs the checked-in baseline)"
            }
            $baselineObj = Get-Content -LiteralPath $baselinePath -Raw -Encoding UTF8 | ConvertFrom-Json
            $baselineMap = @{}
            foreach ($b in @($baselineObj.entries)) {
                $key = '{0}|{1}|{2}' -f $b.file, $b.owner, $b.rule
                $baselineMap[$key] = [int]$b.count
            }
            $baselineCount = $baselineMap.Count
            foreach ($key in $currentMap.Keys) {
                if (-not $baselineMap.ContainsKey($key)) {
                    $ratchetNew += [pscustomobject]@{ Key = $key; Count = $currentMap[$key] }
                }
                elseif ($currentMap[$key] -gt $baselineMap[$key]) {
                    $ratchetGrown += [pscustomobject]@{ Key = $key; Count = $currentMap[$key]; Baseline = $baselineMap[$key] }
                }
            }
            foreach ($key in $baselineMap.Keys) {
                if (-not $currentMap.ContainsKey($key)) {
                    $ratchetStale += [pscustomobject]@{ Key = $key; Baseline = $baselineMap[$key] }
                }
            }
            if ($ratchetNew.Count -gt 0 -or $ratchetGrown.Count -gt 0 -or $ratchetStale.Count -gt 0) {
                $exitCode = 1
            }
        }
    }
    elseif ($Mode -eq 'Full' -and $unexempted.Count -gt 0) {
        # Full mode keeps the historical strict rule; ScopeA mode fails only on its own rule.
        $exitCode = 1
    }
    if ($r8Hits.Count -gt 0 -or $roleHits.Count -gt 0) { $exitCode = 1 }

    Add-Report 'THIN-SHELL STATIC SCAN (C2 / LS-1 closeout)'
    Add-Report ("Mode: {0}" -f $Mode)
    Add-Report ("Root: {0}" -f $Root)
    Add-Report ("Sources: {0} files (mem/**/*.java + NativeMemoryView.java + NativeMemBindings.java)" -f $fileStats.Count)
    foreach ($f in $fileStats) { Add-Report ("  [{0}] {1} ({2} lines)" -f $f.Role, $f.File, $f.Lines) }
    Add-Report ("Register: {0} ({1} entries)" -f $Exemptions, $exEntries.Count)
    Add-Report 'Rules: R1 semantic-branch  R2 loop  R3 db.*  R4 schema-constant  R5 mutable-state  R6 cache-policy-class  R7 java-fallback  R8 public-oracle-hook'
    Add-Report ''
    Add-Report ("SCOPE-A symbols={0} unexempted_A={1}" -f $ScopeASymbols.Count, $scopeACount)
    foreach ($h in @($scopeAHits | Select-Object -First 50)) {
        Add-Report ("  [A] {0}:{1} owner={2} symbol={3} :: {4}" -f $h.FileName, $h.Line, $h.Owner, $h.Symbol, $h.Text)
    }
    Add-Report ''
    Add-Report ("SUMMARY total={0} exempted={1} unexempted={2} r8PublicOracle={3} unclassified={4} files={5} registerEntries={6} staleEntries={7}" -f `
        $allHits.Count, $exempted.Count, $unexempted.Count, $r8Hits.Count, $roleHits.Count, $fileStats.Count, $exEntries.Count, $stale.Count)
    if ($Mode -eq 'Ratchet') {
        Add-Report ("RATCHET new={0} grown={1} stale={2} unexempted={3} baseline={4}" -f `
            $ratchetNew.Count, $ratchetGrown.Count, $ratchetStale.Count, $unexempted.Count, $baselineCount)
        Add-Report ("RATCHET SCOPE: generated artifacts excluded from the baseline ({0})" -f $GeneratedDir)
        foreach ($x in $ratchetNew) { Add-Report ("  [new] {0} x{1}" -f $x.Key, $x.Count) }
        foreach ($x in $ratchetGrown) { Add-Report ("  [grown] {0} x{1} > baseline {2}" -f $x.Key, $x.Count, $x.Baseline) }
        foreach ($x in $ratchetStale) { Add-Report ("  [stale] {0} baseline {1} has no current hit" -f $x.Key, $x.Baseline) }
    }
    $byRule = @($allHits | Group-Object Rule | Sort-Object Name)
    Add-Report ('BY_RULE ' + (($byRule | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '))
    $byFile = @($allHits | Group-Object FileName | Sort-Object Name)
    Add-Report ('BY_FILE ' + (($byFile | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' '))

    if ($JsonOut) {
        $jsonPath = Resolve-RepoPath $JsonOut
        $jsonDir = Split-Path -Parent $jsonPath
        if (-not (Test-Path -LiteralPath $jsonDir)) { [void](New-Item -ItemType Directory -Path $jsonDir -Force) }
        $jsonHits = @($unexempted | ForEach-Object {
            [pscustomobject]@{ file = $_.FileName; owner = $_.Owner; rule = $_.Rule; line = $_.Line; role = $_.Role; text = $_.Text }
        })
        $payload = [pscustomobject]@{
            mode = $Mode
            root = $Root
            files = $fileStats.Count
            scopeA = @($scopeAHits | ForEach-Object { [pscustomobject]@{ file = $_.FileName; line = $_.Line; symbol = $_.Symbol } })
            unexempted = $jsonHits
            summary = [pscustomobject]@{ total = $allHits.Count; exempted = $exempted.Count; unexempted = $unexempted.Count; r8 = $r8Hits.Count; unclassified = $roleHits.Count; stale = $stale.Count }
        }
        $enc = New-Object System.Text.UTF8Encoding -ArgumentList $false
        [System.IO.File]::WriteAllText($jsonPath, ($payload | ConvertTo-Json -Depth 8), $enc)
        Add-Report ("JSON: {0}" -f $jsonPath)
    }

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
    Add-Report ("UNCLASSIFIED FILES ({0}) - hard fail, the role table must learn the file:" -f $roleHits.Count)
    foreach ($h in $roleHits) { Add-Report ("  [ROLE] {0}" -f $h.File) }

    Add-Report ''
    Add-Report ("R8 PUBLIC ORACLE HOOKS ({0}) - hard fail, never exemptible:" -f $r8Hits.Count)
    foreach ($h in $r8Hits) {
        Add-Report ("  [R8] {0}:{1} owner={2} :: {3}" -f $h.FileName, $h.Line, $h.Owner, $h.Text)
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
    if ($Mode -eq 'Ratchet') {
        Add-Report ("RESULT RATCHET: new={0} grown={1} stale={2} unexempted={3} (baseline {4}) scopeA={5}" -f `
            $ratchetNew.Count, $ratchetGrown.Count, $ratchetStale.Count, $unexempted.Count, $baselineCount, $scopeACount)
    }
    if ($exitCode -eq 0) {
        Add-Report 'RESULT PASS: scope-A symbol whitelist empty, every role classified, no public oracle hook; no unexempted hit beyond the ratchet baseline.'
    }
    else {
        Add-Report ("RESULT FAIL: scopeA={0} unexempted={1} r8={2} unclassified={3}; no silent exemption." -f `
            $scopeACount, $unexempted.Count, $r8Hits.Count, $roleHits.Count)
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
