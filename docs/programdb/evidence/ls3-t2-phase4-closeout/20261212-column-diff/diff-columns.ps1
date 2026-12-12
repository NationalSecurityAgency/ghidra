param(
    [Parameter(Mandatory=$true)][string]$Left,
    [Parameter(Mandatory=$true)][string]$Right,
    [string]$OutFile = ''
)

# Column-level diff of SymbolsDump.java dumps, restricted to common keys.
# Dump format: key<TAB>col0<TAB>...<TAB>col14 ("null" means absent sparse field).
# Column names follow SymbolDatabaseAdapterV6.V6_SYMBOL_SCHEMA (V6, 15 columns).

$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false)

$names = @(
    '0 Name(String)', '1 Address(Long)', '2 Namespace(Long)', '3 SymbolType(Byte)',
    '4 Flags(Byte)', '5 LocatorHash(Long)', '6 Primary(Long)', '7 Datatype(Long)',
    '8 VariableOffset(Int)', '9 OrigImportName(String)', '10 ExtProgAddr(String)',
    '11 Comment(String)', '12 LibPath(String)', '13 LibOrdinal(Int)', '14 LibraryId(Long)'
)

function Load-Dump([string]$path) {
    $map = @{}
    foreach ($line in [IO.File]::ReadAllLines($path)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $parts = $line -split "`t"
        if ($parts.Count -lt 2) { continue }
        $key = [int64]::Parse($parts[0])
        $map[$key] = [string[]]$parts[1..($parts.Count - 1)]
    }
    return $map
}

$leftMap = Load-Dump $Left
$rightMap = Load-Dump $Right
$common = @($leftMap.Keys | Where-Object { $rightMap.ContainsKey($_) } | Sort-Object)
$leftOnly = @($leftMap.Keys | Where-Object { -not $rightMap.ContainsKey($_) })
$rightOnly = @($rightMap.Keys | Where-Object { -not $leftMap.ContainsKey($_) })

$line = @()
$line += "left=$Left rows=$($leftMap.Count)"
$line += "right=$Right rows=$($rightMap.Count)"
$line += "common=$($common.Count) leftOnly=$($leftOnly.Count) rightOnly=$($rightOnly.Count)"
$line += "note=only common keys are compared column-by-column; missing-key columns are not counted"
$line += ''
$line += ('{0,-3} {1,-25} {2,10} {3,-12} {4}' -f 'Col', 'Name', 'DiffRows', 'DiffPct', 'ExampleKeys(first 8)')
$line += ('-' * 110)

$rows = foreach ($col in 0..14) {
    $diffKeys = [System.Collections.Generic.List[long]]::new()
    foreach ($key in $common) {
        $lc = $leftMap[$key]
        $rc = $rightMap[$key]
        $lv = if ($col -lt $lc.Count) { $lc[$col] } else { '<MISSING>' }
        $rv = if ($col -lt $rc.Count) { $rc[$col] } else { '<MISSING>' }
        if ($lv -cne $rv) { $diffKeys.Add($key) }
    }
    $examples = @($diffKeys | Select-Object -First 8) -join ','
    $pct = if ($common.Count -gt 0) { '{0:P2}' -f ($diffKeys.Count / $common.Count) } else { 'n/a' }
    ('{0,-3} {1,-25} {2,10} {3,-12} {4}' -f $col, ($names[$col] -replace '^\d+ ', ''), $diffKeys.Count, $pct, $examples)
}
$line += $rows

$text = $line -join "`r`n"
$text
if ($OutFile) { [IO.File]::WriteAllText($OutFile, $text + "`r`n", $utf8) }
