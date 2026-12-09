# Cross-checks the native header against the Rust exports.
#
# LS-4 前置缺口 ③: 12 exports shipped in `native/ghidra-native/src/**` without a
# declaration in `native/ghidra-native/include/ghidra_native_db.h` (3 table
# range/anchored iterators + 9 bmgr/chained + the link canary). This script is the
# gate that keeps the header and the exports in step: it fails on any symbol that
# exists on only one side.
#
# Usage (from the repository root, Windows PowerShell 5.1+):
#   powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/check-header-exports.ps1
#
# Exit codes: 0 = declarations and exports are the same set; 1 = difference found;
# 2 = one side could not be read. Read-only: it inspects text, it never builds.

[CmdletBinding()]
param(
    [string]$Root = '',
    [string]$Header = 'native\ghidra-native\include\ghidra_native_db.h',
    [string]$Src = 'native\ghidra-native\src'
)

$ErrorActionPreference = 'Stop'

if (-not $Root) {
    # `$PSScriptRoot` is not populated for every invocation form (PowerShell 5.1 -File);
    # `$MyInvocation.MyCommand.Path` is.
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $Root = (Resolve-Path (Join-Path $here '..\..\..')).Path
}

$headerPath = Join-Path $Root $Header
$srcPath = Join-Path $Root $Src
if (-not (Test-Path -LiteralPath $headerPath)) { Write-Host "no header at $headerPath"; exit 2 }
if (-not (Test-Path -LiteralPath $srcPath)) { Write-Host "no source tree at $srcPath"; exit 2 }

# `GN_API <type> gn_name(` - the type may end in '*' glued to the name (`const char *gn_last_error`).
$declared = @(Select-String -LiteralPath $headerPath -Pattern 'GN_API\s+[A-Za-z0-9_ ]+\*?\s*(gn_[a-z0-9_]+)\s*\(' -AllMatches |
    ForEach-Object { $_.Matches } | ForEach-Object { $_.Groups[1].Value }) | Sort-Object -Unique

# Two export forms count: a written `pub extern "C" fn gn_name(` and a symbol a
# macro writes on the caller's behalf (`code_iter_open!(gn_code_inst_iter_open)` in
# `ffi_code.rs`), which has no `fn` keyword of its own.
$exported = @()
foreach ($file in Get-ChildItem -LiteralPath $srcPath -Recurse -Filter '*.rs') {
    foreach ($hit in (Select-String -LiteralPath $file.FullName -Pattern 'pub extern "C" fn (gn_[a-z0-9_]+)|[A-Za-z0-9_]+!\(\s*(gn_[a-z0-9_]+)\s*\)' -AllMatches)) {
        foreach ($match in $hit.Matches) {
            $name = if ($match.Groups[1].Value) { $match.Groups[1].Value } else { $match.Groups[2].Value }
            $exported += $name
        }
    }
}
$exported = @($exported) | Sort-Object -Unique

$missingDecl = @($exported | Where-Object { $declared -notcontains $_ })
$missingExport = @($declared | Where-Object { $exported -notcontains $_ })

"declarations=$($declared.Count) exports=$($exported.Count)"
if ($missingDecl.Count -eq 0 -and $missingExport.Count -eq 0) {
    "RESULT PASS: every export is declared and every declaration is exported"
    exit 0
}
if ($missingDecl.Count -gt 0) { "undeclared exports:"; $missingDecl | ForEach-Object { "  $_" } }
if ($missingExport.Count -gt 0) { "declared but not exported:"; $missingExport | ForEach-Object { "  $_" } }
"RESULT FAIL: header and exports disagree"
exit 1
