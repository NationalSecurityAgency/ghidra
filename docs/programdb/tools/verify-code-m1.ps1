param(
    [string]$Repo = 'D:\prog\github\ghidra-l2code'
)

$ErrorActionPreference = 'Stop'
$failed = 0

function Pass([string]$name, [string]$detail = '') {
    Write-Output ("PASS {0}{1}" -f $name, $(if ($detail) { ": $detail" } else { '' }))
}
function Fail([string]$name, [string]$detail) {
    Write-Output ("FAIL {0}: {1}" -f $name, $detail)
    $script:failed++
}

$pkg = Join-Path $Repo 'Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\program\database\code'
$adapter = Join-Path $pkg 'NativeCodeAdapter.java'
$header = Join-Path $Repo 'native\ghidra-native\include\ghidra_native_db.h'
$ffi = Join-Path $Repo 'native\ghidra-native\src\db\ffi_code.rs'

# 1. The code package may keep DBRecord/RecordIterator in the existing Java
# adapters, but the native adapter must not carry a second storage decoding.
$hits = @(Select-String -Path $adapter -Pattern 'import\s+db\.DBRecord|import\s+db\.RecordIterator|new\s+.*RecordIterator')
if ($hits.Count -eq 0) { Pass 'native-adapter-no-record-api' }
else { Fail 'native-adapter-no-record-api' ("{0} hit(s)" -f $hits.Count) }

# 2. NativeCodeView is reached only through the single adapter.
$refs = @(Get-ChildItem -Path $pkg -Filter *.java |
    Where-Object { $_.Name -ne 'NativeCodeAdapter.java' } |
    Select-String -Pattern 'NativeCodeView')
if ($refs.Count -eq 0) { Pass 'native-view-single-adapter' }
else { Fail 'native-view-single-adapter' (($refs | ForEach-Object { $_.Filename }) -join ',') }

# 3. Header declarations and Rust exports stay in step (names, not just counts).
$declNames = @((Select-String -Path $header -Pattern '\bgn_code_[a-z0-9_]+\s*\(').Matches |
    ForEach-Object { $_.Value -replace '\s*\($', '' } | Sort-Object -Unique)
$exportNames = @(((Select-String -Path $ffi -Pattern 'pub\s+extern\s+"C"\s+fn\s+gn_code_[a-z0-9_]+').Matches |
    ForEach-Object { ($_.Value -split '\s+')[-1] }) +
    ((Select-String -Path $ffi -Pattern 'code_iter_(open|close)!\(gn_code_[a-z0-9_]+').Matches |
    ForEach-Object { $_.Value -replace '^.*?\(', '' }) | Sort-Object -Unique)
$onlyDecl = @($declNames | Where-Object { $_ -notin $exportNames })
$onlyExp = @($exportNames | Where-Object { $_ -notin $declNames })
if (($onlyDecl.Count -eq 0) -and ($onlyExp.Count -eq 0)) {
    Pass 'header-export-count' ("{0} declarations = {1} exports (names match)" -f $declNames.Count, $exportNames.Count)
}
else {
    Fail 'header-export-count' ("missing export: {0}; missing decl: {1}" -f ($onlyDecl -join ','), ($onlyExp -join ','))
}

# 4. ABI is append-only: no pre-existing GN_API line may disappear.
#
# The baseline must be the fork point (merge-base), NOT `master`. When the
# branch lags master, `git diff master HEAD` reports every symbol master gained
# as a deletion, so the check failed on a branch that removed nothing. Compare
# against merge-base instead: that is exactly "what this branch changed".
#
# The comparison is against the WORKING TREE (no second rev), because this gate
# runs before a commit: `diff base HEAD` would ignore an uncommitted deletion,
# which is precisely the mistake the gate exists to catch.
#
# If the branch is level with master the merge-base is master itself and this
# degenerates to the old behaviour. If no merge-base exists (unrelated
# histories) the check cannot be evaluated and is reported as skipped rather
# than silently passing.
Push-Location $Repo
try {
    $base = $null
    git rev-parse --verify --quiet master *> $null
    if ($LASTEXITCODE -eq 0) {
        $base = (git merge-base master HEAD 2>$null)
        if ($LASTEXITCODE -ne 0) { $base = $null }
    }
    if (-not $base) {
        # No master, or unrelated histories: the check cannot be evaluated, so
        # it must NOT count as a pass (2026-12-12 review: fake-green guard).
        Fail 'abi-append-only' 'cannot evaluate: no merge-base with master (refusing silent pass)'
    }
    else {
        $removed = @(git diff --unified=0 $base -- native/ghidra-native/include/ghidra_native_db.h |
            Select-String '^-GN_API')
        if ($removed.Count -eq 0) {
            Pass 'abi-append-only' ("baseline merge-base {0}" -f $base.Substring(0, 8))
        }
        else {
            Fail 'abi-append-only' (($removed | ForEach-Object { $_.Line }) -join ' | ')
        }
    }
}
finally {
    Pop-Location
}

# 5. Design criteria and plan tasks stay linked.
$design = Join-Path $Repo 'docs\programdb\design\l2-slice-code-design.md'
$plan = Join-Path $Repo 'docs\programdb\plans\2026-12-07-ls2-code-m1.md'
if ((Test-Path $design) -and (Select-String -Path $design -Pattern '4\.4' -Quiet)) {
    Pass 'design-criteria-present'
}
else { Fail 'design-criteria-present' 'design §4.4 missing' }

$tasks = @(Select-String -Path $plan -Pattern '### Task (1[0-2]|[1-9]):')
if ($tasks.Count -ge 10) { Pass 'plan-task-index' ("{0} tasks" -f $tasks.Count) }
else { Fail 'plan-task-index' ("{0} tasks" -f $tasks.Count) }

# 6. The M2 write path belongs to `Table`, and it must stay there.
#
# `Table.putRecord`/`deleteRecord` already route to the native storage when one
# is bound (`putNativeRecord` / `deleteNativeRecord`); that routing predates the
# code slice (003895bcc9, 2026-11-29). It is the ONLY write path: the native
# record write goes through `gn_table_put`/`gn_table_delete`, and `Table` keeps
# `rootBufferId` / `recordCount` / `maximumKey` in step with the result.
#
# M2 originally planned six `gn_code_*_put/delete` exports plus Java-side encode
# helpers, i.e. a SECOND write path that would leave that ledger stale and put
# storage semantics back in the shell while native is on. It was reverted in
# f3dd33ce96. The three checks below pin the outcome, in both directions:
# the routing must still be present, and no second path may reappear.
function Test-Route([string]$file, [string]$signature, [string]$target, [string]$label) {
    $lines = @(Get-Content -Path $file)
    $start = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match $signature) { $start = $i; break }
    }
    if ($start -lt 0) {
        Fail $label ("{0} not found in {1}" -f $signature, (Split-Path $file -Leaf))
        return
    }
    # The dispatch sits in the first few statements of the body, before any
    # comment block of the fallback branch; 40 lines is generous but bounded.
    #
    # The pattern must match the CALL, not the private method's declaration:
    # `putNativeRecord` is defined ~20 lines below `putRecord`, inside this very
    # window, so a bare `putNativeRecord\(` matches even after the call is
    # deleted. (First version of this check did exactly that and stayed green on
    # a mutated file.) The argument list disambiguates: the declaration takes
    # `(TableStorage storage, DBRecord record)`, the call takes `(storage, record)`.
    $end = [Math]::Min($start + 40, $lines.Count - 1)
    $body = $lines[$start..$end] -join "`n"
    if ($body -match $target) { Pass $label }
    else { Fail $label ("{0} does not route to {1}" -f $signature, $target) }
}

$table = Join-Path $Repo 'Ghidra\Framework\DB\src\main\java\db\Table.java'
Test-Route $table 'public\s+void\s+putRecord\(DBRecord\s+record\)' `
    'putNativeRecord\(storage,\s*record\)' 'table-put-routes-to-native'
Test-Route $table 'public\s+boolean\s+deleteRecord\(long\s+key\)' `
    'deleteNativeRecord\(storage,\s*key\)' 'table-delete-routes-to-native'

# 7. No code-layer write exports: the record write is the table write.
#
# Checked on both sides of the boundary. A `gn_code_*_put/delete` in the header
# without a Rust export (or the reverse) is exactly the half-landed state the
# revert had to clean up, so both counts are asserted to be zero rather than
# merely equal.
$codeWritesHeader = @(Select-String -Path $header -Pattern '\bgn_code_[a-z0-9_]*(put|delete)\s*\(')
$codeWritesRust = @(Select-String -Path $ffi -Pattern 'pub\s+extern\s+"C"\s+fn\s+gn_code_[a-z0-9_]*(put|delete)')
if (($codeWritesHeader.Count -eq 0) -and ($codeWritesRust.Count -eq 0)) {
    Pass 'code-no-write-exports' 'record writes go through gn_table_put/gn_table_delete'
}
else {
    Fail 'code-no-write-exports' ("header={0} rust={1}" -f $codeWritesHeader.Count, $codeWritesRust.Count)
}

# 8. The native adapter carries no write API of its own.
#
# `NativeCodeAdapter` is a read projection. If it grows `putRecord` /
# `deleteRecord` / `createRecord` (or calls a code-layer write export), the
# second write path is back.
$adapterWrites = @(Select-String -Path $adapter -Pattern '\b(putRecord|deleteRecord|createRecord)\s*\(|gn_code_[a-z0-9_]*(put|delete)')
if ($adapterWrites.Count -eq 0) { Pass 'native-adapter-no-write-api' }
else { Fail 'native-adapter-no-write-api' ("{0} hit(s)" -f $adapterWrites.Count) }

# 9. LS-2 code-M3: the kernel row codec is the only codec for the three main
# tables.
#
# `NativeTableStorage.put` must try `rowCodec.encode` first and keep
# `DBRecordCodec.encode` as the one Java fallback. Decoding must go through the
# single `decodeBody` helper, so a second Java decode site (a hidden second
# codec) can not reappear.
$table = Join-Path $Repo 'Ghidra\Framework\DB\src\main\java\db\NativeTableStorage.java'
$tableText = Get-Content -Path $table -Raw
if (($tableText -match 'rowCodec != null\)\s*\{\s*int encoded = rowCodec\.encode\(') -and
    ($tableText -match 'else\s*\{\s*DBRecordCodec\.encode\(')) {
    Pass 'table-put-routes-code-rowcodec'
}
else {
    Fail 'table-put-routes-code-rowcodec' 'rowCodec.encode is not the first branch of put'
}
$javaDecodes = @(Select-String -Path $table -Pattern 'DBRecordCodec\.decode\(')
if ($javaDecodes.Count -eq 1) { Pass 'rowcodec-single-decode-dispatch' }
else { Fail 'rowcodec-single-decode-dispatch' ("{0} Java decode sites" -f $javaDecodes.Count) }

# 10. The row codec is reachable only through NativeTableStorage.
#
# The code domain must not import it or call a `gn_code_*_encode/decode`
# directly; that would move the body layout back into the shell.
$codec = Join-Path $Repo 'Ghidra\Framework\DB\src\main\java\db\NativeCodeRowCodec.java'
$codePkg = Join-Path $Repo 'Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\program\database\code'
$refs = @(Get-ChildItem -Path $codePkg -Filter *.java |
    Select-String -Pattern 'NativeCodeRowCodec|gn_code_[a-z0-9_]*_(encode|decode)')
if ($refs.Count -eq 0 -and (Test-Path $codec)) { Pass 'rowcodec-single-boundary' }
else { Fail 'rowcodec-single-boundary' ("{0} hit(s)" -f $refs.Count) }

# 11. LS-2 code-M3-4: `Prototypes`/`ContextTable` select the kernel codec too.
#
# The two schemas are matched exactly (key name, field types, field names), so
# the body layout of both tables stays in `code.rs`, not in the shell.
$codecText = Get-Content -Path $codec -Raw
if (($codecText -match 'PROTOTYPE') -and ($codecText -match '"Bytes"') -and
    ($codecText -match 'CONTEXT') -and ($codecText -match '"Register Context"')) {
    Pass 'rowcodec-proto-context-schemas'
}
else {
    Fail 'rowcodec-proto-context-schemas' 'schema match for Prototypes/ContextTable is missing'
}

# 12. LS-2 #10 (UC-C2 residual, DA181): the key high-water mark has ONE ledger,
# owned by the kernel for bound native tables.
#
# Evidence bar: master column 7 is written only through `persist_max_key` in
# engine.rs, and `Table.getKey()` reads it through the kernel on the native
# branch. `maximum + 1` / `getMaxKey() + 1` remain legal only in the
# `storage == null` (Java oracle) branch and in `getMaxKey()` itself.
$engineRs = Join-Path $Repo 'native\ghidra-native\src\db\btree\engine.rs'
$engineText = Get-Content -Path $engineRs -Raw
$tableText = Get-Content -Path (Join-Path $Repo 'Ghidra\Framework\DB\src\main\java\db\Table.java') -Raw
$getKeyMatch = [regex]::Match($tableText,
    'long\s+getKey\s*\(\s*\)\s*\{([\s\S]*?)\n\t\}', 'Singleline')
$getKeyBody = if ($getKeyMatch.Success) { $getKeyMatch.Groups[1].Value } else { '' }
$nativeBranchOk = $getKeyBody -match 'storage\s*!=\s*null' -and
    $getKeyBody -match 'storage\.allocKey\(\)'
$nativeArithmetic = [regex]::Matches($getKeyBody, '(?:maximum|getMaxKey\(\))\s*\+\s*1')
$nativeElseArithmeticOk = $getKeyBody -match 'else\s*\{[^}]*maximum\s*==\s*Long\.MIN_VALUE[^}]*maximum\s*\+\s*1'
$elseIndex = $getKeyBody.IndexOf('else')
$arithBeforeElse = @($nativeArithmetic | Where-Object { $getKeyBody.IndexOf($_.Value) -lt $elseIndex })
$inElseOnly = $nativeElseArithmeticOk -and ($arithBeforeElse.Count -eq 0)
$persistCount = ([regex]::Matches($engineText, 'persist_max_key\s*\(')).Count
# Exactly one definition + the two raising/clearing callers (note_key_used,
# clear_keys). A new call site would be a second ledger write point.
$col7Unique = $persistCount -eq 3 -and
    ($engineText -match 'fn persist_max_key') -and
    ($engineText -match 'fn note_key_used') -and
    ($engineText -match 'fn clear_keys')
$deleteAllOk = $tableText -match 'deleteNativeAll[\s\S]*?storage\.clearKeys\(\)'
$noKeyExporter = @(Select-String -Path $header -Pattern '\bgn_code_[a-z0-9_]*key').Count -eq 0
if ($nativeBranchOk -and $inElseOnly -and $col7Unique -and $deleteAllOk -and $noKeyExporter) {
    Pass 'rowcodec-key-allocation-single'
}
else {
    Fail 'rowcodec-key-allocation-single' ("native allocKey={0} arithmetic-in-else-only={1} col7-writes(persist_max_key calls incl. def)={2} deleteAll-clears={3} no-gn_code-key={4}" -f $nativeBranchOk, $inElseOnly, $persistCount, $deleteAllOk, $noKeyExporter)
}

if ($failed -eq 0) {
    Write-Output 'RESULT PASS'
    exit 0
}
Write-Output ("RESULT FAIL ({0})" -f $failed)
exit 1
