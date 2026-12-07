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

# 3. Header declarations and Rust exports stay in step.
$decls = @(Select-String -Path $header -Pattern '\bgn_code_[a-z0-9_]+\s*\(')
$exports = @(Select-String -Path $ffi -Pattern 'pub\s+extern\s+"C"\s+fn\s+gn_code_[a-z0-9_]+') +
    @(Select-String -Path $ffi -Pattern 'code_iter_(open|close)!\(gn_code_[a-z0-9_]+')
if ($decls.Count -eq $exports.Count) {
    Pass 'header-export-count' ("{0} declarations = {1} exports" -f $decls.Count, $exports.Count)
}
else {
    Fail 'header-export-count' ("{0} declarations != {1} exports" -f $decls.Count, $exports.Count)
}

# 4. ABI is append-only: no pre-existing GN_API line may disappear. HEAD
# already contains master, so the branch diff against master shows only the
# code work; any '-' GN_API line is a removal of a published symbol.
Push-Location $Repo
try {
    $removed = @(git diff --unified=0 master HEAD -- native/ghidra-native/include/ghidra_native_db.h |
        Select-String '^-GN_API')
    if ($removed.Count -eq 0) { Pass 'abi-append-only' }
    else { Fail 'abi-append-only' (($removed | ForEach-Object { $_.Line }) -join ' | ') }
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

if ($failed -eq 0) {
    Write-Output 'RESULT PASS'
    exit 0
}
Write-Output ("RESULT FAIL ({0})" -f $failed)
exit 1
