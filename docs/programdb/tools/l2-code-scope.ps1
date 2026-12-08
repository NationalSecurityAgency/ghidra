# l2-code-scope.ps1 — L2 切片范围勘定（LS-2 code / mem-row1）
#
# 用途：把「CodeManager 代码量/依赖面未知」变成可复跑的数字。
# 用法：pwsh -NoProfile -File docs/programdb/tools/l2-code-scope.ps1
# 输出：管道分隔表，列 = package|files|lines|dbstar|dbexact|putRecord|getRecord
#   dbstar   = `import db.*;` 出现次数（通配导入，依赖面不可静态界定）
#   dbexact  = `import db.<具体类>` 次数（依赖面可静态界定）
#   put/get  = `.putRecord(` / `.getRecord(` 调用次数（DBRecord 直写/直读点）
#
# 口径说明：行数 = 非空行（Get-Content | Measure-Object -Line 不计空行），四包口径一致故可横向比较；
# 需要物理行数时自己加空行计数，不要与本脚本的数混用。
# 对照包（symbol/mem/map）用于把 code 片放到已完成片的尺度上比较。

param(
    [string]$RepositoryRoot = ''
)

if ([string]::IsNullOrWhiteSpace($RepositoryRoot)) {
    $RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
}

$packages = [ordered]@{
    'program/database/code'   = 'Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code'
    'program/database/symbol' = 'Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/symbol'
    'program/database/mem'    = 'Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem'
    'program/database/map'    = 'Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/map'
    'program/model/listing'   = 'Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/listing'
}

"package|files|lines|dbstar|dbexact|putRecord|getRecord"

foreach ($name in $packages.Keys) {
    $dir = Join-Path $RepositoryRoot $packages[$name]
    if (-not (Test-Path $dir)) {
        "{0}|MISSING|-|-|-|-|-" -f $name
        continue
    }
    $files = Get-ChildItem -Path $dir -Filter *.java -File
    if ($files.Count -eq 0) {
        "{0}|0|0|0|0|0|0" -f $name
        continue
    }
    $lines = (Get-Content -Path $files.FullName | Measure-Object -Line).Lines
    $dbstar = (Select-String -Path $files.FullName -Pattern '^\s*import\s+db\.\*;').Count
    $dbexact = (Select-String -Path $files.FullName -Pattern '^\s*import\s+db\.[A-Za-z]').Count
    $put = (Select-String -Path $files.FullName -Pattern '\.putRecord\(').Count
    $get = (Select-String -Path $files.FullName -Pattern '\.getRecord\(').Count
    "{0}|{1}|{2}|{3}|{4}|{5}|{6}" -f $name, $files.Count, $lines, $dbstar, $dbexact, $put, $get
}
