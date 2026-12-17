# proxygen 启动包装（PowerShell）：只做 JAVA 解析与参数透传，不做任何参数翻译。
#
#   pwsh docs/programdb/tools/proxygen/run-proxygen.ps1 --check `
#       --manifest docs/programdb/tools/proxygen/fixture/manifest.json `
#       --plan docs/programdb/tools/proxygen/fixture/plan.json `
#       --type-map docs/programdb/tools/proxygen/fixture/type-map.json `
#       --out docs/programdb/tools/proxygen/fixture/generated/java
[CmdletBinding()]
param([Parameter(ValueFromRemainingArguments = $true)][string[]]$ProxygenArgs)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$java = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin/java' } else { 'java' }
& $java (Join-Path $here 'ProxyGen.java') @ProxygenArgs
exit $LASTEXITCODE
