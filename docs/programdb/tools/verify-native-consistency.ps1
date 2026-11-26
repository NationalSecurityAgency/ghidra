# verify-native-consistency.ps1
#
# L0 native-kernel pre-flight check (read-only; no Java, no gradle, no cargo).
#
# Question answered: "is the native kernel the JVM will actually load the one this
# build produced?"  The build-id guard (db.buffers.NativeKernelLoader) compares
# ghidra.native.kernel.sha256 from ghidra_native_build.properties INSIDE DB.jar with
# the sha256 of the DLL it loads. If the three copies disagree, the guard logs a WARN
# and disables the native backend -- the run then measures pure Java while looking
# like a native run. That failure mode has already invalidated one experiment, so
# check the three copies before trusting any native evidence.
#
# Checks
#   [1] DLL          build/os/win_x86_64/ghidra_native.dll      : size, mtime, sha256
#   [2] resource     build/resources/main/ghidra_native_build.properties : value
#   [3] packaged     entry ghidra_native_build.properties inside build/libs/<Module>.jar
#   [4] C ABI face   ASCII scan of the DLL bytes: gn_abi_version, gn_bfile_*,
#                    gn_bmgr_*, gn_bmgr_save, gn_bmgr_save_as -- string-table
#                    presence (not a symbol-load check; loading is proven at run
#                    time by the "L0 native ... ACTIVE" log line)
#   [5] verdict      CONSISTENT / INCONSISTENT with the three hashes side by side
#
# Exit codes: 0 = CONSISTENT, 1 = INCONSISTENT, 2 = usage/error.
# Missing files are reported as FAIL (exit 1): a not-yet-built tree is not consistent.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\docs\programdb\tools\verify-native-consistency.ps1
#   ... -Repo D:\prog\github\ghidra -Module DB -OutJson .\consistency.json

[CmdletBinding()]
param(
  [string]$Repo = 'D:\prog\github\ghidra',
  [string]$Module = 'DB',
  [string]$OutJson = ''
)

$ErrorActionPreference = 'Stop'

$script:Good  = 0
$script:Bad   = 0
$script:WarnN = 0

# open every artifact with full sharing so a concurrent gradle/cargo build can
# replace or delete it while we read (this tool must never lock the build tree)
$script:Share = [System.IO.FileShare](([int][System.IO.FileShare]::ReadWrite) -bor ([int][System.IO.FileShare]::Delete))

trap {
  Write-Output ("ERROR unhandled: " + $_.Exception.Message)
  Write-Output 'RESULT: INCONSISTENT (error)'
  exit 2
}

function Say   { param([string]$Tag, [string]$Msg) Write-Output ("[{0}] {1}" -f $Tag, $Msg) }
function Ok    { param([string]$Msg) $script:Good++;  Say 'PASS' $Msg }
function Bad   { param([string]$Msg) $script:Bad++;   Say 'FAIL' $Msg }
function WarnL { param([string]$Msg) $script:WarnN++; Say 'WARN' $Msg }
function Info  { param([string]$Msg) Say 'INFO' $Msg }
function Section { param([string]$Msg) Write-Output ''; Write-Output ('## ' + $Msg) }
function Fatal {
  param([string]$Msg)
  Say 'ERROR' $Msg
  Write-Output 'RESULT: INCONSISTENT (usage/error)'
  exit 2
}

function Read-AllBytesShared {
  param([string]$Path)
  $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $script:Share)
  try {
    $ms  = New-Object System.IO.MemoryStream
    $buf = New-Object byte[] 65536
    while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) { $ms.Write($buf, 0, $n) }
    return ,$ms.ToArray()
  } finally {
    $fs.Dispose()
  }
}

function Get-Sha256Hex {
  param([byte[]]$Bytes)
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try { $h = $sha.ComputeHash($Bytes) } finally { $sha.Dispose() }
  $sb = New-Object System.Text.StringBuilder
  foreach ($b in $h) { [void]$sb.Append($b.ToString('x2')) }
  return $sb.ToString()
}

function Convert-BytesToText {
  param([byte[]]$Bytes)
  $t = [System.Text.Encoding]::UTF8.GetString($Bytes)
  return $t.TrimStart([char]0xFEFF)
}

function Get-PropValue {
  param([string]$Text, [string]$Key)
  if ($null -eq $Text) { return $null }
  foreach ($line in ($Text -split "`r?`n")) {
    $t = $line.Trim()
    if ($t.Length -eq 0 -or $t.StartsWith('#')) { continue }
    $eq = $t.IndexOf('=')
    if ($eq -lt 1) { continue }
    if ($t.Substring(0, $eq).Trim() -eq $Key) { return $t.Substring($eq + 1).Trim() }
  }
  return $null
}

function Find-Needle {
  param([string]$Hay, [string]$Needle)
  $first = $Hay.IndexOf($Needle, [System.StringComparison]::Ordinal)
  if ($first -lt 0) { return @{ present = $false; offset = -1; count = 0 } }
  $count = 1
  $pos = $first
  while ($count -lt 100000) {
    $next = -1
    if ($pos + 1 -lt $Hay.Length) { $next = $Hay.IndexOf($Needle, $pos + 1, [System.StringComparison]::Ordinal) }
    if ($next -lt 0) { break }
    $count++
    $pos = $next
  }
  return @{ present = $true; offset = $first; count = $count }
}

function Get-JarEntry {
  param([string]$JarPath, [string]$EntryName)
  $bytes = Read-AllBytesShared $JarPath
  $ms = New-Object System.IO.MemoryStream
  $ms.Write($bytes, 0, $bytes.Length)
  $ms.Position = 0
  $zip = New-Object System.IO.Compression.ZipArchive -ArgumentList $ms, ([System.IO.Compression.ZipArchiveMode]::Read)
  try {
    $entry = $null
    foreach ($e in $zip.Entries) {
      if ($e.FullName -eq $EntryName) { $entry = $e; break }
    }
    if ($null -eq $entry) {
      foreach ($e in $zip.Entries) {
        $leaf = $e.FullName
        $i = $leaf.LastIndexOf('/')
        if ($i -ge 0) { $leaf = $leaf.Substring($i + 1) }
        if ($leaf -eq $EntryName) { $entry = $e; break }
      }
    }
    if ($null -eq $entry) { return $null }
    $es = $entry.Open()
    try {
      $ems  = New-Object System.IO.MemoryStream
      $buf  = New-Object byte[] 65536
      while (($n = $es.Read($buf, 0, $buf.Length)) -gt 0) { $ems.Write($buf, 0, $n) }
      return @{ name = $entry.FullName; text = (Convert-BytesToText $ems.ToArray()) }
    } finally {
      $es.Dispose()
    }
  } finally {
    $zip.Dispose()
    $ms.Dispose()
  }
}

# ---------------------------------------------------------------------------
# arguments
# ---------------------------------------------------------------------------
if ($Module -notmatch '^[A-Za-z][A-Za-z0-9_]*$') { Fatal ("invalid -Module '" + $Module + "' (expected a Ghidra module name like DB)") }
if (-not (Test-Path -LiteralPath $Repo -PathType Container)) { Fatal ("-Repo not found: " + $Repo) }
$Repo = (Resolve-Path -LiteralPath $Repo).Path

$frameworkDir = Join-Path $Repo 'Ghidra\Framework'
$moduleDir    = Join-Path $frameworkDir $Module
if (-not (Test-Path -LiteralPath $moduleDir -PathType Container)) {
  Fatal ("module dir not found: " + $moduleDir + " (wrong -Repo or -Module?)")
}

$dllPath   = Join-Path $moduleDir 'build\os\win_x86_64\ghidra_native.dll'
$propsPath = Join-Path $moduleDir 'build\resources\main\ghidra_native_build.properties'
$jarPath   = Join-Path $moduleDir ('build\libs\' + $Module + '.jar')
$key       = 'ghidra.native.kernel.sha256'
$entryName = 'ghidra_native_build.properties'

if ($OutJson -ne '') {
  if (-not [System.IO.Path]::IsPathRooted($OutJson)) { $OutJson = Join-Path (Get-Location).Path $OutJson }
  $outDir = Split-Path -Parent $OutJson
  if ($outDir -eq '') { $outDir = (Get-Location).Path }
  if (-not (Test-Path -LiteralPath $outDir -PathType Container)) { Fatal ("-OutJson directory not found: " + $outDir) }
}

Write-Output '== verify-native-consistency =='
Write-Output ("repo    : " + $Repo)
Write-Output ("module  : " + $Module)
Write-Output ("dll     : " + $dllPath)
Write-Output ("props   : " + $propsPath)
Write-Output ("jar     : " + $jarPath)
Write-Output ("key     : " + $key)

$comparisons = New-Object System.Collections.ArrayList
$dll   = @{ path = $dllPath; exists = $false; size = $null; sha256 = ''; mtime = ''; time = $null }
$props = @{ path = $propsPath; exists = $false; value = $null; mtime = '' }
$jar   = @{ path = $jarPath; exists = $false; entry = ''; value = $null; mtime = ''; time = $null }
$symbolInfo = [ordered]@{}
$dllBytes = $null
$binText  = $null

# ---------------------------------------------------------------------------
# [1] kernel binary
# ---------------------------------------------------------------------------
Section '[1/5] kernel binary'
if (Test-Path -LiteralPath $dllPath -PathType Leaf) {
  $fi = Get-Item -LiteralPath $dllPath
  $dll.exists = $true
  $dll.mtime  = $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
  $dll.time   = $fi.LastWriteTime
  $dllBytes   = Read-AllBytesShared $dllPath
  $dll.size   = $dllBytes.Length
  $dll.sha256 = Get-Sha256Hex $dllBytes
  Ok ("dll exists " + $dll.size + " B, mtime " + $dll.mtime)
  Info ("dll sha256 " + $dll.sha256)
} else {
  Bad ("dll missing: " + $dllPath + " (build it: .\gradlew.bat :ghidra-native:cargoBuild :DB:processResources :DB:jar)")
}

# ---------------------------------------------------------------------------
# [2] generated build resource
# ---------------------------------------------------------------------------
Section '[2/5] generated build resource'
$propsHash = $null
if (Test-Path -LiteralPath $propsPath -PathType Leaf) {
  $fi = Get-Item -LiteralPath $propsPath
  $props.exists = $true
  $props.mtime  = $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
  $props.value  = Get-PropValue (Convert-BytesToText (Read-AllBytesShared $propsPath)) $key
  if ($null -eq $props.value -or $props.value -eq '') {
    Bad ("no " + $key + "= value in " + $propsPath)
  } else {
    $propsHash = $props.value.ToLowerInvariant()
    Ok ("resource " + $key + "=" + $propsHash)
    if ($dll.exists) {
      if ($propsHash -eq $dll.sha256) { Ok 'resource value == dll sha256' }
      else { Bad ("resource value != dll sha256 (dll=" + $dll.sha256 + ") -- the guard would DISABLE native") }
    } else {
      Bad 'cannot compare resource value (dll missing)'
    }
  }
} else {
  Bad ("resource missing: " + $propsPath + " (run :DB:processResources; :ghidra-native:generateNativeBuildIdResource writes it)")
}

# ---------------------------------------------------------------------------
# [3] packaged copy inside the jar (what the loader guard actually reads)
# ---------------------------------------------------------------------------
Section ('[3/5] packaged resource inside ' + (Split-Path -Leaf $jarPath))
$zipReady = $false
try {
  Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
  Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
  $zipReady = $true
} catch {
  Bad ('cannot load System.IO.Compression assemblies: ' + $_.Exception.Message)
}
$jarHash = $null
if (Test-Path -LiteralPath $jarPath -PathType Leaf) {
  $fi = Get-Item -LiteralPath $jarPath
  $jar.exists = $true
  $jar.mtime  = $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
  $jar.time   = $fi.LastWriteTime
  if ($zipReady) {
    $e = Get-JarEntry $jarPath $entryName
    if ($null -eq $e) {
      Bad ("jar has no entry '" + $entryName + "' -- loader guard cannot find the build id (native would be disabled)")
    } else {
      $jar.entry = $e.name
      $jar.value = Get-PropValue $e.text $key
      if ($null -eq $jar.value -or $jar.value -eq '') {
        Bad ("jar entry '" + $e.name + "' has no " + $key + "= value")
      } else {
        $jarHash = $jar.value.ToLowerInvariant()
        Ok ("jar entry '" + $e.name + "' " + $key + "=" + $jarHash)
        if ($dll.exists) {
          if ($jarHash -eq $dll.sha256) { Ok 'jar value == dll sha256 (guard would ACCEPT this pair)' }
          else { Bad ("jar value != dll sha256 (dll=" + $dll.sha256 + ") -- the guard would DISABLE native") }
        } else {
          Bad 'cannot compare jar value (dll missing)'
        }
        if ($null -ne $propsHash) {
          if ($jarHash -eq $propsHash) { Ok 'jar value == build resource value' }
          else { Bad 'jar value != build resource value (stale jar: :DB:jar not re-run after processResources)' }
        }
      }
    }
  }
} else {
  Bad ("jar missing: " + $jarPath + " (run :DB:jar)")
}

# ---------------------------------------------------------------------------
# [4] C ABI face (ASCII string-table scan; no dlopen, no P/Invoke)
# ---------------------------------------------------------------------------
Section '[4/5] C ABI face (ASCII scan of dll bytes)'
if ($null -ne $dllBytes) {
  $latin1  = [System.Text.Encoding]::GetEncoding(28591)
  $binText = $latin1.GetString($dllBytes)
  $specs = @(
    @{ name = 'gn_abi_version';  kind = 'mandatory' },
    @{ name = 'gn_native_ping';  kind = 'expected'  },
    @{ name = 'gn_bmgr_save';    kind = 'expected'  },
    @{ name = 'gn_bmgr_save_as'; kind = 'expected'  },
    @{ name = 'gn_bfile_';       kind = 'prefix'    },
    @{ name = 'gn_bmgr_';        kind = 'prefix'    }
  )
  foreach ($spec in $specs) {
    $hit = Find-Needle $binText $spec.name
    $label = $spec.name
    if ($spec.kind -eq 'prefix') { $label = $spec.name + '*' }
    if ($hit.present) {
      if ($spec.kind -eq 'prefix') { Ok ($label + ' present (' + $hit.count + ' occurrences, first @' + $hit.offset + ')') }
      else { Ok ($label + ' @' + $hit.offset + ' (' + $hit.count + ' occurrence(s))') }
    } else {
      if ($spec.kind -eq 'mandatory') { Bad ($label + ' absent from dll: kernel carries no ABI face (wrong or truncated dll)') }
      elseif ($spec.name -eq 'gn_bmgr_save' -or $spec.name -eq 'gn_bmgr_save_as') { WarnL ($label + ' absent: kernel predates the native BufferMgr save face (step-4 S3)') }
      else { WarnL ($label + ' absent') }
    }
    $symbolInfo[$spec.name] = [ordered]@{ present = $hit.present; offset = $hit.offset; count = $hit.count }
  }
  $libRs = Join-Path $Repo 'native\ghidra-native\src\lib.rs'
  if (Test-Path -LiteralPath $libRs -PathType Leaf) {
    $m = Select-String -LiteralPath $libRs -Pattern 'GN_ABI_VERSION\s*:\s*u32\s*=\s*(0x[0-9A-Fa-f_]+)' | Select-Object -First 1
    if ($null -ne $m) { Info ('source GN_ABI_VERSION = ' + $m.Matches[0].Groups[1].Value + ' (the value actually exported is proven at run time by the ACTIVE log line)') }
  }
} else {
  WarnL 'ABI scan skipped (dll missing)'
}

# ---------------------------------------------------------------------------
# [5] build-order heuristic + verdict
# ---------------------------------------------------------------------------
Section '[5/5] verdict'
if ($dll.exists -and $props.exists) {
  $pt = (Get-Item -LiteralPath $propsPath).LastWriteTime
  if ($dll.time -gt $pt.AddSeconds(5)) { WarnL 'dll is newer than the build resource by >5 s: build may be mid-flight, re-run after it finishes' }
}
if ($props.exists -and $jar.exists) {
  $pt = (Get-Item -LiteralPath $propsPath).LastWriteTime
  if ($pt -gt $jar.time.AddSeconds(5)) { WarnL 'build resource is newer than the jar by >5 s: stale jar (run :DB:jar)' }
}

$dllSha   = $dll.sha256
$propsSha = $propsHash
$jarSha   = $jarHash
if ($null -eq $propsSha) { $propsSha = '<none>' }
if ($null -eq $jarSha)   { $jarSha   = '<none>' }

$rc = 1
$verdict = 'INCONSISTENT'
if ($script:Bad -eq 0) { $rc = 0; $verdict = 'CONSISTENT' }

Write-Output ("VERDICT: " + $verdict + "  dll=" + $dllSha + " props=" + $propsSha + " jar=" + $jarSha)
Write-Output ("SUMMARY: " + $script:Good + " pass, " + $script:Bad + " fail, " + $script:WarnN + " warn")
if ($script:Bad -gt 0) { Write-Output 'RESULT: INCONSISTENT' } else { Write-Output 'RESULT: CONSISTENT' }
if ($script:Bad -gt 0) { Write-Output 'NOTE: a native run started from this tree would have the backend disabled by the build-id guard -> it would measure pure Java.' }

if ($OutJson -ne '') {
  $obj = [ordered]@{
    tool        = 'verify-native-consistency'
    timestamp   = (Get-Date).ToString('o')
    repo        = $Repo
    module      = $Module
    key         = $key
    consistent  = ($script:Bad -eq 0)
    exitCode    = $rc
    dll         = [ordered]@{ path = $dll.path; exists = $dll.exists; size = $dll.size; sha256 = $dll.sha256; mtime = $dll.mtime }
    properties  = [ordered]@{ path = $props.path; exists = $props.exists; value = $props.value; mtime = $props.mtime }
    jar         = [ordered]@{ path = $jar.path; exists = $jar.exists; entry = $jar.entry; value = $jar.value; mtime = $jar.mtime }
    symbols     = $symbolInfo
    summary     = [ordered]@{ pass = $script:Good; fail = $script:Bad; warn = $script:WarnN }
  }
  try {
    $json = $obj | ConvertTo-Json -Depth 8
    $enc  = New-Object System.Text.UTF8Encoding -ArgumentList $false
    [System.IO.File]::WriteAllText($OutJson, $json + [Environment]::NewLine, $enc)
    Info ('json written: ' + $OutJson)
  } catch {
    Fatal ('cannot write -OutJson ' + $OutJson + ': ' + $_.Exception.Message)
  }
}

exit $rc
