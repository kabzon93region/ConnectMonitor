#requires -Version 5.1
<#
.SYNOPSIS
    Packs the built window into a folder archive that runs without an installer.

.DESCRIPTION
    The archive holds the six files the program needs plus two launchers: Run.cmd starts the
    window and lets it ask for administrator rights itself, Run-limited.cmd starts it with
    --limited (snapshots only, no rights prompt). The archive is meant for a machine that has
    the .NET 10 Desktop Runtime installed; the one-file self-contained build is produced by
    scripts\publish-csharp.ps1.

.PARAMETER Configuration
    Build configuration, Release by default.

.PARAMETER Output
    Archive path, artifacts\connectmonitor-window.zip by default.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\package-window.ps1
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',

    [string]$Output = 'artifacts\connectmonitor-window.zip'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$logDir = Join-Path $env:TEMP 'connectmonitor-package'
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
$log = Join-Path $logDir ('package-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))

function Log([string]$level, [string]$message) {
    $line = '[{0}] {1,-5} {2}' -f (Get-Date -Format 'HH:mm:ss'), $level, $message
    Write-Host $line
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
}

Log INFO ("start: package the window, configuration={0}, root={1}, log={2}" -f $Configuration, $root, $log)

Log INFO '== stage 1/4: check the build =='
$bin = Join-Path $root ('src\ConnectMonitor.App\bin\{0}\net10.0-windows' -f $Configuration)
if (-not (Test-Path -LiteralPath $bin)) {
    Log ERROR ('the build output is missing: ' + $bin + '; run scripts\build-csharp.ps1')
    exit 1
}

$files = @(
    'ConnectMonitor.App.exe',
    'ConnectMonitor.App.dll',
    'ConnectMonitor.App.deps.json',
    'ConnectMonitor.App.runtimeconfig.json',
    'ConnectMonitor.Core.dll',
    'ConnectMonitor.Windows.dll'
)
foreach ($name in $files) {
    $path = Join-Path $bin $name
    if (-not (Test-Path -LiteralPath $path)) {
        Log ERROR ('the build output is incomplete, missing ' + $path)
        exit 1
    }
}
$built = Get-Item -LiteralPath (Join-Path $bin 'ConnectMonitor.App.dll')
Log INFO ('build: {0} files, app dll written {1:yyyy-MM-dd HH:mm}' -f $files.Count, $built.LastWriteTime)

Log INFO '== stage 2/4: stage the files and the launchers =='
$staging = Join-Path $logDir 'staging'
if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
New-Item -ItemType Directory -Path $staging -Force | Out-Null
foreach ($name in $files) {
    Copy-Item -LiteralPath (Join-Path $bin $name) -Destination (Join-Path $staging $name) -Force
}

# The window asks for administrator rights by itself, so the plain launcher only starts it.
$run = @'
@echo off
rem Starts Connection Monitor. The window asks for administrator rights itself; refusing the
rem prompt keeps it in the sockets-only mode.
cd /d "%~dp0"
start "" "ConnectMonitor.App.exe"
'@
$runLimited = @'
@echo off
rem Starts Connection Monitor without the rights prompt: connection events stay unavailable,
rem the socket snapshot keeps working.
cd /d "%~dp0"
start "" "ConnectMonitor.App.exe" --limited
'@
$utf8Bom = New-Object System.Text.UTF8Encoding($true)
[System.IO.File]::WriteAllText((Join-Path $staging 'Run.cmd'), ($run -replace "`n", "`r`n"), $utf8Bom)
[System.IO.File]::WriteAllText((Join-Path $staging 'Run-limited.cmd'), ($runLimited -replace "`n", "`r`n"), $utf8Bom)
Log INFO 'launchers: Run.cmd (asks for rights), Run-limited.cmd (--limited)'

Log INFO '== stage 3/4: write the archive =='
if ([System.IO.Path]::IsPathRooted($Output)) { $outPath = $Output } else { $outPath = Join-Path $root $Output }
$outDir = Split-Path -Parent $outPath
if (-not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
Add-Type -AssemblyName System.IO.Compression.FileSystem

# The launchers get the build time so that the same build always produces the same archive.
$stamp = $built.LastWriteTime
foreach ($launcher in @('Run.cmd', 'Run-limited.cmd')) {
    (Get-Item -LiteralPath (Join-Path $staging $launcher)).LastWriteTime = $stamp
}

# The archive is written next to the target and moved into place only after it is complete:
# a failure must not destroy the previous archive or leave a truncated one behind.
$partial = $outPath + '.partial'
if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Force }
try {
    [System.IO.Compression.ZipFile]::CreateFromDirectory($staging, $partial, [System.IO.Compression.CompressionLevel]::Optimal, $false)
} catch {
    $reason = $_.Exception.Message
    if (Test-Path -LiteralPath $partial) {
        # The incomplete file is not needed, and its removal must not hide the real reason.
        try { Remove-Item -LiteralPath $partial -Force -Recurse } catch { Log WARN ('the incomplete archive could not be removed: ' + $_.Exception.Message) }
    }
    Log ERROR ('the archive could not be written: ' + $reason + '; the previous archive, if any, is untouched')
    Log INFO ('result: FAIL, log={0}' -f $log)
    exit 2
}
# The previous archive is set aside instead of being deleted: if the move fails, it comes back.
$previous = $outPath + '.previous'
if (Test-Path -LiteralPath $previous) { Remove-Item -LiteralPath $previous -Force }
$hadPrevious = Test-Path -LiteralPath $outPath
try {
    if ($hadPrevious) { Move-Item -LiteralPath $outPath -Destination $previous }
    Move-Item -LiteralPath $partial -Destination $outPath
} catch {
    $reason = $_.Exception.Message
    if ($hadPrevious -and -not (Test-Path -LiteralPath $outPath) -and (Test-Path -LiteralPath $previous)) {
        Move-Item -LiteralPath $previous -Destination $outPath
        Log WARN 'the previous archive was put back'
    }
    Log ERROR ('the archive could not be moved into place: ' + $reason)
    Log INFO ('result: FAIL, log={0}' -f $log)
    exit 2
}
if ($hadPrevious -and (Test-Path -LiteralPath $previous)) { Remove-Item -LiteralPath $previous -Force }
$archive = Get-Item -LiteralPath $outPath
$entries = [System.IO.Compression.ZipFile]::OpenRead($outPath)
try {
    foreach ($entry in $entries.Entries) { Log INFO ('  {0} {1} bytes' -f $entry.FullName, $entry.Length) }
}
finally {
    $entries.Dispose()
}

Log INFO '== stage 4/4: summary =='
$hash = (Get-FileHash -LiteralPath $outPath -Algorithm SHA256).Hash
Log INFO ('archive: {0}, {1:N0} bytes, sha256={2}' -f $outPath, $archive.Length, $hash)
Log INFO ('result: OK, log={0}' -f $log)
exit 0
