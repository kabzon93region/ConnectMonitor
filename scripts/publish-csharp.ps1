# Publishes the C# window and reports the real size of what was produced.
# Log: %TEMP%\connectmonitor-publish\publish-<timestamp>.log
#
# Self-contained single file needs the win-x64 runtime pack. When the pack is not on this
# machine and nuget.org is not reachable from this console, the script says so instead of
# reporting a half-published directory as a single-file build.
param(
    [string]$Output = "artifacts\connectmonitor\win-x64",
    [switch]$FrameworkDependent
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$logDir = Join-Path $env:TEMP 'connectmonitor-publish'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$log = Join-Path $logDir ("publish-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))

function Log([string]$level, [string]$message) {
    $line = '[{0}] {1,-5} {2}' -f (Get-Date -Format 'HH:mm:ss'), $level, $message
    Write-Host $line
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
}

Log INFO ("start: publish, root={0}, output={1}, framework-dependent={2}, log={3}" -f $root, $Output, [bool]$FrameworkDependent, $log)
$published = Join-Path $root $Output

Log INFO '== stage 1/4: preflight =='
if ($FrameworkDependent) {
    Log WARN 'framework-dependent build: the target Windows needs the .NET Desktop Runtime installed'
}
else {
    $packed = @(
        (Join-Path ${env:ProgramFiles} 'dotnet\packs\Microsoft.NETCore.App.Runtime.win-x64'),
        (Join-Path $env:USERPROFILE '.nuget\packages\microsoft.netcore.app.runtime.win-x64')
    ) | Where-Object { Test-Path -LiteralPath $_ }
    if ($packed.Count -eq 0) {
        Log ERROR 'the win-x64 runtime pack is not on this machine, and nuget.org is not reachable from this console'
        Log ERROR 'a self-contained single file cannot be produced here: run this script on a machine with nuget access, or use -FrameworkDependent'
        Log INFO ("result: BLOCKED, log={0}" -f $log)
        exit 2
    }

    Log INFO ('runtime pack found: ' + ($packed -join '; '))
}

Log INFO '== stage 2/4: publish =='
$arguments = @(
    'publish'
    'src\ConnectMonitor.App\ConnectMonitor.App.csproj'
    '-c', 'Release'
    '-p:PublishSingleFile=true'
    '-p:IncludeNativeLibrariesForSelfExtract=true'
    '-p:PublishTrimmed=false'
    '-p:DebugType=None'
    '-p:DebugSymbols=false'
    '-o', $Output
    '-v', 'minimal'
)
if ($FrameworkDependent) {
    $arguments += @('-p:SelfContained=false')
}
else {
    $arguments += @('-r', 'win-x64', '--self-contained', 'true')
}

$diagnosticsLog = Join-Path $logDir 'msbuild-publish.log'
Log INFO ('running: dotnet ' + ($arguments -join ' '))
$watch = [System.Diagnostics.Stopwatch]::StartNew()
Push-Location $root
try {
    & dotnet @arguments *>&1 | Tee-Object -FilePath $diagnosticsLog | ForEach-Object { Log INFO ('msbuild: ' + $_) }
    $code = $LASTEXITCODE
}
finally {
    Pop-Location
}
$watch.Stop()
if ($code -ne 0) {
    Log ERROR ("publish failed with {0} after {1:F1} s; msbuild log={2}" -f $code, $watch.Elapsed.TotalSeconds, $diagnosticsLog)
    Log INFO ("result: FAIL, log={0}" -f $log)
    exit 2
}

Log INFO '== stage 3/4: what was produced =='
if (-not (Test-Path -LiteralPath $published)) {
    Log ERROR ("no output directory: {0}" -f $published)
    Log INFO ("result: FAIL, log={0}" -f $log)
    exit 2
}

$files = Get-ChildItem -LiteralPath $published -File | Sort-Object Length -Descending
$total = ($files | Measure-Object -Property Length -Sum).Sum
Log INFO ("files={0}, total={1:N1} MB" -f $files.Count, ($total / 1MB))
foreach ($file in $files) {
    Log INFO ("  {0,-45} {1,12:N0} bytes" -f $file.Name, $file.Length)
}

$exe = Join-Path $published 'ConnectMonitor.App.exe'
if (-not (Test-Path -LiteralPath $exe)) {
    Log ERROR ("the application executable is missing: {0}" -f $exe)
    Log INFO ("result: FAIL, log={0}" -f $log)
    exit 1
}

$single = $files.Count -eq 1
Log INFO ("single file={0}" -f $single)
if (-not $single -and -not $FrameworkDependent) {
    Log WARN 'the directory holds more than one file: this is not a one-file build and must not be reported as one'
}

Log INFO '== stage 4/4: summary =='
Log INFO ("exe={0} ({1:N0} bytes), directory total={2:N0} bytes" -f $exe, (Get-Item -LiteralPath $exe).Length, $total)
Log INFO ('exe sha256=' + (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash)
Log INFO ("result: OK, single={0}, log={1}" -f $single, $log)
exit 0
