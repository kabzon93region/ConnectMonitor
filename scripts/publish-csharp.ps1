# Publishes the C# window and reports the real size of what was produced.
# Log: %TEMP%\connectmonitor-publish\publish-<timestamp>.log
#
# The self-contained single file needs the win-x64 runtime pack. It is downloaded from nuget.org
# when it is not on this machine; the repository nuget.config clears every source, so the script
# passes the source explicitly for this one build. When the download fails, the script says so
# instead of reporting a half-published directory as a single-file build.
param(
    [string]$Output = "artifacts\connectmonitor-portable",
    [switch]$FrameworkDependent,
    [string]$Source = 'https://api.nuget.org/v3/index.json'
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
        Log WARN ('the win-x64 runtime pack is not on this machine: restore downloads it from ' + $Source)
    }
    else {
        Log INFO ('runtime pack found: ' + ($packed -join '; '))
    }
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
    $arguments += @('-r', 'win-x64', '--self-contained', 'true', '--source', $Source)
}

$diagnosticsLog = Join-Path $logDir 'msbuild-publish.log'
$errorLog = Join-Path $logDir 'msbuild-publish.err.log'
Log INFO ('running: dotnet ' + ($arguments -join ' '))
$watch = [System.Diagnostics.Stopwatch]::StartNew()
# dotnet writes warnings to stderr, and merging that into the pipeline with `*>&1` turns the
# first one into a terminating error under $ErrorActionPreference = 'Stop'. The streams go to
# files instead, and the exit code decides.
$start = @{
    FilePath = 'dotnet'
    ArgumentList = $arguments
    Wait = $true
    PassThru = $true
    # Hidden, not NoNewWindow: a build started from a console-less parent (an agent, a shortcut)
    # would otherwise open a console window of its own. The output goes to the files below.
    WindowStyle = 'Hidden'
    RedirectStandardOutput = $diagnosticsLog
    RedirectStandardError = $errorLog
    WorkingDirectory = $root
}
$process = Start-Process @start
$code = $process.ExitCode
foreach ($file in @($diagnosticsLog, $errorLog)) {
    if (Test-Path -LiteralPath $file) {
        Get-Content -LiteralPath $file | Where-Object { $_ -match 'error|warning|->' } | Select-Object -Last 40 | ForEach-Object { Log INFO ('msbuild: ' + $_) }
    }
}
$watch.Stop()
Log INFO ('msbuild output: {0}; stderr: {1}' -f $diagnosticsLog, $errorLog)
if ($code -ne 0) {
    Log ERROR ("publish failed with {0} after {1:F1} s; msbuild log={2}, errors={3}" -f $code, $watch.Elapsed.TotalSeconds, $diagnosticsLog, $errorLog)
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
