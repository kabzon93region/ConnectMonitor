#requires -Version 5.1
<#
.SYNOPSIS
    Builds and runs the C# test cases.

.DESCRIPTION
    The repository has no package source, so the test cases live in a console project with
    a small runner instead of an external test framework. The runner prints one line per
    case, writes a log under %TEMP%\connectmonitor-tests and returns 0 only when every
    case passed.

.PARAMETER Configuration
    Build configuration, Release by default.

.PARAMETER Filter
    Optional substring of "Class.Method" to run a subset, the same idea as a test filter.

.PARAMETER NoBuild
    Run the already built assembly without rebuilding it.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\test-csharp.ps1
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',

    [string]$Filter,

    [switch]$NoBuild
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$root = Split-Path -Parent $PSScriptRoot
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$logDir = Join-Path $env:TEMP 'connectmonitor-csharp'
if (-not (Test-Path -LiteralPath $logDir)) {
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
}
$logPath = Join-Path $logDir ('tests-{0}.log' -f $stamp)

function Write-Log {
    param(
        [ValidateSet('INFO', 'WARN', 'ERROR')]
        [string]$Level,
        [string]$Message
    )
    $line = '[{0}] {1,-5} {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
    Write-Host $line
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

Write-Log 'INFO' ('start: C# tests, configuration={0}, root={1}, log={2}' -f $Configuration, $root, $logPath)

if (-not $NoBuild) {
    Write-Log 'INFO' '== stage 1/3: build =='
    $buildLog = Join-Path $logDir ('build-for-tests-{0}.log' -f $stamp)
    $previousPreference = $ErrorActionPreference
    # A failing build writes its reason to stderr; the exit code decides, the text is logged.
    $ErrorActionPreference = 'Continue'
    $buildOutput = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'scripts\build-csharp.ps1') -Configuration $Configuration 2>&1 | Out-String
    $buildCode = $LASTEXITCODE
    $ErrorActionPreference = $previousPreference
    Add-Content -LiteralPath $buildLog -Value $buildOutput -Encoding UTF8
    Write-Log 'INFO' ('build finished with code {0}, log={1}' -f $buildCode, $buildLog)
    if ($buildCode -ne 0) {
        ($buildOutput -split "`r?`n") | Select-Object -Last 20 | ForEach-Object { Write-Log 'ERROR' $_ }
        Write-Log 'ERROR' 'build failed; tests are not run'
        exit 1
    }
}

Write-Log 'INFO' '== stage 2/3: locate the runner =='
$runner = Join-Path $root ('tests\ConnectMonitor.Tests\bin\{0}\net10.0-windows\ConnectMonitor.Tests.exe' -f $Configuration)
if (-not (Test-Path -LiteralPath $runner)) {
    Write-Log 'ERROR' ('the test runner is missing: ' + $runner)
    exit 1
}

Write-Log 'INFO' '== stage 3/3: run cases =='
$arguments = @()
if ($Filter) { $arguments += @('--filter', $Filter) }
$started = Get-Date
$output = & $runner @arguments 2>&1 | Out-String
$code = $LASTEXITCODE
$elapsed = (Get-Date) - $started
Add-Content -LiteralPath $logPath -Value $output -Encoding UTF8
Write-Host $output

$failedLines = ($output -split "`r?`n") | Where-Object { $_ -match '\.\.\. FAIL' }
foreach ($line in $failedLines) { Write-Log 'ERROR' $line }
$result = if ($code -eq 0) { 'OK' } else { 'FAIL' }
Write-Log 'INFO' ('result: {0}, rc={1}, {2:0.0}s, log={3}' -f $result, $code, $elapsed.TotalSeconds, $logPath)
exit $code
