# Builds the Connection Monitor setup with NSIS.
#
# Steps: build the window, stage the payload, compile the setup into a staging file, raise its
# integrity label, prove it installs and removes itself silently, and only then publish it under
# its final name together with the checksum. A broken installer is never handed over.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-installer.ps1 [-NsisDir <folder>] [-NoBuild] [-KeepTest]

param(
    [string]$NsisDir,
    [switch]$NoBuild,
    [switch]$KeepTest
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$logDir = Join-Path $env:TEMP 'connectmonitor-installer'
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
$log = Join-Path $logDir ('installer-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
function Log([string]$level, [string]$message) {
    $line = '[{0}] {1,-5} {2}' -f (Get-Date -Format 'HH:mm:ss'), $level, $message
    Write-Host $line
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
}

Log INFO ('start: setup build, root=' + $root + ', log=' + $log)

Log INFO '== stage 1/7: build the window =='
if ($NoBuild) {
    Log INFO 'skipped (-NoBuild)'
}
else {
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'scripts\build-csharp.ps1') 2>&1 |
        ForEach-Object { Add-Content -LiteralPath $log -Value $_ -Encoding UTF8; Write-Host $_ }
    if ($LASTEXITCODE -ne 0) {
        Log ERROR ('the window build failed, code=' + $LASTEXITCODE)
        exit 1
    }
    $stopwatch.Stop()
    Log INFO ('window built in {0:0.0} s' -f $stopwatch.Elapsed.TotalSeconds)
}

Log INFO '== stage 2/7: read the version and the icon =='
$project = Join-Path $root 'src\ConnectMonitor.App\ConnectMonitor.App.csproj'
$version = $null
$match = Select-String -LiteralPath $project -Pattern '<Version>([0-9]+(\.[0-9]+)+)</Version>'
if ($match) { $version = $match.Matches[0].Groups[1].Value }
if (-not $version) {
    Log ERROR ('cannot read <Version> from ' + $project)
    exit 1
}
$parts = @($version.Split('.'))
while ($parts.Count -lt 4) { $parts += '0' }
$viVersion = ($parts | Select-Object -First 4) -join '.'
Log INFO ('version=' + $version + ', file version=' + $viVersion)

$icon = Join-Path $root 'assets\connectmonitor.ico'
if (-not (Test-Path -LiteralPath $icon)) {
    Log ERROR ('the icon is missing: ' + $icon + '; run scripts\make-icon.ps1')
    exit 1
}
Log INFO ('icon=' + $icon + ' (' + (Get-Item -LiteralPath $icon).Length + ' bytes)')

# The published setup, its staging copy and its checksum are removed before anything else can
# fail: a failed run never leaves a checksum that points at no setup, and never leaves the
# previous setup under a name that this run did not verify.
$outDir = Join-Path $root 'artifacts'
if (-not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
$setup = Join-Path $outDir ('ConnectMonitor-{0}-setup.exe' -f $version)
$staging = Join-Path $outDir ('.staging-ConnectMonitor-{0}-setup.exe' -f $version)
$checksumFile = $setup + '.sha256'
foreach ($published in @($setup, $staging, $checksumFile)) {
    if (Test-Path -LiteralPath $published) {
        Remove-Item -LiteralPath $published -Force
        Log INFO ('removed the previous output: ' + (Split-Path -Leaf $published))
    }
}

Log INFO '== stage 3/7: stage the payload =='
$bin = Join-Path $root 'src\ConnectMonitor.App\bin\Release\net10.0-windows'
$payload = Join-Path $logDir 'payload'
if (Test-Path -LiteralPath $payload) { Remove-Item -LiteralPath $payload -Recurse -Force }
New-Item -ItemType Directory -Path $payload -Force | Out-Null
$files = @(
    'ConnectMonitor.App.exe',
    'ConnectMonitor.App.dll',
    'ConnectMonitor.App.deps.json',
    'ConnectMonitor.App.runtimeconfig.json',
    'ConnectMonitor.Core.dll',
    'ConnectMonitor.Windows.dll'
)
foreach ($name in $files) {
    $from = Join-Path $bin $name
    if (-not (Test-Path -LiteralPath $from)) {
        Log ERROR ('the build output is missing: ' + $from)
        exit 1
    }
    Copy-Item -LiteralPath $from -Destination (Join-Path $payload $name) -Force
}
$payloadSize = (Get-ChildItem -LiteralPath $payload -File | Measure-Object Length -Sum).Sum
Log INFO ('payload: {0} files, {1} bytes, {2}' -f $files.Count, $payloadSize, $payload)

Log INFO '== stage 4/7: find NSIS =='
$candidates = @()
if ($NsisDir) { $candidates += @((Join-Path $NsisDir 'makensis.exe'), (Join-Path $NsisDir 'Bin\makensis.exe')) }
$candidates += @(
    (Join-Path $root 'tools\nsis\Bin\makensis.exe'),
    (Join-Path $root 'tools\nsis\makensis.exe'),
    (Join-Path $env:ProgramFiles 'NSIS\makensis.exe'),
    (Join-Path $env:ProgramW6432 'NSIS\makensis.exe')
)
$makensis = $null
foreach ($candidate in $candidates) {
    if ($candidate -and (Test-Path -LiteralPath $candidate)) { $makensis = $candidate; break }
}
if (-not $makensis) {
    Log ERROR 'makensis.exe not found; pass -NsisDir <folder> or unpack NSIS into tools\nsis'
    exit 2
}
Log INFO ('makensis=' + $makensis)

Log INFO '== stage 5/7: compile the setup =='
$script = Join-Path $root 'installer\ConnectMonitor.nsi'
$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
# makensis writes warnings to stderr; with a redirection into the pipeline Windows PowerShell
# turns that into a terminating error, so the streams go to files and then into the log.
$compileOut = Join-Path $logDir 'makensis.out.log'
$compileErr = Join-Path $logDir 'makensis.err.log'
$arguments = @(
    '/V3',
    '/INPUTCHARSET', 'UTF8',
    "/DVERSION=$version",
    "/DVI_VERSION=$viVersion",
    "/DDIST=$payload",
    "/DOUTFILE=$staging",
    "/DICON=$icon",
    $script
)
$compile = Start-Process -FilePath $makensis -ArgumentList $arguments -Wait -PassThru -WindowStyle Hidden -RedirectStandardOutput $compileOut -RedirectStandardError $compileErr
$code = $compile.ExitCode
$stopwatch.Stop()
foreach ($file in @($compileOut, $compileErr)) {
    if (Test-Path -LiteralPath $file) {
        Get-Content -LiteralPath $file | ForEach-Object { Add-Content -LiteralPath $log -Value $_ -Encoding UTF8; Write-Host $_ }
    }
}
if ($code -ne 0) {
    Log ERROR ('makensis failed, code=' + $code)
    if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Force }
    exit 1
}
if (-not (Test-Path -LiteralPath $staging)) {
    Log ERROR ('makensis wrote no file: ' + $staging)
    exit 1
}
$setupInfo = Get-Item -LiteralPath $staging
Log INFO ('setup: {0} bytes, built in {1:0.0} s' -f $setupInfo.Length, $stopwatch.Elapsed.TotalSeconds)

# A file on a drive with a low integrity label (the project drive here is one) starts as a
# low integrity process, which can never ask for elevation: the setup then exits at once
# with code 2 and installs nothing. The label is raised to normal, as in Dism+++.
$labelErr = Join-Path $logDir 'icacls.err.log'
& icacls $staging /setintegritylevel Medium > $null 2> $labelErr
$labelCode = $LASTEXITCODE
if (Test-Path -LiteralPath $labelErr) {
    Get-Content -LiteralPath $labelErr | ForEach-Object { Add-Content -LiteralPath $log -Value $_ -Encoding UTF8 }
}
if ($labelCode -ne 0) {
    Log ERROR ('cannot set the integrity label of the setup (icacls code=' + $labelCode + '); it would exit with code 2 from this drive')
    Remove-Item -LiteralPath $staging -Force
    exit 1
}
Log INFO 'integrity label: Medium'

Log INFO '== stage 6/7: silent install and uninstall round trip =='
# The setup is checked from a system drive copy: the same label rule applies to it.
$testRoot = Join-Path $env:LOCALAPPDATA 'connectmonitor-install-test'
$testTarget = Join-Path $testRoot 'Program'
if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
$runner = Join-Path $env:LOCALAPPDATA 'connectmonitor-setup-test.exe'
Copy-Item -LiteralPath $staging -Destination $runner -Force
Log INFO ('setup test copy: ' + $runner)
$failures = 0

function Wait-File([string]$path, [int]$timeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($timeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $path) { return $true }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

Log INFO ('silent install into ' + $testTarget)
$installProcess = Start-Process -FilePath $runner -ArgumentList '/S', ('/D=' + $testTarget) -Wait -PassThru -WindowStyle Hidden
Log INFO ('setup exit=' + $installProcess.ExitCode)
if ($installProcess.ExitCode -ne 0) { $failures++ }

$exe = Join-Path $testTarget 'ConnectMonitor.App.exe'
if (Wait-File $exe 20) {
    Log INFO ('installed: ' + $exe + ' (' + (Get-Item -LiteralPath $exe).Length + ' bytes)')
}
else {
    Log ERROR ('the installed program is missing: ' + $exe)
    $failures++
}

$uninstaller = Join-Path $testTarget 'Uninstall.exe'
if (Test-Path -LiteralPath $uninstaller) { Log INFO 'uninstaller written' } else { Log ERROR 'the uninstaller is missing'; $failures++ }

$key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ConnectMonitor'
$entry = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
if ($entry) {
    Log INFO ('uninstall record: DisplayName=' + $entry.DisplayName + ', DisplayVersion=' + $entry.DisplayVersion + ', InstallLocation=' + $entry.InstallLocation)
    if ($entry.DisplayVersion -ne $version) { Log ERROR ('the uninstall record names version ' + $entry.DisplayVersion + ', expected ' + $version); $failures++ }
}
else {
    Log ERROR 'the uninstall record is missing'
    $failures++
}

$shortcut = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'Connection Monitor.lnk'
if (Test-Path -LiteralPath $shortcut) { Log INFO 'desktop shortcut created' } else { Log ERROR 'the desktop shortcut is missing'; $failures++ }

$startMenu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Connection Monitor\Connection Monitor.lnk'
if (Test-Path -LiteralPath $startMenu) { Log INFO 'start menu shortcut created' } else { Log ERROR 'the start menu shortcut is missing'; $failures++ }

Log INFO 'silent uninstall'
$uninstallProcess = Start-Process -FilePath $uninstaller -ArgumentList '/S' -Wait -PassThru -WindowStyle Hidden
Log INFO ('uninstall exit=' + $uninstallProcess.ExitCode)
if ($uninstallProcess.ExitCode -ne 0) { $failures++ }
Start-Sleep -Seconds 2

if (Test-Path -LiteralPath $testTarget) {
    Log ERROR ('the install folder survived the uninstall: ' + $testTarget)
    $failures++
}
else {
    Log INFO 'install folder removed'
}

if (Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue) {
    Log ERROR 'the uninstall record survived the uninstall'
    $failures++
}
else {
    Log INFO 'uninstall record removed'
}

if (Test-Path -LiteralPath $shortcut) { Log ERROR 'the desktop shortcut survived the uninstall'; $failures++ }
if (Test-Path -LiteralPath $startMenu) { Log ERROR 'the start menu shortcut survived the uninstall'; $failures++ }

Log INFO 'a copy of the program is running during a silent install'
# The running copy is a stand-in with the same process name, so no window is opened.
$standInDir = Join-Path $testRoot 'stand-in'
New-Item -ItemType Directory -Path $standInDir -Force | Out-Null
$standIn = Join-Path $standInDir 'ConnectMonitor.App.exe'
Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\cmd.exe') -Destination $standIn -Force
$running = Start-Process -FilePath $standIn -ArgumentList '/c', 'timeout /t 60 /nobreak' -WindowStyle Hidden -PassThru
Start-Sleep -Seconds 1
if (-not (Get-Process -Id $running.Id -ErrorAction SilentlyContinue)) {
    Log ERROR 'the stand-in copy did not start; the running-app case is not checked'
    $failures++
}
else {
    Log INFO ('stand-in running, pid=' + $running.Id + ', name=' + (Get-Process -Id $running.Id).ProcessName)
    $second = Start-Process -FilePath $runner -ArgumentList '/S', ('/D=' + $testTarget) -Wait -PassThru -WindowStyle Hidden
    Log INFO ('install over a running copy exit=' + $second.ExitCode)
    if ($second.ExitCode -ne 0) { $failures++ }
    Start-Sleep -Seconds 1
    if (Get-Process -Id $running.Id -ErrorAction SilentlyContinue) {
        Log ERROR 'the running copy survived the silent install'
        $failures++
        Stop-Process -Id $running.Id -Force -ErrorAction SilentlyContinue
    }
    else {
        Log INFO 'the running copy was closed by the setup'
    }

    if (Test-Path -LiteralPath (Join-Path $testTarget 'ConnectMonitor.App.exe')) {
        Log INFO 'the program is installed after the running copy was closed'
        $third = Start-Process -FilePath (Join-Path $testTarget 'Uninstall.exe') -ArgumentList '/S' -Wait -PassThru -WindowStyle Hidden
        Log INFO ('uninstall exit=' + $third.ExitCode)
        Start-Sleep -Seconds 2
        if (Test-Path -LiteralPath $testTarget) {
            Log ERROR 'the install folder survived the second uninstall'
            $failures++
        }
    }
    else {
        Log ERROR 'the program is not installed after the running copy was closed'
        $failures++
    }
}


if ($KeepTest) {
    Log INFO ('test folder kept: ' + $testRoot)
}
else {
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
    if (Test-Path -LiteralPath $runner) { Remove-Item -LiteralPath $runner -Force }
}

Log INFO '== stage 7/7: publish the setup and its checksum =='
if ($failures -ne 0) {
    # Nothing half-checked is published: the staging file, its copy and the checksum are removed.
    if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Force }
    if (Test-Path -LiteralPath $runner) { Remove-Item -LiteralPath $runner -Force }
    if (Test-Path -LiteralPath $checksumFile) { Remove-Item -LiteralPath $checksumFile -Force }
    Log ERROR ('result: FAIL, {0} check(s) failed, no setup published, log={1}' -f $failures, $log)
    exit 1
}

Move-Item -LiteralPath $staging -Destination $setup -Force
$setupInfo = Get-Item -LiteralPath $setup
$hash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash
Set-Content -LiteralPath $checksumFile -Value ($hash + '  ' + (Split-Path -Leaf $setup)) -Encoding ASCII
Log INFO ('sha256=' + $hash)
Log INFO ('checksum file: ' + $checksumFile)

Log INFO ('result: OK, setup=' + $setup + ', {0} bytes, sha256={1}, log={2}' -f $setupInfo.Length, $hash, $log)
