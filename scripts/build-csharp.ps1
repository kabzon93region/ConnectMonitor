#requires -Version 5.1
<#
.SYNOPSIS
    Builds every C# project of ConnectMonitor without letting MSBuild launch tools.

.DESCRIPTION
    Inside the confined DSH sandbox the .NET host cannot open the named pipes that
    System.Diagnostics.Process uses for redirected stdio, so the MSBuild Csc task and
    the Exec task stop with MSB3883/MSB6003 before the compiler even starts.

    This script keeps the real SDK build graph but splits it in two steps:
      1. MSBuild runs with SkipCompilerExecution=true and prints the exact compiler
         command line it would use (generated sources, references, analyzers).
      2. The script runs that command line through csc itself and then lets MSBuild
         finish the copy/generate steps.

    Outside the sandbox `dotnet build ConnectMonitor.slnx -c Release` produces the same
    assemblies; this script is the verifiable path inside the sandbox.

.PARAMETER Configuration
    Build configuration, Debug or Release. Release by default.

.PARAMETER Projects
    Optional list of project paths (relative to the repository root) to build instead
    of the default dependency order.

.PARAMETER SkipRestore
    Skip the restore step when the assets files are already in place.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-csharp.ps1
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',

    [string[]]$Projects,

    [switch]$SkipRestore
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$script:Root = Split-Path -Parent $PSScriptRoot
$script:Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:LogDir = Join-Path $env:TEMP 'connectmonitor-csharp'
if (-not (Test-Path -LiteralPath $script:LogDir)) {
    New-Item -ItemType Directory -Path $script:LogDir -Force | Out-Null
}
$script:LogPath = Join-Path $script:LogDir ('build-{0}.log' -f $script:Stamp)

$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_CLI_UI_LANGUAGE = 'en'
$env:DOTNET_CLI_USE_MSBUILD_SERVER = '0'
$env:MSBUILDDISABLENODEREUSE = '1'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
# The CLI writes per-SDK sentinels into the user profile, which is read-only for this
# session; pointing its home at the temporary directory keeps the build self-contained.
$env:DOTNET_CLI_HOME = Join-Path $env:TEMP 'connectmonitor-dotnet-home'
if (-not (Test-Path -LiteralPath $env:DOTNET_CLI_HOME)) {
    New-Item -ItemType Directory -Path $env:DOTNET_CLI_HOME -Force | Out-Null
}

function Write-Log {
    param(
        [ValidateSet('INFO', 'WARN', 'ERROR')]
        [string]$Level,
        [string]$Message
    )
    $line = '[{0}] {1,-5} {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
    Write-Host $line
    Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8
}

function Invoke-Native {
    <#
        Runs a native command, captures stdout+stderr, returns exit code and text.
        Output is written to the run log so a failed step can be diagnosed later.
    #>
    param(
        [string]$Title,
        [string]$File,
        [string[]]$Arguments,
        [string]$WorkingDirectory
    )
    $started = Get-Date
    $push = $false
    $previousPreference = $ErrorActionPreference
    # Native tools often write harmless warnings to stderr; only the exit code decides.
    $ErrorActionPreference = 'Continue'
    if ($WorkingDirectory) {
        Push-Location -LiteralPath $WorkingDirectory
        $push = $true
    }
    try {
        $text = & $File @Arguments 2>&1 | Out-String
        $code = $LASTEXITCODE
    }
    finally {
        if ($push) { Pop-Location }
        $ErrorActionPreference = $previousPreference
    }
    $elapsed = (Get-Date) - $started
    $suffix = if ($code -eq 0) { 'OK' } else { 'FAIL rc={0}' -f $code }
    Write-Log 'INFO' ('[{0}] {1} ... {2} {3:0.0}s' -f $Title, $File, $suffix, $elapsed.TotalSeconds)
    Add-Content -LiteralPath $script:LogPath -Value ('--- output of {0} ---' -f $Title) -Encoding UTF8
    Add-Content -LiteralPath $script:LogPath -Value $text -Encoding UTF8
    return [pscustomobject]@{ ExitCode = $code; Output = $text; Seconds = $elapsed.TotalSeconds }
}

function Split-CommandLine {
    <#
        Splits a Windows command line into arguments. Quotes stay inside the argument,
        because the compiler needs them: they protect commas inside a switch value such
        as /embed:"obj\...\.NETCoreApp,Version=v10.0.AssemblyAttributes.cs".
    #>
    param([string]$Line)
    $parts = New-Object 'System.Collections.Generic.List[string]'
    $current = New-Object System.Text.StringBuilder
    $inQuotes = $false
    $hasContent = $false
    foreach ($character in $Line.ToCharArray()) {
        if ($character -eq '"') {
            $inQuotes = -not $inQuotes
            [void]$current.Append($character)
            $hasContent = $true
            continue
        }
        if (-not $inQuotes -and [char]::IsWhiteSpace($character)) {
            if ($hasContent) {
                $parts.Add($current.ToString())
                [void]$current.Clear()
                $hasContent = $false
            }
            continue
        }
        [void]$current.Append($character)
        $hasContent = $true
    }
    if ($hasContent) { $parts.Add($current.ToString()) }
    return $parts.ToArray()
}

function Write-ResponseFile {
    param(
        [string]$Path,
        [string[]]$Arguments
    )
    $builder = New-Object System.Text.StringBuilder
    foreach ($argument in $Arguments) {
        # One argument per line, quoting kept exactly as the SDK printed it.
        [void]$builder.AppendLine($argument)
    }
    [System.IO.File]::WriteAllText($Path, $builder.ToString(), [System.Text.Encoding]::UTF8)
}

function Get-CompileCommands {
    <#
        Extracts the compiler invocations printed by the Csc task at normal verbosity.
    #>
    param([string]$Text)
    # The log uses CRLF line endings, so the end anchor allows a trailing carriage return.
    $pattern = '(?m)^[ \t]*(?<tool>[A-Za-z]:[^\r\n<>]*?csc\.(?:exe|dll)) (?<arguments>/[^\r\n]*?)\r?$'
    $commands = New-Object 'System.Collections.Generic.List[object]'
    foreach ($match in [regex]::Matches($Text, $pattern)) {
        $commands.Add([pscustomobject]@{
                Tool      = $match.Groups['tool'].Value
                Arguments = $match.Groups['arguments'].Value
            })
    }
    return $commands
}

function Invoke-CompileStep {
    param(
        [string]$ProjectPath,
        [string]$ProjectDirectory,
        [int]$Index,
        [int]$Total
    )
    $msbuildArguments = @(
        $ProjectPath,
        '-t:Build',
        ('-p:Configuration=' + $Configuration),
        '-p:SkipCompilerExecution=true',
        '-p:ProvideCommandLineArgs=true',
        '-p:UseSharedCompilation=false',
        '-nodeReuse:false',
        '-m:1',
        '-v:n'
    )
    $evaluation = Invoke-Native -Title ('{0}/{1} evaluate' -f $Index, $Total) -File 'dotnet' -Arguments (@('msbuild') + $msbuildArguments) -WorkingDirectory $script:Root
    if ($evaluation.ExitCode -ne 0) {
        Write-Log 'WARN' ('evaluation pass returned {0}; compiler outputs are not present yet, this is expected on a clean build' -f $evaluation.ExitCode)
    }

    $commands = @(Get-CompileCommands -Text $evaluation.Output)
    if ($commands.Count -eq 0) {
        Write-Log 'INFO' ('no compiler invocation found for {0}: the project is up to date' -f $ProjectPath)
    }
    $step = 0
    foreach ($command in $commands) {
        $step++
        $responseFile = Join-Path $script:LogDir ('csc-{0}-{1}-{2}.rsp' -f $script:Stamp, $Index, $step)
        $arguments = @(Split-CommandLine -Line $command.Arguments | Where-Object { $_ -ne '/noconfig' })
        Write-ResponseFile -Path $responseFile -Arguments $arguments
        $responseArgument = '@' + $responseFile
        if ($command.Tool -like '*.dll') {
            $compile = Invoke-Native -Title ('{0}/{1} compile {2}' -f $Index, $Total, $step) -File 'dotnet' -Arguments @($command.Tool, $responseArgument) -WorkingDirectory $ProjectDirectory
        }
        else {
            $compile = Invoke-Native -Title ('{0}/{1} compile {2}' -f $Index, $Total, $step) -File $command.Tool -Arguments @($responseArgument) -WorkingDirectory $ProjectDirectory
        }
        if ($compile.ExitCode -ne 0) {
            Write-Log 'ERROR' ('compiler failed for {0} with {1}; see {2}' -f $ProjectPath, $compile.ExitCode, $script:LogPath)
            throw ('compile failed: ' + $ProjectPath)
        }
    }

    $layoutArguments = @(
        $ProjectPath,
        '-t:Build',
        ('-p:Configuration=' + $Configuration),
        '-p:SkipCompilerExecution=true',
        '-nodeReuse:false',
        '-m:1',
        '-v:m'
    )
    $layout = Invoke-Native -Title ('{0}/{1} layout' -f $Index, $Total) -File 'dotnet' -Arguments (@('msbuild') + $layoutArguments) -WorkingDirectory $script:Root
    if ($layout.ExitCode -ne 0) {
        Write-Log 'ERROR' ('layout pass failed for {0} with {1}' -f $ProjectPath, $layout.ExitCode)
        throw ('layout failed: ' + $ProjectPath)
    }
}

Write-Log 'INFO' ('start: build, configuration={0}, root={1}, log={2}' -f $Configuration, $script:Root, $script:LogPath)
Write-Log 'INFO' '== stage 1/4: project list =='

$defaultProjects = @(
    'src/ConnectMonitor.Core/ConnectMonitor.Core.csproj',
    'src/ConnectMonitor.Windows/ConnectMonitor.Windows.csproj',
    'src/ConnectMonitor.App/ConnectMonitor.App.csproj',
    'tests/ConnectMonitor.Tests/ConnectMonitor.Tests.csproj',
    'tools/ConnectMonitor.Checks/ConnectMonitor.Checks.csproj'
)
$selected = if ($Projects) { $Projects } else { $defaultProjects }
$existing = New-Object 'System.Collections.Generic.List[string]'
foreach ($project in $selected) {
    $full = Join-Path $script:Root $project
    if (Test-Path -LiteralPath $full) { $existing.Add($project) }
    else { Write-Log 'WARN' ('project is not present yet: ' + $project) }
}
if ($existing.Count -eq 0) {
    Write-Log 'ERROR' 'no projects to build'
    exit 2
}

$outputs = New-Object 'System.Collections.Generic.List[string]'
$total = $existing.Count
$counter = 0
$overallStart = Get-Date

Write-Log 'INFO' '== stage 2/4: restore =='
foreach ($project in $existing) {
    if ($SkipRestore) { continue }
    # `dotnet restore` builds its graph with parallel nodes, which the sandbox cannot
    # start; a single-node MSBuild invocation restores the same graph.
    $restoreArguments = @(
        (Join-Path $script:Root $project),
        '-t:Restore',
        '-nodeReuse:false',
        '-m:1',
        '-v:m'
    )
    $restore = Invoke-Native -Title ('restore ' + $project) -File 'dotnet' -Arguments (@('msbuild') + $restoreArguments) -WorkingDirectory $script:Root
    if ($restore.ExitCode -ne 0) {
        Write-Log 'ERROR' ('restore failed for {0} with {1}' -f $project, $restore.ExitCode)
        exit 1
    }
}

Write-Log 'INFO' '== stage 3/4: compile and layout =='
foreach ($project in $existing) {
    $counter++
    $full = Join-Path $script:Root $project
    $directory = Split-Path -Parent $full
    Write-Log 'INFO' ('project {0}/{1}: {2}' -f $counter, $total, $project)
    Invoke-CompileStep -ProjectPath $full -ProjectDirectory $directory -Index $counter -Total $total

    $name = [System.IO.Path]::GetFileNameWithoutExtension($full)
    $assembly = $null
    $configurationDirectory = Join-Path $directory ('bin\{0}' -f $Configuration)
    if (Test-Path -LiteralPath $configurationDirectory) {
        $candidate = Get-ChildItem -LiteralPath $configurationDirectory -Directory |
            ForEach-Object { Join-Path $_.FullName ($name + '.dll') } |
            Where-Object { Test-Path -LiteralPath $_ } |
            Select-Object -First 1
        if ($candidate) { $assembly = $candidate }
    }
    if (-not $assembly) {
        Write-Log 'ERROR' ('expected assembly is missing under ' + $configurationDirectory)
        exit 1
    }
    $info = Get-Item -LiteralPath $assembly
    $outputs.Add(('{0} ({1} bytes)' -f $assembly, $info.Length))
    Write-Log 'INFO' ('assembly: {0} ({1} bytes)' -f $assembly, $info.Length)
}

Write-Log 'INFO' '== stage 4/4: result =='
$elapsed = (Get-Date) - $overallStart
foreach ($output in $outputs) { Write-Log 'INFO' ('  ' + $output) }
$hash = (Get-FileHash -LiteralPath $script:LogPath -Algorithm SHA256).Hash
Write-Log 'INFO' ('result: OK, projects={0}, {1:0.0}s, log={2}, sha256={3}' -f $counter, $elapsed.TotalSeconds, $script:LogPath, $hash)
exit 0
