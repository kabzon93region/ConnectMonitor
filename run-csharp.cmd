@echo off
rem ConnectMonitor C# launcher for the window built in src\ConnectMonitor.App.
rem It does not build anything and does not change the default launcher: run.cmd stays on Python
rem until the owner accepts the C# window.
rem   run-csharp.cmd          - start the C# window; it asks for administrator rights itself
rem   run-csharp.cmd limited - start without the rights prompt (snapshot-only mode)
rem   run-csharp.cmd check   - check that the built window is present, do not start it
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"

set "APP=src\ConnectMonitor.App\bin\Release\net10.0-windows\ConnectMonitor.App.exe"
set "MODE=%~1"
set "LOG_DIR=%TEMP%\connectmonitor-launch"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%" >nul 2>&1
set "STAMP=unknown"
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"`) do set "STAMP=%%i"
set "LOG=%LOG_DIR%\launch-csharp-%STAMP%.log"
call :log INFO "start: mode=%MODE% cwd=%CD% log=%LOG%"

if not exist "%APP%" (
    call :log ERROR "missing %APP%; build it with: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-csharp.ps1"
    if /i not "%MODE%"=="check" (
        echo.
        echo The C# window was not built yet. Build it first:
        echo   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-csharp.ps1
        pause
    )
    exit /b 2
)
call :log INFO "app: %CD%\%APP%"

if /i "%MODE%"=="check" (
    echo app = %CD%\%APP%
    call :log INFO "check: the C# window is present"
    exit /b 0
)

rem An unknown switch is a mistake, not a request to start with a prompt: refuse it.
if not "%MODE%"=="" if /i not "%MODE%"=="run" if /i not "%MODE%"=="limited" (
    call :log ERROR "unknown mode %MODE%; use no switch, run, limited or check"
    echo Unknown mode: %MODE%. Use: run-csharp.cmd [run^|limited^|check]
    exit /b 2
)

if /i "%MODE%"=="limited" goto launch_limited

call :log INFO "launching the window; it asks for administrator rights itself"
start "" "%APP%"
set "RC=!ERRORLEVEL!"
call :log INFO "start returned rc=!RC! log=%LOG%"
exit /b !RC!

:launch_limited
call :log INFO "launching the window without the rights prompt"
start "" "%APP%" --limited
set "RC=!ERRORLEVEL!"
call :log INFO "start returned rc=!RC! log=%LOG%"
exit /b !RC!

:log
set "LVL=%~1"
set "TXT=%~2"
>>"%LOG%" echo [%STAMP%] %LVL% %TXT%
echo [%STAMP%] %LVL% %TXT%
exit /b 0
