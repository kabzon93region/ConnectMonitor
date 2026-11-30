@echo off
rem ConnectMonitor Python launcher, kept as the reversible option.
rem The default run.cmd switches to the C# window only after the owner accepts it;
rem until then both files start the Python app, and this one stays after the switch.
rem Optional switches for advanced use:
rem   run-python.cmd limited  - start without administrator rights
rem   run-python.cmd check    - check Python and files, do not start the app
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"

set "APP=ConnectMonitor.py"
set "MODE=%~1"
set "LOG_DIR=%TEMP%\connectmonitor-launch"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%" >nul 2>&1
set "STAMP=unknown"
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"`) do set "STAMP=%%i"
set "LOG=%LOG_DIR%\launch-%STAMP%.log"
call :log INFO "start: mode=%MODE% cwd=%CD% log=%LOG%"

if not exist "%APP%" (
    call :log ERROR "missing %APP% next to this script"
    echo.
    echo File %APP% was not found next to this script.
    pause
    exit /b 2
)

set "PY="
if defined CONNECTMONITOR_PYTHON (
    call :try "%CONNECTMONITOR_PYTHON%"
    if not defined PY call :log WARN "CONNECTMONITOR_PYTHON does not work: %CONNECTMONITOR_PYTHON%"
)
if not defined PY call :try python
if not defined PY call :try py -3
if not defined PY call :try "C:\Python\Python314\python.exe"
if not defined PY (
    call :log ERROR "no Python 3.8+ found; install Python or set CONNECTMONITOR_PYTHON"
    echo.
    echo Python 3.8 or newer was not found.
    echo Install Python or set CONNECTMONITOR_PYTHON to python.exe.
    pause
    exit /b 2
)
call :log INFO "python: %PY%"

call %PY% -c "import psutil" >nul 2>&1
if errorlevel 1 call :log WARN "psutil is missing; run: python -m pip install psutil"

if /i "%MODE%"=="check" (
    echo python = %PY%
    echo app    = %CD%\%APP%
    call :log INFO "check: python and app are present"
    exit /b 0
)

if /i "%MODE%"=="limited" goto launch
if /i "%MODE%"=="run" goto launch

rem No switch: the normal double-click path asks for administrator rights, because
rem only an elevated process can see and trace connections of other programs.
call :log INFO "requesting administrator rights (UAC prompt)"
set "CM_SELF=%~f0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:CM_SELF -ArgumentList 'run' -Verb RunAs -Wait"
set "RC=!ERRORLEVEL!"
if "!RC!"=="0" (
    call :log INFO "elevated session finished"
    exit /b 0
)
call :log ERROR "elevated start failed rc=!RC! (UAC cancelled?)"
echo.
echo Could not start with administrator rights. Run "run-python.cmd limited" to start without them.
pause
exit /b !RC!

:launch
call :log INFO "launching %APP%"
call %PY% "%APP%"
set "RC=!ERRORLEVEL!"
call :log INFO "app exited rc=!RC! log=%LOG%"
if not "!RC!"=="0" (
    echo.
    echo The app exited with code !RC!. See the log above.
    pause
)
exit /b !RC!

:try
rem Succeeds when the command in %* is Python 3.8 or newer. "call" keeps working
rem for .cmd/.bat wrappers such as version-manager shims.
call %* -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
if errorlevel 1 exit /b 1
set "PY=%*"
exit /b 0

:log
set "LVL=%~1"
set "TXT=%~2"
>>"%LOG%" echo [%STAMP%] %LVL% %TXT%
echo [%STAMP%] %LVL% %TXT%
exit /b 0
