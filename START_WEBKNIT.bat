@echo off
setlocal EnableExtensions

title WebKnit -- Startup Launcher
set "PROJECT_ROOT=%~dp0"
set "START_SCRIPT=%PROJECT_ROOT%start.ps1"

if not exist "%START_SCRIPT%" (
    echo.
    echo [ERROR] Could not find start.ps1 in:
    echo         %PROJECT_ROOT%
    echo         Make sure START_WEBKNIT.bat remains in the WebKnit project root folder.
    echo.
    if not "%WEBKNIT_NO_PAUSE%"=="1" pause
    exit /b 1
)

set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS_EXE%" (
    for %%I in (powershell.exe) do set "PS_EXE=%%~$PATH:I"
)
if not exist "%PS_EXE%" (
    echo.
    echo [ERROR] Windows PowerShell ^(powershell.exe^) was not found on this computer.
    echo         WebKnit requires Windows PowerShell 5.1 to run start.ps1.
    echo.
    if not "%WEBKNIT_NO_PAUSE%"=="1" pause
    exit /b 1
)

pushd "%PROJECT_ROOT%" >nul 2>&1
if errorlevel 1 (
    echo.
    echo [ERROR] Could not switch working directory to:
    echo         %PROJECT_ROOT%
    echo.
    if not "%WEBKNIT_NO_PAUSE%"=="1" pause
    exit /b 1
)

"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -File "%START_SCRIPT%" %*
set "EXIT_CODE=%ERRORLEVEL%"

popd >nul 2>&1

if not "%EXIT_CODE%"=="0" (
    echo.
    echo ========================================
    echo WebKnit startup failed ^(exit code %EXIT_CODE%^).
    echo Check the error message above and inspect:
    echo   %PROJECT_ROOT%logs\launcher.log
    echo   %PROJECT_ROOT%logs\backend-error.log
    echo   %PROJECT_ROOT%logs\frontend-error.log
    echo ========================================
    echo.
    if not "%WEBKNIT_NO_PAUSE%"=="1" pause
    exit /b %EXIT_CODE%
)

if not "%WEBKNIT_NO_PAUSE%"=="1" (
    echo %CMDCMDLINE% | find /i "/c" >nul
    if not errorlevel 1 (
        echo Press any key to close this launcher window ^(WebKnit will keep running in the background^)...
        pause >nul
    )
)

exit /b 0
