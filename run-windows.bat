@echo off
setlocal EnableExtensions

set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"
cd /d "%APP_DIR%"

if /I "%~1"=="--service" (
    shift
    if exist "%APP_DIR%\target\release\zhub-daemon.exe" (
        "%APP_DIR%\target\release\zhub-daemon.exe" %*
        exit /b %ERRORLEVEL%
    )
    if exist "%APP_DIR%\dist\zhub-daemon.exe" (
        "%APP_DIR%\dist\zhub-daemon.exe" %*
        exit /b %ERRORLEVEL%
    )
    echo [zhub] zhub-daemon.exe not found. Run windows\build-rust.ps1 first. >&2
    exit /b 1
)

if exist "%APP_DIR%\target\release\zhub.exe" (
    start "" "%APP_DIR%\target\release\zhub.exe" %*
    exit /b 0
)
if exist "%APP_DIR%\dist\zhub.exe" (
    start "" "%APP_DIR%\dist\zhub.exe" %*
    exit /b 0
)

echo [zhub] Native zhub.exe not found. Run windows\build-rust.ps1 to build it. >&2
exit /b 1
