@echo off
setlocal EnableExtensions DisableDelayedExpansion

set "APP_DIR=%~dp0"
cd /d "%APP_DIR%" || exit /b 1
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"

set "BIN_NAME=zhub.exe"
if /I "%~1"=="--service" set "BIN_NAME=zhub-daemon.exe"
set "BIN_DIR="
rem build-rust publishes a coherent set in dist, including with a custom Cargo target.
if exist "%APP_DIR%\dist\zhub.exe" if exist "%APP_DIR%\dist\zhub-daemon.exe" if exist "%APP_DIR%\dist\tg-ws-proxy.exe" set "BIN_DIR=%APP_DIR%\dist"
if not defined BIN_DIR if exist "%APP_DIR%\target\release\zhub.exe" if exist "%APP_DIR%\target\release\zhub-daemon.exe" if exist "%APP_DIR%\target\release\tg-ws-proxy.exe" set "BIN_DIR=%APP_DIR%\target\release"
rem Partial development builds can still launch an individual GUI or daemon.
if not defined BIN_DIR if exist "%APP_DIR%\target\release\%BIN_NAME%" set "BIN_DIR=%APP_DIR%\target\release"
if not defined BIN_DIR if exist "%APP_DIR%\dist\%BIN_NAME%" set "BIN_DIR=%APP_DIR%\dist"
if not defined BIN_DIR (
    echo [zhub] %BIN_NAME% not found. Run windows\build-rust.ps1 to build it. >&2
    exit /b 1
)
if /I "%~1"=="--service" goto run_service
start "" "%BIN_DIR%\%BIN_NAME%" %*
exit /b %ERRORLEVEL%

:run_service
"%BIN_DIR%\%BIN_NAME%" %*
exit /b %ERRORLEVEL%
