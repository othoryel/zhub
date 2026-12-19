@echo off
setlocal EnableExtensions

rem Resolve directory containing this script (handles trailing backslash cleanly)
set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"
cd /d "%APP_DIR%"

set "MODULE=zapret_hub.app"
set "GUI_MODE=1"
if /I "%~1"=="--service" (
    set "MODULE=zapret_hub.service"
    set "GUI_MODE=0"
    shift
)

set "PYTHON_EXE="
if "%GUI_MODE%"=="1" (
    if exist "%APP_DIR%\.venv\Scripts\pythonw.exe" (
        set "PYTHON_EXE=%APP_DIR%\.venv\Scripts\pythonw.exe"
    ) else if exist "%APP_DIR%\.venv\Scripts\python.exe" (
        set "PYTHON_EXE=%APP_DIR%\.venv\Scripts\python.exe"
    ) else (
        where pythonw >nul 2>&1 && set "PYTHON_EXE=pythonw"
    )
    if not defined PYTHON_EXE (
        where python >nul 2>&1 && set "PYTHON_EXE=python"
    )
    if not defined PYTHON_EXE (
        echo [zhub] Python was not found. Run install-windows.ps1 first. >&2
        exit /b 1
    )
    start "" "%PYTHON_EXE%" -m %MODULE% %*
    exit /b 0
) else (
    if exist "%APP_DIR%\.venv\Scripts\python.exe" (
        set "PYTHON_EXE=%APP_DIR%\.venv\Scripts\python.exe"
    ) else (
        where python >nul 2>&1 && set "PYTHON_EXE=python"
    )
    if not defined PYTHON_EXE (
        echo [zhub] Python was not found. Run install-windows.ps1 first. >&2
        exit /b 1
    )
    "%PYTHON_EXE%" -m %MODULE% %*
    exit /b %ERRORLEVEL%
)
