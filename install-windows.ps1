<#
.SYNOPSIS
    Install zhub on Windows 10/11 (PowerShell 5.1+ compatible).

.PARAMETER WinwsDir
    Optional local directory containing winws.exe, WinDivert.dll, and WinDivert64.sys.

.PARAMETER SkipService
    Install the GUI and Python environment without registering the background service task.

.PARAMETER InstallDir
    Target installation directory. Defaults to "$env:ProgramFiles\zhub" when elevated,
    otherwise "$env:LocalAppData\zhub".
#>
[CmdletBinding()]
param(
    [string]$WinwsDir = "",
    [switch]$SkipService,
    [string]$InstallDir = ""
)

$ErrorActionPreference = 'Stop'

function Test-IsAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Set-HardenedDirectoryAcl {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$CurrentUserSid,
        [switch]$ReadOnlyUsers
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    # Language-independent well-known SIDs:
    #   S-1-5-18      = NT AUTHORITY\SYSTEM
    #   S-1-5-32-544  = BUILTIN\Administrators
    #   S-1-5-32-545  = BUILTIN\Users
    $icaclsArgs = @(
        $Path,
        '/inheritance:r',
        '/grant:r', '*S-1-5-18:(OI)(CI)F',
        '/grant:r', '*S-1-5-32-544:(OI)(CI)F'
    )
    if ($ReadOnlyUsers) {
        $icaclsArgs += @('/grant:r', '*S-1-5-32-545:(OI)(CI)RX')
    } else {
        $icaclsArgs += @('/grant:r', "*${CurrentUserSid}:(OI)(CI)F")
    }
    & icacls.exe @icaclsArgs | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed for '$Path' (exit code $LASTEXITCODE)."
    }
}

function New-Shortcut {
    param(
        [Parameter(Mandatory = $true)][string]$ShortcutPath,
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [string]$Arguments = "",
        [string]$Description = "zhub network controller"
    )
    $parent = Split-Path -Parent $ShortcutPath
    if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($ShortcutPath)
    $shortcut.TargetPath = $TargetPath
    if ($Arguments) {
        $shortcut.Arguments = $Arguments
    }
    $shortcut.WorkingDirectory = $WorkingDirectory
    $shortcut.Description = $Description
    $shortcut.WindowStyle = 7  # Minimized for batch launcher
    $shortcut.Save()
}

$SourceRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$IsAdmin = Test-IsAdministrator
$CurrentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if ($IsAdmin) {
        $InstallDir = Join-Path $env:ProgramFiles 'zhub'
    } else {
        $InstallDir = Join-Path $env:LocalAppData 'zhub'
    }
}
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$SourceFull = [System.IO.Path]::GetFullPath($SourceRoot)

if ($IsAdmin) {
    $DataDir = Join-Path $env:ProgramData 'zhub'
    $ZapretDir = Join-Path $InstallDir 'zapret'
} else {
    $DataDir = Join-Path $env:LocalAppData 'zhub'
    $ZapretDir = Join-Path $DataDir 'zapret'
}

Write-Host "[zhub] Source:     $SourceFull"
Write-Host "[zhub] InstallDir: $InstallDir"
Write-Host "[zhub] DataDir:    $DataDir"
Write-Host "[zhub] ZapretDir:  $ZapretDir"
Write-Host "[zhub] Elevated:   $IsAdmin"

# 1. Create and harden data directory permissions using language-independent SIDs
Write-Host "[zhub] Hardening data directory ACLs..."
Set-HardenedDirectoryAcl -Path $DataDir -CurrentUserSid $CurrentUserSid

# 2. Copy application files if installing to a separate target directory
if (-not (Test-Path -LiteralPath $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

if ($SourceFull.TrimEnd('\') -ine $InstallDir.TrimEnd('\')) {
    Write-Host "[zhub] Copying application files to '$InstallDir'..."
    foreach ($item in @('zapret_hub', 'assets', 'run-windows.bat', 'install-windows.ps1')) {
        $src = Join-Path $SourceFull $item
        if (Test-Path -LiteralPath $src) {
            $dst = Join-Path $InstallDir $item
            if (Test-Path -LiteralPath $dst) {
                Remove-Item -LiteralPath $dst -Recurse -Force
            }
            Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force
        }
    }
}

# 3. Create .venv and install dependencies
$VenvDir = Join-Path $InstallDir '.venv'
$VenvPython = Join-Path $VenvDir 'Scripts\python.exe'
$VenvPythonW = Join-Path $VenvDir 'Scripts\pythonw.exe'

if (-not (Test-Path -LiteralPath $VenvPython)) {
    Write-Host "[zhub] Creating Python virtual environment..."
    $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $pythonCmd) {
        throw "Python 3 was not found in PATH. Install Python 3.10+ from python.org and re-run this script."
    }
    & $pythonCmd.Source -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to create virtual environment (exit code $LASTEXITCODE)."
    }
}

Write-Host "[zhub] Installing Python dependencies (PySide6, cryptography)..."
& $VenvPython -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) {
    throw "Failed to upgrade pip (exit code $LASTEXITCODE)."
}
& $VenvPython -m pip install --upgrade PySide6 cryptography
if ($LASTEXITCODE -ne 0) {
    throw "Failed to install PySide6 and cryptography (exit code $LASTEXITCODE)."
}

# 4. Provision bundled fake .bin files, domain lists, and initial config
$FakeDst = Join-Path $ZapretDir 'files\fake'
$ListsDst = Join-Path $ZapretDir 'lists'
$BinDst = Join-Path $ZapretDir 'bin'
New-Item -ItemType Directory -Path $FakeDst -Force | Out-Null
New-Item -ItemType Directory -Path $ListsDst -Force | Out-Null
New-Item -ItemType Directory -Path $BinDst -Force | Out-Null

$FakeSrc = Join-Path $InstallDir 'assets\imported\files\fake'
if (Test-Path -LiteralPath $FakeSrc) {
    Write-Host "[zhub] Copying bundled fake packets to '$FakeDst'..."
    Copy-Item -Path (Join-Path $FakeSrc '*.bin') -Destination $FakeDst -Force
}

$ListsSrc = Join-Path $InstallDir 'assets\imported\zapret.cfgs\lists'
if (Test-Path -LiteralPath $ListsSrc) {
    Write-Host "[zhub] Copying bundled domain lists to '$ListsDst'..."
    Copy-Item -Path (Join-Path $ListsSrc '*') -Destination $ListsDst -Force
}

$UserHostlist = Join-Path $ListsDst 'zapret-hosts-user.txt'
if (-not (Test-Path -LiteralPath $UserHostlist)) {
    New-Item -ItemType File -Path $UserHostlist -Force | Out-Null
}
$ExcludeHostlist = Join-Path $ListsDst 'zapret-hosts-user-exclude.txt'
if (-not (Test-Path -LiteralPath $ExcludeHostlist)) {
    New-Item -ItemType File -Path $ExcludeHostlist -Force | Out-Null
}

$ConfigDst = Join-Path $ZapretDir 'config'
if (-not (Test-Path -LiteralPath $ConfigDst)) {
    $ConfigSrc = Join-Path $InstallDir 'assets\imported\config'
    if (Test-Path -LiteralPath $ConfigSrc) {
        Copy-Item -LiteralPath $ConfigSrc -Destination $ConfigDst -Force
    } else {
        Set-Content -LiteralPath $ConfigDst -Value "# zhub initial zapret config" -Encoding UTF8
    }
}

# 5. Pin winws.exe / WinDivert binaries if provided
$RequiredWinwsFiles = @('winws.exe', 'WinDivert.dll', 'WinDivert64.sys')
if (-not [string]::IsNullOrWhiteSpace($WinwsDir)) {
    $WinwsSrcFull = [System.IO.Path]::GetFullPath($WinwsDir)
    if (-not (Test-Path -LiteralPath $WinwsSrcFull)) {
        throw "Specified -WinwsDir does not exist: '$WinwsSrcFull'"
    }
    Write-Host "[zhub] Pinning winws binaries from '$WinwsSrcFull' into '$BinDst'..."
    foreach ($file in $RequiredWinwsFiles) {
        $srcFile = Join-Path $WinwsSrcFull $file
        if (Test-Path -LiteralPath $srcFile) {
            Copy-Item -LiteralPath $srcFile -Destination (Join-Path $BinDst $file) -Force
        }
    }
    # Copy accompanying Cygwin runtime DLLs when present in zapret-win-bundle
    Get-ChildItem -LiteralPath $WinwsSrcFull -Filter 'cygwin*.dll' -ErrorAction SilentlyContinue | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $BinDst $_.Name) -Force
    }
}

if ($IsAdmin) {
    Write-Host "[zhub] Locking '$BinDst' permissions (SYSTEM/Administrators write, Users read-only)..."
    Set-HardenedDirectoryAcl -Path $BinDst -CurrentUserSid $CurrentUserSid -ReadOnlyUsers
}

$MissingWinws = @()
foreach ($file in $RequiredWinwsFiles) {
    $targetFile = Join-Path $BinDst $file
    if (Test-Path -LiteralPath $targetFile) {
        $hash = (Get-FileHash -LiteralPath $targetFile -Algorithm SHA256).Hash
        Write-Host "  [OK] $file  SHA256=$hash"
    } else {
        $MissingWinws += $file
    }
}

if ($MissingWinws.Count -gt 0) {
    Write-Host ""
    Write-Warning ("Missing winws binary file(s) in '{0}': {1}" -f $BinDst, ($MissingWinws -join ', '))
    Write-Host "  To enable packet bypass on Windows:"
    Write-Host "    1. Download the official release archive from:"
    Write-Host "       https://github.com/bol-van/zapret-win-bundle/releases"
    Write-Host "    2. Extract the zip and verify SHA-256 hashes of winws.exe, WinDivert.dll, WinDivert64.sys:"
    Write-Host "       Get-FileHash -Algorithm SHA256 .\winws.exe, .\WinDivert.dll, .\WinDivert64.sys"
    Write-Host "    3. Re-run this installer with: -WinwsDir <path-to-winws-folder>"
    Write-Host ""
}

# 6. Create Desktop and Start Menu shortcuts
$LauncherBat = Join-Path $InstallDir 'run-windows.bat'
if (Test-Path -LiteralPath $LauncherBat) {
    $ShortcutTarget = $LauncherBat
    $ShortcutArgs = ""
} elseif (Test-Path -LiteralPath $VenvPythonW) {
    $ShortcutTarget = $VenvPythonW
    $ShortcutArgs = "-m zapret_hub.app"
} else {
    $ShortcutTarget = $VenvPython
    $ShortcutArgs = "-m zapret_hub.app"
}

$DesktopDir = [Environment]::GetFolderPath('Desktop')
$StartMenuDir = Join-Path ([Environment]::GetFolderPath('Programs')) 'zhub'

Write-Host "[zhub] Creating Desktop and Start Menu shortcuts..."
New-Shortcut -ShortcutPath (Join-Path $DesktopDir 'zhub.lnk') -TargetPath $ShortcutTarget -Arguments $ShortcutArgs -WorkingDirectory $InstallDir
New-Shortcut -ShortcutPath (Join-Path $StartMenuDir 'zhub.lnk') -TargetPath $ShortcutTarget -Arguments $ShortcutArgs -WorkingDirectory $InstallDir

# 7. Optionally register Windows Scheduled Task for zhub-service
if (-not $SkipService) {
    if ($IsAdmin) {
        Write-Host "[zhub] Registering 'zhub-service' Scheduled Task..."
        $TaskName = 'zhub-service'
        $Action = New-ScheduledTaskAction -Execute $VenvPython -Argument '-m zapret_hub.service' -WorkingDirectory $InstallDir
        $Trigger = New-ScheduledTaskTrigger -AtStartup
        $Principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
        $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 0)
        Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Description 'zhub background network controller service' -Force | Out-Null
        Write-Host "[zhub] Registered scheduled task '$TaskName' (runs at startup as SYSTEM)."
        Write-Host "  To start now: Start-ScheduledTask -TaskName '$TaskName'"
    } else {
        Write-Warning "Skipping 'zhub-service' task registration because this PowerShell session is not elevated."
        Write-Host "  Re-run as Administrator (or pass -SkipService to suppress this warning)."
    }
} else {
    Write-Host "[zhub] -SkipService specified; skipping background service registration."
}

Write-Host ""
Write-Host "[zhub] Installation complete."
Write-Host "  Launch GUI: $LauncherBat"
