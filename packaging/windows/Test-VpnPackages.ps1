# Read the Windows Installer database without running the installer.
param(
    [Parameter(Mandatory)][string]$AmneziaMSI
)
$ErrorActionPreference = 'Stop'
$reader = New-Object -ComObject WindowsInstaller.Installer
function Read-InstallerRows($db, $table, $columns) {
    $query = $db.OpenView("SELECT * FROM ``$table``")
    $query.Execute()
    while ($row = $query.Fetch()) {
        ($columns | ForEach-Object { $row.StringData([int]$_) }) -join ' '
    }
}
$awg = $reader.OpenDatabase((Resolve-Path -LiteralPath $AmneziaMSI).Path, 0)
$launch = @(Read-InstallerRows $awg 'InstallExecuteSequence' @(1,2) | Where-Object {$_ -match '^LaunchApplication'})
if (!$launch.Count -or ($launch -notmatch 'NOT DO_NOT_LAUNCH')) { throw 'Check AmneziaWG launch flags' }
'Verified AmneziaWG launch conditions.'
