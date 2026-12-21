# Read the Windows Installer databases without running either installer.
param(
    [Parameter(Mandatory)][string]$AmneziaMSI,
    [Parameter(Mandatory)][string]$OpenVpnMSI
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
$vpn = $reader.OpenDatabase((Resolve-Path -LiteralPath $OpenVpnMSI).Path, 0)
$features = Read-InstallerRows $vpn 'Feature' @(1)
foreach ($name in 'OpenVPN','OpenVPN.GUI','OpenVPN.GUI.OnLogon','OpenVPN.Service','OpenVPN.PLAP.Register','Drivers') {
    if ($features -cnotcontains $name) {throw "Unknown MSI feature $name"}
}
$services = Read-InstallerRows $vpn 'ServiceInstall' @(2)
if ($services -cnotcontains 'OpenVPNServiceInteractive') {throw 'Unexpected OpenVPN service name'}
$components = Read-InstallerRows $vpn 'FeatureComponents' @(1,2)
if ($components -cnotcontains 'OpenVPN.GUI.OnLogon reg.openvpngui.startup') {throw 'Review GUI startup registration'}
'Verified AmneziaWG launch conditions and OpenVPN features, logon component and service name.'
