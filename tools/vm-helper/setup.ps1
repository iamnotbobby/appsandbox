#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$dir = "$env:ProgramFiles\GatekeeperHelper"
$task = 'GatekeeperHelper'
$service = 'WireGuardTunnel$AppSandbox'
$wireguard = "$env:ProgramFiles\WireGuard\wireguard.exe"
$secrets = "$here\AppSandbox.conf", "$here\ca.cer"
$found = @($secrets | Where-Object { Test-Path $_ })
if ($found.Count -eq 1) { throw 'Copy both AppSandbox.conf and ca.cer here.' }
if ($found) {
    $msi = Get-ChildItem $here -Filter 'wireguard*.msi' | Select-Object -First 1
    if (!$msi) { throw 'Put the WireGuard installer (wireguard-*.msi) in this folder.' }
    $signature = Get-AuthenticodeSignature $msi.FullName
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'WireGuard LLC') { throw "$($msi.Name) isn't signed by WireGuard." }
}

$new = "$dir\AppNames.new.exe"
New-Item -ItemType Directory -Force $dir | Out-Null
& "$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:winexe "/out:$new" /r:System.Management.dll /r:System.ServiceProcess.dll "$here\AppNames.cs"
if ($LASTEXITCODE) { throw "Couldn't build the helper." }
Stop-ScheduledTask $task -ErrorAction SilentlyContinue
Get-Process AppNames -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 1
Move-Item $new "$dir\AppNames.exe" -Force
Get-NetFirewallRule -Name $task -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -Name $task -DisplayName 'App Sandbox program names' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 47811 -RemoteAddress DefaultGateway -Program "$dir\AppNames.exe" -Profile Any | Out-Null
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask $task -Trigger (New-ScheduledTaskTrigger -AtLogOn) -Action (New-ScheduledTaskAction -Execute "$dir\AppNames.exe") -Settings $settings -Force | Out-Null

if ($found) {
    Start-Process msiexec.exe -Wait -ArgumentList "/i `"$($msi.FullName)`" /qn DO_NOT_LAUNCH=1"
    if (Get-Service $service -ErrorAction SilentlyContinue) { & $wireguard /uninstalltunnelservice AppSandbox | Out-Null; Start-Sleep 3 }
    Copy-Item "$here\AppSandbox.conf" $dir -Force
    & icacls.exe "$dir\AppSandbox.conf" /inheritance:r /grant '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Issuer -like '*O=mitmproxy*' } | Remove-Item
    Import-Certificate "$here\ca.cer" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    & $wireguard /installtunnelservice "$dir\AppSandbox.conf" | Out-Null
    Start-Sleep 4
    Stop-Service $service
    Set-Service $service -StartupType Manual
    # The helper isn't admin, so let signed-in users start and stop this one service. .NET also needs SW to stop it.
    & sc.exe sdset $service 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;LCSWRPWPLO;;;IU)' | Out-Null
    Remove-Item $secrets
}
Start-ScheduledTask $task
Start-Sleep 2
if (!(Get-Process AppNames -ErrorAction SilentlyContinue)) { throw "The helper didn't start." }
if ($found) { 'Program names and Inspect are ready.' } else { 'Program names are ready.' }
