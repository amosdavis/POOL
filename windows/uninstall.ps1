#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run uninstall.ps1 from an elevated (Administrator) PowerShell prompt.'
}

$ServiceName = 'POOLProtocol'
$BridgeServiceName = 'POOLBridge'
$InstallDir = Join-Path $env:ProgramFiles 'POOL'
$TargetExe = Join-Path $InstallDir 'pool_service.exe'

$existingBridgeSvc = Get-Service -Name $BridgeServiceName -ErrorAction SilentlyContinue
if ($existingBridgeSvc) {
    if ($existingBridgeSvc.Status -ne 'Stopped') {
        Write-Host "Stopping $BridgeServiceName service..."
        Stop-Service -Name $BridgeServiceName -Force -ErrorAction SilentlyContinue
        $existingBridgeSvc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    }
    & sc.exe delete $BridgeServiceName | Out-Null
    Start-Sleep -Seconds 1
}

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne 'Stopped') {
        Write-Host "Stopping $ServiceName service..."
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    }
    if (Test-Path $TargetExe) {
        & $TargetExe --uninstall
    } else {
        & sc.exe delete $ServiceName | Out-Null
    }
}

$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$filtered = @($machinePath -split ';' | Where-Object { $_ -and $_.Trim() -and ($_.TrimEnd('\') -ine $InstallDir.TrimEnd('\')) })
[Environment]::SetEnvironmentVariable('Path', ($filtered -join ';'), 'Machine')

if (Test-Path $InstallDir) {
    try {
        Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction Stop
    } catch {
        Write-Warning "Could not remove all files in ${InstallDir}: $($_.Exception.Message)"
    }
}

Write-Host 'POOL Windows services uninstalled.'
