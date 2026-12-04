#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run uninstall.ps1 from an elevated (Administrator) PowerShell prompt.'
}

$ServiceName = 'POOLProtocol'
$DriverServiceName = 'POOLDriver'
$LegacyBridgeServiceName = 'POOLBridge'
$InstallDir = Join-Path $env:ProgramFiles 'POOL'
$TargetExe = Join-Path $InstallDir 'pool_service.exe'
$DriverSys = Join-Path $env:SystemRoot 'System32\drivers\pool.sys'

$existingDrv = Get-Service -Name $DriverServiceName -ErrorAction SilentlyContinue
if ($existingDrv) {
    if ($existingDrv.Status -ne 'Stopped') {
        Write-Host "Stopping $DriverServiceName kernel driver..."
        Stop-Service -Name $DriverServiceName -Force -ErrorAction SilentlyContinue
        $existingDrv.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    & sc.exe delete $DriverServiceName | Out-Null
    Start-Sleep -Seconds 1
}
if (Test-Path $DriverSys) {
    Remove-Item -Path $DriverSys -Force -ErrorAction SilentlyContinue
}

$legacySvc = Get-Service -Name $LegacyBridgeServiceName -ErrorAction SilentlyContinue
if ($legacySvc) {
    if ($legacySvc.Status -ne 'Stopped') {
        Write-Host "Stopping legacy $LegacyBridgeServiceName service..."
        Stop-Service -Name $LegacyBridgeServiceName -Force -ErrorAction SilentlyContinue
        $legacySvc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    }
    & sc.exe delete $LegacyBridgeServiceName | Out-Null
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

Write-Host 'POOL Windows service and tools uninstalled.'
