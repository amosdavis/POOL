<#
.SYNOPSIS
    Installs POOL Protected Overlay Transport (POOLProtocol), optional CLI tools,
    the TCP <-> POOL network bridge (pool_bridge.exe), and registers the POOL
    Windows kernel driver (pool.sys / POOLDriver) as auto-start (loads at every boot) if present.
#>
#Requires -Version 5.1
param(
    [switch]$SkipTools,
    [switch]$SkipBridge,
    [switch]$SkipDriver,
    [switch]$InstallTestCert,
    [switch]$StartDriver,
    [switch]$NonInteractive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run install.ps1 from an elevated (Administrator) PowerShell prompt.'
}

$ServiceName = 'POOLProtocol'
$DriverServiceName = 'POOLDriver'
$LegacyBridgeServiceName = 'POOLBridge'
$InstallDir = Join-Path $env:ProgramFiles 'POOL'
$DriverDstDir = Join-Path $InstallDir 'driver'
$DriverSrcDir = Join-Path $PSScriptRoot 'driver'
$SourceExe = Join-Path $PSScriptRoot 'pool_service.exe'
if (-not (Test-Path $SourceExe)) {
    throw "pool_service.exe not found next to install.ps1 ($SourceExe)."
}

$ToolFiles = @(
    'poolctl.exe',
    'pool_migrate.exe',
    'pool_vault.exe',
    'pool_relay.exe',
    'pool_test.exe',
    'pool_behavioral_number.exe',
    'pool_exporter.py'
)
$BridgeFile = 'pool_bridge.exe'

$installTools = -not $SkipTools
$installBridge = -not $SkipBridge
$installDriver = (-not $SkipDriver) -and (Test-Path (Join-Path $DriverSrcDir 'pool.sys'))

if (-not $NonInteractive -and
    -not $PSBoundParameters.ContainsKey('SkipTools') -and
    -not $PSBoundParameters.ContainsKey('SkipBridge') -and
    -not $PSBoundParameters.ContainsKey('SkipDriver') -and
    [Environment]::UserInteractive -and
    -not [Console]::IsInputRedirected) {

    $toolsAns = Read-Host 'Install POOL CLI Tools (poolctl, pool_vault, pool_relay, pool_migrate, pool_test)? [Y/n]'
    if ($toolsAns -match '^(n|no)$') {
        $installTools = $false
    }

    if (Test-Path (Join-Path $PSScriptRoot $BridgeFile)) {
        $bridgeAns = Read-Host 'Install POOL TCP <-> POOL Bridge (pool_bridge.exe)? [Y/n]'
        if ($bridgeAns -match '^(n|no)$') {
            $installBridge = $false
        }
    } else {
        $installBridge = $false
    }

    if (Test-Path (Join-Path $DriverSrcDir 'pool.sys')) {
        $drvAns = Read-Host 'Register POOL Kernel Driver (pool.sys / \\.\POOL)? [Y/n]'
        if ($drvAns -match '^(n|no)$') {
            $installDriver = $false
        }
    }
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

$existingDrv = Get-Service -Name $DriverServiceName -ErrorAction SilentlyContinue
if ($existingDrv) {
    if ($existingDrv.Status -ne 'Stopped') {
        Stop-Service -Name $DriverServiceName -Force -ErrorAction SilentlyContinue
        $existingDrv.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    & sc.exe delete $DriverServiceName | Out-Null
    Start-Sleep -Seconds 1
}

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne 'Stopped') {
        Write-Host "Stopping existing $ServiceName service..."
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    }
    & sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path $SourceExe -Destination (Join-Path $InstallDir 'pool_service.exe') -Force

foreach ($tool in $ToolFiles) {
    $src = Join-Path $PSScriptRoot $tool
    $dst = Join-Path $InstallDir $tool
    if ($installTools) {
        if (-not (Test-Path $src)) {
            throw "$tool not found next to install.ps1 ($src); pass -SkipTools to install without CLI tools."
        }
        Copy-Item -Path $src -Destination $dst -Force
    } elseif (Test-Path $dst) {
        Remove-Item -Path $dst -Force
    }
}

$bridgeSrc = Join-Path $PSScriptRoot $BridgeFile
$bridgeDst = Join-Path $InstallDir $BridgeFile
if ($installBridge) {
    if (-not (Test-Path $bridgeSrc)) {
        throw "$BridgeFile not found next to install.ps1 ($bridgeSrc); pass -SkipBridge to install without pool_bridge.exe."
    }
    Copy-Item -Path $bridgeSrc -Destination $bridgeDst -Force
} elseif (Test-Path $bridgeDst) {
    Remove-Item -Path $bridgeDst -Force
}

if ($installDriver) {
    New-Item -ItemType Directory -Force -Path $DriverDstDir | Out-Null
    foreach ($df in @('pool.sys', 'pool.inf', 'pool-test.cer', 'install-driver.ps1')) {
        $dsrc = Join-Path $DriverSrcDir $df
        if (Test-Path $dsrc) {
            Copy-Item -Path $dsrc -Destination (Join-Path $DriverDstDir $df) -Force
        }
    }
    $helper = Join-Path $DriverDstDir 'install-driver.ps1'
    if (Test-Path $helper) {
        $drvParams = @{}
        if ($InstallTestCert) { $drvParams['InstallTestCert'] = $true }
        if ($StartDriver)     { $drvParams['Start'] = $true }
        & $helper @drvParams
    }
} elseif (Test-Path $DriverDstDir) {
    Remove-Item -Recurse -Force -Path $DriverDstDir -ErrorAction SilentlyContinue
}

foreach ($extra in @('README.md', 'install.ps1', 'uninstall.ps1')) {
    $src = Join-Path $PSScriptRoot $extra
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination (Join-Path $InstallDir $extra) -Force
    }
}

$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$entries = @($machinePath -split ';' | Where-Object { $_ -and $_.Trim() })
if ($entries -notcontains $InstallDir) {
    [Environment]::SetEnvironmentVariable('Path', (($entries + $InstallDir) -join ';'), 'Machine')
    Write-Host "Added $InstallDir to system PATH."
}

$TargetExe = Join-Path $InstallDir 'pool_service.exe'
& $TargetExe --install
if ($LASTEXITCODE -ne 0) {
    throw "pool_service.exe --install exited with code $LASTEXITCODE."
}

Start-Service -Name $ServiceName
$svc = Get-Service -Name $ServiceName
$svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(15))
Write-Host "POOL service installed and running at $TargetExe."
if ($installTools) {
    Write-Host "POOL CLI tools installed in $InstallDir."
}
if ($installBridge) {
    Write-Host "POOL TCP <-> POOL bridge installed at $bridgeDst."
}
if ($installDriver) {
    Write-Host "POOL kernel driver staged in $DriverDstDir ($DriverServiceName registered as auto-start; it loads at every boot)."
}
