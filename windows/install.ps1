<#
.SYNOPSIS
    Installs POOL Protected Overlay Transport (POOLProtocol) and optionally the
    POOL Native Bridge (pool_bridge.exe and optional POOLBridge service).
#>
#Requires -Version 5.1
param(
    [switch]$SkipBridge,
    [switch]$BridgeService,
    [string]$BridgeListenHost = '127.0.0.1',
    [ValidateRange(1, 65535)]
    [int]$BridgeLocalPort = 8787,
    [string]$BridgeHost = 'pool.twilightparadox.com',
    [ValidateRange(1, 65535)]
    [int]$BridgePort = 9253,
    [switch]$NonInteractive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run install.ps1 from an elevated (Administrator) PowerShell prompt.'
}

$ServiceName = 'POOLProtocol'
$BridgeServiceName = 'POOLBridge'
$InstallDir = Join-Path $env:ProgramFiles 'POOL'
$SourceExe = Join-Path $PSScriptRoot 'pool_service.exe'
if (-not (Test-Path $SourceExe)) {
    throw "pool_service.exe not found next to install.ps1 ($SourceExe)."
}

$SourceBridgeExe = Join-Path $PSScriptRoot 'pool_bridge.exe'
$installBridge = -not $SkipBridge
$configureBridgeService = [bool]$BridgeService

if (-not $NonInteractive -and
    -not $PSBoundParameters.ContainsKey('SkipBridge') -and
    -not $PSBoundParameters.ContainsKey('BridgeService') -and
    [Environment]::UserInteractive -and
    -not [Console]::IsInputRedirected) {

    if (Test-Path $SourceBridgeExe) {
        $ans = Read-Host 'Install POOL Native Bridge (pool_bridge.exe)? [Y/n]'
        if ($ans -match '^(n|no)$') {
            $installBridge = $false
        }
    } else {
        $installBridge = $false
    }

    if ($installBridge) {
        $svcAns = Read-Host 'Configure and start POOL Bridge as an auto-starting Windows service? [y/N]'
        if ($svcAns -match '^(y|yes)$') {
            $configureBridgeService = $true
            $inLocalPort = Read-Host "Local TCP listen port [$BridgeLocalPort]"
            if (-not [string]::IsNullOrWhiteSpace($inLocalPort)) {
                $parsedLocal = 0
                if (-not [int]::TryParse($inLocalPort.Trim(), [ref]$parsedLocal) -or $parsedLocal -lt 1 -or $parsedLocal -gt 65535) {
                    throw "Invalid local port '$inLocalPort' (must be 1..65535)."
                }
                $BridgeLocalPort = $parsedLocal
            }

            $inHost = Read-Host "Target POOL server host [$BridgeHost]"
            if (-not [string]::IsNullOrWhiteSpace($inHost)) {
                $BridgeHost = $inHost.Trim()
            }

            $inPoolPort = Read-Host "Target POOL server port [$BridgePort]"
            if (-not [string]::IsNullOrWhiteSpace($inPoolPort)) {
                $parsedPool = 0
                if (-not [int]::TryParse($inPoolPort.Trim(), [ref]$parsedPool) -or $parsedPool -lt 1 -or $parsedPool -gt 65535) {
                    throw "Invalid target POOL port '$inPoolPort' (must be 1..65535)."
                }
                $BridgePort = $parsedPool
            }
        }
    }
} elseif ($installBridge -and -not (Test-Path $SourceBridgeExe)) {
    throw "pool_bridge.exe not found next to install.ps1 ($SourceBridgeExe); pass -SkipBridge to install only POOLProtocol."
}

if ($configureBridgeService -and -not $installBridge) {
    throw 'Cannot pass both -SkipBridge and -BridgeService.'
}

$existingBridgeSvc = Get-Service -Name $BridgeServiceName -ErrorAction SilentlyContinue
if ($existingBridgeSvc) {
    if ($existingBridgeSvc.Status -ne 'Stopped') {
        Write-Host "Stopping existing $BridgeServiceName service..."
        Stop-Service -Name $BridgeServiceName -Force -ErrorAction SilentlyContinue
        $existingBridgeSvc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    }
    & sc.exe delete $BridgeServiceName | Out-Null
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

$TargetBridgeExe = Join-Path $InstallDir 'pool_bridge.exe'
if ($installBridge) {
    Copy-Item -Path $SourceBridgeExe -Destination $TargetBridgeExe -Force
} elseif (Test-Path $TargetBridgeExe) {
    Remove-Item -Path $TargetBridgeExe -Force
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

if ($installBridge) {
    Write-Host "POOL Native Bridge CLI installed at $TargetBridgeExe."
    if ($configureBridgeService) {
        $ProgramDataDir = if ($env:ProgramData) { Join-Path $env:ProgramData 'POOL' } else { 'C:\ProgramData\POOL' }
        New-Item -ItemType Directory -Force -Path $ProgramDataDir | Out-Null
        $PinsPath = Join-Path $ProgramDataDir 'pins.json'
        $binPath = "`"$TargetBridgeExe`" --service --no-probe --listen $BridgeListenHost --tcp-listen $BridgeLocalPort --pool-dest $BridgeHost --pool-port $BridgePort --pins `"$PinsPath`""

        & sc.exe create $BridgeServiceName "binPath=" $binPath "start=" "auto" "DisplayName=" "POOL Native TCP-to-POOL Bridge" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe create $BridgeServiceName exited with code $LASTEXITCODE."
        }
        & sc.exe description $BridgeServiceName "Local TCP-to-POOL v2 tunnel (http://${BridgeListenHost}:${BridgeLocalPort} -> ${BridgeHost}:${BridgePort})." | Out-Null

        Start-Service -Name $BridgeServiceName
        $bridgeSvc = Get-Service -Name $BridgeServiceName
        $bridgeSvc.WaitForStatus('Running', [TimeSpan]::FromSeconds(15))
        Write-Host "$BridgeServiceName service installed and running (http://${BridgeListenHost}:${BridgeLocalPort} -> ${BridgeHost}:${BridgePort})."
    }
}
