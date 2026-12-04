#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run install.ps1 from an elevated (Administrator) PowerShell prompt.'
}

$ServiceName = 'POOLProtocol'
$InstallDir = Join-Path $env:ProgramFiles 'POOL'
$SourceExe = Join-Path $PSScriptRoot 'pool_service.exe'
if (-not (Test-Path $SourceExe)) {
    throw "pool_service.exe not found next to install.ps1 ($SourceExe)."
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
foreach ($extra in @('pool_bridge.exe', 'README.md', 'install.ps1', 'uninstall.ps1')) {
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
