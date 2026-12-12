<#
.SYNOPSIS
    Installs, optionally trusts/starts, or uninstalls the POOL Windows kernel
    driver (POOLDriver / pool.sys).
#>
#Requires -Version 5.1
param(
    [switch]$InstallTestCert,
    [switch]$Start,
    [switch]$RegisterOnly,
    [switch]$TrustAndStartOnly,
    [switch]$Uninstall,
    # Remote ports pool.sys intercepts (HKLM\...\Services\POOLDriver\Parameters\Ports).
    # A site served on 80 rather than 9253 is otherwise invisible to the driver:
    # the default list holds one port and nothing in the tree ever replaced it.
    [int[]]$Ports = @(9253),
    # Enables bidirectional any-port POOL preference with TCP fallback (1 = enabled, 0 = strict Ports only).
    [int]$AnyPort = 1
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run install-driver.ps1 from an elevated (Administrator) PowerShell prompt.'
}

$DriverServiceName = 'POOLDriver'
$DisplayName = 'POOL Protected Overlay Transport Kernel Driver'
$SysSrc = Join-Path $PSScriptRoot 'pool.sys'
$CerSrc = Join-Path $PSScriptRoot 'pool-test.cer'
$SysDst = Join-Path $env:SystemRoot 'System32\drivers\pool.sys'

function Import-PoolTestCert([string]$Path) {
    if (-not (Test-Path $Path)) { return }
    # Repo placeholder is a 4-byte 'stub'; only import an actual DER/X.509 certificate.
    if ((Get-Item $Path).Length -le 32) {
        Write-Warning "Skipping test certificate import ($Path is a placeholder stub)."
        return
    }
    try {
        Import-Certificate -FilePath $Path -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
        Import-Certificate -FilePath $Path -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' | Out-Null
        Write-Host "Imported $Path into LocalMachine\Root and TrustedPublisher."
    } catch {
        Write-Warning "Could not import test certificate ${Path}: $($_.Exception.Message)"
    }
}

function Register-PoolDriverService {
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $null = & sc.exe query $DriverServiceName 2>&1
        $exists = ($LASTEXITCODE -eq 0)
        $scVerb = if ($exists) { 'config' } else { 'create' }
        $scOut = & sc.exe $scVerb $DriverServiceName type= kernel start= auto error= normal binPath= "System32\drivers\pool.sys" DisplayName= "$DisplayName" 2>&1
        $scRc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEAP
    }
    if ($scRc -ne 0) {
        throw "sc.exe $scVerb $DriverServiceName failed: $scOut"
    }
    Write-Host "Registered kernel driver service $DriverServiceName via sc.exe $scVerb (auto-start: loads at every boot)."
}

function Start-PoolDriverService([string]$Name) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') {
        Write-Host "$Name is already running and exposing \\.\POOL."
        return
    }
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $startOut = & sc.exe start $Name 2>&1
        $startRc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEAP
    }
    if ($startRc -eq 1056) {
        Write-Host "$Name is already running and exposing \\.\POOL."
        return
    }
    if ($startRc -ne 0) {
        $msg = ($startOut | Out-String).Trim()
        Write-Warning "Could not start ${Name}: $msg"
        Write-Host 'On 64-bit Windows, loading a test-signed kernel driver requires Test Signing mode:'
        Write-Host '  1. Disable Secure Boot in UEFI/BIOS if enabled'
        Write-Host '  2. Run: bcdedit /set testsigning on'
        Write-Host '  3. Reboot Windows, run install-driver.ps1 -InstallTestCert -Start'
        Write-Host 'For production hosts with Secure Boot enabled, countersign pool.sys via Microsoft Partner Center Attestation/WHQL.'
        Write-Host 'Meanwhile, the POOLProtocol userspace service fallback (\\.\pipe\pool_control) remains available.'
    } else {
        Write-Host "$Name started and exposing \\.\POOL."
    }
}

if ($RegisterOnly) {
    Register-PoolDriverService
    exit 0
}

if ($TrustAndStartOnly) {
    Import-PoolTestCert $CerSrc
    Start-PoolDriverService $DriverServiceName
    exit 0
}

if ($Uninstall) {
    $existing = Get-Service -Name $DriverServiceName -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.Status -ne 'Stopped') {
            Stop-Service -Name $DriverServiceName -Force -ErrorAction SilentlyContinue
            $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
        }
        & sc.exe delete $DriverServiceName | Out-Null
        Start-Sleep -Seconds 1
    }
    if (Test-Path $SysDst) {
        Remove-Item -Path $SysDst -Force -ErrorAction SilentlyContinue
    }
    Write-Host 'POOLDriver uninstalled.'
    exit 0
}

if (-not (Test-Path $SysSrc)) {
    throw "pool.sys not found next to install-driver.ps1 ($SysSrc)."
}

$existing = Get-Service -Name $DriverServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne 'Stopped') {
        Stop-Service -Name $DriverServiceName -Force -ErrorAction SilentlyContinue
        $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    & sc.exe delete $DriverServiceName | Out-Null
    Start-Sleep -Seconds 1
}

Copy-Item -Path $SysSrc -Destination $SysDst -Force

if ($InstallTestCert) {
    Import-PoolTestCert $CerSrc
}

$scOut = & sc.exe create $DriverServiceName type= kernel start= auto error= normal binPath= "System32\drivers\pool.sys" DisplayName= "$DisplayName" 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "sc.exe create $DriverServiceName failed: $scOut"
}
Write-Host "Registered kernel driver service $DriverServiceName (auto-start: loads at every boot) at $SysDst."

# The port list is read by pool.sys at load, from this key. sc.exe create does
# not write it and pool.inf's AddReg does not apply -- both register the service
# with sc.exe rather than through the INF -- so it has to be written here.
$paramKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$DriverServiceName\Parameters"
New-Item -Path $paramKey -Force | Out-Null
$clean = @($Ports | Where-Object { $_ -ge 1 -and $_ -le 65535 } | Select-Object -Unique)
if ($clean.Count -gt 0) {
    Set-ItemProperty -Path $paramKey -Name 'Ports' -Type MultiString -Value $clean
    Write-Host "Interception ports set to: $($clean -join ', ') (reboot or restart $DriverServiceName to apply)."
} else {
    Write-Warning "No usable port in -Ports ($($Ports -join ', ')); the driver keeps its default of 9253."
}
$anyPortVal = if ($AnyPort -ne 0) { 1 } else { 0 }
Set-ItemProperty -Path $paramKey -Name 'AnyPort' -Type DWord -Value $anyPortVal
Write-Host "AnyPort interception set to: $anyPortVal (reboot or restart $DriverServiceName to apply)."

if ($Start) {
    Start-PoolDriverService $DriverServiceName
}
