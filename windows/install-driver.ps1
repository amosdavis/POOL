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

# Test signing needs Secure Boot OFF, so on a Secure-Booted host the test
# certificate can never be what lets pool.sys load -- importing it is pure cost,
# a permanent widening of the machine's root of trust plus another certlm.msc
# entry to explain later.
#
# Three outcomes, and 'unknown' is the answer on any host whose firmware never
# wrote the SecureBoot state key. Confirm-SecureBootUEFI is present on PS 5.1
# and 7.x but THROWS when the shell is not elevated, and its registry
# counterpart UEFISecureBootEnabled is simply ABSENT on firmware that never
# wrote it -- absent, not zero, so reading it as 0 would report 'off' on a
# Secure-Booted host.
#
# The thrown class is not stable across PS versions: PS 7.6.11 throws
# UnauthorizedAccessException, not the documented SetPrivilegeFailed, which is
# why the catch below is deliberately class-agnostic rather than naming one.
# Either way the registry fallback answers -- which is exactly what happened on
# the host this was written on (PS 7.6.11, UEFI firmware, non-elevated): the
# cmdlet threw UnauthorizedAccessException, UEFISecureBootEnabled=0 was present,
# so the answer was 'off' -- reached through the fallback, not the cmdlet.
#
# Unknown therefore proceeds with the import, and that is deliberate: refusing
# would break the lab hosts the driver was ever loaded on (README, "Enabling the
# Kernel Driver"), and a wasted certificate is a smaller cost than a driver that
# will not load for want of a guess.
function Get-PoolSecureBoot {
    if (Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) {
        try {
            $sb = Confirm-SecureBootUEFI
            if ($null -ne $sb) { return $(if ($sb) { 'on' } else { 'off' }) }
        } catch {
            # Any class: UnauthorizedAccessException / SetPrivilegeFailed when not
            # elevated, NotUefiScsiLib on a BIOS host. Deliberately not filtered --
            # the registry fallback below is the answer either way.
        }
    }
    $state = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' `
                              -Name 'UEFISecureBootEnabled' -ErrorAction SilentlyContinue
    if ($null -eq $state -or $null -eq $state.UEFISecureBootEnabled) { return 'unknown' }
    return $(if ($state.UEFISecureBootEnabled -ne 0) { 'on' } else { 'off' })
}

function Get-PoolCertThumbprint([string]$Path) {
    # $null for a placeholder stub, a missing file, or anything unparseable.
    # Remove-PoolTestCerts treats $null as "no keep exemption": it still only
    # deletes certificates whose subject is the POOL test-signing subject,
    # so a $null thumbprint can never prune the rest of the trust store.
    if (-not (Test-Path $Path)) { return $null }
    if ((Get-Item $Path).Length -le 32) { return $null }
    try {
        return (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $Path).Thumbprint
    } catch {
        return $null
    }
}

# Matched by SUBJECT, never by anything else. build-driver.ps1 mints every
# test certificate under one constant subject --
# 'CN=POOL Protocol Kernel Driver (Test Signing)' -- so only a certificate
# carrying that subject is ever a candidate for removal. A previous version
# deleted every certificate in the store except one thumbprint, so a $null
# KeepThumbprint (stub/missing/unparseable .cer, the repo default) wiped the
# whole LocalMachine root and TrustedPublisher trust stores on uninstall.
# Deleting by subject keeps the store intact while still pruning stale CI
# certificates under the same subject, and the KeepThumbprint exemption keeps
# the certificate that was just imported. When $KeepThumbprint is $null and
# nothing matches the subject, nothing is removed and a warning says so.
function Remove-PoolTestCerts([string]$KeepThumbprint) {
    $poolTestSubject = 'CN=POOL Protocol Kernel Driver (Test Signing)'
    $removed = 0
    foreach ($store in @('Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher')) {
        foreach ($cert in @(Get-ChildItem $store -ErrorAction SilentlyContinue)) {
            if ($null -ne $KeepThumbprint -and $cert.Thumbprint -eq $KeepThumbprint) { continue }
            if ($cert.Subject -ne $poolTestSubject) { continue }
            Remove-Item -Path $cert.PSPath -Force -ErrorAction SilentlyContinue
            $removed++
            Write-Host "Removed a stale POOL test certificate ($($cert.Thumbprint)) from $store."
        }
    }
    if ($null -eq $KeepThumbprint -and $removed -eq 0) {
        Write-Warning 'No POOL test certificate thumbprint could be determined and no certificate with the POOL test subject was found; nothing was removed.'
    }
}

function Import-PoolTestCert([string]$Path) {
    if (-not (Test-Path $Path)) { return }
    # Repo placeholder is a 4-byte 'stub'; only import an actual DER/X.509 certificate.
    if ((Get-Item $Path).Length -le 32) {
        Write-Warning "Skipping test certificate import ($Path is a placeholder stub)."
        return
    }
    # A Secure-Booted host will not load a test-signed driver at all: the kernel
    # wants a Microsoft countersignature whatever the root store says. So the
    # import is not merely redundant here, it is the entire cost of a wider root
    # of trust bought for nothing. That makes it a fact rather than a policy
    # default, which is why -InstallTestCert cannot argue with it: on a Secure-
    # Booted host the driver does not load either way.
    $secureBoot = Get-PoolSecureBoot
    if ($secureBoot -eq 'on') {
        Write-Warning 'Secure Boot is on, so pool.sys needs a Microsoft countersignature;'
        Write-Warning "not importing $Path into the root of trust. Turn Secure Boot off,"
        Write-Host   'or countersign pool.sys through Partner Center, instead.'
        return
    }
    if ($secureBoot -eq 'unknown') {
        Write-Host 'Secure Boot state unknown on this host; importing the test'
        Write-Host 'certificate, because refusing would strand the lab hosts.'
    }
    $thumb = Get-PoolCertThumbprint $Path
    try {
        Import-Certificate -FilePath $Path -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
        Import-Certificate -FilePath $Path -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' | Out-Null
        Write-Host "Imported $Path into LocalMachine\Root and TrustedPublisher."
    } catch {
        Write-Warning "Could not import test certificate ${Path}: $($_.Exception.Message)"
        return
    }
    # Every CI run mints a new certificate under one constant subject and
    # discards its private key, so each install would otherwise leave the last
    # release's certificate in the root store forever. This is a no-op in the
    # common case, where the certificate just imported is the only one there is.
    # $thumb may be $null for an unparseable file; Remove-PoolTestCerts then
    # prunes only other certificates carrying the POOL test subject, never
    # the rest of the store.
    Remove-PoolTestCerts $thumb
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
    # Undo the import whatever installed it -- the MSI's -TrustAndStartOnly path
    # included. Subject-filtered removal keeps the rest of the trust store
    # intact even when the thumbprint cannot be determined.
    Remove-PoolTestCerts (Get-PoolCertThumbprint $CerSrc)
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
