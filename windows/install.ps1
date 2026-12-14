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
    [switch]$SkipDriverStart,
    [switch]$SkipAutoIdentity,
    [switch]$InstallTestCert,
    [switch]$StartDriver,
    [switch]$InitIdentityOnly,
    # Forwarded to install-driver.ps1: the remote ports pool.sys intercepts.
    # Defaults to the driver's own 9253, so leaving it alone changes nothing.
    [int[]]$Ports = @(9253),
    [int]$AnyPort = 1,
    [switch]$NonInteractive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run install.ps1 from an elevated (Administrator) PowerShell prompt.'
}

function Initialize-PoolNodeIdentity([string]$PoolctlPath) {
    $idDir = 'C:\ProgramData\POOL'
    $idPath = Join-Path $idDir 'identity'
    if (Test-Path $idPath) { return }
    if (-not (Test-Path $PoolctlPath)) {
        Write-Warning "poolctl.exe not found at $PoolctlPath; skipping identity initialization."
        return
    }
    # Created with a protected ACL rather than inheriting C:\ProgramData's, which
    # is readable by every local user. The identity FILE gets the same treatment
    # one level down, from poolctl's own 0600 (pool_open_private in
    # common/pool_win_compat.h), but a world-readable PARENT hands out the names
    # of what is inside it, and the folder holds the node's address -- the one
    # thing the README says must not leak when next.key does.
    #
    # Applied on creation only: an existing directory keeps whatever ACL the
    # operator gave it, which an installer has no business resetting.
    if (-not (Test-Path $idDir)) {
        New-Item -ItemType Directory -Path $idDir | Out-Null
        try {
            $acl = Get-Acl -Path $idDir
            $acl.SetAccessRuleProtection($true, $false)   # protected: drop inheritance
            foreach ($rule in @($acl.Access)) { $acl.RemoveAccessRule($rule) | Out-Null }
            foreach ($sid in @('NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators',
                               [Security.Principal.WindowsIdentity]::GetCurrent().Name)) {
                $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                    $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
                $acl.AddAccessRule($rule)
            }
            Set-Acl -Path $idDir -AclObject $acl
        } catch {
            # Not fatal: the identity file still gets its own private DACL below.
            Write-Warning "Could not protect ${idDir}: $($_.Exception.Message)"
        }
    }
    $nextPath = Join-Path $idDir 'next.key'
    if (Test-Path $nextPath) {
        $nextPath = Join-Path $idDir "next-$(Get-Date -Format 'yyyyMMddHHmmss')-$PID.key"
    }
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $PoolctlPath identity new --next-out $nextPath
        $idRc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEAP
    }
    if ($idRc -ne 0 -or -not (Test-Path $idPath)) {
        Write-Warning "poolctl.exe identity new exited with code $idRc; run 'poolctl.exe identity new' manually."
    } else {
        Write-Host "Initialized node identity at $idPath (recovery next key: $nextPath)."
    }
}

if ($InitIdentityOnly) {
    Initialize-PoolNodeIdentity (Join-Path $PSScriptRoot 'poolctl.exe')
    exit 0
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
# Trust and start were one decision and are now two. The old expression's third
# clause, (-not $SkipDriverStart), was true for a bare `install.ps1
# -NonInteractive` -- so the default silent install imported pool-test.cer into
# LocalMachine\Root and TrustedPublisher on EVERY machine, including the
# Secure-Booted production hosts where a test-signed driver cannot load at all
# and the import buys nothing.
#
# This is a DEFAULT change, not an API change: every switch keeps its meaning.
#     -InstallTestCert   -> trust                (unchanged)
#     -StartDriver       -> trust AND start      (unchanged; the two went together)
#     -SkipDriverStart   -> start nothing        (unchanged)
#     no switches        -> register and start, but do NOT trust
# Only that last line differs, which is the point: trusting a test certificate
# is a lab action (README's "Enabling the Kernel Driver" documents
# `install-driver.ps1 -InstallTestCert -Start`), and it is now one flag.
$trustDriver = $installDriver -and ($InstallTestCert -or $StartDriver)
$startDriver = $installDriver -and (-not $SkipDriverStart)
$autoIdentity = $installTools -and (-not $SkipAutoIdentity)

if (-not $NonInteractive -and
    -not $PSBoundParameters.ContainsKey('SkipTools') -and
    -not $PSBoundParameters.ContainsKey('SkipBridge') -and
    -not $PSBoundParameters.ContainsKey('SkipDriver') -and
    [Environment]::UserInteractive -and
    -not [Console]::IsInputRedirected) {

    $toolsAns = Read-Host 'Install POOL CLI Tools (poolctl, pool_vault, pool_relay, pool_migrate, pool_test)? [Y/n]'
    if ($toolsAns -match '^(n|no)$') {
        $installTools = $false
        $autoIdentity = $false
    } elseif (-not $PSBoundParameters.ContainsKey('SkipAutoIdentity')) {
        $idAns = Read-Host 'Initialize and auto-load POOL node identity (C:\ProgramData\POOL\identity)? [Y/n]'
        if ($idAns -match '^(n|no)$') {
            $autoIdentity = $false
        }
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
            $trustDriver = $false
            $startDriver = $false
        } elseif (-not $PSBoundParameters.ContainsKey('SkipDriverStart')) {
            # Still one question, because -StartDriver and -InstallTestCert have
            # always travelled together in install-driver.ps1's -TrustAndStartOnly.
            # Answering no turns off both, exactly as it did before.
            $drvStartAns = Read-Host 'Trust test certificate and start POOL Kernel Driver now? [Y/n]'
            if ($drvStartAns -match '^(n|no)$') {
                $trustDriver = $false
                $startDriver = $false
            }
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
    # Report the delete rather than discarding it: this script runs elevated in
    # a fresh window whose output vanishes on close, and "Access is denied"
    # here is the whole explanation for a later CreateService 1073.
    $delOut = & sc.exe delete $ServiceName 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host "sc.exe delete ${ServiceName}: $delOut"
    }
}

# A stopped service does not mean a stopped process. `sc.exe delete` removes the
# service registration, but the process it was running keeps going — and Windows
# holds an image file open against every running process, so the Copy-Item below
# fails with "being used by another process" and the whole install aborts before
# it replaces anything.
#
# That is not hypothetical: this host had POOLProtocol deleted by an earlier run
# while pool_service.exe (started at 01:28) was still up, so the next install
# died at line 113 with the service already gone and nothing to stop it. The
# three Stop-Service calls above cannot help, because each is guarded by
# Get-Service and the service no longer existed.
#
# Kill by image path rather than by name: the process may be a *different*
# POOL's pool_service.exe (Program Files vs a dev tree), and only the one living
# in $InstallDir blocks the copy.
foreach ($stale in (Get-Process -Name 'pool_service' -ErrorAction SilentlyContinue)) {
    # A prefix on a path boundary, not a bare StartsWith: $InstallDir is
    # "...\POOL", which also prefixes a sibling like "...\POOLX" -- and that
    # sibling's pool_service.exe is a different POOL whose files this install
    # does not replace, so stopping it protects nothing.
    if ($stale.Path -and
        $stale.Path.StartsWith($InstallDir.TrimEnd('\') + '\',
                               [StringComparison]::OrdinalIgnoreCase)) {
        Write-Host "Stopping orphaned pool_service.exe (PID $($stale.Id)) ..."
        Stop-Process -Id $stale.Id -Force -ErrorAction SilentlyContinue
    }
}
# The delete above is asynchronous: DeleteService marks the service for
# deletion and the SCM only removes it once the last handle closes, so a
# fixed one-second sleep is a race rather than a wait. When it loses, the
# service is still registered underneath and pool_service.exe --install
# fails with CreateService 1073 (ERROR_SERVICE_EXISTS) -- install.ps1 then
# throws *after* every file has been copied, so a perfectly good install
# reports failure. Poll the actual condition instead of guessing a duration.
for ($i = 0; $i -lt 20; $i++) {
    if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 250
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

# RT-U01 sidecars. Each tool resolves its pin from a digest file named after its
# own image, so the sidecar must sit beside the installed binary under the same
# name (poolctl.exe -> poolctl.exe.sha256), not the build-tree name. Without it
# every installed tool reports "pin=ABSENT" and the self-integrity refusal
# branch in pool_integrity.h stays dead in production, which is exactly the
# failure the tenet exists to prevent. Optional by design: a tree built without
# `make stamp` still installs, it just attests nothing.
foreach ($tool in $ToolFiles) {
    $sidecar = Join-Path $PSScriptRoot "$tool.sha256"
    $sidecarDst = Join-Path $InstallDir "$tool.sha256"
    if ($installTools) {
        if (Test-Path $sidecar) {
            Copy-Item -Path $sidecar -Destination $sidecarDst -Force
        } elseif (Test-Path $sidecarDst) {
            Remove-Item -Path $sidecarDst -Force -ErrorAction SilentlyContinue
        }
    } elseif (Test-Path $sidecarDst) {
        Remove-Item -Path $sidecarDst -Force -ErrorAction SilentlyContinue
    }
}

$bridgeSidecar = Join-Path $PSScriptRoot "$BridgeFile.sha256"
$bridgeSidecarDst = Join-Path $InstallDir "$BridgeFile.sha256"
if ($installBridge) {
    if (Test-Path $bridgeSidecar) {
        Copy-Item -Path $bridgeSidecar -Destination $bridgeSidecarDst -Force
    } elseif (Test-Path $bridgeSidecarDst) {
        Remove-Item -Path $bridgeSidecarDst -Force
    }
} elseif (Test-Path $bridgeSidecarDst) {
    Remove-Item -Path $bridgeSidecarDst -Force
}

$svcSidecar = Join-Path $PSScriptRoot 'pool_service.exe.sha256'
$svcSidecarDst = Join-Path $InstallDir 'pool_service.exe.sha256'
if (Test-Path $svcSidecar) {
    Copy-Item -Path $svcSidecar -Destination $svcSidecarDst -Force
} elseif (Test-Path $svcSidecarDst) {
    Remove-Item -Path $svcSidecarDst -Force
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
        if ($trustDriver) { $drvParams['InstallTestCert'] = $true }
        if ($startDriver) { $drvParams['Start'] = $true }
        if ($Ports)           { $drvParams['Ports'] = $Ports }
        $drvParams['AnyPort'] = $AnyPort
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

# Record AutoLoadIdentity setting and initialize C:\ProgramData\POOL\identity if opted in
# (enabled by default unless -SkipAutoIdentity / uncheck) before starting POOLProtocol.
$svcParamsKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName\Parameters"
New-Item -Path $svcParamsKey -Force | Out-Null
$autoIdVal = if ($autoIdentity) { 1 } else { 0 }
Set-ItemProperty -Path $svcParamsKey -Name 'AutoLoadIdentity' -Type DWord -Value $autoIdVal
if ($autoIdentity) {
    Initialize-PoolNodeIdentity (Join-Path $InstallDir 'poolctl.exe')
}

# pool_service.exe writes its self-integrity attestation to stderr on every
# run, and under $ErrorActionPreference='Stop' PowerShell promotes the first
# stderr line to a terminating error -- so a completely successful --install
# aborted here, with the attestation line as the error message. That message
# names neither the failing step nor the exit code, which is why this looked
# like an integrity failure rather than a scripting artifact. Scope the Stop
# to the call and let $LASTEXITCODE be the sole arbiter of success.
$TargetExe = Join-Path $InstallDir 'pool_service.exe'
$prevEAP = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    & $TargetExe --install
    $installRc = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevEAP
}
if ($installRc -ne 0) {
    throw "pool_service.exe --install exited with code $installRc."
}

# Get-Service throws a non-terminating-to-terminating error when the name is
# unknown, and under $ErrorActionPreference='Stop' that aborts the install with
# "Cannot open POOLProtocol service" -- a message that names the symptom, not
# the cause. Resolve it explicitly so a missing registration is reported as
# what it is, and bound the start with a poll so a slow SCM shows as a timeout.
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if (-not $svc) {
    throw "$ServiceName is not registered; pool_service.exe --install reported success but the service is absent."
}
if ($svc.Status -ne 'Running') {
    Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
    $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
}
$svc = Get-Service -Name $ServiceName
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
