<#
.SYNOPSIS
    Lets Microsoft Edge on this PC trust the POOL extension published on GitHub Releases.

.DESCRIPTION
    Edge turns off .crx extensions that don't come from the Edge Add-ons store
    ("This extension is not from any known source"). Two Edge policies fix that
    for POOL alone:

      ExtensionInstallAllowlist  POOL's extension ID, so Edge leaves it on.
      ExtensionInstallSources    this repo's release downloads, so clicking the
                                 .crx on GitHub brings up Edge's install prompt.

    Entries already in either list are kept. -Remove takes out POOL's entries
    only. Writing Edge policy needs administrator rights; without them the
    script relaunches itself elevated, which shows a UAC prompt.

    The failure modes this script guards against are D5-D10 in
    docs/extension-distribution-failure-modes.md.

.PARAMETER ExtensionId
    Extension ID to allowlist. Defaults to the ID in edge-extension-id.txt next
    to this script.

.PARAMETER Scope
    CurrentUser (default) writes HKCU, so only this Windows user is affected.
    LocalMachine writes HKLM and covers every user on the PC.

.PARAMETER Remove
    Remove POOL's entries instead of adding them.

.PARAMETER NoInstallSources
    Leave ExtensionInstallSources alone; install by dragging the .crx onto
    edge://extensions with Developer mode on.

.PARAMETER PolicyKey
    Registry key to use instead of Edge's policy key. For tests only.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\edge-trust-pool.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\edge-trust-pool.ps1 -Remove
#>
[CmdletBinding()]
param(
    [string]$ExtensionId,
    [ValidateSet('CurrentUser', 'LocalMachine')]
    [string]$Scope = 'CurrentUser',
    [switch]$Remove,
    [switch]$NoInstallSources,
    [string]$PolicyKey,
    # Set by the script itself when it relaunches elevated.
    [string]$ExpectedUserSid,
    [string]$ResultPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Where this repo's release downloads come from (D7). Edge requires both the
# .crx location and the page the download started on (the referrer) to match.
# GitHub redirects github.com/amosdavis/POOL/releases/download/... to its asset
# host, where the numeric path segment is this repository's id, so other
# repositories' assets don't match. "https://github.com/" covers a referrer
# trimmed to the origin; the .crx itself must still match a POOL path.
$InstallSources = @(
    'https://github.com/amosdavis/POOL*',
    'https://github.com/',
    'https://release-assets.githubusercontent.com/github-production-release-asset/1157635190/*',
    'https://objects.githubusercontent.com/github-production-release-asset-2e65be/1157635190/*'
)

function Write-Report([string]$Line) {
    Write-Host $Line
    if ($ResultPath) { Add-Content -LiteralPath $ResultPath -Value $Line -Encoding UTF8 }
}

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-KeyPath([string]$Key) {
    if (Test-Path -LiteralPath $Key) { return }
    New-KeyPath (Split-Path -Path $Key -Parent)
    New-Item -Path $Key | Out-Null
}

# Edge reads a list policy from values named 1, 2, 3... and stops at the first
# missing number (D8). Returns the numbered entries in order.
function Get-ListEntries([string]$Key) {
    $entries = @()
    if (Test-Path -LiteralPath $Key) {
        $item = Get-Item -LiteralPath $Key
        foreach ($name in $item.GetValueNames()) {
            $n = 0
            if ([int]::TryParse($name, [ref]$n) -and $n -ge 1 -and [string]$n -eq $name) {
                $entries += [pscustomobject]@{ Index = $n; Value = [string]$item.GetValue($name) }
            }
        }
    }
    return , @($entries | Sort-Object Index)
}

function Add-ListEntry([string]$Key, [string]$Value) {
    $entries = Get-ListEntries $Key
    foreach ($e in $entries) {
        if ($e.Value -eq $Value) {
            Write-Report "kept     $Key\$($e.Index) = $Value"
            return
        }
    }
    New-KeyPath $Key
    $used = @($entries | ForEach-Object { $_.Index })
    $i = 1
    while ($used -contains $i) { $i++ }
    New-ItemProperty -LiteralPath $Key -Name ([string]$i) -Value $Value -PropertyType String -Force | Out-Null
    Write-Report "added    $Key\$i = $Value"
}

function Remove-ListEntries([string]$Key, [string[]]$Values) {
    $entries = Get-ListEntries $Key
    $keep = @($entries | Where-Object { $Values -notcontains $_.Value })
    if ($keep.Count -eq $entries.Count) { return }
    foreach ($e in $entries) {
        Remove-ItemProperty -LiteralPath $Key -Name ([string]$e.Index)
        if ($Values -contains $e.Value) { Write-Report "removed  $Key\$($e.Index) = $($e.Value)" }
    }
    # Rewrite the remaining entries as 1..n so Edge still reads all of them.
    for ($j = 0; $j -lt $keep.Count; $j++) {
        New-ItemProperty -LiteralPath $Key -Name ([string]($j + 1)) -Value $keep[$j].Value -PropertyType String -Force | Out-Null
        if ($keep[$j].Index -ne ($j + 1)) {
            Write-Report "moved    $Key\$($keep[$j].Index) -> $($j + 1) = $($keep[$j].Value)"
        }
    }
    Remove-KeyIfEmpty $Key
}

function Remove-KeyIfEmpty([string]$Key) {
    if (-not (Test-Path -LiteralPath $Key)) { return }
    $item = Get-Item -LiteralPath $Key
    if ($item.ValueCount -eq 0 -and $item.SubKeyCount -eq 0) {
        Remove-Item -LiteralPath $Key
        Write-Report "removed  empty key $Key"
    }
}

try {
    if (-not $ExtensionId) {
        $idFile = Join-Path $PSScriptRoot 'edge-extension-id.txt'
        if (-not (Test-Path -LiteralPath $idFile)) {
            throw "No -ExtensionId given and $idFile was not found."
        }
        $ExtensionId = (Get-Content -LiteralPath $idFile -Raw).Trim()
    }
    if ($ExtensionId -cnotmatch '^[a-p]{32}$') {
        throw "'$ExtensionId' is not an Edge extension ID (32 letters a-p)."
    }

    if ($PolicyKey) {
        $key = $PolicyKey
    } else {
        $hive = if ($Scope -eq 'LocalMachine') { 'HKLM:' } else { 'HKCU:' }
        $key = "$hive\SOFTWARE\Policies\Microsoft\Edge"

        if (-not (Test-Admin)) {
            # Relaunch elevated (UAC prompt) and relay what the elevated copy reports.
            $self = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $report = [IO.Path]::GetTempFileName()
            $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'),
                '-ExtensionId', $ExtensionId, '-Scope', $Scope,
                '-ExpectedUserSid', $self, '-ResultPath', ('"' + $report + '"'))
            if ($Remove) { $argList += '-Remove' }
            if ($NoInstallSources) { $argList += '-NoInstallSources' }
            Write-Host 'Writing Edge policy needs administrator rights; approve the UAC prompt.'
            $exe = (Get-Process -Id $PID).Path
            $p = Start-Process -FilePath $exe -ArgumentList ($argList -join ' ') -Verb RunAs -Wait -PassThru
            if (Test-Path -LiteralPath $report) {
                Get-Content -LiteralPath $report | ForEach-Object { Write-Host $_ }
                Remove-Item -LiteralPath $report -ErrorAction SilentlyContinue
            }
            if ($p.ExitCode -ne 0) { Write-Host "Elevated run exited with code $($p.ExitCode)." }
            exit $p.ExitCode
        }

        # D9: an elevated copy running as another account would write that
        # account's HKCU, not the user's who asked.
        if ($ExpectedUserSid -and $Scope -eq 'CurrentUser') {
            $now = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            if ($now -ne $ExpectedUserSid) {
                throw "Elevated as a different account ($now), whose HKCU isn't yours. Run again with -Scope LocalMachine, or from an administrator account."
            }
        }
    }

    $allowKey = "$key\ExtensionInstallAllowlist"
    $sourcesKey = "$key\ExtensionInstallSources"
    if ($Remove) {
        Remove-ListEntries $allowKey @($ExtensionId)
        if (-not $NoInstallSources) { Remove-ListEntries $sourcesKey $InstallSources }
        Remove-KeyIfEmpty $key
    } else {
        Add-ListEntry $allowKey $ExtensionId
        if (-not $NoInstallSources) {
            foreach ($s in $InstallSources) { Add-ListEntry $sourcesKey $s }
        }
    }
    Write-Report 'Next: open edge://policy and click "Reload policies" (or restart Edge).'
    exit 0
} catch {
    Write-Report "error: $($_.Exception.Message)"
    exit 1
}
