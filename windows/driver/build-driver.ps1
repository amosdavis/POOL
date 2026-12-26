<#
.SYNOPSIS
    Builds and signs the POOL Windows kernel-mode driver (windows\driver\pool.sys)
    using Visual Studio 2022 MSVC + Microsoft.Windows.WDK.x64 NuGet packages.
#>
#Requires -Version 5.1
param(
    [string]$Version = '2.0.7',
    [string]$WdkVersion = '10.0.28000.3231',
    [string]$CacheDir = $(if ($env:RUNNER_TEMP) { Join-Path $env:RUNNER_TEMP 'pool-wdk-cache' } else { Join-Path $env:TEMP 'pool-wdk-cache' }),
    [string]$OutDir = $PSScriptRoot,
    # Build and check pool.sys without signing it (local builds; CI signs)
    [switch]$SkipSign,
    [switch]$AllowUnpinnedWdk
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$OutDir = (Resolve-Path $OutDir).Path

# 1. Locate Visual Studio 2022 VC++ x64 toolchain via vswhere
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) {
    throw "vswhere.exe not found at $vswhere"
}
$vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1)
if (-not $vsPath) {
    throw 'Visual Studio installation with VC++ x64 build tools not found.'
}
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) {
    throw "vcvars64.bat not found at $vcvars"
}

Write-Host "Loading MSVC x64 environment from $vcvars..."
$envLines = cmd /c "`"$vcvars`" >nul 2>&1 && set"
foreach ($line in $envLines) {
    if ($line -match '^([^=]+)=(.*)$') {
        $name = $Matches[1]
        $val = $Matches[2]
        if ($name -in @('PATH', 'INCLUDE', 'LIB', 'LIBPATH', 'VCToolsInstallDir', 'WindowsSdkDir', 'WindowsSdkVersion')) {
            [Environment]::SetEnvironmentVariable($name, $val, 'Process')
        }
    }
}

$requiredTools = @('cl.exe', 'link.exe')
if (-not $SkipSign) { $requiredTools += 'signtool.exe' }
foreach ($tool in $requiredTools) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "Required build tool $tool not found in PATH after vcvars64."
    }
}

# 2. Download, SHA-256 verify, & unpack Microsoft.Windows.WDK.x64 and Microsoft.Windows.SDK.CPP from NuGet
New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null

$PinnedNugetSha256 = @{
    'microsoft.windows.wdk.x64@10.0.28000.3231' = '47bba11323e1b3a5e2d3b2f1b055fd3baffb6d9a8f1055c325b714fb0a744666'
    'microsoft.windows.sdk.cpp@10.0.28000.3231' = 'bd4d044d4ebde9841fcb89572f803ecf617f13740c433a87a5c1bab6e275fece'
}
$script:VerifiedNugetPackages = @()

function Ensure-NugetPackage([string]$PkgId, [string]$PkgVer) {
    $lowerId = $PkgId.ToLowerInvariant()
    $lowerVer = $PkgVer.ToLowerInvariant()
    $pkgKey = "$lowerId@$lowerVer"
    $expectedHash = $PinnedNugetSha256[$pkgKey]
    if (-not $expectedHash -and -not $AllowUnpinnedWdk) {
        throw "Refusing unpinned NuGet package $pkgKey (pass -AllowUnpinnedWdk to override)"
    }
    $pkgDir = Join-Path $CacheDir "$lowerId.$lowerVer"
    $marker = Join-Path $pkgDir '.unpacked'
    $shaFile = Join-Path $pkgDir '.sha256'
    $needDownload = -not (Test-Path $marker) -or -not (Test-Path $shaFile)
    if (-not $needDownload -and $expectedHash) {
        $cachedHash = (Get-Content -Path $shaFile -Raw -ErrorAction SilentlyContinue).Trim().ToLowerInvariant()
        if ($cachedHash -ne $expectedHash) {
            Write-Warning "Cached SHA-256 mismatch for $pkgKey; re-downloading..."
            $needDownload = $true
        }
    }
    if ($needDownload) {
        $nupkg = Join-Path $CacheDir "$lowerId.$lowerVer.nupkg"
        $zipFile = Join-Path $CacheDir "$lowerId.$lowerVer.zip"
        $url = "https://api.nuget.org/v3-flatcontainer/$lowerId/$lowerVer/$lowerId.$lowerVer.nupkg"
        Write-Host "Downloading $PkgId ($PkgVer) from NuGet..."
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $url -OutFile $nupkg -UseBasicParsing
        $actualHash = (Get-FileHash -Path $nupkg -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($expectedHash -and $actualHash -ne $expectedHash) {
            Remove-Item -Force -ErrorAction SilentlyContinue $nupkg
            throw "SHA-256 mismatch for ${pkgKey}: expected $expectedHash, got $actualHash"
        }
        Write-Host "Verified $pkgKey SHA-256: $actualHash"
        if (Test-Path $pkgDir) { Remove-Item -Recurse -Force $pkgDir }
        Copy-Item $nupkg $zipFile -Force
        Expand-Archive -Path $zipFile -DestinationPath $pkgDir -Force
        Remove-Item -Force $zipFile, $nupkg
        [System.IO.File]::WriteAllText($shaFile, "$actualHash`n", (New-Object System.Text.UTF8Encoding($false)))
        New-Item -ItemType File -Path $marker -Force | Out-Null
    }
    $verifiedHash = (Get-Content -Path $shaFile -Raw).Trim().ToLowerInvariant()
    $script:VerifiedNugetPackages += [ordered]@{
        name    = $PkgId
        version = $PkgVer
        sha256  = $verifiedHash
        purl    = "pkg:nuget/$PkgId@$PkgVer"
    }
    return $pkgDir
}

$wdkDir = Ensure-NugetPackage 'Microsoft.Windows.WDK.x64' $WdkVersion
$sdkDir = Ensure-NugetPackage 'Microsoft.Windows.SDK.CPP' $WdkVersion

# <package>\...\<Kind>\<version>\<Sub>, newest kit version first. The version
# level must be matched exactly: a wildcard would also match nested kit
# folders such as Include\<ver>\km\acx\km.
function Find-KitDir([string]$PkgDir, [string]$Kind, [string]$Sub) {
    $roots = Get-ChildItem -Path $PkgDir -Directory -Recurse -Filter $Kind -ErrorAction SilentlyContinue
    foreach ($root in $roots) {
        $vers = Get-ChildItem -Path $root.FullName -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match '^\d+(\.\d+){3}$' } |
                Sort-Object { [version]$_.Name } -Descending
        foreach ($v in $vers) {
            $cand = Join-Path $v.FullName $Sub
            if (Test-Path $cand) {
                return $cand
            }
        }
    }
    return $null
}

$wdkKmInc   = Find-KitDir $wdkDir 'Include' 'km'
$wdkCrtInc  = Find-KitDir $wdkDir 'Include' 'km\crt'
$wdkShared  = Find-KitDir $wdkDir 'Include' 'shared'
$sdkShared  = Find-KitDir $sdkDir 'Include' 'shared'
$wdkKmLib   = Find-KitDir $wdkDir 'Lib' 'km\x64'

if (-not $wdkKmInc -or -not $sdkShared -or -not $wdkKmLib) {
    throw "Could not locate WDK headers/libs (kmInc=$wdkKmInc, sdkShared=$sdkShared, kmLib=$wdkKmLib)"
}

Write-Host "WDK km include : $wdkKmInc"
Write-Host "WDK crt include: $wdkCrtInc"
Write-Host "SDK shared inc : $sdkShared"
Write-Host "WDK km x64 lib : $wdkKmLib"

$cryptoLib = $null
foreach ($cand in @('ksecdd.lib', 'cng.lib')) {
    if (Test-Path (Join-Path $wdkKmLib $cand)) {
        $cryptoLib = $cand
        break
    }
}
if (-not $cryptoLib) {
    throw "Neither ksecdd.lib nor cng.lib found in $wdkKmLib"
}
# BufferOverflowFastFailK.lib: /GS stack cookies and GsDriverEntry (T6)
foreach ($reqLib in @('ntoskrnl.lib', 'hal.lib', 'netio.lib', 'fwpkclnt.lib', 'ndis.lib', 'wdmsec.lib', 'libcntpr.lib', 'BufferOverflowFastFailK.lib')) {
    if (-not (Test-Path (Join-Path $wdkKmLib $reqLib))) {
        throw "Required WDK kernel library $reqLib missing in $wdkKmLib"
    }
}

$vcInc = Join-Path $env:VCToolsInstallDir 'include'

# 3. Compile driver + shared POOL v5 identity/handshake sources under /kernel
$objDir = Join-Path $CacheDir 'obj-pool-sys'
if (Test-Path $objDir) { Remove-Item -Recurse -Force $objDir }
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

$incArgs = @(
    '/I', $wdkKmInc
)
if ($wdkCrtInc) { $incArgs += @('/I', $wdkCrtInc) }
if ($wdkShared) { $incArgs += @('/I', $wdkShared) }
$incArgs += @(
    '/I', $sdkShared,
    '/I', $vcInc,
    '/I', (Join-Path $RepoRoot 'windows\driver'),
    '/I', (Join-Path $RepoRoot 'windows'),
    '/I', (Join-Path $RepoRoot 'common')
)

$sources = @(
    'windows\driver\pool_km_main.c',
    'windows\driver\pool_km_crypto.c',
    'windows\driver\pool_km_wsk.c',
    'windows\driver\pool_km_session.c',
    'windows\driver\pool_km_flow.c',
    'windows\driver\pool_km_wfp.c',
    'windows\pool_win_platform.c',
    'linux\pool_mlkem.c',
    'common\pool_ed25519.c',
    'common\pool_ident.c',
    'common\pool_hs2.c',
    'common\pool_state.c',
    'common\pool_credit.c'
)

$objs = @()
foreach ($rel in $sources) {
    $srcPath = Join-Path $RepoRoot $rel
    $objName = ([IO.Path]::GetFileNameWithoutExtension($rel)) + '.obj'
    $objPath = Join-Path $objDir $objName
    # /kernel defines _KERNEL_MODE. /GS (stack canaries) and /guard:cf
    # (control flow guard) are RUNTIME_INTEGRITY T6 for the kernel side.
    $clArgs = @(
        '/nologo', '/c', '/kernel', '/O2', '/W3', '/wd4996', '/wd4204',
        '/GS', '/guard:cf', '/D_AMD64_', '/DAMD64', '/DWINNT',
        '/D_WIN32_WINNT=0x0A00', '/DPOOL_ZERO_DOWN_LEVEL_SUPPORT',
        "/Fo$objPath"
    ) + $incArgs + @($srcPath)

    Write-Host "cl.exe $rel"
    & cl.exe @clArgs
    if ($LASTEXITCODE -ne 0) {
        throw "cl.exe failed compiling $rel (exit $LASTEXITCODE)"
    }
    $objs += $objPath
}

# 4. Link pool.sys
$outSys = Join-Path $OutDir 'pool.sys'
$linkArgs = @(
    '/NOLOGO',
    '/DRIVER',
    '/SUBSYSTEM:NATIVE',
    '/ENTRY:GsDriverEntry',
    '/NODEFAULTLIB',
    '/INTEGRITYCHECK',
    '/guard:cf',
    '/OPT:REF',
    '/OPT:ICF',
    '/MACHINE:X64',
    "/LIBPATH:$wdkKmLib",
    "/OUT:$outSys"
) + $objs + @(
    'BufferOverflowFastFailK.lib',
    'ntoskrnl.lib',
    'hal.lib',
    'netio.lib',
    'fwpkclnt.lib',
    'ndis.lib',
    $cryptoLib,
    'wdmsec.lib',
    'libcntpr.lib'
)

Write-Host "Linking $outSys ($cryptoLib)..."
& link.exe @linkArgs
if ($LASTEXITCODE -ne 0) {
    throw "link.exe failed linking pool.sys (exit $LASTEXITCODE)"
}

# 5. Update DriverVer version in pool.inf if present and sign pool.sys
#
# This is the one place the checked-in pool.inf's DriverVer line gets read, and
# it is overwritten on every run: `-replace 'DriverVer\s*=.*'` matches the whole
# line, and the date is `(Get-Date)`, i.e. the build's clock. So the literal in
# the file is a placeholder for the local build only (windows/README.md:208 runs
# this script with no -Version, so $Version falls back to the param default
# above), and CI passes -Version ${{ needs.build-windows-binaries.outputs.version }}
# -- which windows-build.yml:56 derives from the very same dkms.conf PACKAGE_VERSION
# this tree now carries. Keep the default in step with dkms.conf or a local
# build stamps pool.sys and pool.inf with a version the package disagrees with.
$infPath = Join-Path $OutDir 'pool.inf'
if (Test-Path $infPath) {
    $ver4 = "$Version.0"
    $dateStr = (Get-Date).ToString('MM/dd/yyyy')
    $infText = Get-Content -Path $infPath -Raw
    $infText = $infText -replace 'DriverVer\s*=.*', "DriverVer   = $dateStr,$ver4"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($infPath, $infText, $utf8NoBom)
}

# 6. Verify PE32+ header before signing
$peBytes = [System.IO.File]::ReadAllBytes($outSys)
$peOff = [BitConverter]::ToInt32($peBytes, 0x3C)
$magic = [BitConverter]::ToUInt16($peBytes, $peOff + 24)
$subsystem = [BitConverter]::ToUInt16($peBytes, $peOff + 24 + 68)
$dllChars = [BitConverter]::ToUInt16($peBytes, $peOff + 24 + 70)
if ($magic -ne 0x20B) { throw "pool.sys is not PE32+ (magic=$magic)" }
if ($subsystem -ne 1)  { throw "pool.sys subsystem is $subsystem, expected 1 (NATIVE)" }
if (($dllChars -band 0x0080) -eq 0) { throw "pool.sys missing IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY" }
if (($dllChars -band 0x0040) -eq 0) { throw "pool.sys missing IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE" }
if (($dllChars -band 0x0100) -eq 0) { throw "pool.sys missing IMAGE_DLLCHARACTERISTICS_NX_COMPAT" }
if (($dllChars -band 0x4000) -eq 0) { throw "pool.sys missing IMAGE_DLLCHARACTERISTICS_GUARD_CF" }

# 6b. Record verified WDK/SDK NuGet packages and linked kernel .lib hashes for CycloneDX SBOM
$linkedLibs = @('BufferOverflowFastFailK.lib', 'ntoskrnl.lib', 'hal.lib', 'netio.lib', 'fwpkclnt.lib', 'ndis.lib', $cryptoLib, 'wdmsec.lib', 'libcntpr.lib')
$wdkMeta = [ordered]@{
    nuget_packages = @($script:VerifiedNugetPackages)
    static_libs    = @(
        foreach ($libName in $linkedLibs) {
            $libPath = Join-Path $wdkKmLib $libName
            [ordered]@{
                name   = $libName
                path   = $libPath
                sha256 = (Get-FileHash -Path $libPath -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
    )
}
$wdkManifestPath = Join-Path $OutDir 'wdk-libs.json'
[System.IO.File]::WriteAllText($wdkManifestPath, ($wdkMeta | ConvertTo-Json -Depth 4) + "`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Wrote WDK library integrity manifest: $wdkManifestPath"

if ($SkipSign) {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $objDir
    Write-Host "Built $outSys (unsigned: -SkipSign)"
    return
}

# 7. Sign pool.sys (production PFX from env if provided, otherwise generated test cert)
$outCer = Join-Path $OutDir 'pool-test.cer'
if ($env:WIN_CODESIGN_PFX_BASE64) {
    $tempPfx = Join-Path $objDir 'codesign.pfx'
    [System.IO.File]::WriteAllBytes($tempPfx, [Convert]::FromBase64String($env:WIN_CODESIGN_PFX_BASE64))
    $signArgs = @('sign', '/fd', 'SHA256', '/f', $tempPfx)
    if ($env:WIN_CODESIGN_PFX_PASSWORD) { $signArgs += @('/p', $env:WIN_CODESIGN_PFX_PASSWORD) }
    $signArgs += @('/tr', 'http://timestamp.digicert.com', '/td', 'SHA256', $outSys)
    & signtool.exe @signArgs
    if ($LASTEXITCODE -ne 0) { throw "signtool.exe production signing failed ($LASTEXITCODE)" }
    $signedCert = (Get-AuthenticodeSignature -FilePath $outSys).SignerCertificate
    if ($signedCert) {
        [System.IO.File]::WriteAllBytes($outCer, $signedCert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    }
    Remove-Item -Force -ErrorAction SilentlyContinue $tempPfx
} else {
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject 'CN=POOL Protocol Kernel Driver (Test Signing)' `
        -CertStoreLocation 'Cert:\CurrentUser\My' `
        -KeyExportPolicy Exportable `
        -KeyLength 2048 `
        -HashAlgorithm SHA256 `
        -NotAfter (Get-Date).AddYears(5)
    try {
        Export-Certificate -Cert $cert -FilePath $outCer -Force | Out-Null
        $tempPwStr = [Guid]::NewGuid().ToString('N')
        $secPw = ConvertTo-SecureString -String $tempPwStr -Force -AsPlainText
        $tempPfx = Join-Path $objDir 'pool-test.pfx'
        Export-PfxCertificate -Cert $cert -FilePath $tempPfx -Password $secPw -Force | Out-Null
        try {
            & signtool.exe sign /fd SHA256 /f $tempPfx /p $tempPwStr $outSys
            if ($LASTEXITCODE -ne 0) { throw "signtool.exe test-signing failed ($LASTEXITCODE)" }
        } finally {
            Remove-Item -Force -ErrorAction SilentlyContinue $tempPfx
        }
    } finally {
        Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path 'Cert:\CurrentUser\My' $cert.Thumbprint)
    }
}

$sigInfo = Get-AuthenticodeSignature -FilePath $outSys
if (-not $sigInfo.SignerCertificate -or $sigInfo.Status -in @('NotSigned', 'HashMismatch')) {
    throw "pool.sys Authenticode verification failed (status=$($sigInfo.Status))"
}

Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $objDir
Write-Host "Successfully built and signed $outSys (Signer=$($sigInfo.SignerCertificate.Subject), Status=$($sigInfo.Status))"
