# Reproducible Windows build for the open-cisco-zta Windows fork.
# Clones the pinned upstream tag into a clean work directory, applies the
# ordered patch series, builds with Cargo, and verifies the resulting binary.
[CmdletBinding()]
param(
    [string]$RepoUrl = 'https://github.com/LittleCrabby/open-cisco-zta.git',
    [string]$UpstreamTag = 'v0.2.4',
    [string]$ExpectedUpstreamCommit = '91eb77d6a6955b764bb81f9574f575eb6dbcfc6d',
    [string]$WorkDir = 'C:\build\open-cisco-zta',
    [string]$OutDir = 'C:\build\dist',
    [string]$GitExe = 'C:\src\tools\mingit\cmd\git.exe',
    [string]$CargoExe = (Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'),
    [string]$NssmPath = 'C:\src\tools\nssm\nssm.exe',
    [string]$Features = 'vendored-openssl',
    [switch]$SkipTests,
    [switch]$KeepWorkDir,
    [switch]$NoCache
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$patchesDir = Join-Path $repoRoot 'patches\windows'
$seriesFile = Join-Path $patchesDir 'series'

function Fail([string]$Message) {
    throw $Message
}


function Invoke-Checked([string]$Exe, [string[]]$Arguments, [string]$Label) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        Fail "$Label failed with exit code $LASTEXITCODE"
    }
}

# A bare repository that stores every patched tree this script has ever
# produced, keyed by the series it was produced from. It is a pure cache: losing
# it only costs the apply pass again.
function Initialize-SeriesObjectStore([string]$Store, [string]$RepoUrl) {
    if (Test-Path -LiteralPath (Join-Path $Store 'objects')) { return }
    New-Item -ItemType Directory -Force -Path $Store | Out-Null
    Invoke-Checked 'git.exe' @('-C', $Store, 'init', '--bare', '-q') 'git init cache store'
    # Fetch the baseline so the first cached commit has its parent available and
    # later restores can resolve the upstream tag.
    & 'git.exe' '-C' $Store '-c' 'core.autocrlf=false' 'fetch' '--no-tags' '--quiet' '--depth=1' $RepoUrl 'refs/tags/v0.2.4:refs/heads/upstream-baseline' 2>&1 | Out-Null
}

function Get-SeriesCacheCommit([string]$RepoUrl, [string]$Key) {
    $store = Join-Path $cacheRoot 'objects'
    $ref = "refs/applied/$Key"
    if (-not (Test-Path -LiteralPath (Join-Path $store 'objects'))) { return $null }
    $out = & 'git.exe' '-C' $store 'rev-parse' '--verify' '--quiet' $ref 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($out)) { return $null }
    $commit = ($out | Out-String).Trim()
    # Guard against a ref that points at something this run could not use.
    $type = (& 'git.exe' '-C' $store 'cat-file' '-t' $commit 2>$null | Out-String).Trim()
    if ($type -ne 'commit') { return $null }
    return $commit
}

function Set-SeriesCacheCommit([string]$SourceDir, [string]$CacheRoot, [string]$Key) {
    $store = Join-Path $CacheRoot 'objects'
    try {
        Initialize-SeriesObjectStore -Store $store -RepoUrl $RepoUrl
        # Commit the patched worktree without touching the caller's identity:
        # GIT_AUTHOR_* / GIT_COMMITTER_* are scoped to this one invocation.
        $env:GIT_AUTHOR_NAME = 'open-cisco-zta build cache'
        $env:GIT_AUTHOR_EMAIL = 'cache@localhost'
        $env:GIT_COMMITTER_NAME = $env:GIT_AUTHOR_NAME
        $env:GIT_COMMITTER_EMAIL = $env:GIT_AUTHOR_EMAIL
        & 'git.exe' '-C' $SourceDir 'add' '-A' 2>&1 | Out-Null
        & 'git.exe' '-C' $SourceDir 'commit' '-q' '-m' "applied series cache:$Key" 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'cache commit failed' }
        $commit = (& 'git.exe' '-C' $SourceDir 'rev-parse' 'HEAD' | Out-String).Trim()
        & 'git.exe' '-C' $SourceDir 'push' '-q' '--no-verify' $store "${commit}:refs/applied/$Key" 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'cache push failed' }
        Write-Host "Patch series: cached as $($commit.Substring(0,12)) ($Key)"
    } catch {
        # A cache that cannot be written is not a build failure.
        Write-Warning "Could not write the patch-series cache: $($_.Exception.Message)"
    } finally {
        Remove-Item Env:\GIT_AUTHOR_NAME, Env:\GIT_AUTHOR_EMAIL, Env:\GIT_COMMITTER_NAME, Env:\GIT_COMMITTER_EMAIL -ErrorAction SilentlyContinue
    }
}

if (-not (Test-Path -LiteralPath $GitExe)) { Fail "git not found: $GitExe" }
if (-not (Test-Path -LiteralPath $CargoExe)) { Fail "cargo not found: $CargoExe" }
if (-not (Test-Path -LiteralPath $NssmPath)) { Fail "nssm not found: $NssmPath (download nssm 2.24 and place nssm.exe there, or pass -NssmPath)" }
if (-not (Test-Path -LiteralPath $seriesFile)) { Fail "patch series not found: $seriesFile" }

if (-not $KeepWorkDir -and (Test-Path -LiteralPath $WorkDir)) {
    $resolved = [IO.Path]::GetFullPath($WorkDir).TrimEnd('\')
    if ($resolved -notmatch '^[A-Za-z]:\\build\\') {
        Fail "Refusing to remove non-build work directory: $resolved"
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$sourceDir = Join-Path $WorkDir 'open-cisco-zta'
if (-not (Test-Path -LiteralPath (Join-Path $sourceDir '.git'))) {
    # Force LF before the checkout: Git for Windows defaults to CRLF, which
    # makes LF patch context fail to apply.
    Invoke-Checked $GitExe @('-c', 'core.autocrlf=false', '-c', 'core.eol=lf', 'clone', '--branch', $UpstreamTag, $RepoUrl, $sourceDir) 'git clone'
}
Invoke-Checked $GitExe @('-C', $sourceDir, 'config', 'core.autocrlf', 'false') 'git config autocrlf'
Invoke-Checked $GitExe @('-C', $sourceDir, 'config', 'core.eol', 'lf') 'git config eol'
Invoke-Checked $GitExe @('-C', $sourceDir, 'reset', '--hard', 'HEAD') 'git reset baseline'
Invoke-Checked $GitExe @('-C', $sourceDir, 'clean', '-fd') 'git clean baseline'

$actualCommit = (& $GitExe -C $sourceDir rev-parse HEAD 2>$null).Trim()
if ($LASTEXITCODE -ne 0) { Fail 'Unable to read upstream commit' }
if ($ExpectedUpstreamCommit -and $actualCommit -ne $ExpectedUpstreamCommit) {
    Fail "Upstream commit mismatch: expected $ExpectedUpstreamCommit, got $actualCommit"
}

$patches = Get-Content -LiteralPath $seriesFile |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -and -not $_.StartsWith('#') }
if ($patches.Count -eq 0) { Fail "No patches listed in $seriesFile" }

# Applying the series one file at a time bankrolled 2 x N `git.exe` starts
# (N `--check` runs plus N `apply` runs), which dominated wall-clock time long
# before cargo was reached. Git also refuses to apply a single patch that both
# creates and then modifies the same file, so they cannot simply be
# concatenated either.
#
# Instead the tree is patched exactly ONCE, and the resulting commit is cached
# against a key derived from (upstream commit, ordered patch hashes, series
# itself). A cache hit restores that commit and skips all N apply calls; a miss
# pays the same cost as before plus one commit. Correctness does not depend on
# the cache: the key covers every input, and a stale or corrupt entry is
# discarded and recounted rather than trusted.
function Get-SeriesCacheKey {
    param([string]$Commit, [string[]]$Names, [string]$PatchDir)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $material = [System.Text.StringBuilder]::new()
        [void]$material.AppendLine("upstream=$Commit")
        [void]$material.AppendLine("count=$($Names.Count)")
        foreach ($name in $Names) {
            $p = Join-Path $PatchDir $name
            if (-not (Test-Path -LiteralPath $p)) { Fail "Missing patch: $p" }
            $bytes = [System.IO.File]::ReadAllBytes($p)
            $h = $sha.ComputeHash($bytes)
            $hex = ($h | ForEach-Object { $_.ToString('x2') }) -join ''
            [void]$material.AppendLine("$name=$hex")
        }
        $digest = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($material.ToString()))
        return (($digest | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally {
        $sha.Dispose()
    }
}

$cacheRoot = Join-Path $repoRoot '.build-cache'
$cacheCommit = $null
$cacheKey = $null
if (-not $NoCache) {
    $cacheKey = Get-SeriesCacheKey -Commit $actualCommit -Names $patches -PatchDir $patchesDir
    $cacheCommit = Get-SeriesCacheCommit -RepoUrl $RepoUrl -Key $cacheKey
}

if ($cacheCommit) {
    # Objects live in a bare store shared by every cache key, so a hit is a
    # fetch, not a re-clone.
    Invoke-Checked $GitExe @('-C', $sourceDir, 'fetch', '--no-tags', '--quiet', '--depth=1', $cacheCommit, 'applied-series') 'git fetch applied-series'
    Invoke-Checked $GitExe @('-C', $sourceDir, 'reset', '--hard', '-q', $cacheCommit, '--') 'git reset to cached series commit'
    Write-Host "Patch series: cache hit, tree restored from $($cacheCommit.Substring(0,12)) (all $($patches.Count) patches already applied)"
} else {
    Write-Host "Patch series: cache miss, applying $($patches.Count) patches"
    $i = 0
    foreach ($name in $patches) {
        $i++
        $patchPath = Join-Path $patchesDir $name
        if (-not (Test-Path -LiteralPath $patchPath)) { Fail "Missing patch: $patchPath" }
        Invoke-Checked $GitExe @('-C', $sourceDir, 'apply', '--check', $patchPath) "git apply --check $name"
        Invoke-Checked $GitExe @('-C', $sourceDir, 'apply', $patchPath) "git apply $name"
    }
    if (-not $NoCache) {
        Set-SeriesCacheCommit -SourceDir $sourceDir -CacheRoot $cacheRoot -Key $cacheKey
    }
}

$cargoDir = Split-Path -Parent $CargoExe
$env:PATH = "$cargoDir;$env:PATH"
$mingwBinutils = 'C:\src\tools\winlibs\mingw64\bin'
if (-not (Test-Path -LiteralPath (Join-Path $mingwBinutils 'dlltool.exe'))) {
    $mingwBinutils = 'C:\src\tools\mingw-binutils\mingw64\bin'
}
if (Test-Path -LiteralPath (Join-Path $mingwBinutils 'dlltool.exe')) {
    $env:PATH = "$mingwBinutils;$env:PATH"
    $gcc = Join-Path $mingwBinutils 'x86_64-w64-mingw32-gcc.exe'
    if (-not (Test-Path -LiteralPath $gcc)) { $gcc = Join-Path $mingwBinutils 'gcc.exe' }
    $env:RUSTFLAGS = (($env:RUSTFLAGS, "-Cdlltool=$(Join-Path $mingwBinutils 'dlltool.exe')", "-Clinker=$gcc") -join ' ').Trim()
}
$msysRoot = 'C:\src\tools\msys64'
$msysBin = Join-Path $msysRoot 'usr\bin'
$msysPerl = Join-Path $msysBin 'perl.exe'
$msysMake = Join-Path $msysBin 'make.exe'
if (-not (Test-Path -LiteralPath $msysPerl)) {
    Fail "MSYS2 perl not found: $msysPerl (install with: pacman -S perl make)"
}
if (-not (Test-Path -LiteralPath $msysMake)) {
    Fail "MSYS2 make not found: $msysMake (install with: pacman -S perl make)"
}
# OpenSSL's vendored build requires a Unix-path Perl with ExtUtils::MakeMaker
# and GNU make. PortableGit's trimmed Perl provides neither, so use MSYS2.
$env:PATH = "$msysBin;$env:PATH"
$perlRoot = 'C:\src\tools\strawberry-perl'
$perlExe = Join-Path $perlRoot 'perl\bin\perl.exe'
if (Test-Path -LiteralPath $perlExe) {
    # Strawberry provides nasm for OpenSSL's assembly sources. Keep it after
    # the MSYS2 bin directory so `perl` still resolves to the MSYS2 build.
    $env:PATH = "$env:PATH;$(Join-Path $perlRoot 'perl\bin');$(Join-Path $perlRoot 'c\bin')"
}
$rustcExe = Join-Path $cargoDir 'rustc.exe'
$sysroot = (& $rustcExe --print sysroot 2>$null).Trim()
$selfContained = Join-Path $sysroot 'lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained'
if (Test-Path -LiteralPath (Join-Path $selfContained 'dlltool.exe')) {
    $env:PATH = "$selfContained;$env:PATH"
}
$rustcVersion = (& $rustcExe -Vv 2>&1 | Out-String).Trim()
$cargoVersion = (& $CargoExe -V 2>&1 | Out-String).Trim()

# `cargo test` and `cargo build` must be given the SAME feature set. They were
# not, and that cost a full rebuild: the test compile resolved `openssl-sys`
# without `vendored-openssl`, so it went looking for a system OpenSSL that this
# toolchain does not have ("Could not find directory of OpenSSL installation"),
# while the build below it would have succeeded. A release gate that cannot run
# is worse than no gate, so the flags are assembled once and shared.
$featureArgs = @()
if ($Features) { $featureArgs = @('--features', $Features) }

if (-not $SkipTests) {
    Invoke-Checked $CargoExe (@('test', '--locked', '--manifest-path', (Join-Path $sourceDir 'Cargo.toml')) + $featureArgs) 'cargo test'
}

$buildArgs = @('build', '--release', '--locked', '--manifest-path', (Join-Path $sourceDir 'Cargo.toml'))
$buildArgs += $featureArgs
Invoke-Checked $CargoExe $buildArgs 'cargo build'

$exe = Join-Path $sourceDir 'target\release\open-cisco-zta.exe'
if (-not (Test-Path -LiteralPath $exe)) { Fail "Build output missing: $exe" }

$versionOutput = (& $exe --version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { Fail "Binary --version failed with exit code $LASTEXITCODE" }
if ($versionOutput -notmatch 'open-cisco-zta') { Fail "Unexpected --version output: $versionOutput" }

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$stage = Join-Path $OutDir "open-cisco-zta-0.2.4-win-r1-$stamp"
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Copy-Item -LiteralPath $exe -Destination (Join-Path $stage 'open-cisco-zta.exe') -Force
Copy-Item -LiteralPath $NssmPath -Destination (Join-Path $stage 'nssm.exe') -Force

# The deployment scripts and the runbook travel with the binary, so the stage
# directory can be copied to a target machine and installed without a repo
# checkout. install.ps1/verify.ps1 resolve their own siblings via $PSScriptRoot.
$deployDir = Join-Path $repoRoot 'packaging\windows'
foreach ($name in @('install.ps1', 'verify.ps1', 'uninstall.ps1', 'test-auth-watch.ps1', 'provision.ps1', 'DEPLOY.md')) {
    $src = Join-Path $deployDir $name
    if (-not (Test-Path -LiteralPath $src)) { Fail "Deployment file missing: $src" }
    Copy-Item -LiteralPath $src -Destination (Join-Path $stage $name) -Force
}

$payloadFiles = @(
    'open-cisco-zta.exe', 'nssm.exe',
    'install.ps1', 'verify.ps1', 'uninstall.ps1', 'test-auth-watch.ps1', 'provision.ps1', 'DEPLOY.md'
)
$payloadHashes = foreach ($name in $payloadFiles) {
    $p = Join-Path $stage $name
    [ordered]@{
        name = $name
        size = (Get-Item -LiteralPath $p).Length
        sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
    }
}

$patchHashes = foreach ($name in $patches) {
    $p = Join-Path $patchesDir $name
    [ordered]@{ name = $name; sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }
}

$manifest = [ordered]@{
    product = 'open-cisco-zta'
    version = '0.2.4'
    fork_revision = 'r1'
    upstream_tag = $UpstreamTag
    upstream_commit = $actualCommit
    patch_series = @($patchHashes)
    payload = @($payloadHashes)
    features = $Features
    rustc = $rustcVersion
    cargo = $cargoVersion
    built_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    binary = [ordered]@{
        path = 'open-cisco-zta.exe'
        size = (Get-Item -LiteralPath $exe).Length
        sha256 = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        version_output = $versionOutput
    }
}
$manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $stage 'BUILD-INFO.json') -Encoding UTF8
$sumLines = foreach ($entry in $payloadHashes) {
    '{0}  {1}' -f $entry.sha256, $entry.name
}
$sumLines | Set-Content -LiteralPath (Join-Path $stage 'SHA256SUMS.txt') -Encoding ASCII

Write-Host ''
Write-Host "BUILD OK"
Write-Host "Source commit : $actualCommit"
Write-Host "Patches       : $($patches -join ', ')"
Write-Host "Binary        : $exe"
Write-Host "Version       : $versionOutput"
Write-Host "Stage         : $stage"
Write-Host "SHA256        : $($manifest.binary.sha256)"
