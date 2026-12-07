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
    [string]$Features = 'vendored-openssl',
    [switch]$SkipTests,
    [switch]$KeepWorkDir
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$patchesDir = Join-Path $repoRoot 'patches\windows'
$seriesFile = Join-Path $patchesDir 'series'

function Fail([string]$Message) {
    throw $Message
}

function ConvertTo-MsysPath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if ($full -match '^([A-Za-z]):\\(.*)$') {
        return '/' + $Matches[1].ToLowerInvariant() + '/' + ($Matches[2] -replace '\\', '/')
    }
    return ($full -replace '\\', '/')
}

function Invoke-Checked([string]$Exe, [string[]]$Arguments, [string]$Label) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        Fail "$Label failed with exit code $LASTEXITCODE"
    }
}

if (-not (Test-Path -LiteralPath $GitExe)) { Fail "git not found: $GitExe" }
if (-not (Test-Path -LiteralPath $CargoExe)) { Fail "cargo not found: $CargoExe" }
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

foreach ($name in $patches) {
    $patchPath = Join-Path $patchesDir $name
    if (-not (Test-Path -LiteralPath $patchPath)) { Fail "Missing patch: $patchPath" }
    Invoke-Checked $GitExe @('-C', $sourceDir, 'apply', '--check', $patchPath) "git apply --check $name"
    Invoke-Checked $GitExe @('-C', $sourceDir, 'apply', $patchPath) "git apply $name"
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
$perlRoot = 'C:\src\tools\strawberry-perl'
$perlExe = Join-Path $perlRoot 'perl\bin\perl.exe'
$msysPerlBin = 'C:\src\tools\portablegit\usr\bin'
$msysPerl = Join-Path $msysPerlBin 'perl.exe'
if (Test-Path -LiteralPath $msysPerl) {
    # OpenSSL's Configure requires a Unix-path Perl (Git for Windows/MSYS2).
    $env:PATH = "$env:PATH;$msysPerlBin"
    # PortableGit's Perl lacks Locale::Maketext::Simple, so borrow that one
    # module from Strawberry. Do not add Strawberry's whole lib directory:
    # its Config.pm belongs to a different Perl version and breaks the MSYS
    # interpreter. PERL5LIB must use MSYS paths (/c/...): the Cygwin parser
    # mangles Windows drive paths.
    $shimRoot = Join-Path $WorkDir 'perl-shim'
    $shimModule = Join-Path $shimRoot 'Locale\Maketext\Simple.pm'
    $shimSource = Join-Path $perlRoot 'perl\lib\Locale\Maketext\Simple.pm'
    if (Test-Path -LiteralPath $shimSource) {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $shimModule) | Out-Null
        Copy-Item -LiteralPath $shimSource -Destination $shimModule -Force
        $env:PERL5LIB = ConvertTo-MsysPath $shimRoot
    }
}
if (Test-Path -LiteralPath $perlExe) {
    # Strawberry provides nasm; keep it after the MSYS Perl so `perl` resolves
    # to the Unix-path implementation.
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

if (-not $SkipTests) {
    Invoke-Checked $CargoExe @('test', '--locked', '--manifest-path', (Join-Path $sourceDir 'Cargo.toml')) 'cargo test'
}

$buildArgs = @('build', '--release', '--locked', '--manifest-path', (Join-Path $sourceDir 'Cargo.toml'))
if ($Features) { $buildArgs += @('--features', $Features) }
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
(Get-FileHash -LiteralPath (Join-Path $stage 'open-cisco-zta.exe') -Algorithm SHA256).Hash |
    Set-Content -LiteralPath (Join-Path $stage 'SHA256SUMS.txt') -Encoding ASCII

Write-Host ''
Write-Host "BUILD OK"
Write-Host "Source commit : $actualCommit"
Write-Host "Patches       : $($patches -join ', ')"
Write-Host "Binary        : $exe"
Write-Host "Version       : $versionOutput"
Write-Host "Stage         : $stage"
Write-Host "SHA256        : $($manifest.binary.sha256)"
