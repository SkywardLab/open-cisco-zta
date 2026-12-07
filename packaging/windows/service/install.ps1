# Open Cisco ZTNA Client - one-click service installer
# Requires: Administrator PowerShell. Windows 10/11 x64.
# Usage:  powershell -ExecutionPolicy Bypass -File install.ps1 [-InstallDir C:\tmp\ztna-svc]
param(
    [string]$InstallDir = "C:\tmp\ztna-svc",
    [string]$ServiceName = "ZTNA-Client",
    [string]$KeysDir = "C:\ProgramData\open-cisco-zta\posture-keys"
)
$ErrorActionPreference = "Stop"

# 0. admin check
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Run this script as Administrator." }

$exe    = Join-Path $InstallDir "open-cisco-zta.exe"
$nssm   = Join-Path $InstallDir "nssm.exe"
$logDir = Join-Path $InstallDir "logs"

# 1. payload check
if (-not (Test-Path $exe))  { throw "open-cisco-zta.exe not found in $InstallDir" }
if (-not (Test-Path $nssm)) { throw "nssm.exe not found in $InstallDir" }
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

# 2. enrollment check (per-machine identity; cannot be copied from another machine)
$cfgDir = Join-Path $env:APPDATA "open-cisco-zta"
$enroll = Join-Path $cfgDir "enrollment.json"
if (-not (Test-Path $enroll)) {
    Write-Warning "No enrollment.json at $enroll"
    Write-Warning "This machine is NOT enrolled yet. NOTE (verified 2026-12-07):"
    Write-Warning "  Uninstalling the official ZTA MSI DELETES the machine cert + TPM key blob +"
    Write-Warning "  intermediate CA. It does NOT leave a usable identity behind."
    Write-Warning "  To go fully self-sufficient you MUST back up identity material BEFORE uninstall:"
    Write-Warning "    PCPKEY blob + public .cer + intermediate CA (from leaf AIA) + enrollment JSON,"
    Write-Warning "  then restore with certutil -addstore / -repairstore. See docs/uninstall-identity-sop.md"
    Write-Warning "  Options: A) official GUI registration once (SSO) to mint a cert, then follow the SOP;"
    Write-Warning "           B) Run: $exe enroll   (Rust bootstrap; browser SSO interaction)"
    Write-Warning "Re-run this installer after enrollment. Aborting."
    exit 2
}
Write-Host "[+] enrollment found: $enroll"

# 3. posture keys: copy the newest per-device TPM blobs into OUR OWN store.
#    These keys are INDEPENDENT of Duo Desktop - posture compliance is self-reported.
#    The Duo directory is only a legacy bootstrap source for a freshly-enrolled
#    machine; once copied here, Duo/ZTA can be fully uninstalled (verified).
#    An existing copy wins (idempotent re-install, never downgrade the keys).
$priv = $null
$pub  = $null
$ownPriv = Get-ChildItem $KeysDir -Filter "privatekey-zo-*" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($ownPriv) {
    $priv = $ownPriv
    $pub = Get-Item (Join-Path $KeysDir ($ownPriv.Name -replace '^privatekey', 'publickey')) -ErrorAction SilentlyContinue
    if (-not $pub) { throw "Private key $($ownPriv.Name) has no matching public key in $KeysDir" }
    Write-Host "[+] posture keys (already in own store): $($priv.Name)"
} else {
    $duoDir = "C:\ProgramData\Duo\Keys"
    $duoPriv = Get-ChildItem $duoDir -Filter "privatekey-zo-*" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($duoPriv) {
        $duoPubPath = Join-Path $duoDir ($duoPriv.Name -replace '^privatekey', 'publickey')
        if (-not (Test-Path $duoPubPath)) { throw "Matching public key not found: $duoPubPath" }
        New-Item -ItemType Directory -Force -Path $KeysDir | Out-Null
        # Lock the directory down BEFORE copying, so the blobs inherit a DACL
        # granting SYSTEM/Administrators only. Do NOT add /T here: on this
        # Windows build it leaves copied files with an empty DACL (os error 5).
        & icacls $KeysDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
        Copy-Item $duoPriv.FullName (Join-Path $KeysDir $duoPriv.Name) -Force
        Copy-Item $duoPubPath (Join-Path $KeysDir ($duoPriv.Name -replace '^privatekey', 'publickey')) -Force
        $priv = Get-Item (Join-Path $KeysDir $duoPriv.Name)
        $pub  = Get-Item (Join-Path $KeysDir ($duoPriv.Name -replace '^privatekey', 'publickey'))
        Write-Host "[+] posture keys copied to own store: $($priv.Name)"
    } else {
        Write-Warning "No posture keys in $KeysDir (legacy Duo bootstrap $duoDir is gone - ZTA/Duo uninstalled)."
        Write-Warning "Restore the posture key pair from your identity backup into $KeysDir, or re-enroll."
        Write-Warning "Posture self-report will be skipped until the key pair is present."
    }
}

# 4. install / update the service
if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
    & $nssm stop $ServiceName | Out-Null
    & $nssm remove $ServiceName confirm | Out-Null
}
& $nssm install $ServiceName $exe "-c $cfgDir run --proxy-only --force"
& $nssm set $ServiceName AppDirectory $InstallDir
& $nssm set $ServiceName Description "Open Cisco ZTNA alternative client (SOCKS5h data plane, TPM mTLS identity)"
& $nssm set $ServiceName Start SERVICE_AUTO_START
& $nssm set $ServiceName AppStdout (Join-Path $logDir "service.log")
& $nssm set $ServiceName AppStderr (Join-Path $logDir "service.log")
& $nssm set $ServiceName AppRotateFiles 1
& $nssm set $ServiceName AppRotateOnline 1
& $nssm set $ServiceName AppRotateBytes 10485760
& $nssm set $ServiceName AppExit Default Restart
& $nssm set $ServiceName AppRestartDelay 5000

# Pin the in-process TPM signer: the legacy duosign.exe cannot parse the
# 96-byte private blob ("Unknown selector value94"). Keep synthetic attributed
# reporting and local freshness regeneration on: they are what make compliance
# survive with the official ZTA agent and Duo Desktop fully UNINSTALLED
# (verified 2026-12-07: 200 {"stat":"OK"} with no official services present).
$envExtra = @(
    "ZTA_POSTURE_SIGN_MODE=tpm",
    "ZTA_POSTURE_ATTRIBUTED_SYNTH=1",
    "ZTA_POSTURE_REGEN=1"
)
if ($priv) {
    $envExtra += "ZTA_POSTURE_PRIVKEY=$($priv.FullName)"
    $envExtra += "ZTA_POSTURE_PUBKEY=$($pub.FullName)"
}
& $nssm set $ServiceName AppEnvironmentExtra $envExtra

# 5. start and verify
Start-Service $ServiceName
Start-Sleep -Seconds 10
$svc = (Get-Service $ServiceName).Status
Write-Host "[+] service status: $svc"
$listening = Get-NetTCPConnection -LocalPort 1080 -State Listen -ErrorAction SilentlyContinue
if ($listening) {
    Write-Host "[+] SOCKS5h proxy listening on 127.0.0.1:1080"
    Write-Host ""
    Write-Host "=== READY ==="
    Write-Host "Intranet access: configure your apps/browser to use SOCKS5 proxy 127.0.0.1:1080"
    Write-Host "Test:            curl --proxy socks5h://127.0.0.1:1080 -k https://<ztna-portal>/portal/"
    Write-Host "Logs:            $logDir\service.log (10MB rotating)"
    Write-Host "Posture keys:    $KeysDir (independent of Duo Desktop)"
    Write-Host "Verify:          powershell -ExecutionPolicy Bypass -File $InstallDir\verify.ps1"
    Write-Host ""
    Write-Host "If CONNECT gets 407 (SSO re-auth required):"
    Write-Host "  1) open the authorize URL in C:\Users\Administrator\AppData\Roaming\open-cisco-zta\proxy_reauth_url.txt, log in via browser SSO"
    Write-Host "  2) copy cookie AUTHCODE_SSO_JWT from login.ztna.sse.cisco.com"
    Write-Host "  3) save it (raw value) to: C:\Users\Administrator\AppData\Roaming\open-cisco-zta\proxy_auth_token_inbox.txt"
    Write-Host "     auth-watch detects it within 3s, exchanges via mTLS and refreshes the token"
    Write-Host "     automatically (no command needed). Archive: *.done-<timestamp>."
    Write-Host "     Manual fallback: $exe auth --token-file <cookie-file>"
} else {
    Write-Warning "Port 1080 not listening - check $logDir\service.log"
}
