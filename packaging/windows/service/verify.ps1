# Open Cisco ZTNA Client - post-install verification
# Usage: powershell -ExecutionPolicy Bypass -File verify.ps1
# Exit code 0 = all critical checks passed, 1 = something needs attention.
param(
    [string]$InstallDir = "C:\tmp\ztna-svc",
    [string]$ServiceName = "ZTNA-Client",
    [string]$KeysDir = "C:\ProgramData\open-cisco-zta\posture-keys",
    [string]$PortalUrl = "https://10.51.132.10:25000/portal/"
)
$ErrorActionPreference = "Continue"
$script:pass = 0
$script:fail = 0
$script:warn = 0
function OK([string]$m)   { Write-Host "[OK]   $m" -ForegroundColor Green; $script:pass++ }
function BAD([string]$m)  { Write-Host "[FAIL] $m" -ForegroundColor Red; $script:fail++ }
function WARN([string]$m) { Write-Host "[WARN] $m" -ForegroundColor Yellow; $script:warn++ }
function INFO([string]$m) { Write-Host "[INFO] $m" -ForegroundColor Cyan }
function NssmGet([string]$key) {
    # nssm emits UTF-16LE even on a console redirect; strip the NUL bytes.
    $raw = (& $nssm get $ServiceName $key 2>$null | Out-String)
    return ($raw -replace "`0", "")
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host "=== 1. INSTALL FILES ==="
$exe = Join-Path $InstallDir "open-cisco-zta.exe"
$nssm = Join-Path $InstallDir "nssm.exe"
if (Test-Path $exe) { OK "client exe: $exe" } else { BAD "client exe missing: $exe" }
if (Test-Path $nssm) { OK "nssm: $nssm" } else { BAD "nssm missing: $nssm" }
foreach ($dll in @("libssl-3-x64.dll", "libcrypto-3-x64.dll")) {
    if (Test-Path (Join-Path $InstallDir $dll)) { OK "runtime DLL: $dll" }
    else { BAD "missing runtime DLL: $dll (client will fail with 0xC0000135)" }
}

Write-Host ""
Write-Host "=== 2. ENROLLMENT ==="
$cfgDir = Join-Path $env:APPDATA "open-cisco-zta"
$enroll = Join-Path $cfgDir "enrollment.json"
if (Test-Path $enroll) { OK "enrollment: $enroll" }
else { BAD "no enrollment.json at $enroll - run 'open-cisco-zta.exe enroll' or register with the official client first" }

Write-Host ""
Write-Host "=== 3. SERVICE ==="
$svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
if (-not $svc) { BAD "service $ServiceName not installed - run install.ps1 as Administrator" }
elseif ($svc.Status -ne "Running") { BAD "service $ServiceName is $($svc.Status) - run: nssm.exe start $ServiceName" }
else { OK "service $ServiceName is Running" }
$listen = Get-NetTCPConnection -LocalPort 1080 -State Listen -ErrorAction SilentlyContinue
if ($listen) { OK "SOCKS5h listening on 127.0.0.1:1080" } else { BAD "port 1080 not listening - check logs\service.log" }

Write-Host ""
Write-Host "=== 4. OWN KEY STORE ==="
$priv = Get-ChildItem $KeysDir -Filter "privatekey-zo-*" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $priv) { BAD "no private key in $KeysDir - restore posture key pair from identity backup (legacy Duo bootstrap is gone)" }
else {
    $pubName = $priv.Name -replace '^privatekey', 'publickey'
    $pub = Get-Item (Join-Path $KeysDir $pubName) -ErrorAction SilentlyContinue
    if (-not $pub) { BAD "public key $pubName missing from $KeysDir" }
    else { OK "key pair: $($priv.Name) / $($pubName)" }
    if ($isAdmin) {
        $acl = Get-Acl $priv.FullName
        $sids = @($acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value })
        if (($sids -contains 'S-1-5-18') -and ($sids -contains 'S-1-5-32-544')) { OK "key ACL: SYSTEM + Administrators only" }
        else { WARN "key ACL is [$($sids -join ', ')] - expected S-1-5-18 + S-1-5-32-544" }
    } else { WARN "not elevated - skipping key ACL check" }
}

Write-Host ""
Write-Host "=== 5. SERVICE CONFIG ==="
if (Test-Path $nssm) {
    $envRaw = NssmGet "AppEnvironmentExtra"
    foreach ($needle in @(@('sign mode','ZTA_POSTURE_SIGN_MODE=tpm'),
                          @('synthetic attributed reports','ZTA_POSTURE_ATTRIBUTED_SYNTH=1'),
                          @('local freshness regeneration','ZTA_POSTURE_REGEN=1'))) {
        if ($envRaw.Contains($needle[1])) { OK "$($needle[0]): enabled" }
        else { BAD "$($needle[0]): missing ($($needle[1]))" }
    }
    if ($priv -and $envRaw.Contains($priv.FullName)) { OK "service points at OWN key store (not Duo)" }
    elseif ($priv) { WARN "service has no explicit key path - auto-discovery will still prefer the own store" }
    $dir = (NssmGet "AppDirectory").Trim()
    if ($dir -eq $InstallDir) { OK "AppDirectory: $dir" } else { WARN "AppDirectory=$dir (expected $InstallDir)" }
}

Write-Host ""
Write-Host "=== 6. POSTURE UPLINK ==="
$log = Join-Path $InstallDir "logs\service.log"
if (Test-Path $log) {
    $tail = Get-Content $log -Tail 800
    $acc = @($tail | Select-String 'posture: report accepted \(200\)')
    $syn = @($tail | Select-String 'synthetic attributed report accepted')
    $bad = @($tail | Select-String 'posture: report failed|no privatekey|access is denied|os error 5')
    if ($acc.Count -gt 0) { OK "plain posture accepted (200) x$($acc.Count) in last 800 log lines" }
    else { BAD "no accepted posture report in recent log - TPM signing or key path is broken" }
    if ($syn.Count -gt 0) { OK "synthetic attributed report accepted x$($syn.Count) - compliance self-sufficient (ZTA/Duo uninstalled)" }
    else { BAD "no synthetic attributed report - compliance decays ~16 min without the official agent" }
    if ($bad.Count -eq 0) { OK "no posture failures in recent log" }
    else { WARN "$($bad.Count) posture failure(s) in log tail (may be historical): $($bad[-1].Line.Substring(0,[Math]::Min(140,$bad[-1].Line.Length)))" }
} else { BAD "no service log at $log" }

Write-Host ""
Write-Host "=== 7. DATA PLANE (via 1080) ==="
$curl = Get-Command curl.exe -ErrorAction SilentlyContinue
if ($curl) {
    $code = & curl.exe -s -o NUL -m 25 -k --proxy "socks5h://127.0.0.1:1080" -w "%{http_code}" $PortalUrl 2>$null
    if ($code -eq "200") { OK "portal via SOCKS5h: HTTP 200" }
    elseif ($code -eq "407") { WARN "HTTP 407 = SSO re-auth needed: open the authorize URL in service.log, then run: open-cisco-zta.exe auth" }
    else { WARN "portal returned HTTP $code - check steering / compliance / official agent" }
} else { WARN "curl.exe not found - test manually: curl --proxy socks5h://127.0.0.1:1080 -k $PortalUrl" }

Write-Host ""
Write-Host "=== 8. IDENTITY MATERIAL (mTLS self-sufficiency) ==="
# Once the official ZTA MSI is uninstalled, identity is a RESTORED set:
#   leaf cert (LocalMachine\My) + intermediate CA (LocalMachine\CA) + TPM
#   PCPKEY blob + enrollment alias. All must be present or a FRESH process
#   fails mTLS: TLS alert 116 = no leaf; 10054 = missing intermediate CA.
# Discovered dynamically (thumbprints/aliases change after re-registration).
$leaf = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
    Where-Object {$_.Subject -like '*ztna:deviceid*'} | Select-Object -First 1
if ($leaf) { OK "leaf cert: $($leaf.Thumbprint) (valid to $($leaf.NotAfter))" }
else { BAD "no ZTNA leaf cert in LocalMachine\My - fresh mTLS fails with TLS alert 116" }
$inter = Get-ChildItem Cert:\LocalMachine\CA -ErrorAction SilentlyContinue |
    Where-Object {$_.Subject -like '*ZTNA Sub CA*'} | Select-Object -First 1
if ($inter) { OK "intermediate CA: $($inter.Thumbprint.Substring(0,12))..." }
else { BAD "ZTNA intermediate CA missing from LocalMachine\CA - fresh mTLS fails 10054 (restore from leaf AIA URL)" }
$blobs = @(Get-ChildItem 'C:\ProgramData\Microsoft\Crypto\PCPKSP' -Recurse -Filter '*.PCPKEY' -File -ErrorAction SilentlyContinue)
if ($blobs.Count -gt 0) { OK "TPM PCPKEY blob(s) present: $($blobs.Count)" }
else { WARN "no PCPKEY blob under PCPKSP - private key container may be gone" }
$offEnroll = Get-ChildItem 'C:\ProgramData\Cisco\Cisco Secure Client\ZTA\enrollments' -Filter '*.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1
if ($offEnroll) {
    try {
        $alias = (Get-Content $offEnroll.FullName -Raw | ConvertFrom-Json).client_cert_alias
        if ($alias) { OK "enrollment client_cert_alias: $alias" }
        else { WARN "enrollment JSON has no client_cert_alias" }
    } catch { WARN "cannot parse enrollment JSON: $($_.Exception.Message)" }
} else { WARN "no official enrollment JSON - ok if identity was restored from a backup path" }

Write-Host ""
Write-Host "=== SUMMARY: $($script:pass) OK, $($script:fail) FAIL, $($script:warn) WARN ==="
if ($script:fail -gt 0) {
    Write-Host "Not ready. Fix the FAIL items above and re-run." -ForegroundColor Red
    exit 1
}
Write-Host "READY. Full self-sufficiency = ZTA/Duo uninstalled + identity restored (sec 8) + posture 200 (sec 6)."
Write-Host "Prove it: restart the service, then run 'open-cisco-zta.exe sync' in a FRESH process (must return 304)."
Write-Host "csc_zta_agent / Duo services must be ABSENT; csc_vpnagent (AnyConnect VPN core) may remain - it is not an access dependency."
exit 0
