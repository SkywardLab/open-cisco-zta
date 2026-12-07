# End-to-end test for auth-watch: drop an AUTHCODE_SSO_JWT cookie into the inbox
# and confirm the daemon exchanges it and refreshes proxy_auth_token automatically.
param(
    [Parameter(Mandatory=$true)][string]$CookieFile,
    [string]$ConfigDir = 'C:\Users\Administrator\AppData\Roaming\open-cisco-zta',
    [string]$Portal = 'https://10.51.115.22:25000/portal/'
)

$ErrorActionPreference = 'Stop'
$env:https_proxy=''; $env:http_proxy=''; $env:all_proxy=''

$inbox = Join-Path $ConfigDir 'proxy_auth_token_inbox.txt'
$tokenFile = Join-Path $ConfigDir 'proxy_auth_token'
$log = 'C:\tmp\ztna-svc\logs\service.log'

function Line($msg){ Write-Host $msg -ForegroundColor Cyan }

$before = (Get-Item $tokenFile).LastWriteTimeUtc
$cookie = (Get-Content -LiteralPath $CookieFile -Raw).Trim()
if (-not $cookie) { throw "Cookie file is empty: $CookieFile" }

Line "[1/4] Dropping cookie ($($cookie.Length) chars) into inbox..."
Set-Content -LiteralPath $inbox -Value $cookie -NoNewline -Encoding ascii

Line "[2/4] Waiting up to 40s for auth-watch to exchange + refresh token..."
$ok = $false
for ($i=0; $i -lt 20; $i++) {
    Start-Sleep -Seconds 2
    $after = (Get-Item $tokenFile).LastWriteTimeUtc
    if ($after -gt $before) { $ok = $true; break }
}
if (-not $ok) { throw "Token file was not refreshed within 40s. Check service.log tail." }
Line "    token refreshed at $($after.ToString('o'))"

Line "[3/4] Checking inbox archived + log lines..."
$archived = Get-ChildItem -LiteralPath $ConfigDir -Filter 'proxy_auth_token_inbox.txt.done-*' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $archived) { throw "Inbox was not archived - watch may have failed exchange" }
Line "    archived -> $($archived.Name)"
Get-Content -LiteralPath $log -Tail 60 | Select-String -Pattern 'auth-watch|token refreshed' | Select-Object -Last 6 | ForEach-Object { Line "    $_" }

Line "[4/4] Verifying portal via SOCKS5..."
$code = & curl.exe -sS -k -x socks5h://127.0.0.1:1080 --connect-timeout 8 --max-time 20 -o NUL -w '%{http_code}' $Portal
Line "    portal HTTP $code"
if ($code -ne '200') { throw "Portal returned $code, expected 200" }

Line "PASS: auth-watch exchanged cookie automatically and portal is reachable."
