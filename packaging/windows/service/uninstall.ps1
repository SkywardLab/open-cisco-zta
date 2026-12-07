# Open Cisco ZTNA Client - service uninstaller
# Usage: powershell -ExecutionPolicy Bypass -File uninstall.ps1 [-RemoveFiles]
param(
    [string]$InstallDir = "C:\tmp\ztna-svc",
    [string]$ServiceName = "ZTNA-Client",
    [string]$KeysDir = "C:\ProgramData\open-cisco-zta\posture-keys",
    [switch]$RemoveFiles
)
$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Run this script as Administrator." }

$nssm = Join-Path $InstallDir "nssm.exe"
if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
    & $nssm stop $ServiceName | Out-Null
    & $nssm remove $ServiceName confirm | Out-Null
    Write-Host "[+] service $ServiceName removed"
} else {
    Write-Host "[i] service $ServiceName not installed"
}
if ($RemoveFiles) {
    Remove-Item $InstallDir -Recurse -Force -Confirm:$false
    Write-Host "[+] files removed: $InstallDir"
}
Write-Host "[i] KEPT intentionally: enrollment data (%APPDATA%\open-cisco-zta),"
Write-Host "    machine certificate + CNG key container, and copied posture keys ($KeysDir)."
Write-Host "[i] Reinstalling later will reuse all of them - no re-enrollment needed."
Write-Host "    To fully wipe, also remove: %APPDATA%\open-cisco-zta, $KeysDir,"
Write-Host "    C:\ProgramData\open-cisco-zta, and the machine cert store entry."
