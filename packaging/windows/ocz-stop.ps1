$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
# Well-known SID S-1-5-32-544 (built-in Administrators) avoids depending on
# the localized enum member name.
$adminSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
if (-not $principal.IsInRole($adminSid)) {
    Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`""
    if (Get-Process -Name open-cisco-zta -ErrorAction SilentlyContinue) {
        Write-Host 'Still running.'
        exit 1
    }
    Write-Host 'Stopped.'
    exit 0
}

Stop-Process -Name open-cisco-zta -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

# The process is killed, so it cannot clean up after itself
Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'open-cisco-zta' } | Remove-DnsClientNrptRule -Force
Get-NetRoute -InterfaceAlias ztna0 -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
Clear-DnsClientCache
