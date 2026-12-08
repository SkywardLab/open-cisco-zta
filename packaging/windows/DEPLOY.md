# Windows service deployment

These scripts install, verify, and remove an [NSSM](https://nssm.cc/) service
that runs `open-cisco-zta run --proxy-only` as `LocalSystem`. They are
independent of how the binary was built: put the files listed below in one
directory and run the scripts from there.

| File | Purpose |
|---|---|
| `install.ps1` | Validate the payload, copy it into `InstallDir`, tighten ACLs, register and start the service |
| `verify.ps1` | Read-only post-install verification (exit code 0 = all critical checks passed) |
| `uninstall.ps1` | Stop and remove the service; keeps the identity by default |
| `ocz-start.ps1` / `ocz-stop.ps1` | Start or stop a foreground client built for the current user (unrelated to the service) |

## Prerequisites

- Windows 10/11 x64 and an elevated (Administrator) PowerShell.
- A release build of the client: `cargo build --release` produces
  `target\release\open-cisco-zta.exe`.
- `nssm.exe` 2.24 from <https://nssm.cc/download>, placed next to
  `install.ps1` (or pass `-PayloadDir`).
- The machine already has an enrollment:
  - `open-cisco-zta enroll` writes `enrollment.json` and the PEM identity
    (`client_cert.pem` / `client_key.pem`); or
  - `open-cisco-zta import-official` (Windows certificate-store identity)
    writes `enrollment.json` with `cert_source = "windows-store"` and leaves
    the certificate in `LocalMachine\MY`.
- If OpenSSL is linked dynamically, copy `libssl-3-x64.dll` and
  `libcrypto-3-x64.dll` next to the exe; `install.ps1` copies them when present.
- `SHA256SUMS.txt` is optional. When present, `install.ps1` and `verify.ps1`
  check the binary against it.

## Install

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -PayloadDir .\dist
```

Defaults:

| Setting | Value |
|---|---|
| `InstallDir` | `C:\Program Files\open-cisco-zta` |
| `ConfigDir` | `C:\ProgramData\open-cisco-zta\config` |
| `ServiceName` | `ZTNA-Client` |
| `ProxyPort` | `1080` (SOCKS5h on `127.0.0.1:1080`) |

`install.ps1` never enrolls and never starts SSO. It reads `cert_source` from
`enrollment.json` to decide which identity to check:

- `windows-store`: a ZTNA leaf certificate in `LocalMachine\MY` and the
  intermediate in `LocalMachine\CA`.
- otherwise (`pem`): `ConfigDir\client_cert.pem` and `ConfigDir\client_key.pem`.

It then copies the payload, restricts `InstallDir` and `ConfigDir` to SYSTEM +
Administrators, registers the service, starts it, and waits for the SOCKS5h
listener. Run with `-WhatIf` first to print every step without changing
anything. To replace an existing install or service registration, re-run with
`-Force`; the old service is stopped (never force-killed) and removed first.

The service log is `InstallDir\logs\service.log` with 10 MB rotation.

## Verify

```powershell
powershell -ExecutionPolicy Bypass -File .\verify.ps1
```

Checks the installed files (and hash when `SHA256SUMS.txt` is present), the
quoted service `ImagePath`, the NSSM parameters, the service state and start
type, the running process, the `127.0.0.1:1080` listener, the ACLs on
`InstallDir` / `logs` / `ConfigDir`, and recent log lines for access-denied,
path, or panic errors.

## Uninstall

```powershell
# Stop and remove the service and InstallDir; keep ConfigDir and the identity:
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1

# Also remove ConfigDir:
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1 -RemoveFiles

# Also remove the ZTNA certificates from the machine stores (asks for PURGE):
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1 -PurgeIdentity
```

## Notes

- These scripts replace the earlier per-user installer that copied the binary
  to `%LOCALAPPDATA%\Programs\open-cisco-zta`. If that older layout is still
  present, delete the directory and remove its entry from the user `PATH`
  before installing the service.
- `install.ps1` runs the client as a service with `--force`: the official
  Cisco Secure Client may be installed when the store identity is imported, and
  the service must start without an interactive conflict prompt.
- `ConfigDir` is restricted to SYSTEM + Administrators, so commands that read or
  write it (`status`, `sync`, `enroll`, `import-official`) need an elevated
  PowerShell.
