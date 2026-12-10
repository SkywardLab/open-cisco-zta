# Duo SSE Posture Self-Report Keepalive

This document describes the `posture_report` module
(`src/dataplane/posture_report.rs`), the payload it builds
(`src/dataplane/posture_payload.rs`), the host inventory behind it
(`src/dataplane/posture_inventory.rs`), and the server behaviour the module
relies on, determined by black-box testing against the production SSE posture
endpoint.

## Standardized paths (2026-12-08)

Defaults come from `packaging/windows/install.ps1`:

| Item | Path |
|---|---|
| Install dir | `C:\Program Files\open-cisco-zta` (binary, `nssm.exe`, `logs\service.log`) |
| Config dir (`-c`) | `C:\ProgramData\open-cisco-zta\config` (`duosign.exe`, fallback `posture_payload.json`) |
| Posture key store | `C:\ProgramData\open-cisco-zta\posture-keys` |

## Why

In proxy-only mode the ZTNA session goes "offline" after ~15 minutes without
traffic. The periodic CONNECT keepalive (`keepalive.rs`) renews the posture-cookie
session, but the server-side *device posture* is driven by Duo Device Health
Agent (DHA) reports POSTed to:

```
https://sseposture-routing-commercial.k8s.5c10.org/v1/dha/<org_id>/update
```

When the official `csc_zta_agent` + Duo Desktop pair is unavailable or disabled,
nothing posts these reports and the device eventually drops out of compliance.
This module builds and signs the report itself, so posture stays alive with
**no** dependency on the official agents.

## Protocol

Each report is a JSON envelope:

```json
{
  "secure_payload": {
    "base64_payload_data": "<base64 of compact JSON HealthCheckData>",
    "signatures": {
      "device_signature": "<base64 DER ECDSA signature>",
      "registration_signature": null
    }
  }
}
```

The inner `HealthCheckData` payload has 55 top-level fields (`txid`,
timestamps, `identifiers`, `system_configuration`,
`reporting_identifiers`, …).

## Payload generation

The payload is **generated locally on every tick** — nothing is captured,
replayed, or read out of another process's memory.

`src/dataplane/posture_inventory.rs` collects the host facts:

| Field group | Source |
|---|---|
| `device_id`, `identifiers.cpu_id` | WMI `Win32_Processor.ProcessorId` |
| `host_name`, `device_name`, `domain_name` | `GetComputerNameW` |
| `identifiers.machine_guid` | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` |
| `identifiers.computer_sid` | current token SID minus its RID |
| `identifiers.os_user_id` | current process token SID |
| `identifiers.windows_computer_system_product_id` | `BackupProductKeyDefault`, else `ProductId` |
| `os_version` / `os_edition` | `CurrentBuild`+`UBR` / `EditionID` → display name |
| `is_firewall_enabled` | `Get-NetFirewallProfile` (all profiles) |
| `is_encryption_enabled` / `is_encryption_supported` | `Win32_EncryptableVolume.ProtectionStatus` |
| `is_mdm_device` | `Enrollments\*` with an MDM `ProviderID` and state 1 |
| `is_screen_lock_enabled` / `seconds_before_screen_lock` | `HKCU\Control Panel\Desktop` |
| `is_password_set` | `Win32_UserAccount.PasswordRequired` |
| `supports_hardware_security` | `Win32_Tpm.IsEnabled_InitialValue` |
| `security_agents` | SecurityCenter2 `AntiVirusProduct` + `Get-MpComputerStatus` |
| `installed_net_runtimes`, `dot_net_version` | `NDP` registry tree |

`src/dataplane/posture_payload.rs` assembles them into the exact 55-field
schema, in the same key order the official agent uses. Fields this client does
not observe (browser integration, biometrics, Wi-Fi fingerprint) are sent as
the null/empty values the official agent sends in the same situation.

If host collection fails entirely, the module falls back to a previously
captured payload file (`ZTA_POSTURE_PAYLOAD`, default
`<config dir>/posture_payload.json`), refreshing only its identity and
timestamps. This path exists so an unusual host still reports *something*; it
is no longer the primary mechanism.

### Registry note

`RegGetValueW` takes a real key handle as `hkey` — a root key OR'd with
`KEY_WOW64_64KEY` returns `ERROR_INVALID_HANDLE`. The WOW64 view must be
requested on `RegOpenKeyExW`; `posture_inventory::reg` wraps that open/read/
close sequence.

## Server behaviour (empirically verified)

1. **Signature** — ECDSA-P256 over `SHA256(SHA256(payload_bytes))`, DER encoded,
   where `payload_bytes` are the **base64-decoded** payload bytes. The signing
   key is the device key Duo enrolled; the public half sits in
   `C:\ProgramData\open-cisco-zta\posture-keys\publickey-zo-<ztnaId>-<orgId>`
   (TPMT_PUBLIC, 88 bytes, P-256 point at offsets 22/56). Both `duosign.exe` (a
   byte-level replica of Duo's TSS.Net call chain) and the in-process Rust TBS
   signer (`src/crypto/tpm_sign.rs`) produce accepted signatures.
   ⚠️ Signing the *base64 text* instead of the decoded bytes yields a different
   digest — the server rejects it with the same misleading `400`.
2. **Content acceptance** — the server accepts the payload content with a valid
   device signature; content does not have to match any previously accepted
   baseline.
3. **Replay window (~5 min)** — measured from the last *received* post of the
   same content. Re-posting byte-identical content inside the window answers
   `400 INVALID_BASE64_PAYLOAD "Payload does not match signature"`. Every
   report therefore carries a fresh `txid`; never post faster than ~310 s.
4. **Device-online verdict requires FRESH content** — the DHA endpoint happily
   returns `200` for stale content, but the server-side verdict that gates every
   data-plane CONNECT decays after ~25 min without new
   `health_check_start_timestamp` values; all CONNECTs then fail with
   `403 compliance_issue` alert 1013. Generating the payload locally each tick
   is what keeps this alive.
5. **Replica mismatch (important)** — a single POST can still be answered with
   the same `400` even though content, key and signature are all correct.
   Measured on 2026-12-10 with identical bytes and key, 8 consecutive posts
   one second apart: **5 × 200, 3 × 400**. The endpoint's replicas temporarily
   disagree about the device's registered public key, so the report succeeds
   only when it lands on a synchronised replica. `post_report` therefore
   retries (default 3 attempts, `ZTA_POSTURE_RETRIES`) with a new `txid` each
   time. Do **not** "fix" a `400` by changing the payload shape — that
   diagnosis was wrong and cost a long detour.
6. **Identity must match the key** — `reporting_identifiers.ztna_device_id`
   must be the device the signing key belongs to. A host can hold a stale DHA
   enrolment (`done_jwt.txt`) naming a different device id; reporting under
   `A` while signing with `B`'s key always fails. `posture-post` and
   `run` both take the identity from `enrollment.json` (the identity the client
   actually runs as); the token only contributes the Duo-side ids when it names
   the same device.
7. **Baseline thieves** — when the official pair runs, `csc_zta_agent` posts
   each freshly generated payload within ~1 s. This does not block our reports
   (they carry their own fresh content), but it does make captured payloads
   immediately stale. Firewall-blocking outbound TCP 443 for
   `Duo Desktop.exe` and `csc_zta_agent.exe` remains the way to freeze an
   externally captured baseline (reversible rules below):

   ```powershell
   New-NetFirewallRule -DisplayName "Block Duo Desktop outbound HTTPS" -Direction Outbound `
       -Program "C:\Program Files (x86)\Duo Desktop\Duo Desktop.exe" `
       -Action Block -Protocol TCP -RemotePort 443
   New-NetFirewallRule -DisplayName "Block csc_zta_agent outbound HTTPS" -Direction Outbound `
       -Program "C:\Program Files (x86)\Cisco\Cisco Secure Client\ZTA\csc_zta_agent.exe" `
       -Action Block -Protocol TCP -RemotePort 443
   # rollback: Remove-NetFirewallRule -DisplayName "<name>"
   ```

## Runtime requirements (Windows only)

- **No external signer needed** — the client signs in-process via the Windows
  TBS API (`src/crypto/tpm_sign.rs`, pure Rust, no TSS.Net). Sign modes:
  `ZTA_POSTURE_SIGN_MODE=tpm` (in-process), `subprocess` (`duosign.exe`), or
  `auto` (TPM first, subprocess fallback). `duosign.exe` remains available as a
  fallback; default lookup `<config dir>/duosign.exe`, then
  `C:\ProgramData\open-cisco-zta\config\duosign.exe`, or set
  `ZTA_POSTURE_SIGNER`.
- Duo key blobs — copied at install into
  `C:\ProgramData\open-cisco-zta\posture-keys` (SYSTEM + Administrators only)
  and pinned through `ZTA_POSTURE_PRIVKEY` / `ZTA_POSTURE_PUBKEY`, so no
  auto-discovery is involved. With the env vars absent, lookup falls back to
  `C:\ProgramData\Duo\Keys` as a legacy bootstrap. Once copied, Duo Desktop is
  **not** required at runtime.
- No firewall rules are needed for the normal (locally generated) path.

## Configuration

| Env var                   | Meaning                                    | Default                     |
|---------------------------|--------------------------------------------|-----------------------------|
| `ZTA_POSTURE_DISABLE`     | `1` disables the loop                      | off                         |
| `ZTA_POSTURE_INTERVAL_SECS` | posting interval (min 310)               | 320                         |
| `ZTA_POSTURE_URL`         | full endpoint URL                          | derived from org id         |
| `ZTA_POSTURE_ORG_ID`      | Duo org id for the default URL             | Duo key filename → enrollment org id |
| `ZTA_POSTURE_PAYLOAD`     | fallback payload path                      | `<config dir>/posture_payload.json` |
| `ZTA_POSTURE_SIGNER`      | signer path                                | `<config dir>/duosign.exe`  |
| `ZTA_POSTURE_PRIVKEY`     | TPM private blob path                      | own store → Duo store       |
| `ZTA_POSTURE_PUBKEY`      | TPM public blob path                       | own store → Duo store       |
| `ZTA_POSTURE_SIGN_MODE`   | `tpm` / `subprocess` / `auto` / `software` | `auto`                      |
| `ZTA_POSTURE_PRIVKEY_PEM` | P-256 PEM key for `software` mode          | unset                       |
| `ZTA_POSTURE_RETRIES`     | attempts per report on a replica mismatch  | 3                           |

## Verifying a report

```
open-cisco-zta posture-post --device-id <ztna_device_id>
```

The command prints the identity it resolved, then `Accepted (200) via tpm` on
success. It takes the identity from `enrollment.json`; when `done_jwt.txt`
names a different device it says so and ignores the token's device id.
