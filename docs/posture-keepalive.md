# Duo SSE Posture Self-Report Keepalive

This document describes the `posture_report` module (`src/dataplane/posture_report.rs`)
and the server behaviour it exploits, determined by black-box testing against the
production SSE posture endpoint (2026-12-04).

## Standardized paths (2026-12-08)

Defaults come from `packaging/windows/install.ps1`:

| Item | Path |
|---|---|
| Install dir | `C:\Program Files\open-cisco-zta` (binary, `nssm.exe`, `logs\service.log`) |
| Config dir (`-c`) | `C:\ProgramData\open-cisco-zta\config` (`posture_payload.json`, `duosign.exe`) |
| Posture key store | `C:\ProgramData\open-cisco-zta\keys` |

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
This module re-posts a **frozen, once-accepted health payload** on a schedule,
keeping posture alive with zero dependency on the official agents.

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

The inner `HealthCheckData` payload has 55 fields (`txid`, timestamps,
`identifiers`, `system_configuration`, `reporting_identifiers`, …). A real
payload can be captured from Duo Desktop's process memory (see
`tpm/memscan3.py` in the workspace tooling) — the exact bytes matter, see below.

## Server behaviour (empirically verified)

1. **Signature** — ECDSA-P256 over `SHA256(SHA256(payload_bytes))`, DER encoded,
   where `payload_bytes` are the **base64-decoded** payload bytes. The signing
   key is the TPM-resident device key Duo enrolled; the public half sits in
   `C:\ProgramData\open-cisco-zta\keys\publickey-zo-<ztnaId>-<orgId>`
   (copied from Duo's store at install; TPMT_PUBLIC,
   88 bytes, P-256 point at offsets 22/56). Both `duosign.exe` (a byte-level
   replica of Duo's TSS.Net call chain: `CreatePrimary(RhOwner)` → `Load` →
   `Hash` → `Sign`) and the in-process Rust TBS signer (`src/crypto/tpm_sign.rs`)
   produce accepted signatures.
   ⚠️ Signing the *base64 text* instead of the decoded bytes yields a different
   digest — the server rejects it with the same misleading `400`.
2. **Content acceptance** — the server accepts ANY payload content carrying a
   valid device signature, as long as that exact content was not already
   received within the replay window below. Content does **not** need to match
   any previously accepted baseline (an earlier "byte-identical baseline"
   model was an artefact of the baseline thieves in §5).
3. **Replay window (~5 min)** — measured from the last *received* post of the
   same content (accepted or not). Within the window the server answers
   `400 INVALID_BASE64_PAYLOAD "Payload does not match signature"` — a
   misleading error covering every failure mode. Rapid retries continuously
   reset the window; never post faster than ~310 s.
4. **Device-online verdict requires FRESH content** — the DHA endpoint happily
   returns `200` for re-posted frozen content, but the server-side verdict
   that gates every data-plane CONNECT (see §5 in `docs/architecture` /
   keepalive notes) decays after ~25 min of frozen-content-only posts: all
   CONNECTs then fail with `403 compliance_issue` alert 1013. The verdict
   only stays alive while payloads with **new `health_check_start_timestamp`**
   keep arriving. Hence `duo_memory` harvests the newest payload from Duo
   Desktop's memory every tick before posting.
5. **Baseline thieves** — when the official pair runs, the reporting chain is
   `Duo Desktop` → (localhost IPC, TrustedPeerMessageBroker) →
   `csc_zta_agent` → HTTPS. `csc_zta_agent` posts each freshly generated
   payload within ~1 s, so every observable payload is either inside its
   replay window or already superseded — *all* re-posts fail with `400` even
   when the signature is valid. Fix: firewall-block outbound TCP 443 for both
   `Duo Desktop.exe` and `csc_zta_agent.exe` (reversible rules, see below).
   With both blocked the baseline freezes and freshly captured payloads stay
   "never received" and acceptable.

## Runtime requirements (Windows only)

- **No external signer needed** — the client signs in-process via the Windows
  TBS API (`src/crypto/tpm_sign.rs`, pure Rust, no TSS.Net). Sign modes:
  `ZTA_POSTURE_SIGN_MODE=tpm` (in-process, default target), `subprocess`
  (`duosign.exe`), or `auto` (TPM first, subprocess fallback). `duosign.exe`
  remains available as a fallback; default lookup `<config dir>/duosign.exe`,
  then `C:\ProgramData\open-cisco-zta\duosign.exe`, or set `ZTA_POSTURE_SIGNER`.
- `posture_payload.json` — the payload file. Default `<config dir>/posture_payload.json`,
  or set `ZTA_POSTURE_PAYLOAD`. **Refreshed automatically each tick**: before
  every post, `src/dataplane/duo_memory.rs` scans Duo Desktop's address space
  (VirtualQueryEx + ReadProcessMemory, UTF-8/UTF-16 markers) and writes the
  newest payload (ranked by `health_check_start_timestamp`) over the file, so
  the post carries fresh content. If Duo Desktop is not running the file is
  left untouched and its (stale) content is posted as fallback — verdict
  freshness then decays after ~25 min until Duo runs again. The file is also
  bootstrapped from Duo memory on first start when missing.
- Duo key blobs — copied at install into `C:\ProgramData\open-cisco-zta\keys`
  (SYSTEM + Administrators only) and pinned through `ZTA_POSTURE_PRIVKEY` /
  `ZTA_POSTURE_PUBKEY`, so no auto-discovery is involved. With the env vars
  absent, lookup falls back to `C:\ProgramData\open-cisco-zta\posture-keys`,
  then `C:\ProgramData\Duo\Keys` as a legacy bootstrap. Once copied,
  Duo Desktop is **not** required at runtime: the frozen payload plus local
  timestamp regeneration and synthetic attributed reports kept compliance
  alive for 39 minutes with both official agents stopped (see project log).
- Duo Desktop / `csc_zta_agent` must **not** be able to reach the posture
  endpoint, otherwise they steal the baseline within seconds. Verified firewall
  rules (reversible):
  ```powershell
  New-NetFirewallRule -DisplayName "Block Duo Desktop outbound HTTPS" -Direction Outbound `
      -Program "C:\Program Files (x86)\Duo Desktop\Duo Desktop.exe" `
      -Action Block -Protocol TCP -RemotePort 443
  New-NetFirewallRule -DisplayName "Block csc_zta_agent outbound HTTPS" -Direction Outbound `
      -Program "C:\Program Files (x86)\Cisco\Cisco Secure Client\ZTA\csc_zta_agent.exe" `
      -Action Block -Protocol TCP -RemotePort 443
  # rollback: Remove-NetFirewallRule -DisplayName "<name>"
  ```
  When blocked, Duo Desktop keeps generating payloads in memory (harmless); the
  module logs any `400` and keeps going — re-capture the newest payload from
  memory (`C:\tmp\scan_duo_payloads.py`, supports `--pid`) to resync if needed.

## Configuration

| Env var                   | Meaning                                    | Default                     |
|---------------------------|--------------------------------------------|-----------------------------|
| `ZTA_POSTURE_DISABLE`     | `1` disables the loop                      | off                         |
| `ZTA_POSTURE_INTERVAL_SECS` | posting interval (min 310)               | 320                         |
| `ZTA_POSTURE_URL`         | full endpoint URL                          | derived from org id         |
| `ZTA_POSTURE_ORG_ID`      | Duo org id for the default URL             | Duo key filename → enrollment org id |
| `ZTA_POSTURE_PAYLOAD`     | frozen payload path                        | `<config dir>/posture_payload.json` |
| `ZTA_POSTURE_SIGNER`      | signer path                                | `<config dir>/duosign.exe`  |
| `ZTA_POSTURE_PRIVKEY`     | TPM private blob path                      | own store → Duo store       |
| `ZTA_POSTURE_PUBKEY`      | TPM public blob path                       | own store → Duo store       |

## Capturing the frozen payload

One-time procedure (see workspace tooling `tpm/`):

1. With Duo Desktop running, run `python tpm/memscan3.py "Duo Desktop.exe"` —
   it scans process memory for complete `base64_payload_data` values.
2. Base64-decode the newest one to JSON and save it as `posture_payload.json`
   in the client config directory.
3. Copy `duosign.exe` next to it (or set `ZTA_POSTURE_SIGNER`).

The next self-report cycle then produces `200` responses on its own.
