# SemiSecForge — SEMI E187 / SEMI E188 (MFEI) & IEC 62443-3-3 Semiconductor Fab Equipment OT Cybersecurity Studio

> **Self-Hosted Zero-Dependency Node.js 18+ Compliance Platform for 300mm/200mm Semiconductor Wafer Fabs, Foundries, OSAT Packaging/Test Facilities & Lithography/Etch/Deposition/Metrology Tool OEMs**  
> **OpEx:** ~$0–$5/month (single container) | **Target Pricing:** $49–$169/mo Flat Fab/OEM SaaS or **$289 Self-Hosted Pro License** (Zero Per-Tool, Per-Chamber, or Per-Cleanroom-Bay Tax)

## Why SemiSecForge?

A single malware outbreak on a cleanroom wafer tool can halt a $15B semiconductor fab and trigger **$150M–$250M+ in wafer scrap and lost production**. Leading foundries and semiconductor regulators now mandate strict equipment cybersecurity compliance prior to cleanroom move-in:
- **SEMI E187 (Specification for Cybersecurity of Fab Equipment)**: Enforces OS lifecycle hardening, EOL Windows XP/7/2008 compensating micro-segmentation, SECS/GEM HSMS port allowlisting, endpoint application allowlisting, physical USB port locks, and centralized cleanroom SIEM telemetry.
- **SEMI E188 (Malware-Free Equipment Integration — MFEI)**: Mandates dual-engine offline malware scanning (`>=2` independent engines with `<=24h` fresh signatures), cleanroom media kiosk sanitization, and zero unauthenticated HSMS or direct fab-external paths before tool move-in.
- **IEC 62443-3-3, US CHIPS Act & EU Chips Act / NIS2**: Requires 1h cleanroom tool quarantine / 24h Fab-CSIRT & NIS2 / 72h foundry customer breach notification, verifiable controller SBOMs, and 15-year cleanroom compliance evidence retention.

Legacy industrial OT GRC platforms charge **$60,000–$300,000+/yr**. **SemiSecForge** delivers the complete cleanroom move-in gate, Ed25519 cryptographic proof chain, 15-year AES-256-GCM cleanroom vault, and zero-leakage Foundry Customer / Tool-OEM portal in one zero-dependency Node.js 18+ package.

---

## Core Capabilities

1. **Authoritative Semiconductor Fab & Equipment Validators**:
   - **Fab Tool Equipment ID (`EQPID`) Validator** (`FAB12-LITH-EUV01`, `OSAT01-TEST-042A`).
   - **SEMI M12 Wafer Lot & E47 FOUP Carrier Validator** (`LOT-2026-EUV-0042`, `FOUP-2026-SIC-0109`, or 8–12 char SEMI M12 laser-scribe IDs rejecting `I`/`O`).
   - **Foundry / CHIPS / Semiconductor Site Registration Validator** (`CHIPS-US-2026-0118`, `EUCHIPS-DE-2026-0301`, `TWFAB-18-0412`, `JPFAB-KM-2026`, `KRFAB-PY-2026`).
   - **Exact `BigInt` Financial Exposure Engine**: Computes hourly wafer-scrap & fab tool-down revenue loss (`WSPM × Wafer Value × Outage Hours / 720h`) + Foundry MSA SEMI E187/E188 liquidated damages + EU NIS2 / CHIPS Act fines.
2. **12 Mandatory SEMI E187 / E188 / IEC 62443 Controls** across 6 pillars (`OS_LIFECYCLE`, `NETWORK_HSMS`, `ENDPOINT_MFEI`, `RECIPE_PATCH`, `MONITORING_AUDIT`, `INCIDENT_REPORTING`) with a **Non-Waivable Statutory Guard** (`403 NON_WAIVABLE_STATUTORY_CONTROL` on `SEM-INC-1` & `SEM-INC-2`).
3. **SEMI E187 Wafer-Tool & SECS/GEM HSMS Isolation Gate (`SMTL1`)**: Blocks cleartext HSMS, missing port allowlists, direct fab-external routing, missing USB locks/allowlisting, unmitigated EOL OS (`Windows XP/7/2008`), or missing 64-hex golden image SHA-256 with atomic pre-mutation rejection on `409`.
4. **SEMI E188 MFEI Cleanroom Entry Gate (`SMMF1`)**: Enforces `>=2` offline malware scan engines, `<=24h` signature age, `0` malware findings, sanitized media kiosk, `0` unauthenticated HSMS paths, `0` direct internet paths, and `>=36`-month forensic log retention.
5. **Cleanroom Firmware & Recipe Update Gate (`SMPT1`)**: Enforces OEM signed package verification, chamber dry-run verification, golden rollback image readiness, and `>=2` kiosk scan engines.
6. **1h / 4h / 24h / 72h Fab-CSIRT & NIS2 Cyber Incident Studio (`SMIN1`)**: Live statutory clocks (`CLEANROOM_MALWARE_OUTBREAK` 1h, `SECS_GEM_RECIPE_TAMPER` 4h, `OEM_REMOTE_INTRUSION` 24h, `MFEI_SCAN_ANOMALY_SUSPECT` 72h), regulator notice logging, and dual-control closure.
7. **Dual-Control SoD + Salted-Scrypt 2FA e-Sig**: Creator cannot self-approve (`409 SOD_VIOLATION`); seals **8 offline-verifiable Ed25519 certificates** (`SMFB1`, `SMTL1`, `SMMF1`, `SMPT1`, `SMIN1`, `SMVN1`, `SMWA1`, `SMPR1`) backed by rotating dual-key `/.well-known/jwks.json`.
8. **15-Year (180-Month) AES-256-GCM AAD Cleanroom Evidence Vault**: Per-record 256-bit DEK wrapped by rotatable KEK, tamper detection (`422`), Foundry/CHIPS legal hold (`409`), 15-year retention floor (`409`), and cryptographic shredding (`410`).
9. **Zero-Leakage Foundry Customer & Tool-OEM Portal (`/portal`, `SMXP1`)**: Salted-scrypt PIN login, single-fab scoped dossier, external Tool-OEM attestation submission (auto-blocks fab move-in gate until Fab Cyber Director approves), and instant invite/JTI revocation (`401`).
10. **Enterprise Integrations & Exports**:
    - 7-View strict-CSP Cleanroom Command Studio (`script-src 'self'`, zero `.innerHTML`, zero inline `onclick`) + 1-Line Shadow-DOM Posture Widget (`widget.js`).
    - Dual-secret HMAC-SHA256 webhooks with obfuscated-IP SSRF defense + replay + live SSE (`/api/events`).
    - Regulatory Dossier JSON (`semisecforge.semi-e187-e188-fab-dossier/v1`), XSS-escaped printable HTML dossier, and raw UTF-8 BOM (`0xEF 0xBB 0xBF`) OWASP formula-safe CSVs.
    - Official Zero-Dependency SDK (`sdk/index.js`) with Express `requireFabCleared` (`200`/`451`/`423`) and `semiSecForgeWebhookMiddleware` (`200`/`401`), plus Official Async CLI (`bin/semisecforge.js`).

---

## Quickstart

```bash
# Start SemiSecForge Command Studio (default http://127.0.0.1:3119)
node src/server.js

# Run complete 60-subtest verification suite
node --test tests/semisecforge.test.js
```

### Demo Credentials (Seeded Workspace)
- **VP Fab Cybersecurity (`FAB_CYBER_DIRECTOR`, ALL jurisdictions):** Key `smf_director_demo_key_2026` | e-Sig PIN `187001`
- **Cleanroom OT Manager (`CLEANROOM_OT_MGR`, ALL jurisdictions):** Key `smf_ot_mgr_demo_key_2026` | e-Sig PIN `188002`
- **SEMI E187 Tool Security Engineer (`TOOL_SECURITY_ENGINEER`, ALL jurisdictions):** Key `smf_tool_eng_demo_key_2026`
- **US CHIPS / NIST Liaison (`JURISDICTION_LIAISON`, `US_CHIPS_NIST`):** Key `smf_us_liaison_demo_key_2026`
- **Independent SEMI Auditor (`AUDITOR`, Read-Only):** Key `smf_auditor_demo_key_2026`
- **External Foundry / Tool-OEM Portal (`/portal`):** Invite `SEMI-OEM-2026` | PIN `187188`

### Official CLI Examples

```bash
# Validate EQPID, SEMI Lot/FOUP & Foundry Site ID offline
node bin/semisecforge.js validate-eqpid FAB12-LITH-EUV01
node bin/semisecforge.js validate-lot LOT-2026-EUV-0042
node bin/semisecforge.js validate-site CHIPS-US-2026-0118

# CI/MES Cleanroom Tool Move-In Gate (exits 0 on PASS, 2 on BLOCKED/FROZEN)
node bin/semisecforge.js gate fab_us_az_300mm_01 --url http://127.0.0.1:3119 --api-key smf_director_demo_key_2026

# Run signed Fab Fleet Posture Radar (SMPR1)
node bin/semisecforge.js radar --force --url http://127.0.0.1:3119 --api-key smf_director_demo_key_2026
```
