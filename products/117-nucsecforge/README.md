# NucSecForge — US NRC 10 CFR 73.54 / RG 5.71 & IAEA NSS-17 / IEC 62645 Nuclear Cyber Security Plan (CSP) Studio

> **Self-Hosted Zero-Dependency Node.js 18+ Compliance Platform for Commercial Nuclear Power Plants, Small Modular Reactor (SMR) Developers, Fuel-Cycle & Medical-Isotope Facilities, and Class 1E Safety I&C Integrators**  
> **OpEx:** ~$0–$5/month (single container) | **Target Pricing:** $49–$169/mo Flat Site/Reactor SaaS or **$289 Self-Hosted Pro License** (Zero Per-CDA, Reactor-Unit, or SGI-Dossier Tax)

## Why NucSecForge?

Nuclear operators, SMR licensing applicants, and Class 1E digital I&C suppliers operate under the strictest deterministic cybersecurity mandates in critical infrastructure:
- **US NRC 10 CFR 73.54, Regulatory Guide 5.71 & NEI 08-09**: Mandatory 5-Level Defensive Cyber Security Architecture (**DCSA Levels 0–4**) enforcing **hardware unidirectional data diodes** and **zero inbound network connectivity** into Level 3/4 Safety, Security, and Emergency Preparedness (**SSEP**) Critical Digital Assets (**CDAs**).
- **Portable Media & Mobile Device (PMMD) Dual-Kiosk Gate (NEI 08-09 App. E §1.19)**: Requires multi-engine air-gapped malware kiosk scanning, disabled wireless/Bluetooth radios, SHA-256 payload digests, CSAT/PORC work-order approval, and post-transfer sanitization before any calibration or firmware file crosses into Level 3/4.
- **US NRC 10 CFR 73.77 Cyber Security Event Notifications**: Strict statutory **1-hour** (active cyber attack against SSEP), **4-hour** (adverse SSEP impact / attempted attack), and **8-hour** (tampering / suspicious activity) clocks to the NRC Operations Center plus 60-day written follow-up tracking.
- **IAEA NSS-17, IEC 62645 & 10 CFR Part 21 / 10 CFR 73.21**: Class 1E supply-chain defect reporting, Cyber Factory Acceptance Testing (CFAT), and 20-year AES-256-GCM Safeguards Information (**SGI**) evidence retention.

Legacy nuclear GRC platforms and custom licensing consultants cost **$80,000–$350,000+/yr**. **NucSecForge** delivers the complete air-gap-ready compliance gate, Ed25519 cryptographic proof chain, 20-year AES-256-GCM SGI vault, and zero-leakage NRC Resident Inspector portal in a single zero-dependency Node.js 18+ package.

---

## Core Capabilities

1. **Authoritative Nuclear & Regulatory Validators**:
   - **US NRC 8-Digit Docket Validator** (`05000348`, `50-348`, `05200025`, `07003103`, `07200010` — validates 10 CFR Parts 50/52/70/72 and rejects invalid prefixes or zeroed sequences).
   - **IAEA PRIS Reactor Unit Validator** (`US-0348`, `FR-0074`, `GB-0024`, `CA-0018`, `JP-0055`, `VN-0001` — validates IAEA member-state codes and unit numbers).
   - **Nuclear Operating License Validator** (`NPF-42`, `DPR-66`, `SNM-2011`, `ONR-NSL-4812`, `ASN-INB-165`, `CNSC-PROL-18.02`, `IAEA-FAC-1024`).
   - **Facility Scope Classifier & Exact `BigInt` Financial Exposure**: Models Forced Reactor Outage Replacement Power Loss + US NRC 10 CFR 2.205 Base Civil Penalties (`$360,000`/Severity Level I violation + overdue 73.77 surcharges) + NRC Confirmatory Order / Supplemental Inspection 95003 exposure.
2. **12 Mandatory Nuclear CSP Controls** across 6 pillars (`DCSA_AIRGAP`, `CDA_HARDENING`, `PMMD_SUPPLY_CHAIN`, `CONTINUOUS_MON`, `CLASS1E_CHANGE`, `NRC7377_INCIDENT`) with a **Non-Waivable Statutory Control Guard** (`403 NON_WAIVABLE_STATUTORY_CONTROL` on `NUC-INC-1` & `NUC-INC-2`).
3. **Critical Digital Asset (CDA) & 5-Level DCSA Gate (`NSCD1`)**: Blocks Level 3/4 CDAs without hardware unidirectional data diodes or zero-inbound connectivity, enforces Class 1E physical Run/Program key-switch locks, blocked USB ports, PMMD dual-kiosk controls, and 64-hex SHA-256 golden firmware digests.
4. **NRC Triennial / NEI 08-09 / IAEA IPPAS CSP Audit Gate (`NSAU1`)**: Enforces `level4DirectInboundPaths === 0`, `pmmdDualKioskPassRatePct === 100`, `cdaInventoryCoveragePct >= 98`, `logRetentionMonths >= 36`, analog manual SCRAM fallback verification, and air-gapped golden backup SHA-256 digests.
5. **PMMD Dual-Kiosk Transfer & 30d/60d CSIA Patch Gate (`NSPM1`)**: Verifies `>=2` clean air-gapped AV engines, post-use sanitization, disabled wireless/Bluetooth radios, CSAT/50.59 authorization, and documented deterministic compensating measures for legacy unpatchable Class 1E assets.
6. **1h / 4h / 8h US NRC 10 CFR 73.77 Cyber Attack Studio (`NSIN1`)**: Live statutory countdown clocks, NRC Operations Center event logging, SSEP safe-shutdown continuity checks, and dual-control closure.
7. **Dual-Control Separation of Duties (SoD) + Salted-Scrypt 2FA e-Sig**: Creator cannot self-approve (`409 SOD_VIOLATION`); seals **8 offline-verifiable Ed25519 certificates** (`NSFC1`, `NSCD1`, `NSAU1`, `NSPM1`, `NSIN1`, `NSVN1`, `NSWA1`, `NSPR1`) backed by rotating dual-key `/.well-known/jwks.json`.
8. **20-Year (240-Month) AES-256-GCM AAD SGI Vault**: Per-record 256-bit DEK wrapped by rotatable KEK, tamper detection (`422`), NRC/IAEA legal hold (`409`), 20-year retention floor (`409`), and cryptographic shredding (`410`).
9. **Zero-Leakage NRC Resident Inspector & Class 1E Vendor Portal (`/portal`, `NSXP1`)**: Salted-scrypt PIN login, single-facility scoped dossier, external Class 1E vendor submission gate (auto-blocks until CSAT Director approves), and instant invite/JTI revocation (`401`).
10. **Enterprise Integrations & Exports**:
    - 7-View strict-CSP Nuclear Command Studio (`script-src 'self'`, zero `.innerHTML`, zero inline `onclick`) + 1-Line Shadow-DOM Posture Widget (`widget.js`).
    - Dual-secret HMAC-SHA256 webhooks with obfuscated-IP SSRF defense + replay + real-time SSE (`/api/events`).
    - Regulatory Dossier JSON (`nucsecforge.nrc7354-iaea-csp-dossier/v1`), XSS-escaped printable HTML dossier, and raw UTF-8 BOM (`0xEF 0xBB 0xBF`) OWASP formula-safe CSVs.
    - Official Zero-Dependency SDK (`sdk/index.js`) with Express `requireNuclearFacilityCleared` (`200`/`451`/`423`) and `nucSecForgeWebhookMiddleware` (`200`/`401`), plus Official Async CLI (`bin/nucsecforge.js`).

---

## Quickstart

```bash
# Start NucSecForge Command Studio (default http://127.0.0.1:3117)
node src/server.js

# Run complete 60-subtest verification suite
node --test tests/nucsecforge.test.js
```

### Demo Credentials (Seeded Workspace)
- **Nuclear Cyber Security Director (`NUCLEAR_CYBER_DIRECTOR`, ALL regions):** Key `nsf_director_demo_key_2026` | e-Sig PIN `735411`
- **Plant Security & SGI Manager (`PLANT_SECURITY_MANAGER`, ALL regions):** Key `nsf_sec_mgr_demo_key_2026` | e-Sig PIN `737703`
- **Principal Class 1E I&C / CSAT Engineer (`CSAT_IC_ENGINEER`, ALL regions):** Key `nsf_csat_eng_demo_key_2026`
- **US NRC Region I Liaison (`NRC_REGION_LIAISON`, `US_NRC_REGION_I`):** Key `nsf_r1_demo_key_2026`
- **Independent Nuclear Cyber Auditor (`AUDITOR`, Read-Only):** Key `nsf_auditor_demo_key_2026`
- **External NRC Resident Inspector Portal (`/portal`):** Invite `NRC-RESIDENT-2026` | PIN `735419`

### Official CLI Examples

```bash
# Validate US NRC Docket, IAEA PRIS Unit ID & Operating License offline
node bin/nucsecforge.js validate-docket 50-348
node bin/nucsecforge.js validate-pris US-0348
node bin/nucsecforge.js validate-license NPF-42

# CI/CSAT Outage & CDA Operational Gate (exits 0 on PASS, 2 on BLOCKED/FROZEN)
node bin/nucsecforge.js gate fac_us_susquehanna_pwr_01 --url http://127.0.0.1:3117 --api-key nsf_director_demo_key_2026

# Run signed Nuclear Fleet Posture Radar (NSPR1) & verify certificate
node bin/nucsecforge.js radar --force --url http://127.0.0.1:3117 --api-key nsf_director_demo_key_2026
```
