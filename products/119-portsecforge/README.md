# PortSecForge — USCG MTSA 33 CFR Part 101 Subpart F, MARSEC Directive 105-4 & EU NIS2 Maritime Port Cybersecurity Studio

> **Self-Hosted Zero-Dependency Node.js 18+ Compliance Platform for Container Terminals, Maritime Port Authorities, Bulk/LNG Marine Terminals, Offshore Supply Bases & STS Crane/TOS Integrators**  
> **OpEx:** ~$0–$5/month (single container) | **Target Pricing:** $49–$169/mo Flat Terminal/Port SaaS or **$289 Self-Hosted Pro License** (Zero Per-Berth, Crane, PLC, or TEU Tax)

## Why PortSecForge?

Maritime ports and container terminals are under urgent, legally binding cybersecurity mandates with severe daily enforcement and berth-halt costs:
- **USCG MTSA Final Rule (33 CFR Part 101 Subpart F, effective July 2025)**: Mandates a designated **Cybersecurity Officer (CySO)**, **Facility Cybersecurity Plan (CSP)**, IT/OT segmentation, phishing-resistant MFA, 14-day CISA KEV patching, air-gapped immutable backups, semi-annual cyber drills, annual assessments, and immediate National Response Center (NRC) cyber incident reporting — backed by **46 U.S.C. §70119 civil penalties (~$41,812/day per violation)** and Captain of the Port (COTP) berth suspension orders.
- **USCG MARSEC Directive 105-4 & Executive Order 14116 (STS Crane Cybersecurity)**: Requires container terminals operating PRC/restricted-OEM Ship-to-Shore (STS) and RTG cranes to disable external/cellular OEM modems, air-gap unsupervised remote crane access, rotate default vendor credentials, and verify signed PLC firmware digests.
- **EU NIS2 Essential Maritime Port Directive & ISPS Code (SOLAS Ch. XI-2)**: Mandates 24-hour CSIRT early warning, 72-hour forensic assessment, supply-chain SBOM oversight, and statutory penalties up to EUR 10M / 2% global turnover.

Enterprise maritime GRC platforms and consulting bundles charge **$50,000–$280,000+/yr**. **PortSecForge** ships the complete terminal compliance gate, cryptographic proof chain, 10-year AES-256-GCM Sensitive Security Information (SSI) vault, and zero-leakage USCG COTP / Crane-OEM portal in a single zero-dependency Node.js 18+ package.

---

## Core Capabilities

1. **Authoritative Maritime Port & Container Validators**:
   - **UNECE UN/LOCODE Validator** (`USLAX`, `NLRTM`, `SGSIN`, `USSAV` — validates ISO 3166-1 maritime country prefix + 3-char port location code and rejects reserved/invalid codes).
   - **USCG-FSP / MISLE / IMO GISIS / EU-PORT Facility ID Validator** (`USCG-FSP-048219`, `MISLE-7891234`, `GISIS-NLRTM-0014`, `EU-PORT-DE-0201`).
   - **ISO 6346 Shipping Container BIC Check-Digit Validator** (`CSQU3054383`, `MSKU9070323` — exact powers-of-2 weighted Mod-11 check-digit verification for Terminal Operating System gate integrity).
   - **Port Terminal Tier Classifier & Exact `BigInt` USD-Cent Exposure Modeling** (Berth Congestion/Demurrage Loss + 46 U.S.C. §70119 USCG Civil Penalty + EU NIS2 Statutory Floor).
2. **12 Mandatory USCG MTSA / MARSEC 105-4 / EU NIS2 Controls** across 6 pillars with a **Non-Waivable Statutory Control Guard** (`403 NON_WAIVABLE_STATUTORY_CONTROL` on `PORT-CRANE-1` & `PORT-INC-1`).
3. **STS Crane, RTG, Gate OCR & TOS OT Asset Gate (`PSAS1`)**: Enforces MARSEC Directive 105-4 modem disablement, air-gapped remote OEM access, IT/OT DMZ segmentation, phishing-resistant MFA, default credential removal, hardwired E-Stop isolation, and 64-hex SHA-256 signed firmware digests.
4. **33 CFR §101.650 Assessment & Semi-Annual Cyber Drill Gate (`PSAU1`)**: Enforces named CySO, current IT/OT diagram, 14-day KEV SLA, verified immutable offline backups, <=180-day semi-annual drill cadence, zero open critical COTP findings, and golden TOS recovery SHA-256.
5. **TOS/Crane Change Windows & 14-Day CISA KEV Patch SLA Gate (`PSCH1`)**: Enforces CySO authorization, CAB tickets, recorded MFA jump hosts, verified PLC rollback plans, 14-day KEV SLA (or documented compensating controls), and ISO 6346 gate test container validation.
6. **Immediate NRC / 24h CISA CIRCIA & EU NIS2 Port Cyber Incident Studio (`PSIN1`)**: Live 4h NRC immediate / 24h CISA-NIS2 / 72h forensic countdown clocks, MARSEC level tracking, and dual-control closure requiring verified NRC notification.
7. **Dual-Control Separation of Duties (SoD) + Salted-Scrypt 2FA e-Sig**: Creator cannot self-approve (`409 SOD_VIOLATION`); seals **8 offline-verifiable Ed25519 certificates** (`PSTM1`, `PSAS1`, `PSAU1`, `PSCH1`, `PSIN1`, `PSVN1`, `PSWA1`, `PSPR1`) backed by rotating dual-key `/.well-known/jwks.json`.
8. **10-Year (120-Month) AES-256-GCM AAD SSI Regulatory Vault**: Per-document 256-bit DEK wrapped by rotatable KEK, tamper detection (`422`), USCG COTP legal hold (`409`), 10-year retention floor (`409`), and cryptographic shredding (`410`).
9. **Zero-Leakage USCG COTP & Crane-OEM Portal (`/portal`, `PSXP1`)**: Salted-scrypt PIN login, single-terminal scoped dossier, external Crane/TOS OEM SBOM submission gate (auto-blocks terminal gate until Port CySO dual-control approves), and instant invite/JTI revocation (`401`).
10. **Enterprise Integrations & Exports**:
    - 7-View strict-CSP Command Studio (`script-src 'self'`, zero `.innerHTML`, zero inline `onclick`) + 1-Line Shadow-DOM Posture Widget (`widget.js`).
    - Dual-secret HMAC-SHA256 webhooks with obfuscated-IP SSRF defense + replay + real-time SSE (`/api/events`).
    - Regulatory Dossier JSON (`portsecforge.mtsa-marsec-nis2-dossier/v1`), XSS-escaped printable A4 HTML dossier, and raw UTF-8 BOM (`0xEF 0xBB 0xBF`) OWASP formula-safe CSVs.
    - Official Zero-Dependency SDK (`sdk/index.js`) with Express `requirePortTerminalCleared` (`200`/`451`/`423`) and `portSecForgeWebhookMiddleware` (`200`/`401`), plus Official Async CLI (`bin/portsecforge.js`).

---

## Quickstart

```bash
# Start PortSecForge Command Studio (default http://127.0.0.1:3119)
node src/server.js

# Run complete 60-subtest verification suite
node --test tests/portsecforge.test.js
```

### Demo Credentials (Seeded Workspace)
- **Port Cybersecurity Officer (`PORT_CYSO`, ALL regions):** Key `psf_cyso_demo_key_2026` | e-Sig PIN `331901`
- **Terminal OT Director (`TERMINAL_OT_DIRECTOR`, ALL regions):** Key `psf_otdir_demo_key_2026` | e-Sig PIN `681902`
- **Principal Crane & TOS Engineer (`CRANE_TOS_ENGINEER`, ALL regions):** Key `psf_eng_demo_key_2026`
- **Pacific MTSA Liaison (`REGIONAL_PORT_LIAISON`, `USCG_MTSA_PACIFIC`):** Key `psf_uscg_demo_key_2026`
- **Independent Maritime Auditor (`AUDITOR`, Read-Only):** Key `psf_auditor_demo_key_2026`
- **External USCG COTP Inspector Portal (`/portal`):** Invite `COTP-USLAX-2026` | PIN `331909`
- **External Crane/TOS OEM Portal (`/portal`):** Invite `OEM-CRANE-2026` | PIN `441908`

### Official CLI Examples

```bash
# Validate UN/LOCODE, USCG-FSP/GISIS Facility ID & ISO 6346 Container BIC offline
node bin/portsecforge.js validate-locode USLAX
node bin/portsecforge.js validate-facility USCG-FSP-048219
node bin/portsecforge.js validate-container CSQU3054383

# CI/OT Berth Compliance Gate (exits 0 on PASS, 2 on BLOCKED/FROZEN)
node bin/portsecforge.js gate term_uslax_pier400 --url http://127.0.0.1:3119 --api-key psf_cyso_demo_key_2026

# Run signed Port Posture Radar (PSPR1) & verify certificate
node bin/portsecforge.js radar --url http://127.0.0.1:3119 --api-key psf_cyso_demo_key_2026
```
