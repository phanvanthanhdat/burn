# ChemSecForge — DHS CISA CFATS, EPA RMP & IEC 61511 SIS Chemical Plant Cybersecurity Studio

> **Self-Hosted Zero-Dependency Node.js 18+ Compliance Platform for Chemical, Petrochemical, Refinery & Hazmat Facilities**  
> **OpEx:** ~$0–$5/month (single container) | **Target Pricing:** $49–$169/mo Flat Plant/Complex SaaS or **$289 Self-Hosted Pro License** (Zero Per-Reactor, SIS-PLC, or Chemical-of-Interest Tax)

## Why ChemSecForge?

Chemical complexes, refineries, ammonia/fertilizer plants, and chlor-alkali facilities face life-safety cyber mandates where a compromised Safety PLC (the **TRITON/TRISIS** attack pattern) can disable Emergency Shutdown (ESD) systems during a runaway exothermic reaction:
- **DHS CISA CFATS (6 CFR Part 27 — RBPS 8 & RBPS 12)**: Risk-Based Performance Standards for Critical Cyber Systems (SSP) and Personnel Surety (TSDB vetting) across Tier 1–4 chemical facilities.
- **US EPA Risk Management Plan (RMP — 40 CFR Part 68) & OSHA PSM (29 CFR 1910.119)**: Mandatory 5-year Process Hazard Analysis (PHA) revalidation, Management of Change (MOC), Pre-Startup Safety Review (PSSR), and hardwired Emergency Shutdown (ESD) safe-state drills.
- **IEC 61511 Safety Instrumented Systems (SIS) & Anti-TRITON Key-Switch Gate**: Enforces physical/logical air-gap between Basic Process Control Systems (BPCS/DCS) and Safety PLCs, plus physical hardware key-switch verification in `RUN` mode (blocking `PROGRAM`/`REMOTE` ladder-logic tampering).
- **15-Minute NRC/EPA CERCLA-EPCRA & 24-Hour DHS CISA CFATS Incident Studio**: Dual statutory countdown timers for toxic releases/ESD trips (15 min) and cyber incidents (24 hours).
- **Statutory Financial Exposure**: Exact `BigInt` USD-cent calculation covering unplanned reactor/plant shutdown loss, **US EPA Clean Air Act §113(d) RMP civil penalties ($59,114/day)**, and **DHS CFATS 6 CFR §27.300 civil penalties ($44,539/day)**.

Legacy industrial GRC add-ons (Honeywell, Emerson, Dragos GRC, RSA Archer) cost **$50,000–$260,000+/yr** per complex. **ChemSecForge** delivers the complete compliance gate, cryptographic proof chain, 10-year AES-256-GCM CVI vault, and zero-leakage DHS/EPA inspector portal in one zero-dependency Node.js 18+ package.

---

## Core Capabilities

1. **Authoritative Chemical & Regulatory Validators**:
   - **US EPA 12-Digit RMP Facility ID & EU Seveso III Validator** (`1000-0048-2915`, `EU-SEV-DE-4012` — enforces `1000` RMP prefix and rejects reserved all-zero serials).
   - **Weighted Mod-10 CAS Registry Number Validator** (`7664-41-7` Anhydrous Ammonia, `7782-50-5` Chlorine, `75-21-8` Ethylene Oxide, `75-44-5` Phosgene, `7664-39-3` HF — verifies exact official weighted Mod-10 check digit).
   - **CFATS Tier 1–4 & EU Seveso III Upper/Lower Classifier**: Derives statutory tier and required regimes from COI Screening Threshold Quantity (STQ) ratios.
2. **12 Mandatory CFATS RBPS 8/12, EPA RMP & IEC 61511 Controls** across 6 pillars (`CFATS_RBPS`, `SIS_AIRGAP`, `RMP_PHA_PSM`, `MONITOR_PATCH`, `INCIDENT_ESD`, `SUPPLY_CHAIN`) with a **Non-Waivable Statutory Control Guard** (`403 NON_WAIVABLE_CONTROL` on `CHEM-INC-1` & `CHEM-INC-2`).
3. **IEC 61511 Safety PLC & BPCS/SIS Air-Gap Gate (`CSIS1`)**: Blocks shared BPCS/SIS engineering workstations, unlocked `PROGRAM`/`REMOTE` Safety PLC key-switches, direct internet exposure, missing unidirectional data diodes/DMZ, inactive passive TriStation/OPC-UA/Modbus DPI, and malformed 64-hex golden firmware digests.
4. **5-Year EPA RMP Cyber-PHA, CFATS SSP & Hardwired ESD Gate (`CSPH1`)**: Enforces `rmpPhaAgeDays <= 1825`, current RBPS 12 Personnel Surety vetting, zero unresolved high-risk LOPA findings, `<=60s` hardwired ESD safe-state actuation, and air-gapped golden SIS backups.
5. **SIS MOC Maintenance Windows & CISA KEV OT Patch SLAs (`CSMC1`)**: Blocks remote SIS key-switch bypass attempts, enforces Process Safety Manager & MOC ticket approval, and tracks 30-day Critical / 90-day High CISA KEV patch SLAs with documented compensating controls for legacy unpatchable Safety PLCs.
6. **15-Minute NRC/EPA & 24-Hour DHS CISA CFATS Incident Studio (`CSIN1`)**: Live 15-minute NRC toxic release/ESD trip clock + 24-hour CISA CFATS clock, hardwired ESD safe-state verification, and dual-control closure.
7. **Dual-Control Separation of Duties (SoD) + Salted-Scrypt 2FA e-Sig**: Creator cannot self-approve (`409 SOD_VIOLATION`); seals **8 offline-verifiable Ed25519 certificates** (`CSFC1`, `CSIS1`, `CSPH1`, `CSMC1`, `CSIN1`, `CSVN1`, `CSWA1`, `CSPR1`) with rotating dual-key `/.well-known/jwks.json`.
8. **10-Year (120-Month) AES-256-GCM AAD CVI Evidence Vault**: Per-document 256-bit DEK wrapped by rotatable KEK, `cviProtected` tagging, ciphertext tamper detection (`422`), DHS/EPA/CSB legal hold (`409`), 10-year retention floor (`409`), and cryptographic shredding (`410`).
9. **Zero-Leakage DHS/EPA Inspector & SIS Vendor Portal (`/portal`, `CSXP1`)**: Salted-scrypt PIN login, single-facility scoped dossier, vendor attestation gate (auto-blocks until Plant CISO approves), and instant JTI revocation (`401`).
10. **Enterprise Integrations & Exports**:
    - 7-View strict-CSP Command Studio (`script-src 'self'`, zero `.innerHTML`, zero inline `onclick`) + 1-Line Shadow-DOM Posture Widget (`widget.js`).
    - Dual-secret HMAC-SHA256 webhooks with obfuscated-IP SSRF defense + replay + real-time SSE (`/api/events`).
    - CFATS/RMP Dossier JSON, XSS-escaped printable HTML dossier, and raw UTF-8 BOM (`0xEF 0xBB 0xBF`) OWASP formula-safe CSVs.
    - Official Zero-Dependency SDK (`sdk/index.js`) with Express `requireChemFacilityCleared` (`200`/`451`/`423`) and `chemSecForgeWebhookMiddleware` (`200`/`401`), plus Official Async CLI (`bin/chemsecforge.js`).

---

## Quickstart

```bash
# Start ChemSecForge Command Studio (default http://127.0.0.1:3115)
node src/server.js

# Run complete 60-subtest verification suite
node --test tests/chemsecforge.test.js
```

### Demo Credentials (Seeded Workspace)
- **Plant CISO (`PLANT_CISO`, ALL regions):** Key `csf_ciso_demo_key_2026` | e-Sig PIN `615111`
- **Process Safety Director (`PROCESS_SAFETY_DIRECTOR`, ALL regions):** Key `csf_psm_dir_demo_key_2026` | e-Sig PIN `272303`
- **SIS / DCS OT Engineer (`SIS_OT_ENGINEER`, ALL regions):** Key `csf_sis_eng_demo_key_2026`
- **Gulf Coast Regional Liaison (`REGIONAL_COMPLIANCE_LIAISON`, `US_DHS_CFATS_GULF_COAST`):** Key `csf_gulf_demo_key_2026`
- **Independent Auditor (`AUDITOR`, Read-Only):** Key `csf_auditor_demo_key_2026`
- **External DHS/EPA Portal (`/portal`):** Invite `DHS-GC-2026` | PIN `615119`

### Official CLI Examples

```bash
# Validate US EPA 12-digit RMP ID and weighted Mod-10 CAS Registry Number offline
node bin/chemsecforge.js validate-rmp 1000-0048-2915
node bin/chemsecforge.js validate-cas 7664-41-7

# CI/CD SIS Change Gate (exits 0 on PASS, 2 on BLOCKED/FROZEN)
node bin/chemsecforge.js gate fac_baytown_ethylene_01 --url http://127.0.0.1:3115 --api-key csf_ciso_demo_key_2026

# Run signed Complex Posture Radar (CSPR1) & verify certificate
node bin/chemsecforge.js radar --url http://127.0.0.1:3115 --api-key csf_ciso_demo_key_2026
```
