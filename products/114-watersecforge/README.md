# WaterSecForge — US EPA AWIA §2013 / SDWA & EU NIS2 Water Utility SCADA/OT Cybersecurity Studio

> **Self-Hosted Zero-Dependency Node.js 18+ Compliance Platform for Drinking Water & Wastewater Utilities**  
> **OpEx:** ~$0–$5/month (single container) | **Target Pricing:** $49–$169/mo Flat Utility/District SaaS or **$289 Self-Hosted Pro License** (Zero Per-Treatment-Plant, Lift-Station, or PLC Tax)

## Why WaterSecForge?

Over 9,000 US Community Water Systems (serving >3,300 residents) and thousands of EU NIS2/CER water and wastewater utilities face strict statutory cybersecurity obligations:
- **US EPA AWIA Section 2013 (42 U.S.C. §300i-2)**: Mandatory 5-year Risk & Resilience Assessment (RRA) and 6-month Emergency Response Plan (ERP) recertification.
- **US EPA 8-Category Sanitary Survey Cybersecurity Mandate (SDWA §1414)**: State Primacy Agencies audit OT/SCADA inventories, default vendor credentials, direct internet exposure (Oldsmar FL & Aliquippa PA Unitronics PLC attacks), and Significant Deficiencies.
- **Chemical-Dosing PLC Safety Interlocks**: Hardwired max-feed relays for Sodium Hydroxide (NaOH), Chlorine, Fluoride, and Alum dosing systems.
- **24-Hour CISA / EPA / WaterISAC & EU NIS2 Reporting**: Real-time countdown clocks and dual-control closure verification.
- **Statutory Financial Exposure**: Exact `BigInt` USD-cent tracking for Boil-Water Advisories (BWA), **US EPA SDWA $70,117/day civil penalties** (40 CFR Part 19), and **Clean Water Act NPDES $66,712/day penalties**.

Enterprise industrial GRC suites (Dragos Compliance, Claroty, RSA Archer, ServiceNow IRM) charge **$50,000–$250,000+/yr** per utility. **WaterSecForge** delivers the complete compliance gate, cryptographic proof chain, 10-year AES-256-GCM evidence vault, and zero-leakage State Primacy Agency portal in a single zero-dependency Node.js 18+ package.

---

## Core Capabilities

1. **Authoritative Regulatory Validators**:
   - **US EPA 9-Character PWSID Validator** (`FL6521315`, `CA1910067`, `TX1010013` — validates official 2-char State/Territory/Tribal primacy codes and rejects reserved `0000000`).
   - **EPA NPDES & EU Water Facility Permit Validator** (`CA0109991`, `TX0026417`, `EU-WTP-DE-4012`).
   - **AWIA §2013 Population-Tier Classifier**: Automatically classifies `AWIA_TIER_1_LARGE` (>=100k), `AWIA_TIER_2_MEDIUM` (50k–99,999), `AWIA_TIER_3_SMALL` (3,301–49,999), `EXEMPT_VOLUNTARY_SMALL` (<=3,300), and `EU_NIS2_ESSENTIAL_WATER`.
2. **12 Mandatory EPA AWIA §2013, Sanitary Survey & CISA Water Sector Controls** across 6 pillars (`AWIA_RRA_ERP`, `SANITARY_SURVEY`, `CHEM_INTERLOCK`, `MONITOR_PATCH`, `INCIDENT_MANUAL`, `SUPPLY_CHAIN`) with a statutory **Non-Waivable Control Guard** (`403 NON_WAIVABLE_CONTROL` on `EPA-INC-1` & `EPA-INC-2`).
3. **Chemical-Dosing PLC & Water OT Asset Gate (`WSOT1`)**: Enforces zero direct internet exposure, elimination of default vendor credentials, Purdue L3.5 DMZ segmentation, phishing-resistant MFA, hardwired chemical-dosing max-feed safety interlocks, passive Modbus/DNP3/EtherNet-IP monitoring, and 64-hex SHA-256 golden PLC firmware digests.
4. **5-Year AWIA RRA/ERP & EPA 8-Category Sanitary Survey Gate (`WSSV1`)**: Enforces `rraAgeDays <= 1825`, 6-month ERP certification, zero unresolved Significant Deficiencies, `<=30 min` manual chemical/valve island-mode switchover, and air-gapped golden PLC backups.
5. **Integrator Remote Access & CISA KEV Water OT Patch SLA (`WSAC1`)**: Blocks shared TeamViewer/VNC/direct PLC connections, enforces Chief Operator authorization + recorded MFA jump-hosts, and tracks 30-day Critical / 90-day High CISA KEV patch SLAs with documented compensating controls for legacy unpatchable PLCs.
6. **24-Hour CISA / EPA / WaterISAC & EU NIS2 Incident Studio (`WSIN1`)**: Live 24h breach detection, State Primacy 72h update clock, safe potable-water fallback verification, and dual-control closure.
7. **Dual-Control Separation of Duties (SoD) + Salted-Scrypt 2FA e-Sig**: Creator cannot self-approve (`409 SOD_VIOLATION`); seals **8 offline-verifiable Ed25519 certificates** (`WSUT1`, `WSOT1`, `WSSV1`, `WSAC1`, `WSIN1`, `WSVN1`, `WSWA1`, `WSPR1`) with dual-key rotating `/.well-known/jwks.json`.
8. **10-Year (120-Month) AES-256-GCM AAD Evidence Vault**: Envelope encryption (per-document 256-bit DEK wrapped by rotatable KEK), ciphertext tamper detection (`422`), EPA legal hold (`409`), 10-year retention floor (`409`), and cryptographic shredding (`410`).
9. **Zero-Leakage State Primacy Agency / SCADA Integrator Portal (`/portal`, `WSXP1`)**: Salted-scrypt PIN login, scoped single-utility dossier, integrator submission gate, and instant JTI token revocation (`401`).
10. **Enterprise Integrations & Exports**:
    - 7-View strict-CSP Command Studio (`script-src 'self'`, zero `.innerHTML`, zero inline `onclick`) + 1-Line Shadow-DOM Posture Widget (`widget.js`).
    - Dual-secret HMAC-SHA256 webhooks with protocol-first & obfuscated-IP SSRF defense + delivery replay + real-time SSE (`/api/events`).
    - EPA Sanitary Survey JSON Dossier, XSS-safe printable A4 HTML dossier, and raw UTF-8 BOM (`0xEF 0xBB 0xBF`) OWASP formula-safe CSVs.
    - Official Zero-Dependency SDK (`sdk/index.js`) with Express `requireWaterUtilityCleared` (`200`/`451`/`423`) and `waterSecForgeWebhookMiddleware` (`200`/`401`), plus Official Async CLI (`bin/watersecforge.js`).

---

## Quickstart

```bash
# Start WaterSecForge Command Studio (default http://127.0.0.1:3114)
node src/server.js

# Run complete 60-subtest verification suite
node --test tests/watersecforge.test.js
```

### Demo Credentials (Seeded Workspace)
- **Utility CISO (`UTILITY_CISO`, ALL regions):** Key `wsf_ciso_demo_key_2026` | e-Sig PIN `201301`
- **Water SCADA Director (`WATER_SCADA_DIRECTOR`, ALL regions):** Key `wsf_director_demo_key_2026` | e-Sig PIN `300203`
- **Plant OT Engineer (`WATER_OT_ENGINEER`, ALL regions):** Key `wsf_ot_eng_demo_key_2026`
- **EPA Region 4 Primacy Liaison (`PRIMACY_REGION_LIAISON`, `EPA_REGION_4_SOUTHEAST`):** Key `wsf_epa_r4_demo_key_2026`
- **Independent Auditor (`AUDITOR`, Read-Only):** Key `wsf_auditor_demo_key_2026`
- **External State Primacy Portal (`/portal`):** Invite `EPA-FL-2026` | PIN `652131`

### Official CLI Examples

```bash
# Validate EPA PWSID and NPDES Permit ID offline
node bin/watersecforge.js validate-pwsid FL6521315
node bin/watersecforge.js validate-npdes CA0109991

# CI/CD SCADA Change Gate (exits 0 on PASS, 2 on BLOCKED/FROZEN)
node bin/watersecforge.js gate util_tampa_wtp_01 --url http://127.0.0.1:3114 --api-key wsf_ciso_demo_key_2026

# Run signed Utility Posture Radar (WSPR1) & verify certificate
node bin/watersecforge.js radar --url http://127.0.0.1:3114 --api-key wsf_ciso_demo_key_2026
```
