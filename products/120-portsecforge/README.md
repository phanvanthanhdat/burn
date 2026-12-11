# PortSecForge — USCG MTSA 33 CFR Part 101 Subpart F, MARSEC Directive 105-4 & IMO ISPS Maritime Port Cybersecurity Studio

> **Self-Hosted Zero-Dependency Node.js 18+ Compliance Platform for Commercial Seaports, Container & LNG Marine Terminals, Ferry/Cruise Facilities, and Automated STS/RTG Crane & TOS Integrators**  
> **OpEx:** ~$0–$5/month (single container) | **Target Pricing:** $49–$169/mo Flat Terminal/Port SaaS or **$289 Self-Hosted Pro License** (Zero Per-Berth, STS-Crane, or TOS-Node Tax)

## Why PortSecForge?

Commercial seaports and marine terminals face binding maritime cybersecurity enforcement across the US, EU, and global shipping corridors:
- **USCG MTSA Maritime Cybersecurity Final Rule (33 CFR Part 101 Subpart F, effective 2025–2027)**: Mandates a designated 24/7 Cybersecurity Officer (**CySO**), USCG-approved Cybersecurity Plan (**CSP**), phishing-resistant MFA, IT/OT segmentation between Terminal Operating Systems (**TOS**) and yard/crane OT, biannual cyber drills, and immediate cyber incident reporting to the USCG National Response Center (**NRC**).
- **USCG MARSEC Directive 105-4 (Foreign-Manufactured STS Cranes)**: Enforces physical removal/isolation of cellular/5G telemetry modems on foreign-manufactured Ship-to-Shore (**STS**) and RTG cranes, disabled persistent OEM remote access, locked PLC RUN key-switches, and verified SHA-256 golden firmware baselines.
- **46 U.S.C. §70119 Civil Penalties & COTP Berth Shutdowns**: Non-compliance triggers `$111,031/day` MTSA statutory civil penalties plus Captain of the Port (**COTP**) operational freezes costing `$185,000–$2M+/day` in container vessel demurrage.
- **IMO ISPS Code & EU NIS2 Essential Maritime Infrastructure**: Enforces 24h Maritime CSIRT incident clocks and 10-year 49 CFR Part 1520 Sensitive Security Information (**SSI**) evidence retention.

Legacy maritime port GRC suites cost **$45,000–$250,000+/yr**. **PortSecForge** delivers the complete self-hosted compliance engine, Ed25519 cryptographic proof chain, 10-year AES-256-GCM SSI vault, and zero-leakage USCG COTP Inspector portal in a single zero-dependency Node.js 18+ package.

---

## Core Capabilities

1. **Authoritative Maritime Port Validators**:
   - **UN/LOCODE Validator** (`USLAX`, `USSAV`, `NLRTM`, `DEHAM`, `SGSIN`, `VNSGN`, `VNHPH`).
   - **IMO GISIS Port Facility Number Validator** (`USLAX-0001`, `NLRTM-0042`, `VNSGN-0007` — rejects `0000` sequences).
   - **USCG MTSA FSP / MISLE / ISPS / NIS2 Port ID Validator** (`MTSA-FSP-2026-0400`, `USCG-COTP-LA-04281`, `ISPS-PF-NLRTM-0014`, `NIS2-PORT-NL-0042`).
   - **Exact `BigInt` Financial Exposure Engine**: Models Berth Shutdown Vessel Demurrage + 46 U.S.C. §70119 `$111,031/day` MTSA Civil Penalties + Overdue USCG NRC Surcharges + EU NIS2 Essential Maritime Reserve.
2. **12 Mandatory MTSA / MARSEC 105-4 / ISPS Controls** across 6 pillars with a **Non-Waivable Statutory Control Guard** (`403 NON_WAIVABLE_STATUTORY_CONTROL` on `PORT-INC-1` & `PORT-INC-2`).
3. **STS/RTG Crane & TOS OT Asset Isolation Gate (`PTOT1`)**: Enforces MARSEC Directive 105-4 cellular-modem isolation, disabled persistent OEM remote access, OT VLAN segmentation, MFA, PLC RUN key-switch lock, USB port lock, and 64-hex SHA-256 firmware digests.
4. **MTSA CSP / MARSEC 105-4 / Biannual Drill Audit Gate (`PTAU1`)**: Enforces `unmanagedCraneModems === 0`, `mfaCoveragePct === 100`, `otAssetInventoryCoveragePct >= 98`, `logRetentionMonths >= 24`, manual berth/gate fallback verification, and offline golden backup SHA-256 digests.
5. **Crane OEM Remote-Access Session & CISA KEV OT Patch Gate (`PTRM1`)**: Enforces `>=2` clean kiosk AV engines, tested kill-switch, live CySO escort, 1–8h session time-boxing, 64-hex payload digest, and 30d KEV / 60d Critical patch SLAs with legacy PLC compensating controls.
6. **Immediate USCG NRC (1h) / EU NIS2 (24h) / CISA (72h) Port Incident Studio (`PTIN1`)**: Live statutory countdowns, NRC report number logging, COTP safe berth/crane emergency-stop verification, and dual-control closure.
7. **Dual-Control SoD + Salted-Scrypt 2FA e-Sig**: Creator cannot self-approve (`409 SOD_VIOLATION`); seals **8 offline-verifiable Ed25519 certificates** (`PTPF1`, `PTOT1`, `PTAU1`, `PTRM1`, `PTIN1`, `PTVN1`, `PTWA1`, `PTPR1`) backed by rotating dual-key `/.well-known/jwks.json`.
8. **10-Year (120-Month) AES-256-GCM AAD SSI Vault**: Per-record 256-bit DEK wrapped by rotatable KEK, tamper detection (`422`), COTP legal hold (`409`), 10-year retention floor (`409`), and cryptographic shredding (`410`).
9. **Zero-Leakage USCG COTP Inspector & Crane OEM Portal (`/portal`, `PTXP1`)**: Salted-scrypt PIN login, single-terminal scoped dossier, external Crane OEM attestation submission (pauses gate until Port CySO approves), and instant JTI/invite revocation (`401`).
10. **Enterprise Integrations & Exports**:
    - 7-View strict-CSP Command Studio (`script-src 'self'`, zero `.innerHTML`, zero inline handlers) + 1-Line Shadow-DOM Posture Widget (`widget.js`).
    - Dual-secret HMAC-SHA256 webhooks with raw-authority obfuscated-IP SSRF defense + replay + live SSE (`/api/events`).
    - Regulatory Dossier JSON (`portsecforge.mtsa-isps-csp-dossier/v1`), XSS-escaped printable HTML dossier, and raw UTF-8 BOM (`0xEF 0xBB 0xBF`) OWASP formula-safe CSVs.
    - Official Zero-Dependency SDK (`sdk/index.js`) with Express `requirePortTerminalCleared` (`200`/`451`/`423`) & `portSecForgeWebhookMiddleware` (`200`/`401`), plus Official Async CLI (`bin/portsecforge.js`).

---

## Quickstart

```bash
# Start PortSecForge Command Studio (default http://127.0.0.1:3120)
node src/server.js

# Run complete 60-subtest verification suite
node --test tests/portsecforge.test.js
```

### Demo Credentials (Seeded Workspace)
- **Port CySO Director (`PORT_CYSO_DIRECTOR`, ALL regions):** Key `psf_cyso_demo_key_2026` | e-Sig PIN `105411`
- **Facility Security Officer (`FACILITY_SECURITY_OFFICER`, ALL regions):** Key `psf_fso_demo_key_2026` | e-Sig PIN `101650`
- **Principal Crane & TOS OT Engineer (`CRANE_TOS_OT_ENGINEER`, ALL regions):** Key `psf_ot_eng_demo_key_2026`
- **USCG Pacific Area Liaison (`COTP_REGIONAL_LIAISON`, `USCG_PACIFIC_AREA`):** Key `psf_pac_demo_key_2026`
- **Independent MTSA / ISPS Auditor (`AUDITOR`, Read-Only):** Key `psf_auditor_demo_key_2026`
- **External USCG COTP Inspector Portal (`/portal`):** Invite `USCG-COTP-2026` | PIN `105419`
