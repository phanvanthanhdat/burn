# RailSecForge — Self-Hosted CENELEC TS 50701 / EN 50701 & IEC 62443-4-2 Railway OT Cybersecurity Compliance Studio

**Commercial-Grade, Zero-Dependency Node.js 18+ Railway Signalling, ETCS/CBTC Rolling-Stock & Wayside OT Cyber Resilience, Zone-Conduit SL-T/SL-A Scorer, ISA Release Gate & Notified Body / AsBo / ISA Portal**

---

## Commercial Positioning & Pricing

- **Target Market**: Rail Rolling-Stock OEMs, ETCS/CBTC Signalling Integrators, Metro & High-Speed Rail Operators, Wayside Infrastructure Managers (IMs), and Railway Cybersecurity Assessors complying with **CENELEC TS 50701 / EN 50701**, **IEC 62443-4-2 / 4-1**, **EN 50159 Category 3**, **EN 50129 Safety-Cybersecurity Independence**, **ERA CSM-RA (EU 402/2013)**, and **EU NIS2 Directive (2022/2555)** Essential Rail Transport obligations.
- **Incumbents Replaced**: Polarion Rail, Siemens Teamcenter Rail Compliance, bespoke ISA consultancy spreadsheets, and legacy GRC suites ($40,000–$220,000+/yr).
- **Monetization**:
  - **Managed Corridor/Fleet SaaS**: `$49–$169/mo` flat pricing (zero per-trainset, per-interlocking, or per-zone tax).
  - **Self-Hosted Pro License**: `$289` one-time commercial license for air-gapped OCC, depot, and signalling engineering enclaves.
- **Operating Cost (OpEx)**: `$0–$5/mo` (single zero-dependency Node.js 18+ process using native `node:crypto`, `node:http`, `node:fs`).

---

## Key Capabilities

1. **Authentic Railway Identifiers & CENELEC TS 50701 SuC Classifier**:
   - Deterministic **UIC 438 / ERA TSI OPE 12-Digit European Vehicle Number (EVN) Luhn Checksum Validator** (`validateUicEvn`, e.g., `93 80 4080 012-1`, `91 80 6193 001-5`) and **ERA RINF Corridor / Line-Section Validator** (`validateRinfCorridor`, e.g., `DE-HSL-2650`, `CH-GBT-0057`).
   - Automatic classification across 6 railway domains (`ETCS_L2_L3_SIGNALLING`, `CBTC_METRO_GOA4`, `HIGH_SPEED_ROLLING_STOCK`, `WAYSIDE_INTERLOCKING_EULYNX`, `OCC_SCADA_TRACTION_POWER`, `PASSENGER_INFO_TICKETING`), enforcing SIL 0–4 to SL-T 1–4 escalation, EN 50159 Cat. 3 open-network rules, NIS2 Essential Rail reporting, and TEN-T interoperability regimes.
   - Pre-generates 12 mandatory **CENELEC TS 50701** controls across 5 lifecycle pillars (`RISK_SUC`, `ZONE_CONDUIT`, `SAFETY_INDEP`, `DETECT_RESPOND`, `MAINTAIN_DECOM`).
2. **IEC 62443-4-2 Zone & Conduit SL-T vs SL-A Scorer**:
   - Enforces Achieved Security Level (`SL-A >= SL-T`), 7 Foundational Requirements (`FR1–FR7`), **EN 50159 Category 3** cryptographic protection on open GSM-R/FRMCS/CBTC wireless conduits, unidirectional hardware data diodes between SIL 3/4 vital zones and non-vital IT, physical wayside cabinet tamper hardening, 64-hex SHA-256 firmware baselines, and strict **Separation of Duties (SoD)** on ISA approvals.
3. **ETCS / CBTC V-Model ISA Release Gate**:
   - Governs `CONCEPT_SUC_DEF` → `SYSTEM_DESIGN_SRS` → `LAB_FAT_SIL_TEST` → `TRACKSIDE_SAT_COMMISSIONING` → `ISA_SECURITY_CASE_SIGN_OFF` with zero-critical-finding gate, EN 50129 safety-cybersecurity independence proof, EN 50159 replay/spoofing verification, and signed golden rollback verification.
4. **Depot/Wayside Maintenance Interlocks & Rail OT Patch SLAs**:
   - Enforces OCC / Signalling Duty Manager authorization, train-stabled / track-possession safety interlock isolation, physical maintenance key switches, and 30-day Critical / 90-day High OT patch SLAs with controlled track-possession deferral (`DEFERRED_POSSESSION_WINDOW`).
5. **24-Hour NIS2 Rail CSIRT & 72-Hour ERA/NSA Incident Studio**:
   - Real-time countdown clocks for `ETCS_RBC_COMMS_JAMMING`, `CBTC_WIFI_SPOOFING`, `INTERLOCKING_PLC_ANOMALY`, `DEPOT_USB_MALWARE`, `OCC_SCADA_RANSOMWARE`, and `PASSENGER_PIS_DEFACEMENT`, plus mandatory degraded-mode safe fallback tracking.
6. **Exact BigInt EUR-Cent Rail Exposure Calculator**:
   - Zero floating-point error (`BigInt` EUR cents) combining line-closure franchise delay penalties, **NIS2 Art. 34(4)** Essential Entity administrative fine exposure (capped at `€10,000,000.00`), and ERA/NSA safety-certificate suspension impact.
7. **Cryptographic Trust, 15-Year ISA Vault & Zero-Leakage NoBo/AsBo/ISA Portal**:
   - **8 Offline Ed25519 Certificates** (`RSUC1`, `RSZC1`, `RSIS1`, `RSRM1`, `RSIN1`, `RSOE1`, `RSWA1`, `RSPR1`) with dual-key JWKS rotation (`/.well-known/jwks.json`).
   - **Non-Waivable Statutory Guard**: Blocks dispensation waivers for `TS50701-SI-1` (EN 50129 safety-cyber independence) and `TS50701-DR-3` (24h NIS2 CSIRT notification).
   - **15-Year (180-Month) AES-256-GCM ISA Security Case Vault** with KEK rotation, AAD tamper detection, ERA/NSA legal holds, and retention-locked cryptographic shredding.
   - **Zero-Leakage External Portal (`/portal`, `RSXP1`)**, strict CSP (`script-src 'self'`, zero `.innerHTML`), UTF-8 BOM + OWASP formula-safe CSV exports, XSS-safe A4 HTML ISA Security Case Dossier, Dual-Secret HMAC-SHA256 Webhooks with hardened SSRF defense, Official SDK + Express middlewares (`200`/`451`/`423`/`401`), and Async CLI.

---

## Quick Start

```bash
# Start RailSecForge Studio on http://127.0.0.1:3112
npm start

# Run the 60-subtest verification suite
npm test
```

### Demo Credentials (Seeded)
- **Rail CISO**: `X-API-Key: rsf_ciso_demo_key_2026` | e-Sig PIN: `507011`
- **Admin**: `X-API-Key: rsf_admin_demo_key_2026` | e-Sig PIN: `624432`
- **Signalling Security Lead**: `X-API-Key: rsf_sig_lead_demo_key_2026` | e-Sig PIN: `501593`
- **Wayside OT Engineer**: `X-API-Key: rsf_ot_eng_demo_key_2026`
- **TUV SUD ISA Liaison (TUV_SUD-Scoped)**: `X-API-Key: rsf_tuv_liaison_demo_key_2026`
- **ERA/NSA Auditor (Read-Only)**: `X-API-Key: rsf_auditor_demo_key_2026`
- **External ISA / NoBo Portal (`/portal`)**: Invite Code `TUV-ISA-2026` | PIN `807014`

### CLI Examples

```bash
node bin/railsecforge.js validate-evn "93 80 4080 012-1"
node bin/railsecforge.js validate-rinf DE-HSL-2650
node bin/railsecforge.js gate suc_rhine_etcs_l2 --api-key rsf_ciso_demo_key_2026
node bin/railsecforge.js radar --api-key rsf_ciso_demo_key_2026
```
