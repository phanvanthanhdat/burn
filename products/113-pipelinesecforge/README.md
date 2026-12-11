# PipeSecForge — Self-Hosted TSA SD Pipeline-2021-02E & API 1164 Oil, Gas & LNG Pipeline SCADA / OT Cybersecurity Compliance Studio

**Commercial-Grade, Zero-Dependency Node.js 18+ Pipeline SCADA / OT Cyber Resilience, Critical Cyber Systems (CCS) Segmentation & ACP Gate, Rolling CAP 1/3 Audit & CCRP Island-Mode Drill Studio, 24h CISA Incident Console & Zero-Leakage TSA Inspector / SCADA Vendor Portal**

---

## Commercial Positioning & Pricing

- **Target Market**: US & Global Crude/Refined Hazardous Liquid, Interstate Natural Gas & LNG Pipeline Operators, Midstream Gathering/Compressor Station Operators, Local Distribution Companies (LDCs), and Pipeline SCADA Integrators complying with **TSA Security Directive Pipeline-2021-02E**, **TSA Proposed Rule 49 CFR Part 1586**, **TSA SD Pipeline-2021-01D (24h CISA Reporting)**, **API Standard 1164 (3rd Edition)**, and **PHMSA 49 CFR Parts 192 / 193 / 195 Control Room Management**.
- **Incumbents Replaced**: Dragos Compliance Add-Ons, RSA Archer Energy GRC, ServiceNow IRM, and fragmented TSA inspection spreadsheets ($35,000–$210,000+/yr).
- **Monetization**:
  - **Managed Pipeline-Corridor SaaS**: `$49–$169/mo` flat corridor pricing (zero per-compressor-station, per-RTU, or per-PLC tax).
  - **Self-Hosted Pro License**: `$289` one-time commercial license for air-gapped Primary/Backup Pipeline Control Centers (PCC/BCC) and SCADA enclaves.
- **Operating Cost (OpEx)**: `$0–$5/mo` (single zero-dependency Node.js 18+ process using native `node:crypto`, `node:http`, `node:fs`).

---

## Key Capabilities

1. **Authentic Pipeline Identifiers & TSA SD-02E Corridor Classifier**:
   - Deterministic **PHMSA 5-Digit Operator Identification Number Validator** (`validatePhmsaOpid`, e.g., `31452` / `OPID-31452`) and **API 1164 Pipeline SCADA Zone Validator** (`validateApi1164ZoneId`, e.g., `US-LIQ-Z3-SCADA1`, `US-GAS-Z1-COMP04`, `US-LNG-Z2-TERM09`).
   - Automatic classification across 6 pipeline domains (`CRUDE_REFINED_LIQUID_TRUNKLINE`, `INTERSTATE_NATURAL_GAS_TRANSMISSION`, `LNG_LIQUEFACTION_EXPORT_TERMINAL`, `COMPRESSOR_PUMP_STATION_OT`, `MIDSTREAM_GATHERING_PROCESSING`, `DISTRIBUTION_CITYGATE_LDC`), deriving TSA Critical Owner/Operator obligations, PHMSA 49 CFR 192/193/195 HCA regimes, and CISA CIRCIA 24h reporting.
   - Pre-generates 12 mandatory **TSA SD Pipeline-2021-02E & API 1164** controls across 5 pillars (`CIP_SEGMENT`, `ACP_IDENTITY`, `MONITOR_DETECT`, `CCRP_ISLAND`, `CAP_GOVERN`).
2. **Critical Cyber Systems (CCS) Segmentation & Access Control Plan (ACP) Gate**:
   - Enforces Purdue Level 3.5 Industrial DMZ segmentation, phishing-resistant MFA, unidirectional hardware data diodes / protocol-break proxies between enterprise IT and SCADA, continuous passive OT IDS/DPI (DNP3/Modbus/OPC-UA), separated OT directory credentials, 64-hex SHA-256 PLC/RTU firmware baselines, and strict **Separation of Duties (SoD)** on Pipeline CISO approvals (`PSCS1`).
3. **Rolling 1/3 Annual CAP Audits & CCRP Manual Island-Mode Drill Gate**:
   - Enforces `annualCoveragePct >= 33` (rolling 1/3 CAP annual coverage -> 100% CIP every 3 years), `criticalFindingsCount === 0`, verified manual island-mode pipeline operation/shutdown without IT/SCADA, rapid `<= 15 min` IT-to-OT disconnect SLA, offline golden SCADA recovery media verification, and dual-control electronic signature (`PSCP1`).
4. **Vendor SCADA Remote Sessions & Pipeline OT Patch SLAs**:
   - Enforces Control Room Manager authorization, MFA + jump-host recording, zero direct internet exposure, and 30-day Critical / 90-day High OT patch SLAs with TSA SD-02E `MITIGATED_UNPATCHABLE_PLC` compensating-control governance (`PSOT1`).
5. **24-Hour CISA & TSA Cybersecurity Coordinator Incident Studio**:
   - Real-time countdown clocks for `SCADA_HOST_RANSOMWARE`, `COMPRESSOR_PLC_TAMPERING`, `RTU_TELEMETRY_SPOOFING`, `VENDOR_VPN_CREDENTIAL_THEFT`, `LEAK_DETECTION_CPM_DISRUPTION`, and `IT_BILLING_SPILLOVER_CONTAINMENT` with mandatory manual island-mode fallback posture tracking (`PSIN1`).
6. **Exact BigInt USD-Cent Pipeline Exposure Calculator**:
   - Zero floating-point error (`BigInt` USD cents) combining daily barrel/MMBtu throughput curtailment loss, **49 U.S.C. § 114(v)** TSA civil penalty exposure (`$14,950`/day per violation + overdue 24h CISA surcharges), and **PHMSA 49 CFR § 190.223** HCA penalty exposure (up to `$2,660,135` series cap).
7. **Cryptographic Trust, 10-Year SSI Vault & Zero-Leakage TSA Inspector / SCADA Vendor Portal**:
   - **8 Offline Ed25519 Certificates** (`PSCR1`, `PSCS1`, `PSCP1`, `PSOT1`, `PSIN1`, `PSVN1`, `PSWA1`, `PSPR1`) with dual-key JWKS rotation (`/.well-known/jwks.json`).
   - **Non-Waivable Statutory Guard**: Blocks TSA Alternative Measure waivers for `TSA-CCRP-1` (CCRP island-mode disconnect) and `TSA-CCRP-2` (24h CISA incident reporting).
   - **10-Year (120-Month) AES-256-GCM TSA/PHMSA SSI Vault** with KEK rotation, AAD tamper detection, legal holds, and retention-locked cryptographic shredding.
   - **Zero-Leakage External Portal (`/portal`, `PSXP1`)**, strict CSP (`script-src 'self'`, zero `.innerHTML`), UTF-8 BOM + OWASP formula-safe CSV exports, XSS-safe A4 HTML TSA Inspection Dossier, Dual-Secret HMAC-SHA256 Webhooks with hardened SSRF defense, Official SDK + Express middlewares (`200`/`451`/`423`/`401`), and Async CLI.

---

## Quick Start

```bash
# Start PipeSecForge Studio on http://127.0.0.1:3113
npm start

# Run the 60-subtest verification suite
npm test
```

### Demo Credentials (Seeded)
- **Pipeline CISO (TSA Coordinator)**: `X-API-Key: psf_ciso_demo_key_2026` | e-Sig PIN: `116401`
- **Admin**: `X-API-Key: psf_admin_demo_key_2026` | e-Sig PIN: `158602`
- **SCADA Security Lead**: `X-API-Key: psf_scada_lead_demo_key_2026` | e-Sig PIN: `202103`
- **Field OT Control Engineer**: `X-API-Key: psf_ot_eng_demo_key_2026`
- **TSA Region South Liaison (TSA_REGION_SOUTH-Scoped)**: `X-API-Key: psf_tsa_south_demo_key_2026`
- **Independent CAP / PHMSA Auditor (Read-Only)**: `X-API-Key: psf_auditor_demo_key_2026`
- **External TSA Inspector Portal (`/portal`)**: Invite Code `TSA-GULF-2026` | PIN `702104`

### CLI Examples

```bash
node bin/pipesecforge.js validate-opid 31452
node bin/pipesecforge.js validate-zone US-LIQ-Z3-SCADA1
node bin/pipesecforge.js gate cor_gulf_crude_01 --api-key psf_ciso_demo_key_2026
node bin/pipesecforge.js radar --api-key psf_ciso_demo_key_2026
```
