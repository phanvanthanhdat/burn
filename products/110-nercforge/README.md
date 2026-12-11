# NERCForge

**Self-Hosted NERC CIP v5/v7/v8 & FERC Bulk Electric System (BES) Cyber Asset Compliance Studio — CIP-002 Bright-Line Impact Classifier, CIP-007 35-Day Patch SLA, CIP-004 24h Access Revocation, CIP-010 Baseline Drift Gate & CIP-008 1-Hour E-ISAC Incident Studio**

Replacing Archer NERC CIP, ServiceNow IRM, AssurX, and SigmaFlow ($45k–$250k+/yr) with a zero-dependency, single-container Node.js 18+ compliance platform priced at **$49–$169/mo Flat Team SaaS** or **$289 Self-Hosted Pro License** (Zero Per-Substation / BES-Asset Tax; $0–$5/mo OpEx).

---

## Core Regulatory & Grid OT Engineering Capabilities

1. **Deterministic NERC CIP Identifiers & CIP-002-5.1a Attachment 1 Bright-Line Impact Classifier (`src/nerc-engine.js`)**
   - **NERC Compliance Registry ID (`NCR#####`)**, **Electronic Security Perimeter ID (`ESP-<SITE>-<NUM>`)**, and **BES Cyber Asset ID (`BCA-<ZONE>-<NUM>`)** validators with reserved null-ID rejection (`NCR00000`).
   - **CIP-002-5.1a Attachment 1 Bright-Line Engine**: Classifies `HIGH`, `MEDIUM`, and `LOW` Impact BES Cyber Systems across Control Centers (`RC`, `BA >= 3,000 MW`, `TOP >= 500 kV` or weighted line score `>= 3,000`, `GOP >= 1,500 MW`), Substations (`700 pts` per 200–299 kV line + `1,300 pts` per 300–499 kV line), Blackstart Resources, `>= 1,000 MVAR` Reactive Resources, and RAS/UFLS/UVLS systems.
2. **CIP-007-6 R2 35-Day Security Patch & Mitigation Plan Engine**
   - Tracks vendor security advisory release dates against the statutory 35-calendar-day evaluation clock and 35-day installation or documented Mitigation Plan approval window, detecting overdue assessments and expired mitigation dates.
3. **CIP-004-7 R4/R5 24-Hour Access Revocation & 7-Year PRA Guard**
   - Enforces 24-hour revocation for for-cause/involuntary terminations and Interactive Remote Access (IRA), 48-hour transfer revocations, 7-day shared account password rotation checks, BCSI repository revocation, and 7-year Personnel Risk Assessment (PRA) verification.
4. **CIP-010-4 Configuration Baseline Drift & Transient Cyber Asset (TCA) Gate**
   - Compares golden vs. observed 64-hex SHA-256 baseline hashes, logical port inventories, High-Impact pre-production test-environment validation (`R1.5`), 35-day High-Impact active monitoring (`R2.1`), and TCA malware scan + 7-day AV signature freshness (`R4`).
5. **CIP-008-6 1-Hour Reportable / Next-Day Attempt-to-Compromise E-ISAC & CISA Studio**
   - Live 60-minute countdown for Reportable Cyber Security Incidents and 24-hour clock for Attempts to Compromise; blocks closure until both E-ISAC and CISA (NCCIC) notification reference numbers are documented.
   - Exact `BigInt` FERC FPA §316A statutory civil penalty exposure (`$1,584,648.00/day` per violation) + forced grid outage dispatch exposure ledger.
6. **CIP-013-2 6-Clause Supply Chain Vendor Risk & Non-Waivable TFE Statutory Guard**
   - Enforces all 6 mandatory CIP-013-2 R1.2 vendor contractual clauses before approval.
   - Blocks illegal Technical Feasibility Exceptions (`HIGH_IMPACT_NO_ESP`, `CIP008_1H_EISAC_BYPASS`) with `HTTP 403`.
7. **Dual-Control Separation of Duties & 8 Offline-Verifiable Ed25519 Certificates (`/.well-known/jwks.json`)**
   - Second-factor salted-scrypt e-Signature PIN re-authentication + strict creator/approver SoD across `NCBS1` (CIP-002 BES Classification), `NCPT1` (CIP-007 Patch/Mitigation), `NCAR1` (CIP-004 Revocation), `NCBL1` (CIP-010 Baseline/TCA), `NCIN1` (CIP-008 Incident Closure), `NCSC1` (CIP-013 Supply Chain), `NCWA1` (TFE Waiver), and `NCPR1` (Posture Radar).
   - Zero-downtime dual-key Ed25519 JWKS rotation (`ACTIVE` + `PREVIOUS`).
8. **6-Year (72-Month) AES-256-GCM AAD BCSI Vault & Zero-Leakage Regional Entity / FERC Portal (`/portal`)**
   - CIP-011-3 BCSI envelope encryption (per-record DEK + KEK rotation), AAD tamper detection (`HTTP 422`), 72-month retention lock (`HTTP 409`), Legal Hold (`HTTP 409`), and cryptographic shredding (`HTTP 410`).
   - Salted-scrypt PIN-gated `/portal` (`NCXP1` HS256 token + JTI revocation) exposing strictly scoped facility RSAW summaries to `REGIONAL_ENTITY_AUDITOR`, `FERC_INSPECTOR`, and `OT_VENDOR_PARTNER` with zero internal secret leakage.
9. **Hardened Enterprise Security & RSAW Exports**
   - 6 Grid RBAC roles (`ADMIN`, `CIP_SENIOR_MANAGER`, `COMPLIANCE_LEAD`, `OT_PATCH_ENGINEER`, `REGIONAL_OPS_LEAD`, `AUDITOR`) with Regional Entity isolation (`WECC`, `NPCC`, `RF`, `SERC`, `MRO`, `TEXAS_RE`).
   - Prototype-pollution guard (`HTTP 400`), SSRF + obfuscated-loopback IP guard (`HTTP 400`), dual-secret HMAC-SHA256 webhooks with replay, SSE live event stream, UTF-8 BOM formula-safe CSV exports, XSS-safe A4 HTML RSAW Dossier, strict CSP headers, and zero `.innerHTML` frontend.

---

## Quick Start

```bash
npm start
# NERCForge listens on http://127.0.0.1:3110
```

Run the full 60-subtest verification suite:

```bash
npm test
```

## Official CLI (`bin/nercforge.js`)

```bash
node bin/nercforge.js validate-ids --ncr NCR01482 --esp ESP-WECC-001 --asset BCA-WECC-001
node bin/nercforge.js classify-bes --role TOP --type TRANSMISSION_SUBSTATION --kv 345 --lines300 3
node bin/nercforge.js energization-gate --facility fac_wecc_cc --url http://127.0.0.1:3110 --key nerc_admin_demo_key_110
```

## Official SDK & Express Energization Gate (`sdk/index.js`)

```js
const {
  NERCForgeClient,
  verifyBaselineGateCertificate,
  requireBesEnergizationCleared,
  nercForgeWebhookMiddleware,
} = require('./sdk');

app.post(
  '/api/energize/:facilityId',
  requireBesEnergizationCleared({ baseUrl: 'http://127.0.0.1:3110', apiKey: process.env.NERCFORGE_API_KEY }),
  (req, res) => res.json({ cleared: true, gate: req.nercGate })
);
```
