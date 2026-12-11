# AvSecForge

**Self-Hosted EASA Part-IS (EU 2022/1645 & 2023/203), DO-326A/ED-202A & DO-178C/DO-355 Aviation Cybersecurity (ISRM) & Airborne Field-Loadable Software (FLS) Release Studio**

Replacing Polarion Aviation, Jama Aerospace, and Visure ($40k–$200k+/yr) with a zero-dependency, single-container Node.js 18+ compliance engine priced at **$49–$169/mo Flat Team SaaS** or **$289 Self-Hosted Pro License** (Zero Per-Aircraft / LRU / FLS-Part Tax; $0–$5/mo OpEx).

---

## Core Regulatory & Aviation Engineering Capabilities

1. **Deterministic Aviation Identifiers & Checksums (`src/avsec-engine.js`)**
   - **ICAO 24-bit Mode-S Address Validator** (`validateIcao24`) with authority block allocation (`DE_EASA`, `FR_EASA`, `US_FAA`, `UK_CAA`, `VN_CAAV`, etc.) and reserved-address rejection (`000000`, `FFFFFF`).
   - **DO-178C / ARINC 665 Airborne FLS Part Number Validator** (`validateFlsPartNumber`) supporting `FLS`, `SW`, `OPS`, `OPC`, `DB` prefixes.
   - **EASA DOA/POA/Part-145/CAMO & FAA TC/STC Organization Approval Validator** (`validateOrgApproval`).
   - **Pure-JS IEEE 802.3 CRC-32** (`computeCrc32Hex`) for ARINC 665 `LOAD.LUH` media integrity checks.
2. **DO-326A / ED-202A & DO-356A / ED-203A Security Risk Assessment (SAL 1–3 / DAL A–E)**
   - Deterministic ARP4761 / CS 25.1309 safety impact (`CATASTROPHIC`/`DAL_A` through `NO_SAFETY_EFFECT`/`DAL_E`) combined with attack-potential feasibility across 6 aviation attack paths (`REMOTE_SATCOM_ACARS`, `PASSENGER_IFE_WIFI`, `GROUND_EFB_GATESLINK`, `MAINTENANCE_ARINC615A`, `SUPPLY_CHAIN_LRU`, `PHYSICAL_AVIONICS_BAY`).
   - Unmitigated `SAL_3` / `UNACCEPTABLE` threats automatically block the Airworthiness Release Gate.
3. **DO-355 / ARINC 665 Airborne Field-Loadable Software (FLS) Release Gate**
   - Enforces Type-Design FLS Part Number increment, strict monotonic anti-downgrade security versions, 64-hex SHA-256 + 8-hex ARINC 665 CRC-32, ARINC 827 cryptographic signature, **Weight-on-Wheels (WoW) ground-only loading interlock**, HIL rollback verification, and DO-178C `DAL_A`/`DAL_B` MC/DC structural coverage + independent SCR review.
4. **EASA Part-IS (EU 2022/1645 & 2023/203) 14-Control Baseline & 72h ECCAIRS2 Occurrence Studio**
   - Full `IS.D.OR.200` through `IS.D.OR.255` + `DO-326A-PSECAC` + `DO-355-FLS` baseline controls with non-waivable statutory guards (`HTTP 403`).
   - `IS.D.OR.230` 72-hour ECCAIRS2 reporting countdown (`hoursRemaining`, `slaBreached`, Emergency AD flag) + exact `BigInt` Fleet AOG (Aircraft-On-Ground) & statutory civil penalty exposure ledger.
5. **Dual-Control Separation of Duties & 8 Offline-Verifiable Ed25519 Certificates (`/.well-known/jwks.json`)**
   - Second-factor salted-scrypt e-Signature PIN re-authentication + strict creator/approver SoD across `AVIS1` (Part-IS ISMS), `AVSR1` (DO-326A SRA), `AVFL1` (DO-355 FLS Release), `AVSP1` (IS.D.OR.235 Supplier), `AVOC1` (ECCAIRS2 Closure), `AVPT1` (Avionics HIL Bench Pentest), `AVWA1` (Waiver), and `AVPR1` (Posture Radar).
   - Zero-downtime dual-key Ed25519 JWKS rotation (`ACTIVE` + `PREVIOUS`).
6. **15-Year AES-256-GCM AAD Airworthiness Vault & Zero-Leakage EASA/FAA DER Portal (`/portal`)**
   - Envelope encryption (per-record DEK + KEK rotation), AAD tamper detection (`HTTP 422`), 180-month (15-year) statutory retention lock (`HTTP 409`), Legal Hold (`HTTP 409`), and cryptographic shredding (`HTTP 410`).
   - Salted-scrypt PIN-gated `/portal` (`AVXP1` HS256 token + JTI revocation) exposing strictly scoped certification summaries to EASA/FAA DERs and Tier-1 suppliers with zero internal secret leakage.
7. **Hardened Enterprise Security & Exports**
   - 6 Aviation RBAC roles (`ADMIN`, `ISRM_MANAGER`, `CVE_DER_LEAD`, `FLS_RELEASE_ENGINEER`, `REGIONAL_CAMO_LEAD`, `AUDITOR`) with authority-scoped isolation (`EASA_EU`, `FAA_US`, `APAC_CAA`).
   - Crew/Passenger PII blocker (`HTTP 400`), prototype-pollution blocker (`HTTP 400`), SSRF + obfuscated-loopback IP guard (`HTTP 400`), dual-secret HMAC-SHA256 webhooks with replay, SSE real-time stream, UTF-8 BOM formula-safe CSV exports, XSS-safe A4 HTML Airworthiness Dossier, strict CSP headers, and zero `.innerHTML` frontend.

---

## Quick Start

```bash
npm start
# AvSecForge listens on http://127.0.0.1:3109
```

Run the full 60-subtest verification suite:

```bash
npm test
```

## Official CLI (`bin/avsecforge.js`)

```bash
node bin/avsecforge.js validate-ids --icao24 3C6442 --fls FLS-A350-FMS-04.2.1 --approval EASA.21J.0412
node bin/avsecforge.js score-sra --safety CATASTROPHIC --path REMOTE_SATCOM_ACARS
node bin/avsecforge.js release-gate --program prog_a350_fms --url http://127.0.0.1:3109 --key avsec_admin_demo_key_109
```

## Official SDK & Express Release Gate (`sdk/index.js`)

```js
const {
  AvSecForgeClient,
  verifyFlsReleaseCertificate,
  requireAirworthinessCleared,
  avSecForgeWebhookMiddleware,
} = require('./sdk');

app.post(
  '/api/dispatch-fls/:programId',
  requireAirworthinessCleared({ baseUrl: 'http://127.0.0.1:3109', apiKey: process.env.AVSECFORGE_API_KEY }),
  (req, res) => res.json({ cleared: true, gate: req.avSecGate })
);
```
