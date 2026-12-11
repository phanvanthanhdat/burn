# AutoSecForge — Self-Hosted ISO/SAE 21434 & UNECE R155/R156 Automotive Cybersecurity (CSMS) & OTA (SUMS) Studio

**AutoSecForge** is a zero-dependency Node.js 18+ commercial automotive cybersecurity and software-update compliance engine engineered for Automotive OEMs, Tier-1/Tier-2 ECU/ADAS/EV-Battery suppliers, and Software-Defined Vehicle (SDV) teams selling into UNECE WP.29 markets (EU GSR2, UK, Japan, South Korea, Australia) and US NHTSA programs.

It replaces **$30,000–$180,000+/yr** enterprise automotive cybersecurity suites (Cybellum, Upstream, VicOne, Itemis SECURE) with a **single-container, $0–$5/mo OpEx** deployment featuring flat team licensing and **zero per-ECU, per-vehicle-program, or per-VIN fees**.

---

## Commercial Positioning & Pricing

| Tier | Pricing | Included |
| --- | --- | --- |
| **Managed Cloud SaaS** | **$49–$169 / month** (flat team) | Unlimited vehicle programs, ECU TARA registers, RXSWIN/OTA gates, Tier-1 CIAs, PSIRT studio, 15-yr vault & external Technical Service portal |
| **Self-Hosted Pro License** | **$289 one-time** | Full Node.js 18+ single-container source, 8 offline Ed25519 verifiers, SDK, Express CI/CD gate middlewares, CLI & lifetime updates |
| **Operating Cost (OpEx)** | **$0–$5 / month** | Zero external runtime dependencies, zero database licenses, AtomicStore local persistence |

---

## Regulatory Coverage & Core Capabilities

1. **ISO/SAE 21434 Clause 15 TARA & Annex G/E Engine (`src/autosec-engine.js`)**
   - Deterministic **5-factor Attack-Potential Feasibility scorer** (Elapsed Time, Specialist Expertise, Knowledge of Item, Window of Opportunity, Equipment -> `HIGH / MEDIUM / LOW / VERY_LOW`).
   - **SFOP Impact Rating** (Safety, Financial, Operational, Privacy) mapped through **ISO/SAE 21434 Table H.8 Risk Matrix (1–5)** and **Annex E Cybersecurity Assurance Level (CAL 1–4)**.
   - Evaluates **pre-mitigation vs post-mitigation residual risk** and blocks `RETAIN` treatment on Risk 4–5 or Severe Safety threats.
   - Official mathematical & format validators:
     - **ISO 3779 17-character VIN** with strict Mod-11 Position-9 check-digit verification (rejects `I/O/Q`)
     - **UNECE R156 RXSWIN** identifier validator
     - **UNECE Type-Approval E-Mark** (`E1..E63`) validator
     - **Driver/Owner PII Guard** preventing VIN-linked SSN/email/phone leakage inside engineering records
2. **UNECE R155 Annex 5 Threat-Mitigation Mapper & CSMS Certification**
   - Tracks all 7 **UNECE R155 Annex 5 Part A Threat Categories (`4.3.1`–`4.3.7`)** and Part B Mitigations (`M1`–`M24`).
   - Auto-provisions 12 ISO/SAE 21434 & UNECE R155/R156 baseline controls (`CSMS-01`..`CSMS-12`) per vehicle program.
3. **UNECE R156 SUMS / RXSWIN & OTA Software Update Integrity Gate**
   - Enforces **monotonic anti-rollback security version (`new > previous`)**, 64-hex SHA-256 binary digest, cryptographic image signature, **`>=30%` vehicle battery SoC precondition**, **mandatory `SAFE_STATE_STANDSTILL`** for safety/type-approval ECUs, verified fail-safe automatic rollback, user notification, and mandatory RXSWIN version increment.
4. **Tier-1 Supplier CIA (Cl. 7), Independent Pentest (Cl. 11) & 24/7 PSIRT/VSOC Studio**
   - Certifies Tier-1/Tier-2 Cybersecurity Interface Agreements (`ASCI1`) requiring ISO 21434 capability, SBOM delivery, and `<=72h` PSIRT SLA.
   - Tracks **72-hour Type-Approval Authority (TAA) incident clocks** and mandates `>=95%` fleet remediation verification for PSIRT closure (`ASPS1`).
   - Computes **exact `BigInt` integer-cent fleet recall & market-surveillance exposure** with zero float drift.
5. **15-Year AES-256-GCM AAD Type-Approval Evidence Vault (`src/vault-engine.js`)**
   - Enforces **180-month (15-year)** retention per UNECE R155 §7.2.2.2 / R156 §7.1.2.4, per-record DEK wrapped by rotatable KEK with AAD binding, ciphertext tamper detection (`HTTP 422`), TAA Legal Hold (`HTTP 409`), retention lock (`HTTP 409`), and cryptographic shredding (`HTTP 410`).
6. **Zero-Leakage Type-Approval Technical Service & Supplier Portal (`/portal`)**
   - Salted-`scrypt` PIN authentication issuing `ASXP1` tokens scoped strictly to authorized vehicle programs, with instant JTI revocation, scoped JSON/CSV downloads, and zero leakage of internal secrets or other vehicle lines.
7. **Dual-Control SoD, 2FA Electronic Signatures & 8 Offline Ed25519 Certificates**
   - 6 region-scoped RBAC roles (`ADMIN`, `CSMS_OFFICER`, `VEHICLE_SECURITY_LEAD`, `OTA_RELEASE_ENGINEER`, `APAC_EU_HOMOLOGATION_MGR`, `AUDITOR`), dual-key JWKS rotation (`/.well-known/jwks.json`), and 8 offline-verifiable certificates (`ASCS1`, `ASTA1`, `ASOT1`, `ASCI1`, `ASPS1`, `ASPN1`, `ASWA1`, `ASPR1`).
   - Dual-secret HMAC-SHA256 webhooks with protocol-first + obfuscated-IP SSRF defense, live SSE (`/api/stream`), strict CSP hygiene, zero `.innerHTML`, and tamper-evident SHA-256 audit hash chain.

---

## Quick Start

```bash
# Start AutoSecForge Command Studio on http://127.0.0.1:3108
node src/server.js

# Run the full 60-subtest verification suite
node --test tests/autosecforge.test.js
```

### Demo Credentials (Seeded)
- **Admin**: `autosec_adm_demo_001` (e-sig PIN `9001`)
- **CSMS Officer**: `autosec_csms_demo_001` (e-sig PIN `2141`)
- **Vehicle Security Lead**: `autosec_vsec_demo_001` (e-sig PIN `2142`)
- **OTA Release Engineer (`EU_UNECE`)**: `autosec_ota_demo_001` (e-sig PIN `2143`)
- **Homologation Manager (`US_NHTSA`)**: `autosec_hom_demo_001` (e-sig PIN `2144`)
- **TUV External Auditor (Read-Only)**: `autosec_aud_demo_001`
- **External Technical Service Portal (`/portal`)**: Invite `inv_tuv_001` / PIN `214349`

---

## SDK, Express Middlewares & CLI

```js
const {
  AutoSecForgeClient,
  requireVehicleTypeApprovalCleared,
  autoSecForgeWebhookMiddleware,
  verifyCsmsCertificate,
} = require('./sdk/index');

// Gate OEM OTA deployment & vehicle dispatch CI/CD (200 PASS, 451 BLOCKED, 423 FROZEN)
app.post('/ota/dispatch/:programId', requireVehicleTypeApprovalCleared({
  baseUrl: 'http://127.0.0.1:3108',
  apiKey: process.env.AUTOSECFORGE_API_KEY,
}), (req, res) => {
  res.json({ dispatched: true, gate: req.autoSecGate });
});
```

```bash
# CLI Examples (exit 0 = PASS / VALID, exit 2 = BLOCKED / INVALID)
node bin/autosecforge.js validate-ids --vin 1HGCM82633A004352 --rxswin R156-00-SDVX9-2026-V03.04 --emark E1*155R00/00*0412*01
node bin/autosecforge.js score-tara --safety SEVERE --time LE_1_DAY --expertise LAYMAN --knowledge PUBLIC --window UNLIMITED --equipment STANDARD
node bin/autosecforge.js release-gate --program prog_sdv_ev_01 --url http://127.0.0.1:3108 --key autosec_adm_demo_001
```

---

## Verification Evidence
- **Automated Test Suite**: `node --test tests/autosecforge.test.js` — **60/60 subtests PASS (61/61 TAP assertions, 0 fail, exit 0)**.
- **Syntax Verification**: `node --check` PASS across all 16 JS bundles (`src/` 10 modules, `public/` 3 scripts, `sdk/index.js`, `bin/autosecforge.js`, `tests/autosecforge.test.js`).
