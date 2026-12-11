# GxPForge — Self-Hosted FDA 21 CFR Part 11, EU GMP Annex 11 & GAMP 5 (2nd Ed.) CSA Validation Studio

> **Zero-Dependency Node.js 18+ Commercial Platform** | **OpEx:** ~$0–$5/mo | **Pricing:** $49–$169/mo Flat Team SaaS or $289 Self-Hosted Pro License (Zero Per-System / Protocol / Site Tax)

**GxPForge** replaces Kneat, ValGenesis, Veeva Vault Validation, and MasterControl ($25k–$150k+/yr) for biotech, pharma, MedTech/SaMD, CROs, clinical trial SaaS teams, and regulated life-sciences software vendors. It delivers deterministic GAMP 5 (2nd Ed.) & FDA Computer Software Assurance (CSA) risk classification, all 24 core FDA 21 CFR Part 11 / EU GMP Annex 11 / ALCOA+ controls, IQ/OQ/PQ protocol execution & Requirement Traceability Matrix (RTM), Deviation & CAPA effectiveness verification, Annex 11 §10 Change Controls & §11 Periodic Reviews, GAMP 5 Supplier Qualification Audits, native 21 CFR §11.50/§11.200 two-component Electronic Signatures bound via Ed25519 certificates, a 10-year AES-256-GCM FDA/EMA Evidence Vault with unblinded clinical Subject PHI blocking, and a Zero-Leakage FDA/EMA Inspector & Sponsor QA Portal.

---

## Key Commercial Capabilities

1. **GAMP 5 (2nd Ed.) & FDA Computer Software Assurance (CSA) Engine**:
   - Deterministic classifier across `GMP`, `GCP`, `GLP`, `GVP`, `GDP`, and `NON_GXP` domains and GAMP 5 Categories `CAT_1`, `CAT_3`, `CAT_4`, and `CAT_5`, prescribing exact FDA CSA assurance rigor (`RIGOROUS_SCRIPTED`, `LIMITED_SCRIPTED`, `UNSCRIPTED_ADHOC_EXPLORATORY`, `VENDOR_LEVERAGED_IQ`), required IQ/OQ/PQ phases, supplier audit mandates, and Annex 11.11 periodic review cadences.
   - Authentic regulatory identifier validators for **FDA FEI (7–10 digits)**, **D-U-N-S (9 digits)**, and **EU EudraGMDP / EMA Site ID (`EU-<CC>-<ID>`)**.
   - **Clinical Subject PHI & Trial-Blinding Leak Guard**: Blocks unredacted US SSNs, Patient MRNs, Subject Name+DOB markers, and unblinded clinical randomization arm strings from system metadata, protocols, CAPAs, vault documents, and inspector observations (`UNBLINDED_PHI_BLOCKED`, HTTP `400`).
2. **Authentic FDA 21 CFR §11.50, §11.70 & §11.200 Electronic Signatures**:
   - Every regulated approval requires **Dual-Control Segregation of Duties (SoD)** (`approver !== creator/executor`, HTTP `403 SOD_VIOLATION`) PLUS **two distinct identification components** (API Key identity + salted `scrypt` per-signing `esigPin`, HTTP `401 ESIG_REAUTH_FAILED`).
   - Cryptographically binds **Printed Name**, **UTC Timestamp**, **Signature Meaning** (`QA_APPROVED`, `RELEASED_FOR_GXP_USE`, etc.), and **SHA-256 Record Digest** inside offline-verifiable **Ed25519 certificates**.
3. **IQ/OQ/PQ Protocols, RTM, CAPA, Change Control, Periodic Reviews & Supplier Audits**:
   - Enforces failed-step blocking (`409 PROTOCOL_HAS_FAILED_STEPS`) unless covered by a closed linked Deviation/CAPA, post-approval protocol immutability (`409 PROTOCOL_IMMUTABLE`), 15/30/60-day Critical/Major/Minor CAPA SLAs, mandatory effectiveness verification before Critical/Major CAPA closure (`409 CAPA_EFFECTIVENESS_REQUIRED`), and Major GxP Change Control regression protocol gating (`409 REVALIDATION_PROTOCOL_REQUIRED`).
   - Exact `BigInt` integer-cent **FDA Form 483 / Clinical Trial Delay / Batch Quarantine Financial Exposure Calculator** (zero IEEE-754 float drift).
   - Non-waivable statutory mandates (`CFR11-10A`, `CFR11-10E`, `CFR11-50`, `CFR11-70`, `CFR11-200`, `ANNEX11-11`, `ALCOA-PLUS-INTEGRITY`) blocked from waivers (`403 NON_WAIVABLE_GXP_MANDATE`).
4. **8 Native Ed25519 Certificates, 10-Year Evidence Vault & Zero-Leakage Inspector Portal**:
   - **8 Certificate Types**: `GXVS1` (VSR Release), `GXPR1` (IQ/OQ/PQ Protocol), `GXCP1` (CAPA Closure), `GXCC1` (Change Control), `GXRV1` (Periodic Review), `GXSA1` (Supplier Audit), `GXWA1` (Control Waiver), `GXPS1` (24h Posture Radar) + Dual-Key Rotating JWKS (`/.well-known/jwks.json`).
   - **10-Year AES-256-GCM AAD Evidence Vault** with per-system DEK wrapping, KEK rotation, tamper detection (`422`), FDA/EMA Inspection Legal Hold (`409`), 10-year retention lock (`409`), and crypto-shred (`410`).
   - **Zero-Leakage Salted-Scrypt PIN-Gated External Portal (`/portal`, `GXXP1`)** for `FDA_EMA_INSPECTOR`, `SPONSOR_QA_AUDITOR`, and `CRO_VALIDATION_LEAD` with system isolation (`403`) and instant JTI revocation (`401`).
   - **6-Role Site-Scoped RBAC**, Global FDA/EMA Inspection Freeze (`423`), 24h Posture Radar (`429`), SSRF-guarded Dual-Secret HMAC Webhooks, live SSE, UTF-8 BOM formula-safe CSVs, XSS-safe A4 VSR HTML Dossier, Prometheus `/metrics`, strict CSP (`script-src 'self'`, zero `innerHTML`), and 21 CFR §11.10(e) SHA-256 audit chain.

---

## Quick Start

```bash
# Start server (default http://127.0.0.1:3105)
node products/105-gxpforge/src/server.js

# Run 60-subtest automated commercial verification suite
node --test products/105-gxpforge/tests/gxpforge.test.js
```

### Demo RBAC API Keys (`X-API-Key`) & 21 CFR §11.200 E-Sign PINs

| Role | API Key | E-Sign PIN | Scope |
|---|---|---|---|
| `ADMIN` | `gxp_adm_demo_001` | `111111` | ALL Sites |
| `QA_VALIDATION_LEAD` | `gxp_qa_demo_002` | `222222` | ALL Sites (VSR / Protocol / CAPA / Change / Review / Supplier / Vault / Keys Certifier) |
| `SYSTEM_OWNER_CSV` | `gxp_csv_demo_003` | `333333` | ALL Sites (Certifier / Reviewer / Freeze / Radar) |
| `VALIDATION_ENGINEER` | `gxp_eng_demo_004` | `444444` | ALL Sites (Author / Executor) |
| `SITE_QA_LIAISON` | `gxp_site_demo_005` | `555555` | `BOSTON_BIOLOGICS` Site Scope Only |
| `AUDITOR` | `gxp_aud_demo_006` | `666666` | Read-Only Observer |

- **Command Studio UI:** `http://127.0.0.1:3105/`
- **External FDA/EMA Inspector Portal:** `http://127.0.0.1:3105/portal` (Demo Invite `ginv_fda_001` / PIN `FDA-2026`)
- **1-Line Shadow-DOM Posture Widget:** `<script src="http://127.0.0.1:3105/widget.js" data-base-url="http://127.0.0.1:3105" data-system-id="sys_lims_001"></script>`

---

## Official SDK & CLI

```js
const { GxPForgeClient, requireGxPValidated, verifyVsrCertificate } = require('./sdk/index');

const client = new GxPForgeClient({ baseUrl: 'http://127.0.0.1:3105', apiKey: 'gxp_adm_demo_001' });
const gate = await client.getGxPGate('sys_lims_001'); // { decision: 'PASS', readinessPct: '100.00', ... }

// Express 21 CFR Part 11 / EU GMP Annex 11 Production Release Gate (HTTP 451 when blocked, HTTP 423 on Inspection Freeze)
app.post('/api/batches/release', requireGxPValidated({ baseUrl, apiKey, systemId: 'sys_lims_001' }), handler);
```

```bash
node products/105-gxpforge/bin/gxpforge.js validate-fei 3014829104 --duns 084729104 --eudra EU-IE-GMP4821
node products/105-gxpforge/bin/gxpforge.js scan-phi "OQ step passed for batch release audit trail"
node products/105-gxpforge/bin/gxpforge.js classify-csa --domain GMP --category CAT_4 --patient-safety --saas
node products/105-gxpforge/bin/gxpforge.js exposure --critical 1 --major 2 --delay-days 5
node products/105-gxpforge/bin/gxpforge.js gxp-gate --system sys_lims_001 --url http://127.0.0.1:3105
node products/105-gxpforge/bin/gxpforge.js vsr-dossier --system sys_lims_001 --url http://127.0.0.1:3105
```
