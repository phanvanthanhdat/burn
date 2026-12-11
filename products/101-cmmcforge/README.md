# CMMCForge — Self-Hosted DoD CMMC 2.0 (32 CFR Part 170) & NIST SP 800-171 SPRS Studio

> **Zero-Dependency Node.js 18+ Commercial Platform** | **OpEx:** ~$0–$5/mo | **Pricing:** $49–$169/mo Flat Team SaaS or $289 Self-Hosted Pro License (Zero Per-Enclave / Per-Control Tax)

**CMMCForge** replaces FutureFeed, Paramify, RegScale, and Exostar ($15k–$100k+/yr) for the 300,000+ US Defense Industrial Base (DIB) contractors, aerospace/manufacturing subcontractors, and GovCloud B2B SaaS vendors needing deterministic DoD CMMC 2.0 (32 CFR Part 170), NIST SP 800-171 Rev. 2/3 SPRS scoring, 180-day POA&M governance, OSCAL 1.1.2 SSP compilation, DFARS 252.204-7012 72-hour cyber incident reporting, and a zero-leakage C3PAO Assessor Portal.

---

## Key Commercial Capabilities

1. **Exact DoD Assessment Methodology v1.2.1 SPRS Engine (`-203` to `+110`)**:
   - Full authentic 110-practice NIST SP 800-171 catalog across all 14 control families (`AC`, `AT`, `AU`, `CM`, `IA`, `IR`, `MA`, `MP`, `PS`, `PE`, `RA`, `CA`, `SC`, `SI`).
   - Exact statutory weight distribution (`44×5 + 14×3 + 51×1 + 1×0 [CA.L2-3.12.4 SSP Prerequisite] = 313` total deductions).
   - Partial-credit scoring for `IA.L2-3.5.3` (MFA `-3` vs `-5`) and `SC.L2-3.13.11` (Non-FIPS crypto `-3` vs `-5`).
   - Authentic 17-practice CMMC Level 1 (FAR 52.204-21) evaluation mode.
2. **32 CFR §170.21 Statutory 180-Day POA&M Gate**:
   - Enforces the **80% minimum floor (`>= 88/110 MET`)** for Conditional Certification.
   - Hard-blocks placing any 5-point control or prohibited 3-point control (`AC.L2-3.1.20`, `3.1.22`, `PE.L2-3.10.3–5`, `CA.L2-3.12.4`) on a POA&M (`HTTP 409 POAM_INELIGIBLE_CONTROL`).
   - Enforces the **180-calendar-day closeout cap** (`HTTP 409 POAM_EXCEEDS_180D_CAP`), exact `BigInt` integer-cent remediation budgeting, and Dual-Control SoD independent closeout (`CMPO1`) that automatically flips the control to `MET` and recalculates SPRS.
3. **NIST OSCAL 1.1.2 SSP JSON Compiler & DFARS Linter**:
   - Validates NATO/DoD 5-char **CAGE Code** and GSA **SAM.gov UEI** (excluding `I`/`O` and leading-zero UEIs).
   - Enforces DFARS 252.204-7012(b)(2)(ii)(D) **FedRAMP Moderate Equivalency** for cloud CUI enclaves and compiles deterministic NIST OSCAL 1.1.2 `system-security-plan` JSON (`/api/enclaves/:id/oscal-ssp`).
4. **DFARS 252.204-7012 72-Hour Cyber Incident Studio & 252.204-7021 Subcontractor Flow-Down**:
   - Live 72-hour DIBNet reporting clock, mandatory DoD Medium Assurance Certificate verification, and 90-day forensic media preservation enforcement (`CMIN1`).
   - Tier-1/Tier-2 subcontractor CMMC flow-down ledger with Dual-Control verification (`CMSC1`) blocking DoD contract award gates on non-compliant CUI subcontractors.
5. **Cryptographic Trust, Zero-Leakage C3PAO Portal & Enterprise Security**:
   - **7 Native Ed25519 Certificate Types** (`CMSP1`, `CMSR1`, `CMPO1`, `CMIN1`, `CMSC1`, `CMWA1`, `CMPR1`) + Dual-Key Rotating JWKS (`/.well-known/jwks.json`) + Offline SDK/CLI verification.
   - **7-Year AES-256-GCM AAD CUI Evidence Vault** with per-enclave DEK wrapping, KEK rotation, tamper detection (`422`), DoD/DIBCAC Legal Hold (`409`), statutory retention lock (`409`), and crypto-shred (`410`).
   - **Zero-Leakage Salted-Scrypt PIN-Gated External Portal (`/portal`, `CMXP1`)** for `C3PAO_LEAD_ASSESSOR`, `DIBCAC_AUDITOR`, and `PRIME_CONTRACTOR_FLOWDOWN` with scoped RFIs and instant JTI revocation (`401`).
   - **6-Role Branch-Scoped RBAC** (`ADMIN`, `FSO_CISO`, `AFFIRMING_OFFICIAL`, `ISSM_ENGINEER`, `NAVY_PROGRAM_LIAISON`, `AUDITOR`), Non-Waivable Statutory Guard (`403`), Global DoD Audit Freeze (`423`), 24h Posture Radar (`429`), SSRF-guarded Dual-Secret HMAC Webhooks, SSE stream, UTF-8 BOM formula-safe CSVs, XSS-safe A4 Dossier HTML, Prometheus `/metrics`, strict CSP (`script-src 'self'`), and SHA-256 tamper-evident audit chain.

---

## Quick Start

```bash
# Start server (default http://127.0.0.1:3101)
node products/101-cmmcforge/src/server.js

# Run 60-subtest automated commercial verification suite
node --test products/101-cmmcforge/tests/cmmcforge.test.js
```

### Demo RBAC API Keys (`X-API-Key`)

| Role | API Key | Scope |
|---|---|---|
| `ADMIN` | `cmmc_adm_demo_001` | ALL DoD Branches |
| `FSO_CISO` | `cmmc_fso_demo_002` | ALL DoD Branches |
| `AFFIRMING_OFFICIAL` | `cmmc_aff_demo_003` | ALL (32 CFR §170.22 Certifier) |
| `ISSM_ENGINEER` | `cmmc_issm_demo_004` | ALL (Assessor / Author) |
| `NAVY_PROGRAM_LIAISON` | `cmmc_navy_demo_005` | `NAVY` Branch Only |
| `AUDITOR` | `cmmc_aud_demo_006` | Read-Only Observer |

- **Command Studio UI:** `http://127.0.0.1:3101/`
- **External C3PAO Portal:** `http://127.0.0.1:3101/portal` (Demo Invite `pinv_c3pao_001` / PIN `C3PAO-2026`)
- **1-Line Posture Widget:** `<script src="http://127.0.0.1:3101/widget.js" data-base-url="http://127.0.0.1:3101" data-enclave-id="enc_army_001"></script>`

---

## Official SDK & CLI

```js
const { CmmcForgeClient, requireCmmcCompliant, verifySspCertificate } = require('./sdk/index');

const client = new CmmcForgeClient({ baseUrl: 'http://127.0.0.1:3101', apiKey: 'cmmc_adm_demo_001' });
const gate = await client.getCmmcGate('enc_army_001'); // { decision: 'PASS', sprsScore: 110, ... }

// Express DoD Contract Award / CUI Release Gate (returns HTTP 451 when blocked, 423 on DIBCAC freeze)
app.post('/api/cui/release', requireCmmcCompliant({ baseUrl, apiKey, enclaveId: 'enc_army_001' }), handler);
```

```bash
node products/101-cmmcforge/bin/cmmcforge.js validate-cage 1A2B3
node products/101-cmmcforge/bin/cmmcforge.js validate-uei ZQ8M4N9P2R7T
node products/101-cmmcforge/bin/cmmcforge.js score-sprs --gaps AT.L2-3.2.3
node products/101-cmmcforge/bin/cmmcforge.js cmmc-gate --enclave enc_army_001 --url http://127.0.0.1:3101
node products/101-cmmcforge/bin/cmmcforge.js oscal-ssp --enclave enc_army_001 --url http://127.0.0.1:3101
```
