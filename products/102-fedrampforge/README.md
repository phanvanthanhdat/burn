# FedRAMPForge — Self-Hosted US FedRAMP Rev. 5 / 20x & NIST SP 800-53 ConMon Studio

> **Zero-Dependency Node.js 18+ Commercial Platform** | **OpEx:** ~$0–$5/mo | **Pricing:** $49–$169/mo Flat Team SaaS or $289 Self-Hosted Pro License (Zero Per-Control / ConMon-Pack Tax)

**FedRAMPForge** replaces Paramify, RegScale, Anitian, and Drata FedRAMP Add-Ons ($20k–$120k+/yr) for B2B SaaS vendors selling to US Federal Agencies (FedRAMP Low / Moderate / High, LI-SaaS, FedRAMP 20x, and StateRAMP / GovRAMP). It delivers deterministic NIST SP 800-53 Rev. 5 baseline tracking, FedRAMP 20x KSI continuous validation, Monthly ConMon 30/90/180-day POA&M SLA enforcement with 14-day CISA BOD 22-01 KEV overrides, Significant Change Request (SCR) governance, FIPS 140-3 CMVP inventory, OSCAL 1.1.2 ConMon JSON compilation, and a Zero-Leakage 3PAO / Agency AO Portal.

---

## Key Commercial Capabilities

1. **FedRAMP Rev. 5 / 20x & NIST SP 800-53 Rev. 5 Engine**:
   - Authentic FedRAMP Marketplace Package ID (`FR` + 9 digits), 3PAO Accreditation (`A2LA-XXXX-XX` / `3PAO-XXXX`), and **3PAO Independence** conflict-of-interest linter.
   - **FIPS 199 High-Water Mark Categorizer** (`LOW`: 156 controls, `MODERATE`: 323 controls, `HIGH`: 410 controls, `LI_SAAS`: 125 controls) with US Sovereign Boundary & FedRAMP High GovCloud + US-Person enforcement.
   - Full 20-family NIST SP 800-53 Rev. 5 control catalog mapped to **FedRAMP 20x Key Security Indicators (KSIs)** plus Annual Core Control 3PAO assessment coverage tracking.
2. **Monthly ConMon RA-5 Scans, POA&M 30/90/180-Day SLA & Deviation Requests**:
   - Enforces all 4 mandatory monthly scan classes (`OS_INFRA`, `WEB_APP_DAST`, `CONTAINER_IMAGE`, `DATABASE`) within 30 days at `>= 95.00%` asset coverage before attesting Monthly ConMon (`FRCM1`).
   - Enforces statutory POA&M remediation windows (**30d HIGH**, **90d MODERATE**, **180d LOW**, and **14d CISA BOD 22-01 KEV**), exact `BigInt` integer-cent remediation budgeting, and Dual-Control SoD clean-rescan closeout (`FRPO1`).
   - Full Deviation Request (`FALSE_POSITIVE`, `OPERATIONAL_REQUIREMENT`, `RISK_ADJUSTMENT`, `VENDOR_DEPENDENCY`) workflow with CISA KEV downgrade guard (`409 KEV_DEVIATION_FORBIDDEN`) and AO Dual-Control approval (`FRDR1`).
3. **Significant Change Request (SCR) Gate & FIPS 140-3 CMVP Inventory (`SC-13`)**:
   - Deterministic Security Impact Analysis (SIA) risk scorer (`0..100`) distinguishing `ADAPTIVE` vs transformative changes (`BOUNDARY_EXPANSION`, `NEW_INTERCONNECTION`, `CRYPTO_SWAP`, `IMPACT_UPGRADE`); requires 3PAO SIA reference & Agency AO pre-approval (`FRSC1`).
   - Validates NIST CMVP certificates, enforces FIPS operating mode, blocks deprecated algorithms (`MD5`, `SHA1`, `RC4`, `3DES`, `TLS-1.0/1.1`), flags expired FIPS 140-2 modules post-sunset (`2026-09-21`), and issues Dual-Control attestations (`FRCR1`).
4. **NIST OSCAL 1.1.2 ConMon Compiler, Cryptographic Trust & Zero-Leakage 3PAO / AO Portal**:
   - Compiles deterministic **NIST OSCAL 1.1.2** `plan-of-action-and-milestones` JSON (`/api/packages/:id/oscal-conmon`) with SHA-256 integrity digest.
   - **8 Native Ed25519 Certificate Types** (`FRAT1`, `FRCM1`, `FRPO1`, `FRDR1`, `FRSC1`, `FRCR1`, `FRWA1`, `FRPR1`) + Dual-Key Rotating JWKS (`/.well-known/jwks.json`) + Offline SDK/CLI verification.
   - **7-Year AES-256-GCM AAD ConMon Vault** (AU-11 / NARA GRS 3.2) with per-package DEK wrapping, KEK rotation, tamper detection (`422`), PMO/IG Legal Hold (`409`), retention lock (`409`), and crypto-shred (`410`).
   - **Zero-Leakage Salted-Scrypt PIN-Gated External Portal (`/portal`, `FRXP1`)** for `3PAO_ASSESSOR`, `AGENCY_AO`, and `FEDRAMP_PMO_REVIEWER` with scoped RFIs and instant JTI revocation (`401`).
   - **6-Role Agency-Scoped RBAC** (`ADMIN`, `ISSO_CISO`, `AGENCY_AO_LIAISON`, `CLOUD_SEC_ENGINEER`, `DOD_DISA_LIAISON`, `AUDITOR`), Non-Waivable Statutory Guard (`403`), Global PMO Freeze (`423`), 24h Posture Radar (`429`), SSRF-guarded Dual-Secret HMAC Webhooks, SSE stream, UTF-8 BOM formula-safe CSVs, XSS-safe A4 ConMon HTML, Prometheus `/metrics`, strict CSP (`script-src 'self'`), and SHA-256 tamper-evident audit chain.

---

## Quick Start

```bash
# Start server (default http://127.0.0.1:3102)
node products/102-fedrampforge/src/server.js

# Run 60-subtest automated commercial verification suite
node --test products/102-fedrampforge/tests/fedrampforge.test.js
```

### Demo RBAC API Keys (`X-API-Key`)

| Role | API Key | Scope |
|---|---|---|
| `ADMIN` | `fedramp_adm_demo_001` | ALL Agencies |
| `ISSO_CISO` | `fedramp_ciso_demo_002` | ALL Agencies (ConMon Approver / Vault Admin) |
| `AGENCY_AO_LIAISON` | `fedramp_ao_demo_003` | ALL Agencies (ATO / DR / SCR Certifier) |
| `CLOUD_SEC_ENGINEER` | `fedramp_eng_demo_004` | ALL Agencies (Author / Scanner / SCR Proposer) |
| `DOD_DISA_LIAISON` | `fedramp_dod_demo_005` | `DOD_DISA` Agency Scope Only |
| `AUDITOR` | `fedramp_aud_demo_006` | Read-Only Observer |

- **Command Studio UI:** `http://127.0.0.1:3102/`
- **External 3PAO / Agency AO Portal:** `http://127.0.0.1:3102/portal` (Demo Invite `pinv_3pao_001` / PIN `3PAO-2026`)
- **1-Line Shadow-DOM Posture Widget:** `<script src="http://127.0.0.1:3102/widget.js" data-base-url="http://127.0.0.1:3102" data-package-id="pkg_gsa_mod_001"></script>`

---

## Official SDK & CLI

```js
const { FedRAMPForgeClient, requireFedRampAuthorized, verifyAtoCertificate } = require('./sdk/index');

const client = new FedRAMPForgeClient({ baseUrl: 'http://127.0.0.1:3102', apiKey: 'fedramp_adm_demo_001' });
const gate = await client.getFedRampGate('pkg_gsa_mod_001'); // { decision: 'PASS', readinessPct: '100.00', ... }

// Express FedRAMP ATO / ConMon Release Gate (HTTP 451 when blocked, HTTP 423 on PMO freeze)
app.post('/api/gov/deploy', requireFedRampAuthorized({ baseUrl, apiKey, packageId: 'pkg_gsa_mod_001' }), handler);
```

```bash
node products/102-fedrampforge/bin/fedrampforge.js validate-id FR230481920
node products/102-fedrampforge/bin/fedrampforge.js fips199 --c LOW --i HIGH --a MODERATE
node products/102-fedrampforge/bin/fedrampforge.js check-poam-sla --severity HIGH --kev
node products/102-fedrampforge/bin/fedrampforge.js check-fips-module --cmvp "#4759" --standard FIPS_140_3
node products/102-fedrampforge/bin/fedrampforge.js fedramp-gate --package pkg_gsa_mod_001 --url http://127.0.0.1:3102
node products/102-fedrampforge/bin/fedrampforge.js oscal-conmon --package pkg_gsa_mod_001 --url http://127.0.0.1:3102
```
