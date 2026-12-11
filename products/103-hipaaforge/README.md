# HIPAAForge — Self-Hosted US HIPAA Security Rule (45 CFR Part 164 — 2025/2026 NPRM) & HITECH Compliance Studio

> **Zero-Dependency Node.js 18+ Commercial Platform** | **OpEx:** ~$0–$5/mo | **Pricing:** $49–$159/mo Flat Team SaaS or $279 Self-Hosted Pro License (Zero Per-Clinic / BAA / ePHI-Asset Tax)

**HIPAAForge** replaces Compliancy Group, Accountable HQ, Drata HIPAA Add-Ons, and Censinet ($12k–$60k+/yr) for Healthtech B2B SaaS vendors, Digital Health startups, RCM/Billing Business Associates, and Multi-Clinic Covered Entities. It delivers deterministic 45 CFR §164.308/310/312 & 2025/2026 HHS OCR NPRM control readiness, NIST SP 800-30 Annual Security Risk Analysis (SRA), 45 CFR §164.504(e) Business Associate Agreement (BAA) clause linting & subcontractor flow-down tracking, HITECH 4-factor LoProCo breach adjudication with >=500 HHS OCR 60-day Wall-of-Shame clocks & CMP exposure math, Minimum-Necessary 24h workforce termination access reviews, 72-hour ePHI restoration drills, a 6-year AES-256-GCM ePHI-safe evidence vault, and a Zero-Leakage HHS OCR / Covered-Entity Portal.

---

## Key Commercial Capabilities

1. **45 CFR Part 164 & 2025/2026 HHS OCR NPRM Security Rule Engine**:
   - Authentic **CMS NPI ISO/IEC 7812 Luhn Validator** with the US `80840` healthcare prefix (Type 1 Individual & Type 2 Organization) and **IRS EIN** campus-prefix validator.
   - Covered Entity / Business Associate / Subcontractor BA / Hybrid Entity classifier with HHS OCR scrutiny tiering, 6-year documentation retention, 72h restore RTO, and 24h termination revocation mandates.
   - Authoritative **24-control 45 CFR §164.308 / §164.310 / §164.312 / §164.314 / §164.316 & 2025/2026 NPRM catalog** (mandatory MFA, AES-256 encryption at rest, TLS 1.2+/1.3 in transit, annual ePHI asset map, network segmentation, 6-month vuln scans & annual pentesting).
   - **HIPAA Safe Harbor 18-Identifiers PHI Leak Scanner** automatically blocks raw SSN, MRN, clinical email, DOB, and payment account numbers from unencrypted risk titles, breach summaries, vault titles, and portal RFIs.
2. **Annual Security Risk Analysis (SRA) & BAA Lifecycle (`45 CFR §164.504(e)`)**:
   - Deterministic **NIST SP 800-30 5x5 risk scorer** (CRITICAL `15d`, HIGH `30d`, MODERATE `90d`, LOW `180d` SLAs) with exact `BigInt` integer-cent remediation budgeting, open-CRITICAL SRA certification gate, and Dual-Control SoD remediation closeout (`HPRM1`) + Annual SRA certification (`HPRA1`).
   - Statutory **8-clause BAA linter** covering Permitted Uses, 45 CFR §164 Safeguards, Breach Reporting SLA (`1..1440h`), Subcontractor Flow-Down (`45 CFR §164.308(b)(2)`), PHI Access/Amendment/Accounting, HHS Books Access, Termination Return/Destroy, and 2025 NPRM 24h Contingency Notice, with Dual-Control counter-execution (`HPBA1`).
3. **HITECH 4-Factor LoProCo Breach Adjudicator & 60-Day HHS OCR Wall-of-Shame Studio**:
   - Enforces the **45 CFR §164.402 Safe Harbor Encryption Rule** (NIST SP 800-111 / 800-52 without key compromise -> `SAFE_HARBOR_EXEMPT`; compromised key -> `REPORTABLE_BREACH`).
   - Evaluates all 4 statutory HITECH LoProCo factors (`0..100`), computes `>= 500` individual Wall-of-Shame & Prominent Media Notice obligations, tracks 60-day OCR vs March-1 annual log deadlines, calculates exact `BigInt` 45 CFR §160.404 Tier 1–4 Civil Monetary Penalty (CMP) exposure capped at `$2,134,831/yr`, and certifies filings (`HPBR1`).
4. **2025 NPRM Operations, HHS OCR Audit Protocol Compiler & Cryptographic Trust**:
   - Minimum-Necessary & 24h workforce termination access review attestation (`HPMN1`) and `<= 72h` immutable backup restoration drill certification (`HPDR1`).
   - Compiles deterministic **HHS OCR Phase 2/3 Audit Protocol JSON** (`/api/entities/:id/ocr-protocol`, `HHS-OCR-HIPAA-AUDIT-PROTOCOL-v2026.1`) with canonical SHA-256 digest.
   - **8 Native Ed25519 Certificate Types** (`HPRA1`, `HPBA1`, `HPBR1`, `HPRM1`, `HPMN1`, `HPDR1`, `HPWA1`, `HPPR1`) + Dual-Key Rotating JWKS (`/.well-known/jwks.json`) + Offline SDK/CLI verification.
   - **6-Year AES-256-GCM AAD ePHI-Safe Evidence Vault** (`45 CFR §164.316(b)(2)(i)`) with per-entity DEK wrapping, KEK rotation, tamper detection (`422`), HHS OCR Legal Hold (`409`), 6-year retention lock (`409`), and crypto-shred (`410`).
   - **Zero-Leakage Salted-Scrypt PIN-Gated External Portal (`/portal`, `HPXP1`)** for `HHS_OCR_INVESTIGATOR`, `COVERED_ENTITY_CISO`, and `EXTERNAL_HIPAA_AUDITOR` with scoped RFIs and instant JTI revocation (`401`).
   - **6-Role Entity-Scoped RBAC** (`ADMIN`, `SECURITY_OFFICER`, `PRIVACY_OFFICER`, `CLINICAL_IT_ENGINEER`, `CLINIC_SITE_LIAISON`, `AUDITOR`), Non-Waivable Statutory Guard (`403`), Global HHS OCR Investigation Freeze (`423`), 24h Posture Radar (`429`), SSRF-guarded Dual-Secret HMAC Webhooks, live SSE, UTF-8 BOM formula-safe CSVs, XSS-safe A4 HHS OCR Dossier HTML, Prometheus `/metrics`, strict CSP (`script-src 'self'`, zero `innerHTML`), and SHA-256 tamper-evident audit chain.

---

## Quick Start

```bash
# Start server (default http://127.0.0.1:3103)
node products/103-hipaaforge/src/server.js

# Run 60-subtest automated commercial verification suite
node --test products/103-hipaaforge/tests/hipaaforge.test.js
```

### Demo RBAC API Keys (`X-API-Key`)

| Role | API Key | Scope |
|---|---|---|
| `ADMIN` | `hipaa_adm_demo_001` | ALL Entities |
| `SECURITY_OFFICER` | `hipaa_sec_demo_002` | ALL Entities (SRA / Drill / Vault / Keys Certifier) |
| `PRIVACY_OFFICER` | `hipaa_prv_demo_003` | ALL Entities (BAA / Breach / Waiver Certifier) |
| `CLINICAL_IT_ENGINEER` | `hipaa_eng_demo_004` | ALL Entities (Author / Control Implementer) |
| `CLINIC_SITE_LIAISON` | `hipaa_site_demo_005` | `MIDWEST_CLINICS` Entity Scope Only |
| `AUDITOR` | `hipaa_aud_demo_006` | Read-Only Observer |

- **Command Studio UI:** `http://127.0.0.1:3103/`
- **External HHS OCR / Covered-Entity Portal:** `http://127.0.0.1:3103/portal` (Demo Invite `pinv_ocr_001` / PIN `OCR-2026`)
- **1-Line Shadow-DOM Posture Widget:** `<script src="http://127.0.0.1:3103/widget.js" data-base-url="http://127.0.0.1:3103" data-entity-id="ent_telehealth_001"></script>`

---

## Official SDK & CLI

```js
const { HIPAAForgeClient, requireHipaaCompliant, verifySraCertificate } = require('./sdk/index');

const client = new HIPAAForgeClient({ baseUrl: 'http://127.0.0.1:3103', apiKey: 'hipaa_adm_demo_001' });
const gate = await client.getHipaaGate('ent_telehealth_001'); // { decision: 'PASS', readinessPct: '100.00', ... }

// Express HIPAA ePHI Release / Deployment Gate (HTTP 451 when blocked, HTTP 423 on HHS OCR freeze)
app.post('/api/clinical/deploy', requireHipaaCompliant({ baseUrl, apiKey, entityId: 'ent_telehealth_001' }), handler);
```

```bash
node products/103-hipaaforge/bin/hipaaforge.js validate-npi 1457829103
node products/103-hipaaforge/bin/hipaaforge.js validate-ein 84-2910482
node products/103-hipaaforge/bin/hipaaforge.js loproco-check --individuals 850
node products/103-hipaaforge/bin/hipaaforge.js check-restore-drill --rto 4.5
node products/103-hipaaforge/bin/hipaaforge.js hipaa-gate --entity ent_telehealth_001 --url http://127.0.0.1:3103
node products/103-hipaaforge/bin/hipaaforge.js ocr-protocol --entity ent_telehealth_001 --url http://127.0.0.1:3103
```
