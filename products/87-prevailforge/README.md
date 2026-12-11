# PrevailForge

> **Self-Hosted Davis-Bacon & State Prevailing Wage Certified Payroll (WH-347), Fringe-Benefit Annualization & IRA 15% Apprenticeship Ratio Studio + Zero-Leakage GC Subcontractor Payroll Portal**

**Zero-Dependency Node.js 18+ | ~$0–$5/mo Operating Cost | Replaces LCPtracker, eMars, Elation Systems & Points North ($15k–$60k+/yr Contracts)**

---

## Commercial Positioning & Pricing

| Tier | Pricing | Ideal Buyer |
|---|---|---|
| **Team SaaS** | **$39–$149/mo** (flat, unlimited projects, subcontractors, weekly WH-347 filings & IRA apprenticeship ledgers — **0% per-subcontractor seat tax**) | Public-Works General Contractors, IRA Clean-Energy Solar/BESS/EV EPC Developers & Construction Subcontractors |
| **Self-Hosted Pro License** | **$269 one-time** (air-gapped single container) | Clean-Energy Tax-Equity Investors, Infrastructure GCs & Construction CFO/Compliance Teams |

---

## Core Capabilities

1. **Davis-Bacon, CWHSSA, State Little DBA & IRA PWA Engine (`src/wage-engine.js`)**
   - **6 Authentic Statutory Regimes**: Federal Davis-Bacon (`FED_DBA` 29 CFR Part 5), IRS Inflation Reduction Act 5x Tax Credit PWA (`IRA_PWA` IRC §45(b)(7)-(8)), California DIR (`CA_DIR` daily >8h OT / >12h DT), New York NYSDOL Article 8 (`NY_NYSDOL`), Washington L&I (`WA_LNI`), and Massachusetts DLS (`MA_DLS` strict anti-offset).
   - **Exact `BigInt` 29 CFR §5.25–§5.28 Fringe-Benefit Annualization**: divides employer annual fringe contributions over **all** annual hours worked (public + private) to prevent illegal over-crediting, enforces the 29 CFR §5.25(c)(3) Defined-Contribution immediate-vesting exception, and rejects disallowed non-bona-fide credits (FICA, Workers' Comp, Unemployment, Vehicle/Tool Allowances).
   - **Exact `BigInt` 29 CFR §5.32 Wage & Overtime Compliance**: enforces that excess fringe **never** offsets a cash base-wage shortfall, excess cash base can satisfy fringe (except `MA_DLS`), OT 1.5x/2.0x applies strictly to **base rate** while fringe is owed at 1.0x on **all** hours, and upgrades unregistered or over-ratio apprentices to 100% journeyworker wages.
   - **IRS §45(b)(7)/(8) Cure & Penalty Calculators + Zero-Eval Payroll Linter**: computes exact daily statutory interest (Fed Short-Term + 6%), standard 1x/$5k vs intentional-disregard 3x/$10k worker penalties, $50/$500 per-hour apprenticeship penalties, and flags Copeland Anti-Kickback unauthorized deductions, missing Statements of Compliance, and CA daily OT misclassifications.

2. **Wage Determinations, Weekly Certified Payrolls (WH-347) & Restitution Ledger (`src/payroll-engine.js`)**
   - Validates SAM.gov WD format (`^[A-Z]{2}\d{8}$`, `422`), enforces Dual-Control SoD WD Certification (`409 SELF_APPROVAL_FORBIDDEN`, Ed25519 **`PFWG1`**).
   - Idempotent weekly WH-347 ingestion (`409 DUPLICATE_PAYROLL_WEEK`, `423 PERIOD_LOCKED`, `423 AUDIT_FREEZE_ACTIVE`), supports `NO_WORK_PERFORMED` Statements of Non-Performance, tracks Back-Pay Restitution & IRS Cure payments (`422 INSUFFICIENT_RESTITUTION_AMOUNT`), and enforces Dual-Control SoD WH-347 Certification (`PFPR1`) generating strictly balanced Double-Entry Labor & Restitution GAAP JEs (`Debits === Credits`).

3. **IRA 15% Apprenticeship Ratio, Good-Faith Effort (GFE) & Tax-Credit / Draw Gate (`src/ira-engine.js`)**
   - Tracks project-level `BigInt` basis-point apprentice labor-hour ratios (15.00% / 12.50% / 10.00% by construction start year), subcontractor 4-worker participation rules, and Registered Apprenticeship Program (RAP) 5-business-day Good-Faith Effort (GFE) letters with 365-day validity.
   - Dual-Control IRS Form 8835/3468 PWA Attestation (**`PFAP1`**), Programmable Progress-Draw / Tax-Credit Gate (`HTTP 451` Express middleware / Async CLI `pwa-gate` exit `0`/`2`), Dual-Control temporary waivers (**`PFWA1`**, strictly forbidding statutory back-pay or Copeland kickback bypasses `409`), and 24h-cooldown Compliance Posture Radar (**`PFPS1`** / `429`).

4. **Zero-Leakage Subcontractor WH-347 Portal (`/portal`, `PFSP1`) & 1-Line Shadow-DOM Widget (`/widget.js`)**
   - Salted-scrypt PIN login issuing HMAC-SHA256 `PFSP1` bearer tokens strictly isolated per subcontractor & project (`403 PORTAL_SUBCONTRACTOR_ISOLATION`), live weekly WH-347 submission, and instant admin JTI revocation (`401 PORTAL_TOKEN_REVOKED`).

5. **Enterprise Security & 7-Year DOL/IRS Evidence Vault**
   - 6-role state-scoped RBAC (`ADMIN`, `COMPLIANCE_CFO`, `LABOR_COMPLIANCE_MGR`, `PROJECT_ENGINEER`, `STATE_COMPLIANCE_MGR` [CA-only across API, Vault & CSV/HTML exports], `AUDITOR`).
   - 7-Year AES-256-GCM AAD Vault (per-subcontractor DEKs, KEK rotation, tamper detection `422`, statutory legal hold `409`, crypto-shredding `410`), dual-key Ed25519 JWKS rotation, prototype-pollution defense (`400`), protocol-first + obfuscated-IP + hex IPv4-mapped IPv6 SSRF guard, dual-secret HMAC-SHA256 webhooks & replay, live SSE, raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, authentic WH-347 Text Dossiers with SHA-256 digest, XSS-safe printable A4 Audit Pack HTML, Prometheus `/metrics`, strict CSP hygiene, and tamper-evident SHA-256 audit chain.

---

## Quick Start

```bash
# Start PrevailForge (default port 3087, zero dependencies)
node products/87-prevailforge/src/server.js

# Run the full 60-test automated verification suite
node --test products/87-prevailforge/tests/prevailforge.test.js
```

- **Command Studio**: `http://localhost:3087/` (Admin API Key: `pf_admin_key`)
- **Subcontractor WH-347 Portal**: `http://localhost:3087/portal` (Demo Invite: `inv_demo_sub_solar`, PIN: `742819`)
- **Ed25519 JWKS**: `http://localhost:3087/.well-known/jwks.json`
- **Prometheus Metrics**: `http://localhost:3087/metrics`

---

## SDK & Async CLI

```js
const {
  PrevailForgeClient,
  verifyWageCertificate,
  verifyPayrollCertificate,
  verifyIraCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  requirePrevailingWageCleared,
  prevailForgeWebhookMiddleware,
} = require('./sdk/index');

const pf = new PrevailForgeClient({ baseUrl: 'http://localhost:3087', apiKey: 'pf_admin_key' });
const gate = await pf.getComplianceGate({ projectCode: 'SOLAR-CA-250MW' });
```

```bash
# Progress-Draw / IRS 5x Tax-Credit Gate (exit 0 = PASS, exit 2 = BLOCKED)
node bin/prevailforge.js pwa-gate --project=SOLAR-CA-250MW --url=http://localhost:3087
node bin/prevailforge.js calc-annualized-fringe --plan=HEALTH_WELFARE --annual-cents=1040000 --total-hours-h=208000 --pw-hours-h=104000
node bin/prevailforge.js calc-wage --regime=FED_DBA --req-base=6000 --req-fringe=2500 --paid-base=6000 --paid-fringe=2500 --st-h=4000 --ot-h=500
node bin/prevailforge.js verify-cert <PFPR1_TOKEN> --prefix=PFPR1 --url=http://localhost:3087
```
