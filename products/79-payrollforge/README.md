# PayrollForge — Self-Hosted Global Contractor & EOR Compliance Studio

> **Zero-Dependency Node.js 18+ Commercial Software** | **OpEx: $0–$5/mo**  
> **Target Pricing:** $39–$149/mo Flat Team SaaS or **$269 Self-Hosted Pro License** (Zero Per-Contractor Seat Tax)  
> **Replaces:** Deel ($49–$599/contractor/mo), Remote.com, Oyster & Papaya Global

---

## Why PayrollForge?

Global startups, B2B SaaS teams, and agencies hiring international contractors routinely pay **$500–$6,000+/month in per-contractor seat taxes** to EOR/contractor platforms — or risk **$50,000–$500,000+ statutory penalties** from IRS worker misclassification, HMRC IR35 failures, missing W-8BEN/W-9 tax forms, and uncollected 24% IRS §3406 backup withholding.

**PayrollForge** runs in a single self-hosted Node.js container with zero external database or runtime dependencies:

- **Deterministic Multi-Jurisdiction Misclassification Scorer**: Evaluates **US IRS Common-Law / DOL Economic Reality**, **UK HMRC IR35 CEST** (Right of Substitution, Control, MoO), and **EU Scheinselbständigkeit / Permanent Establishment (PE) Risk** with exact `BigInt` integer-cent penalty exposure estimation, zero-eval contract/SOW linting (`409 AGREEMENT_LINT_FAILED`), and Dual-Control SoD Ed25519 certification (`PFMC1`).
- **W-9 / W-8BEN / 1099-NEC & Mandatory Backup Withholding Engine**:
  - Validates US SSN/EIN formats (SSA/IRS rules) and enforces the statutory **W-8BEN / W-8BEN-E 3-Calendar-Year Expiry Rule** (valid through Dec 31 of the 3rd succeeding year).
  - Automatically computes **24% IRS §3406 Backup Withholding (`2400 bps`)** for missing/unverified W-9 TINs or active IRS B-Notices, and **30% IRS Chapter 3 Withholding (`3000 bps`)** for US-sourced foreign services without treaty protection.
  - Tracks `$600.00` IRS Form 1099-NEC thresholds and seals Dual-Control `PF1099` filing certificates.
- **Multi-Currency FX-Locked Payouts & Strictly Balanced Double-Entry JEs**: Exact `BigInt` micro-USD FX consolidation (`USD`/`EUR`/`GBP`/`VND`/`SGD`/`CAD`/`AUD`), invoice idempotency deduplication, hard compliance payout gates (`409`/`423`/`451`), balanced JEs (`DR 6210` / `CR 2140` / `CR 2110`), and Dual-Control `PFPY1` payout certificates.
- **7-Year IRS AES-256-GCM AAD Tax Vault & Zero-Leakage Contractor Portal**:
  - Per-contractor DEKs, zero-downtime KEK re-wrap rotation, AAD/ciphertext tamper detection (`422`), 7-year IRS statutory legal hold (`409`), and GDPR Art. 17 crypto-shredding (`410`).
  - Salted-Scrypt PIN-gated **Contractor Self-Service Portal** (`/portal`, `PFCP1` + instant JTI revocation) with strict single-contractor isolation and zero internal risk/penalty leakage.

---

## Quick Start

```bash
# Start PayrollForge (defaults to http://127.0.0.1:3079)
node src/server.js

# Run complete 52-test commercial verification suite
node --test tests/payrollforge.test.js
```

- **7-View Compliance & Payroll Command Studio**: `http://127.0.0.1:3079/`
- **Zero-Leakage Contractor Portal**: `http://127.0.0.1:3079/portal` (Demo Invite: `MAYA-2026-PORTAL` | PIN: `739204`)
- **Offline Ed25519 JWKS**: `http://127.0.0.1:3079/.well-known/jwks.json`
- **Prometheus Metrics**: `http://127.0.0.1:3079/metrics`

---

## Demo 6-Role RBAC Keys

| Role | Demo API Key | Scope & Segregation of Duties |
|---|---|---|
| `ADMIN` | `pf_admin_demo_key_2026` | Full governance, key/KEK rotation, webhooks, legal holds, audit freeze |
| `CONTROLLER` | `pf_controller_demo_key_2026` | Dual-Control approver: certify `PFPY1` payout batches & `PF1099` filings, resolve disputes |
| `LEGAL_COUNSEL` | `pf_legal_demo_key_2026` | Dual-Control certifier: seal `PFMC1` IRS/IR35 determinations & approve `PFWA1` waivers |
| `PEOPLE_OPS` | `pf_people_demo_key_2026` | Onboard contractors, draft assessments, submit tax forms, ingest invoices, draft batches |
| `COUNTRY_MANAGER` | `pf_vn_mgr_demo_key_2026` | Scoped strictly to `VN` contractors (`403 COUNTRY_SCOPE_FORBIDDEN` on US/UK) |
| `AUDITOR` | `pf_auditor_demo_key_2026` | Read-only audit chain, exports, A4 dossiers, vault metadata |

---

## Official SDK & Express ERP Disbursement Gate

```js
const {
  PayrollForgeClient,
  verifyPayoutCert,
  requireContractorPayoutCleared,
  payrollForgeWebhookMiddleware,
} = require('./sdk');

const client = new PayrollForgeClient({
  baseUrl: 'http://127.0.0.1:3079',
  apiKey: process.env.PAYROLLFORGE_API_KEY,
});

// Express AP / Bank Payout Gate — returns HTTP 451 if INSIDE_IR35, expired W-8BEN, open dispute, or uncertified batch
app.post('/erp/disburse-contractor', requireContractorPayoutCleared({ client }), (req, res) => {
  res.json({ released: true, gate: req.contractorPayoutGate });
});
```

---

## Official Async CLI

```bash
# Check ERP contractor payout release gate (exit 0 = ALLOW, exit 2 = BLOCK)
node bin/payrollforge.js payout-gate --contractor ctr_us_maya --period 2026-10 --url http://127.0.0.1:3079

# Run local HMRC IR35 / IRS misclassification scoring
node bin/payrollforge.js score-misclass --country GB --fixed-schedule --direct-supervision --no-substitution --single-client-bps 10000

# Lint a UK contractor agreement for Right-of-Substitution & IP assignment
node bin/payrollforge.js lint-contract --country GB --has-substitution false
```
