# EscheatForge

> **Self-Hosted Unclaimed Property (Escheatment) Dormancy Ledger, *Texas v. New Jersey* Jurisdiction Resolver, Statutory Due-Diligence Radar, NAUPA II Filing Compiler & Zero-Leakage Owner Reactivation Portal**

**Zero-Dependency Node.js 18+ | ~$0–$5/mo Operating Cost | Replaces Sovos Unclaimed Property ($20k–$75k/yr), Tracker PRO / Georgeson ($18k–$60k/yr), Kroll UPExchange & Eisen ($15k–$50k/yr)**

---

## Commercial Positioning & Pricing

| Tier | Pricing | Ideal Buyer |
|---|---|---|
| **Team SaaS** | **$49–$169/mo** (flat, unlimited holders, states & NAUPA II filings) | US Fintechs, Marketplaces, B2B SaaS, Payroll & Stored-Value/Gift-Card Issuers |
| **Self-Hosted Pro License** | **$289 one-time** (air-gapped single container) | Regulated Financial Institutions, Pre-IPO Controllers, Multi-Entity Corporate Treasuries & CPA Unclaimed Property Practices |

---

## Core Capabilities

1. **50-State RUUPA Dormancy Matrix & *Texas v. New Jersey* Resolver (`src/jurisdiction-engine.js`)**
   - Deterministic 1st/2nd/3rd priority jurisdiction binding per ***Texas v. New Jersey*, 379 U.S. 674 (1965)** (Owner Last-Known US State -> Holder State of Incorporation/Domicile e.g. Delaware `DE` -> Transaction State).
   - Authentic NAUPA property type dormancy periods (`CK01` payroll 1yr, `CK15` vendor checks 3yr/5yr DE, `MS08` customer credits, `MS09` refunds, `SD01` gift cards w/ California/Texas statutory exemptions, Ohio ORC §169.01(B)(2) B2B exemption).
   - Built-in static compliance linter (`HTTP 409 RULE_LINT_BLOCKED`) catching illegal premature dormancy overrides, skipped due-diligence windows, excessive DD thresholds, or suppressed Negative ("Zero") Report mandates.
   - Exact `BigInt` integer-cent late statutory interest (6%–12%/yr) + late penalty (10%–25%) exposure calculator for overdue unremitted obligations.
2. **Dormancy Ledger, Owner Clock Reset & Statutory Due-Diligence Engine (`src/property-engine.js`)**
   - Idempotent obligation registration (`409 DUPLICATE_PROPERTY_ITEM`).
   - Verified owner-initiated contact resets the statutory dormancy clock (`OWNER_REACTIVATED`), legally preventing premature escheatment (`409 PREMATURE_ESCHEAT_BLOCKED`), or enables direct owner reissue (`OWNER_CLAIMED`).
   - Enforces state-specific statutory certified-mail rules (e.g. New York `>= $1,000` requires `CERTIFIED_MAIL_RRR`, returning `422 CERTIFIED_MAIL_REQUIRED` if first-class mail is attempted), Return Post Office (RPO) tracking, and Dual-Control SoD Ed25519 **`EFDD1`** Due-Diligence certification (`409 SELF_APPROVAL_FORBIDDEN`).
3. **Authentic Fixed-Width NAUPA II Compiler, Balanced GAAP JEs & Remittance Lock (`src/filing-engine.js`)**
   - Compiles authentic fixed-width ASCII **NAUPA II** files (`1` HOLDER, `6` PROP individual & `AGGR` de-minimis aggregate roll-up, `9` SUMMARY trailer) with deterministic SHA-256 digest.
   - Supports both positive remittances and statutory **Negative ("Zero") Reports** (`DE`, `CA`, `NY`, `TX`, `FL`).
   - Generates zero-drift balanced Double-Entry GAAP Journal Entries (`Total Debits === Total Credits`) for liability reclassification, treasury disbursement, and late penalty contingency reserves.
   - Dual-Control SoD Filing Certification & Lock (**`EFRT1`**, `423 FILING_LOCKED`), Dual-Control VDA Waivers (**`EFWA1`**), Global State Audit Freeze (`423`), Period-Scoped ERP Close Gate (`HTTP 451` / CLI exit `0`/`2`), and 24-Hour Cooldown Posture Radar (**`EFPS1`** / `429`).
4. **Zero-Leakage Owner Reactivation Portal (`/portal`, `EFCP1`) & 1-Line Shadow-DOM Widget (`/widget.js`)**
   - Salted-scrypt PIN authentication issuing HMAC-SHA256 `EFCP1` bearer tokens with instant JTI revocation (`401 PORTAL_TOKEN_REVOKED`) and strict single-owner isolation (`403 PORTAL_OWNER_ISOLATION`).
   - Never leaks internal penalty exposure, audit flags, or other owners' balances.
5. **Enterprise Security & 10-Year RUUPA Audit Controls**
   - 6-role state-scoped RBAC (`ADMIN`, `COMPLIANCE_DIRECTOR`, `TREASURY_CONTROLLER`, `ESCHEAT_ANALYST`, `STATE_FILING_MGR` [state-isolated], `AUDITOR`).
   - Dual-key Ed25519 JWKS rotation (`/.well-known/jwks.json`), 10-Year RUUPA AES-256-GCM AAD Evidence Vault (KEK rotation, tamper detection `422`, legal hold `409`, crypto-shredding `410`), hardened protocol-first + obfuscated-IP + hex IPv4-mapped IPv6 SSRF guard, dual-secret HMAC webhooks with replay, live SSE, raw UTF-8 BOM CSV exports with Excel formula neutralization, XSS-safe A4 Audit Pack HTML, Prometheus `/metrics`, and tamper-evident SHA-256 audit log chain.

---

## Quick Start

```bash
# Start EscheatForge (default port 3082, zero dependencies)
node products/82-escheatforge/src/server.js

# Run the full 56-test automated verification suite
node --test products/82-escheatforge/tests/escheatforge.test.js
```

- **Command Studio**: `http://localhost:3082/`
- **Owner Reactivation Portal**: `http://localhost:3082/portal` (Demo Invite: `inv_demo_owner_ca`, PIN: `739204`)
- **Ed25519 JWKS**: `http://localhost:3082/.well-known/jwks.json`
- **Prometheus Metrics**: `http://localhost:3082/metrics`

---

## SDK & Async CLI

```js
const {
  EscheatForgeClient,
  verifyDueDiligenceCertificate,
  verifyRemittanceCertificate,
  requireEscheatComplianceGate,
  escheatForgeWebhookMiddleware,
} = require('./sdk/index');

const ef = new EscheatForgeClient({ baseUrl: 'http://localhost:3082', apiKey: 'ef_admin_key' });
const gate = await ef.getGate('2026-FALL');
```

```bash
# ERP / Treasury Close Gate (exit 0 = PASS, exit 2 = BLOCKED)
node bin/escheatforge.js escheat-gate --cycle=2026-FALL --url=http://localhost:3082
node bin/escheatforge.js resolve-jurisdiction --owner-state= --type=MS09
node bin/escheatforge.js verify-cert <EFRT1_TOKEN> --prefix=EFRT1
```
