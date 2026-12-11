# GrantForge — Self-Hosted R&D Tax Credit (IRS §41 / SR&ED / UK RDEC) & SBIR Compliance Ledger

> **Stop paying 15%–25% contingency fees on your R&D tax credit.**  
> Self-hosted, zero-dependency Node.js 18+ compliance studio with exact integer-cent IRS IRC §41 Regular/ASC math, 80% "Substantially All" W-2 wage rule, 65%/75% contractor caps, IRC §41(h) $500k startup payroll tax offset, IRC §174 5-yr/15-yr amortization, SBIR double-dip prevention, AES-256-GCM payroll vault, Ed25519 CPA certificates, and a zero-leakage external CPA audit portal.

---

## Commercial Positioning & Pricing

| Metric | Legacy Contingency Vendors (Boast.ai, Clarus R+D, MainStreet, Neo.Tax) | **GrantForge** |
|---|---|---|
| **Fee Model** | **15% – 25% of your tax credit** ($15,000–$125,000/yr) | **$49–$159/mo Flat SaaS** or **$279 Self-Hosted Pro License (0% Contingency Fee)** |
| **Data Residency** | Sensitive W-2 payroll & git repos uploaded to 3rd-party cloud | **100% Self-Hosted** + AES-256-GCM AAD Payroll Vault |
| **Operating Cost** | SaaS lock-in | **$0–$5/mo** (Single-Container Zero-Dependency Node.js 18+) |
| **Audit Defense** | Post-hoc annual spreadsheets | **Contemporaneous SHA-256 Evidence Ledger + Ed25519 `GFQR1`/`GFCR1` Certificates** |

---

## Core Capabilities

1. **Exact Integer-Cent Multi-Jurisdiction Tax Engine (`src/tax-engine.js`)**
   - **US Federal IRC §41 (IRS Form 6765)**: Automatic comparison between **Alternative Simplified Credit (ASC 14% / 6% startup)** and **Regular Method (20% with 50% statutory minimum base floor)**, plus optional **IRC §280C(c) 79% reduced credit election**.
   - **IRC §41(b)(2)(B) "Substantially All" 80% Rule**: Employees spending `>= 80.00%` (`8000 bps`) on qualified non-grant domestic R&D automatically qualify for `100%` of W-2 Box 1 wages.
   - **IRC §41(b)(3) Contract Research Guardrails**: Exact **65% cap** for US contractors, **75% cap** for Qualified Research Consortia, automatic `$0` exclusion for foreign research (`IRC §41(d)(4)(F)`), and strict **Rights & Risk** enforcement (`IRC §41(d)(4)(H)`).
   - **IRC §41(h) Qualified Small Business (QSB) Payroll Tax Offset**: Up to **$500,000/yr** (`$250k` OASDI + `$250k` Medicare) for startups with `< $5M` gross receipts and `<= 5` years of revenue.
   - **IRC §174 Capitalization & Amortization**: Exact half-year convention schedules (5-year domestic vs 15-year foreign R&D).
   - **Canada SR&ED (`CA_SRED`)** (35% CCPC enhanced / 15% general, 80% contractor cap, 55% Proxy Overhead) & **UK Merged RDEC (`UK_RDEC`)** (20% gross / net after corporation tax).
2. **IRS Four-Part Test & Form 6765 Section G Engine (`src/ledger-engine.js`)**
   - Evaluates all 4 statutory prongs + `IRC §41(d)(4)` excluded activity flags, checks `>= 80%` Section G substantiated component coverage, and seals contemporaneous git/Jira/ADR evidence with SHA-256 digests and automatic secret/SSN redaction.
3. **SBIR / STTR Grant Cost-Accounting & Double-Dip Prevention**
   - Tracks Phase I (`33%` subaward cap) and Phase II (`50%` subaward cap) federal grants and automatically excludes grant-funded wages/expenses from IRC §41 QRE.
4. **Dual-Control CPA Certification & Cryptographic Proofs (`src/governance-engine.js`)**
   - Strict Separation of Duties (`409 SELF_APPROVAL_FORBIDDEN`): study preparer cannot self-certify or self-approve exception waivers.
   - Issues native **Ed25519** certificates (`GFQR1` QRE Study, `GFCR1` Tax Credit, `GFWA1` Exception Waiver, `GFPS1` Workspace Posture) verifiable offline via `/.well-known/jwks.json` with zero-downtime key rotation.
5. **AES-256-GCM AAD Payroll Vault (`src/vault-engine.js`)**
   - Stores W-2 registers, Form 941s, contractor SOWs, and IRS IDR responses with AAD tamper detection, KEK rotation, **IRC §6001 7-Year Legal Hold** (`409 LEGAL_HOLD_ACTIVE`), and permanent crypto-shredding (`410`).
6. **Zero-Leakage Salted-Scrypt PIN-Gated CPA Audit Portal (`GFAP1`)**
   - Scoped to one tax year with instant JTI revocation, zero leakage of raw SSNs/other tax years/vault plaintexts, and external CPA concurrence note submission.
7. **Form 6765 JSON, Raw UTF-8 BOM CSVs & Printable A4 Audit Defense HTML (`src/exporters.js`)**
   - Formula-injection-safe CSVs with raw `0xEF 0xBB 0xBF` BOM, XSS-escaped printable A4 IRS Audit Defense Dossier, Prometheus `/metrics`, live SSE stream, and SSRF-hardened dual-secret HMAC webhooks.

---

## Quick Start

```bash
# Start server (Node.js 18+, zero npm install required)
node src/server.js

# Run full 36-test automated verification suite
node --test tests/grantforge.test.js
```

Open **Command Studio** at `http://127.0.0.1:3064/` and **External CPA Audit Portal** at `http://127.0.0.1:3064/portal?slug=cpa-fy2025-audit` (Demo PIN: `20256765`).

---

## Official SDK, Express Middleware & CLI

```js
const { GrantForgeClient, requireGrantComplianceGate, verifyCreditCertificate } = require('./sdk');

const client = new GrantForgeClient({ baseUrl: 'http://127.0.0.1:3064', apiKey: process.env.GRANTFORGE_API_KEY });
const calc = await client.calculateTaxYear('ty_fy2025');
const jwks = await client.getJwks();
```

```bash
# CI / ERP pre-filing readiness gate (exit 0 ALLOW, exit 2 BLOCK)
node bin/grantforge.js filing-gate ty_fy2025 --url http://127.0.0.1:3064 --key $GRANTFORGE_API_KEY
```
