# CBAMForge

**Self-Hosted EU Carbon Border Adjustment Mechanism (EU 2023/956) Definitive-Regime Embedded-Emissions Ledger, Free-Allocation Phase-Out & CBAM Certificate Surrender Studio + Zero-Leakage Non-EU Producer Portal**

> **Zero External Dependencies (`Node.js 18+` built-ins only)** • **$0–$5/mo OpEx** • **Target Pricing:** $49–$169/mo Flat Team SaaS or $289 Self-Hosted Pro License (Zero Per-Declaration / Per-Supplier Tax — replacing Carbmee, CarbonChain, Prewave & Sphera CBAM).

---

## Core Regulatory Capabilities

1. **EU 2023/956 Annex I & Annex II Embedded-Emissions Engine (`src/cbam-engine.js`)**
   - **EU-27 EORI Validation**: Rejects non-EU jurisdictions (e.g. `US`, `CN`) and malformed EORI lengths deterministically.
   - **Official 8-Digit CN Code Catalog**: Covers all 6 Annex I sectors (`IRON_STEEL`, `ALUMINUM`, `CEMENT`, `FERTILIZERS`, `HYDROGEN`, `ELECTRICITY`) with Annex II indirect-emission scope (`CEMENT` & `FERTILIZERS` include Direct + Indirect in certificate surrender liability; `IRON_STEEL`, `ALUMINUM`, `HYDROGEN`, `ELECTRICITY` charge Direct only while tracking Indirect separately).
   - **Exact `BigInt` Micro-Tonne (`gCO2e`) & Integer-Cent Financial Math**: Zero floating-point drift across complex-good precursor roll-ups (supporting `consumptionBps` > 100%, e.g. 1.08t slab per 1.00t HRC), balanced double-entry carbon accrual journal entries (`Dr. 5210 CBAM Carbon COGS` / `Cr. 2190 Accrued CBAM Liability`, guaranteed `Debits === Credits`).
   - **2026–2034 EU ETS Free-Allocation Phase-Out (Art. 31)**: Exact statutory CBAM Factor schedule (`97.5%` in 2026 down to `0%` in 2034+; `0%` always for Electricity) + Definitive-Regime default-value punitive markup (`+10%` 2026, `+20%` 2027, `+30%` 2028+).
   - **Art. 9 Origin Carbon Price Deduction**: Converts verified origin carbon prices (e.g., UK ETS, TR ETS) via exact micro-FX (`1_000_000 = 1.000000 EUR`), nets out export rebates, caps deduction at gross chargeable emissions (no negative certificates), and rejects unverified carbon price claims.
   - **2025 CBAM Omnibus 50-Tonne Mass De Minimis Tracker**: Cumulative annual mass tracking across mass-based sectors (`50,000 kg` threshold, `40,000 kg` warning radar), while enforcing zero mass exemption for `ELECTRICITY` and `HYDROGEN`.

2. **CBAM Certificate Account, Dual-Control SoD & EU Registry XML (`src/declaration-engine.js`, `src/exporters.js`)**
   - **Art. 22(2) Quarterly Holding Rule**: Enforces `>= 50%` (2025 Omnibus standard) or `>= 80%` (strict legacy mode) YTD certificate holding compliance at quarter-end.
   - **Art. 23(2) Statutory 1/3 Repurchase Cap**: Hard-blocks repurchasing more than `floor(purchased / 3)` certificates (`HTTP 409 REPURCHASE_CAP_EXCEEDED`) and prevents negative balances (`409 INSUFFICIENT_CERTIFICATES`).
   - **Art. 26 Non-Compliance Penalty Radar**: Calculates `€100/tCO2e` statutory penalty exposure alongside remaining surrender obligations.
   - **Dual-Control SoD Ed25519 Certificates (`/.well-known/jwks.json`)**: `CBEM1` (ISO 14065 Verified Emissions), `CBSR1` (CBAM Certificate Surrender Receipt), `CBDC1` (Quarterly/Annual CBAM Declaration + Period Lock `423`), `CBWA1` (Administrative Waiver — strictly forbidding waivers on `UNAUTHORIZED_DECLARANT` or `CERTIFICATE_SURRENDER_SHORTFALL` with `HTTP 403`), `CBPS1` (24h-Cooldown Posture Radar `429`).
   - **EU Definitive Registry XML Compiler (`/api/declarations/:id/xml`)**: XML-escaped structured `<CBAMDeclaration xmlns="urn:eu:cbam:definitive:v1">` with cryptographic seal.

3. **Zero-Leakage External Partner Portal (`/portal`), 7-Year AES-256-GCM Vault & Integration Suite**
   - **7-Year CBAM Evidence Vault (`src/vault-engine.js`)**: Per-installation wrapped DEKs, AES-256-GCM AAD (`cbam-doc:<id>:<inst>:<type>`), zero-downtime KEK rotation, tamper detection (`422`), 7-year legal hold (`409`), and cryptographic shredding (`410`).
   - **Zero-Leakage Partner Portal (`/portal`)**: Salted-scrypt PIN login issuing HMAC-SHA256 `CBPP1` tokens with instant JTI revocation (`401`), strict cross-installation isolation (`403`), and role separation (`NON_EU_PRODUCER` vs `ACCREDITED_VERIFIER`) with zero EU importer commercial pricing exposure.
   - **6-Role Member-State-Scoped RBAC**: Including `DE_IMPORTER_MGR` strictly isolated to `DE` importers, consignments, certificates, declarations, vault docs, and CSV/HTML exports.
   - **Official SDK (`sdk/index.js`) & Async CLI (`bin/cbamforge.js`)**: `CBAMForgeClient`, offline Ed25519 verifiers, Express `requireCbamCleared` (`HTTP 451`), `cbamForgeWebhookMiddleware` (`HTTP 401`), and CLI `customs-gate` (exit `0` PASS / `2` BLOCKED).

---

## Quick Start

```bash
cd products/92-cbamforge
node src/server.js
```

Open:
- **7-View CBAM Command Studio**: `http://127.0.0.1:3092/`
- **Zero-Leakage Non-EU Producer & Accredited Verifier Portal**: `http://127.0.0.1:3092/portal`
  - Non-EU Producer demo invite: `inv_prod_tr` / PIN: `202692`
  - Accredited Verifier demo invite: `inv_verif_tuv` / PIN: `922026`
- **Public Zero-PII Posture Endpoint**: `http://127.0.0.1:3092/api/public/posture`
- **Public JWKS**: `http://127.0.0.1:3092/.well-known/jwks.json`
- **Prometheus Metrics**: `http://127.0.0.1:3092/metrics`

## Verification

```bash
node --test tests/cbamforge.test.js
```

Verified **60/60 automated subtests PASS** (61/61 TAP assertions, exit 0) and `node --check` PASS across all 16 JS bundles.
