# RebateForge — Self-Hosted B2B Rebate, Channel Partner MDF, Volume-Tier Retroactive Accrual & Billback Settlement Engine

> **Zero-Dependency Node.js 18+ Commercial Software** | **OpEx: $0–$5/mo**  
> **Target Pricing:** $49–$169/mo Flat Team SaaS or **$289 Self-Hosted Pro License** (Zero Per-Partner / Revenue-Share Tax)  
> **Replaces:** Enable.com ($25k–$120k/yr), Vistex ($60k–$250k/yr), PROS & Flintfox

---

## Why RebateForge?

Manufacturers, B2B hardware/software vendors, and distributors routinely lose **2%–6% of net margin** to manual rebate spreadsheets, unaccrued retroactive tier cliffs, duplicate channel MDF claims, and Ship-and-Debit SPA double-dipping. Enterprise rebate suites charge $25,000–$250,000/year plus long consulting implementations.

**RebateForge** deploys in 10 seconds as a single self-hosted Node.js container with zero external database or runtime dependencies:

- **Exact BigInt Integer-Cent & Basis-Point Math**: Zero floating-point drift across **Retroactive ("Cliff / All-Units") Tiers**, **Marginal ("Stepped / Progressive") Slabs**, **YoY Growth Kickers** (incremental or all-volume), **Per-Unit Fixed Rebates**, return/credit-memo clawbacks, excluded SKUs, SPA anti-stacking, and maximum liability caps.
- **ASC 606 / IFRS 15 Variable-Consideration Accrual & Balanced JE Engine**: Applies variable-consideration constraint haircuts (`asc606ConstraintBps`), calculates exact period-to-date true-up deltas, posts strictly balanced double-entry journal entries (`DR 4910 Rebate Contra-Revenue` / `CR 2150 Accrued Rebate Liability`, asserting `Debits === Credits`), and enforces Dual-Control SoD period locks (`RFAC1` + HTTP `423 PERIOD_LOCKED`).
- **Channel Partner MDF Co-Op & Anti-Duplicate Fraud Guard**: Enforces budget caps, co-op match bps (e.g. 50%), eligible marketing categories, statutory claim deadlines (`409 CLAIM_WINDOW_EXPIRED`), Dual-Control approval, and **Anti-Duplicate Invoice & Proof-of-Performance SHA-256 Fraud Detection** (`409 DUPLICATE_MDF_CLAIM`).
- **Ship-and-Debit Special Pricing Agreement (SPA) Billbacks**: Validates active SPA agreements, ship dates, authorized SKUs/end-customers, and quantity caps (`422 SPA_CAP_EXCEEDED`), while automatically excluding SPA-claimed volume from volume rebate agreements (`excludeSpaFromVolume: true`) to block double-dipping.
- **Dual-Control Settlement Certification & ERP Payout Release Gate**: Consolidates Volume Rebates + Approved MDF + Approved SPA Billbacks into certified statements (`RFST1`) with automated Clearance JEs (`DR 2150` / `CR 1210` or `2010`), dispute holds, Express `requireRebatePayoutCleared` middleware (HTTP `451`), and CI/ERP CLI `rebate-gate` (exit `0` / `2`).
- **Cryptographic Governance & 7-Year Evidence Vault**:
  - Offline-verifiable Ed25519 certificates (`RFAG1`, `RFAC1`, `RFST1`, `RFWA1`, `RFPS1`) with zero-downtime dual-key JWKS rotation (`/.well-known/jwks.json`).
  - AES-256-GCM AAD-bound 7-Year IRS/SOX Rebate Contract & MDF PoP Vault with per-partner DEKs, KEK re-wrap rotation, tamper detection (`422`), statutory legal hold (`409`), and crypto-shredding (`410`).
  - Zero-Leakage Salted-Scrypt PIN-Gated **Distributor/Reseller Portal** (`/portal`, `RFPP1` + instant JTI revocation) where partners track their distance to the next retroactive cliff, submit MDF claims, and file disputes without ever seeing other partners' pricing.

---

## Quick Start

```bash
# Start RebateForge (defaults to http://127.0.0.1:3078)
node src/server.js

# Run full 50-test automated verification suite
node --test tests/rebateforge.test.js
```

- **7-View Finance & Channel Command Studio**: `http://127.0.0.1:3078/`
- **Zero-Leakage Distributor/Reseller Portal**: `http://127.0.0.1:3078/portal` (Demo Invite: `APEX-Q4-PORTAL` | PIN: `482910`)
- **Offline Ed25519 JWKS Endpoint**: `http://127.0.0.1:3078/.well-known/jwks.json`
- **Prometheus Metrics**: `http://127.0.0.1:3078/metrics`

---

## Demo RBAC API Keys

| Role | Demo API Key | Scope & Segregation of Duties |
|---|---|---|
| `ADMIN` | `rf_admin_demo_key_2026` | Full governance, key rotation, webhooks, legal holds |
| `CONTROLLER` | `rf_controller_demo_key_2026` | Dual-Control approver: sign `RFAG1`, lock `RFAC1`, approve MDF, certify `RFST1` |
| `CHANNEL_OPS` | `rf_channel_demo_key_2026` | Partner setup, draft agreements, MDF budgets, SPA claims |
| `FINANCE_ANALYST` | `rf_analyst_demo_key_2026` | Ingest invoices/credit memos, post ASC 606 JEs, draft settlements |
| `PARTNER_MANAGER` | `rf_vn_mgr_demo_key_2026` | Scoped strictly to `prt_saigon_vn` (cross-partner isolation enforced) |
| `AUDITOR` | `rf_auditor_demo_key_2026` | Read-only audit chain, exports, dossiers, vault metadata |

---

## Official SDK & Express ERP Gate Middleware

```js
const {
  RebateForgeClient,
  verifySettlementCert,
  requireRebatePayoutCleared,
  rebateForgeWebhookMiddleware,
} = require('./sdk');

const client = new RebateForgeClient({
  baseUrl: 'http://127.0.0.1:3078',
  apiKey: process.env.REBATEFORGE_API_KEY,
});

// Express ERP / AP Payout Gate — returns HTTP 451 if open dispute, unlocked period, or unsigned agreement
app.post('/erp/release-rebate-payout', requireRebatePayoutCleared({ client }), (req, res) => {
  res.json({ released: true, gate: req.rebatePayoutGate });
});

// Offline Ed25519 verification of RFST1 Settlement Certificate
const jwks = await client.getJwks();
const check = verifySettlementCert(settlement.certificate.token, jwks);
```

---

## Official Async CLI

```bash
# Check ERP payout release gate (exit 0 = CLEARED, exit 2 = BLOCKED)
node bin/rebateforge.js rebate-gate --partner prt_apex_na --period 2026-Q3 --url http://127.0.0.1:3078

# Simulate retroactive cliff vs marginal slabs locally (exact BigInt integer cents)
node bin/rebateforge.js simulate-tier --type RETROACTIVE_TIER --volume-cents 25000000

# Verify an Ed25519 certificate offline against JWKS
node bin/rebateforge.js verify-cert --token "RFST1...." --prefix RFST1 --url http://127.0.0.1:3078
```
