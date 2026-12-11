# TransferForge — Self-Hosted OECD BEPS Intercompany Transfer Pricing Ledger & Elimination Studio

> **Zero-Dependency Node.js 18+ Commercial Software** | **OpEx:** ~$0–$5/mo | **Commercial Pricing:** $49–$169/mo Flat Team SaaS or $289 Self-Hosted Pro License  
> **Displaces:** Orbitax ($30k–$90k/yr), CrossBorder Solutions ($25k–$75k/yr) & Longview Transfer Pricing ($40k–$120k/yr)

---

## 1. Executive Summary & Commercial Value Proposition

Cross-border Series A–D SaaS companies, global engineering agencies, and multi-entity groups (e.g., US HQ + Ireland EMEA IP Hub + Vietnam Contract R&D Center + Germany Limited Risk Distributor) face severe double-taxation exposure, IRS §482 / §6662(e) 20%–40% valuation penalties, OECD BEPS Action 13 Local File mandates, and Vietnam Decree 132/2020/ND-CP Form 01 compliance obligations.

**TransferForge** replaces brittle transfer pricing spreadsheets and $30k+/yr enterprise suites with a single-container, zero-dependency Node.js 18+ engine featuring:

- **Exact Integer-Cent & Integer-bps Arithmetic (`BigInt`)**: Zero IEEE-754 floating-point drift across multi-currency FX consolidation (micro-USD rates), Cost-Plus markups, CUP IP royalties, TNMM Operating Margin true-ups, Residual Profit Splits, and statutory treaty WHT accruals.
- **OECD / IRS §482 Interquartile Range (IQR) Engine**: Deterministic comparable screening, exact Q1/Median/Q3 percentile math, stale >3-year benchmark flagging, routine entity operating-loss detection, and automated median true-up calculation.
- **Multilateral Netting & Zero-Drift Consolidation Elimination**: Offsets reciprocal intercompany legs (e.g., US→IE IP Royalty vs IE→US Shared Services) to minimize wire fees/FX spreads and generates penny-exact balanced elimination journal entries (`Debits === Credits`).
- **Dual-Control Cryptographic Sealing (Ed25519 + Dual-Key JWKS)**:
  - `TPBM1`: Independent Dual-Control Comparable Benchmark Study Seal
  - `TPLC1`: Dual-Control OECD BEPS Action 13 Local File & Period Close Lock (`423 PERIOD_LOCKED`)
  - `TPWA1`: Dual-Control Time-Boxed OECD Exception Waiver (e.g., OECD Para. 1.149 market penetration)
  - `TPPS1`: 24-Hour Cooldown Posture Radar Sweep Certificate
- **AES-256-GCM AAD Encrypted Intercompany Agreement Vault**: Per-entity DEKs wrapped by rotatable KEKs, ciphertext tamper detection (`422`), 10-year statutory tax-audit Legal Hold (`409`), and irreversible crypto-shredding (`410`).
- **Zero-Leakage PIN-Gated External Tax Auditor / Big-4 Portal (`TPAP1`)**: Scoped strictly to authorized entities and fiscal periods with salted `scrypt` PINs, formal Information Document Request (IDR) Q&A threads, and instant JTI revocation (`401`).
- **ERP / CI Close Gate**: Express middleware (`requireTransferPricingCompliant`, HTTP `451`) and Async CLI (`transferforge tp-gate`, exit `0` ALLOW / exit `2` BLOCK).

---

## 2. Quick Start

```bash
# Start TransferForge Command Studio & API (default port 3075)
node products/75-transferforge/src/server.js

# Run the full 46-test automated verification suite
node --test products/75-transferforge/tests/transferforge.test.js
```

- **Command Studio (7 Views):** `http://127.0.0.1:3075/`
- **External Tax Auditor Portal:** `http://127.0.0.1:3075/portal`
- **Public Ed25519 JWKS:** `http://127.0.0.1:3075/.well-known/transferforge-keys.json`
- **Prometheus Metrics:** `http://127.0.0.1:3075/metrics`
- **1-Line Posture Badge Widget:** `<script src="http://127.0.0.1:3075/widget.js" data-base-url="http://127.0.0.1:3075"></script>`

### Demo RBAC API Keys (Seeded)

| Role | Entity Scope | Demo Bearer Key |
|---|---|---|
| `ADMIN` | All Entities | `tp_adm_demo_master_key_0001` |
| `TAX_DIRECTOR` | All Entities | `tp_dir_demo_taxdir_key_0002` |
| `CONTROLLER` | All Entities | `tp_ctl_demo_controller_key_0003` |
| `TP_ANALYST` | All Entities | `tp_anl_demo_analyst_key_0004` |
| `EXTERNAL_AUDITOR` | All Entities (Read/Vault) | `tp_aud_demo_auditor_key_0005` |
| `ENTITY_OBSERVER` | `ent_vn_rd` Only | `tp_obs_demo_vn_only_key_0006` |

---

## 3. REST API Overview

- **Portfolio & CbCR:** `GET /api/portfolio/summary`, `GET /api/cbcr?period=2026-Q3`
- **Entities & FX:** `GET/POST /api/entities`, `POST /api/fx-rates`
- **Benchmarks:** `GET/POST /api/benchmarks`, `POST /api/benchmarks/iqr-preview`, `POST /api/benchmarks/:id/seal` (`TPBM1`)
- **Agreements:** `GET/POST /api/agreements`, `POST /api/agreements/lint`
- **Transactions & True-Up:** `GET/POST /api/transactions`, `POST /api/transactions/:id/true-up`
- **Netting & Eliminations:** `GET /api/eliminations?period=2026-Q3`
- **Local File & Close Gate:** `GET /api/local-files`, `POST /api/local-files/submit`, `POST /api/local-files/certify` (`TPLC1`), `POST /api/gate/evaluate`
- **Governance:** `POST /api/governance/freeze`, `GET/POST /api/waivers`, `POST /api/waivers/:id/approve` (`TPWA1`), `POST /api/waivers/:id/revoke`, `GET /api/radar/sweeps`, `POST /api/radar/sweep` (`TPPS1`)
- **Vault:** `GET/POST /api/vault/artifacts`, `POST /api/vault/artifacts/:id/decrypt`, `POST /api/vault/artifacts/:id/legal-hold`, `POST /api/vault/artifacts/:id/shred`, `POST /api/vault/rotate-kek`
- **Auditor Portal:** `GET/POST /api/portal/invites`, `POST /api/portal/invites/:id/revoke`, `POST /api/portal/auth`, `GET /api/portal/dossier`, `POST /api/portal/idr`, `POST /api/portal/idr/:id/respond`
- **Exports & Audit:** `GET /api/exports/transactions.csv`, `GET /api/exports/eliminations.csv`, `GET /api/exports/cbcr.csv`, `GET /api/exports/local-file.html`, `GET /api/audit`, `GET /api/events` (SSE)

---

## 4. Official SDK, Express Middleware & Async CLI

### SDK & Express ERP Close Gate
```js
const {
  TransferForgeClient,
  requireTransferPricingCompliant,
  verifyLocalFileCert,
} = require('./sdk/index');

const client = new TransferForgeClient({
  baseUrl: 'http://127.0.0.1:3075',
  apiKey: process.env.TRANSFERFORGE_API_KEY,
});

// Block ERP consolidation close with HTTP 451 if intercompany TP is non-compliant
app.post('/erp/close-period', requireTransferPricingCompliant({ client }), (req, res) => {
  res.json({ status: 'CLOSED', tpGate: req.transferPricingGate });
});
```

### Async CLI
```bash
# Offline OECD integer-bps IQR calculation
node bin/transferforge.js iqr --plis 620,740,850,980,1140

# ERP / CI close gate (exit 0 ALLOW, exit 2 BLOCK)
node bin/transferforge.js tp-gate --period 2026-Q3 --url http://127.0.0.1:3075 --key tp_adm_demo_master_key_0001

# Offline Ed25519 certificate verification
node bin/transferforge.js verify-cert --token <TPLC1_TOKEN> --prefix TPLC1 --url http://127.0.0.1:3075
```
