# ApprovalForge

**Self-Hosted B2B Procurement, Multi-Tier Delegation of Authority (DoA) Spend Approval Engine, Department Budget Encumbrance Guard, 3-Way PO-Receipt-Invoice Matcher & Zero-Leakage Vendor PO Portal**

> Built for B2B SaaS CFO, Finance, Procurement & Operations Teams needing SOX/SOC2 spend controls.  
> Drop-in self-hosted alternative to **Zip ($25k–$75k/yr)**, **Coupa**, **Airbase** & **Spendesk**.  
> **Zero external dependencies** (pure Node.js 18+ standard library) · **~$0–$5/mo OpEx** · **$49–$159/mo Flat Team SaaS or $279 Self-Hosted Pro License**.

---

## Key Commercial Capabilities

1. **Declarative Multi-Tier Delegation of Authority (DoA) & OOO Delegations (`src/policy-engine.js`)**
   - Versioned amount-banded DoA policies (`policyVersionSha256` + revision archive), department/category routing, high-risk vendor CFO escalation, time-boxed Out-of-Office (OOO) delegations with amount caps, and **Zero-Eval Static Policy Linter** (`POST /api/policies/lint`, `409 POLICY_LINT_BLOCKED`).
2. **Exact Integer-Cent Department Budget Encumbrance & Spend Freeze Guard (`src/budget-engine.js`)**
   - Real-time `allocatedCents`, `encumberedCents` (pending requisitions + open POs), `spentCents` (3-way cleared invoices), and `availableCents` with zero floating-point drift.
   - Blocks overspend (`409 BUDGET_EXCEEDED`), supports `budget_hold` awaiting Dual-Control CFO Override Waivers (**`AFWA1`**), and enforces Global/Department Spend Freeze (`423`).
3. **Strict Segregation of Duties (SoD) Approval Engine & Ed25519 PO Issuance (`src/workflow-engine.js`)**
   - Enforces SoD across requisitioners and multi-tier approvers (`409 SELF_APPROVAL_FORBIDDEN`, `409 DUPLICATE_TIER_APPROVER`).
   - Final quorum approval automatically issues an immutable Purchase Order (`PO-YYYY-NNNN`) sealed with an Ed25519 **`AFPO1`** certificate.
4. **Deterministic 3-Way PO-Receipt-Invoice Matching & ERP Payment Gate (`src/matching-engine.js`)**
   - Detects duplicate vendor invoices (`409 DUPLICATE_INVOICE`), verifies Goods Receipts (GRN), checks line-item quantity and unit-price tolerance, holds out-of-tolerance invoices (`variance_hold`), and seals clean matches with Ed25519 **`AFMT1`** payment clearance certificates.
   - Exposes `POST /api/gate/evaluate`, Express middleware `requireApprovedPayment`, and Async CLI `payment-gate` (exit `0` ALLOW/WARN, `2` BLOCK) so ERP/AP payout jobs never disburse unapproved or mismatched invoices.
5. **Enterprise Security, Vendor Compliance Vault & Zero-Leakage Vendor Portal (`src/vault-engine.js`, `src/security.js`)**
   - **AES-256-GCM AAD-Bound Vendor Tax/Bank/Quote Vault** with mandatory decrypt audit reason, tamper detection (`422 VAULT_TAMPER_DETECTED`), zero-downtime KEK rotation, and cryptographic shredding.
   - **Salted-Scrypt PIN-Gated Vendor PO Portal** (`/portal/:slug`, `AFVP1` + instant JTI revocation `401 TOKEN_REVOKED`) — vendors view ONLY their own issued POs and submit invoices with zero leakage of internal notes, budgets, or other vendors.
   - 6-role Department/Cost-Center-Scoped RBAC (`af_adm_`, `af_cfo_`, `af_prc_`, `af_apr_`, `af_erp_`, `af_obs_`), dual-key Ed25519 JWKS rotation (`/.well-known/jwks.json`), SSRF-hardened dual-secret HMAC webhooks (`X-ApprovalForge-Signature`), live SSE stream (`/api/stream`), formula-safe raw UTF-8 BOM CSVs, printable A4 SOX Audit Pack HTML, Prometheus `/metrics`, SHA-256 tamper-evident audit chain, and 1-line Shadow-DOM Widget (`/widget.js`).

---

## Quick Start

```bash
node src/server.js
```

- **Command Studio UI:** `http://127.0.0.1:4058/`
- **Demo Vendor PO Portal:** `http://127.0.0.1:4058/portal/acme-cloud-vendor` (Demo PIN: `5824`)
- **Public JWKS:** `http://127.0.0.1:4058/.well-known/jwks.json`
- **Prometheus Metrics:** `http://127.0.0.1:4058/metrics`

### Run Automated Verification Suite

```bash
node --test tests/approvalforge.test.js
```

---

## Official SDK & Express Middleware (`sdk/index.js`)

```js
const {
  ApprovalForgeClient,
  requireApprovedPayment,
  approvalForgeWebhookMiddleware,
  verifyCertificateOffline,
} = require('./sdk');

const client = new ApprovalForgeClient({
  baseUrl: 'http://127.0.0.1:4058',
  apiKey: process.env.APPROVALFORGE_API_KEY,
});

// Block ERP ACH/Wire disbursement until PO + GRN + Invoice pass 3-Way Match Gate
app.post('/api/v1/erp/disburse', requireApprovedPayment({
  client,
  strictZeroVariance: false,
}), disbursePaymentHandler);
```

## Official Async CLI (`bin/approvalforge.js`)

```bash
# Static lint a Delegation of Authority (DoA) policy JSON
node bin/approvalforge.js lint-policy ./doa-policy.json

# ERP Payment Release Gate (exits 0 ALLOW/WARN, 2 BLOCK)
node bin/approvalforge.js payment-gate --po PO-2026-1001 --server http://127.0.0.1:4058 --api-key $APPROVALFORGE_API_KEY

# Offline Ed25519 AFPO1/AFMT1/AFWA1/AFPS1 Certificate Verification
node bin/approvalforge.js verify-cert ./afmt1-cert.json --jwks http://127.0.0.1:4058/.well-known/jwks.json
```

## Embeddable 1-Line Spend Posture Widget

```html
<script src="http://127.0.0.1:4058/widget.js" data-server="http://127.0.0.1:4058" data-portal="acme-cloud-vendor"></script>
```
