# BillingForge

**Self-Hosted SaaS Subscription Billing, Integer-Cent Proration Engine, Smart Dunning Recovery & ASC 606 Revenue Recognition Ledger**

> Zero external npm dependencies (pure Node.js 18+). Single-container deployment ($0–$5/mo OpEx). Eliminate Stripe Billing's 0.5%–0.7% revenue tax and Chargebee/Recurly/Orb's $249–$599+/mo SaaS fees with a zero-drift financial billing core you own completely.

---

## Why B2B & AI SaaS Teams Buy BillingForge

| Capability | Stripe Billing / Chargebee / Orb | BillingForge |
|---|---|---|
| **Pricing** | 0.5%–0.7% GMV revenue tax or $249–$599+/mo + overages | **$49–$199/mo Flat SaaS** or **$299 Self-Hosted Pro** (0% revenue tax, unlimited GMV & invoices) |
| **Integer-Cent Proration Engine** | Opaque floating-point drift / complex preview APIs | **Exact integer-cent mid-cycle proration** (`preview` & `apply`) for upgrades, seat expansions, and downgrades with automatic Customer Credit Balance carry-forward |
| **Hybrid Pricing & Tax Math** | Separate add-ons for metered + tax | Flat, per-seat, tiered, volume, and hybrid flat+metered subscriptions; multi-currency minor units (`USD`, `EUR`, `GBP`, `JPY`, `VND`); coupons, tax-exclusive, tax-inclusive & **EU B2B Reverse-Charge VAT** |
| **Smart Dunning Recovery** | Paid recovery add-ons | Configurable multi-step retry schedule, soft-decline automated recovery reactivation, hard-decline immediate escalation, grace periods & exhaustion policies |
| **ASC 606 / IFRS 15 RevRec** | $500+/mo enterprise accounting tier | Built-in **ASC 606 daily deferred-to-recognized allocation** with zero penny loss invariant, automated credit-note deferral adjustments, **Zero-Drift Double-Entry General Ledger & Trial Balance**, plus MRR/ARR/NRR/GRR waterfall analytics |
| **Cryptographic Invoice Receipts** | Standard PDFs only | **Native Ed25519 Signed Invoice Receipts**, zero-downtime dual-key rotation, `/.well-known/billingforge-keys.json` JWKS discovery & offline SDK verification |
| **Customer Billing Portal & Exports** | Branded vendor redirects | **Zero-Leakage HMAC-Signed Customer Billing Portal** (`/portal?token=...`) with instant JTI revocation, raw UTF-8 BOM formula-safe CSVs (Invoices & GL), XSS-safe Printable A4 Invoices & Executive ASC 606 HTML reports, Prometheus `/metrics` & Forensic Bundle JSON |

---

## Quick Start (30 Seconds)

```bash
cd products/18-billingforge
node src/server.js
```

Open **http://127.0.0.1:3018** in your browser for the **7-View Billing Operations Studio** (and `/portal` for the signed Customer Self-Service Billing Portal).
Default Demo Master Admin Key: `bf_adm_demo_admin_token_2026` (override via `BILLINGFORGE_ADMIN_TOKEN`).

Run the full automated verification suite (23 tests):

```bash
node --test tests/billingforge.test.js
```

---

## Core Architecture

- `src/pricing-engine.js` — Integer-cent pricing engine (`flat`, `per_seat`, `tiered`, `volume`, `metered`), multi-currency minor units, MRR normalization, exact mid-cycle proration math, coupons, tax-exclusive/inclusive & EU B2B reverse-charge VAT calculations.
- `src/billing-engine.js` — Subscription lifecycle state machine (trialing, active, past_due, paused, canceled), idempotent subscription creation, proration previews & mid-cycle changes, customer credit balance auto-application, metered usage deduplication, partial/full invoice payments, credit notes, and Ed25519 invoice receipt signing & verification.
- `src/dunning-engine.js` — Configurable smart dunning policies, soft-decline retry state machine with auto-recovery reactivation, hard-decline immediate escalation, and exhaustion actions.
- `src/revrec-engine.js` — ASC 606 / IFRS 15 exact integer-cent revenue allocation (zero penny loss invariant), scheduled monthly/daily recognition ticks, double-entry General Ledger & zero-drift Trial Balance verification, and SaaS MRR/ARR/NRR/GRR waterfall analytics.
- `src/security.js` — Native Node.js Ed25519 keypair manager, AES-256-GCM AAD secret envelopes, SSRF Cloud Metadata / RFC1918 IP guard, scoped customer-pinned RBAC tokens (`bf_adm_`, `bf_fin_`, `bf_eng_`, `bf_obs_`), dual-secret HMAC-SHA256 webhook signatures, signed zero-leakage portal tokens with JTI revocation, and SHA-256 tamper-evident financial audit chain.
- `src/webhook-engine.js` — SSRF-guarded outbound billing webhook dispatcher with dual-secret rotation (`invoice.created`, `invoice.paid`, `payment.failed`, `dunning.recovered`, `subscription.changed`, `credit_note.issued`).
- `src/exporters.js` — Raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSV exports (Invoices & ASC 606 GL), XSS-safe Printable A4 Invoice & Executive ASC 606 HTML reports, Prometheus `/metrics`, and Forensic Bundle JSON.
- `src/sse-hub.js` & `src/store.js` — Live Server-Sent Events (`/api/stream`) telemetry hub and atomic JSON disk persistence.
- `sdk/index.js` — Official Zero-Dependency Node.js SDK (`BillingForgeClient`, offline Ed25519 `verifyInvoiceReceiptOffline`, `entitlementGuardMiddleware` with HTTP `402 Payment Required` enforcement, and `webhookVerifierMiddleware`).
- `bin/billingforge.js` — Official CLI (`health`, `analytics`, `plans`, `customers`, `subs`, `prorate-preview`, `usage`, `invoices`, `dunning-tick`, `revrec-tick`, `trial-balance`, `audit-verify`).

---

## Official SDK Usage

```js
import {
  BillingForgeClient,
  verifyInvoiceReceiptOffline,
  entitlementGuardMiddleware,
  webhookVerifierMiddleware
} from './sdk/index.js';

const bf = new BillingForgeClient({
  baseUrl: 'http://127.0.0.1:3018',
  apiKey: process.env.BILLINGFORGE_API_KEY
});

// Preview & apply a mid-cycle upgrade with exact integer-cent proration
const { preview } = await bf.previewProration('sub_acme_01', {
  newPlanId: 'plan_scale_annual',
  newQuantity: 10
});
await bf.changeSubscription('sub_acme_01', {
  newPlanId: 'plan_scale_annual',
  newQuantity: 10
});

// Verify an Ed25519-signed invoice receipt offline using public JWKS
const jwks = await bf.getJwks();
const check = verifyInvoiceReceiptOffline(invoice.receipt, jwks);

// Express middleware: enforce active subscription & plan entitlement (HTTP 402 if unpaid)
app.use('/api/pro-feature', entitlementGuardMiddleware({
  client: bf,
  requiredFeature: 'sso_scim',
  allowPastDueGrace: true
}));

// Verify signed BillingForge billing webhooks with dual-secret rotation
app.post('/webhooks/billingforge', webhookVerifierMiddleware({
  secrets: [process.env.BF_WEBHOOK_PRIMARY, process.env.BF_WEBHOOK_SECONDARY]
}), (req, res) => res.json({ ok: true }));
```

---

## Commercial Licensing & Deployment

- **Self-Hosted Pro License ($299 one-time):** Zero revenue tax, unlimited MRR/ARR volume, customers, subscriptions, Ed25519 invoices, ASC 606 ledgers, and team seats inside your own VPC/Docker/Kubernetes infrastructure.
- **Managed SaaS ($49–$199/mo):** Flat predictable pricing with zero GMV percentage cut.
- **Environment Variables:**
  - `PORT` (default `3018`) & `HOST` (default `127.0.0.1`)
  - `BILLINGFORGE_ADMIN_TOKEN` (master admin bearer token)
  - `BILLINGFORGE_MASTER_SECRET` (AES-256-GCM encryption KEK for Ed25519 private keys & webhook secrets)
  - `BILLINGFORGE_PORTAL_SECRET` (HMAC secret for zero-leakage Customer Billing Portal tokens)
  - `BILLINGFORGE_DATA_FILE` (path to atomic JSON state file)
  - `BILLINGFORGE_ALLOW_PRIVATE_WEBHOOKS` (`false` by default — SSRF guard blocks private/metadata IPs)
