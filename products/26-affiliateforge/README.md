# AffiliateForge

**Self-Hosted SaaS Affiliate, Partner Referral Ledger, Double-Entry Commission Payout Engine, Anti-Self-Referral Fraud Guard & Zero-Leakage Partner Portal.**

> Replace Rewardful ($49–$149/mo + revenue caps), FirstPromoter ($49–$149/mo), and PartnerStack ($500–$1,000+/mo) with a zero-dependency, single-container Node.js 18+ partner & commission engine you own forever.

---

## Commercial Value Proposition

| Pain Point | Rewardful / FirstPromoter / PartnerStack | **AffiliateForge** |
|---|---|---|
| **Monthly Pricing & Revenue Caps** | $49–$1,000+/mo + forced tier upgrades as partner revenue scales | **$0/mo OpEx** ($29–$99/mo Flat SaaS or **$249 Self-Hosted Pro License**) |
| **Commission Accounting Accuracy** | Floating-point balances & opaque payout spreadsheets | **Integer-Cent Double-Entry Ledger** + SHA-256 chain & Zero-Drift Trial Balance |
| **Refund Clawbacks After Payout** | Manual spreadsheets or lost payouts | **Automatic Proportional Clawbacks** with negative carry-forward deficit offsets |
| **Self-Referral & Coupon Abuse** | Basic email match only | **7-Signal Fraud Guard** (alias-normalized email, corporate domain, IP hash, fingerprint, disposable domains, rapid click-to-convert, click velocity) |
| **Partner Portal Security** | Shared multi-tenant SaaS cloud | **Zero-Leakage HMAC-Signed Partner Portal** + optional `scrypt` PIN + instant JTI revocation |

---

## Key Features

- **1-Line Attribution Tracker & Signed Cookies (`/widget/:programKey.js`, `/r/:code`)**: First-party signed `af_ref` cookies + `localStorage` fallback, bot-crawler filtering, UTM & Sub-ID campaign tracking, First-Touch customer lock-in (for recurring SaaS renewals) or Last-Touch mode, plus **cookieless promo/coupon code attribution**.
- **Exact Integer-Cent Commission Engine**: Percentage (basis points), flat bounties, automatic tiered commission upgrades (Bronze → Silver → Gold), configurable recurring cycle caps (`recurringMonths`), refund holdback maturity (`holdbackDays`), and **Two-Tier Sub-Affiliate Overrides**.
- **Double-Entry Financial Ledger & Batch Payouts**: Every accrual, override, refund clawback, manual adjustment, and payout disbursement is posted as a balanced double-entry journal (`totalDebitCents === totalCreditCents`) chained with SHA-256 hashes. Export **Wise / PayPal / ACH Mass-Pay UTF-8 BOM CSV**.
- **Stripe / Paddle Billing Webhook Normalizer (`/api/webhooks/billing`)**: Idempotent ingestion of `invoice.paid`, `checkout.session.completed`, `transaction.completed`, and `charge.refunded`.
- **7-View Partner Operations Studio + Zero-Leakage Partner Self-Service Portal**: Live SSE event stream, Sub-ID campaign attribution, Fraud Quarantine Queue, Partner Portal Magic Links + Printable A4 Commission & Tax Statements, Prometheus `/metrics`, Forensic Compliance Bundle JSON, Official Zero-Dependency SDK (`sdk/index.js`), and CLI (`bin/affiliateforge.js`).

---

## Quickstart

```bash
cd products/26-affiliateforge
npm start
```

- **Operations Studio**: `http://127.0.0.1:4026/`
- **Demo Admin Key**: `af_adm_demo_affiliateforge_admin_key_2026`
- **Partner Portal**: Generate a signed Magic Link from **Partners & Portal Links** tab (demo partner Sarah's PIN: `2026`).
- **1-Line Website Tracker**:
  ```html
  <script src="http://127.0.0.1:4026/widget/cloudscale-pro.js" async></script>
  ```

---

## Automated Test Suite

```bash
node --test products/26-affiliateforge/tests/affiliateforge.test.js
```

---

## SDK & CLI Examples

```js
const { AffiliateForgeClient, verifyWebhookSignature } = require('./sdk');

const af = new AffiliateForgeClient({
  baseUrl: 'http://127.0.0.1:4026',
  apiKey: 'af_trk_demo_affiliateforge_tracker_key_2026'
});

await af.recordConversion({
  programId: 'prog_cloudscale',
  externalOrderId: 'inv_2026_9001',
  customerEmail: 'ceo@customer.io',
  amountCents: 29900,
  couponCode: 'SARAH20'
});
```

```bash
node bin/affiliateforge.js health
node bin/affiliateforge.js verify
node bin/affiliateforge.js analytics
```
