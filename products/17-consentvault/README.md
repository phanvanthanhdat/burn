# ConsentVault

**Self-Hosted GDPR/CCPA/PDPD Consent Registry, Cookie Banner Studio, DSAR Workflow & Cryptographic Proof-of-Consent Ledger**

> Zero external npm dependencies (pure Node.js 18+). Single-container deployment ($0–$5/mo OpEx). Replace OneTrust ($200–$1,500+/mo) and Cookiebot per-domain/pageview fees with an agency-ready, cryptographically verifiable privacy platform you own completely.

---

## Why Teams & Agencies Buy ConsentVault

| Capability | OneTrust / Cookiebot | ConsentVault |
|---|---|---|
| **Pricing** | $200–$1,500+/mo + per-domain & pageview overages | **$29–$99/mo Agency SaaS** or **$219 Self-Hosted Pro** (unlimited domains & pageviews) |
| **Jurisdiction Engine** | Expensive enterprise add-ons | Built-in **GDPR (EU/UK)**, **CCPA/CPRA (US-CA)**, **Vietnam Decree 13/2023/ND-CP (VN PDPD — 72h SLA & strict no-silence opt-in)** & **Singapore PDPA** |
| **Proof-of-Consent** | Opaque cloud logs | **Native Ed25519 Digital Signatures + SHA-256 Hash-Chained Ledger**, zero-downtime dual-key rotation & offline public verification via `/.well-known/consentvault-keys.json` |
| **Cookie Banner & Script Blocking** | Heavy third-party JS trackers | **1-Line Zero-Dependency Script-Blocking Widget** (`/widget/:siteKey.js`), automatic **`Sec-GPC: 1` Global Privacy Control** enforcement & **Google Consent Mode v2** integration |
| **DSAR & 72h PDPD Workflow** | Separate $500+/mo module | End-to-end Access/Erasure/Withdrawal workflow with statutory SLA countdowns (**30d GDPR / 45d CCPA / 72h VN PDPD**), identity verification codes, automatic consent withdrawal on erasure & **Ed25519-signed Erasure Certificates** |
| **Data Subject Portal** | Custom build required | **Zero-Leakage HMAC-Signed Data Subject Privacy Portal** (`/portal?token=...`) with instant JTI revocation, receipt history, granular toggles & JSON proof download |
| **Audit & Compliance Exports** | Enterprise tier only | **SHA-256 Tamper-Evident Admin Audit Chain**, raw UTF-8 BOM formula-safe CSV, XSS-safe Printable A4 Regulatory Report HTML, Prometheus `/metrics` & Forensic Bundle JSON |

---

## Quick Start (30 Seconds)

```bash
cd products/17-consentvault
node src/server.js
```

Open **http://127.0.0.1:4017** in your browser.
Default Demo Master Admin Key: `cv_adm_demo_master_key_2026` (override via `CONSENTVAULT_ADMIN_KEY`).

Run the full automated verification suite (22 tests):

```bash
node --test tests/consentvault.test.js
```

---

## 1-Line Embeddable Script-Blocking Banner Widget

Add ConsentVault to any website and tag optional scripts with `type="text/plain" data-cv-category="..."`:

```html
<script src="https://consent.yourcompany.com/widget/site_acme_saas.js" async></script>

<!-- Automatically blocked until user grants 'analytics' consent -->
<script type="text/plain" data-cv-category="analytics" src="https://eu.posthog.com/static/array.js"></script>
```

---

## Core Architecture

- `src/policy-engine.js` — Multi-jurisdiction privacy engine (`GDPR`, `CCPA_CPRA`, `VN_PDPD`, `PDPA_SG`, `GLOBAL_DEFAULT`), `Sec-GPC: 1` auto-opt-out rules, immutable policy versioning with re-prompt trigger (`POLICY_RECONSENT_REQUIRED`), and Google Consent Mode v2 mapping.
- `src/consent-engine.js` — Ed25519-signed & SHA-256 hash-chained Proof-of-Consent Receipt Ledger, zero-downtime dual-key rotation, privacy-preserving salted IP/UA hashing, receipt/chain verification, and category opt-in analytics.
- `src/dsar-engine.js` — Statutory DSAR state machine (`access`, `erasure`, `rectification`, `portability`, `opt_out_sale`, `withdraw_consent`), automatic 30d/45d/72h SLA calculation, VN Decree 13 zero-extension enforcement, automatic consent ledger withdrawal on erasure, and Ed25519-signed Fulfillment Certificates.
- `src/security.js` — Native Node.js Ed25519 keypair manager, AES-256-GCM AAD secret envelopes, SSRF Cloud Metadata / RFC1918 IP guard, scoped RBAC tokens (`cv_adm_`, `cv_pub_`, `cv_dpo_`, `cv_obs_`), dual-secret HMAC-SHA256 webhook verification, signed zero-leakage portal tokens, and SHA-256 tamper-evident audit chain.
- `src/webhook-engine.js` — SSRF-guarded outbound compliance webhook dispatcher (`consent.recorded`, `consent.withdrawn`, `dsar.submitted`, `dsar.verified`, `dsar.fulfilled`, `policy.published`).
- `src/exporters.js` — Raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSV, XSS-safe Printable A4 Regulatory Evidence HTML, Prometheus `/metrics`, and Forensic Compliance Bundle JSON.
- `public/banner.js` — Zero-dependency embeddable script-blocking banner widget with GPC detection & `window.ConsentVault` API.
- `sdk/index.js` — Official Zero-Dependency Node.js SDK (`ConsentVaultClient`, offline Ed25519 `verifyReceiptOffline`, `consentGuardMiddleware`, `webhookVerifierMiddleware`).
- `bin/consentvault.js` — Official CLI (`serve`, `health`, `analytics`, `sites`, `record`, `verify-receipt`, `dsar-list`, `dsar-create`, `audit-verify`).

---

## Official SDK Usage

```js
import {
  ConsentVaultClient,
  consentGuardMiddleware,
  webhookVerifierMiddleware
} from './sdk/index.js';

const cv = new ConsentVaultClient({
  baseUrl: 'http://127.0.0.1:4017',
  apiKey: process.env.CONSENTVAULT_KEY
});

// Record an Ed25519-signed proof-of-consent receipt
const { receipt } = await cv.recordConsent({
  siteId: 'site_saigon_pay',
  subjectId: 'usr_9821',
  country: 'VN',
  action: 'custom',
  categories: { functional: true, analytics: true, marketing: false }
});

// Verify receipt signature completely offline using public Ed25519 JWKS
const check = await cv.verifyReceiptOffline(receipt);

// Express middleware: enforce category consent & honor Sec-GPC: 1 headers
app.use('/api/telemetry', consentGuardMiddleware(cv, {
  siteId: 'site_acme_saas',
  requiredCategory: 'analytics'
}));

// Verify signed ConsentVault compliance webhooks
app.post('/webhooks/consentvault', webhookVerifierMiddleware({
  secrets: [process.env.CV_WEBHOOK_PRIMARY, process.env.CV_WEBHOOK_SECONDARY]
}), (req, res) => res.json({ ok: true }));
```

---

## Commercial Licensing & Deployment

- **Self-Hosted Pro License ($219 one-time):** Unlimited client domains, pageviews, consent receipts, DSARs, and team seats inside your own VPC/Docker/Kubernetes infrastructure.
- **Agency Managed SaaS ($29–$99/mo):** Flat predictable pricing for agencies managing multiple client properties.
- **Environment Variables:**
  - `PORT` / `CONSENTVAULT_PORT` (default `4017`)
  - `HOST` (default `127.0.0.1`)
  - `CONSENTVAULT_ADMIN_KEY` (master admin token)
  - `CONSENTVAULT_MASTER_SECRET` (AES-256-GCM encryption KEK for Ed25519 private keys & webhook secrets)
  - `CONSENTVAULT_SIGNING_SECRET` (HMAC secret for zero-leakage Data Subject Portal tokens)
  - `CONSENTVAULT_ALLOW_PRIVATE_URLS` (`false` by default — SSRF guard blocks private/metadata IPs)
