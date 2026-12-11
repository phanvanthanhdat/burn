# ChargebackForge

**Self-Hosted Payment Dispute & Chargeback Representment Studio, Visa CE 3.0 / Mastercard Evidence Pack Compiler, VAMP Ratio Radar & Zero-Leakage Acquirer Portal**

> **0% Contingency Fee.** Replace Chargeflow (25% recovery fee), Justt (15–30% fee), Midigator & Chargebacks911 with a zero-dependency Node.js 18+ commercial engine running at ~$0–$5/mo OpEx.

---

## Commercial Positioning & Pricing

| Tier | Pricing | Target Buyer |
|---|---|---|
| **Managed Flat Team SaaS** | **$49 – $169 / mo** (0% contingency fee) | B2B SaaS, Subscription Businesses, Marketplaces, E-Commerce |
| **Self-Hosted Pro License** | **$289 one-time** | Payment Facilitators (PayFacs), Regulated Fintechs, High-Volume Merchants |
| **Operating Cost (OpEx)** | **$0 – $5 / mo** | Single zero-dependency Node.js 18+ container, atomic local disk persistence |

---

## Key Capabilities

1. **Deterministic Visa Compelling Evidence 3.0 (CE 3.0 — RC 10.4) Engine (`src/ce3-engine.js`)**
   - Enforces exact Visa CE 3.0 qualification rules: `>= 2` prior undisputed, settled transactions for the same cardholder fingerprint aged **120–365 days** prior to the disputed transaction, matching `>= 2` core elements (`accountId`, `ipAddress`, `deviceId`, `shippingAddressHash`) with **mandatory `ipAddress` or `deviceId` overlap**.
   - Auto-seals cryptographically verifiable **Ed25519 `CBCE1`** Compelling Evidence Attestation Certificates and excludes qualified disputes from the net Visa VAMP numerator.

2. **Visa VAMP (2025/2026 Unified TC40 + TC15) & Mastercard ECM Ratio Kill-Switch Radar (`src/vamp-engine.js`)**
   - Exact integer basis-point (`100 bps = 1.00%`) tracking of Gross vs Net VAMP ratios, Visa Enumeration rates, and Mastercard ECM/HECM thresholds per Merchant ID (MID).
   - **Verifi RDR & Ethoca Pre-Dispute Auto-Deflection Engine**: Auto-refunds low-ticket alerts or elevated-VAMP-zone alerts (`VAMP Shield`) before they become formal chargebacks, quantifying saved VAMP bps and avoided `$8/event` VAMP excessive fees.

3. **Card-Network Reason Code, 3DS2 Liability Shift & Net-EV ROI Intelligence (`src/network-engine.js`)**
   - Built-in catalog of **Visa, Mastercard, American Express & Discover** reason codes, statutory response deadlines (20/30/45 days), and mandatory evidence checklists.
   - Deterministic **3DS2 ECI/CAVV** liability shift evaluation (`05`/`06` Visa/Amex/Discover, `02`/`01` Mastercard).
   - Exact integer-cent Expected Value calculator with hard **`409 NEGATIVE_EV_GUARD`** preventing unprofitable sub-$20 fights.

4. **Representment Evidence Pack Compiler & Strict Dual-Control SoD (`src/dispute-engine.js`)**
   - Hard submission guards: **`409 EVIDENCE_INCOMPLETE`**, **`409 DEADLINE_EXPIRED`**, **`409 NEGATIVE_EV_GUARD`**, and **`423 PROCESSING_FROZEN`**.
   - High-value disputes (`>= $1,000` default) and Pre-Arbitration enforce 2-stage **Segregation of Duties (`409 SELF_APPROVAL_FORBIDDEN`)** and seal **Ed25519 `CBRE1`** Representment Pack Certificates.

5. **AES-256-GCM AAD Cardholder Evidence Vault (`src/vault-engine.js`)**
   - Envelope encryption (per-artifact random 256-bit DEK wrapped by rotatable KEK) with AAD binding.
   - Automatic **PCI-DSS Luhn PAN auto-scrubbing**, mandatory audit reason on decryption, tamper detection (`422 VAULT_INTEGRITY_ERROR`), KEK rotation, 540-day Arbitration Legal Hold (`409 LEGAL_HOLD_ACTIVE`), and GDPR/PCI crypto-shredding (`410 ARTIFACT_SHREDDED`).

6. **MID Risk Gate, Dual-Control Waivers (`CBWA1`) & 24h-Cooldown Radar (`CBPS1`) (`src/governance-engine.js`, `src/radar-engine.js`)**
   - Runtime checkout/payout risk gate (`POST /api/gate/evaluate`), Express middleware `requireHealthyMidGate` (HTTP `451`), and Async CLI `vamp-gate` (exit `0` ALLOW / exit `2` BLOCK).
   - Dual-key zero-downtime **Ed25519 JWKS rotation** (`/.well-known/jwks.json`).

7. **Zero-Leakage PIN-Gated Acquirer/PSP Portal (`/portal`) & 7-View Command Studio (`/`)**
   - Salted-scrypt PIN-gated `CBAP1` sessions with instant JTI revocation (`401 TOKEN_REVOKED`) and zero exposure of internal API keys, KEKs, or sibling MIDs.
   - Strict CSP (`script-src 'self'; style-src 'self'`, zero inline scripts/styles/handlers/`innerHTML`) plus 1-line Shadow-DOM posture badge (`/widget.js`).
   - Wire-verified raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSV exports, XSS-safe printable A4 Evidence Packs & Executive Dossiers, Forensic JSON, Prometheus `/metrics`, live SSE (`/api/events`), and protocol-first SSRF-hardened Dual-Secret HMAC-SHA256 webhooks.

---

## Quick Start

```bash
# Start ChargebackForge Studio (zero npm install required, Node.js 18+)
node products/70-chargebackforge/src/server.js

# Run the 40-test end-to-end verification suite
node --test products/70-chargebackforge/tests/chargebackforge.test.js
```

Open `http://127.0.0.1:4070/` and authenticate with the demo Admin key printed at startup:
- Admin: `cb_adm_demo_admin_key_chargebackforge_2026`
- Risk Manager: `cb_rsk_demo_risk_key_chargebackforge_2026`
- Finance Controller: `cb_fin_demo_finance_key_chargebackforge_2026`
- Dispute Analyst: `cb_ops_demo_analyst_key_chargebackforge_2026`
- Acquirer Liaison: `cb_acq_demo_acquirer_key_chargebackforge_2026`
- Observer: `cb_obs_demo_observer_key_chargebackforge_2026`

---

## Official SDK & Express Middleware (`sdk/index.js`)

```js
const {
  ChargebackForgeClient,
  verifyCertificateOffline,
  requireHealthyMidGate,
  chargebackForgeWebhookMiddleware,
} = require('./sdk/index');

const client = new ChargebackForgeClient({
  baseUrl: 'http://127.0.0.1:4070',
  apiKey: process.env.CHARGEBACKFORGE_API_KEY,
});

// Block checkout/payout with HTTP 451 if MID breaches Visa VAMP or Mastercard ECM
app.post('/checkout', requireHealthyMidGate({ client, getMerchantId: (req) => req.body.merchantId }), handler);

// Verify dual-secret HMAC-SHA256 webhook deliveries
app.post('/webhooks/chargeback', chargebackForgeWebhookMiddleware({ secret: process.env.WH_SECRET }), handler);
```

## Official CLI (`bin/chargebackforge.js`)

```bash
node bin/chargebackforge.js reason-code --network VISA --code 10.4
node bin/chargebackforge.js vamp-gate --url http://127.0.0.1:4070 --key cb_adm_demo_admin_key_chargebackforge_2026 --mid MID-SAAS-US-01
node bin/chargebackforge.js ce3-check --url http://127.0.0.1:4070 --key cb_adm_demo_admin_key_chargebackforge_2026 --mid MID-SAAS-US-01 --fp fp_visa_acme_9911 --account acct_acme_corp --ip 203.0.113.45
node bin/chargebackforge.js verify-cert --cert cert.json --jwks jwks.json
```
