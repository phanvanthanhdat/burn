# RoyaltyForge — Self-Hosted IP Licensing, Royalty Accounting & Minimum-Guarantee Recoupment Studio

> **Zero-Dependency Node.js 18+ Commercial Platform** | **$0–$5/mo OpEx** | **Exact BigInt Integer-Cent Royalty & ASC 606 Engine**

**RoyaltyForge** replaces $20,000–$100,000+/yr enterprise IP licensing and royalty platforms (**MetaComet**, **Vistex IP Licensing**, **FADEL IPM Suite**, **Curve Royalty Systems**) with a single-container, zero-dependency Node.js 18+ studio built for **B2B Software/SDK Licensors, Video Game & Media Publishers, Consumer Brand Licensees, and FRAND Patent Vendors**.

---

## Commercial Positioning & Pricing

| Tier | Pricing | Ideal Buyer |
|---|---|---|
| **Team SaaS** | **$49 – $169 / mo** (Flat team pricing, zero per-licensor tax) | Indie game publishers, SDK/OEM software vendors, brand agencies |
| **Self-Hosted Pro License** | **$289 one-time** (Perpetual single-org deployment + SDK + CLI + Portal) | CFO/Controller finance teams requiring air-gapped IP contract & royalty sovereignty |

---

## Core Capabilities

1. **Exact BigInt Integer-Cent Royalty & Multi-Currency FX Engine (`src/royalty-engine.js`)**
   - Supports **Net Receipts** (with automatic contractual deduction caps so licensees cannot zero out net receipts), **Gross Sales**, and **Per-Unit Fixed** (FRAND patent/hardware unit licensing).
   - **Progressive Marginal Tiers** across cumulative lifetime/YTD periods, **Retroactive Cliff Tiers** (repricing cumulative base on threshold crossing minus prior accruals), and **Flat** rates.
   - **Exact Micro-FX Consolidation** (`fxRateMicros = 1_000_000` for 1.000000) with BigInt half-up rounding and zero floating-point penny drift.
   - **Largest-Remainder Co-Licensor Split Waterfall**: guarantees `sum(payeeCents) === totalNetPayableCents` down to the exact cent.

2. **Minimum Guarantee (MG), Advance Recoupment & Opt-In Cross-Collateralization (`src/royalty-engine.js` & `src/settlement-engine.js`)**
   - Tracks opening/closing unrecouped advances with configurable recoupment rate (`0..10000 bps`).
   - **Cross-Collateralization Pools**: only enabled when `crossCollateralAllowed: true` + matching `crossCollateralGroupId` under the same licensor (enforced by static agreement linter).
   - **Annual / Term MG Shortfall True-Up**: automatically accrues minimum-guarantee shortfall when cumulative earned royalties trail the contractual floor.
   - **Reserve for Returns Holdback & Scheduled Release**: holds configurable return reserve (`reserveForReturnsBps`) and automatically releases matured reserves after `reserveHoldPeriods`.

3. **Territory, Channel & Contract Term Guardrails + Multi-Territory WHT**
   - Flags `UNAUTHORIZED_TERRITORY`, `UNAUTHORIZED_CHANNEL`, and `OUT_OF_TERM_SALE` sales automatically on ingestion and blocks the Royalty Payout Gate until resolved or waived via Dual-Control `RFWA1`.
   - Automatic IRS W-9 (0% vs 24% backup WHT) and W-8BEN-E treaty rate vs 30% statutory IRC §1441/§1442 NRA fallback withholding when missing or expired.

4. **Balanced ASC 606 / Royalty Accrual Journal Entries & Strict Dual-Control Certification (`RFAG1` / `RFST1` / `RFRT1`)**
   - Every royalty statement builds zero-drift double-entry JEs (`DR 5120 Royalty Expense`, `CR 1340 Prepaid Advance`, `DR/CR 2145 Reserve for Returns`, `CR 2180 WHT Payable`, `CR 2140 Royalties Payable`) strictly asserting `totalDebitsCents === totalCreditsCents`.
   - Strict Segregation of Duties (`409 SELF_APPROVAL_FORBIDDEN`) prevents preparers from certifying their own IP agreements (`RFAG1`), period statements (`RFST1`), dispute true-ups (`RFRT1`), or compliance waivers (`RFWA1`).
   - **5% Audit-Fee Shift Engine**: when a resolved licensor royalty audit adjustment meets or exceeds `underpaymentPenaltyThresholdBps` (default 500 bps = 5%), automatically triggers `auditFeeShifted: true` and seals an Ed25519 `RFRT1` True-Up Certificate.

5. **Enterprise Security, 7-Year AES-256-GCM Vault & Zero-Leakage Licensor Portal**
   - **AES-256-GCM AAD-Bound Vault** with per-licensor DEKs, KEK rotation, tamper detection (`422`), 7-year statutory legal holds (`409`), and crypto-shredding (`410`).
   - **Zero-Leakage Salted-Scrypt PIN-Gated Licensor Portal (`/portal`, `RFLP1`)** with strict single-licensor isolation (`403`) and instant JTI revocation (`401`).
   - **Dual-Key Ed25519 JWKS** (`/.well-known/jwks.json`), **SHA-256 Tamper-Evident Audit Chain**, **6-Role Territory-Scoped RBAC**, **Protocol-First + Obfuscated-IP + IPv4-Mapped IPv6 SSRF Guard**, **Dual-Secret HMAC-SHA256 Webhooks + Replay**, **Live SSE**, **UTF-8 BOM Formula-Safe CSVs**, **XSS-Safe Printable A4 Audit Dossier**, and **Prometheus `/metrics`**.

---

## Quick Start

```bash
cd products/80-royaltyforge
npm start
# Studio UI:        http://127.0.0.1:3080/
# Licensor Portal:  http://127.0.0.1:3080/portal  (demo: finance@kurogane.jp.example / PIN 884210)
# JWKS Endpoint:    http://127.0.0.1:3080/.well-known/jwks.json
# Metrics:          http://127.0.0.1:3080/metrics
```

## Run Automated Verification Suite

```bash
node --test tests/royaltyforge.test.js
```

## SDK, Express Gate Middleware & CLI

```js
const { RoyaltyForgeClient, requireRoyaltyCompliant, verifyRoyaltyStatementCert } = require('./sdk');

const client = new RoyaltyForgeClient({ baseUrl: 'http://127.0.0.1:3080', apiKey: process.env.ROYALTYFORGE_API_KEY });
// Express ERP Payout Gate (returns HTTP 451 if unresolved territory breaches or high disputes exist)
app.post('/erp/disburse-royalties', requireRoyaltyCompliant({ client }), handler);
```

```bash
# CI/CD or ERP Close Gate (Exit 0 = ALLOW, Exit 2 = BLOCK)
node bin/royaltyforge.js royalty-gate --url http://127.0.0.1:3080 --key rf_admin_demo_key_2026
```
