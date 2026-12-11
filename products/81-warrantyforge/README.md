# WarrantyForge

> **Self-Hosted Product Warranty, RMA Claim Adjudication, Serial-Number Fraud Guard, ASC 460 Warranty Reserve Actuarial Ledger & Zero-Leakage Customer RMA Portal**

**Zero-Dependency Node.js 18+ | ~$0–$5/mo Operating Cost | Replaces Tavant Warranty ($40k–$150k/yr), Mize/Syncron ($30k–$120k/yr) & Loop/AfterShip Enterprise ($12k–$50k/yr)**

---

## Commercial Positioning & Pricing

| Tier | Pricing | Ideal Buyer |
|---|---|---|
| **Team SaaS** | **$39–$149/mo** (flat, unlimited serials & RMAs) | Hardware/IoT/Electronics startups, Industrial Equipment OEMs, DTC/B2B hardware brands |
| **Self-Hosted Pro License** | **$269 one-time** (air-gapped single container) | Regulated Medical/Industrial OEMs, Multi-Entity Hardware Manufacturers, Finance & Quality Assurance teams |

---

## Core Capabilities

1. **Warranty Policy Blueprints & Magnuson-Moss / EU 2019/771 Linter (`src/policy-engine.js`)**
   - Strictly separates **Assurance-Type Warranties (FASB ASC 460-10 / IAS 37)** from **Service-Type Extended Warranties (ASC 606 Deferred Revenue)**.
   - Built-in static compliance linter catches **EU Directive 2019/771** `<24 month` consumer floor violations and **Magnuson-Moss Warranty Act (15 U.S.C. §2302(c))** illegal tie-in clauses (*"warranty void if seal broken / third-party repair"*), blocking non-compliant publishes (`HTTP 409 POLICY_LINT_BLOCKED`).
2. **Serialized Asset Registry, Entitlement Resolver & Lot Epidemic Radar**
   - Unique serial registry with duplicate-serial protection (`409 DUPLICATE_SERIAL`), ownership transfers, stolen/scrapped blacklisting, grey-market cross-region detection, prorated coverage schedules, and real-time **Manufacturing Lot Epidemic Defect Detection** (`CRITICAL_EPIDEMIC` when lot failure rate crosses threshold).
3. **RMA Claim Adjudication, 7-Signal Serial Anti-Fraud Guard & NTF Inspection (`src/rma-engine.js`)**
   - Deterministic 7-signal anti-fraud scoring: duplicate active RMA (`409 DUPLICATE_ACTIVE_RMA`), invoice hash reuse across accounts/serials, pre-shipment backdating, stolen serial claims, repeat 90-day serial bursts, grey-market cross-region mismatches, end-of-warranty high-value spikes, and multi-account shipping address velocity.
   - Auto-quarantines critical claims into `FRAUD_HOLD` (`409 FRAUD_HOLD_BLOCKED`).
   - Full bench inspection workflow tracking **No-Trouble-Found (NTF)** rates, defective component SKUs, parts/labor/shipping costs, and Dual-Control SoD Ed25519 **`WFCL1`** claim payout certification (`409 SELF_APPROVAL_FORBIDDEN`).
4. **Supplier / OEM Vendor Recovery Chargebacks (`WFVR1`)**
   - Automatically calculates exact `BigInt` integer-cent supplier chargebacks on certified `SUPPLIER_COMPONENT_DEFECT` RMAs (blocking NTF or non-supplier claims with `422`), producing Dual-Control signed **`WFVR1`** Vendor Recovery Debit Memo certificates.
5. **Exact `BigInt` ASC 460-10 / IAS 37 Warranty Reserve Roll-Forward & Balanced JEs (`src/reserve-engine.js`)**
   - Penny-exact tabular roll-forward (`Opening + Current Provision - Certified Settlements + Epidemic/Estimate Adjustment === Ending Gross Reserve`).
   - GAAP Gross Presentation: tracks **Supplier Vendor Recovery Receivables** separately without improperly netting uncollected receivables against gross warranty liability.
   - Isolates **ASC 606 Service-Type Extended Warranty Deferred Revenue** and straight-line quarterly amortization.
   - Emits zero-drift balanced Double-Entry Journal Entries (`Total Debits === Total Credits`) and Dual-Control SoD Period Close & Lock (**`WFRS1`**, `423 PERIOD_LOCKED`).
6. **Zero-Leakage Customer RMA Portal (`/portal`, `WFCP1`) & 1-Line Shadow-DOM Widget (`/widget.js`)**
   - Salted-scrypt PIN authentication issuing HMAC-SHA256 `WFCP1` bearer tokens with instant JTI revocation (`401 PORTAL_TOKEN_REVOKED`) and strict customer account isolation (`403 PORTAL_CUSTOMER_ISOLATION`).
   - Never leaks internal fraud scores, supplier recovery margins, or other customers' equipment.
7. **Enterprise Security & Audit Controls**
   - 6-role region-scoped RBAC (`ADMIN`, `WARRANTY_DIRECTOR`, `FINANCE_CONTROLLER`, `RMA_ENGINEER`, `REGIONAL_SERVICE_MGR` [region-isolated], `AUDITOR`).
   - Dual-key Ed25519 JWKS rotation (`/.well-known/jwks.json`), 7-Year AES-256-GCM AAD Proof-of-Purchase Vault (KEK rotation, tamper detection `422`, legal hold `409`, crypto-shredding `410`), protocol-first + obfuscated-IP + hex IPv4-mapped IPv6 SSRF guard, dual-secret HMAC webhooks with replay, live SSE, raw UTF-8 BOM CSV exports with Excel formula neutralization, XSS-safe A4 Audit Pack HTML, Prometheus `/metrics`, and tamper-evident SHA-256 audit log chain.

---

## Quick Start

```bash
# Start WarrantyForge (default port 3081, zero dependencies)
node products/81-warrantyforge/src/server.js

# Run the full 56-test automated verification suite
node --test products/81-warrantyforge/tests/warrantyforge.test.js
```

- **Command Studio**: `http://localhost:3081/`
- **Customer RMA Portal**: `http://localhost:3081/portal` (Demo Invite: `inv_demo_nordgrid`, PIN: `482910`)
- **Ed25519 JWKS**: `http://localhost:3081/.well-known/jwks.json`
- **Prometheus Metrics**: `http://localhost:3081/metrics`

---

## SDK & Async CLI

```js
const {
  WarrantyForgeClient,
  verifyClaimCertificate,
  verifyReserveCertificate,
  requireWarrantyReserveGate,
  warrantyForgeWebhookMiddleware,
} = require('./sdk/index');

const wf = new WarrantyForgeClient({ baseUrl: 'http://localhost:3081', apiKey: 'wf_admin_key' });
const gate = await wf.getGate('2026-Q3');
```

```bash
# ERP / CI-CD Close Gate (exit 0 = PASS, exit 2 = BLOCKED)
node bin/warrantyforge.js reserve-gate --period=2026-Q3 --url=http://localhost:3081
node bin/warrantyforge.js entitlement SN-B2-0001 --country=DE
node bin/warrantyforge.js verify-cert <WFCL1_TOKEN> --prefix=WFCL1
```
