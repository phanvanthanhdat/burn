# FreightForge

> **Self-Hosted Freight Audit, Parcel/LTL/Ocean Detention & Demurrage Recovery Studio, NMFC/DIM-Weight Carrier Overcharge Detector, Carmack Claim SLA Engine & Zero-Leakage Carrier Dispute Portal**

**Zero-Dependency Node.js 18+ | ~$0–$5/mo Operating Cost | Replaces Trax Technologies, Cass Information Systems, nVision Global & Loop Logistics ($20k–$80k/yr + 25–50% Gainshare Fees)**

---

## Commercial Positioning & Pricing

| Tier | Pricing | Ideal Buyer |
|---|---|---|
| **Team SaaS** | **$39–$149/mo** (flat, unlimited rate cards, shipments, invoice audits & carrier claims — **0% gainshare contingency fee**) | B2B Manufacturers, Omnichannel E-Commerce Brands, Distributors & Supply-Chain Finance Teams |
| **Self-Hosted Pro License** | **$269 one-time** (air-gapped single container) | High-Volume Shippers, 3PL Audit Desks, Logistics Controllers & ERP Finance Teams |

---

## Core Capabilities

1. **Exact `BigInt` Tariff, DIM-Weight, NMFC 18-Tier Density, FTL Detention & OSRA 2022 Engine (`src/tariff-engine.js`)**
   - **Parcel DIM-Weight Breach Detection**: exact integer ceiling arithmetic comparing contracted DIM divisors (e.g., `166`) against carrier retail divisor downgrades (`139`), preventing silent dimensional overcharges.
   - **Official NMFC 18-Tier Density-to-Class Engine**: exact hundredths-of-PCF (`minPcfX100`) classification from Class `50` (`>= 50 PCF`) to Class `500` (`< 1 PCF`), catching unauthorized LTL carrier reclassifications lacking a Weight & Inspection (W&I) certificate.
   - **OSRA 2022 / FMC 46 CFR Part 541 (§541.7) Ocean D&D Validator**: enforces the mandatory 30-day VOCC/MTO billing deadline and statutory invoice elements; invoices billed >30 days past container return or missing required fields are flagged `BLOCKED_OSRA_INVALID` ($0 legally collectible). Excludes carrier/port fault days from billable demurrage.
   - **FTL Detention Calculator**: quarter-hour ceiling billing after contractual free time (default 120 minutes) with automatic waiver when carrier arrives late for appointment.
   - **Static Carrier Invoice Compliance Linter**: zero-eval multi-violation pre-check for DIM breaches, unauthorized NMFC reclasses, OSRA violations, and missing Proof of Delivery (POD).

2. **Multi-Mode Freight Audit, Duplicate PRO/BOL Guard & Balanced GL Allocations (`src/audit-engine.js`)**
   - Supports `PARCEL`, `LTL`, `FTL`, and `OCEAN_DRAYAGE` carrier rate cards with contracted fuel surcharge (`contractFscBps`), accessorial contract caps (`LIFTGATE`, `RESIDENTIAL`, `INSIDE_DELIVERY`, `LIMITED_ACCESS`, `ADDR_CORR`), auto-approve tolerance, and dual-control thresholds.
   - **Duplicate PRO/BOL/Tracking Guard (`HTTP 409`)**: prevents carrier double-billing across overlapping invoice uploads.
   - **100% Parcel GSR (Guaranteed Service Refund) Detection**: automatically flags late guaranteed express/air shipments eligible for full transportation refund within the 15-day carrier tariff window.
   - **Zero-Drift Double-Entry GL Allocation JEs**: balanced freight expense, short-pay variance, and carrier AP entries (`Total Debits === Total Credits`), plus Strict SoD Dual-Control Certification issuing offline-verifiable Ed25519 **`FFAU1`** certificates (`409 SELF_APPROVAL_FORBIDDEN`, `409 OSRA_INVOICE_UNCOLLECTIBLE`).

3. **Carmack / Overcharge / GSR / OSRA Claims SLA Engine, AP Settlement Batches & Release Gate (`src/claim-engine.js`)**
   - Tracks 4 statutory claim regimes (`CARMACK_49_USC_14706` 9-month / 274d window with released-value per-lb carrier liability cap, `OVERCHARGE_49_USC_13710` 180d window, `FMC_OSRA_46_CFR_541` 30d window, and `PARCEL_GSR_SERVICE_GUARANTEE` 15d window).
   - Blocks time-barred submissions (`409`), issues Ed25519 **`FFCL1`** claim submission certificates with evidence digests, enforces Strict SoD on >= $500 claim settlements, and posts balanced recovery GL JEs.
   - **AP Settlement Batches & ERP Payment Release Gate (`FFST1`, `HTTP 451`)**: blocks uncertified, missing-POD (`MISSING_SIGNED_POD`), or OSRA-invalid invoices from AP release unless cleared by a Dual-Control **`FFWA1`** governance waiver (never overrides Global Audit Freeze `423`).
   - **Recovery Radar (`FFPS1`)**: portfolio-wide overcharge, pending claim SLA, and OSRA uncollectible exposure snapshots.

4. **Zero-Leakage Carrier Dispute Portal (`/portal`, `FFCP1`) & 1-Line Shadow-DOM Recovery Widget (`/widget.js`)**
   - Salted-scrypt PIN authentication issuing HMAC-SHA256 `FFCP1` bearer tokens with strict single-carrier anti-IDOR isolation (`403`), live carrier credit-memo submission, and instant admin JTI revocation (`401`).

5. **Enterprise Security & 7-Year BOL/POD Evidence Vault**
   - 6-role region-scoped RBAC (`ADMIN`, `SUPPLY_CHAIN_CFO`, `FREIGHT_AUDIT_MGR`, `LOGISTICS_OPS`, `REGIONAL_TRAFFIC_MGR` [e.g., `US_WEST`-only isolation across API & CSV/HTML exports], `AUDITOR`).
   - 7-Year AES-256-GCM AAD BOL/POD Vault (per-carrier DEKs, KEK rotation, tamper detection `422`, legal hold `409`, irreversible crypto-shredding `410`), dual-key Ed25519 JWKS rotation (`/.well-known/jwks.json`), prototype-pollution guard (`400`), hardened protocol-first + obfuscated-IP SSRF guard, dual-secret HMAC-SHA256 webhooks with replay, live SSE (`/api/events`), raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, formal claim demand text dossiers, XSS-safe printable A4 Audit Pack HTML, Prometheus `/metrics`, strict CSP hygiene, and tamper-evident SHA-256 audit log chain.

---

## Quick Start

```bash
# Start FreightForge (default port 3085, zero dependencies)
node products/85-freightforge/src/server.js

# Run the full 60-test automated verification suite
node --test products/85-freightforge/tests/freightforge.test.js
```

- **Command Studio**: `http://localhost:3085/` (Admin API Key: `ff_admin_key`)
- **Carrier Dispute Portal**: `http://localhost:3085/portal` (Demo Invite: `inv_demo_carrier_ups`, PIN: `749215`)
- **Ed25519 JWKS**: `http://localhost:3085/.well-known/jwks.json`
- **Prometheus Metrics**: `http://localhost:3085/metrics`

---

## SDK & Async CLI

```js
const {
  FreightForgeClient,
  verifyAuditCertificate,
  verifyClaimCertificate,
  verifySettlementCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  requireFreightAuditCleared,
  freightForgeWebhookMiddleware,
} = require('./sdk/index');

const ff = new FreightForgeClient({ baseUrl: 'http://localhost:3085', apiKey: 'ff_admin_key' });
const gate = await ff.getApReleaseGate({ invoiceNumber: 'INV-XPO-2026-5510' });
```

```bash
# ERP AP Freight Payment Release Gate (exit 0 = PASS, exit 2 = BLOCKED)
node bin/freightforge.js ap-gate --invoice-number=INV-XPO-2026-5510 --url=http://localhost:3085
node bin/freightforge.js calc-dim-nmfc --length=24 --width=18 --height=16 --weight=14 --contract-div=166 --billed-div=139
node bin/freightforge.js lint-invoice --mode=OCEAN_DRAYAGE --lfd=2026-10-10 --returned=2026-10-14 --issued=2026-11-21
node bin/freightforge.js verify-cert <FFAU1_TOKEN> --prefix=FFAU1 --url=http://localhost:3085
```
