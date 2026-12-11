# RecallForge

> **Self-Hosted Product Recall & Field Safety Corrective Action (FSCA) Command Studio, FDA 21 CFR Part 7 / CPSC §15(b) / EU Safety Gate Class I–III Triage, Lot-to-Customer Traceability & Zero-Leakage Distributor Effectiveness-Check Portal**

**Zero-Dependency Node.js 18+ | ~$0–$5/mo Operating Cost | Replaces Stericycle Expert Solutions ($25k–$100k+/yr), Sedgwick Brand Protection ($30k–$120k/yr), MasterControl Recall & Veeva Quality**

---

## Commercial Positioning & Pricing

| Tier | Pricing | Ideal Buyer |
|---|---|---|
| **Team SaaS** | **$39–$149/mo** (flat, unlimited recalls, lots, consignees & regions) | Hardware/IoT/Electronics Manufacturers, Medical Device OEMs, Food/Beverage & Consumer Brands |
| **Self-Hosted Pro License** | **$269 one-time** (air-gapped single container) | Regulated Medical Device (FDA 21 CFR 806 / EU MDR), Automotive/Battery OEMs & Quality/Legal Practices |

---

## Core Capabilities

1. **Deterministic Health Hazard Evaluation (HHE) & Multi-Authority Class I–III Triage (`src/triage-engine.js`)**
   - Supports **FDA 21 CFR Part 7**, **FDA 21 CFR Part 806 (Medical Device FSCA)**, **US CPSC §15(b) (24h Immediate Reporting)**, **EU Safety Gate (RAPEX / GPSR 2023/988 / MDR Art. 87)**, and **UK OPSS**.
   - Hard statutory fatality/severity overrides (`CLASS_I` -> mandatory `LEVEL_A` 100% effectiveness check, `24h` agency clock, `CONSUMER`/`USER_FACILITY` depth, public press release).
   - Static Recall Strategy Linter (`HTTP 409 STRATEGY_LINT_BLOCKED`) catching illegal Class I level downgrades, suppressed public alerts, shallow wholesale depth, excessive SLAs, or omitted sub-recall cascade instructions.
   - Dual-Control SoD HHE Approval & Recall Launch (`409 SELF_APPROVAL_FORBIDDEN`) sealing Ed25519 **`RFLC1`** certificates.
2. **Lot-Genealogy, Consignee Tracking & Exact `BigInt` Mass-Balance Reconciliation (`src/traceability-engine.js`)**
   - Production lot registration enforcing `quarantined + shipped <= manufactured` (`422 LOT_UNITS_EXCEED_MANUFACTURED`) and shipment allocation caps (`409 OVER_SHIPPED_LOT`).
   - Exact integer-unit and integer-bps mass-balance reconciliation (`totalManufactured`, `quarantinedInPlant`, `returned`, `destroyed`, `corrected`, `verifiedZeroStock`, `soldToEndUser`, `unaccounted`).
   - Over-disposition fraud guard (`422 DISPOSITION_EXCEEDS_SHIPPED`), mandatory destruction certificate references (`422 DESTRUCTION_PROOF_REQUIRED`), mandatory sub-recall cascade confirmation when units reached end-users (`422 SUB_RECALL_CONFIRMATION_REQUIRED`), Level A verifiable notice enforcement (`422 VERIFIABLE_NOTICE_REQUIRED`), and FDA 21 CFR 7.42 3-attempt contact escalation (`NON_RESPONSIVE_ESCALATED`).
3. **Agency Filings, Termination Closure Gate, WMS Stop-Ship Gate & Readiness Radar (`src/regulatory-engine.js`)**
   - Dual-Control SoD Regulatory Agency Filing certification (**`RFDA1`**, immutable `423 FILING_LOCKED`) with overdue clock detection & CPSA §20 civil penalty exposure tracking.
   - Hard Recall Termination Closure Gate (**`RFCL1`**): blocks closure unless an `RFDA1` filing is certified (`409 AGENCY_FILING_PENDING`), Level A/B/C effectiveness threshold is satisfied (`409 EFFECTIVENESS_THRESHOLD_UNMET`), and mass-balance floor is met (`409 MASS_BALANCE_UNRECONCILED`).
   - Dual-Control Waivers (**`RFWA1`**) strictly prohibited on `CLASS_I` life-threatening recalls (`409 CLASS_I_WAIVER_FORBIDDEN`).
   - WMS / ERP Stop-Ship Gate (`GET /api/gate/stop-ship`, Express `requireLotClearToShip` returning `HTTP 451`, CLI `stop-ship-gate` exit `0`/`2`) and 24-hour Cooldown Readiness Radar (**`RFPS1`**, `429 RADAR_COOLDOWN_ACTIVE`).
4. **Zero-Leakage Distributor Effectiveness-Check Portal (`/portal`, `RFDP1`) & 1-Line Shadow-DOM Safety Lookup Widget (`/widget.js`)**
   - Salted-scrypt PIN login issuing HMAC-SHA256 `RFDP1` tokens with instant JTI revocation (`401 PORTAL_TOKEN_REVOKED`) and strict single-distributor isolation (`403 PORTAL_DISTRIBUTOR_ISOLATION`).
   - Public zero-leakage lot lookup widget (`GET /api/widget/lot-check`) for customer/retailer recall verification.
5. **Enterprise Security & 7-Year FDA/CPSC/EU MDR Regulatory Vault**
   - 6-role region-scoped RBAC (`ADMIN`, `QA_DIRECTOR`, `REGULATORY_COUNSEL`, `RECALL_COORDINATOR`, `REGIONAL_OPS_MGR` [EU-only isolation], `AUDITOR`).
   - 7-Year AES-256-GCM AAD Evidence Vault (KEK rotation, tamper detection `422`, legal hold `409`, crypto-shredding `410`), dual-key Ed25519 JWKS rotation, protocol-first + obfuscated-IP + hex IPv4-mapped IPv6 SSRF guard, dual-secret HMAC webhooks with replay, live SSE, wire-verified UTF-8 BOM CSV exports with Excel formula neutralization, FDA/CPSC text regulatory dossier, XSS-safe A4 Audit Pack HTML, Prometheus `/metrics`, and tamper-evident SHA-256 audit log chain.

---

## Quick Start

```bash
# Start RecallForge (default port 3083, zero dependencies)
node products/83-recallforge/src/server.js

# Run the full 58-test automated verification suite
node --test products/83-recallforge/tests/recallforge.test.js
```

- **Command Studio**: `http://localhost:3083/`
- **Distributor Portal**: `http://localhost:3083/portal` (Demo Invite: `inv_demo_dist_east`, PIN: `842916`)
- **Ed25519 JWKS**: `http://localhost:3083/.well-known/jwks.json`
- **Prometheus Metrics**: `http://localhost:3083/metrics`

---

## SDK & Async CLI

```js
const {
  RecallForgeClient,
  verifyRecallLaunchCertificate,
  verifyAgencyFilingCertificate,
  verifyRecallClosureCertificate,
  requireLotClearToShip,
  recallForgeWebhookMiddleware,
} = require('./sdk/index');

const rf = new RecallForgeClient({ baseUrl: 'http://localhost:3083', apiKey: 'rf_admin_key' });
const gate = await rf.getStopShipGate({ lotNumber: 'LOT-2026-B01' });
```

```bash
# WMS / ERP Stop-Ship Gate (exit 0 = PASS, exit 2 = BLOCKED)
node bin/recallforge.js stop-ship-gate --lot=LOT-2026-B01 --url=http://localhost:3083
node bin/recallforge.js triage-hhe --authority=CPSC_15B --severity=FATAL_OR_PERMANENT --probability=MODERATE
node bin/recallforge.js verify-cert <RFCL1_TOKEN> --prefix=RFCL1
```
