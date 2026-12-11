# ConflictForge

> **Self-Hosted Conflict Minerals (3TG Dodd-Frank §1502 / SEC Form SD / EU 2017/821) & UFLPA Forced-Labor Supply-Chain Compliance Studio, RMI CMRT/EMRT Smelter Validation & Zero-Leakage Supplier Declaration Portal**

**Zero-Dependency Node.js 18+ | ~$0–$5/mo Operating Cost | Replaces Assent Compliance, Source Intelligence & GreenSoft ($25k–$120k+/yr Contracts)**

---

## Commercial Positioning & Pricing

| Tier | Pricing | Ideal Buyer |
|---|---|---|
| **Team SaaS** | **$49–$169/mo** (flat, unlimited products, BOM lines, Tier-1/Tier-N suppliers, CMRT 6.4 / EMRT 1.3 filings & RMAP smelter validations — **0% per-supplier/part seat tax**) | Public & Private Hardware/Electronics/Automotive/Medical/Aerospace OEMs, EMS/ODM Supply-Chain Teams & Tier-1 Suppliers |
| **Self-Hosted Pro License** | **$289 one-time** (air-gapped single container) | Defense/Aerospace, Regulated Industrial OEMs & SEC Filer Legal/Compliance Teams |

---

## Core Capabilities

1. **RMI Smelter Validation, UFLPA Forced-Labor Screening & Exact `BigInt` BOM Roll-Up (`src/smelter-engine.js`)**
   - **6 Authentic Regulatory Regimes**: US Dodd-Frank §1502 / SEC Form SD (`SEC_FORM_SD`), EU Conflict Minerals Regulation (`EU_2017_821`), US Uyghur Forced Labor Prevention Act (`US_UFLPA` P.L. 117-78), RMI Extended Minerals (`RMI_EMRT` 1.3 — Cobalt, Mica, Lithium, Copper, Natural Graphite), EU Battery Regulation 2023/1542 (`EU_BATTERY_2023`), and OECD 5-Step Due Diligence Framework (`OECD_5_STEP`).
   - **Exact `BigInt` Integer-Gram & Basis-Point (`10,000 bps`) BOM-to-Smelter Roll-Up**: deterministic calculation of mineral mass coverage, RMAP conformant share, recycled/scrap origin bps, Covered Country (DRC + 9 adjoining) exposure, and statutory SEC determination (`DRC_CONFLICT_FREE`, `DRC_CONFLICT_UNDETERMINABLE`, `NOT_FOUND_DRC_CONFLICT_FREE`, `UFLPA_DETENTION_RISK`).
   - **EU 2017/821 Annex I Import Volume Threshold Checker**: exact `BigInt` annual kg comparison against statutory Tin (5,000 kg), Tantalum (100 kg), Tungsten (100 kg), and Gold (100 kg) thresholds.
   - **Zero-Eval Static CMRT/EMRT Linter**: rejects outdated CMRT `< 6.0` / EMRT `< 1.0`, malformed RMI CIDs (`^CID\d{6}$`), missing signatories, 100%-recycled vs DRC contradictions, Xinjiang (`CN-XJ`) / UFLPA Entity List hits, and OFAC-sanctioned smelters.

2. **Supplier CMRT/EMRT Ledger, RMI Smelter Registry & 90-Day Transition CAPs (`src/cmrt-engine.js`)**
   - Enforces 9-digit DUNS validation (`422`), unique Product SKU & Supplier Code (`409`), RMI CID format (`422`), and Dual-Control SoD Smelter Verification (`409 SELF_APPROVAL_FORBIDDEN`, Ed25519 **`CFSM1`**).
   - Idempotent supplier CMRT/EMRT ingestion (`409 DUPLICATE_DECLARATION`, `423 PERIOD_LOCKED`, `423 AUDIT_FREEZE_ACTIVE`), hard blocking certification on UFLPA/OFAC hits (`409 HIGH_RISK_SMELTER_BLOCKED`) or lint errors (`409 DECLARATION_LINT_BLOCKED`), sealing Ed25519 **`CFCM1`**.
   - 90-day OECD Step 3 Smelter Removal Corrective Action Plans (CAPs) with independent Dual-Control verification requiring an `RMAP_CONFORMANT` replacement smelter and evidence reference.

3. **SEC Form SD / EU 2017/821 Filing Lock, OECD 5-Step Scorecard & ERP Release Gate (`src/form-sd-engine.js`)**
   - Dual-Control SoD Annual SEC Form SD Filing Lock (`CFSD1`, `423 PERIOD_LOCKED`) generating strictly balanced Double-Entry GAAP Compliance & Audit Reserve Journal Entries (`Debits === Credits`).
   - Programmable ERP / PO / Customs Shipment Release Gate (`PASS` vs `BLOCKED`, Express `requireConflictMineralsCleared` HTTP `451` / Async CLI `rcoi-gate` exit `0`/`2`).
   - Dual-Control Temporary Transition Waivers (`CFWA1`, strictly forbidding `UFLPA_FORCED_LABOR` and `SANCTIONED_SMELTER` bypasses with `409 STATUTORY_WAIVER_FORBIDDEN`), Global SEC/CBP Audit Freeze (`423`), and 24h-cooldown Posture Radar (`CFPS1` / `429`).

4. **Zero-Leakage Supplier Declaration Portal (`/portal`, `CFSP1`) & 1-Line Shadow-DOM Widget (`/widget.js`)**
   - Salted-scrypt PIN login issuing HMAC-SHA256 `CFSP1` bearer tokens strictly isolated per supplier (`403 PORTAL_SUPPLIER_ISOLATION`), live CMRT/EMRT submission, and instant admin JTI revocation (`401 PORTAL_TOKEN_REVOKED`).

5. **Enterprise Security & 7-Year SEC/CBP Evidence Vault**
   - 6-role region-scoped RBAC (`ADMIN`, `COMPLIANCE_CFO`, `SUPPLY_CHAIN_MGR`, `SUPPLIER_QUALITY_ENG`, `EU_COMPLIANCE_MGR` [EU-only scope across API, Vault & CSV/HTML exports], `AUDITOR`).
   - 7-Year AES-256-GCM AAD Vault (per-supplier DEKs, KEK rotation, tamper detection `422`, statutory legal hold `409`, crypto-shredding `410`), dual-key Ed25519 JWKS rotation, prototype-pollution defense (`400`), protocol-first + obfuscated-IP + hex IPv4-mapped IPv6 SSRF guard, dual-secret HMAC-SHA256 webhooks & replay, live SSE, wire-verified raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, authentic SEC Form SD Text Dossiers with SHA-256 digest, XSS-safe printable A4 Audit Pack HTML, Prometheus `/metrics`, strict CSP hygiene, and tamper-evident SHA-256 audit chain.

---

## Quick Start

```bash
# Start ConflictForge (default port 3088, zero dependencies)
node products/88-conflictforge/src/server.js

# Run the full 60-test automated verification suite
node --test products/88-conflictforge/tests/conflictforge.test.js
```

- **Command Studio**: `http://localhost:3088/` (Admin API Key: `cf_admin_key`)
- **Supplier Portal**: `http://localhost:3088/portal` (Demo Invite: `inv_demo_sup_solar`, PIN: `619482`)
- **Ed25519 JWKS**: `http://localhost:3088/.well-known/jwks.json`
- **Prometheus Metrics**: `http://localhost:3088/metrics`

---

## SDK & Async CLI

```js
const {
  ConflictForgeClient,
  verifySmelterCertificate,
  verifyDeclarationCertificate,
  verifyFormSdCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  requireConflictMineralsCleared,
  conflictForgeWebhookMiddleware,
} = require('./sdk/index');

const cf = new ConflictForgeClient({ baseUrl: 'http://localhost:3088', apiKey: 'cf_admin_key' });
const gate = await cf.getSupplyChainGate({ productSku: 'MCU-IOT-US', reportingYear: 2026 });
```

```bash
# ERP / Customs Release Gate (exit 0 = PASS, exit 2 = BLOCKED)
node bin/conflictforge.js rcoi-gate --sku=MCU-IOT-US --year=2026 --url=http://localhost:3088
node bin/conflictforge.js calc-eu-thresholds --tin=5200 --tantalum=50 --tungsten=80 --gold=120
node bin/conflictforge.js calc-bom --mineral=TIN --comp-g=200 --min-g=25 --recycled-bps=2500 --statuses=RMAP_CONFORMANT
node bin/conflictforge.js verify-cert <CFSD1_TOKEN> --prefix=CFSD1 --url=http://localhost:3088
```
