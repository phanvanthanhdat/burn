# EPRForge

> **Self-Hosted Extended Producer Responsibility (EPR) Packaging, WEEE & Battery Compliance Studio, EU PPWR / US State EPR (CA SB 54, OR, CO, ME, MN) Eco-Modulated Fee Engine, Material-Weight BOM Ledger & Zero-Leakage PRO/Supplier Portal**

**Zero-Dependency Node.js 18+ | ~$0–$5/mo Operating Cost | Replaces Sphera, Lorax EPI, RecycleMe & Ecoveritas ($25k–$100k+/yr Contracts)**

---

## Commercial Positioning & Pricing

| Tier | Pricing | Ideal Buyer |
|---|---|---|
| **Team SaaS** | **$49–$169/mo** (flat, unlimited SKUs, packaging BOMs, country PRO UINs & quarterly filings — **0% per-SKU surcharge**) | Consumer Brands, Hardware/Electronics OEMs, Omnichannel E-Commerce Sellers & Distributors Shipping into EU/UK/US |
| **Self-Hosted Pro License** | **$289 one-time** (air-gapped single container) | Multi-Country CPG Brands, 3PL Fulfillers, Sustainability CFOs & Legal/Compliance Teams |

---

## Core Capabilities

1. **Global Statutory EPR Regimes, Exact `BigInt` Eco-Modulation & BOM Linter (`src/regime-engine.js`)**
   - **6 Authentic Statutory Regimes**: Germany VerpackG / ZSVR LUCID (`DE`, zero de minimis, `DE\d{13}` UIN), France AGEC / CITEO (`FR`, mandatory Triman/Info-Tri, `FR\d{6}_\d{2}[A-Z0-9]{4}` UIN), UK pEPR / PackUK (`UK`, 3-tier Exempt / Small Producer Reporting-Only / Large Producer >=£2M & >=50t), California SB 54 (`US_CA`, <$1M exemption, statutory EPS foam ban), Oregon RMA (`US_OR`, <$5M OR <1t exemption), and EU Batteries Reg 2023/1542 & WEEE 2012/19/EU (`EU_BATT`, zero de minimis).
   - **12 Material Streams & Exact `BigInt` Integer-Gram Eco-Modulation**: awards PCR recycled-content bonuses (`-10%` at >=30% PCR, `-20%` at >=50% PCR) + `-5%` mono-material GREEN design bonus, while penalizing NIR-undetectable Carbon Black (`+50%`), PVC disruptors (`+50%`), multi-layer composites (`+40%`), and non-recyclable design (`+25%`) with zero floating-point drift.
   - **Zero-Eval Static BOM Linter**: catches missing France Triman/Info-Tri, prohibited `EPS_FOAM` in `US_CA`, unverified PCR >=30% claims lacking lab certificates, and missing EU WEEE/Battery crossed-out wheeled-bin marks.

2. **PRO Registration Registry, Multi-Layer SKU BOM Ledger & Sales Ingestion (`src/bom-engine.js`)**
   - Validates country-specific PRO UIN formats (`422 INVALID_PRO_UIN_FORMAT`) and blocks duplicate active registrations (`409`).
   - Tracks 5 component layers (`PRIMARY`, `SECONDARY`, `TERTIARY`, `WEEE`, `BATTERY`), computes exact integer-gram weights & A–E RAM recyclability grades, enforces Strict SoD Dual-Control BOM Certification (`409 SELF_APPROVAL_FORBIDDEN`, `409 BOM_LINT_BLOCKED`) issuing Ed25519 **`EPRB1`** certificates.
   - Idempotent placed-on-market sales volume ingestion (`409 DUPLICATE_SALES_BATCH`) with hard certified-period locks (`423 PERIOD_LOCKED`) and Global Audit Freeze locks (`423 AUDIT_FREEZE_ACTIVE`).

3. **Periodic PRO Declarations, Balanced GAAP Environmental Accrual JEs & Marketplace Delisting Gate (`src/filing-engine.js`)**
   - Aggregates exact integer-gram material totals & eco-modulated fees per `(jurisdictionCode, reportingPeriod)`, generating strictly balanced Double-Entry GAAP Accrual JEs (`DR 6420 EPR Compliance Expense` === `CR 2180 Accrued PRO Fees Payable` + `CR 2185 Eco-Modulation Malus Reserve`).
   - Strict SoD Dual-Control PRO Filing Certification (`EPRD1`) blocking missing UINs (`409 MISSING_PRO_UIN`), uncertified BOMs (`409 UNCERTIFIED_SKU_BOM`), or prohibited materials (`409 PROHIBITED_MATERIAL_IN_DECLARATION`), permanently locking the period.
   - **Programmable Amazon / Zalando / ERP Marketplace Delisting Gate (`HTTP 451` / CLI `epr-gate` Exit `0`/`2`)**: verifies active PRO UIN, `EPRB1` certified BOM, absence of statutory material bans, and optional certified period filing, with Dual-Control **`EPRW1`** temporary grace waivers (strictly forbidding statutory ban bypasses `409`) and 24h-cooldown **`EPRS1`** Compliance Posture Radar (`429`).

4. **Zero-Leakage Supplier Packaging Declaration Portal (`/portal`, `EPRP1`) & 1-Line Shadow-DOM Trust Widget (`/widget.js`)**
   - Salted-scrypt PIN authentication issuing HMAC-SHA256 `EPRP1` bearer tokens with strict single-supplier anti-IDOR isolation (`403 PORTAL_SUPPLIER_ISOLATION`), live PCR/weight attestation submission, and instant admin JTI revocation (`401 PORTAL_TOKEN_REVOKED`).

5. **Enterprise Security & 7-Year Packaging Spec / PCR Lab Evidence Vault**
   - 6-role jurisdiction-scoped RBAC (`ADMIN`, `SUSTAINABILITY_CFO`, `EPR_COMPLIANCE_MGR`, `PACKAGING_ENG`, `REGIONAL_EPR_MGR` [DE-only isolation across API & CSV/HTML exports], `AUDITOR`).
   - 7-Year AES-256-GCM AAD Vault (per-supplier DEKs, KEK rotation, tamper detection `422`, statutory legal hold `409`, irreversible crypto-shredding `410`), dual-key Ed25519 JWKS rotation, prototype-pollution defense (`400`), protocol-first + obfuscated-IP + hex IPv4-mapped IPv6 SSRF guard, dual-secret HMAC-SHA256 webhooks with replay, live SSE, raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, statutory PRO Text Dossiers with SHA-256 digests, XSS-safe printable A4 Audit Pack HTML, Prometheus `/metrics`, strict CSP hygiene, and tamper-evident SHA-256 audit log chain.

---

## Quick Start

```bash
# Start EPRForge (default port 3086, zero dependencies)
node products/86-eprforge/src/server.js

# Run the full 60-test automated verification suite
node --test products/86-eprforge/tests/eprforge.test.js
```

- **Command Studio**: `http://localhost:3086/` (Admin API Key: `epr_admin_key`)
- **Supplier Declaration Portal**: `http://localhost:3086/portal` (Demo Invite: `inv_demo_sup_pack`, PIN: `834912`)
- **Ed25519 JWKS**: `http://localhost:3086/.well-known/jwks.json`
- **Prometheus Metrics**: `http://localhost:3086/metrics`

---

## SDK & Async CLI

```js
const {
  EPRForgeClient,
  verifyBomCertificate,
  verifyDeclarationCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  requireEprMarketplaceCleared,
  eprForgeWebhookMiddleware,
} = require('./sdk/index');

const epr = new EPRForgeClient({ baseUrl: 'http://localhost:3086', apiKey: 'epr_admin_key' });
const gate = await epr.getMarketplaceGate({ skuCode: 'SKU-ECO-BOTTLE-500', jurisdictionCode: 'DE' });
```

```bash
# Marketplace Delisting Gate (exit 0 = PASS, exit 2 = BLOCKED)
node bin/eprforge.js epr-gate --sku=SKU-ECO-BOTTLE-500 --jurisdiction=DE --url=http://localhost:3086
node bin/eprforge.js calc-fee --jurisdiction=DE --material=PET_RIGID_CLEAR --grams=1000000 --pcr=50
node bin/eprforge.js lint-bom --jurisdictions=US_CA --material=EPS_FOAM
node bin/eprforge.js verify-cert <EPRD1_TOKEN> --prefix=EPRD1 --url=http://localhost:3086
```
