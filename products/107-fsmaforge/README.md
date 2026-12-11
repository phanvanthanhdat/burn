# FSMAForge — Self-Hosted FDA FSMA Section 204 & EU Reg. 178/2002 Food Traceability Studio

**FSMAForge** is a zero-dependency Node.js 18+ commercial food traceability, lot genealogy, HACCP CCP, and FSVP compliance engine built for food & beverage manufacturers, cold-chain distributors, seafood/produce/dairy processors, food exporters, and retail supply-chain teams.

It replaces **$25,000–$150,000+/yr** enterprise traceability contracts (Trustwell/FoodLogiQ, ReposiTrak, iFoodDS) with a **single-container, $0–$5/mo OpEx** deployment featuring flat team licensing and **zero per-location, per-SKU, or per-lot-event fees**.

---

## Commercial Positioning & Pricing

| Tier | Pricing | Included |
| --- | --- | --- |
| **Managed Cloud SaaS** | **$49–$169 / month** (flat team) | Unlimited facilities, SKUs, CTE/KDE events, 24h FDA sortable exports, HACCP CCP, FSVP & external FDA portal |
| **Self-Hosted Pro License** | **$289 one-time** | Full Node.js 18+ single-container source, offline Ed25519 verifiers, SDK, CLI & lifetime updates |
| **Operating Cost (OpEx)** | **$0–$5 / month** | Zero external runtime dependencies, zero database licenses, AtomicStore local persistence |

---

## Regulatory Coverage & Core Capabilities

1. **FDA FSMA Section 204 (21 CFR Part 1, Subpart S) Engine (`src/fsma-engine.js`)**
   - Deterministic **16-category Food Traceability List (FTL)** classifier (`21 CFR §1.1305`) covering soft cheeses, shell eggs, nut butters, cucumbers, fresh herbs, leafy greens (fresh & fresh-cut), melons, peppers, sprouts, tomatoes, tropical tree fruits, fresh-cut fruits/vegetables, finfish/crustaceans/molluscs, and RTE deli salads.
   - Supports **Validated Kill-Step exemptions (`21 CFR §1.1305(d)(3)`)**, small-producer exemptions (`§1.1305(a)`), and **EU Regulation (EC) No 178/2002 Art. 18** one-step-back / one-step-forward traceability.
   - Official mathematical & format validators:
     - **GS1-128 GTIN-14** Mod-10 check digit
     - **GS1 SSCC-18** pallet/case barcode Mod-10 check digit
     - **GS1 GLN-13** facility/source location Mod-10 check digit
     - **FDA Food Facility Registration Number (11-digit FFRN)**
     - **FSVP 9-digit DUNS Unique Facility Identifier (`21 CFR §1.509`)**
     - **Traceability Lot Code (TLC)** format validator
2. **Critical Tracking Events (CTE/KDE) & Cycle-Safe Bidirectional Lot Genealogy**
   - Strict KDE validation across all 7 FDA CTEs (`HARVESTING`, `COOLING`, `INITIAL_PACKING`, `FIRST_LAND_BASED_RECEIVING`, `SHIPPING`, `RECEIVING`, `TRANSFORMATION`).
   - Transformation **self-loop prevention**, **mass-balance over-yield anomaly guard (`>105%`)**, and **cold-chain temperature excursion detection**.
   - **Cycle-safe BFS backward/forward lot genealogy** (`GET /api/lots/:tlc/trace`) computing exact upstream origins, downstream transformed lots, affected customer GLNs, BOL/ASN reference docs, and total shipped volume in milliseconds.
3. **24-Hour FDA Electronic Sortable Spreadsheet Compiler (`21 CFR §1.1455(c)(3)`)**
   - Generates official 18-column FDA sortable JSON (`GET /api/fda-sortable`) and raw UTF-8 BOM formula-injection-safe CSV (`GET /api/exports/fda-sortable.csv?tlc=...`) ready for immediate FDA delivery.
4. **HACCP CCP Monitoring, Quarantine & Big-9 Allergen Guard (`21 CFR 117 / FASTER Act`)**
   - Evaluates Cold-Chain (`<=4.4°C`), Thermal Kill-Step (`>=74°C / 15s`), Acidification (`pH <= 4.6`), Water Activity (`Aw <= 0.85`), Metal Detection, and **Big-9 US Allergens (including Sesame under the US FASTER Act 2023)**.
   - Out-of-spec CCPs automatically quarantine lots (`QUARANTINED_OPEN`) and block commercial release until Dual-Control PCQI/FSQA CAPA disposition (`FSCP1`).
5. **FSVP Foreign Supplier Verification (`21 CFR Part 1, Subpart L`) & 24h Recall / RFR Studio**
   - Enforces DUNS + FFRN + GFSI qualification & SAHCODHA annual onsite audit tracking (`FSFV1`).
   - Tracks 24-hour FDA Sortable, FD&C Act §417 Reportable Food Registry (RFR), and EU Art. 19 RASFF deadlines; requires `>=95%` customer reconciliation effectiveness check (`21 CFR §7.42`) for closure (`FSRC1`).
   - Certifies 24-hour / GFSI 4-hour Mock Recall Drills (`FSMR1`) with `98%–102%` mass-balance recovery verification.
6. **2-Year / 3-Year AES-256-GCM AAD Evidence Vault (`src/vault-engine.js`)**
   - Per-record 256-bit DEKs wrapped by rotatable KEKs with AAD binding, ciphertext tamper detection (`HTTP 422`), FDA Outbreak Legal Hold (`HTTP 409`), 24-month/36-month retention locks (`HTTP 409`), and cryptographic shredding (`HTTP 410`).
7. **Zero-Leakage External FDA Investigator & Supply-Chain Partner Portal (`/portal`)**
   - Salted-`scrypt` PIN authentication issuing `FSXP1` tokens scoped strictly to authorized product IDs, with instant JTI revocation, scoped 24h FDA CSV downloads, and zero leakage of internal secrets, KEKs, or other facilities.
8. **Enterprise Security, Dual-Control SoD & 8 Offline Ed25519 Certificates**
   - 6 region-scoped RBAC roles (`ADMIN`, `PCQI_FOOD_SAFETY_LEAD`, `FSQA_DIRECTOR`, `TRACEABILITY_OPS`, `US_EU_EXPORT_LIAISON`, `AUDITOR`), 21 CFR §11.200/§117.305 2FA electronic signature re-authentication, dual-key JWKS rotation (`/.well-known/jwks.json`), and 8 verifiable Ed25519 certificates (`FSTP1`, `FSLT1`, `FSCP1`, `FSFV1`, `FSRC1`, `FSMR1`, `FSWA1`, `FSPS1`).
   - Dual-secret HMAC-SHA256 webhooks with protocol-first + obfuscated-IP SSRF defense, live SSE (`/api/stream`), strict CSP hygiene, and tamper-evident SHA-256 audit hash chain.

---

## Quick Start

```bash
# Start FSMAForge Command Studio on http://127.0.0.1:3107
node src/server.js

# Run the full 60-subtest verification suite
node --test tests/fsmaforge.test.js
```

### Demo Credentials (Seeded)
- **Admin**: `fsma_adm_demo_001` (e-sig PIN `9001`)
- **PCQI Food Safety Lead**: `fsma_pcqi_demo_001` (e-sig PIN `2041`)
- **FSQA Director**: `fsma_fsqa_demo_001` (e-sig PIN `2042`)
- **Traceability Ops (`US_FDA`)**: `fsma_ops_demo_001` (e-sig PIN `2043`)
- **EU Export Liaison (`EU_UK`)**: `fsma_eu_demo_001` (e-sig PIN `2044`)
- **External Auditor (Read-Only)**: `fsma_aud_demo_001`
- **External FDA Investigator Portal (`/portal`)**: Invite `inv_fda_001` / PIN `204889`

---

## SDK, Express Middlewares & CLI

```js
const {
  FSMAForgeClient,
  requireLotCleared,
  fsmaForgeWebhookMiddleware,
  verifyTraceabilityPlanCertificate,
} = require('./sdk/index');

// Gate ERP/WMS commercial shipment endpoints (returns 200 PASS, 451 BLOCKED, 423 FROZEN)
app.post('/erp/ship/:productId', requireLotCleared({
  baseUrl: 'http://127.0.0.1:3107',
  apiKey: process.env.FSMAFORGE_API_KEY,
}), (req, res) => {
  res.json({ shipped: true, gate: req.fsmaGate });
});
```

```bash
# CLI Examples (exit 0 = PASS, exit 2 = BLOCKED / INVALID)
node bin/fsmaforge.js validate-ids --gtin 10614141005012 --ffrn 14829305174 --duns 08-412-9931
node bin/fsmaforge.js scan-allergens --ingredients "Chickpeas, Tahini, Olive Oil" --declared "SESAME"
node bin/fsmaforge.js release-gate --product prod_salmon_01 --url http://127.0.0.1:3107 --key fsma_adm_demo_001
node bin/fsmaforge.js trace-lot --tlc TLC-SALM-SMK-02 --url http://127.0.0.1:3107 --key fsma_adm_demo_001
```

---

## Verification Evidence
- **Automated Test Suite**: `node --test tests/fsmaforge.test.js` — **60/60 subtests PASS (61/61 TAP assertions, 0 fail, exit 0)**.
- **Syntax Verification**: `node --check` PASS across all 16 JS files (`src/` 10 modules, `public/` 3 scripts, `sdk/index.js`, `bin/fsmaforge.js`, `tests/fsmaforge.test.js`).
