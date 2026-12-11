# TariffForge

**Self-Hosted Global Customs HS Code Classifier, FTA Rules-of-Origin RVC Validator, Section 301/CBAM Landed-Cost Duty Simulator & Zero-Leakage Customs Broker Portal**

Zero-dependency Node.js 18+ commercial trade compliance platform replacing Avalara Cross-Border, Zonos, and Descartes Trade Advisory ($18k–$80k+/yr contracts) with a single-container $0–$5/mo OpEx stack.

---

## Commercial Positioning & Pricing

- **Target Buyers:** Cross-border B2B hardware/IoT/electronics brands, mid-market importers, e-commerce logistics teams, and customs brokerage ops navigating US Section 301/232 tariffs, USMCA/EVFTA/RCEP Rules of Origin, and EU CBAM carbon border surcharges.
- **Monetization:** `$39–$149/mo` Flat Team SaaS or `$269` Self-Hosted Pro License (zero per-shipment or per-SKU percentage markup).
- **Operating Cost (OpEx):** `$0–$5/mo` (Zero runtime npm dependencies, pure Node.js 18+ native `crypto` Ed25519 + AES-256-GCM + atomic JSON persistence).

---

## Key Capabilities

1. **Deterministic GRI 1–6 HS/HTS Classifier & Static Linter (`src/classifier-engine.js`)**
   - Ranks WCO HS / HTS-8/10 candidates across industrial hardware, electronics, batteries, aluminum/steel, solar, medical, optics, apparel, footwear, and agri-goods.
   - Enforces GRI 1–6 legal note citations, exact `10,000 bps` (100.00%) material composition validation, Partner Government Agency (PGA: FCC, FDA, DOE, DOT/PHMSA, EPA/TSCA, CPSC) flags, and Dual-Control Separation of Duties (SoD) approval (`409 SELF_APPROVAL_FORBIDDEN`).

2. **FTA Rules-of-Origin & RVC Qualification Engine (`src/origin-engine.js`)**
   - Exact integer-cent & basis-point (`bps`) Regional Value Content (**Build-Down**, **Build-Up**, **Net Cost**) across **USMCA**, **EVFTA (EU–Vietnam)**, **RCEP**, **CPTPP**, and **UK–EU TCA**.
   - Automatic Tariff Shift (**CC / CTH / CTSH**) with statutory **10% De Minimis** tolerance, direct consignment/transshipment non-manipulation checks, and **Section 301 CN BOM Circumvention Radar** (`>= 60%` CN content on non-CN exports to US).
   - Dual-control Ed25519 signed **Certificates of Origin (`TFCO1`)**.

3. **Integer-Cent Landed-Cost & Multi-Corridor Arbitrage Simulator (`src/landed-cost-engine.js`)**
   - Statutory valuation basis: **FOB** for US/CA vs **CIF** for EU/DE/GB/VN/SG.
   - Stacks MFN / FTA preferential duty + **Section 301** (CN -> US) + **Section 232** (Steel/Aluminum -> US) + **AD/CVD** + **US CBP MPF** (`0.3464%`, `$32.71` floor / `$634.62` cap, USMCA exempt) + **US HMF** (`0.125%` Ocean only) + **EU CBAM** embedded carbon border surcharge (with origin carbon price credit deduction) + Import VAT/GST.
   - Disqualifies Section 321 (`$800`) de minimis automatically when Section 301/232/AD-CVD remedies apply.
   - Dual-control Ed25519 signed **Landed-Cost Entry Certifications (`TFLC1`)**.

4. **Customs Clearance Gate, Dual-Control Waivers, Audit Freeze & Posture Radar (`src/governance-engine.js`)**
   - Blocks shipment release on unapproved SKUs, missing PGA clearances, unresolved Section 301 circumvention flags, expired FTA claims, or **Global CBP Audit Freeze (`HTTP 423`)**.
   - Dual-control temporary **Trade Waivers (`TFWA1`)** (never override Global Audit Freeze) and 24-hour cooldown **Posture Radar (`TFPS1`)** (`HTTP 429`).

5. **5-Year CBP 19 CFR §163 / EU UCC Art. 51 AES-256-GCM AAD Vault (`src/vault-engine.js`)**
   - Envelope-encrypted per-importer DEKs wrapped by rotatable master KEKs, AAD-bound tamper detection (`HTTP 422`), 5-year statutory legal hold (`HTTP 409`), and irreversible crypto-shredding (`HTTP 410`).

6. **Zero-Leakage PIN-Gated Customs Broker Portal (`/portal`)**
   - Scrypt-hashed PIN authentication issuing HMAC `TFBP1` tokens scoped strictly to assigned importer entities, instant JTI session revocation (`HTTP 401`), and CBP CF-28 broker inquiry Q&A.

7. **Audit Exports, SDK, Express Middleware & Async CLI**
   - Raw wire-verified **UTF-8 BOM (`0xEF 0xBB 0xBF`) CSVs** with Excel formula neutralization + XSS-safe A4 print-ready HTML Customs Dossier.
   - Official zero-dependency SDK (`sdk/index.js`) with offline Ed25519 verifiers (`TFCO1`/`TFLC1`/`TFWA1`/`TFPS1`), dual-secret HMAC webhook verifier, and Express `requireCustomsCleared` (`HTTP 451`) middleware.
   - Official Async CLI (`bin/tariffforge.js`) with exit code `0` (ALLOW) / `2` (BLOCK).

---

## Quick Start

```bash
# Start TariffForge Studio (default port 3077)
npm start

# Run full 50-test automated verification suite
npm test
```

Open **Command Studio**: `http://127.0.0.1:3077/`  
Open **External Customs Broker Portal**: `http://127.0.0.1:3077/portal` (Demo Invite: `brkinv_expeditors_us`, PIN: `750199`)

### Demo API Keys (6-Role Importer-Scoped RBAC)

| Role | API Key | Scope |
|------|---------|-------|
| `ADMIN` | `tf_adm_demo_master_key_0001` | All Importers |
| `TRADE_OFFICER` | `tf_trd_demo_officer_key_0002` | All Importers |
| `CLASSIFIER` | `tf_cls_demo_analyst_key_0003` | All Importers |
| `SUPPLY_OPS` | `tf_sup_demo_ops_key_0004` | All Importers |
| `EXTERNAL_BROKER` | `tf_brk_demo_ext_key_0005` | `imp_us_hq`, `imp_eu_gmbh` |
| `ENTITY_OBSERVER` | `tf_obs_vn_only_key_0006` | `imp_vn_mfg` only |

---

## CLI Usage

```bash
node bin/tariffforge.js classify --name "CNC 6061 Aluminum Enclosure" --materials "aluminum,alloy"
node bin/tariffforge.js simulate --hs 7616.99.51 --origin CN --dest US --qty 100 --unit-cents 22000 --mode OCEAN
node bin/tariffforge.js customs-gate --importer imp_us_hq --url http://127.0.0.1:3077 --key tf_adm_demo_master_key_0001
node bin/tariffforge.js verify-cert --token <TFCO1_TOKEN> --prefix TFCO1 --url http://127.0.0.1:3077
```
