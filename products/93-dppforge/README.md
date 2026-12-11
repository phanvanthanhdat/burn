# DPPForge — Self-Hosted EU ESPR (EU 2024/1781) Digital Product Passport, Repairability Index & Unsold-Goods Destruction Ban Studio

**DPPForge** is a zero-dependency Node.js 18+ commercial compliance platform built for EU apparel/textile, footwear, furniture, tire, and consumer electronics brands, importers, and online marketplaces preparing for **Regulation (EU) 2024/1781 (Ecodesign for Sustainable Products Regulation — ESPR)**.

> **Commercial Positioning:** Replaces $15k–$75k/yr per-SKU/per-passport SaaS vendors (Eon, TrusTrace, Circularise, Kezzler) with **$39–$149/mo Flat Team SaaS** or a **$269 Self-Hosted Pro License** — **Zero Per-Passport / Per-SKU Minting Fee** and **~$0–$5/mo OpEx**.

---

## Core Regulatory Capabilities

1. **GS1 Digital Link & EU Central DPP Registry Studio (`Art. 9–13`)**
   - Mod-10 **GS1 GTIN-14** validation & `MODEL` (`01`), `BATCH` (`01/10`), and `ITEM` (`01/21`) granularity URI compilation.
   - Pure-JS deterministic **Version-2 25×25 SVG QR Code** generator (zero external dependencies, strict CSP-compliant).
   - EU Registry Unique Registration Identifier (`ESPR-REG-YYYY-MS-XXXXXXXX`) minting & immutable Dual-Control Ed25519 sealing (`DPPP1`).
   - **W3C JSON-LD 3-Tier Need-to-Know Projection (`Art. 9 & Art. 10`)**:
     - `PUBLIC`: Consumer-safe passport (no internal disassembly schematics, supplier costs, or vault IDs).
     - `REPAIRER_RECYCLER`: Independent repairer & refurbisher view (disassembly guide, spare-parts catalog, full repair history).
     - `AUTHORITY_CUSTOMS`: Market surveillance & customs full dossier (EORI, exact ppb SoC measurements, vault IDs, Ed25519 certificates).

2. **Exact BigInt French AGEC / EU Repairability & Durability Index + SoC Engine**
   - 5-criterion weighted scoring (`0.00–10.00` in exact integer hundredths, Grades `A–E`) including automatic spare-parts basket-to-product price ratio derivation (`10%–30%` linear curve).
   - Official **CAS Registry Number (CAS RN) Mod-10 check-digit** validation.
   - Exact `BigInt` microgram-to-ppb Substances of Concern (SoC) evaluation: `0.1% w/w (1,000 ppm)` REACH SVHC disclosure trigger + **non-waivable** hard bans (`PFOA/PFOS > 25 ppb`, `DEHP/DBP > 1,000 ppm`, `Benzidine > 30 ppm`, `Cr(VI) > 3 ppm`).
   - Dual-Control SoD verification sealing (`DPPR1`).

3. **Chapter VI Unsold-Goods Destruction Ban & Art. 24 Annual Disclosure (`Art. 23–25` & `Annex VII`)**
   - Enforces the **19 July 2026 Annex VII Direct Destruction Ban** for `LARGE` enterprises on `TEXTILES_APPAREL` and `FOOTWEAR` (with `MEDIUM` enterprise deferral to **19 July 2030** and `SMALL_MICRO` exemption).
   - Rejects prohibited destruction (`OVERSTOCK`, `SEASONAL_OBSOLESCENCE`, `BRAND_PROTECTION`) with `HTTP 422 ANNEX_VII_DESTRUCTION_BAN_VIOLATION` (`NON_WAIVABLE`).
   - Enforces narrow **Art. 25(5)** derogations (`HEALTH_HYGIENE_SAFETY`, `PRODUCT_DAMAGE_IRREPARABLE`, `IP_COUNTERFEIT_COURT_ORDER`, `UNACCEPTABLE_RECALL_NONCOMPLIANCE`) requiring encrypted Vault evidence + Dual-Control SoD approval.
   - Compiles **Art. 24 Annual Public Disclosures** with exact `BigInt` circular diversion rates (`bps`), balanced double-entry inventory write-off/recovery GL Journal Entries (`Debits === Credits`), Dual-Control sealing (`DPUD1`), and reporting-year lock (`423`).

4. **Enterprise Security, Zero-Leakage External Portal & Governance**
   - **EU Market Placement & Customs Gate (`GET /api/market-gate`)** + Express `requireEsprMarketCleared` (`HTTP 451`) + Async CLI `market-gate` (exit `0` PASS / exit `2` BLOCKED).
   - **7-Year AES-256-GCM AAD Technical File Vault** with per-operator DEKs, KEK rotation, tamper detection (`422`), statutory legal holds (`409`), and cryptographic shredding (`410`).
   - **Zero-Leakage Salted-Scrypt PIN-Gated External Portal (`/portal`, `DPXP1` + instant JTI revocation `401`)** for `SUPPLIER`, `REPAIRER`, and `MARKET_SURVEILLANCE` partners with strict operator isolation (`403`).
   - **6-Role Member-State-Scoped RBAC**, Dual-Key Ed25519 JWKS rotation, SSRF-hardened Dual-Secret HMAC Webhooks & Replay, Live SSE, wire-verified UTF-8 BOM CSV exports with formula neutralization, XSS-safe A4 HTML dossier, Prometheus `/metrics`, and tamper-evident SHA-256 Audit Chain.

---

## Quick Start

```bash
# Start DPPForge on http://127.0.0.1:3093
node src/server.js

# Run the 60-subtest commercial verification suite
node --test tests/dppforge.test.js

# CLI examples
node bin/dppforge.js validate-gtin 03012345001016
node bin/dppforge.js calc-repairability --group CONSUMER_ELECTRONICS --doc 920 --dis 900 --avail 880 --price-ratio 860 --dur 900
node bin/dppforge.js check-unsold --size LARGE --group TEXTILES_APPAREL --date 2026-08-01 --outcome DESTROYED
node bin/dppforge.js market-gate --passport dpp_seed_fr_parka --url http://127.0.0.1:3093
```
