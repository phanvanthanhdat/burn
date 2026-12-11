# BatteryForge

**Self-Hosted EU Battery Regulation (EU 2023/1542) Digital Battery Passport Studio, Carbon Footprint & Recycled-Content Ledger, GS1 Digital Link QR Generator & Zero-Leakage Cell-Supplier/Recycler Portal**

> **Zero External Dependencies (`Node.js 18+` built-ins only)** • **$0–$5/mo OpEx** • **Target Pricing:** $49–$169/mo Flat Team SaaS or $289 Self-Hosted Pro License (Zero Per-Battery-Passport Minting Fee — replacing Circulor, Minespider, Optel & Sphera Battery Passport).

---

## Core Regulatory Capabilities

1. **GS1 GTIN-14, Digital Link URI & Pure-JS SVG QR Engine (`src/battery-engine.js`)**
   - Official **GS1 GTIN-14 Mod-10 check-digit verification** rejecting malformed or corrupted GTINs before registration.
   - Canonical **GS1 Digital Link URI** synthesis (`https://id.batteryforge.eu/01/<GTIN14>/21/<SERIAL>` or `/10/<BATCH>`).
   - **Pure-JS Deterministic SVG QR Matrix Generator** producing CSP-safe `<svg>` QR labels with zero external packages and zero `<script>` tags.
   - **EU 2023/1542 Art. 3 Category Scope**: `EV`, `INDUSTRIAL_GT_2KWH` (enforcing `> 2000 Wh`), `LMT` (e-bikes/e-scooters) with mandatory Art. 77 Digital Battery Passports, plus `SLI` and `PORTABLE`.

2. **Exact `BigInt` Art. 6 Hazardous Limits, Art. 7 Carbon Footprint, Art. 8 Recycled Content & Art. 71 Recycling Engine (`src/battery-engine.js`)**
   - **Art. 6 Hazardous Substances**: Hard non-waivable `<= 5 ppm` Mercury (`Hg`) ban across all battery categories, Portable `<= 20 ppm` Cadmium (`Cd`) & `<= 100 ppm` Lead (`Pb`) limits, plus Art. 13(5) mandatory chemical symbol triggers (`Hg`, `Cd`, `Pb > 40 ppm`).
   - **Art. 7 Annex II Lifecycle Carbon Footprint**: Exact `BigInt` half-up calculation (`gCO2e/kWh`) across all 4 lifecycle stages (Raw Material, Manufacturing, Distribution, End-of-Life), Performance Class `A`–`E` classification, and non-waivable Art. 7(3) maximum carbon footprint ceiling (`105.0 kgCO2e/kWh` for EV/Industrial/LMT).
   - **Art. 8 Recycled Content (`Co`, `Pb`, `Li`, `Ni`)**: Exact `BigInt` basis-points math (`10000 bps = 100.00%`) across **Phase 1 (2031: Co 16%, Pb 85%, Li 6%, Ni 6%)** and **Phase 2 (2036: Co 26%, Pb 85%, Li 12%, Ni 15%)**. Evaluates only metals physically present (`totalGrams > 0n`) so LFP chemistries are never penalized for Cobalt/Nickel, and rejects impossible `recycled > total` with HTTP `422`.
   - **Art. 71 Annex XII Recycling Efficiency & Material Recovery**: Enforces 2025/2030 Li-ion (`65%`/`70%`), Lead-Acid (`75%`/`80%`), and Ni-Cd (`80%`) recycling efficiencies plus 2027/2031 material recovery targets (`Co/Cu/Ni 90%->95%`, `Li 50%->80%`).

3. **Annex XIII 3-Tier Access Model, Art. 14 BMS Telemetry, Dual-Control SoD & 10-Year Technical Vault (`src/passport-engine.js`, `src/vault-engine.js`)**
   - **Annex XIII 3-Tier Projection**:
     - **Tier 1 (`PUBLIC` — `/api/public/passports/:ubi`)**: General specs, Carbon Class, Recycled % shares, and EU conformity seal — **ZERO supplier PII, ZERO BMS diagnostics, ZERO dismantling keys**.
     - **Tier 2 (`LEGITIMATE_INTEREST` — `/api/portal/passport/:ubi`)**: Authorized recyclers/repairers see dismantling manual refs, fire-extinguishing agents, BMS SoH/cycle/resistance diagnostics, and active metal masses.
     - **Tier 3 (`NOTIFIED_BODY` — `/api/batteries/:id/dossier`)**: Full manufacturer EORI, supplier links, and Art. 48 due diligence records.
   - **Art. 10 & Art. 14 BMS Durability Engine**: Tracks State of Health (`sohBps`), Round-Trip Energy Efficiency (`>= 70%` floor for stationary storage), Second-Life Repurposing eligibility (`70%–80%` SoH), and mandatory End-of-Life recycling (`< 60%` SoH or thermal runaway events).
   - **Dual-Control SoD Ed25519 Certificates (`/.well-known/jwks.json`)**: `BPCF1` (Carbon), `BPRC1` (Recycled), `BPDP1` (Digital Battery Passport & EU DoC), `BPWA1` (Administrative Waiver — strictly forbidding waivers on Hg/Carbon hard limits), `BPPS1` (24h-Cooldown Posture Radar).
   - **10-Year EU 2023/1542 Art. 38(3) AES-256-GCM AAD Vault**: Per-partner wrapped DEKs, zero-downtime KEK rotation, tamper detection (`422`), 10-year legal hold (`409`), and cryptographic shredding (`410`).

4. **Zero-Leakage Partner Portal (`/portal`) & Enterprise Integration Suite**
   - Salted-scrypt PIN login issuing HMAC-SHA256 `BPPP1` session tokens with instant JTI revocation (`401`), strict cross-supplier isolation (`403`), and role separation between `CELL_SUPPLIER` and `AUTHORIZED_RECYCLER`.
   - **Official Zero-Dependency SDK (`sdk/index.js`)**: `BatteryForgeClient`, offline Ed25519 verifiers (`verifyCarbonCertificate`, `verifyRecycledCertificate`, `verifyPassportCertificate`, `verifyWaiverCertificate`, `verifyRadarCertificate`), Express `requireBatteryPassportCleared` (`HTTP 451`) & `batteryForgeWebhookMiddleware` (`HTTP 401`).
   - **Official Async CLI (`bin/batteryforge.js`)**: `status`, `validate-gtin`, `calc-carbon`, `calc-recycled`, `market-gate` (exit `0` PASS / `2` BLOCKED), `verify-cert`.
   - **Exports (`src/exporters.js`)**: Raw UTF-8 BOM CSV exports with Excel formula-injection neutralization, DIN SPEC 99100 / EU Annex XIII JSON-LD export, pure-JS SVG QR endpoint, and XSS-safe printable A4 EU Declaration of Conformity HTML pack.

---

## Quick Start

```bash
cd products/91-batteryforge
node src/server.js
```

Open:
- **7-View Digital Battery Passport Command Studio**: `http://127.0.0.1:3091/`
- **Zero-Leakage Cell-Supplier & Recycler Portal**: `http://127.0.0.1:3091/portal`
  - Cell Supplier demo invite: `inv_sup_dach` / PIN: `202691`
  - Authorized Recycler demo invite: `inv_rec_benelux` / PIN: `912026`
- **Public Tier-1 Passport JSON**: `http://127.0.0.1:3091/api/public/passports/BPP-2026-DE-EV-01`
- **Public GS1 QR SVG**: `http://127.0.0.1:3091/api/public/qr/BPP-2026-DE-EV-01`
- **Public JWKS**: `http://127.0.0.1:3091/.well-known/jwks.json`

## Verification

```bash
node --test tests/batteryforge.test.js
```

Verified **60/60 automated subtests PASS** (61/61 TAP assertions, exit 0) and `node --check` PASS across all 16 JS bundles.
