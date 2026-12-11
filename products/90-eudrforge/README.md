# EUDRForge

**Self-Hosted EU Deforestation Regulation (EU 2023/1115) GeoJSON Polygon Validator, 7-Commodity Due Diligence Statement (DDS) Compiler, Dec-31-2020 Cut-Off Plot Traceability & Zero-Leakage Upstream Farm/Exporter Portal**

> **Zero External Dependencies (`Node.js 18+` built-ins only)** • **$0–$5/mo OpEx** • **Target Pricing:** $49–$169/mo Flat Team SaaS or $289 Self-Hosted Pro License (Zero Per-Plot / Per-DDS Filing Fee — replacing Coolset, Osapiens, Prewave & Tradin EUDR Suites).

---

## Core Regulatory Capabilities

1. **Deterministic WGS84 GeoJSON & Spherical-Excess Geodesic Engine (`src/geo-engine.js`)**
   - **EU EORI & Annex I 7-Commodity HS Validator**: Validates EU Member State EORI formats and all 7 EUDR Annex I commodities (`CATTLE`, `COCOA`, `COFFEE`, `OIL_PALM`, `RUBBER`, `SOY`, `WOOD`) plus derived HS codes, blocking commodity/HS mismatches.
   - **EC TRACES NT Coordinate & Geometry Compliance**: Enforces strict 6-decimal WGS84 longitude/latitude precision (`~0.11m`), rejects 3D Z-altitude coordinates, out-of-bounds coordinates, unsupported geometries (`LineString`), unclosed rings, clockwise exterior rings (RFC 7946 counter-clockwise right-hand rule), consecutive duplicate vertices, and degenerate zero-area slivers.
   - **Self-Intersection & Area Fraud Guard**: Detects self-intersecting bowtie polygons, computes exact spherical-excess geodesic area (subtracting interior holes and summing disjoint `MultiPolygon` parcels), flags `>50%` declared-vs-geodesic discrepancies (`AREA_DISCREPANCY_CRITICAL`), enforces the **EUDR Art. 9(1)(d) 4-hectare Polygon rule** (forbidding Point geometry `>4 ha` for crops while permitting Point for Cattle establishments), and detects overlap against UNESCO/protected forest reserves (e.g., Tai National Park).

2. **Dec-31-2020 Deforestation Cut-Off, Art. 29 Country Benchmarks & Risk Engine (`src/risk-engine.js`, `src/dds-engine.js`)**
   - **Absolute Non-Waivable Deforestation Guard**: Blocks Customs Gate and DDS compilation for any plot with post-2020 canopy loss (`DEFORESTATION_DETECTED_POST_2020`) or primary-to-plantation forest degradation for Wood (requiring binomial scientific species name). Administrative waivers strictly forbid waiving post-2020 deforestation.
   - **Biological Yield-Fraud & Mass-Balance Reconciliation**: Computes exact `BigInt` integer-gram mass allocations across plots, blocking impossible harvest tonnage per hectare and rejecting shipments with untraced unknown-origin volume.
   - **Art. 29 Country Risk Benchmarks & Art. 13 Simplified DD**: Tracks `LOW` (1%), `STANDARD` (3%), and `HIGH` (9%) Art. 16 competent-authority inspection quotas. Mixing a `LOW`-risk plot with a `STANDARD`/`HIGH`-risk plot automatically disqualifies Art. 13 Simplified Due Diligence. `HIGH`-risk origins (e.g., `BR-PA` Soy) require a Dual-Control SoD Art. 11 Risk Mitigation Action Plan (`EDRA1`).
   - **Downstream Reference-Number Inheritance**: Derived EU products referencing an upstream verified TRACES NT DDS pass risk evaluation without duplicating raw farm polygons.
   - **TRACES NT DDS Compiler & Annex II XML/JSON Export**: Compiles EC TRACES NT Due Diligence Statements with reference & verification numbers, Dual-Control SoD (`HTTP 409`) certification, and EU Customs Release Gate (`HTTP 451` on blocked shipments, Region Freeze `HTTP 423`).

3. **Cryptographic Certificates, Dual-Control SoD & 5-Year Land-Tenure Vault (`src/security.js`, `src/vault-engine.js`)**
   - Offline-verifiable **Ed25519 (`EdDSA`)** certificates backed by dual-key rotating `/.well-known/jwks.json`:
     - `EDPL1` — Geolocation Plot & Cut-Off Certification
     - `EDRA1` — Art. 11 Risk Mitigation Action Plan (RMAP) Certification
     - `EDDS1` — EC TRACES NT Due Diligence Statement Certification
     - `EDWA1` — Dual-Control Non-Deforestation Administrative Waiver
     - `EDPS1` — 24h-Cooldown EUDR Posture Radar Attestation
   - **5-Year EUDR Art. 12(3) AES-256-GCM AAD Vault**: Per-exporter wrapped DEKs, zero-downtime Master KEK rotation, AAD tamper detection (`422`), statutory 5-year legal hold (`409`), and cryptographic shredding (`410`).

4. **Zero-Leakage Upstream Farm/Exporter Portal (`/portal`) & Enterprise Integration Suite**
   - Salted-scrypt PIN login issuing HMAC-SHA256 `EDEP1` session tokens with instant JTI revocation (`401`) and strict exporter isolation (`403`).
   - **Official Zero-Dependency SDK (`sdk/index.js`)**: `EUDRForgeClient`, offline Ed25519 verifiers (`verifyPlotCertificate`, `verifyRiskCertificate`, `verifyDdsCertificate`, `verifyWaiverCertificate`, `verifyRadarCertificate`), `requireEudrCustomsCleared` Express middleware (`HTTP 451`), and `eudrForgeWebhookMiddleware` (`HTTP 401` on invalid dual-secret HMAC signature).
   - **Official Async CLI (`bin/eudrforge.js`)**: `status`, `validate-eori`, `validate-hs`, `validate-geojson`, `customs-gate` (CI/ERP gate exit `0` PASS / `2` BLOCKED), `verify-cert`.
   - **Exports (`src/exporters.js`)**: Raw UTF-8 BOM CSV exports with Excel formula-injection neutralization, EC TRACES NT Annex II XML/JSON export, and XSS-safe printable A4 Due Diligence Dossier HTML pack.
   - **1-Line Shadow-DOM Public Posture Widget (`public/widget.js`)**: Embeddable deforestation-free compliance badge with zero internal PII leakage.

---

## Quick Start

```bash
cd products/90-eudrforge
node src/server.js
```

Open:
- **7-View EUDR Command Studio**: `http://127.0.0.1:3090/`
- **Zero-Leakage Upstream Farm/Exporter Portal**: `http://127.0.0.1:3090/portal` (Demo invite: `inv_vn_daklak`, PIN: `202690`)
- **Public JWKS**: `http://127.0.0.1:3090/.well-known/jwks.json`

## Verification

```bash
node --test tests/eudrforge.test.js
```

Verified **60/60 automated subtests PASS** (61/61 TAP assertions, exit 0) covering WGS84 GeoJSON topology, 4-hectare Art. 9(1)(d) rule, protected-zone intersection, post-2020 cut-off & yield-fraud guards, TRACES NT DDS XML/JSON compilation, Dual-Control SoD certificates, 5-year AES-256-GCM AAD vault, zero-leakage Exporter Portal, hardened SSRF/RBAC/CSP hygiene, SDK/Express middleware, CLI exit codes, and cold-restart persistence.
