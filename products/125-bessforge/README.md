# BESSForge

**Self-Hosted NFPA 855, UL 9540A & IEEE 1547-2018 / IEEE 1547.3 Utility-Scale Battery Energy Storage System (BESS) Thermal-Runaway BMS, Gas-Detection/Deflagration Interlock & Inverter OT Cybersecurity Compliance Studio, Emergency Fire-Department Disconnect Gate & Zero-Leakage AHJ / Utility Interconnection Portal.**

> Zero external npm dependencies · Node.js 18+ · v1.1.0 · Docker-ready · ~$0–$5/mo OpEx · Flat Site SaaS ($49–$169/mo) or $289 Self-Hosted Pro License (Zero Per-MWh / Battery-Rack / Inverter Tax)

---

## Why BESSForge?

Utility-scale BESS & Solar+Storage IPPs, grid-forming inverter/BMS OEMs, and EPC integrators face blocking Authority Having Jurisdiction (AHJ) fire-code permits, UL 9540A thermal-runaway propagation reviews, NFPA 68/69 explosion-control interlocks, and IEEE 1547.3 inverter OT cybersecurity mandates before utility energization. Legacy energy-storage GRC suites charge `$45,000–$220,000+/yr` with per-MWh or per-container surcharges.

**BESSForge** runs in a single air-gappable Node.js container with zero third-party packages and delivers:

1. **Authoritative BESS Domain Validators:**
   - **UL 9540A Report ID** (`UL9540A-(CELL|MOD|UNIT|INST)-YYYY-NNNN`)
   - **Utility/ISO Interconnection ID** (US ISO/RTO `ERCOT/CAISO/PJM/MISO/NYISO/ISONE/SPP-QYYYY-NNNN`, `EIA-NNNNN-BESSNN`, and `ENTSOE/NESO/AEMO-BESS-XXXXXX`)
   - **NFPA 855 AHJ / IFC 1207 Fire Permit ID** (`AHJ-CC-AUTH-NNNNNN` / `IFC1207-ST-NNNNN`)
2. **12 Mandatory Controls Across 6 Pillars with Hard Non-Waivable Safety Guard (`403`):**
   - Thermal Runaway (`BESS-TR-1` *non-waivable*, `BESS-TR-2`)
   - Gas Detection & NFPA 68/69 Deflagration (`BESS-GAS-1` *non-waivable*, `BESS-GAS-2`)
   - Hardwired Fire-Department Disconnect & HMA (`BESS-FD-1` *non-waivable*, `BESS-FD-2`)
   - IEEE 1547.3 Inverter/EMS OT Cybersecurity (`BESS-OT-1` *non-waivable*, `BESS-OT-2`)
   - IEEE 1547-2018 Ride-Through & Failsafe (`BESS-GRD-1`, `BESS-GRD-2`)
   - Thermal/Cyber Regulatory Reporting (`BESS-INC-1` *non-waivable*, `BESS-INC-2`)
3. **Container, Gas-Interlock & Inverter OT Clearance Engine (`BSUN1`):**
   - Rejects cleartext Modbus-TCP (`IEEE_2030_5_MTLS`, `DNP3_SAV5_TLS`, `IEC61850_TLS` only), >25% LFL off-gas thresholds, missing NFPA 68/69 deflagration controls, untested hardwired fire disconnects, spacing violations (<10 ft or <3 ft UL 9540A-justified), flat BMS/EMS networks, unpatched critical CVEs, and expiring mTLS certs (<30d).
4. **Signed BMS/Inverter OTA & Thermal Safety Interlock Gate (`BSFW1`):**
   - Validates `<=2,000 ms` BMS DC contactor trip latency, calibrated H2/CO sensors, hardwired FACP shunt-trip, unobstructed deflagration vents, signed OTA with UL 9540 revalidation, `15d` KEV / `30d` Critical SLA, `1–25%` canary block ring, and `>=2` offline AV scans.
5. **15-Minute AHJ / 1h ISO / 24h DOE OE-417 & EU NIS2 Incident Clock (`BSIN1`) & Exact `BigInt` Financial Exposure:**
   - Computes exact integer-cent capacity PPA curtailment + interconnection LD + NFPA 855/IFC 1207 AHJ stop-work fines (`$25,000/day`) + FERC/NERC (`$1,544,521/day`) or EU NIS2 2%/€10M reserves.
6. **Dual-Control SoD, Salted-Scrypt 2FA e-Sig & 9 Rotating Ed25519 Certificates:**
   - Offline-verifiable certificates (`BSST1`, `BSUN1`, `BSAU1`, `BSFW1`, `BSIN1`, `BSVN1`, `BSWA1`, `BSPR1`, `BSQR1`) with dual-key JWKS rotation (`/.well-known/jwks.json`).
7. **Per-Site Emergency Fire-Department Quarantine (`BSQR1`) & Deterministic 50/60 Hz NFPA 855 / IEEE 1547 Calculator:**
   - Isolate a single BESS facility (`HTTP 423 FROZEN`) without freezing healthy sibling sites; dual-control + 2FA e-Sig release emits `BSQR1`. Built-in NFPA 855 spacing, >600 kWh UL 9540A, exhaust CFM, NFPA 68 deflagration vent area, exposure water-flow & 60 Hz IEEE 1547-2018 Cat III / 50 Hz EN 50549 ride-through calculator (`/api/calculators/nfpa855`).
8. **10-Year (120-Month) AES-256-GCM AAD AHJ Evidence Vault:**
   - Envelope-encrypted DEKs, KEK rotation, tamper detection (`422`), legal hold (`409`), 120-month statutory retention floor (enforced on both `retentionMonths` and `retentionUntil`), and crypto-shredding (`410`).
9. **Zero-Leakage External AHJ / Utility Portal (`/portal`, `BSXP1`), CORS Embeddable Widget (`/widget.js`), OpenAPI 3.1 (`/api/openapi.json`), K8s Probes (`/livez`, `/readyz`), Admin API Key Lifecycle & Full TypeScript SDK (`sdk/index.d.ts`).**

---

## Quick Start

```bash
node src/server.js
# Listening on http://127.0.0.1:4125
```

### Run Verification Suite (100 Automated Subtests)

```bash
node --test tests/bessforge.test.js
```

### Self-Hosted Docker Deployment

```bash
docker compose up -d --build
# Health & readiness probes: /health, /livez, /readyz | OpenAPI 3.1: /api/openapi.json
```

### Default Dev API Keys & 2FA e-Sig PINs

| Role | API Key | Region Scope | 2FA e-Sig PIN |
|---|---|---|---|
| `ADMIN` | `bess_admin_dev_key_125` | `ALL` | `9540` |
| `BESS_SAFETY_DIRECTOR` | `bess_dir_dev_key_125` | `ALL` | `8551` |
| `GRID_OT_OFFICER` | `bess_ot_dev_key_125` | `ALL` | `1547` |
| `BMS_COMMISSIONING_ENGINEER` | `bess_eng_dev_key_125` | `ALL` | `6900` |
| `AHJ_REGIONAL_LIAISON` | `bess_ahj_dev_key_125` | `US_NFPA855_IEEE1547` | `1207` |
| `AUDITOR` | `bess_aud_dev_key_125` | `ALL` (Read-Only) | — |

### CLI Usage

```bash
node bin/bessforge.js health --url=http://127.0.0.1:4125
node bin/bessforge.js posture --url=http://127.0.0.1:4125
node bin/bessforge.js overview --url=http://127.0.0.1:4125
node bin/bessforge.js sites --url=http://127.0.0.1:4125
node bin/bessforge.js audit-verify --url=http://127.0.0.1:4125
node bin/bessforge.js calc-nfpa855 --chemistry=LFP_CONTAINER_4MWH --kwh=4000 --units=25 --sep-ft=4 --nominal-hz=50
node bin/bessforge.js validate-ul9540a UL9540A-UNIT-2026-0920
node bin/bessforge.js validate-interconnection ERCOT-Q2026-0418
node bin/bessforge.js validate-ahj AHJ-TX-TRAV-202601
node bin/bessforge.js gate site_ercot_west_tx --url=http://127.0.0.1:4125
node bin/bessforge.js dossier --site=site_ercot_west_tx --out=dossier.json
node bin/bessforge.js dossier-html --site=site_ercot_west_tx --out=dossier.html
node bin/bessforge.js export-csv sites --site=site_ercot_west_tx --out=sites.csv
```
