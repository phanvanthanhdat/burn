# MineSecForge

**Self-Hosted GISTM Tailings Storage Facility (TSF), MSHA 30 CFR & IEC 62443 Autonomous Haulage / Fleet OT Safety & Cybersecurity Compliance Studio**

- **Target Buyers:** Global Mining Operators (Copper, Lithium, Iron Ore, Gold, Nickel), Tailings Dam Engineering Consultancies (EoR / ITRB), and Autonomous Haulage System (AHS) / Dispatch OT Integrators replacing $60k–$300k+/yr Mining GRC & Tailings Compliance Suites.
- **Commercial Pricing:** `$49–$169/mo` Flat Mine-Site SaaS + `$289` Self-Hosted Pro License (Zero Per-Haul-Truck, Piezometer Sensor, or TSF Tax).
- **Operating Cost:** `$0–$5/mo` (Zero-Dependency Node.js 18+ single-container runtime).

---

## Core Capabilities

1. **Domain Validators & Risk Math (`src/minesec-engine.js`)**
   - **MSHA 7-Digit Mine ID (`XX-YYYYY`)**, **ICOLD TSF ID (`TSF-CC-NNNN`)**, **GISTM Consequence Classification (`LOW`–`EXTREME`)**, and **Autonomous Haulage Fleet ID (`AHS-OEM-NNNN`)** validators.
   - Exact `BigInt` USD-cent statutory penalty & operational curtailment math: MSHA 30 CFR §100.5 Flagrant Violation (`$326,955`/violation), MSHA §100.3 S&S (`$88,354`), daily ore-throughput curtailment, and GISTM environmental remediation reserve.
   - 12 mandatory GISTM / MSHA 30 CFR / IEC 62443 controls with a hard **Non-Waivable Statutory Safety Guard** (`403 STATUTORY_SAFETY_NON_WAIVABLE`).

2. **Autonomous Haulage (AHS) Override Air-Gap Gate (`MSFL1`)**
   - Enforces IEC 62443 `SL-A >= SL-T`, ISO 17757 hardware A-Stop air-gap, remote steering/braking override block, Purdue L2/L3 IT/OT DMZ segmentation, and signed PLC/ECU firmware.
   - Dual-Control Segregation of Duties + Salted-Scrypt 2FA e-Sig PIN with atomic pre-mutation rejection (`409`).

3. **Piezometer & Geotechnical Telemetry Integrity Ledger (`MSTL1`)**
   - Tracks Vibrating-Wire Piezometers (`VWP`), Slope Inclinometers (`INC`), Pond Freeboard Radar (`FBR`), and Seepage Weirs (`SWF`).
   - Detects gateway signature tamper (`TELEMETRY_TAMPER_SUSPECTED`), frozen flatline spoofing (`TELEMETRY_FLATLINE_TAMPER`), and `TARP RED / EMERGENCY_EVAC` dam-safety triggers.

4. **MSHA 30 CFR §50.10 (15-Minute) Incident Studio (`MSIN1`) & EoR Audits (`MSAU1`)**
   - Tracks mandatory 15-minute MSHA impoundment/A-Stop verbal notice + 10-day Form 7000-1 deadlines, 1h/24h GISTM TARP escalations, and 24h/72h CISA/NIS2 OT intrusion windows.

5. **15-Year AES-256-GCM AAD EoR Vault & Zero-Leakage External EoR / Regulator Portal (`MSXP1` / `MSPR1`)**
   - Authenticated AES-256-GCM encryption with master-key rotation, regulatory Legal Hold protection, and crypto-shredding.
   - Salted-Scrypt PIN-gated single-site portal for Engineers of Record (EoR), ITRB reviewers, and MSHA inspectors with JTI revocation and signed `MSPR1` dossiers.
   - 8 offline-verifiable Ed25519 certificates (`MSST1`, `MSFL1`, `MSTL1`, `MSAU1`, `MSIN1`, `MSVN1`, `MSWA1`, `MSPR1`) backed by dual-key JWKS rotation.

---

## Quick Start

```bash
node src/server.js
# Studio UI:  http://127.0.0.1:3123/
# EoR Portal: http://127.0.0.1:3123/portal
# JWKS:       http://127.0.0.1:3123/.well-known/jwks.json
```

### Run Verification Suite

```bash
node --test tests/minesecforge.test.js
```

### Official CLI

```bash
node bin/minesecforge.js validate-msha 26-01942
node bin/minesecforge.js validate-tsf TSF-CL-0104
node bin/minesecforge.js validate-gistm EXTREME
node bin/minesecforge.js validate-ahs AHS-CAT-7974
node bin/minesecforge.js gate site_nevada_gold_tsf1 --url http://127.0.0.1:3123 --api-key msf_exec_key_002
```
