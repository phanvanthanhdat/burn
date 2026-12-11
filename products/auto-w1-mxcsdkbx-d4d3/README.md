# LNGSecForge v1.0.0

**Self-Hosted LNG Liquefaction, FSRU Regasification & Cryogenic Marine Terminal OT Cybersecurity, PHMSA 49 CFR Part 193, USCG 33 CFR Part 127, NFPA 59A, SIGTTO SSL & Tank-Rollover Compliance Studio**

Zero external npm dependencies (pure Node.js 18+ built-ins). Near-zero operating cost (`$0-$5/mo` single container), replacing `$60k-$350k+/yr` industrial LNG OT GRC suites and manual regulatory spreadsheets.

---

## Regulatory & Engineering Standards Covered

- **US PHMSA 49 CFR Part 193** (Liquefied Natural Gas Facilities: Federal Safety Standards)
- **USCG 33 CFR Part 127** (Waterfront Facilities Handling LNG & LHG — COTP / LOR / WSA)
- **US FERC 18 CFR Part 380 / EPAct 2005**
- **NFPA 59A:2023** (Production, Storage, and Handling of LNG) & **EN 1473 / ISO 16903**
- **SIGTTO / OCIMF** Ship-Shore Safety Link (SSL) ESD-1/ESD-2 & Marine Loading Arm PERC Interlocks
- **EU NIS2 Annex I Sector 1(d) Gas/LNG** & **EU CER Directive (EU 2022/2557)**
- **EU Seveso III (2012/18/EU)** Lower-Tier (`>= 50t`) & Upper-Tier (`>= 200t`) LNG Thresholds
- **EU Methane Regulation (EU 2024/1787)** LDAR, Venting Mass-Balance & `>= 98.0%` Flare DRE
- **IEC 62443-3-3** Industrial OT Security Levels & **IEC 61511** Safety Instrumented Systems (SIS)

---

## Core Capabilities

1. **Authentic Domain Validators**:
   - US PHMSA 5-digit OPID & Facility ID (`PHMSA-LNG-39412-TRN1`)
   - US FERC LNG Docket (`CP22-486-000`, `PF23-4-000`)
   - USCG 33 CFR Part 127 Waterfront Facility ID (`USCG-127-PORT-4092`)
   - IMO 7-Digit Mod-10 Vessel / FSRU Number (`IMO 984215x`)
   - ENTSO-G 16-Character ISO 7064 Mod-37 EIC LNG Terminal Code (`21W...` / `21Z...`)
   - NFPA 59A / EN 1473 Cryogenic OT Asset ID (`LNG-SABINE-TRAIN-0101`)
2. **5-Hard-Block Cryogenic Safety-PLC, SIGTTO SSL & Tank Rollover Gate (`LNSG1`)**:
   - `HB-LNG-01`: SIGTTO Ship-Shore Safety Link (SSL) ESD-1 (`<= 30s` liquid / `<= 60s` vapor), ESD-2 PERC (`<= 5s`), zero WAN actuation
   - `HB-LNG-02`: Safety-PLC physical `RUN` key-switch, IEC 62443 SL-3+ hardware data diode/DMZ, rogue cellular/VPN modem block
   - `HB-LNG-03`: Independent SIL-2+ Tank Overfill (LSHH), dual pressure/PSV & LTD stratification rollover protection
   - `HB-LNG-04`: Hard-wired CH4 LEL (`<= 20%` alarm / `<= 40%` ESD trip), cryogenic spill trough RTD (`<= -100°C`) & un-bypassed deluge/foam
   - `HB-LNG-05`: MR/BOG compressor antisurge/overspeed, cold-box BAHX thermal-shock (`<= 2°C/min`, `<= 30°C` ΔT) & FSRU vaporizer freeze-trip
3. **Signed Cryogenic Firmware OTA Gate (`LNFW1`) & Emergency Freeze Kill-Switch (`HTTP 451`)**:
   - Ed25519/ECDSA/RSA-PSS signature, SHA-256 digest, CycloneDX/SPDX SBOM, 0 CISA KEV / Critical CVE, HIL ESD `<= 500ms`, `<= 10%` canary, Cargo-Free / Inerted-Warm-Up Maintenance Gate (no LNGC berthed, loading arms disconnected & N2-purged, train `<= 0.5 bar(g)`, mechanical LOTO), Dual-Control 2FA TOTP approval.
4. **Exact BigInt Cryogenic Physics, Tank Rollover & EU Methane Telemetry Engine (`LNCR1`)**:
   - LNG cryogenic boiling-point envelope (`-165°C..-155°C`) & density (`410..485 kg/m³`) physics spoof detection
   - Consecutive flatline sensor replay-freeze tamper detection
   - Stratification & Tank Rollover detector (`Δρ <= 2.0 kg/m³` with `ΔT >= 0.5°C` or BOG surge `>= 1.5x` baseline)
   - EU 2024/1787 flare DRE `< 98.0%` breach & IPCC AR6 GWP-20 / GWP-100 CO2e accounting
   - Exact BigInt LNG cargo/sendout MMBtu & USD-cent valuation
5. **Cyber-Physical & LNG Release Incident Studio (`LNIN1`)**:
   - Statutory countdowns: 15m AHJ/COTP, 1h USCG/PHMSA NRC, 24h EU NIS2/CISA, 72h CSIRT/FERC, 30d PHMSA Form F 7100.3 & NIS2 Final
   - Exact BigInt exposure: PHMSA 49 U.S.C. §60122 (`$266,015/d`, `$2,660,135` cap), USCG 33 CFR 127 (`$117,608/d`), LNGC demurrage, sendout curtailment, EU NIS2 `max(€10M, 2% turnover)`
6. **18-Control Catalog (`LNG-01`..`LNG-18`) + 4 Non-Waivable Safety Invariants (`LNG-01`..`LNG-04` -> `HTTP 403`) + Audit Regression Gate (`LNPA1`)**.
7. **15-Year (`>= 5,479-day`) AES-256-GCM Live-Metadata AAD Vault**: Zero-downtime KEK rotation, Legal Hold re-encryption (`HTTP 423`), Dual-Control 2FA shred.
8. **8 Offline JWKS-Verifiable Ed25519 Certificates** (`LNSC1`, `LNSG1`, `LNFW1`, `LNCR1`, `LNIN1`, `LNVN1`, `LNWV1`, `LNPA1`) + **Zero-Leakage PIN-Gated Regulator Portal (`LNPT1` + instant JTI revocation)**.
9. **SSRF-Hardened Dual-Secret HMAC-SHA256 Webhooks**, **Printable A4 HTML Dossier** (dynamic SHA-256 CSP style hash, zero `unsafe-inline`), **OWASP Formula-Neutralized UTF-8 BOM CSV Exporters**, **OpenAPI 3.1**, **Dark-Mode Operator UI** (strict zero-inline CSP), **Shadow-DOM Trust Widget**, **JS/TS SDK + Express 423/451 Middleware**, and **CLI**.

---

## Quick Start

```bash
# Run automated test suite (70 subtests)
npm test

# Start self-hosted server (default http://127.0.0.1:4132)
npm start

# Run CLI validator
node bin/lngsecforge.js validate --phmsa PHMSA-LNG-39412-TRN1 --ferc CP22-486-000 --uscg USCG-127-PORT-4092 --asset LNG-SABINE-TRAIN-0101
```

## Commercial Licensing

- **Managed / Flat Terminal SaaS**: `$49-$169/mo` flat per LNG Terminal / FSRU (zero per-train, per-tank, per-berth, or per-PLC tax)
- **Self-Hosted Pro License**: `$289` one-time commercial license with full source, Docker, SDK & CLI
