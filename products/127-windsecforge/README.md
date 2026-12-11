# WindSecForge v1.0.0

**Self-Hosted IEC 61400-25, EU NIS2 / CER, ENTSO-E NCCS (EU 2024/1366) & NERC CIP Offshore & Onshore Wind Farm SCADA, Turbine PLC & HVDC Substation OT Cybersecurity Compliance Studio**

Zero third-party npm dependencies (`node >= 18`). Single-container deployment (`~$0-$5/mo` OpEx) replacing `$50k-$250k+/yr` renewable fleet OT GRC suites with zero per-turbine, per-nacelle-PLC, or per-substation seat tax.

## Commercial Positioning & Pricing
- **Target Market**: Offshore & Onshore Wind Farm Developers/IPPs, Wind Turbine OEM Supply Chains (Vestas/Siemens Gamesa/GE Vernova/Nordex-class), HVDC Offshore Substation Operators & Renewable SCADA Integrators.
- **Monetization**: **$49–$169/mo** Flat Wind-Farm/Fleet SaaS + **$289 One-Time** Self-Hosted Pro License (Zero Per-Turbine / Nacelle-PLC / Substation Tax).

## Core Domain Capabilities
1. **Official Grid & Wind Asset Validators**:
   - **ENTSO-E EIC (16-char)**: Official ISO 7064 Mod-37 weighted check-character validation & forbidden-hyphen detection.
   - **IEC 61400-25 WPP/WTG/OSS IDs** & Logical Node classification (`WTUR`, `WROT`, `WYAW`, `WCNV`, `WAPC`, etc.).
   - **US EIA-860 Plant Code** & **NERC CIP-002-5.1a** (75 MVA Bright-Line / FERC Order 901) + **EU NIS2 / CER** Essential Entity tiering.
2. **Pitch/Yaw Safety-PLC & HVDC Substation Air-Gap Gate**:
   - Hard-blocks direct cellular/internet exposure on pitch/yaw safety PLCs, software-bypassable mechanical overspeed feathering interlocks, unencrypted IEC 61850 GOOSE/SV / IEC 60870-5-104 / DNP3 links lacking IEC 62351 TLS/HMAC, shared OEM credentials, and overdue CISA KEVs.
3. **Signed Rotor-Controller & Pitch-PLC Firmware OTA Gate**:
   - Enforces Ed25519/RSA-PSS-3072/ECDSA-P384 signature verification, CycloneDX/SPDX SBOM SHA-256 digest, HIL bench pass, rollback image SHA-256, `<=10%` canary blast-radius limit, safe feathered maintenance wind envelope (`<=12 m/s`), and an Emergency OTA Freeze Kill-Switch.
4. **1h TSO Dispatch / 24h EU NIS2 Early Warning / 72h CSIRT Incident Studio**:
   - Tracks statutory reporting deadlines and enforces TSO + NIS2 filings prior to e-Signed `WSIN1` incident closure.
5. **Exact BigInt Statutory & Financial Exposure Engine**:
   - Zero floating-point drift modeling EU NIS2 Art. 34 (`max(€10M, 2% turnover)`), US FERC/NERC CIP (`$1,544,521/day` under 16 U.S.C. § 825o-1), MWh generation curtailment loss, and offshore SOV/overspeed blade damage reserve.
6. **10-Year AES-256-GCM AAD Evidence Vault & 8 Ed25519 Offline-Verifiable Certificates**:
   - Live-metadata AAD binding (`id|farmId|gridZone|artifactType`), KEK rotation with DEK re-wrapping, true calendar 10-year (`>=3,652` day) statutory retention floor, legal hold, and 2FA e-Sig statutory shred override.
   - 8 JWKS-verifiable Ed25519 certificates: `WSFC1`, `WSND1`, `WSAU1`, `WSOT1`, `WSIN1`, `WSVN1`, `WSWV1`, `WSPA1`.
7. **Zero-Leakage TSO / Turbine-OEM Portal & Hardened Exports**:
   - Farm-scoped PIN-unlocked portal (`WSXP1` signed tokens) with Ed25519 `WSPA1` acknowledgment receipts, printable A4 HTML dossiers with SHA-256 CSP style hashes (zero `unsafe-inline`), OWASP formula-neutralized CSV, ENTSO-E NCCS JSON, NDJSON hash-chained audit logs, and OpenAPI 3.1.

## Quickstart
```bash
npm start
# Open http://127.0.0.1:4127
```

## Run Automated Tests
```bash
npm test
```

## CLI Examples
```bash
node bin/windsecforge.js validate-eic 10W1001A1001N014
node bin/windsecforge.js validate-iec61400 WPP-DK-NSDGR01-WTG-001 64289
node bin/windsecforge.js exposure --mw 1200 --turnover-eur 850000000 --hours 24 --nerc-days 5 --bad-plcs 1
```
