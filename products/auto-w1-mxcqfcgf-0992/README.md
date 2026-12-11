# SolarSecForge v1.0.0

**Self-Hosted Utility-Scale Solar PV, IBR & DER Aggregator Inverter/SCADA OT Cybersecurity Compliance Studio**

Built with **zero external npm dependencies** on **Node.js 18+** (`~$0–$5/mo` single-container OpEx), replacing `$50k–$260k+/yr` enterprise utility/IBR GRC suites and brittle IEEE 1547/2030.5 spreadsheets.

---

## Core Regulatory Coverage & Engineering Capabilities

1. **Authentic Solar PV / IBR / DER Domain Validators**
   - **US EIA-860 Plant Code** (`EIA-NNNNN`) & **NERC Compliance Registry ID** (`NCR-NNNNN`)
   - **ENTSO-E EIC Resource Code** with authentic **Mod-37 positional check-character** verification (`18W...`)
   - **IEEE 2030.5-2018 §6.3.3 LFDI → SFDI Cryptographic Derivation & Mod-10 Sum-of-Digits Checksum**
   - **SunSpec Modbus Model Inspector** (Models `1`, `101–103`, `120–132`, `701–715`, `802`) flagging critical write-control models (`123` Immediate Controls, `704` DER AC Controls, `707–710` Ride-Through Curves)
   - **Automated Scope Classifier**: NERC Category 2 IBR GO/GOP (`>=20 MVA` at `>=60 kV`), NERC BES Medium/Low Impact (`>=75 MVA` or `>=1,500 MW` VPP), EU Network Code on Cybersecurity (`EU 2024/1366 NCCS` & `NIS2`), IEEE 1547-2018 / 1547.3-2023, UL 2941 & FERC Order 2222 / CA Rule 21 CSIP

2. **Inverter / PPC / Fleet Gateway Isolation & Rogue-Comms Gate (5 Hard Blocks)**
   - `HB-PV-01`: Undocumented or active direct-to-vendor cellular/4G/5G/RF telemetry modem bypassing plant DMZ
   - `HB-PV-02`: Unauthenticated SunSpec Modbus/TCP (502), DNP3, or IEC 60870-5-104 control writes or public internet exposure
   - `HB-PV-03`: IEEE 2030.5 / SunSpec CSIP PKI failure (expired/revoked cert, weak TLS cipher, or LFDI/SFDI mismatch)
   - `HB-PV-04`: Single-credential mass-trip blast radius `>= 50 MW` without dual-control hardware ramp-rate/breaker interlock
   - `HB-PV-05`: IEEE 1547-2018 Category III ride-through or anti-islanding relay writable from corporate/IT VLAN without physical local-lockout switch

3. **Signed Inverter & PPC Firmware / Grid-Code OTA Gate**
   - Enforces strong signatures (`Ed25519`, `ECDSA-P256/384`, `RSA-PSS`), 64-hex SHA-256 binary digest, verified CycloneDX/SPDX SBOM, zero unmitigated CISA KEV / Critical CVEs, HIL IEEE 1547-2018 ride-through pass, `<=10%` canary inverter-block blast radius, **Solar-Noon Peak Irradiance Freeze (>60% output)**, **ISO/TSO Grid Emergency (`EEA-1/2/3`) block**, global **Emergency Grid Freeze Kill-Switch**, and dual-control 2FA e-Sig approval (`PVFW1`).

4. **Grid-Impact Cyber Incident Studio & Exact BigInt Financial Exposure**
   - Statutory clocks: **1h TSO/ISO Control Room**, **4h DOE OE-417 / E-ISAC (NERC CIP-008)**, **24h EU NCCS/NIS2 Early Warning**, **72h CSIRT Full Report**.
   - Exact BigInt integer-cent calculations: PPA revenue loss, PPA liquidated damages, ISO imbalance penalties, NERC/FERC statutory daily max civil penalty (`$1,544,521.00/day` per violation, 18 CFR § 385.1602), and EU NIS2 `max(€10M, 2% turnover)` ceiling.

5. **Cryptographic Vault, Certificates, Zero-Leakage Portal & Hardening**
   - **18-Control Catalog** + **4 Non-Waivable Safety Invariants (`PV-01`..`PV-04`)** + Audit Regression Gate
   - **10-Year (`>=3,652 days`) AES-256-GCM Live-Metadata AAD Evidence Vault** with KEK rotation, legal hold, and dual-control 2FA shred
   - **8 Offline JWKS-Verifiable Ed25519 Certificates** (`PVSC1`, `PVIG1`, `PVPK1`, `PVFW1`, `PVIN1`, `PVVN1`, `PVWV1`, `PVPA1`) with seamless key rotation
   - **Zero-Leakage Utility / TSO / Inverter-OEM Portal** (`PVPT1` HMAC token + PIN + JTI revocation)
   - **SSRF-Hardened Dual-Secret HMAC-SHA256 Webhooks**, **Printable A4 HTML Dossier** (SHA-256 CSP style hash, zero `unsafe-inline`), **OWASP Formula-Neutralized UTF-8 BOM CSVs**, **OpenAPI 3.1** (Host header sanitized), **Dark-Mode Operator Studio**, **Shadow-DOM Widget**, **TypeScript SDK**, and **CLI**.

---

## Quick Start

```bash
npm start
# Operator Studio: http://127.0.0.1:4292
# Utility/TSO Portal: http://127.0.0.1:4292/portal
# OpenAPI 3.1 Spec: http://127.0.0.1:4292/openapi.json
# Offline JWKS: http://127.0.0.1:4292/.well-known/jwks.json
```

Run the full automated verification suite:

```bash
npm test
```

## Commercial Licensing Model

- **Flat Plant / VPP-Fleet SaaS**: `$49 – $169 / month` (zero per-inverter, per-MW, per-DER-endpoint, or per-CSIP-certificate tax)
- **Self-Hosted Pro License**: `$289 one-time` (single Docker container, air-gapped substation & SOC friendly)
