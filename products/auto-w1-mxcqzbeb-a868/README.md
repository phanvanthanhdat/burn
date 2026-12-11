# H2SecForge v1.0.0

**Self-Hosted Green Hydrogen Electrolyzer, Storage & H35/H70 Refueling Station OT Cybersecurity, Safety-PLC Air-Gap, ATEX Group IIC & RFNBO/IRA §45V Telemetry Compliance Studio**

Zero external npm dependencies (Node.js 18+ native crypto, HTTP, `node:test`). Designed for Hydrogen Gigaplants, Electrolyzer OEMs (PEM/Alkaline/SOEC/AEM), LH2/Cavern Storage Terminals, and EU AFIR / US DOE H2Hub Heavy-Duty H35/H70 Refueling Corridors.

## Regulatory Standards Covered
- **EU NIS2 Directive (Annex I Sector 1(e) — Hydrogen)**: Essential & Important Entity classification, 24h Early Warning / 72h CSIRT / 30d Final Report clocks, `max(€10M, 2% global turnover)` statutory reserve math.
- **ISO 22734:2025 (Hydrogen Generators / Electrolyzers)** & **IEC 61511 SIS**: H2-in-O2 / O2-in-H2 hard-wired SIL-2+ gas-crossover ESD (`<= 2.0% vol` / 50% LFL), stack ΔP interlock, emergency N2 inert-purge, rectifier DC-arc disconnect.
- **ATEX 2014/34/EU & IECEx (Gas Group IIC T1)** & **US NFPA 2**: Validates Group IIC (0.017 mJ MIE) certification in Zone 0/1 & ventilation-interlocked H2 leak trips.
- **ISO 19880-1 & SAE J2601 (H35/H70 Refueling)** & **EU AFIR (EU 2023/1804 Art. 6)**: Dispenser pressure (`87.5 MPa` H70 / `43.75 MPa` H35), pre-cooling (`-40°C..-33°C`), `85°C` thermal cutoff, mechanical PRV, and IrDA/CAN tamper abort.
- **EU Seveso III (Entry 15: 5t Lower / 50t Upper)** & **US OSHA PSM / EPA RMP (10,000 lb / 4,536 kg)**.
- **EU RED III RFNBO (Delegated Reg. 2023/1184)** & **US IRA §45V Clean Hydrogen Tax Credit**: Exact BigInt carbon-intensity (`<= 3,380 g CO2e/kg` EU RFNBO; `$3.00/$1.00/$0.75/$0.60/kg` US §45V 4-tier credit), hourly temporal & bidding-zone correlation, and thermodynamic LHV (`>= 35 kWh/kg`) tamper detection.

## Quick Start
```bash
npm start
# Operator Studio:  http://127.0.0.1:4160/
# Regulator Portal: http://127.0.0.1:4160/portal.html
# OpenAPI 3.1 Spec: http://127.0.0.1:4160/api/v1/openapi.json
# Public JWKS:      http://127.0.0.1:4160/.well-known/jwks.json
```

## Automated Verification
```bash
npm test
```

## Commercial Pricing Model
- **Flat Plant / Corridor SaaS**: `$49–$169/mo` (Zero Per-Electrolyzer-Stack / MW / Dispenser / Meter-Channel Tax)
- **Self-Hosted Pro License**: `$289` one-time license (runs air-gapped on a single Node.js 18+ container, `~$0–$5/mo` OpEx, replacing `$55k–$280k+/yr` industrial OT GRC suites).
