# CCUSSecForge v1.0.0

**Self-Hosted Carbon Capture, Utilization & Geological Storage (CCUS) EPA UIC Class VI, IRS §45Q / EU ETS MRV, Supercritical CO2 Pipeline & Induced-Seismicity OT Cybersecurity Compliance Studio**

Zero external npm dependencies (Node.js 18+ native `node:http`, `node:crypto`, `node:test`). Runs at ~$0–$5/mo OpEx in a single container, replacing $60k–$300k+/yr industrial CCUS OT & regulatory GRC suites.

## Regulatory & Technical Coverage
- **US EPA UIC Class VI (40 CFR Part 146 Subpart H)**: 90% fracture pressure MIP ceiling (`146.88(a)`), continuous positive annulus-tubing ΔP & annual MIT (`146.88(c)` / `146.89`), 50-year PISC & emergency cease-injection (`146.93` / `146.94`).
- **US EPA GHGRP Subpart RR (40 CFR Part 98) & IRS Section 45Q**: Exact `BigInt` mass-balance ledger (`Injected - Vented - Fugitive - Equipment - Leak = Net Sequestered`), 4-tier 45Q credit calculation (`$85`/`$60`/`$180`/`$130` per tCO2), 3-year recapture liability, supercritical CO2 density physics spoof detection (`150–1150 kg/m³`), and Coriolis meter replay-freeze detection.
- **US PHMSA 49 CFR Part 195**: Supercritical dense-phase CO2 asphyxiation IDLH gas ESD (`<= 30,000 ppm`), dehydration moisture corrosion guard (`<= 50 ppmv H2O`), sectionalizing block-valve closure (`<= 15 min`), and 1h NRC incident clock.
- **EU CCS Directive (2009/31/EC), EU Net-Zero Industry Act (NZIA — EU 2024/1735), EU ETS MRR & EU NIS2**: 20-year (`>= 7,305-day`) AES-256-GCM Live-Metadata AAD Evidence Vault, 24h/72h CSIRT incident clocks, and `max(€10M, 2% turnover)` NIS2 reserve math.
- **ISO 27914:2017, IEC 62443-3-3 & IEC 61511 SIS**: 5-Hard-Block Safety-PLC Air-Gap & Microseismic Traffic-Light Protocol (TLP) Gate (`HB-CC-01..HB-CC-05`), Signed Wellhead/SIS Firmware OTA Gate with live-injection pressure lockout (`<= 10 bar` bleed-down), Global Emergency Freeze Kill-Switch (`HTTP 451`), and 2FA Dual-Control TOTP e-Sig.

## Commercial Pricing
- **Flat Storage-Hub / Injection-Site SaaS**: `$49–$169/mo` (Zero Per-Well / Per-Tonne / Per-Seismometer Tax)
- **Self-Hosted Pro License**: `$289` one-time license

## Quick Start
```bash
npm start
# or
node bin/ccussecforge.js serve --port 4136
```

## Run Automated Tests
```bash
npm test
```
