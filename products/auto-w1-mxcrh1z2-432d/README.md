# HydroSecForge v1.0.0

**Self-Hosted Hydroelectric Dam, Pumped-Storage Hydropower (PSH) & Spillway Gate OT Cybersecurity, Safety-PLC Air-Gap, FERC Part 12D / ICOLD / NERC CIP & Reservoir Instrumentation Integrity Compliance Studio.**

Zero external dependencies · Node.js 18+ ESM · Near-zero OpEx (`$0–$5/mo`) · Commercial Licensing: `$49–$169/mo Flat Dam/Cascade SaaS + $289 Self-Hosted Pro License (Zero Per-Dam / Per-Spillway-Gate / Per-Turbine-Unit / Per-Piezometer Tax)`.

## Regulatory & Technical Coverage
- **US FERC 18 CFR Part 12 Subpart D (Part 12D)**: Owner's Dam Safety Program (ODSP), 5-Year Periodic Inspection (PI), 10-Year Comprehensive Assessment (CA), PFMA & EAP Governance.
- **USACE National Inventory of Dams (NID / ER 1110-2-1156)** & FEMA Hazard Potential Classification.
- **NERC CIP-002-5.1a / CIP-004 / CIP-007 / CIP-008 / CIP-010**: Bulk Electric System (BES) Hydro Assets (>=75 MW / >=1,500 MW / Blackstart).
- **ICOLD Bulletin 154 & 194**: Large Dam Safety & Cyber-Physical Structural Instrumentation.
- **EU NIS2 Annex I Sector 1(a) Electricity & EU CER Directive (EU 2022/2557)** Critical Dams.
- **IEC 62443-3-3 / IEC 61511 SIS / IEEE C37.102**: Hydroelectric Generator, Governor, Penstock & Spillway Gate Safety-PLC Air-Gap Controls.

## Core Capabilities
1. **Authentic Hydro Domain Validators**: USACE 7-char `NIDID` (56 US FIPS postal codes), FERC Project Number (`P-NNNNN` / sub-docket), ICOLD World Register ID (`XX-NNNNN`), ENTSO-E 16-char Mod-37 `EIC` generator/validator, EIA Plant Code, and Hydro OT Asset ID (`TURB|PSH|GATE|PEN|PIEZO|PLC|GOV|MIV|SUB`).
2. **5-Hard-Block Spillway Gate, Governor & Penstock Safety-PLC Air-Gap Gate (`HYSG1`)**:
   - `HB-HY-01`: Spillway radial/Tainter gate physical LOCAL/REMOTE key-switch, hard-wired dual dead-man permissive, mechanical over-travel limit switch, and zero direct WAN/IT remote open.
   - `HB-HY-02`: Hydro Safety-PLC key-switch locked in `RUN`, IEC 62443-3-3 SL-3+ data diode/DMZ, and zero rogue cellular/Starlink/vendor VPN modems.
   - `HB-HY-03`: Independent hard-wired mechanical/SIL-2+ governor overspeed trip (`<=140%` RPM) & SCADA-independent emergency wicket-gate shutdown.
   - `HB-HY-04`: High-head (`>30 m`) penstock hard-wired Main Inlet Valve (MIV) excess-velocity rupture trip & surge protection.
   - `HB-HY-05`: Pumped-storage hardware pump-to-generate phase-reversal interlock & High/Significant hazard downstream pre-release audible warning siren.
3. **Signed Hydro PLC/Governor Firmware OTA Gate (`HYFW1`)**: Ed25519/ECDSA/RSA-PSS signature, SHA-256 digest, CycloneDX/SPDX SBOM, 0 CISA KEV & Critical CVEs, HIL ESD `<=500 ms`, `<=10%` canary, de-watered/stoplog-isolated + mechanical-brake maintenance gate, Global Emergency Freeze Kill-Switch (`HTTP 451`), and Dual-Control 2FA TOTP e-Signature.
4. **Exact BigInt Hydraulic Physics & Dam Instrumentation (DSI) Integrity (`HYTI1`)**: Validates reported electrical generation against `P_max = rho * g * Q * H * 0.96` to catch revenue-meter/SCADA spoofing, detects piezometer flatline/replay freezes during `>=0.5 m` headwater changes, flags foundation uplift over design limit (`EAP_CONDITION_B`), turbid seepage piping (`EAP_CONDITION_A`), and uncommanded spillway release surges.
5. **Cyber-Physical & EAP Incident Studio (`HYIN1`)**: 15-minute EAP Condition A / 1-hour FERC §12.10 & NERC E-ISAC / 24-hour EU NIS2 & CISA / 72-hour CSIRT / 30-day CAP clocks + exact BigInt FERC (`$27,500/day`), NERC BES (`$1,544,521/day`), EU NIS2 `max(€10M, 2% turnover)` & MWh curtailment exposure.
6. **18-Control Catalog (`HY-01`..`HY-18`)**: 4 Non-Waivable Safety Invariants (`HY-01`..`HY-04` -> HTTP 403), 2FA compensating waivers (`HYWV1`), audit regression gate, and `HYPA1` posture attestations.
7. **15-Year (`>=5,479`-Day) AES-256-GCM Live-Metadata AAD Evidence Vault (`HYVN1`)**: Envelope encryption, KEK rotation, Legal Hold live-AAD re-sealing, and 2FA-verified cryptographic shred.
8. **Zero-Leakage Regulator / FERC Independent Consultant Portal (`HYPT1`)**: PIN-gated scoped facility views with JTI instant revocation and offline Ed25519 JWKS verification (`/.well-known/jwks.json`).

## Quickstart
```bash
# Run automated 60-subtest verification suite
npm test

# Start HydroSecForge Studio (default http://127.0.0.1:4135)
npm start

# CLI usage
node bin/hydrosecforge.js validate --nid WA00263 --ferc P-02145 --icold US-04821 --eia 6142 --asset CASC-GATE-01
node bin/hydrosecforge.js gen-eic --lio 17 --type W --body ALPSPSH00419
node bin/hydrosecforge.js telemetry --flow 420 --head 94 --power 350000
```

## Docker Deployment
```bash
HYDROSECFORGE_API_KEY="your-strong-api-key" docker compose up -d
```
