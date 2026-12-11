# RigSecForge v1.0.0

**Self-Hosted Offshore Drilling, FPSO & Subsea Wellhead OT Cybersecurity Compliance Studio**

Zero-dependency Node.js 18+ compliance engine, safety-PLC gatekeeper, cryptographic evidence vault, and regulator portal built for offshore oil & gas operators, drilling contractors, FPSO fleets, and subsea integrators.

## Regulatory & Technical Coverage
- **US Outer Continental Shelf (OCS)**: BSEE 30 CFR Part 250 (SEMS & BOP Well Control), USCG 33 CFR Part 140–147 (MODU/OCS)
- **Norway Continental Shelf (NCS)**: Havtil (PSA), NORSOK Z-015, NOROG 104, NORSOK D-010 (Two-Barrier Well Integrity)
- **UK North Sea (UKCS)**: UK HSE OSCR 2015, UK NIS Offshore
- **EU Offshore**: Offshore Safety Directive (2013/30/EU), EU NIS2 Annex I Sector 1(b)
- **Industrial & Safety Standards**: API STD 53 (BOP), API RP 75 (SEMS), API RP 14C, IEC 62443-3-3 (SL-3+), IEC 61511 (SIL-2/3), SOLAS/ISGOTT Inert Gas System

## Core Capabilities
1. **Official Offshore Identifier Validators**: API-14 Well Numbers (with Federal OCS detection), BSEE OPID/Complex IDs, IMO Mod-10 check-digit validation, Norway NPDID & UK NSTA field IDs, and Offshore OT Asset IDs.
2. **5-Hard-Block BOP / Safety-PLC Gate (`RGSG1`)**: Enforces hard-wired Deadman/Autoshear (<=45s, zero WAN actuation), Safety-PLC physical `RUN` key-switch & SL-3+ hardware diode, Subsea SCM/LMRP EQD & dual pressure barriers, H2S/LEL ESD & un-bypassed deluge, and FPSO IGS O2 <=5.0% / offloading ESD <=30s (HTTP 423 on block).
3. **Signed BOP/ESD Firmware OTA Gate (`RGFW1`) + Global Emergency Freeze (HTTP 451)**: Validates Ed25519/ECDSA/RSA-PSS signatures, 64-hex SHA-256 digest, CycloneDX/SPDX SBOM, 0 CISA KEV/Critical CVEs, HIL trip latency <=500ms, <=10% canary blast radius, and Out-of-Hole / Dual-Barrier / LOTO readiness. Protected by a 2FA TOTP Global Emergency Freeze Kill-Switch.
4. **Exact BigInt Telemetry & Incident Financial Exposure**: Zero floating-point drift on BOP accumulator floor (3,000 psi), kick detection, H2S/LEL/IGS explosion hazards, multi-sensor flatline replay-freeze detection, 5 statutory reporting clocks (15m OIM, 1h BSEE/NRC, 24h Havtil/HSE/NIS2, 72h CIRCIA/NIS2, 15d BSEE Form 0143), BSEE $54,352/day statutory penalty, rig spread off-hire, deferred production, and EU NIS2 `max(€10M, 2% global turnover)`.
5. **18-Control Offshore Matrix (`RIG-01`..`RIG-18`)**: `RIG-01..RIG-04` are **Non-Waivable Life-Safety Invariants** (hard HTTP 403 on waiver attempt); `RIG-05..RIG-18` support Dual-Control RFC 6238 2FA TOTP time-boxed waivers (`RGWV1`).
6. **15-Year (>=5,479-Day) AES-256-GCM Live-Metadata AAD Evidence Vault**: Cryptographically binds live metadata into GCM AAD (tamper-evident), supports zero-downtime KEK rotation, Legal Hold re-encryption (HTTP 423 shred lock), and 2FA cryptographic shred.
7. **9 Offline JWKS-Verifiable Ed25519 Certificates**: `RGSC1`, `RGSG1`, `RGFW1`, `RGCR1`, `RGIN1`, `RGVN1`, `RGWV1`, `RGPA1`, and `RGPT1`.
8. **Zero-Leakage Regulator Portal, Operator Control Room UI, Shadow-DOM Trust Widget, Printable A4 Dossier (SHA-256 CSP, zero `unsafe-inline`), OWASP Formula-Neutralized CSV, SSRF-Hardened Webhooks, Official SDK & CLI**.

## Quickstart
```bash
# Start server (default port 4134)
npm start

# Run automated test suite (Node.js 18+)
npm test

# Docker
docker compose up --build -d
```

## CLI Examples
```bash
node bin/rigsecforge.js validate --api-well 60-817-40123-00-00 --imo "IMO 9621526" --asset BOP-MUX-BLUE01
node bin/rigsecforge.js classify --type DRILLSHIP --jurisdiction US_OCS --depth 2450 --psi 14800
node bin/rigsecforge.js telemetry-check --bop-psi 3150 --well-psi 4200 --pit-gain 1.5
node bin/rigsecforge.js health --url http://127.0.0.1:4134
```

## Commercial Model
- **Flat Fleet SaaS**: $59–$189/mo per operator fleet (zero per-PLC / per-wellhead / per-subsea-tree tax)
- **Self-Hosted Pro License**: $299 one-time perpetual container license for air-gapped offshore/onshore deployment (~$0–$5/mo OpEx replacing $60k–$300k+/yr maritime & energy OT GRC suites)
