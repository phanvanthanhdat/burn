# SubseaSecForge v1.0.0

**Self-Hosted Subsea Telecom Fiber, HVDC Power Interconnector & Cable Landing Station (CLS) OT Cybersecurity, EU 2024/779, NIS2/CER, FCC 47 CFR §1.767, UK TSA & ICPC Compliance Studio**

Zero-dependency Node.js 18+ single-container platform built for submarine cable consortia, subsea HVDC interconnector TSOs, Cable Landing Station (CLS) operators, hyperscaler subsea infrastructure teams, and maritime OT auditors.

---

## Commercial Positioning & Monetization

- **Target Buyers**: Subsea telecom cable consortia, offshore HVDC interconnector operators, Cable Landing Station (CLS) operators, maritime telecom carriers, and EU/UK/US critical infrastructure compliance teams.
- **Commercial Model**:
  - **Managed Flat Fleet SaaS**: `$49–$169/mo` flat per consortium / operator (zero per-cable, per-repeater, or per-landing-station tax).
  - **Self-Hosted Pro License**: `$289` one-time commercial license for air-gapped CLS/NOC deployment.
- **Operating Cost (OpEx)**: `$0–$5/mo` (zero external runtime dependencies, zero Redis/Postgres required, native `node:crypto` Ed25519 + AES-256-GCM + atomic JSON persistence).

---

## Core Capabilities

1. **Subsea & Maritime Domain Validators**:
   - ICPC System ID (`ICPC-XXX-YYYY-NNN`), UN/LOCODE (`ISO2 + LOC3`), FCC Submarine Cable Landing License (`SCL-LIC-YYYYMMDD-NNNNN`), IMO Vessel Mod-10 check-digit generator/validator, ITU MMSI (`MID 201..775`), official ENTSO-E EIC ISO 7064 Mod-37 check-character generator/validator, and Subsea OT Asset IDs (`CLS-SLTE`, `CLS-PFE`, `HVDC-CONV`, `SUB-OTDR`, etc.).
   - Multi-regime regulatory scope classifier (`EU Rec. 2024/779`, `EU NIS2 Annex I`, `EU CER 2022/2557`, `FCC 47 CFR §1.767`, `US Team Telecom E.O. 13913`, `UK TSA 2021`, `ICPC Rec. 2/4/13/17`, `IEC 62443-3-3`, `IEC 61850`).
2. **5-Rule Subsea Hard-Block Gate (`HB-SUB-01`..`HB-SUB-05`)**:
   - `HB-SUB-01`: PFE High-Voltage Kirk-Key Interlock, Dual-End Handshake & <=200ms Earth-Fault Trip (`<=15,000V DC`).
   - `HB-SUB-02`: SLTE / NMS / Branching Unit Hardware Data Diode / Jumphost Air-Gap, Hardware MFA & `IEC 62443 SL-3`.
   - `HB-SUB-03`: Continuous OTDR & DAS Acoustic Monitoring (`<=500 mdB` unexplained loss) & Diverse Terrestrial Backhaul.
   - `HB-SUB-04`: HVDC Converter Valve-Hall Safety-PLC Run Keyswitch, Unidirectional Data Diode & IEC 61850-90-5 GOOSE/SV auth.
   - `HB-SUB-05`: Beach Manhole (BMH) Tamper/Flood Sensors, CLS Dual-Badge Wet Cage, Vetted Personnel & EU 2024/779 / Team Telecom HRV Prohibition.
   - Blocks non-compliant states with **HTTP 423**; mints offline-verifiable `SSCG1` Ed25519 certificate on **PASS**.
3. **Wet/Dry-Plant Firmware OTA Gate & Global Emergency Freeze Kill-Switch**:
   - Enforces cryptographic signature (`Ed25519`/`ECDSA`/`RSA-PSS`), 64-hex SHA-256 digest, CycloneDX/SPDX SBOM, zero CISA KEV / Critical CVEs, `>=24h` lab soak, `<=200ms` trip latency, `1–10%` canary blast radius, verified diverse path, PFE safe state, no active cable-ship marine repair, active LOTO permit, and Dual-Control RFC 6238 TOTP 2FA -> issues `SSFW1` cert.
   - Dual-Control + TOTP **Global Subsea OT Emergency Freeze** locks all firmware releases with **HTTP 451 FROZEN**.
4. **Exact BigInt Subsea Physics & Maritime AIS Anchor-Drag Radar**:
   - Pure-silica optical physics floor (`<0.14 dB/km` spoof check), `>500 mdB` optical wiretap/macro-bend detection, exact BigInt PFE Ohm's-law shunt-fault localization (meters from Station A), and 3-frame consecutive flatline replay-freeze detection.
   - AIS ICPC 500m exclusion / 1000m caution corridor radar with anchor-drag speed signature (`0.3–4.5 kn`), dark-transponder spoofing detection, exact BigInt cable-ship repair + capacity SLA + HVDC curtailment blast-radius math, and `SSMR1` Ed25519 receipts.
5. **Cyber-Physical Incident Studio & Statutory Clocks**:
   - Automated 5-deadline statutory clock engine: 15m Coast Guard/Maritime Fusion, 2h FCC NORS/DIRT, 24h EU NIS2/CER/CISA Early Warning, 72h CSIRT/Team Telecom Intermediate, 30d Final ICPC Forensics + exact BigInt FCC 47 U.S.C. §503(b) forfeiture (capped at `$2,449,575`) & EU NIS2 `max(€10M, 2% turnover)` -> `SSIN1` cert.
6. **18-Control Assurance Matrix, Non-Waivable Safety Invariants & Audit Regression Gate**:
   - `SUB-01`..`SUB-04` are non-waivable life-safety / sovereign-grid invariants (HTTP 403 on waiver attempt).
   - Dual-control + TOTP compensating-control waivers (`SSWV1`) and signed fleet compliance posture (`SSAU1`).
7. **15-Year (`>=5,479`-Day) AES-256-GCM Live-Metadata AAD Evidence Vault**:
   - Live metadata (`record_id`, `cable_system_id`, `classification`, `evidence_type`, `retention_until`, `legal_hold`) cryptographically bound via GCM AAD; silent DB tampering fails immediately with HTTP 409.
   - Online KEK rotation re-encrypting all active records, Legal Hold lock (HTTP 423 against shredding), and Dual-Control + TOTP crypto-shredding (HTTP 410 post-shred).
8. **Zero-Leakage Regulator / Consortium Portal (`SSPA1`), Shadow-DOM Widget & Exports**:
   - Scoped (single-cable or fleet), optional scrypt-hashed PIN, immediately revocable `SSPA1` Ed25519 access tokens with strict Zero-Leakage projection.
   - Printable A4 HTML Regulatory Dossier with SHA-256 CSP style hash (zero `'unsafe-inline'`), OWASP formula-neutralized CSV (`cables`, `incidents`, `controls`, `maritime`), signed offline JWKS audit bundle (`/api/exports/bundle.json`), SSRF-hardened dual-HMAC (`v1` + `v1_prev`) webhooks, live SSE stream, and tamper-evident SHA-256 audit hash-chain.

---

## Quick Start

### Run Locally (Node.js 18.17+)

```bash
# Start server (default http://127.0.0.1:4128)
SUBSEASEC_API_KEY=my-secret-key npm start

# Run automated test suite (25 end-to-end tests)
npm test

# Run CLI utilities
node bin/subseasecforge.js --help
node bin/subseasecforge.js gen-eic 10T-NO-DE-NLD09
node bin/subseasecforge.js gen-imo 954321
node bin/subseasecforge.js validate --icpc ICPC-ATL-2026-099 --locode USNYC --imo "IMO 9543219"
```

### Run via Docker

```bash
docker compose up -d --build
```

### TypeScript / ESM SDK Usage

```js
import { SubseaSecForgeClient, verifyCertificateOffline, verifyWebhookSignature } from './sdk/index.js';

const client = new SubseaSecForgeClient({
  baseUrl: 'http://127.0.0.1:4128',
  apiKey: process.env.SUBSEASEC_API_KEY
});

const dashboard = await client.getDashboard();
const jwks = await client.getJwks();
const posture = await client.getCompliancePosture({ sign: true });
const verified = verifyCertificateOffline(posture.certificate, jwks, 'SSAU1');
console.log(dashboard.compliance.compliance_score_pct, verified.valid);
```

---

## Cryptographic Certificate Prefixes (Offline JWKS Verifiable)

| Prefix | Domain Attestation |
| --- | --- |
| `SSCG1` | 5-Rule Subsea Hard-Block Gate PASS Receipt |
| `SSFW1` | Wet/Dry-Plant Firmware OTA Release Approval |
| `SSMR1` | Maritime AIS Anchor-Drag / Sabotage Corridor Alert |
| `SSIN1` | Cyber-Physical Incident Statutory Clock Declaration |
| `SSAU1` | Fleet Compliance Posture / Offline Audit Bundle Attestation |
| `SSWV1` | Dual-Control + TOTP Control Waiver Approval |
| `SSVN1` | EU 2024/779 & Team Telecom Vetted Supply-Chain Vendor Clearance |
| `SSPA1` | Scoped Zero-Leakage Regulator / Consortium Portal Access Token |

---

## License

Proprietary — Self-Hosted Pro Commercial License.
