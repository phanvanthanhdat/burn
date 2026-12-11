# MarSecForge — Self-Hosted IACS UR E26 / UR E27 & IMO Maritime OT Cybersecurity Compliance Studio

**Commercial-Grade, Zero-Dependency Node.js 18+ Shipboard OT Cyber Resilience, CBS Registry, Shipyard FAT/Sea-Trial Release Gate & Classification Society Portal**

---

## Commercial Positioning & Pricing

- **Target Market**: Shipyards, Marine OT/Bridge/Propulsion OEMs, Commercial Shipowners (LNG, Container, Tanker, Bulk, Cruise), Offshore Energy/FPSO Fleet Operators, and Maritime Management Companies complying with mandatory **IACS UR E26 Rev.1 & UR E27 Rev.1** (ships contracted on/after July 1, 2024), **IMO MSC-FAL.1/Circ.3 & MSC.428(98) ISM Code**, and **USCG 33 CFR Part 101 Subpart F**.
- **Incumbents Replaced**: Marine-Class GRC Suites, bespoke shipyard compliance consultancies, and fragmented Excel/SharePoint survey packs ($35,000–$200,000+/yr).
- **Monetization**:
  - **Managed Fleet SaaS**: `$49–$169/mo` flat fleet pricing (zero per-vessel or per-CBS-equipment tax).
  - **Self-Hosted Pro License**: `$289` one-time commercial license for air-gapped shipyard & shipowner infrastructure.
- **Operating Cost (OpEx)**: `$0–$5/mo` (single zero-dependency Node.js 18+ process using native `node:crypto`, `node:http`, `node:fs`).

---

## Key Capabilities

1. **Authentic Maritime Identifiers & IACS UR E26 Scope Classifier**:
   - Deterministic **IMO 7-digit Mod-10 weighted checksum** validator (`validateImoNumber`) and **ITU-R M.585 9-digit MMSI** validator (`validateMmsi`, MID 201–775).
   - Automatic classification against the **July 1, 2024 IACS UR E26 Rev.1 cutoff**, SOLAS >= 500 GT threshold, high-consequence hulls (`LNG_CARRIER`, `FPSO_OFFSHORE`, `DP3_OSV`, `CRUISE_PASSENGER`, `CHEMICAL_TANKER`), autonomous/remote bridge, and **USCG 33 CFR Part 101 Subpart F** US port-call obligations.
   - Pre-generates the 12-control, 5-function **IACS UR E26** baseline (`IDENTIFY`, `PROTECT`, `DETECT`, `RESPOND`, `RECOVER`).
2. **IACS UR E27 Computer-Based System (CBS) Registry**:
   - Enforces **31 mandatory baseline** security capabilities for isolated OT equipment and **41/41 capabilities** (+10 untrusted-network controls) for VSAT/Starlink-connected CBS, plus physical USB hardening, OEM hardening guides, and 64-hex SHA-256 firmware baseline hashes.
3. **Shipyard FAT / HAT / Sea-Trial Release Gate**:
   - Models `DESIGN_APPROVAL` → `FAT` → `INTEGRATION_HAT` → `SEA_TRIAL` → `ANNUAL_CLASS_SURVEY` with zero-critical-finding gate, manual-control fallback fail-safe verification, DMZ segmentation testing, and air-gapped golden backup restoration.
4. **OEM Satellite Remote-Maintenance Kill-Switch & OT Patch SLAs**:
   - Tracks UR E26 §4.2.5 VSAT/Starlink OEM remote sessions (Ship Master authorization + local physical/logical kill-switch + TTL enforcement) and 30-day Critical / 90-day High shipboard OT patch SLAs.
5. **24-Hour Flag-State / USCG NRC & 72-Hour Classification Society Incident Studio**:
   - Real-time countdown clocks for `GPS_GNSS_SPOOFING`, `ECDIS_RANSOMWARE`, `PROPULSION_OT_ANOMALY`, `VSAT_REMOTE_INTRUSION`, `USB_MALWARE_BRIDGE`, and `AIS_MANIPULATION`.
6. **Exact BigInt Maritime Financial Exposure Calculator**:
   - Zero floating-point error (`BigInt` USD cents) combining Vessel Off-Hire / Charterparty Demurrage × Port State Control (PSC) detention days, USCG/MTSA statutory civil penalties (`$111,031/day`), and Institute Cyber Attack Exclusion Clause (`CL380`) uninsured deductibles.
7. **Cryptographic Trust & 15-Year Class-Survey Evidence Vault**:
   - **8 Offline Ed25519 Certificates** (`MSVS1`, `MSCB1`, `MSST1`, `MSRM1`, `MSIN1`, `MSOE1`, `MSWA1`, `MSPR1`) with JWKS key rotation (`/.well-known/jwks.json`).
   - **Dual-Control Electronic Signature Re-Authentication** (salted-scrypt `esigPin` + explicit `signatureMeaning`).
   - **15-Year (180-Month) AES-256-GCM Envelope-Encrypted Vault** (3 five-year special survey cycles) with KEK rotation, tamper detection, legal holds, and retention-locked cryptographic shredding.
   - **Zero-Leakage External Portal (`/portal`, `MSXP1`)** for Classification Society Surveyors (`DNV`, `LR`, `ABS`, `ClassNK`), Flag-State Inspectors, and Marine OEMs.
   - **Dual-Secret HMAC-SHA256 Webhooks** with SSRF defense, OWASP CSV formula-injection neutralization, SHA-256 hash-chained audit ledger, SSE live updates, Official SDK + Express middleware, and Async CLI.

---

## Quick Start

```bash
# Start MarSecForge Studio on http://127.0.0.1:3111
npm start

# Run the 60-subtest verification suite
npm test
```

### Demo Credentials (Seeded)
- **Company Security Officer (CSO)**: `X-API-Key: msf_cso_demo_key_2026` | e-Sig PIN: `262799`
- **Admin**: `X-API-Key: msf_admin_demo_key_2026` | e-Sig PIN: `882611`
- **Fleet Cyber Lead**: `X-API-Key: msf_fleet_lead_demo_key_2026` | e-Sig PIN: `445566`
- **Shipyard OT Engineer**: `X-API-Key: msf_ot_eng_demo_key_2026`
- **DNV Class Liaison (DNV-Scoped)**: `X-API-Key: msf_dnv_liaison_demo_key_2026`
- **External Auditor (Read-Only)**: `X-API-Key: msf_auditor_demo_key_2026`
- **Class Surveyor Portal (`/portal`)**: Invite Code `DNV-SURVEY-2026` | PIN `774426`

### CLI Examples

```bash
node bin/marsecforge.js validate-imo "IMO 9074729"
node bin/marsecforge.js validate-mmsi 257123450
node bin/marsecforge.js gate vsl_nordic_aurora --api-key msf_cso_demo_key_2026
node bin/marsecforge.js radar --api-key msf_cso_demo_key_2026
```
