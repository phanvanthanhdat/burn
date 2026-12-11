# SpaceSecForge — US SPD-5 / NIST IR 8401 & IR 8270, CCSDS 355.0-B-2 SDLS & EU Space Act Orbital Cybersecurity Studio

> **Self-Hosted Zero-Dependency Node.js 18+ Compliance Platform for Commercial LEO/MEO/GEO Satellite Operators, Ground-Station-as-a-Service (GSaaS) Networks, Earth-Observation Constellations, Launch Providers & Space Bus/Payload OEMs**  
> **OpEx:** ~$0–$5/month (single container) | **Target Pricing:** $49–$169/mo Flat Constellation/MOC SaaS or **$289 Self-Hosted Pro License** (Zero Per-Satellite, Ground-Station, or Transponder Tax)

## Why SpaceSecForge?

Commercial satellite constellations, GSaaS antenna networks, and spacecraft bus OEMs face mandatory, high-consequence orbital cybersecurity directives:
- **US Space Policy Directive-5 (SPD-5), NIST IR 8401 (Ground Segment) & NIST IR 8270 (Commercial Satellite Operations)**: Mandates end-to-end protection against unauthorized Telecommand (`TC`) hijacking, Mission Operations Center (`MOC`) air-gap isolation, RF uplink dual-control interlocks, and signed Flight Software (`FSW`) rollback resilience.
- **CCSDS 355.0-B-2 Space Data Link Security (SDLS)**: Requires authenticated telecommand frames (`AES-256-GCM`, `AES-256-CCM`, `CHACHA20-POLY1305`, `HMAC-SHA256-SDLS`), anti-replay sequence counters, and <=90-day FIPS 140-3 orbital key rotation.
- **EU Space Act / NIS2 Space Directive & US FCC 47 CFR Part 25 (5-Year Deorbit Rule)**: Enforces 4h/24h Space-ISAC, EU Space CSIRT, and FCC cyber/RF jamming incident reporting, verifiable 5-year post-mission LEO deorbit passivation authentication, and 15-year mission evidence retention.

Legacy aerospace GRC platforms cost **$60,000–$300,000+/yr**. **SpaceSecForge** delivers the complete RF uplink operational gate, Ed25519 cryptographic proof chain, 15-year AES-256-GCM orbital evidence vault, and zero-leakage regulator/Bus-OEM portal in a single zero-dependency Node.js 18+ package.

---

## Core Capabilities

1. **Authoritative Space & Orbital Validators**:
   - **NORAD SATCAT Catalog ID Validator** (`58412`, `000058412` — supports 5-digit legacy & 9-digit expanded USSPACECOM catalogs, rejecting zeroed/out-of-range IDs).
   - **COSPAR International Designator (NSSDC ID) Validator** (`2025-042A`, `2024-118BC`, `1998-067A` — validates >=1957 launch year, 001..999 launch number, and rejects prohibited `I`/`O` piece letters).
   - **ITU / FCC / EU Space Act / UKSA Filing Validator** (`S3120`, `E190421`, `ITU-USA-2025-0412`, `EUSA-SAT-2025-0142`, `UKSA-OSA-2025-0091`).
   - **Exact `BigInt` Financial Exposure Engine**: Computes Transponder Outage SLA credits + US FCC 47 CFR Part 25 civil forfeitures (`$24,496`/violation + `$150,000`/spacecraft 5-yr deorbit baseline) + EU Space Act fines + unauthenticated TC hijack hull-loss risk.
2. **12 Mandatory SPD-5 / CCSDS SDLS / EU Space Act Controls** across 6 pillars (`SDLS_CRYPTO`, `MOC_AIRGAP`, `RF_ANTI_JAM`, `FLIGHT_SW`, `DEORBIT_RESILIENCE`, `INCIDENT_REPORTING`) with a **Non-Waivable Statutory Guard** (`403 NON_WAIVABLE_STATUTORY_CONTROL` on `SPC-INC-1` & `SPC-INC-2`).
3. **CCSDS 355.0-B-2 SDLS Asset & RF Uplink Interlock Gate (`SPSD1`)**: Blocks cleartext or unauthenticated Telecommand paths, enforces anti-replay counters, MOC air-gap isolation, <=90-day key rotation, and 64-hex golden FSW digests with atomic pre-mutation rejection on `409`.
4. **Ground/Orbital Security Audit Gate (`SPAU1`)**: Enforces `unauthenticatedTcPaths === 0`, `mocDirectInternetPaths === 0`, `sdlsKeyCoveragePct === 100`, RF jamming anomaly detection, autonomous safe-mode fallback drills, and >=36-month forensic telemetry retention.
5. **Signed Flight Software & RF Uplink Package Gate (`SPUP1`)**: Enforces SDLS signed frames, dual-partition on-orbit rollback, FlatSat HIL simulation pass, >=2 clean-room build scan engines, and deterministic compensating measures for mitigated patches.
6. **4h / 24h / 72h Space-ISAC / EU NIS2 / FCC Orbital Incident Studio (`SPIN1`)**: Tracks live statutory countdown clocks (`UNAUTH_TC_HIJACK` 4h, `RF_JAMMING_SPOOFING` 24h, `GROUND_MOC_INTRUSION` 24h, `TELEMETRY_ANOMALY_SUSPECT` 72h), Space-ISAC notice logging, and dual-control closure.
7. **Dual-Control SoD + Salted-Scrypt 2FA e-Sig**: Creator cannot self-approve (`409 SOD_VIOLATION`); seals **8 offline-verifiable Ed25519 certificates** (`SPMS1`, `SPSD1`, `SPAU1`, `SPUP1`, `SPIN1`, `SPVN1`, `SPWA1`, `SPPR1`) backed by rotating dual-key `/.well-known/jwks.json`.
8. **15-Year (180-Month) AES-256-GCM AAD Orbital Evidence Vault**: Per-record 256-bit DEK wrapped by rotatable KEK, tamper detection (`422`), FCC/ESA legal hold (`409`), 15-year retention floor (`409`), and cryptographic shredding (`410`).
9. **Zero-Leakage Space Regulator & Bus-OEM Portal (`/portal`, `SPXP1`)**: Salted-scrypt PIN login, single-mission scoped dossier, external Bus-OEM / GSaaS attestation submission (auto-blocks mission gate until Flight Cyber Director approves), and instant invite/JTI revocation (`401`).
10. **Enterprise Integrations & Exports**:
    - 7-View strict-CSP Orbital Command Studio (`script-src 'self'`, zero `.innerHTML`, zero inline `onclick`) + 1-Line Shadow-DOM Posture Widget (`widget.js`).
    - Dual-secret HMAC-SHA256 webhooks with obfuscated-IP SSRF defense + replay + live SSE (`/api/events`).
    - Regulatory Dossier JSON (`spacesecforge.spd5-ccsds-eu-space-dossier/v1`), XSS-escaped printable HTML dossier, and raw UTF-8 BOM (`0xEF 0xBB 0xBF`) OWASP formula-safe CSVs.
    - Official Zero-Dependency SDK (`sdk/index.js`) with Express `requireMissionCleared` (`200`/`451`/`423`) and `spaceSecForgeWebhookMiddleware` (`200`/`401`), plus Official Async CLI (`bin/spacesecforge.js`).

---

## Quickstart

```bash
# Start SpaceSecForge Command Studio (default http://127.0.0.1:3118)
node src/server.js

# Run complete 60-subtest verification suite
node --test tests/spacesecforge.test.js
```

### Demo Credentials (Seeded Workspace)
- **Chief Space Cyber Director (`SPACE_CYBER_DIRECTOR`, ALL jurisdictions):** Key `ssf_director_demo_key_2026` | e-Sig PIN `840111`
- **Flight Ops Security Manager (`FLIGHT_OPS_SECURITY_MGR`, ALL jurisdictions):** Key `ssf_ops_mgr_demo_key_2026` | e-Sig PIN `355002`
- **Principal CCSDS SDLS Flight Engineer (`SDLS_FLIGHT_ENGINEER`, ALL jurisdictions):** Key `ssf_sdls_eng_demo_key_2026`
- **US FCC / USSPACECOM Liaison (`JURISDICTION_LIAISON`, `US_FCC_USSPACECOM`):** Key `ssf_us_liaison_demo_key_2026`
- **Independent Orbital Cyber Auditor (`AUDITOR`, Read-Only):** Key `ssf_auditor_demo_key_2026`
- **External Space Regulator Portal (`/portal`):** Invite `FCC-ORBITAL-2026` | PIN `840129`

### Official CLI Examples

```bash
# Validate NORAD SATCAT, COSPAR ID & FCC/ITU Space Filing offline
node bin/spacesecforge.js validate-norad 58412
node bin/spacesecforge.js validate-cospar 2025-042A
node bin/spacesecforge.js validate-filing S3120

# CI/MOC Orbital RF Uplink Gate (exits 0 on PASS, 2 on BLOCKED/FROZEN)
node bin/spacesecforge.js gate msn_us_aether_leo_01 --url http://127.0.0.1:3118 --api-key ssf_director_demo_key_2026

# Run signed Constellation Posture Radar (SPPR1)
node bin/spacesecforge.js radar --force --url http://127.0.0.1:3118 --api-key ssf_director_demo_key_2026
```
