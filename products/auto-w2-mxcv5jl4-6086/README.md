# DroneSecForge v1.1.0

**Self-Hosted Commercial UAS, BVLOS Delivery, Drone-in-a-Box (DIAB) & eVTOL Vertiport OT Cybersecurity, FAA Part 89 Remote ID / Part 108 BVLOS, NDAA §848 / ASDA Supply-Chain Ban, EASA SORA 2.5 / U-Space (EU 2021/664) & RTCA DO-326A Compliance Studio**

Zero external npm dependencies (pure Node.js 18+ built-ins). Near-zero operating cost (`$0-$5/mo` single container), replacing `$40k-$250k+/yr` aviation OT GRC suites and manual SORA/NDAA compliance spreadsheets.

---

## Regulatory & Engineering Standards Covered

- **FAA Part 89 (14 CFR §89.110/115)** Remote ID & **ASTM F3411-22a** Broadcast Self-Test
- **FAA Part 107 / Part 108 BVLOS / Part 135 Package Delivery** & **ASTM F3322** Independent Flight Termination System (FTS)
- **US NDAA FY2020 §848 & American Security Drone Act (ASDA / FY2024 NDAA §§1821-1833)** Covered Foreign Entity Supply-Chain & Telemetry Sovereignty Prohibition
- **EASA EU 2019/947 / JARUS SORA 2.5** (`iGRC`, `fGRC`, `ARC-a..d` -> `SAIL I..VI`) & **EU 2021/664 U-Space** / **ASTM F3548-21** USSP Authorization
- **RTCA DO-326A / EUROCAE ED-202A** Airworthiness Security, **IEC 62443-3-3 SL-3**, **EU NIS2**, **EU CRA (2024/2847)** & **CISA PNT Anti-Spoofing Guidance**

---

## Core Capabilities

1. **Authentic Aviation & UAS Domain Validators**:
   - `ANSI/CTA-2063-A` UAS Serial Number (4-char MFR + 1-char hex length + 1..15 chars, excluding `I`/`O`)
   - `FAA` Part 107 `FAxxxxxxxx` & Part 135 / eVTOL Aircraft `N-Number`
   - `EASA EU 2019/947 Art. 14` Operator ID with deterministic 3-char Base-36 polynomial checksum
   - `ICAO` 24-bit Mode-S Hex (`000000`/`FFFFFF` excluded) & `FCC` 47 CFR §2.925 Equipment ID
2. **JARUS SORA 2.5 & Multi-Jurisdiction Scope Classifier (`UASC1`)**:
   - Deterministic `iGRC -> fGRC -> SAIL I-VI` matrix, EASA `OPEN` / `SPECIFIC_SORA` / `CERTIFIED` classification, cyber robustness tiering, and exact BigInt fleet hull & annual revenue-at-risk valuation.
3. **5-Hard-Block Pre-Flight & NDAA §848 / ASDA Supply-Chain Gate (`UASG1`)**:
   - `HB-UAS-01`: NDAA §848 / ASDA covered-country (`CN/RU/IR/KP`), covered entity (`DJI`, `AUTEL`, `HIKVISION`, `HUAWEI`, etc.), FCC Covered List & foreign telemetry phone-home hard block
   - `HB-UAS-02`: Authenticated C2 (`AES-256-GCM`/`ChaCha20-Poly1305`), rolling anti-replay, zero cleartext MAVLink/SBUS, isolated GCS & disabled debug RF
   - `HB-UAS-03`: ASTM F3411-22a Remote ID self-test, cryptographically signed read-only NFZ geofence & independent FTS (`<= 250ms`)
   - `HB-UAS-04`: Multi-constellation (`>= 2`) GNSS anti-spoofing, INS/barometer cross-check & deterministic degraded fail-safe (`HOVER_LAND`/`INS_RTH`/`SAFE_DITCH`)
   - `HB-UAS-05`: USSP/LAANC mTLS + signed auth, zero foreign cloud exfiltration & DIAB/vertiport physical E-Stop interlock
4. **Signed Avionics Firmware OTA Gate (`UAFW1`) & Global Fleet Grounding Kill-Switch (`HTTP 451`)**:
   - Real cryptographic `Ed25519` detached firmware digest verification (`verifyFirmwareDetachedSignature`), `ECDSA-P256`/`RSA-PSS` algorithm enforcement, SHA-256 digest, CycloneDX/SPDX SBOM, `0` CISA KEV / Critical CVEs, HITL FTS latency `<= 250ms`, `1..10%` canary cohort, `GROUNDED_DISARMED` + props removed/interlocked + `0` active BVLOS missions + test-cage sign-off, and Dual-Control 2FA TOTP approval.
5. **Exact BigInt Telemetry Anti-Spoofing & C2 Hijack Engine (`UATL1`)**:
   - Exact integer-scaled millimeter geodesic teleportation detector with anti-meridian (`±180°`) wraparound, WGS-84 bounds validation, non-monotonic timestamp regression replay detector (`TIMESTAMP_REGRESSION_REPLAY`), GNSS vs. barometer altitude divergence detector, C2 sequence replay regression, 3+ consecutive airborne flatline replay-freeze detector, C2 RF jamming margin & airborne battery RTH floor checks.
6. **BVLOS Mission Corridor & NFZ Geofence Authorization Engine (`UAFP1`) + Live Ed25519 CRL**:
   - Exact BigInt millimeter distance enforcement against airport/TFR/critical-infrastructure No-Fly Zones, FAA 400ft (`121.92m`) AGL ceiling guard, battery endurance reserve check, signed `UAFP1` flight-plan certificates, and Dual-Control 2FA Certificate Revocation List (`GET /api/v1/certificates/crl`, `POST /api/v1/certificates/:jti/revoke`).
6. **Incident Statutory Clocks & Exact BigInt Penalty Exposure (`UAIN1`)**:
   - 15m ATC/USSP emergency, 24h CISA/NIS2 early warning, 72h EASA 376/CSIRT, 10d FAA §107.9 accident, 30d SORA revalidation + exact BigInt 49 U.S.C. §46301 (`$75,000`/commercial violation), EU NIS2 `max(€10M, 2% turnover)`, ASDA grant clawback, and fleet grounding revenue loss.
7. **18-Control Matrix (`UAS-01`..`UAS-18`) + 4 Non-Waivable Safety Invariants (`UAS-01`..`UAS-04` -> `HTTP 403`) + Audit Regression Gate (`UAPA1`)**.
8. **10-Year (`>= 3,653-day`) AES-256-GCM Live-Metadata AAD Evidence Vault**: Zero-downtime KEK rotation, Legal Hold re-encryption (`HTTP 423`), Dual-Control 2FA shred.
9. **Zero-Leakage PIN-Gated Regulator Portal (`UAPT1` + instant JTI revocation)**, **SSRF-Hardened Dual-Secret HMAC-SHA256 Webhooks**, **OWASP Formula-Neutralized UTF-8 BOM CSV Exports**, **Printable A4 HTML Dossier** (dynamic SHA-256 CSP style hash), **OpenAPI 3.1**, **Dark-Mode Operator UI** (zero-inline CSP), **Shadow-DOM Trust Badge Widget (`<dronesec-badge>`)**, **JS/TS SDK + Express 423/451 Dispatch-Gate Middleware**, and **CLI**.

---

## Quick Start

```bash
# Run automated test suite
npm test

# Start self-hosted server (default http://127.0.0.1:4186)
npm start

# Run CLI validator & SORA 2.5 classifier
node bin/dronesecforge.js validate --cta2063 SKYDBX10GRD9921A --faa FA3X7K9M2P --icao A4B2C9 --fcc 2A9XY-C2TX900
node bin/dronesecforge.js sora --ops BVLOS --dim 1.5 --pop POPULATED --arc ARC-c --gmc 2
```

## Commercial Licensing

- **Managed / Flat Fleet SaaS**: `$49-$169/mo` flat per UAS Fleet / Operator (zero per-airframe, per-DIAB-dock, or per-flight tax)
- **Self-Hosted Pro License**: `$279` one-time commercial license with full source, Docker, SDK & CLI
