# DCSecForge v1.0.0

**Self-Hosted EU NIS2 Digital Infrastructure, EU EED (EU 2024/1364), EN 50600, ANSI/TIA-942 & IEC 62443 Hyperscale & Colocation AI Data Center BMS, EPMS, UPS/Generator ATS & Direct-to-Chip Liquid-Cooling CDU OT Cybersecurity Compliance Studio**

Zero-dependency Node.js 18+ single-container platform with near-zero operating cost (`$0-$5/mo`), replacing `$60k-$300k+/yr` legacy data center OT GRC suites without per-rack, per-MW, or per-BMS-controller taxes.

---

## Core Capabilities

1. **Authentic Data Center Regulatory & OT Domain Validators**
   - **EU EED (EU) 2024/1364 Registry ID Validator** (`EED-<CC>-<YYYY>-<NNNNNN>-<CHECK>`) with deterministic weighted Mod-36 check-character verification.
   - **PeeringDB Facility ID Validator** (`PDB-FAC-NNNNN`), **ASHRAE 135 BACnet 22-bit Device Instance Validator** (`0..4194302`, rejecting `4194303` broadcast), **Uptime/TIA-942 Tier (`TIER-I`..`TIER-IV`) & EN 50600 Class (`CLASS-1`..`CLASS-4`)** validator, and **OT Zone Controller ID** validator.
   - **EU NIS2 Annex I Sector 8 (Digital Infrastructure) & EU EED Scope Classifier**: automatically determines Essential vs Important Entity status, `>=500 kW` mandatory EU EED annual reporting, and Germany EnEfG §11 statutory PUE (`<=1.200` for 2026+ builds, `<=1.300` existing) and waste-heat reuse (`ERF >=10%`) ceilings.
   - **Exact Integer/BigInt EU EED Sustainability Engine**: computes PUE (milli-units), WUE (mL/kWh), REF & ERF (basis points) with zero floating-point drift.

2. **BMS / EPMS / Liquid-Cooling CDU / EPO Air-Gap & Safety-Interlock Gate (5 Hard Blocks)**
   - `HB-DC-01`: Blocks unencrypted legacy `BACNET_IP_UDP_47808`, `MODBUS_TCP_502`, or `SNMPV2C_CLEAR` routable from Corporate IT / Tenant networks without an IEC 62443 DMZ protocol proxy.
   - `HB-DC-02`: Blocks remote IP actuation of **EPO (Emergency Power Off)**, **Generator ATS**, or **VESDA/Clean-Agent Fire Suppression** (requires hardwired physical key-switch air-gap).
   - `HB-DC-03`: Blocks **Direct-to-Chip Liquid-Cooling CDUs / Chillers** lacking an out-of-band hardware thermal/leak watchdog, or any controller with an active vendor cellular modem or non-JIT persistent jump-box.
   - `HB-DC-04`: Blocks **Tenant-to-OT Segmentation Breaches** (shared IPMI/BMC backbone or unisolated customer cage VLAN).
   - `HB-DC-05`: Blocks factory default credentials or unpatched CISA KEVs `>15 days` without compensating virtual patch/air-gap.

3. **Signed BMS/EPMS/CDU Controller Firmware & Dual-Feed A+B Change Gate**
   - Enforces `ED25519`/`RSA-PSS-SHA256`/`ECDSA-P384` signatures + 64-char SHA-256 digest, CycloneDX/SPDX SBOM attestation, lab/digital-twin thermal soak test, `<=10%` canary blast radius, ambient heatwave thermal envelope guard (`>38°C` & `<15%` cooling headroom), **Concurrent Dual-Feed A+B Maintenance Hard Block** (2N/N+1 invariant), and global **Emergency Change Freeze Kill-Switch**.

4. **1h Tenant P1 / 24h EU NIS2 / 72h CSIRT Incident Studio & Exact BigInt Financial Exposure**
   - Tracks 1h Hyperscale Tenant P1 notice, 24h NIS2 Art. 23 Early Warning, 72h CSIRT Assessment, and 30d Final Report clocks.
   - Calculates exact BigInt EUR cents exposure: EU NIS2 Art. 34 fine (`max(€10M, 2% turnover)` for Essential Entities), Tier-IV/III Tenant SLA credit clawbacks, AI GPU rack thermal-loss recovery reserves, and EnEfG/EED administrative fines.

5. **18-Control Matrix, Audit Regression Gate & 4 Non-Waivable Safety Invariants**
   - `DC-CTRL-01`, `DC-CTRL-02`, `DC-CTRL-03`, and `DC-CTRL-07` cannot be waived under any circumstance.

6. **10-Year (`>=120-month`) AES-256-GCM Live-Metadata AAD Evidence Vault**
   - Envelope encryption with per-record DEK wrapped by rotatable KEK, live-metadata AAD tamper detection, legal hold locks, and dual-factor (`2FA` e-Sig PIN + justification) early shred override.

7. **8 Offline JWKS-Verifiable Ed25519 Certificates + Zero-Leakage Tenant/Regulator Portal**
   - Certificate types: `DCSC1`, `DCOT1`, `DCEE1`, `DCFW1`, `DCIN1`, `DCVN1`, `DCWV1`, `DCPA1`.
   - Zero-Leakage Portal redacts all internal OT IPs, management CIDRs, and KEKs while publishing offline-verifiable JWKS and Ed25519 receipts.
   - Printable A4 HTML compliance dossier (SHA-256 CSP style hash, zero `unsafe-inline`), OWASP formula-neutralized CSV exports, SSRF-hardened HMAC-SHA256 webhooks, SSE stream, OpenAPI 3.1, Shadow-DOM Trust Widget, Operator Web Studio, TypeScript SDK, and CLI.

---

## Quick Start

```bash
npm start
# Studio UI:      http://127.0.0.1:4158/
# Tenant Portal:  http://127.0.0.1:4158/portal?token=dcpt_hyperscale_tenant_demo_2026
# OpenAPI 3.1:    http://127.0.0.1:4158/api/openapi.json
# JWKS:           http://127.0.0.1:4158/.well-known/jwks.json

npm test
```

## Commercial Model

- **Managed SaaS**: `$49-$169/mo` flat per Data Center Campus/Operator (zero per-rack, per-MW, or per-CDU/BMS-controller tax).
- **Self-Hosted Pro License**: `$289` one-time commercial deployment license with full Docker container, TypeScript SDK, and CLI.
- **Operating Cost**: `$0-$5/mo` single-container zero-dependency Node.js 18+.
