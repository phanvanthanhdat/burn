# TelcoSecForge — UK TSA 2021, EU 5G Cybersecurity Toolbox / NIS2 & US FCC CPNI / BGP RPKI Compliance Studio

> **Self-Hosted Zero-Dependency Node.js 18+ Compliance Platform for Tier-1/2/3 ISPs, Mobile Operators (MNO/MVNO), Private 5G Campus Operators & VoIP/Transit Carriers**  
> **OpEx:** ~$0–$5/month (single container) | **Target Pricing:** $49–$169/mo Flat Carrier/AS SaaS or **$289 Self-Hosted Pro License** (Zero Per-Cell-Site, Prefix, or RAN-Node Tax)

## Why TelcoSecForge?

Telecom carriers, regional fiber ISPs, MVNOs, and enterprise private 5G operators face strict statutory cybersecurity mandates with escalating daily enforcement penalties:
- **UK Telecoms Security Act 2021 (TSA 2021) & Ofcom Code of Practice (ECSR 2022)**: Tier 1–3 provider classification, core network & management-plane isolation (PAW + phishing-resistant MFA), 13-month immutable security log retention, 14-day edge/signaling CVE patch SLA, and continuing penalties up to **£100,000/day**.
- **EU 5G Cybersecurity Toolbox & EU NIS2 Essential Telecom Directive**: Strict **0% High-Risk Vendor (HRV) Core Ban** and **<=35% HRV Access/RAN Cap** enforcement alongside 24-hour CSIRT early-warning reporting.
- **US FCC CPNI (47 CFR Part 64 Subpart U), Covered List Rip-and-Replace & BGP RPKI Routing Security**: 7-business-day Secret Service/FBI CPNI breach notification clock, RPKI ROA (>=95% originated prefixes) & ROV Drop-Invalid enforcement (MANRS / RFC 6811), and FCC 47 U.S.C. §503(b) common-carrier forfeiture exposure tracking.
- **GSMA FS.11 / FS.19 & 3GPP TS 33.501 Signaling Firewall Gate**: Enforces active SS7 (MAP/CAP), Diameter (S6a/Ro), and 5G Service-Based Architecture (SBA) SEPP TLS 1.3 mTLS protection against subscriber location tracking and SMS interception.

Enterprise telecom GRC platforms and consulting bundles cost **$50,000–$280,000+/yr**. **TelcoSecForge** ships the complete carrier compliance gate, cryptographic proof chain, 10-year AES-256-GCM regulatory vault, and zero-leakage Ofcom/NRA/FCC inspector portal in a single zero-dependency Node.js 18+ package.

---

## Core Capabilities

1. **Authoritative Telecom & Regulatory Validators**:
   - **IANA 32-Bit ASN & RFC 5396 ASDOT Validator** (`AS2856`, `1.100 -> AS65636`, rejects IANA-reserved `AS0`, `AS23456` `AS_TRANS`, `AS65535`, `AS4294967295`).
   - **3GPP TS 23.003 E.212 PLMN (MCC-MNC) Validator** (`234-55` UK, `262-77` DE, `310-410` US — validates ITU-T geographic range `200–799` and rejects invalid zeroed MNCs).
   - **US FCC 10-Digit FRN / UK Ofcom Provider ID / EU NRA ID Validator** (`0004-963-088`, `OFCOM-UK-4821`, `EU-NRA-DE-3320`).
   - **UK TSA Tier 1–3 / EU NIS2 Essential / US FCC Covered Carrier Classifier** with exact `BigInt` USD-cent financial exposure modeling (Carrier Outage Loss + Ofcom £100k/day Continuing Penalty + FCC 47 U.S.C. §503(b) Forfeitures).
2. **12 Mandatory UK TSA / EU 5G / US FCC & BGP RPKI Controls** across 6 pillars (`CORE_PROTECTION`, `HRV_SUPPLY_CHAIN`, `BGP_RPKI_ROUTING`, `SIGNALING_FIREWALL`, `MONITOR_PATCH`, `INCIDENT_RESILIENCE`) with a **Non-Waivable Statutory Control Guard** (`403 NON_WAIVABLE_STATUTORY_CONTROL` on `TELCO-INC-1` & `TELCO-INC-2`).
3. **5GC, BGP Border & SS7/Diameter/5G-SEPP Node Gate (`TSND1`)**: Blocks HRV equipment in Core/Signaling/Border planes (`0% HRV Core Ban`), enforces management-plane PAW isolation, phishing-resistant MFA, RPKI ROV Drop-Invalid, GSMA FS.11/FS.19 signaling firewalls, TLS 1.3 mTLS, and 64-hex SHA-256 signed firmware digests.
4. **UK TSA CoP, EU 5G HRV 35% Cap & MANRS RPKI Audit Gate (`TSAU1`)**: Enforces `hrvCoreSharePct === 0`, `hrvRanSharePct <= 35`, `rpkiRoaCoveragePct >= 95`, `ss7DiameterLeakRatePct === 0`, `logRetentionMonths >= 13`, emergency 999/112/911 & LI failover verification, and air-gapped golden recovery digests.
5. **Core/BGP Change Windows & 14-Day Edge / 30-Day Core CVE Patch SLAs (`TSCH1`)**: Enforces NOC Director authorization, CAB/RPKI pre-flight tickets, PAW MFA session recording, offshore admin bans, and documented compensating controls for legacy unpatchable network elements.
6. **24-Hour Ofcom/NIS2 & 7-Day US FCC CPNI Breach Studio (`TSIN1`)**: Live statutory breach countdown clocks, emergency calling & lawful interception resilience checks, and dual-control closure.
7. **Dual-Control Separation of Duties (SoD) + Salted-Scrypt 2FA e-Sig**: Creator cannot self-approve (`409 SOD_VIOLATION`); seals **8 offline-verifiable Ed25519 certificates** (`TSNW1`, `TSND1`, `TSAU1`, `TSCH1`, `TSIN1`, `TSVN1`, `TSWA1`, `TSPR1`) backed by rotating dual-key `/.well-known/jwks.json`.
8. **10-Year (120-Month) AES-256-GCM AAD Telecom Regulatory Vault**: Per-document 256-bit DEK wrapped by rotatable KEK, tamper detection (`422`), enforcement legal hold (`409`), 10-year retention floor (`409`), and cryptographic shredding (`410`).
9. **Zero-Leakage Regulator & RAN/Core Vendor Portal (`/portal`, `TSXP1`)**: Salted-scrypt PIN login, single-network scoped dossier, vendor HRV/SBOM submission gate (auto-blocks until Telco CISO approves), and instant invite/JTI revocation (`401`).
10. **Enterprise Integrations & Exports**:
    - 7-View strict-CSP Command Studio (`script-src 'self'`, zero `.innerHTML`, zero inline `onclick`) + 1-Line Shadow-DOM Posture Widget (`widget.js`).
    - Dual-secret HMAC-SHA256 webhooks with obfuscated-IP SSRF defense + replay + real-time SSE (`/api/events`).
    - Regulatory Dossier JSON (`telcosecforge.tsa-5g-fcc-dossier/v1`), XSS-escaped printable HTML dossier, and raw UTF-8 BOM (`0xEF 0xBB 0xBF`) OWASP formula-safe CSVs.
    - Official Zero-Dependency SDK (`sdk/index.js`) with Express `requireTelcoNetworkCleared` (`200`/`451`/`423`) and `telcoSecForgeWebhookMiddleware` (`200`/`401`), plus Official Async CLI (`bin/telcosecforge.js`).

---

## Quickstart

```bash
# Start TelcoSecForge Command Studio (default http://127.0.0.1:3116)
node src/server.js

# Run complete 60-subtest verification suite
node --test tests/telcosecforge.test.js
```

### Demo Credentials (Seeded Workspace)
- **Chief Telecom Security Officer (`TELCO_CISO`, ALL regions):** Key `tsf_ciso_demo_key_2026` | e-Sig PIN `335011`
- **Network Security Director (`NETWORK_SECURITY_DIRECTOR`, ALL regions):** Key `tsf_netsec_demo_key_2026` | e-Sig PIN `681103`
- **Principal 5GC & BGP Engineer (`CORE_BGP_ENGINEER`, ALL regions):** Key `tsf_bgp_eng_demo_key_2026`
- **UK Ofcom TSA Liaison (`REGIONAL_REGULATORY_LIAISON`, `UK_OFCOM_TSA`):** Key `tsf_uk_demo_key_2026`
- **Independent Telecom Auditor (`AUDITOR`, Read-Only):** Key `tsf_auditor_demo_key_2026`
- **External Ofcom Regulator Portal (`/portal`):** Invite `OFCOM-UK-2026` | PIN `335019`

### Official CLI Examples

```bash
# Validate IANA ASN, 3GPP PLMN & US FCC FRN offline
node bin/telcosecforge.js validate-asn AS2856
node bin/telcosecforge.js validate-plmn 234-55
node bin/telcosecforge.js validate-frn 0004963088

# CI/NetOps Core Change Gate (exits 0 on PASS, 2 on BLOCKED/FROZEN)
node bin/telcosecforge.js gate net_uk_thames_5g_01 --url http://127.0.0.1:3116 --api-key tsf_ciso_demo_key_2026

# Run signed Carrier Posture Radar (TSPR1) & verify certificate
node bin/telcosecforge.js radar --url http://127.0.0.1:3116 --api-key tsf_ciso_demo_key_2026
```
