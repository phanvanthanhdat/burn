# EVSecForge — ISO 15118-20 Plug&Charge PKI, OCPP 2.0.1 Profile 3 & US NEVI / EU AFIR EV Fast-Charging Cybersecurity Studio

**EVSecForge** is a self-hosted, zero-dependency Node.js 18+ compliance and cybersecurity operations platform built for **EV Charge Point Operators (CPOs)**, **e-Mobility Service Providers (eMSPs)**, **DC Fast-Charger (DCFC) / Megawatt Charging (MCS) OEMs**, **Fleet Depot Operators**, and **Utility V2G Aggregators**.

- **Operating Cost (OpEx):** `~$0–$5/month` (single container, zero npm dependencies, zero cloud vendor lock-in)
- **Commercial Pricing:** `$49–$169/mo` Flat CPO/Fleet SaaS or **$289 Self-Hosted Pro License** (zero per-EVSE, connector, or Plug&Charge certificate surcharge)
- **Replaces:** `$35,000–$180,000+/yr` enterprise EV PKI/CPO GRC suites and fragmented NEVI/AFIR compliance spreadsheets.

---

## Core Capabilities

1. **Official EV Charging Identifiers & Domain Validators (`src/evsec-engine.js`)**
   - **ISO 15118 / eMI3 EVSE ID:** `US*EVC*E104209*1`, `DE*ION*E882104*2`
   - **ISO 15118 eMAID Contract ID:** `US-EMP-C12345678-X`, `DE-HUB-987654321`
   - **Station Registry IDs:** US NEVI (`NEVI-CA-I5-0412`), EU AFIR NAP (`AFIR-DE-MUN0421`), UK PCPR (`UKPCPR-LON991`)
2. **12 Mandatory Controls Across 6 Pillars (with Non-Waivable Statutory Guard)**
   - OCPP 2.0.1/2.1 Security Profile 3 mTLS (`OCPP-TLS-1` — **Non-Waivable**), Signed Charger Firmware OTA (`FW-OTA-1` — **Non-Waivable**), 24h EU NIS2 Energy / DOE OE-417 Incident Reporting (`EV-INC-1` — **Non-Waivable**), ISO 15118-20 V2G PKI & OCSP Stapling, TPM 2.0 / HSM key protection, 23 CFR §680.116 >=97% (UK PCPR >=99%) Uptime SLA, EMV Anti-Skimming, and V2G Bidirectional Frequency-Ramp Limiters.
3. **8 Rotating Dual-Key Ed25519 Offline-Verifiable Certificates (`/.well-known/jwks.json`)**
   - `EVST1` (Station Certification), `EVSE1` (EVSE Charger Approval), `EVAU1` (Pentest/Tamper Audit), `EVFW1` (Signed Firmware OTA / PKI Ceremony), `EVIN1` (Grid Incident Closure), `EVVN1` (OEM/eMSP Partner), `EVWA1` (Compensating Waiver), `EVPR1` (24h Posture Radar).
4. **10-Year AES-256-GCM AAD Charging PKI & NEVI Evidence Vault (`src/vault-engine.js`)**
   - Envelope encryption (DEK/KEK), live KEK rotation, tamper detection (`422`), regulatory legal hold (`409`), 120-month statutory retention floor (`409`), and cryptographic shredding (`410`).
5. **Zero-Leakage PIN-Gated External Utility / Regulator / Charger-OEM Portal (`/portal`, `EVXP1`)**
   - Salted-scrypt PIN auth, strict single-station isolation, instant JTI revocation (`401`), inspector Q&A, and external OEM submission gate pause.
6. **Official Zero-Dependency SDK, Express Middlewares & Async CLI**
   - `requireEvStationCleared` (`HTTP 200`/`451`/`423`), `evSecForgeWebhookMiddleware` (`HTTP 200`/`401`), and `bin/evsecforge.js` (`gate`, `validate-evse`, `validate-emaid`, `validate-station`, `verify-cert`, `radar`, `dossier --out`).

---

## Quick Start

```bash
# Start server on http://127.0.0.1:4123
node src/server.js

# Run 60-subtest end-to-end verification suite
node --test tests/evsecforge.test.js
```

### Seeded Development API Keys & 2FA e-Sig PINs

| Role | Region Scope | API Key | 2FA e-Sig PIN |
|---|---|---|---|
| `ADMIN` | `ALL` | `evf_admin_dev_key_123` | `123001` |
| `CPO_SECURITY_DIRECTOR` | `ALL` | `evf_cpo_dev_key_123` | `123002` |
| `PKI_GRID_OFFICER` | `ALL` | `evf_pki_dev_key_123` | `123003` |
| `OCPP_CSMS_ENGINEER` | `ALL` | `evf_ocpp_dev_key_123` | `123004` |
| `NEVI_REGIONAL_LIAISON` | `US_NEVI_23CFR680` | `evf_nevi_dev_key_123` | `123005` |
| `AUDITOR` | `ALL` | `evf_auditor_dev_key_123` | `123006` |

### CLI Examples

```bash
node bin/evsecforge.js validate-evse "US*EVC*E104209*1"
node bin/evsecforge.js validate-emaid "US-EMP-C12345678-X"
node bin/evsecforge.js validate-station "NEVI-CA-I5-0412"
node bin/evsecforge.js gate st_us_nevi_01 --url http://127.0.0.1:4123 --api-key evf_cpo_dev_key_123
```
