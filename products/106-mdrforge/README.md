# MDRForge — Self-Hosted EU MDR (EU 2017/745) & FDA 510(k)/QMSR (21 CFR Part 820) Medical Device & SaMD Technical File Studio

> **Zero-Dependency Node.js 18+ Commercial Platform** | **OpEx:** ~$0–$5/mo | **Pricing:** $49–$169/mo Flat Team SaaS or $289 Self-Hosted Pro License (Zero Per-Device / User / Document Tax)

**MDRForge** replaces Greenlight Guru, Ketryx, Rimsys, and Matrix Requirements ($20k–$120k+/yr) for MedTech OEMs, Digital Health SaMD teams, and AI Diagnostics startups selling into the EU and US. It delivers deterministic EU MDR Annex VIII (including Rule 11 SaMD), FDA Class I–III & IEC 62304 Class A/B/C classification, GS1 GTIN-14 UDI-DI / Basic UDI-DI (GMN) / EUDAMED SRN / FDA 510(k)/De Novo/PMA validation, all 24 core EU MDR Annex I GSPR + FDA QMSR (21 CFR 820) + ISO 14971 + IEC 62304 + FD&C §524B controls, an ISO 14971:2019 FMEA Risk Matrix & Residual Risk Gate, IEC 62304 Software Release & SOUP/SBOM CVE Gating, EU MDR Art. 87 / FDA 21 CFR 803 Vigilance 2d/10d/15d Clocks, Art. 86 PSUR & Art. 61 CER workflows, native EUDAMED & FDA 510(k) eSTAR JSON compilers, a 10/15-year AES-256-GCM Evidence Vault, 8 offline-verifiable Ed25519 certificates, and a Zero-Leakage Notified-Body / FDA Reviewer Portal.

---

## Key Commercial Capabilities

1. **EU MDR Annex VIII (Rule 11 SaMD), FDA Class I–III & IEC 62304 Classification + Regulatory Validators**:
   - Exact **GS1 GTIN-14 Mod-10 UDI-DI** check-digit validator, **Basic UDI-DI (GMN)** validator, **EU EUDAMED SRN (`<CC>-<MF|AR|IM|PR>-<9 digits>`)** validator, and **FDA 510(k) (`K######`) / De Novo (`DEN######`) / PMA (`P######`)** validator.
   - **Patient PHI & Clinical Blinding Leak Guard**: Blocks unredacted US SSN, Patient MRN, Patient Name+DOB, National Health IDs, and unblinded clinical trial randomization arms (`PATIENT_PHI_BLOCKED`, HTTP `400`).
2. **ISO 14971:2019 Risk Management, IEC 62304 SOUP/SBOM & EU MDR Art. 87 Vigilance Clocks**:
   - Deterministic `5x5` pre-mitigation vs post-mitigation FMEA scoring (`ACCEPTABLE`, `ALARP`, `UNACCEPTABLE`), blocking certification on unmitigated unacceptable residual risks (`409 UNACCEPTABLE_RESIDUAL_RISK`) or unverified mitigations (`409 MITIGATION_UNVERIFIED`).
   - IEC 62304 / FDA §524B Cyber Device SOUP & SBOM gate blocking release with unmitigated critical CVEs (`409 CRITICAL_SOUP_OPEN`).
   - Statutory EU MDR Art. 87 / FDA 21 CFR 803 Vigilance deadlines (**2-day** Public Health Threat, **10-day** Death/Serious Deterioration, **15-day** Serious Incident) and root-cause/CAPA/Competent-Authority submission closure gate (`409 VIGILANCE_INVESTIGATION_REQUIRED`).
   - Exact `BigInt` integer-cent **Regulatory Non-Compliance & Market-Withdrawal Exposure Calculator** (zero IEEE-754 float drift).
3. **8 Native Ed25519 Certificates, Dual-Control PRRC E-Sign, 15-Year Vault & Zero-Leakage NB/FDA Portal**:
   - **Dual-Control SoD + 2-Component E-Sign PIN** across all certifications (`MDTF1` Technical File/DoC, `MDRK1` ISO 14971 RMF, `MDSP1` IEC 62304 Software Release, `MDVG1` Vigilance Closure, `MDPD1` PSUR, `MDCE1` CER, `MDWA1` Controlled Waiver, `MDPS1` 24h Posture Radar) + Dual-Key Rotating JWKS (`/.well-known/jwks.json`).
   - **15-Year Implantable / 10-Year Non-Implantable AES-256-GCM AAD Vault** (EU MDR Art. 10(8)) with KEK rotation, tamper detection (`422`), Legal Hold (`409`), retention lock (`409`), and crypto-shred (`410`).
   - **Zero-Leakage Salted-Scrypt PIN-Gated Portal (`/portal`, `MDXP1`)** for `NOTIFIED_BODY_AUDITOR`, `FDA_CDRH_REVIEWER`, and `EU_AUTHORIZED_REP` with device isolation (`403`) and instant JTI revocation (`401`).
   - **6-Role Region-Scoped RBAC**, Global NB/FDA Inspection Freeze (`423`), 24h Posture Radar (`429`), SSRF-guarded Dual-Secret HMAC Webhooks, live SSE, UTF-8 BOM formula-safe CSVs, XSS-safe A4 HTML Technical File Dossier, EUDAMED & FDA 510(k) eSTAR JSON compilers, Prometheus `/metrics`, strict CSP (`script-src 'self'`, zero `.innerHTML`), and SHA-256 audit chain.

---

## Quick Start

```bash
# Start server (default http://127.0.0.1:3106)
node products/106-mdrforge/src/server.js

# Run 60-subtest automated commercial verification suite
node --test products/106-mdrforge/tests/mdrforge.test.js
```

### Demo RBAC API Keys (`X-API-Key`) & E-Sign PINs

| Role | API Key | E-Sign PIN | Region Scope |
|---|---|---|---|
| `ADMIN` | `mdr_adm_demo_001` | `111111` | `ALL` |
| `PRRC_REGULATORY_LEAD` | `mdr_prrc_demo_002` | `222222` | `ALL` (EU MDR Art. 15 PRRC Certifier) |
| `QMS_QUALITY_DIRECTOR` | `mdr_qms_demo_003` | `333333` | `ALL` (Second Dual-Control Certifier) |
| `RA_QA_ENGINEER` | `mdr_eng_demo_004` | `444444` | `ALL` (Author / Executor) |
| `EU_MARKET_LIAISON` | `mdr_eu_demo_005` | `555555` | `EU_EMEA` Only |
| `AUDITOR` | `mdr_aud_demo_006` | `666666` | `ALL` (Read-Only) |

- **Command Studio UI:** `http://127.0.0.1:3106/`
- **Notified Body / FDA Reviewer Portal:** `http://127.0.0.1:3106/portal` (Demo Invite `minv_nb_001` / PIN `MDR-2026`)
- **1-Line Shadow-DOM Conformity Widget:** `<script src="http://127.0.0.1:3106/widget.js" data-base-url="http://127.0.0.1:3106" data-device-id="dev_cardio_001"></script>`

---

## Official SDK & CLI

```js
const { MDRForgeClient, requireDeviceCleared, verifyTechFileCertificate } = require('./sdk/index');

const client = new MDRForgeClient({ baseUrl: 'http://127.0.0.1:3106', apiKey: 'mdr_adm_demo_001' });
const gate = await client.getReleaseGate('dev_cardio_001'); // { decision: 'PASS', readinessPct: '100.00', ... }

// Express EU MDR / FDA QMSR Market Release Gate (HTTP 451 when blocked, HTTP 423 on Inspection Freeze)
app.post('/api/shipments/release', requireDeviceCleared({ baseUrl, apiKey, deviceId: 'dev_cardio_001' }), handler);
```

```bash
node products/106-mdrforge/bin/mdrforge.js validate-udi 04012345678909 --basic 40123456CARDIO32AB --srn DE-MF-000018472 --fda K251842
node products/106-mdrforge/bin/mdrforge.js scan-phi "VTP-ECG-3.2 signal quality index verification passed"
node products/106-mdrforge/bin/mdrforge.js classify-device --samd --serious-deterioration --impact DIAGNOSE_TREAT_CRITICAL
node products/106-mdrforge/bin/mdrforge.js score-risk --pre-s 4 --pre-p 3 --post-s 2 --post-p 1 --verified
node products/106-mdrforge/bin/mdrforge.js exposure --risks 1 --overdue-vig 1 --soup 1 --units 200 --hold-days 5
node products/106-mdrforge/bin/mdrforge.js release-gate --device dev_cardio_001 --url http://127.0.0.1:3106
```
