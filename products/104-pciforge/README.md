# PCIForge — Self-Hosted PCI-DSS v4.0.1 (March 2025 Mandates) ROC/SAQ & E-Skimming Guard Studio

> **Zero-Dependency Node.js 18+ Commercial Platform** | **OpEx:** ~$0–$5/mo | **Pricing:** $49–$169/mo Flat Team SaaS or $289 Self-Hosted Pro License (Zero Per-CDE / Checkout-Domain / ASV-Host Tax)

**PCIForge** replaces Vanta/Drata PCI Add-Ons, Strike Graph, Hyperproof, and Feroot ($15k–$90k+/yr) for B2B SaaS payment platforms, e-commerce checkout vendors, fintechs, PayFacs, and ISVs handling cardholder data. It delivers deterministic PCI-DSS v4.0.1 Merchant/Service Provider Level & SAQ/ROC classification, all 24 core & March 31, 2025 future-dated controls, live Req. 6.4.3 / Req. 11.6.1 Payment-Page Script Integrity & Magecart E-Skimming drift detection, Quarterly ASV CVSS >= 4.0 pass/fail enforcement & penetration testing ledgers, Req. 12.3.1 Targeted Risk Analysis (TRA) with exact `BigInt` card-brand fine & card-reissuance exposure math, Req. 12.8 Third-Party Service Provider (TPSP) AOC & shared-responsibility tracking, a 7-year AES-256-GCM QSA evidence vault with raw PAN/SAD leak blocking, and a Zero-Leakage QSA / Acquiring-Bank Verification Portal.

---

## Key Commercial Capabilities

1. **PCI-DSS v4.0.1 Scope Classifier & Req. 3.3 / 3.4 Raw CHD/SAD Leak Guard**:
   - Authentic **ISO/IEC 7812 Luhn PAN Validator**, card network classifier (Visa, Mastercard, Amex, Discover, JCB, UnionPay), **Req. 3.4.1 Masking** (`first 6 + last 4`), and Acquirer **MID / 6-or-8-digit BIN** validators.
   - **Req. 3.3.1 / 3.4.1 Raw PAN & Sensitive Authentication Data (SAD) Leak Scanner** automatically blocks unmasked PANs, CVV/CVC/PIN values, and Track-1/Track-2 magstripe strings from unencrypted titles, control notes, TRA justifications, vault documents, and external QSA RFIs (`RAW_CHD_SAD_BLOCKED`, HTTP 400).
   - Deterministic **Merchant Level 1–4 & Service Provider Level 1–2 Classifier** prescribing `ROC_AOC_MERCHANT`, `ROC_AOC_SERVICE_PROVIDER`, `SAQ_A`, `SAQ_A_EP`, `SAQ_P2PE`, `SAQ_C_VT`, `SAQ_D_MERCHANT`, or `SAQ_D_SERVICE_PROVIDER`, including **Req. 12.5.2.1 / 11.4.6 semi-annual (180-day)** Service Provider scope & segmentation cadences.
2. **Req. 6.4.3 & Req. 11.6.1 Payment-Page Script Integrity & E-Skimming (Magecart) Guard**:
   - Maintains authorized checkout script inventories with Subresource Integrity (`sha256`/`sha384`/`sha512`) hashes and mandatory Req. 6.4.3 written business justifications.
   - Evaluates live checkout snapshots against authorized baselines to trigger immediate `TAMPER_ALERT` on **unauthorized Magecart scripts**, **SRI digest tampering**, **stripped/modified HTTP security headers** (`CSP`, `HSTS`, `X-Frame-Options`), or **>7-day Req. 11.6.1 check-cadence breaches**.
   - Dual-Control SoD attestation certificates (`PCIS1`); any active tamper alert automatically revokes attestation and blocks the PCI Release Gate.
3. **Req. 11.3.2 Quarterly ASV External Scans & Req. 11.4 Penetration Testing Ledger**:
   - Enforces the strict **PCI SSC ASV Program Guide** pass/fail rules: any non-disputed finding with **CVSS v3.1 >= 4.0** OR any **Automatic Failure Condition** (`SQL_INJECTION`, `XSS_PAYMENT_PAGE`, `DEFAULT_CREDENTIALS`, `UNENCRYPTED_CHD`, `DEPRECATED_TLS_SSL`, `BACKDOOR_TROJAN`) automatically fails (`ASV_FAIL`) and blocks attestation (`409`).
   - Tracks 90-day quarterly ASV, 180-day Service Provider segmentation, and 365-day annual pentest expiry windows with Dual-Control SoD certificates (`PCAV1`).
4. **Req. 12.3.1 Targeted Risk Analysis (TRA), Req. 12.8 TPSPs, AOC Compiler & Cryptographic Trust**:
   - Deterministic 5x5 + CDE-exposure TRA scoring with max allowed cadence guardrails and exact `BigInt` integer-cent card-brand monthly non-compliance fine (`$5k–$100k/mo`) + `$15/card` reissuance exposure math (`PCTR1` & remediation closeout `PCRM1`).
   - Enforces **Req. 12.3.2 Customized Approach** linkage to an approved TRA (`409` without approved TRA) and blocks non-waivable mandates (`Req. 2.2.2`, `3.3.1`, `4.2.1`, `6.4.3`, `8.4.2`, `11.3.2`, `11.6.1`) from waivers (`403`).
   - Tracks Req. 12.8.2 written CHD acknowledgements, Req. 12.8.5 Shared Responsibility Matrices, and TPSP AOC expiry (`PCTP1`).
   - Compiles deterministic **PCI-DSS v4.0.1 AOC & ROC Readiness Dossier JSON** (`PCI-SSC-DSS-v4.0.1-AOC-2026.1`) with canonical SHA-256 digest and certifies AOCs (`PCAO1`).
   - **8 Native Ed25519 Certificate Types** (`PCAO1`, `PCIS1`, `PCAV1`, `PCTR1`, `PCTP1`, `PCRM1`, `PCWA1`, `PCPS1`) + Dual-Key Rotating JWKS (`/.well-known/jwks.json`).
   - **7-Year AES-256-GCM AAD QSA Evidence Vault** with per-CDE DEK wrapping, KEK rotation, tamper detection (`422`), Card-Brand PFI Legal Hold (`409`), 7-year retention lock (`409`), and crypto-shred (`410`).
   - **Zero-Leakage Salted-Scrypt PIN-Gated External Portal (`/portal`, `PCXP1`)** for `QSA_ASSESSOR`, `ACQUIRING_BANK_RISK`, and `CARD_BRAND_PFI` with scoped RFIs and instant JTI revocation (`401`).
   - **6-Role CDE-Scoped RBAC**, Global Card-Brand PFI Forensic Freeze (`423`), 24h Posture Radar (`429`), SSRF-guarded Dual-Secret HMAC Webhooks, live SSE, UTF-8 BOM formula-safe CSVs, XSS-safe A4 AOC/ROC HTML Dossier, Prometheus `/metrics`, strict CSP (`script-src 'self'`, zero `innerHTML`), and SHA-256 tamper-evident audit chain.

---

## Quick Start

```bash
# Start server (default http://127.0.0.1:3104)
node products/104-pciforge/src/server.js

# Run 60-subtest automated commercial verification suite
node --test products/104-pciforge/tests/pciforge.test.js
```

### Demo RBAC API Keys (`X-API-Key`)

| Role | API Key | Scope |
|---|---|---|
| `ADMIN` | `pci_adm_demo_001` | ALL CDEs |
| `ISA_QSA_LEAD` | `pci_qsa_demo_002` | ALL CDEs (AOC / ASV / TRA / Script / Vault / Keys Certifier) |
| `PAYMENT_SECURITY_OFFICER` | `pci_sec_demo_003` | ALL CDEs (Script Guard / TPSP / Waiver / Freeze Certifier) |
| `CHECKOUT_ENGINEER` | `pci_eng_demo_004` | ALL CDEs (Author / Implementer) |
| `MERCHANT_UNIT_LIAISON` | `pci_unit_demo_005` | `RETAIL_CHECKOUT` CDE Scope Only |
| `AUDITOR` | `pci_aud_demo_006` | Read-Only Observer |

- **Command Studio UI:** `http://127.0.0.1:3104/`
- **External QSA / Acquiring-Bank Portal:** `http://127.0.0.1:3104/portal` (Demo Invite `pinv_qsa_001` / PIN `QSA-2026`)
- **1-Line Shadow-DOM Posture Widget:** `<script src="http://127.0.0.1:3104/widget.js" data-base-url="http://127.0.0.1:3104" data-cde-id="cde_paycore_001"></script>`

---

## Official SDK & CLI

```js
const { PCIForgeClient, requirePciCompliant, verifyAocCertificate } = require('./sdk/index');

const client = new PCIForgeClient({ baseUrl: 'http://127.0.0.1:3104', apiKey: 'pci_adm_demo_001' });
const gate = await client.getPciGate('cde_paycore_001'); // { decision: 'PASS', readinessPct: '100.00', ... }

// Express PCI-DSS v4.0.1 Checkout Deployment Gate (HTTP 451 when blocked, HTTP 423 on PFI Freeze)
app.post('/api/checkout/deploy', requirePciCompliant({ baseUrl, apiKey, cdeId: 'cde_paycore_001' }), handler);
```

```bash
node products/104-pciforge/bin/pciforge.js validate-pan 4532015112830366
node products/104-pciforge/bin/pciforge.js validate-mid MID482910482910 --bin 45329100
node products/104-pciforge/bin/pciforge.js scan-chd "Order confirmed with masked 453201******0366"
node products/104-pciforge/bin/pciforge.js classify-scope --role MERCHANT --tx 250000 --channel ECOMMERCE --iframe
node products/104-pciforge/bin/pciforge.js pci-gate --cde cde_paycore_001 --url http://127.0.0.1:3104
node products/104-pciforge/bin/pciforge.js aoc-dossier --cde cde_paycore_001 --url http://127.0.0.1:3104
```
