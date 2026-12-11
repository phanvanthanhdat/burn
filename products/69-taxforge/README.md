# TaxForge

**Self-Hosted Global SaaS VAT/GST & US Economic Nexus Threshold Radar, B2B Reverse-Charge Tax ID Validator, Exemption Certificate Vault & Zero-Leakage CPA Filing Portal**

> Replace **$12,000–$40,000/yr** per-transaction indirect tax SaaS contracts (Avalara, Anrok, TaxJar, Sphere) with a single **zero-dependency Node.js 18+** container running at **$0–$5/mo OpEx** with exact integer-cent math, full data residency, and offline-verifiable cryptographic filing certifications.

---

## Why TaxForge Exists

Global B2B SaaS companies silently trip **$100,000 / 200-transaction** US *South Dakota v. Wayfair* economic nexus cliffs (or `$500k AND 100 tx` in New York), over-collect sales tax in SaaS-exempt states like California, miscalculate Texas's statutory **80% SaaS Data Processing taxable base**, or misapply **EU Directive 2006/112/EC Article 196** B2B VAT reverse-charge rules—exposing founders to painful back-tax penalties and M&A diligence delays.

TaxForge delivers deterministic multi-country Tax ID checksums, US + Global economic & physical nexus tracking, AES-256-GCM encrypted exemption certificate management, Dual-Control SoD period filing locks, and a zero-leakage External CPA Portal—with zero external databases or third-party API fees.

---

## Core Capabilities

1. **Multi-Country Deterministic Tax ID Checksums & Reverse-Charge Engine (`src/taxid-engine.js`)**
   - **EU VAT**: Mathematical checksums for `DE` (ISO 7064 Mod 11,10), `FR` (Mod-97 SIREN), `BE` (Mod-97), `NL` (Mod-97/Mod-11), `PL` (Mod-11), plus EU Member State formatting.
   - **UK VAT (`GB`)**: Mod-97 standard & `+55` rules.
   - **Australia ABN (`AU_ABN`)**: Exact ATO Mod-89 weighted checksum.
   - **Canada GST/HST (`CA_GST`)**: 9-digit CRA Business Number Luhn + `RT0001`.
   - **Vietnam Enterprise Tax Code (`VN_MST`)**: Exact GDT Mod-11 checksum + Circular 103 Foreign Contractor Tax B2B treatment.
   - **US EIN (`US_EIN`)**: IRS campus prefix validation + zero-serial rejection.
   - **SaaS Taxability Matrix**: Texas **80% taxable base** (`TX Tax Code §151.351`), NY/WA/MA/PA/OH/CT/UT/AZ/TN/DC SaaS rates, CA/FL/GA/IL/VA/NJ/CO/NC SaaS exemptions, and NOMAD (`OR`/`DE`/`MT`/`NH`) 0% states.

2. **Exact Integer-Cent US & Global Economic Nexus Cliff Radar (`src/nexus-engine.js`)**
   - Models `REVENUE_ONLY` (`TX`, `CA`, `WA`, `MA`, `PA`, `FL`, `CO`), `AND` (`NY $500k AND 100 tx`, `CT $100k AND 200 tx`), `OR` (`OH`, `HI`, `DC`, `GA`, `IL`, `NJ`, `VA`, `MD`), `NOMAD_EXEMPT`, and `IMMEDIATE_FIRST_SALE` (`UK`, `VN`).
   - Tracks `SAFE`, `APPROACHING_80` (80%–99.9% proactive radar), `THRESHOLD_EXCEEDED_UNREGISTERED` (with exact uncollected tax + 15% penalty/interest exposure), and `REGISTERED_ACTIVE`.
   - Automatically seals an offline-verifiable **Ed25519 `TXNX1` Nexus Determination Certificate** the exact instant an invoice crosses a statutory nexus cliff.
   - Supports physical nexus activation (remote W-2 employees, offices, warehouses) and `externalInvoiceId` idempotency.

3. **Exemption Certificate Lifecycle & AES-256-GCM AAD Vault (`src/exemption-engine.js`, `src/vault-engine.js`)**
   - Stores signed US resale/nonprofit/government forms (`MTC_UNIFORM`, `SST_F0003`, `NY_ST120`, `TX_01_339`, `CA_CDTFA_230`, `NONPROFIT_501C3`, `GOVERNMENT`) encrypted with per-artifact 256-bit DEKs wrapped by rotatable KEKs (`kek_v1` -> `kek_v2`).
   - Enforces mandatory decryption audit reasons, ciphertext tamper detection (`422`), 7-year IRS/VAT Legal Hold (`409`), and retention crypto-shredding (`410`).
   - Seals Ed25519 **`TXEX1`** Exemption Attestation Certificates and automatically applies 0% exempt treatment on matching customer invoices.

4. **Strict Dual-Control SoD Tax Filings & Period Freeze (`src/filing-engine.js`)**
   - Aggregates period transactions with a canonical SHA-256 ledger digest and enforces variance reconciliation (`409 TAX_VARIANCE_UNRECONCILED`) unless backed by an approved Dual-Control `FILING_VARIANCE` waiver.
   - Blocks self-approval (`409 SELF_APPROVAL_FORBIDDEN`), locks filed periods against backdated invoice mutations (`423 PERIOD_LOCKED`), seals Ed25519 **`TXFL1`** Filing Certifications, and tracks remittance references.

5. **Zero-Leakage Salted-Scrypt PIN External CPA Filing Portal (`/portal`)**
   - External CPA firms authenticate via 6-digit salted-scrypt PIN (`TXCP1` HMAC token + instant JTI revocation `401 TOKEN_REVOKED`) to inspect nexus exposure, review dual-control returns, and print the XSS-safe A4 CPA Tax Audit Pack without ever receiving admin API keys or raw vault secrets.

6. **7-View Command Studio, 1-Line Widget, Official SDK & Async CLI**
   - Strict CSP (`script-src 'self'; style-src 'self'`, zero inline scripts/styles/handlers/`innerHTML`), live SSE stream (`/api/events`), protocol-first SSRF-guarded dual-secret HMAC webhooks with replay, raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, Prometheus `/metrics`, and SHA-256 tamper-evident audit chain.
   - Official zero-dependency SDK (`sdk/index.js`) with Express `requireTaxComplianceGate` (`451`) & `taxForgeWebhookMiddleware`, plus async CLI (`bin/taxforge.js`).

---

## Quick Start

```bash
# Start server (default http://127.0.0.1:3069)
npm start

# Run 38 automated indirect-tax, nexus & security tests
npm test
```

### Demo Personas (Pre-Seeded)
| Role | API Key | Notes |
|---|---|---|
| Chief Financial Officer (Admin) | `tf_adm_demo_2026` | Full studio administration, KEK/JWKS rotation |
| Corporate Tax Controller (Reviewer) | `tf_ctl_demo_2026` | Records invoices, prepares returns, cannot self-approve |
| External CPA Partner (Reviewer) | `tf_cpa_demo_2026` | Dual-control SoD approver for filings & waivers |
| Indirect Tax Auditor (Auditor) | `tf_aud_demo_2026` | Read-only compliance inspection & exports |

### Demo External CPA Portal Credentials
- Seeded CPA Firm: `Summit SaaS Tax CPAs LLP`
- CPA Portal PIN: `692026`

---

## SDK & CLI Examples

```js
const { TaxForgeClient, requireTaxComplianceGate, verifyCertificateOffline } = require('./sdk');

const client = new TaxForgeClient({
  baseUrl: 'http://127.0.0.1:3069',
  apiKey: process.env.TAXFORGE_API_KEY,
});

// Express billing-close / checkout compliance gate returning HTTP 451 if unregistered nexus or overdue return blocks
app.post(
  '/api/billing/close',
  requireTaxComplianceGate({ client, getJurisdictionCode: (req) => req.body.jurisdictionCode }),
  handler
);
```

```bash
# Offline deterministic Tax ID verification
node bin/taxforge.js validate-id --type EU_VAT --value DE294817367
node bin/taxforge.js validate-id --type AU_ABN --value 51824753556
node bin/taxforge.js validate-id --type VN_MST --value 0315248910

# Offline SaaS taxability & reverse-charge calculator (TX 80% base)
node bin/taxforge.js calc-tax --country US --state TX --amountCents 100000

# CI/CD & billing close tax gate (exit 0 = ALLOW, exit 2 = BLOCK)
node bin/taxforge.js tax-gate --jurisdiction US-TX

# Verify any Ed25519 certificate offline against JWKS
node bin/taxforge.js verify-cert --id TXFL1_...
```

---

## Commercial Licensing & Deployment

- **Managed SaaS Tiers:** $39/mo (Seed SaaS — unlimited nexus radar + Tax ID checks) | $89/mo (Growth Global — unlimited filings + Exemption Vault) | $149/mo (Enterprise Multi-Entity + CPA Portal)
- **Self-Hosted Pro License:** **$269 one-time** (unlimited transactions, unlimited states/countries, full source code, zero per-invoice or per-filing tax)
- **OpEx:** $0–$5/mo on any Node.js 18+ VPS, Fly.io, Render, or internal Docker host with zero external database dependencies.
