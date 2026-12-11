# PSRForge — Self-Hosted EU Instant Payments Regulation (IPR — EU 2024/886) & PSD3/PSR Studio

**Verification of Payee (VoP) IBAN-Name Match Engine · 10-Second SEPA Instant Fee-Parity & Daily Sanctions-Sweep Ledger · APP Fraud Liability & Zero-Leakage EBA / NCA Portal**

Zero-dependency Node.js 18+ commercial compliance studio targeting EU Credit Institutions, Payment Institutions (PIs), Electronic Money Institutions (EMIs), SEPA PSPs, and Embedded-Finance Fintechs replacing **SurePay**, **Bottomline**, **Form3**, and **ACI Worldwide** ($25k–$150k+/yr contracts + per-VoP-lookup taxes).

- **Pricing Model**: `$49–$169/mo` Flat Team SaaS or `$279` One-Time Self-Hosted Pro License (**Zero Per-VoP-Lookup Tax**)
- **Operating Cost (OpEx)**: `$0–$5/mo` single-container Node.js 18+ with zero external runtime dependencies

---

## Core Regulatory Capabilities

1. **ISO 13616 IBAN / ISO 9362 BIC / ISO 17442 LEI Mathematical Validators**: Exact `BigInt` Mod-97-10 checksum verification across 34 SEPA/EEA jurisdictions.
2. **EPC Verification of Payee (VoP — EU 2024/886 Art. 5c)**:
   - Deterministic Unicode NFD diacritic/legal-suffix/honorific normalization + token-order invariance + Damerau-Levenshtein/Jaro-Winkler hybrid `bps` scorer (`MATCH`, `CLOSE_MATCH`, `NO_MATCH`, `VERIFICATION_NOT_POSSIBLE`).
   - **Art. 5c(1)(a) GDPR Data Minimization**: Discloses actual registered payee name **only** on `CLOSE_MATCH`, strictly redacting on `NO_MATCH`.
   - **Art. 5c(1)(b) LEI Override**: Exact legal-entity verification via ISO 17442 LEI.
   - **Art. 5c(5) Zero-Fee Mandate** & **Art. 5c(6) Corporate Bulk Opt-Out** (blocks forbidden consumer opt-out with `HTTP 403`).
   - Issues offline-verifiable Ed25519 receipts (`PSVP1`) and exports EPC VoP ISO 20022 `pacs.008` JSON packages.
3. **10-Second SEPA Instant (SCT Inst — Art. 5a) & Fee-Parity Engine (Art. 5b)**:
   - Exact `BigInt` EUR-cent fee-parity verification across all channels (`ONLINE_BANKING`, `MOBILE_APP`, `API_CORPORATE`, `BRANCH`, `BULK_BATCH`) with restitution exposure calculation.
   - Enforces `<= 10,000 ms` execution SLA, PSU-configurable limits (`Art. 5a(4)(d)`), and mandatory pre-authorization VoP confirmation (`PSIN1`).
4. **Art. 5d Daily Sanctions-Screening Sweep Engine**:
   - Enforces the EU 2024/886 Art. 5d prohibition on transaction-by-transaction EU sanctions blocking during the 10-second SCT Inst window.
   - Screens the entire PSU database at least every 24 hours (and immediately upon EU CFSP list updates) with Dual-Control SoD Ed25519 certification (`PSSW1`).
5. **PSD3 / PSR Art. 57 & Art. 59 APP Fraud Reimbursement Ledger**:
   - Adjudicates consumer bank-employee impersonation claims (10-business-day statutory reimbursement clock), strict PSP liability for VoP omission/misreporting, gross-negligence burden-of-proof guard, and telecom/ECP spoofing recourse.
   - Generates zero-drift balanced double-entry IFRS/GAAP journal entries (`totalDebitsEurCents === totalCreditsEurCents`) and Dual-Control SoD `PSFR1` certificates.
6. **Zero-Leakage Salted-Scrypt External Portal (`/portal`, `PSXP1`)**:
   - PSP-isolated supervisory portal for `NCA_EBA_SUPERVISOR`, `CORRESPONDENT_PSP`, and `EXTERNAL_AUDITOR` with instant JTI revocation (`401`).
7. **7-Year AES-256-GCM AAD Payment Evidence Vault**:
   - Per-PSP DEK wrapped by rotatable KEK (`v1 -> v2`), tamper detection (`422`), 7-year statutory retention & EBA/NCA legal hold (`409`), cryptographic shredding (`410`).

---

## Quick Start

```bash
node src/server.js
# Command Studio:  http://127.0.0.1:3099/
# External Portal: http://127.0.0.1:3099/portal
# Run 60-subtest verification suite:
node --test tests/psrforge.test.js
```

## Official CLI & SDK

```bash
node bin/psrforge.js validate-iban DE89370400440532013000
node bin/psrforge.js validate-bic RHPBDEFFXXX
node bin/psrforge.js check-vop --iban DE89370400440532013000 --supplied "Hans Muellr" --registered "Hans Mueller"
node bin/psrforge.js eval-fee-parity --std-cents 0 --inst-cents 0 --vop-fee-cents 0
node bin/psrforge.js psr-gate --psp psp_rheinpay_de --url http://127.0.0.1:3099
```

```js
const {
  PSRForgeClient,
  verifyPspCertificate,
  verifyVopCertificate,
  requirePsrCompliant,
  psrForgeWebhookMiddleware,
} = require('./sdk/index');
```
