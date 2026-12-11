# BioSecForge — CDC/USDA FSAP (42 CFR Part 73), HHS DNA-Synthesis Screening & ISO 35001 Biorisk OT Compliance Studio

> **Self-Hosted • Zero External Dependencies (Node.js 18+) • ~$0–$5/mo OpEx**  
> **Commercial Licensing:** `$49–$169/mo` Flat Facility/Lab SaaS or **`$289` Self-Hosted Pro License** (Zero per-vial, BSL-suite, or DNA-order tax)

---

## 1. Overview & Target Market

**BioSecForge** is a drop-in, air-gap-ready biorisk and lab OT cybersecurity compliance platform built for:
- **BSL-3 / BSL-4 High-Containment Research Institutes** registered under CDC/USDA FSAP (`42 CFR Part 73`, `7 CFR Part 331`, `9 CFR Part 121`).
- **Biopharma Vaccine & Biologics Manufacturing Plants** operating bioreactor SCADA, negative-pressure HVAC/HEPA BMS, and effluent decontamination PLCs.
- **Gene & Oligonucleotide DNA-Synthesis Providers** enforcing the **HHS Synthetic Nucleic Acid Screening Framework** (customer KYC, sanctions screening, `>=50 nt` Sequence-of-Concern dual-engine check, and FBI WMD escalation).
- **High-Containment Clinical & Reference Laboratories** maintaining **CLIA**, **ISO 35001:2019**, **ISO/IEC 17025**, and **EU Directive 2000/54/EC / NIS2** compliance.

Replaces `$50,000–$280,000+/yr` legacy biorisk GRC suites and error-prone paper custody binders.

---

## 2. Key Capabilities

1. **Authoritative Biosecurity Validators (Offline & REST):**
   - **CDC/USDA FSAP Entity ID:** `C2026-0042` (CDC HHS), `A2026-0118` (USDA APHIS), `O2026-0019` (Overlap), `EU-BSL3-DE-0042`, `WHO-BSL-SG-0012`.
   - **US CLIA & ISO Lab ID:** `11D2042001` (state-checked CLIA), `ISO35001-2026-0042`, `ISO17025-US-0192`.
   - **NCBI Taxonomy ID (`txid`) & Tier-1 Select Agent Lookup:** Curated Tier-1 BSAT pathogens (*Bacillus anthracis* `txid1392`, *Zaire ebolavirus* `txid186538`, *Yersinia pestis* `txid632`, *Foot-and-mouth disease virus* `txid11250`, etc.).
2. **12 Mandatory Controls Across 6 Pillars + Statutory Non-Waivable Guard:**
   - Covers Responsible Official (RO) governance, FBI SRA vetting, Two-Person Dual-Custody Freezer PACS, Serialized Vial Ledger, HHS DNA Screening, Bioreactor/HVAC OT Air-Gap, Annual Drills, and FSAP Form 3 Reporting.
   - `BIO-INC-1` (Immediate FSAP Form 3 Reporting) and `BIO-INC-2` (BSL-3/4 Containment Lock-Down Continuity) are hard-locked as non-waivable (`HTTP 403`).
3. **Lab OT Isolation, Vial Reconciliation & HHS DNA-Screening Gates:**
   - Dual-control Separation of Duties (SoD) + salted-scrypt second-factor e-Signature PIN on all approvals with atomic candidate validation prior to state mutation.
   - 8 offline-verifiable rotating Ed25519 certificates (`BSFC1`, `BSOT1`, `BSAU1`, `BSDN1`, `BSIN1`, `BSVN1`, `BSWA1`, `BSPR1`) backed by `/.well-known/jwks.json`.
4. **Immediate FSAP Form 3 Incident Studio & Exact `BigInt` Exposure Engine:**
   - Enforces statutory 1-hour FSAP Form 3 (`42 CFR §73.19`) and 24-hour FBI WMD / EU NIS2 clocks.
   - Computes exact `BigInt` USD-cent exposure: BSL suite batch-quarantine shutdown loss + `42 CFR §73.21` `$500,000/violation` FSAP civil penalty + EU NIS2 reserve.
5. **10-Year AES-256-GCM AAD Biorisk Security Vault (`42 CFR §73.11`):**
   - Per-document DEK wrapped by rotatable KEK with AAD binding, tamper detection (`422`), CDC/USDA legal holds (`409`), 120-month statutory retention floor (`409`), and crypto-shredding (`410`).
6. **7-View Strict-CSP Studio, Zero-Leakage Inspector Portal & 1-Line Widget:**
   - Strict CSP (`script-src 'self'`, zero `.innerHTML`, zero inline handlers).
   - Salted-scrypt PIN-gated External CDC/USDA FSAP Inspector & Bio-OEM Portal (`/portal`, `BSXP1`, JTI revocation).
   - 1-line Shadow-DOM posture badge (`/widget.js`).

---

## 3. Quick Start

```bash
# Start BioSecForge Command Studio on http://127.0.0.1:3121
node src/server.js

# Run the complete 60-subtest verification suite
node --test tests/biosecforge.test.js
```

### Seeded Demo Credentials
| Role | API Key | e-Sig PIN | Scope |
|---|---|---|---|
| `RESPONSIBLE_OFFICIAL` | `bsf_ro_demo_key_2026` | `427311` | `ALL` |
| `BIOSAFETY_OFFICER` | `bsf_bso_demo_key_2026` | `350019` | `ALL` |
| `LAB_OT_ENGINEER` | `bsf_ot_eng_demo_key_2026` | — | `ALL` |
| `FSAP_REGIONAL_LIAISON` | `bsf_cdc_demo_key_2026` | — | `US_CDC_FSAP` |
| `AUDITOR` (Read-Only) | `bsf_auditor_demo_key_2026` | — | `ALL` |

- **External CDC FSAP Inspector Portal (`/portal`):** Invite Code `CDC-FSAP-2026` | PIN `731901`

---

## 4. Official SDK, Express Middleware & CLI

```js
const {
  BioSecForgeClient,
  requireBioFacilityCleared,
  bioSecForgeWebhookMiddleware,
  verifyFacilityClearanceCertificate,
} = require('./sdk');

// Gate bioreactor batch releases or DNA synthesis fulfillment in Express (200 PASS / 451 BLOCKED / 423 FROZEN)
app.post('/lims/release/:facilityId', requireBioFacilityCleared({
  baseUrl: 'http://127.0.0.1:3121',
  apiKey: process.env.BIOSECFORGE_API_KEY,
}), handler);
```

```bash
# CLI Examples
node bin/biosecforge.js validate-fsap C2026-0042
node bin/biosecforge.js validate-taxid txid186538
node bin/biosecforge.js gate fac_cdc_bsl4_atl_01 --api-key bsf_ro_demo_key_2026
node bin/biosecforge.js dossier fac_cdc_bsl4_atl_01 --api-key bsf_ro_demo_key_2026 --out dossier.json
```
