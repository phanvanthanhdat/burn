# CSDDDForge — Self-Hosted EU CSDDD (EU 2024/1760) & German LkSG Value-Chain Due Diligence, Grievance & Paris 1.5°C Transition Studio

**CSDDDForge** is a zero-dependency Node.js 18+ commercial compliance platform built for EU & Non-EU large enterprises, apparel/agri/industrial importers, and Tier-1 suppliers subject to **Directive (EU) 2024/1760 (Corporate Sustainability Due Diligence Directive — CSDDD / CS3D)** and the **German Supply Chain Due Diligence Act (LkSG)**.

> **Commercial Positioning:** Replaces $25k–$120k/yr enterprise supply-chain risk suites (Prewave, EcoVadis Enterprise, IntegrityNext, Sphera) with **$49–$169/mo Flat Team SaaS** or a **$289 Self-Hosted Pro License** — **Zero Per-Supplier Tax** and **~$0–$5/mo OpEx**.

---

## Core Regulatory Capabilities

1. **CSDDD Art. 2 / Art. 37 Scope & Art. 27 Penalty Engine + ISO 17442 LEI**
   - Deterministic phase-in classification across **Wave 1 (2027: >=5,000 emp & EUR 1.5B)**, **Wave 2 (2028: >=3,000 emp & EUR 900M)**, **Wave 3 (2029: >=1,000 emp & EUR 450M)**, Non-EU EU-turnover thresholds, Franchisor/Licensor thresholds, and **German LkSG (`>=1,000` domestic employees)**.
   - Exact `BigInt` EUR-cent **Art. 27(4) 5% global net turnover** maximum pecuniary penalty cap and official **ISO 17442 / ISO 7064 Mod-97-10 LEI** validation.

2. **CSDDD Art. 9 Adverse-Impact Prioritization, Art. 10 SME Fair-Sharing Linter & Responsible Disengagement Guard**
   - Exact `BigInt` **Severity (Scale 30% / Scope 30% / Irremediability 40%) × Likelihood** prioritization engine (`bps`), giving strict precedence to actual impacts and auto-escalating non-waivable zero-tolerance rights (`HR_FORCED_LABOR`, `HR_CHILD_LABOR`, `ENV_MERCURY_MINAMATA`).
   - **Art. 10(5) SME Cost-Shifting Guard**: hard-blocks (`422 SME_COST_SHIFTING_PROHIBITED`) contracts that push third-party verification costs onto SME business partners.
   - **Art. 10(6) / Art. 11(7) Last-Resort Disengagement Guard**: blocks (`422 PREMATURE_DISENGAGEMENT_FORBIDDEN`) premature supplier termination without an attempted CAP, documented exit impact assessment, and stakeholder consultation.
   - Independent third-party CAP verification sealing Dual-Control SoD Ed25519 **`CSDD1`** certificates bound to active Vault evidence.

3. **CSDDD Art. 14 & LkSG §8 Zero-IP Anonymous Grievance Mechanism**
   - Public zero-IP anonymous complaint intake (`/api/public/grievances`) returning a salted-scrypt one-time reporter access key (`CSG-XXXX-XXXX-XXXX`, never stored in plaintext) for confidential two-way follow-up.
   - Automated **7-day Ack / 30-day Triage / 90-day Follow-Up** SLA deadlines and **Anti-Retaliation Kill-Switch** (`retaliationReported: true` -> auto-escalates and blocks supplier/procurement gates until verified protected).

4. **CSDDD Art. 22 Paris 1.5°C Climate Transition Plan & Art. 16 / LkSG §10 Annual Statement Compiler**
   - Exact `BigInt` 2030–2050 5-year interim target validator (`>=42%` by 2030, `>=90%` gross abatement by 2050, monotonic trajectory, Scope 3 coverage, quantified CapEx, and **hard rejection of carbon-offset substitution** `OFFSETS_CANNOT_REPLACE_ABATEMENT`).
   - Dual-Control SoD Ed25519 **`CSCT1`** certification & **`CSST1`** Annual Statement sealing with reporting-year lock (`423`), **BAFA/EU XML export** (`/api/statements/:id/xml`), and **strictly balanced double-entry Remediation & Decarbonization Reserve GL Journal Entries** (`Debits === Credits`).
   - **7-Year AES-256-GCM AAD Evidence Vault**, **Zero-Leakage Salted-Scrypt PIN-Gated External Portal (`/portal`, `CSXP1`)** for `TIER1_SUPPLIER`, `THIRD_PARTY_VERIFIER`, and `SUPERVISORY_AUTHORITY`, **6-Role Member-State-Scoped RBAC (`DE_ENTITY_MGR`)**, Dual-Key Rotating Ed25519 JWKS, SSRF-hardened Dual-Secret HMAC Webhooks & Replay, Live SSE, Wire-Verified UTF-8 BOM CSVs, XSS-Safe A4 Supervisory Dossier HTML, Prometheus `/metrics`, 1-Line Shadow-DOM Posture Widget, Express `requireCsdddCompliant` (`HTTP 451`) & `csdddForgeWebhookMiddleware` (`HTTP 401`), Async CLI, and Tamper-Evident SHA-256 Audit Chain.

---

## Quick Start

```bash
# Start CSDDDForge on http://127.0.0.1:3095
node src/server.js

# Run the 60-subtest commercial verification suite
node --test tests/csdddforge.test.js

# CLI examples
node bin/csdddforge.js eval-scope --employees 5500 --turnover-cents 180000000000 --member-state DE
node bin/csdddforge.js lint-contract --sme --buyer-pays-audit --all-clauses
node bin/csdddforge.js score-impact --right HR_FORCED_LABOR --actual --scale 5 --scope 4 --irrem 5
node bin/csdddforge.js eval-climate --s1 12000 --s2 8000 --s3 180000 --t2030 4500 --t2050 9200 --capex 4500000000
node bin/csdddforge.js csddd-gate --entity ent_seed_de_oem --url http://127.0.0.1:3095
```
