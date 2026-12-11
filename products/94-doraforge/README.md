# DORAForge — Self-Hosted EU DORA (EU 2022/2554) Register of Information (RoI), Art. 19 Major ICT Incident 4h/72h/30d & TLPT Compliance Studio

**DORAForge** is a zero-dependency Node.js 18+ commercial compliance platform built for EU financial entities (banks, payment/e-money institutions, investment firms, insurers, MiCA CASPs, CSDs/CCPs) and Critical ICT Third-Party Providers (CTPPs) subject to **Regulation (EU) 2022/2554 (Digital Operational Resilience Act — DORA)**.

> **Commercial Positioning:** Replaces $30k–$250k/yr enterprise IRM/GRC suites (OneTrust DORA, Archer DORA, ServiceNow IRM, LogicGate) with **$49–$169/mo Flat Team SaaS** or a **$289 Self-Hosted Pro License** — **Zero Per-ICT-Provider / Per-RoI-Row Tax** and **~$0–$5/mo OpEx**.

---

## Core Regulatory Capabilities

1. **ESA ITS Register of Information (RoI `B_01`–`B_07`) & ISO 17442 LEI Studio**
   - Mathematical **ISO 17442 / ISO 7064 Mod-97-10 LEI** check-digit validation across financial entities, Tier-1 ICT providers, 4th-party subcontractors, and TLPT testers.
   - Relational ESA RoI compiler (`B_01.01`, `B_01.02`, `B_02.01`, `B_05.01`, `B_05.02`, `B_06.01`, `B_07.01`) with **Dual-Control SoD Ed25519 `DRRI1` sealing**, reporting-period lock (`HTTP 423`), and **ESA XML export** (`/api/roi/:id/xml`).
   - Exact `BigInt` **Herfindahl-Hirschman Index (`HHI` in bps)** ICT concentration radar + **4th-party transitive subcontracting exposure detection** (exposing hidden concentration when multiple Tier-1 SaaS providers share an underlying hyperscaler LEI).

2. **DORA Art. 30(2) & Art. 30(3) Contractual Clause Linter & Procurement Gate**
   - Lints all 8 mandatory **Art. 30(2)** clauses (all ICT contracts) + 6 **non-waivable Art. 30(3)** clauses for **Critical or Important Functions (CIF)** (unrestricted audit rights, subcontracting approval/flowdown, exit strategy & transition period, TLPT participation, BCP testing, material-change notice).
   - Dual-Control SoD verification (`409 SELF_VERIFICATION_FORBIDDEN`), hard CIF clause rejection (`422 ART30_3_CIF_CLAUSE_MISSING`), and non-waivable statutory guard (`403 NON_WAIVABLE_STATUTORY_REQUIREMENT`).
   - Programmable **ICT Procurement & Operational Resilience Gate** (`GET /api/dora-gate`), Express `requireDoraCompliant` (`HTTP 451` / `423`), and Async CLI `dora-gate` (exit `0` PASS / exit `2` BLOCKED).

3. **DORA Art. 19 & RTS (EU) 2024/1772 Major ICT Incident 4h / 72h / 30d Studio**
   - Deterministic 7-criterion materiality classifier: automatic cyber-attack trigger (`RTS Art. 8(2)`: critical services + malicious unauthorized access) or standard `RTS Art. 8(1)` trigger (critical services + `>=2` of 6 criteria: Clients `>=100k`/`>=10%`, Downtime `>=2h`/`>=24h`, Geographic spread `>=2` Member States, Data Loss, Economic Impact `>= EUR 100,000` in exact `BigInt` cents, Reputational Impact).
   - Automatic statutory deadline calculation (`INITIAL_4H = min(classified+4h, detected+24h)`, `INTERMEDIATE_72H = classified+72h`, `FINAL_30D = intermediate+30d`).
   - Sequential stage enforcement (`409`), Dual-Control SoD `DRIN1` final certification, and **strictly balanced double-entry Operational Loss & Provision GL Journal Entries** (`Debits === Credits`).

4. **DORA Art. 26–27 TIBER-EU TLPT Ledger, 5-Year Vault & Zero-Leakage Partner Portal**
   - 3-year TLPT cycle tracking (`1095d`), **Art. 27 Tester Independence enforcement** (`422 TLPT_INDEPENDENCE_VIOLATION` when tester LEI equals entity LEI; NCA approval guard for internal testers), open critical finding gate, Vault report linkage, and Dual-Control SoD `DRTL1` sealing.
   - **5-Year AES-256-GCM AAD Evidence Vault** with per-entity DEKs, KEK rotation, tamper detection (`422`), NCA legal holds (`409`), and cryptographic shredding (`410`).
   - **Zero-Leakage Salted-Scrypt PIN-Gated External Portal (`/portal`, `DRXP1` + instant JTI revocation `401`)** for `ICT_PROVIDER`, `TLPT_TESTER`, and read-only `NCA_SUPERVISOR` partners with strict isolation (`403`).
   - **6-Role Member-State-Scoped RBAC (`DE_ENTITY_MGR`)**, Dual-Key Rotating Ed25519 JWKS, SSRF-hardened Dual-Secret HMAC Webhooks & Replay, Live SSE, wire-verified UTF-8 BOM CSV exports with Excel formula neutralization, XSS-safe A4 NCA Examination Dossier HTML, Prometheus `/metrics`, 1-line Shadow-DOM Posture Widget, and tamper-evident SHA-256 Audit Chain.

---

## Quick Start

```bash
# Start DORAForge on http://127.0.0.1:3094
node src/server.js

# Run the 60-subtest commercial verification suite
node --test tests/doraforge.test.js

# CLI examples
node bin/doraforge.js validate-lei 529900RHEINPAYDE0119
node bin/doraforge.js lint-contract --cif --all-clauses --countries DE,NL
node bin/doraforge.js classify-incident --critical --malicious --loss-cents 15000000
node bin/doraforge.js dora-gate --entity ent_seed_de_bank --url http://127.0.0.1:3094
```
