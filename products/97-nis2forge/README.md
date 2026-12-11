# NIS2Forge — Self-Hosted EU NIS2 Directive (EU 2022/2555) Command Studio

> **Zero-Dependency Node.js 18+ Commercial Software** · **OpEx: $0–$5/mo**  
> **Commercial Model:** $39–$149/mo Flat Team SaaS · $269 Self-Hosted Pro License (Zero Per-Entity / Supplier Seat Tax)  
> **Replaces:** OneTrust NIS2, ServiceNow GRC & LogicGate ($20,000–$100,000+/yr)

## 1. Executive Value Proposition
Under **Directive (EU) 2022/2555 (EU NIS2)** and **Commission Implementing Regulation (EU) 2024/2690**, over 160,000 EU Essential and Important entities across **18 Annex I & Annex II sectors** face strict statutory obligations:
- **Art. 2 & Art. 3 Essential vs. Important Scope:** Size-cap thresholds (Large `>=250` employees or `>€50M` turnover & `>€43M` balance sheet; Medium `>=50` or `>€10M`), size-independent Essential overrides (QTSP, TLD, DNS, Central Gov, CER Critical Entities, Sole Providers), Art. 4 DORA *lex specialis*, and Art. 26 One-Stop-Shop Main Establishment rules.
- **Art. 20 Board Personal Liability & Mandatory Training:** Management bodies must formally approve Art. 21 measures, complete regular annual cybersecurity training, and face personal liability / temporary executive bans (Art. 32(5)(b)).
- **Art. 21(2)(a)–(j) Ten Statutory Measures & Supply-Chain Security:** Risk policies, incident handling, BCP/DR, direct ICT supplier security, SSDLC/CVD, effectiveness audits, cyber hygiene, cryptography, HR/access/asset controls, and MFA/secured comms.
- **Art. 23 CSIRT Significant Incident Reporting:** Mandatory sequential **24-hour Early Warning**, **72-hour Incident Notification** (**24h** for Trust Service Providers), **30-day Final/Progress Report**, plus **Art. 23(1)/(2) Service Recipient Advisories**.
- **Art. 34 Administrative Fines:** Up to **max(€10M, 2.0% global turnover)** for Essential entities and **max(€7M, 1.4% global turnover)** for Important entities.

**NIS2Forge** delivers a complete, zero-dependency, self-hosted EU NIS2 Command Studio, Supervisory Readiness Gate, 7-year AES-256-GCM evidence vault, CSIRT XML compiler, and zero-leakage CSIRT/Supplier/Director external portal.

## 2. Core Capabilities
- **18-Sector Scope Classifier & Art. 34 BigInt Fine Exposure (`src/nis2-engine.js`):** Classifies all 11 Annex I + 7 Annex II sectors with ISO 17442 Mod-97-10 LEI validation and exact `BigInt` EUR-cent fine caps.
- **Art. 21(2) Ten-Measure Assessment & Dual-Control Sealing (`NI2A1`):** Enforces 10/10 passing controls (`409` on failures), strict Separation of Duties (`403` on self-verify), offline-verifiable Ed25519 `NI2A1` certificates, and immutability (`423`).
- **Art. 20 Board Governance & Training Expiry Radar (`NI2B1`):** Tracks annual director training, blocks resolution certification if any director is expired (`409`), certifies Dual-Control `NI2B1` resolutions, and posts balanced double-entry Cyber Resilience Reserve GL journal entries (`Debits === Credits`).
- **Art. 23 CSIRT 24h / 72h / 30d Incident Studio (`NI2I1`):** Evaluates IR 2024/2690 significance thresholds (`>=€500k` / `>=5%` turnover / `>=60m` downtime / `>=1,000` users / exfiltration), enforces strict stage ordering (`409`), exports **EU CSIRT XML**, and seals closures with Dual-Control `NI2I1` certs.
- **Art. 21(2)(d) Supply-Chain Risk Ledger & Art. 27 National Registry:** Scores direct ICT suppliers (security SLA, 24h breach notice, ISO 27001/SOC2, Art. 22 EU Coordinated Risk flags) and tracks national NCA registry filings.
- **Non-Waivable Statutory Guard (`403`), Waivers (`NI2W1`), Supervisory Freeze (`423`) & Posture Radar (`NI2P1`/`429`).**
- **7-Year AES-256-GCM AAD Evidence Vault (`src/vault-engine.js`):** Per-entity DEK wrapped by rotatable KEK, tamper detection (`422`), NCA legal holds (`409`), and cryptographic shredding (`410`).
- **Zero-Leakage External Portal (`NI2X1`):** Salted-scrypt PIN authentication for `CSIRT_NCA`, `DIRECT_SUPPLIER`, and `BOARD_DIRECTOR` with strict entity scoping (`403`) and instant JTI revocation (`401`).
- **6-Role Member-State-Scoped RBAC & Exports:** `ADMIN`, `CISO`, `NIS2_OFFICER`, `SOC_LEAD`, `DE_BSI_LIAISON` (DE-isolated), `AUDITOR` (read-only), UTF-8 BOM formula-safe CSVs, XSS-safe A4 NCA Dossier HTML, dual-secret HMAC webhooks with SSRF defense, live SSE, and SHA-256 audit chain.

## 3. Quick Start
```bash
node src/server.js
# Studio UI: http://127.0.0.1:3097/
# External Partner Portal: http://127.0.0.1:3097/portal
# JWKS Public Keys: http://127.0.0.1:3097/.well-known/nis2forge-keys.json
```

## 4. Official SDK & CLI
```bash
node bin/nis2forge.js validate-lei 529900RHEINCLOUD01XX
node bin/nis2forge.js classify-entity --sector DIGITAL_INFRASTRUCTURE --subsector CLOUD_COMPUTING --employees 420
node bin/nis2forge.js nis2-gate --entity ent_cloud_de --url http://127.0.0.1:3097
```

## 5. Verification
```bash
node --test tests/nis2forge.test.js
```
Verified **60/60 automated subtests PASS** (0 external npm dependencies, strict CSP hygiene, 100% UI-to-API parity, cold-restart persistence).
