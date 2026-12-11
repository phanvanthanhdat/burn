# CRAForge — Self-Hosted EU Cyber Resilience Act (EU 2024/2847) Command Studio

> **Zero-Dependency Node.js 18+ Commercial Software** · **OpEx: $0–$5/mo**  
> **Commercial Model:** $49–$169/mo Flat Team SaaS · $289 Self-Hosted Pro License (Zero Per-Product / Firmware-Image Tax)  
> **Replaces:** Finite State, Cybellum, Black Duck CRA & OneTrust CRA ($25,000–$80,000+/yr)

## 1. Executive Value Proposition
Under **Regulation (EU) 2024/2847 (EU Cyber Resilience Act — CRA)**, manufacturers, importers, and distributors placing Products with Digital Elements (PDEs) on the EU single market face strict statutory obligations:
- **Art. 14 ENISA Single Reporting Platform (SRP) Reporting (Live Sept 11, 2026):** Mandatory **24-hour Early Warning**, **72-hour Vulnerability/Incident Notification**, **14-day Final Report** (actively exploited vulnerabilities) or **30-day Final Report** (severe incidents), plus **Art. 14(8) Affected-User Advisories**.
- **Annex I (21 Essential Cybersecurity Requirements) & CE Marking (Full Enforcement Dec 11, 2027):** Zero known exploitable vulnerabilities (KEVs) at placement, secure-by-default configuration, machine-readable CycloneDX/SPDX SBOMs, Coordinated Vulnerability Disclosure (CVD), and **>= 5-year (60-month) support period** (Art. 13(8)).
- **Art. 64 Administrative Penalties:** Up to **max(€15M, 2.5% global turnover)** for Annex I / Art. 14 breaches, **max(€10M, 2.0%)** for DoC/CE/SBOM breaches, and **max(€5M, 1.0%)** for false info to authorities.

**CRAForge** delivers a complete, zero-dependency, self-hosted EU CRA Command Studio, CI/CD release gate, 10-year AES-256-GCM Annex VII technical file vault, and zero-leakage Notified-Body / CSIRT / Researcher external portal.

## 2. Core Capabilities
- **Annex III & IV Risk Classifier + Art. 2 Exclusion Engine (`src/cra-engine.js`):** Classifies Default PDEs (Module A), Important Class I (Harmonised Standard Module A vs. Notified Body Module B+C/H), Important Class II (Mandatory Notified Body), and Critical Annex IV products (EUCC / NB), with EU-27 EORI, PURL, and CPE 2.3 validation.
- **21-Control Annex I Assessment & Dual-Control Verification (`CRAS1`):** Tracks all 13 Part I (Product Security Properties) + 8 Part II (Vulnerability Handling) requirements with strict Separation of Duties (SoD) and offline-verifiable Ed25519 `CRAS1` certificates.
- **SBOM Linter, KEV Gate & Immutable EU DoC Seal (`CRDC1`):** Ingests CycloneDX 1.5 / SPDX 2.3 SBOMs, blocks market placement on any unpatched actively exploited vulnerability (KEV), exports CycloneDX 1.5 JSON, and locks sealed Annex V EU Declarations of Conformity (`HTTP 423`).
- **Art. 14 ENISA SRP 24h / 72h / 14d / 30d Studio (`CREN1`):** Enforces statutory stage ordering, calculates live SLA countdowns and overdue blockers, exports **ENISA SRP XML**, and certifies closed reports with Dual-Control SoD Ed25519 `CREN1` certificates.
- **Art. 13(8) 5-Year Support-Period & Art. 64 BigInt Fine Exposure Ledger:** Tracks exact support-end dates, EOL alerts, and exact `BigInt` EUR-cent Tier 1/2/3 penalty caps.
- **Non-Waivable Statutory Guard (`403`) & Dual-Control Waivers (`CRWA1`):** Hard-blocks waivers on `ART14_24H_ENISA_REPORTING`, `UNPATCHED_KEV_AT_PLACEMENT`, `CRITICAL_ANNEX_IV_NO_CERT`, and `MISSING_CE_DOC_CLASS_II`.
- **10-Year Annex VII AES-256-GCM AAD Vault (`src/vault-engine.js`):** Per-product DEK wrapped by rotatable KEK, tamper detection (`422`), Art. 13(13) legal holds (`409`), and cryptographic shredding (`410`).
- **Zero-Leakage External Portal (`CRXP1`):** Salted-scrypt PIN authentication for `NOTIFIED_BODY`, `CSIRT_MSA`, and `SECURITY_RESEARCHER` (CVD intake) with instant JTI revocation (`401`).
- **6-Role Member-State-Scoped RBAC & Exports:** `ADMIN`, `PSIRT_LEAD`, `CONFORMITY_OFFICER`, `VULN_TRIAGE_ENG`, `DE_MSA_LIAISON` (DE-isolated), `AUDITOR` (read-only), UTF-8 BOM formula-safe CSVs, XSS-safe A4 EU DoC HTML pack, dual-secret HMAC webhooks with SSRF defense, live SSE, and SHA-256 audit chain.

## 3. Quick Start
```bash
node src/server.js
# Studio UI: http://127.0.0.1:3096/
# External Partner Portal: http://127.0.0.1:3096/portal
# JWKS Public Keys: http://127.0.0.1:3096/.well-known/craforge-keys.json
```

## 4. Official SDK & CLI
```bash
node bin/craforge.js validate-eori DE847291048219
node bin/craforge.js classify-product --category HARDWARE_SECURITY_BOXES_HSM --member-state FR
node bin/craforge.js eval-support --months 60
node bin/craforge.js cra-gate --product pde_plc_de --url http://127.0.0.1:3096
```

## 5. Verification
```bash
node --test tests/craforge.test.js
```
Verified **60/60 automated subtests PASS** (0 external npm dependencies, strict CSP hygiene, 100% UI-to-API parity, cold-restart persistence).
