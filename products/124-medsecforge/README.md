# MedSecForge

**Self-Hosted FDA Section 524B (FD&C Act) & EU MDR MDCG 2019-16 Connected Medical Device / Hospital IoMT Cybersecurity Compliance Studio**

> Zero-Dependency Node.js 18+ • Near-Zero OpEx ($0–$5/mo) • Flat Device-Line/Hospital Pricing ($49–$169/mo SaaS or $289 Self-Hosted Pro License — zero per-device, per-bed, or per-hospital-site tax, replacing $50k–$300k+/yr MedCrypt, Claroty Medigate & Cynerio contracts)

---

## Core Capabilities

1. **Authoritative Medical Device Validators (`src/medsec-engine.js`)**
   - **FDA CDRH Submission ID Validator:** Validates 510(k) (`K######`), PMA (`P######[/S###]`), De Novo (`DEN######`), HDE (`H######`), and IDE (`G######`).
   - **GS1 GTIN-14 & HIBCC UDI-DI Validator:** Verifies 14-digit GS1 Mod-10 check digits and HIBCC `+LIC+PCN+UoM` primary device identifiers.
   - **HIMSS/NEMA HN 1-2019 MDS2 Validator:** Validates `MDS2-<YYYY>-<OEM>-<SEQ>` manufacturer cybersecurity disclosure IDs.
   - **Exact `BigInt` Clinical & Statutory Exposure Engine:** Models FD&C Act 21 U.S.C. §333(f)(1)(A) civil penalties, hospital ICU/OR diversion downtime ($45k/hr Class III, $18k/hr Class II), and Class I/II field-correction costs in exact integer USD cents.

2. **FDA §524B Premarket eSTAR SBOM & Postmarket TPLC KEV Gates**
   - **12 Mandatory Controls** across 6 pillars with statutory non-waivable protection (`MED-524B-1`, `MED-TPLC-1`, `MED-INC-1` return `HTTP 403 STATUTORY_NON_WAIVABLE`).
   - **Hospital IoMT Segmentation Gate (`MSND1`):** Enforces dedicated NAC VLAN isolation, zero direct internet route, TLS 1.3 mTLS clinical telemetry, signed secure boot, zero hardcoded credentials, and SBOM SHA-256 pinning.
   - **Premarket eSTAR SBOM & MDS2 Gate (`MSSB1`):** Enforces CycloneDX 1.5/1.6 or SPDX 2.3 format, current MDS2, IEC 81001-5-1 SPDF threat model, zero unmitigated CISA KEVs, zero open critical CVEs, and annual pentest freshness.
   - **Postmarket TPLC CISA KEV Patch Gate (`MSKV1`):** Hard-blocks (`HTTP 403`) any unpatched CISA KEV with uncontrolled patient harm and enforces 30-day KEV / 60-day standard remediation SLAs.
   - **24h H-ISAC / 5-Day FDA 21 CFR §803.53 MDR / 30-Day MedWatch 3500A Clock Studio (`MSIN1`).**

3. **Zero-Trust Security, Cryptography & Auditability**
   - **Dual-Control Separation of Duties (SoD) + Salted-Scrypt 2FA e-Sig** with atomic candidate validation on `409` rejections.
   - **8 Offline-Verifiable Rotating Ed25519 Certificates** (`MSDL1`, `MSND1`, `MSSB1`, `MSKV1`, `MSIN1`, `MSSP1`, `MSWA1`, `MSRD1`) + dual-key `/.well-known/jwks.json`.
   - **10-Year AES-256-GCM AAD Envelope Vault** (120-month FDA 21 CFR §820.180 / EU MDR Annex IX floor) with KEK rotation, tamper detection (`422`), legal hold (`409`), retention floor (`409`), and crypto-shredding (`410`).
   - **Zero-Leakage External Portal (`/portal`, `MSXP1`)** for FDA CDRH Reviewers, Hospital CISOs, Notified Bodies & SOUP Vendors with instant JTI revocation.
   - **Strict-CSP 7-View Command Studio** (`script-src 'self'`, zero `.innerHTML`, zero inline handlers) + 1-line Shadow-DOM Posture Widget (`/widget.js`).
   - **SSRF-Hardened Dual-Secret HMAC Webhooks**, **Real-Time SSE**, **Raw UTF-8 BOM Formula-Safe CSVs**, **XSS-Escaped A4 HTML Dossiers**, and **Tamper-Evident SHA-256 Audit Chain**.

---

## Quickstart

```bash
npm start
# Command Studio: http://127.0.0.1:3124/
# External Portal: http://127.0.0.1:3124/portal
# Demo API Key (Product Security Officer): msf_pso_demo_key_2026 (e-Sig PIN: 524101)
# Demo API Key (Hospital CISO):            msf_ciso_demo_key_2026 (e-Sig PIN: 524202)
```

## CLI & SDK

```bash
node bin/medsecforge.js validate-fda K251482
node bin/medsecforge.js validate-udi 00884838091238
node bin/medsecforge.js validate-mds2 MDS2-2026-VITALFLOW-0014
node bin/medsecforge.js gate dev_icu_pump --api-key msf_auditor_demo_key_2026
```

## Verification

```bash
npm test
# Runs the 60-subtest end-to-end verification suite (tests/medsecforge.test.js)
```
