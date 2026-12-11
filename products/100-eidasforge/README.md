# eIDASForge — Self-Hosted EU eIDAS 2.0 (EU 2024/1183) EUDI Wallet & QTSP Compliance Studio

> **Milestone #100 Commercial Product** | **Zero-Dependency Node.js 18+** | **OpEx: $0–$5/mo**  
> **Target Pricing:** $49–$169/mo Flat Team SaaS · $289 One-Time Self-Hosted Pro License *(Zero Per-Wallet-Verification Tax)*  
> **Replaces:** Signicat, Namirial, Trinsic & Entrust eIDAS Suites ($30k–$180k/yr contracts)

## Commercial Problem Solved

Under **Regulation (EU) 2024/1183 (eIDAS 2.0)**, EU Relying Parties across **Banking & Finance (PSD2/AMLD), Telecom, Healthcare, Transport, Energy, Education, Social Security, Public Services, and Very Large Online Platforms (VLOPs >= 45M EU MAUs)** face mandatory **EU Digital Identity (EUDI) Wallet** acceptance by **December 2026 / December 2027**, strict **Art. 5b** relying-party registration and purpose-bound data minimization, **Art. 5a(16)** cross-RP unlinkability, **Art. 5a(17)** free-of-charge citizen wallet usage, **Art. 20** biennial QTSP Conformity Assessment Body (CAB) audits, and **Art. 19a / 5c** 24-hour security breach notifications.

**eIDASForge** ships a single-container, zero-dependency compliance & cryptographic verification studio that runs entirely inside your own VPC or air-gapped environment with **$0 per-verification fees**.

## Core Capabilities

1. **Art. 5b / 5f Relying-Party Registry & Purpose-Bound Data-Minimization Linter**:
   - ISO 17442 LEI Mod-97-10 validator & `EU.RP.<MS>.<CODE>` EUDI Relying-Party ID validator across all EU-27 Member States.
   - Art. 5f Mandatory Acceptance Sector Classifier (including automatic VLOP detection at `>= 45,000,000` EU MAUs).
   - Official EUDI ARF Annex VI PID & QEAA/PuB-EAA attribute linter rejecting over-collection (e.g., requesting raw `birth_date` or `portrait` for `AGE_VERIFICATION` instead of zero-knowledge `age_over_18`), enforcing Art. 5a(16) unlinkability, Art. 5a(17) zero citizen fee, and Art. 11a unique-ID statutory legal basis.
   - Dual-Control SoD RP registration certification issuing offline-verifiable Ed25519 **`EDRP1`** certificates.
2. **Real Cryptographic SD-JWT VC & ISO/IEC 18013-5 mdoc Verifier**:
   - Native Node.js `crypto` SD-JWT VC verifier validating Ed25519 issuer signatures, SHA-256 `base64url` `_sd` selective disclosure digests, status-list revocation indices, Holder Key Binding JWT (`kb-jwt` `nonce`/`aud`/`sd_hash`), and Art. 5b purpose-bound attribute boundaries.
   - ISO/IEC 18013-5 mdoc verifier validating Mobile Security Object (MSO) Ed25519 signatures, element SHA-256 digests, and validity windows.
   - Zero-raw-PII **`EDVP1`** cryptographic verification receipts.
3. **EU LOTL QTSP Registry & ETSI TS 119 102-2 QES / QSeal / QTimestamp Studio**:
   - Tracks EU LOTL Qualified Trust Service Providers (`QCertForESig`, `QCertForESeal`, `QEAA_ISSUER`, `QTimestamp`, `QERDS`, `QWAC`) with Art. 20(1) 24-month CAB audit expiry checks and Dual-Control **`EDQT1`** certificates.
   - Validates `PAdES`/`XAdES`/`CAdES`/`JAdES`/`QTimestamp` signatures against signing-time QTSP `GRANTED` status, QSCD backing, LoA `HIGH`, and revocation checks, issuing **`EDQS1`** legal-equivalence reports (Art. 25(2) handwritten equivalent, Art. 35(2) QSeal, Art. 41(2) QTimestamp).
4. **Art. 19a / 5c 24-Hour Incident Clocks, Non-Waivable Prohibitions & Supervisory Freeze**:
   - Live 24-hour breach notification SLA engine + Dual-Control incident closure (**`EDIN1`**).
   - Hard `403` block on waiving 5 statutory eIDAS 2.0 prohibitions; time-boxed transition waivers with SoD (**`EDWA1`**).
   - Instant Supervisory Freeze (`HTTP 423`), 24h Posture Radar (**`EDPR1`**, `429` cooldown), and Compliance Gate (`HTTP 451` Express middleware + Async CLI exit `0`/`2`).
5. **Enterprise Security, 7-Year Vault & Zero-Leakage External Portal**:
   - 7-year AES-256-GCM AAD Envelope Evidence Vault with per-RP DEKs, KEK rotation, tamper detection (`422`), legal hold (`409`), and crypto-shredding (`410`).
   - Zero-Leakage Salted-Scrypt PIN-gated External Portal (`/portal`, `EDXP1`) for `SUPERVISORY_BODY`, `QTSP_CONFORMITY_CAB`, and `RELYING_PARTY_PARTNER` with cross-RP isolation (`403`), RFI notes, and instant JTI revocation (`401`).
   - 6-role Member-State-scoped RBAC (`DE_BSI_LIAISON` DE-only isolation), dual-key Ed25519 JWKS rotation, protocol-first + obfuscated-IP + IPv4-mapped IPv6 SSRF guard, live dual-secret HMAC webhooks + replay, live SSE, wire-verified UTF-8 BOM formula-safe CSVs, Art. 5b JSON & ETSI LOTL JSON packages, XSS-safe A4 Supervisory Dossier HTML, Prometheus `/metrics`, strict CSP 7-View Command Studio, 1-line Shadow-DOM posture widget, Official SDK, and Async CLI.

## Quick Start

```bash
npm start
# Command Studio: http://127.0.0.1:3100/
# External Portal: http://127.0.0.1:3100/portal
# Run 60-subtest verification suite:
npm test
```

## CLI Examples

```bash
node bin/eidasforge.js validate-rpid EU.RP.DE.NORDBANK01
node bin/eidasforge.js lint-purpose --purpose AGE_VERIFICATION --attrs age_over_18,pseudonym_id --unlink ZKP_PREDICATE
node bin/eidasforge.js eidas-gate --rp rp_de_nordbank --url http://127.0.0.1:3100 --api-key eidas_adm_demo_001
```

## Verification Proof

- **60/60 automated subtests PASS** (`node --test products/100-eidasforge/tests/eidasforge.test.js`, exit 0).
- **16/16 JS bundles syntax-verified** (`node --check`, exit 0).
