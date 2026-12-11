# SBOMForge — Self-Hosted CycloneDX/SPDX SBOM Vault, License Policy Engine, VEX Triage & EU CRA / EO 14028 Attestation Studio

> **Commercial Positioning:** Replaces FOSSA ($15,000–$40,000/yr), Black Duck ($25,000+/yr), and Endor Labs ($20,000+/yr) with a zero-dependency Node.js 18+ single-container software supply-chain governance suite ($0–$5/mo OpEx).  
> **Monetization:** `$49–$149/mo Flat SaaS` or `$279 One-Time Self-Hosted Pro License` (zero per-developer or per-repo taxes).  
> **Compliance Coverage:** **EU Cyber Resilience Act (EU CRA)** (SBOM generation, 24-hour ENISA CISA KEV early-warning SLA, VEX exploitability disclosures), **US Executive Order 14028 / NTIA Minimum Elements**, **ISO/IEC 5230 (OpenChain OSS License Compliance)**, and **SOC 2 CC8.1 / CC7.1**.

---

## Core Capabilities

1. **CycloneDX 1.5, SPDX 2.3 & npm Lockfile Ingestion + NTIA Minimum Elements Scorer**
   - Auto-detects and normalizes CycloneDX JSON, SPDX JSON, and `package-lock.json` into canonical PURL-indexed component inventories with deterministic SHA-256 SBOM digests.
   - Scores every release across all **7 NTIA Minimum Elements + EO 14028 Hash & License Quality** (0–100) and automatically ingests embedded CycloneDX vulnerability advisories.
   - **Release-to-Release SBOM Diff Engine (`GET /api/sboms/diff`)**: pinpoints added, removed, upgraded, downgraded, license-changed, and same-version hash-tampered components between any two releases.
   - Re-exports any stored SBOM on demand as **CycloneDX 1.5 JSON**, **SPDX 2.3 JSON**, **Third-Party `NOTICE.txt`**, or **UTF-8 BOM Formula-Safe CSV**.

2. **SPDX License Expression Policy Engine & Legal Waiver Workflow (ISO 5230 OpenChain)**
   - Full recursive-descent **SPDX Expression Parser** (`AND`, `OR`, `WITH`, parentheses): correctly selects the permissive branch for dual-licensed `MIT OR GPL-3.0-only`, takes worst-case for `MIT AND AGPL-3.0-only`, and handles `WITH Classpath-exception-2.0`.
   - Enforces per-distribution-model rules (`saas_hosted`, `on_prem_binary`, `sdk_library`, `embedded_device`) to catch network copyleft (`AGPL-3.0`, `SSPL-1.0`) and strong copyleft (`GPL-*`) before shipment.
   - Dual-control **Legal License Waiver (`SBLW1`)**: enforces `409 SELF_APPROVAL_FORBIDDEN` and restricts approval to `legal` / `admin` roles; expired waivers automatically stop excusing violations.

3. **OpenVEX Exploitability Triage & EU CRA 24-Hour KEV Early-Warning Radar**
   - Tracks CVE/GHSA advisories with CVSS, EPSS, and CISA KEV flags, computing exact **24-hour EU CRA ENISA early-warning deadlines** and logging official ENISA filing references.
   - Enforces OpenVEX v0.2.0 statuses (`under_investigation`, `affected`, `not_affected`, `fixed`) and mandatory justification enums (`vulnerable_code_not_in_execute_path`, etc.) for `not_affected` claims.
   - Dual-control cryptographic sealing (`409 SELF_APPROVAL_FORBIDDEN`) issues native **Ed25519 `SBVX1`** certificates verifiable offline via JWKS.

4. **CI/CD Supply-Chain Release Gate & Dual-Control `SBAT1` Attestation**
   - Deterministic `GET /api/products/:id/release-gate` evaluates 5 hard rules: zero unwaived license `DENY`s, zero expired referenced waivers, zero unresolved CISA KEVs, zero unresolved Critical CVEs without sealed `not_affected` VEX, and minimum NTIA score.
   - Dual-control **SBOM Release Attestation (`SBAT1`)**: blocks self-attestation (`409 SELF_ATTESTATION_FORBIDDEN`) and blocked-gate attestation (`409 RELEASE_GATE_BLOCKED`, with audited Admin-only risk-accepted override).

5. **AES-256-GCM AAD-Bound Artifact Vault + Zero-Downtime Key Rotation**
   - Encrypts raw SBOM manifests and SLSA build provenance blobs at rest using per-document AAD (`org:entityType:entityId:evidenceId`).
   - One-click **Zero-Downtime Vault KEK Re-Wrap Rotation** (`POST /api/crypto/rotate-vault-key`) and **Dual-Key Ed25519 JWKS Rotation** (`POST /api/crypto/rotate-signing-key`).

6. **Zero-Leakage Enterprise Buyer Portal (`SBBP1`), 1-Line Shadow-DOM Widget & Enterprise Ops**
   - PIN-gated (`scrypt`) scoped `SBBP1` buyer tokens with instant JTI revocation (`/portal`). Strictly isolates authorized products and strips all internal engineering notes, attorney-client memos, and unsealed VEX drafts.
   - 7-View Supply-Chain Command Studio (`/`) with strict CSP (`script-src 'self'; style-src 'self'`, zero inline handlers/styles).
   - 1-Line Shadow-DOM Supply-Chain Trust Badge Widget (`/widget/:orgSlug.js`).
   - SSRF-guarded outbound webhooks (blocks cloud metadata, private IPv4, link-local & IPv4-mapped hex IPv6) with 24h dual-secret HMAC rotation & 1-click replay.
   - Raw UTF-8 BOM (`0xEF 0xBB 0xBF`) CSVs, XSS-safe A4 EU CRA Compliance Dossier HTML, Prometheus `/metrics`, Forensic JSON Bundle, Real-Time SSE `/api/stream`, and SHA-256 Hash-Chained Audit Log.

---

## Quickstart

```bash
cd products/40-sbomforge
npm start
# Studio UI:    http://127.0.0.1:3940/
# Buyer Portal: http://127.0.0.1:3940/portal
# JWKS:         http://127.0.0.1:3940/.well-known/sbomforge-keys.json
# Metrics:      http://127.0.0.1:3940/metrics
```

Run automated verification suite (30 tests):

```bash
npm test
```

---

## Official SDK & Express Middleware

```js
const {
  SBOMForgeClient,
  verifyCertificateOffline,
  requireSupplyChainGate,
  sbomForgeWebhookMiddleware
} = require('./sdk');

const client = new SBOMForgeClient({
  baseUrl: 'http://127.0.0.1:3940',
  apiKey: process.env.SBOMFORGE_API_KEY
});

// Block deployment/release webhooks if product fails EU CRA / OpenChain / KEV gates (HTTP 451)
app.post('/deploy/aegiscore', requireSupplyChainGate(client, 'PROD-001'), deployHandler);

// Verify inbound SBOMForge webhooks with timing-safe HMAC-SHA256 + 24h dual-secret grace
app.post('/webhooks/sbomforge', sbomForgeWebhookMiddleware(process.env.SBF_WEBHOOK_SECRET), onEvent);

// Offline Ed25519 certificate verification (SBAT1 / SBVX1 / SBLW1 / SBCP1)
const jwks = await client.getJwks();
const check = verifyCertificateOffline(sbom.attestation.certificate, jwks, 'SBAT1');
```

## Official Async CLI (CI/CD Supply-Chain Gate)

```bash
node bin/sbomforge.js status --url http://127.0.0.1:3940
node bin/sbomforge.js posture --url http://127.0.0.1:3940 --key $SBF_KEY
node bin/sbomforge.js release-gate PROD-001 --url http://127.0.0.1:3940 --key $SBF_KEY
node bin/sbomforge.js diff SBOM-0001 SBOM-0002 --url http://127.0.0.1:3940 --key $SBF_KEY
node bin/sbomforge.js export-notice SBOM-0002 --url http://127.0.0.1:3940 --key $SBF_KEY --out NOTICE.txt
```

---

## Architecture

- `src/security.js` — RBAC keys (`sb_adm_`/`sb_sec_`/`sb_leg_`/`sb_dev_`/`sb_aud_`/`sb_obs_`), `scrypt` PINs, HS256 `SBBP1` tokens + JTI revocation, Ed25519 certs (`SBAT1`/`SBVX1`/`SBLW1`/`SBCP1`), AES-256-GCM AAD vault, IPv4/IPv6 SSRF guard, SHA-256 audit chain
- `src/sbom-parser.js` — CycloneDX 1.5, SPDX 2.3 & npm lockfile parser, canonical SHA-256 digest, NTIA 7-element scorer, release diff engine, CycloneDX/SPDX/OpenVEX exporters
- `src/policy-engine.js` — Recursive-descent SPDX expression evaluator, distribution-aware copyleft rules, legal waiver matcher, EU CRA 24h KEV SLA calculator, CI/CD release gate
- `src/vault-engine.js` — Product/SBOM/Waiver/Vuln/VEX/Evidence/Portal state machines & key rotation
- `src/compliance-engine.js` — EU CRA / EO 14028 / OpenChain / SOC2 posture scorer, `SBCP1` certifier, 24h-cooldown governance sweep
- `src/exporters.js` — Raw UTF-8 BOM CSVs, `NOTICE.txt`, XSS-safe A4 EU CRA Dossier HTML, Prometheus metrics, Forensic JSON bundle
- `src/webhook-engine.js` — SSRF-guarded dual-secret HMAC-SHA256 webhook dispatcher & verifier
- `src/sse-hub.js` — Real-time SSE broadcast hub
- `src/store.js` — Atomic tmp-write + rename JSON store
- `src/seed.js` — Commercial demo dataset (AegisCloud Systems Inc.)
- `src/server.js` — Zero-dependency HTTP server, strict CSP, RBAC & Portal routes
- `public/` — 7-View Command Studio (`index.html`, `app.js`, `styles.css`), Zero-Leakage Buyer Portal (`portal.html`, `portal.js`), 1-Line Shadow-DOM Widget (`widget.js`)
- `sdk/index.js` — Official Zero-Dependency Node.js SDK + Express Middlewares
- `bin/sbomforge.js` — Official Async CLI
- `tests/sbomforge.test.js` — 30 end-to-end automated verification tests
