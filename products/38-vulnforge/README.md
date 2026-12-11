# VulnForge

> **Self-Hosted Vulnerability Remediation SLA Tracker, Pentest Finding Triage Studio, CVSS/EPSS Risk Prioritization & SOC2 CC7.1 / PCI-DSS 4.0 Evidence Vault**

Replace **$12,000–$35,000/yr** PlexTrac, DefectDojo Enterprise, Cobalt, and Drata Vulnerability Management contracts with a **zero-dependency Node.js 18+** single-container AppSec & pentest remediation platform running at **$0–$5/mo OpEx**.

---

## Commercial Positioning & Pricing

- **Target Buyers**: B2B SaaS Security & Engineering teams (SOC2 CC7.1, ISO 27001 A.8.8, PCI-DSS 4.0 Req. 6.3/11.3, FedRAMP RA-5), Fintechs, and AppSec/Pentest Consultancies.
- **Recommended Pricing**:
  - **Managed Flat SaaS**: **$49–$149/mo** (unlimited assets, findings & pentest seats — zero per-developer tax)
  - **Self-Hosted Pro License**: **$269 one-time** (air-gapped single container, offline Ed25519 JWKS verification, full source)
- **Operating Cost**: **$0–$5/mo** (zero external npm dependencies, zero database cluster required, atomic JSON persistence).

---

## Key Capabilities

1. **FIRST.org CVSS v3.1 + EPSS + CISA KEV Composite Risk Engine (`src/risk-engine.js`)**
   - Exact FIRST.org CVSS v3.1 vector parser & `Roundup` Base Score calculator (verified against canonical RCE `9.8`, Log4Shell `10.0`, Stored XSS `5.4` vectors).
   - Combines CVSS v3.1, EPSS exploit probability, **CISA KEV** active-exploitation flags, asset internet exposure (`internet_facing`/`internal_prod`/`staging`/`dev`), and asset business criticality (`tier_0_crown_jewel`–`tier_3_low`) into a 0–100 Composite Risk Score and `P0_IMMEDIATE`–`P3_BACKLOG` triage priority.
   - Configurable tiered Remediation SLA policy (default: KEV Critical **3d**, Critical **7d**, High **30d**, Medium **90d**, Low **180d**) with real-time `ON_TRACK`/`AT_RISK`/`BREACHED`/`PAUSED_WAIVED`/`MET`/`MET_LATE` status and MTTR tracking.

2. **OASIS SARIF 2.1.0 Scanner Ingest & Regression Reopening (`src/sarif-engine.js`)**
   - Ingests real SARIF 2.1.0 reports (Semgrep, CodeQL, Trivy, Snyk, GitHub Advanced Security), extracting `CWE-*`/`CVE-*` tags, `security-severity`, artifact URIs, and line numbers.
   - Deterministic SHA-256 deduplication fingerprints prevent scanner alert fatigue (`occurrenceCount++`) and **automatically reopen `verified_fixed` regressions** (`regressionCount++` + `finding.regression_reopened` webhook).

3. **Strict Dual-Control Retest Verification & Native Ed25519 Certificates (`src/finding-engine.js`)**
   - Hard SOC2 CC7.1 / PCI-DSS Segregation of Duties: engineers who submit a fix (`fixedBy`) **cannot self-verify their own retest** (`409 SELF_VERIFICATION_FORBIDDEN`), nor bypass retesting via triage (`409 RETEST_VERIFICATION_REQUIRED`).
   - Passing an independent retest mints a native **Ed25519 `VFRR1` Retest Verification Certificate** verifiable completely offline via `/.well-known/jwks.json`.
   - Time-boxed Risk Acceptance / Waiver ledger enforces severity max-duration caps, CISA KEV executive override confirmation (`409 KEV_OVERRIDE_CONFIRMATION_REQUIRED`), strict dual-control approval (`409 SELF_APPROVAL_FORBIDDEN`), and mints **Ed25519 `VFRA1` Risk-Acceptance Certificates** with zero-downtime dual-key JWKS rotation.

4. **AES-256-GCM AAD-Bound Pentest PoC Vault + Zero-Downtime KEK Rotation**
   - Sensitive exploit scripts and HTTP reproduction PoCs are encrypted at rest with per-item AAD context binding (`vulnforge:poc:<id>:<findingId>`).
   - One-click `POST /api/vault/rotate-key` re-wraps all vault envelopes under a newly generated 256-bit KEK with zero downtime.

5. **Zero-Leakage PIN-Gated External Pentester Portal (`VFPP1`)**
   - Collaborate safely with third-party pentest firms via signed `VFPP1` portal links + salted `scrypt` PINs.
   - Strictly scoped to the engagement's assets; **zero org API keys, zero `internalNotes`, and zero cross-engagement data** are ever exposed, with instant JTI session revocation (`401 TOKEN_REVOKED`).

6. **CI/CD Security Release Gate, CLI, SDK, Exports & 7-View Studio**
   - Per-asset CI/CD release gate (`GET /api/assets/:id/security-gate`, CLI `security-gate` returning exit code `0` or `2`, Express `requireAssetSecurityGate` middleware returning `503`).
   - 7-View AppSec Command Studio (`public/index.html`) with strict CSP (`script-src 'self'; style-src 'self'`, zero inline handlers), 1-line Shadow-DOM Embeddable Security Posture Badge (`/widget/:slug.js`), SSRF-guarded dual-secret HMAC-SHA256 webhooks, Live SSE (`/api/stream`), Formula-Safe Raw UTF-8 BOM CSVs (5 kinds), XSS-Safe Printable A4 SOC2 CC7.1 / PCI-DSS Evidence Pack HTML, Prometheus `/metrics`, Forensic Compliance Bundle JSON, and Tamper-Evident SHA-256 Audit Chain.

---

## Quick Start

```bash
# Start VulnForge Studio & API (default http://127.0.0.1:3838)
node products/38-vulnforge/src/server.js

# Run the 30-test automated verification suite
node --test products/38-vulnforge/tests/vulnforge.test.js
```

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `3838` | HTTP server port |
| `HOST` | `127.0.0.1` | Bind host |
| `VULNFORGE_DATA_FILE` | `data/vulnforge-state.json` | Atomic JSON persistence file |
| `VULNFORGE_DISABLE_DEMO_BOOTSTRAP` | `0` | Set to `1` in production to disable `/api/bootstrap-demo` |
| `VULNFORGE_ALLOW_LOOPBACK_WEBHOOKS` | `0` | Set to `1` only for local dev/testing webhook sinks |

---

## Official SDK & CLI Examples

### Node.js SDK (`sdk/index.js`)

```js
const {
  VulnForgeClient,
  verifyRetestCertificateOffline,
  requireAssetSecurityGate,
  vulnForgeWebhookMiddleware
} = require('./sdk');

const client = new VulnForgeClient({
  baseUrl: 'http://127.0.0.1:3838',
  apiKey: process.env.VULNFORGE_API_KEY
});

// CI/CD or runtime security gate middleware
app.use('/deploy', requireAssetSecurityGate(client, { assetId: 'ast_payment_core', maxCritical: 0 }));

// Verify Ed25519 VFRR1 retest proof completely offline
const jwks = await client.getJwks();
const proof = verifyRetestCertificateOffline(retestCertString, jwks);
```

### CLI (`bin/vulnforge.js`)

```bash
# Block CI/CD pipeline (exit 2) if asset has open KEV, Critical, or SLA-breached findings
node bin/vulnforge.js security-gate --asset ast_payment_core --key "$VULNFORGE_API_KEY"

# Ingest SARIF 2.1.0 scan results idempotently
node bin/vulnforge.js ingest-sarif --asset ast_payment_core --file trivy.sarif --key "$VULNFORGE_API_KEY"

# Verify an Ed25519 VFRR1 / VFRA1 / VFPS1 certificate offline
node bin/vulnforge.js verify-cert --cert "$CERT_JWS" --typ VFRR1

# Verify SHA-256 tamper-evident audit chain
node bin/vulnforge.js audit-verify --key "$VULNFORGE_API_KEY"
```

---

## Verification Evidence

- **Automated Test Suite**: `node --test products/38-vulnforge/tests/vulnforge.test.js` — **30/30 PASS** (0 fail, exit 0)
- **Syntax Checks**: `node --check` passed (exit 0) across `src/server.js`, `public/app.js`, `public/portal.js`, `public/widget.js`, `sdk/index.js`, and `bin/vulnforge.js`
- **Security & Parity**: 100% UI-to-API route parity, strict CSP hygiene (zero inline handlers or inline styles), raw UTF-8 BOM (`0xEF 0xBB 0xBF`) + formula-injection neutralization verified, zero secret leakage in Forensic Bundle & External Pentester Portal.
