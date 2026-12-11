# TrustForge — Self-Hosted B2B Security Trust Center, SOC 2 / ISO 27001 Evidence Vault & Questionnaire Auto-Filler

> **Replace SafeBase ($15k–$30k/yr), Vanta Trust Center & Conveyor ($12k+/yr)** with a zero-dependency, single-container Node.js 18+ Security Trust Center that runs for **$0–$5/mo OpEx**.

## Commercial Positioning & Monetization

| Tier | Pricing | Target Buyer |
|---|---|---|
| **Managed Cloud Flat** | **$49–$149/mo** (no per-seat or per-NDA tax) | B2B SaaS Startups & Scale-Ups closing Enterprise InfoSec reviews |
| **Self-Hosted Pro License** | **$279 one-time** | Security-conscious SaaS vendors, Dev-Tool Companies, Fintechs & Agencies |

---

## Core Enterprise Capabilities

1. **Compliance Frameworks & Live Security Control Matrix**
   - Manage SOC 2 Type II, ISO/IEC 27001:2022, GDPR, HIPAA, PCI-DSS, and custom frameworks.
   - Map live security controls to framework criteria (`CC6.1`, `A.8.24`), track evidence freshness (`fresh` / `due_soon` / `stale`), compute deterministic 0–100 security posture scores, and trigger automated webhook alerts via `/api/compliance/sweep`.
2. **AES-256-GCM Encrypted Evidence Vault & Dynamic Forensic Watermarking**
   - Encrypt SOC 2 reports, penetration tests, and architecture documents at rest using AES-256-GCM with AAD binding (`workspaceId:docId:version`) and zero-downtime vault key rotation (`POST /api/vault/rotate-key`).
   - Automatically stamp every confidential download with a deterministic recipient forensic watermark (`WM-XXXXXXXXXXXX` + `X-TrustForge-Watermark` header) and log recipient download telemetry.
3. **Clickwrap NDA-Gated Document Room & Native Ed25519 Receipts (`TFN1`)**
   - Versioned clickwrap NDAs with automatic domain allowlist auto-approval, free-email manual-review routing, competitor domain blocklists, and restricted-tier Security Officer approval queues.
   - Every accepted NDA issues a cryptographically signed **Ed25519 `TFN1` receipt** verifiable offline via `/.well-known/trustforge-keys.json` JWKS + zero-downtime dual-key rotation.
   - Instant buyer access revocation (`401 TOKEN_REVOKED`) via JTI revocation list + optional salted `scrypt` PIN gates.
4. **Pure-JS BM25 Security Questionnaire Answer Bank & CSV Auto-Filler**
   - Curated SIG Lite / CAIQ v4 / VSA Answer Bank with synonym expansion, stemming, bigram matching, and calibrated confidence tiers (`high` / `medium` / `needs_review`).
   - Import buyer RFC 4180 CSV or JSON questionnaires, auto-fill in milliseconds, review/approve answers, track InfoSec hours saved, and export formula-safe UTF-8 BOM CSV or Buyer-Safe JSON.
5. **GDPR Art. 28 Subprocessor Registry & 30-Day Advance Notice Engine**
   - Publish active/upcoming subprocessors with hosting regions and transfer mechanisms (EU SCC, DPF).
   - Public update subscriptions with signed `TFU1` RFC 8058 1-click unsubscribe tokens and zero subscriber email leakage on the public portal.
6. **Zero-Leakage Public & Buyer Trust Portal + 1-Line Shadow-DOM Trust Badge**
   - Strictly strips internal remediation notes, internal sales/ARR deal values, private classification notes, and subscriber emails from all `/api/portal/*` responses.
   - Embeddable 1-line `<script src="/widget/cloudpulse.js" async></script>` Shadow-DOM live compliance badge.
7. **Enterprise Security & Compliance Ops**
   - Scoped workspace-pinned RBAC API keys (`tfg_adm_`, `tfg_sec_`, `tfg_pub_`, `tfg_obs_`).
   - SSRF Guard blocking private IPv4/IPv6, IPv4-mapped IPv6, and cloud metadata endpoints (`169.254.169.254`).
   - Dual-secret HMAC-SHA256 webhooks (JSON / Slack / Discord) with 24h rotation grace and 1-click replay.
   - Tamper-evident SHA-256 hash-chained audit ledger, XSS-safe printable A4 Security Posture Packs (Executive & Buyer-Safe), formula-safe UTF-8 BOM CSVs, Prometheus `/metrics`, and Forensic Compliance Bundles.

---

## Quickstart (Zero Dependencies, Node.js 18+)

```bash
cd products/28-trustforge
node src/server.js
```

- **Security Trust Command Studio**: `http://127.0.0.1:3028/`
- **Public & NDA-Gated Buyer Portal**: `http://127.0.0.1:3028/portal?slug=cloudpulse`
- **Ed25519 JWKS Discovery**: `http://127.0.0.1:3028/.well-known/trustforge-keys.json`
- **Prometheus Metrics**: `http://127.0.0.1:3028/metrics`

### Run Automated Verification Suite

```bash
node --test tests/trustforge.test.js
```

---

## Official Node.js SDK & Offline Verifier

```js
const {
  TrustForgeClient,
  verifyNdaReceiptOffline,
  webhookVerifierMiddleware,
  trustForgeBadgeMiddleware
} = require('./sdk');

const client = new TrustForgeClient({
  baseUrl: 'http://127.0.0.1:3028',
  apiKey: 'tfg_adm_demo_master_key_2026_trustforge'
});

const overview = await client.getOverview();
const jwks = await client.getJwks();
const verified = verifyNdaReceiptOffline(receiptString, jwks);
```

## Official CLI

```bash
node bin/trustforge.js overview
node bin/trustforge.js controls
node bin/trustforge.js search-bank "AES encryption at rest and TLS"
node bin/trustforge.js verify-audit
node bin/trustforge.js export-csv controls --out controls.csv
```
