# AuditLedger — Self-Hosted B2B SaaS Audit Log-as-a-Service, Merkle Proofs, SIEM Streamer & Embeddable Tenant Portal

> **Zero-Dependency Node.js 18+ Commercial Product** | **$0–$5/mo Operating Cost**  
> Unblock SOC2 Type II, ISO 27001, HIPAA, and Enterprise Security Questionnaires in minutes — without paying $125–$500+/mo to WorkOS Audit Logs, Retraced, or Pangea.

---

## Commercial Positioning & Monetization

| Tier | Suggested Price | Target Buyer | Included Capabilities |
|---|---|---|---|
| **Growth SaaS** | **$49 / month** | B2B SaaS startups closing first enterprise deals | Up to 25 tenants, SHA-256 tamper-evident hash chains, before/after state diffs, automatic PII scrubbing, embeddable customer portal |
| **Enterprise SaaS** | **$199 / month** | Scaling B2B SaaS & fintech teams | Unlimited tenants, RFC 6962 Merkle checkpoints & inclusion proofs, Legal Holds & retention sweeps, real-time SIEM streaming (CEF/Datadog/Slack/JSON), A4 SOC2 evidence reports |
| **Self-Hosted Pro License** | **$279 one-time** | Privacy-first B2B SaaS, regulated healthcare/fintech, agencies | Full single-container self-hosted deployment, white-label customer portal, unlimited tenants & events, Prometheus `/metrics`, SDK + CLI |

**Operating Cost (OpEx):** `~$0–$5/mo` (single Node.js 18+ process, zero npm dependencies, atomic JSON persistence, <40 MB RAM).

---

## Key Capabilities

1. **Multi-Tenant SHA-256 Hash Chain + RFC 6962 Merkle Tree Proofs (`src/merkle-chain.js`)**:
   - Every tenant has an isolated cryptographic hash chain (`prevHash` → `entryHash`).
   - Anchor **Merkle Root Checkpoints** on demand and generate standalone **Inclusion Proofs** (`GET /api/events/:id/proof`) so enterprise auditors can cryptographically verify any single event without exposing other records.
2. **Automatic Recursive Before/After Diff Engine (`src/diff-engine.js`)**:
   - Pass `before` and `after` JSON snapshots and AuditLedger automatically computes nested `added`, `removed`, and `changed` field paths.
3. **Zero-ReDoS PII & Secret Redaction Engine (`src/pii-redactor.js`)**:
   - Scrubs passwords, API keys, JWTs, AWS keys, Stripe keys, SSNs, and Luhn-validated credit cards **before** persistence and hashing.
   - Configurable global & per-tenant custom rules (`mask`, `hash`, `drop`) with a `redactedFields` audit trail and live dry-run preview sandbox.
4. **Zero-Leakage Embeddable Customer Audit Portal (`/portal`, `/api/portal/*`)**:
   - Issue short-lived **HMAC-SHA256 signed portal session tokens (`al_pt_...`)** bound strictly to a single `tenantId`.
   - Embed via `<iframe>` or direct magic link so your enterprise customers can search their own audit trail, inspect diffs, verify Merkle inclusion proofs, and self-serve CSV/NDJSON/CEF exports with **zero cross-tenant leakage**.
5. **Retention Policies & Immutable Legal Holds (`src/retention-engine.js`)**:
   - Per-tenant retention windows (`30d`–`10y`), dry-run & live purge sweeps, and immutable Legal Holds (tenant, target, or actor scope) that strictly block purging while keeping post-purge chain suffixes cryptographically verifiable via a `retention.purged` tombstone.
6. **Real-Time SIEM Streaming (`src/siem-streamer.js`)**:
   - SSRF-guarded outbound streaming with **HMAC-SHA256 signatures (`X-AuditLedger-Signature`)** and **Dual-Secret Zero-Downtime Rotation**.
   - Native formatters for **JSON**, **CEF** (Splunk / Microsoft Sentinel / ArcSight), **Datadog Logs**, and **Slack**.
7. **Enterprise Observability, SDK & CLI**:
   - 7-View **Security Operations Studio UI** (`/`) with real-time **SSE live stream** (`/api/stream`).
   - **Scoped API Tokens (`al_tok_...`)** with least-privilege RBAC (`ingest`, `read`, `export`, `manage`, `admin`) and optional single-tenant pinning.
   - **Prometheus `/metrics`**, **Formula-Safe UTF-8 BOM CSV**, **NDJSON/CEF**, **Printable A4 SOC2 Type II Evidence Report HTML**, and **Forensic Proof Bundle JSON**.
   - Official **Node.js SDK + Express Auto-Audit Middleware** (`sdk/index.js`) and **CLI** (`bin/auditledger.js`).

---

## Quick Start

```bash
# Start AuditLedger Operations Studio & API (default port 4100)
node products/10-auditledger/src/server.js

# Run full automated test suite
node --test products/10-auditledger/tests/auditledger.test.js
```

Default local endpoints & credentials:
- **Security Operations Studio UI:** `http://127.0.0.1:4100/`
- **Embeddable Customer Portal:** `http://127.0.0.1:4100/portal?token=<signed_token>`
- **Prometheus Metrics:** `http://127.0.0.1:4100/metrics`
- **Default Dev Admin Key:** `al_admin_dev_key_2026` (override via `AUDITLEDGER_API_KEY`)

---

## Integration Examples

### 1. Official Node.js SDK + Express Auto-Audit Middleware (`sdk/index.js`)
```js
import { AuditLedgerClient, expressAuditMiddleware, verifyMerkleInclusionProof } from './sdk/index.js';

const audit = new AuditLedgerClient({
  baseUrl: 'http://127.0.0.1:4100',
  apiKey: process.env.AUDITLEDGER_API_KEY,
  defaultTenantId: 'acme-fintech'
});

// Log a structured mutation (PII scrubbed & diffed automatically)
const { event } = await audit.log({
  action: 'member.role_updated',
  severity: 'high',
  actor: { id: 'usr_01', email: 'elena@acme.io' },
  target: { type: 'user', id: 'usr_14' },
  before: { role: 'developer', mfa: false },
  after: { role: 'billing_admin', mfa: true }
});

// Generate a signed white-label Customer Audit Portal session URL
const session = await audit.createPortalSession('acme-fintech', { ttlSec: 3600 });

// Auto-audit every mutating HTTP request in Express
app.use(expressAuditMiddleware(audit));
```

### 2. Official CLI (`bin/auditledger.js`)
```bash
node products/10-auditledger/bin/auditledger.js log --tenant acme-fintech --action sso.rotated --severity high
node products/10-auditledger/bin/auditledger.js verify --tenant acme-fintech
node products/10-auditledger/bin/auditledger.js proof evt_xxxxxxxxxxxx
node products/10-auditledger/bin/auditledger.js portal-link --tenant acme-fintech
```

---

## Architecture

```text
products/10-auditledger/
├── bin/auditledger.js       # Zero-dependency CLI (log, verify, proof, portal-link, status)
├── sdk/index.js             # Official Node.js SDK + expressAuditMiddleware + standalone proof verifiers
├── public/
│   ├── index.html           # 7-View Security Operations Studio UI
│   ├── app.js               # Live SSE client, Diff viewer, PII sandbox, Portal launcher, SIEM/RBAC console
│   ├── styles.css           # Dark Enterprise Security glassmorphic design system
│   ├── portal.html          # White-label Embeddable Customer Audit Portal
│   └── portal.js            # Strict single-tenant portal renderer & Merkle proof inspector
├── src/
│   ├── merkle-chain.js      # SHA-256 chain + RFC 6962 domain-separated Merkle tree & inclusion proofs
│   ├── pii-redactor.js      # Zero-ReDoS secret/PII scrubber (mask, hash, drop, Luhn cards, JWT/AWS/Stripe)
│   ├── diff-engine.js       # Recursive deterministic before/after field mutation diff engine
│   ├── siem-streamer.js     # SSRF-guarded HMAC-SHA256 SIEM streamer (JSON, CEF, Datadog, Slack)
│   ├── retention-engine.js  # Retention purge sweep + immutable Legal Hold protection
│   ├── security.js          # Timing-safe auth, scoped RBAC tokens, signed portal tokens, SSRF guard
│   ├── exporters.js         # Prometheus /metrics, BOM CSV, NDJSON/CEF, A4 SOC2 HTML, Forensic JSON
│   ├── sse-hub.js           # Tenant-scoped Server-Sent Events hub
│   ├── store.js             # Atomic disk-persisted multi-tenant ledger store
│   ├── seed.js              # Realistic 3-tenant enterprise compliance dataset
│   └── server.js            # Zero-dependency HTTP API & static portal server
└── tests/auditledger.test.js # 15-test comprehensive crypto + HTTP + Portal + SIEM + SDK + CLI suite
```
