# ScopeGuard — Agency Change-Order, Scope Creep Protection & 1-Click Client Approval Portal

> **Stop losing 15–25% of agency gross margin to untracked Slack & email scope creep.**  
> Zero-dependency Node.js 18+ commercial SaaS & Self-Hosted Agency License (`$0–$5/mo` OpEx).

---

## Why Agencies Buy ScopeGuard

Digital agencies, dev shops, and consulting firms routinely absorb 10–30 hours of "quick client favors" per project because formal change orders feel slow and awkward. ScopeGuard turns scope boundaries into a **frictionless 60-second workflow**:

1. **SOW Baseline & Margin Protection Monitor**: Track baseline contract value, estimated hours, billable rates, **hidden internal blended cost rates**, explicit deliverables, and explicit exclusions. Real-time **Protected Margin vs. Eroded Margin** analytics prove exact dollar ROI to agency founders.
2. **Deterministic Scope Creep Triage Engine**: Paste a raw client Slack/email request -> ScopeGuard automatically checks it against your SOW deliverables & explicit exclusions (`OUT_OF_SCOPE_EXPLICIT_EXCLUSION`, `LIKELY_OUT_OF_SCOPE`, `BOUNDARY_REVIEW`, `IN_SCOPE`) and converts it into a Draft Change Order in **1 click**.
3. **Zero-Friction 1-Click Client Approval Portal (`/portal/:token`)**: Clients never create an account or remember a password. They open a cryptographically signed **HMAC-SHA256 magic link**, view clear Before/After budget & business-day delivery date impact, and click **Approve & E-Sign**, **Request Revision**, or **Decline**. Internal agency cost rates are **never leaked** to client views.
4. **Tamper-Evident E-Sign Certificates & SHA-256 Hash-Chained Audit Trail**: Every approval generates a verifiable SHA-256 **Approval Certificate** (`documentSnapshotHash` + `certificateHash` + signer identity + PO number + timestamp + IP) chained into an immutable ledger. Revising a Change Order automatically bumps the version and **invalidates old magic links (`410 TOKEN_SUPERSEDED`)**.
5. **Executive Exports & Signed Webhooks**: Print-ready legal **Change Order Addendum HTML** (Save as PDF), Excel-ready **UTF-8 BOM CSV** (with formula-injection neutralization), downloadable **Project Legal Audit Bundle JSON**, and **HMAC-SHA256 signed webhooks** for Slack, Zapier, HubSpot, Linear, or Stripe invoicing.

---

## Quickstart (Zero Dependencies — Node.js 18+)

```bash
cd products/03-scopeguard
npm start
```

Open the **Agency Command Console**:
- `http://127.0.0.1:4030` (pre-loaded with realistic agency SOWs, approved certificates, an active 1-click client portal link, and triaged scope requests)

Run the automated test suite:
```bash
npm test
```

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `4030` | HTTP server port |
| `HOST` | `127.0.0.1` | Bind host (`0.0.0.0` for Docker / VPS) |
| `SCOPEGUARD_API_KEY` | `""` (open local mode) | Protects all agency `/api/*` endpoints via `X-API-Key` or `Authorization: Bearer <key>`. Public client `/portal/:token` routes remain secured by HMAC-SHA256 magic links. |

---

## Architecture & Modules

```text
products/03-scopeguard/
├── package.json                # Zero external dependencies (Node >= 18 ESM)
├── src/
│   ├── scope-engine.js         # Business-day schedule cascade, CO financials, Margin & Risk Engine, Scope Triage
│   ├── crypto-portal.js        # HMAC-SHA256 magic-link tokens & SHA-256 Approval Certificates
│   ├── audit-ledger.js         # Tamper-evident SHA-256 hash-chained audit trail & verifier
│   ├── webhook-dispatcher.js   # Timing-safe HMAC-SHA256 webhook signer & resilient HTTP dispatcher
│   ├── exporters.js            # Printable Addendum HTML + Excel UTF-8 BOM CSV (formula-safe)
│   ├── seed.js                 # Cryptographically valid initial agency workspace seed
│   ├── store.js                # Atomic JSON persistence & workflow orchestrator
│   └── server.js               # Zero-dependency HTTP REST API & static UI server
├── sdk/
│   └── index.js                # Official ScopeGuardClient Node.js SDK + webhook signature verifier
├── public/
│   ├── index.html              # 6-View Agency Command Console UI
│   ├── styles.css              # Executive dark SaaS design system
│   ├── app.js                  # Agency Console frontend logic
│   ├── portal.html             # High-trust white-label 1-Click Client Approval Portal
│   └── portal.js               # Client portal rendering & 1-click sign-off logic
└── tests/
    └── scopeguard.test.js      # 10 automated unit, crypto, security, webhook & E2E HTTP tests
```

---

## Official Node.js SDK Usage

```js
import { ScopeGuardClient } from './sdk/index.js';

const client = new ScopeGuardClient({
  baseUrl: 'http://127.0.0.1:4030',
  apiKey: process.env.SCOPEGUARD_API_KEY
});

// 1. Triage a client Slack request against SOW boundaries
const req = await client.logScopeRequest({
  projectId: 'prj_meridian',
  title: 'Add German & Japanese localization',
  description: 'Client requested multi-language i18n pages.',
  estimatedHours: 24
});

// 2. Convert to Change Order & issue 1-click magic link
const co = await client.convertRequestToChangeOrder(req.id, { scheduleImpactDays: 4 });
const { portalPath } = await client.sendChangeOrder(co.id);
console.log('Send to client:', `https://approvals.youragency.com${portalPath}`);

// 3. Verify incoming ScopeGuard webhooks in your billing/Slack automation
const isValid = ScopeGuardClient.verifyWebhookSignature(
  rawBody,
  req.headers['x-scopeguard-signature'],
  process.env.WEBHOOK_SECRET
);
```

---

## REST API Summary

| Method | Endpoint | Auth | Purpose |
|---|---|---|---|
| `GET` | `/api/health` | Public | Health check + live SHA-256 chain status |
| `GET` | `/api/dashboard` | API Key | Executive KPIs, revenue protected, margin saved, at-risk projects |
| `GET` / `POST` | `/api/projects` | API Key | List or register project SOW baselines & exclusions |
| `GET` / `PATCH` | `/api/projects/:id` | API Key | Inspect project health or update SOW parameters |
| `GET` | `/api/projects/:id/audit-bundle` | API Key | Download verifiable JSON legal dispute bundle |
| `GET` / `POST` | `/api/requests` | API Key | Log & triage client requests against SOW exclusions |
| `POST` | `/api/requests/:id/convert` | API Key | 1-click convert triaged request into Draft Change Order |
| `GET` / `POST` | `/api/change-orders` | API Key | List or create itemized Change Orders |
| `POST` | `/api/change-orders/:id/send` | API Key | Issue signed HMAC-SHA256 1-click portal link & dispatch webhook |
| `POST` | `/api/change-orders/:id/revise` | API Key | Bump version & invalidate previous portal links |
| `GET` | `/api/change-orders/:id/document` | API Key | Render print-ready Change Order Addendum & Approval Certificate HTML |
| `GET` | `/api/portal/:token` | Magic Token | Client-safe Change Order view (no internal agency cost rates) |
| `POST` | `/api/portal/:token/respond` | Magic Token | 1-click `approve`, `request_revision`, or `decline` |
| `GET` | `/api/audit` & `/api/audit/verify` | API Key | Inspect & verify full SHA-256 hash chain + certificates |
| `GET` | `/api/reports/export.csv` | API Key | Download Excel-compatible UTF-8 BOM revenue report |

---

## Commercial Packaging & Monetization Playbook

- **Starter SaaS ($29/mo):** Up to 5 active projects, unlimited change orders, 1-click client portal, printable addenda.
- **Agency Pro SaaS ($79/mo):** Unlimited projects, white-label branding, Margin Protection analytics, HMAC webhooks (Slack/Stripe/Linear), SHA-256 legal audit bundles.
- **Self-Hosted Agency License ($199 one-time):** Full source code + single-container Node.js deployment for agencies requiring on-premise data residency (OpEx ~$0–$5/mo on any VPS/Fly.io/Railway).
- **ROI Anchor:** Recovering a single 10-hour scope creep request ($1,500–$1,850) pays for **2+ years of ScopeGuard Pro**.
