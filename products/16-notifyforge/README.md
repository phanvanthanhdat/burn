# NotifyForge

**Self-Hosted Multi-Channel Notification Orchestrator, Digest Batching, Template Studio, Preference Portal & Delivery Analytics**

> Zero external npm dependencies (pure Node.js 18+). Single-container deployment ($0–$5/mo OpEx). Replace Knock, Novu Cloud, and Courier's $150–$600+/mo usage bills with a self-hosted notification engine you own completely.

---

## Why Teams Buy NotifyForge

| Capability | Knock / Novu Cloud / Courier | NotifyForge |
|---|---|---|
| **Pricing** | $150–$600+/mo + per-notification overages | **$39–$149/mo Flat SaaS** or **$249 Self-Hosted Pro** (unlimited notifications) |
| **Deployment** | Cloud SaaS lock-in + vendor data residency risk | Single zero-dependency Node.js 18+ container, atomic local disk persistence |
| **Template Studio** | Proprietary editors | **Zero-Eval `{{var}}` Template Engine** with filters, loops, conditionals, prototype-pollution protection, XSS sanitization, multi-locale fallback & immutable draft/publish versioning |
| **Orchestration** | Paid tiers for batching & delays | Multi-channel fan-out (`in_app`, `email`, `slack`, `discord`, `webhook`, `sms`), **configurable time-window digest batching** (`maxBatchSize` auto-flush + manual flush), delayed scheduling with `cancellationKey`, workflow throttling & idempotency deduplication |
| **User Preferences & Quiet Hours** | Complex custom DIY plumbing | Per-subscriber channel overrides, **overnight IANA timezone Quiet Hours** with automatic deferral/release, critical bypass, **RFC 8058 One-Click Unsubscribe**, and a **Zero-Leakage HMAC-Signed Preference & Inbox Portal** (`/portal?token=...`) |
| **Provider Reliability** | Limited failover controls | **Priority Provider Failover**, circuit breakers, exponential backoff retries, **Dead-Letter Queue (DLQ)** with dry-run & bulk replay, AES-256-GCM AAD encrypted credentials & SSRF guard |
| **Real-Time & Governance** | Enterprise add-ons | Live **SSE In-App Inbox streaming** (`/api/stream`), dual-secret HMAC-SHA256 webhook signing, scoped RBAC tokens (`nf_adm_`/`nf_trg_`/`nf_sub_`/`nf_obs_`), **SHA-256 tamper-evident audit chain**, Prometheus `/metrics`, formula-safe UTF-8 BOM CSV, A4 HTML Report & Forensic JSON |

---

## Quick Start (30 Seconds)

```bash
cd products/16-notifyforge
node src/server.js
```

Open **http://127.0.0.1:4016** in your browser.
Default Demo Master Admin Key: `nf_adm_demo_master_key_2026` (override via `NOTIFYFORGE_ADMIN_KEY`).

Run the full automated verification suite (22 tests):

```bash
node --test tests/notifyforge.test.js
```

---

## Core Architecture

- `src/template-engine.js` — Zero-eval `{{var}}` template compiler & renderer with safe pipes (`upper`, `lower`, `currency`, `date`, `truncate`, `default`, etc.), `{{#each}}` / `{{#if}}`, prototype-chain blocking, HTML XSS escaping, multi-locale fallback, and draft/published template versioning.
- `src/preference-engine.js` — Per-subscriber topic/channel preference evaluator, overnight IANA timezone Quiet Hours calculator & next-release window solver, RFC 8058 safe GET + mutating POST one-click unsubscribe, and zero-leakage signed Preference & Inbox Portal tokens with instant revocation.
- `src/digest-engine.js` — Time-window and `maxBatchSize` digest accumulator grouping events by `subscriberId + workflowKey + digestKey` with automatic and manual flush.
- `src/delivery-engine.js` — Multi-channel dispatcher (`in_app`, `email`, `slack`, `discord`, `webhook`, `sms`), priority provider failover, circuit breaker state machine, dual-secret HMAC-SHA256 webhook signing, and exponential backoff retry/DLQ management.
- `src/orchestrator.js` — Central workflow trigger pipeline: idempotency deduplication, rate throttling, delay scheduling & cancellation (`cancellationKey`), quiet-hours deferral & scheduler tick release, digest aggregation, DLQ dry-run/bulk replay, and delivery analytics.
- `src/security.js` — AES-256-GCM secret envelope with AAD integrity binding, SSRF Cloud Metadata / Private RFC1918 IP Guard, scoped RBAC API tokens (`nf_adm_`, `nf_trg_`, `nf_sub_`, `nf_obs_`) with tenant/workflow/subscriber isolation, dual-secret HMAC-SHA256 verification, and SHA-256 tamper-evident audit ledger.
- `src/sse-hub.js` — Real-time Server-Sent Events (`/api/stream`) for live Operations Studio updates and subscriber-scoped in-app inbox pushes.
- `src/exporters.js` — Formula-injection-neutralized raw UTF-8 BOM (`0xEF 0xBB 0xBF`) CSV, XSS-safe Printable A4 Executive Delivery Report HTML, Prometheus `/metrics`, and Forensic Audit Bundle JSON.
- `sdk/index.js` — Official Zero-Dependency Node.js SDK (`NotifyForgeClient`, `notifyForgeMiddleware`, `webhookVerifierMiddleware`, `verifyWebhookSignature`).
- `bin/notifyforge.js` — Official CLI (`serve`, `health`, `analytics`, `trigger`, `cancel`, `workflows`, `digests`, `dlq-replay`, `audit-verify`).

---

## Official SDK Usage

```js
import {
  NotifyForgeClient,
  notifyForgeMiddleware,
  webhookVerifierMiddleware
} from './sdk/index.js';

const notify = new NotifyForgeClient({
  baseUrl: 'http://127.0.0.1:4016',
  apiKey: process.env.NOTIFYFORGE_KEY
});

// Trigger multi-channel workflow with idempotency & cancellation support
await notify.trigger({
  workflowKey: 'invoice_overdue',
  subscriberId: 'sub_acme_cfo',
  idempotencyKey: 'inv_2026_099_reminder_1',
  cancellationKey: 'inv_2026_099',
  payload: {
    invoiceNumber: 'INV-2026-099',
    amount: 2450,
    dueDate: '2026-12-15'
  }
});

// Cancel delayed reminder once invoice is paid
await notify.cancel('inv_2026_099');

// Generate zero-leakage signed Preference & Inbox Portal link for a user
const { portalUrl } = await notify.createPortalLink('sub_acme_cfo', 86400 * 7);

// Express middleware: attaches req.notify(workflowKey, subscriberId, payload)
app.use(notifyForgeMiddleware(notify, { defaultTenantId: 'acme' }));

// Verify outbound NotifyForge HMAC-SHA256 webhooks with dual-secret rotation
app.post('/webhooks/notifyforge', webhookVerifierMiddleware({
  secrets: [process.env.NF_WEBHOOK_SECRET_PRIMARY, process.env.NF_WEBHOOK_SECRET_SECONDARY]
}), (req, res) => {
  res.json({ ok: true });
});
```

---

## Commercial Licensing & Deployment

- **Self-Hosted Pro License ($249 one-time):** Unlimited notifications, workflows, subscribers, providers, locales, and team seats inside your own VPC/Docker/Kubernetes infrastructure.
- **Flat Team Managed SaaS ($39–$149/mo):** Predictable flat pricing with zero surprise per-notification overages.
- **Environment Variables:**
  - `PORT` / `NOTIFYFORGE_PORT` (default `4016`)
  - `HOST` (default `127.0.0.1`)
  - `NOTIFYFORGE_ADMIN_KEY` (master admin API key)
  - `NOTIFYFORGE_MASTER_SECRET` (AES-256-GCM encryption KEK for provider secrets)
  - `NOTIFYFORGE_SIGNING_SECRET` (HMAC secret for signed portal links & RFC 8058 unsubscribe tokens)
  - `NOTIFYFORGE_ALLOW_PRIVATE_URLS` (`false` by default — SSRF guard blocks private/metadata IPs)
