# IncidentDock

**Self-Hosted On-Call Rotation, Multi-Tier Escalation Policy Engine, Alert Deduplication & Postmortem SLA Studio**

> Zero external npm dependencies (pure Node.js 18+). Single-container deployment ($0–$5/mo OpEx). Eliminate PagerDuty's $21–$41/seat/month tax and migrate smoothly off Opsgenie before its April 2027 sunset.

---

## Why Teams Buy IncidentDock

| Capability | PagerDuty / Opsgenie | IncidentDock |
|---|---|---|
| **Pricing** | $21–$41 per user / month | **$29–$99/mo Flat Team SaaS** or **$229 Self-Hosted Pro** (unlimited seats) |
| **Deployment** | Cloud-only SaaS lock-in | Single zero-dependency Node.js 18+ container, atomic local disk store |
| **On-Call Engine** | Weekly/daily + overrides | Multi-layer IANA timezone rotations, business-hour restrictions, shift overrides & **RFC 5545 `.ics` Calendar Feeds** |
| **Alert Noise Compression** | Enterprise add-on | Built-in SHA-256 fingerprinting, Prometheus Alertmanager v4 batch ingest, auto-resolve, maintenance suppression & **Zero-Eval Routing AST** |
| **Escalation & Snooze** | Standard timers | Multi-tier policies with repeat cycles, live schedule target resolution & auto-reopening snooze timers |
| **Responder Portal** | Seat required | **Zero-Leakage HMAC-Signed Responder Portal** (`/portal?token=...`) for 1-click Ack / Snooze / Resolve / Notes |
| **Postmortems & Audit** | Higher tier required | 1-click Blameless Postmortem generator, action items, Markdown + A4 Print HTML, **SHA-256 tamper-evident audit chain**, Prometheus `/metrics` & formula-safe BOM CSV |

---

## Quick Start (30 Seconds)

```bash
cd products/15-incidentdock
node src/server.js
```

Open **http://127.0.0.1:4015** in your browser.
Default Demo Master Admin Key: `id_adm_demo_master_key_2026` (override via `INCIDENTDOCK_ADMIN_KEY`).

Run the full automated verification suite (21 tests):

```bash
node --test tests/incidentdock.test.js
```

---

## Core Architecture

- `src/schedule-engine.js` — Native IANA timezone (`Intl.DateTimeFormat`) multi-layer on-call solver (`weekly`, `daily`, `custom_hours`), restriction windows, shift overrides, timeline segment builder, and RFC 5545 `.ics` exporter.
- `src/dedup-router.js` — Native Events API + Prometheus Alertmanager v4 normalizer, deterministic SHA-256 alert fingerprinting, deduplication with severity auto-upgrade, auto-resolution, maintenance window suppression, and priority-ordered Zero-Eval Routing Rules AST.
- `src/escalation-engine.js` — Multi-tier escalation timer & repeat-loop state machine, snooze auto-reopen, per-severity Ack/Resolve SLA breach tracking, MTTA/MTTR analytics, Noise Reduction %, and Responder Burnout / Off-Hours Fairness scoring.
- `src/postmortem-engine.js` — 1-click blameless postmortem generator from chronological incident timelines, action item workflow, publish gate, Markdown export, and XSS-safe Printable A4 HTML report.
- `src/security.js` — Scoped RBAC API tokens (`id_adm_`, `id_ing_`, `id_rsp_`, `id_obs_`) with service allowlists, SSRF Cloud Metadata / Private IP Guard, dual-secret HMAC-SHA256 webhook signing & timing-safe verification, signed zero-leakage Responder Portal tokens, and SHA-256 hash-chained audit ledger.
- `src/webhook-engine.js` — Outbound Slack Block Kit, Discord Embed, and signed JSON webhook dispatcher with delivery log.
- `src/sse-hub.js` — Real-time Server-Sent Events (`/api/stream`) live command-center streaming.
- `src/exporters.js` — Formula-injection-neutralized UTF-8 BOM (`0xEF 0xBB 0xBF`) CSV, XSS-safe Printable A4 Executive SLA HTML Report, Prometheus `/metrics`, and Forensic Audit Bundle JSON.
- `sdk/index.js` — Official Zero-Dependency Node.js SDK (`IncidentDockClient`, `withIncidentGuard`, `incidentDockErrorMiddleware`, `webhookVerifierMiddleware`).
- `bin/incidentdock.js` — Official CLI (`serve`, `health`, `who-is-oncall`, `incidents`, `trigger`, `ack`, `resolve`, `postmortem`).

---

## Prometheus Alertmanager Integration

Add IncidentDock to your `alertmanager.yml` with a least-privilege `id_ing_` ingest token:

```yaml
receivers:
  - name: 'incidentdock'
    webhook_configs:
      - url: 'https://incidentdock.yourcompany.com/api/ingest/alertmanager'
        http_config:
          authorization:
            type: Bearer
            credentials: 'id_ing_YOUR_SCOPED_INGEST_TOKEN'
```

---

## Official SDK Usage

```js
import {
  IncidentDockClient,
  withIncidentGuard,
  incidentDockErrorMiddleware,
  verifyWebhookSignature
} from './sdk/index.js';

const dock = new IncidentDockClient({
  baseUrl: 'http://127.0.0.1:4015',
  apiKey: process.env.INCIDENTDOCK_API_KEY
});

// Trigger (or auto-deduplicate) an alert
await dock.trigger({
  serviceId: 'svc_checkout',
  severity: 'P1',
  title: 'Stripe webhook latency > 5s',
  dedupKey: 'stripe_webhook_latency'
});

// Wrap critical background workers
const guard = withIncidentGuard(dock, { serviceId: 'svc_billing', severity: 'P1' });
await guard(async () => {
  await runNightlyBillingSettlement();
});

// Auto-trigger deduplicated incidents from Express 5xx errors
app.use(incidentDockErrorMiddleware(dock, { serviceId: 'svc_checkout', severity: 'P2' }));
```

---

## Commercial Licensing & Deployment

- **Self-Hosted Pro License ($229 one-time):** Unlimited responders, schedules, escalation policies, services, and postmortems in your own VPC/Kubernetes/Docker host.
- **Flat Team Managed SaaS ($29–$99/mo):** Predictable flat pricing with zero per-seat surcharge.
- **Environment Variables:**
  - `PORT` (default `4015`)
  - `HOST` (default `127.0.0.1`)
  - `INCIDENTDOCK_ADMIN_KEY` (master admin key)
  - `INCIDENTDOCK_DATA_FILE` (atomic JSON persistence file path)
  - `INCIDENTDOCK_ALLOW_PRIVATE_WEBHOOKS` (`false` by default — SSRF guard blocks private/metadata IPs)
