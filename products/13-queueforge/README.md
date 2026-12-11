# QueueForge

> **Self-Hosted Zero-Redis Job Queue, DAG Workflow Orchestrator, Delayed Scheduler & Dead-Letter Replay Studio**

QueueForge replaces heavyweight Redis + BullMQ clusters and $29–$250/mo managed queue services (Inngest / Trigger.dev) with a single **zero-dependency Node.js 18+** binary that runs for **$0–$5/mo OpEx**.

---

## Commercial Positioning & Pricing

- **Target Buyers:** Indie SaaS founders, Node.js dev shops, B2B startups, and AI workflow builders needing durable background jobs, fan-out/fan-in DAG pipelines, cron schedules, and 1-click DLQ replay without operating Redis.
- **Monetization:**
  - **Managed SaaS:** $29/mo (Starter) · $99/mo (Growth)
  - **Self-Hosted Pro License:** $229 one-time (unlimited queues, DAG workflows, workers & customer portals)
- **Operating Cost:** ~$0–$5/mo (single Node.js 18+ container, zero external databases or Redis required)

---

## Key Capabilities

1. **Zero-Redis Durable Job Queue (`src/queue-engine.js`)**
   - 4 Priority Lanes (`1` Critical → `4` Low) with deterministic FIFO ordering
   - Idempotency deduplication keys (`idempotencyKey`) & atomic batch enqueue (up to 500 jobs)
   - Delayed jobs (`delayMs` or `runAt` ISO timestamp) with automatic promotion
   - Per-queue Pause/Resume, Concurrency Caps (`maxConcurrency`), and Sliding-Window Rate Limits (`rateLimitPerMin`)
   - Worker Lease Protocol (`claim` → `heartbeat` with progress/logs → `complete` / `fail`), `409 LEASE_CONFLICT` protection, and automatic Stalled Lease Reaper
   - Exponential, Linear, and Fixed Retry Backoff with jitter + fast-DLQ for non-retryable errors

2. **DAG Workflow Orchestrator (`src/dag-engine.js`)**
   - Kahn's Topological Sort Cycle Detection (`400 DAG_CYCLE_DETECTED`) & missing dependency guard
   - Fan-out / Fan-in Diamond Pipelines with `{{workflow.input.*}}` and `{{steps.<id>.output.*}}` zero-eval template interpolation + `upstreamResults`
   - Per-node join policies (`all_succeeded`, `any_succeeded`, `always`) & workflow failure policies (`fail_fast`, `continue_on_error`)
   - **Partial Resume (`retry-failed`)**: Retry only failed/skipped/cancelled nodes while preserving completed upstream results

3. **Dead-Letter Replay Studio (DLQ)**
   - Filter dead jobs by queue, tag, or error substring
   - Dry-Run Bulk Replay simulator (`dryRun: true`) before live bulk re-enqueue
   - 1-Click Single Replay with optional payload mutation, attempt reset, or target queue rerouting

4. **5-Field POSIX/Vixie Cron Scheduler (`src/cron-engine.js`)**
   - Supports macros (`@hourly`, `@daily`, `@weekly`, `@monthly`), named months/weekdays (`JAN-DEC`, `MON-FRI`), step ranges, and overlap skip guards (`overlapPolicy: "skip"`)
   - Live next-N-runs simulator & manual "Trigger Now"

5. **Enterprise Security, Observability & Compliance**
   - Scoped RBAC API Tokens (`qf_adm_`, `qf_wrk_`, `qf_pub_`) hashed with SHA-256 at rest, with per-queue allowlists & tenant pinning
   - SSRF Guard blocking `localhost`, RFC1918 private IPs, and AWS/GCP cloud metadata (`169.254.169.254`)
   - Dual-Secret HMAC-SHA256 Alert Webhooks (`X-QueueForge-Signature: t=...,v1=...,v1_prev=...`)
   - Zero-Leakage HMAC-Signed Embeddable Customer Portal (`/portal`) with strict tenant isolation
   - Real-Time SSE Event Stream (`/api/stream`)
   - Tamper-Evident SHA-256 Audit Chain (`/api/audit/verify`)
   - Exports: Formula-Safe UTF-8 BOM CSV, XSS-Safe A4 HTML Reliability Report, Prometheus `/metrics`, and Forensic JSON Bundle

---

## Quick Start

```bash
cd products/13-queueforge
node src/server.js
```

Open the **7-View Operations Studio** at `http://127.0.0.1:4013` (default admin key: `qf_admin_dev_key`).

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `4013` | HTTP server port |
| `HOST` | `127.0.0.1` | Bind host |
| `QUEUEFORGE_ADMIN_KEY` | `qf_admin_dev_key` | Master admin API key |
| `QUEUEFORGE_DATA_FILE` | `./data/queueforge.json` | Atomic JSON persistence path |
| `QUEUEFORGE_ALLOW_PRIVATE_WEBHOOKS` | `false` | Allow loopback/private webhook URLs (dev/test only) |

---

## Official Node.js SDK (`sdk/index.js`)

```js
import { QueueForgeClient } from './sdk/index.js';

const qf = new QueueForgeClient({
  baseUrl: 'http://127.0.0.1:4013',
  apiKey: 'qf_admin_dev_key'
});

// Enqueue an idempotent, priority-1 job
await qf.enqueue({
  queue: 'billing-invoices',
  name: 'Send Invoice #INV-9001',
  priority: 1,
  idempotencyKey: 'inv-9001',
  payload: { invoiceId: 'INV-9001', amountUsd: 499 }
});

// Run a resilient polling worker with automatic lease heartbeats
const worker = qf.createWorker({
  queue: 'billing-invoices',
  workerId: 'billing-node-01',
  concurrency: 4,
  handler: async (job, ctx) => {
    await ctx.progress(50, 'Generating PDF invoice');
    return { sent: true, invoiceId: job.payload.invoiceId };
  }
});
worker.start();
```

---

## Official CLI (`bin/queueforge.js`)

```bash
node bin/queueforge.js health
node bin/queueforge.js queues
node bin/queueforge.js enqueue billing-invoices --name "Sync Ledger" --payload '{"month":"2026-12"}'
node bin/queueforge.js dlq --queue billing-invoices
node bin/queueforge.js replay-dlq --queue billing-invoices --dry-run
node bin/queueforge.js cron-preview "*/15 * * * *" --count 5
node bin/queueforge.js verify-audit
```

---

## Automated Verification

```bash
node --test tests/queueforge.test.js
```

All **19/19 automated tests** cover priority lanes, idempotency, delayed promotion, concurrency/rate limits, lease conflicts & stalled reaping, backoff & DLQ bulk replay, DAG cycle detection & diamond fan-out/fan-in + partial retry, 5-field cron math, RBAC tokens, SSRF protection, live dual-secret HMAC webhooks, zero-leakage customer portal, SSE live streaming, UTF-8 BOM CSV / A4 HTML / Prometheus / Forensic exports, SHA-256 audit tamper detection, SDK `QueueWorker`, CLI, and atomic restart persistence.
