# CronPulse — Self-Hosted Cron Job Monitor, Dead-Man's-Switch & Runtime Anomaly Engine

> **Zero-Dependency Node.js 18+ Commercial Product** | **$0–$5/mo Operating Cost**  
> Catch silent cron failures, missed backups, empty database dumps, stuck runaway jobs, and concurrent overlaps — without paying $20–$200+/mo to Cronitor or Healthchecks.io.

---

## Commercial Positioning & Monetization

| Tier | Suggested Price | Target Buyer | Included Capabilities |
|---|---|---|---|
| **Starter SaaS** | **$19 / month** | Indie SaaS founders, solo DevOps | 25 monitors, 1-min dead-man's-switch checks, Slack/Webhook alerts, Public Status Page |
| **Growth / Agency SaaS** | **$59 / month** | SaaS teams (5–30 devs), digital agencies | Unlimited monitors, Statistical p95/Z-Score Anomaly Detection, Maintenance Windows, Scoped RBAC Tokens, A4 Compliance Reports |
| **Self-Hosted Pro License** | **$169 one-time** | Privacy-first B2B teams, agencies, MSPs | Full single-container self-hosted deployment, white-label status page, Prometheus `/metrics`, Forensic SHA-256 Audit Chain, unlimited seats |

**Operating Cost (OpEx):** `~$0–$5/mo` (single Node.js 18+ process, zero external database or npm dependencies, atomic JSON persistence, <35 MB RAM).

---

## Key Capabilities

1. **Pure-JS 5-Field POSIX/Vixie Cron & IANA Timezone Engine (`src/cron-parser.js`)**:
   - Full support for `*`, ranges (`1-5`), steps (`*/15`), lists (`1,15`), named months/weekdays (`JAN-DEC`, `MON-FRI`), `@daily`/`@hourly`/`@weekly` macros, Vixie DOM/DOW OR semantics, and DST-safe IANA timezones (`UTC`, `Asia/Ho_Chi_Minh`, `America/New_York`, etc.).
   - Also supports simple `interval` dead-man's-switches (e.g., every 60s/300s).
2. **Dead-Man's-Switch, Runaway Timeout & Overlap Guard (`src/monitor-evaluator.js`)**:
   - Automatically opens critical `MISSED_RUN` incidents when a scheduled job fails to check in past `nextExpectedAt + gracePeriodSec`.
   - Detects **Runaway / Stuck Jobs** (`RUNAWAY_TIMEOUT`) exceeding `maxRunDurationSec`.
   - Detects **Concurrent Execution Overlaps** (`OVERLAP_DETECTED`) when `allowOverlap: false`.
   - Supports **Anti-Flap Consecutive Failure Thresholds** and **Auto-Resolution with MTTR Tracking** upon clean recovery.
3. **Statistical Runtime Anomaly Detector & Output Assertions (`src/anomaly-engine.js`)**:
   - Tracks rolling `min`, `median (p50)`, `p95`, `p99`, `stdDev`, and `MAD` runtime baselines.
   - Catches **Duration Spikes** (`DURATION_SPIKE`) and **Suspiciously Fast Short-Circuits** (`DURATION_DROP` — e.g., a nightly `pg_dump` exiting `0` in 120ms instead of 42s!).
   - Supports hard `minDurationMs`/`maxDurationMs` ceilings and zero-ReDoS stdout/stderr keyword assertions (`expectedOutputKeyword`, `forbiddenOutputKeyword`).
4. **Maintenance Windows**:
   - Suppress planned downtime alerts scoped by `all`, `environment`, `monitor`, or `tag` without losing audit visibility.
5. **Security-First Alerting & Scoped RBAC (`src/security.js`, `src/webhook-dispatcher.js`)**:
   - **SSRF Guard** blocks AWS/GCP cloud metadata (`169.254.169.254`, `metadata.google.internal`), RFC1918 private IPs, and loopback targets.
   - **Signed HMAC-SHA256 Alert Webhooks** (`X-CronPulse-Signature: t=<ts>,v1=<hex>`) with **Dual-Secret Zero-Downtime Rotation** and 300s replay protection (JSON + Slack card payloads).
   - **Scoped API Tokens (`cp_tok_...`)** with least-privilege scopes (`read`, `ping`, `manage`) and environment isolation.
   - **Tamper-Evident SHA-256 Audit Chain** (`src/audit-chain.js`) with live cryptographic verification.
6. **Observability, Public Status Page & Official CLI/SDK**:
   - Live **Operations Studio UI** (`/`) with 7 views and real-time **SSE streaming** (`/api/stream`).
   - Zero-leakage **Public Job Status Page** (`/status`) & live **SVG Shields Badges** (`/badge/:slug.svg`).
   - **Prometheus `/metrics`**, **Formula-Safe UTF-8 BOM CSV**, **Printable A4 Compliance Report HTML**, and **Forensic Audit Bundle JSON**.
   - **Official CLI (`bin/cronpulse.js`)** wraps any bash/Python/backup command in 1 line, capturing stdout/stderr tail and exit code.
   - **Official Node.js SDK (`sdk/index.js`)** provides `client.wrap(pingKey, fn)` for effortless cron/worker instrumentation.

---

## Quick Start

```bash
# Start CronPulse Operations Studio & API (default port 4090)
node products/09-cronpulse/src/server.js

# Run full automated test suite
node --test products/09-cronpulse/tests/cronpulse.test.js
```

Default local credentials & URLs:
- **Operations Studio UI:** `http://127.0.0.1:4090/`
- **Public Status Page:** `http://127.0.0.1:4090/status`
- **Prometheus Metrics:** `http://127.0.0.1:4090/metrics`
- **Default Dev Admin Key:** `cp_admin_dev_key_2026` (override via `CRONPULSE_API_KEY` env var)

---

## Integrating Your Scheduled Jobs

### 1. Zero-Code CLI Wrapper (Bash / Crontab / GitHub Actions / K8s CronJob)
```bash
# Wrap any command — automatically sends /start, captures stdout/stderr tail, measures duration, reports exit code
node products/09-cronpulse/bin/cronpulse.js exec \
  --url http://127.0.0.1:4090 \
  --key cp_ping_seed_pgbackup_01a2b3c4d5e6f708 \
  -- pg_dump mydb | zstd > /backups/mydb.sql.zst

# Offline cron expression tester
node products/09-cronpulse/bin/cronpulse.js parse "*/15 9-17 * * MON-FRI" --tz Asia/Ho_Chi_Minh --count 5
```

### 2. Minimal `curl` Dead-Man's-Switch (Crontab)
```bash
0 2 * * * curl -fsS -m 5 http://127.0.0.1:4090/ping/cp_ping_xxx/start && /opt/scripts/backup.sh && curl -fsS -m 5 http://127.0.0.1:4090/ping/cp_ping_xxx || curl -fsS -m 5 http://127.0.0.1:4090/ping/cp_ping_xxx/fail
```

### 3. Official Node.js SDK (`sdk/index.js`)
```js
import { CronPulseClient, verifyWebhookSignature } from './sdk/index.js';

const cp = new CronPulseClient({
  baseUrl: 'http://127.0.0.1:4090',
  apiKey: process.env.CRONPULSE_API_KEY
});

// Automatically sends /start, times execution, captures errors on throw, sends /complete or /fail
await cp.wrap('cp_ping_seed_stripe_1122334455667788', async ({ log }) => {
  await log('Fetching pending Stripe invoices...');
  await reconcileInvoices();
  return 'reconciled=184 invoices';
}, { captureResult: true });

// Verify signed CronPulse incident alert webhooks
const check = verifyWebhookSignature(rawBody, req.headers['x-cronpulse-signature'], process.env.WEBHOOK_SECRET);
```

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `4090` | HTTP server listening port |
| `HOST` | `127.0.0.1` | Bind address (`0.0.0.0` in Docker) |
| `CRONPULSE_API_KEY` | `cp_admin_dev_key_2026` | Master Admin API key (always override in production) |
| `CRONPULSE_ALLOW_PRIVATE_WEBHOOKS` | `false` | Set `true` only if alerting internal intranet webhook receivers |

---

## Architecture

```text
products/09-cronpulse/
├── bin/cronpulse.js          # Official zero-dependency CLI (exec wrapper, ping, status, offline cron parser)
├── sdk/index.js              # Official Node.js SDK (CronPulseClient, wrap(), webhook signature verifier)
├── public/
│   ├── index.html            # 7-View Operations Studio UI
│   ├── app.js                # Studio logic, live SSE client, cron predictor, anomaly bar charts
│   ├── styles.css            # Dark DevOps Mission Control glassmorphic design system
│   ├── status.html           # Public Zero-Leakage Job Health Status Page
│   └── status.js             # Public status renderer & SVG badge embedder
├── src/
│   ├── cron-parser.js        # 5-field POSIX/Vixie cron & IANA timezone next-run engine
│   ├── anomaly-engine.js     # Rolling p95/MAD/Z-Score spike & short-circuit detector + output assertions
│   ├── monitor-evaluator.js  # Dead-man's-switch, runaway timeout, overlap guard, maintenance suppression, MTTR
│   ├── webhook-dispatcher.js # SSRF-guarded HMAC-SHA256 signed alerts + dual-secret rotation + Slack formatting
│   ├── audit-chain.js        # Tamper-evident SHA-256 hash-chained audit ledger
│   ├── security.js           # Timing-safe auth, scoped token RBAC, SSRF guard, rate limiter, CSV/HTML escaping
│   ├── exporters.js          # SVG badges, Prometheus /metrics, BOM CSV, A4 Compliance HTML, Forensic JSON
│   ├── sse-hub.js            # Real-time Server-Sent Events broadcast hub
│   ├── store.js              # Atomic disk-persisted JSON store
│   ├── seed.js               # Realistic 6-monitor production/staging demo dataset
│   └── server.js             # HTTP API & static asset server
└── tests/cronpulse.test.js   # Comprehensive automated unit + live HTTP + SDK + CLI verification suite
```
