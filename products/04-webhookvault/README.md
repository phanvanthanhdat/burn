# WebhookVault

**Self-Hosted Webhook Delivery Gateway, Exponential Retry Queue, Per-Endpoint Circuit Breaker & 1-Click DLQ Replay Console**

Ship Stripe-grade outbound webhooks in 5 seconds — with **zero external npm dependencies**, **Standard Webhooks HMAC-SHA256 signing**, **zero-downtime dual-secret rotation**, **automatic SSRF protection**, and **tamper-evident SHA-256 audit trails** — for **$0–$5/mo self-hosted OpEx** instead of **$100–$500/mo** managed gateway bills.

---

## Why WebhookVault?

SaaS, Fintech, and E-Commerce teams routinely pay **$100–$500+/mo** for Svix, Hookdeck, or Convoy just to avoid dropped webhooks, retry storms, and blind customer support tickets — or spend 3+ engineering weeks stitching together Redis, BullMQ, custom signing code, and ad-hoc replay scripts.

WebhookVault collapses the entire outbound webhook reliability stack into a **single zero-dependency Node.js 18+ process** with an embedded Operations Studio UI, REST API, Prometheus `/metrics`, and an official Publisher + Receiver SDK:

| Capability | WebhookVault (Self-Hosted) | Svix / Hookdeck SaaS | Roll-Your-Own Queue |
| :--- | :--- | :--- | :--- |
| **Monthly Infrastructure Cost** | **$0 – $5/mo** (single $5 VPS / container) | $100 – $500+/mo (volume-metered) | $40+/mo (Redis + worker) + eng hours |
| **Runtime Dependencies** | **0 npm packages** (Node.js 18+ stdlib only) | Proprietary cloud lock-in | Heavy framework + Redis/DB ops |
| **Data Sovereignty** | 100% inside your VPC / on-prem | Payloads leave your network | In-house |
| **Standard Webhooks + Dual Rotation** | Built-in (`whsec_`, grace window) | Built-in | Manual error-prone crypto |
| **Circuit Breaker + Rate Limiter** | Per-endpoint auto-trip & half-open probe | Tier-gated | Rarely implemented |
| **1-Click & Bulk DLQ Replay + Dry-Run** | Built-in UI, API & SDK | Tier-gated | Manual SQL/script surgery |
| **Forensic Audit & Exports** | SHA-256 hash chain + CSV + JSON bundle | Enterprise tier | None |

---

## Complete Feature Matrix

| Category | Feature | Implementation Details |
| :--- | :--- | :--- |
| **Cryptographic Signing** | Standard Webhooks HMAC-SHA256 | Emits `webhook-id`, `webhook-timestamp`, and `webhook-signature` (`v1,<base64>`) over `${msgId}.${timestamp}.${rawBody}` with timing-safe verification and configurable anti-replay timestamp tolerance (default `300s`). |
| **Zero-Downtime Key Rotation** | Dual-Secret Rotation | `POST /api/endpoints/:id/rotate-secret` issues a new `whsec_` key while continuing to dual-sign (`v1,<current> v1,<previous>`) during the configured `gracePeriodSeconds`. |
| **Delivery Resilience** | Exponential Backoff + Jitter + `Retry-After` | Configurable `maxAttempts` (default `5`), `baseDelayMs` (`2000ms`), `backoffFactor` (`2`), `maxDelayMs` (`300000ms`), symmetric `jitterRatio` (`0.15`), and automatic parsing of HTTP `Retry-After` (delta-seconds or HTTP-date). Classifies `2xx` as delivered, `408`/`425`/`429`/`5xx`/timeouts as retryable, and `4xx` as permanent fail (unless `retryOn4xx: true`). |
| **Blast-Radius Control** | Per-Endpoint Circuit Breaker & Rate Limiter | Automatic `CLOSED -> OPEN -> HALF_OPEN -> CLOSED` state machine (default `failureThreshold: 5`, `cooldownMs: 60000ms`) plus manual circuit reset and in-memory per-endpoint Token-Bucket rate limiting (`rateLimitPerSec`). |
| **Routing & Transforms** | Safe Zero-Eval Payload Filter & Transformer | Glob event-type filters (`*`, `invoice.*`, `*.payment_failed`), declarative dot-path payload filters (`eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `contains`, `exists`) with prototype-pollution blocking, and zero-`eval` payload transformers (`passthrough`, `pick`, `rename`, `envelope`, `slack_card`). |
| **Exactly-Once Ingest** | Idempotency Deduplication | Deduplicates event ingestion per application via `Idempotency-Key` header or `idempotencyKey` body field (`200 OK` with `deduplicated: true` on repeats; `202 Accepted` on first publish). |
| **Security Hardening** | SSRF Guard & Header Sanitization | Always blocks cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `fd00:ec2::254`), blocks RFC1918/loopback/CGNAT/link-local targets by default (`WV_ALLOW_PRIVATE_TARGETS=false`), enforces timing-safe API key auth (`X-API-Key` / `Authorization: Bearer`), and strips forbidden custom headers. |
| **Incident Recovery** | 1-Click & Bulk DLQ Replay with Dry-Run | Replay any single delivery (optionally bypassing an open circuit breaker) or bulk-replay DLQ items filtered by `endpointId`, `eventType`, `since`, `until`, and `limit` — with `dryRun: true` preview before firing. |
| **Local Testing** | Built-in Sandbox Sink | Create live test receivers (`/api/sandbox/sink/:id`) with configurable HTTP status codes, synthetic latency (`delayMs`), `Retry-After` headers, and automatic signature verification on every received request. |
| **Observability** | Prometheus `/metrics` | Native OpenMetrics / Prometheus scrape endpoint at `GET /metrics` (no auth required for scrapers) plus real-time overview KPIs (`GET /api/overview`). |
| **Compliance & Forensics** | Tamper-Evident SHA-256 Audit Chain | Every admin mutation is cryptographically hash-chained (`GENESIS -> seq 1 -> seq N`) and verifiable via `GET /api/audit/verify`. |
| **Reporting & Exports** | Formula-Safe CSV & Incident Bundle | Download spreadsheet-safe CSV logs (`=`, `+`, `-`, `@` injection neutralized) at `/api/exports/deliveries.csv` and complete forensic JSON bundles at `/api/exports/incident-bundle.json`. |

---

## 5-Second Quickstart

**Requirements:** Node.js `>= 18.0.0`. **Zero `npm install` required.**

```bash
# 1. Start the WebhookVault Gateway + Operations Studio UI
node src/server.js
# or: npm start
```

Open **`http://127.0.0.1:4040`** in your browser to inspect the Operations Studio UI (pre-seeded with demo apps, endpoints, deliveries, and sandbox sinks).

- **Default Demo API Key:** `wv_demo_admin_key_2026` (change immediately via `WV_API_KEY` in production)
- **Health Check:** `http://127.0.0.1:4040/api/health`
- **Prometheus Metrics:** `http://127.0.0.1:4040/metrics`

Run the automated test suite:

```bash
npm test
```

---

## Environment Variables & Self-Host Deployment

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `4040` | HTTP port the gateway listens on. |
| `HOST` | `127.0.0.1` | Bind interface (set `0.0.0.0` inside Docker or behind a reverse proxy). |
| `WV_API_KEY` | `wv_demo_admin_key_2026` | Master admin API key checked via timing-safe comparison on all `/api/*` routes (except `/api/health` and `/api/sandbox/sink/:id`). **Always set a strong random secret in production.** |
| `WV_DATA_FILE` | `./data/webhookvault-state.json` | Atomic JSON persistence path (writes via temp file + atomic rename). Set empty string `""` for pure in-memory mode. |
| `WV_ALLOW_PRIVATE_TARGETS` | `false` | Set `true` only if delivering to internal VPC/localhost targets. Cloud metadata IPs (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`) remain **unconditionally blocked**. |

### Docker Single-Container Deployment

```dockerfile
FROM node:20-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY sdk ./sdk
COPY public ./public
ENV HOST=0.0.0.0
ENV PORT=4040
ENV WV_DATA_FILE=/data/webhookvault-state.json
VOLUME ["/data"]
EXPOSE 4040
CMD ["node", "src/server.js"]
```

```bash
docker build -t webhookvault:1.0.0 .
docker run -d \
  --name webhookvault \
  --restart unless-stopped \
  -p 4040:4040 \
  -v webhookvault_data:/data \
  -e WV_API_KEY="wv_live_replace_with_32byte_secret" \
  webhookvault:1.0.0
```

### Linux `systemd` Service

```ini
[Unit]
Description=WebhookVault Delivery Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=webhookvault
WorkingDirectory=/opt/webhookvault
Environment=HOST=127.0.0.1
Environment=PORT=4040
Environment=WV_API_KEY=wv_live_replace_with_32byte_secret
Environment=WV_DATA_FILE=/var/lib/webhookvault/state.json
ExecStart=/usr/bin/node /opt/webhookvault/src/server.js
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

---

## Full REST API Reference

All authenticated endpoints accept either `X-API-Key: <key>` or `Authorization: Bearer <key>`.

| Method | Path | Auth | Description |
| :--- | :--- | :---: | :--- |
| `GET` | `/api/health` | Public | Liveness probe returning service version, status, and SSRF policy mode. |
| `GET` | `/metrics` | Public | Prometheus text exposition metrics (`text/plain; version=0.0.4`). |
| `POST` | `/api/sandbox/sink/:id` | Public | Built-in sandbox receiver sink (logs headers/body, verifies HMAC signature, returns configured status/delay/`Retry-After`). |
| `GET` | `/api/overview` | API Key | Aggregated delivery counts, success rate, p50/p95 latency, circuit states, and DLQ totals. |
| `GET` | `/api/apps` | API Key | List all registered applications. |
| `POST` | `/api/apps` | API Key | Create an application (`name`, `environment`, `description`). |
| `GET` | `/api/endpoints` | API Key | List webhook endpoints (optional query: `appId`, `status`). Secrets are masked. |
| `POST` | `/api/endpoints` | API Key | Register an endpoint (URL validated by SSRF policy, filters, transform, retry policy, circuit breaker, rate limit). |
| `GET` | `/api/endpoints/:id` | API Key | Fetch a single endpoint configuration (secret masked). |
| `PATCH` | `/api/endpoints/:id` | API Key | Update endpoint URL, event filters, payload filters, transformer, status, or retry/circuit config. |
| `DELETE` | `/api/endpoints/:id` | API Key | Delete an endpoint (recorded in SHA-256 audit ledger). |
| `POST` | `/api/endpoints/:id/rotate-secret` | API Key | Rotate signing secret with optional `{ gracePeriodSeconds }` for dual-secret signing. |
| `POST` | `/api/endpoints/:id/reveal-secret` | API Key | Reveal raw signing secret(s) for an endpoint (audited event). |
| `POST` | `/api/endpoints/:id/circuit/reset` | API Key | Force-close an `OPEN` circuit breaker and resume paused deliveries. |
| `POST` | `/api/endpoints/:id/test` | API Key | Dispatch a synchronous signed test ping to verify endpoint connectivity. |
| `POST` | `/api/events` | API Key | Publish an event and fan out deliveries (`appId`, `eventType`, `payload`, `idempotencyKey` or `Idempotency-Key` header, `syncDispatch`). |
| `GET` | `/api/events` | API Key | List published events (query: `appId`, `eventType`, `limit`). |
| `GET` | `/api/events/:id` | API Key | Fetch event details along with all fanned-out delivery records. |
| `GET` | `/api/deliveries` | API Key | Query delivery attempts (query: `appId`, `endpointId`, `status`, `eventType`, `limit`). |
| `GET` | `/api/deliveries/:id` | API Key | Inspect full attempt timeline, HTTP status codes, latencies, and error details. |
| `POST` | `/api/deliveries/:id/replay` | API Key | 1-click replay a single delivery (`syncDispatch`, `bypassCircuit`). |
| `GET` | `/api/dlq` | API Key | List deliveries currently in the Dead-Letter Queue (query: `endpointId`, `eventType`, `limit`). |
| `POST` | `/api/dlq/replay` | API Key | Bulk replay DLQ deliveries with filters (`endpointId`, `eventType`, `since`, `until`, `limit`, `dryRun`, `syncDispatch`). |
| `POST` | `/api/worker/tick` | API Key | Manually trigger one delivery worker poll cycle (ideal for cron/tests). |
| `POST` | `/api/signature/verify` | API Key | Interactive Standard Webhooks HMAC signature debugger. |
| `GET` | `/api/audit` | API Key | Fetch tamper-evident audit log entries plus live chain integrity status (query: `limit`). |
| `GET` | `/api/audit/verify` | API Key | Verify the complete SHA-256 hash chain from `GENESIS` to latest entry. |
| `GET` | `/api/sandbox/sinks` | API Key | List built-in sandbox sinks and recent captured requests. |
| `POST` | `/api/sandbox/sinks` | API Key | Create a configurable sandbox sink (`name`, `statusCode`, `delayMs`, `retryAfterSec`, `responseBody`). |
| `PATCH` | `/api/sandbox/sinks/:id` | API Key | Dynamically change sink behavior (e.g., simulate `503` outage or `429` + `Retry-After`). |
| `GET` | `/api/exports/deliveries.csv` | API Key | Export formula-injection-safe CSV delivery logs (query: `status`, `endpointId`). |
| `GET` | `/api/exports/incident-bundle.json` | API Key | Download forensic JSON incident bundle (overview, endpoints, DLQ, audit chain verification). |

---

## SDK Usage (Zero-Dependency ESM)

Import directly from the package entrypoint (`webhookvault` or `./sdk/index.js`):

### 1. Publisher Client (`WebhookVaultClient`)

```js
import { WebhookVaultClient, WebhookVaultError } from './sdk/index.js';

const wv = new WebhookVaultClient({
  baseUrl: 'http://127.0.0.1:4040',
  apiKey: process.env.WV_API_KEY || 'wv_demo_admin_key_2026',
  timeoutMs: 10000
});

// Create an application & endpoint with payload filter + Slack Card transform
const { application } = await wv.createApp({
  name: 'Billing Core',
  environment: 'production',
  description: 'Stripe & invoice lifecycle webhooks'
});

const { endpoint } = await wv.createEndpoint({
  appId: application.id,
  name: 'High-Value Failure Alerts',
  url: 'https://hooks.example.com/webhooks/billing',
  eventTypes: ['invoice.*'],
  payloadFilters: [{ path: 'amount_cents', op: 'gte', value: 10000 }],
  transform: { mode: 'slack_card' }
});

// Publish with idempotency protection (sends Idempotency-Key header)
try {
  const result = await wv.publishEvent({
    appId: application.id,
    eventType: 'invoice.payment_failed',
    idempotencyKey: 'inv_99482_attempt_1',
    payload: {
      invoice_id: 'inv_99482',
      customer_id: 'cus_4410',
      amount_cents: 49900,
      currency: 'USD'
    }
  });
  console.log('Published event:', result.event.id, 'Deduplicated:', result.deduplicated);
} catch (err) {
  if (err instanceof WebhookVaultError) {
    console.error(`WebhookVault API error [${err.statusCode}/${err.code}]:`, err.message);
  }
  throw err;
}

// Preview and execute bulk DLQ replay after a downstream outage recovers
const preview = await wv.replayDlq({ endpointId: endpoint.id, dryRun: true, limit: 100 });
if (preview.matchedCount > 0) {
  await wv.replayDlq({ endpointId: endpoint.id, dryRun: false, limit: 100 });
}

// Verify SHA-256 audit log integrity & scrape Prometheus metrics
const chain = await wv.verifyAuditChain();
const metricsText = await wv.getPrometheusMetrics();
```

### 2. Receiver Verification & Zero-Downtime Dual-Secret Rotation

When you call `wv.rotateSecret(endpointId, { gracePeriodSeconds: 86400 })`, WebhookVault signs every outgoing delivery with **both** the new and previous keys (`v1,<new> v1,<old>`). Use `createWebhookVerifier` on your receiver to accept both secrets seamlessly during the rotation window:

```js
import express from 'express';
import { createWebhookVerifier } from './sdk/index.js';

const app = express();

const verifier = createWebhookVerifier({
  secret: process.env.WEBHOOK_SECRET,             // New active secret (whsec_...)
  previousSecret: process.env.WEBHOOK_SECRET_OLD, // Optional fallback during rotation window
  toleranceSeconds: 300                           // Reject stale timestamps > 5 minutes
});

// Capture raw body so HMAC-SHA256 matches exact wire bytes
app.post(
  '/webhooks/billing',
  express.raw({ type: 'application/json' }),
  verifier.middleware,
  (req, res) => {
    const event = JSON.parse(req.rawBody);
    console.log('Verified webhook:', {
      msgId: req.webhookVerification.msgId,
      matchedKey: req.webhookVerification.matchedKey, // "primary" or "previous"
      type: event.type
    });
    res.status(200).json({ received: true });
  }
);
```

Manual verification (Next.js App Router, Cloudflare/Edge, or raw Node HTTP):

```js
import {
  createWebhookVerifier,
  generateSigningSecret,
  signWebhookPayload
} from './sdk/index.js';

const oldSecret = generateSigningSecret();
const newSecret = generateSigningSecret();

// Simulate outgoing dual-signed delivery during key rotation
const rawBody = JSON.stringify({ type: 'order.paid', data: { orderId: 'ord_123' } });
const signed = signWebhookPayload({
  msgId: 'msg_01J9XYZ',
  payload: rawBody,
  secret: newSecret,
  previousSecret: oldSecret
});

// Receiver still running with newSecret + previousSecret verifies cleanly
const verifier = createWebhookVerifier({
  secret: newSecret,
  previousSecret: oldSecret
});

const check = verifier.verify({ rawBody, headers: signed.headers });
console.log(check); // { valid: true, matchedKey: 'primary', matchedPreviousSecret: false, ... }
```

---

## Commercial Pricing & Packaging

Choose between fully managed WebhookVault Cloud or a one-time perpetual Self-Hosted Pro License:

| Plan | Price | Target Team | Included Highlights |
| :--- | :--- | :--- | :--- |
| **Managed Starter** | **$39 / mo** | Early-stage SaaS & indie products | Up to 250K deliveries/mo, 30-day delivery log retention, Standard Webhooks + Dual Rotation, 1-Click DLQ Replay, Sandbox Sinks. |
| **Managed Growth** | **$89 / mo** | Scaling SaaS & E-Commerce | Up to 1.5M deliveries/mo, 90-day retention, Per-Endpoint Circuit Breakers, Custom Payload Filters & Slack Transforms, Prometheus metrics scrape. |
| **Managed Scale** | **$149 / mo** | High-throughput Fintech & B2B | Up to 5M deliveries/mo, 365-day forensic retention, SHA-256 Audit Chain exports, dedicated static egress IPs, priority SLA support. |
| **Self-Hosted Pro License** | **$249 one-time** | Privacy-first & cost-conscious teams | Unlimited deliveries inside your own VPC/Docker/K8s, full source code ownership, zero recurring seat/volume fees, commercial redistribution & 12 months of upgrades. |

---

## License

MIT — see [package.json](./package.json).
