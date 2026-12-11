# SLAPulse

**White-Label API / SSL / Cron Uptime Monitor, Contract SLA Credit Calculator & Agency Client Status Pages**

Deliver branded client status pages, automated 99.9% / 99.95% SLA error-budget tracking, tamper-evident monthly SLA PDF reports, TLS expiry alerts, and dead-man's-switch cron heartbeats from a **single zero-dependency Node.js 18+ container** — at **$0–$5/mo self-hosted OpEx** instead of **$29–$399/mo per client** for Atlassian Statuspage or Better Stack.

---

## Why Agencies, MSPs & B2B SaaS Buy SLAPulse

Digital agencies managing 5–40 client retainers routinely lose hours every month assembling uptime spreadsheets, disputing SLA credits, or paying $100–$500+/mo for white-label status pages.

| Capability | SLAPulse (Self-Hosted) | Atlassian Statuspage / Better Stack | Basic Ping Tools |
| :--- | :--- | :--- | :--- |
| **Monthly Infrastructure Cost** | **$0 – $5/mo** (unlimited client pages) | $29 – $399/mo per status page | $15 – $80/mo |
| **Runtime Dependencies** | **0 npm packages** (Node.js 18+ stdlib) | Cloud vendor lock-in | Cloud only |
| **Multi-Client White-Label Pages** | Built-in (`/status/:slug`, custom hex colors, zero agency leakage) | Enterprise add-on | Single brand |
| **SLA Error Budget & Credit Math** | Automated tiers + maintenance exclusion + SHA-256 PDF certificate | Not included | Not included |
| **HTTP + Keyword + JSON + SSL + Cron** | All 5 probe modes built-in | Split across paid tiers | Basic HTTP only |
| **Embeddable Live SVG Badges** | `/api/public/badge/:slug.svg` | Paid | Limited |
| **Signed Alert Webhooks + Audit Chain** | HMAC-SHA256 webhooks + SHA-256 tamper-evident ledger | Paid / Enterprise | None |

---

## Key Capabilities

1. **Multi-Client White-Label Public Status Pages (`/status/:slug`)**
   - Branded per client (`logoText`, `primaryColor`, `accentColor`, `supportEmail`, `customDomainHint`).
   - 30-day rolling uptime bars per component, active/historical incident timeline, maintenance notices, and live embeddable SVG status badges (`/api/public/badge/:slug.svg`).
   - **Zero Internal Leakage Guarantee**: Public endpoints strictly omit retainer fees (`retainerMonthlyUsd`), internal notes, credit dollar obligations, custom probe headers, heartbeat tokens, and webhook secrets.
2. **Real Multi-Protocol Probe Engine (`HTTP`, `SSL`, `HEARTBEAT`)**
   - **HTTP / API Probes**: Custom methods & sanitized headers, expected HTTP status codes, body keyword matching, dot-path JSON assertions (prototype-pollution protected), and latency degradation thresholds.
   - **TLS / SSL Certificate Expiry Watch**: Direct `node:tls` peer certificate inspection tracking issuer, expiry date, and `daysRemaining`, firing warning alerts before expiry.
   - **Heartbeat / Cron Dead-Man's-Switch**: Inbound `POST /api/heartbeat/:token` receiver for backups, settlement crons, and ETL workers; automatically opens incidents when a job misses `expectedIntervalSec + graceSec` and auto-resolves on recovery.
   - **SSRF Guard**: Unconditionally blocks cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`) and blocks private/RFC1918/loopback targets unless `SLAPULSE_ALLOW_PRIVATE_TARGETS=true`.
3. **Contract-Grade SLA Error Budget & Credit Calculator**
   - Exact interval-merging uptime math (`subtractIntervals` excludes approved scheduled maintenance windows so planned patches never burn client error budget).
   - Calculates Allowed Downtime Budget, Consumed Downtime, Remaining Error Budget %, P50/P95/P99 latency, MTTR, and dollar credit liability across custom contract tiers.
   - Generates printable A4 **White-Label Monthly SLA Compliance Certificates** (`/api/clients/:id/sla-report.html`) stamped with a deterministic **SHA-256 Certificate Hash**.
4. **Incident State Machine & HMAC-SHA256 Alert Webhooks**
   - Consecutive-failure anti-flap threshold (`failureThreshold`), automatic incident open/resolve, maintenance alert suppression, and HMAC-SHA256 signed alert delivery (`X-SLAPulse-Signature`, `X-SLAPulse-Timestamp`) with timing-safe verification.
5. **Observability, Compliance & Exports**
   - Native Prometheus scrape endpoint at `GET /metrics`.
   - Formula-safe UTF-8 BOM Excel CSV exports (`/api/exports/checks.csv`, `/api/exports/incidents.csv`).
   - Tamper-evident SHA-256 hash-chained Audit Ledger (`GET /api/audit/verify`).

---

## 5-Second Quickstart

**Requirements:** Node.js `>= 18.0.0`. **Zero `npm install` needed.**

```bash
node src/server.js
# or: npm start
```

- **Agency Operations Console:** `http://127.0.0.1:4050`
- **Demo White-Label Client Status Pages:**
  - `http://127.0.0.1:4050/status/apexpay`
  - `http://127.0.0.1:4050/status/cloudmed`
  - `http://127.0.0.1:4050/status/nordiccart`
- **Default Admin API Key:** `slap_demo_admin_key_2026` (override via `SLAPULSE_API_KEY`)
- **Prometheus Metrics:** `http://127.0.0.1:4050/metrics`

Run the automated test suite:

```bash
npm test
```

---

## Official Zero-Dependency Node.js SDK

```js
import { SLAPulseClient, verifyAlertSignature } from './sdk/index.js';

const sla = new SLAPulseClient({
  baseUrl: 'http://127.0.0.1:4050',
  apiKey: process.env.SLAPULSE_API_KEY
});

// Wrap any nightly cron job with automatic dead-man's-switch heartbeat
await sla.withHeartbeat('hb_apexpay_settlement_demo', async () => {
  await runSettlementJob();
});

// Fetch verified 30-day SLA compliance & credit report
const { report } = await sla.getClientSlaReport('cli_apex', { days: 30 });
console.log(report.achievedUptimePct, report.creditAmountUsd, report.certificateHash);
```

---

## Environment Variables & Self-Host Deployment

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `4050` | HTTP server port |
| `HOST` | `127.0.0.1` | Bind address (`0.0.0.0` in Docker) |
| `SLAPULSE_API_KEY` | `slap_demo_admin_key_2026` | Master admin API key (timing-safe checked) |
| `SLAPULSE_DATA_FILE` | `./data/slapulse-state.json` | Atomic JSON persistence path (`""` for in-memory) |
| `SLAPULSE_ALLOW_PRIVATE_TARGETS` | `false` | Allow RFC1918/localhost monitor targets (cloud metadata always blocked) |

```dockerfile
FROM node:20-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY sdk ./sdk
COPY public ./public
ENV HOST=0.0.0.0
ENV PORT=4050
ENV SLAPULSE_DATA_FILE=/data/slapulse-state.json
VOLUME ["/data"]
EXPOSE 4050
CMD ["node", "src/server.js"]
```

---

## Commercial Licensing Model

- **Managed SaaS:** $19/mo (5 clients) · $39/mo (20 clients) · $59/mo (unlimited white-label clients & custom domains)
- **Self-Hosted Agency Pack:** **$149 one-time** (unlimited clients, full source code, white-label PDF SLA certificates, Docker single-container deploy)
