# TicketForge — Self-Hosted Shared Inbox, SLA Support Desk & Zero-Leakage Customer Help Portal

> **Eliminate Zendesk ($55–$115/agent/mo) & Help Scout per-seat taxes.** Deploy a zero-dependency Node.js 18+ commercial support desk with DST-aware business-hours FRT/Resolution SLA timers, real-time agent collision locks, zero-eval triage routing, canned macros, KB deflection, CSAT, and a zero-leakage Customer Help Portal for **$0–$5/mo OpEx**.

## Commercial Positioning & Monetization

- **Target Buyers:** B2B SaaS startups, indie software vendors, digital agencies, and MSPs tired of per-agent pricing penalties.
- **Monetization Model:** **$29–$99/mo Flat Team SaaS** (unlimited agents) + **$239 Self-Hosted Pro License** (one-time, air-gapped ready).
- **Operating Cost:** **~$0–$5/mo** (single-container zero-dependency Node.js 18+ with atomic JSON persistence).

## Core Enterprise Capabilities

1. **DST-Aware Business-Hours SLA Engine (`src/sla-engine.js`)**
   - Native `Intl.DateTimeFormat` IANA timezone business calendars (Mon–Fri custom windows + holiday exclusions + 24/7 mode) with exact minute precision across weekends and DST transitions.
   - Independent **First Response Time (FRT)** and **Resolution SLA** clocks.
   - Automatic SLA clock pause when tickets move to `pending` (waiting on customer) or `on_hold`, preserving customer fairness.
   - Internal whisper notes never falsely satisfy FRT — only a customer-visible public agent reply clears FRT.
2. **Real-Time Agent Collision Detection & Mid-Air Reply Guard (`src/ticket-engine.js`)**
   - Heartbeat presence locks (`viewing` / `typing`) broadcast live SSE `ticket.collision` alerts when 2+ agents open the same ticket.
   - Optimistic concurrency guard (`expectedMessageCount` / `expectedVersion`) returns `409 REPLY_COLLISION` with latest messages if another agent replied milliseconds earlier.
3. **Zero-Leakage Public vs. Internal Whisper Architecture**
   - Strict structural sanitization strips all internal whisper notes, private agent summaries, SLA internals, and webhook/key metadata before returning payloads to `/api/portal/*` or `/api/public/*`.
   - Salted `scrypt` optional Portal PIN gate + HMAC-SHA256 signed magic links + instant JTI revocation (`401 TOKEN_REVOKED`).
4. **Zero-Eval Conditional Triage AST & Email Thread Deduplication (`src/triage-engine.js`)**
   - 15 safe AST operators (`eq`, `contains`, `domain_eq`, `tag_has`, ReDoS-guarded `regex`, etc.) + interactive Dry-Run Simulator (`/api/triage-rules/simulate`).
   - Weighted `least_busy` and `round_robin` automatic assignment across queues.
   - Matches `In-Reply-To`, `References`, and subject tokens (`[#TF-1001]`) to append email replies cleanly without creating duplicates.
5. **Canned Macro Studio & KB Ticket Deflection (`src/macro-engine.js`)**
   - Zero-eval `{{customer.name|there}}` template renderer with prototype-pollution blocking.
   - Pure-JS IDF-weighted Knowledge Base search powering both the Customer Portal and the 1-line Shadow-DOM Embeddable Help Widget (`/widget/:workspaceKey.js`).
6. **Atomic Ticket Merge, Bulk Ops, CSAT & Support Analytics (`src/analytics-engine.js`)**
   - Merge duplicate tickets atomically (chronological message transfer, tag/CC union, audit note, secondary closed).
   - FRT/Resolution compliance %, p95 latency, Agent Leaderboard, Jain Fairness Index, CSAT 1–5★ distribution, and KB deflection rate.
7. **Enterprise Security, Observability & Compliance Exports**
   - Scoped workspace-pinned RBAC keys (`tf_adm_`, `tf_agt_`, `tf_pub_`, `tf_obs_`).
   - SSRF-guarded Dual-Secret HMAC-SHA256 webhooks (JSON / Slack / Discord) + 1-click delivery replay.
   - Tamper-evident SHA-256 hash-chained audit ledger (`/api/audit/verify`).
   - Raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe Excel CSVs, XSS-safe Printable A4 Executive SLA HTML report, Forensic JSON bundle, and Prometheus `/metrics`.

## Quickstart

```bash
cd products/25-ticketforge
npm start
# Studio UI:      http://127.0.0.1:3025/
# Customer Portal: http://127.0.0.1:3025/portal?token=<signed_token>
# Embed Widget:   <script src="http://127.0.0.1:3025/widget/tf_pub_acme_widget_demo_key_01.js" async></script>
```

## Official Node.js SDK & CLI

```js
const { TicketForgeClient, verifyWebhookSignature } = require('./sdk');

const tf = new TicketForgeClient({
  baseUrl: 'http://127.0.0.1:3025',
  apiKey: 'tf_adm_demo_admin_key_ticketforge_2026'
});

const { ticket } = await tf.createTicket({
  subject: 'Production 503 outage on EU gateway',
  body: 'Seeing 503 errors on checkout webhooks',
  customerEmail: 'cto@enterprise.io',
  customerTier: 'enterprise'
});
```

```bash
node bin/ticketforge.js health
node bin/ticketforge.js tickets list --key tf_adm_demo_admin_key_ticketforge_2026
node bin/ticketforge.js audit verify --key tf_adm_demo_admin_key_ticketforge_2026
```

## Automated Verification

```bash
node --test tests/ticketforge.test.js
```
