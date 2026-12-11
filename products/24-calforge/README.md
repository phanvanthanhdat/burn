# CalForge — Self-Hosted Team Booking, Round-Robin Lead Routing & Client Scheduling Studio

> **Replace Calendly ($16–$20/seat/mo) & Chili Piper ($30–$150/seat/mo)** with a single zero-dependency Node.js 18+ container. Near-zero OpEx ($0–$5/mo), flat pricing, complete data sovereignty.

## Commercial Positioning
- **Target Market:** B2B SaaS Sales & CS Teams, Digital Agencies, Consulting Firms, Healthcare/Legal Practices
- **Monetization Model:** $29–$99/mo Flat Team SaaS (unlimited seats) + $229 One-Time Self-Hosted Pro License
- **Operating Cost (OpEx):** ~$0–$5/mo (single-container Node.js 18+, atomic JSON disk persistence, zero Redis/Postgres required)

## Core Capabilities
1. **DST-Aware IANA Timezone Slot Engine (`src/availability-engine.js`)**
   - Native `Intl.DateTimeFormat` wall-clock ↔ UTC resolution across DST shifts (zero external packages).
   - Weekly multi-window host schedules, date-specific PTO/holiday overrides, external busy blocks, and RFC 5545 `.ics` busy calendar import.
   - Pre/post meeting buffers, minimum notice windows, max future booking horizon, and daily/weekly host caps.
2. **Multi-Host Collective & Round-Robin Scheduling**
   - **Solo:** Direct 1-on-1 host booking.
   - **Collective (AND):** Exact time intersection across multi-timezone co-hosts (e.g. US AE + EMEA Solutions Engineer).
   - **Round-Robin (UNION):** Supports `weighted_fair` (balances `activeBookings / weight` using Jain's Fairness Index), `priority_order`, and `strict_rotation`.
   - **Atomic Double-Booking Lock + Slot Holds:** Temporary TTL slot holds (`POST /api/public/holds`) + atomic conflict guard (`409 SLOT_UNAVAILABLE`).
3. **Zero-Eval Conditional Lead Routing Studio (`src/routing-engine.js`)**
   - Chili Piper alternative: build qualification intake forms (`email`, `company_size`, `region`, etc.) with 14 zero-eval operators (`eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `contains`, `starts_with`, `ends_with`, `domain_eq`, `regex_safe` with ReDoS guard, `exists`).
   - Route qualified leads to specific Event Types or named-account Hosts, redirect safely, or disqualify politely — complete with a **Dry-Run Routing Simulator** trace.
4. **RFC 5545 `.ics` Invites, Magic Links & Zero-Leakage Portals (`src/booking-engine.js`)**
   - Generates spec-compliant `.ics` files (`METHOD:REQUEST` / `METHOD:CANCEL`, incremented `SEQUENCE`, CRLF, 75-octet UTF-8 safe line folding, `VALARM`) and live subscribable host calendar feeds (`/feeds/:workspace/:host.ics`).
   - Signed HMAC-SHA256 invitee manage links (`/portal?manageToken=...`) for viewing, `.ics` download, rescheduling, and cancellation with **instant JTI revocation** (`401 TOKEN_REVOKED`) and **zero leakage** of internal host notes.
   - PIN-gated (salted `scrypt`) Zero-Leakage Client Schedule Portal (`/portal?portalToken=...`).
5. **1-Line Shadow-DOM Embeddable Booking Widget (`public/widget.js`)**
   - Drop `<script src="https://your-calforge/widget/wgt_acme_rev_live.js" defer></script>` into any website for a CSS-isolated modal slot picker that emits `window.addEventListener('calforge:booked', ...)`.
6. **Enterprise Security, Webhooks, Telemetry & Exports**
   - Scoped workspace-pinned RBAC API keys (`cf_adm_`, `cf_hst_`, `cf_pub_`, `cf_obs_`).
   - SSRF-guarded outbound webhooks (JSON / Slack Block Kit / Discord Embed) with dual-secret HMAC-SHA256 signing, replay tolerance, delivery log, 1-click replay, and automated reminder ticks (`booking.reminder_due`).
   - Real-time SSE stream (`/api/stream`), Prometheus `/metrics`, raw UTF-8 BOM (`0xEF 0xBB 0xBF`) formula-safe CSVs, XSS-safe printable A4 Executive Utilization HTML reports, Forensic JSON bundles, and tamper-evident SHA-256 audit hash chain.

## Quick Start
```bash
# Start CalForge Studio (default port 3024)
npm start

# Run automated verification suite (28 end-to-end & unit tests)
npm test
```

- **7-View Operations Studio:** `http://127.0.0.1:3024/`
- **Client Booking Portal:** `http://127.0.0.1:3024/portal`
- **Master Demo Admin Key:** `cf_adm_demo_master_key_calforge_2026`

## SDK & CLI Examples
```js
import { CalForgeClient, webhookVerifierMiddleware } from './sdk/index.js';

const cal = new CalForgeClient({
  baseUrl: 'http://127.0.0.1:3024',
  apiKey: 'cf_adm_demo_master_key_calforge_2026'
});

const slots = await cal.getAvailableSlots({
  workspaceSlug: 'acme-rev',
  eventSlug: 'product-demo-30m',
  startDate: '2026-12-10',
  endDate: '2026-12-12',
  timeZone: 'America/New_York'
});
```

```bash
node bin/calforge.js health
node bin/calforge.js analytics
node bin/calforge.js audit-verify
```
