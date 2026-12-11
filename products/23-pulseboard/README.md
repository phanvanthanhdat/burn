# PulseBoard — Self-Hosted Feature Voting, ARR-Weighted Roadmap & Changelog Studio

> **Replace Canny ($79–$359+/mo) & Productboard ($19–$80/maker/mo)** with a single-container, **zero-dependency Node.js 18+** product feedback, ARR/RICE prioritization, public roadmap, and embeddable changelog platform.

- **Commercial Pricing Model:** `$29–$99/mo` Flat Team SaaS or `$219` One-Time Self-Hosted Pro License
- **Operating Cost (OpEx):** `~$0–$5/mo` (single Node.js process, zero Redis, zero external database required, atomic JSON persistence)
- **Zero-Dependency Runtime:** Pure Node.js 18+ standard library (`node:http`, `node:crypto`, `node:fs`, `node:net`)

---

## Core Capabilities

1. **Multi-Workspace & Multi-Board Architecture**
   - Brandable workspaces (`brandName`, `primaryColor`, `customDomain`, `moderationMode`: `open` | `require_approval`, optional salted `scrypt` portal PIN).
   - Public and private internal-only boards with strict isolation.

2. **Exact Integer-Cent ARR Weighting & Per-Account Deduplication**
   - Tracks customer accounts with exact integer-cent MRR/ARR (`mrrCents`, `arrCents = mrrCents * 12`).
   - **Anti-Inflation Account Deduplication**: Multiple voters from the same company (`accountId`) only count that company's ARR **once** per feature, preventing enterprise vote-stuffing while tracking both `voteCount` and `uniqueAccountsCount`.
   - **CS / Sales Vote-on-Behalf**: Log customer votes with urgency (`blocker` / `important` / `nice_to_have`) and expansion/new-deal **Opportunity ARR**.
   - **RICE + Composite Scoring**: Ranks backlog by `arr`, `votes`, `rice`, `trending` (14-day half-life velocity), `composite`, or `newest`, with plan-tier filtering (`enterprise`, `growth`, `starter`, `free`).

3. **Live Duplicate Detection & Atomic Post Merging**
   - IDF-weighted token overlap + Jaccard similarity suggests existing requests as users type.
   - **Atomic Merge (`POST /api/posts/:id/merge`)**: Transfers unique votes, comments, and subscribers to the canonical post while deduplicating overlapping voters so ARR is never double-counted.

4. **Customer SSO & Zero-Leakage Customer Portal (`/portal`)**
   - **Zero-Password Customer SSO**: Sign a compact HMAC-SHA256 token in your SaaS backend (`signCustomerSsoToken`) to authenticate users and automatically link their trusted MRR/ARR weight.
   - **Strict Zero-Leakage Guarantee**: Internal PM/Sales notes (`isInternal: true`), customer emails, raw ARR/MRR figures, deal opportunity ARR, private boards, and workspace secrets are **never** exposed on `/api/portal/*`.
   - Optional workspace PIN gate (`/api/portal/unlock`), signed portal session links, and instant `JTI` revocation.

5. **Release Changelog Studio, Auto-Ship & RSS 2.0**
   - Zero-eval, XSS-safe Markdown-to-HTML renderer (escapes raw HTML first and blocks `javascript:`/`data:` URIs).
   - **1-Click Publish & Auto-Ship**: Publishing a changelog release automatically transitions linked feature posts to `shipped` and logs subscriber notifications.
   - Scheduled auto-publish tick (`/api/changelogs/tick`), emoji reactions (`🚀`, `❤️`, `👍`, `👀`), qualitative release sentiment feedback, unread counts, and public **RSS 2.0 XML** feed (`/feeds/:slug/changelog.xml`).

6. **1-Line Embeddable Changelog & Voting Widget (`/widget/:workspaceKey.js`)**
   - Shadow-DOM isolated floating launcher with live unread release badge and 3-tab drawer (**What's New**, **Top Ideas**, **Submit Idea**):
   ```html
   <script src="https://feedback.yourdomain.com/widget/pb_ws_xxx.js" data-position="bottom-right" async></script>
   ```

7. **Enterprise Security, Webhooks, Observability & Exports**
   - **Scoped Workspace-Pinned RBAC API Keys**: `pb_adm_` (Admin), `pb_pm_` (Product Manager), `pb_cs_` (Customer Success), `pb_pub_` (Public), `pb_obs_` (Observer).
   - **SSRF-Guarded Dual-Secret HMAC-SHA256 Webhooks**: JSON, Slack Block Kit, and Discord formats with zero-downtime secret rotation and 1-click delivery replay.
   - **Tamper-Evident SHA-256 Audit Chain**: Verifiable via `GET /api/audit/verify`.
   - **Live SSE Telemetry**: Real-time stream at `GET /api/stream`.
   - **Formula-Safe UTF-8 BOM CSVs**: Neutralizes Excel formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`) with raw `0xEF 0xBB 0xBF` BOM bytes.
   - **Printable A4 Executive Roadmap & ARR Impact HTML**: `GET /api/reports/roadmap.html`.
   - **Prometheus `/metrics`** & **Forensic JSON Export** (`GET /api/forensics/export`).

---

## Quick Start

```bash
cd products/23-pulseboard
npm start
# Studio UI:        http://127.0.0.1:3023/
# Customer Portal:  http://127.0.0.1:3023/portal?workspace=acme-cloud
# RSS 2.0 Feed:     http://127.0.0.1:3023/feeds/acme-cloud/changelog.xml
```

### Environment Variables
| Variable | Default | Description |
|---|---|---|
| `PORT` | `3023` | HTTP listen port |
| `HOST` | `127.0.0.1` | HTTP bind host |
| `PULSEBOARD_ADMIN_KEY` | `pb-admin-dev-key` | Master admin Bearer/X-API-Key |
| `PULSEBOARD_PORTAL_SECRET` | Derived from admin key | HMAC secret for signed portal session links |
| `PULSEBOARD_DATA_FILE` | `./data/pulseboard-state.json` | Atomic JSON persistence file |
| `PULSEBOARD_ALLOW_PRIVATE_WEBHOOKS` | `false` | Keep `false` in production (SSRF protection) |

---

## Official SDK & Express Middleware

```js
import {
  PulseBoardClient,
  signCustomerSsoToken,
  webhookVerifierMiddleware,
  pulseBoardWidgetMiddleware
} from './sdk/index.js';

const pb = new PulseBoardClient({
  baseUrl: 'http://127.0.0.1:3023',
  apiKey: process.env.PULSEBOARD_ADMIN_KEY
});

const { posts } = await pb.listPosts({ sortBy: 'arr' });
const ssoToken = signCustomerSsoToken(
  {
    externalId: 'usr_42',
    email: 'vp@enterprise.com',
    name: 'Elena Vance',
    accountId: 'acct_enterprise',
    accountName: 'Enterprise Corp',
    plan: 'enterprise',
    mrrCents: 450000
  },
  process.env.WORKSPACE_SSO_SECRET
);
```

## Official CLI

```bash
node bin/pulseboard.js health
node bin/pulseboard.js overview
node bin/pulseboard.js posts:list --sort arr
node bin/pulseboard.js posts:merge --source pst_dup --target pst_main
node bin/pulseboard.js changelog:publish --id chg_123
node bin/pulseboard.js audit:verify
node bin/pulseboard.js export:csv --out roadmap.csv
```

---

## Verification

```bash
npm test
# 26/26 automated tests PASS (zero external dependencies)
```
