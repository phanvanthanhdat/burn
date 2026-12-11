# LinkForge — Self-Hosted Branded Short Links, Pure-JS Dynamic SVG QR Codes & Client Attribution Studio

> **Commercial Positioning:** Drop-in self-hosted alternative to **Bitly ($35–$300+/mo)**, **Dub.co ($24–$250+/mo)**, and **Rebrandly**, built for digital agencies managing multi-client campaigns, B2B SaaS growth teams, and e-commerce brands.
> **Operating Cost:** `$0–$5/mo` (Zero-Dependency Node.js 18+ single container, zero external databases required).
> **Monetization:** `$19–$79/mo` Flat Agency SaaS + `$199` Self-Hosted Pro License.

---

## Key Capabilities

1. **Sub-ms Branded Short Link & Multi-Domain Router (`/r/:slug`, `/q/:slug`)**
   - Multi-tenant agency workspaces with Host-header custom domain isolation (`go.acme.io`, `qr.saigonretail.vn`) and DNS CNAME/TXT verification.
   - Smart conditional routing rules (Zero-Eval): Country (ISO-2), OS (`ios`/`android`/`macos`/`windows`), Device (`mobile`/`tablet`/`desktop`), Language, Referrer domain, and UTC time windows.
   - Deterministic sticky weighted A/B split routing (SHA-256 bucketing, non-cacheable `302` enforcement) + Dry-Run Route Simulator.
   - Expiring links (`expiresAt`), scheduled launch (`startsAt`), click caps (`maxClicks`), graceful `expiredUrl` fallback, and salted `scrypt` Password-Gated VIP links.
   - Automatic OpenGraph Social Preview cards for `Twitterbot`, `LinkedInBot`, `Slackbot`, `facebookexternalhit`, `TelegramBot`, `WhatsApp`, and `Zalo`, while filtering search/script bots out of human click counts.

2. **Pure-JS ISO/IEC 18004 Dynamic SVG QR Code Studio (`/qr/:slug.svg`)**
   - 100% offline vector SVG QR code engine supporting Versions 1–15 across **all 4 Error Correction Levels (`L`, `M`, `Q`, `H`)** with GF(256) Reed-Solomon encoding and full mask penalty optimization.
   - Branded `square`, `dots`, and `rounded` module styles, custom colors, center monogram badge (auto-upgrades EC level to `H`), bottom CTA frame pill, and `ETag` / `304 Not Modified` caching.
   - Dedicated `/q/:slug` scan path tracks offline QR scans independently from online clicks.

3. **Zero-Leakage Client Attribution Portal (`/portal`)**
   - HMAC-signed, time-limited, optional PIN-gated client dashboards (`403 PIN_REQUIRED`) with instant JTI revocation.
   - Strictly strips agency internal margins, retainer fees, ad-spend notes, and PIN hashes.
   - Clients can view live human clicks, QR scans, conversions, revenue, and download branded A4 HTML reports or UTF-8 BOM CSVs.

4. **Conversion Attribution & 1-Line Embeddable Widget**
   - HttpOnly HMAC-signed `lf_clk` click attribution cookie + 1x1 transparent GIF conversion pixel (`/px/conv.gif`) + server-to-server `POST /api/conversions` with `orderId` idempotency.
   - A/B variant conversion rate (CVR), Revenue-Per-Click (RPC), and two-proportion Z-score lift calculation.
   - 1-line `<script src="/widget/:workspaceKey.js">` widget for client conversion tracking and declarative `[data-linkforge-qr]` badges.

5. **Enterprise Security, Compliance & DevOps**
   - Privacy-safe daily salted visitor hashing (zero raw IP persistence) + automated retention sweeps.
   - Scoped workspace-pinned RBAC API tokens (`lf_adm_`, `lf_mkt_`, `lf_pub_`, `lf_obs_`).
   - SSRF-guarded outbound webhooks (JSON, Slack Block Kit, Discord Embeds) with dual-secret HMAC-SHA256 rotation (`v1` + `v1_prev`) and 1-click delivery replay.
   - Tamper-evident SHA-256 audit chain (`/api/audit/verify`), OWASP formula-safe raw UTF-8 BOM CSVs, XSS-safe printable A4 HTML reports, Prometheus `/metrics`, Forensic Bundle JSON, and atomic disk persistence.

---

## Quick Start

```bash
cd products/22-linkforge
npm start
# Studio UI: http://127.0.0.1:3022
# Demo Admin Key: lf_admin_demo_key_2026
# Demo Client Portal PIN (Acme): 2026
```

Run the 26-test automated verification suite:

```bash
node --test tests/linkforge.test.js
```

---

## Official SDK & CLI

```js
import { LinkForgeClient, linkProxyMiddleware, webhookVerifierMiddleware } from './sdk/index.js';

const lf = new LinkForgeClient({ baseUrl: 'http://127.0.0.1:3022', apiKey: 'lf_admin_demo_key_2026' });
const { link } = await lf.createLink({
  workspaceId: 'ws_acme',
  slug: 'spring-2027',
  destinationUrl: 'https://acme.io/spring',
  utm: { utm_source: 'linkedin', utm_medium: 'paid', utm_campaign: 'spring_launch' }
});
const { svg } = await lf.getQrSvg(link.id, { ec: 'H', style: 'rounded', badge: 'ACME', label: 'SCAN ME' });
```

```bash
node bin/linkforge.js health
node bin/linkforge.js shorten --key lf_admin_demo_key_2026 --workspace ws_acme --slug promo --dest https://acme.io/promo
node bin/linkforge.js qr --key lf_admin_demo_key_2026 --id lnk_ab_launch --ec H --out promo.svg
node bin/linkforge.js audit-verify --key lf_admin_demo_key_2026
```
