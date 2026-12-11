# FormVault — Self-Hosted Headless Form Backend, Anti-Spam Shield, AES-256-GCM Lead Vault & Conditional Workflow Router

> **Replace Formspree ($10–$99/mo), Basin ($15–$149/mo) & Typeform submission caps with a zero-dependency, single-container Node.js 18+ encrypted lead vault.**  
> **OpEx:** ~$0–$5/mo | **Commercial Pricing Target:** $19–$69/mo Agency SaaS or $189 Self-Hosted Pro License

---

## Why FormVault?

Digital agencies managing 10–100 client websites and privacy-conscious SaaS teams face three painful problems with cloud form backends:
1. **Per-form & submission caps**: Formspree, Basin, and Getform charge steep monthly overages as client traffic scales.
2. **CAPTCHA conversion drop & bot spam**: Intrusive reCAPTCHA/hCaptcha puzzles hurt landing-page conversion by 10–25%, yet unprotected endpoints drown in disposable-email spam.
3. **PII data residency & client sharing friction**: Agencies cannot safely give each client access to their own leads without risking cross-client data leaks or GDPR/PDPD violations.

**FormVault solves all three in one zero-dependency Node.js 18+ binary:**
- **Universal Headless Ingest (`POST /f/:formKey`)**: Accepts `application/json`, `application/x-www-form-urlencoded`, and `multipart/form-data` (pure-JS parser, zero npm packages) plus optional `303 See Other` browser redirect and CORS origin allowlisting (`https://*.client.com`).
- **5-Layer Zero-CAPTCHA Anti-Spam Shield**:
  1. Configurable **Silent Honeypot** (returns fake `200 OK` to bots while quarantining the submission).
  2. **HMAC-Signed Render Timing Token (`_fv_ts`)** trapping superhuman bot submission speed (`< minSubmitMs`) and tampered tokens.
  3. **Disposable Email Domain Blocker** + per-form custom domain blocklists/allowlists.
  4. **Linear Zero-ReDoS Content Heuristics** (link density limits, known spam phrases, excessive uppercase ratio).
  5. **Per-IP Sliding-Window Rate Limiter (`429`)** & **Duplicate Payload Fingerprint Guard**.
- **AES-256-GCM Encrypted Lead Vault + Zero-Downtime Key Rotation**: Every PII field (`email`, `phone`, or custom `pii: true`) is encrypted at rest with AES-256-GCM and bound via AAD (`formId:submissionId:fieldName`). Rotate keys live (`POST /api/keys/rotate`) while keeping historic leads seamlessly decryptable.
- **Zero-Eval Conditional Workflow Router**: Prototype-safe AST (`eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `contains`, `in`, `exists`) + Dry-Run Simulator automatically tags leads, assigns reps, updates CRM status, routes to Slack/Discord/JSON webhooks, and renders `{{var}}` auto-replies.
- **Zero-Leakage Client Lead Portal (`/portal`)**: Issue form-pinned, HMAC-signed client links (optionally gated by salted `scrypt` PIN and instantly revocable via `jti`). Clients see ONLY their form's clean leads, update CRM statuses, and download Excel-ready UTF-8 BOM CSVs — with zero leakage of other clients, internal agency notes, IP hashes, or vault secrets.
- **GDPR / Vietnam Decree 13 PDPD Compliance**: 1-click Right-to-Erasure PII shredding (`POST /api/submissions/:id/shred-pii`), automated retention-TTL sweeps (`POST /api/maintenance/sweep`), tamper-evident SHA-256 hash-chained audit ledger, formula-safe BOM CSV exports, printable A4 Executive HTML reports, Forensic JSON bundles, and Prometheus `/metrics`.

---

## Quick Start

```bash
# Requires Node.js 18+ (0 external dependencies)
node products/21-formvault/src/server.js

# Run the 25-test automated verification suite
node --test products/21-formvault/tests/formvault.test.js
```

Open **http://127.0.0.1:3210** to launch the **7-View FormVault Operations Studio** (default dev API key: `fv_dev_master_key_2026`).

### Environment Variables
| Variable | Default | Description |
|---|---|---|
| `PORT` | `3210` | HTTP port |
| `HOST` | `127.0.0.1` | Bind host |
| `FORMVAULT_API_KEY` | `fv_dev_master_key_2026` | Master Admin API Key |
| `FORMVAULT_MASTER_SECRET` | `fv_master_secret_change_in_prod_2026` | KEK & HMAC signing master secret |
| `FORMVAULT_DATA_FILE` | `./data/formvault-state.json` | Atomic JSON state file path |
| `FORMVAULT_ALLOW_PRIVATE_WEBHOOKS` | `false` | Set `true` only for local dev webhook sinks |

---

## 1-Line Drop-In Widget & Headless HTML Integration

### Option A: Self-Contained 1-Line Widget (Auto-Renders Schema + Anti-Spam)
```html
<div data-formvault-embed="fv_your_form_key"></div>
<script src="https://forms.yourdomain.com/widget/fv_your_form_key.js" defer></script>
```

### Option B: Enhance Your Existing HTML `<form>`
```html
<form data-formvault="fv_your_form_key">
  <input name="full_name" required />
  <input name="email" type="email" required />
  <button type="submit">Request Demo</button>
</form>
<script src="https://forms.yourdomain.com/widget/fv_your_form_key.js" defer></script>
```

---

## Official Node.js SDK & Express Middleware (`sdk/index.js`)

```js
import { FormVaultClient, webhookVerifierMiddleware, formProxyMiddleware } from './sdk/index.js';

const fv = new FormVaultClient({
  baseUrl: 'http://127.0.0.1:3210',
  apiKey: process.env.FORMVAULT_API_KEY
});

const { form } = await fv.createForm({
  name: 'Agency Inbound Lead',
  clientName: 'Northstar Co',
  fields: [
    { name: 'email', type: 'email', required: true, pii: true },
    { name: 'budget', type: 'currency', required: true }
  ]
});

// Verify dual-secret HMAC webhooks in Express
app.post('/webhooks/formvault', webhookVerifierMiddleware({ secrets: [process.env.WH_NEW, process.env.WH_OLD] }), handler);

// Proxy backend form submits
app.post('/contact', formProxyMiddleware({ baseUrl: 'http://127.0.0.1:3210', formKey: form.formKey }));
```

---

## Official CLI (`bin/formvault.js`)

```bash
node bin/formvault.js status
node bin/formvault.js forms
node bin/formvault.js submissions --verdict clean
node bin/formvault.js spam-rescue sub_xxxxxxxx
node bin/formvault.js rotate-key
node bin/formvault.js portal-link frm_xxxxxxxx --label "Acme VP" --pin 7391
node bin/formvault.js audit-verify
node bin/formvault.js sweep
```

---

## Security & Architecture Highlights

- **AES-256-GCM Envelope Encryption**: Per-ring 256-bit DEKs wrapped with master KEK, authenticated with per-field AAD (`formId:submissionId:fieldName`).
- **SSRF Guard**: Blocks AWS/GCP/Azure metadata (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`), loopback, RFC1918, CGNAT, embedded credentials, and non-HTTP(S) schemes.
- **Scoped Form-Pinned RBAC Tokens**: `fv_adm_` (admin), `fv_agt_` (agent), `fv_ing_` (ingest), `fv_obs_` (observer — always receives masked PII).
- **Tamper-Evident SHA-256 Audit Ledger**: Every form change, submission, spam rescue, PII shred, key rotation, and portal revocation is hash-chained.
- **Formula-Injection-Safe BOM CSV**: Exact `0xEF 0xBB 0xBF` UTF-8 BOM prefix + RFC 4180 quoting and leading `'` neutralization for `=`, `+`, `-`, `@`, `\t`, `\r`.

---

## Commercial Packaging & Monetization Blueprint

| Tier | Price | Target Buyer | Included Value |
|---|---|---|---|
| **Agency Cloud Starter** | **$19 / mo** | Freelancers & Indie Makers | Unlimited forms, 5,000 submissions/mo, Anti-Spam Shield, Slack/Discord webhooks |
| **Agency Pro SaaS** | **$69 / mo** | Digital Agencies (10–100 Clients) | Unlimited client portals (PIN-gated), AES-256-GCM Vault, Workflow Router, Custom Domains |
| **Self-Hosted Pro License** | **$189 one-time** | Privacy-First Agencies & B2B SaaS | Full source + single-container deployment, unlimited seats/forms/submissions, zero OpEx lock-in |
