# SignVault

**Self-Hosted Multi-Signer E-Signature Workflow, Template Studio, Native Ed25519 Completion Certificates & Tamper-Evident Legal Audit Ledger**

> Stop paying **$25–$65/user/month + per-envelope overages** to DocuSign or PandaDoc. Deploy SignVault in a single zero-dependency Node.js 18+ container for **$0–$5/month**, keep 100% of your contracts inside your own VPC, and verify every executed agreement offline forever with RFC 8032 Ed25519 cryptography.

---

## Why SignVault Beats DocuSign & PandaDoc

| Capability | DocuSign / PandaDoc | **SignVault** |
|---|---|---|
| **Pricing Model** | $25–$65/seat/mo + envelope caps & API surcharges | **Flat Team SaaS ($29–$99/mo)** or **$249 Self-Hosted Pro** (unlimited envelopes) |
| **Runtime & Infrastructure** | Multi-tenant SaaS lock-in, opaque data residency | **Zero npm dependencies**, single Node.js 18+ container, **$0–$5/mo OpEx** |
| **Cryptographic Proof** | Proprietary vendor PDF wrapper | **Native Ed25519 Completion Certificates (`SV1`)** + standard `/.well-known/signvault-keys.json` JWKS |
| **Offline Verification** | Requires vendor portal / account | **100% air-gapped offline verification** via SDK or CLI (`node:crypto` only) |
| **Audit Trail Integrity** | Standard event log | **Tamper-evident SHA-256 hash-chained Legal Audit Ledger** (`GET /api/audit/verify`) |
| **Signer Data Isolation** | Shared session risk | **Zero-Leakage Signer Portal** (HMAC-SHA256 magic links, instant JTI revocation, optional Scrypt PIN 2FA) |
| **Developer Experience** | Heavy OAuth JWT setup + paid API tiers | **Official Zero-Dep ESM SDK**, **Express Middleware**, **CLI**, **SSE**, & **Dual-Secret Webhooks** |

---

## Security & Legal Compliance Architecture

SignVault is engineered for **U.S. ESIGN Act**, **UETA**, and **EU eIDAS** simple/advanced electronic signature evidence requirements out of the box:

- **Native Ed25519 Completion Certificates (`SV1`)**: When all required signers finish, SignVault seals the canonicalized document SHA-256, signer evidence hashes, IP/UA metadata, legal consent timestamp, and audit-chain head hash with an Ed25519 signature.
- **Zero-Downtime Dual-Key Rotation**: `POST /api/keys/rotate` activates a fresh Ed25519 keypair while keeping retired public keys published in `/.well-known/signvault-keys.json`, so historical contracts verify offline indefinitely.
- **AES-256-GCM Secret Encryption at Rest**: All Ed25519 private keys and webhook signing secrets are encrypted with AES-256-GCM + context-bound AAD (`ed25519:<keyId>`, `webhook:<url>`).
- **Zero-Leakage Signer Portal & Salted Scrypt 2FA**: Signers access `/portal` via HMAC-SHA256 signed magic links with instant JTI revocation (`POST /api/portal/revoke`) and optional salted Scrypt PIN gates. Internal notes, admin metadata, and other signers' emails/field values are never exposed to the portal.
- **XSS-Proof Drawn & Typed Signatures**: Drawn SVG signatures are strictly validated against an SVG path-command whitelist (`^[MmLlHhVvCcSsQqTtAaZz0-9.,\s+-]+$`); contract bodies are rendered safely with HTML escaping.
- **Tamper-Evident SHA-256 Audit Chain**: Every lifecycle mutation appends a sequentially numbered SHA-256 hash-linked entry (`prevHash -> entryHash`). Any single-byte edit breaks verification immediately.
- **Scoped RBAC API Tokens & Template Pinning**: Four roles (`admin`, `sender`, `legal`, `observer`) with hashed token storage (`sv_adm_`, `sv_snd_`, `sv_lgl_`, `sv_obs_`) and optional `allowedTemplateIds` pinning.
- **SSRF-Protected Dual-Secret Webhooks**: Blocks cloud metadata (`169.254.169.254`, `metadata.google.internal`), loopback, and private RFC1918/IPv6 ranges by default; signs deliveries with `t=<sec>,v1=<hex>[,v1_prev=<hex>]` for zero-downtime secret rotation.
- **Formula-Safe Compliance Exports**: UTF-8 BOM CSV exports neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`), alongside printable Executed Contract HTML, Compliance Reports, Forensic JSON bundles, and Prometheus `/metrics`.

---

## Quickstart

### 1. Run Locally (Node.js 18+, Zero `npm install` Required)

```bash
cd products/20-signvault
node src/server.js
```

SignVault starts immediately on **`http://127.0.0.1:3020`** with seeded demo templates and envelopes:

- **Operations Studio UI**: `http://127.0.0.1:3020/`
- **Signer Portal UI**: `http://127.0.0.1:3020/portal`
- **Public Ed25519 JWKS**: `http://127.0.0.1:3020/.well-known/signvault-keys.json`
- **Default Demo Admin Key**: `sv_admin_demo_key_2026` *(override in production!)*

### 2. Environment Variables (Production / Single-Container)

```bash
PORT=3020
HOST=0.0.0.0
SIGNVAULT_ADMIN_KEY=sv_adm_replace_with_strong_secret
SIGNVAULT_MASTER_SECRET=replace_with_64_char_random_hex
SIGNVAULT_DATA_FILE=/data/signvault-state.json
SIGNVAULT_ALLOW_PRIVATE_WEBHOOKS=false
```

### 3. Run Test Suite

```bash
npm test
```

---

## HTTP API Reference

All `/api/*` endpoints (except `/api/certificates/verify` and `/api/portal/*`) require `Authorization: Bearer <API_KEY>` (or `X-Api-Key`).

| Method | Endpoint | Auth / Role | Description |
|---|---|---|---|
| `GET` | `/health` | Public | Service health, envelope counts, active key count |
| `GET` | `/.well-known/signvault-keys.json` | Public | Ed25519 JWKS (active & retired keys for offline verification) |
| `POST` | `/api/certificates/verify` | Public | Online verification of any `{ certificate }` payload |
| `GET` | `/metrics` | Any Token | Prometheus text metrics exposition |
| `GET` | `/api/stream` | Any Token | Real-time Server-Sent Events (SSE) stream |
| `GET` | `/api/overview` | Any Token | Workspace analytics, audit chain status & recent envelopes |
| `GET` | `/api/templates` | Any Token | List templates (respects token template pinning) |
| `POST` | `/api/templates` | `admin`, `legal` | Create versioned contract template with variables & fields |
| `GET` | `/api/templates/:id` | Any Token | Retrieve single template |
| `PUT` | `/api/templates/:id` | `admin`, `legal` | Update template (auto-bumps version on body changes) |
| `POST` | `/api/templates/:id/preview` | Any Token | Render contract preview text & safe HTML with `{ variables }` |
| `GET` | `/api/envelopes` | Any Token | List/filter envelopes (`?status=&q=`) |
| `POST` | `/api/envelopes` | `admin`, `sender`, `legal` | Create envelope (set `autoSend: true` to issue links immediately) |
| `POST` | `/api/envelopes/bulk` | `admin`, `sender` | Bulk-create/send personalized envelopes from a template |
| `GET` | `/api/envelopes/:id` | Any Token | Retrieve sanitized envelope details |
| `POST` | `/api/envelopes/:id/send` | `admin`, `sender`, `legal` | Send draft envelope and issue active-turn portal links |
| `POST` | `/api/envelopes/:id/void` | `admin`, `sender`, `legal` | Void active envelope with `{ reason }` |
| `POST` | `/api/envelopes/:id/remind` | `admin`, `sender` | Trigger manual reminder for pending signers |
| `GET` | `/api/envelopes/:id/certificate` | Any Token | Retrieve sealed `SV1` completion certificate + verification |
| `POST` | `/api/envelopes/:id/verify` | Any Token | Re-verify envelope completion certificate against server keys |
| `GET` | `/api/envelopes/:id/executed.html` | Any Token | Printable executed contract HTML with embedded SVG signatures |
| `POST` | `/api/envelopes/:id/signers/:sid/portal-link` | `admin`, `sender`, `legal` | Issue/rotate a signer magic link (`{ ttlSeconds }`) |
| `POST` | `/api/envelopes/:id/signers/:sid/reassign` | `admin`, `sender`, `legal` | Reassign pending signer (`{ name, email }`) |
| `POST` | `/api/portal/revoke` | `admin`, `sender`, `legal` | Immediately revoke a signer portal link by `{ jti, reason }` |
| `GET` | `/api/portal/envelope` | Portal Token | Zero-leakage signer view (optional `X-Access-Code` PIN) |
| `POST` | `/api/portal/unlock` | Portal Token | Verify signer Scrypt PIN (`{ accessCode }`) |
| `POST` | `/api/portal/sign` | Portal Token | Submit consent, field values & typed/drawn signature |
| `POST` | `/api/portal/decline` | Portal Token | Decline to sign with `{ reason }` |
| `GET` | `/api/portal/certificate` | Portal Token | Download completion certificate once envelope completes |
| `GET` | `/api/portal/executed.html` | Portal Token | Download executed contract HTML once completed |
| `GET` | `/api/keys` | Any Token | List sanitized Ed25519 signing keys |
| `POST` | `/api/keys/rotate` | `admin` | Zero-downtime Ed25519 signing key rotation |
| `GET` | `/api/tokens` | `admin` | List scoped RBAC API tokens |
| `POST` | `/api/tokens` | `admin` | Issue scoped RBAC token (`name`, `role`, `allowedTemplateIds`) |
| `POST` | `/api/tokens/:id/revoke` | `admin` | Revoke an API token |
| `GET` | `/api/webhooks` | Any Token | List configured webhook endpoints |
| `POST` | `/api/webhooks` | `admin` | Register SSRF-validated webhook endpoint |
| `POST` | `/api/webhooks/:id/rotate` | `admin` | Rotate webhook signing secret (enables dual-secret grace period) |
| `DELETE` | `/api/webhooks/:id` | `admin` | Delete webhook endpoint |
| `GET` | `/api/webhooks/deliveries` | Any Token | Inspect recent webhook delivery attempts |
| `GET` | `/api/audit` | Any Token | Query legal audit trail (`?envelopeId=&limit=`) |
| `GET` | `/api/audit/verify` | Any Token | Cryptographically verify entire SHA-256 audit chain |
| `POST` | `/api/maintenance/sweep` | `admin`, `sender` | Run expiration & scheduled reminder sweep (`{ simulatedNow }`) |
| `GET` | `/api/exports/envelopes.csv` | Any Token | Formula-safe UTF-8 BOM CSV export of envelopes |
| `GET` | `/api/exports/audit.csv` | Any Token | Formula-safe UTF-8 BOM CSV export of audit log |
| `GET` | `/api/exports/compliance.html` | Any Token | Executive HTML compliance & cryptographic summary report |
| `GET` | `/api/exports/forensic.json` | `admin`, `legal` | Complete forensic JSON bundle (JWKS, envelopes, audit chain) |

---

## Official Zero-Dependency Node.js SDK

Import directly from `./sdk/index.js` (or `signvault` package export). Zero external dependencies—built purely on Node.js 18+ native `fetch` and `node:crypto`.

### Full Lifecycle Example

```js
import { SignVaultClient } from './sdk/index.js';

const sv = new SignVaultClient({
  baseUrl: 'http://127.0.0.1:3020',
  apiKey: process.env.SIGNVAULT_ADMIN_KEY || 'sv_admin_demo_key_2026',
  timeoutMs: 10000
});

// 1. Create & immediately send a sequential NDA envelope
const { envelope, portalLinks } = await sv.createEnvelope({
  templateId: 'tpl_mutual_nda',
  title: 'Acme Corp Mutual NDA',
  autoSend: true,
  variables: {
    effective_date: '2026-12-05',
    disclosing_party: 'SignVault Inc.',
    receiving_party: 'Acme Corp',
    include_non_solicit: true
  },
  signers: [
    { name: 'Alice Chen', email: 'alice@signvault.io', role: 'party_a' },
    { name: 'Bob Rivera', email: 'bob@acme.example', role: 'party_b', accessCode: '849201' }
  ]
});

console.log('Envelope ID:', envelope.id);
console.log('First signer link:', `${sv.baseUrl}${portalLinks[0].portalPath}`);

// 2. Verify audit chain & export compliance artifacts
const audit = await sv.verifyAuditChain();
console.log('Audit chain valid:', audit.valid, 'Entries:', audit.checked);
```

### Offline Ed25519 Certificate Verification (Air-Gapped)

Verify any executed agreement locally with zero network calls—even years after decommissioning a server—using exported JWKS JSON or a single SPKI PEM public key:

```js
import fs from 'node:fs';
import { verifyCertificateOffline } from './sdk/index.js';

const certificate = JSON.parse(fs.readFileSync('./certificate.json', 'utf8'));
const jwks = JSON.parse(fs.readFileSync('./signvault-keys.json', 'utf8'));

// Works with JWKS ({ keys: [...] }), an array of key records, a single JWK, or a PEM string
const result = verifyCertificateOffline(certificate, jwks);

if (!result.valid) {
  throw new Error(`Tampered or untrusted certificate: ${result.reason}`);
}

console.log('Verified Certificate:', result.certificateId);
console.log('Executed SHA-256:', result.executedContentSha256);
console.log('Signed With Key:', result.keyId, `(${result.keyStatus})`);
```

### Express / Connect Middleware (Webhooks + Contract-Gated Routes)

```js
import express from 'express';
import {
  SignVaultClient,
  webhookVerifierMiddleware,
  requireExecutedEnvelopeMiddleware
} from './sdk/index.js';

const app = express();
const sv = new SignVaultClient({
  baseUrl: process.env.SIGNVAULT_URL,
  apiKey: process.env.SIGNVAULT_API_KEY
});

// Capture raw body for exact HMAC-SHA256 webhook verification
app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf.toString('utf8');
    }
  })
);

// 1. Verify dual-secret HMAC-SHA256 webhooks with 5-minute replay protection
app.post(
  '/webhooks/signvault',
  webhookVerifierMiddleware({
    secret: process.env.SIGNVAULT_WEBHOOK_SECRET,
    previousSecret: process.env.SIGNVAULT_WEBHOOK_PREV_SECRET || null,
    toleranceSeconds: 300
  }),
  (req, res) => {
    console.log('Verified event:', req.signvaultWebhook.event, req.signvaultWebhook.deliveryId);
    res.json({ received: true });
  }
);

// 2. Block customer provisioning until the MSA envelope is completed AND Ed25519-verified offline
app.post(
  '/api/provision-tenant/:envelopeId',
  requireExecutedEnvelopeMiddleware({
    client: sv,
    verifyOffline: true
  }),
  (req, res) => {
    res.json({
      provisioned: true,
      envelopeId: req.signvaultEnvelope.id,
      certificateId: req.signvaultEnvelope.certificate.payload.certificateId
    });
  }
);
```

---

## Command-Line Interface (`signvault`)

Run directly via `node bin/signvault.js` (or `signvault` when linked globally):

```bash
# Check health & workspace overview
node bin/signvault.js health
node bin/signvault.js overview

# List templates & filter envelopes
node bin/signvault.js templates
node bin/signvault.js envelopes --status completed --json

# Send a draft envelope & issue a fresh signer portal link
node bin/signvault.js send env_abc123
node bin/signvault.js portal-link env_abc123 sgn_def456

# Verify an Ed25519 completion certificate (by envelope ID or local JSON file)
node bin/signvault.js verify-cert env_abc123
node bin/signvault.js verify-cert ./certificate.json --jwks ./signvault-keys.json

# Rotate Ed25519 signing keys (zero-downtime) & audit the SHA-256 chain
node bin/signvault.js rotate-key
node bin/signvault.js audit-verify

# Trigger expiration/reminder sweep & export compliance archives
node bin/signvault.js sweep --now 2026-12-31T00:00:00Z
node bin/signvault.js export envelopes.csv --out ./exports/envelopes.csv
node bin/signvault.js export audit.csv --out ./exports/audit.csv
node bin/signvault.js export compliance.html --out ./exports/compliance.html
node bin/signvault.js export forensic.json --out ./exports/forensic.json
```

**Global CLI Flags**: `--url`, `--key`, `--out`, `--jwks`, `--status`, `--q`, `--now`, `--json`.
Exit codes follow POSIX conventions: `0` on success / valid cryptographic verification, `1` on invalid certificate, broken audit chain, or API error.

---

## Commercial Licensing & Pricing Tiers

SignVault is designed for high-margin solo/team SaaS hosting and frictionless self-hosted enterprise adoption:

| Tier | Price | Target Buyer | Included |
|---|---|---|---|
| **Team Starter (Hosted SaaS)** | **$29 / month** (flat, unlimited seats) | Agencies, freelancers, startups | Unlimited templates, 250 envelopes/mo, Ed25519 certificates, webhook automation, CSV/HTML compliance exports |
| **Growth Team (Hosted SaaS)** | **$99 / month** (flat, unlimited seats) | B2B SaaS, legal ops, recruiting firms | Unlimited envelopes, bulk send, Scrypt PIN 2FA, scoped RBAC tokens, forensic JSON bundles, custom domain |
| **Self-Hosted Pro License** | **$249 one-time** (per organization) | Privacy-first enterprises, regulated industries, VPC deployments | Full source code + single-container Docker deployment, unlimited envelopes & users forever, air-gapped Ed25519 offline verification SDK/CLI, 12 months of updates |

---

## License

MIT — See `package.json` for details.
