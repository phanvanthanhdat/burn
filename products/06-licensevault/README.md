# LicenseVault — Self-Hosted Ed25519 Software License Key & Seat Activation Server

> **Zero-Dependency Node.js 18+ Commercial Licensing Infrastructure**  
> Native **Ed25519 asymmetric offline activation certificates (`.lic`)**, **node-locked & floating machine seat caps**, **perpetual + maintenance update windows**, **Stripe/Paddle HMAC billing auto-provisioning**, **self-service customer seat portal**, and **SHA-256 tamper-evident audit chain**.  
> **OpEx:** ~$0–$5/mo (single container or VPS, zero external DB required).

---

## Why LicenseVault?

Commercial software vendors, indie SaaS founders, CLI/plugin authors, and self-hosted Pro toolmakers routinely pay **$29–$299+/mo** to hosted licensing providers (Keygen, Cryptlex, LemonSqueezy) — and still lose enterprise deals that require **air-gapped offline Ed25519 verification** without phone-home calls.

**LicenseVault** replaces expensive SaaS licensing vendors with a self-hosted, zero-dependency Node.js server you own completely:

- **Native Ed25519 Offline Certificates (`LV1.<payload>.<signature>`)**: Verify licenses inside air-gapped VPCs or offline desktops using ONLY your embedded Ed25519 Public Key PEM — zero network calls, immune to payload tampering, clock rollback, or machine cloning.
- **Zero-Downtime Ed25519 Key Rotation**: Rotate product signing keys anytime while maintaining a dual-key public verification ring (`previousKeys`) so existing customer `.lic` certificates never break.
- **Typo-Proof Checksummed License Keys**: Unambiguous Base32 format (`PREFIX-XXXX-XXXX-XXXX-CCCC`) with embedded CRC-16/CCITT check segment to catch typos client-side before touching the network.
- **4 Commercial Licensing Models**:
  - `NODE_LOCKED`: Hard cap on activated machines (`maxMachines`), idempotent re-activation, manual seat transfer.
  - `FLOATING`: Concurrent seat pool with heartbeat leases (`leaseTtlSec`) and automatic stale-seat reaping for CI/CD & K8s pods.
  - `PERPETUAL_WITH_UPDATES`: Lifetime access to software versions released before `updatesUntil` / `maxAllowedVersion` (JetBrains-style fallback licensing).
  - `SUBSCRIPTION` / `TRIAL`: Time-bounded licenses with configurable `gracePeriodDays` soft-warning window.
- **Cryptographic Billing Provisioning**: Real `Stripe-Signature` (`t=...,v1=...` with ±300s replay guard), `Paddle` (`ts=...;h1=...`), and `Generic HMAC-SHA256` webhook verification with event ID idempotency (`checkout.session.completed` → provision, `invoice.paid` → renew, `charge.refunded` → revoke).
- **Customer Self-Service Seat Portal (`/portal`)**: Let customers release old laptops, transfer seats, download `.lic` offline files, and print A4 License Certificates without opening support tickets — with **zero leakage** of private keys, key hashes, or internal admin notes.
- **Enterprise Observability & Compliance**: SHA-256 hash-chained audit ledger, SSRF-guarded signed outbound lifecycle webhooks, Formula-Safe UTF-8 BOM Excel CSV export, Printable A4 License Certificate HTML, Forensic Compliance Bundle JSON, and Prometheus `/metrics`.

---

## Quick Start (Zero Dependencies)

Requires **Node.js 18+**. No `npm install` needed.

```bash
# Start the server (pre-seeded with 3 realistic demo products & Ed25519 keys)
node src/server.js

# Run the full 14-test automated verification suite
node --test tests/licensevault.test.js
```

Open in your browser:
- **Operations Studio (Admin UI):** `http://127.0.0.1:3060/` (Default dev key: `lv_admin_dev_key_2026`, override with `LICENSEVAULT_API_KEY`)
- **Customer Self-Service Portal:** `http://127.0.0.1:3060/portal`

---

## Official Zero-Dependency SDK (`sdk/index.js`)

### 1. Online Activation + Air-Gapped Offline Fallback

```js
import { LicenseVaultClient, generateMachineFingerprint } from './sdk/index.js';

const client = new LicenseVaultClient({
  baseUrl: 'https://licenses.yourdomain.com',
  productSlug: 'agentgate-enterprise',
  machineFingerprint: generateMachineFingerprint({ installId: 'node-01' }),
  publicKeyPem: process.env.PRODUCT_ED25519_PUBLIC_KEY // Optional hard-pinned offline root key
});

// Activate once (caches signed Ed25519 .lic certificate locally)
const activation = await client.activate('AGPRO-XXXX-XXXX-XXXX-CCCC');

// Runtime validation: uses server when online, falls back to Ed25519 offline cert during outages
const check = await client.validateWithOfflineFallback('AGPRO-XXXX-XXXX-XXXX-CCCC', {
  requiredFeature: 'sso'
});

if (!check.valid) {
  throw new Error(`License invalid (${check.code}): ${check.reason}`);
}
```

### 2. Pure Air-Gapped Offline Verification (Zero Network)

```js
import fs from 'node:fs';
import { verifyOfflineCertificate } from './sdk/index.js';

const licFile = JSON.parse(fs.readFileSync('./customer.lic', 'utf8'));
const result = verifyOfflineCertificate(licFile.token, EMBEDDED_PUBLIC_KEY_PEM, {
  machineFingerprint: 'prod-k8s-node-01',
  requiredFeature: 'airgapOfflineCert'
});

console.log(result.valid, result.payload.entitlements);
```

### 3. Drop-In Express / HTTP Middleware

```js
import { expressLicenseGuard } from './sdk/index.js';

app.use('/api/enterprise', expressLicenseGuard({
  client,
  licenseKey: process.env.APP_LICENSE_KEY,
  requiredFeature: 'sso'
}));
```

---

## API Reference Summary

### Public Runtime API (No Admin Key Required)
- `GET /api/v1/products/:slug/public-key` — Fetch product Ed25519 public key ring (active + rotated keys)
- `POST /api/v1/activate` — Activate machine seat & mint signed Ed25519 offline certificate
- `POST /api/v1/validate` — Validate key, maintenance window, grace state & refresh certificate
- `POST /api/v1/heartbeat` — Renew floating seat lease
- `POST /api/v1/deactivate` — Release machine seat
- `POST /api/v1/verify-offline` — Stateless Ed25519 certificate verification helper

### Public Customer Self-Service Portal API (Zero Admin Data Leakage)
- `POST /api/portal/lookup` — View seat usage & entitlements by license key
- `POST /api/portal/deactivate` — Self-service machine seat transfer
- `POST /api/portal/download-lic` — Download portable `.lic` offline certificate
- `POST /api/portal/certificate-html` — Render printable A4 commercial License Certificate

### Billing Webhook Ingress (Cryptographically Signed)
- `POST /api/webhooks/billing/stripe` — Verifies `Stripe-Signature` (`t=...,v1=...`)
- `POST /api/webhooks/billing/paddle` — Verifies `Paddle-Signature` (`ts=...;h1=...`) / `X-Signature`
- `POST /api/webhooks/billing/generic` — Verifies HMAC-SHA256 `X-Signature`

### Admin Operations API (`X-API-Key` or `Authorization: Bearer`)
- `GET /api/admin/dashboard` — Revenue (MRR/ARR/One-Time), seat utilization, audit health
- `GET/POST /api/admin/products` & `POST /api/admin/products/:id/rotate-key`
- `GET/POST /api/admin/policies`
- `GET/POST /api/admin/licenses` & `POST /api/admin/licenses/:id/(revoke|suspend|reinstate|renew|offline-cert)`
- `GET /api/admin/licenses/:id/certificate.html` — Printable A4 certificate
- `DELETE /api/admin/licenses/:id/machines/:machineId` — Force seat eviction
- `POST /api/admin/leases/reap` — Reap stale floating leases
- `GET/POST/DELETE /api/admin/webhooks` — SSRF-guarded outbound lifecycle hooks
- `GET /api/admin/audit` — Verify SHA-256 tamper-evident chain
- `GET /api/admin/export/licenses.csv` — Formula-Safe UTF-8 BOM Excel CSV
- `GET /api/admin/export/forensic-bundle.json` — Compliance & public key verification bundle
- `GET /metrics` — Prometheus exposition format metrics

---

## Commercialization & Packaging

- **Managed SaaS Tiers:** Indie `$29/mo` (up to 1,000 active licenses) · Growth `$59/mo` (10,000 licenses + Stripe/Paddle sync) · Scale `$99/mo` (unlimited + custom domain portal).
- **Self-Hosted Pro License:** `$249` one-time (perpetual source + 1 year of updates — dogfooded directly with LicenseVault itself!).
- **Deployment Footprint:** Single Node.js 18+ process, `<35MB` RAM, atomic JSON persistence (zero DB licensing/hosting cost).
