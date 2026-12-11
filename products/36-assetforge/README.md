# AssetForge

**Self-Hosted IT Hardware & Endpoint Asset Inventory, MDM/Encryption Compliance Attestation, Employee Offboarding Return Custody Ledger & Zero-Leakage Equipment Handover Portal**

> Built for B2B SaaS IT, Security & Operations teams targeting **SOC2 CC6.1 / CC6.7** and **ISO 27001 A.5.9 / A.5.10 / A.7.14** — replacing Snipe-IT Pro, Allwhere & Firstbase per-device/retrieval taxes with a zero-dependency Node.js 18+ single-container server ($0–$5/mo OpEx).

---

## Commercial Positioning & Pricing

- **Managed SaaS**: `$29–$99/mo` Flat Team Pricing (unlimited assets, unlimited employees, zero per-laptop fees)
- **Self-Hosted Pro License**: `$239` one-time commercial license (full source, Docker-ready, air-gap capable)
- **Operating Cost**: `~$0–$5/mo` (zero external database or npm dependencies — atomic JSON persistence + Node.js native `crypto`)

---

## Core Capabilities

1. **Hardware Fleet Lifecycle & Integer-Cent Depreciation Engine**
   - Full custody state machine: `IN_STOCK → PENDING_HANDOVER → ASSIGNED → RETURN_REQUESTED → IN_TRANSIT → RETURNED_PENDING_WIPE → WIPED_READY → RETIRED` (plus `LOST_STOLEN` security lock).
   - Hard SOC2 CC6.7 guardrail: returned hardware (`RETURNED_PENDING_WIPE`) **cannot be reassigned** (`409 WIPE_CERTIFICATION_REQUIRED`) until it passes dual-control NIST SP 800-88 wipe certification.
   - Exact integer-cent straight-line depreciation, book value, salvage floor & 30-day warranty expiration radar.

2. **MDM / Full-Disk Encryption / EDR Compliance Matrix (SOC2 CC6.1 & CC6.7)**
   - Evaluates FileVault/BitLocker/LUKS encryption, MDM enrollment, EDR agent status, host firewall, OS patch currency, screen-lock timeout, stale check-in threshold, and signed handover receipts.
   - Time-boxed Security Compliance Exceptions (`POST /api/assets/:id/exception`) with automatic expiration during governance sweeps.
   - Cryptographic Ed25519 **Fleet Compliance Posture Snapshot Certificates (`AFCC1`)** verifiable offline via `/.well-known/jwks.json`.

3. **Employee Offboarding Return Custody & Buyout Valuation**
   - Automatically discovers all active devices held by a departing employee, computes total **At-Risk Book Value**, sets return SLA deadlines, tracks carrier/tracking numbers, logs IT intake condition/damage fees, and closes cases only when all hardware is wiped (`AFWC1`), documented lost, or buyout-approved (requiring MDM unenrollment confirmation).
   - Idempotent 24-hour cooldown Governance Sweep engine alerts on overdue offboarding returns, unencrypted/non-compliant endpoints, overdue handover signatures, expired exceptions, and expiring warranties.

4. **Dual-Control NIST SP 800-88 Media Sanitization Certificates (`AFWC1`)**
   - Enforces strict **Segregation of Duties (SoD)**: `verifierEmail` must never equal `operatorEmail` (`409 SELF_VERIFICATION_FORBIDDEN`).
   - Supports `CRYPTO_ERASE`, `PURGE_NVME`, `CLEAR_ZERO`, `MDM_REMOTE_WIPE`, and `PHYSICAL_DESTROY`.
   - Encrypts attached sanitization logs inside the AES-256-GCM Evidence Vault with AAD binding.

5. **Zero-Leakage PIN-Gated Employee Handover & Return Portal (`AFEP1`)**
   - Signed HMAC-SHA256 links with optional `scrypt`-hashed PIN protection and instant JTI revocation.
   - Strict zero-leakage isolation: employees see only their own devices (masked serials, zero purchase prices, zero internal notes, zero other employees).
   - Employees verify full serial number & accept policy terms to receive an instant **Ed25519 Handover Custody Certificate (`AFHC1`)**, or submit return shipment tracking during offboarding.

6. **AES-256-GCM AAD-Bound Encrypted Evidence Vault & Dual-Key Rotation**
   - Stores purchase invoices, FileVault/BitLocker recovery key escrow receipts, shipping labels, and wipe logs encrypted with AES-256-GCM + context-bound AAD.
   - Supports zero-downtime Vault KEK rotation (`POST /api/vault/rotate-key`) and zero-downtime Ed25519 JWKS rotation (`POST /api/jwks/rotate`).

7. **Audit Exports, SDK, CLI, Shadow-DOM Widget & Prometheus**
   - Formula-injection-safe UTF-8 BOM CSV exports (`assets.csv`, `offboarding.csv`, `audit.csv`), XSS-safe A4 Printable SOC2 CC6.1/CC6.7 Evidence Pack HTML, Printable Certificate HTML, Cryptographic Forensic Bundle JSON, SHA-256 tamper-evident audit chain, SSRF-guarded dual-secret HMAC webhooks, SSE live stream, Prometheus `/metrics`, 1-line Shadow-DOM endpoint compliance badge (`/widget/assetforge.js`), Official Zero-Dependency SDK + Express middlewares (`requireCompliantDevice`, `assetForgeWebhookMiddleware`), and Async CLI (`bin/assetforge.js`).

---

## Quick Start

```bash
node src/server.js
# Studio UI: http://127.0.0.1:3636
# Demo Admin Key: af_adm_demo_00000000000000000000000000000001
```

### Run Automated Test Suite

```bash
node --test tests/assetforge.test.js
```

### SDK & Zero-Trust Express Device Guard

```js
const {
  AssetForgeClient,
  requireCompliantDevice,
  verifyWipeCertificateOffline
} = require('./sdk');

const client = new AssetForgeClient({
  baseUrl: 'http://127.0.0.1:3636',
  apiKey: process.env.ASSETFORGE_API_KEY
});

// Gate sensitive internal admin routes to encrypted, MDM-compliant corporate devices
app.use('/internal-admin', requireCompliantDevice(client));
```

### CLI Usage

```bash
node bin/assetforge.js health
node bin/assetforge.js dashboard --key af_adm_demo_00000000000000000000000000000001
node bin/assetforge.js sweep --key af_adm_demo_00000000000000000000000000000001
node bin/assetforge.js audit-verify --key af_adm_demo_00000000000000000000000000000001
```
