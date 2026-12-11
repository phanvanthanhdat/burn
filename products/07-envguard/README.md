# EnvGuard — Zero-Knowledge AES-256-GCM Team `.env` Vault, Drift Diffing & Ephemeral Secret Sharing

> **Stop paying per-seat Doppler/Infisical taxes and stop leaking client `.env` files in Slack.**  
> Zero-dependency Node.js 18+ commercial secret vault designed for digital agencies, dev shops, and 3–30 person engineering teams.

## Commercial Positioning & Pricing

| Tier | Price | Target Buyer | Highlights |
|---|---|---|---|
| **Flat Team SaaS** | **$19–$49/mo** (unlimited seats) | 3–30 person engineering teams & startups | Unlimited projects, environments, drift diffing, rotation radar, burn-after-read drops |
| **Self-Hosted Agency License** | **$179 one-time** | Digital agencies, dev shops, compliance-heavy teams | Single-container Node.js deploy, ~$0–$5/mo OpEx, per-client project DEK isolation, white-label A4 compliance reports |

## Key Capabilities

1. **AES-256-GCM Envelope Encryption with AAD Binding**:
   - Every project gets an isolated random 256-bit **Data Encryption Key (DEK)** wrapped by the Master **Key Encryption Key (KEK)**.
   - Every secret ciphertext is cryptographically bound via AAD to `(projectId, env, key, version)` — preventing cross-environment or cross-key ciphertext swapping.
   - **Zero-Downtime Master Key Rotation** (`POST /api/keyring/rotate`) re-wraps all Project DEKs and active shares atomically without downtime.
2. **Production `.env` Engine & Multi-Format Export**:
   - Handles multiline quotes, escapes, `export ` prefixes, inline comments, `${VAR}` interpolation with cycle detection.
   - Exports directly to `.env`, **JSON**, **Docker `--env-file`**, **Kubernetes `Secret` YAML (base64)**, and **POSIX Shell `export`**.
3. **Cross-Environment Drift Diffing (Safe Mode & 1-Click Sync)**:
   - Compare `development` ↔ `staging` ↔ `production` via **HMAC-SHA256 value fingerprints** without exposing plaintext production secrets.
   - 1-click sync missing keys to target environments and calculate Drift Parity Score (0–100%).
4. **Secret Leak & Hygiene Scanner + Schema Contract Validator**:
   - Detects Stripe Live keys, AWS `AKIA`, GitHub PATs, Slack tokens, PEM private keys, weak defaults (`changeme`, `password123`), trailing whitespace, and production keys leaked into `development`.
   - Enforces per-project `.env.schema` rules (`required`, `url`, `port`, `number`, `boolean`, `email`, `minLength`, regex `pattern`, `allowedValues`).
5. **Version History, Point-in-Time Rollback & Release Snapshots**:
   - Every edit preserves encrypted version history for 1-click rollback, plus named environment snapshots (`release-v2.4.0`) with full restore.
6. **Ephemeral Burn-After-Read Secret Drops (`/share/:id`)**:
   - Self-destructing links with configurable `maxViews`, TTL, optional `scrypt` passphrase layer, and **Browser Zero-Knowledge `#zk=` Web Crypto AES-256-GCM mode** where the decryption key never touches the server!
   - Cryptographic erasure (`encryptedPayload = null`) immediately upon burn/expiry (`410 Gone`).
7. **Least-Privilege Scoped Service Tokens, SSRF-Guarded Webhooks & SHA-256 Audit Chain**:
   - `evg_live_...` tokens scoped by project, environment, and permissions (`read`, `write`, `diff`, `share`) — stored only as SHA-256 hashes.
   - Tamper-evident SHA-256 hash-chained audit ledger (`GET /api/audit/verify`) with strict secret redaction.
   - Printable A4 Compliance Certificate HTML, Formula-Safe UTF-8 BOM CSV exports, Prometheus `/metrics`, and Forensic Audit Bundle JSON.

## Quick Start

```bash
# Start EnvGuard Studio + API (zero npm install required, Node.js 18+)
node src/server.js

# Open Operations Studio
# http://127.0.0.1:4700
# Default demo Admin API Key: envguard-demo-admin-key
```

### Environment Variables (Production Self-Hosting)

```bash
PORT=4700
HOST=0.0.0.0
ENVGUARD_ADMIN_KEY=<strong-admin-api-key>
ENVGUARD_MASTER_KEY=<64-hex-char-32-byte-master-key>
```

## Official Node.js SDK (`sdk/index.js`)

```js
import { EnvGuardClient, expressEnvGuardWebhook } from './sdk/index.js';

const client = new EnvGuardClient({
  baseUrl: 'http://127.0.0.1:4700',
  apiKey: process.env.ENVGUARD_TOKEN
});

// Inject decrypted secrets directly into process.env — zero .env files written to disk!
await client.injectProcessEnv('acme-saas-core', 'production');
```

## CLI Usage (`bin/envguard.js`)

```bash
# Inject secrets directly into child process memory (never writes .env to disk)
ENVGUARD_TOKEN=evg_live_... node bin/envguard.js run acme-saas-core staging -- node app.js

# Export Kubernetes Secret YAML
ENVGUARD_TOKEN=evg_live_... node bin/envguard.js pull acme-saas-core production --format k8s

# Offline secret leak scan in CI/CD
node bin/envguard.js scan .env.local --env development
```

## Running Automated Tests

```bash
node --test tests/envguard.test.js
```
