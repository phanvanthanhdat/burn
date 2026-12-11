# TenantGate

> **Self-Hosted Enterprise SSO Broker (SAML 2.0 + OIDC), SCIM 2.0 Directory Sync, RBAC/ReBAC Policy Engine & Audited Support Impersonation Studio**  
> **Kill the "Enterprise SSO Tax" ($125/connection/mo at WorkOS, $1,000+/mo at Auth0 Enterprise) with a Zero-Dependency Node.js 18+ Single-Container Engine ($0–$5/mo OpEx).**

---

## Why TenantGate? (Commercial Value Proposition)

Every B2B SaaS startup hits the same enterprise deal blocker at $25k–$150k ACV:
- *"Do you support Okta / Microsoft Entra ID SAML 2.0 & OIDC SSO?"*
- *"Can our IT team self-configure SSO and SCIM 2.0 auto-deprovisioning so terminated employees lose access in seconds?"*
- *"Do you have fine-grained RBAC/ReBAC permissions and dual-control audited support impersonation for SOC2 CC6.1?"*

Hosted vendors charge **$125 per enterprise connection per month** (WorkOS) or **$1,000–$3,000+/month** (Auth0 Enterprise / Okta CIC). **TenantGate** ships all four enterprise identity pillars in one zero-dependency, self-hosted package with near-zero operating cost:

| Capability | WorkOS / Auth0 Enterprise | TenantGate (Self-Hosted Pro) |
|---|---|---|
| Unlimited SAML 2.0 + OIDC Connections | $125/connection/mo ($1,250/mo for 10 tenants) | **Unlimited ($0/connection)** |
| SCIM 2.0 Directory Sync (`/scim/v2`) + Instant Session Kill-Switch | $125/directory/mo extra | **Included** |
| Hybrid RBAC + Zanzibar-Lite ReBAC + ABAC Engine | Separate vendor (Permit/Oso/FGA) | **Included** |
| Dual-Control Audited Support Impersonation (RFC 8693 `act` JWT) | Build in-house | **Included** |
| Zero-Leakage Customer IT Admin Self-Serve Portal (`/portal`) | Enterprise Add-On | **Included** |
| SOC2 CC6.1 A4 Compliance Report + SHA-256 Tamper-Evident Audit Chain | Separate SIEM/Compliance tool | **Included** |

### Recommended Commercial Pricing
- **Managed SaaS:** `$49/mo` (Starter, up to 10 enterprise tenants) · `$129/mo` (Growth, 50 tenants) · `$199/mo` (Scale, unlimited tenants)
- **Self-Hosted Pro License:** `$299 one-time` (full source, unlimited tenants & connections, commercial deployment rights)

---

## Architecture & Security Highlights

- **Zero External Dependencies (`Node.js >= 18`):** Native `node:crypto` (`Ed25519`, `RSA-2048`, `AES-256-GCM`, `SHA-256`, `HMAC-SHA256`), `node:http`, `node:zlib`.
- **SAML 2.0 Service Provider Hardening:**
  - Auto-generated SP Metadata XML (`/api/sso/saml/:id/metadata.xml`) and Deflate+Base64 AuthnRequests.
  - Strict **XXE (`<!DOCTYPE`/`<!ENTITY`)** block, **XML Signature Wrapping (XSW)** single-assertion & Reference URI enforcement, SHA-256 canonical digest + RSA-SHA256 verification, Audience/Recipient/NotBefore/NotOnOrAfter validation, and Assertion ID replay cache.
- **OIDC + PKCE (`S256`) Broker:** Native `RS256`/`EdDSA`/`HS256` ID Token verification, `nonce` enforcement, `jti` replay protection, JIT provisioning, and IdP Group-to-Role reconciliation.
- **RFC 7643 / 7644 SCIM 2.0 Server (`/scim/v2`):**
  - `ServiceProviderConfig`, `Schemas`, `ResourceTypes`, `/Users` & `/Groups` CRUD, RFC 7644 filter parser (`eq`, `ne`, `co`, `sw`, `pr`, `and`, `or`), and `PatchOp` (`add`/`replace`/`remove`).
  - **Instant Deprovisioning Kill-Switch:** Deactivating (`active: false`) or deleting a user immediately revokes all active SSO sessions and impersonation sessions and emits signed `scim.user.deprovisioned` webhooks.
  - **Strict Tenant Pinning:** Every SCIM bearer token is cryptographically pinned to a single tenant (`404` on cross-tenant lookups).
- **Hybrid RBAC + Zanzibar-Lite ReBAC + ABAC Policy Engine:**
  - Role inheritance (`owner` → `admin` → `editor` → `viewer`), wildcard permissions (`invoices:*`), custom per-tenant roles.
  - Cycle-safe BFS tuple graph (`user -> member -> group -> relation -> folder -> parent -> doc`) with explainable access path output.
  - Zero-Eval ABAC guards: IP CIDR allowlist, Enforce-SSO password blocker, MFA requirements, and **Impersonation Destructive-Action Guard** (blocks `billing:delete_org`, `api_keys:rotate`, and all writes during read-only impersonation).
- **Dual-Control Audited Support Impersonation:**
  - Mandatory support ticket reference + business justification + hard-capped TTL (max 60 min).
  - Separation of duties (`SELF_APPROVAL_FORBIDDEN`): requester cannot approve their own request.
  - Mints RFC 8693 `act`-claim Ed25519 JWTs with instant kill-switch revocation and per-action audit trail.
- **Zero-Leakage Tenant IT Admin Self-Serve Portal (`/portal`):**
  - Short-lived HMAC-signed magic links scoped strictly to one tenant. Customer IT admins configure SAML/OIDC, copy ACS URL & SP Metadata, mint tenant-pinned SCIM tokens, and approve/deny support impersonation requests without ever seeing another tenant's data.
- **Zero-Downtime Ed25519 JWKS Rotation & Offline Sub-ms SDK Verification:**
  - Publishes `/.well-known/jwks.json` with active + previous keys so existing sessions stay valid during rotation.

---

## Quick Start

```bash
cd products/14-tenantgate
node src/server.js
```

Open the **7-View Enterprise Operations Studio** at `http://127.0.0.1:4140` (default dev admin key: `tg_adm_dev_admin_key_2026`).

### Environment Variables
| Variable | Default | Description |
|---|---|---|
| `PORT` | `4140` | HTTP server port |
| `HOST` | `127.0.0.1` | Bind interface (`0.0.0.0` in Docker) |
| `TENANTGATE_ADMIN_KEY` | `tg_adm_dev_admin_key_2026` | Bootstrap root admin API key |
| `TENANTGATE_MASTER_KEY` | dev default | 256-bit AES-GCM master key for secrets at rest |
| `TENANTGATE_PORTAL_SECRET` | random | HMAC secret for Tenant IT Admin Portal links |
| `TENANTGATE_DATA_FILE` | `./data/tenantgate-state.json` | Atomic JSON state persistence path |

---

## Official Zero-Dependency SDK (`sdk/index.js`)

```js
import { TenantGateClient, verifyTenantGateWebhook } from 'tenantgate/sdk';

const tg = new TenantGateClient({
  baseUrl: 'http://127.0.0.1:4140',
  apiKey: process.env.TENANTGATE_API_KEY
});

// 1. Offline sub-millisecond Ed25519 JWT verification via cached JWKS (auto-refreshes on key rotation)
const verified = await tg.verifySessionJwtLocal(sessionJwt);

// 2. Hybrid RBAC + ReBAC + ABAC access check with graph path explanation
const decision = await tg.checkAccess({
  tenantId: 'ten_acme',
  userId: 'usr_acme_elena',
  permission: 'docs:update',
  resource: 'doc:soc2_evidence_q4'
});

// 3. Express/Connect middlewares
app.delete(
  '/api/org/billing',
  tg.requireSession(),
  tg.blockDuringImpersonation(),
  tg.requirePermission('billing:delete_org'),
  deleteOrgHandler
);

// 4. Signed security webhook verification (supports dual-secret rotation)
app.post('/webhooks/tenantgate', verifyTenantGateWebhook(process.env.TG_WEBHOOK_SECRET), handler);
```

---

## Official CLI (`bin/tenantgate.js`)

```bash
node bin/tenantgate.js status
node bin/tenantgate.js tenants
node bin/tenantgate.js discover elena.chen@acme.com
node bin/tenantgate.js check ten_acme usr_acme_elena docs:update doc:soc2_evidence_q4
node bin/tenantgate.js verify-chain
node bin/tenantgate.js rotate-keys
node bin/tenantgate.js export-report --out soc2-evidence.html
```

---

## Automated Verification

```bash
node --test tests/tenantgate.test.js
```

Covers 20 end-to-end tests: AES-256-GCM AAD encryption, Ed25519/RS256 JWT + `alg:none` rejection, SSRF cloud metadata blocking, full SAML 2.0 handshake + XXE/XSW/replay attacks, OIDC + PKCE S256 + `jti` replay, SCIM 2.0 CRUD/filters/groups + instant session deprovisioning kill-switch + cross-tenant isolation, RBAC/ReBAC BFS graph + ABAC impersonation guards, dual-control impersonation lifecycle, zero-downtime JWKS key rotation, zero-leakage IT Admin Portal, dual-secret HMAC webhooks, live SSE streaming, SHA-256 audit chain tamper detection, formula-safe BOM CSV, XSS-safe A4 SOC2 HTML, Prometheus `/metrics`, SDK middlewares, CLI execution, and atomic disk persistence reload.
