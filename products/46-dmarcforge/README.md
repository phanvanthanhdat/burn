# DMARCForge v1.0.0

**Self-Hosted Email Deliverability, DMARC RUA/RUF Forensic Analyzer, SPF 10-Lookup Flattening Guard, DKIM Rotation & BIMI/MTA-STS Policy Studio & Zero-Leakage Client Deliverability Portal**

> Replace **Valimail ($500–$2,500/mo)**, **dmarcian**, **EasyDMARC**, and **PowerDMARC** per-domain & per-message taxes with a single zero-dependency Node.js 18+ container costing **$0–$5/mo** to self-host.

---

## Commercial Positioning & Monetization

- **Target Buyers:** B2B SaaS Growth/Security/IT teams, Digital Agencies & MSPs managing 10–200 client domains, Fintechs enforcing Google & Yahoo 2024+ Bulk Sender mandates.
- **Pricing Tiers:**
  - **Flat Agency / Team SaaS:** `$29–$129/mo` (unlimited domains & RUA volume)
  - **Self-Hosted Pro License:** `$249` one-time (Docker / single Node.js binary, air-gapped ready)
- **Operating Cost (OpEx):** `$0–$5/mo` (zero external databases, zero npm runtime dependencies, native `node:crypto` + `node:zlib` + atomic JSON ledger).

---

## Core Capabilities

1. **RFC 7489 DMARC RUA XML / Gzip / Zlib / PKZIP Ingestion Engine (`src/rua-engine.js`)**
   - Native decompression for raw XML, Base64 XML, `.xml.gz` (`zlib.gunzipSync`), zlib deflate, and single-entry `.zip` PKZIP attachments.
   - Strict (`s`) and Relaxed (`r`) organizational-domain alignment evaluation (multi-label public-suffix aware: `.co.uk`, `.com.au`, `.com.vn`, etc.).
   - Built-in Known ESP Fingerprinter (Google Workspace, Microsoft 365, Amazon SES, SendGrid, Postmark, Mailgun, HubSpot, Mailchimp, Salesforce, Zendesk, Stripe) separating **Aligned Pass**, **Shadow-IT Unaligned Senders**, and **Active Spoofing Attacks**.
   - Idempotent `(org_name, report_id, domain)` deduplication + PII-safe RUF forensic failure ingestion.
2. **RFC 7208 SPF 10-Lookup Recursive Graph Analyzer & Automated Flattener (`src/spf-engine.js`)**
   - Walks recursive `include:` / `redirect=` trees with cycle detection (`SPF_INCLUDE_LOOP`), exact 10-lookup PermError counter, void-lookup counter (max 2), deprecated `ptr` & dangerous `+all` detection, and 255-byte TXT / 512-byte UDP packet checks.
   - Compiles bloated multi-ESP SPF trees (e.g. `13/10 PermError`) down to `0/10` flattened `ip4:`/`ip6:` TXT chunks and issues an Ed25519-signed `DMSP1` compliance certificate.
3. **Safe DMARC Policy Promotion Gate, DKIM Dual-Control Rotation & BIMI/MTA-STS Studio (`src/policy-engine.js`)**
   - Hard Safe-Enforcement Gate (`409 ENFORCEMENT_GATE_BLOCKED`) prevents breaking legitimate email by blocking `p=quarantine`/`p=reject` rollouts when alignment `< 95%`, Shadow-IT senders exist, or SPF is in PermError — with audited `admin`-only break-glass override and Ed25519 `DMAR1` attestation.
   - Real SPKI DER RSA/Ed25519 DKIM key strength inspector (flags `<2048-bit` legacy keys and stale `>180d` selectors) + strict Segregation-of-Duties Dual-Control rotation (`409 SELF_APPROVAL_FORBIDDEN` + Ed25519 `DMDK1` certificate).
   - BIMI (`v=BIMI1` + SVG/VMC readiness), MTA-STS (`/.well-known/mta-sts.txt` + `_mta-sts`), TLS-RPT (`_smtp._tls`), and Google/Yahoo 2024+ Bulk Sender 0–100 Compliance Scorecard.
4. **Enterprise Cryptographic Security & Zero-Leakage Client Portal**
   - 6-role RBAC (`admin`, `deliverability_lead`, `security_engineer`, `dns_operator`, `auditor`, `observer`).
   - Native Ed25519 certificates (`DMAR1`, `DMSP1`, `DMDK1`, `DMPS1`) with zero-downtime dual-key JWKS (`/.well-known/jwks.json`).
   - AES-256-GCM AAD-bound Forensic Vault with mandatory decrypt reason and zero-downtime KEK re-wrap rotation.
   - Salted `scrypt` PIN-gated Zero-Leakage Client Deliverability Portal (`DMCP1` + instant JTI revocation) + 1-Line Shadow-DOM Email Security Trust Badge Widget (`/widget.js`).
   - Hardened SSRF guard (blocks metadata endpoints, private/loopback ranges, IPv4-mapped IPv6 hex/dotted bypasses, and decimal/octal/hex numeric IPs), dual-secret HMAC webhooks (`v1=`/`v0=`), UTF-8 BOM formula-safe CSVs, BIND DNS zone export, A4 Executive Compliance Pack HTML, Prometheus `/metrics`, and SHA-256 hash-chained audit ledger.

---

## Quick Start

```bash
# Start DMARCForge Command Studio on http://127.0.0.1:4046
npm start

# Run 32-test automated verification suite
npm test

# CI/CD Deliverability Gate (exit 0 ALLOW, exit 2 BLOCK)
node bin/dmarcforge.js deliverability-gate acmecloud.io --min-score 85 --require-enforcement
```

### Embed 1-Line Email Security Trust Badge

```html
<script src="https://dmarc.yourdomain.com/widget.js" data-domain="acmecloud.io"></script>
```

### SDK & Express Bulk-Sending Gate

```js
const { DMARCForgeClient, requireDomainDeliverabilityGate } = require('./sdk');

const client = new DMARCForgeClient({
  baseUrl: 'http://127.0.0.1:4046',
  apiKey: process.env.DMARCFORGE_API_KEY
});

app.post('/campaigns/send', requireDomainDeliverabilityGate({ client, minScore: 80 }), (req, res) => {
  res.json({ ok: true, gate: req.dmarcGate });
});
```
