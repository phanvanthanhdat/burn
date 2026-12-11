# BountyForge — Self-Hosted VDP, Bug Bounty Triage & Safe-Harbor Studio

> **Replace HackerOne ($15k–$75k/yr + 20% bounty fees) & Bugcrowd ($20k–$65k/yr)** with a zero-dependency Node.js 18+ single-container VDP & Bug Bounty Governance Engine running at **$0–$5/mo OpEx**.

- **Commercial Pricing**: `$39–$139/mo` Flat SaaS | `$259` One-Time Self-Hosted Pro License (Unlimited Programs, Researchers & Payouts, **0% Bounty Commission Fee**)
- **Standards Alignment**: ISO/IEC 29147 (Vulnerability Disclosure), ISO/IEC 30111 (Vulnerability Handling), RFC 9116 (`/.well-known/security.txt`), EU Cyber Resilience Act (CRA 24h Early Warning), SOC2 CC7.1, Disclose.io Gold-Standard Safe Harbor.

---

## Key Capabilities

1. **Exact FIRST.org CVSS v3.1 & CVSS v4.0 Triage Engine (`src/cvss-engine.js`)**
   - Integer-safe FIRST.org Appendix A `roundUp` implementation avoiding IEEE-754 drift, exact Scope Changed (`S:C`) `PR` weight adjustment, and CVSS v4.0 MacroVector scoring.
   - Deterministic Scope Matcher supporting exact domains, wildcards (`*.example.com`), IPv4 CIDRs (`203.0.113.0/24`), and explicit out-of-scope precedence over wildcard in-scope.
   - Automatic duplicate similarity scoring (title + CWE + asset + endpoint) during submission.

2. **RFC 9116 `/.well-known/security.txt` & Program Linter (`src/bounty-engine.js`)**
   - Generates live RFC 9116 `security.txt` wired to `/.well-known/jwks.json` and enforces monotonic integer-cent payout matrices, Safe-Harbor clause completeness, and <= 365-day RFC expiry checks.

3. **5 Native Ed25519 Cryptographic Certificates + Zero-Downtime Dual-Key JWKS Rotation (`src/security.js`)**
   - `BFSH1` — **Safe-Harbor Legal Shield Certificate** (auto-issued to researchers upon compliant in-scope submissions)
   - `BFPT1` — **Bounty Payout Settlement Certificate** (dual-control signed integer-cent settlement proof)
   - `BFVD1` — **Verified Remediation & Coordinated Disclosure Advisory Certificate**
   - `BFWA1` — **Dual-Control Embargo Extension / Out-of-Band Bounty Waiver Certificate**
   - `BFPS1` — **Workspace VDP Compliance Posture Certificate**

4. **Strict Segregation of Duties (SoD), Exact Integer-Cent Budgets & IRS 1099 / W-8BEN Tax Gate**
   - Enforces integer-cent budget encumbrance (`allocatedCents = encumberedCents + paidCents + remainingCents`), blocks duplicate/out-of-scope/over-cap payouts without approved `BFWA1` waivers, blocks self-approval (`409 SELF_APPROVAL_FORBIDDEN`), and gates payouts >= `$600` (`60000` cents) until finance verifies `W-9`/`W-8BEN` (`409 TAX_FORM_REQUIRED`).

5. **AES-256-GCM AAD Encrypted PoC Vault (`src/vault-engine.js`)**
   - Automatically encrypts sensitive exploit PoCs at submission with AAD binding, audited decryption reasons, tamper detection (`422 VAULT_TAMPER_DETECTED`), zero-downtime KEK rotation, Legal Hold anti-shredding (`409 LEGAL_HOLD_ACTIVE`), and permanent crypto-shredding (`410 VAULT_DOC_SHREDDED`).

6. **Zero-Leakage Salted-Scrypt PIN-Gated Security Researcher Portal (`BFRP1`) & 1-Line Shadow-DOM Trust Widget**
   - Researchers unlock only their own reports, `BFSH1`/`BFPT1`/`BFVD1` certificates, and comments — zero exposure of internal triage notes, other researchers, or budget pools — with instant JTI revocation.
   - Public advisories automatically scrub accidentally pasted AWS/Stripe/GitHub/JWT/PEM secrets.

7. **7-View Command Studio, Hardened SSRF Webhooks, SSE, UTF-8 BOM CSVs, A4 HTML Pack, SDK & Async CLI**
   - Strict CSP (`script-src 'self'; style-src 'self'`), zero inline scripts/styles/handlers/`innerHTML`, official Node.js SDK + Express middlewares (`requireVdpComplianceGate` HTTP `451`, `bountyForgeWebhookMiddleware`), and CI/CD CLI (`vdp-gate` exit `0`/`2`).

---

## Quick Start

```bash
# Start BountyForge (zero npm install required, Node.js 18+)
node src/server.js

# Run all 36 automated verification tests
node --test tests/bountyforge.test.js
```

Open `http://127.0.0.1:4063` for the 7-View Command Studio, `http://127.0.0.1:4063/.well-known/security.txt` for RFC 9116 output, and `http://127.0.0.1:4063/portal.html?slug=maya-sec` (demo PIN `739104`) for the Researcher Portal.

---

## SDK & CLI Examples

```js
const { BountyForgeClient, verifyCertificateToken, requireVdpComplianceGate } = require('./sdk');

const client = new BountyForgeClient({ baseUrl: 'http://127.0.0.1:4063', apiKey: process.env.BOUNTYFORGE_API_KEY });
const gate = await client.evaluateVdpGate({ certify: true });
const jwks = await client.getJwks();
console.log(verifyCertificateToken(gate.certificate.token, jwks));
```

```bash
# Offline CVSS v3.1 / v4.0 scoring
node bin/bountyforge.js cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"

# CI/CD Release Compliance Gate (exit 0 PASS, exit 2 FAIL)
node bin/bountyforge.js vdp-gate --url http://127.0.0.1:4063 --key "$BOUNTYFORGE_API_KEY" --certify

# Verify any Ed25519 BFSH1/BFPT1/BFVD1/BFWA1/BFPS1 certificate
node bin/bountyforge.js verify-cert "<token>" --url http://127.0.0.1:4063
```
