# CertForge — Self-Hosted PKI, Native X.509 Inspector, Expiry Radar & Outage Blast-Radius Studio

> **Replace Venafi ($25k–$80k/yr), Keyfactor & AppViewX** with a zero-dependency, single-container Node.js 18+ PKI & Certificate Lifecycle Management platform.  
> **Commercial Model:** $29–$119/mo Flat SaaS | **$239 Self-Hosted Pro License** | **Operating Cost:** ~$0–$5/mo.

---

## Why Engineering, SRE & InfoSec Teams Buy CertForge

A single expired SAML IdP signing certificate, internal mTLS mesh leaf, or partner API client cert triggers costly production outages, SLA credits, and SOC2 CC6.7 / PCI-DSS 4.0 Req 4.2.1 audit findings. Enterprise CLM suites charge $25,000–$80,000/yr per-certificate taxes.

**CertForge** delivers enterprise-grade certificate lifecycle control in a single zero-dependency container:

1. **Native Node.js `crypto.X509Certificate` & ASN.1 DER Inspector**: Parse PEM bundles & full CA chains natively (SANs, RSA/ECDSA/Ed25519 bit sizes, ASN.1 signature algorithm OIDs, CA/B Forum 398-day limits, SHA-1 / RSA < 2048 weak-crypto detection) + SSRF-guarded live TLS endpoint probing.
2. **60d / 30d / 14d / 7d / Expired Radar & 24h-Cooldown Alert Sweep**: Deterministic expiry tiers with webhook alerting and fatigue-free cooldown suppression.
3. **Outage Blast-Radius Dependency Graph & Priority Rotation Queue**: Cycle-safe BFS traversal across upstream/downstream services to compute exact hourly outage revenue impact (`$/hr`), affected customers, SPOF flags, and an auto-ranked priority queue (`Urgency × Blast Radius`).
4. **Dual-Control Rotation Runbook Studio & Native Ed25519 `CFRC1` Certificates**: Category-specific runbooks (`TLS_PUBLIC`, `MTLS_INTERNAL`, `SAML_IDP`, `CODE_SIGNING`, `API_CLIENT`), strict SOC2 CC8.1 Segregation of Duties (`409 SELF_APPROVAL_FORBIDDEN`), offline-verifiable Ed25519 `CFRC1` / `CFCA1` / `CFEX1` / `CFPS1` certificates, and zero-downtime dual-key JWKS rotation.
5. **AES-256-GCM AAD-Bound CSR & CA-Chain Vault**: Encrypt sensitive CSRs, CA bundles, and SAML metadata XML with per-artifact AAD binding, mandatory decrypt audit reasons, and zero-downtime KEK re-wrap rotation.
6. **Zero-Leakage PIN-Gated Partner Rotation Portal (`CFPP1`)**: Share scoped rotation links with external SAML/API partners to download public PEMs and submit rotated certificates — with scrypt PIN verification, instant JTI revocation, and zero leakage of internal services, blast-radius USD, vault secrets, or audit logs.
7. **CI/CD Cert Health Gate CLI & Express Middleware**: Block risky deploys (`exit 2` / HTTP `503`) if any target certificate expires within `< minDays` or fails cryptographic hygiene.
8. **SOC2 CC6.7 / PCI-DSS 4.0 / ISO 27001 A.8.24 Audit Pack**: Printable A4 HTML Audit Evidence Pack, UTF-8 BOM formula-safe CSVs, and SHA-256 tamper-evident audit chain.

---

## Quickstart (Zero Dependencies, Node.js 18+)

```bash
cd products/43-certforge
npm start
# Open Studio: http://127.0.0.1:4343
# Partner Portal: http://127.0.0.1:4343/portal
```

Run the full 30-test verification suite:

```bash
npm test
```

### Default Development API Keys (6 RBAC Roles)
- `admin`: `cf_adm_dev_admin_key_certforge_2026`
- `pki_lead`: `cf_pki_dev_pki_key_certforge_2026`
- `secops`: `cf_sec_dev_secops_key_certforge_2026`
- `sre_owner`: `cf_sre_dev_sre_key_certforge_2026`
- `auditor`: `cf_aud_dev_auditor_key_certforge_2026`
- `observer`: `cf_obs_dev_observer_key_certforge_2026`

---

## Official SDK & Express Middleware

```js
const {
  CertForgeClient,
  requireHealthyCertificate,
  verifyRotationCertificate
} = require('./sdk');

const client = new CertForgeClient({
  baseUrl: 'http://127.0.0.1:4343',
  apiKey: process.env.CERTFORGE_API_KEY,
  actorEmail: 'pki-lead@cloudpay.io'
});

// Block production traffic/deploys if core ledger mTLS cert expires within 14 days
app.use('/internal/deploy', requireHealthyCertificate(client, {
  serviceId: 'svc_core_ledger',
  minDaysRemaining: 14
}));

// Offline Ed25519 verification of a CFRC1 Rotation Attestation Certificate
const jwks = await client.getJwks();
const verified = verifyRotationCertificate(rotation.rotationCertificate, jwks);
```

## Official CI/CD CLI

```bash
# Block CI pipeline (exit 2) if cert expires within 14 days or uses SHA-1/RSA-1024
node bin/certforge.js health-gate --cert cert_mtls_ledger --min-days 14 --url http://127.0.0.1:4343 --key $CERTFORGE_API_KEY

# Inspect a local X.509 PEM chain natively
node bin/certforge.js inspect --pem ./fullchain.pem --host api.cloudpay.io

# Export printable A4 SOC2 CC6.7 / PCI-DSS 4.0 Evidence Pack
node bin/certforge.js audit-pack --out pki-audit-pack.html
```

## 1-Line Shadow-DOM PKI Trust Widget

```html
<script src="http://127.0.0.1:4343/widget.js" data-server="http://127.0.0.1:4343" data-theme="dark"></script>
```
