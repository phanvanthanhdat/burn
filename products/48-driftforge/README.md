# DriftForge — Self-Hosted IaC Plan Risk Scorer, CIS/SOC2 Pre-Apply Gate & Cloud Config Drift Radar

> **Zero-Dependency Node.js 18+ Single-Container Infrastructure Governance Platform**  
> Replace **Spacelift ($250–$2,500+/mo)**, **Env0 ($18k–$60k/yr)**, **Terraform Cloud Enterprise**, and **Wiz IaC** at **~$0–$5/mo OpEx** with flat team pricing (**$49–$159/mo SaaS** or **$279 Self-Hosted Pro License**).

---

## Why Engineering, SRE & Compliance Teams Buy DriftForge

1. **Stop Catastrophic `terraform apply` Outages Before They Happen**: Deterministically parses `terraform show -json tfplan` (`resource_changes[]`) and Kubernetes manifests, calculates stateful destructive replacement blast radius (`aws_db_instance`, `aws_s3_bucket`, `aws_kms_key`, `aws_vpc`, `google_sql_database_instance`, `k8s_statefulset`), and redacts sensitive fields (`before_sensitive`/`after_sensitive`, passwords, keys) automatically.
2. **22 Built-In CIS AWS/GCP/K8s & SOC2 Policy-as-Code Rules + Zero-Eval Custom Rules**: Catches `0.0.0.0/0` SSH/RDP/DB security groups, unencrypted RDS/EBS/S3 buckets, public S3 ACLs, IAM `*/*` wildcard admin, IMDSv2 bypasses, privileged Kubernetes containers, hardcoded AWS/Stripe/PEM secrets, and missing FinOps tags — with zero `eval()` risk.
3. **Cryptographically Plan-Hash-Bound Dual-Control Waivers (SoD)**: Blocked plans (`409 PLAN_GATE_BLOCKED`) cannot be applied unless a second authorized reviewer (`platform_architect`, `security_reviewer`, or `admin` — strict `409 SELF_APPROVAL_FORBIDDEN` Segregation of Duties) approves a time-boxed waiver bound to the exact `planSha256`, minting an offline-verifiable Ed25519 **`DFWA1`** certificate. Tampering with even one byte of the plan invalidates the waiver.
4. **Live-vs-Desired Cloud Config Drift Radar**: Detects out-of-band ClickOps modifications (`MODIFIED_OUT_OF_BAND`), unmanaged shadow cloud resources (`UNMANAGED_SHADOW_RESOURCE`), and deleted-in-live discrepancies (`MISSING_IN_LIVE`), flags CIS security regressions introduced via AWS Console, tracks Critical/High SLA breaches with 24h idempotent Radar Sweeps, and mints Ed25519 **`DFDR1`** Drift Reconciliation Certificates.
5. **Zero-Leakage Auditor Change Portal (`DFEP1`) & SOC2 CC8.1 Evidence Pack**: Share a salted-`scrypt` PIN-gated, single-environment Change Audit Portal with external SOC2/PCI-DSS/ISO27001 auditors (instant JTI revocation, zero cross-environment or secret leakage), plus printable A4 Compliance Packs, formula-safe UTF-8 BOM CSVs, OPA Rego starters, Prometheus `/metrics`, and a tamper-evident SHA-256 hash-chained audit ledger.

---

## Quick Start

```bash
cd products/48-driftforge
node src/server.js
```

Open **http://127.0.0.1:4848** and paste the printed bootstrap `df_adm_...` API key into the sidebar.

### Run Automated Verification Suite (32 Tests)

```bash
node --test tests/driftforge.test.js
```

---

## CI/CD Pre-Apply Gate Integration (GitHub Actions / GitLab CI)

```bash
terraform plan -out=tfplan.bin
terraform show -json tfplan.bin > tfplan.json

# Exits 0 on ALLOW / ALLOW_WITH_WAIVER, exits 2 on BLOCK
node bin/driftforge.js plan-gate \
  --env prod-us-east-1 \
  --file tfplan.json \
  --url https://driftforge.internal \
  --key "$DRIFTFORGE_API_KEY"
```

---

## Official Zero-Dependency SDK & Express Middlewares

```js
const {
  DriftForgeClient,
  verifyCertificateOffline,
  driftForgeWebhookMiddleware,
  requireCleanDriftGate
} = require('./sdk');

const client = new DriftForgeClient({
  baseUrl: 'http://127.0.0.1:4848',
  apiKey: process.env.DRIFTFORGE_API_KEY,
  actorEmail: 'sre@company.com'
});

// Evaluate Terraform plan before apply
const gateRes = await client.evaluatePlanGate({ envSlug: 'prod-us-east-1', plan: tfPlanJson });
if (gateRes.gate.blocked) {
  throw new Error(`Blocked by DriftForge: ${gateRes.gate.reasons.map(r => r.code).join(', ')}`);
}

// Offline Ed25519 verification against /.well-known/driftforge-keys.json
const jwks = await client.getJwks();
const certCheck = verifyCertificateOffline(planApprovalToken, jwks, 'DFPA1');
```

---

## Cryptographic & Security Architecture

| Control | Implementation |
|---|---|
| **Offline Attestation Certificates** | Native Node.js **Ed25519 (`EdDSA`)** `DFPA1` (Plan Approval), `DFWA1` (Dual-Control Waiver), `DFDR1` (Drift Reconciliation), `DFPS1` (Workspace Posture) with zero-downtime dual-key JWKS rotation (`/.well-known/driftforge-keys.json`) |
| **State / Plan Artifact Vault** | **AES-256-GCM** with strict AAD binding (`driftforge:vault:<docId>:<envSlug>:<docType>`) and zero-downtime KEK re-encryption rotation |
| **Zero-Leakage Auditor Portal** | HS256 `DFEP1` tokens + salted **`scrypt`** PINs + instant JTI revocation + strict single-environment projection |
| **RBAC & Env Isolation** | 6 scoped key roles (`df_adm_`, `df_plt_`, `df_sec_`, `df_eng_`, `df_aud_`, `df_obs_`) with optional `allowedEnvSlugs` isolation |
| **SSRF Hardening** | Blocks cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), IPv4-mapped IPv6 (`[::ffff:169.254.169.254]`, `[::ffff:127.0.0.1]`), decimal/hex/octal obfuscated numeric IPs, private RFC1918 ranges, embedded credentials, and non-HTTP(S) schemes |
| **Strict Browser CSP** | `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'` — zero inline scripts, zero inline event handlers, zero inline styles |
| **Audit Immutability** | Tamper-evident **SHA-256 hash chain** (`seq`, `prevHash`, `hash`) with atomic tmp+rename disk persistence |

---

## Commercial Licensing & Packaging

- **Team Self-Hosted Pro License**: **$279 one-time** (unlimited environments, unlimited plans/drifts, full source, Docker-ready zero-dependency runtime)
- **Managed SaaS Tiers**: **$49/mo** (Starter, 5 envs) · **$99/mo** (Growth, 25 envs) · **$159/mo** (Enterprise, unlimited envs + SOC2 Auditor Portals + SSO/SIEM webhooks)
