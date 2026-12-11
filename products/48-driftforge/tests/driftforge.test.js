'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');

function runCliAsync(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, args, { encoding: 'utf8' }, (error, stdout, stderr) => {
      resolve({
        exitCode: error ? (typeof error.code === 'number' ? error.code : 1) : 0,
        stdout,
        stderr
      });
    });
  });
}

const { createDriftForgeServer } = require('../src/server');
const { analyzeIaCPlan, compareSnapshots, BUILTIN_POLICY_CATALOG } = require('../src/iac-engine');
const { validateOutboundUrl, verifyEd25519Certificate } = require('../src/security');
const {
  DriftForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  driftForgeWebhookMiddleware,
  requireCleanDriftGate
} = require('../sdk');

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'driftforge-test-'));
}

async function startTestServer(opts = {}) {
  const dir = tmpDir();
  const dataFile = opts.dataFile || path.join(dir, 'driftforge-state.json');
  const instance = createDriftForgeServer({
    dataFile,
    allowLocalTestWebhooks: Boolean(opts.allowLocalTestWebhooks),
    seed: opts.seed !== false
  });
  await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  const addr = instance.server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return { ...instance, baseUrl, dir, dataFile };
}

async function rawRequest(baseUrl, method, pathname, { headers = {}, body = null } = {}) {
  const url = new URL(`${baseUrl}${pathname}`);
  const bodyStr = body !== null && body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : null;
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: `${url.pathname}${url.search}`,
        method,
        headers: {
          ...(bodyStr !== null ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(bodyStr) } : {}),
          ...headers
        }
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          const text = buf.toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // non-json response
          }
          resolve({ status: res.statusCode, headers: res.headers, buf, text, json });
        });
      }
    );
    req.on('error', reject);
    if (bodyStr !== null) req.write(bodyStr);
    req.end();
  });
}

test('DriftForge Commercial End-to-End Verification Suite (32 Tests)', async (t) => {
  const ctx = await startTestServer({ allowLocalTestWebhooks: false });
  const adminKey = ctx.seedInfo.apiKeys.admin;
  const architectKey = ctx.seedInfo.apiKeys.platform_architect;
  const engineerKey = ctx.seedInfo.apiKeys.devops_engineer;
  const securityKey = ctx.seedInfo.apiKeys.security_reviewer;
  const auditorKey = ctx.seedInfo.apiKeys.auditor;
  const observerKey = ctx.seedInfo.apiKeys.observer;

  const adminClient = new DriftForgeClient({ baseUrl: ctx.baseUrl, apiKey: adminKey, actorEmail: 'admin@apex.example' });
  const engClient = new DriftForgeClient({ baseUrl: ctx.baseUrl, apiKey: engineerKey, actorEmail: 'devops@apex.example' });
  const secClient = new DriftForgeClient({ baseUrl: ctx.baseUrl, apiKey: securityKey, actorEmail: 'appsec@apex.example' });

  t.after(async () => {
    await new Promise((resolve) => ctx.server.close(resolve));
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  });

  await t.test('1. Health, JWKS endpoint, and seeded bootstrap workspace posture', async () => {
    const health = await adminClient.health();
    assert.equal(health.ok, true);
    assert.equal(health.service, 'driftforge');
    assert.equal(health.environments, 3);

    const jwks = await adminClient.getJwks();
    assert.equal(Array.isArray(jwks.keys), true);
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].alg, 'EdDSA');
    assert.equal(jwks.keys[0].crv, 'Ed25519');

    const ov = await adminClient.getOverview();
    assert.equal(ov.builtinPoliciesCount, BUILTIN_POLICY_CATALOG.length);
    assert.ok(ov.builtinPoliciesCount >= 22);
    assert.equal(ov.posture.environmentsTotal, 3);
    assert.equal(ov.posture.frozenEnvironmentsCount, 1);
  });

  await t.test('2. Terraform Plan JSON AST detects CIS AWS critical violations (SG 0.0.0.0/0 SSH/DB, Public S3, Unencrypted RDS, IAM wildcard)', () => {
    const plan = {
      format_version: '1.2',
      terraform_version: '1.9.5',
      resource_changes: [
        {
          address: 'aws_security_group.bad_sg',
          type: 'aws_security_group',
          name: 'bad_sg',
          change: {
            actions: ['create'],
            after: {
              ingress: [
                { from_port: 22, to_port: 22, protocol: 'tcp', cidr_blocks: ['0.0.0.0/0'] },
                { from_port: 5432, to_port: 5432, protocol: 'tcp', cidr_blocks: ['0.0.0.0/0'] }
              ]
            }
          }
        },
        {
          address: 'aws_s3_bucket.public_bucket',
          type: 'aws_s3_bucket',
          name: 'public_bucket',
          change: { actions: ['create'], after: { acl: 'public-read' } }
        },
        {
          address: 'aws_db_instance.unenc_db',
          type: 'aws_db_instance',
          name: 'unenc_db',
          change: { actions: ['create'], after: { storage_encrypted: false, publicly_accessible: true } }
        },
        {
          address: 'aws_iam_policy.god_mode',
          type: 'aws_iam_policy',
          name: 'god_mode',
          change: {
            actions: ['create'],
            after: {
              policy: JSON.stringify({
                Version: '2012-10-17',
                Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }]
              })
            }
          }
        }
      ]
    };
    const res = analyzeIaCPlan(plan, { envTier: 'tier0_prod' });
    const ruleIds = new Set(res.violations.map((v) => v.ruleId));
    assert.ok(ruleIds.has('CIS-AWS-4.1'));
    assert.ok(ruleIds.has('CIS-AWS-4.3'));
    assert.ok(ruleIds.has('CIS-AWS-2.1.1'));
    assert.ok(ruleIds.has('CIS-AWS-2.1.2'));
    assert.ok(ruleIds.has('CIS-AWS-2.3.1'));
    assert.ok(ruleIds.has('CIS-AWS-2.3.2'));
    assert.ok(ruleIds.has('CIS-AWS-1.16'));
    assert.equal(res.grade, 'F');
    assert.equal(res.riskScore, 100);
  });

  await t.test('3. Terraform sensitive attribute redaction & plaintext secret literal detection (SOC2-CC6.1-SECRETS)', () => {
    const plan = {
      resource_changes: [
        {
          address: 'aws_db_instance.secret_leak',
          type: 'aws_db_instance',
          change: {
            actions: ['update'],
            before: { master_password: 'OldPassword123', storage_encrypted: true, publicly_accessible: false, deletion_protection: true, backup_retention_period: 14, multi_az: true },
            after: { master_password: 'NewPassword999', storage_encrypted: true, publicly_accessible: false, deletion_protection: true, backup_retention_period: 14, multi_az: true, aws_key_note: 'AKIAIOSFODNN7EXAMPLE' },
            before_sensitive: { master_password: true },
            after_sensitive: { master_password: true }
          }
        }
      ]
    };
    const res = analyzeIaCPlan(plan, { envTier: 'tier0_prod' });
    const diff = res.resourceSummaries[0].changedAttributes.find((d) => d.path === 'master_password');
    assert.equal(diff.before, '[REDACTED_SENSITIVE]');
    assert.equal(diff.after, '[REDACTED_SENSITIVE]');
    assert.ok(res.violations.some((v) => v.ruleId === 'SOC2-CC6.1-SECRETS'));
  });

  await t.test('4. Stateful destructive delete/replace blast-radius detection (SOC2-CC8.1-DESTRUCTIVE)', () => {
    const plan = {
      resource_changes: [
        {
          address: 'aws_rds_cluster.core_aurora',
          type: 'aws_rds_cluster',
          change: {
            actions: ['delete', 'create'],
            replace_paths: [['availability_zones']],
            before: { storage_encrypted: true },
            after: { storage_encrypted: true, deletion_protection: true, backup_retention_period: 14 }
          }
        }
      ]
    };
    const res = analyzeIaCPlan(plan, { envTier: 'tier0_prod' });
    assert.equal(res.actionCounts.replace, 1);
    assert.equal(res.destructiveStatefulCount, 1);
    assert.ok(res.violations.some((v) => v.ruleId === 'SOC2-CC8.1-DESTRUCTIVE'));
  });

  await t.test('5. Kubernetes manifest AST detects privileged root containers and cluster-admin ClusterRoleBinding', () => {
    const k8sBundle = {
      apiVersion: 'v1',
      kind: 'List',
      items: [
        {
          kind: 'Deployment',
          metadata: { name: 'payments-api', namespace: 'prod' },
          spec: {
            template: {
              spec: {
                containers: [
                  { name: 'api', securityContext: { privileged: true, allowPrivilegeEscalation: true, readOnlyRootFilesystem: false } }
                ]
              }
            }
          }
        },
        {
          kind: 'ClusterRoleBinding',
          metadata: { name: 'bad-binding' },
          roleRef: { name: 'cluster-admin' },
          subjects: [{ kind: 'ServiceAccount', name: 'default' }]
        }
      ]
    };
    const res = analyzeIaCPlan(k8sBundle, { envTier: 'tier0_prod' });
    const ids = new Set(res.violations.map((v) => v.ruleId));
    assert.ok(ids.has('CIS-K8S-5.2.1'));
    assert.ok(ids.has('CIS-K8S-5.2.6'));
    assert.ok(ids.has('CIS-K8S-5.1.1'));
  });

  await t.test('6. GCP Cloud SQL & AWS EC2 IMDSv2 / KMS / CloudTrail / EBS rules fire accurately', () => {
    const plan = {
      resource_changes: [
        {
          address: 'google_sql_database_instance.pg',
          type: 'google_sql_database_instance',
          change: {
            actions: ['create'],
            after: { settings: { ip_configuration: { require_ssl: false, authorized_networks: [{ value: '0.0.0.0/0' }] } } }
          }
        },
        { address: 'aws_instance.app', type: 'aws_instance', change: { actions: ['create'], after: { metadata_options: { http_tokens: 'optional' } } } },
        { address: 'aws_kms_key.k1', type: 'aws_kms_key', change: { actions: ['create'], after: { enable_key_rotation: false } } },
        { address: 'aws_cloudtrail.t1', type: 'aws_cloudtrail', change: { actions: ['create'], after: { is_multi_region_trail: false } } },
        { address: 'aws_ebs_volume.v1', type: 'aws_ebs_volume', change: { actions: ['create'], after: { encrypted: false } } }
      ]
    };
    const res = analyzeIaCPlan(plan, { envTier: 'tier0_prod' });
    const ids = new Set(res.violations.map((v) => v.ruleId));
    assert.ok(ids.has('CIS-GCP-6.2'));
    assert.ok(ids.has('CIS-AWS-5.4'));
    assert.ok(ids.has('CIS-AWS-3.7'));
    assert.ok(ids.has('CIS-AWS-3.1'));
    assert.ok(ids.has('CIS-AWS-2.2.1'));
  });

  await t.test('7. Zero-Eval Custom Policy-as-Code rules evaluate cleanly via API', async () => {
    const created = await adminClient.createCustomPolicy({
      ruleId: 'CORP-KMS-30D',
      name: 'KMS Deletion Window Must Exceed 14 Days',
      resourceType: 'aws_kms_key',
      attributePath: 'deletion_window_in_days',
      operator: 'gt',
      mode: 'require',
      expected: 14,
      severity: 'high',
      framework: 'Corp Crypto Standard'
    });
    assert.equal(created.policy.ruleId, 'CORP-KMS-30D');

    const preview = await adminClient.previewPlan(
      {
        resource_changes: [
          {
            address: 'aws_kms_key.short_window',
            type: 'aws_kms_key',
            change: { actions: ['create'], after: { enable_key_rotation: true, deletion_window_in_days: 7 } }
          }
        ]
      },
      'tier0_prod'
    );
    assert.ok(preview.analysis.violations.some((v) => v.ruleId === 'CORP-KMS-30D'));
  });

  await t.test('8. Live-vs-Desired Drift Differ classifies MODIFIED_OUT_OF_BAND, UNMANAGED_SHADOW_RESOURCE, and MISSING_IN_LIVE', () => {
    const desired = [
      { address: 'aws_s3_bucket.b1', type: 'aws_s3_bucket', attributes: { acl: 'private', sse_algorithm: 'aws:kms', versioning_enabled: true } },
      { address: 'aws_kms_key.k1', type: 'aws_kms_key', attributes: { enable_key_rotation: true } }
    ];
    const live = [
      { address: 'aws_s3_bucket.b1', type: 'aws_s3_bucket', attributes: { acl: 'public-read', sse_algorithm: 'aws:kms', versioning_enabled: true } },
      { address: 'aws_instance.shadow', type: 'aws_instance', attributes: { instance_type: 't3.large', metadata_options: { http_tokens: 'optional' } } }
    ];
    const diff = compareSnapshots(desired, live, { envTier: 'tier0_prod' });
    assert.equal(diff.status, 'drifted');
    assert.equal(diff.counts.modifiedOutOfBand, 1);
    assert.equal(diff.counts.unmanagedShadow, 1);
    assert.equal(diff.counts.missingInLive, 1);
    assert.ok(diff.policyRegressions.some((v) => v.ruleId === 'CIS-AWS-2.1.1'));
    assert.ok(diff.driftScore >= 50);
  });

  await t.test('9. Change Freeze Gate blocks even clean plans on frozen PCI environment', async () => {
    const cleanPlan = {
      resource_changes: [
        {
          address: 'aws_kms_key.pci_cmk_2',
          type: 'aws_kms_key',
          change: {
            actions: ['create'],
            after: { enable_key_rotation: true, deletion_window_in_days: 30, tags: { owner: 'sec', environment: 'pci', cost_center: 'CC-200' } }
          }
        }
      ]
    };
    const gateRes = await adminClient.evaluatePlanGate({ envSlug: 'pci-payments-prod', plan: cleanPlan });
    assert.equal(gateRes.gate.decision, 'BLOCK');
    assert.equal(gateRes.gate.blocked, true);
    assert.ok(gateRes.gate.reasons.some((r) => r.code === 'CHANGE_FREEZE_ACTIVE'));
  });

  await t.test('10. Hard Pre-Apply Gate returns 409 PLAN_GATE_BLOCKED on risky plan without waiver', async () => {
    const riskyPlan = {
      resource_changes: [
        {
          address: 'aws_security_group.temp_rdp',
          type: 'aws_security_group',
          change: {
            actions: ['create'],
            after: {
              ingress: [{ from_port: 3389, to_port: 3389, protocol: 'tcp', cidr_blocks: ['0.0.0.0/0'] }],
              tags: { owner: 'ops', environment: 'prod', cost_center: 'CC-100' }
            }
          }
        }
      ]
    };
    const sub = await engClient.submitPlan({ envSlug: 'prod-us-east-1', branch: 'hotfix/rdp', plan: riskyPlan });
    assert.equal(sub.plan.status, 'blocked');

    await assert.rejects(
      () => adminClient.approvePlan(sub.plan.id),
      (err) => err.statusCode === 409 && err.code === 'PLAN_GATE_BLOCKED'
    );
  });

  let approvedWaiverPlanId = null;
  let approvedWaiverCertToken = null;
  let approvedPlanCertToken = null;

  await t.test('11. Dual-Control Segregation of Duties (SoD) blocks self-approval (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    const plansRes = await adminClient.request('GET', '/api/plans?envSlug=prod-us-east-1');
    const blockedPlan = plansRes.plans.find((p) => p.status === 'blocked');
    assert.ok(blockedPlan);
    approvedWaiverPlanId = blockedPlan.id;

    const wvrRes = await engClient.requestWaiver({
      planId: blockedPlan.id,
      justification: 'Emergency incident response mitigation with strict IP restriction follow-up in 2h.',
      rollbackPlan: 'Destroy temporary SG rule and re-apply golden commit a4f9c21d8b30.',
      ttlHours: 12
    });
    assert.equal(wvrRes.waiver.status, 'pending');

    // Attempt self-approval with same email (even using admin key)
    const selfClient = new DriftForgeClient({ baseUrl: ctx.baseUrl, apiKey: adminKey, actorEmail: 'devops@apex.example' });
    await assert.rejects(
      () => selfClient.reviewWaiver(wvrRes.waiver.id, { decision: 'approve', notes: 'trying to self approve' }),
      (err) => err.statusCode === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    // Distinct security_reviewer approves -> mints DFWA1
    const approved = await secClient.reviewWaiver(wvrRes.waiver.id, {
      decision: 'approve',
      notes: 'Approved for 12h emergency window'
    });
    assert.equal(approved.waiver.status, 'approved');
    assert.equal(approved.certificate.certType, 'DFWA1');
    approvedWaiverCertToken = approved.certificate.token;
  });

  await t.test('12. Approved DFWA1 waiver unblocks exact planSha256 and mints DFPA1, while tampered plan remains blocked', async () => {
    const appRes = await adminClient.approvePlan(approvedWaiverPlanId);
    assert.equal(appRes.plan.status, 'approved_for_apply');
    assert.equal(appRes.certificate.certType, 'DFPA1');
    assert.ok(appRes.certificate.payload.waiverId);
    approvedPlanCertToken = appRes.certificate.token;

    // A slightly modified risky plan has a different planSha256 and must still be BLOCKED
    const tamperedPlan = {
      resource_changes: [
        {
          address: 'aws_security_group.temp_rdp',
          type: 'aws_security_group',
          change: {
            actions: ['create'],
            after: {
              ingress: [{ from_port: 3389, to_port: 3389, protocol: 'tcp', cidr_blocks: ['0.0.0.0/0'] }],
              description: 'TAMPERED_AFTER_WAIVER'
            }
          }
        }
      ]
    };
    const gateCheck = await engClient.evaluatePlanGate({ envSlug: 'prod-us-east-1', plan: tamperedPlan });
    assert.equal(gateCheck.gate.decision, 'BLOCK');
    assert.equal(gateCheck.gate.waived, false);
  });

  await t.test('13. Live drift scan ingestion + remediation reconciliation issues Ed25519 DFDR1 certificate', async () => {
    const scanRes = await engClient.scanDrift({
      envSlug: 'prod-us-east-1',
      liveSnapshot: [
        {
          address: 'aws_s3_bucket.customer_ledger_archive',
          type: 'aws_s3_bucket',
          attributes: { bucket: 'apex-prod-ledger-archive', acl: 'public-read' }
        }
      ]
    });
    assert.equal(scanRes.drift.status, 'open');
    assert.ok(scanRes.drift.driftedItems.length >= 2);

    const rec = await engClient.reconcileDrift(scanRes.drift.id, {
      action: 'terraform_apply',
      commitSha: '99887766aabb',
      notes: 'Reverted ClickOps public ACL via terraform apply'
    });
    assert.equal(rec.drift.status, 'reconciled');
    assert.equal(rec.certificate.certType, 'DFDR1');
    assert.equal(rec.certificate.payload.remediationCommitSha, '99887766aabb');
  });

  await t.test('14. Ed25519 DFPA1/DFWA1/DFDR1/DFPS1 offline verification & zero-downtime dual-key JWKS rotation', async () => {
    const postureRes = await adminClient.issuePostureCertificate();
    assert.equal(postureRes.certificate.certType, 'DFPS1');

    const jwksBefore = await adminClient.getJwks();
    assert.equal(jwksBefore.keys.length, 1);

    // Rotate signing key -> JWKS retains both new active key & previous key
    const rot = await adminClient.rotateSigningKey();
    assert.equal(rot.jwks.keys.length, 2);
    assert.notEqual(rot.activeKid, jwksBefore.keys[0].kid);

    // Certificates signed with previous key STILL verify offline against rotated JWKS
    const vPlan = verifyCertificateOffline(approvedPlanCertToken, rot.jwks, 'DFPA1');
    const vWaiver = verifyCertificateOffline(approvedWaiverCertToken, rot.jwks, 'DFWA1');
    const vPostureOld = verifyCertificateOffline(postureRes.certificate.token, rot.jwks, 'DFPS1');
    assert.equal(vPlan.valid, true);
    assert.equal(vWaiver.valid, true);
    assert.equal(vPostureOld.valid, true);

    // New certificate uses new activeKid and verifies offline
    const postureNew = await adminClient.issuePostureCertificate();
    assert.equal(postureNew.certificate.kid, rot.activeKid);
    assert.equal(verifyCertificateOffline(postureNew.certificate.token, rot.jwks, 'DFPS1').valid, true);

    // Tampered token fails verification
    const tampered = `${postureNew.certificate.token.slice(0, -4)}AAAA`;
    assert.equal(verifyEd25519Certificate(tampered, rot.jwks, 'DFPS1').valid, false);
  });

  await t.test('15. Radar Sweep detects Critical Drift SLA breach and enforces 24h idempotent cooldown', async () => {
    const first = await adminClient.runRadarSweep({ force: false });
    assert.ok(first.sweep.alertsEmitted >= 1);
    assert.ok(first.sweep.alerts.some((a) => a.type === 'CRITICAL_DRIFT_SLA_BREACH'));

    // Immediate second sweep within 24h emits 0 duplicate alerts
    const second = await adminClient.runRadarSweep({ force: false });
    assert.equal(second.sweep.alertsEmitted, 0);

    // Force sweep bypasses cooldown
    const forced = await adminClient.runRadarSweep({ force: true });
    assert.ok(forced.sweep.alertsEmitted >= 1);
  });

  await t.test('16. AES-256-GCM AAD-bound Artifact Vault + zero-downtime KEK rotation + ciphertext tamper detection', async () => {
    const secretPlanContent = JSON.stringify({ terraform_version: '1.9.5', sensitive_note: 'top-secret-tfstate-hash' });
    const stored = await adminClient.storeVaultDocument({
      envSlug: 'prod-us-east-1',
      docType: 'tfstate_redacted',
      title: 'Prod Terraform State Evidence',
      content: secretPlanContent
    });
    assert.ok(stored.document.id.startsWith('vdoc_'));

    const oldKeyId = stored.document.keyId;
    const rot = await adminClient.rotateVaultKey();
    assert.notEqual(rot.activeKeyId, oldKeyId);
    assert.ok(rot.reEncryptedCount >= 2);

    const fetched = await adminClient.retrieveVaultDocument(stored.document.id);
    assert.equal(fetched.document.keyId, rot.activeKeyId);
    assert.equal(fetched.document.content, secretPlanContent);

    // Simulate ciphertext tampering directly in store -> must fail with 409 VAULT_DECRYPT_INTEGRITY_FAILED
    const rawDoc = ctx.store.state.vaultDocuments.find((d) => d.id === stored.document.id);
    const origTag = rawDoc.authTagHex;
    rawDoc.authTagHex = `${origTag.slice(0, -2)}${origTag.endsWith('ff') ? '00' : 'ff'}`;
    await assert.rejects(
      () => adminClient.retrieveVaultDocument(stored.document.id),
      (err) => err.statusCode === 409 && err.code === 'VAULT_DECRYPT_INTEGRITY_FAILED'
    );
    rawDoc.authTagHex = origTag;
  });

  await t.test('17. Zero-Leakage Salted Scrypt PIN-Gated Environment Portal (DFEP1) + Instant JTI Revocation', async () => {
    const created = await adminClient.createPortal({
      envSlug: 'prod-us-east-1',
      audienceName: 'KPMG External Auditor',
      pin: '902100',
      ttlDays: 14
    });

    // Wrong PIN -> 401
    const badPin = await rawRequest(ctx.baseUrl, 'POST', '/api/portal/auth', {
      body: { token: created.token, pin: '000000' }
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'PORTAL_PIN_INVALID');

    // Correct PIN -> 200 zero-leakage scoped view
    const good = await rawRequest(ctx.baseUrl, 'POST', '/api/portal/auth', {
      body: { token: created.token, pin: '902100' }
    });
    assert.equal(good.status, 200);
    assert.equal(good.json.portal.environment.slug, 'prod-us-east-1');
    const serialized = JSON.stringify(good.json.portal);
    assert.equal(serialized.includes('pci-payments-prod'), false);
    assert.equal(serialized.includes('privateKeyPem'), false);
    assert.equal(serialized.includes('portalSigningSecret'), false);
    assert.equal(serialized.includes('df_adm_'), false);

    // Instant JTI revocation -> 401 TOKEN_REVOKED
    await adminClient.revokePortal(created.portal.id);
    const afterRevoke = await rawRequest(ctx.baseUrl, 'POST', '/api/portal/auth', {
      body: { token: created.token, pin: '902100' }
    });
    assert.equal(afterRevoke.status, 401);
    assert.equal(afterRevoke.json.code, 'TOKEN_REVOKED');
  });

  await t.test('18. Scoped RBAC & Environment Isolation (devops_engineer blocked from pci-payments-prod & admin ops)', async () => {
    // Engineer key is scoped only to prod-us-east-1 & staging-eu-west-1
    await assert.rejects(
      () => engClient.evaluatePlanGate({ envSlug: 'pci-payments-prod', plan: { resource_changes: [] } }),
      (err) => err.statusCode === 403 && err.code === 'ENV_SCOPE_FORBIDDEN'
    );

    // Observer cannot register environments or approve waivers
    const obsClient = new DriftForgeClient({ baseUrl: ctx.baseUrl, apiKey: observerKey });
    await assert.rejects(
      () => obsClient.registerEnvironment({ slug: 'hacker-env', name: 'Nope' }),
      (err) => err.statusCode === 403 && err.code === 'FORBIDDEN_ROLE'
    );

    // Auditor can export compliance packs but cannot rotate signing keys
    const audClient = new DriftForgeClient({ baseUrl: ctx.baseUrl, apiKey: auditorKey });
    const auditVerify = await audClient.verifyAuditChain();
    assert.equal(auditVerify.verification.valid, true);
    await assert.rejects(
      () => audClient.rotateSigningKey(),
      (err) => err.statusCode === 403 && err.code === 'FORBIDDEN_ROLE'
    );

    // Platform architect can register environment & lift change freeze
    const archClient = new DriftForgeClient({ baseUrl: ctx.baseUrl, apiKey: architectKey, actorEmail: 'arch@apex.example' });
    const newEnv = await archClient.registerEnvironment({
      slug: 'dev-sandbox-us',
      name: 'Dev Sandbox US',
      cloudProvider: 'aws',
      tier: 'tier2_dev',
      region: 'us-east-2'
    });
    assert.equal(newEnv.environment.slug, 'dev-sandbox-us');
  });

  await t.test('19. API Key Lifecycle Creation & Immediate Revocation', async () => {
    const created = await adminClient.createApiKey({
      name: 'Temp CI Runner',
      role: 'devops_engineer',
      allowedEnvSlugs: ['staging-eu-west-1']
    });
    const tempClient = new DriftForgeClient({ baseUrl: ctx.baseUrl, apiKey: created.rawKey });
    const ov = await tempClient.getOverview();
    assert.equal(ov.ok, true);

    await adminClient.request('POST', `/api/api-keys/${created.apiKey.id}/revoke`, {});
    await assert.rejects(() => tempClient.getOverview(), (err) => err.statusCode === 401);
  });

  await t.test('20. Comprehensive SSRF Hardening (Cloud Metadata, Private IPs, IPv4-Mapped IPv6, Numeric/Hex/Octal Obfuscation)', async () => {
    const cases = [
      { url: 'http://169.254.169.254/latest/meta-data/', expectedCode: 'SSRF_METADATA_BLOCKED' },
      { url: 'http://metadata.google.internal/computeMetadata/v1/', expectedCode: 'SSRF_METADATA_BLOCKED' },
      { url: 'http://[::ffff:169.254.169.254]/latest/meta-data/', expectedCode: 'SSRF_METADATA_BLOCKED' },
      { url: 'http://[::ffff:127.0.0.1]/hook', expectedCode: 'SSRF_PRIVATE_HOST_BLOCKED' },
      { url: 'http://127.0.0.1:8080/internal', expectedCode: 'SSRF_PRIVATE_HOST_BLOCKED' },
      { url: 'http://10.0.0.5/internal', expectedCode: 'SSRF_PRIVATE_HOST_BLOCKED' },
      { url: 'http://192.168.1.10/hook', expectedCode: 'SSRF_PRIVATE_HOST_BLOCKED' },
      { url: 'http://2130706433/hook', expectedCode: 'SSRF_NUMERIC_HOST_BLOCKED' },
      { url: 'http://0x7f000001/hook', expectedCode: 'SSRF_NUMERIC_HOST_BLOCKED' },
      { url: 'http://0177.0.0.1/hook', expectedCode: 'SSRF_NUMERIC_HOST_BLOCKED' },
      { url: 'file:///etc/passwd', expectedCode: 'SSRF_PROTOCOL_BLOCKED' },
      { url: 'https://user:pass@hooks.example.com/wh', expectedCode: 'SSRF_CREDENTIALS_BLOCKED' }
    ];
    for (const tc of cases) {
      const check = validateOutboundUrl(tc.url, { allowLocalTestWebhooks: false });
      assert.equal(check.valid, false, `Expected SSRF block for ${tc.url}`);
      assert.equal(check.code, tc.expectedCode, `Wrong SSRF code for ${tc.url}: got ${check.code}`);

      await assert.rejects(
        () => adminClient.registerWebhook({ url: tc.url, events: ['*'] }),
        (err) => err.statusCode === 400 && err.code === tc.expectedCode
      );
    }
  });

  await t.test('21. Live Dual-Secret HMAC-SHA256 Webhooks, Rotation Grace Window, Replay & Express Middleware', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          headers: req.headers,
          rawBody: Buffer.concat(chunks).toString('utf8')
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"received":true}');
      });
    });
    await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
    const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

    const localSrv = await startTestServer({ allowLocalTestWebhooks: true });
    try {
      const localClient = new DriftForgeClient({ baseUrl: localSrv.baseUrl, apiKey: localSrv.seedInfo.apiKeys.admin });
      const reg = await localClient.registerWebhook({ url: sinkUrl, events: ['*'], format: 'json' });
      const oldSecret = reg.webhook.secret;

      const rot = await localClient.rotateWebhookSecret(reg.webhook.id, 24);
      const newSecret = rot.webhook.secret;
      assert.notEqual(newSecret, oldSecret);

      const testDlv = await localClient.testWebhook(reg.webhook.id);
      assert.equal(testDlv.delivery.status, 'delivered');
      assert.equal(received.length, 1);

      // Both old secret (grace) and new secret verify the dual signature header
      const sigHdr = received[0].headers['x-driftforge-signature'];
      assert.equal(verifyWebhookSignature(received[0].rawBody, sigHdr, newSecret).valid, true);
      assert.equal(verifyWebhookSignature(received[0].rawBody, sigHdr, oldSecret).valid, true);
      assert.equal(verifyWebhookSignature(received[0].rawBody, sigHdr, 'wrong_secret').valid, false);

      // Express middleware verification
      const mw = driftForgeWebhookMiddleware({ secrets: [newSecret] });
      let nextCalled = false;
      mw({ rawBody: received[0].rawBody, headers: received[0].headers }, {}, () => {
        nextCalled = true;
      });
      assert.equal(nextCalled, true);

      // 1-Click Replay
      const replayed = await localClient.request('POST', `/api/webhooks/deliveries/${testDlv.delivery.id}/replay`, {});
      assert.equal(replayed.delivery.status, 'delivered');
      assert.equal(received.length, 2);
    } finally {
      await new Promise((resolve) => localSrv.server.close(resolve));
      await new Promise((resolve) => sink.close(resolve));
      fs.rmSync(localSrv.dir, { recursive: true, force: true });
    }
  });

  await t.test('22. Live SSE Real-Time Telemetry Stream pushes plan.analyzed events', async () => {
    const receivedChunks = [];
    const req = http.get(`${ctx.baseUrl}/api/stream?apiKey=${encodeURIComponent(adminKey)}`);
    await new Promise((resolve, reject) => {
      req.on('error', reject);
      req.on('response', (res) => {
        assert.equal(res.statusCode, 200);
        res.on('data', (chunk) => {
          receivedChunks.push(chunk.toString('utf8'));
          const combined = receivedChunks.join('');
          if (combined.includes('event: plan.analyzed')) {
            req.destroy();
            resolve();
          }
        });
        setTimeout(() => {
          adminClient
            .submitPlan({
              envSlug: 'staging-eu-west-1',
              branch: 'sse-test',
              plan: {
                resource_changes: [
                  {
                    address: 'aws_kms_key.sse_k',
                    type: 'aws_kms_key',
                    change: { actions: ['create'], after: { enable_key_rotation: true, deletion_window_in_days: 30 } }
                  }
                ]
              }
            })
            .catch(reject);
        }, 80);
      });
    });
    const streamText = receivedChunks.join('');
    assert.ok(streamText.includes('event: connected'));
    assert.ok(streamText.includes('event: plan.analyzed'));
  });

  await t.test('23. Formula-Safe UTF-8 BOM CSV Exports neutralize spreadsheet formula injection', async () => {
    await adminClient.submitPlan({
      envSlug: 'staging-eu-west-1',
      branch: '=CMD|\' /C calc\'!A0',
      plan: { resource_changes: [] }
    });
    for (const csvPath of ['/api/exports/plans.csv', '/api/exports/drifts.csv', '/api/exports/waivers.csv', '/api/exports/audit.csv']) {
      const res = await rawRequest(ctx.baseUrl, 'GET', csvPath, { headers: { 'X-API-Key': adminKey } });
      assert.equal(res.status, 200);
      // Verify raw UTF-8 BOM (0xEF 0xBB 0xBF)
      assert.equal(res.buf[0], 0xef);
      assert.equal(res.buf[1], 0xbb);
      assert.equal(res.buf[2], 0xbf);
      if (csvPath.endsWith('plans.csv')) {
        assert.ok(res.text.includes(`"'=CMD|`), 'CSV formula cell must be prefixed with single quote');
      }
    }
  });

  await t.test('24. XSS-Safe Printable A4 Compliance Pack HTML & OPA Rego Export', async () => {
    await adminClient.registerEnvironment({
      slug: 'xss-check-env',
      name: '<script>alert("xss")</script> Safe Env',
      cloudProvider: 'aws',
      tier: 'tier2_dev'
    });
    const htmlRes = await rawRequest(ctx.baseUrl, 'GET', '/api/exports/compliance-pack.html', {
      headers: { 'X-API-Key': adminKey }
    });
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.text.includes('<script>alert("xss")</script>'), false);
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const regoRes = await rawRequest(ctx.baseUrl, 'GET', '/api/exports/policy.rego', {
      headers: { 'X-API-Key': adminKey }
    });
    assert.equal(regoRes.status, 200);
    assert.ok(regoRes.text.includes('package driftforge.iac.guardrails'));
    assert.ok(regoRes.text.includes('CORP-KMS-30D'));
  });

  await t.test('25. Prometheus /metrics & Forensic Compliance Bundle JSON', async () => {
    const metricsRes = await rawRequest(ctx.baseUrl, 'GET', '/metrics');
    assert.equal(metricsRes.status, 200);
    assert.ok(metricsRes.text.includes('driftforge_posture_score'));
    assert.ok(metricsRes.text.includes('driftforge_audit_chain_valid 1'));

    const bundleRes = await rawRequest(ctx.baseUrl, 'GET', '/api/exports/forensic-bundle.json', {
      headers: { 'X-API-Key': adminKey }
    });
    assert.equal(bundleRes.status, 200);
    assert.equal(bundleRes.json.bundleType, 'driftforge_forensic_compliance_bundle');
    assert.equal(bundleRes.json.auditVerification.valid, true);
    assert.ok(Array.isArray(bundleRes.json.jwks.keys));
  });

  await t.test('26. Tamper-Evident SHA-256 Hash-Chained Audit Ledger detects mutation', () => {
    const validBefore = ctx.store.verifyAuditChain();
    assert.equal(validBefore.valid, true);
    assert.ok(validBefore.total >= 15);

    const target = ctx.store.state.auditLog[2];
    const origActor = target.actor;
    target.actor = 'tampered-attacker@evil.example';
    const tamperedCheck = ctx.store.verifyAuditChain();
    assert.equal(tamperedCheck.valid, false);
    assert.equal(tamperedCheck.reason, 'HASH_TAMPERED');
    assert.equal(tamperedCheck.brokenAtSeq, target.seq);

    // Restore for subsequent persistence tests
    target.actor = origActor;
    assert.equal(ctx.store.verifyAuditChain().valid, true);
  });

  await t.test('27. Atomic Disk Persistence Reload preserves environments, plans, drifts, certificates & audit chain', async () => {
    ctx.store.save();
    const reloaded = createDriftForgeServer({ dataFile: ctx.dataFile, seed: false });
    assert.equal(reloaded.store.state.environments.length, ctx.store.state.environments.length);
    assert.equal(reloaded.store.state.plans.length, ctx.store.state.plans.length);
    assert.equal(reloaded.store.state.certificates.length, ctx.store.state.certificates.length);
    assert.equal(reloaded.store.verifyAuditChain().valid, true);
  });

  await t.test('28. Prototype Pollution Defense strips __proto__, constructor, prototype on ingest', async () => {
    const payload = '{"slug":"proto-safe-env","name":"Proto Env","__proto__":{"polluted":"yes"},"constructor":{"prototype":{"polluted":"yes"}}}';
    const res = await rawRequest(ctx.baseUrl, 'POST', '/api/environments', {
      headers: { 'X-API-Key': adminKey },
      body: payload
    });
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);
  });

  await t.test('29. 1-Line Shadow-DOM Infrastructure Posture Widget (/widget/:envSlug.js & /api/widget/:envSlug)', async () => {
    const jsRes = await rawRequest(ctx.baseUrl, 'GET', '/widget/prod-us-east-1.js');
    assert.equal(jsRes.status, 200);
    assert.ok(jsRes.text.includes('__DRIFTFORGE_WIDGET_ENV__ = "prod-us-east-1"'));
    assert.ok(jsRes.text.includes('attachShadow'));

    const dataRes = await rawRequest(ctx.baseUrl, 'GET', '/api/widget/prod-us-east-1');
    assert.equal(dataRes.status, 200);
    assert.equal(dataRes.json.widget.envSlug, 'prod-us-east-1');
    assert.equal(typeof dataRes.json.widget.openDriftsCount, 'number');
  });

  await t.test('30. Express requireCleanDriftGate Middleware enforces 451 on frozen/drifted env and passes clean env', async () => {
    // pci-payments-prod is under change freeze -> must return 451
    const blockedMw = requireCleanDriftGate({ client: adminClient, envSlug: 'pci-payments-prod' });
    let status = 200;
    let body = '';
    await blockedMw(
      {},
      {
        set statusCode(v) { status = v; },
        setHeader() {},
        end(b) { body = b; }
      },
      () => { assert.fail('Should not call next() on frozen environment'); }
    );
    assert.equal(status, 451);
    assert.equal(JSON.parse(body).code, 'CHANGE_FREEZE_ACTIVE');

    // staging-eu-west-1 has 0 open drifts and no freeze -> calls next()
    const cleanMw = requireCleanDriftGate({ client: adminClient, envSlug: 'staging-eu-west-1' });
    let passed = false;
    const mockReq = {};
    await cleanMw(mockReq, { setHeader() {}, end() {} }, () => { passed = true; });
    assert.equal(passed, true);
    assert.equal(mockReq.driftForgePosture.envSlug, 'staging-eu-west-1');
  });

  await t.test('31. Official Async CLI (bin/driftforge.js) plan-gate exits 0 on ALLOW and 2 on BLOCK + verify-cert works', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'driftforge.js');
    const cleanFile = path.join(ctx.dir, 'clean-plan.json');
    const badFile = path.join(ctx.dir, 'bad-plan.json');

    fs.writeFileSync(
      cleanFile,
      JSON.stringify({
        resource_changes: [
          {
            address: 'aws_kms_key.cli_ok',
            type: 'aws_kms_key',
            change: { actions: ['create'], after: { enable_key_rotation: true, deletion_window_in_days: 30, tags: { owner: 'ops', environment: 'prod', cost_center: 'CC-100' } } }
          }
        ]
      })
    );
    fs.writeFileSync(
      badFile,
      JSON.stringify({
        resource_changes: [
          {
            address: 'aws_s3_bucket.cli_bad',
            type: 'aws_s3_bucket',
            change: { actions: ['create'], after: { acl: 'public-read-write' } }
          }
        ]
      })
    );

    const okRes = await runCliAsync([
      cliPath, 'plan-gate', '--env', 'prod-us-east-1', '--file', cleanFile, '--url', ctx.baseUrl, '--key', adminKey
    ]);
    assert.equal(okRes.exitCode, 0, okRes.stderr);
    assert.equal(JSON.parse(okRes.stdout).gate.decision, 'ALLOW');

    const blockRes = await runCliAsync([
      cliPath, 'plan-gate', '--env', 'prod-us-east-1', '--file', badFile, '--url', ctx.baseUrl, '--key', adminKey
    ]);
    assert.equal(blockRes.exitCode, 2, blockRes.stderr);
    assert.equal(JSON.parse(blockRes.stdout).gate.decision, 'BLOCK');

    const verifyRes = await runCliAsync([
      cliPath, 'verify-cert', '--token', approvedPlanCertToken, '--type', 'DFPA1', '--url', ctx.baseUrl
    ]);
    assert.equal(verifyRes.exitCode, 0, verifyRes.stderr);
    assert.equal(JSON.parse(verifyRes.stdout).valid, true);
  });

  await t.test('32. Strict CSP Header & Static UI Hygiene (Zero Inline Scripts, Zero Inline Event Handlers, Zero Inline Styles)', async () => {
    for (const uiPath of ['/', '/portal']) {
      const res = await rawRequest(ctx.baseUrl, 'GET', uiPath);
      assert.equal(res.status, 200);
      const csp = res.headers['content-security-policy'] || '';
      assert.ok(csp.includes("script-src 'self'"));
      assert.ok(csp.includes("style-src 'self'"));
      assert.equal(/<script[^>]*>[\s\S]*?\S[\s\S]*?<\/script>/i.test(res.text), false, `${uiPath} must not contain inline script bodies`);
      assert.equal(/\son[a-z]+\s*=/i.test(res.text), false, `${uiPath} must not contain inline event handlers`);
      assert.equal(/\sstyle\s*=/i.test(res.text), false, `${uiPath} must not contain inline style attributes`);
    }
  });
});
