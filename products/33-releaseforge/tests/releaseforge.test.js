'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createReleaseForgeServer } = require('../src/server');
const { decryptVaultBlob, verifyAuditChain } = require('../src/security');
const { isWindowActiveAt } = require('../src/freeze-engine');
const {
  ReleaseForgeClient,
  verifyReleaseCertificateOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  releaseWidgetMiddleware,
  ciGateAssert
} = require('../sdk');

const ADMIN_KEY = 'rlf_adm_demo_releaseforge_master_key_0001';
const CAB_KEY = 'rlf_cab_demo_releaseforge_approver_key_0002';
const REL_KEY = 'rlf_rel_demo_releaseforge_manager_key_0003';
const CI_KEY = 'rlf_ci_demo_releaseforge_pipeline_key_0004';
const OBS_KEY = 'rlf_obs_demo_releaseforge_auditor_key_0005';

async function startTempServer(extra = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'releaseforge-test-'));
  const dataPath = path.join(tmpDir, 'state.json');
  const instance = createReleaseForgeServer({ dataPath, ...extra });
  await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  const { port } = instance.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    ...instance,
    baseUrl,
    dataPath,
    tmpDir,
    cleanup: async () => {
      await instance.closeServer();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

async function reqJson(baseUrl, pathname, { method = 'GET', key = ADMIN_KEY, headers = {}, body = null } = {}) {
  const h = { ...headers };
  if (key) h['X-API-Key'] = key;
  if (body !== null) h['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${pathname}`, {
    method,
    headers: h,
    body: body !== null ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { json = text; }
  return { status: res.status, headers: res.headers, body: json, raw: text };
}

test('01. Health, workspace overview & JWKS discovery expose zero private keys', async () => {
  const ctx = await startTempServer();
  try {
    const health = await reqJson(ctx.baseUrl, '/health', { key: '' });
    assert.equal(health.status, 200);
    assert.equal(health.body.product, 'ReleaseForge');
    assert.ok(health.body.activeSigningKid);

    const jwks = await reqJson(ctx.baseUrl, '/.well-known/releaseforge-keys.json', { key: '' });
    assert.equal(jwks.status, 200);
    assert.equal(jwks.body.keys.length, 1);
    assert.equal(jwks.body.keys[0].crv, 'Ed25519');
    assert.equal(jwks.body.keys[0].privatePem, undefined);

    const ws = await reqJson(ctx.baseUrl, '/api/workspace');
    assert.equal(ws.status, 200);
    assert.equal(ws.body.workspace.tokenSecret, undefined);
    assert.equal(ws.body.workspace.portalPinHash, undefined);
    assert.equal(ws.body.auditCheck.valid, true);
  } finally {
    await ctx.cleanup();
  }
});

test('02. Deterministic Change Risk Scoring classifies low, medium, high, and critical tiers', async () => {
  const ctx = await startTempServer();
  try {
    const low = await reqJson(ctx.baseUrl, '/api/releases', {
      method: 'POST',
      body: {
        serviceId: 'svc_web_dashboard',
        version: 'v2.25.0-dev',
        title: 'Dev copy tweak',
        environment: 'dev',
        changeType: 'standard',
        blastRadius: 'single_service',
        linesChanged: 20,
        rollbackPlan: 'Revert commit on dev branch immediately'
      }
    });
    assert.equal(low.status, 201);
    assert.equal(low.body.release.risk.tier, 'low');
    assert.equal(low.body.release.risk.policy.minApprovals, 1);

    const critical = await reqJson(ctx.baseUrl, '/api/releases', {
      method: 'POST',
      body: {
        serviceId: 'svc_payments_api',
        version: 'v5.0.0',
        title: 'Breaking core ledger schema overhaul',
        environment: 'production',
        changeType: 'db_migration',
        blastRadius: 'core_platform',
        linesChanged: 3500,
        breakingChange: true,
        rollbackPlan: 'Restore point-in-time snapshot and revert helm chart'
      }
    });
    assert.equal(critical.status, 201);
    assert.equal(critical.body.release.risk.tier, 'critical');
    assert.equal(critical.body.release.risk.policy.minApprovals, 2);
    assert.equal(critical.body.release.risk.policy.requireSecurityReview, true);
    assert.equal(critical.body.release.risk.policy.requireQaSignOff, true);
  } finally {
    await ctx.cleanup();
  }
});

test('03. Release creation supports Idempotency Key deduplication', async () => {
  const ctx = await startTempServer();
  try {
    const payload = {
      idempotencyKey: 'gha-run-99102',
      serviceId: 'svc_web_dashboard',
      version: 'v2.26.0',
      title: 'Idempotent release creation',
      rollbackPlan: 'Revert CDN bundle pointer to v2.24.0'
    };
    const first = await reqJson(ctx.baseUrl, '/api/releases', { method: 'POST', body: payload });
    const second = await reqJson(ctx.baseUrl, '/api/releases', { method: 'POST', body: payload });
    assert.equal(first.status, 201);
    assert.equal(second.status, 200);
    assert.equal(second.body.deduplicated, true);
    assert.equal(second.body.release.id, first.body.release.id);
  } finally {
    await ctx.cleanup();
  }
});

test('04. SOC2 CC8.1 Segregation of Duties blocks self-approval & duplicate approver votes', async () => {
  const ctx = await startTempServer();
  try {
    const rel = await reqJson(ctx.baseUrl, '/api/releases', {
      method: 'POST',
      body: {
        serviceId: 'svc_web_dashboard',
        version: 'v2.27.0',
        title: 'SoD Enforcement Check',
        authorEmail: 'alice@acme.io',
        rollbackPlan: 'Revert deployment via ArgoCD rollback command'
      }
    });
    const relId = rel.body.release.id;

    const selfApprove = await reqJson(ctx.baseUrl, `/api/releases/${relId}/cab/decide`, {
      method: 'POST',
      key: CAB_KEY,
      body: { approverEmail: 'alice@acme.io', approverRole: 'engineering', decision: 'approved' }
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.body.code, 'SELF_APPROVAL_FORBIDDEN');

    const bob1 = await reqJson(ctx.baseUrl, `/api/releases/${relId}/cab/decide`, {
      method: 'POST',
      key: CAB_KEY,
      body: { approverEmail: 'bob@acme.io', approverRole: 'engineering', decision: 'approved' }
    });
    assert.equal(bob1.status, 200);

    const bobDup = await reqJson(ctx.baseUrl, `/api/releases/${relId}/cab/decide`, {
      method: 'POST',
      key: CAB_KEY,
      body: { approverEmail: 'bob@acme.io', approverRole: 'security', decision: 'approved' }
    });
    assert.equal(bobDup.status, 409);
    assert.equal(bobDup.body.code, 'DUPLICATE_APPROVER');
  } finally {
    await ctx.cleanup();
  }
});

test('05. Dual-Control CAB quorum enforces Security + QA roles on critical release & mints RFGR1 Ed25519 cert', async () => {
  const ctx = await startTempServer();
  try {
    // rel_demo_004 is critical (auth-core infra_security core_platform) and already has 1 engineering approval from Sarah
    const voteSec = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_004/cab/decide', {
      method: 'POST',
      key: CAB_KEY,
      body: { approverEmail: 'marcus.sec@acme.io', approverRole: 'security', decision: 'approved', comment: 'WebAuthn crypto ok' }
    });
    assert.equal(voteSec.status, 200);
    assert.equal(voteSec.body.cabStatus.quorumMet, false);
    assert.ok(voteSec.body.cabStatus.missing.some((m) => m.includes('QA')));

    const voteQa = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_004/cab/decide', {
      method: 'POST',
      key: CAB_KEY,
      body: { approverEmail: 'priya.qa@acme.io', approverRole: 'qa', decision: 'approved', comment: 'E2E passkey suite passed' }
    });
    assert.equal(voteQa.status, 200);
    assert.equal(voteQa.body.cabStatus.quorumMet, true);
    assert.equal(voteQa.body.releaseStatus, 'approved');
    assert.ok(voteQa.body.certificate && voteQa.body.certificate.certificate);

    const jwks = (await reqJson(ctx.baseUrl, '/.well-known/releaseforge-keys.json', { key: '' })).body;
    const verified = verifyReleaseCertificateOffline(voteQa.body.certificate.certificate, jwks, 'RFGR1');
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.releaseId, 'rel_demo_004');
    assert.equal(verified.payload.approvers.length, 3);
  } finally {
    await ctx.cleanup();
  }
});

test('06. CAB rejection transitions release to changes_requested and resubmission bumps revision', async () => {
  const ctx = await startTempServer();
  try {
    const rel = await reqJson(ctx.baseUrl, '/api/releases', {
      method: 'POST',
      body: {
        serviceId: 'svc_web_dashboard',
        version: 'v2.28.0',
        title: 'Header redesign',
        authorEmail: 'dev@acme.io',
        rollbackPlan: 'Revert static assets bucket tag'
      }
    });
    const relId = rel.body.release.id;

    const rej = await reqJson(ctx.baseUrl, `/api/releases/${relId}/cab/decide`, {
      method: 'POST',
      key: CAB_KEY,
      body: { approverEmail: 'lead@acme.io', approverRole: 'engineering', decision: 'rejected', comment: 'Missing a11y audit' }
    });
    assert.equal(rej.status, 200);
    assert.equal(rej.body.releaseStatus, 'changes_requested');
    assert.equal(rej.body.cabStatus.quorumMet, false);

    const resub = await reqJson(ctx.baseUrl, `/api/releases/${relId}`, {
      method: 'PATCH',
      key: REL_KEY,
      body: { resubmit: true, title: 'Header redesign (a11y verified)' }
    });
    assert.equal(resub.status, 200);
    assert.equal(resub.body.release.revision, 2);
    assert.equal(resub.body.release.status, 'pending_cab');

    // Same reviewer can now approve revision 2
    const app2 = await reqJson(ctx.baseUrl, `/api/releases/${relId}/cab/decide`, {
      method: 'POST',
      key: CAB_KEY,
      body: { approverEmail: 'lead@acme.io', approverRole: 'engineering', decision: 'approved' }
    });
    assert.equal(app2.status, 200);
    assert.equal(app2.body.cabStatus.quorumMet, true);
  } finally {
    await ctx.cleanup();
  }
});

test('07. Pre-Deploy Readiness Checklist blocks CI Gate until all required items pass', async () => {
  const ctx = await startTempServer();
  try {
    const rel = await reqJson(ctx.baseUrl, '/api/releases', {
      method: 'POST',
      body: {
        serviceId: 'svc_web_dashboard',
        version: 'v2.29.0',
        title: 'Checklist gate check',
        environment: 'staging',
        changeType: 'standard',
        authorEmail: 'dev@acme.io',
        rollbackPlan: 'Revert staging pod tag'
      }
    });
    const relId = rel.body.release.id;
    await reqJson(ctx.baseUrl, `/api/releases/${relId}/cab/decide`, {
      method: 'POST',
      key: CAB_KEY,
      body: { approverEmail: 'reviewer@acme.io', decision: 'approved' }
    });

    const blocked = await reqJson(ctx.baseUrl, '/api/gate/evaluate', {
      method: 'POST',
      key: CI_KEY,
      body: { releaseId: relId, strict: true }
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.body.decision, 'BLOCK');
    assert.equal(blocked.body.exitCode, 1);
    assert.ok(blocked.body.blockers.some((b) => b.code === 'CHECKLIST_INCOMPLETE'));

    // Pass required item ci_tests
    await reqJson(ctx.baseUrl, `/api/releases/${relId}/checklist/ci_tests`, {
      method: 'PATCH',
      key: CI_KEY,
      body: { status: 'passed', evidenceUrl: 'https://ci.example.com/run/100' }
    });

    const allowed = await reqJson(ctx.baseUrl, '/api/gate/evaluate', {
      method: 'POST',
      key: CI_KEY,
      body: { releaseId: relId, strict: true }
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.body.decision, 'ALLOW');
    assert.equal(allowed.body.exitCode, 0);
  } finally {
    await ctx.cleanup();
  }
});

test('08. Scheduled Deployment Freeze Window blocks production deploy but allows staging', async () => {
  const ctx = await startTempServer();
  try {
    await reqJson(ctx.baseUrl, '/api/freezes', {
      method: 'POST',
      body: {
        name: 'Audit Lockout',
        type: 'scheduled',
        severity: 'hard_block',
        environments: ['production'],
        startAt: '2026-12-10T00:00:00Z',
        endAt: '2026-12-12T00:00:00Z',
        reason: 'External SOC2 fieldwork window'
      }
    });

    const prodGate = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_001/gate', {
      method: 'POST',
      key: CI_KEY,
      body: { at: '2026-12-11T12:00:00Z' }
    });
    assert.equal(prodGate.body.allowed, false);
    assert.ok(prodGate.body.blockers.some((b) => b.code === 'DEPLOYMENT_FREEZE_ACTIVE'));

    // Staging release during production-only freeze -> ALLOW
    const stg = await reqJson(ctx.baseUrl, '/api/releases', {
      method: 'POST',
      body: {
        serviceId: 'svc_web_dashboard',
        version: 'v2.29.1-stg',
        title: 'Staging verify during prod freeze',
        environment: 'staging',
        changeType: 'standard',
        authorEmail: 'dev@acme.io',
        rollbackPlan: 'Revert staging tag'
      }
    });
    const stgId = stg.body.release.id;
    await reqJson(ctx.baseUrl, `/api/releases/${stgId}/checklist/ci_tests`, { method: 'PATCH', key: CI_KEY, body: { status: 'passed' } });
    await reqJson(ctx.baseUrl, `/api/releases/${stgId}/cab/decide`, { method: 'POST', key: CAB_KEY, body: { approverEmail: 'rev@acme.io', decision: 'approved' } });
    const stgGate = await reqJson(ctx.baseUrl, `/api/releases/${stgId}/gate`, {
      method: 'POST',
      key: CI_KEY,
      body: { at: '2026-12-11T12:00:00Z' }
    });
    assert.equal(stgGate.body.allowed, true);

    // Outside all freeze windows (past both Audit Lockout & seeded Q4 Peak Blackout) -> ALLOW
    const clearGate = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_001/gate', {
      method: 'POST',
      key: CI_KEY,
      body: { at: '2026-12-20T12:00:00Z' }
    });
    assert.equal(clearGate.body.allowed, true);
  } finally {
    await ctx.cleanup();
  }
});

test('09. Recurring Weekly Freeze Window handles Friday -> Sunday UTC wrap-around accurately', async () => {
  const freeze = {
    type: 'recurring_weekly',
    enabled: true,
    startDayUtc: 5,
    startTimeUtc: '20:00',
    endDayUtc: 0,
    endTimeUtc: '23:59'
  };
  // 2026-12-04 is Friday, 2026-12-05 is Saturday, 2026-12-06 is Sunday, 2026-12-07 is Monday
  assert.equal(isWindowActiveAt(freeze, new Date('2026-12-04T19:30:00Z')), false);
  assert.equal(isWindowActiveAt(freeze, new Date('2026-12-04T20:30:00Z')), true);
  assert.equal(isWindowActiveAt(freeze, new Date('2026-12-05T14:00:00Z')), true);
  assert.equal(isWindowActiveAt(freeze, new Date('2026-12-06T22:00:00Z')), true);
  assert.equal(isWindowActiveAt(freeze, new Date('2026-12-07T00:05:00Z')), false);
});

test('10. Admin-only Time-Boxed Break-Glass Override bypasses freeze & instant revoke re-blocks', async () => {
  const ctx = await startTempServer();
  try {
    const start = new Date(Date.now() - 3600000).toISOString();
    const end = new Date(Date.now() + 7200000).toISOString();
    await reqJson(ctx.baseUrl, '/api/freezes', {
      method: 'POST',
      body: { name: 'Live Prod Lock', type: 'scheduled', startAt: start, endAt: end, environments: ['production'] }
    });

    // Non-admin rejected 403
    const nonAdmin = await reqJson(ctx.baseUrl, '/api/freezes/override', {
      method: 'POST',
      key: REL_KEY,
      body: { incidentRef: 'INC-101', justification: 'Emergency payment fix required immediately' }
    });
    assert.equal(nonAdmin.status, 403);

    // Short justification rejected 400
    const badJust = await reqJson(ctx.baseUrl, '/api/freezes/override', {
      method: 'POST',
      key: ADMIN_KEY,
      body: { incidentRef: 'INC-101', justification: 'urgent' }
    });
    assert.equal(badJust.status, 400);

    // Valid admin override
    const ov = await reqJson(ctx.baseUrl, '/api/freezes/override', {
      method: 'POST',
      key: ADMIN_KEY,
      body: {
        releaseId: 'rel_demo_001',
        incidentRef: 'INC-9001',
        durationMinutes: 60,
        justification: 'Critical PCI settlement regression patch approved by CTO'
      }
    });
    assert.equal(ov.status, 201);

    const allowed = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_001/gate', { method: 'POST', key: CI_KEY, body: {} });
    assert.equal(allowed.body.allowed, true);
    assert.ok(allowed.body.warnings.some((w) => w.code === 'FREEZE_BREAK_GLASS_ACTIVE'));

    // Revoke override -> immediately blocked again
    await reqJson(ctx.baseUrl, `/api/freezes/override/${ov.body.override.id}/revoke`, { method: 'POST', key: ADMIN_KEY });
    const reblocked = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_001/gate', { method: 'POST', key: CI_KEY, body: {} });
    assert.equal(reblocked.body.allowed, false);
  } finally {
    await ctx.cleanup();
  }
});

test('11. Service P1 Incident Lock blocks CI Gate and unblocks cleanly', async () => {
  const ctx = await startTempServer();
  try {
    await reqJson(ctx.baseUrl, '/api/services/svc_payments_api', { method: 'PATCH', body: { incidentLock: true } });
    const blocked = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_001/gate', { method: 'POST', key: CI_KEY, body: {} });
    assert.equal(blocked.body.allowed, false);
    assert.ok(blocked.body.blockers.some((b) => b.code === 'SERVICE_INCIDENT_LOCK'));

    await reqJson(ctx.baseUrl, '/api/services/svc_payments_api', { method: 'PATCH', body: { incidentLock: false } });
    const unblocked = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_001/gate', { method: 'POST', key: CI_KEY, body: {} });
    assert.equal(unblocked.body.allowed, true);
  } finally {
    await ctx.cleanup();
  }
});

test('12. Deploy endpoint enforces CI Gate (409 when unapproved) and updates service currentProdVersion on success', async () => {
  const ctx = await startTempServer();
  try {
    // rel_demo_004 is pending CAB + incomplete checklist -> 409 RELEASE_GATE_BLOCKED
    const blocked = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_004/deploy', { method: 'POST', key: CI_KEY, body: {} });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.body.code, 'RELEASE_GATE_BLOCKED');

    // Complete checklist + CAB on rel_demo_004
    await reqJson(ctx.baseUrl, '/api/releases/rel_demo_004/checklist/rollback_runbook', {
      method: 'PATCH',
      key: CI_KEY,
      body: { status: 'passed' }
    });
    await reqJson(ctx.baseUrl, '/api/releases/rel_demo_004/cab/decide', {
      method: 'POST',
      key: CAB_KEY,
      body: { approverEmail: 'sec.lead@acme.io', approverRole: 'security', decision: 'approved' }
    });
    await reqJson(ctx.baseUrl, '/api/releases/rel_demo_004/cab/decide', {
      method: 'POST',
      key: CAB_KEY,
      body: { approverEmail: 'qa.lead@acme.io', approverRole: 'qa', decision: 'approved' }
    });

    const deployed = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_004/deploy', {
      method: 'POST',
      key: CI_KEY,
      body: { outcome: 'deployed' }
    });
    assert.equal(deployed.status, 200);
    assert.equal(deployed.body.release.status, 'deployed');

    const svcs = await reqJson(ctx.baseUrl, '/api/services');
    const authSvc = svcs.body.services.find((s) => s.id === 'svc_auth_core');
    assert.equal(authSvc.currentProdVersion, 'v3.9.0');
  } finally {
    await ctx.cleanup();
  }
});

test('13. Rollback & post-rollback SOC2 verification record MTTR duration accurately', async () => {
  const ctx = await startTempServer();
  try {
    const t0 = new Date(Date.now() - 900000).toISOString();
    const t1 = new Date().toISOString();
    const rb = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_002/rollback', {
      method: 'POST',
      key: REL_KEY,
      body: { reason: 'Elevated 5xx on chart worker', incidentDetectedAt: t0, restoredAt: t1 }
    });
    assert.equal(rb.status, 200);
    assert.equal(rb.body.release.status, 'rolled_back');
    assert.equal(rb.body.release.rollbackVerifiedAt, null);

    const ver = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_002/rollback/verify', {
      method: 'POST',
      key: CAB_KEY,
      body: { notes: 'Error rate back to 0.01%' }
    });
    assert.equal(ver.status, 200);
    assert.ok(ver.body.release.rollbackVerifiedAt);
    assert.ok(ver.body.release.rollbackDurationSec >= 890);
  } finally {
    await ctx.cleanup();
  }
});

test('14. Real DORA Metrics Engine computes DF, LTFC, CFR, MTTR, overall tier & SOC2 CC8.1 certification rate', async () => {
  const ctx = await startTempServer();
  try {
    const dora = await reqJson(ctx.baseUrl, '/api/dora?days=30&environment=production');
    assert.equal(dora.status, 200);
    assert.equal(dora.body.totals.executedDeployments, 3);
    assert.equal(dora.body.totals.failedOrRolledBack, 1);
    assert.equal(dora.body.metrics.changeFailureRate.percentage, 33.33);
    assert.ok(dora.body.metrics.leadTimeForChanges.medianHours > 0);
    assert.ok(dora.body.metrics.meanTimeToRestore.medianMinutes > 0);
    assert.equal(dora.body.soc2Cc81.compliancePct, 100);
    assert.equal(dora.body.byService.length, 4);
  } finally {
    await ctx.cleanup();
  }
});

test('15. Idempotent 24h-Cooldown Governance Sweep detects stale CAB & unverified rollback without alert spam', async () => {
  const ctx = await startTempServer();
  try {
    // Rollback rel_demo_001 without verifying so sweep flags it
    await reqJson(ctx.baseUrl, '/api/releases/rel_demo_001/rollback', {
      method: 'POST',
      body: { reason: 'Soak latency spike' }
    });
    const futureNow = new Date(Date.now() + 30 * 3600000).toISOString();
    const tick1 = await reqJson(ctx.baseUrl, '/api/radar/tick', {
      method: 'POST',
      body: { now: futureNow, cabSlaHours: 24, cooldownHours: 24 }
    });
    assert.equal(tick1.status, 200);
    assert.ok(tick1.body.emittedCount >= 2);
    assert.ok(tick1.body.emitted.some((a) => a.type === 'rollback_unverified'));
    assert.ok(tick1.body.emitted.some((a) => a.type === 'cab_sla_breach'));

    // Immediate repeat within 24h cooldown -> suppressed!
    const tick2 = await reqJson(ctx.baseUrl, '/api/radar/tick', {
      method: 'POST',
      body: { now: futureNow, cabSlaHours: 24, cooldownHours: 24 }
    });
    assert.equal(tick2.status, 200);
    assert.equal(tick2.body.emittedCount, 0);
    assert.ok(tick2.body.suppressedCount >= 2);
  } finally {
    await ctx.cleanup();
  }
});

test('16. Zero-Downtime Ed25519 JWKS Rotation keeps historical RFGR1 certificates verifiable offline & rejects tampering', async () => {
  const ctx = await startTempServer();
  try {
    const oldCert = (await reqJson(ctx.baseUrl, '/api/releases/rel_demo_001')).body.release.certificate.certificate;

    const rot = await reqJson(ctx.baseUrl, '/api/crypto/rotate-signing-key', { method: 'POST', body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.body.totalKeys, 2);

    const jwks = (await reqJson(ctx.baseUrl, '/.well-known/releaseforge-keys.json', { key: '' })).body;
    assert.equal(jwks.keys.length, 2);

    const verifyOld = verifyReleaseCertificateOffline(oldCert, jwks, 'RFGR1');
    assert.equal(verifyOld.valid, true);

    // Tamper payload character
    const parts = oldCert.split('.');
    const tampered = `${parts[0]}.${parts[1].slice(0, -2)}AA.${parts[2]}`;
    const verifyTampered = verifyReleaseCertificateOffline(tampered, jwks, 'RFGR1');
    assert.equal(verifyTampered.valid, false);
  } finally {
    await ctx.cleanup();
  }
});

test('17. AES-256-GCM AAD-Bound CI Evidence Vault encrypts, blocks observer decrypt, rejects AAD tamper & survives KEK rotation', async () => {
  const ctx = await startTempServer();
  try {
    const secretReport = 'INTERNAL SAST REPORT: Token entropy verified across 42 routes. Secret ID=9821.';
    const up = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_001/evidence', {
      method: 'POST',
      key: CI_KEY,
      body: { label: 'CI SAST Bundle', kind: 'sast_report', content: secretReport }
    });
    assert.equal(up.status, 201);
    const evId = up.body.evidence.id;
    const oldKid = up.body.evidence.kid;

    // Observer forbidden from decrypting
    const obsAttempt = await reqJson(ctx.baseUrl, `/api/releases/rel_demo_001/evidence/${evId}/decrypt`, { key: OBS_KEY });
    assert.equal(obsAttempt.status, 403);

    // AAD mismatch must throw
    const storedEv = ctx.state.releases[0].evidenceItems.find((e) => e.id === evId);
    assert.throws(() => decryptVaultBlob(storedEv.envelope, ctx.state.vaultKeys, 'release:wrong:evidence:tampered'));

    // Rotate Vault KEK -> atomically re-wraps all blobs
    const rot = await reqJson(ctx.baseUrl, '/api/crypto/rotate-vault-key', { method: 'POST', body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.body.rewrappedCount >= 2);
    assert.notEqual(rot.body.activeVaultKid, oldKid);

    // Decrypt after rotation returns identical plaintext under new kid
    const dec = await reqJson(ctx.baseUrl, `/api/releases/rel_demo_001/evidence/${evId}/decrypt`, { key: CAB_KEY });
    assert.equal(dec.status, 200);
    assert.equal(dec.body.content, secretReport);
    assert.equal(dec.body.kid, rot.body.activeVaultKid);
  } finally {
    await ctx.cleanup();
  }
});

test('18. Zero-Leakage 1-Click CAB Magic Link Portal (RFCA1) strips whisper notes & supports instant JTI revocation', async () => {
  const ctx = await startTempServer();
  try {
    const inv = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_004/cab/invite', {
      method: 'POST',
      key: REL_KEY,
      body: { approverName: 'Marcus Sec', approverEmail: 'marcus.sec@acme.io', approverRole: 'security' }
    });
    assert.equal(inv.status, 201);
    assert.ok(inv.body.token && inv.body.jti);

    const view = await reqJson(ctx.baseUrl, `/api/portal/cab?token=${encodeURIComponent(inv.body.token)}`, { key: '' });
    assert.equal(view.status, 200);
    assert.equal(view.body.release.internalWhisperNotes, undefined);
    assert.equal(view.body.release.evidenceItems, undefined);

    const vote = await reqJson(ctx.baseUrl, '/api/portal/cab/decide', {
      method: 'POST',
      key: '',
      body: { token: inv.body.token, decision: 'approved', comment: 'Approved via 1-click portal' }
    });
    assert.equal(vote.status, 200);
    assert.equal(vote.body.vote.approverRole, 'security');

    // Revoke JTI -> 401 TOKEN_REVOKED immediately
    const rev = await reqJson(ctx.baseUrl, '/api/tokens/revoke', { method: 'POST', body: { jti: inv.body.jti } });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(ctx.baseUrl, `/api/portal/cab?token=${encodeURIComponent(inv.body.token)}`, { key: '' });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.body.code, 'TOKEN_REVOKED');
  } finally {
    await ctx.cleanup();
  }
});

test('19. Zero-Leakage Customer Release Notes Portal & Salted Scrypt PIN Gate strip all internal fields', async () => {
  const ctx = await startTempServer();
  try {
    const open = await reqJson(ctx.baseUrl, '/api/public/changelog', { key: '' });
    assert.equal(open.status, 200);
    assert.ok(open.body.releases.length >= 2);
    const serialized = JSON.stringify(open.body);
    assert.equal(serialized.includes('internalWhisperNotes'), false);
    assert.equal(serialized.includes('dev.linh@acme.io'), false);
    assert.equal(serialized.includes('portalPinHash'), false);
    assert.equal(serialized.includes('Redis p99'), false);

    // Enable PIN gate
    await reqJson(ctx.baseUrl, '/api/workspace/portal-settings', {
      method: 'PATCH',
      body: { portalPinEnabled: true, portalPin: '8844' }
    });

    const locked = await reqJson(ctx.baseUrl, '/api/public/changelog', { key: '' });
    assert.equal(locked.status, 401);
    assert.equal(locked.body.code, 'PIN_REQUIRED');

    const badPin = await reqJson(ctx.baseUrl, '/api/portal/unlock', { method: 'POST', key: '', body: { pin: '0000' } });
    assert.equal(badPin.status, 401);

    const okPin = await reqJson(ctx.baseUrl, '/api/portal/unlock', { method: 'POST', key: '', body: { pin: '8844' } });
    assert.equal(okPin.status, 200);
    assert.ok(okPin.body.portalToken);

    const unlocked = await reqJson(ctx.baseUrl, '/api/public/changelog', {
      key: '',
      headers: { 'X-Portal-Token': okPin.body.portalToken }
    });
    assert.equal(unlocked.status, 200);
    assert.ok(unlocked.body.releases.length >= 2);
  } finally {
    await ctx.cleanup();
  }
});

test('20. 1-Line Shadow-DOM Embeddable Widget serves /widget.js and slug-bound /widget/:slug.js', async () => {
  const ctx = await startTempServer();
  try {
    const w1 = await fetch(`${ctx.baseUrl}/widget.js`);
    assert.equal(w1.status, 200);
    const t1 = await w1.text();
    assert.ok(t1.includes('attachShadow'));

    const w2 = await fetch(`${ctx.baseUrl}/widget/payments-api.js`);
    assert.equal(w2.status, 200);
    const t2 = await w2.text();
    assert.ok(t2.includes('__RELEASEFORGE_DEFAULT_SLUG__="payments-api"'));
  } finally {
    await ctx.cleanup();
  }
});

test('21. Scoped Service-Pinned RBAC Keys enforce role limits, observer masking & service scope boundaries', async () => {
  const ctx = await startTempServer();
  try {
    // Observer gets masked emails & no internalWhisperNotes
    const obsList = await reqJson(ctx.baseUrl, '/api/releases', { key: OBS_KEY });
    assert.equal(obsList.status, 200);
    assert.equal(obsList.body.releases[0].internalWhisperNotes, undefined);
    assert.ok(obsList.body.releases[0].authorEmail.includes('***@'));

    // Observer cannot create releases
    const obsWrite = await reqJson(ctx.baseUrl, '/api/releases', {
      method: 'POST',
      key: OBS_KEY,
      body: { serviceId: 'svc_payments_api', version: 'v9.0.0', title: 'Forbidden' }
    });
    assert.equal(obsWrite.status, 403);

    // Create service-pinned CI key only for svc_web_dashboard
    const gen = await reqJson(ctx.baseUrl, '/api/keys', {
      method: 'POST',
      body: { name: 'Dashboard CI Only', role: 'ci_gate', scopedServiceIds: ['svc_web_dashboard'] }
    });
    assert.equal(gen.status, 201);
    const pinnedKey = gen.body.apiKey.rawKey;
    assert.ok(pinnedKey.startsWith('rlf_ci_'));

    const allowedSvc = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_002/gate', { method: 'POST', key: pinnedKey, body: {} });
    assert.equal(allowedSvc.status, 200);

    const deniedSvc = await reqJson(ctx.baseUrl, '/api/releases/rel_demo_001/gate', { method: 'POST', key: pinnedKey, body: {} });
    assert.equal(deniedSvc.status, 403);
    assert.equal(deniedSvc.body.code, 'SERVICE_SCOPE_FORBIDDEN');

    // Revoke key -> 401
    await reqJson(ctx.baseUrl, `/api/keys/${gen.body.apiKey.id}/revoke`, { method: 'POST' });
    const afterRev = await reqJson(ctx.baseUrl, '/api/workspace', { key: pinnedKey });
    assert.equal(afterRev.status, 401);
  } finally {
    await ctx.cleanup();
  }
});

test('22. Prototype-Pollution Sanitization strips __proto__, constructor & prototype keys on ingest', async () => {
  const ctx = await startTempServer();
  try {
    const rawPayload = '{"serviceId":"svc_web_dashboard","version":"v2.30.0","title":"Proto test","__proto__":{"polluted":true},"constructor":{"prototype":{"polluted2":true}}}';
    const res = await fetch(`${ctx.baseUrl}/api/releases`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY, 'Content-Type': 'application/json' },
      body: rawPayload
    });
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).polluted2, undefined);
  } finally {
    await ctx.cleanup();
  }
});

test('23. SSRF Guard blocks cloud metadata, private IPv4/IPv6, IPv4-mapped IPv6 & embedded credentials', async () => {
  const ctx = await startTempServer({ allowLoopbackWebhooks: false });
  try {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://127.0.0.1:9999/hook',
      'http://10.0.0.5/internal',
      'http://[::ffff:127.0.0.1]/hook',
      'http://user:pass@hooks.example.com/rf',
      'file:///etc/passwd'
    ];
    for (const url of badUrls) {
      const r = await reqJson(ctx.baseUrl, '/api/webhooks', { method: 'POST', body: { url } });
      assert.equal(r.status, 400, `Expected SSRF block for ${url}`);
      assert.equal(r.body.code, 'SSRF_BLOCKED');
    }
  } finally {
    await ctx.cleanup();
  }
});

test('24. Live Dual-Secret HMAC-SHA256 Webhook Delivery, 24h Rotation Grace (v1 + v1_prev) & 1-Click Replay', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const ctx = await startTempServer({ allowLoopbackWebhooks: true });
  try {
    const wh = await reqJson(ctx.baseUrl, '/api/webhooks', {
      method: 'POST',
      body: { url: sinkUrl, format: 'json', events: ['release.created', 'release.gate_allowed'] }
    });
    assert.equal(wh.status, 201);
    const oldSecret = wh.body.webhook.secret;

    const rot = await reqJson(ctx.baseUrl, `/api/webhooks/${wh.body.webhook.id}/rotate-secret`, { method: 'POST' });
    assert.equal(rot.status, 200);
    const newSecret = rot.body.secret;

    await reqJson(ctx.baseUrl, '/api/releases/rel_demo_001/gate', { method: 'POST', key: CI_KEY, body: {} });
    assert.equal(received.length, 1);
    const sigHeader = received[0].headers['x-releaseforge-signature'];
    assert.ok(sigHeader.includes('v1='));
    assert.ok(sigHeader.includes('v1_prev='));

    assert.equal(verifyWebhookSignature(received[0].rawBody, sigHeader, newSecret).matched, 'v1');
    assert.equal(verifyWebhookSignature(received[0].rawBody, sigHeader, oldSecret).matched, 'v1_prev');

    // Replay delivery
    const listWh = await reqJson(ctx.baseUrl, '/api/webhooks');
    const delId = listWh.body.deliveries[0].id;
    const replay = await reqJson(ctx.baseUrl, `/api/webhooks/deliveries/${delId}/replay`, { method: 'POST' });
    assert.equal(replay.status, 200);
    assert.equal(replay.body.delivery.status, 'delivered');
    assert.equal(received.length, 2);
  } finally {
    await ctx.cleanup();
    sink.closeAllConnections?.();
    await new Promise((resolve) => sink.close(resolve));
  }
});

test('25. Live SSE Stream (/api/stream) pushes connected handshake and real-time release events', async () => {
  const ctx = await startTempServer();
  try {
    const controller = new AbortController();
    const ssePromise = fetch(`${ctx.baseUrl}/api/stream?apiKey=${encodeURIComponent(ADMIN_KEY)}`, { signal: controller.signal });
    const res = await ssePromise;
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    const first = await reader.read();
    const text1 = decoder.decode(first.value);
    assert.ok(text1.includes('event: connected'));

    await reqJson(ctx.baseUrl, '/api/releases', {
      method: 'POST',
      body: { serviceId: 'svc_web_dashboard', version: 'v2.31.0', title: 'SSE broadcast test', rollbackPlan: 'Revert tag' }
    });

    const second = await reader.read();
    const text2 = decoder.decode(second.value);
    assert.ok(text2.includes('event: release.created'));
    controller.abort();
  } finally {
    await ctx.cleanup();
  }
});

test('26. Raw UTF-8 BOM (EF BB BF) Formula-Safe CSV Exports neutralize spreadsheet injection formulas', async () => {
  const ctx = await startTempServer();
  try {
    await reqJson(ctx.baseUrl, '/api/releases', {
      method: 'POST',
      body: {
        serviceId: 'svc_web_dashboard',
        version: '=HYPERLINK("http://evil.test","click")',
        title: '+2+5+cmd|/C calc!A0',
        rollbackPlan: 'Revert CDN tag'
      }
    });

    for (const ep of ['/api/export/releases.csv', '/api/export/dora.csv', '/api/export/audit.csv']) {
      const res = await fetch(`${ctx.baseUrl}${ep}`, { headers: { 'X-API-Key': ADMIN_KEY } });
      assert.equal(res.status, 200);
      const buf = Buffer.from(await res.arrayBuffer());
      assert.equal(buf[0], 0xef, `Expected BOM byte 0 on ${ep}`);
      assert.equal(buf[1], 0xbb, `Expected BOM byte 1 on ${ep}`);
      assert.equal(buf[2], 0xbf, `Expected BOM byte 2 on ${ep}`);
      if (ep.includes('releases.csv')) {
        const csvStr = buf.slice(3).toString('utf8');
        assert.ok(csvStr.includes(`"'=HYPERLINK`));
      }
    }
  } finally {
    await ctx.cleanup();
  }
});

test('27. XSS-Safe Printable A4 SOC2 CC8.1 HTML escapes script tags & excludes internal data in public mode', async () => {
  const ctx = await startTempServer();
  try {
    await reqJson(ctx.baseUrl, '/api/releases', {
      method: 'POST',
      body: {
        serviceId: 'svc_web_dashboard',
        version: 'v2.32.0',
        title: '<script>alert("xss")</script>',
        rollbackPlan: 'Revert bundle immediately',
        internalWhisperNotes: 'SUPER_SECRET_INTERNAL_NOTE',
        publicReleaseNotes: '<b>Safe note</b>',
        customerNotesPublished: true
      }
    });

    const execHtml = (await reqJson(ctx.baseUrl, '/api/export/soc2-pack.html?mode=executive')).raw;
    assert.equal(execHtml.includes('<script>alert("xss")</script>'), false);
    assert.ok(execHtml.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const pubHtml = (await reqJson(ctx.baseUrl, '/api/export/soc2-pack.html?mode=public')).raw;
    assert.equal(pubHtml.includes('SUPER_SECRET_INTERNAL_NOTE'), false);
    assert.equal(pubHtml.includes('dev.linh@acme.io'), false);
  } finally {
    await ctx.cleanup();
  }
});

test('28. Prometheus /metrics, Forensic Bundle JSON, SHA-256 Audit Tamper Detection & Atomic Persistence Reload', async () => {
  const ctx = await startTempServer();
  try {
    const prom = await fetch(`${ctx.baseUrl}/metrics`);
    assert.equal(prom.status, 200);
    const promText = await prom.text();
    assert.ok(promText.includes('releaseforge_soc2_cc81_compliance_pct'));
    assert.ok(promText.includes('releaseforge_audit_chain_length'));

    const forensic = await reqJson(ctx.baseUrl, '/api/export/forensic.json');
    assert.equal(forensic.status, 200);
    assert.equal(forensic.body.bundleFormat, 'releaseforge-soc2-cc81-forensic-v1');
    assert.equal(forensic.body.auditVerification.valid, true);

    // Mutate audit entry in-memory -> verifyAuditChain detects tamper!
    const cloneLog = JSON.parse(JSON.stringify(ctx.state.auditLog));
    cloneLog[0].actor = 'tampered-attacker';
    const check = verifyAuditChain(cloneLog);
    assert.equal(check.valid, false);
    assert.equal(check.brokenAtSeq, 1);

    // Create a release, close server, reload from same dataPath -> persisted cleanly!
    const created = await reqJson(ctx.baseUrl, '/api/releases', {
      method: 'POST',
      body: { serviceId: 'svc_web_dashboard', version: 'v2.99.0', title: 'Persistence check', rollbackPlan: 'Revert tag' }
    });
    const relId = created.body.release.id;
    await ctx.closeServer();

    const reloaded = createReleaseForgeServer({ dataPath: ctx.dataPath });
    await new Promise((resolve) => reloaded.server.listen(0, '127.0.0.1', resolve));
    const port2 = reloaded.server.address().port;
    const found = await reqJson(`http://127.0.0.1:${port2}`, `/api/releases/${relId}`);
    assert.equal(found.status, 200);
    assert.equal(found.body.release.version, 'v2.99.0');
    await reloaded.closeServer();
    fs.rmSync(ctx.tmpDir, { recursive: true, force: true });
  } catch (err) {
    await ctx.cleanup();
    throw err;
  }
});

test('29. Official SDK (ReleaseForgeClient, ciGateAssert, middlewares) & Official Async CLI work end-to-end', async () => {
  const ctx = await startTempServer();
  try {
    const client = new ReleaseForgeClient({ baseUrl: ctx.baseUrl, apiKey: ADMIN_KEY });
    const dora = await client.getDoraMetrics(30);
    assert.equal(dora.soc2Cc81.compliancePct, 100);

    const gateOk = await ciGateAssert({ baseUrl: ctx.baseUrl, apiKey: CI_KEY, releaseId: 'rel_demo_001', ciRunId: 'ci-77' });
    assert.equal(gateOk.decision, 'ALLOW');

    await assert.rejects(
      () => ciGateAssert({ baseUrl: ctx.baseUrl, apiKey: CI_KEY, releaseId: 'rel_demo_004', ciRunId: 'ci-78' }),
      (err) => err.code === 'RELEASE_GATE_BLOCKED'
    );

    // Express middlewares
    let nextCalled = false;
    const mwWidget = releaseWidgetMiddleware(ctx.baseUrl, 'acme-cloud');
    const mockRes = {};
    mwWidget({}, mockRes, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.ok(mockRes.locals.releaseForgeWidgetTag.includes('/widget/acme-cloud.js'));

    let whNext = false;
    const secret = 'whsec_test_mw';
    const ts = Math.floor(Date.now() / 1000);
    const body = '{"event":"release.deployed"}';
    const sig = require('node:crypto').createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex');
    const mwWh = webhookVerifierMiddleware(secret);
    mwWh({ headers: { 'x-releaseforge-signature': `t=${ts},v1=${sig}` }, rawBody: body }, {}, () => { whNext = true; });
    assert.equal(whNext, true);

    // Official Async CLI
    const cliPath = path.join(__dirname, '..', 'bin', 'releaseforge.js');
    const { stdout } = await execFileAsync(process.execPath, [
      cliPath,
      'gate',
      'rel_demo_001',
      '--url',
      ctx.baseUrl,
      '--key',
      CI_KEY
    ]);
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.decision, 'ALLOW');

    const { stdout: auditOut } = await execFileAsync(process.execPath, [
      cliPath,
      'audit-verify',
      '--url',
      ctx.baseUrl,
      '--key',
      ADMIN_KEY
    ]);
    assert.equal(JSON.parse(auditOut).valid, true);
  } finally {
    await ctx.cleanup();
  }
});

test('30. 100% UI-to-API Route Parity Audit across public/app.js, public/portal.js & public/widget.js', async () => {
  const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
  const uiFiles = ['app.js', 'portal.js', 'widget.js'];
  const apiRefs = new Set();

  for (const f of uiFiles) {
    const content = fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
    const matches = content.matchAll(/['"`](\/api\/[a-zA-Z0-9_${}()./:?=-]+)['"`]/g);
    for (const m of matches) {
      const cleaned = m[1].split('?')[0];
      apiRefs.add(cleaned);
    }
  }

  assert.ok(apiRefs.size >= 15, `Expected >= 15 UI API endpoints, found ${apiRefs.size}`);
  for (const ep of apiRefs) {
    const staticBase = ep.replace(/\/\$\{[^}]+\}.*$/, '');
    assert.ok(
      serverSrc.includes(staticBase) || serverSrc.includes(staticBase.replace(/\//g, '\\/')),
      `UI route "${ep}" (base "${staticBase}") must exist in src/server.js`
    );
  }
});
