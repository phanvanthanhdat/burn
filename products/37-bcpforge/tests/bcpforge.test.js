'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createBcpForgeServer } = require('../src/server');
const { DEMO_KEYS } = require('../src/seed');
const { decryptVaultBlob, assertSafeWebhookUrl, verifyAuditChain } = require('../src/security');
const {
  BCPForgeClient,
  verifyDrillCertificateOffline,
  verifyRestoreCertificateOffline,
  verifyPostureCertificateOffline,
  verifyWebhookSignature,
  requireServiceReadiness,
  bcpForgeWebhookMiddleware
} = require('../sdk');

let baseUrl = '';
let serverInstance = null;
let stateRef = null;
let tmpDir = '';
let dataFile = '';
let adminClient = null;
let sreClient = null;
let cmpClient = null;
let obsClient = null;

async function startTestServer(filePath, allowLoopbackWebhooks = true) {
  const inst = createBcpForgeServer({ dataFile: filePath, allowLoopbackWebhooks });
  await new Promise((resolve) => inst.server.listen(0, '127.0.0.1', resolve));
  const { port } = inst.server.address();
  return {
    ...inst,
    url: `http://127.0.0.1:${port}`
  };
}

test.before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bcpforge-test-'));
  dataFile = path.join(tmpDir, 'state.json');
  serverInstance = await startTestServer(dataFile, true);
  baseUrl = serverInstance.url;
  stateRef = serverInstance.state;
  adminClient = new BCPForgeClient({ baseUrl, apiKey: DEMO_KEYS.admin });
  sreClient = new BCPForgeClient({ baseUrl, apiKey: DEMO_KEYS.sre_lead });
  cmpClient = new BCPForgeClient({ baseUrl, apiKey: DEMO_KEYS.compliance_officer });
  obsClient = new BCPForgeClient({ baseUrl, apiKey: DEMO_KEYS.observer });
});

test.after(async () => {
  if (serverInstance && serverInstance.server) {
    await new Promise((resolve) => serverInstance.server.close(resolve));
  }
  if (tmpDir && fs.existsSync(tmpDir)) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('01. Health, JWKS, and seeded BCDR dashboard sanity', async () => {
  const health = await adminClient.health();
  assert.equal(health.status, 'ok');
  assert.equal(health.product, 'BCPForge');

  const jwks = await adminClient.getJwks();
  assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 1);
  assert.equal(jwks.keys[0].crv, 'Ed25519');

  const dash = await adminClient.getDashboard();
  assert.equal(dash.role, 'admin');
  assert.equal(dash.readiness.totalServices, 4);
  assert.equal(dash.readiness.certifiedDrills, 2);
  assert.equal(dash.readiness.verifiedRestores, 2);
  assert.equal(dash.auditStatus.valid, true);
});

test('02. RBAC enforcement across admin, sre_lead, observer & invalid keys', async () => {
  const badClient = new BCPForgeClient({ baseUrl, apiKey: 'bf_adm_invalid_key' });
  await assert.rejects(() => badClient.getDashboard(), (err) => err.statusCode === 401);

  // Observer can read dashboard but cannot create services or rotate keys
  const obsDash = await obsClient.getDashboard();
  assert.equal(obsDash.role, 'observer');
  await assert.rejects(
    () => obsClient.createService({ name: 'Unauthorized Service' }),
    (err) => err.statusCode === 403 && err.code === 'FORBIDDEN_ROLE'
  );

  // SRE lead cannot rotate vault KEK (admin only)
  await assert.rejects(
    () => sreClient.rotateVaultKey(),
    (err) => err.statusCode === 403 && err.code === 'FORBIDDEN_ROLE'
  );

  // Admin can issue and revoke scoped API keys
  const issuedRes = await fetch(`${baseUrl}/api/keys`, {
    method: 'POST',
    headers: { 'X-API-Key': DEMO_KEYS.admin, 'Content-Type': 'application/json' },
    body: JSON.stringify({ label: 'Temp CI Observer', role: 'observer' })
  });
  assert.equal(issuedRes.status, 201);
  const { key } = await issuedRes.json();
  assert.ok(key.rawKey.startsWith('bf_obs_'));

  const tempClient = new BCPForgeClient({ baseUrl, apiKey: key.rawKey });
  const tempDash = await tempClient.getDashboard();
  assert.equal(tempDash.role, 'observer');

  const revRes = await fetch(`${baseUrl}/api/keys/${encodeURIComponent(key.id)}`, {
    method: 'DELETE',
    headers: { 'X-API-Key': DEMO_KEYS.admin }
  });
  assert.equal(revRes.status, 200);
  await assert.rejects(() => tempClient.getDashboard(), (err) => err.statusCode === 401);
});

test('03. Critical Service creation, BIA defaults & DFS dependency cycle detection', async () => {
  const { service: svcA } = await sreClient.createService({
    id: 'svc_test_dep_a',
    name: 'Card Vault HSM Service',
    tier: 'TIER_0_MISSION_CRITICAL',
    downtimeCostPerHourCents: 3600000 // $36,000/hr -> $600/min -> $10/sec
  });
  assert.equal(svcA.targetRtoMinutes, 15);
  assert.equal(svcA.targetRpoMinutes, 5);
  assert.equal(svcA.drillCadenceDays, 90);

  const { service: svcB } = await sreClient.createService({
    id: 'svc_test_dep_b',
    name: 'Tokenization Proxy',
    tier: 'TIER_1_BUSINESS_CRITICAL',
    upstreamDependencies: ['svc_test_dep_a']
  });
  assert.deepEqual(svcB.upstreamDependencies, ['svc_test_dep_a']);

  // Attempting to make svcA depend on svcB must be rejected with DEPENDENCY_CYCLE_DETECTED
  const cycleRes = await fetch(`${baseUrl}/api/services/svc_test_dep_a`, {
    method: 'PATCH',
    headers: { 'X-API-Key': DEMO_KEYS.sre_lead, 'Content-Type': 'application/json' },
    body: JSON.stringify({ upstreamDependencies: ['svc_test_dep_b'] })
  });
  assert.equal(cycleRes.status, 400);
  const cycleErr = await cycleRes.json();
  assert.equal(cycleErr.error, 'DEPENDENCY_CYCLE_DETECTED');
});

test('04. Dependency RTO/RPO mismatch detection when Tier-0 depends on Tier-2 service', async () => {
  const { service, dependencyCheck } = await sreClient.createService({
    id: 'svc_tier0_mismatch',
    name: 'Instant Wire Clearing Engine',
    tier: 'TIER_0_MISSION_CRITICAL',
    targetRtoMinutes: 15,
    targetRpoMinutes: 5,
    upstreamDependencies: ['svc_webhook_worker'] // Tier-2 with RTO 180m / RPO 60m
  });
  assert.equal(service.id, 'svc_tier0_mismatch');
  assert.equal(dependencyCheck.hasMismatch, true);
  assert.equal(dependencyCheck.effectiveRtoMinutes, 180);
  assert.equal(dependencyCheck.effectiveRpoMinutes, 60);
  assert.ok(dependencyCheck.warnings.some((w) => w.code === 'DEPENDENCY_RTO_MISMATCH'));
  assert.ok(dependencyCheck.warnings.some((w) => w.code === 'DEPENDENCY_RPO_MISMATCH'));
});

test('05. Recovery Runbook creation & semantic auto-versioning', async () => {
  const { runbook: v1 } = await sreClient.createRunbook({
    serviceId: 'svc_test_dep_a',
    title: 'HSM Region Failover v1',
    scenario: 'SCENARIO_REGION_OUTAGE',
    steps: [
      { title: 'Verify secondary HSM quorum', role: 'Security Lead', expectedMinutes: 4 },
      { title: 'Switch active HSM endpoint', role: 'SRE Lead', expectedMinutes: 5 }
    ]
  });
  assert.equal(v1.version, 1);
  assert.equal(v1.estimatedTotalMinutes, 9);

  const { runbook: v2 } = await sreClient.createRunbook({
    serviceId: 'svc_test_dep_a',
    title: 'HSM Region Failover v2 (Automated)',
    scenario: 'SCENARIO_REGION_OUTAGE',
    steps: [
      { title: 'Run automated HSM failover playbook', role: 'SRE Lead', expectedMinutes: 3 }
    ]
  });
  assert.equal(v2.version, 2);
});

test('06. Full Tabletop/Failover Drill lifecycle with exact RTO/RPO stopwatch (PASS)', async () => {
  const { drill } = await sreClient.createDrill({
    serviceId: 'svc_test_dep_a',
    title: 'HSM Live Failover Verification',
    scenario: 'SCENARIO_REGION_OUTAGE',
    mode: 'LIVE_REGION_FAILOVER',
    facilitatorEmail: 'elena.sre@aegispay.io',
    participants: [{ email: 'marcus.dba@aegispay.io', name: 'Marcus', role: 'SRE' }]
  });
  assert.equal(drill.status, 'SCHEDULED');

  const { drill: started } = await sreClient.startDrill(drill.id);
  assert.equal(started.status, 'IN_PROGRESS');

  const firstStep = started.stepLogs[0];
  const { step } = await sreClient.updateDrillStep(drill.id, firstStep.stepId, {
    status: 'COMPLETED',
    durationSeconds: 180,
    actorEmail: 'marcus.dba@aegispay.io',
    notes: 'HSM secondary promoted cleanly'
  });
  assert.equal(step.status, 'COMPLETED');

  const { drill: finished } = await sreClient.finishDrill(drill.id, {
    measuredRtoSeconds: 600, // 10m <= 15m target
    measuredRpoSeconds: 60   // 1m <= 5m target
  });
  assert.equal(finished.status, 'PENDING_SIGNOFF');
  assert.equal(finished.slaMetrics.slaPassed, true);
  assert.equal(finished.slaMetrics.actualRtoMinutes, 10);
  // $36,000/hr * 600s / 3600s = $6,000 = 600000 cents
  assert.equal(finished.slaMetrics.projectedDowntimeLossCents, 600000);
  assert.equal(finished.slaMetrics.slaBreachExcessLossCents, 0);

  const { drill: certified, certificate } = await cmpClient.certifyDrill(drill.id, {
    approverEmail: 'auditor.independent@aegispay.io',
    approvalNotes: 'SOC2 A1.3 pass confirmed'
  });
  assert.equal(certified.status, 'COMPLETED_PASS');
  assert.equal(certificate.typ, 'BCFD1');
});

test('07. Drill RTO/RPO breach, excess downtime loss & mandatory remediation gate (409)', async () => {
  const { drill } = await sreClient.createDrill({
    serviceId: 'svc_test_dep_a',
    title: 'HSM Ransomware Recovery Drill (Simulated Breach)',
    scenario: 'SCENARIO_RANSOMWARE',
    mode: 'TABLETOP_WALKTHROUGH',
    facilitatorEmail: 'elena.sre@aegispay.io'
  });
  await sreClient.startDrill(drill.id);
  const { drill: finished } = await sreClient.finishDrill(drill.id, {
    measuredRtoSeconds: 1800, // 30m > 15m target (15m breach)
    measuredRpoSeconds: 420   // 7m > 5m target (2m breach)
  });
  assert.equal(finished.slaMetrics.rtoBreached, true);
  assert.equal(finished.slaMetrics.rpoBreached, true);
  assert.equal(finished.slaMetrics.requiresRemediation, true);
  // Excess 15m at $36,000/hr = $9,000 = 900000 cents
  assert.equal(finished.slaMetrics.slaBreachExcessLossCents, 900000);

  // Attempting to certify without a remediation action item MUST be blocked (409)
  await assert.rejects(
    () => cmpClient.certifyDrill(drill.id, { approverEmail: 'ciso@aegispay.io' }),
    (err) => err.statusCode === 409 && err.code === 'REMEDIATION_ACTION_REQUIRED'
  );

  // Link a remediation action item and retry sign-off -> succeeds as COMPLETED_BREACH
  await sreClient.createActionItem({
    drillId: drill.id,
    title: 'Automate offline HSM quorum bootstrap script',
    severity: 'P0_CRITICAL',
    ownerEmail: 'marcus.dba@aegispay.io'
  });

  const { drill: certified } = await cmpClient.certifyDrill(drill.id, {
    approverEmail: 'ciso@aegispay.io',
    approvalNotes: 'Breach acknowledged with P0 remediation tracked'
  });
  assert.equal(certified.status, 'COMPLETED_BREACH');
});

test('08. Strict SOC2 A1.3 Segregation of Duties on drill sign-off (409 SELF_APPROVAL_FORBIDDEN)', async () => {
  const { drill } = await sreClient.createDrill({
    serviceId: 'svc_test_dep_a',
    title: 'SoD Enforcement Check Drill',
    facilitatorEmail: 'elena.sre@aegispay.io'
  });
  await sreClient.startDrill(drill.id);
  await sreClient.finishDrill(drill.id, { measuredRtoSeconds: 300, measuredRpoSeconds: 30 });

  await assert.rejects(
    () => cmpClient.certifyDrill(drill.id, { approverEmail: 'elena.sre@aegispay.io' }),
    (err) => err.statusCode === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
  );
});

test('09. Ed25519 BCFD1 Drill Certificate offline cryptographic verification & tamper rejection', async () => {
  const { drills } = await adminClient.listDrills('svc_pg_primary');
  const seededDrill = drills.find((d) => d.id === 'drl_pg_q4_failover');
  assert.ok(seededDrill && seededDrill.certificate);

  const jwks = await adminClient.getJwks();
  const verified = verifyDrillCertificateOffline(seededDrill.certificate, jwks);
  assert.equal(verified.valid, true);
  assert.equal(verified.typ, 'BCFD1');
  assert.equal(verified.payload.drillId, 'drl_pg_q4_failover');
  assert.equal(verified.payload.outcome, 'COMPLETED_PASS');

  // Tamper payload section -> verification must fail
  const parts = seededDrill.certificate.split('.');
  const fakePayload = Buffer.from(JSON.stringify({ ...verified.payload, actualRtoMinutes: 0.1 })).toString('base64url');
  const tampered = `${parts[0]}.${fakePayload}.${parts[2]}`;
  const failed = verifyDrillCertificateOffline(tampered, jwks);
  assert.equal(failed.valid, false);
});

test('10. Backup Restore test logging, checksum mismatch failure & RTO/RPO evaluation', async () => {
  const { restore: badRestore } = await sreClient.logRestore({
    serviceId: 'svc_test_dep_a',
    restoreType: 'FULL_DB_RESTORE',
    backupSnapshotId: 'snap-corrupt-01',
    restoreDurationSeconds: 200,
    backupAgeSeconds: 60,
    expectedChecksum: 'aaaa1111',
    restoredChecksum: 'bbbb2222',
    operatorEmail: 'marcus.dba@aegispay.io'
  });
  assert.equal(badRestore.checksumMatched, false);
  assert.equal(badRestore.integrityPassed, false);
  assert.equal(badRestore.status, 'FAILED_CHECK');

  // Cannot certify a failed-checksum restore
  await assert.rejects(
    () => cmpClient.certifyRestore(badRestore.id, { verifierEmail: 'sarah.cmp@aegispay.io' }),
    (err) => err.statusCode === 409 && err.code === 'INTEGRITY_CHECK_FAILED'
  );
});

test('11. Dual-control Backup Restore Certification (SoD 409) & offline Ed25519 BCFR1 verification', async () => {
  const { restore } = await sreClient.logRestore({
    serviceId: 'svc_test_dep_a',
    restoreType: 'KMS_KEY_RECOVERY',
    backupSnapshotId: 'hsm-escrow-2026-12-06',
    restoreDurationSeconds: 240,
    backupAgeSeconds: 120,
    expectedChecksum: 'abcd1234ef567890',
    restoredChecksum: 'abcd1234ef567890',
    operatorEmail: 'marcus.dba@aegispay.io',
    evidenceTranscript: 'HSM shard 2-of-3 quorum reconstructed cleanly.\nSHA256=abcd1234ef567890'
  });
  assert.equal(restore.status, 'PENDING_VERIFICATION');
  assert.ok(restore.vaultItemId);

  // SoD violation: operator cannot verify own restore
  await assert.rejects(
    () => cmpClient.certifyRestore(restore.id, { verifierEmail: 'marcus.dba@aegispay.io' }),
    (err) => err.statusCode === 409 && err.code === 'SELF_VERIFICATION_FORBIDDEN'
  );

  const { restore: verified, certificate } = await cmpClient.certifyRestore(restore.id, {
    verifierEmail: 'sarah.cmp@aegispay.io',
    verificationNotes: 'Checksum and quorum transcript verified'
  });
  assert.equal(verified.status, 'VERIFIED_PASS');
  assert.equal(certificate.typ, 'BCFR1');

  const jwks = await adminClient.getJwks();
  const offline = verifyRestoreCertificateOffline(certificate.certificate, jwks);
  assert.equal(offline.valid, true);
  assert.equal(offline.payload.restoreId, restore.id);
});

test('12. AES-256-GCM AAD-Bound Restore Evidence Vault decryption, AAD tamper check & KEK rotation', async () => {
  const vaultRes = await fetch(`${baseUrl}/api/vault`, { headers: { 'X-API-Key': DEMO_KEYS.admin } });
  const { items, activeVaultKid: kidBefore } = await vaultRes.json();
  assert.ok(items.length >= 2);

  const targetId = items[0].id;
  const { item: decBefore } = await adminClient.decryptVaultItem(targetId);
  assert.ok(decBefore.plaintext.length > 10);

  // Direct AAD mismatch check must throw authentication tag error
  const rawVaultRec = stateRef.vaultItems.find((v) => v.id === targetId);
  assert.throws(() => decryptVaultBlob(rawVaultRec.envelope, stateRef.vaultKeys, 'bcpforge:restore:wrong-aad'));

  // Zero-downtime Vault KEK rotation re-wraps all items cleanly
  const rot = await adminClient.rotateVaultKey();
  assert.notEqual(rot.activeVaultKid, kidBefore);
  assert.ok(rot.rewrappedCount >= 2);

  const { item: decAfter } = await adminClient.decryptVaultItem(targetId);
  assert.equal(decAfter.kid, rot.activeVaultKid);
  assert.equal(decAfter.plaintext, decBefore.plaintext);
});

test('13. Zero-downtime Ed25519 JWKS rotation preserves old BCFD1 verification & signs new BCFS1 with new KID', async () => {
  const jwksBefore = await adminClient.getJwks();
  const oldKid = jwksBefore.activeKid;

  const rotRes = await fetch(`${baseUrl}/api/jwks/rotate`, {
    method: 'POST',
    headers: { 'X-API-Key': DEMO_KEYS.admin, 'Content-Type': 'application/json' },
    body: JSON.stringify({})
  });
  assert.equal(rotRes.status, 200);
  const rot = await rotRes.json();
  assert.notEqual(rot.activeSigningKid, oldKid);

  const { certificate: newPosture } = await cmpClient.issuePostureCertificate({ issuerEmail: 'ciso@aegispay.io' });
  assert.equal(newPosture.kid, rot.activeSigningKid);

  const jwksAfter = await adminClient.getJwks();
  assert.ok(jwksAfter.keys.length >= 2);

  // Old seeded BCFD1 still verifies
  const { drills } = await adminClient.listDrills('svc_pg_primary');
  const oldDrillCert = drills.find((d) => d.id === 'drl_pg_q4_failover').certificate;
  assert.equal(verifyDrillCertificateOffline(oldDrillCert, jwksAfter).valid, true);

  // New BCFS1 verifies
  const checkNew = verifyPostureCertificateOffline(newPosture.certificate, jwksAfter);
  assert.equal(checkNew.valid, true);
  assert.equal(checkNew.kid, rot.activeSigningKid);
});

test('14. Remediation Action Item lifecycle & SoD verification check', async () => {
  const { actionItem } = await sreClient.createActionItem({
    serviceId: 'svc_payments_api',
    title: 'Add automated failover smoke test to CI',
    severity: 'P1_HIGH',
    ownerEmail: 'kai.platform@aegispay.io'
  });
  assert.equal(actionItem.status, 'OPEN');

  const { actionItem: resolved } = await sreClient.updateActionItem(actionItem.id, {
    status: 'RESOLVED',
    actorEmail: 'kai.platform@aegispay.io',
    resolutionNotes: 'PR #418 merged and deployed'
  });
  assert.equal(resolved.status, 'RESOLVED');
  assert.equal(resolved.resolvedBy, 'kai.platform@aegispay.io');

  // Same person cannot independently verify their own resolution
  await assert.rejects(
    () => cmpClient.updateActionItem(actionItem.id, {
      status: 'VERIFIED',
      verifierEmail: 'kai.platform@aegispay.io'
    }),
    (err) => err.statusCode === 409 && err.code === 'SELF_VERIFICATION_FORBIDDEN'
  );

  const { actionItem: verified } = await cmpClient.updateActionItem(actionItem.id, {
    status: 'VERIFIED',
    verifierEmail: 'sarah.cmp@aegispay.io'
  });
  assert.equal(verified.status, 'VERIFIED');
});

test('15. Time-boxed Compliance Waiver lifts cadence blocker & auto-expires during sweep', async () => {
  const before = await adminClient.getServiceReadiness('svc_webhook_worker');
  assert.equal(before.readiness.drillFresh, false);

  const shortExpiry = new Date(Date.now() + 60 * 60 * 1000).toISOString();
  const { waiver } = await cmpClient.createWaiver({
    serviceId: 'svc_webhook_worker',
    controlType: 'DRILL_CADENCE',
    reason: 'Peak Q4 checkout traffic freeze',
    compensatingControl: 'Continuous active-active queue mirroring verified daily',
    expiresAt: shortExpiry
  });
  assert.equal(waiver.status, 'ACTIVE');

  const during = await adminClient.getServiceReadiness('svc_webhook_worker');
  assert.equal(during.readiness.drillFresh, true);

  // Advance sweep time past waiver expiry -> auto-expires
  const futureMs = Date.now() + 2 * 60 * 60 * 1000;
  const { sweep } = await cmpClient.runGovernanceSweep({ nowMs: futureMs, force: true });
  assert.ok(sweep.expiredWaivers.includes(waiver.id));
});

test('16. Idempotent 24-hour Cooldown Governance Sweep Engine', async () => {
  const baseNow = Date.now() + 48 * 60 * 60 * 1000;
  const { sweep: first } = await cmpClient.runGovernanceSweep({ nowMs: baseNow });
  assert.ok(first.emittedCount > 0);
  assert.ok(first.emitted.some((a) => a.event === 'drill.cadence_overdue'));
  assert.ok(first.emitted.some((a) => a.event === 'restore.cadence_overdue'));
  assert.ok(first.emitted.some((a) => a.event === 'dependency.rto_mismatch'));

  // Re-running 1 hour later suppresses identical alerts inside 24h cooldown
  const { sweep: second } = await cmpClient.runGovernanceSweep({ nowMs: baseNow + 3600 * 1000 });
  assert.equal(second.emittedCount, 0);
  assert.ok(second.suppressedCount >= first.emittedCount);
});

test('17. Zero-Leakage PIN-Gated Participant Portal (BCFP1): PIN gate, zero-leakage & step execution', async () => {
  const { drill } = await sreClient.createDrill({
    serviceId: 'svc_payments_api',
    title: 'Portal Responder Live Drill',
    facilitatorEmail: 'elena.sre@aegispay.io',
    participants: [{ email: 'responder.one@aegispay.io', name: 'Responder One', role: 'SRE' }]
  });
  await sreClient.startDrill(drill.id);

  const link = await sreClient.issuePortalLink(drill.id, {
    participantEmail: 'responder.one@aegispay.io',
    pin: '7391'
  });
  assert.ok(link.token && link.jti);

  // Without PIN -> pinRequired: true
  const lockedRes = await fetch(`${baseUrl}/api/portal/session`, {
    headers: { Authorization: `Bearer ${link.token}` }
  });
  const lockedData = await lockedRes.json();
  assert.equal(lockedData.pinRequired, true);

  // Wrong PIN -> 403
  const badPinRes = await fetch(`${baseUrl}/api/portal/unlock`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${link.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '0000' })
  });
  assert.equal(badPinRes.status, 403);

  // Correct PIN -> unlocked zero-leakage view
  const unlockRes = await fetch(`${baseUrl}/api/portal/unlock`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${link.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '7391' })
  });
  assert.equal(unlockRes.status, 200);
  const unlocked = await unlockRes.json();
  assert.equal(unlocked.drill.id, drill.id);
  // Zero-leakage check: no downtimeCostPerHourCents, no vaultItems, no apiKeys, no webhooks
  const serialized = JSON.stringify(unlocked);
  assert.equal(serialized.includes('downtimeCostPerHourCents'), false);
  assert.equal(serialized.includes('8200000'), false);
  assert.equal(serialized.includes('vaultItems'), false);
  assert.equal(serialized.includes('bf_adm_'), false);

  // Participant checks in and marks Step 1 complete
  const checkinRes = await fetch(`${baseUrl}/api/portal/checkin`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${link.token}`, 'X-Portal-Pin': '7391', 'Content-Type': 'application/json' },
    body: JSON.stringify({ observation: 'Replica lag verified at 1.2s', signOff: true })
  });
  assert.equal(checkinRes.status, 200);

  const stepId = unlocked.drill.stepLogs[0].stepId;
  const stepRes = await fetch(`${baseUrl}/api/portal/steps/${encodeURIComponent(stepId)}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${link.token}`, 'X-Portal-Pin': '7391', 'Content-Type': 'application/json' },
    body: JSON.stringify({ status: 'COMPLETED', notes: 'Pods scaled cleanly' })
  });
  assert.equal(stepRes.status, 200);
  const stepData = await stepRes.json();
  assert.equal(stepData.step.status, 'COMPLETED');
  assert.equal(stepData.step.actorEmail, 'responder.one@aegispay.io');
});

test('18. Participant Portal instant JTI revocation returns 401 TOKEN_REVOKED', async () => {
  const link = await sreClient.issuePortalLink('drl_pg_q4_failover', {
    participantEmail: 'guest.observer@aegispay.io'
  });
  const okRes = await fetch(`${baseUrl}/api/portal/session`, {
    headers: { Authorization: `Bearer ${link.token}` }
  });
  assert.equal(okRes.status, 200);

  await sreClient.revokePortalLink(link.jti);

  const revRes = await fetch(`${baseUrl}/api/portal/session`, {
    headers: { Authorization: `Bearer ${link.token}` }
  });
  assert.equal(revRes.status, 401);
  const body = await revRes.json();
  assert.equal(body.error, 'TOKEN_REVOKED');
});

test('19. Public BCDR Posture API & 1-Line Shadow-DOM Widget zero-leakage check', async () => {
  const posture = await adminClient.getPublicPosture();
  assert.equal(posture.organization, 'AegisPay Cloud Infrastructure');
  assert.ok(Number.isFinite(posture.readinessScore));
  const rawPosture = JSON.stringify(posture);
  assert.equal(rawPosture.includes('aegispay.io'), false); // no internal emails
  assert.equal(rawPosture.includes('downtimeCostPerHourCents'), false);

  const widgetRes = await fetch(`${baseUrl}/widget/bcpforge.js`);
  assert.equal(widgetRes.status, 200);
  assert.equal(widgetRes.headers.get('access-control-allow-origin'), '*');
  const widgetCode = await widgetRes.text();
  assert.ok(widgetCode.includes('attachShadow'));
  assert.ok(widgetCode.includes('/api/public/posture'));
});

test('20. SSRF Guard blocks cloud metadata, private IPv4/IPv6, mapped hex & embedded creds', () => {
  const blocked = [
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://10.0.0.5/hook',
    'http://192.168.1.10/hook',
    'http://172.16.5.4/hook',
    'http://[::1]/hook',
    'http://[::ffff:7f00:1]/hook',
    'https://user:pass@hooks.example.com/bcp',
    'file:///etc/passwd'
  ];
  for (const url of blocked) {
    assert.throws(() => assertSafeWebhookUrl(url, { allowLoopback: false }), /SSRF_BLOCKED/);
  }
  assert.equal(assertSafeWebhookUrl('https://hooks.example.com/bcpforge', { allowLoopback: false }), 'https://hooks.example.com/bcpforge');
});

test('21. Live dual-secret HMAC-SHA256 webhook delivery, signature verification & replay rejection', async () => {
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
  const sinkPort = sink.address().port;

  try {
    const whRes = await fetch(`${baseUrl}/api/webhooks`, {
      method: 'POST',
      headers: { 'X-API-Key': DEMO_KEYS.admin, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        label: 'Local Test Sink',
        url: `http://127.0.0.1:${sinkPort}/events`,
        events: ['service.created'],
        secret: 'whsec_primary_alpha'
      })
    });
    assert.equal(whRes.status, 201);
    const { webhook } = await whRes.json();

    // Enable dual-secret rotation
    const rotRes = await fetch(`${baseUrl}/api/webhooks/${encodeURIComponent(webhook.id)}/rotate-secret`, {
      method: 'POST',
      headers: { 'X-API-Key': DEMO_KEYS.admin, 'Content-Type': 'application/json' },
      body: JSON.stringify({ secondarySecret: 'whsec_secondary_beta' })
    });
    assert.equal(rotRes.status, 200);

    // Trigger event
    await sreClient.createService({ name: 'Webhook Trigger Test Service', tier: 'TIER_3_NON_CRITICAL' });
    assert.ok(received.length >= 1);
    const delivery = received[received.length - 1];

    // Both primary and secondary secrets verify cleanly
    assert.deepEqual(verifyWebhookSignature(delivery.rawBody, delivery.headers, 'whsec_primary_alpha'), { valid: true, matched: 'primary' });
    assert.deepEqual(verifyWebhookSignature(delivery.rawBody, delivery.headers, 'whsec_secondary_beta'), { valid: true, matched: 'secondary' });
    assert.equal(verifyWebhookSignature(delivery.rawBody, delivery.headers, 'whsec_wrong').valid, false);

    // Expired timestamp replay rejected
    const staleHeaders = { ...delivery.headers, 'x-bcpforge-timestamp': String(Math.floor(Date.now() / 1000) - 900) };
    assert.equal(verifyWebhookSignature(delivery.rawBody, staleHeaders, 'whsec_primary_alpha').reason, 'TIMESTAMP_OUT_OF_TOLERANCE');
  } finally {
    await new Promise((resolve) => sink.close(resolve));
  }
});

test('22. Formula-injection-safe UTF-8 BOM CSV exports (raw bytes + SDK BOM preservation)', async () => {
  await sreClient.createService({
    name: '=CMD("calc") Formula Injection Probe',
    tier: 'TIER_3_NON_CRITICAL'
  });

  // Verify raw HTTP wire bytes start with UTF-8 BOM [0xEF, 0xBB, 0xBF]
  const rawRes = await fetch(`${baseUrl}/api/exports/services.csv`, {
    headers: { 'X-API-Key': DEMO_KEYS.admin }
  });
  assert.equal(rawRes.status, 200);
  const buf = Buffer.from(await rawRes.arrayBuffer());
  assert.deepEqual([...buf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);

  // Verify SDK exportCsv preserves leading BOM (\uFEFF) and quotes formula-prefixed cells safely
  const csvText = await adminClient.exportCsv('services');
  assert.equal(csvText.charCodeAt(0), 0xfeff);
  assert.ok(csvText.includes(`"'=CMD(""calc"") Formula Injection Probe"`));

  // Verify all other CSV endpoints return 200 with BOM
  for (const kind of ['drills', 'restores', 'actions', 'audit']) {
    const out = await adminClient.exportCsv(kind);
    assert.equal(out.charCodeAt(0), 0xfeff);
  }
});

test('23. XSS-safe Printable A4 Evidence Pack HTML & Printable Certificate HTML', async () => {
  await sreClient.createService({
    id: 'svc_xss_probe',
    name: '<script>alert("xss")</script> Billing Bus',
    tier: 'TIER_3_NON_CRITICAL'
  });

  const html = await adminClient.exportEvidencePackHtml();
  assert.ok(html.includes('Business Continuity &amp; Disaster Recovery'));
  assert.equal(html.includes('<script>alert("xss")</script>'), false);
  assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

  const certsRes = await fetch(`${baseUrl}/api/certificates`, { headers: { 'X-API-Key': DEMO_KEYS.admin } });
  const { certificates } = await certsRes.json();
  const printRes = await fetch(`${baseUrl}/api/certificates/${encodeURIComponent(certificates[0].id)}/print.html`, {
    headers: { 'X-API-Key': DEMO_KEYS.admin }
  });
  assert.equal(printRes.status, 200);
  const printHtml = await printRes.text();
  assert.ok(printHtml.includes('BCPForge Ed25519 Cryptographic Attestation'));
});

test('24. Cryptographic Forensic Bundle JSON & Organization Posture Certificate verification', async () => {
  const bundle = await adminClient.exportForensicBundle();
  assert.equal(bundle.product, 'BCPForge');
  assert.equal(bundle.auditVerification.valid, true);
  assert.ok(bundle.jwks.keys.length >= 1);
  assert.ok(bundle.certificates.length >= 1);

  const postureCert = bundle.certificates.find((c) => c.typ === 'BCFS1');
  assert.ok(postureCert);
  const verified = verifyPostureCertificateOffline(postureCert.certificate, bundle.jwks);
  assert.equal(verified.valid, true);
});

test('25. Prometheus /metrics exposition format sanity', async () => {
  const res = await fetch(`${baseUrl}/metrics`);
  assert.equal(res.status, 200);
  const body = await res.text();
  assert.ok(body.includes('bcpforge_readiness_score'));
  assert.ok(body.includes('bcpforge_drills_certified_total'));
  assert.ok(body.includes('bcpforge_rto_breaches_total'));
  assert.ok(body.includes('bcpforge_audit_chain_valid 1'));
});

test('26. Real-time SSE live event stream delivers drill events', async () => {
  const receivedEvent = await new Promise((resolve, reject) => {
    const req = http.get(`${baseUrl}/api/stream?apiKey=${encodeURIComponent(DEMO_KEYS.admin)}`, (res) => {
      let buffer = '';
      res.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        if (buffer.includes('event: connected') && !req._triggered) {
          req._triggered = true;
          sreClient.createDrill({
            serviceId: 'svc_pg_primary',
            title: 'SSE Stream Test Drill'
          }).catch(reject);
        }
        if (buffer.includes('event: drill.scheduled')) {
          req.destroy();
          resolve(buffer);
        }
      });
    });
    req.on('error', (err) => {
      if (err.code !== 'ECONNRESET') reject(err);
    });
    setTimeout(() => {
      req.destroy();
      reject(new Error('SSE timeout waiting for drill.scheduled'));
    }, 4000);
  });
  assert.ok(receivedEvent.includes('event: drill.scheduled'));
});

test('27. Tamper-evident SHA-256 Audit Chain verification & tamper detection', async () => {
  const intact = await adminClient.verifyAuditChain();
  assert.equal(intact.valid, true);
  assert.ok(intact.checked >= 10);

  // Clone and mutate an entry -> verifyAuditChain must detect tampering
  const tamperedCopy = JSON.parse(JSON.stringify(stateRef.auditLog));
  tamperedCopy[1].action = 'tampered.action';
  const check = verifyAuditChain(tamperedCopy);
  assert.equal(check.valid, false);
  assert.equal(check.brokenAtSeq, 2);
});

test('28. Atomic disk persistence across server restart preserves state, vault & JWKS', async () => {
  const second = await startTestServer(dataFile, true);
  try {
    const client2 = new BCPForgeClient({ baseUrl: second.url, apiKey: DEMO_KEYS.admin });
    const dash = await client2.getDashboard();
    assert.equal(dash.auditStatus.valid, true);
    assert.ok(dash.readiness.totalServices >= 6);
    const { services } = await client2.listServices();
    assert.ok(services.some((s) => s.id === 'svc_test_dep_a'));
  } finally {
    await new Promise((resolve) => second.server.close(resolve));
  }
});

test('29. Official SDK Express middlewares: requireServiceReadiness & bcpForgeWebhookMiddleware', async () => {
  const passMw = requireServiceReadiness(adminClient, { serviceId: 'svc_pg_primary', minScore: 80 });
  const reqPass = { headers: {} };
  let nextCalled = false;
  await passMw(reqPass, { status: () => { throw new Error('Should not fail'); } }, () => { nextCalled = true; });
  assert.equal(nextCalled, true);
  assert.ok(reqPass.bcdrReadiness.score >= 80);

  // Service with overdue drill & restore must be blocked (503)
  const blockMw = requireServiceReadiness(adminClient, { serviceId: 'svc_auth_sso', minScore: 80 });
  let blockedStatus = 0;
  let blockedBody = null;
  await blockMw(
    { headers: {} },
    { status: (code) => { blockedStatus = code; return { json: (b) => { blockedBody = b; } }; } },
    () => { throw new Error('Should not call next'); }
  );
  assert.equal(blockedStatus, 503);
  assert.equal(blockedBody.error, 'BCDR_READINESS_GATE_BLOCKED');

  // Webhook middleware rejects invalid signature with 401
  const whMw = bcpForgeWebhookMiddleware({ secret: 'whsec_test_mw' });
  let whStatus = 0;
  whMw(
    { headers: {}, rawBody: '{}' },
    { status: (code) => { whStatus = code; return { json: () => {} }; } },
    () => { throw new Error('Should not pass'); }
  );
  assert.equal(whStatus, 401);
});

test('30. Official Async CLI (bin/bcpforge.js) + UI-to-API route parity & strict CSP hygiene', async () => {
  const cliPath = path.join(__dirname, '..', 'bin', 'bcpforge.js');

  const { stdout: healthOut } = await execFileAsync(process.execPath, [cliPath, 'health', '--url', baseUrl]);
  assert.equal(JSON.parse(healthOut).status, 'ok');

  const { stdout: auditOut } = await execFileAsync(process.execPath, [
    cliPath, 'audit-verify', '--url', baseUrl, '--key', DEMO_KEYS.admin
  ]);
  assert.equal(JSON.parse(auditOut).valid, true);

  const { stdout: gateOut } = await execFileAsync(process.execPath, [
    cliPath, 'readiness-gate', '--service', 'svc_pg_primary', '--min-score', '85', '--url', baseUrl, '--key', DEMO_KEYS.admin
  ]);
  assert.equal(JSON.parse(gateOut).passed, true);

  // Strict CSP hygiene: zero inline event handlers in public HTML/JS
  const publicDir = path.join(__dirname, '..', 'public');
  const publicFiles = ['index.html', 'portal.html', 'app.js', 'portal.js', 'widget.js'];
  const inlineHandlerRe = /\son(click|change|submit|input|load|error)\s*=/i;
  for (const file of publicFiles) {
    const content = fs.readFileSync(path.join(publicDir, file), 'utf8');
    assert.equal(inlineHandlerRe.test(content), false, `Inline event handler detected in public/${file}`);
  }

  // UI-to-API route parity check: every static /api/... endpoint referenced in app.js/portal.js/widget.js exists in server.js
  const serverSource = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
  const uiCombined = ['app.js', 'portal.js', 'widget.js']
    .map((f) => fs.readFileSync(path.join(publicDir, f), 'utf8'))
    .join('\n');
  const staticRoutes = [...new Set((uiCombined.match(/\/api\/[a-z0-9\-/.]+/gi) || []))];
  assert.ok(staticRoutes.length >= 15);
  for (const route of staticRoutes) {
    const clean = route.replace(/\?.*$/, '');
    // Skip dynamic prefixes whose segments are matched via regex in server.js (e.g. /api/drills/, /api/restores/, /api/vault/, /api/actions/, /api/certificates/, /api/webhooks/, /api/keys/, /api/portal/steps/)
    if (clean.endsWith('/')) continue;
    const isRegexPrefix = /^\/api\/(drills|restores|vault|actions|certificates|webhooks|keys|portal\/steps)\/$/.test(clean);
    if (isRegexPrefix) continue;
    assert.ok(serverSource.includes(clean), `UI route "${clean}" not found in src/server.js`);
  }
});
