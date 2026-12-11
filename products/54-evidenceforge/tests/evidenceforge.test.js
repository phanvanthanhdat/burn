'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const { createEvidenceForgeServer, STRICT_CSP } = require('../src/server');
const { EvidenceForgeStore } = require('../src/store');
const {
  EvidenceForgeClient,
  verifyControlTestCertificate,
  verifyPbcCertificate,
  verifyReadinessCertificate,
  verifyExceptionCertificate,
  verifyPostureCertificate,
  verifyCertificateOffline,
  requireComplianceGate,
  evidenceForgeWebhookMiddleware,
} = require('../sdk');

function rawHttpRequest(baseUrl, method, urlPath, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const full = new URL(urlPath, baseUrl);
    const payload = body !== null && body !== undefined
      ? (typeof body === 'string' ? body : JSON.stringify(body))
      : null;
    const reqHeaders = { ...headers };
    if (payload !== null && !reqHeaders['Content-Type']) {
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(payload, 'utf8');
    }
    const req = http.request(
      {
        hostname: full.hostname,
        port: full.port,
        path: `${full.pathname}${full.search}`,
        method,
        headers: reqHeaders,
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
            json = null;
          }
          resolve({ status: res.statusCode, headers: res.headers, buffer: buf, text, json });
        });
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function runCliAsync(args) {
  return new Promise((resolve, reject) => {
    const cliPath = path.join(__dirname, '..', 'bin', 'evidenceforge.js');
    const child = spawn(process.execPath, [cliPath, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
    child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

describe('EvidenceForge Commercial Continuous Compliance Suite (36 Tests)', () => {
  let tmpDir;
  let dataFile;
  let instance;
  let baseUrl;
  let adminClient;
  let keys;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evidenceforge-test-'));
    dataFile = path.join(tmpDir, 'state.json');
    instance = createEvidenceForgeServer({
      dataFile,
      seed: true,
      allowLocalhostWebhooks: false,
    });
    await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
    const addr = instance.server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
    keys = instance.seedInfo.keys;
    adminClient = new EvidenceForgeClient({ baseUrl, apiKey: keys.admin.token });
  });

  after(async () => {
    if (instance && instance.server) {
      await new Promise((resolve) => instance.server.close(resolve));
    }
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('1. Health endpoint, public summary, and Ed25519 JWKS discovery work without auth', async () => {
    const health = await adminClient.health();
    assert.equal(health.status, 'ok');
    assert.equal(health.service, 'EvidenceForge');
    assert.equal(health.auditChainValid, true);

    const summary = await adminClient.getPublicSummary();
    assert.ok(summary.overallReadinessScore >= 90);
    assert.equal(summary.frameworks.length, 4);

    const jwks = await adminClient.getJwks();
    assert.equal(Array.isArray(jwks.keys), true);
    assert.equal(jwks.keys[0].crv, 'Ed25519');
    assert.equal(jwks.keys[0].alg, 'EdDSA');
  });

  it('2. Seeded demo workspace populates 4 frameworks crosswalk, 10 controls, 2 windows, and EFPS1 posture cert', async () => {
    const fwRes = await adminClient.listFrameworks();
    assert.equal(fwRes.frameworks.length, 4);
    const soc2 = fwRes.frameworks.find((f) => f.code === 'SOC2');
    assert.ok(soc2.controlCount >= 10);

    const ctrls = await adminClient.listControls();
    assert.equal(ctrls.controls.length, 10);

    const wins = await adminClient.listAuditWindows();
    assert.equal(wins.auditWindows.length, 2);

    const certs = await rawHttpRequest(baseUrl, 'GET', '/api/certificates?type=EFPS1', {
      headers: { 'X-API-Key': keys.admin.token },
    });
    assert.equal(certs.status, 200);
    assert.ok(certs.json.certificates.length >= 1);
  });

  it('3. Zero-eval assertion rule linter validates clean rules and blocks unsafe/eval rules (409)', async () => {
    const good = await adminClient.lintAssertionRules([
      { id: 'r1', field: 'users', operator: 'all_match', itemField: 'mfaEnabled', value: true },
    ]);
    assert.equal(good.valid, true);

    const bad = await adminClient.lintAssertionRules([
      { id: 'r_bad', field: 'users', operator: 'eval_js', value: 'process.exit(1)' },
    ]);
    assert.equal(bad.valid, false);
    assert.ok(bad.errors.some((e) => e.code === 'UNSUPPORTED_OPERATOR'));

    const res = await rawHttpRequest(baseUrl, 'POST', '/api/controls', {
      headers: { 'X-API-Key': keys.admin.token },
      body: {
        controlCode: 'BAD-RULE-99',
        title: 'Should Be Blocked',
        frameworkMappings: [{ framework: 'SOC2', criterion: 'CC6.1' }],
        assertionRules: [{ id: 'bad1', field: 'eval', operator: 'eq', value: 'require("fs")' }],
      },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.error, 'ASSERTION_LINT_BLOCKED');
  });

  it('4. Control creation computes canonical ruleVersionSha256 and PATCH increments version', async () => {
    const created = await adminClient.createControl({
      controlCode: 'APP-WAF-11',
      title: 'Production WAF & DDoS Protection Active on All Public Zones',
      domain: 'CC6',
      severity: 'high',
      frequencyDays: 14,
      frameworkMappings: [
        { framework: 'SOC2', criterion: 'CC6.6' },
        { framework: 'PCI_DSS_4', criterion: 'REQ6.4.1' },
      ],
      assertionRules: [
        { id: 'waf_enabled', field: 'zones', operator: 'all_match', itemField: 'wafMode', value: 'block', entityIdField: 'zone' },
      ],
    });
    assert.equal(created.control.version, 1);
    assert.equal(created.control.ruleVersionSha256.length, 64);

    const updated = await adminClient.updateControl(created.control.id, {
      frequencyDays: 7,
      assertionRules: [
        { id: 'waf_enabled', field: 'zones', operator: 'all_match', itemField: 'wafMode', value: 'block', entityIdField: 'zone' },
        { id: 'bot_shield', field: 'botProtection', operator: 'eq', value: true },
      ],
    });
    assert.equal(updated.control.version, 2);
    assert.notEqual(updated.control.ruleVersionSha256, created.control.ruleVersionSha256);
  });

  it('5. Automated control test PASS seals verifiable Ed25519 EFCT1 certificate', async () => {
    const res = await adminClient.runControlTest('APP-WAF-11', {
      botProtection: true,
      zones: [
        { zone: 'meridiancloud.io', wafMode: 'block' },
        { zone: 'api.meridiancloud.io', wafMode: 'block' },
      ],
    });
    assert.equal(res.run.status, 'pass');
    assert.equal(res.run.passedAssertions, 2);
    assert.equal(res.control.status, 'passing');
    assert.equal(res.certificate.type, 'EFCT1');

    const jwks = await adminClient.getJwks();
    const check = verifyControlTestCertificate(res.certificate, jwks);
    assert.equal(check.valid, true);
  });

  it('6. Automated control test FAIL pinpoints exact failing entities and updates control status', async () => {
    const res = await adminClient.runControlTest('APP-WAF-11', {
      botProtection: true,
      zones: [
        { zone: 'meridiancloud.io', wafMode: 'block' },
        { zone: 'staging-leak.meridiancloud.io', wafMode: 'log_only' },
      ],
    });
    assert.equal(res.run.status, 'fail');
    assert.deepEqual(res.run.failingEntities, ['staging-leak.meridiancloud.io']);
    assert.equal(res.control.status, 'failing');

    // Restore to passing so subsequent tests start clean
    await adminClient.runControlTest('APP-WAF-11', {
      botProtection: true,
      zones: [{ zone: 'meridiancloud.io', wafMode: 'block' }],
    });
  });

  it('7. Automatic secret scrubbing strips Stripe, AWS AKIA, GitHub, Bearer & DB URIs from snapshots and manual evidence', async () => {
    const secretSnap = {
      botProtection: true,
      zones: [{ zone: 'meridiancloud.io', wafMode: 'block' }],
      debugLog: 'sk_live_' + 'abc1234567890XYZ AKIAIOSFODNN7EXAMPLE ghp_' + '1234567890abcdefghijklmno Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 postgres://admin:supersecret@db.internal:5432/prod',
    };
    const res = await adminClient.runControlTest('APP-WAF-11', secretSnap);
    assert.ok(res.run.redactedSecretsCount >= 5);
    const dumped = JSON.stringify(res.run.snapshotSample);
    assert.equal(dumped.includes('sk_live_'), false);
    assert.equal(dumped.includes('AKIAIOSFODNN7EXAMPLE'), false);
    assert.equal(dumped.includes('ghp_1234567890'), false);
    assert.equal(dumped.includes('supersecret'), false);
  });

  it('8. Manual evidence submission seals EFCT1 cert for manual_upload controls and scrubs secrets', async () => {
    const res = await adminClient.submitManualEvidence('IAM-UAR-08', {
      title: 'Q4 2026 Access Review Follow-Up',
      content: 'Reviewed all 45 accounts. Note: old token xoxb-123456789012-123456789012-abcdefghij revoked.',
      validDays: 90,
    });
    assert.equal(res.evidence.redactedSecretsCount >= 1, true);
    assert.equal(res.evidence.content.includes('xoxb-'), false);
    assert.equal(res.certificate.type, 'EFCT1');
    const jwks = await adminClient.getJwks();
    assert.equal(verifyControlTestCertificate(res.certificate, jwks).valid, true);
  });

  it('9. Type II Audit Observation Window analyzes continuous sampling coverage and issues EFAR1 certificate', async () => {
    const winId = instance.seedInfo.soc2WindowId;
    const cov = await adminClient.getAuditWindowCoverage(winId);
    assert.equal(cov.window.framework, 'SOC2');
    assert.ok(cov.controls.length >= 10);
    assert.ok(typeof cov.avgSamplingCoveragePct === 'number');

    const certRes = await adminClient.issueAuditReadinessCertificate(winId);
    assert.equal(certRes.certificate.type, 'EFAR1');
    const jwks = await adminClient.getJwks();
    assert.equal(verifyReadinessCertificate(certRes.certificate, jwks).valid, true);
  });

  it('10. Auditor PBC full lifecycle: create -> submit bundle -> accept -> verifies EFPB1 cert', async () => {
    const auditorClient = new EvidenceForgeClient({ baseUrl, apiKey: keys.auditor.token });
    const ownerClient = new EvidenceForgeClient({ baseUrl, apiKey: keys.controlOwner.token });

    const created = await auditorClient.createPbcRequest({
      title: 'WAF Rule Verification Sample (CC6.6)',
      framework: 'SOC2',
      controlId: 'APP-WAF-11',
      priority: 'high',
    });
    assert.equal(created.pbc.status, 'requested');

    const submitted = await ownerClient.submitPbcEvidence(created.pbc.id, {
      testRunIds: [instance.seedInfo.sampleIds.mfaRunId],
      notes: 'Attached automated collector proof',
    });
    assert.equal(submitted.pbc.status, 'submitted');
    assert.equal(submitted.pbc.evidenceBundleSha256.length, 64);

    const reviewed = await auditorClient.reviewPbcRequest(created.pbc.id, {
      decision: 'accept',
      notes: 'Evidence bundle verified by independent auditor',
    });
    assert.equal(reviewed.pbc.status, 'accepted');
    assert.equal(reviewed.certificate.type, 'EFPB1');
    const jwks = await adminClient.getJwks();
    assert.equal(verifyPbcCertificate(reviewed.certificate, jwks).valid, true);
  });

  it('11. PBC Separation of Duties blocks self-acceptance (409) and blocks accepting empty PBC', async () => {
    const created = await adminClient.createPbcRequest({
      title: 'SoD Enforcement Test PBC',
      framework: 'SOC2',
      priority: 'medium',
    });

    // Empty accept blocked
    const emptyRes = await rawHttpRequest(baseUrl, 'POST', `/api/pbc/${created.pbc.id}/review`, {
      headers: { 'X-API-Key': keys.auditor.token },
      body: { decision: 'accept' },
    });
    assert.equal(emptyRes.status, 409);
    assert.equal(emptyRes.json.error, 'PBC_EVIDENCE_REQUIRED');

    // Submit as admin, then attempt self-accept as same admin
    await adminClient.submitPbcEvidence(created.pbc.id, {
      testRunIds: [instance.seedInfo.sampleIds.mfaRunId],
    });
    const selfRes = await rawHttpRequest(baseUrl, 'POST', `/api/pbc/${created.pbc.id}/review`, {
      headers: { 'X-API-Key': keys.admin.token },
      body: { decision: 'accept' },
    });
    assert.equal(selfRes.status, 409);
    assert.equal(selfRes.json.error, 'SELF_APPROVAL_FORBIDDEN');
  });

  it('12. PBC clarification_needed workflow and immutability of accepted PBCs (409)', async () => {
    const pbc2Id = instance.seedInfo.sampleIds.pbc2Id;
    const auditorClient = new EvidenceForgeClient({ baseUrl, apiKey: keys.auditor.token });
    const clarify = await auditorClient.reviewPbcRequest(pbc2Id, {
      decision: 'clarification_needed',
      notes: 'Please include branch protection settings for infra-terraform repo as well',
    });
    assert.equal(clarify.pbc.status, 'clarification_needed');

    const acceptedId = instance.seedInfo.sampleIds.pbc1Id;
    const mutateAccepted = await rawHttpRequest(baseUrl, 'POST', `/api/pbc/${acceptedId}/submit`, {
      headers: { 'X-API-Key': keys.admin.token },
      body: { testRunIds: [instance.seedInfo.sampleIds.mfaRunId] },
    });
    assert.equal(mutateAccepted.status, 409);
    assert.equal(mutateAccepted.json.error, 'PBC_ALREADY_ACCEPTED');
  });

  it('13. Dual-Control Exception blocks self-approval (409) and independent approval seals EFEX1 cert', async () => {
    const ownerClient = new EvidenceForgeClient({ baseUrl, apiKey: keys.controlOwner.token });
    const secClient = new EvidenceForgeClient({ baseUrl, apiKey: keys.securityReviewer.token });

    // Trigger temporary failure on APP-WAF-11
    await ownerClient.runControlTest('APP-WAF-11', { botProtection: false, zones: [{ zone: 'z1', wafMode: 'block' }] });
    const excRes = await ownerClient.requestException({
      controlId: 'APP-WAF-11',
      justification: 'Bot protection rule tuning during peak holiday sale',
      compensatingControl: 'Rate-limiting edge rules + 24/7 SOC alert threshold lowered',
      durationDays: 14,
      requestedBy: 'owner@meridian.local',
    });
    assert.equal(excRes.exception.status, 'pending');

    // Attempt self-approval -> 409
    const selfApp = await rawHttpRequest(baseUrl, 'POST', `/api/exceptions/${excRes.exception.id}/decide`, {
      headers: { 'X-API-Key': keys.securityReviewer.token },
      body: { decision: 'approve', approver: 'owner@meridian.local' },
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.error, 'SELF_APPROVAL_FORBIDDEN');

    // Independent approval -> EFEX1 + waived
    const approved = await secClient.decideException(excRes.exception.id, {
      decision: 'approve',
      approver: 'ciso@meridian.local',
    });
    assert.equal(approved.exception.status, 'approved');
    assert.equal(approved.control.status, 'waived');
    assert.equal(approved.certificate.type, 'EFEX1');
    const jwks = await adminClient.getJwks();
    assert.equal(verifyExceptionCertificate(approved.certificate, jwks).valid, true);
  });

  it('14. Expired exception reverts waived control to failing during compliance sweep', async () => {
    const exc = instance.store.state.exceptions.find((e) => e.controlCode === 'APP-WAF-11' && e.status === 'approved');
    assert.ok(exc);
    exc.expiresAt = new Date(Date.now() - 60000).toISOString();

    const sweep = await adminClient.runSweep();
    assert.ok(sweep.expiredExceptions.includes(exc.id));
    const ctrl = await adminClient.getControl('APP-WAF-11');
    assert.equal(ctrl.control.status, 'failing');

    // Restore APP-WAF-11 to passing
    await adminClient.runControlTest('APP-WAF-11', {
      botProtection: true,
      zones: [{ zone: 'meridiancloud.io', wafMode: 'block' }],
    });
  });

  it('15. Compliance Readiness Gate returns ALLOW when healthy and BLOCK (409) when critical control fails', async () => {
    const allowRes = await adminClient.evaluateComplianceGate({ framework: 'SOC2', minScore: 85 });
    assert.equal(allowRes.evaluation.decision, 'ALLOW');

    // Fail a critical control (IAM-MFA-01)
    await adminClient.runControlTest('IAM-MFA-01', {
      awsRootAccessKeysActive: 1,
      users: [{ email: 'unprotected@meridian.local', mfaEnabled: false }],
    });

    const blockRes = await rawHttpRequest(baseUrl, 'POST', '/api/gates/evaluate', {
      headers: { 'X-API-Key': keys.admin.token },
      body: { framework: 'SOC2', minScore: 85 },
    });
    assert.equal(blockRes.status, 409);
    assert.equal(blockRes.json.error, 'COMPLIANCE_GATE_BLOCKED');
    assert.ok(blockRes.json.evaluation.blockers.some((b) => b.code === 'CRITICAL_CONTROL_FAILING'));

    // Restore IAM-MFA-01
    await adminClient.runControlTest('IAM-MFA-01', {
      awsRootAccessKeysActive: 0,
      users: [{ email: 'alice@meridian.local', mfaEnabled: true }],
    });
  });

  it('16. Global Audit Freeze blocks compliance gate and unfreeze restores ALLOW', async () => {
    await adminClient.setAuditFreeze(true, 'SOC2 fieldwork cutoff lock');
    const blocked = await rawHttpRequest(baseUrl, 'POST', '/api/gates/evaluate', {
      headers: { 'X-API-Key': keys.admin.token },
      body: { framework: 'SOC2', minScore: 85 },
    });
    assert.equal(blocked.status, 409);
    assert.ok(blocked.json.evaluation.blockers.some((b) => b.code === 'GLOBAL_AUDIT_FREEZE_ACTIVE'));

    await adminClient.setAuditFreeze(false);
    const allowed = await adminClient.evaluateComplianceGate({ framework: 'SOC2', minScore: 85 });
    assert.equal(allowed.evaluation.decision, 'ALLOW');
  });

  it('17. Compliance gate strictPbc blocks when an overdue auditor PBC exists', async () => {
    const overduePbc = await adminClient.createPbcRequest({
      title: 'Overdue Firewall Log Sample',
      framework: 'SOC2',
      dueAt: new Date(Date.now() - 86400 * 1000).toISOString(),
    });
    const blocked = await rawHttpRequest(baseUrl, 'POST', '/api/gates/evaluate', {
      headers: { 'X-API-Key': keys.admin.token },
      body: { framework: 'SOC2', minScore: 85, strictPbc: true },
    });
    assert.equal(blocked.status, 409);
    assert.ok(blocked.json.evaluation.blockers.some((b) => b.code === 'OVERDUE_AUDITOR_PBC_OPEN'));

    // Clean up overdue date so future tests see healthy PBC queue
    const rec = instance.store.state.pbcRequests.find((p) => p.id === overduePbc.pbc.id);
    rec.status = 'rejected';
    instance.store.save();
  });

  it('18. Freshness Radar, sweep cooldown deduplication, and EFPS1 Workspace Posture Certificate', async () => {
    const radar = await adminClient.getRadar();
    assert.equal(radar.frameworks.length, 4);
    assert.ok(radar.overallReadinessScore >= 90);

    const sweep1 = await adminClient.runSweep();
    const sweep2 = await adminClient.runSweep();
    assert.equal(sweep2.eventsToEmit.length, 0);
    assert.ok(sweep1.sweptAt);

    const posture = await adminClient.issuePostureCertificate();
    assert.equal(posture.certificate.type, 'EFPS1');
    const jwks = await adminClient.getJwks();
    assert.equal(verifyPostureCertificate(posture.certificate, jwks).valid, true);
  });

  it('19. AES-256-GCM AAD-bound Evidence Vault encrypts, decrypts, and detects AAD/ciphertext tampering (422)', async () => {
    const created = await adminClient.createVaultArtifact({
      title: 'SOC2 Type II Bridge Letter Q4 2026',
      classification: 'auditor_shareable',
      frameworks: ['SOC2'],
      content: 'SIGNED BRIDGE LETTER: No material changes to internal control environment.',
    });
    assert.equal(created.artifact.classification, 'auditor_shareable');

    const dec = await adminClient.decryptVaultArtifact(created.artifact.id);
    assert.equal(dec.artifact.content, 'SIGNED BRIDGE LETTER: No material changes to internal control environment.');

    // Tamper classification metadata (breaks AAD binding!)
    const stored = instance.store.state.vaultArtifacts.find((v) => v.id === created.artifact.id);
    const origClass = stored.classification;
    stored.classification = 'restricted';

    const tampered = await rawHttpRequest(baseUrl, 'POST', `/api/vault/${created.artifact.id}/decrypt`, {
      headers: { 'X-API-Key': keys.admin.token },
      body: {},
    });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.error, 'VAULT_DECRYPT_INTEGRITY_FAILED');

    stored.classification = origClass;
  });

  it('20. Vault KEK zero-downtime rotation re-wraps all artifacts and preserves clean decryption', async () => {
    const beforeKeyId = instance.store.state.vaultKeys.activeKeyId;
    const rotated = await adminClient.rotateVaultKek();
    assert.notEqual(rotated.activeKeyId, beforeKeyId);
    assert.ok(rotated.rewrappedCount >= 3);

    const dec = await adminClient.decryptVaultArtifact(instance.seedInfo.sampleIds.vaultBridgeId);
    assert.ok(dec.artifact.content.includes('CONFIDENTIAL PENTEST SUMMARY'));
  });

  it('21. Zero-Leakage External Auditor PBC Room Portal rejects bad PIN (401) and strictly isolates data', async () => {
    const badPin = await rawHttpRequest(baseUrl, 'POST', `/api/public/portals/${instance.seedInfo.demoPortalSlug}/unlock`, {
      body: { pin: '0000' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.error, 'INVALID_PORTAL_PIN');

    const unlocked = await adminClient.unlockAuditorPortal(instance.seedInfo.demoPortalSlug, instance.seedInfo.demoPortalPin);
    assert.ok(unlocked.token.startsWith('EFAP1.'));

    const view = await adminClient.getAuditorPortalView(instance.seedInfo.demoPortalSlug, unlocked.token);
    assert.equal(view.portal.slug, instance.seedInfo.demoPortalSlug);
    assert.deepEqual(view.portal.allowedFrameworks, ['SOC2']);
    // Must not leak ISO27001-only PBC-004 or restricted HR vault doc or API keys
    assert.equal(view.pbcRequests.some((p) => p.framework === 'ISO27001'), false);
    assert.equal(view.shareableArtifacts.some((v) => v.classification === 'restricted'), false);
    const serialized = JSON.stringify(view);
    assert.equal(serialized.includes('ef_adm_'), false);
    assert.equal(serialized.includes('privatePem'), false);
    assert.equal(serialized.includes('keyHex'), false);
  });

  it('22. External Auditor Portal creates in-scope PBC, blocks out-of-scope framework (403), and reviews PBC', async () => {
    const unlocked = await adminClient.unlockAuditorPortal(instance.seedInfo.demoPortalSlug, instance.seedInfo.demoPortalPin);
    const outScope = await rawHttpRequest(baseUrl, 'POST', `/api/public/portals/${instance.seedInfo.demoPortalSlug}/pbc`, {
      headers: { 'X-Portal-Token': unlocked.token },
      body: { title: 'Out of Scope HIPAA Request', framework: 'HIPAA' },
    });
    assert.equal(outScope.status, 403);
    assert.equal(outScope.json.error, 'PORTAL_FRAMEWORK_OUT_OF_SCOPE');

    const created = await rawHttpRequest(baseUrl, 'POST', `/api/public/portals/${instance.seedInfo.demoPortalSlug}/pbc`, {
      headers: { 'X-Portal-Token': unlocked.token },
      body: { title: 'Auditor Portal Sample Request', framework: 'SOC2', controlId: 'IAM-MFA-01' },
    });
    assert.equal(created.status, 201);

    await adminClient.submitPbcEvidence(created.json.pbc.id, { testRunIds: [instance.seedInfo.sampleIds.mfaRunId] });
    const reviewed = await rawHttpRequest(
      baseUrl,
      'POST',
      `/api/public/portals/${instance.seedInfo.demoPortalSlug}/pbc/${created.json.pbc.id}/review`,
      {
        headers: { 'X-Portal-Token': unlocked.token },
        body: { decision: 'accept', notes: 'Accepted directly in external auditor portal' },
      }
    );
    assert.equal(reviewed.status, 200);
    assert.equal(reviewed.json.pbc.status, 'accepted');
    assert.equal(reviewed.json.certificate.type, 'EFPB1');
  });

  it('23. Portal token instant JTI revocation blocks subsequent access (401 TOKEN_REVOKED)', async () => {
    const unlocked = await adminClient.unlockAuditorPortal(instance.seedInfo.demoPortalSlug, instance.seedInfo.demoPortalPin);
    await adminClient.revokePortalToken(unlocked.jti, 'auditor_engagement_closed');

    const afterRevoke = await rawHttpRequest(baseUrl, 'GET', `/api/public/portals/${instance.seedInfo.demoPortalSlug}/view`, {
      headers: { 'X-Portal-Token': unlocked.token },
    });
    assert.equal(afterRevoke.status, 401);
    assert.equal(afterRevoke.json.error, 'TOKEN_REVOKED');
  });

  it('24. 6-Role RBAC enforcement isolates observer, control_owner, and auditor privileges', async () => {
    // Observer cannot create controls or rotate keys
    const obsCreate = await rawHttpRequest(baseUrl, 'POST', '/api/controls', {
      headers: { 'X-API-Key': keys.observer.token },
      body: { controlCode: 'OBS-1', title: 'Nope', frameworkMappings: [{ framework: 'SOC2', criterion: 'CC1' }] },
    });
    assert.equal(obsCreate.status, 403);

    // Control owner cannot rotate KEK or create API keys
    const engKek = await rawHttpRequest(baseUrl, 'POST', '/api/vault/rotate-kek', {
      headers: { 'X-API-Key': keys.controlOwner.token },
      body: {},
    });
    assert.equal(engKek.status, 403);

    // Auditor only sees auditor_shareable vault artifacts, never restricted ones
    const audVault = await rawHttpRequest(baseUrl, 'GET', '/api/vault', {
      headers: { 'X-API-Key': keys.auditor.token },
    });
    assert.equal(audVault.status, 200);
    assert.equal(audVault.json.artifacts.every((a) => a.classification === 'auditor_shareable'), true);
  });

  it('25. Framework-scoped and domain-scoped API keys enforce strict multi-tenant boundaries (403)', async () => {
    const scopedKey = await adminClient.createApiKey({
      name: 'HIPAA-Only Bot',
      role: 'compliance_lead',
      allowedFrameworks: ['HIPAA'],
      allowedDomains: ['CC6'],
    });
    const outFw = await rawHttpRequest(baseUrl, 'POST', '/api/gates/evaluate', {
      headers: { 'X-API-Key': scopedKey.apiKey.token },
      body: { framework: 'PCI_DSS_4' },
    });
    assert.equal(outFw.status, 403);
    assert.equal(outFw.json.error, 'FORBIDDEN_FRAMEWORK_SCOPE');

    const outDomain = await rawHttpRequest(baseUrl, 'GET', '/api/controls/CHG-PR-02', {
      headers: { 'X-API-Key': scopedKey.apiKey.token },
    });
    assert.equal(outDomain.status, 403);
    assert.equal(outDomain.json.error, 'FORBIDDEN_FRAMEWORK_SCOPE');

    // Domain mismatch on a HIPAA control (BCP-RST-04 has domain A1, not CC6)
    const outDomOnly = await rawHttpRequest(baseUrl, 'GET', '/api/controls/BCP-RST-04', {
      headers: { 'X-API-Key': scopedKey.apiKey.token },
    });
    assert.equal(outDomOnly.status, 403);
    assert.equal(outDomOnly.json.error, 'FORBIDDEN_DOMAIN_SCOPE');
  });

  it('26. Dual-key zero-downtime Ed25519 JWKS rotation keeps old certs valid and detects tampered payloads', async () => {
    const beforeCert = (await adminClient.issuePostureCertificate()).certificate;
    const rotated = await adminClient.rotateSigningKey();
    assert.notEqual(rotated.activeKid, beforeCert.kid);
    assert.ok(rotated.jwks.keys.length >= 2);

    const afterCert = (await adminClient.issuePostureCertificate()).certificate;
    assert.equal(afterCert.kid, rotated.activeKid);

    // Both old and new verify against live JWKS
    assert.equal(verifyCertificateOffline(beforeCert, rotated.jwks).valid, true);
    assert.equal(verifyCertificateOffline(afterCert, rotated.jwks).valid, true);

    // Tampered payload fails verification
    const tampered = JSON.parse(JSON.stringify(afterCert));
    tampered.payload.overallReadinessScore = 100;
    tampered.payload.passingControls = 999;
    const tamperCheck = verifyCertificateOffline(tampered, rotated.jwks);
    assert.equal(tamperCheck.valid, false);
  });

  it('27. Hardened SSRF guard blocks localhost, metadata, IPv4-mapped IPv6, decimal/hex/octal, creds & file://', async () => {
    const blockedUrls = [
      { url: 'http://127.0.0.1:9999/hook', expected: 'SSRF_PRIVATE_IP_BLOCKED' },
      { url: 'http://169.254.169.254/latest/meta-data/', expected: 'SSRF_METADATA_BLOCKED' },
      { url: 'http://[::ffff:169.254.169.254]/latest/meta-data/', expected: 'SSRF_METADATA_BLOCKED' },
      { url: 'http://[::ffff:127.0.0.1]/hook', expected: 'SSRF_PRIVATE_IP_BLOCKED' },
      { url: 'http://2130706433/hook', expected: 'SSRF_NUMERIC_HOST_BLOCKED' },
      { url: 'http://0x7f000001/hook', expected: 'SSRF_NUMERIC_HOST_BLOCKED' },
      { url: 'http://0177.0.0.1/hook', expected: 'SSRF_NUMERIC_HOST_BLOCKED' },
      { url: 'https://user:pass@hooks.example.com/ev', expected: 'SSRF_CREDENTIALS_BLOCKED' },
      { url: 'file:///etc/passwd', expected: 'SSRF_PROTOCOL_BLOCKED' },
    ];
    for (const tc of blockedUrls) {
      const res = await rawHttpRequest(baseUrl, 'POST', '/api/webhooks', {
        headers: { 'X-API-Key': keys.admin.token },
        body: { name: 'SSRF Test', url: tc.url },
      });
      assert.equal(res.status, 400, `Expected 400 for ${tc.url}`);
      assert.equal(res.json.error, tc.expected, `Wrong error code for ${tc.url}: ${res.json.error}`);
    }
  });

  it('28. Real local webhook delivery, dual-secret HMAC rotation, middleware verification, and 1-click replay', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      let rawBody = '';
      req.on('data', (c) => { rawBody += c.toString('utf8'); });
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const recvPort = receiver.address().port;

    const whInst = createEvidenceForgeServer({ seed: true, allowLocalhostWebhooks: true });
    await new Promise((resolve) => whInst.server.listen(0, '127.0.0.1', resolve));
    const whBase = `http://127.0.0.1:${whInst.server.address().port}`;
    const whClient = new EvidenceForgeClient({ baseUrl: whBase, apiKey: whInst.seedInfo.keys.admin.token });

    try {
      const reg = await whClient.registerWebhook({
        name: 'Local Compliance Sink',
        url: `http://127.0.0.1:${recvPort}/sink`,
        format: 'json',
        events: ['*'],
      });
      const oldSecret = reg.webhook.secret;
      const rotated = await whClient.rotateWebhookSecret(reg.webhook.id, 24);
      const newSecret = rotated.webhook.secret;
      assert.notEqual(newSecret, oldSecret);

      const testDel = await whClient.testWebhook(reg.webhook.id);
      assert.equal(testDel.delivery.status, 'delivered');
      assert.equal(received.length, 1);

      // Verify dual-secret HMAC signature with BOTH old and new secrets via official Express middleware
      for (const secretCandidate of [oldSecret, newSecret]) {
        let passedNext = false;
        const mw = evidenceForgeWebhookMiddleware({ secrets: [secretCandidate] });
        mw(
          { headers: received[0].headers, rawBody: received[0].rawBody },
          { status: () => ({ json: () => {} }) },
          () => { passedNext = true; }
        );
        assert.equal(passedNext, true);
      }

      // Replay delivery
      const replay = await whClient.replayWebhookDelivery(testDel.delivery.id);
      assert.equal(replay.delivery.status, 'delivered');
      assert.equal(received.length, 2);
    } finally {
      await new Promise((resolve) => whInst.server.close(resolve));
      await new Promise((resolve) => receiver.close(resolve));
    }
  });

  it('29. Tamper-evident SHA-256 audit chain verifies clean state and catches tampering', async () => {
    const clean = await adminClient.verifyAuditChain();
    assert.equal(clean.valid, true);
    assert.ok(clean.total >= 15);

    // Mutate an entry and confirm tamper detection
    const origActor = instance.store.state.auditLog[0].actor;
    instance.store.state.auditLog[0].actor = 'tampered-attacker';
    const broken = await adminClient.verifyAuditChain();
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'ENTRY_HASH_TAMPERED');

    instance.store.state.auditLog[0].actor = origActor;
    assert.equal((await adminClient.verifyAuditChain()).valid, true);
  });

  it('30. Formula-safe CSV exports include raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) and neutralize formula injection', async () => {
    await adminClient.createControl({
      controlCode: 'CSV-INJ-99',
      title: '=HYPERLINK("http://evil.local","Click")',
      severity: 'low',
      evidenceType: 'manual_upload',
      frameworkMappings: [{ framework: 'SOC2', criterion: 'CC1.1' }],
    });
    const res = await rawHttpRequest(baseUrl, 'GET', '/api/exports/controls.csv', {
      headers: { 'X-API-Key': keys.admin.token },
    });
    assert.equal(res.status, 200);
    assert.equal(res.buffer[0], 0xef);
    assert.equal(res.buffer[1], 0xbb);
    assert.equal(res.buffer[2], 0xbf);
    assert.ok(res.text.includes(`"'=HYPERLINK`));

    // Verify other CSV exports also start with UTF-8 BOM
    for (const p of ['/api/exports/test-runs.csv', '/api/exports/pbc.csv', '/api/exports/audit-log.csv']) {
      const r = await rawHttpRequest(baseUrl, 'GET', p, { headers: { 'X-API-Key': keys.admin.token } });
      assert.equal(r.status, 200);
      assert.equal(r.buffer[0], 0xef);
      assert.equal(r.buffer[1], 0xbb);
      assert.equal(r.buffer[2], 0xbf);
    }

    // Remove low test control so workspace readiness stays clean
    instance.store.state.controls = instance.store.state.controls.filter((c) => c.controlCode !== 'CSV-INJ-99');
    instance.store.save();
  });

  it('31. Printable A4 Audit Pack HTML escapes XSS payloads and Prometheus /metrics exposes gauges', async () => {
    const origOrg = instance.store.state.workspace.organizationName;
    instance.store.state.workspace.organizationName = 'Meridian <script>alert(1)</script> Inc.';

    const htmlRes = await rawHttpRequest(baseUrl, 'GET', '/api/exports/audit-pack.html?framework=SOC2', {
      headers: { 'X-API-Key': keys.admin.token },
    });
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.text.includes('<script>alert(1)</script>'), false);
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    instance.store.state.workspace.organizationName = origOrg;

    const metricsRes = await rawHttpRequest(baseUrl, 'GET', '/metrics');
    assert.equal(metricsRes.status, 200);
    assert.ok(metricsRes.text.includes('evidenceforge_overall_readiness_score'));
    assert.ok(metricsRes.text.includes('evidenceforge_framework_readiness_score{framework="SOC2"}'));
  });

  it('32. Live SSE stream delivers real-time control_test.passed event', async () => {
    const receivedEvent = await new Promise((resolve, reject) => {
      const req = http.get(
        `${baseUrl}/api/stream?apiKey=${encodeURIComponent(keys.admin.token)}`,
        (res) => {
          assert.equal(res.statusCode, 200);
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: control_test.passed')) {
              req.destroy();
              resolve(buf);
            }
          });
          // Trigger a live control test after stream connects
          setTimeout(() => {
            adminClient.runControlTest('IAM-MFA-01', {
              awsRootAccessKeysActive: 0,
              users: [{ email: 'sse@meridian.local', mfaEnabled: true }],
            }).catch(reject);
          }, 80);
        }
      );
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
      setTimeout(() => {
        req.destroy();
        reject(new Error('SSE timeout'));
      }, 4000);
    });
    assert.ok(receivedEvent.includes('control_test.passed'));
  });

  it('33. Official SDK requireComplianceGate Express middleware allows healthy posture and blocks with 451 when failing', async () => {
    const mw = requireComplianceGate({ client: adminClient, framework: 'SOC2', minScore: 85 });

    let allowedNext = false;
    await mw({}, { status: () => ({ json: () => {} }) }, () => { allowedNext = true; });
    assert.equal(allowedNext, true);

    // Trigger audit freeze to test 451 block
    await adminClient.setAuditFreeze(true, 'Middleware test freeze');
    let blockedStatus = 0;
    let blockedPayload = null;
    await mw(
      {},
      {
        status(code) {
          blockedStatus = code;
          return { json(p) { blockedPayload = p; } };
        },
      },
      () => { assert.fail('Should not call next when gate is blocked'); }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedPayload.error, 'COMPLIANCE_GATE_BLOCKED');

    await adminClient.setAuditFreeze(false);
  });

  it('34. Official Async CLI executes lint-rules, compliance-gate (0/2), run-test, verify-cert, and status', async () => {
    const goodRulesFile = path.join(tmpDir, 'good-rules.json');
    const badRulesFile = path.join(tmpDir, 'bad-rules.json');
    const snapFile = path.join(tmpDir, 'snap.json');
    const certFile = path.join(tmpDir, 'cert.json');

    fs.writeFileSync(goodRulesFile, JSON.stringify([{ id: 'r1', field: 'ok', operator: 'eq', value: true }]));
    fs.writeFileSync(badRulesFile, JSON.stringify([{ id: 'r1', field: 'ok', operator: 'bad_op', value: true }]));
    fs.writeFileSync(snapFile, JSON.stringify({ awsRootAccessKeysActive: 0, users: [{ email: 'cli@meridian.local', mfaEnabled: true }] }));
    const posture = await adminClient.issuePostureCertificate();
    fs.writeFileSync(certFile, JSON.stringify(posture.certificate));

    const lintOk = await runCliAsync(['lint-rules', goodRulesFile]);
    assert.equal(lintOk.code, 0);

    const lintBad = await runCliAsync(['lint-rules', badRulesFile]);
    assert.equal(lintBad.code, 2);

    const gateAllow = await runCliAsync(['compliance-gate', '--framework', 'SOC2', '--server', baseUrl, '--api-key', keys.admin.token]);
    assert.equal(gateAllow.code, 0);

    await adminClient.setAuditFreeze(true, 'CLI gate block test');
    const gateBlock = await runCliAsync(['compliance-gate', '--framework', 'SOC2', '--server', baseUrl, '--api-key', keys.admin.token]);
    assert.equal(gateBlock.code, 2);
    await adminClient.setAuditFreeze(false);

    const runTestRes = await runCliAsync(['run-test', '--control', 'IAM-MFA-01', '--snapshot', snapFile, '--server', baseUrl, '--api-key', keys.admin.token]);
    assert.equal(runTestRes.code, 0);

    const verifyRes = await runCliAsync(['verify-cert', certFile, '--jwks', `${baseUrl}/.well-known/jwks.json`]);
    assert.equal(verifyRes.code, 0);

    const statusRes = await runCliAsync(['status', '--server', baseUrl, '--api-key', keys.admin.token]);
    assert.equal(statusRes.code, 0);
    assert.ok(JSON.parse(statusRes.stdout).overallReadinessScore >= 90);
  });

  it('35. Strict CSP header & Static UI hygiene (zero inline scripts/handlers/styles/innerHTML)', async () => {
    const indexRes = await rawHttpRequest(baseUrl, 'GET', '/');
    assert.equal(indexRes.status, 200);
    assert.equal(indexRes.headers['content-security-policy'], STRICT_CSP);

    const portalRes = await rawHttpRequest(baseUrl, 'GET', `/portal/${instance.seedInfo.demoPortalSlug}`);
    assert.equal(portalRes.status, 200);
    assert.equal(portalRes.headers['content-security-policy'], STRICT_CSP);

    const publicDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(publicDir, htmlFile), 'utf8');
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(content), false, `Inline <script> in ${htmlFile}`);
      assert.equal(/\son[a-z]+\s*=/i.test(content), false, `Inline event handler in ${htmlFile}`);
      assert.equal(/\sstyle\s*=/i.test(content), false, `Inline style attr in ${htmlFile}`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(publicDir, jsFile), 'utf8');
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/.test(content), false, `Unsafe DOM sink in ${jsFile}`);
    }
  });

  it('36. 100% UI-to-API route parity and atomic JSON disk persistence reload', async () => {
    const publicDir = path.join(__dirname, '..', 'public');
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPaths = new Set();

    for (const file of uiFiles) {
      const src = fs.readFileSync(path.join(publicDir, file), 'utf8');
      const matches = src.matchAll(/['"`](\/api\/[a-zA-Z0-9_${}().\/-]+)['"`]/g);
      for (const m of matches) {
        apiPaths.add(m[1].split('?')[0]);
      }
    }
    assert.ok(apiPaths.size >= 18);

    // Every static prefix referenced by UI exists in server.js
    for (const p of apiPaths) {
      const staticPrefix = p.split('${')[0].replace(/\/$/, '');
      const normalized = staticPrefix.replace(/^\/api\/public\/portals$/, '/api/public/portals');
      assert.ok(
        serverSrc.includes(normalized) || serverSrc.includes(normalized.replace(/\//g, '\\/')),
        `UI API path '${p}' (prefix '${normalized}') not found in server.js`
      );
    }

    // Verify atomic disk persistence reload retains full state and valid audit chain
    const reloadedStore = new EvidenceForgeStore(dataFile);
    assert.ok(reloadedStore.state.controls.length >= 10);
    assert.equal(reloadedStore.verifyAuditChain().valid, true);
  });
});
