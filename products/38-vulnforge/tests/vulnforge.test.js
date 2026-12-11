'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createServer } = require('../src/server');
const {
  calculateCvss31,
  evaluateRiskPriority,
  computeSlaStatus,
  DEFAULT_SLA_POLICY
} = require('../src/risk-engine');
const {
  assertSafeWebhookUrl,
  decryptVaultBlob,
  verifyAuditChain
} = require('../src/security');
const {
  VulnForgeClient,
  verifyRetestCertificateOffline,
  verifyRiskAcceptanceCertificateOffline,
  verifyPostureCertificateOffline,
  verifyWebhookSignature,
  requireAssetSecurityGate,
  vulnForgeWebhookMiddleware
} = require('../sdk');

const PRODUCT_ROOT = path.join(__dirname, '..');

async function startTestServer(options = {}) {
  const inst = createServer({ allowLoopbackWebhooks: true, ...options });
  const addr = await inst.listen(0, '127.0.0.1');
  const keys = inst.state.bootstrapRawKeys;
  return {
    ...inst,
    baseUrl: addr.url,
    keys,
    admin: new VulnForgeClient({ baseUrl: addr.url, apiKey: keys.admin }),
    sec: new VulnForgeClient({ baseUrl: addr.url, apiKey: keys.security_engineer }),
    dev: new VulnForgeClient({ baseUrl: addr.url, apiKey: keys.engineering_lead }),
    ptr: new VulnForgeClient({ baseUrl: addr.url, apiKey: keys.external_pentester }),
    obs: new VulnForgeClient({ baseUrl: addr.url, apiKey: keys.observer })
  };
}

test('01. FIRST.org CVSS v3.1 canonical vector accuracy & invalid vector rejection', () => {
  const rce = calculateCvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
  assert.equal(rce.valid, true);
  assert.equal(rce.baseScore, 9.8);
  assert.equal(rce.severity, 'critical');

  const log4shell = calculateCvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H');
  assert.equal(log4shell.valid, true);
  assert.equal(log4shell.baseScore, 10.0);
  assert.equal(log4shell.severity, 'critical');

  const xss = calculateCvss31('CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N');
  assert.equal(xss.valid, true);
  assert.equal(xss.baseScore, 5.4);
  assert.equal(xss.severity, 'medium');

  const bad = calculateCvss31('CVSS:2.0/AV:N');
  assert.equal(bad.valid, false);
});

test('02. Composite CVSS + EPSS + CISA KEV + Asset Exposure prioritization & escalation', () => {
  const internetCrown = { exposure: 'internet_facing', tier: 'tier_0_crown_jewel' };
  const devLow = { exposure: 'dev', tier: 'tier_3_low' };

  const kevHigh = evaluateRiskPriority({
    cvssScore: 7.5,
    severity: 'high',
    epssScore: 0.91,
    isKev: true
  }, internetCrown);
  assert.equal(kevHigh.effectiveSeverity, 'critical');
  assert.equal(kevHigh.priorityBucket, 'P0_IMMEDIATE');
  assert.ok(kevHigh.compositeRiskScore >= 90);
  assert.ok(kevHigh.factors.includes('CISA_KEV_ACTIVE_EXPLOIT'));

  const devMed = evaluateRiskPriority({
    cvssScore: 5.0,
    severity: 'medium',
    epssScore: 0.02,
    isKev: false
  }, devLow);
  assert.equal(devMed.effectiveSeverity, 'medium');
  assert.ok(devMed.compositeRiskScore < kevHigh.compositeRiskScore);
});

test('03. Tiered Remediation SLA countdown math (KEV 3d, Critical 7d, High 30d, AT_RISK, BREACHED, MET)', () => {
  const baseTime = '2026-12-01T00:00:00.000Z';
  const kevFinding = { effectiveSeverity: 'critical', isKev: true, status: 'open', discoveredAt: baseTime };
  const slaOnTrack = computeSlaStatus(kevFinding, DEFAULT_SLA_POLICY, '2026-12-01T12:00:00.000Z');
  assert.equal(slaOnTrack.slaDays, 3);
  assert.equal(slaOnTrack.slaState, 'ON_TRACK');

  const slaAtRisk = computeSlaStatus(kevFinding, DEFAULT_SLA_POLICY, '2026-12-03T12:00:00.000Z');
  assert.equal(slaAtRisk.slaState, 'AT_RISK');

  const slaBreached = computeSlaStatus(kevFinding, DEFAULT_SLA_POLICY, '2026-12-05T00:00:00.000Z');
  assert.equal(slaBreached.slaState, 'BREACHED');

  const metFinding = {
    effectiveSeverity: 'critical',
    isKev: true,
    status: 'verified_fixed',
    discoveredAt: baseTime,
    verifiedAt: '2026-12-02T12:00:00.000Z'
  };
  const slaMet = computeSlaStatus(metFinding, DEFAULT_SLA_POLICY, '2026-12-06T00:00:00.000Z');
  assert.equal(slaMet.slaState, 'MET');
  assert.equal(slaMet.slaMet, true);
  assert.equal(slaMet.mttrHours, 36);
});

test('04. Health, JWKS, Public Posture (zero finding leakage) & Bootstrap Demo', async () => {
  const srv = await startTestServer();
  try {
    const h = await srv.admin.health();
    assert.equal(h.ok, true);
    assert.equal(h.product, 'VulnForge');

    const jwks = await srv.admin.getJwks();
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].crv, 'Ed25519');
    assert.equal(jwks.keys[0].privatePem, undefined);

    const pub = await srv.admin.getPublicPosture();
    assert.equal(typeof pub.postureScore, 'number');
    assert.equal(pub.findings, undefined);
    assert.equal(pub.pocVault, undefined);
  } finally {
    await srv.close();
  }
});

test('05. Scoped 5-role RBAC enforcement across admin, sec, dev, pentester & observer', async () => {
  const srv = await startTestServer();
  try {
    // Observer can read dashboard & findings but cannot create assets or decrypt vault
    const dash = await srv.obs.getDashboard();
    assert.equal(dash.role, 'observer');
    await assert.rejects(() => srv.obs.createAsset({ name: 'Unauthorized' }), { statusCode: 403 });
    await assert.rejects(() => srv.obs.decryptVaultItem('poc_seed_ssrf_01'), { statusCode: 403 });

    // Engineering lead cannot perform retest verification or rotate vault keys
    await assert.rejects(() => srv.dev.verifyRetest('fnd_seed_ssrf', { verifierEmail: 'qa@acme.dev', outcome: 'pass' }), { statusCode: 403 });
    await assert.rejects(() => srv.dev.rotateVaultKey(), { statusCode: 403 });

    // Security engineer cannot rotate admin signing key
    await assert.rejects(() => srv.sec.rotateSigningKey(), { statusCode: 403 });

    // External pentester cannot create org assets or decrypt arbitrary vault items
    await assert.rejects(() => srv.ptr.createAsset({ name: 'Nope' }), { statusCode: 403 });
    await assert.rejects(() => srv.ptr.decryptVaultItem('poc_seed_ssrf_01'), { statusCode: 403 });
  } finally {
    await srv.close();
  }
});

test('06. SARIF 2.1.0 ingest parsing (CWE/CVE, security-severity) & idempotent deduplication', async () => {
  const srv = await startTestServer();
  try {
    const sarif = {
      version: '2.1.0',
      runs: [{
        tool: {
          driver: {
            name: 'CodeQL',
            rules: [{
              id: 'js/sql-injection',
              shortDescription: { text: 'Database query built from user-controlled sources' },
              properties: { 'security-severity': '9.1', tags: ['security', 'CWE-89', 'CVE-2026-10001'] }
            }]
          }
        },
        results: [{
          ruleId: 'js/sql-injection',
          level: 'error',
          message: { text: 'Unsanitized merchantId flows into raw SQL statement' },
          locations: [{ physicalLocation: { artifactLocation: { uri: 'src/db/settlements.js' }, region: { startLine: 52 } } }]
        }]
      }]
    };

    const first = await srv.sec.ingestSarif('ast_analytics_worker', sarif, 'eng_ci_sast');
    assert.equal(first.summary.createdCount, 1);
    assert.equal(first.summary.deduplicatedCount, 0);
    assert.equal(first.summary.created[0].cweId, 'CWE-89');
    assert.equal(first.summary.created[0].cveId, 'CVE-2026-10001');
    assert.equal(first.summary.created[0].effectiveSeverity, 'critical');

    // Second identical SARIF run deduplicates instead of creating duplicate noise
    const second = await srv.sec.ingestSarif('ast_analytics_worker', sarif, 'eng_ci_sast');
    assert.equal(second.summary.createdCount, 0);
    assert.equal(second.summary.deduplicatedCount, 1);
    assert.equal(second.summary.deduplicated[0].occurrenceCount, 2);
  } finally {
    await srv.close();
  }
});

test('07. SARIF regression auto-reopens verified_fixed finding with regressionCount increment', async () => {
  const srv = await startTestServer();
  try {
    const sarif = {
      version: '2.1.0',
      runs: [{
        tool: { driver: { name: 'Semgrep', rules: [{ id: 'js.xss.sink', properties: { 'security-severity': '7.4', tags: ['CWE-79'] } }] } },
        results: [{
          ruleId: 'js.xss.sink',
          level: 'error',
          message: { text: 'innerHTML assignment with untrusted template' },
          locations: [{ physicalLocation: { artifactLocation: { uri: 'src/ui/invoice.js' }, region: { startLine: 18 } } }]
        }]
      }]
    };
    const r1 = await srv.sec.ingestSarif('ast_web_portal', sarif);
    const fId = r1.summary.created[0].id;
    await srv.dev.submitFix(fId, { fixedBy: 'chloe.web@acme.dev', commitSha: 'abc111', fixNotes: 'Switched to textContent' });
    await srv.sec.verifyRetest(fId, { verifierEmail: 'appsec@acme.dev', outcome: 'pass', notes: 'Verified clean' });

    const r2 = await srv.sec.ingestSarif('ast_web_portal', sarif);
    assert.equal(r2.summary.reopenedRegressionCount, 1);
    assert.equal(r2.summary.reopenedRegressions[0].status, 'open');
    assert.equal(r2.summary.reopenedRegressions[0].regressionCount, 1);
  } finally {
    await srv.close();
  }
});

test('08. Finding creation with inline AES-256-GCM PoC & direct verified_fixed bypass blocked', async () => {
  const srv = await startTestServer();
  try {
    const { finding } = await srv.sec.createFinding({
      assetId: 'ast_analytics_worker',
      title: 'Command Injection in CSV Export Filename',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
      cweId: 'CWE-78',
      pocPayload: 'filename=report;id>/tmp/pwn'
    });
    assert.equal(finding.vaultItemIds.length, 1);
    assert.equal(finding.cvssScore, 8.8);

    // Attempting to bypass dual-control retest via PATCH /triage -> verified_fixed MUST fail with 409
    await assert.rejects(
      () => srv.sec.triageFinding(finding.id, { status: 'verified_fixed' }),
      { statusCode: 409, code: 'RETEST_VERIFICATION_REQUIRED' }
    );
  } finally {
    await srv.close();
  }
});

test('09. Strict SOC2 CC7.1 Segregation of Duties: fixer cannot self-verify retest (409)', async () => {
  const srv = await startTestServer();
  try {
    await assert.rejects(
      () => srv.sec.verifyRetest('fnd_seed_ssrf', {
        verifierEmail: 'liam.iam@acme.dev', // same as fixedBy!
        outcome: 'pass',
        notes: 'Self-rubber-stamp attempt'
      }),
      { statusCode: 409, code: 'SELF_VERIFICATION_FORBIDDEN' }
    );
  } finally {
    await srv.close();
  }
});

test('10. Independent retest FAIL transitions to retest_failed and increments retestFailCount', async () => {
  const srv = await startTestServer();
  try {
    const res = await srv.sec.verifyRetest('fnd_seed_ssrf', {
      verifierEmail: 'appsec@acme.dev',
      outcome: 'fail',
      notes: 'Hex-encoded ::ffff:a9fe:a9fe still bypassed check'
    });
    assert.equal(res.finding.status, 'retest_failed');
    assert.equal(res.finding.retestFailCount, 1);
    assert.equal(res.certificate, null);
  } finally {
    await srv.close();
  }
});

test('11. Independent retest PASS mints native Ed25519 VFRR1 cert + offline JWKS verification + tamper rejection', async () => {
  const srv = await startTestServer();
  try {
    const res = await srv.ptr.verifyRetest('fnd_seed_ssrf', {
      verifierEmail: 'elena@redpeak.sec',
      outcome: 'pass',
      notes: 'Confirmed dotted and hex IPv6-mapped metadata addresses blocked'
    });
    assert.equal(res.finding.status, 'verified_fixed');
    assert.equal(res.certificate.typ, 'VFRR1');

    const jwks = await srv.admin.getJwks();
    const verified = verifyRetestCertificateOffline(res.certificate.certificate, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.refCode, 'VF-1002');
    assert.equal(verified.payload.verifiedBy, 'elena@redpeak.sec');

    // Tampering a single character invalidates the Ed25519 signature
    const parts = res.certificate.certificate.split('.');
    const tamperedPayload = Buffer.from(JSON.stringify({ ...verified.payload, slaMet: false })).toString('base64url');
    const tampered = `${parts[0]}.${tamperedPayload}.${parts[2]}`;
    assert.equal(verifyRetestCertificateOffline(tampered, jwks).valid, false);
  } finally {
    await srv.close();
  }
});

test('12. Risk Acceptance duration policy cap & CISA KEV explicit override guard', async () => {
  const srv = await startTestServer();
  try {
    // Critical max waiver duration is 30d -> 90d must fail
    await assert.rejects(
      () => srv.dev.requestRiskAcceptance({
        findingId: 'fnd_seed_kev',
        durationDays: 90,
        requesterEmail: 'maya.payments@acme.dev',
        justification: 'Wait for next quarter',
        compensatingControls: 'WAF rule',
        kevOverrideConfirmed: true
      }),
      { statusCode: 400, code: 'WAIVER_DURATION_EXCEEDS_POLICY' }
    );

    // CISA KEV without explicit kevOverrideConfirmed=true must fail with 409
    await assert.rejects(
      () => srv.dev.requestRiskAcceptance({
        findingId: 'fnd_seed_kev',
        durationDays: 14,
        requesterEmail: 'maya.payments@acme.dev',
        justification: 'Short bridge during canary deploy',
        compensatingControls: 'WAF virtual patch + XML parser isolated',
        kevOverrideConfirmed: false
      }),
      { statusCode: 409, code: 'KEV_OVERRIDE_CONFIRMATION_REQUIRED' }
    );
  } finally {
    await srv.close();
  }
});

test('13. Dual-Control Risk Acceptance: requester cannot self-approve (409) & approver mints VFRA1 cert', async () => {
  const srv = await startTestServer();
  try {
    const { waiver } = await srv.dev.requestRiskAcceptance({
      findingId: 'fnd_seed_xss_breach',
      durationDays: 30,
      requesterEmail: 'chloe.web@acme.dev',
      justification: 'Legacy invoice editor replacement shipping in 2 weeks',
      compensatingControls: 'Strict CSP + DOMPurify edge filter'
    });
    assert.equal(waiver.status, 'pending_approval');

    await assert.rejects(
      () => srv.admin.decideRiskAcceptance(waiver.id, {
        decision: 'approve',
        approverEmail: 'chloe.web@acme.dev'
      }),
      { statusCode: 409, code: 'SELF_APPROVAL_FORBIDDEN' }
    );

    const approved = await srv.admin.decideRiskAcceptance(waiver.id, {
      decision: 'approve',
      approverEmail: 'ciso@acme.dev',
      notes: 'Verified WAF and CSP compensating controls'
    });
    assert.equal(approved.waiver.status, 'approved');
    assert.equal(approved.finding.status, 'risk_accepted');
    assert.equal(approved.certificate.typ, 'VFRA1');

    const jwks = await srv.admin.getJwks();
    const check = verifyRiskAcceptanceCertificateOffline(approved.certificate.certificate, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.approverEmail, 'ciso@acme.dev');
  } finally {
    await srv.close();
  }
});

test('14. Zero-downtime Ed25519 JWKS rotation preserves old VFRR1 & signs new VFPS1 with rotated key', async () => {
  const srv = await startTestServer();
  try {
    const oldCert = srv.state.findings.find((f) => f.id === 'fnd_seed_idor').retestCertificate.certificate;
    const rotated = await srv.admin.rotateSigningKey();
    assert.equal(rotated.totalKeys, 2);

    const postureCert = await srv.admin.issuePostureCertificate();
    assert.equal(postureCert.record.kid, rotated.activeSigningKid);

    const jwks = await srv.admin.getJwks();
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyRetestCertificateOffline(oldCert, jwks).valid, true);
    assert.equal(verifyPostureCertificateOffline(postureCert.record.certificate, jwks).valid, true);
  } finally {
    await srv.close();
  }
});

test('15. AES-256-GCM AAD-bound PoC Vault decrypt, AAD tamper rejection & zero-downtime KEK rotation', async () => {
  const srv = await startTestServer();
  try {
    const { item: before } = await srv.admin.decryptVaultItem('poc_seed_ssrf_01');
    assert.ok(before.plaintext.includes('169.254.169.254'));
    const oldKid = before.kid;

    // AAD mismatch must throw auth-tag failure
    const rawItem = srv.state.pocVault.find((v) => v.id === 'poc_seed_ssrf_01');
    assert.throws(() => decryptVaultBlob(rawItem.envelope, srv.state.vaultKeys, 'wrong:aad:context'));

    // Rotate KEK and verify all items are re-wrapped and still decrypt identically
    const rot = await srv.admin.rotateVaultKey();
    assert.notEqual(rot.activeVaultKid, oldKid);
    assert.ok(rot.rewrappedCount >= 1);

    const { item: after } = await srv.admin.decryptVaultItem('poc_seed_ssrf_01');
    assert.equal(after.kid, rot.activeVaultKid);
    assert.equal(after.plaintext, before.plaintext);
  } finally {
    await srv.close();
  }
});

test('16. Zero-Leakage PIN-Gated External Pentester Portal: wrong PIN denied, internalNotes stripped, out-of-scope asset blocked', async () => {
  const srv = await startTestServer();
  try {
    const link = await srv.sec.issuePortalLink('eng_q4_redpeak', {
      pentesterEmail: 'elena@redpeak.sec',
      pin: '774411'
    });

    // Wrong PIN -> 401
    const badPinRes = await fetch(`${srv.baseUrl}/api/portal/engagement`, {
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '000000' }
    });
    assert.equal(badPinRes.status, 401);

    // Valid PIN -> returns scoped findings with ZERO internalNotes leakage
    const okRes = await fetch(`${srv.baseUrl}/api/portal/engagement`, {
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '774411' }
    });
    assert.equal(okRes.status, 200);
    const data = await okRes.json();
    assert.equal(data.engagement.id, 'eng_q4_redpeak');
    const ssrf = data.findings.find((f) => f.id === 'fnd_seed_ssrf');
    assert.ok(ssrf);
    assert.equal(ssrf.internalNotes, undefined);
    assert.equal(JSON.stringify(data).includes('CONFIDENTIAL INTERNAL NOTE'), false);

    // Out-of-scope asset submission (ast_analytics_worker is NOT in eng_q4_redpeak scope) -> 403
    const outScopeRes = await fetch(`${srv.baseUrl}/api/portal/findings`, {
      method: 'POST',
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '774411', 'Content-Type': 'application/json' },
      body: JSON.stringify({ assetId: 'ast_analytics_worker', title: 'Out of scope probe' })
    });
    assert.equal(outScopeRes.status, 403);
  } finally {
    await srv.close();
  }
});

test('17. External Pentester Portal finding creation, independent retest PASS (VFRR1) & instant JTI revocation', async () => {
  const srv = await startTestServer();
  try {
    const link = await srv.sec.issuePortalLink('eng_q4_redpeak', {
      pentesterEmail: 'elena@redpeak.sec',
      pin: '551199'
    });

    const createRes = await fetch(`${srv.baseUrl}/api/portal/findings`, {
      method: 'POST',
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '551199', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        assetId: 'ast_web_portal',
        title: 'JWT Algorithm Confusion in Session Refresh',
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
        cweId: 'CWE-347',
        pocPayload: 'alg: none token proof'
      })
    });
    assert.equal(createRes.status, 201);

    const retRes = await fetch(`${srv.baseUrl}/api/portal/findings/fnd_seed_ssrf/retest`, {
      method: 'POST',
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '551199', 'Content-Type': 'application/json' },
      body: JSON.stringify({ outcome: 'pass', notes: 'Verified via external pentester portal' })
    });
    assert.equal(retRes.status, 200);
    const retData = await retRes.json();
    assert.equal(retData.certificate.typ, 'VFRR1');

    // Instant JTI Revocation immediately invalidates the portal token
    await srv.sec.revokePortalLink(link.jti);
    const afterRevoke = await fetch(`${srv.baseUrl}/api/portal/engagement`, {
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '551199' }
    });
    assert.equal(afterRevoke.status, 401);
  } finally {
    await srv.close();
  }
});

test('18. Governance SLA Sweep auto-expires past-due waivers & enforces 24h idempotent cooldown', async () => {
  const srv = await startTestServer();
  try {
    // First sweep at current time emits SLA breach / KEV alerts
    const s1 = await srv.sec.runGovernanceSweep({});
    assert.ok(s1.sweep.alertsEmitted >= 2);

    // Immediate second sweep without force emits 0 duplicate alerts (24h cooldown)
    const s2 = await srv.sec.runGovernanceSweep({});
    assert.equal(s2.sweep.alertsEmitted, 0);

    // Future sweep past wvr_seed_1005 expiry auto-expires waiver and reopens fnd_seed_waived
    const futureIso = new Date(Date.now() + 60 * 86400000).toISOString();
    const s3 = await srv.sec.runGovernanceSweep({ nowIso: futureIso });
    assert.equal(s3.sweep.expiredWaiversReopenedCount, 1);
    assert.ok(s3.sweep.expiredWaiverReopened.includes('fnd_seed_waived'));
    const reopened = (await srv.sec.getFinding('fnd_seed_waived')).finding;
    assert.equal(reopened.status, 'open');
  } finally {
    await srv.close();
  }
});

test('19. Asset CI/CD Security Release Gate (blocked on KEV/SLA breach vs passing clean asset)', async () => {
  const srv = await startTestServer();
  try {
    const blocked = await srv.sec.getAssetSecurityGate('ast_payment_core');
    assert.equal(blocked.gate.passed, false);
    assert.ok(blocked.gate.kevCount >= 1);
    assert.ok(blocked.gate.blockers.some((b) => b.startsWith('OPEN_CISA_KEV')));

    const clean = await srv.sec.createAsset({
      name: 'Clean Edge Proxy',
      exposure: 'internet_facing',
      tier: 'tier_1_critical',
      ownerTeam: 'edge'
    });
    assert.equal(clean.gate.passed, true);
    assert.equal(clean.gate.score, 100);
  } finally {
    await srv.close();
  }
});

test('20. SSRF Guard blocks metadata endpoints, private IPv4, link-local IPv6, IPv4-mapped IPv6 & embedded creds', () => {
  const blockedUrls = [
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://10.0.0.5/hook',
    'http://192.168.1.10/hook',
    'http://172.16.5.2/hook',
    'http://[::1]/hook',
    'http://[fe80::1]/hook',
    'http://[::ffff:169.254.169.254]/hook',
    'http://[::ffff:a9fe:a9fe]/hook',
    'https://user:pass@hooks.example.com/vulnforge',
    'file:///etc/passwd'
  ];
  for (const u of blockedUrls) {
    assert.throws(() => assertSafeWebhookUrl(u), /SSRF_BLOCKED/, `Expected SSRF block for ${u}`);
  }
  assert.equal(assertSafeWebhookUrl('https://hooks.example.com/vulnforge'), 'https://hooks.example.com/vulnforge');
});

test('21. Live HMAC-SHA256 Webhook delivery, dual-secret rotation, timing-safe verify & 1-click replay', async () => {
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
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkPort = sink.address().port;

  const srv = await startTestServer();
  try {
    const created = await srv.admin._request('POST', '/api/webhooks', {
      body: { name: 'Local Sink', url: `http://127.0.0.1:${sinkPort}/events`, events: ['*'] }
    });
    const rot = await srv.admin._request('POST', `/api/webhooks/${created.webhook.id}/rotate-secret`, { body: {} });

    await srv.sec.createFinding({
      assetId: 'ast_analytics_worker',
      title: 'Trigger Webhook Event Finding',
      severity: 'medium'
    });
    assert.equal(received.length, 1);

    // Verify with BOTH primary and secondary rotated secrets
    const checkPrimary = verifyWebhookSignature(received[0].rawBody, received[0].headers, created.secret);
    assert.equal(checkPrimary.valid, true);
    assert.equal(checkPrimary.matched, 'primary');

    const checkSecondary = verifyWebhookSignature(received[0].rawBody, received[0].headers, rot.secondarySecret);
    assert.equal(checkSecondary.valid, true);
    assert.equal(checkSecondary.matched, 'secondary');

    // 1-Click Replay
    const list = await srv.admin._request('GET', '/api/webhooks');
    const delId = list.deliveries[0].id;
    const replayed = await srv.admin._request('POST', `/api/webhooks/deliveries/${delId}/replay`, { body: {} });
    assert.equal(replayed.delivery.ok, true);
    assert.equal(received.length, 2);
  } finally {
    await srv.close();
    await new Promise((r) => sink.close(r));
  }
});

test('22. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & formula-injection neutralization across all 5 CSV exports + SDK BOM preservation', async () => {
  const srv = await startTestServer();
  try {
    await srv.sec.createFinding({
      assetId: 'ast_analytics_worker',
      title: '=HYPERLINK("http://evil.test","Click")',
      severity: 'low'
    });

    // Raw HTTP wire bytes check
    const rawRes = await fetch(`${srv.baseUrl}/api/exports/findings.csv`, {
      headers: { 'X-API-Key': srv.keys.admin }
    });
    const buf = Buffer.from(await rawRes.arrayBuffer());
    assert.deepEqual([...buf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
    const text = buf.toString('utf8');
    assert.ok(text.includes(`"'=HYPERLINK(`));

    // SDK BOM preservation check across all 5 export kinds
    for (const kind of ['findings', 'assets', 'waivers', 'retests', 'audit']) {
      const csv = await srv.obs.exportCsv(kind);
      assert.equal(csv.charCodeAt(0), 0xfeff, `Missing UTF-8 BOM in SDK exportCsv(${kind})`);
    }
  } finally {
    await srv.close();
  }
});

test('23. XSS-Safe Printable A4 SOC2 CC7.1 Evidence Pack HTML & Prometheus /metrics exposition', async () => {
  const srv = await startTestServer();
  try {
    await srv.sec.createFinding({
      assetId: 'ast_web_portal',
      title: '<script>alert("xss")</script> Reflected Header',
      severity: 'medium'
    });
    const html = await srv.obs.exportEvidencePackHtml();
    assert.ok(html.includes('SOC2 CC7.1'));
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
    assert.equal(html.includes('<script>alert("xss")</script>'), false);

    const metricsRes = await fetch(`${srv.baseUrl}/metrics`, { headers: { 'X-API-Key': srv.keys.obs || srv.keys.observer } });
    assert.equal(metricsRes.status, 200);
    const metricsText = await metricsRes.text();
    assert.ok(metricsText.includes('vulnforge_posture_score'));
    assert.ok(metricsText.includes('vulnforge_kev_open_total'));
  } finally {
    await srv.close();
  }
});

test('24. Forensic Compliance Bundle JSON completeness & zero secret/private-key/vault-key/PIN-hash leakage', async () => {
  const srv = await startTestServer();
  try {
    await srv.sec.issuePortalLink('eng_q4_redpeak', { pentesterEmail: 'elena@redpeak.sec', pin: '123456' });
    const bundle = await srv.obs.exportForensicBundle();
    assert.equal(bundle.schema, 'vulnforge.forensic-bundle.v1');
    assert.equal(bundle.auditVerification.valid, true);
    const serialized = JSON.stringify(bundle);
    assert.equal(serialized.includes('BEGIN PRIVATE KEY'), false);
    assert.equal(serialized.includes('keyHex'), false);
    assert.equal(serialized.includes('portalSecret'), false);
    assert.equal(serialized.includes('pinHash'), false);
    assert.equal(serialized.includes('bootstrapRawKeys'), false);
  } finally {
    await srv.close();
  }
});

test('25. Tamper-Evident SHA-256 Audit Chain verification & mutation tamper detection', async () => {
  const srv = await startTestServer();
  try {
    await srv.sec.createAsset({ name: 'Audit Check Asset' });
    const ok = await srv.obs.verifyAuditChain();
    assert.equal(ok.valid, true);
    assert.ok(ok.checked >= 2);

    // Mutate an historical entry in memory and verify tamper detection triggers
    srv.state.auditLog[0].details.tampered = true;
    const bad = verifyAuditChain(srv.state.auditLog);
    assert.equal(bad.valid, false);
    assert.equal(bad.reason, 'Entry hash tamper detected');
  } finally {
    await srv.close();
  }
});

test('26. Prototype-pollution defense strips __proto__, constructor & prototype keys', async () => {
  const srv = await startTestServer();
  try {
    const rawJson = '{"name":"Safe Asset","__proto__":{"polluted":true},"constructor":{"prototype":{"pwn":true}}}';
    const res = await fetch(`${srv.baseUrl}/api/assets`, {
      method: 'POST',
      headers: { 'X-API-Key': srv.keys.admin, 'Content-Type': 'application/json' },
      body: rawJson
    });
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).pwn, undefined);
  } finally {
    await srv.close();
  }
});

test('27. Atomic JSON disk persistence reload preserves state, JWKS, vault keys & intact audit chain', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulnforge-persist-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const srv1 = await startTestServer({ dataFile });
  let createdAssetId;
  let adminKey;
  try {
    adminKey = srv1.keys.admin;
    const { asset } = await srv1.admin.createAsset({ name: 'Persisted Ledger Service' });
    createdAssetId = asset.id;
  } finally {
    await srv1.close();
  }

  const srv2 = await startTestServer({ dataFile });
  try {
    const client2 = new VulnForgeClient({ baseUrl: srv2.baseUrl, apiKey: adminKey });
    const { assets } = await client2.listAssets();
    assert.ok(assets.some((a) => a.id === createdAssetId));
    const audit = await client2.verifyAuditChain();
    assert.equal(audit.valid, true);
  } finally {
    await srv2.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('28. Live Server-Sent Events (/api/stream) connection & real-time audit broadcast', async () => {
  const srv = await startTestServer();
  try {
    const controller = new AbortController();
    const res = await fetch(`${srv.baseUrl}/api/stream?apiKey=${encodeURIComponent(srv.keys.admin)}`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    const firstChunk = await reader.read();
    let buffer = decoder.decode(firstChunk.value || new Uint8Array());
    assert.ok(buffer.includes('event: connected'));

    await srv.admin.createAsset({ name: 'SSE Trigger Service' });
    const secondChunk = await reader.read();
    buffer += decoder.decode(secondChunk.value || new Uint8Array());
    assert.ok(buffer.includes('event: audit'));
    assert.ok(buffer.includes('ASSET_CREATED'));

    controller.abort();
  } finally {
    await srv.close();
  }
});

test('29. Official SDK middlewares & Async CLI (health, security-gate exit 0/2, verify-cert, ingest-sarif, audit-verify)', async () => {
  const srv = await startTestServer();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulnforge-cli-'));
  try {
    // 1. SDK requireAssetSecurityGate middleware (blocked 503 vs pass)
    const gateMw = requireAssetSecurityGate(srv.sec, { assetId: 'ast_payment_core' });
    let capturedStatus = 200;
    let capturedBody = null;
    await gateMw({}, {
      status(code) { capturedStatus = code; return this; },
      json(body) { capturedBody = body; }
    }, () => { capturedStatus = 200; });
    assert.equal(capturedStatus, 503);
    assert.equal(capturedBody.error, 'VULN_SECURITY_GATE_BLOCKED');

    // 2. SDK vulnForgeWebhookMiddleware (invalid 401)
    const whMw = vulnForgeWebhookMiddleware({ secret: 'top-secret' });
    let whStatus = 200;
    whMw({ headers: {}, rawBody: '{}' }, {
      status(c) { whStatus = c; return this; },
      json() {}
    }, () => {});
    assert.equal(whStatus, 401);

    // 3. Official Async CLI commands
    const cliPath = path.join(PRODUCT_ROOT, 'bin', 'vulnforge.js');

    const healthOut = await execFileAsync(process.execPath, [cliPath, 'health', '--url', srv.baseUrl]);
    assert.equal(JSON.parse(healthOut.stdout).ok, true);

    const auditOut = await execFileAsync(process.execPath, [cliPath, 'audit-verify', '--url', srv.baseUrl, '--key', srv.keys.admin]);
    assert.equal(JSON.parse(auditOut.stdout).valid, true);

    // security-gate on ast_payment_core MUST exit with code 2 (blocked)
    await assert.rejects(
      () => execFileAsync(process.execPath, [cliPath, 'security-gate', '--asset', 'ast_payment_core', '--url', srv.baseUrl, '--key', srv.keys.admin]),
      (err) => err.code === 2
    );

    // security-gate on a clean asset exits 0
    const { asset: cleanAsset } = await srv.admin.createAsset({ name: 'CLI Clean Gate Asset' });
    const cleanOut = await execFileAsync(process.execPath, [cliPath, 'security-gate', '--asset', cleanAsset.id, '--url', srv.baseUrl, '--key', srv.keys.admin]);
    assert.equal(JSON.parse(cleanOut.stdout).passed, true);

    // verify-cert CLI against seed VFRR1 cert
    const seedCert = srv.state.findings.find((f) => f.id === 'fnd_seed_idor').retestCertificate.certificate;
    const certOut = await execFileAsync(process.execPath, [cliPath, 'verify-cert', '--cert', seedCert, '--typ', 'VFRR1', '--url', srv.baseUrl]);
    assert.equal(JSON.parse(certOut.stdout).valid, true);

    // ingest-sarif CLI from file
    const sarifFile = path.join(tmpDir, 'scan.sarif');
    fs.writeFileSync(sarifFile, JSON.stringify({
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'CLI-Scanner', rules: [] } }, results: [{ ruleId: 'R1', level: 'warning', message: { text: 'CLI SARIF test' } }] }]
    }), 'utf8');
    const ingestOut = await execFileAsync(process.execPath, [cliPath, 'ingest-sarif', '--asset', cleanAsset.id, '--file', sarifFile, '--url', srv.baseUrl, '--key', srv.keys.admin]);
    assert.equal(JSON.parse(ingestOut.stdout).summary.createdCount, 1);
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('30. Static UI integrity: strict CSP headers, zero inline handlers/styles, Shadow-DOM widget & 100% UI-to-API route parity', async () => {
  const srv = await startTestServer();
  try {
    // 1. Strict CSP header on Studio & Portal HTML
    for (const p of ['/', '/portal']) {
      const res = await fetch(`${srv.baseUrl}${p}`);
      assert.equal(res.status, 200);
      const csp = res.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("script-src 'self'"), `Missing strict script-src CSP on ${p}`);
      assert.ok(csp.includes("style-src 'self'"), `Missing strict style-src CSP on ${p}`);
      const html = await res.text();
      assert.equal(/\bon[a-z]+\s*=/i.test(html), false, `Inline event handler detected in ${p}`);
      assert.equal(/\bstyle\s*=/i.test(html), false, `Inline style attribute detected in ${p}`);
    }

    // 2. Embeddable 1-line Shadow-DOM widget
    const wRes = await fetch(`${srv.baseUrl}/widget/acme-fintech.js`);
    assert.equal(wRes.status, 200);
    const wCode = await wRes.text();
    assert.ok(wCode.includes('attachShadow'));
    assert.ok(wCode.includes('/api/public/posture'));

    // 3. Static 100% UI-to-API route parity verification
    const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'].map((f) => fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8')).join('\n');
    const uiApiPaths = new Set();
    const regex = /['"`](\/api\/[a-z0-9\-/:${}()._]+)['"`]/gi;
    let m;
    while ((m = regex.exec(uiFiles)) !== null) {
      const normalized = m[1].split('?')[0].replace(/\$\{[^}]+\}/g, ':param');
      uiApiPaths.add(normalized);
    }
    assert.ok(uiApiPaths.size >= 18, `Expected >= 18 distinct UI API paths, found ${uiApiPaths.size}`);
    for (const route of uiApiPaths) {
      if (route.includes(':param')) {
        const prefix = route.split('/:param')[0];
        const escapedPrefix = prefix.replace(/\//g, '\\/');
        assert.ok(
          serverSrc.includes(prefix) || serverSrc.includes(escapedPrefix),
          `UI parameterized route "${route}" missing matching handler in src/server.js`
        );
      } else {
        assert.ok(
          serverSrc.includes(`'${route}'`) || serverSrc.includes(`"${route}"`),
          `UI route "${route}" missing matching handler in src/server.js`
        );
      }
    }
  } finally {
    await srv.close();
  }
});
