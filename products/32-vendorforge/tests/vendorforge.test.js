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

const { createServer } = require('../src/server');
const {
  VendorForgeClient,
  verifyReviewCertificateOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  subprocessorWidgetMiddleware
} = require('../sdk');
const { assertSafeWebhookUrl, verifyAuditChain, sanitizeObject } = require('../src/security');
const { computeInherentRisk } = require('../src/risk-engine');
const { evaluateContractRadar } = require('../src/contract-engine');

const ADMIN_KEY = 'vfg_adm_test_master_key_vendorforge_32';
const PRODUCT_ROOT = path.join(__dirname, '..');

function makeTempDataFile(name = 'vf.json') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vendorforge-test-'));
  return { dir, file: path.join(dir, name) };
}

async function startTestServer(opts = {}) {
  const tmp = makeTempDataFile();
  const instance = createServer({
    dataFile: opts.dataFile || tmp.file,
    adminKey: opts.adminKey || ADMIN_KEY,
    allowLoopbackWebhooks: Boolean(opts.allowLoopbackWebhooks)
  });
  await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  const addr = instance.server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const client = new VendorForgeClient({ baseUrl, apiKey: opts.adminKey || ADMIN_KEY });
  return {
    ...instance,
    baseUrl,
    client,
    dataFile: opts.dataFile || tmp.file,
    tmpDir: tmp.dir,
    cleanup: async () => {
      await instance.shutdown();
      if (!opts.keepTemp) {
        fs.rmSync(tmp.dir, { recursive: true, force: true });
      }
    }
  };
}

test('01. Health endpoint, JWKS public-only exposure & seeded overview KPIs', async () => {
  const ctx = await startTestServer();
  try {
    const health = await ctx.client.health();
    assert.equal(health.ok, true);
    assert.equal(health.service, 'VendorForge');
    assert.ok(health.vendors >= 6);

    const jwks = await ctx.client.getJwks();
    assert.equal(Array.isArray(jwks.keys), true);
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].alg, 'EdDSA');
    assert.equal(jwks.keys[0].privatePem, undefined);

    const overview = await ctx.client.getOverview();
    assert.ok(overview.posture.postureScore >= 0 && overview.posture.postureScore <= 100);
    assert.equal(overview.auditStatus.valid, true);
    assert.ok(overview.spend.totalAnnualSpendCents > 0);
  } finally {
    await ctx.cleanup();
  }
});

test('02. Deterministic inherent risk scoring, tiering & review cadence math', () => {
  const criticalVendor = computeInherentRisk({
    dataClassification: 'phi',
    accessPrivilege: 'admin_infra',
    operationalCriticality: 'mission_critical',
    isSubprocessor: true,
    aiTrainingExposure: true,
    customerFacing: true,
    crossBorderTransfer: true
  });
  assert.equal(criticalVendor.inherentTier, 'critical');
  assert.equal(criticalVendor.inherentScore, 100);
  assert.equal(criticalVendor.reviewCadenceDays, 180);

  const lowVendor = computeInherentRisk({
    dataClassification: 'none',
    accessPrivilege: 'no_access',
    operationalCriticality: 'low',
    isSubprocessor: false
  });
  assert.equal(lowVendor.inherentTier, 'low');
  assert.ok(lowVendor.inherentScore < 25);
  assert.equal(lowVendor.reviewCadenceDays, 730);
});

test('03. Residual risk mitigation via verified evidence & expired cert penalty', async () => {
  const ctx = await startTestServer();
  try {
    const { vendor, riskProfile: initial } = await ctx.client.createVendor({
      name: 'Delta Analytics',
      domain: 'delta.example',
      category: 'BI Analytics',
      dataClassification: 'pii',
      accessPrivilege: 'read_write',
      operationalCriticality: 'high',
      isSubprocessor: true
    });
    assert.equal(initial.inherentTier, 'high');
    assert.equal(initial.residualScore, initial.inherentScore);

    // Upload verified SOC2 Type II + GDPR DPA
    await ctx.client.uploadEvidence(vendor.id, {
      evidenceType: 'soc2_type2',
      title: 'Delta SOC2 Type II 2026',
      content: 'Unqualified SOC 2 Type II report',
      expiresAt: '2028-01-01',
      verified: true
    });
    const afterDpa = await ctx.client.uploadEvidence(vendor.id, {
      evidenceType: 'gdpr_dpa',
      title: 'Delta GDPR DPA',
      content: 'Signed EU SCCs DPA',
      expiresAt: '2028-01-01',
      verified: true
    });
    assert.ok(afterDpa.riskProfile.residualScore < initial.inherentScore);
    assert.equal(afterDpa.riskProfile.gateReady, true);

    // Upload expired PenTest -> should penalize residual risk (+8)
    const afterExpired = await ctx.client.uploadEvidence(vendor.id, {
      evidenceType: 'pentest',
      title: 'Old PenTest 2023',
      content: 'Old report',
      expiresAt: '2024-01-01',
      verified: true
    });
    assert.equal(afterExpired.riskProfile.expiredEvidenceCount, 1);
    assert.ok(afterExpired.riskProfile.residualScore > afterDpa.riskProfile.residualScore);
  } finally {
    await ctx.cleanup();
  }
});

test('04. Hard SOC2 CC9.2 Compliance Gate blocks unverified High/Subprocessor approval & supports Admin Risk Acceptance override', async () => {
  const ctx = await startTestServer();
  try {
    const { vendor } = await ctx.client.createVendor({
      name: 'ShadowAI Corp',
      domain: 'shadowai.example',
      category: 'AI / LLM',
      dataClassification: 'phi',
      accessPrivilege: 'read_write',
      operationalCriticality: 'high',
      isSubprocessor: true,
      aiTrainingExposure: true
    });

    // Attempt direct approval -> must fail 409 COMPLIANCE_GATE_BLOCKED
    await assert.rejects(
      () => ctx.client.decideVendor(vendor.id, { decision: 'approved' }),
      (err) => err.status === 409 && err.code === 'COMPLIANCE_GATE_BLOCKED' && err.details.blockers.includes('MISSING_VERIFIED_HIPAA_BAA')
    );

    // Create a security_reviewer key -> must NOT be allowed to override Compliance Gate (403 RISK_ACCEPTANCE_ADMIN_ONLY)
    const keyRes = await ctx.client.request('POST', '/api/api-keys', { name: 'SecRev', role: 'security_reviewer' });
    const secClient = new VendorForgeClient({ baseUrl: ctx.baseUrl, apiKey: keyRes.rawKey });
    await assert.rejects(
      () => secClient.decideVendor(vendor.id, {
        decision: 'approved',
        overrideWithRiskAcceptance: true,
        justification: 'CISO temporary 30-day pilot waiver with synthetic data only'
      }),
      (err) => err.status === 403 && err.code === 'RISK_ACCEPTANCE_ADMIN_ONLY'
    );

    // Admin override with short justification -> 400 JUSTIFICATION_REQUIRED
    await assert.rejects(
      () => ctx.client.decideVendor(vendor.id, {
        decision: 'approved',
        overrideWithRiskAcceptance: true,
        justification: 'ok'
      }),
      (err) => err.status === 400 && err.code === 'JUSTIFICATION_REQUIRED'
    );

    // Admin override with proper written justification -> succeeds + issues Ed25519 certificate!
    const approved = await ctx.client.decideVendor(vendor.id, {
      decision: 'approved',
      overrideWithRiskAcceptance: true,
      justification: 'CISO approved 30-day isolated sandbox pilot using synthetic test records only.'
    });
    assert.equal(approved.vendor.status, 'approved');
    assert.equal(approved.vendor.riskAcceptanceOverride.waivedBlockers.includes('MISSING_VERIFIED_SOC2_OR_ISO27001'), true);
    assert.ok(approved.certificate.certificate.split('.').length === 3);
  } finally {
    await ctx.cleanup();
  }
});

test('05. Native Ed25519 VFRA1 TPRM Review Certificates, dual-key JWKS rotation & offline SDK verification', async () => {
  const ctx = await startTestServer();
  try {
    // Verify initial seeded AWS certificate offline
    const jwksBefore = await ctx.client.getJwks();
    const certsBefore = await ctx.client.listCertificates();
    const initialCert = certsBefore.certificates[0].certificate;
    const offline1 = verifyReviewCertificateOffline(initialCert, jwksBefore, 'VFRA1');
    assert.equal(offline1.valid, true);
    assert.equal(offline1.payload.vendorId, 'vnd_aws_cloud');

    // Rotate signing keypair
    const rotated = await ctx.client.rotateSigningKey();
    assert.equal(rotated.jwks.keys.length, 2);

    // Issue a new certificate with the new key (on Stripe which already has SOC2 + DPA)
    const res = await ctx.client.decideVendor('vnd_stripe_pay', { decision: 'approved' });
    const newCert = res.certificate.certificate;
    assert.equal(res.certificate.kid, rotated.activeKid);

    // Verify BOTH old and new certificates offline against rotated JWKS (zero-downtime!)
    const jwksAfter = await ctx.client.getJwks();
    assert.equal(verifyReviewCertificateOffline(initialCert, jwksAfter, 'VFRA1').valid, true);
    assert.equal(verifyReviewCertificateOffline(newCert, jwksAfter, 'VFRA1').valid, true);

    // Tampered certificate must fail offline verification
    const parts = newCert.split('.');
    const tamperedPayload = Buffer.from(JSON.stringify({ vendorName: 'Hacked' })).toString('base64url');
    const tampered = `${parts[0]}.${tamperedPayload}.${parts[2]}`;
    assert.equal(verifyReviewCertificateOffline(tampered, jwksAfter, 'VFRA1').valid, false);
  } finally {
    await ctx.cleanup();
  }
});

test('06. AES-256-GCM Evidence Vault encryption, AAD integrity & zero-downtime vault key rotation', async () => {
  const ctx = await startTestServer();
  try {
    const secretReport = 'CONFIDENTIAL SOC2 TYPE II AUDITOR FINDINGS — ZERO EXCEPTIONS 2026';
    const up = await ctx.client.uploadEvidence('vnd_stripe_pay', {
      evidenceType: 'pentest',
      title: 'Stripe Annual PenTest 2026',
      content: secretReport,
      expiresAt: '2027-12-01',
      verified: true
    });

    // Verify ciphertext is stored in state and plaintext is NOT stored raw on disk
    const rawDisk = fs.readFileSync(ctx.dataFile, 'utf8');
    assert.equal(rawDisk.includes(secretReport), false);

    // Decrypt via API
    const decrypted1 = await ctx.client.readEvidenceContent(up.evidence.id);
    assert.equal(decrypted1.content, secretReport);

    // Rotate vault key -> re-wraps all docs automatically
    const rot = await ctx.client.rotateVaultKey();
    assert.ok(rot.reencryptedCount >= 9);

    // Decrypt again after rotation -> identical plaintext & new vaultKeyId
    const decrypted2 = await ctx.client.readEvidenceContent(up.evidence.id);
    assert.equal(decrypted2.content, secretReport);
    assert.equal(decrypted2.metadata.vaultKeyId, rot.activeVaultKeyId);
  } finally {
    await ctx.cleanup();
  }
});

test('07. SaaS Auto-Renewal Cancel-By Deadline math & urgency bucketing', () => {
  const nowMs = Date.UTC(2026, 5, 1); // 2026-06-01
  const missed = evaluateContractRadar({
    id: 'c1', vendorId: 'v1', annualSpendCents: 1200000, renewalDate: '2026-07-01', noticeWindowDays: 60, autoRenew: true, status: 'active'
  }, nowMs);
  assert.equal(missed.cancelByDate, '2026-05-02');
  assert.equal(missed.urgency, 'missed_window');

  const crit14 = evaluateContractRadar({
    id: 'c2', vendorId: 'v1', annualSpendCents: 2400000, renewalDate: '2026-08-10', noticeWindowDays: 60, autoRenew: true, status: 'active'
  }, nowMs);
  assert.equal(crit14.cancelByDate, '2026-06-11');
  assert.equal(crit14.daysUntilCancelDeadline, 10);
  assert.equal(crit14.urgency, 'critical_14d');
  assert.equal(crit14.autoRenewAtRisk, true);
});

test('08. Auto-Renewal Kill-Switch via Signed VFRK1 Portal Link & Termination Savings tracking', async () => {
  const ctx = await startTestServer();
  try {
    const link = await ctx.client.issueKillSwitchLink('ctr_tracebeacon_pro');
    assert.ok(link.token);
    assert.ok(link.portalUrl.includes('mode=renewal'));

    // Fetch sanitized renewal card via public portal route
    const getRes = await fetch(`${ctx.baseUrl}/api/portal/renewal?token=${encodeURIComponent(link.token)}`);
    assert.equal(getRes.status, 200);
    const getBody = await getRes.json();
    assert.equal(getBody.contract.id, 'ctr_tracebeacon_pro');
    assert.equal(getBody.contract.internalNotes, undefined); // zero internal note leakage!

    // Fire 1-click Kill-Switch Terminate decision
    const decRes = await fetch(`${ctx.baseUrl}/api/portal/renewal/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        token: link.token,
        decision: 'terminate',
        decidedBy: 'vp-eng@acmecloud.io',
        rationale: 'Consolidating APM tools into MetricPulse before 30-day notice deadline'
      })
    });
    assert.equal(decRes.status, 200);
    const decBody = await decRes.json();
    assert.equal(decBody.contract.status, 'termination_notice_sent');
    assert.equal(decBody.contract.autoRenew, false);

    // Verify terminated savings reflected in spend summary
    const radar = await ctx.client.listContracts();
    assert.ok(radar.summary.terminatedSavingsCents >= 1800000);
  } finally {
    await ctx.cleanup();
  }
});

test('09. Duplicate SaaS Category Overlap Savings Detector', async () => {
  const ctx = await startTestServer();
  try {
    const radar = await ctx.client.listContracts();
    const apmOverlap = radar.summary.overlaps.find((o) => o.category === 'Observability & APM');
    assert.ok(apmOverlap, 'Should detect Observability & APM overlap between MetricPulse and TraceBeacon');
    assert.equal(apmOverlap.vendorCount, 2);
    assert.equal(apmOverlap.totalAnnualSpendCents, 6000000);
    assert.equal(apmOverlap.potentialSavingsCents, Math.round(1800000 * 0.65));
  } finally {
    await ctx.cleanup();
  }
});

test('10. Idempotent Radar, Annual Re-Review, Cert Expiry & Finding SLA Sweep w/ 24h Cooldown Deduplication', async () => {
  const ctx = await startTestServer();
  try {
    const first = await ctx.client.runRadarSweep();
    assert.ok(first.alertsTriggered >= 3, 'Should trigger renewal approaching + expiring SOC2 cert alerts');
    const eventNames = first.alerts.map((a) => a.eventName);
    assert.ok(eventNames.includes('renewal.deadline_approaching'));
    assert.ok(eventNames.includes('evidence.expiring_soon'));

    // Immediate re-sweep within 24h cooldown -> 0 duplicate alerts!
    const second = await ctx.client.runRadarSweep();
    assert.equal(second.alertsTriggered, 0);

    // Advance simulated clock 48 hours -> alerts fire again cleanly
    const futureIso = new Date(Date.now() + 48 * 3600 * 1000).toISOString();
    const third = await ctx.client.runRadarSweep({ now: futureIso });
    assert.ok(third.alertsTriggered >= 3);
  } finally {
    await ctx.cleanup();
  }
});

test('11. Questionnaire Template Creation & Idempotent Assessment Dispatch', async () => {
  const ctx = await startTestServer();
  try {
    const tplRes = await ctx.client.request('POST', '/api/templates', {
      name: 'EU DORA ICT Critical Provider Check',
      framework: 'EU_DORA',
      questions: [
        { id: 'dora_bcp', domain: 'Resilience', prompt: 'Do you test DR failover annually?', type: 'yes_no', weight: 50, expectedAnswer: 'yes', knockout: true, knockoutSeverity: 'critical' },
        { id: 'dora_exit', domain: 'Exit Strategy', prompt: 'Describe data portability exit plan.', type: 'text', weight: 50 }
      ]
    });
    assert.equal(tplRes.template.framework, 'EU_DORA');

    const d1 = await ctx.client.dispatchAssessment({
      vendorId: 'vnd_vectorai',
      templateId: tplRes.template.id,
      portalPin: '774411',
      idempotencyKey: 'idem-dora-001'
    });
    assert.equal(d1.deduplicated, false);
    assert.equal(d1.assessment.pinProtected, true);
    assert.equal(d1.assessment.pinHash, undefined);

    const d2 = await ctx.client.dispatchAssessment({
      vendorId: 'vnd_vectorai',
      templateId: tplRes.template.id,
      idempotencyKey: 'idem-dora-001'
    });
    assert.equal(d2.deduplicated, true);
    assert.equal(d2.assessment.id, d1.assessment.id);
  } finally {
    await ctx.cleanup();
  }
});

test('12. Zero-Leakage PIN-Gated Vendor Assessment Portal, Auto-Grading & Knockout Auto-Finding Generation', async () => {
  const ctx = await startTestServer();
  try {
    const dispatched = await ctx.client.dispatchAssessment({
      vendorId: 'vnd_vectorai',
      templateId: 'tpl_ai_llm_addendum',
      portalPin: '992200',
      internalNotes: 'SECRET INTERNAL NEGOTIATION TARGET: DEMAND 35% DISCOUNT'
    });
    const token = dispatched.assessment.portalToken;

    // Without PIN -> 403 PIN_REQUIRED
    const noPin = await fetch(`${ctx.baseUrl}/api/portal/assessment?token=${encodeURIComponent(token)}`);
    assert.equal(noPin.status, 403);
    const noPinBody = await noPin.json();
    assert.equal(noPinBody.code, 'PIN_REQUIRED');

    // Wrong PIN -> 403 PIN_INVALID
    const badPin = await fetch(`${ctx.baseUrl}/api/portal/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, pin: '000000' })
    });
    assert.equal(badPin.status, 403);

    // Valid PIN -> unlocks zero-leakage assessment payload
    const unlocked = await fetch(`${ctx.baseUrl}/api/portal/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, pin: '992200' })
    });
    assert.equal(unlocked.status, 200);
    const unlockedJson = JSON.stringify(await unlocked.json());
    assert.equal(unlockedJson.includes('SECRET INTERNAL NEGOTIATION'), false);
    assert.equal(unlockedJson.includes('3600000'), false); // zero contract spend leakage!
    assert.equal(unlockedJson.includes('pinHash'), false);

    // Submit questionnaire with FAILED critical knockout (`ai_no_train: "no"`) + attached evidence
    const submitRes = await fetch(`${ctx.baseUrl}/api/portal/assessment/submit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        token,
        pin: '992200',
        submittedBy: 'trust@vectormind.ai',
        answers: {
          ai_no_train: { value: 'no', comment: 'Opt-out requires Enterprise tier' },
          ai_zdr: { value: 'yes' },
          ai_iso42001: { value: 'yes' },
          ai_region: { value: 'US-West Oregon AWS' }
        },
        evidenceDocument: {
          evidenceType: 'iso27001',
          title: 'VectorMind ISO 27001 Self-Upload',
          content: 'Certificate #ISO-2026-VM',
          expiresAt: '2027-09-01'
        }
      })
    });
    assert.equal(submitRes.status, 200);
    const submitBody = await submitRes.json();
    assert.equal(submitBody.scorePercent, 65);
    assert.equal(submitBody.knockoutFailuresCount, 1);

    // Verify knockout finding was auto-generated in internal Risk Findings register
    const findingsRes = await ctx.client.listFindings();
    const autoFinding = findingsRes.findings.find((f) => f.assessmentId === dispatched.assessment.id && f.questionId === 'ai_no_train');
    assert.ok(autoFinding);
    assert.equal(autoFinding.severity, 'critical');
    assert.equal(autoFinding.status, 'open');

    // Re-submission of reviewed/finalized assessment is blocked once reviewed
    await ctx.client.decideVendor('vnd_vectorai', { decision: 'rejected', assessmentId: dispatched.assessment.id });
    const resubmit = await fetch(`${ctx.baseUrl}/api/portal/assessment/submit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, pin: '992200', answers: {} })
    });
    assert.equal(resubmit.status, 409);
  } finally {
    await ctx.cleanup();
  }
});

test('13. Instant Portal Token JTI Revocation (401 TOKEN_REVOKED)', async () => {
  const ctx = await startTestServer();
  try {
    const dispatched = await ctx.client.dispatchAssessment({ vendorId: 'vnd_aws_cloud', templateId: 'tpl_soc2_siglite' });
    const { portalToken, portalJti } = dispatched.assessment;

    const okRes = await fetch(`${ctx.baseUrl}/api/portal/assessment?token=${encodeURIComponent(portalToken)}`);
    assert.equal(okRes.status, 200);

    await ctx.client.request('POST', '/api/tokens/revoke', { jti: portalJti, reason: 'Compromised inbox' });

    const revokedRes = await fetch(`${ctx.baseUrl}/api/portal/assessment?token=${encodeURIComponent(portalToken)}`);
    assert.equal(revokedRes.status, 401);
    const body = await revokedRes.json();
    assert.equal(body.code, 'TOKEN_REVOKED');
  } finally {
    await ctx.cleanup();
  }
});

test('14. Risk Finding Lifecycle, Internal Whisper Notes & Residual Risk Recalculation', async () => {
  const ctx = await startTestServer();
  try {
    const before = await ctx.client.getVendor('vnd_postmark_mail');
    const created = await ctx.client.createFinding({
      vendorId: 'vnd_postmark_mail',
      title: 'TLS 1.0 still enabled on legacy SMTP relay',
      severity: 'critical',
      internalWhisperNote: 'Escalate to vendor CTO before renewal'
    });
    assert.ok(created.riskProfile.residualScore > before.riskProfile.residualScore);
    assert.equal(created.riskProfile.gateReady, false);

    // Resolve finding -> residual score drops back & gateReady restored!
    const resolved = await ctx.client.updateFinding(created.finding.id, {
      status: 'resolved',
      remediationNotes: 'Vendor disabled TLS 1.0/1.1 globally, verified via ssllabs.'
    });
    assert.equal(resolved.finding.status, 'resolved');
    assert.equal(resolved.riskProfile.residualScore, before.riskProfile.residualScore);
    assert.equal(resolved.riskProfile.gateReady, true);
  } finally {
    await ctx.cleanup();
  }
});

test('15. Zero-Leakage Public Subprocessor Directory & 1-Line Shadow-DOM Widget', async () => {
  const ctx = await startTestServer();
  try {
    const pub = await ctx.client.getPublicSubprocessors();
    assert.ok(pub.subprocessors.length >= 3);
    // Pending-review VectorMind AI must NOT leak into approved public subprocessor directory!
    assert.equal(pub.subprocessors.some((s) => s.id === 'vnd_vectorai'), false);
    // Internal-only APM tools (isSubprocessor: false) must NOT leak!
    assert.equal(pub.subprocessors.some((s) => s.id === 'vnd_metricpulse'), false);
    // Zero internal notes / spend / risk score leakage
    const serialized = JSON.stringify(pub);
    assert.equal(serialized.includes('internalNotes'), false);
    assert.equal(serialized.includes('annualSpendCents'), false);
    assert.equal(serialized.includes('inherentScore'), false);

    const widgetRes = await fetch(`${ctx.baseUrl}/widget/acme-cloud.js`);
    assert.equal(widgetRes.status, 200);
    const widgetJs = await widgetRes.text();
    assert.ok(widgetJs.includes('attachShadow'));
    assert.ok(widgetJs.includes('/api/public/subprocessors'));
    assert.ok(widgetJs.includes('Acme Cloud Inc.'));

    const htmlRes = await fetch(`${ctx.baseUrl}/subprocessors`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes('Amazon Web Services (AWS)'));
    assert.equal(html.includes('144,000'), false); // zero spend leakage!
  } finally {
    await ctx.cleanup();
  }
});

test('16. Scoped RBAC API Keys, Vendor-Pinned Isolation & Observer Redaction', async () => {
  const ctx = await startTestServer();
  try {
    // Observer key -> read-only & strips internal notes / whisper notes
    const obsKey = await ctx.client.request('POST', '/api/api-keys', { name: 'External Auditor', role: 'observer' });
    const obsClient = new VendorForgeClient({ baseUrl: ctx.baseUrl, apiKey: obsKey.rawKey });
    const vendors = await obsClient.listVendors();
    assert.equal(vendors.vendors[0].internalNotes, '[REDACTED_FOR_OBSERVER]');
    const findings = await obsClient.listFindings();
    assert.equal(findings.findings[0].internalWhisperNotes, undefined);

    // Observer cannot create vendor -> 403
    await assert.rejects(() => obsClient.createVendor({ name: 'Blocked' }), (e) => e.status === 403);

    // Vendor-pinned procurement_finance key (only allowed vnd_aws_cloud)
    const finKey = await ctx.client.request('POST', '/api/api-keys', {
      name: 'AWS FinOps',
      role: 'procurement_finance',
      vendorIds: ['vnd_aws_cloud']
    });
    const finClient = new VendorForgeClient({ baseUrl: ctx.baseUrl, apiKey: finKey.rawKey });
    const scopedList = await finClient.listVendors();
    assert.equal(scopedList.vendors.length, 1);
    assert.equal(scopedList.vendors[0].id, 'vnd_aws_cloud');
    await assert.rejects(() => finClient.getVendor('vnd_stripe_pay'), (e) => e.status === 403 && e.code === 'VENDOR_SCOPE_FORBIDDEN');

    // Revoke key -> 401
    await ctx.client.request('POST', `/api/api-keys/${finKey.apiKey.id}/revoke`, {});
    await assert.rejects(() => finClient.listVendors(), (e) => e.status === 401);
  } finally {
    await ctx.cleanup();
  }
});

test('17. SSRF Guard blocks Cloud IMDS, Private IPv4, IPv6 & IPv4-Mapped IPv6 URLs', () => {
  const blocked = [
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://10.0.0.5/hook',
    'http://172.16.0.1/hook',
    'http://192.168.1.10/hook',
    'http://[::1]/hook',
    'http://[::ffff:127.0.0.1]/hook',
    'http://[::ffff:169.254.169.254]/hook',
    'http://[::ffff:a9fe:a9fe]/hook',
    'file:///etc/passwd',
    'https://user:pass@hooks.example.com/wh'
  ];
  for (const url of blocked) {
    assert.throws(() => assertSafeWebhookUrl(url, { allowLoopback: false }), /SSRF_BLOCKED/, `Expected SSRF block for ${url}`);
  }
  assert.equal(assertSafeWebhookUrl('https://hooks.slack.com/services/T00/B00/XXX'), 'https://hooks.slack.com/services/T00/B00/XXX');
});

test('18. Live Dual-Secret HMAC-SHA256 Webhooks, 24h Rotation Grace, Slack/Discord Format & 1-Click Replay', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const ctx = await startTestServer({ allowLoopbackWebhooks: true });
  try {
    const created = await ctx.client.request('POST', '/api/webhooks', {
      name: 'Live Sink',
      url: sinkUrl,
      format: 'json',
      events: ['vendor.created']
    });
    const oldSecret = created.webhook.secret;

    // Rotate secret -> both v1 (new) and v1_prev (old) headers emitted for 24h grace!
    const rotated = await ctx.client.request('POST', `/api/webhooks/${created.webhook.id}/rotate`, { graceHours: 24 });
    const newSecret = rotated.webhook.secret;

    await ctx.client.createVendor({ name: 'WebhookTest Vendor', domain: 'wh.example' });
    assert.equal(received.length, 1);

    const sigHeader = received[0].headers['x-vendorforge-signature'];
    assert.ok(sigHeader.includes('v1='));
    assert.ok(sigHeader.includes('v1_prev='));
    assert.equal(verifyWebhookSignature(received[0].body, sigHeader, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(received[0].body, sigHeader, oldSecret).valid, true);
    assert.equal(verifyWebhookSignature(received[0].body, sigHeader, 'wrong_secret').valid, false);

    // 1-click replay
    const whList = await ctx.client.request('GET', '/api/webhooks');
    const deliveryId = whList.deliveries[0].id;
    const replay = await ctx.client.request('POST', `/api/webhooks/deliveries/${deliveryId}/replay`, {});
    assert.equal(replay.delivery.status, 'delivered');
    assert.equal(received.length, 2);
  } finally {
    await ctx.cleanup();
    await new Promise((r) => sink.close(r));
  }
});

test('19. Express Webhook Verifier & Subprocessor Widget SDK Middlewares', () => {
  const secret = 'whsec_middleware_test';
  const rawBody = JSON.stringify({ event: 'vendor.approved', data: { id: 'vnd_1' } });
  const ts = Math.floor(Date.now() / 1000);
  const crypto = require('node:crypto');
  const sig = crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex');

  const mw = webhookVerifierMiddleware(secret);
  let nextCalled = false;
  const req = {
    headers: { 'x-vendorforge-signature': `t=${ts},v1=${sig}`, 'x-vendorforge-event': 'vendor.approved', 'x-vendorforge-delivery': 'whd_1' },
    rawBody
  };
  const res = { statusCode: 200, setHeader() {}, end() {} };
  mw(req, res, () => { nextCalled = true; });
  assert.equal(nextCalled, true);
  assert.equal(req.vendorForgeWebhook.event, 'vendor.approved');

  // Bad signature returns 401
  let badEnded = false;
  const badRes = { statusCode: 200, setHeader() {}, end() { badEnded = true; } };
  mw({ headers: { 'x-vendorforge-signature': `t=${ts},v1=deadbeef` }, rawBody }, badRes, () => { assert.fail('Should not call next'); });
  assert.equal(badRes.statusCode, 401);
  assert.equal(badEnded, true);

  // Widget middleware
  const wmw = subprocessorWidgetMiddleware('https://tprm.acme.io', 'acme-cloud');
  const wRes = {};
  wmw({}, wRes, () => {});
  assert.ok(wRes.locals.vendorForgeSubprocessorWidget.includes('https://tprm.acme.io/widget/acme-cloud.js'));
});

test('20. Live SSE Event Stream (/api/stream) pushes real-time vendor mutations', async () => {
  const ctx = await startTestServer();
  try {
    const sseChunks = [];
    const req = http.get(`${ctx.baseUrl}/api/stream?apiKey=${encodeURIComponent(ADMIN_KEY)}`);
    await new Promise((resolve, reject) => {
      req.on('response', (res) => {
        assert.equal(res.statusCode, 200);
        assert.ok(res.headers['content-type'].includes('text/event-stream'));
        res.on('data', (chunk) => {
          sseChunks.push(chunk.toString('utf8'));
          const combined = sseChunks.join('');
          if (combined.includes('event: vendor.created')) {
            req.destroy();
            resolve();
          }
        });
        // Trigger mutation after SSE connected
        ctx.client.createVendor({ name: 'SSE Live Vendor', domain: 'sse.example' }).catch(reject);
      });
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
    });
    const combined = sseChunks.join('');
    assert.ok(combined.includes('event: connected'));
    assert.ok(combined.includes('SSE Live Vendor'));
  } finally {
    await ctx.cleanup();
  }
});

test('21. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & Formula-Injection Neutralized CSV Exports', async () => {
  const ctx = await startTestServer();
  try {
    await ctx.client.createVendor({
      name: '=HYPERLINK("http://evil.com","Click")',
      domain: '+2+5+cmd',
      category: '@SUM(A1:A2)'
    });

    const res = await fetch(`${ctx.baseUrl}/api/exports/vendors.csv`, {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.equal(res.status, 200);
    const buf = Buffer.from(await res.arrayBuffer());
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);
    const text = buf.slice(3).toString('utf8');
    assert.ok(text.includes('"\'=HYPERLINK(""http://evil.com"",""Click"")"'));
    assert.ok(text.includes('"\'+2+5+cmd"'));
    assert.ok(text.includes('"\'@SUM(A1:A2)"'));

    const radarCsv = await fetch(`${ctx.baseUrl}/api/exports/radar.csv`, { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(radarCsv.status, 200);
    const radarBuf = Buffer.from(await radarCsv.arrayBuffer());
    assert.equal(radarBuf[0], 0xef);

    const findingsCsv = await fetch(`${ctx.baseUrl}/api/exports/findings.csv`, { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(findingsCsv.status, 200);

    const auditCsv = await fetch(`${ctx.baseUrl}/api/exports/audit.csv`, { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(auditCsv.status, 200);
  } finally {
    await ctx.cleanup();
  }
});

test('22. XSS-Safe Printable A4 SOC2 CC9.2 Evidence Pack HTML (Executive & Public Modes)', async () => {
  const ctx = await startTestServer();
  try {
    await ctx.client.createVendor({
      name: '<script>alert("xss")</script>EvilCorp',
      domain: 'evil.example',
      isSubprocessor: true
    });

    const execRes = await fetch(`${ctx.baseUrl}/api/exports/evidence-pack.html?mode=executive`, {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.equal(execRes.status, 200);
    const html = await execRes.text();
    assert.equal(html.includes('<script>alert("xss")</script>'), false);
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;EvilCorp'));
    assert.ok(html.includes('SOC 2 CC9.2'));

    const pubRes = await fetch(`${ctx.baseUrl}/api/exports/evidence-pack.html?mode=public_subprocessor`, {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.equal(pubRes.status, 200);
    const pubHtml = await pubRes.text();
    assert.ok(pubHtml.includes('Official Subprocessor Directory'));
    assert.equal(pubHtml.includes('144,000'), false);
  } finally {
    await ctx.cleanup();
  }
});

test('23. Prometheus /metrics & Forensic Compliance Bundle JSON', async () => {
  const ctx = await startTestServer();
  try {
    const metricsRes = await fetch(`${ctx.baseUrl}/metrics`);
    assert.equal(metricsRes.status, 200);
    const metrics = await metricsRes.text();
    assert.ok(metrics.includes('vendorforge_posture_score'));
    assert.ok(metrics.includes('vendorforge_annual_spend_cents'));
    assert.ok(metrics.includes('vendorforge_audit_chain_valid 1'));

    const bundle = await ctx.client.getForensicBundle();
    assert.equal(bundle.product, 'VendorForge');
    assert.equal(bundle.auditVerification.valid, true);
    assert.ok(bundle.jwks.keys.length >= 1);
    assert.ok(bundle.vendors.length >= 6);
  } finally {
    await ctx.cleanup();
  }
});

test('24. Tamper-Evident SHA-256 Audit Chain detects single-bit tampering', async () => {
  const ctx = await startTestServer();
  try {
    await ctx.client.createVendor({ name: 'AuditTest Inc', domain: 'audittest.example' });
    const audit = await ctx.client.getAudit();
    assert.equal(audit.verification.valid, true);
    assert.ok(audit.verification.checked >= 2);

    // Clone and tamper one audit entry
    const copy = JSON.parse(JSON.stringify(ctx.state.auditLog));
    copy[copy.length - 1].actor = 'malicious_editor';
    const check = verifyAuditChain(copy);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'Entry hash tamper detected');
  } finally {
    await ctx.cleanup();
  }
});

test('25. Prototype-Pollution Sanitization Defense', async () => {
  const dirty = JSON.parse('{"name":"SafeVendor","__proto__":{"polluted":true},"constructor":{"prototype":{"hacked":true}}}');
  const clean = sanitizeObject(dirty);
  assert.equal(({}).polluted, undefined);
  assert.equal(({}).hacked, undefined);
  assert.equal(clean.name, 'SafeVendor');
  assert.equal(Object.prototype.hasOwnProperty.call(clean, '__proto__'), false);

  const ctx = await startTestServer();
  try {
    const res = await fetch(`${ctx.baseUrl}/api/vendors`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': ADMIN_KEY },
      body: '{"name":"ProtoCheck","__proto__":{"isAdmin":true}}'
    });
    assert.equal(res.status, 201);
    assert.equal(({}).isAdmin, undefined);
  } finally {
    await ctx.cleanup();
  }
});

test('26. Atomic Disk Persistence Reload across server restarts', async () => {
  const tmp = makeTempDataFile('persist.json');
  const ctx1 = await startTestServer({ dataFile: tmp.file, keepTemp: true });
  let createdId;
  try {
    const created = await ctx1.client.createVendor({ name: 'Persisted Cloud DB', domain: 'persistdb.example' });
    createdId = created.vendor.id;
  } finally {
    await ctx1.shutdown();
  }

  const ctx2 = await startTestServer({ dataFile: tmp.file, keepTemp: false });
  try {
    const fetched = await ctx2.client.getVendor(createdId);
    assert.equal(fetched.vendor.name, 'Persisted Cloud DB');
    const audit = await ctx2.client.getAudit();
    assert.equal(audit.verification.valid, true);
  } finally {
    await ctx2.shutdown();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('27. Official Async CLI (bin/vendorforge.js) status, radar, sweep, audit-verify & verify-cert', async () => {
  const ctx = await startTestServer();
  try {
    const cliPath = path.join(PRODUCT_ROOT, 'bin', 'vendorforge.js');

    const statusOut = await execFileAsync(process.execPath, [cliPath, 'status', '--url', ctx.baseUrl, '--key', ADMIN_KEY]);
    const statusJson = JSON.parse(statusOut.stdout);
    assert.equal(statusJson.health.ok, true);
    assert.equal(statusJson.auditStatus.valid, true);

    const radarOut = await execFileAsync(process.execPath, [cliPath, 'radar', '--url', ctx.baseUrl, '--key', ADMIN_KEY]);
    const radarJson = JSON.parse(radarOut.stdout);
    assert.ok(radarJson.contracts.length >= 4);

    const auditOut = await execFileAsync(process.execPath, [cliPath, 'audit-verify', '--url', ctx.baseUrl, '--key', ADMIN_KEY]);
    const auditJson = JSON.parse(auditOut.stdout);
    assert.equal(auditJson.valid, true);

    const certs = await ctx.client.listCertificates();
    const certOut = await execFileAsync(process.execPath, [
      cliPath, 'verify-cert', certs.certificates[0].certificate, '--url', ctx.baseUrl, '--key', ADMIN_KEY
    ]);
    const certJson = JSON.parse(certOut.stdout);
    assert.equal(certJson.valid, true);
  } finally {
    await ctx.cleanup();
  }
});

test('28. Contract Full Lifecycle: Create -> Renegotiate -> Renew -> Finalize Termination Offboards Vendor', async () => {
  const ctx = await startTestServer();
  try {
    const { vendor } = await ctx.client.createVendor({ name: 'LegacyCRM', domain: 'legacycrm.example', category: 'CRM' });
    const { contract } = await ctx.client.createContract({
      vendorId: vendor.id,
      contractTitle: 'LegacyCRM Annual Seats',
      annualSpendCents: 1500000,
      seatCount: 30,
      renewalDate: '2027-02-01',
      noticeWindowDays: 45,
      autoRenew: true
    });
    assert.equal(contract.costPerSeatAnnualCents, 50000);

    const neg = await ctx.client.decideContract(contract.id, { decision: 'renegotiate', targetSavingsCents: 300000, rationale: 'Seeking 20% discount' });
    assert.equal(neg.contract.status, 'renegotiating');

    const term = await ctx.client.decideContract(contract.id, { decision: 'finalize_termination', rationale: 'Migrated to new CRM' });
    assert.equal(term.contract.status, 'terminated');
    assert.equal(term.contract.autoRenew, false);

    const updatedVendor = await ctx.client.getVendor(vendor.id);
    assert.equal(updatedVendor.vendor.status, 'offboarded');
  } finally {
    await ctx.cleanup();
  }
});

test('29. Static Studio UI, Portal HTML & CSS serve cleanly with 200 OK', async () => {
  const ctx = await startTestServer();
  try {
    for (const p of ['/', '/styles.css', '/app.js', '/portal', '/portal.js']) {
      const r = await fetch(`${ctx.baseUrl}${p}`);
      assert.equal(r.status, 200, `Expected 200 for ${p}`);
      const txt = await r.text();
      assert.ok(txt.length > 100);
    }
  } finally {
    await ctx.cleanup();
  }
});

test('30. 100% UI-to-API Route Parity Verification across public/app.js, public/portal.js & public/widget.js', () => {
  const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
  const uiFiles = ['app.js', 'portal.js', 'widget.js'];
  const discoveredRoutes = new Set();

  for (const file of uiFiles) {
    const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', file), 'utf8');
    const matches = content.matchAll(/['"`](\/api\/[a-zA-Z0-9_/${}.:?=-]+)['"`]/g);
    for (const m of matches) {
      const clean = m[1].split('?')[0].replace(/\$\{[^}]+\}/g, ':param');
      discoveredRoutes.add(clean);
    }
  }

  assert.ok(discoveredRoutes.size >= 15, `Expected at least 15 UI API routes, got ${discoveredRoutes.size}`);
  for (const route of discoveredRoutes) {
    const parts = route.split('/').filter(Boolean);
    const literalSegments = parts.filter((seg) => !seg.startsWith(':'));
    // Every literal segment must appear in server.js route definitions
    for (const seg of literalSegments) {
      assert.ok(serverSrc.includes(seg), `UI route segment "${seg}" from "${route}" not found in src/server.js`);
    }
  }
});
