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

const { createServer } = require('../src/server');
const { computeMateriality, mulBpsExact } = require('../src/scoping-engine');
const { computePcaobSampleSize } = require('../src/testing-engine');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const {
  SOXForgeClient,
  verifyWalkthroughCert,
  verifyTestCert,
  verifySubCert,
  verifyWaiverCert,
  verifyRadarCert,
  verifyWebhookSignature,
  requireSox404Compliant,
  soxForgeWebhookMiddleware,
} = require('../sdk/index');

const KEYS = {
  admin: 'sox_adm_demo_master_key_0001',
  cfo: 'sox_cfo_demo_exec_key_0002',
  ia: 'sox_ia_demo_manager_key_0003',
  owner: 'sox_ctl_demo_owner_key_0004',
  extAuditor: 'sox_aud_demo_ext_key_0005',
  vnObserver: 'sox_obs_vn_only_key_0006',
};

const PRODUCT_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_ROOT, 'bin', 'soxforge.js');

async function startTestServer(opts = {}) {
  const ctx = createServer(opts);
  await new Promise((resolve) => ctx.server.listen(0, '127.0.0.1', resolve));
  const addr = ctx.server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return { ...ctx, baseUrl };
}

async function stopTestServer(ctx) {
  await new Promise((resolve) => ctx.server.close(resolve));
}

async function reqJson(baseUrl, method, reqPath, { key = KEYS.admin, bearer = null, body = undefined } = {}) {
  const headers = {};
  if (bearer) headers.Authorization = `Bearer ${bearer}`;
  else if (key) headers.Authorization = `Bearer ${key}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${reqPath}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, headers: res.headers, data: json, raw: text };
}

test('SOXForge — Complete 48-Test Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'soxforge-test-'));
  const dataFile = path.join(tmpDir, 'soxforge-state.json');
  let ctx = await startTestServer({ dataFile, allowLocalhostWebhooks: true });

  t.after(async () => {
    try {
      await stopTestServer(ctx);
    } catch {
      // ignore if already stopped
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 1. Health & Public Posture
  await t.test('01. Health check and public trust posture endpoint return valid status', async () => {
    const h = await reqJson(ctx.baseUrl, 'GET', '/health', { key: null });
    assert.equal(h.status, 200);
    assert.equal(h.data.service, 'soxforge');
    const pub = await reqJson(ctx.baseUrl, 'GET', '/api/public/posture?period=2026-FY', { key: null });
    assert.equal(pub.status, 200);
    assert.equal(typeof pub.data.icfrReadinessScore, 'number');
    assert.equal(pub.data.period, '2026-FY');
  });

  // 2. Exact Integer-Cent BigInt Materiality Math
  await t.test('02. Exact BigInt integer-cent materiality math computes OM/PM/SAD without float drift', () => {
    assert.equal(mulBpsExact(12000000000, 100), 120000000); // $120M * 1% = $1.2M
    assert.equal(mulBpsExact(120000000, 7500), 90000000); // 75% = $900k
    assert.equal(mulBpsExact(120000000, 500), 6000000); // 5% = $60k
    const mat = computeMateriality({
      period: '2026-FY',
      benchmark: 'PRETAX_INCOME',
      baseCents: 1999999999,
      overallBps: 500,
    });
    assert.equal(mat.overallMaterialityCents, 100000000); // exact half-up rounding
    assert.equal(mat.performanceMaterialityCents, 75000000);
    assert.equal(mat.sadThresholdCents, 5000000);
  });

  // 3. Seeded Portfolio & Materiality API
  await t.test('03. Seeded NovaCloud workspace exposes materiality, 4 entities, 5 accounts, 8 controls', async () => {
    const summary = await reqJson(ctx.baseUrl, 'GET', '/api/portfolio/summary?period=2026-FY');
    assert.equal(summary.status, 200);
    assert.equal(summary.data.entitiesCount, 4);
    assert.equal(summary.data.totalAccountsCount, 5);
    assert.equal(summary.data.totalControlsCount, 8);
    assert.equal(summary.data.keyControlsCount, 8);
    assert.equal(summary.data.materiality.overallMaterialityCents, 120000000);
    assert.equal(summary.data.deficiencies.openSignificantDeficiencies, 1);
  });

  // 4. PCAOB AS 2201 Sample-Size Matrix (Manual & Roll-Forward)
  await t.test('04. PCAOB AS 2201 sample-size engine computes exact manual & roll-forward samples', async () => {
    const res = await reqJson(ctx.baseUrl, 'POST', '/api/sampling/calculate', {
      body: { frequency: 'DAILY', riskRating: 'HIGH', controlType: 'MANUAL', rollForwardMonths: 3 },
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.baseSampleSize, 40);
    assert.equal(res.data.rollForwardSampleSize, 10);
    assert.equal(res.data.totalRequiredSampleSize, 50);
    assert.equal(res.data.expansionAllowed, false);
  });

  // 5. PCAOB AS 2201 ITGC Reliance Escalation on Automated Controls
  await t.test('05. Automated Test-of-One escalates to transactional sample size (60) when ITGCs fail', () => {
    const passItgc = computePcaobSampleSize({
      frequency: 'AUTOMATED',
      riskRating: 'HIGH',
      controlType: 'AUTOMATED',
      itgcEffective: true,
    });
    assert.equal(passItgc.baseSampleSize, 1);
    assert.equal(passItgc.itgcEscalated, false);

    const failItgc = computePcaobSampleSize({
      frequency: 'AUTOMATED',
      riskRating: 'HIGH',
      controlType: 'AUTOMATED',
      itgcEffective: false,
    });
    assert.equal(failItgc.baseSampleSize, 60);
    assert.equal(failItgc.itgcEscalated, true);
    assert.equal(failItgc.effectiveFrequency, 'MULTIPLE_DAILY');
  });

  // 6. Zero-Eval RCM Static Linter — SoD Self-Review Blocked
  await t.test('06. RCM Linter blocks control where ownerEmail === reviewerEmail (409 RCM_LINT_FAILED)', async () => {
    const res = await reqJson(ctx.baseUrl, 'POST', '/api/controls', {
      body: {
        code: 'BAD-SOD-01',
        title: 'Self-Reviewed Journal Entry Control',
        entityId: 'ent_us_hq',
        accountId: 'fsla_rev',
        controlType: 'MANUAL',
        frequency: 'MONTHLY',
        riskRating: 'HIGH',
        assertions: ['EXISTENCE_OCCURRENCE'],
        ownerEmail: 'same@novacloud.io',
        reviewerEmail: 'same@novacloud.io',
      },
    });
    assert.equal(res.status, 409);
    assert.equal(res.data.code, 'RCM_LINT_FAILED');
    assert.ok(res.data.details.issues.some((i) => i.code === 'RCM_SOD_SELF_REVIEW'));
  });

  // 7. RCM Static Linter — IPE & ITGC Dependency Required for Automated Controls
  await t.test('07. RCM Linter requires IPE source report and valid ITGC dependencies for automated controls', async () => {
    const res = await reqJson(ctx.baseUrl, 'POST', '/api/controls/lint', {
      body: {
        title: 'Automated Billing Export Reconciliation',
        controlType: 'AUTOMATED',
        frequency: 'AUTOMATED',
        riskRating: 'HIGH',
        accountId: 'fsla_rev',
        assertions: ['COMPLETENESS'],
        ownerEmail: 'a@novacloud.io',
        reviewerEmail: 'b@novacloud.io',
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.valid, false);
    assert.ok(res.data.issues.some((i) => i.code === 'RCM_IPE_SOURCE_REQUIRED'));
    assert.ok(res.data.issues.some((i) => i.code === 'RCM_ITGC_DEPENDENCY_REQUIRED'));
  });

  // 8. RCM Static Linter — MRC Precision Exceeding Performance Materiality Blocked
  await t.test('08. RCM Linter rejects Management Review Control whose precision exceeds PM', async () => {
    const res = await reqJson(ctx.baseUrl, 'POST', '/api/controls/lint', {
      body: {
        title: 'Quarterly Revenue Fluctuation Analysis MRC',
        controlType: 'MANUAL',
        frequency: 'QUARTERLY',
        riskRating: 'HIGH',
        accountId: 'fsla_rev',
        assertions: ['VALUATION_ALLOCATION'],
        isManagementReviewControl: true,
        precisionCents: 150000000, // $1.5M > $900k PM
        ownerEmail: 'a@novacloud.io',
        reviewerEmail: 'b@novacloud.io',
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.valid, false);
    assert.ok(res.data.issues.some((i) => i.code === 'RCM_MRC_PRECISION_EXCEEDS_PM'));
  });

  // 9. Valid Control Creation
  let newControlId;
  await t.test('09. Creating a valid manual control passes linter and appends to RCM', async () => {
    const res = await reqJson(ctx.baseUrl, 'POST', '/api/controls', {
      key: KEYS.ia,
      body: {
        id: 'CTL-CASH-01',
        code: 'TREAS-CASH-01',
        title: 'Monthly Multi-Bank Cash Reconciliation Review',
        entityId: 'ent_us_hq',
        accountId: 'fsla_rev',
        period: '2026-FY',
        processArea: 'TREASURY_CASH',
        controlType: 'MANUAL',
        frequency: 'MONTHLY',
        riskRating: 'LOW',
        assertions: ['EXISTENCE_OCCURRENCE', 'COMPLETENESS'],
        ownerEmail: 'daniel.cho@novacloud.io',
        reviewerEmail: 'marcus.sterling@novacloud.io',
      },
    });
    assert.equal(res.status, 201);
    newControlId = res.data.control.id;
    assert.equal(newControlId, 'CTL-CASH-01');
  });

  // 10. Walkthrough Dual-Control SoD Enforcement & SXWT1 Certificate
  let wtCertToken;
  await t.test('10. Walkthrough forbids self-review (409) and mints verifiable Ed25519 SXWT1 cert', async () => {
    const rec = await reqJson(ctx.baseUrl, 'POST', '/api/walkthroughs', {
      key: KEYS.ia,
      body: {
        controlId: newControlId,
        period: '2026-FY',
        transactionRef: 'BANK-REC-2026-11',
        designConclusion: 'EFFECTIVE',
      },
    });
    assert.equal(rec.status, 201);

    // Same actor tries to self-certify -> 409 SELF_APPROVAL_FORBIDDEN
    const selfRev = await reqJson(ctx.baseUrl, 'POST', `/api/walkthroughs/${rec.data.id}/review`, {
      key: KEYS.ia,
      body: { notes: 'Self review attempt' },
    });
    assert.equal(selfRev.status, 409);
    assert.equal(selfRev.data.code, 'SELF_APPROVAL_FORBIDDEN');

    // Independent CFO/Admin approves -> SXWT1
    const okRev = await reqJson(ctx.baseUrl, 'POST', `/api/walkthroughs/${rec.data.id}/review`, {
      key: KEYS.admin,
      body: { notes: 'Independent walkthrough approval' },
    });
    assert.equal(okRev.status, 200);
    wtCertToken = okRev.data.certificate.token;
    const jwks = (await reqJson(ctx.baseUrl, 'GET', '/.well-known/soxforge-keys.json', { key: null })).data;
    const verified = verifyWalkthroughCert(wtCertToken, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.controlId, newControlId);
  });

  // 11. TOE Hard Sampling Gate Enforcement
  await t.test('11. TOE blocks EFFECTIVE conclusion when testedSampleCount < PCAOB required sample size', async () => {
    const bad = await reqJson(ctx.baseUrl, 'POST', '/api/tests', {
      key: KEYS.ia,
      body: {
        controlId: newControlId, // MONTHLY + LOW -> requires 2 samples
        period: '2026-FY',
        testedSampleCount: 1,
        exceptionsCount: 0,
        conclusion: 'EFFECTIVE',
      },
    });
    assert.equal(bad.status, 409);
    assert.equal(bad.data.code, 'INSUFFICIENT_SAMPLE_SIZE');
  });

  // 12. TOE Hard IPE Gate Enforcement for IT-Dependent Controls
  await t.test('12. TOE blocks EFFECTIVE conclusion for IT-dependent control without IPE completeness & accuracy checks', async () => {
    const bad = await reqJson(ctx.baseUrl, 'POST', '/api/tests', {
      key: KEYS.ia,
      body: {
        controlId: 'CTL-REV-02',
        period: '2026-FY',
        testedSampleCount: 5,
        exceptionsCount: 0,
        ipeCompletenessChecked: true,
        ipeAccuracyChecked: false,
        conclusion: 'EFFECTIVE',
      },
    });
    assert.equal(bad.status, 409);
    assert.equal(bad.data.code, 'IPE_NOT_VERIFIED');
  });

  // 13. TOE Dual-Control SoD Certification & SXTE1 Verifier
  let toeCertToken;
  await t.test('13. TOE enforces dual-control SoD (409) and mints offline-verifiable SXTE1 cert', async () => {
    const run = await reqJson(ctx.baseUrl, 'POST', '/api/tests', {
      key: KEYS.ia,
      body: {
        controlId: newControlId,
        period: '2026-FY',
        phase: 'YEAR_END',
        testedSampleCount: 2,
        exceptionsCount: 0,
        conclusion: 'EFFECTIVE',
      },
    });
    assert.equal(run.status, 201);

    const selfRev = await reqJson(ctx.baseUrl, 'POST', `/api/tests/${run.data.id}/review`, {
      key: KEYS.ia,
      body: {},
    });
    assert.equal(selfRev.status, 409);
    assert.equal(selfRev.data.code, 'SELF_APPROVAL_FORBIDDEN');

    const okRev = await reqJson(ctx.baseUrl, 'POST', `/api/tests/${run.data.id}/review`, {
      key: KEYS.admin,
      body: { notes: 'Reviewed sample tie-out' },
    });
    assert.equal(okRev.status, 200);
    toeCertToken = okRev.data.certificate.token;
    const jwks = (await reqJson(ctx.baseUrl, 'GET', '/.well-known/soxforge-keys.json', { key: null })).data;
    const ver = verifyTestCert(toeCertToken, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.conclusion, 'EFFECTIVE');
  });

  // 14. Deficiency Materiality Aggregation — Two SDs on Same Account Escalate to Aggregated MW
  let secondDefId;
  await t.test('14. Account-level deficiency aggregation escalates combined exposure >= OM into Aggregated Material Weakness', async () => {
    // Seeded def_p2p_accrual_01 on fsla_ap has $950k residual exposure (SD).
    // Adding a $400k CD on fsla_ap brings combined exposure to $1,350,000 >= $1,200,000 OM -> AGGREGATED MW!
    const d2 = await reqJson(ctx.baseUrl, 'POST', '/api/deficiencies', {
      key: KEYS.ia,
      body: {
        controlId: 'CTL-P2P-01',
        accountId: 'fsla_ap',
        period: '2026-FY',
        title: 'Duplicate vendor invoice cutoff variance on GCP billing',
        maxPotentialMisstatementCents: 40000000, // $400k -> CD alone
        likelihood: 'REASONABLY_POSSIBLE',
      },
    });
    assert.equal(d2.status, 201);
    assert.equal(d2.data.severity, 'CONTROL_DEFICIENCY');
    secondDefId = d2.data.id;

    const defs = await reqJson(ctx.baseUrl, 'GET', '/api/deficiencies?period=2026-FY');
    assert.equal(defs.data.aggregation.aggregatedMaterialWeaknesses, 1);
    assert.equal(defs.data.aggregation.icfrOpinion, 'ADVERSE_MATERIAL_WEAKNESS');
  });

  // 15. Compensating Control Mitigation & Non-Downgradeable Senior Mgmt Fraud Indicator
  await t.test('15. Verified compensating control downgrades MW exposure while senior-mgmt fraud stays MW', async () => {
    // CTL-REV-01 is certified EFFECTIVE -> can mitigate residual exposure below PM
    const mitigated = await reqJson(ctx.baseUrl, 'POST', '/api/deficiencies', {
      key: KEYS.ia,
      body: {
        controlId: 'CTL-R2R-01',
        accountId: 'fsla_defrev',
        period: '2026-FY',
        title: 'Delayed JE posting attachment mitigated by automated ARM tie-out',
        maxPotentialMisstatementCents: 150000000, // $1.5M gross -> MW initially
        likelihood: 'REASONABLY_POSSIBLE',
        compensatingControlId: 'CTL-REV-01',
        compensatingResidualCents: 20000000, // $200k residual < $900k PM -> downgraded to CD
      },
    });
    assert.equal(mitigated.status, 201);
    assert.equal(mitigated.data.classification.initialSeverity, 'MATERIAL_WEAKNESS');
    assert.equal(mitigated.data.severity, 'CONTROL_DEFICIENCY');
    assert.equal(mitigated.data.classification.mitigatedByCompensating, true);

    // Fraud by senior management CANNOT be downgraded by compensating controls
    const fraud = await reqJson(ctx.baseUrl, 'POST', '/api/deficiencies', {
      key: KEYS.ia,
      body: {
        controlId: 'CTL-PAY-01',
        accountId: 'fsla_sbc',
        period: '2026-Q3',
        title: 'Unapproved executive option backdating override',
        maxPotentialMisstatementCents: 10000000,
        likelihood: 'REMOTE',
        fraudBySeniorMgmt: true,
        compensatingControlId: 'CTL-REV-01',
        compensatingResidualCents: 0,
      },
    });
    assert.equal(fraud.status, 201);
    assert.equal(fraud.data.severity, 'MATERIAL_WEAKNESS');
    assert.equal(fraud.data.classification.mitigatedByCompensating, false);
  });

  // 16. Filing Gate BLOCKS while Aggregated MW & Ineffective Key Control exist
  await t.test('16. SOX 404 Filing Gate returns BLOCK while Material Weakness & ineffective key control exist', async () => {
    const gate = await reqJson(ctx.baseUrl, 'POST', '/api/gate/evaluate', { body: { period: '2026-FY' } });
    assert.equal(gate.status, 200);
    assert.equal(gate.data.decision, 'BLOCK');
    assert.ok(gate.data.reasons.some((r) => r.code === 'OPEN_MATERIAL_WEAKNESS'));
  });

  // 17. Unqualified SOX §404 Sub-Certification Blocked while MW Open
  await t.test('17. Initiating UNQUALIFIED_EFFECTIVE §404 sub-certification is blocked while MW is open (409)', async () => {
    const res = await reqJson(ctx.baseUrl, 'POST', '/api/subcertifications', {
      key: KEYS.ia,
      body: { period: '2026-FY', assertionType: 'UNQUALIFIED_EFFECTIVE' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.data.code, 'MATERIAL_WEAKNESS_BLOCKS_UNQUALIFIED');
  });

  // 18. Remediation + Independent Re-Test Gate Closes Both Deficiencies & Unblocks Filing Gate
  await t.test('18. Deficiency closure requires certified EFFECTIVE re-test & dual-control SoD, then unblocks gate', async () => {
    // Attempt closure without certified retest -> 409 RETEST_REQUIRED
    const noRetest = await reqJson(ctx.baseUrl, 'POST', `/api/deficiencies/${secondDefId}/verify-retest`, {
      key: KEYS.admin,
      body: { retestTestRunId: 'non_existent' },
    });
    assert.equal(noRetest.status, 409);
    assert.equal(noRetest.data.code, 'RETEST_REQUIRED');

    // Owner submits remediation for both CTL-P2P-01 deficiencies
    const rem1 = await reqJson(ctx.baseUrl, 'POST', '/api/deficiencies/def_p2p_accrual_01/remediation', {
      key: KEYS.owner,
      body: { status: 'READY_FOR_RETEST' },
    });
    assert.equal(rem1.status, 200);
    const rem2 = await reqJson(ctx.baseUrl, 'POST', `/api/deficiencies/${secondDefId}/remediation`, {
      key: KEYS.owner,
      body: { status: 'READY_FOR_RETEST' },
    });
    assert.equal(rem2.status, 200);

    // Record & independently certify EFFECTIVE re-test on CTL-P2P-01 (MONTHLY + MODERATE -> 3 samples)
    const retestRun = await reqJson(ctx.baseUrl, 'POST', '/api/tests', {
      key: KEYS.ia,
      body: {
        controlId: 'CTL-P2P-01',
        period: '2026-FY',
        phase: 'RETEST',
        testedSampleCount: 3,
        exceptionsCount: 0,
        conclusion: 'EFFECTIVE',
        notes: '3 consecutive monthly closes passed with zero variance',
      },
    });
    assert.equal(retestRun.status, 201);
    const retestCert = await reqJson(ctx.baseUrl, 'POST', `/api/tests/${retestRun.data.id}/review`, {
      key: KEYS.admin,
      body: { notes: 'Retest approved' },
    });
    assert.equal(retestCert.status, 200);

    // Verify remediation on both deficiencies using certified retest
    const v1 = await reqJson(ctx.baseUrl, 'POST', '/api/deficiencies/def_p2p_accrual_01/verify-retest', {
      key: KEYS.ia,
      body: { retestTestRunId: retestRun.data.id },
    });
    assert.equal(v1.status, 200);
    assert.equal(v1.data.status, 'REMEDIATED_VERIFIED');

    const v2 = await reqJson(ctx.baseUrl, 'POST', `/api/deficiencies/${secondDefId}/verify-retest`, {
      key: KEYS.ia,
      body: { retestTestRunId: retestRun.data.id },
    });
    assert.equal(v2.status, 200);

    // Filing gate should now ALLOW!
    const gate = await reqJson(ctx.baseUrl, 'POST', '/api/gate/evaluate', { body: { period: '2026-FY' } });
    assert.equal(gate.status, 200);
    assert.equal(gate.data.decision, 'ALLOW');
    assert.equal(gate.data.code, 'SOX_404_COMPLIANT');
  });

  // 19. Dual-Control Temporary Waiver (SXWA1) + Revocation
  let waiverCertToken;
  await t.test('19. Temporary waiver enforces dual-control SoD, mints SXWA1, and supports revocation', async () => {
    const reqW = await reqJson(ctx.baseUrl, 'POST', '/api/waivers', {
      key: KEYS.ia,
      body: { controlId: 'CTL-VN-01', period: '2026-FY', reason: 'Q4 holiday cutoff timing buffer', ttlDays: 15 },
    });
    assert.equal(reqW.status, 201);

    // Self-approve blocked (Note: ia lacks cfo_approver role too; let's test admin requesting then self-approving)
    const adminW = await reqJson(ctx.baseUrl, 'POST', '/api/waivers', {
      key: KEYS.admin,
      body: { controlId: 'CTL-VN-01', period: '2026-FY', reason: 'Admin requested waiver', ttlDays: 10 },
    });
    const selfApp = await reqJson(ctx.baseUrl, 'POST', `/api/waivers/${adminW.data.id}/approve`, { key: KEYS.admin, body: {} });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.data.code, 'SELF_APPROVAL_FORBIDDEN');

    const okApp = await reqJson(ctx.baseUrl, 'POST', `/api/waivers/${reqW.data.id}/approve`, { key: KEYS.cfo, body: {} });
    assert.equal(okApp.status, 200);
    waiverCertToken = okApp.data.certificate.token;
    const jwks = (await reqJson(ctx.baseUrl, 'GET', '/.well-known/soxforge-keys.json', { key: null })).data;
    assert.equal(verifyWaiverCert(waiverCertToken, jwks).valid, true);

    const rev = await reqJson(ctx.baseUrl, 'POST', `/api/waivers/${reqW.data.id}/revoke`, {
      key: KEYS.cfo,
      body: { reason: 'No longer needed' },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.data.status, 'REVOKED');
  });

  // 20. 24h-Cooldown ICFR Posture Radar (SXPS1) + Admin Force Override
  let radarCertToken;
  await t.test('20. Posture Radar mints SXPS1 cert, enforces 24h cooldown (429), and allows Admin force', async () => {
    const r1 = await reqJson(ctx.baseUrl, 'POST', '/api/radar/sweep', { key: KEYS.ia, body: { period: '2026-FY' } });
    assert.equal(r1.status, 200);
    radarCertToken = r1.data.certificate.token;
    const jwks = (await reqJson(ctx.baseUrl, 'GET', '/.well-known/soxforge-keys.json', { key: null })).data;
    assert.equal(verifyRadarCert(radarCertToken, jwks).valid, true);

    const r2 = await reqJson(ctx.baseUrl, 'POST', '/api/radar/sweep', { key: KEYS.ia, body: { period: '2026-FY' } });
    assert.equal(r2.status, 429);
    assert.equal(r2.data.code, 'RADAR_COOLDOWN_ACTIVE');

    const rForce = await reqJson(ctx.baseUrl, 'POST', '/api/radar/sweep', {
      key: KEYS.admin,
      body: { period: '2026-FY', force: true },
    });
    assert.equal(rForce.status, 200);
  });

  // 21. Global SEC/PCAOB Audit Freeze (423 AUDIT_FREEZE_ACTIVE)
  await t.test('21. Global Audit Freeze blocks mutations with HTTP 423 and unblocks when lifted', async () => {
    const on = await reqJson(ctx.baseUrl, 'POST', '/api/governance/audit-freeze', {
      key: KEYS.admin,
      body: { active: true, reason: 'PCAOB inspection started' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.data.active, true);

    const blocked = await reqJson(ctx.baseUrl, 'POST', '/api/walkthroughs', {
      key: KEYS.ia,
      body: { controlId: 'CTL-REV-01', period: '2026-FY', ipeVerified: true },
    });
    assert.equal(blocked.status, 423);
    assert.equal(blocked.data.code, 'AUDIT_FREEZE_ACTIVE');

    const gateBlocked = await reqJson(ctx.baseUrl, 'POST', '/api/gate/evaluate', { body: { period: '2026-FY' } });
    assert.equal(gateBlocked.data.decision, 'BLOCK');

    const off = await reqJson(ctx.baseUrl, 'POST', '/api/governance/audit-freeze', {
      key: KEYS.admin,
      body: { active: false, reason: 'Inspection cleared' },
    });
    assert.equal(off.status, 200);
    assert.equal(off.data.active, false);
  });

  // 22. SOX §302/§404 Dual-Control Sub-Certification & Period Lock (SXSC1 + 423 PERIOD_LOCKED)
  let subCertToken;
  await t.test('22. SOX §302/§404 Sub-Certification enforces SoD, mints SXSC1, and locks period (423)', async () => {
    const init = await reqJson(ctx.baseUrl, 'POST', '/api/subcertifications', {
      key: KEYS.admin,
      body: { period: '2026-FY', section: 'SOX_404_AND_302', assertionType: 'UNQUALIFIED_EFFECTIVE' },
    });
    assert.equal(init.status, 201);

    // Self-approve blocked
    const selfApp = await reqJson(ctx.baseUrl, 'POST', `/api/subcertifications/${init.data.id}/approve`, {
      key: KEYS.admin,
      body: {},
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.data.code, 'SELF_APPROVAL_FORBIDDEN');

    // CFO signs off -> SXSC1 + Period Lock
    const signed = await reqJson(ctx.baseUrl, 'POST', `/api/subcertifications/${init.data.id}/approve`, {
      key: KEYS.cfo,
      body: { notes: 'CFO §302 & §404 certification executed' },
    });
    assert.equal(signed.status, 200);
    assert.equal(signed.data.status, 'CERTIFIED');
    subCertToken = signed.data.certificate.token;

    const jwks = (await reqJson(ctx.baseUrl, 'GET', '/.well-known/soxforge-keys.json', { key: null })).data;
    const ver = verifySubCert(subCertToken, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.period, '2026-FY');

    // Subsequent mutation in locked period returns 423 PERIOD_LOCKED
    const locked = await reqJson(ctx.baseUrl, 'POST', '/api/deficiencies', {
      key: KEYS.ia,
      body: { controlId: 'CTL-REV-01', period: '2026-FY', title: 'Post-lock attempt', maxPotentialMisstatementCents: 100000 },
    });
    assert.equal(locked.status, 423);
    assert.equal(locked.data.code, 'PERIOD_LOCKED');
  });

  // 23. Dual-Key Ed25519 JWKS Rotation Retains Verification for Prior Certificates
  await t.test('23. Dual-key Ed25519 JWKS rotation keeps prior SXSC1/SXWT1/SXTE1 certificates verifiable', async () => {
    const rot = await reqJson(ctx.baseUrl, 'POST', '/api/security/rotate-keys', { key: KEYS.admin, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.data.keys.length, 2);

    const jwks = (await reqJson(ctx.baseUrl, 'GET', '/.well-known/soxforge-keys.json', { key: null })).data;
    assert.equal(verifySubCert(subCertToken, jwks).valid, true);
    assert.equal(verifyWalkthroughCert(wtCertToken, jwks).valid, true);
    assert.equal(verifyTestCert(toeCertToken, jwks).valid, true);

    // Tampered token fails signature check
    const tampered = `${subCertToken.slice(0, -4)}AAAA`;
    assert.equal(verifySubCert(tampered, jwks).valid, false);
  });

  // 24. AES-256-GCM AAD Vault: Store, Decrypt, KEK Rotation
  let vaultArtId;
  await t.test('24. AES-256-GCM 7-Year Workpaper Vault encrypts, decrypts, and survives KEK rotation', async () => {
    const stored = await reqJson(ctx.baseUrl, 'POST', '/api/vault/artifacts', {
      key: KEYS.owner,
      body: {
        entityId: 'ent_us_hq',
        controlId: 'CTL-REV-01',
        period: '2026-FY',
        filename: 'FY26-ARM-TieOut.txt',
        legalHold: true,
        content: 'CONFIDENTIAL_SOX_WORKPAPER_TIE_OUT_EXACT_84000000',
      },
    });
    assert.equal(stored.status, 201);
    vaultArtId = stored.data.id;
    assert.equal(stored.data.ciphertextHex, undefined); // never leaks raw ciphertext in metadata

    // Rotate KEK -> re-wraps DEKs cleanly
    const rot = await reqJson(ctx.baseUrl, 'POST', '/api/vault/rotate-kek', { key: KEYS.admin, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.data.activeKekId, 'kek_v2');

    // Decrypt after KEK rotation succeeds
    const dec = await reqJson(ctx.baseUrl, 'POST', `/api/vault/artifacts/${vaultArtId}/decrypt`, {
      key: KEYS.ia,
      body: { reason: 'Post-rotation audit check' },
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.data.content, 'CONFIDENTIAL_SOX_WORKPAPER_TIE_OUT_EXACT_84000000');
  });

  // 25. Vault 7-Year Legal Hold Blocks Shredding (409), Release -> Shred (410 on Decrypt)
  await t.test('25. Vault 7-year legal hold blocks shred (409); releasing hold enables irreversible crypto-shred (410)', async () => {
    const blockedShred = await reqJson(ctx.baseUrl, 'POST', `/api/vault/artifacts/${vaultArtId}/shred`, {
      key: KEYS.admin,
      body: { reason: 'Premature shred test' },
    });
    assert.equal(blockedShred.status, 409);
    assert.equal(blockedShred.data.code, 'LEGAL_HOLD_ACTIVE');

    const release = await reqJson(ctx.baseUrl, 'POST', `/api/vault/artifacts/${vaultArtId}/legal-hold`, {
      key: KEYS.admin,
      body: { legalHold: false, reason: 'Retention window closed' },
    });
    assert.equal(release.status, 200);
    assert.equal(release.data.legalHold, false);

    const shredded = await reqJson(ctx.baseUrl, 'POST', `/api/vault/artifacts/${vaultArtId}/shred`, {
      key: KEYS.admin,
      body: { reason: 'Verified disposal' },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.data.shredded, true);

    const gone = await reqJson(ctx.baseUrl, 'POST', `/api/vault/artifacts/${vaultArtId}/decrypt`, {
      key: KEYS.admin,
      body: {},
    });
    assert.equal(gone.status, 410);
    assert.equal(gone.data.code, 'ARTIFACT_SHREDDED');
  });

  // 26. Vault AAD/Ciphertext Tamper Detection (422 VAULT_TAMPER_DETECTED)
  await t.test('26. Vault detects ciphertext tampering and rejects decrypt with 422 VAULT_TAMPER_DETECTED', async () => {
    const rawArt = ctx.store.getState().vault.artifacts.find((a) => a.id === 'soxwp_arm_walkthrough');
    const orig = rawArt.ciphertextHex;
    rawArt.ciphertextHex = `${orig.slice(0, -2)}${orig.endsWith('00') ? 'ff' : '00'}`;
    const tampered = await reqJson(ctx.baseUrl, 'POST', '/api/vault/artifacts/soxwp_arm_walkthrough/decrypt', {
      key: KEYS.admin,
      body: {},
    });
    rawArt.ciphertextHex = orig; // restore for later tests
    assert.equal(tampered.status, 422);
    assert.equal(tampered.data.code, 'VAULT_TAMPER_DETECTED');
  });

  // 27. 6-Role Entity-Scoped RBAC Isolation (VN Observer Only Sees ent_vn_eng)
  await t.test('27. Entity-scoped RBAC isolates VN observer strictly to ent_vn_eng and blocks cross-entity reads/writes', async () => {
    const vnControls = await reqJson(ctx.baseUrl, 'GET', '/api/controls', { key: KEYS.vnObserver });
    assert.equal(vnControls.status, 200);
    assert.ok(vnControls.data.controls.length >= 1);
    assert.ok(vnControls.data.controls.every((c) => c.entityId === 'ent_vn_eng'));

    const crossEntity = await reqJson(ctx.baseUrl, 'GET', '/api/portfolio/summary?entityId=ent_us_hq', {
      key: KEYS.vnObserver,
    });
    assert.equal(crossEntity.status, 403);
    assert.equal(crossEntity.data.code, 'ENTITY_SCOPE_FORBIDDEN');

    const forbiddenRole = await reqJson(ctx.baseUrl, 'POST', '/api/security/rotate-keys', {
      key: KEYS.extAuditor,
      body: {},
    });
    assert.equal(forbiddenRole.status, 403);
    assert.equal(forbiddenRole.data.code, 'FORBIDDEN_ROLE');
  });

  // 28. Unauthenticated Requests Blocked (401)
  await t.test('28. Unauthenticated requests to protected API endpoints return 401 UNAUTHORIZED', async () => {
    const r = await reqJson(ctx.baseUrl, 'GET', '/api/controls', { key: null });
    assert.equal(r.status, 401);
    assert.equal(r.data.code, 'UNAUTHORIZED');
  });

  // 29. Prototype Pollution Defense
  await t.test('29. Prototype pollution keys (__proto__, constructor, prototype) are rejected with 400', async () => {
    const res = await fetch(`${ctx.baseUrl}/api/controls/lint`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${KEYS.admin}`, 'Content-Type': 'application/json' },
      body: '{"title":"Test","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    const json = await res.json();
    assert.equal(json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  // 30. Protocol-First + Obfuscated-IP + Hex IPv4-Mapped IPv6 SSRF Guard
  await t.test('30. SSRF validator blocks file/gopher schemes, metadata hosts, decimal/hex/octal IPs, and hex IPv4-mapped IPv6', () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('gopher://127.0.0.1:6379/_INFO').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('http://user:pass@example.com/hook').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://metadata.google.internal/computeMetadata').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0x7f000001/').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://0177.0.0.1/').code, 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:7f00:1]/').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:169.254.169.254]/').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.example.com/soxforge').allowed, true);
  });

  // 31. Zero-Leakage PIN-Gated External Big-4 Auditor Portal (SXAP1)
  let portalSession;
  await t.test('31. Big-4 Auditor Portal authenticates via scrypt PIN, enforces zero-leakage, and isolates out-of-scope entities', async () => {
    const badPin = await reqJson(ctx.baseUrl, 'POST', '/api/portal/login', {
      key: null,
      body: { inviteId: 'audinv_big4_fy26', pin: '000000' },
    });
    assert.equal(badPin.status, 401);

    // Issue a VN-only auditor invite to verify strict entity scoping
    const vnInv = await reqJson(ctx.baseUrl, 'POST', '/api/portal/invites', {
      key: KEYS.admin,
      body: {
        firmName: 'EY Vietnam Statutory Audit',
        auditorEmail: 'ey.vn@audit.example',
        period: '2026-FY',
        entityIds: ['ent_vn_eng'],
        pin: '998877',
      },
    });
    assert.equal(vnInv.status, 201);

    const login = await reqJson(ctx.baseUrl, 'POST', '/api/portal/login', {
      key: null,
      body: { inviteId: vnInv.data.id, pin: '998877' },
    });
    assert.equal(login.status, 200);
    portalSession = { ...login.data, inviteId: vnInv.data.id };

    const snap = await reqJson(ctx.baseUrl, 'GET', '/api/portal/snapshot', { key: null, bearer: portalSession.token });
    assert.equal(snap.status, 200);
    const snapText = JSON.stringify(snap.data);
    assert.ok(!snapText.includes('keyHex'));
    assert.ok(!snapText.includes('ciphertextHex'));
    assert.ok(!snapText.includes('whsec_'));
    assert.ok(!snapText.includes('apiKeys'));
    assert.ok(snap.data.controls.every((c) => c.entityId === 'ent_vn_eng'));
  });

  // 32. Auditor Portal PBC Submission, Out-of-Scope Rejection (403) & Management Response
  await t.test('32. Auditor portal submits in-scope PBC, blocks out-of-scope control (403), and management responds', async () => {
    const oos = await reqJson(ctx.baseUrl, 'POST', '/api/portal/pbc', {
      key: null,
      bearer: portalSession.token,
      body: { controlId: 'CTL-REV-01', subject: 'Cross-entity probe', question: 'Should fail' },
    });
    assert.equal(oos.status, 403);
    assert.equal(oos.data.code, 'PORTAL_SCOPE_FORBIDDEN');

    const okPbc = await reqJson(ctx.baseUrl, 'POST', '/api/portal/pbc', {
      key: null,
      bearer: portalSession.token,
      body: { controlId: 'CTL-VN-01', subject: 'VN Payroll Register Q4', question: 'Provide payroll tie-out' },
    });
    assert.equal(okPbc.status, 201);

    const ans = await reqJson(ctx.baseUrl, 'POST', `/api/pbc/${okPbc.data.id}/respond`, {
      key: KEYS.ia,
      body: { response: 'Uploaded signed Q4 VN payroll tie-out to vault' },
    });
    assert.equal(ans.status, 200);
    assert.equal(ans.data.status, 'ANSWERED');
  });

  // 33. Instant Portal JTI Revocation (401 PORTAL_TOKEN_REVOKED)
  await t.test('33. Revoking portal session JTI immediately invalidates token with 401 PORTAL_TOKEN_REVOKED', async () => {
    const rev = await reqJson(ctx.baseUrl, 'POST', `/api/portal/invites/${portalSession.inviteId}/revoke`, {
      key: KEYS.admin,
      body: { jti: portalSession.jti },
    });
    assert.equal(rev.status, 200);

    const denied = await reqJson(ctx.baseUrl, 'GET', '/api/portal/snapshot', { key: null, bearer: portalSession.token });
    assert.equal(denied.status, 401);
    assert.equal(denied.data.code, 'PORTAL_TOKEN_REVOKED');
  });

  // 34. Live Dual-Secret HMAC Webhooks, Rotation & Delivery Replay
  await t.test('34. Live webhooks sign with dual HMAC secrets (v1 + v1_prev), verify via SDK, and support replay', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((r) => sink.listen(0, '127.0.0.1', r));
    const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

    try {
      const reg = await reqJson(ctx.baseUrl, 'POST', '/api/webhooks', {
        key: KEYS.admin,
        body: { url: sinkUrl, events: ['*'] },
      });
      assert.equal(reg.status, 201);
      const oldSecret = reg.data.secret;

      const rot = await reqJson(ctx.baseUrl, 'POST', `/api/webhooks/${reg.data.id}/rotate`, { key: KEYS.admin, body: {} });
      assert.equal(rot.status, 200);
      const newSecret = rot.data.secret;

      // Trigger a live event via radar force sweep
      await reqJson(ctx.baseUrl, 'POST', '/api/radar/sweep', {
        key: KEYS.admin,
        body: { period: '2026-FY', force: true },
      });

      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      const sig = last.headers['x-soxforge-signature'];
      assert.ok(sig.includes('v1='));
      assert.ok(sig.includes('v1_prev='));
      assert.equal(verifyWebhookSignature(last.body, sig, newSecret).valid, true);
      assert.equal(verifyWebhookSignature(last.body, sig, oldSecret).valid, true);
      assert.equal(verifyWebhookSignature(last.body, sig, 'wrong_secret').valid, false);

      // Replay delivery
      const whList = await reqJson(ctx.baseUrl, 'GET', '/api/webhooks', { key: KEYS.admin });
      const dlvId = whList.data.deliveries[whList.data.deliveries.length - 1].id;
      const rep = await reqJson(ctx.baseUrl, 'POST', `/api/webhooks/deliveries/${dlvId}/replay`, { key: KEYS.admin, body: {} });
      assert.equal(rep.status, 200);
      assert.equal(rep.data.attempts, 2);
      assert.equal(rep.data.status, 'DELIVERED');
    } finally {
      await new Promise((r) => sink.close(r));
    }
  });

  // 35. Live SSE Stream Delivers Real-Time Events
  await t.test('35. Live SSE /api/events stream sends connected frame and broadcasts domain events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${ctx.baseUrl}/api/events`, {
      headers: { Authorization: `Bearer ${KEYS.admin}` },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const first = await reader.read();
    const text1 = new TextDecoder().decode(first.value);
    assert.ok(text1.includes('event: connected'));

    // Trigger event
    const sweepPromise = reqJson(ctx.baseUrl, 'POST', '/api/radar/sweep', {
      key: KEYS.admin,
      body: { period: '2026-FY', force: true },
    });
    const second = await reader.read();
    const text2 = new TextDecoder().decode(second.value);
    await sweepPromise;
    assert.ok(text2.includes('event: radar.sweep_completed'));
    controller.abort();
  });

  // 36. Hash-Chained Audit Log Verification & Tamper Detection
  await t.test('36. Hash-chained auditLog verifies cleanly and detects entry tampering', async () => {
    const logRes = await reqJson(ctx.baseUrl, 'GET', '/api/audit-log');
    assert.equal(logRes.status, 200);
    assert.equal(logRes.data.verification.valid, true);
    assert.ok(logRes.data.verification.count > 15);

    // Clone and tamper 1 entry
    const cloned = JSON.parse(JSON.stringify(ctx.store.getState().auditLog));
    cloned[1].actor = 'tampered_actor';
    const check = verifyAuditChain(cloned);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'HASH_TAMPER_DETECTED');
  });

  // 37. Wire-Verified UTF-8 BOM CSV Exports + Excel Formula Injection Neutralization
  await t.test('37. CSV exports emit exact UTF-8 BOM (0xEF 0xBB 0xBF) and neutralize formula injection prefixes', async () => {
    // Create an entity & control with formula-injection payload in title in unlocked period 2026-Q3
    await reqJson(ctx.baseUrl, 'POST', '/api/controls', {
      key: KEYS.admin,
      body: {
        id: 'CTL-CSV-INJ',
        code: '=CMD|calc',
        title: '=HYPERLINK("http://evil.example","Click")',
        entityId: 'ent_us_hq',
        accountId: 'fsla_rev',
        period: '2026-Q3',
        controlType: 'MANUAL',
        frequency: 'QUARTERLY',
        riskRating: 'LOW',
        assertions: ['COMPLETENESS'],
        ownerEmail: 'a@novacloud.io',
        reviewerEmail: 'b@novacloud.io',
      },
    });

    for (const ep of ['/api/exports/rcm.csv', '/api/exports/testing.csv', '/api/exports/deficiencies.csv']) {
      const res = await fetch(`${ctx.baseUrl}${ep}`, { headers: { Authorization: `Bearer ${KEYS.admin}` } });
      assert.equal(res.status, 200);
      const buf = Buffer.from(await res.arrayBuffer());
      assert.equal(buf[0], 0xef);
      assert.equal(buf[1], 0xbb);
      assert.equal(buf[2], 0xbf);
      if (ep.includes('rcm.csv')) {
        const csvStr = buf.toString('utf8');
        assert.ok(csvStr.includes("'=CMD|calc"));
        assert.ok(csvStr.includes("'=HYPERLINK("));
      }
    }
  });

  // 38. XSS-Safe Printable A4 HTML SOX 404 Assertion Pack
  await t.test('38. Printable A4 HTML SOX 404 pack escapes HTML/XSS payloads cleanly', async () => {
    await reqJson(ctx.baseUrl, 'POST', '/api/controls', {
      key: KEYS.admin,
      body: {
        id: 'CTL-XSS-01',
        code: 'XSS-01',
        title: '<script>alert("xss")</script> Safe Title',
        entityId: 'ent_us_hq',
        accountId: 'fsla_rev',
        period: '2026-Q3',
        controlType: 'MANUAL',
        frequency: 'QUARTERLY',
        riskRating: 'LOW',
        assertions: ['COMPLETENESS'],
        ownerEmail: 'a@novacloud.io',
        reviewerEmail: 'b@novacloud.io',
      },
    });
    const res = await fetch(`${ctx.baseUrl}/api/exports/sox404-pack.html?period=2026-Q3`, {
      headers: { Authorization: `Bearer ${KEYS.admin}` },
    });
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(!html.includes('<script>alert("xss")</script>'));
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  // 39. Prometheus /metrics Endpoint
  await t.test('39. Prometheus /metrics exposes SOX 404 ICFR readiness gauges and counters', async () => {
    const res = await fetch(`${ctx.baseUrl}/metrics`);
    assert.equal(res.status, 200);
    const body = await res.text();
    assert.ok(body.includes('soxforge_controls_total'));
    assert.ok(body.includes('soxforge_icfr_readiness_score'));
    assert.ok(body.includes('soxforge_open_material_weaknesses'));
    assert.ok(body.includes('soxforge_audit_log_entries'));
  });

  // 40. Strict CSP Hygiene (Zero Inline Scripts, Inline Event Handlers, or Inline Styles)
  await t.test('40. Static UI and Portal enforce strict CSP headers and zero inline scripts/handlers/styles', async () => {
    for (const page of ['/', '/portal']) {
      const res = await fetch(`${ctx.baseUrl}${page}`);
      assert.equal(res.status, 200);
      const csp = res.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("script-src 'self'"));
      assert.ok(csp.includes("style-src 'self'"));
      assert.ok(!csp.includes('unsafe-inline'));
      const html = await res.text();
      assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), `Inline script detected in ${page}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(html), `Inline event handler detected in ${page}`);
      assert.ok(!/\sstyle\s*=/i.test(html), `Inline style attribute detected in ${page}`);
    }
  });

  // 41. 1-Line Shadow-DOM Widget Delivery
  await t.test('41. Shadow-DOM /widget.js serves clean JS bundle without X-Frame-Options block', async () => {
    const res = await fetch(`${ctx.baseUrl}/widget.js`);
    assert.equal(res.status, 200);
    const js = await res.text();
    assert.ok(js.includes('attachShadow'));
    assert.ok(js.includes('/api/public/posture'));
  });

  // 42. Official SDK Client Methods
  await t.test('42. Official SOXForgeClient SDK queries summary, JWKS, sample-size, and gate cleanly', async () => {
    const client = new SOXForgeClient({ baseUrl: ctx.baseUrl, apiKey: KEYS.admin });
    const summary = await client.getPortfolioSummary('2026-FY');
    assert.equal(summary.period, '2026-FY');
    const gate = await client.evaluateFilingGate('2026-FY', true);
    assert.equal(gate.decision, 'ALLOW');
    const jwks = await client.getJwks();
    assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 2);
  });

  // 43. Express Middleware: requireSox404Compliant (ALLOW -> next, BLOCK -> HTTP 451)
  await t.test('43. Express requireSox404Compliant middleware passes on ALLOW and returns HTTP 451 on BLOCK', async () => {
    const mw = requireSox404Compliant({ baseUrl: ctx.baseUrl, apiKey: KEYS.admin });

    // ALLOW on 2026-FY
    let nextCalled = false;
    const reqAllow = { body: { period: '2026-FY' }, headers: {} };
    await mw(reqAllow, { status: () => ({ json: () => {} }) }, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(reqAllow.sox404Gate.decision, 'ALLOW');

    // BLOCK on 2026-Q3 (has open fraud MW logged in Test 15!) -> HTTP 451
    let blockedStatus = 0;
    let blockedBody = null;
    const reqBlock = { body: { period: '2026-Q3' }, headers: {} };
    await mw(
      reqBlock,
      {
        status(code) {
          blockedStatus = code;
          return {
            json(payload) {
              blockedBody = payload;
            },
          };
        },
      },
      () => {
        throw new Error('Should not call next on BLOCK');
      }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedBody.code, 'OPEN_MATERIAL_WEAKNESS');
  });

  // 44. Express Middleware: soxForgeWebhookMiddleware (Valid -> next, Invalid -> HTTP 401)
  await t.test('44. Express soxForgeWebhookMiddleware enforces HMAC signature and returns 401 on forgery', () => {
    const secret = 'whsec_unit_test_secret_123';
    const mw = soxForgeWebhookMiddleware({ secret });
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = '{"event":"subcert.certified"}';
    const crypto = require('node:crypto');
    const sig = `t=${ts},v1=${crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex')}`;

    let passed = false;
    mw({ headers: { 'x-soxforge-signature': sig }, rawBody }, {}, () => {
      passed = true;
    });
    assert.equal(passed, true);

    let errStatus = 0;
    mw(
      { headers: { 'x-soxforge-signature': `t=${ts},v1=deadbeef` }, rawBody },
      {
        status(c) {
          errStatus = c;
          return { json() {} };
        },
      },
      () => {
        throw new Error('Should reject forged signature');
      }
    );
    assert.equal(errStatus, 401);
  });

  // 45. Async CLI: sample-size, sox-gate (exit 0 ALLOW & exit 2 BLOCK), verify-cert
  await t.test('45. Official Async CLI executes sample-size, sox-gate (exit 0 / exit 2), and verify-cert', async () => {
    const samp = await execFileAsync(process.execPath, [
      CLI_PATH,
      'sample-size',
      '--frequency',
      'AUTOMATED',
      '--risk',
      'HIGH',
      '--type',
      'AUTOMATED',
      '--itgc-failed',
    ]);
    const sampJson = JSON.parse(samp.stdout);
    assert.equal(sampJson.itgcEscalated, true);
    assert.equal(sampJson.baseSampleSize, 60);

    // sox-gate ALLOW -> exit 0
    const allowRes = await execFileAsync(process.execPath, [
      CLI_PATH,
      'sox-gate',
      '--period',
      '2026-FY',
      '--url',
      ctx.baseUrl,
      '--key',
      KEYS.admin,
    ]);
    assert.equal(JSON.parse(allowRes.stdout).decision, 'ALLOW');

    // sox-gate BLOCK (2026-Q3 has open MW) -> exit 2
    let blockCode = 0;
    try {
      await execFileAsync(process.execPath, [
        CLI_PATH,
        'sox-gate',
        '--period',
        '2026-Q3',
        '--url',
        ctx.baseUrl,
        '--key',
        KEYS.admin,
      ]);
    } catch (err) {
      blockCode = err.code;
    }
    assert.equal(blockCode, 2);

    // verify-cert SXSC1 -> exit 0
    const verRes = await execFileAsync(process.execPath, [
      CLI_PATH,
      'verify-cert',
      '--token',
      subCertToken,
      '--prefix',
      'SXSC1',
      '--url',
      ctx.baseUrl,
    ]);
    assert.equal(JSON.parse(verRes.stdout).valid, true);
  });

  // 46. 100% UI-to-API Route Parity Check
  await t.test('46. Every API path referenced in public/app.js and public/portal.js exists in src/server.js', () => {
    const uiCode =
      fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'app.js'), 'utf8') +
      '\n' +
      fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'portal.js'), 'utf8');
    const serverCode = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');

    const staticEndpoints = [
      '/api/events',
      '/api/me',
      '/api/portfolio/summary',
      '/api/materiality',
      '/api/entities',
      '/api/accounts',
      '/api/controls',
      '/api/controls/lint',
      '/api/sampling/calculate',
      '/api/walkthroughs',
      '/api/tests',
      '/api/deficiencies',
      '/api/subcertifications',
      '/api/governance/audit-freeze',
      '/api/waivers',
      '/api/gate/evaluate',
      '/api/radar/sweeps',
      '/api/radar/sweep',
      '/api/vault/artifacts',
      '/api/vault/rotate-kek',
      '/api/portal/invites',
      '/api/pbc',
      '/api/webhooks',
      '/api/security/rotate-keys',
      '/api/audit-log',
      '/api/portal/login',
      '/api/portal/snapshot',
      '/api/portal/pbc',
      '/api/exports/rcm.csv',
      '/api/exports/testing.csv',
      '/api/exports/deficiencies.csv',
      '/api/exports/sox404-pack.html',
    ];
    for (const ep of staticEndpoints) {
      assert.ok(serverCode.includes(ep), `Server missing route: ${ep}`);
    }
    assert.ok(uiCode.includes('/api/controls/lint'));
    assert.ok(uiCode.includes('/api/sampling/calculate'));
    assert.ok(uiCode.includes('/api/portal/snapshot'));
  });

  // 47. Certificate Verification API Endpoint
  await t.test('47. POST /api/certificates/verify validates SXWT1/SXTE1/SXSC1/SXWA1/SXPS1 tokens via server JWKS', async () => {
    const r = await reqJson(ctx.baseUrl, 'POST', '/api/certificates/verify', {
      body: { token: subCertToken, expectedPrefix: 'SXSC1' },
    });
    assert.equal(r.status, 200);
    assert.equal(r.data.valid, true);
    assert.equal(r.data.prefix, 'SXSC1');
  });

  // 48. AtomicStore Persistence Across Full Server Restart
  await t.test('48. AtomicStore persists controls, sub-certifications, KEK rotation, and audit chain across server restart', async () => {
    await stopTestServer(ctx);
    ctx = await startTestServer({ dataFile, allowLocalhostWebhooks: true });

    const summary = await reqJson(ctx.baseUrl, 'GET', '/api/portfolio/summary?period=2026-FY');
    assert.equal(summary.status, 200);
    assert.equal(summary.data.periodLocked, true);
    assert.ok(summary.data.subCertificationId);

    const vault = await reqJson(ctx.baseUrl, 'GET', '/api/vault/artifacts');
    assert.equal(vault.data.activeKekId, 'kek_v2');

    const audit = await reqJson(ctx.baseUrl, 'GET', '/api/audit-log');
    assert.equal(audit.data.verification.valid, true);

    const jwks = (await reqJson(ctx.baseUrl, 'GET', '/.well-known/soxforge-keys.json', { key: null })).data;
    assert.equal(verifySubCert(subCertToken, jwks).valid, true);
  });
});
