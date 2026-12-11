'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createApp } = require('../src/server');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const { scoreMisclassification, lintContractorAgreement } = require('../src/misclass-engine');
const { validateUsTin, computeW8ExpiryDate } = require('../src/tax-engine');
const {
  PayrollForgeClient,
  verifyMisclassCert,
  verifyPayoutCert,
  verify1099Cert,
  verifyWaiverCert,
  verifyPostureCert,
  requireContractorPayoutCleared,
  payrollForgeWebhookMiddleware,
} = require('../sdk');

const ADMIN_KEY = 'pf_admin_demo_key_2026';
const CONTROLLER_KEY = 'pf_controller_demo_key_2026';
const LEGAL_KEY = 'pf_legal_demo_key_2026';
const PEOPLE_KEY = 'pf_people_demo_key_2026';
const VN_MGR_KEY = 'pf_vn_mgr_demo_key_2026';
const AUDITOR_KEY = 'pf_auditor_demo_key_2026';

test('PayrollForge v1.0.0 — Complete 52-Test Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'payrollforge-test-'));
  const dataPath = path.join(tmpDir, 'state.json');

  const app = createApp({ dataPath, allowLocalhostWebhooks: true });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const adminClient = new PayrollForgeClient({ baseUrl, apiKey: ADMIN_KEY });
  const controllerClient = new PayrollForgeClient({ baseUrl, apiKey: CONTROLLER_KEY });
  const legalClient = new PayrollForgeClient({ baseUrl, apiKey: LEGAL_KEY });
  const peopleClient = new PayrollForgeClient({ baseUrl, apiKey: PEOPLE_KEY });
  const vnClient = new PayrollForgeClient({ baseUrl, apiKey: VN_MGR_KEY });
  const auditorClient = new PayrollForgeClient({ baseUrl, apiKey: AUDITOR_KEY });

  let createdAssessmentId = null;
  let certifiedBatchCert = null;
  let certified1099Cert = null;
  let portalSessionToken = null;
  let portalSessionJti = null;
  let createdWaiverId = null;
  let createdDisputeId = null;
  let createdVaultDocId = null;

  t.after(async () => {
    app.sseHub.closeAll();
    await new Promise((resolve) => app.server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint & seeded 4-country contractor overview', async () => {
    const h = await adminClient.health();
    assert.equal(h.status, 200);
    assert.equal(h.data.product, 'PayrollForge');
    assert.equal(h.data.contractors, 4);

    const ov = await adminClient.getOverview();
    assert.equal(ov.status, 200);
    assert.equal(ov.data.kpis.contractorCount, 4);
    assert.equal(ov.data.kpis.criticalMisclassCount, 1); // Oliver UK INSIDE_IR35
    assert.equal(ov.data.kpis.backupWithholdingActiveCount, 1); // Derek US missing W-9
    assert.equal(ov.data.auditChain.valid, true);
  });

  await t.test('02. Zero-eval Contract/SOW Linter catches missing IP, fixed hours & UK IR35 RoS', async () => {
    const badUk = lintContractorAgreement({
      country: 'GB',
      hasIpAssignment: false,
      hasIndependentStatusClause: true,
      hasRightOfSubstitution: false,
      contractText: 'Contractor must work 9-to-5 fixed core hours.',
    });
    assert.equal(badUk.passed, false);
    const codes = badUk.errors.map((e) => e.code);
    assert.ok(codes.includes('MISSING_IP_PIIA_CLAUSE'));
    assert.ok(codes.includes('FIXED_HOURS_EMPLOYMENT_LANGUAGE'));
    assert.ok(codes.includes('UK_IR35_MISSING_SUBSTITUTION'));

    const apiBad = await peopleClient.lintContract({
      country: 'GB',
      hasIpAssignment: true,
      hasIndependentStatusClause: true,
      hasRightOfSubstitution: false,
    });
    assert.equal(apiBad.status, 409);

    const goodUk = await peopleClient.lintContract({
      country: 'GB',
      hasIpAssignment: true,
      hasIndependentStatusClause: true,
      hasRightOfSubstitution: true,
      deliverableBasedMilestones: true,
    });
    assert.equal(goodUk.status, 200);
    assert.equal(goodUk.data.lint.passed, true);
  });

  await t.test('03. Contractor onboarding enforces Contract Linter gate (409 on defective MSA)', async () => {
    const badOnboard = await peopleClient.createContractor({
      legalName: 'Bad Clause Contractor GmbH',
      email: 'bad@example.de',
      country: 'DE',
      contractCheck: {
        hasIpAssignment: false,
        hasIndependentStatusClause: false,
      },
    });
    assert.equal(badOnboard.status, 409);
    assert.equal(badOnboard.data.error, 'AGREEMENT_LINT_FAILED');

    const okOnboard = await peopleClient.createContractor({
      id: 'ctr_de_klaus',
      legalName: 'Klaus Weber Engineering GmbH',
      email: 'klaus@weber-eng.example',
      country: 'DE',
      entityType: 'ENTITY',
      isUsPerson: false,
      usSourcedServices: true, // Tests Chapter 3 treaty vs 30% withholding
      defaultCurrency: 'EUR',
      annualContractValueCents: 11000000,
      contractCheck: {
        hasIpAssignment: true,
        hasIndependentStatusClause: true,
        deliverableBasedMilestones: true,
      },
    });
    assert.equal(okOnboard.status, 201);
    assert.equal(okOnboard.data.contractor.id, 'ctr_de_klaus');
  });

  await t.test('04. Deterministic US IRS 20-Factor / DOL Economic Reality scoring & BigInt penalty math', async () => {
    const low = scoreMisclassification({
      country: 'US',
      annualSpendCents: 10000000,
      factors: { singleClientShareBps: 3000, tenureMonths: 6 },
    });
    assert.equal(low.framework, 'US_IRS_DOL');
    assert.equal(low.riskTier, 'LOW');
    assert.equal(low.estimatedPenaltyExposureCents, 0);

    const critical = scoreMisclassification({
      country: 'US',
      annualSpendCents: 15000000, // $150,000
      factors: {
        fixedSchedule: true,
        directSupervision: true,
        companyToolsProvided: true,
        noRightOfSubstitution: true,
        integratedIntoCoreTeam: true,
        singleClientShareBps: 10000,
        paidByTimeNotDeliverable: true,
        noOpportunityForProfitLoss: true,
        tenureMonths: 30,
        indefiniteTerm: true,
        receivesEmployeeBenefits: true,
      },
    });
    assert.equal(critical.riskTier, 'CRITICAL');
    assert.equal(critical.recommendedAction, 'CONVERT_TO_EOR');
    assert.equal(critical.estimatedPenaltyExposureCents, 5700000); // 38% of $150,000 = $57,000.00 exact
  });

  await t.test('05. Deterministic UK HMRC IR35 CEST scoring & EU PE Risk detection', async () => {
    const inside = scoreMisclassification({
      country: 'GB',
      annualSpendCents: 20000000,
      factors: {
        fixedSchedule: true,
        directSupervision: true,
        noRightOfSubstitution: true,
        singleClientShareBps: 9500,
        paidByTimeNotDeliverable: true,
        tenureMonths: 26,
        hasSalesContractAuthority: true,
      },
    });
    assert.equal(inside.framework, 'UK_IR35');
    assert.equal(inside.ir35Status, 'INSIDE_IR35');
    assert.equal(inside.peRiskDetected, true);
    assert.equal(inside.estimatedPenaltyExposureCents, 8400000); // 42% of $200,000 = $84,000.00 exact
  });

  await t.test('06. Dual-Control SoD Misclassification Certification blocks self-approval & issues PFMC1', async () => {
    const draft = await peopleClient.createAssessment({
      contractorId: 'ctr_de_klaus',
      factors: { singleClientShareBps: 4000, tenureMonths: 4 },
      notes: 'Independent German GmbH serving 4 clients.',
    });
    assert.equal(draft.status, 201);
    createdAssessmentId = draft.data.assessment.id;

    // Legal Counsel creates another draft and tries to self-certify -> 409 SELF_APPROVAL_FORBIDDEN
    const selfDraft = await legalClient.createAssessment({
      contractorId: 'ctr_de_klaus',
      factors: { singleClientShareBps: 4000, tenureMonths: 4 },
    });
    const selfCert = await legalClient.certifyAssessment(selfDraft.data.assessment.id, 'Self attempt');
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.data.error, 'SELF_APPROVAL_FORBIDDEN');

    // Legal Counsel certifies People Ops draft -> 200 + Ed25519 PFMC1
    const certified = await legalClient.certifyAssessment(createdAssessmentId, 'Approved by General Counsel');
    assert.equal(certified.status, 200);
    assert.equal(certified.data.assessment.status, 'CERTIFIED');
    assert.ok(certified.data.assessment.certificate.token.startsWith('PFMC1.'));

    const jwks = (await adminClient.getJwks()).data;
    const offline = verifyMisclassCert(certified.data.assessment.certificate.token, jwks);
    assert.equal(offline.valid, true);
    assert.equal(offline.payload.contractorId, 'ctr_de_klaus');
  });

  await t.test('07. US W-9 TIN validator rejects invalid SSA/IRS prefixes & accepts valid EIN/SSN', async () => {
    assert.equal(validateUsTin('000-12-3456', 'SSN').valid, false);
    assert.equal(validateUsTin('666-12-3456', 'SSN').valid, false);
    assert.equal(validateUsTin('912-12-3456', 'SSN').valid, false);
    assert.equal(validateUsTin('07-1234567', 'EIN').valid, false);
    assert.equal(validateUsTin('84-1234567', 'EIN').valid, true);
    assert.equal(validateUsTin('123-45-6789', 'SSN').masked, '***-**-6789');

    const badW9 = await peopleClient.submitTaxForm('ctr_us_derek', {
      formType: 'W9',
      tin: '666-00-0000',
      tinType: 'SSN',
    });
    assert.equal(badW9.status, 422);
    assert.equal(badW9.data.error, 'INVALID_US_TIN');
  });

  await t.test('08. W-8BEN statutory 3-calendar-year expiry rule (Dec 31 of 3rd succeeding year)', async () => {
    assert.equal(computeW8ExpiryDate('2023-06-15'), '2026-12-31');
    assert.equal(computeW8ExpiryDate('2026-01-02'), '2029-12-31');

    // Submit W-8BEN-E for Klaus (DE, US-sourced services) WITHOUT treaty -> 30% Chapter 3 withholding
    const noTreaty = await peopleClient.submitTaxForm('ctr_de_klaus', {
      formType: 'W8BEN_E',
      foreignTin: 'DE-99887766',
      treatyClaimed: false,
      signedAt: '2026-05-01',
    });
    assert.equal(noTreaty.status, 200);
    assert.equal(noTreaty.data.taxForm.expiresOn, '2029-12-31');
    assert.equal(noTreaty.data.taxStatus.withholdingRateBps, 3000); // 30% Chapter 3!

    // Now claim US-Germany Tax Treaty Art. 7 -> drops to 0 bps!
    const withTreaty = await peopleClient.submitTaxForm('ctr_de_klaus', {
      formType: 'W8BEN_E',
      foreignTin: 'DE-99887766',
      treatyClaimed: true,
      signedAt: '2026-05-01',
    });
    assert.equal(withTreaty.status, 200);
    assert.equal(withTreaty.data.taxStatus.withholdingRateBps, 0);
  });

  await t.test('09. Mandatory 24% IRS §3406 Backup Withholding on US contractor without W-9', async () => {
    // Seeded Derek has no W-9 -> 24% backup withholding
    const calc = await adminClient.calcWithholding({
      contractorId: 'ctr_us_derek',
      grossUsdCents: 1000000, // $10,000.00
    });
    assert.equal(calc.status, 200);
    assert.equal(calc.data.withholdingRateBps, 2400);
    assert.equal(calc.data.withheldUsdCents, 240000); // $2,400.00 exact
    assert.equal(calc.data.netUsdCents, 760000);       // $7,600.00 exact
  });

  await t.test('10. Expired W-8BEN blocks payout gate (451) & triggers withholding until renewed', async () => {
    // Submit an expired W-8BEN for Klaus (signed 2021-02-01 -> expired 2024-12-31)
    const expRes = await peopleClient.submitTaxForm('ctr_de_klaus', {
      formType: 'W8BEN_E',
      foreignTin: 'DE-99887766',
      treatyClaimed: true,
      signedAt: '2021-02-01',
    });
    assert.equal(expRes.status, 200);
    assert.equal(expRes.data.taxStatus.status, 'EXPIRED_W8');

    const gate = await adminClient.checkPayoutGate('ctr_de_klaus');
    assert.equal(gate.status, 451);
    assert.ok(gate.data.reasons.some((r) => r.code === 'EXPIRED_W8'));

    // Renew W-8BEN-E -> clears gate
    await peopleClient.submitTaxForm('ctr_de_klaus', {
      formType: 'W8BEN_E',
      foreignTin: 'DE-99887766',
      treatyClaimed: true,
      signedAt: '2026-06-01',
    });
    const clearedGate = await adminClient.checkPayoutGate('ctr_de_klaus');
    assert.equal(clearedGate.status, 200);
    assert.equal(clearedGate.data.cleared, true);
  });

  await t.test('11. Multi-Currency BigInt FX Lock & Invoice Idempotency Key deduplication', async () => {
    const first = await peopleClient.ingestInvoice({
      idempotencyKey: 'idem-klaus-2026-11',
      contractorId: 'ctr_de_klaus',
      period: '2026-11',
      milestoneTitle: 'Kubernetes Control Plane Migration',
      invoiceNumber: 'KWE-2026-011',
      currency: 'EUR',
      amountMinor: 1000000, // EUR 10,000.00 @ 1.085000 = $10,850.00 exact
    });
    assert.equal(first.status, 201);
    assert.equal(first.data.deduplicated, false);
    assert.equal(first.data.invoice.grossUsdCents, 1085000);

    const dup = await peopleClient.ingestInvoice({
      idempotencyKey: 'idem-klaus-2026-11',
      contractorId: 'ctr_de_klaus',
      period: '2026-11',
      milestoneTitle: 'Duplicate Retry',
      currency: 'EUR',
      amountMinor: 1000000,
    });
    assert.equal(dup.status, 200);
    assert.equal(dup.data.deduplicated, true);
    assert.equal(dup.data.invoice.id, first.data.invoice.id);
  });

  await t.test('12. Payout Batch blocks INSIDE_IR35 contractor (409 PAYOUT_COMPLIANCE_GATE_BLOCKED)', async () => {
    const oliverInv = await peopleClient.ingestInvoice({
      contractorId: 'ctr_uk_oliver',
      period: '2026-12',
      milestoneTitle: 'Monthly Retainer',
      currency: 'GBP',
      amountMinor: 1000000, // GBP 10,000 -> $12,700
    });
    assert.equal(oliverInv.status, 201);

    const blockedBatch = await peopleClient.createPayoutBatch({
      period: '2026-12',
      invoiceIds: [oliverInv.data.invoice.id],
    });
    assert.equal(blockedBatch.status, 409);
    assert.equal(blockedBatch.data.error, 'PAYOUT_COMPLIANCE_GATE_BLOCKED');
  });

  await t.test('13. Dual-Control SoD Payout Batch Certification posts balanced Double-Entry JE & PFPY1', async () => {
    // Draft 2026-11 batch containing Linh (VND -> $5,850.00) + Klaus (EUR -> $10,850.00) = $16,700.00
    const draft = await peopleClient.createPayoutBatch({
      period: '2026-11',
      title: 'November 2026 International Settlement',
    });
    assert.equal(draft.status, 201);
    const batchId = draft.data.batch.id;
    assert.equal(draft.data.batch.totalGrossUsdCents, 1670000);

    // Controller drafts a batch and attempts self-certify -> test SoD on existing People Ops batch via Admin/Controller
    // First test People Ops cannot certify (RBAC 403)
    const forbiddenCert = await peopleClient.certifyPayoutBatch(batchId);
    assert.equal(forbiddenCert.status, 403);

    // Controller certifies People Ops batch -> 200 + Balanced JE + PFPY1
    const cert = await controllerClient.certifyPayoutBatch(batchId);
    assert.equal(cert.status, 200);
    assert.equal(cert.data.batch.status, 'CERTIFIED');
    assert.equal(cert.data.batch.journalEntry.balanced, true);
    assert.equal(cert.data.batch.journalEntry.totalDebitsCents, cert.data.batch.journalEntry.totalCreditsCents);
    assert.ok(cert.data.batch.certificate.token.startsWith('PFPY1.'));
    certifiedBatchCert = cert.data.batch.certificate.token;

    const jwks = (await adminClient.getJwks()).data;
    const offline = verifyPayoutCert(certifiedBatchCert, jwks);
    assert.equal(offline.valid, true);
    assert.equal(offline.payload.totalGrossUsdCents, 1670000);
  });

  await t.test('14. Controller cannot self-certify own drafted Payout Batch (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    const inv = await peopleClient.ingestInvoice({
      contractorId: 'ctr_us_maya',
      period: '2026-09',
      milestoneTitle: 'SOC2 Security Review',
      currency: 'USD',
      amountMinor: 300000,
    });
    const ctrlDraft = await controllerClient.createPayoutBatch({
      period: '2026-09',
      invoiceIds: [inv.data.invoice.id],
    });
    assert.equal(ctrlDraft.status, 201);
    const selfAttempt = await controllerClient.certifyPayoutBatch(ctrlDraft.data.batch.id);
    assert.equal(selfAttempt.status, 409);
    assert.equal(selfAttempt.data.error, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('15. IRS 1099-NEC $600 threshold & Box 4 Backup Withholding summary + Dual-Control PF1099', async () => {
    const summary = await adminClient.get1099Summary(2026);
    assert.equal(summary.status, 200);
    const maya = summary.data.filings1099Nec.find((f) => f.contractorId === 'ctr_us_maya');
    const derek = summary.data.filings1099Nec.find((f) => f.contractorId === 'ctr_us_derek');
    assert.ok(maya && maya.filingRequired);
    assert.equal(maya.box1NonemployeeCompCents, 1200000);
    assert.equal(maya.box4FederalTaxWithheldCents, 0);
    assert.ok(derek && derek.filingRequired);
    assert.equal(derek.box1NonemployeeCompCents, 500000);
    assert.equal(derek.box4FederalTaxWithheldCents, 120000); // 24% of $5,000 = $1,200

    // People Ops prepares Derek's 1099-NEC, Controller certifies PF1099
    const prep = await peopleClient.prepareTaxFiling({ contractorId: 'ctr_us_derek', taxYear: 2026 });
    assert.equal(prep.status, 201);
    const filingId = prep.data.filing.id;

    // Controller self-prepare test via Maya
    const ctrlPrep = await controllerClient.prepareTaxFiling({ contractorId: 'ctr_us_maya', taxYear: 2026 });
    const selfCert = await controllerClient.certifyTaxFiling(ctrlPrep.data.filing.id);
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.data.error, 'SELF_APPROVAL_FORBIDDEN');

    const cert = await controllerClient.certifyTaxFiling(filingId);
    assert.equal(cert.status, 200);
    assert.ok(cert.data.filing.certificate.token.startsWith('PF1099.'));
    certified1099Cert = cert.data.filing.certificate.token;

    const jwks = (await adminClient.getJwks()).data;
    assert.equal(verify1099Cert(certified1099Cert, jwks).valid, true);
  });

  await t.test('16. Dual-Control SoD Compliance Waiver (PFWA1) unlocks INSIDE_IR35 transition & revokes cleanly', async () => {
    // Initially Oliver UK is blocked (451)
    assert.equal((await adminClient.checkPayoutGate('ctr_uk_oliver')).status, 451);

    // People Ops requests 30-day EOR transition waiver
    const reqRes = await peopleClient.request('POST', '/api/waivers', {
      contractorId: 'ctr_uk_oliver',
      scope: 'MISCLASS_GATE',
      reason: 'UK EOR employment contract signed; 30-day transition bridge approved.',
      ttlDays: 30,
    });
    assert.equal(reqRes.status, 201);
    createdWaiverId = reqRes.data.waiver.id;

    // Legal Counsel cannot self-approve own waiver
    const legalReq = await legalClient.request('POST', '/api/waivers', {
      contractorId: 'ctr_uk_oliver',
      scope: 'MISCLASS_GATE',
      reason: 'Self-requested waiver test justification text.',
    });
    const selfApprove = await legalClient.request('POST', `/api/waivers/${legalReq.data.waiver.id}/approve`, {});
    assert.equal(selfApprove.status, 409);

    // Legal Counsel approves People Ops waiver -> PFWA1 issued & Oliver gate unlocks!
    const approved = await legalClient.request('POST', `/api/waivers/${createdWaiverId}/approve`, {});
    assert.equal(approved.status, 200);
    assert.ok(approved.data.waiver.certificate.token.startsWith('PFWA1.'));
    assert.equal(verifyWaiverCert(approved.data.waiver.certificate.token, (await adminClient.getJwks()).data).valid, true);

    assert.equal((await adminClient.checkPayoutGate('ctr_uk_oliver')).status, 200);

    // Revoke waiver -> Oliver immediately blocked again (451)
    const rev = await legalClient.request('POST', `/api/waivers/${createdWaiverId}/revoke`, { reason: 'Bridge closed' });
    assert.equal(rev.status, 200);
    assert.equal((await adminClient.checkPayoutGate('ctr_uk_oliver')).status, 451);
  });

  await t.test('17. Global Regulatory Audit Freeze blocks ingestion, batches & payout gate (423/451)', async () => {
    const on = await adminClient.request('POST', '/api/governance/audit-freeze', {
      active: true,
      reason: 'IRS Form 1099 Audit Hold',
    });
    assert.equal(on.status, 200);
    assert.equal(on.data.globalAuditFreeze.active, true);

    const blockedInv = await peopleClient.ingestInvoice({
      contractorId: 'ctr_us_maya',
      period: '2026-12',
      milestoneTitle: 'Blocked during freeze',
      amountMinor: 100000,
    });
    assert.equal(blockedInv.status, 423);
    assert.equal(blockedInv.data.error, 'AUDIT_FREEZE_ACTIVE');

    const gate = await adminClient.checkPayoutGate('ctr_us_maya', '2026-10');
    assert.equal(gate.status, 451);
    assert.ok(gate.data.reasons.some((r) => r.code === 'AUDIT_FREEZE_ACTIVE'));

    // Lift freeze
    const off = await adminClient.request('POST', '/api/governance/audit-freeze', { active: false });
    assert.equal(off.status, 200);
    assert.equal((await adminClient.checkPayoutGate('ctr_us_maya', '2026-10')).status, 200);
  });

  await t.test('18. Contractor Dispute blocks Payout Gate (451) until Controller resolves it', async () => {
    const dsp = await peopleClient.request('POST', '/api/disputes', {
      contractorId: 'ctr_us_maya',
      category: 'WITHHOLDING_OR_FX',
      description: 'Verify October milestone bonus line item',
      disputedAmountUsdCents: 50000,
    });
    assert.equal(dsp.status, 201);
    createdDisputeId = dsp.data.dispute.id;

    const blocked = await adminClient.checkPayoutGate('ctr_us_maya', '2026-10');
    assert.equal(blocked.status, 451);
    assert.ok(blocked.data.reasons.some((r) => r.code === 'OPEN_PAYMENT_DISPUTE'));

    const resolved = await controllerClient.request('POST', `/api/disputes/${createdDisputeId}/resolve`, {
      resolutionNote: 'Confirmed bonus scheduled in November batch.',
    });
    assert.equal(resolved.status, 200);
    assert.equal((await adminClient.checkPayoutGate('ctr_us_maya', '2026-10')).status, 200);
  });

  await t.test('19. 24h-Cooldown Compliance Posture Radar Sweep issues PFPS1 & enforces 429 cooldown', async () => {
    const first = await controllerClient.runRadarSweep({});
    assert.equal(first.status, 200);
    assert.ok(first.data.sweep.certificate.token.startsWith('PFPS1.'));
    assert.ok(first.data.sweep.alerts.some((a) => a.code === 'W8_EXPIRING_SOON'));
    assert.ok(first.data.sweep.alerts.some((a) => a.code === 'IRS_24PCT_BACKUP_WITHHOLDING'));
    assert.equal(verifyPostureCert(first.data.sweep.certificate.token, (await adminClient.getJwks()).data).valid, true);

    // Second sweep within 24h blocked with 429
    const second = await controllerClient.runRadarSweep({});
    assert.equal(second.status, 429);
    assert.equal(second.data.error, 'RADAR_COOLDOWN_ACTIVE');

    // Admin force override succeeds
    const forced = await adminClient.runRadarSweep({ force: true });
    assert.equal(forced.status, 200);
  });

  await t.test('20. Dual-Key Ed25519 JWKS Rotation keeps old certs valid while issuing new kid', async () => {
    const beforeJwks = (await adminClient.getJwks()).data;
    const oldKid = beforeJwks.keys[0].kid;

    const rot = await adminClient.request('POST', '/api/keys/rotate', {});
    assert.equal(rot.status, 200);
    assert.notEqual(rot.data.newKid, oldKid);
    assert.equal(rot.data.jwks.keys.length, 2);

    // Old PFPY1 cert still verifies offline against rotated JWKS!
    const oldCheck = verifyPayoutCert(certifiedBatchCert, rot.data.jwks);
    assert.equal(oldCheck.valid, true);
    assert.equal(oldCheck.kid, oldKid);
  });

  await t.test('21. AES-256-GCM AAD 7-Year Tax Vault encrypt/decrypt round-trip & SHA-256 integrity', async () => {
    const secretPayload = 'IRS Form W-8BEN-E | Klaus Weber GmbH | FTIN: DE-99887766 | Signed 2026-06-01';
    const stored = await peopleClient.request('POST', '/api/vault/documents', {
      contractorId: 'ctr_de_klaus',
      docType: 'W8BEN_E',
      title: 'Signed W-8BEN-E (Klaus Weber GmbH)',
      content: secretPayload,
      legalHold: true,
    });
    assert.equal(stored.status, 201);
    createdVaultDocId = stored.data.document.id;

    const dec = await controllerClient.request('GET', `/api/vault/documents/${createdVaultDocId}/decrypt`);
    assert.equal(dec.status, 200);
    assert.equal(dec.data.document.content, secretPayload);
    assert.equal(dec.data.document.integrityVerified, true);
  });

  await t.test('22. Vault KEK Re-Wrap Rotation re-wraps all contractor DEKs seamlessly', async () => {
    const before = (await adminClient.request('GET', '/api/vault/documents')).data.activeKekId;
    const rot = await adminClient.request('POST', '/api/vault/rotate-kek', {});
    assert.equal(rot.status, 200);
    assert.notEqual(rot.data.activeKekId, before);
    assert.ok(rot.data.rewrappedCount >= 3);

    const dec = await adminClient.request('GET', `/api/vault/documents/${createdVaultDocId}/decrypt`);
    assert.equal(dec.status, 200);
    assert.equal(dec.data.document.kekId, rot.data.activeKekId);
  });

  await t.test('23. Vault AAD/Ciphertext Tamper Detection returns 422 VAULT_TAMPER_DETECTED', async () => {
    const stored = await peopleClient.request('POST', '/api/vault/documents', {
      contractorId: 'ctr_us_maya',
      docType: 'PIIA',
      title: 'Tamper Probe PIIA',
      content: 'Original immutable invention assignment',
      legalHold: false,
    });
    const probeId = stored.data.document.id;
    const rawDoc = app.store.state.vault.documents.find((d) => d.id === probeId);
    // Flip a hex nibble in ciphertext
    rawDoc.ciphertextHex = (rawDoc.ciphertextHex[0] === 'a' ? 'b' : 'a') + rawDoc.ciphertextHex.slice(1);

    const dec = await adminClient.request('GET', `/api/vault/documents/${probeId}/decrypt`);
    assert.equal(dec.status, 422);
    assert.equal(dec.data.error, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('24. Vault 7-Year IRS Legal Hold blocks shred (409) & lifts to allow crypto-shred (410)', async () => {
    const blocked = await adminClient.request('POST', `/api/vault/documents/${createdVaultDocId}/shred`, {});
    assert.equal(blocked.status, 409);
    assert.equal(blocked.data.error, 'LEGAL_HOLD_ACTIVE');

    const lift = await adminClient.request('POST', `/api/vault/documents/${createdVaultDocId}/legal-hold`, {
      legalHold: false,
      reason: 'Statutory 7-year period elapsed (test lift)',
    });
    assert.equal(lift.status, 200);
    assert.equal(lift.data.document.legalHold, false);

    const shredded = await adminClient.request('POST', `/api/vault/documents/${createdVaultDocId}/shred`, {});
    assert.equal(shredded.status, 200);
    assert.equal(shredded.data.document.shredded, true);

    const readAfter = await adminClient.request('GET', `/api/vault/documents/${createdVaultDocId}/decrypt`);
    assert.equal(readAfter.status, 410);
    assert.equal(readAfter.data.error, 'VAULT_SHREDDED');
  });

  await t.test('25. Zero-Leakage Salted-Scrypt PIN-Gated Contractor Portal Auth (PFCP1)', async () => {
    const badPin = await fetch(`${baseUrl}/api/portal/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteCode: 'MAYA-2026-PORTAL', pin: '000000' }),
    });
    assert.equal(badPin.status, 401);

    const okRes = await fetch(`${baseUrl}/api/portal/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteCode: 'MAYA-2026-PORTAL', pin: '739204' }),
    });
    assert.equal(okRes.status, 200);
    const data = await okRes.json();
    assert.ok(data.token.startsWith('PFCP1.'));
    assert.equal(data.contractor.id, 'ctr_us_maya');
    // Zero-leakage check: internal misclassification penalty exposure / risk notes never exposed to contractor!
    assert.equal(data.contractor.estimatedPenaltyExposureCents, undefined);
    assert.equal(data.contractor.misclassScore, undefined);
    portalSessionToken = data.token;
    portalSessionJti = data.jti;
  });

  await t.test('26. Contractor Portal Zero-Leakage Isolation blocks cross-contractor inspection (403)', async () => {
    const me = await fetch(`${baseUrl}/api/portal/me`, {
      headers: { Authorization: `Bearer ${portalSessionToken}` },
    });
    assert.equal(me.status, 200);
    const meJson = await me.json();
    assert.ok(meJson.invoices.every((i) => i.contractorId === 'ctr_us_maya'));

    const cross = await fetch(`${baseUrl}/api/portal/me?contractorId=ctr_uk_oliver`, {
      headers: { Authorization: `Bearer ${portalSessionToken}` },
    });
    assert.equal(cross.status, 403);
    const crossJson = await cross.json();
    assert.equal(crossJson.error, 'CROSS_CONTRACTOR_FORBIDDEN');
  });

  await t.test('27. Contractor Portal Self-Service Invoice & Dispute submission stay pinned to own ID', async () => {
    const inv = await fetch(`${baseUrl}/api/portal/me/invoices`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${portalSessionToken}` },
      body: JSON.stringify({ period: '2026-12', milestoneTitle: 'Portal Submitted Deliverable', amountMinor: 250000 }),
    });
    assert.equal(inv.status, 201);
    const invJson = await inv.json();
    assert.equal(invJson.invoice.contractorId, 'ctr_us_maya');
    assert.equal(invJson.invoice.status, 'PENDING_APPROVAL');

    // Cross-contractor invoice spoof attempt -> 403
    const spoof = await fetch(`${baseUrl}/api/portal/me/invoices`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${portalSessionToken}` },
      body: JSON.stringify({ contractorId: 'ctr_vn_linh', period: '2026-12', amountMinor: 100000 }),
    });
    assert.equal(spoof.status, 403);
  });

  await t.test('28. Contractor Portal Instant JTI Revocation immediately invalidates active session (401)', async () => {
    const rev = await adminClient.request('POST', '/api/portal/revoke', { jti: portalSessionJti });
    assert.equal(rev.status, 200);
    assert.equal(rev.data.revoked, true);

    const after = await fetch(`${baseUrl}/api/portal/me`, {
      headers: { Authorization: `Bearer ${portalSessionToken}` },
    });
    assert.equal(after.status, 401);
    const body = await after.json();
    assert.equal(body.error, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('29. 6-Role Country-Scoped RBAC isolates VN Country Manager & restricts Auditor', async () => {
    // VN Country Manager sees ONLY VN contractors
    const vnList = await vnClient.listContractors();
    assert.equal(vnList.status, 200);
    assert.ok(vnList.data.contractors.length >= 1);
    assert.ok(vnList.data.contractors.every((c) => c.country === 'VN'));

    // VN Country Manager blocked from US contractor (403 COUNTRY_SCOPE_FORBIDDEN)
    const vnCross = await vnClient.request('GET', '/api/contractors/ctr_us_maya');
    assert.equal(vnCross.status, 403);
    assert.equal(vnCross.data.error, 'COUNTRY_SCOPE_FORBIDDEN');

    // Auditor is strictly read-only: can read audit log, cannot decrypt vault or mutate contractors
    const audRead = await auditorClient.request('GET', '/api/audit');
    assert.equal(audRead.status, 200);
    const audWrite = await auditorClient.createContractor({ legalName: 'Nope', email: 'no@e.com', country: 'US' });
    assert.equal(audWrite.status, 403);
    const audDecrypt = await auditorClient.request('GET', '/api/vault/documents/vdoc_seed_maya_w9/decrypt');
    assert.equal(audDecrypt.status, 403);
  });

  await t.test('30. Prototype-Pollution Defense blocks __proto__, constructor & prototype keys (400)', async () => {
    const rawRes = await fetch(`${baseUrl}/api/contractors`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': ADMIN_KEY },
      body: '{"legalName":"Evil","__proto__":{"polluted":true}}',
    });
    assert.equal(rawRes.status, 400);
    const json = await rawRes.json();
    assert.equal(json.error, 'PROTOTYPE_POLLUTION_BLOCKED');
    assert.equal(({}).polluted, undefined);
  });

  await t.test('31. Protocol-First, Obfuscated-IP & Hex IPv4-Mapped IPv6 SSRF Defense', async () => {
    assert.throws(() => validateOutboundUrl('file:///etc/passwd'), (e) => e.code === 'SSRF_PROTOCOL_BLOCKED');
    assert.throws(() => validateOutboundUrl('gopher://127.0.0.1:6379/'), (e) => e.code === 'SSRF_PROTOCOL_BLOCKED');
    assert.throws(() => validateOutboundUrl('http://2130706433/hook'), (e) => e.code === 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.throws(() => validateOutboundUrl('http://0x7f000001/hook'), (e) => e.code === 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.throws(() => validateOutboundUrl('http://0177.0.0.1/hook'), (e) => e.code === 'SSRF_OBFUSCATED_IP_BLOCKED');
    assert.throws(() => validateOutboundUrl('http://169.254.169.254/latest/meta-data/'), (e) => e.code === 'SSRF_PRIVATE_IP_BLOCKED');
    assert.throws(() => validateOutboundUrl('http://[::ffff:7f00:1]/hook'), (e) => e.code === 'SSRF_PRIVATE_IP_BLOCKED');
    assert.throws(() => validateOutboundUrl('http://[::ffff:a9fe:a9fe]/hook'), (e) => e.code === 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.acme-erp.example/payroll'), 'https://hooks.acme-erp.example/payroll');
  });

  await t.test('32. Live Dual-Secret HMAC Webhook Delivery, Secret Rotation & 1-Click Replay', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: body, parsed: JSON.parse(body) });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((r) => sink.listen(0, '127.0.0.1', r));
    const sinkPort = sink.address().port;

    try {
      const epRes = await adminClient.request('POST', '/api/webhooks', {
        name: 'ERP Payout Sink',
        url: `http://127.0.0.1:${sinkPort}/hook`,
        events: ['*'],
      });
      assert.equal(epRes.status, 201);
      const whId = epRes.data.webhook.id;
      const oldSecret = epRes.data.webhook.secret;

      // Rotate secret so dual-secret grace header contains 2 v1= signatures
      const rotRes = await adminClient.request('POST', `/api/webhooks/${whId}/rotate-secret`, {});
      assert.equal(rotRes.status, 200);
      const newSecret = rotRes.data.webhook.secret;

      // Trigger a radar sweep event -> delivers live webhook
      await adminClient.runRadarSweep({ force: true });
      assert.ok(received.length >= 1);
      const latest = received[received.length - 1];
      const sigHeader = latest.headers['x-payrollforge-signature'];
      assert.equal(sigHeader.split(',').length, 2);

      // Verify both old and new secret validate via official middleware
      let nextCalled = false;
      const mw = payrollForgeWebhookMiddleware({ secrets: [oldSecret] });
      mw({ headers: latest.headers, rawBody: latest.rawBody }, { status: () => ({ json: () => {} }) }, () => { nextCalled = true; });
      assert.equal(nextCalled, true);

      let nextNew = false;
      const mwNew = payrollForgeWebhookMiddleware({ secrets: [newSecret] });
      mwNew({ headers: latest.headers, rawBody: latest.rawBody }, { status: () => ({ json: () => {} }) }, () => { nextNew = true; });
      assert.equal(nextNew, true);

      // Replay delivery
      const list = (await adminClient.request('GET', '/api/webhooks')).data;
      const firstDeliveryId = list.deliveries[0].id;
      const replay = await adminClient.request('POST', `/api/webhooks/deliveries/${firstDeliveryId}/replay`, {});
      assert.equal(replay.status, 200);
      assert.equal(replay.data.delivery.status, 'DELIVERED');
    } finally {
      await new Promise((r) => sink.close(r));
    }
  });

  await t.test('33. Live Server-Sent Events (/api/events) delivers connected & live event frames', async () => {
    const frames = await new Promise((resolve, reject) => {
      const req = http.get(`${baseUrl}/api/events`, { headers: { 'X-API-Key': ADMIN_KEY } }, (res) => {
        assert.equal(res.statusCode, 200);
        let buf = '';
        res.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          if (buf.includes('event: connected') && !buf.includes('event: radar.sweep_completed')) {
            adminClient.runRadarSweep({ force: true }).catch(reject);
          }
          if (buf.includes('event: radar.sweep_completed')) {
            req.destroy();
            resolve(buf);
          }
        });
      });
      req.on('error', (err) => { if (err.code !== 'ECONNRESET') reject(err); });
      setTimeout(() => { req.destroy(); reject(new Error('SSE timeout')); }, 3000);
    });
    assert.ok(frames.includes('event: connected'));
    assert.ok(frames.includes('event: radar.sweep_completed'));
  });

  await t.test('34. Raw Wire-Byte UTF-8 BOM CSV Export & Excel Formula-Injection Neutralization', async () => {
    // Onboard a contractor with formula-injection payload in legalName
    await peopleClient.createContractor({
      id: 'ctr_csv_evil',
      legalName: '=HYPERLINK("http://evil.example","Click")',
      email: 'evil@example.com',
      country: 'US',
    });

    for (const ep of ['/api/exports/contractors.csv', '/api/exports/payouts.csv', '/api/exports/1099-nec.csv', '/api/exports/withholding-je.csv']) {
      const res = await fetch(`${baseUrl}${ep}`, { headers: { 'X-API-Key': ADMIN_KEY } });
      assert.equal(res.status, 200);
      const raw = new Uint8Array(await res.arrayBuffer());
      // Assert exact raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF)
      assert.equal(raw[0], 0xef);
      assert.equal(raw[1], 0xbb);
      assert.equal(raw[2], 0xbf);
      if (ep.includes('contractors.csv')) {
        const text = Buffer.from(raw.slice(3)).toString('utf8');
        assert.ok(text.includes("'=HYPERLINK("));
      }
    }
  });

  await t.test('35. XSS-Safe Printable A4 Audit Dossier HTML & Prometheus /metrics', async () => {
    await peopleClient.createContractor({
      id: 'ctr_xss_probe',
      legalName: '<script>alert("xss")</script> Safe LLC',
      email: 'xss@example.com',
      country: 'US',
    });

    const htmlRes = await fetch(`${baseUrl}/api/exports/audit-dossier.html?taxYear=2026`, {
      headers: { 'X-API-Key': ADMIN_KEY },
    });
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(!html.includes('<script>alert("xss")</script>'));
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const metRes = await fetch(`${baseUrl}/metrics`);
    assert.equal(metRes.status, 200);
    const metrics = await metRes.text();
    assert.ok(metrics.includes('payrollforge_contractors_total'));
    assert.ok(metrics.includes('payrollforge_tax_withheld_usd_cents'));
  });

  await t.test('36. Express Middlewares (requireContractorPayoutCleared 451/200)', async () => {
    const mw = requireContractorPayoutCleared({ client: adminClient });

    // Blocked contractor (Oliver INSIDE_IR35) -> HTTP 451
    let blockedStatus = null;
    let blockedBody = null;
    await mw(
      { body: { contractorId: 'ctr_uk_oliver' } },
      { status: (s) => { blockedStatus = s; return { json: (b) => { blockedBody = b; } }; } },
      () => { assert.fail('Should not call next for blocked contractor'); }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedBody.error, 'CONTRACTOR_PAYOUT_GATE_BLOCKED');

    // Cleared contractor (Maya 2026-10 certified batch) -> calls next()
    let allowed = false;
    const reqObj = { body: { contractorId: 'ctr_us_maya', period: '2026-10' } };
    await mw(
      reqObj,
      { status: () => ({ json: () => {} }) },
      () => { allowed = true; }
    );
    assert.equal(allowed, true);
    assert.equal(reqObj.contractorPayoutGate.cleared, true);
  });

  await t.test('37. Official Async CLI (status, score-misclass, lint-contract, payout-gate 0/2, verify-cert)', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'payrollforge.js');

    const statusRun = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl]);
    assert.equal(JSON.parse(statusRun.stdout).product, 'PayrollForge');

    // payout-gate ALLOW -> exit 0
    const allowRun = await execFileAsync(process.execPath, [
      cliPath, 'payout-gate', '--contractor', 'ctr_us_maya', '--period', '2026-10', '--url', baseUrl, '--api-key', ADMIN_KEY,
    ]);
    assert.equal(JSON.parse(allowRun.stdout).decision, 'ALLOW');

    // payout-gate BLOCK (Oliver INSIDE_IR35) -> exit 2
    await assert.rejects(
      execFileAsync(process.execPath, [
        cliPath, 'payout-gate', '--contractor', 'ctr_uk_oliver', '--url', baseUrl, '--api-key', ADMIN_KEY,
      ]),
      (err) => err.code === 2
    );

    // verify-cert offline via CLI -> exit 0
    const certRun = await execFileAsync(process.execPath, [
      cliPath, 'verify-cert', '--token', certifiedBatchCert, '--prefix', 'PFPY1', '--url', baseUrl,
    ]);
    assert.equal(JSON.parse(certRun.stdout).valid, true);

    // lint-contract UK missing RoS -> exit 2
    await assert.rejects(
      execFileAsync(process.execPath, [cliPath, 'lint-contract', '--country', 'GB', '--has-substitution', 'false']),
      (err) => err.code === 2
    );
  });

  await t.test('38. Strict CSP Security Headers & Static Asset Hygiene (zero inline JS/CSS/handlers/innerHTML)', async () => {
    const idxRes = await fetch(`${baseUrl}/`);
    assert.equal(idxRes.status, 200);
    const csp = idxRes.headers.get('content-security-policy');
    assert.ok(csp && csp.includes("script-src 'self'") && csp.includes("style-src 'self'"));
    assert.equal(idxRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(idxRes.headers.get('x-content-type-options'), 'nosniff');

    const publicDir = path.join(__dirname, '..', 'public');
    for (const f of ['index.html', 'portal.html']) {
      const html = fs.readFileSync(path.join(publicDir, f), 'utf8');
      assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), `${f} must not contain inline <script>`);
      assert.ok(!/<style[\s>]/i.test(html), `${f} must not contain inline <style>`);
      assert.ok(!/\son[a-z]+\s*=/i.test(html), `${f} must not contain inline event handlers`);
      assert.ok(!/\sstyle\s*=/i.test(html), `${f} must not contain inline style= attributes`);
    }
    for (const f of ['app.js', 'portal.js', 'widget.js']) {
      const js = fs.readFileSync(path.join(publicDir, f), 'utf8');
      assert.ok(!/\.innerHTML\s*=/.test(js), `${f} must not use innerHTML`);
    }
  });

  await t.test('39. Public Shadow-DOM Posture Widget (/widget.js & /api/public/posture) works with CORS', async () => {
    const wRes = await fetch(`${baseUrl}/widget.js`);
    assert.equal(wRes.status, 200);
    assert.equal(wRes.headers.get('access-control-allow-origin'), '*');
    const pRes = await fetch(`${baseUrl}/api/public/posture`);
    assert.equal(pRes.status, 200);
    const pData = await pRes.json();
    assert.equal(pData.product, 'PayrollForge');
    assert.equal(pData.auditChainValid, true);
  });

  await t.test('40. 100% UI-to-API Route Parity across app.js & portal.js', async () => {
    const publicDir = path.join(__dirname, '..', 'public');
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const appJs = fs.readFileSync(path.join(publicDir, 'app.js'), 'utf8');
    const portalJs = fs.readFileSync(path.join(publicDir, 'portal.js'), 'utf8');
    const combined = `${appJs}\n${portalJs}`;

    const routeMatches = combined.match(/\/api\/[a-z0-9\-/]+/g) || [];
    const uniquePrefixes = Array.from(new Set(routeMatches.map((r) => r.replace(/\/$/, ''))));
    assert.ok(uniquePrefixes.length >= 12);
    for (const route of uniquePrefixes) {
      const clean = route.replace(/\?.*$/, '');
      const hasExact = serverSrc.includes(clean);
      const hasPrefix = serverSrc.includes(clean.split('/').slice(0, 3).join('/'));
      assert.ok(hasExact || hasPrefix, `UI route ${clean} missing in server.js`);
    }
  });

  await t.test('41. Tamper-Evident SHA-256 Audit Chain detects retroactive modification', async () => {
    const auditRes = await adminClient.request('GET', '/api/audit');
    assert.equal(auditRes.status, 200);
    assert.equal(auditRes.data.verification.valid, true);
    assert.ok(auditRes.data.verification.count >= 15);

    // Clone audit log and tamper with one entry -> verifyAuditChain flags broken seq
    const cloned = JSON.parse(JSON.stringify(app.store.state.auditLog));
    cloned[2].action = 'tampered.action';
    const check = verifyAuditChain(cloned);
    assert.equal(check.valid, false);
    assert.equal(check.brokenAtSeq, cloned[2].seq);
  });

  await t.test('42. Zero-Decimal VND BigInt FX Conversion exactness (150,000,000 VND = $5,850.00)', async () => {
    const list = (await adminClient.request('GET', '/api/invoices')).data.invoices;
    const linhInv = list.find((i) => i.id === 'inv_seed_linh_nov');
    assert.ok(linhInv);
    assert.equal(linhInv.currency, 'VND');
    assert.equal(linhInv.amountMinor, 150000000);
    assert.equal(linhInv.grossUsdCents, 585000);
    assert.equal(linhInv.withheldUsdCents, 0);
    assert.equal(linhInv.netUsdCents, 585000);
  });

  await t.test('43. IRS B-Notice Flag triggers immediate 24% Backup Withholding even on existing W-9', async () => {
    await peopleClient.createContractor({
      id: 'ctr_us_bnotice',
      legalName: 'B-Notice Test Consulting',
      email: 'bnotice@example.com',
      country: 'US',
    });
    const res = await peopleClient.submitTaxForm('ctr_us_bnotice', {
      formType: 'W9',
      tin: '84-7778889',
      tinType: 'EIN',
      irsBNoticeActive: true,
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.taxStatus.status, 'IRS_B_NOTICE_ACTIVE');
    assert.equal(res.data.taxStatus.withholdingRateBps, 2400);
  });

  await t.test('44. Foreign Contractor Missing FTIN rejected (422) unless ftinNotLegallyRequired asserted', async () => {
    const bad = await peopleClient.submitTaxForm('ctr_vn_linh', {
      formType: 'W8BEN',
      foreignTin: '',
      signedAt: '2026-12-06',
    });
    assert.equal(bad.status, 422);
    assert.equal(bad.data.error, 'MISSING_FOREIGN_TIN');

    const ok = await peopleClient.submitTaxForm('ctr_vn_linh', {
      formType: 'W8BEN',
      ftinNotLegallyRequired: true,
      signedAt: '2026-12-06',
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.data.taxForm.expiresOn, '2029-12-31');
  });

  await t.test('45. Online Certificate Verification endpoint (/api/certs/verify) detects tampered tokens (422)', async () => {
    const good = await adminClient.verifyCertOnline(certified1099Cert, 'PF1099');
    assert.equal(good.status, 200);
    assert.equal(good.data.valid, true);

    const tampered = certified1099Cert.slice(0, -3) + 'AAA';
    const bad = await adminClient.verifyCertOnline(tampered, 'PF1099');
    assert.equal(bad.status, 422);
    assert.equal(bad.data.valid, false);
  });

  await t.test('46. EU Scheinselbständigkeit single-client >=80% economic dependency scoring', async () => {
    const sim = await adminClient.simulateMisclass({
      country: 'DE',
      annualSpendCents: 10000000,
      factors: {
        fixedSchedule: true,
        directSupervision: true,
        singleClientShareBps: 9000,
        paidByTimeNotDeliverable: true,
        noOpportunityForProfitLoss: true,
        tenureMonths: 26,
      },
    });
    assert.equal(sim.status, 200);
    assert.equal(sim.data.simulation.framework, 'EU_SCHEIN');
    assert.equal(sim.data.simulation.riskTier, 'CRITICAL');
    assert.equal(sim.data.simulation.estimatedPenaltyExposureCents, 4500000); // 45% EU statutory back-contrib
  });

  await t.test('47. Below-$600 US contractor without withholding cannot generate premature 1099-NEC filing (409)', async () => {
    await peopleClient.createContractor({
      id: 'ctr_us_small',
      legalName: 'Small Micro Tasker',
      email: 'small@example.com',
      country: 'US',
    });
    await peopleClient.submitTaxForm('ctr_us_small', { formType: 'W9', tin: '84-1112223', tinType: 'EIN' });
    const inv = await peopleClient.ingestInvoice({
      contractorId: 'ctr_us_small',
      period: '2026-08',
      milestoneTitle: 'Quick Logo Tweak',
      amountMinor: 45000, // $450.00 < $600 threshold
    });
    const b = await peopleClient.createPayoutBatch({ period: '2026-08', invoiceIds: [inv.data.invoice.id] });
    await controllerClient.certifyPayoutBatch(b.data.batch.id);

    const prep = await peopleClient.prepareTaxFiling({ contractorId: 'ctr_us_small', taxYear: 2026 });
    assert.equal(prep.status, 409);
    assert.equal(prep.data.error, 'BELOW_1099_THRESHOLD');
  });

  await t.test('48. Portal Admin Invite Creation works & immediately authenticates new contractor', async () => {
    const invRes = await adminClient.request('POST', '/api/portal/invites', {
      contractorId: 'ctr_de_klaus',
      inviteCode: 'KLAUS-DE-2026',
      pin: '884422',
    });
    assert.equal(invRes.status, 201);

    const authRes = await fetch(`${baseUrl}/api/portal/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteCode: 'KLAUS-DE-2026', pin: '884422' }),
    });
    assert.equal(authRes.status, 200);
    const authJson = await authRes.json();
    assert.equal(authJson.contractor.id, 'ctr_de_klaus');
  });

  await t.test('49. Portal Self-Service W-8BEN Renewal updates contractor tax status immediately', async () => {
    const authRes = await fetch(`${baseUrl}/api/portal/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteCode: 'LINH-2026-PORTAL', pin: '518429' }),
    });
    const { token } = await authRes.json();

    const sub = await fetch(`${baseUrl}/api/portal/me/tax-form`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ formType: 'W8BEN', foreignTin: 'VN-0102030405', signedAt: '2026-12-06' }),
    });
    assert.equal(sub.status, 200);
    const body = await sub.json();
    assert.equal(body.taxStatus.status, 'VALID');
    assert.equal(body.taxStatus.expiresOn, '2029-12-31');
  });

  await t.test('50. Unauthenticated requests rejected cleanly with 401 UNAUTHORIZED', async () => {
    const res = await fetch(`${baseUrl}/api/overview`);
    assert.equal(res.status, 401);
    const json = await res.json();
    assert.equal(json.error, 'UNAUTHORIZED');
  });

  await t.test('51. Payout Batch Certification rejects empty/already-batched periods (400 NO_ELIGIBLE_INVOICES)', async () => {
    const empty = await peopleClient.createPayoutBatch({ period: '2099-01' });
    assert.equal(empty.status, 400);
    assert.equal(empty.data.error, 'NO_ELIGIBLE_INVOICES');
  });

  await t.test('52. AtomicStore Cold-Restart Disk Persistence preserves full state, certs & audit chain', async () => {
    const preCount = app.store.state.auditLog.length;
    const preHead = verifyAuditChain(app.store.state.auditLog).headHash;

    // Spin up a completely fresh app instance reading the same persisted state file
    const app2 = createApp({ dataPath, allowLocalhostWebhooks: true });
    await new Promise((resolve) => app2.server.listen(0, '127.0.0.1', resolve));
    try {
      const client2 = new PayrollForgeClient({
        baseUrl: `http://127.0.0.1:${app2.server.address().port}`,
        apiKey: ADMIN_KEY,
      });
      const ov2 = await client2.getOverview();
      assert.equal(ov2.status, 200);
      assert.equal(ov2.data.auditChain.valid, true);
      assert.equal(ov2.data.auditChain.count, preCount);
      assert.equal(ov2.data.auditChain.headHash, preHead);

      // Previously issued PFPY1 cert verifies against cold-restarted JWKS!
      const jwks2 = (await client2.getJwks()).data;
      assert.equal(verifyPayoutCert(certifiedBatchCert, jwks2).valid, true);
    } finally {
      app2.sseHub.closeAll();
      await new Promise((resolve) => app2.server.close(resolve));
    }
  });
});
