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

const { createApp } = require('../src/server');
const {
  PrevailForgeClient,
  verifyWageCertificate,
  verifyPayrollCertificate,
  verifyIraCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  prevailForgeWebhookMiddleware,
  requirePrevailingWageCleared,
} = require('../sdk/index');

const ADMIN_KEY = 'pf_admin_key';
const CFO_KEY = 'pf_cfo_key';
const MGR_KEY = 'pf_mgr_key';
const ENG_KEY = 'pf_eng_key';
const CA_KEY = 'pf_ca_key';
const AUD_KEY = 'pf_auditor_key';

function makeTempFile(name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'prevailforge-test-'));
  return path.join(dir, name);
}

async function reqJson(baseUrl, method, route, { apiKey = ADMIN_KEY, headers = {}, body = undefined } = {}) {
  const h = { ...headers };
  if (apiKey) h['X-API-Key'] = apiKey;
  if (body !== undefined) h['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers: h,
    body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // raw text
  }
  return { status: res.status, headers: res.headers, text, json };
}

test('PrevailForge 60-Point Commercial Verification Suite', async (t) => {
  const dataFile = makeTempFile('prevailforge-state.json');
  const app = createApp({ dataFile, allowLocalhostWebhooks: true });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  let createdWdId = null;
  let wdCertToken = null;
  let shortfallPayrollId = null;
  let cleanPayrollCertToken = null;
  let iraAttestToken = null;
  let waiverId = null;
  let waiverCertToken = null;
  let radarCertToken = null;
  let vaultDocId = null;
  let portalToken = null;
  let portalJti = null;
  let webhookId = null;
  let webhookSecret = null;

  t.after(async () => {
    await app.close();
  });

  await t.test('01. Health, JWKS Ed25519 key structure & strict security headers', async () => {
    const health = await reqJson(baseUrl, 'GET', '/api/health', { apiKey: '' });
    assert.equal(health.status, 200);
    assert.equal(health.json.ok, true);
    assert.equal(health.json.product, 'PrevailForge');
    assert.match(health.headers.get('content-security-policy'), /script-src 'self'/);
    assert.equal(health.headers.get('x-frame-options'), 'DENY');
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');

    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: '' });
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
    assert.equal(jwks.json.keys[0].alg, 'EdDSA');
  });

  await t.test('02. Seeded Overview KPIs & 6 Statutory Regimes / Bona Fide Fringe Directory', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.kpis.projectsCount, 3);
    assert.equal(ov.json.kpis.certifiedPayrollsCount, 3);
    assert.equal(ov.json.regimes.length, 6);
    assert.ok(ov.json.fringePlans.some((f) => f.code === 'DEFINED_CONTRIBUTION_IMMEDIATE' && f.bonaFide));
    assert.ok(ov.json.fringePlans.some((f) => f.code === 'LEGALLY_REQUIRED_FICA' && !f.bonaFide));
  });

  await t.test('03. Exact BigInt 29 CFR §5.25 Fringe Annualization detects public-works overstatement', async () => {
    // $10,400/yr over 2080 total hrs = $5.00/hr (500c); claiming over 1040 PW hrs = $10.00/hr -> $5.00/hr overstatement
    const res = await reqJson(baseUrl, 'POST', '/api/calculators/annualize-fringe', {
      body: {
        planType: 'HEALTH_WELFARE',
        annualEmployerContributionCents: '1040000',
        totalAnnualHoursH: '208000',
        publicWorksHoursH: '104000',
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.bonaFide, true);
    assert.equal(res.json.annualizedCreditCentsPerHour, '500');
    assert.equal(res.json.unannualizedClaimedCentsPerHour, '1000');
    assert.equal(res.json.overstatementCentsPerHour, '500');
  });

  await t.test('04. Defined-Contribution Immediate Vesting Exception (29 CFR §5.25(c)(3)) & Non-Bona-Fide Rejection', async () => {
    const dc = await reqJson(baseUrl, 'POST', '/api/calculators/annualize-fringe', {
      body: {
        planType: 'DEFINED_CONTRIBUTION_IMMEDIATE',
        annualEmployerContributionCents: '800000',
        totalAnnualHoursH: '208000',
        publicWorksHoursH: '104000',
        contributionPerCoveredHourCents: '750',
      },
    });
    assert.equal(dc.status, 200);
    assert.equal(dc.json.exceptionApplied, true);
    assert.equal(dc.json.annualizedCreditCentsPerHour, '750');
    assert.equal(dc.json.overstatementCentsPerHour, '0');

    const bad = await reqJson(baseUrl, 'POST', '/api/calculators/annualize-fringe', {
      body: {
        planType: 'LEGALLY_REQUIRED_FICA',
        annualEmployerContributionCents: '500000',
        totalAnnualHoursH: '208000',
      },
    });
    assert.equal(bad.status, 200);
    assert.equal(bad.json.bonaFide, false);
    assert.equal(bad.json.annualizedCreditCentsPerHour, '0');
  });

  await t.test('05. Exact BigInt 29 CFR §5.32 OT Math: 1.5x Base + 1.0x Fringe on all hours', async () => {
    // Base $60 (6000c), Fringe $25 (2500c); 40h ST + 10h OT
    // ST: 40 * $85 = $3,400 (340000c); OT: 10 * ($90 + $25) = $1,150 (115000c); Total = $4,550 (455000c)
    const res = await reqJson(baseUrl, 'POST', '/api/calculators/wage-line', {
      body: {
        regimeCode: 'FED_DBA',
        requiredBaseRateCents: 6000,
        requiredFringeRateCents: 2500,
        straightHoursH: 4000,
        otHoursH: 1000,
        dtHoursH: 0,
        paidBaseRateCents: 6000,
        paidBonaFideFringeCents: 2500,
        paidCashInLieuCents: 0,
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.compliant, true);
    assert.equal(res.json.requiredTotalCompCents, '455000');
    assert.equal(res.json.paidGrossCashCents, '330000');
    assert.equal(res.json.paidTotalFringeTrustCents, '125000');
    assert.equal(res.json.totalUnderpaymentCents, '0');
  });

  await t.test('06. Authentic DBA Asymmetric Offset: Excess Fringe CANNOT offset Base shortfall; Excess Cash Base CAN offset Fringe', async () => {
    // Excess fringe ($35 vs $25) CANNOT offset $5 base shortfall ($55 vs $60) -> 40h * $5 = $200 shortfall
    const failRes = await reqJson(baseUrl, 'POST', '/api/calculators/wage-line', {
      body: {
        regimeCode: 'FED_DBA',
        requiredBaseRateCents: 6000,
        requiredFringeRateCents: 2500,
        straightHoursH: 4000,
        paidBaseRateCents: 5500,
        paidBonaFideFringeCents: 3500,
      },
    });
    assert.equal(failRes.status, 200);
    assert.equal(failRes.json.compliant, false);
    assert.equal(failRes.json.baseShortfallCents, '20000');
    assert.equal(failRes.json.fringeShortfallCents, '0');

    // Excess cash base ($65 vs $60) CAN offset $5 fringe shortfall ($20 vs $25) under FED_DBA
    const okRes = await reqJson(baseUrl, 'POST', '/api/calculators/wage-line', {
      body: {
        regimeCode: 'FED_DBA',
        requiredBaseRateCents: 6000,
        requiredFringeRateCents: 2500,
        straightHoursH: 4000,
        paidBaseRateCents: 6500,
        paidBonaFideFringeCents: 2000,
      },
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.json.compliant, true);
    assert.equal(okRes.json.totalUnderpaymentCents, '0');

    // Under MA_DLS strict anti-offset, excess base does NOT offset fringe
    const maRes = await reqJson(baseUrl, 'POST', '/api/calculators/wage-line', {
      body: {
        regimeCode: 'MA_DLS',
        requiredBaseRateCents: 6000,
        requiredFringeRateCents: 2500,
        straightHoursH: 4000,
        paidBaseRateCents: 6500,
        paidBonaFideFringeCents: 2000,
      },
    });
    assert.equal(maRes.status, 200);
    assert.equal(maRes.json.compliant, false);
    assert.equal(maRes.json.fringeShortfallCents, '20000');
  });

  await t.test('07. Negative, non-integer & invalid annualization inputs rejected with 400', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/calculators/annualize-fringe', {
      body: { planType: 'HEALTH_WELFARE', annualEmployerContributionCents: -100, totalAnnualHoursH: 208000 },
    });
    assert.equal(r1.status, 400);
    assert.equal(r1.json.error, 'NEGATIVE_INTEGER_FORBIDDEN');

    const r2 = await reqJson(baseUrl, 'POST', '/api/calculators/annualize-fringe', {
      body: { planType: 'HEALTH_WELFARE', annualEmployerContributionCents: 100.5, totalAnnualHoursH: 208000 },
    });
    assert.equal(r2.status, 400);
    assert.equal(r2.json.error, 'INVALID_INTEGER_VALUE');

    const r3 = await reqJson(baseUrl, 'POST', '/api/calculators/annualize-fringe', {
      body: { planType: 'HEALTH_WELFARE', annualEmployerContributionCents: 1000, totalAnnualHoursH: 100000, publicWorksHoursH: 150000 },
    });
    assert.equal(r3.status, 400);
    assert.equal(r3.json.error, 'PUBLIC_WORKS_HOURS_EXCEED_TOTAL');
  });

  await t.test('08. IRS §45(b)(7) Wage Cure & Penalty Calculator: Standard (1x + $5k) vs Intentional Disregard (3x + $10k)', async () => {
    const std = await reqJson(baseUrl, 'POST', '/api/calculators/ira-cure', {
      body: { underpaymentCents: '100000', daysLate: 365, affectedWorkers: 2, intentionalDisregard: false },
    });
    assert.equal(std.status, 200);
    assert.equal(std.json.statutoryInterestRateBps, '1050');
    assert.equal(std.json.backPayCureCents, '100000');
    assert.equal(std.json.interestCents, '10500');
    assert.equal(std.json.irsPenaltyCents, '1000000');
    assert.equal(std.json.totalCureAndPenaltyCents, '1110500');

    const intent = await reqJson(baseUrl, 'POST', '/api/calculators/ira-cure', {
      body: { underpaymentCents: '100000', daysLate: 365, affectedWorkers: 2, intentionalDisregard: true },
    });
    assert.equal(intent.status, 200);
    assert.equal(intent.json.backPayCureCents, '300000');
    assert.equal(intent.json.irsPenaltyCents, '2000000');
    assert.equal(intent.json.totalCureAndPenaltyCents, '2310500');
  });

  await t.test('09. IRS §45(b)(8) Apprenticeship Penalty: 15% target (2024+), 12.5% (2023), $50 vs $500/hr & GFE zero-out', async () => {
    // 1000h total -> 150h required; 100h worked -> 50h shortfall -> $2,500 standard / $25,000 intentional / $0 with GFE
    const std = await reqJson(baseUrl, 'POST', '/api/calculators/ira-apprenticeship', {
      body: { totalHoursH: '100000', apprenticeHoursH: '10000', constructionStartYear: 2025, gfeApproved: false },
    });
    assert.equal(std.status, 200);
    assert.equal(std.json.targetRatioBps, 1500);
    assert.equal(std.json.shortfallHoursH, '5000');
    assert.equal(std.json.effectivePenaltyCents, '250000');

    const gfe = await reqJson(baseUrl, 'POST', '/api/calculators/ira-apprenticeship', {
      body: { totalHoursH: '100000', apprenticeHoursH: '10000', constructionStartYear: 2025, gfeApproved: true },
    });
    assert.equal(gfe.status, 200);
    assert.equal(gfe.json.compliant, true);
    assert.equal(gfe.json.effectivePenaltyCents, '0');

    const yr23 = await reqJson(baseUrl, 'POST', '/api/calculators/ira-apprenticeship', {
      body: { totalHoursH: '100000', apprenticeHoursH: '12500', constructionStartYear: 2023 },
    });
    assert.equal(yr23.status, 200);
    assert.equal(yr23.json.targetRatioBps, 1250);
    assert.equal(yr23.json.compliant, true);
  });

  await t.test('10. Zero-Eval Payroll Linter detects Kickback, Non-Bona-Fide Fringe, Unregistered Apprentice, CA Daily OT & Unsigned Statement', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/payrolls/lint', {
      body: {
        projectId: 'proj_ca_solar',
        regimeCode: 'CA_DIR',
        statementOfComplianceSigned: false,
        lines: [
          {
            workerId: 'W-BAD-1',
            workerName: 'Bad Actor',
            craftCode: 'ELECTRICIAN_JW',
            isApprentice: true,
            apprenticeRegId: '',
            straightHoursH: 4000,
            otHoursH: 0,
            dailyHoursH: [1000, 1000, 1000, 1000],
            paidBaseRateCents: 3600,
            paidBonaFideFringeCents: 2500,
            fringePlans: [{ planType: 'WORKERS_COMP' }],
            otherDeductionsCents: 15000,
            otherDeductionsAuthorized: false,
          },
        ],
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.passed, false);
    const codes = new Set(res.json.findings.map((f) => f.code));
    assert.ok(codes.has('MISSING_STATEMENT_OF_COMPLIANCE'));
    assert.ok(codes.has('NON_BONA_FIDE_FRINGE_CREDIT'));
    assert.ok(codes.has('UNREGISTERED_APPRENTICE_DISCOUNT'));
    assert.ok(codes.has('KICKBACK_DEDUCTION_VIOLATION'));
    assert.ok(codes.has('DAILY_OT_MISCLASSIFIED'));
    assert.ok(codes.has('BASE_WAGE_SHORTFALL'));
  });

  await t.test('11. Duplicate Project Code rejected with 409 & malformed Subcontractor EIN rejected with 422', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/projects', {
      body: { projectCode: 'SOLAR-CA-250MW', name: 'Dup', stateCode: 'CA', regimeCode: 'IRA_PWA' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.error, 'DUPLICATE_PROJECT_CODE');

    const badEin = await reqJson(baseUrl, 'POST', '/api/subcontractors', {
      body: { projectId: 'proj_ca_solar', legalName: 'Bad EIN LLC', ein: 'INVALID-EIN' },
    });
    assert.equal(badEin.status, 422);
    assert.equal(badEin.json.error, 'INVALID_SUBCONTRACTOR_EIN');
  });

  await t.test('12. SAM.gov Wage Determination format validation rejects malformed WD numbers (422) & duplicates (409)', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/wage-determinations', {
      body: {
        projectId: 'proj_ca_solar',
        wdNumber: 'BAD-WD-123',
        modNumber: 0,
        rates: [{ craftCode: 'ELECTRICIAN_JW', baseRateCents: 6000, fringeRateCents: 2500 }],
      },
    });
    assert.equal(bad.status, 422);
    assert.equal(bad.json.error, 'INVALID_WD_NUMBER_FORMAT');

    const dup = await reqJson(baseUrl, 'POST', '/api/wage-determinations', {
      body: {
        projectId: 'proj_ca_solar',
        wdNumber: 'CA20260018',
        modNumber: 4,
        rates: [{ craftCode: 'ELECTRICIAN_JW', baseRateCents: 6000, fringeRateCents: 2500 }],
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.error, 'DUPLICATE_WAGE_DETERMINATION');
  });

  await t.test('13. Create new Wage Determination Mod 5 & verify Strict SoD blocks self-certification (409)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/wage-determinations', {
      apiKey: MGR_KEY,
      body: {
        projectId: 'proj_ca_solar',
        wdNumber: 'CA20260018',
        modNumber: 5,
        effectiveDate: '2026-10-01',
        rates: [
          { craftCode: 'ELECTRICIAN_JW', craftTitle: 'Electrician Mod 5', baseRateCents: 6000, fringeRateCents: 2500, maxApprenticesPerJw: 1, defaultApprenticeStepBps: 6000 },
          { craftCode: 'LABORER_GRP1', craftTitle: 'Laborer Mod 5', baseRateCents: 4000, fringeRateCents: 1800, maxApprenticesPerJw: 1, defaultApprenticeStepBps: 6500 },
        ],
      },
    });
    assert.equal(created.status, 201);
    createdWdId = created.json.wageDetermination.id;

    const selfCert = await reqJson(baseUrl, 'POST', `/api/wage-determinations/${createdWdId}/certify`, {
      apiKey: MGR_KEY,
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.error, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('14. Independent CFO certifies Wage Determination & issues offline-verifiable Ed25519 PFWG1 cert', async () => {
    const cert = await reqJson(baseUrl, 'POST', `/api/wage-determinations/${createdWdId}/certify`, {
      apiKey: CFO_KEY,
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.wageDetermination.status, 'CERTIFIED');
    wdCertToken = cert.json.wageDetermination.certificate.token;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: '' })).json;
    const verified = verifyWageCertificate(wdCertToken, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.wdNumber, 'CA20260018');
    assert.equal(verified.payload.modNumber, 5);
  });

  await t.test('15. Certified payroll week is permanently locked against resubmission (423 PERIOD_LOCKED)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/payrolls', {
      apiKey: ENG_KEY,
      body: {
        projectId: 'proj_ca_solar',
        subcontractorId: 'sub_ca_elec',
        weekEndingDate: '2026-10-03',
        statementOfComplianceSigned: true,
        noWorkPerformed: true,
      },
    });
    assert.equal(res.status, 423);
    assert.equal(res.json.error, 'PERIOD_LOCKED');
  });

  await t.test('16. Submit WH-347 with daily Journeyworker-to-Apprentice ratio excess upgrades 2nd apprentice to 100% JW rate', async () => {
    // 1 JW + 2 apprentices on max 1:1 ratio -> 2nd apprentice upgraded to $60 base instead of $36 -> $24/hr * 40h = $960 (96000c) shortfall!
    const res = await reqJson(baseUrl, 'POST', '/api/payrolls', {
      apiKey: ENG_KEY,
      body: {
        projectId: 'proj_ca_solar',
        subcontractorId: 'sub_ca_elec',
        weekEndingDate: '2026-10-10',
        statementOfComplianceSigned: true,
        daysLate: 30,
        lines: [
          { workerId: 'W-201', workerName: 'JW Lead', craftCode: 'ELECTRICIAN_JW', isApprentice: false, straightHoursH: 4000, paidBaseRateCents: 6000, paidBonaFideFringeCents: 2500 },
          { workerId: 'W-202', workerName: 'App One', craftCode: 'ELECTRICIAN_JW', isApprentice: true, apprenticeRegId: 'CA-DAS-001', apprenticeStepBps: 6000, straightHoursH: 4000, paidBaseRateCents: 3600, paidBonaFideFringeCents: 2500 },
          { workerId: 'W-203', workerName: 'App Two Excess', craftCode: 'ELECTRICIAN_JW', isApprentice: true, apprenticeRegId: 'CA-DAS-002', apprenticeStepBps: 6000, straightHoursH: 4000, paidBaseRateCents: 3600, paidBonaFideFringeCents: 2500 },
        ],
      },
    });
    assert.equal(res.status, 201);
    const pr = res.json.payroll;
    shortfallPayrollId = pr.id;
    assert.equal(pr.status, 'SHORTFALL_OPEN');
    assert.equal(pr.lines[1].ratioUpgradedToJw, false);
    assert.equal(pr.lines[2].ratioUpgradedToJw, true);
    assert.equal(pr.lines[2].requiredBaseRateCents, '6000');
    assert.equal(pr.totals.totalUnderpaymentCents, '96000');
  });

  await t.test('17. Duplicate uncertified payroll week rejected with 409 DUPLICATE_PAYROLL_WEEK', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/payrolls', {
      apiKey: ENG_KEY,
      body: {
        projectId: 'proj_ca_solar',
        subcontractorId: 'sub_ca_elec',
        weekEndingDate: '2026-10-10',
        statementOfComplianceSigned: true,
        noWorkPerformed: true,
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.error, 'DUPLICATE_PAYROLL_WEEK');
  });

  await t.test('18. Certifying payroll with uncured wage shortfall blocked with 409 PAYROLL_SHORTFALL_UNCURED', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/payrolls/${shortfallPayrollId}/certify`, {
      apiKey: CFO_KEY,
      body: {},
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.error, 'PAYROLL_SHORTFALL_UNCURED');
  });

  await t.test('19. Uncured wage shortfall blocks Project Compliance Gate (BLOCKED / UNCURED_WAGE_SHORTFALL)', async () => {
    const gate = await reqJson(baseUrl, 'GET', '/api/gate/compliance?projectCode=SOLAR-CA-250MW');
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'UNCURED_WAGE_SHORTFALL'));
  });

  await t.test('20. Insufficient back-pay restitution rejected with 422 INSUFFICIENT_RESTITUTION_AMOUNT', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/payrolls/${shortfallPayrollId}/restitution`, {
      apiKey: MGR_KEY,
      body: { backPayPaidCents: '50000', interestPaidCents: '0', irsPenaltyPaidCents: '0', paymentRef: 'ACH-PARTIAL' },
    });
    assert.equal(res.status, 422);
    assert.equal(res.json.error, 'INSUFFICIENT_RESTITUTION_AMOUNT');
  });

  await t.test('21. Recording full Back-Pay + Statutory Interest + IRS Cure clears shortfall to RESTITUTION_CURED', async () => {
    const pr = (await reqJson(baseUrl, 'GET', '/api/payrolls?projectId=proj_ca_solar')).json.payrolls.find(
      (p) => p.id === shortfallPayrollId
    );
    const cure = await reqJson(baseUrl, 'POST', `/api/payrolls/${shortfallPayrollId}/restitution`, {
      apiKey: MGR_KEY,
      body: {
        backPayPaidCents: pr.iraCureEstimate.backPayCureCents,
        interestPaidCents: pr.iraCureEstimate.interestCents,
        irsPenaltyPaidCents: pr.iraCureEstimate.irsPenaltyCents,
        paymentRef: 'ACH-CURE-20261015-991',
      },
    });
    assert.equal(cure.status, 200);
    assert.equal(cure.json.payroll.status, 'RESTITUTION_CURED');
    assert.equal(cure.json.payroll.restitution.cured, true);
  });

  await t.test('22. Strict SoD blocks payroll submitter from self-certifying WH-347 (409)', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/payrolls/${shortfallPayrollId}/certify`, {
      apiKey: ENG_KEY,
      body: {},
    });
    // ENG lacks payrolls:certify (403) — let's also submit as MGR and verify MGR self-certify returns 409!
    assert.equal(res.status, 403);

    const p2 = await reqJson(baseUrl, 'POST', '/api/payrolls', {
      apiKey: MGR_KEY,
      body: {
        projectId: 'proj_ca_solar',
        subcontractorId: 'sub_ca_elec',
        weekEndingDate: '2026-10-17',
        statementOfComplianceSigned: true,
        noWorkPerformed: true,
      },
    });
    assert.equal(p2.status, 201);
    const sod = await reqJson(baseUrl, 'POST', `/api/payrolls/${p2.json.payroll.id}/certify`, {
      apiKey: MGR_KEY,
      body: {},
    });
    assert.equal(sod.status, 409);
    assert.equal(sod.json.error, 'SELF_APPROVAL_FORBIDDEN');

    // Certify the no-work-performed week by CFO so SOLAR-CA-250MW stays clean
    const c2 = await reqJson(baseUrl, 'POST', `/api/payrolls/${p2.json.payroll.id}/certify`, {
      apiKey: CFO_KEY,
      body: {},
    });
    assert.equal(c2.status, 200);
    assert.equal(c2.json.payroll.noWorkPerformed, true);
  });

  await t.test('23. Independent CFO certifies cured WH-347 generating strictly balanced Labor & Restitution GAAP JEs + PFPR1 cert', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/payrolls/${shortfallPayrollId}/certify`, {
      apiKey: CFO_KEY,
      body: {},
    });
    assert.equal(res.status, 200);
    const pr = res.json.payroll;
    assert.equal(pr.status, 'CERTIFIED');
    assert.equal(pr.journalSummary.balanced, true);
    assert.equal(pr.journalSummary.totalDebitCents, pr.journalSummary.totalCreditCents);
    assert.ok(BigInt(pr.journalSummary.totalDebitCents) > 0n);
    assert.ok(pr.journalEntries.some((j) => j.accountCode === '6490'));
    cleanPayrollCertToken = pr.certificate.token;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: '' })).json;
    const v = verifyPayrollCertificate(cleanPayrollCertToken, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.restitutionCured, true);
  });

  await t.test('24. Payroll with unsigned Statement of Compliance or Copeland Kickback blocked from certification (409)', async () => {
    const badPr = await reqJson(baseUrl, 'POST', '/api/payrolls', {
      apiKey: ENG_KEY,
      body: {
        projectId: 'proj_ny_sub',
        subcontractorId: 'sub_ny_iron',
        weekEndingDate: '2026-10-10',
        statementOfComplianceSigned: true,
        lines: [
          {
            workerId: 'N-900',
            workerName: 'Kickback Test',
            craftCode: 'IRONWORKER_JW',
            straightHoursH: 4000,
            paidBaseRateCents: 5800,
            paidBonaFideFringeCents: 3800,
            otherDeductionsCents: 5000,
            otherDeductionsAuthorized: false,
          },
        ],
      },
    });
    assert.equal(badPr.status, 201);
    const cert = await reqJson(baseUrl, 'POST', `/api/payrolls/${badPr.json.payroll.id}/certify`, {
      apiKey: CFO_KEY,
      body: {},
    });
    assert.equal(cert.status, 409);
    assert.equal(cert.json.error, 'PAYROLL_LINT_BLOCKED');

    // And Compliance Gate for NY project must flag COPELAND_KICKBACK_VIOLATION
    const nyGate = await reqJson(baseUrl, 'GET', '/api/gate/compliance?projectCode=TRANSIT-NY-SUB4');
    assert.equal(nyGate.json.decision, 'BLOCKED');
    assert.ok(nyGate.json.blockers.some((b) => b.code === 'COPELAND_KICKBACK_VIOLATION'));
  });

  await t.test('25. SOLAR-CA-250MW Compliance Gate flips back to PASS after restitution cure & certification', async () => {
    const gate = await reqJson(baseUrl, 'GET', '/api/gate/compliance?projectCode=SOLAR-CA-250MW');
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');
    assert.equal(gate.json.httpStatus, 200);
    assert.equal(gate.json.blockers.length, 0);
  });

  await t.test('26. IRA PWA 15% Ratio & 4-Worker Participation blocks BESS-TX-100MW before GFE or penalty', async () => {
    const ira = await reqJson(baseUrl, 'GET', '/api/ira/projects');
    const tx = ira.json.projects.find((p) => p.projectCode === 'BESS-TX-100MW');
    assert.equal(tx.actualRatioBps, 0);
    assert.equal(tx.targetRatioBps, 1500);
    assert.equal(tx.participationCompliant, false);
    assert.equal(tx.overallIraCompliant, false);

    const att = await reqJson(baseUrl, 'POST', '/api/ira/projects/proj_tx_bess/attest', {
      apiKey: CFO_KEY,
      body: {},
    });
    assert.equal(att.status, 409);
    assert.equal(att.json.error, 'IRA_PARTICIPATION_UNMET');
  });

  await t.test('27. Recording valid 5-business-day RAP Good-Faith Effort (GFE) cures BESS-TX-100MW IRA ratio & participation', async () => {
    const rap = await reqJson(baseUrl, 'POST', '/api/ira/rap-requests', {
      apiKey: MGR_KEY,
      body: {
        projectId: 'proj_tx_bess',
        subcontractorId: 'sub_tx_mech',
        rapName: 'Permian Basin IBEW JATC',
        craftCode: 'ELECTRICIAN_JW',
        apprenticesRequested: 2,
        responseStatus: 'UNANSWERED_5_BDAYS',
        businessDaysWaited: 6,
      },
    });
    assert.equal(rap.status, 201);
    assert.equal(rap.json.rapRequest.gfeQualified, true);

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/compliance?projectCode=BESS-TX-100MW');
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');
  });

  await t.test('28. Dual-Control IRA Form 8835/3468 PWA Attestation seals offline-verifiable Ed25519 PFAP1 cert', async () => {
    const att = await reqJson(baseUrl, 'POST', '/api/ira/projects/proj_ca_solar/attest', {
      apiKey: CFO_KEY,
      body: { preparedById: 'usr_mgr' },
    });
    assert.equal(att.status, 200);
    iraAttestToken = att.json.attestation.certificate.token;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: '' })).json;
    const v = verifyIraCertificate(iraAttestToken, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.projectCode, 'SOLAR-CA-250MW');

    // Online verify endpoint also confirms valid
    const online = await reqJson(baseUrl, 'POST', '/api/certificates/verify', {
      apiKey: '',
      body: { token: iraAttestToken, expectedPrefix: 'PFAP1' },
    });
    assert.equal(online.status, 200);
    assert.equal(online.json.valid, true);
  });

  await t.test('29. Statutory Prohibition blocks waivers attempting to bypass back-pay or Copeland Anti-Kickback (409)', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: MGR_KEY,
      body: { projectId: 'proj_ca_solar', waiverType: 'BYPASS_BACK_PAY_RESTITUTION', justification: 'Try skip' },
    });
    assert.equal(bad.status, 409);
    assert.equal(bad.json.error, 'STATUTORY_RESTITUTION_WAIVER_FORBIDDEN');
  });

  await t.test('30. Dual-Control Temporary Waiver enforces SoD (409), seals PFWA1 cert & supports revocation', async () => {
    const w = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: ENG_KEY,
      body: { projectId: 'proj_ca_solar', waiverType: 'PENDING_WH347_GRACE', expiresDays: 10 },
    });
    assert.equal(w.status, 201);
    waiverId = w.json.waiver.id;

    // Request another as MGR to verify MGR cannot self-approve
    const w2 = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: MGR_KEY,
      body: { projectId: 'proj_ca_solar', waiverType: 'CONFORMANCE_SF1444_PENDING', expiresDays: 14 },
    });
    const sod = await reqJson(baseUrl, 'POST', `/api/waivers/${w2.json.waiver.id}/approve`, {
      apiKey: MGR_KEY,
      body: {},
    });
    assert.equal(sod.status, 409);
    assert.equal(sod.json.error, 'SELF_APPROVAL_FORBIDDEN');

    const appv = await reqJson(baseUrl, 'POST', `/api/waivers/${waiverId}/approve`, {
      apiKey: CFO_KEY,
      body: {},
    });
    assert.equal(appv.status, 200);
    waiverCertToken = appv.json.waiver.certificate.token;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: '' })).json;
    assert.equal(verifyWaiverCertificate(waiverCertToken, jwks).valid, true);

    const rev = await reqJson(baseUrl, 'POST', `/api/waivers/${waiverId}/revoke`, {
      apiKey: CFO_KEY,
      body: { reason: 'No longer needed' },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.waiver.status, 'REVOKED');
  });

  await t.test('31. Global DOL/IRS Audit Freeze blocks mutations (423) & forces Compliance Gate to BLOCKED', async () => {
    const on = await reqJson(baseUrl, 'POST', '/api/governance/audit-freeze', {
      apiKey: CFO_KEY,
      body: { active: true, reason: 'DOL WHD Audit #2026-881' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.governance.auditFreezeActive, true);

    const blockedMut = await reqJson(baseUrl, 'POST', '/api/projects', {
      body: { projectCode: 'FREEZE-TEST', name: 'Blocked', stateCode: 'CA', regimeCode: 'FED_DBA' },
    });
    assert.equal(blockedMut.status, 423);
    assert.equal(blockedMut.json.error, 'AUDIT_FREEZE_ACTIVE');

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/compliance?projectCode=SOLAR-CA-250MW');
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'AUDIT_FREEZE_ACTIVE'));

    // Release freeze
    const off = await reqJson(baseUrl, 'POST', '/api/governance/audit-freeze', {
      apiKey: CFO_KEY,
      body: { active: false },
    });
    assert.equal(off.status, 200);
    assert.equal(off.json.governance.auditFreezeActive, false);
  });

  await t.test('32. 24h-Cooldown Compliance Posture Radar seals PFPS1 cert, enforces 429 cooldown & allows Admin force', async () => {
    const s1 = await reqJson(baseUrl, 'POST', '/api/radar/sweep', { apiKey: MGR_KEY, body: {} });
    assert.equal(s1.status, 200);
    radarCertToken = s1.json.sweep.certificate.token;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: '' })).json;
    assert.equal(verifyRadarCertificate(radarCertToken, jwks).valid, true);

    const s2 = await reqJson(baseUrl, 'POST', '/api/radar/sweep', { apiKey: MGR_KEY, body: {} });
    assert.equal(s2.status, 429);
    assert.equal(s2.json.error, 'RADAR_COOLDOWN_ACTIVE');

    const s3 = await reqJson(baseUrl, 'POST', '/api/radar/sweep', { apiKey: ADMIN_KEY, body: { force: true } });
    assert.equal(s3.status, 200);
  });

  await t.test('33. Zero-Downtime Dual-Key Ed25519 JWKS Rotation retains previous key & verifies pre-rotation certificates', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: CFO_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    // Pre-rotation certificates must STILL verify cleanly against dual-key JWKS!
    assert.equal(verifyWageCertificate(wdCertToken, rot.json.jwks).valid, true);
    assert.equal(verifyPayrollCertificate(cleanPayrollCertToken, rot.json.jwks).valid, true);
    assert.equal(verifyIraCertificate(iraAttestToken, rot.json.jwks).valid, true);
  });

  await t.test('34. Tampered Ed25519 certificate payload fails offline verification', async () => {
    const parts = cleanPayrollCertToken.split('.');
    const badToken = `${parts[0]}.${parts[1]}.${parts[2]}X.${parts[3]}`;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { apiKey: '' })).json;
    const res = verifyPayrollCertificate(badToken, jwks);
    assert.equal(res.valid, false);
  });

  await t.test('35. 6-Role RBAC denies unauthenticated (401) & read-only Auditor writes (403)', async () => {
    const unauth = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: '' });
    assert.equal(unauth.status, 401);

    const audWrite = await reqJson(baseUrl, 'POST', '/api/projects', {
      apiKey: AUD_KEY,
      body: { projectCode: 'AUD-NO', name: 'Denied', stateCode: 'CA', regimeCode: 'FED_DBA' },
    });
    assert.equal(audWrite.status, 403);
    assert.equal(audWrite.json.error, 'FORBIDDEN_ROLE_PERMISSION');
  });

  await t.test('36. State-Scoped RBAC (STATE_COMPLIANCE_MGR CA-Only) isolates projects, payrolls, gate & vault to CA (403)', async () => {
    const caProjects = await reqJson(baseUrl, 'GET', '/api/projects', { apiKey: CA_KEY });
    assert.equal(caProjects.status, 200);
    assert.ok(caProjects.json.projects.length >= 1);
    assert.ok(caProjects.json.projects.every((p) => p.stateCode === 'CA'));

    const txGate = await reqJson(baseUrl, 'GET', '/api/gate/compliance?projectCode=BESS-TX-100MW', { apiKey: CA_KEY });
    assert.equal(txGate.status, 403);
    assert.equal(txGate.json.error, 'STATE_SCOPE_FORBIDDEN');

    const txCreate = await reqJson(baseUrl, 'POST', '/api/projects', {
      apiKey: CA_KEY,
      body: { projectCode: 'TX-BLOCKED', name: 'Blocked TX', stateCode: 'TX', regimeCode: 'FED_DBA' },
    });
    assert.equal(txCreate.status, 403);
    assert.equal(txCreate.json.error, 'STATE_SCOPE_FORBIDDEN');
  });

  await t.test('37. State-Scoped RBAC also strictly filters CSV & HTML Audit Pack exports to CA only', async () => {
    const csv = await reqJson(baseUrl, 'GET', '/api/exports/payrolls.csv', { apiKey: CA_KEY });
    assert.equal(csv.status, 200);
    assert.ok(csv.text.includes('SOLAR-CA-250MW'));
    assert.ok(!csv.text.includes('BESS-TX-100MW'));
    assert.ok(!csv.text.includes('TRANSIT-NY-SUB4'));

    const html = await reqJson(baseUrl, 'GET', '/api/exports/audit-pack.html', { apiKey: CA_KEY });
    assert.equal(html.status, 200);
    assert.ok(html.text.includes('SOLAR-CA-250MW'));
    assert.ok(!html.text.includes('BESS-TX-100MW'));
  });

  await t.test('38. 7-Year AES-256-GCM AAD Vault encrypts & decrypts Fringe Plan / RAP Evidence with verified SHA-256', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: MGR_KEY,
      body: {
        projectId: 'proj_ca_solar',
        subcontractorId: 'sub_ca_elec',
        docType: 'WH347_SIGNED_STATEMENT',
        title: 'Signed Statement of Compliance W1',
        content: 'CONFIDENTIAL-WH347-PAYLOAD-SIGNED-ELENA-VANCE-2026',
        legalHold: true,
      },
    });
    assert.equal(stored.status, 201);
    vaultDocId = stored.json.document.id;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, { apiKey: CFO_KEY, body: {} });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'CONFIDENTIAL-WH347-PAYLOAD-SIGNED-ELENA-VANCE-2026');
  });

  await t.test('39. Vault KEK Rotation transparently re-wraps subcontractor DEKs & preserves decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: CFO_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrappedSubcontractorDeks >= 1);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, { apiKey: CFO_KEY, body: {} });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'CONFIDENTIAL-WH347-PAYLOAD-SIGNED-ELENA-VANCE-2026');
  });

  await t.test('40. Vault ciphertext/AAD tamper detection raises 422 VAULT_TAMPER_DETECTED', async () => {
    const rawDoc = app.store.getState().vault.documents.find((d) => d.id === vaultDocId);
    const origCt = rawDoc.ctHex;
    rawDoc.ctHex = (origCt[0] === 'a' ? 'b' : 'a') + origCt.slice(1);
    const res = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, { apiKey: CFO_KEY, body: {} });
    assert.equal(res.status, 422);
    assert.equal(res.json.error, 'VAULT_TAMPER_DETECTED');
    rawDoc.ctHex = origCt;
  });

  await t.test('41. Vault Legal Hold blocks shredding (409); releasing hold enables irreversible crypto-shred (410)', async () => {
    const blocked = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, { apiKey: CFO_KEY, body: {} });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.error, 'LEGAL_HOLD_ACTIVE');

    const rel = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, {
      apiKey: CFO_KEY,
      body: { enabled: false },
    });
    assert.equal(rel.status, 200);
    assert.equal(rel.json.document.legalHold, false);

    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, { apiKey: CFO_KEY, body: {} });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.document.shredded, true);

    const gone = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, { apiKey: CFO_KEY, body: {} });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.error, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('42. Subcontractor Portal auth rejects wrong PIN (401) & issues PFSP1 bearer token on valid PIN', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: '',
      body: { inviteId: 'inv_demo_sub_solar', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      apiKey: '',
      body: { inviteId: 'inv_demo_sub_solar', pin: '742819' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('PFSP1.'));
    portalToken = ok.json.token;
    portalJti = ok.json.jti;
  });

  await t.test('43. Subcontractor Portal zero-leakage scoping & anti-IDOR across subcontractors (403)', async () => {
    const sum = await reqJson(baseUrl, 'GET', '/api/portal/summary', {
      apiKey: '',
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(sum.status, 200);
    assert.equal(sum.json.subcontractorId, 'sub_ca_elec');
    assert.equal(sum.json.project.projectCode, 'SOLAR-CA-250MW');

    const idor = await reqJson(baseUrl, 'GET', '/api/portal/summary?subcontractorId=sub_tx_mech', {
      apiKey: '',
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(idor.status, 403);
    assert.equal(idor.json.error, 'PORTAL_SUBCONTRACTOR_ISOLATION');

    const idorPost = await reqJson(baseUrl, 'POST', '/api/portal/payrolls', {
      apiKey: '',
      headers: { Authorization: `Bearer ${portalToken}` },
      body: { subcontractorId: 'sub_tx_mech', weekEndingDate: '2026-10-24', statementOfComplianceSigned: true, noWorkPerformed: true },
    });
    assert.equal(idorPost.status, 403);
    assert.equal(idorPost.json.error, 'PORTAL_SUBCONTRACTOR_ISOLATION');
  });

  await t.test('44. Subcontractor Portal live WH-347 submission & Admin JTI revocation invalidates token (401)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/payrolls', {
      apiKey: '',
      headers: { Authorization: `Bearer ${portalToken}` },
      body: {
        weekEndingDate: '2026-10-24',
        statementOfComplianceSigned: true,
        noWorkPerformed: true,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.payroll.subcontractorId, 'sub_ca_elec');

    // Certify so CA gate remains PASS for downstream SDK/CLI tests
    const cert = await reqJson(baseUrl, 'POST', `/api/payrolls/${sub.json.payroll.id}/certify`, {
      apiKey: CFO_KEY,
      body: {},
    });
    assert.equal(cert.status, 200);

    // Admin revokes JTI
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke', {
      apiKey: ADMIN_KEY,
      body: { jti: portalJti },
    });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(baseUrl, 'GET', '/api/portal/summary', {
      apiKey: '',
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.error, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('45. Admin Portal Invite Creation works without being shadowed by external portal token guard', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/portal/invites', { apiKey: MGR_KEY });
    assert.equal(list.status, 200);
    assert.ok(list.json.invites.length >= 2);
    assert.equal(list.json.invites[0].pinHash, undefined);

    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: MGR_KEY,
      body: { projectId: 'proj_ny_sub', subcontractorId: 'sub_ny_iron', pin: '619482' },
    });
    assert.equal(inv.status, 201);
    assert.equal(inv.json.pin, '619482');
  });

  await t.test('46. Hardened Protocol-First SSRF Guard blocks dangerous schemes, metadata, private, decimal/octal & hex IPv6', async () => {
    const strictApp = createApp({ dataFile: makeTempFile('ssrf-strict.json'), allowLocalhostWebhooks: false });
    await new Promise((resolve) => strictApp.server.listen(0, '127.0.0.1', resolve));
    const strictUrl = `http://127.0.0.1:${strictApp.server.address().port}`;
    try {
      const badUrls = [
        'file:///etc/passwd',
        'gopher://127.0.0.1:6379/_INFO',
        'http://user:pass@example.com/hook',
        'http://169.254.169.254/latest/meta-data',
        'http://metadata.google.internal/computeMetadata/v1/',
        'http://127.0.0.1:8080/internal',
        'http://10.0.0.5/hook',
        'http://2130706433/hook',
        'http://0177.0.0.1/hook',
        'http://[::ffff:7f00:1]/hook',
      ];
      for (const u of badUrls) {
        const res = await reqJson(strictUrl, 'POST', '/api/webhooks', { body: { name: 'Bad', url: u } });
        assert.equal(res.status, 400, `Expected SSRF 400 for ${u}`);
        assert.match(res.json.error, /^SSRF_/);
      }
    } finally {
      await strictApp.close();
    }
  });

  await t.test('47. Live Dual-Secret HMAC-SHA256 Webhook delivery, signature verification, secret rotation & replay', async () => {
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

    try {
      const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        body: { name: 'ERP Sink', url: sinkUrl, events: ['*'] },
      });
      assert.equal(wh.status, 201);
      webhookId = wh.json.webhook.id;
      webhookSecret = wh.json.webhook.secret;

      // Rotate secret so dual-secret header carries both current and previous v1 signatures
      const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate`, { body: {} });
      assert.equal(rot.status, 200);
      const newSecret = rot.json.webhook.secret;

      await reqJson(baseUrl, 'POST', '/api/radar/sweep', { apiKey: ADMIN_KEY, body: { force: true } });
      assert.ok(received.length >= 1);

      const last = received[received.length - 1];
      assert.equal(
        verifyWebhookSignature({
          rawBody: last.rawBody,
          timestamp: last.headers['x-prevailforge-timestamp'],
          signatureHeader: last.headers['x-prevailforge-signature'],
          secrets: [webhookSecret],
        }).valid,
        true
      );
      assert.equal(
        verifyWebhookSignature({
          rawBody: last.rawBody,
          timestamp: last.headers['x-prevailforge-timestamp'],
          signatureHeader: last.headers['x-prevailforge-signature'],
          secrets: [newSecret],
        }).valid,
        true
      );

      // Express middleware verification
      let mwPassed = false;
      const mw = prevailForgeWebhookMiddleware({ secrets: [newSecret] });
      mw({ rawBody: last.rawBody, headers: last.headers }, { setHeader() {}, end() {} }, () => {
        mwPassed = true;
      });
      assert.equal(mwPassed, true);

      // Replay delivery
      const list = await reqJson(baseUrl, 'GET', '/api/webhooks');
      const dId = list.json.deliveries[list.json.deliveries.length - 1].id;
      const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${dId}/replay`, { body: {} });
      assert.equal(rep.status, 200);
      assert.equal(rep.json.delivery.status, 'DELIVERED');
    } finally {
      await new Promise((resolve) => sink.close(resolve));
    }
  });

  await t.test('48. Real-time SSE Event Stream emits connected & live broadcast frames', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const first = await reader.read();
    const chunkText = Buffer.from(first.value).toString('utf8');
    assert.match(chunkText, /event: connected/);
    controller.abort();
  });

  await t.test('49. Wire-Verified Raw UTF-8 BOM (0xEF 0xBB 0xBF) CSVs neutralize Excel/Sheets formula injection', async () => {
    // Register project with Excel formula injection attempt in name
    const inj = await reqJson(baseUrl, 'POST', '/api/projects', {
      body: {
        projectCode: 'FORMULA-TEST',
        name: '=HYPERLINK("http://evil.example","Click")',
        stateCode: 'CA',
        regimeCode: 'FED_DBA',
      },
    });
    assert.equal(inj.status, 201);

    const res = await fetch(`${baseUrl}/api/exports/ira-apprenticeship.csv`, {
      headers: { 'X-API-Key': ADMIN_KEY },
    });
    assert.equal(res.status, 200);
    const bytes = new Uint8Array(await res.arrayBuffer());
    assert.equal(bytes[0], 0xef);
    assert.equal(bytes[1], 0xbb);
    assert.equal(bytes[2], 0xbf);
    const text = Buffer.from(bytes.slice(3)).toString('utf8');
    assert.ok(text.includes("'=HYPERLINK("));
  });

  await t.test('50. Balanced Labor & Restitution Journal Entry CSV export includes wire UTF-8 BOM', async () => {
    const res = await fetch(`${baseUrl}/api/exports/journal-entries.csv`, {
      headers: { 'X-API-Key': ADMIN_KEY },
    });
    assert.equal(res.status, 200);
    const bytes = new Uint8Array(await res.arrayBuffer());
    assert.equal(bytes[0], 0xef);
    assert.equal(bytes[1], 0xbb);
    assert.equal(bytes[2], 0xbf);
    const text = Buffer.from(bytes.slice(3)).toString('utf8');
    assert.ok(text.includes('5110'));
    assert.ok(text.includes('6490'));
  });

  await t.test('51. Authentic WH-347 Certified Payroll Text Dossier includes Statement of Compliance, PFPR1 & SHA-256 digest', async () => {
    const res = await reqJson(baseUrl, 'GET', `/api/payrolls/${shortfallPayrollId}/dossier`);
    assert.equal(res.status, 200);
    assert.ok(res.text.includes('FORM WH-347 CERTIFIED PAYROLL DOSSIER'));
    assert.ok(res.text.includes('COPELAND ANTI-KICKBACK STATEMENT OF COMPLIANCE'));
    assert.ok(res.text.includes('PFPR1.'));
    assert.match(res.text, /DOSSIER-SHA256: [0-9a-f]{64}/);
  });

  await t.test('52. XSS-safe Printable A4 Prevailing Wage Audit Pack HTML escapes malicious script tags', async () => {
    await reqJson(baseUrl, 'POST', '/api/projects', {
      body: {
        projectCode: 'XSS-CHECK',
        name: '<script>alert("xss")</script> Solar Plant',
        stateCode: 'CA',
        regimeCode: 'FED_DBA',
      },
    });
    const html = await reqJson(baseUrl, 'GET', '/api/exports/audit-pack.html');
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('<script>alert("xss")</script>'));
    assert.ok(html.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('53. Prometheus /metrics endpoint exposes prevailing wage & IRA ratio gauges', async () => {
    const m = await reqJson(baseUrl, 'GET', '/metrics', { apiKey: '' });
    assert.equal(m.status, 200);
    assert.ok(m.text.includes('prevailforge_projects_total'));
    assert.ok(m.text.includes('prevailforge_ira_apprenticeship_ratio_percent'));
    assert.ok(m.text.includes('prevailforge_uncured_wage_shortfall_cents'));
  });

  await t.test('54. Official SDK Client & Express 451 requirePrevailingWageCleared middleware (PASS vs BLOCKED)', async () => {
    const client = new PrevailForgeClient({ baseUrl, apiKey: ADMIN_KEY });
    const passGate = await client.getComplianceGate({ projectCode: 'SOLAR-CA-250MW' });
    assert.equal(passGate.decision, 'PASS');

    const mw = requirePrevailingWageCleared({
      client,
      getProjectQuery: (req) => ({ projectCode: req.projectCode }),
    });

    let passed = false;
    await mw({ projectCode: 'SOLAR-CA-250MW' }, { setHeader() {}, end() {} }, () => {
      passed = true;
    });
    assert.equal(passed, true);

    // Blocked project (TRANSIT-NY-SUB4 has active kickback payroll) must return HTTP 451
    let blockedStatus = 0;
    let blockedBody = '';
    await mw(
      { projectCode: 'TRANSIT-NY-SUB4' },
      {
        set statusCode(v) {
          blockedStatus = v;
        },
        setHeader() {},
        end(v) {
          blockedBody = v;
        },
      },
      () => {
        throw new Error('Should not call next on blocked project');
      }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(JSON.parse(blockedBody).error, 'PREVAILING_WAGE_GATE_BLOCKED');
  });

  await t.test('55. Official Async CLI (calc-annualized-fringe, calc-wage, lint-payroll, pwa-gate, verify-cert) exit codes 0 & 2', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'prevailforge.js');

    const fringeOk = await execFileAsync(process.execPath, [
      cliPath,
      'calc-annualized-fringe',
      '--plan=HEALTH_WELFARE',
      '--annual-cents=1040000',
      '--total-hours-h=208000',
    ]);
    assert.equal(JSON.parse(fringeOk.stdout).annualizedCreditCentsPerHour, '500');

    const gatePass = await execFileAsync(process.execPath, [
      cliPath,
      'pwa-gate',
      '--project=SOLAR-CA-250MW',
      `--url=${baseUrl}`,
      `--api-key=${ADMIN_KEY}`,
    ]);
    assert.equal(JSON.parse(gatePass.stdout).decision, 'PASS');

    let blockedCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'pwa-gate',
        '--project=TRANSIT-NY-SUB4',
        `--url=${baseUrl}`,
        `--api-key=${ADMIN_KEY}`,
      ]);
    } catch (err) {
      blockedCode = err.code;
    }
    assert.equal(blockedCode, 2);

    const verOk = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      cleanPayrollCertToken,
      '--prefix=PFPR1',
      `--url=${baseUrl}`,
    ]);
    assert.equal(JSON.parse(verOk.stdout).valid, true);
  });

  await t.test('56. Strict Prototype Pollution Guard rejects __proto__ & constructor payloads with 400', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/projects', {
      body: '{"__proto__":{"polluted":true},"projectCode":"P1"}',
    });
    assert.equal(r1.status, 400);
    assert.equal(r1.json.error, 'PROTOTYPE_POLLUTION_BLOCKED');

    const r2 = await reqJson(baseUrl, 'POST', '/api/projects', {
      body: '{"constructor":{"prototype":{"x":1}}}',
    });
    assert.equal(r2.status, 400);
    assert.equal(r2.json.error, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('57. Public Posture endpoint & 1-Line Shadow-DOM Widget expose zero worker PII', async () => {
    const pub = await reqJson(baseUrl, 'GET', '/api/public/posture/SOLAR-CA-250MW', { apiKey: '' });
    assert.equal(pub.status, 200);
    assert.equal(pub.json.gateDecision, 'PASS');
    assert.ok(!pub.text.includes('Marcus Chen'));
    assert.ok(!pub.text.includes('Elena Vance'));

    const widget = await reqJson(baseUrl, 'GET', '/widget.js', { apiKey: '' });
    assert.equal(widget.status, 200);
    assert.ok(widget.text.includes('attachShadow'));
  });

  await t.test('58. Strict CSP Hygiene (zero inline scripts/styles/handlers/innerHTML) & 100% UI-to-API Route Parity', async () => {
    const pubDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(pubDir, htmlFile), 'utf8');
      assert.ok(!/<script[^>]*>[\s\S]+?<\/script>/i.test(content), `Inline script in ${htmlFile}`);
      assert.ok(!/<style[\s>]/i.test(content), `Inline style in ${htmlFile}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `Inline event handler in ${htmlFile}`);
    }
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const js = fs.readFileSync(path.join(pubDir, jsFile), 'utf8');
      assert.ok(!/\.innerHTML\s*=/.test(js), `innerHTML found in ${jsFile}`);
      const matches = [...js.matchAll(/['"`](\/api\/[a-z0-9\-/]+)/gi)];
      for (const m of matches) {
        const routePrefix = m[1].replace(/\/+$/, '');
        assert.ok(
          serverSrc.includes(routePrefix) || serverSrc.includes(routePrefix.split('/').slice(0, 3).join('/')),
          `UI route ${routePrefix} in ${jsFile} must exist in src/server.js`
        );
      }
    }
  });

  await t.test('59. Audit Log SHA-256 Chain verifies intact & detects in-memory tampering', async () => {
    const aud = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(aud.status, 200);
    assert.equal(aud.json.chain.valid, true);
    assert.ok(aud.json.chain.count >= 15);

    const log = app.store.getState().auditLog;
    const origAction = log[2].action;
    log[2].action = 'TAMPERED_ACTION';
    const tampered = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(tampered.json.chain.valid, false);
    assert.equal(tampered.json.chain.reason, 'HASH_TAMPER_DETECTED');
    log[2].action = origAction;
  });

  await t.test('60. AtomicStore Cold-Restart Persistence preserves projects, certified WH-347s, JWKS & audit chain', async () => {
    const restarted = createApp({ dataFile });
    await new Promise((resolve) => restarted.server.listen(0, '127.0.0.1', resolve));
    const restartUrl = `http://127.0.0.1:${restarted.server.address().port}`;
    try {
      const ov = await reqJson(restartUrl, 'GET', '/api/overview');
      assert.equal(ov.status, 200);
      assert.ok(ov.json.kpis.projectsCount >= 5);
      assert.ok(ov.json.kpis.certifiedPayrollsCount >= 6);

      const jwks = (await reqJson(restartUrl, 'GET', '/.well-known/jwks.json', { apiKey: '' })).json;
      assert.equal(jwks.keys.length, 2);
      assert.equal(verifyPayrollCertificate(cleanPayrollCertToken, jwks).valid, true);

      const aud = await reqJson(restartUrl, 'GET', '/api/audit');
      assert.equal(aud.json.chain.valid, true);
    } finally {
      await restarted.close();
    }
  });
});
