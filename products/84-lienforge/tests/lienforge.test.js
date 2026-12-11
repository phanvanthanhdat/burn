'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

const { createAppServer } = require('../src/server');
const { verifyAuditChain, validateOutboundUrl } = require('../src/security');
const {
  LienForgeClient,
  verifyNtoCertificate,
  verifyLienWaiverCertificate,
  verifyDrawPackageCertificate,
  verifyExceptionWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  lienForgeWebhookMiddleware,
  requireDrawWaiversCleared,
} = require('../sdk/index');

const PRODUCT_ROOT = path.join(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_ROOT, 'bin', 'lienforge.js');

function listenServer(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

async function reqJson(baseUrl, method, endpoint, { key = 'lf_admin_key', token = null, body = undefined } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  else if (key) headers['X-API-Key'] = key;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${endpoint}`, {
    method,
    headers,
    body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-json response
  }
  return { status: res.status, headers: res.headers, json, text };
}

function runCli(args, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => {
      stdout += c.toString('utf8');
    });
    child.stderr.on('data', (c) => {
      stderr += c.toString('utf8');
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

test('LienForge 60-Point Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lienforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let server = createAppServer({ dataFile, allowLocalhostWebhooks: true });
  let baseUrl = await listenServer(server);

  // Local webhook receiver for live HMAC delivery & replay tests
  const receivedHooks = [];
  let hookShouldFail = false;
  const hookServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedHooks.push({
        headers: req.headers,
        rawBody,
        json: JSON.parse(rawBody),
      });
      res.writeHead(hookShouldFail ? 500 : 200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: !hookShouldFail }));
    });
  });
  const hookUrl = await listenServer(hookServer);

  t.after(async () => {
    await closeServer(server);
    await closeServer(hookServer);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Shared fixtures across subtests
  let jwksInitial;
  let ntoCertToken;
  let waiverCertToken;
  let drawCaId;
  let drawCaCertToken;
  let exWaiverCertToken;
  let radarCertToken;
  let vaultDocId;
  let webhookId;
  let webhookSecret1;
  let webhookSecret2;
  let portalTokenT2;
  let portalJtiT2;
  let bigProjectId;
  let nyProjectId;
  let msProjectId;
  let azProjectId;
  let ilSubId;

  await t.test('01. Health, Ed25519 JWKS, Prometheus /metrics & Overview KPIs', async () => {
    const health = await reqJson(baseUrl, 'GET', '/api/health', { key: null });
    assert.equal(health.status, 200);
    assert.equal(health.json.product, 'LienForge');
    assert.equal(health.json.status, 'ok');

    const jwksRes = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { key: null });
    assert.equal(jwksRes.status, 200);
    assert.equal(jwksRes.json.keys.length, 1);
    assert.equal(jwksRes.json.keys[0].crv, 'Ed25519');
    jwksInitial = jwksRes.json;

    const metricsRes = await fetch(`${baseUrl}/metrics`);
    assert.equal(metricsRes.status, 200);
    const metricsTxt = await metricsRes.text();
    assert.match(metricsTxt, /lienforge_projects_total 3/);
    assert.match(metricsTxt, /lienforge_active_lien_claims_total 1/);

    const ov = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.kpis.projectsCount, 3);
    assert.equal(ov.json.kpis.activeLienClaimsCount, 1);
    assert.equal(ov.json.auditChainValid, true);
  });

  await t.test('02. 50-State Statutory Directory covers core 8 commercial jurisdictions', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/statutes');
    assert.equal(res.status, 200);
    const codes = res.json.statutes.map((s) => s.stateCode).sort();
    assert.deepEqual(codes, ['AZ', 'CA', 'FL', 'GA', 'IL', 'MS', 'NY', 'TX']);
    const ny = res.json.statutes.find((s) => s.stateCode === 'NY');
    assert.equal(ny.maxRetainageBps, 500);
    const ms = res.json.statutes.find((s) => s.stateCode === 'MS');
    assert.equal(ms.notarizationRequired, true);
  });

  await t.test('03. Statutory NTO & Lien Deadline Calculator with Notice-of-Completion shortening', async () => {
    const caSub = await reqJson(baseUrl, 'POST', '/api/statutes/deadlines', {
      body: {
        stateCode: 'CA',
        role: 'TIER1_SUB',
        firstFurnishingDate: '2026-10-01',
        lastFurnishingDate: '2026-12-01',
        asOfDate: '2026-10-15',
      },
    });
    assert.equal(caSub.status, 200);
    assert.equal(caSub.json.ntoRequired, true);
    assert.equal(caSub.json.ntoDueDate, '2026-10-21');
    assert.equal(caSub.json.ntoStatus, 'DUE_SOON');
    assert.equal(caSub.json.lienFilingDueDate, '2027-03-01');

    const caNoc = await reqJson(baseUrl, 'POST', '/api/statutes/deadlines', {
      body: {
        stateCode: 'CA',
        role: 'TIER1_SUB',
        firstFurnishingDate: '2026-10-01',
        lastFurnishingDate: '2026-12-01',
        noticeOfCompletionDate: '2026-12-05',
        asOfDate: '2026-12-10',
      },
    });
    assert.equal(caNoc.json.lienBasis, 'NOTICE_OF_COMPLETION_SHORTENED');
    assert.equal(caNoc.json.lienFilingDueDate, '2027-01-04');

    const caGc = await reqJson(baseUrl, 'POST', '/api/statutes/deadlines', {
      body: { stateCode: 'CA', role: 'GC', firstFurnishingDate: '2026-10-01' },
    });
    assert.equal(caGc.json.ntoRequired, false);
    assert.equal(caGc.json.ntoStatus, 'NOT_REQUIRED');

    const nySub = await reqJson(baseUrl, 'POST', '/api/statutes/deadlines', {
      body: { stateCode: 'NY', role: 'TIER1_SUB', firstFurnishingDate: '2026-10-01' },
    });
    assert.equal(nySub.json.ntoRequired, false);
  });

  await t.test('04. Static Subcontract Compliance Linter catches all 5 statutory violations', async () => {
    const nyBad = await reqJson(baseUrl, 'POST', '/api/statutes/lint', {
      body: { stateCode: 'NY', retainageBps: 1000, waiveLienRightsInAdvance: true },
    });
    assert.equal(nyBad.status, 200);
    assert.equal(nyBad.json.passed, false);
    const nyCodes = nyBad.json.violations.map((v) => v.code);
    assert.ok(nyCodes.includes('NO_LIEN_CLAUSE_VOID_BY_STATUTE'));
    assert.ok(nyCodes.includes('RETAINAGE_EXCEEDS_STATUTORY_CAP'));

    const caBad = await reqJson(baseUrl, 'POST', '/api/statutes/lint', {
      body: { stateCode: 'CA', retainageBps: 500, useCustomNonStatutoryWaiver: true },
    });
    assert.equal(caBad.json.passed, false);
    assert.ok(caBad.json.violations.some((v) => v.code === 'NON_STATUTORY_WAIVER_FORM_FORBIDDEN'));

    const ilBad = await reqJson(baseUrl, 'POST', '/api/statutes/lint', {
      body: { stateCode: 'IL', retainageBps: 500, requireSwornStatement: false },
    });
    assert.equal(ilBad.json.passed, false);
    assert.ok(ilBad.json.violations.some((v) => v.code === 'IL_SWORN_STATEMENT_REQUIRED'));

    const msBad = await reqJson(baseUrl, 'POST', '/api/statutes/lint', {
      body: { stateCode: 'MS', retainageBps: 500, skipNotarization: true },
    });
    assert.equal(msBad.json.passed, false);
    assert.ok(msBad.json.violations.some((v) => v.code === 'NOTARIZATION_CANNOT_BE_WAIVED'));
  });

  await t.test('05. Project Creation enforces NY 5% Statutory Retainage Cap & Duplicate Code guard', async () => {
    const badNy = await reqJson(baseUrl, 'POST', '/api/projects', {
      key: 'lf_controller_key',
      body: {
        projectCode: 'PRJ-NY-2026-04',
        name: 'Hudson Yards Retrofit',
        stateCode: 'NY',
        contractSumCents: '500000000',
        defaultRetainageBps: 1000,
      },
    });
    assert.equal(badNy.status, 409);
    assert.equal(badNy.json.error, 'RETAINAGE_EXCEEDS_STATUTORY_CAP');

    const okNy = await reqJson(baseUrl, 'POST', '/api/projects', {
      key: 'lf_controller_key',
      body: {
        projectCode: 'PRJ-NY-2026-04',
        name: 'Hudson Yards Retrofit',
        stateCode: 'NY',
        contractSumCents: '500000000',
        defaultRetainageBps: 500,
      },
    });
    assert.equal(okNy.status, 201);
    nyProjectId = okNy.json.id;

    const dup = await reqJson(baseUrl, 'POST', '/api/projects', {
      key: 'lf_controller_key',
      body: { projectCode: 'PRJ-NY-2026-04', name: 'Dup', stateCode: 'NY', contractSumCents: '100000', defaultRetainageBps: 500 },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.error, 'DUPLICATE_PROJECT_CODE');
  });

  await t.test('06. Subcontract Registration blocks statutory lint violations & invalid parents', async () => {
    const blocked = await reqJson(baseUrl, 'POST', '/api/subcontracts', {
      key: 'lf_controller_key',
      body: {
        projectId: nyProjectId,
        subcontractCode: 'SC-NY-BAD',
        vendorName: 'Bad Clause Mechanical',
        role: 'TIER1_SUB',
        contractSumCents: '50000000',
        retainageBps: 500,
        waiveLienRightsInAdvance: true,
      },
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.error, 'SUBCONTRACT_LINT_BLOCKED');

    const badParent = await reqJson(baseUrl, 'POST', '/api/subcontracts', {
      key: 'lf_controller_key',
      body: {
        projectId: nyProjectId,
        subcontractCode: 'SC-NY-T2',
        vendorName: 'Orphan Tier-2',
        role: 'TIER2_SUB',
        parentSubcontractId: 'sub_nonexistent',
        contractSumCents: '10000000',
        retainageBps: 500,
      },
    });
    assert.equal(badParent.status, 404);
    assert.equal(badParent.json.error, 'PARENT_SUBCONTRACT_NOT_FOUND');
  });

  await t.test('07. Preliminary Notice enforces USPS Certified Mail RRR in CA/TX/FL', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/notices', {
      key: 'lf_controller_key',
      body: {
        subcontractId: 'sub_ca_switchgear',
        deliveryMethod: 'FIRST_CLASS_MAIL',
        trackingNumber: 'FIRST-CLASS-001',
        servedDate: '2026-09-25',
      },
    });
    assert.equal(res.status, 422);
    assert.equal(res.json.error, 'CERTIFIED_MAIL_REQUIRED');
  });

  await t.test('08. Preliminary Notice Issuance tracks timeliness & Arizona 120% Estimate Tolerance', async () => {
    const azPrj = await reqJson(baseUrl, 'POST', '/api/projects', {
      key: 'lf_controller_key',
      body: {
        projectCode: 'PRJ-AZ-2026-05',
        name: 'Phoenix Semiconductor Fab',
        stateCode: 'AZ',
        contractSumCents: '400000000',
        defaultRetainageBps: 1000,
        startDate: '2026-10-01',
      },
    });
    assert.equal(azPrj.status, 201);
    azProjectId = azPrj.json.id;

    const azSub = await reqJson(baseUrl, 'POST', '/api/subcontracts', {
      key: 'lf_controller_key',
      body: {
        projectId: azProjectId,
        subcontractCode: 'SC-AZ-001',
        vendorName: 'Sonoran Cleanroom HVAC',
        role: 'TIER1_SUB',
        contractSumCents: '100000000',
        approvedChangeOrdersCents: '40000000',
        retainageBps: 1000,
        firstFurnishingDate: '2026-10-01',
      },
    });
    assert.equal(azSub.status, 201);

    const nto = await reqJson(baseUrl, 'POST', '/api/notices', {
      key: 'lf_controller_key',
      body: {
        subcontractId: azSub.json.id,
        deliveryMethod: 'CERTIFIED_MAIL_RRR',
        trackingNumber: 'USPS-AZ-99001',
        servedDate: '2026-10-15',
        estimatedValueCents: '100000000',
      },
    });
    assert.equal(nto.status, 201);
    assert.equal(nto.json.timely, true);
    assert.equal(nto.json.azToleranceCapCents, '120000000');

    // Late NTO detection (served after 20-day AZ window)
    const lateNto = await reqJson(baseUrl, 'POST', '/api/notices', {
      key: 'lf_controller_key',
      body: {
        subcontractId: 'sub_ca_switchgear',
        deliveryMethod: 'REGISTERED_MAIL',
        trackingNumber: 'USPS-CA-LATE-01',
        servedDate: '2026-11-15',
      },
    });
    assert.equal(lateNto.status, 201);
    assert.equal(lateNto.json.timely, false);
  });

  await t.test('09. Preliminary Notice Dual-Control SoD (409) & Ed25519 LFNW1 Offline Verification', async () => {
    const issued = await reqJson(baseUrl, 'POST', '/api/notices', {
      key: 'lf_legal_key',
      body: {
        subcontractId: 'sub_ca_switchgear',
        deliveryMethod: 'CERTIFIED_MAIL_RRR',
        trackingNumber: 'USPS-CA-T2-8812',
        servedDate: '2026-10-05',
      },
    });
    assert.equal(issued.status, 201);

    const selfCert = await reqJson(baseUrl, 'POST', `/api/notices/${issued.json.id}/certify`, {
      key: 'lf_legal_key',
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.error, 'SELF_APPROVAL_FORBIDDEN');

    const okCert = await reqJson(baseUrl, 'POST', `/api/notices/${issued.json.id}/certify`, {
      key: 'lf_cfo_key',
      body: {},
    });
    assert.equal(okCert.status, 200);
    assert.equal(okCert.json.status, 'CERTIFIED');
    ntoCertToken = okCert.json.certificate.token;
    const verified = verifyNtoCertificate(ntoCertToken, jwksInitial);
    assert.equal(verified.valid, true);
    assert.equal(verified.prefix, 'LFNW1');
    assert.equal(verified.payload.trackingNumber, 'USPS-CA-T2-8812');
  });

  await t.test('10. Exact BigInt AIA G702/G703 multi-draw progress billing & retainage math', async () => {
    const nySub = await reqJson(baseUrl, 'POST', '/api/subcontracts', {
      key: 'lf_controller_key',
      body: {
        projectId: nyProjectId,
        subcontractCode: 'SC-NY-001',
        vendorName: 'Empire Curtainwall Inc.',
        role: 'TIER1_SUB',
        contractSumCents: '100000000',
        retainageBps: 500,
        firstFurnishingDate: '2026-10-01',
      },
    });
    assert.equal(nySub.status, 201);

    const d1 = await reqJson(baseUrl, 'POST', '/api/pay-apps', {
      key: 'lf_controller_key',
      body: {
        subcontractId: nySub.json.id,
        drawNumber: 1,
        workCompletedThisPeriodCents: '30000000',
        storedMaterialsCents: '5000000',
      },
    });
    assert.equal(d1.status, 201);
    assert.equal(d1.json.totalCompletedAndStoredCents, '35000000');
    assert.equal(d1.json.cumulativeRetainageCents, '1750000'); // 5% of $350,000
    assert.equal(d1.json.currentPaymentDueCents, '33250000'); // $332,500
    assert.equal(d1.json.balanceToFinishCents, '65000000');
    assert.equal(d1.json.percentCompleteBps, 3500);

    const d2 = await reqJson(baseUrl, 'POST', '/api/pay-apps', {
      key: 'lf_controller_key',
      body: {
        subcontractId: nySub.json.id,
        drawNumber: 2,
        workCompletedThisPeriodCents: '25000000',
        storedMaterialsCents: '0',
      },
    });
    assert.equal(d2.status, 201);
    assert.equal(d2.json.workCompletedPrevCents, '35000000');
    assert.equal(d2.json.totalCompletedAndStoredCents, '60000000');
    assert.equal(d2.json.cumulativeRetainageCents, '3000000');
    assert.equal(d2.json.retainageThisPeriodCents, '1250000');
    assert.equal(d2.json.currentPaymentDueCents, '23750000');
  });

  await t.test('11. AIA G702 Over-Billing Guard (422) & Duplicate Pay App Guard (409)', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/pay-apps', {
      key: 'lf_controller_key',
      body: { subcontractId: 'sub_ca_elec', drawNumber: 1, workCompletedThisPeriodCents: '100000' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.error, 'DUPLICATE_PAY_APP');

    const over = await reqJson(baseUrl, 'POST', '/api/pay-apps', {
      key: 'lf_controller_key',
      body: { subcontractId: 'sub_ca_elec', drawNumber: 2, workCompletedThisPeriodCents: '200000000' },
    });
    assert.equal(over.status, 422);
    assert.equal(over.json.error, 'OVER_BILLING_EXCEEDS_CONTRACT_SUM');
  });

  await t.test('12. Illinois 770 ILCS 60/5 Mandatory Sworn Contractor Statement enforcement', async () => {
    const ilSub = await reqJson(baseUrl, 'POST', '/api/subcontracts', {
      key: 'lf_controller_key',
      body: {
        projectId: 'prj_il_med',
        subcontractCode: 'SC-IL-001',
        vendorName: 'Windy City MedGas Mechanical',
        role: 'TIER1_SUB',
        contractSumCents: '80000000',
        retainageBps: 1000,
      },
    });
    assert.equal(ilSub.status, 201);
    ilSubId = ilSub.json.id;

    const noSworn = await reqJson(baseUrl, 'POST', '/api/pay-apps', {
      key: 'lf_controller_key',
      body: { subcontractId: ilSubId, drawNumber: 1, workCompletedThisPeriodCents: '20000000' },
    });
    assert.equal(noSworn.status, 422);
    assert.equal(noSworn.json.error, 'SWORN_STATEMENT_REQUIRED');

    const withSworn = await reqJson(baseUrl, 'POST', '/api/pay-apps', {
      key: 'lf_controller_key',
      body: {
        subcontractId: ilSubId,
        drawNumber: 1,
        workCompletedThisPeriodCents: '20000000',
        swornStatementRef: 'IL-SWORN-2026-001',
      },
    });
    assert.equal(withSworn.status, 201);
    assert.equal(withSworn.json.swornStatementRef, 'IL-SWORN-2026-001');
  });

  await t.test('13. Arizona A.R.S. §33-992.01 120% Estimate Tolerance Exceeded Flag', async () => {
    const subs = await reqJson(baseUrl, 'GET', `/api/subcontracts?projectId=${azProjectId}`);
    const azSubId = subs.json.subcontracts[0].id;
    const pa = await reqJson(baseUrl, 'POST', '/api/pay-apps', {
      key: 'lf_controller_key',
      body: {
        subcontractId: azSubId,
        drawNumber: 1,
        workCompletedThisPeriodCents: '125000000', // exceeds 120% of $1,000,000 ($1,200,000)
      },
    });
    assert.equal(pa.status, 201);
    assert.equal(pa.json.azEstimateExceeded, true);
  });

  await t.test('14. Final Pay Application Retainage Release generates balanced DR 2120 Release JE', async () => {
    const subs = await reqJson(baseUrl, 'GET', `/api/subcontracts?projectId=${nyProjectId}`);
    const nySubId = subs.json.subcontracts[0].id;
    const finalPa = await reqJson(baseUrl, 'POST', '/api/pay-apps', {
      key: 'lf_controller_key',
      body: {
        subcontractId: nySubId,
        drawNumber: 3,
        workCompletedThisPeriodCents: '40000000',
        isFinal: true,
        releaseRetainage: true,
      },
    });
    assert.equal(finalPa.status, 201);
    assert.equal(finalPa.json.cumulativeRetainageCents, '0');
    assert.equal(finalPa.json.retainageThisPeriodCents, '-3000000'); // releases prior $30,000 retainage
    assert.equal(finalPa.json.currentPaymentDueCents, '43000000'); // $400k + $30k release

    const dr = await reqJson(baseUrl, 'POST', '/api/draws/prepare', {
      key: 'lf_controller_key',
      body: { projectId: nyProjectId, drawNumber: 3 },
    });
    assert.equal(dr.status, 201);
    assert.equal(dr.json.journalEntries.balanced, true);
    assert.equal(dr.json.journalEntries.totalDebitsCents, '43000000');
    assert.equal(dr.json.journalEntries.totalCreditsCents, '43000000');
    assert.ok(dr.json.journalEntries.lines.some((l) => l.accountCode === '2120' && l.debitCents === '3000000'));
  });

  await t.test('15. Statutory Guard blocks Unconditional Lien Waiver before payment clears escrow (409)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
      key: 'lf_controller_key',
      body: {
        payAppId: 'pa_demo_tx_d1',
        waiverType: 'UNCONDITIONAL_PROGRESS',
        signerName: 'Travis Walker',
      },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.error, 'UNCONDITIONAL_BEFORE_PAYMENT');
  });

  await t.test('16. Statutory Guard blocks non-statutory form code in mandatory state CA/TX (422)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
      key: 'lf_controller_key',
      body: {
        payAppId: 'pa_demo_tx_d1',
        waiverType: 'CONDITIONAL_PROGRESS',
        formCode: 'CUSTOM_GC_WAIVER_V1',
        signerName: 'Travis Walker',
      },
    });
    assert.equal(res.status, 422);
    assert.equal(res.json.error, 'INVALID_STATUTORY_WAIVER_FORM');
  });

  await t.test('17. Mississippi Miss. Code Ann. §85-7-433 enforces mandatory notarization on waivers (422)', async () => {
    const msPrj = await reqJson(baseUrl, 'POST', '/api/projects', {
      key: 'lf_controller_key',
      body: {
        projectCode: 'PRJ-MS-2026-06',
        name: 'Gulfport Port Terminal',
        stateCode: 'MS',
        contractSumCents: '300000000',
        defaultRetainageBps: 500,
      },
    });
    assert.equal(msPrj.status, 201);
    msProjectId = msPrj.json.id;

    const msSub = await reqJson(baseUrl, 'POST', '/api/subcontracts', {
      key: 'lf_controller_key',
      body: {
        projectId: msProjectId,
        subcontractCode: 'SC-MS-001',
        vendorName: 'Delta Marine Pilings LLC',
        role: 'TIER1_SUB',
        contractSumCents: '60000000',
        retainageBps: 500,
      },
    });
    assert.equal(msSub.status, 201);

    const msPa = await reqJson(baseUrl, 'POST', '/api/pay-apps', {
      key: 'lf_controller_key',
      body: { subcontractId: msSub.json.id, drawNumber: 1, workCompletedThisPeriodCents: '10000000' },
    });
    assert.equal(msPa.status, 201);

    const noNotary = await reqJson(baseUrl, 'POST', '/api/waivers', {
      key: 'lf_controller_key',
      body: { payAppId: msPa.json.id, waiverType: 'CONDITIONAL_PROGRESS', signerName: 'Caleb Davis' },
    });
    assert.equal(noNotary.status, 422);
    assert.equal(noNotary.json.error, 'NOTARIZATION_REQUIRED');

    const withNotary = await reqJson(baseUrl, 'POST', '/api/waivers', {
      key: 'lf_controller_key',
      body: {
        payAppId: msPa.json.id,
        waiverType: 'CONDITIONAL_PROGRESS',
        signerName: 'Caleb Davis',
        notaryCommissionId: 'MS-NOTARY-44891',
        notarizedAt: '2026-10-31T15:00:00Z',
      },
    });
    assert.equal(withNotary.status, 201);
    assert.equal(withNotary.json.formCode, 'MS_85_7_433_INTERIM');
  });

  await t.test('18. Statutory Guard blocks Waiver Dollar Amount Mismatch vs AIA G702 Due (422)', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/waivers', {
      key: 'lf_controller_key',
      body: {
        payAppId: 'pa_demo_tx_d1',
        waiverType: 'CONDITIONAL_PROGRESS',
        waiverAmountCents: '12345',
        signerName: 'Travis Walker',
      },
    });
    assert.equal(res.status, 422);
    assert.equal(res.json.error, 'WAIVER_AMOUNT_MISMATCH');
  });

  await t.test('19. Payment Clearance unlocks Unconditional Progress Waiver cleanly', async () => {
    const clr = await reqJson(baseUrl, 'POST', '/api/pay-apps/pa_demo_tx_d1/clear-payment', {
      key: 'lf_controller_key',
      body: { paymentClearanceRef: 'ACH-TX-998877' },
    });
    assert.equal(clr.status, 200);
    assert.equal(clr.json.paymentCleared, true);

    const wv = await reqJson(baseUrl, 'POST', '/api/waivers', {
      key: 'lf_controller_key',
      body: {
        payAppId: 'pa_demo_tx_d1',
        waiverType: 'UNCONDITIONAL_PROGRESS',
        signerName: 'Travis Walker',
      },
    });
    assert.equal(wv.status, 201);
    assert.equal(wv.json.formCode, 'TX_53_284_UNCOND_PROG');
    assert.equal(wv.json.paymentClearanceRef, 'ACH-TX-998877');
  });

  await t.test('20. Statutory Waiver Dual-Control SoD (409) & Ed25519 LFWV1 Offline Verification', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/waivers?projectId=prj_tx_hub');
    const txWaiver = list.json.waivers[0];

    // Controller submitted; let's test Legal submitting & trying to self-approve
    const legalWv = await reqJson(baseUrl, 'POST', '/api/waivers', {
      key: 'lf_legal_key',
      body: { payAppId: 'pa_demo_tx_d1', waiverType: 'CONDITIONAL_PROGRESS', signerName: 'Travis Walker' },
    });
    assert.equal(legalWv.status, 201);

    const selfApp = await reqJson(baseUrl, 'POST', `/api/waivers/${legalWv.json.id}/approve`, {
      key: 'lf_legal_key',
      body: {},
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.error, 'SELF_APPROVAL_FORBIDDEN');

    const okApp = await reqJson(baseUrl, 'POST', `/api/waivers/${txWaiver.id}/approve`, {
      key: 'lf_cfo_key',
      body: {},
    });
    assert.equal(okApp.status, 200);
    assert.equal(okApp.json.status, 'APPROVED');
    waiverCertToken = okApp.json.certificate.token;
    const v = verifyLienWaiverCertificate(waiverCertToken, jwksInitial);
    assert.equal(v.valid, true);
    assert.equal(v.prefix, 'LFWV1');
  });

  await t.test('21. Lower-Tier Sub-Sub & Supplier Cascade Gate blocks CA Draw #1 until Tier-2 cleared', async () => {
    const dr = await reqJson(baseUrl, 'POST', '/api/draws/prepare', {
      key: 'lf_controller_key',
      body: { projectId: 'prj_ca_tower', drawNumber: 1 },
    });
    assert.equal(dr.status, 201);
    drawCaId = dr.json.id;
    assert.equal(dr.json.readinessDecision, 'BLOCKED');
    assert.ok(dr.json.blockers.some((b) => b.code === 'LOWER_TIER_WAIVER_MISSING'));
    assert.equal(dr.json.blockers.some((b) => b.code === 'PRIMARY_WAIVER_MISSING'), false);

    const certBlocked = await reqJson(baseUrl, 'POST', `/api/draws/${drawCaId}/certify`, {
      key: 'lf_cfo_key',
      body: {},
    });
    assert.equal(certBlocked.status, 409);
    assert.equal(certBlocked.json.error, 'LOWER_TIER_WAIVER_MISSING');
  });

  await t.test('22. Zero-Leakage Subcontractor Portal Authentication (LFSP1) & Scoped Summary', async () => {
    const badPin = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      key: null,
      body: { inviteId: 'inv_demo_sub_t2', pin: '000000' },
    });
    assert.equal(badPin.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      key: null,
      body: { inviteId: 'inv_demo_sub_t2', pin: '729510' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('LFSP1.'));
    portalTokenT2 = ok.json.token;
    portalJtiT2 = ok.json.jti;

    const sum = await reqJson(baseUrl, 'GET', '/api/portal/summary', { token: portalTokenT2 });
    assert.equal(sum.status, 200);
    assert.equal(sum.json.subcontract.id, 'sub_ca_switchgear');
    assert.equal(sum.json.payApps.length, 1);
    assert.equal(sum.json.payApps[0].id, 'pa_demo_ca_t2_d1');
    assert.equal(sum.json.statutoryForms.CONDITIONAL_PROGRESS, 'CA_8132_COND_PROG');
  });

  await t.test('23. Subcontractor Portal enforces strict single-subcontract isolation (403)', async () => {
    const cross = await reqJson(baseUrl, 'POST', '/api/portal/waivers', {
      token: portalTokenT2,
      body: {
        payAppId: 'pa_demo_ca_t1_d1', // belongs to Tier-1, NOT Tier-2!
        waiverType: 'CONDITIONAL_PROGRESS',
        signerName: 'Rogue Sub',
      },
    });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.error, 'PORTAL_SUBCONTRACTOR_ISOLATION');
  });

  await t.test('24. Subcontractor Portal waiver submission -> CFO approval clears Lower-Tier Cascade', async () => {
    const subWv = await reqJson(baseUrl, 'POST', '/api/portal/waivers', {
      token: portalTokenT2,
      body: {
        payAppId: 'pa_demo_ca_t2_d1',
        waiverType: 'CONDITIONAL_PROGRESS',
        signerName: 'Sandra Alvarez',
        signerTitle: 'Credit Manager, Golden Gate Switchgear',
      },
    });
    assert.equal(subWv.status, 201);
    assert.equal(subWv.json.formCode, 'CA_8132_COND_PROG');

    const appWv = await reqJson(baseUrl, 'POST', `/api/waivers/${subWv.json.id}/approve`, {
      key: 'lf_cfo_key',
      body: {},
    });
    assert.equal(appWv.status, 200);
    assert.equal(appWv.json.status, 'APPROVED');
  });

  await t.test('25. Portal Instant JTI Revocation (401 PORTAL_TOKEN_REVOKED) & Admin-Only Portal Admin Routes', async () => {
    const unauthInvites = await reqJson(baseUrl, 'GET', '/api/portal/invites', { key: null });
    assert.equal(unauthInvites.status, 401);

    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke', {
      key: 'lf_admin_key',
      body: { jti: portalJtiT2, reason: 'Subcontractor session completed' },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.revoked, true);

    const afterRev = await reqJson(baseUrl, 'GET', '/api/portal/summary', { token: portalTokenT2 });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.error, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('26. Lender Draw Package Preparation produces strictly balanced Construction AP & Retainage JEs', async () => {
    const dr = await reqJson(baseUrl, 'POST', '/api/draws/prepare', {
      key: 'lf_controller_key',
      body: { projectId: 'prj_ca_tower', drawNumber: 1 },
    });
    assert.equal(dr.status, 201);
    assert.equal(dr.json.readinessDecision, 'PASS');
    assert.equal(dr.json.totals.grossBilledCents, '50000000');
    assert.equal(dr.json.totals.retainageWithheldCents, '5000000');
    assert.equal(dr.json.totals.netDisbursementCents, '45000000');
    assert.equal(dr.json.journalEntries.balanced, true);
    assert.equal(dr.json.journalEntries.totalDebitsCents, '50000000');
    assert.equal(dr.json.journalEntries.totalCreditsCents, '50000000');
  });

  await t.test('27. Lender Draw Dual-Control SoD (409), LFDR1 Certification & Immutable Lock (423)', async () => {
    // Prepare as CFO then test CFO self-certify SoD block
    const drPrep = await reqJson(baseUrl, 'POST', '/api/draws/prepare', {
      key: 'lf_cfo_key',
      body: { projectId: 'prj_ca_tower', drawNumber: 1 },
    });
    assert.equal(drPrep.status, 201);

    const selfCert = await reqJson(baseUrl, 'POST', `/api/draws/${drawCaId}/certify`, {
      key: 'lf_cfo_key',
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.error, 'SELF_APPROVAL_FORBIDDEN');

    const okCert = await reqJson(baseUrl, 'POST', `/api/draws/${drawCaId}/certify`, {
      key: 'lf_legal_key',
      body: {},
    });
    assert.equal(okCert.status, 200);
    assert.equal(okCert.json.status, 'CERTIFIED_LOCKED');
    drawCaCertToken = okCert.json.certificate.token;
    const verified = verifyDrawPackageCertificate(drawCaCertToken, jwksInitial);
    assert.equal(verified.valid, true);
    assert.equal(verified.prefix, 'LFDR1');
    assert.equal(verified.payload.jeBalanced, true);

    // Locked draw cannot be re-prepared, re-certified, or accept new pay apps
    const rePrep = await reqJson(baseUrl, 'POST', '/api/draws/prepare', {
      key: 'lf_controller_key',
      body: { projectId: 'prj_ca_tower', drawNumber: 1 },
    });
    assert.equal(rePrep.status, 423);
    assert.equal(rePrep.json.error, 'DRAW_LOCKED');

    const newSubCa = await reqJson(baseUrl, 'POST', '/api/subcontracts', {
      key: 'lf_controller_key',
      body: { projectId: 'prj_ca_tower', subcontractCode: 'SC-CA-009', vendorName: 'Late Glass Co', role: 'TIER1_SUB', contractSumCents: '20000000' },
    });
    const paOnLocked = await reqJson(baseUrl, 'POST', '/api/pay-apps', {
      key: 'lf_controller_key',
      body: { subcontractId: newSubCa.json.id, drawNumber: 1, workCompletedThisPeriodCents: '1000000' },
    });
    assert.equal(paOnLocked.status, 423);
    assert.equal(paOnLocked.json.error, 'DRAW_LOCKED');
  });

  await t.test('28. Active Recorded Mechanics Lien Claim blocks Lender Draw Certification (409)', async () => {
    const drTx = await reqJson(baseUrl, 'POST', '/api/draws/prepare', {
      key: 'lf_controller_key',
      body: { projectId: 'prj_tx_hub', drawNumber: 1 },
    });
    assert.equal(drTx.status, 201);
    assert.equal(drTx.json.readinessDecision, 'BLOCKED');
    assert.ok(drTx.json.blockers.some((b) => b.code === 'ACTIVE_LIEN_CLAIM_BLOCK'));

    const certTx = await reqJson(baseUrl, 'POST', `/api/draws/${drTx.json.id}/certify`, {
      key: 'lf_cfo_key',
      body: {},
    });
    assert.equal(certTx.status, 409);
    assert.equal(certTx.json.error, 'ACTIVE_LIEN_CLAIM_BLOCK');
  });

  await t.test('29. Resolving Mechanics Lien via Surety Bond-Off clears Texas Draw #1', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/liens/lnc_demo_tx/resolve', {
      key: 'lf_legal_key',
      body: { resolutionMethod: 'SURETY_BOND_OFF', resolutionRef: 'TRAVELERS-BOND-TX-9001' },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'BONDED_OFF');

    const draws = await reqJson(baseUrl, 'GET', '/api/draws');
    const txDraw = draws.json.draws.find((d) => d.projectId === 'prj_tx_hub' && d.drawNumber === 1);
    const certTx = await reqJson(baseUrl, 'POST', `/api/draws/${txDraw.id}/certify`, {
      key: 'lf_cfo_key',
      body: {},
    });
    assert.equal(certTx.status, 200);
    assert.equal(certTx.json.status, 'CERTIFIED_LOCKED');
  });

  await t.test('30. Draw Exception Waivers strictly forbid statutory law bypasses (409)', async () => {
    const bad1 = await reqJson(baseUrl, 'POST', '/api/exceptions', {
      key: 'lf_controller_key',
      body: { projectId: 'prj_ca_tower', drawNumber: 2, exceptionType: 'UNCONDITIONAL_BEFORE_PAYMENT' },
    });
    assert.equal(bad1.status, 409);
    assert.equal(bad1.json.error, 'STATUTORY_VIOLATION_WAIVER_FORBIDDEN');

    const bad2 = await reqJson(baseUrl, 'POST', '/api/exceptions', {
      key: 'lf_controller_key',
      body: { projectId: 'prj_ca_tower', drawNumber: 2, exceptionType: 'BYPASS_STATUTORY_FORM' },
    });
    assert.equal(bad2.status, 409);
    assert.equal(bad2.json.error, 'STATUTORY_VIOLATION_WAIVER_FORBIDDEN');
  });

  await t.test('31. JOINT_CHECK_LOWER_TIER Exception Waiver (LFWA1) clears Lower-Tier Gate & Revocation restores block', async () => {
    // Submit Draw #2 for Tier-1 CA only (Tier-2 switchgear active with no Draw #2 waiver)
    const pa2 = await reqJson(baseUrl, 'POST', '/api/pay-apps', {
      key: 'lf_controller_key',
      body: { subcontractId: 'sub_ca_elec', drawNumber: 2, workCompletedThisPeriodCents: '10000000' },
    });
    assert.equal(pa2.status, 201);
    const wv2 = await reqJson(baseUrl, 'POST', '/api/waivers', {
      key: 'lf_controller_key',
      body: { payAppId: pa2.json.id, waiverType: 'CONDITIONAL_PROGRESS', signerName: 'Robert Chen' },
    });
    assert.equal(wv2.status, 201);
    await reqJson(baseUrl, 'POST', `/api/waivers/${wv2.json.id}/approve`, { key: 'lf_cfo_key', body: {} });

    const dr2Blocked = await reqJson(baseUrl, 'POST', '/api/draws/prepare', {
      key: 'lf_controller_key',
      body: { projectId: 'prj_ca_tower', drawNumber: 2 },
    });
    assert.equal(dr2Blocked.json.readinessDecision, 'BLOCKED');
    assert.ok(dr2Blocked.json.blockers.some((b) => b.code === 'LOWER_TIER_WAIVER_MISSING'));

    const ex = await reqJson(baseUrl, 'POST', '/api/exceptions', {
      key: 'lf_legal_key',
      body: {
        projectId: 'prj_ca_tower',
        drawNumber: 2,
        exceptionType: 'JOINT_CHECK_LOWER_TIER',
        backingRef: 'JOINT-CHK-AGMT-2026-02',
      },
    });
    assert.equal(ex.status, 201);

    const selfApp = await reqJson(baseUrl, 'POST', `/api/exceptions/${ex.json.id}/approve`, {
      key: 'lf_legal_key',
      body: {},
    });
    assert.equal(selfApp.status, 409);

    const okApp = await reqJson(baseUrl, 'POST', `/api/exceptions/${ex.json.id}/approve`, {
      key: 'lf_cfo_key',
      body: {},
    });
    assert.equal(okApp.status, 200);
    exWaiverCertToken = okApp.json.certificate.token;
    assert.equal(verifyExceptionWaiverCertificate(exWaiverCertToken, jwksInitial).valid, true);

    const dr2Cleared = await reqJson(baseUrl, 'POST', '/api/draws/prepare', {
      key: 'lf_controller_key',
      body: { projectId: 'prj_ca_tower', drawNumber: 2 },
    });
    assert.equal(dr2Cleared.json.readinessDecision, 'PASS');

    // Revoking exception restores LOWER_TIER_WAIVER_MISSING block
    const rev = await reqJson(baseUrl, 'POST', `/api/exceptions/${ex.json.id}/revoke`, {
      key: 'lf_cfo_key',
      body: { reason: 'Joint check cancelled' },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.status, 'REVOKED');

    const dr2Again = await reqJson(baseUrl, 'POST', '/api/draws/prepare', {
      key: 'lf_controller_key',
      body: { projectId: 'prj_ca_tower', drawNumber: 2 },
    });
    assert.equal(dr2Again.json.readinessDecision, 'BLOCKED');
  });

  await t.test('32. Global Lender/Title Audit Freeze blocks Draw Gate & Certification (423) then lifts cleanly', async () => {
    const freezeOn = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      key: 'lf_cfo_key',
      body: { active: true, reason: 'Title company litigation hold' },
    });
    assert.equal(freezeOn.status, 200);
    assert.equal(freezeOn.json.auditFreezeActive, true);

    const gateBlocked = await reqJson(baseUrl, 'GET', '/api/gate/draw?projectCode=PRJ-CA-2026-01&drawNumber=1');
    assert.equal(gateBlocked.status, 200);
    assert.equal(gateBlocked.json.decision, 'BLOCKED');
    assert.ok(gateBlocked.json.blockers.some((b) => b.code === 'AUDIT_FREEZE_ACTIVE'));

    const freezeOff = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      key: 'lf_cfo_key',
      body: { active: false },
    });
    assert.equal(freezeOff.status, 200);
    assert.equal(freezeOff.json.auditFreezeActive, false);

    const gatePass = await reqJson(baseUrl, 'GET', '/api/gate/draw?projectCode=PRJ-CA-2026-01&drawNumber=1');
    assert.equal(gatePass.json.decision, 'PASS');
  });

  await t.test('33. Compliance Radar (LFPS1), 24h Cooldown (429) & CFO Force Override', async () => {
    const run1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { key: 'lf_legal_key', body: {} });
    assert.equal(run1.status, 200);
    radarCertToken = run1.json.certificate.token;
    assert.equal(verifyRadarCertificate(radarCertToken, jwksInitial).valid, true);

    // Legal cannot force override cooldown
    const run2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { key: 'lf_legal_key', body: { force: true } });
    assert.equal(run2.status, 429);
    assert.equal(run2.json.error, 'RADAR_COOLDOWN_ACTIVE');

    // CFO can force override
    const run3 = await reqJson(baseUrl, 'POST', '/api/radar/run', { key: 'lf_cfo_key', body: { force: true } });
    assert.equal(run3.status, 200);
  });

  await t.test('34. Dual-Key Ed25519 JWKS Rotation keeps prior certs valid & rejects tampered certs', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/security/keys/rotate', { key: 'lf_cfo_key', body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.keys.length, 2);

    // Prior cert signed by key 1 still verifies against dual-key JWKS
    assert.equal(verifyDrawPackageCertificate(drawCaCertToken, rot.json).valid, true);

    // Tampered token payload fails signature check
    const parts = drawCaCertToken.split('.');
    parts[2] = Buffer.from(JSON.stringify({ hacked: true })).toString('base64url');
    const tampered = verifyDrawPackageCertificate(parts.join('.'), rot.json);
    assert.equal(tampered.valid, false);
    assert.equal(tampered.reason, 'INVALID_SIGNATURE');
  });

  await t.test('35. Public Certificate Verify Endpoint enforces prefix match', async () => {
    const ok = await reqJson(baseUrl, 'POST', '/api/certificates/verify', {
      key: null,
      body: { token: drawCaCertToken, expectedPrefix: 'LFDR1' },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);

    const wrongPrefix = await reqJson(baseUrl, 'POST', '/api/certificates/verify', {
      key: null,
      body: { token: drawCaCertToken, expectedPrefix: 'LFWV1' },
    });
    assert.equal(wrongPrefix.json.valid, false);
    assert.equal(wrongPrefix.json.reason, 'PREFIX_MISMATCH');
  });

  await t.test('36. 7-Year AES-256-GCM AAD Vault encrypts, inherits stateCode, & decrypts with SHA-256 check', async () => {
    const payload = JSON.stringify({ swornOwner: 'Lone Star Industrial REIT', notarySeal: 'TX-4481' });
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      key: 'lf_legal_key',
      body: {
        projectId: 'prj_tx_hub',
        docType: 'SWORN_STATEMENT',
        title: 'Texas Sworn Statement #1',
        content: payload,
        legalHold: true,
      },
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.stateCode, 'TX');
    assert.equal(stored.json.ctHex, undefined); // sanitized metadata never exposes ciphertext
    vaultDocId = stored.json.id;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, {
      key: 'lf_legal_key',
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, payload);
  });

  await t.test('37. Vault KEK Rotation re-wraps all project DEKs without breaking decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { key: 'lf_cfo_key', body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrappedProjectDeks >= 2);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, {
      key: 'lf_cfo_key',
      body: {},
    });
    assert.equal(dec.status, 200);
    assert.ok(dec.json.content.includes('Lone Star Industrial REIT'));
  });

  await t.test('38. Vault Tamper Detection returns 422 VAULT_TAMPER_DETECTED on ciphertext bit-flip', async () => {
    const tmpDoc = await reqJson(baseUrl, 'POST', '/api/vault', {
      key: 'lf_cfo_key',
      body: { projectId: 'prj_ca_tower', title: 'Tamper Probe', content: 'sensitive-waiver-pdf', legalHold: false },
    });
    const rawDoc = server.store.getState().vault.documents.find((d) => d.id === tmpDoc.json.id);
    rawDoc.ctHex = rawDoc.ctHex.replace(/^.{2}/, rawDoc.ctHex.startsWith('ff') ? '00' : 'ff');

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${tmpDoc.json.id}/decrypt`, {
      key: 'lf_cfo_key',
      body: {},
    });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.error, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('39. Vault 7-Year Legal Hold blocks shred (409) -> Release Hold -> Crypto-Shred (410)', async () => {
    const blockedShred = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      key: 'lf_cfo_key',
      body: { reason: 'Premature delete attempt' },
    });
    assert.equal(blockedShred.status, 409);
    assert.equal(blockedShred.json.error, 'VAULT_LEGAL_HOLD_ACTIVE');

    const release = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, {
      key: 'lf_cfo_key',
      body: { enabled: false },
    });
    assert.equal(release.status, 200);
    assert.equal(release.json.legalHold, false);

    const shred = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      key: 'lf_cfo_key',
      body: { reason: '7-year statutory title retention elapsed' },
    });
    assert.equal(shred.status, 200);
    assert.equal(shred.json.shredded, true);

    const decAfter = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, {
      key: 'lf_cfo_key',
      body: {},
    });
    assert.equal(decAfter.status, 410);
    assert.equal(decAfter.json.error, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('40. 6-Role State-Scoped RBAC isolates AUDITOR, CONTROLLER & CA-only STATE_COMPLIANCE_MGR', async () => {
    const audWrite = await reqJson(baseUrl, 'POST', '/api/projects', {
      key: 'lf_auditor_key',
      body: { projectCode: 'PRJ-AUD', stateCode: 'CA', contractSumCents: '100' },
    });
    assert.equal(audWrite.status, 403);

    const ctrlCert = await reqJson(baseUrl, 'POST', `/api/draws/${drawCaId}/certify`, {
      key: 'lf_controller_key',
      body: {},
    });
    assert.equal(ctrlCert.status, 403);

    // CA-only manager sees only CA projects & is blocked from TX project write, gate, and exports
    const caPrjs = await reqJson(baseUrl, 'GET', '/api/projects', { key: 'lf_ca_mgr_key' });
    assert.equal(caPrjs.status, 200);
    assert.ok(caPrjs.json.projects.every((p) => p.stateCode === 'CA'));

    const caTxWrite = await reqJson(baseUrl, 'POST', '/api/projects', {
      key: 'lf_ca_mgr_key',
      body: { projectCode: 'PRJ-TX-FORBID', stateCode: 'TX', contractSumCents: '10000' },
    });
    assert.equal(caTxWrite.status, 403);
    assert.equal(caTxWrite.json.error, 'STATE_SCOPE_FORBIDDEN');

    const caTxGate = await reqJson(baseUrl, 'GET', '/api/gate/draw?projectCode=PRJ-TX-2026-02&drawNumber=1', {
      key: 'lf_ca_mgr_key',
    });
    assert.equal(caTxGate.status, 403);

    const caCsv = await reqJson(baseUrl, 'GET', '/api/exports/projects.csv', { key: 'lf_ca_mgr_key' });
    assert.equal(caCsv.status, 200);
    assert.ok(caCsv.text.includes('PRJ-CA-2026-01'));
    assert.equal(caCsv.text.includes('PRJ-TX-2026-02'), false);
  });

  await t.test('41. Prototype Pollution Defense (400) & Malformed JSON Defense (400)', async () => {
    const pp = await reqJson(baseUrl, 'POST', '/api/projects', {
      body: '{"projectCode":"PRJ-PP","stateCode":"CA","__proto__":{"polluted":true}}',
    });
    assert.equal(pp.status, 400);
    assert.equal(pp.json.error, 'PROTOTYPE_POLLUTION_BLOCKED');

    const badJson = await reqJson(baseUrl, 'POST', '/api/projects', {
      body: '{invalid-json',
    });
    assert.equal(badJson.status, 400);
    assert.equal(badJson.json.error, 'INVALID_JSON');
  });

  await t.test('42. Hardened SSRF Defense blocks bad protocols, creds, obfuscated IPs, metadata & hex IPv6', async () => {
    const cases = [
      ['ftp://example.com/hook', 'SSRF_PROTOCOL_BLOCKED'],
      ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
      ['https://user:pass@example.com/hook', 'SSRF_CREDENTIALS_BLOCKED'],
      ['http://2130706433/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://0x7f000001/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://0177.0.0.1/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://169.254.169.254/latest/meta-data', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_METADATA_BLOCKED'],
      ['http://[::ffff:7f00:1]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://127.0.0.1:8080/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://10.0.0.5/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
    ];
    for (const [url, expectedCode] of cases) {
      const check = validateOutboundUrl(url, { allowLocalhost: false });
      assert.equal(check.allowed, false, `Expected ${url} to be blocked`);
      assert.equal(check.code, expectedCode, `Unexpected code for ${url}: ${check.code}`);
    }
    assert.equal(validateOutboundUrl('https://erp.example.com/lienforge-hook').allowed, true);
  });

  await t.test('43. Live Dual-Secret HMAC-SHA256 Webhooks, Secret Rotation & 1-Click Replay', async () => {
    const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      body: { name: 'ERP Draw Hook', url: `${hookUrl}/events`, events: ['*'] },
    });
    assert.equal(wh.status, 201);
    webhookId = wh.json.id;
    webhookSecret1 = wh.json.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate`, { body: {} });
    assert.equal(rot.status, 200);
    webhookSecret2 = rot.json.secret;
    assert.notEqual(webhookSecret1, webhookSecret2);

    // Trigger a live domain event -> verify dual-secret header validates under BOTH secrets
    receivedHooks.length = 0;
    await reqJson(baseUrl, 'POST', '/api/radar/run', { key: 'lf_cfo_key', body: { force: true } });
    assert.ok(receivedHooks.length >= 1);
    const lastHook = receivedHooks[receivedHooks.length - 1];
    const sig = lastHook.headers['x-lienforge-signature'];
    const ts = lastHook.headers['x-lienforge-timestamp'];
    assert.equal(verifyWebhookSignature({ rawBody: lastHook.rawBody, timestamp: ts, signatureHeader: sig, secret: webhookSecret1 }), true);
    assert.equal(verifyWebhookSignature({ rawBody: lastHook.rawBody, timestamp: ts, signatureHeader: sig, secret: webhookSecret2 }), true);

    // Test delivery replay
    const list = await reqJson(baseUrl, 'GET', '/api/webhooks');
    const delivId = list.json.deliveries[list.json.deliveries.length - 1].id;
    const beforeCount = receivedHooks.length;
    const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delivId}/replay`, { body: {} });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.status, 'DELIVERED');
    assert.equal(receivedHooks.length, beforeCount + 1);
  });

  await t.test('44. Live Authenticated SSE Stream delivers connected frame & real-time event broadcast', async () => {
    const frames = [];
    await new Promise((resolve, reject) => {
      const req = http.get(
        `${baseUrl}/api/events`,
        { headers: { 'X-API-Key': 'lf_admin_key' } },
        (res) => {
          assert.equal(res.statusCode, 200);
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: connected') && frames.length === 0) {
              frames.push('connected');
              reqJson(baseUrl, 'POST', '/api/radar/run', { key: 'lf_cfo_key', body: { force: true } }).catch(reject);
            }
            if (buf.includes('event: radar.completed')) {
              frames.push('radar.completed');
              req.destroy();
              resolve();
            }
          });
        }
      );
      req.on('error', (err) => {
        if (frames.includes('radar.completed')) resolve();
        else reject(err);
      });
    });
    assert.deepEqual(frames, ['connected', 'radar.completed']);
  });

  await t.test('45. Wire-Verified UTF-8 BOM (0xEF 0xBB 0xBF) CSV Exports & Excel Formula Neutralization', async () => {
    // Create a project with formula injection payload in name/owner
    const evil = await reqJson(baseUrl, 'POST', '/api/projects', {
      body: {
        projectCode: 'PRJ-CSV-01',
        name: '=HYPERLINK("http://evil.example","Click")',
        stateCode: 'FL',
        ownerName: '+CMD("calc")',
        lenderName: '@SUM(A1:A9)',
        contractSumCents: '10000000',
      },
    });
    assert.equal(evil.status, 201);

    for (const ep of [
      '/api/exports/projects.csv',
      '/api/exports/pay-apps.csv',
      '/api/exports/waivers.csv',
      '/api/exports/journal-entries.csv',
    ]) {
      const res = await fetch(`${baseUrl}${ep}`, { headers: { 'X-API-Key': 'lf_admin_key' } });
      assert.equal(res.status, 200);
      const bytes = new Uint8Array(await res.arrayBuffer());
      assert.equal(bytes[0], 0xef, `Missing BOM byte 0 on ${ep}`);
      assert.equal(bytes[1], 0xbb, `Missing BOM byte 1 on ${ep}`);
      assert.equal(bytes[2], 0xbf, `Missing BOM byte 2 on ${ep}`);
      if (ep === '/api/exports/projects.csv') {
        const text = Buffer.from(bytes.slice(3)).toString('utf8');
        assert.ok(text.includes("'=HYPERLINK("));
        assert.ok(text.includes("'+CMD("));
        assert.ok(text.includes("'@SUM("));
      }
    }
  });

  await t.test('46. Authentic AIA G702/G703 Lender Draw Text Dossier with exact SHA-256 Digest Header', async () => {
    const res = await fetch(`${baseUrl}/api/exports/draw-dossier/${drawCaId}`, {
      headers: { 'X-API-Key': 'lf_admin_key' },
    });
    assert.equal(res.status, 200);
    const text = await res.text();
    const headerSha = res.headers.get('x-lienforge-dossier-sha256');
    const actualSha = crypto.createHash('sha256').update(text).digest('hex');
    assert.equal(headerSha, actualSha);
    assert.ok(text.includes('AIA G702/G703 SWORN STATEMENT & LENDER DRAW COMPLIANCE DOSSIER'));
    assert.ok(text.includes('TOTAL BALANCED: YES'));
  });

  await t.test('47. Printable A4 Audit Pack HTML strictly escapes XSS payloads', async () => {
    await reqJson(baseUrl, 'POST', '/api/projects', {
      body: {
        projectCode: 'PRJ-XSS-01',
        name: '<script>alert("xss")</script> Tower',
        stateCode: 'GA',
        contractSumCents: '5000000',
      },
    });
    const res = await reqJson(baseUrl, 'GET', '/api/exports/audit-pack.html');
    assert.equal(res.status, 200);
    assert.equal(res.text.includes('<script>alert("xss")</script>'), false);
    assert.ok(res.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('48. Public Shadow-DOM Title Clearance Widget & Project Check Endpoints with CORS', async () => {
    const js = await fetch(`${baseUrl}/widget.js`);
    assert.equal(js.status, 200);
    assert.equal(js.headers.get('access-control-allow-origin'), '*');

    const pos = await fetch(`${baseUrl}/api/widget/posture`);
    assert.equal(pos.status, 200);
    assert.equal(pos.headers.get('access-control-allow-origin'), '*');
    const posJson = await pos.json();
    assert.equal(posJson.product, 'LienForge');
    assert.ok(posJson.certifiedDraws >= 2);

    const chk = await fetch(`${baseUrl}/api/widget/project-check?projectCode=PRJ-CA-2026-01&drawNumber=1`);
    const chkJson = await chk.json();
    assert.equal(chkJson.found, true);
    assert.equal(chkJson.clearanceStatus, 'PASS');
  });

  await t.test('49. Official Zero-Dependency SDK (LienForgeClient) & All 5 Offline Ed25519 Verifiers', async () => {
    const client = new LienForgeClient({ baseUrl, apiKey: 'lf_admin_key' });
    const health = await client.getHealth();
    assert.equal(health.status, 'ok');
    const jwks = await client.getJwks();
    assert.equal(verifyNtoCertificate(ntoCertToken, jwks).valid, true);
    assert.equal(verifyLienWaiverCertificate(waiverCertToken, jwks).valid, true);
    assert.equal(verifyDrawPackageCertificate(drawCaCertToken, jwks).valid, true);
    assert.equal(verifyExceptionWaiverCertificate(exWaiverCertToken, jwks).valid, true);
    assert.equal(verifyRadarCertificate(radarCertToken, jwks).valid, true);

    const gate = await client.getDrawGate({ projectCode: 'PRJ-CA-2026-01', drawNumber: 1 });
    assert.equal(gate.decision, 'PASS');
    const csv = await client.exportProjectsCsv();
    assert.ok(csv.includes('PRJ-CA-2026-01'));
    const dossier = await client.exportDrawDossier(drawCaId);
    assert.ok(dossier.includes('PRJ-CA-2026-01'));
  });

  await t.test('50. Express Middlewares: requireDrawWaiversCleared (HTTP 451 vs next) & lienForgeWebhookMiddleware', async () => {
    const mw = requireDrawWaiversCleared({ baseUrl, apiKey: 'lf_admin_key' });

    // Blocked draw (CA Draw #2) -> HTTP 451
    let status451 = null;
    let body451 = null;
    await mw(
      { query: { projectCode: 'PRJ-CA-2026-01', drawNumber: '2' } },
      { status(s) { status451 = s; return { json(b) { body451 = b; } }; } },
      () => { assert.fail('Should not call next on blocked draw'); }
    );
    assert.equal(status451, 451);
    assert.equal(body451.error, 'DRAW_LIEN_WAIVERS_INCOMPLETE');

    // Cleared draw (CA Draw #1) -> calls next()
    let calledNext = false;
    const reqPass = { query: { projectCode: 'PRJ-CA-2026-01', drawNumber: '1' } };
    await mw(reqPass, { status() { assert.fail('Should not error'); } }, () => { calledNext = true; });
    assert.equal(calledNext, true);
    assert.equal(reqPass.lienForgeGate.decision, 'PASS');

    // Webhook middleware
    const whMw = lienForgeWebhookMiddleware({ secret: webhookSecret2 });
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify({ event: 'draw.certified' });
    const goodSig = `v1=${crypto.createHmac('sha256', webhookSecret2).update(`${ts}.${rawBody}`).digest('hex')}`;
    let whNext = false;
    whMw(
      { rawBody, headers: { 'x-lienforge-timestamp': ts, 'x-lienforge-signature': goodSig } },
      { status() { assert.fail('Should accept valid signature'); } },
      () => { whNext = true; }
    );
    assert.equal(whNext, true);

    let badStatus = null;
    whMw(
      { rawBody, headers: { 'x-lienforge-timestamp': ts, 'x-lienforge-signature': 'v1=deadbeef' } },
      { status(s) { badStatus = s; return { json() {} }; } },
      () => { assert.fail('Should reject invalid signature'); }
    );
    assert.equal(badStatus, 401);
  });

  await t.test('51. Official Async CLI (deadlines, lint-subcontract, status, draw-gate, verify-cert)', async () => {
    const dl = await runCli(['deadlines', '--state=CA', '--role=TIER1_SUB', '--first-date=2026-10-01', '--as-of=2026-10-10']);
    assert.equal(dl.code, 0);
    assert.equal(JSON.parse(dl.stdout).ntoDueDate, '2026-10-21');

    const lintOk = await runCli(['lint-subcontract', '--state=NY', '--retainage-bps=500']);
    assert.equal(lintOk.code, 0);
    const lintFail = await runCli(['lint-subcontract', '--state=NY', '--retainage-bps=1000']);
    assert.equal(lintFail.code, 2);

    const st = await runCli(['status', `--url=${baseUrl}`, '--key=lf_admin_key']);
    assert.equal(st.code, 0);
    assert.equal(JSON.parse(st.stdout).product, 'LienForge');

    const gatePass = await runCli(['draw-gate', '--project-code=PRJ-CA-2026-01', '--draw=1', `--url=${baseUrl}`, '--key=lf_admin_key']);
    assert.equal(gatePass.code, 0);
    const gateFail = await runCli(['draw-gate', '--project-code=PRJ-CA-2026-01', '--draw=2', `--url=${baseUrl}`, '--key=lf_admin_key']);
    assert.equal(gateFail.code, 2);

    const certOk = await runCli(['verify-cert', drawCaCertToken, '--prefix=LFDR1', `--url=${baseUrl}`]);
    assert.equal(certOk.code, 0);
    const certBad = await runCli(['verify-cert', 'LFDR1.bad.token.sig', '--prefix=LFDR1', `--url=${baseUrl}`]);
    assert.equal(certBad.code, 2);
  });

  await t.test('52. Strict CSP Security Headers & Static Asset Hygiene (zero inline scripts/styles/handlers/innerHTML)', async () => {
    const home = await fetch(`${baseUrl}/`);
    assert.equal(home.status, 200);
    const csp = home.headers.get('content-security-policy');
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(csp.includes("style-src 'self'"));
    assert.equal(home.headers.get('x-frame-options'), 'DENY');
    assert.equal(home.headers.get('x-content-type-options'), 'nosniff');

    const htmlFiles = ['index.html', 'portal.html'];
    for (const f of htmlFiles) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      assert.equal(/<script[^>]*>[\s\S]*?\S[\s\S]*?<\/script>/i.test(content), false, `Inline script in ${f}`);
      assert.equal(/<style[\s>]/i.test(content), false, `Inline style tag in ${f}`);
      assert.equal(/\son[a-z]+\s*=/i.test(content), false, `Inline event handler in ${f}`);
      assert.equal(/\sstyle\s*=/i.test(content), false, `Inline style attribute in ${f}`);
    }
    for (const f of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      assert.equal(/innerHTML|outerHTML|document\.write|\beval\s*\(|new Function/.test(content), false, `Unsafe DOM/eval in ${f}`);
    }
  });

  await t.test('53. 100% UI-to-API Route Parity Verification across public/app.js, portal.js & widget.js', async () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js', 'index.html'];
    const foundRoutes = new Set();
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(PRODUCT_ROOT, 'public', f), 'utf8');
      const matches = src.matchAll(/['"`](\/api\/[a-zA-Z0-9/_${}.-]+(?:\?[^'"`]*)?)['"`]/g);
      for (const m of matches) {
        const clean = m[1].split('?')[0];
        foundRoutes.add(clean);
      }
    }
    assert.ok(foundRoutes.size >= 20);
    for (const route of foundRoutes) {
      const staticPrefix = route.split('${')[0].replace(/\/$/, '');
      assert.ok(
        serverSrc.includes(staticPrefix) || serverSrc.includes(staticPrefix.replace(/\//g, '\\/')),
        `UI route ${route} missing in src/server.js`
      );
    }
  });

  await t.test('54. Tamper-Evident SHA-256 Audit Log Chain verifies intact & detects tampering', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/audit');
    assert.equal(res.status, 200);
    assert.equal(res.json.verification.valid, true);
    assert.ok(res.json.verification.count > 20);

    // Clone and tamper one record to verify cryptographic tamper detection
    const cloned = JSON.parse(JSON.stringify(server.store.getState().auditLog));
    cloned[1].action = 'tampered.action';
    const check = verifyAuditChain(cloned);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'HASH_TAMPER_DETECTED');
  });

  await t.test('55. Unauthenticated Requests (401) & Unknown Routes (404) return structured errors', async () => {
    const noAuth = await reqJson(baseUrl, 'GET', '/api/projects', { key: null });
    assert.equal(noAuth.status, 401);
    assert.equal(noAuth.json.error, 'UNAUTHORIZED');

    const missing = await reqJson(baseUrl, 'GET', '/api/does-not-exist');
    assert.equal(missing.status, 404);
    assert.equal(missing.json.error, 'ROUTE_NOT_FOUND');
  });

  await t.test('56. SURETY_BOND_OFF Exception Waiver clears active recorded lien block on Draw Certification', async () => {
    // Use Illinois project with sworn statement + approved waiver + active recorded lien
    const paList = await reqJson(baseUrl, 'GET', '/api/pay-apps?projectId=prj_il_med');
    const ilPa = paList.json.payApps[0];
    const wv = await reqJson(baseUrl, 'POST', '/api/waivers', {
      key: 'lf_controller_key',
      body: { payAppId: ilPa.id, waiverType: 'CONDITIONAL_PROGRESS', signerName: 'Elena Rossi' },
    });
    await reqJson(baseUrl, 'POST', `/api/waivers/${wv.json.id}/approve`, { key: 'lf_cfo_key', body: {} });

    const lien = await reqJson(baseUrl, 'POST', '/api/liens', {
      key: 'lf_legal_key',
      body: {
        projectId: 'prj_il_med',
        claimantName: 'Midwest Copper Supply',
        instrumentNumber: 'COOK-2026-771201',
        claimAmountCents: '4500000',
      },
    });
    assert.equal(lien.status, 201);

    const drBlocked = await reqJson(baseUrl, 'POST', '/api/draws/prepare', {
      key: 'lf_controller_key',
      body: { projectId: 'prj_il_med', drawNumber: 1 },
    });
    assert.equal(drBlocked.json.readinessDecision, 'BLOCKED');

    const bondEx = await reqJson(baseUrl, 'POST', '/api/exceptions', {
      key: 'lf_legal_key',
      body: {
        projectId: 'prj_il_med',
        drawNumber: 1,
        exceptionType: 'SURETY_BOND_OFF',
        backingRef: 'CHUBB-BOND-IL-551',
      },
    });
    await reqJson(baseUrl, 'POST', `/api/exceptions/${bondEx.json.id}/approve`, { key: 'lf_cfo_key', body: {} });

    const cert = await reqJson(baseUrl, 'POST', `/api/draws/${drBlocked.json.id}/certify`, {
      key: 'lf_cfo_key',
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.status, 'CERTIFIED_LOCKED');
  });

  await t.test('57. Multi-Tier SUPPLIER Parent Validation (404) & Duplicate Subcontract Code Guard (409)', async () => {
    const badSup = await reqJson(baseUrl, 'POST', '/api/subcontracts', {
      key: 'lf_controller_key',
      body: {
        projectId: nyProjectId,
        subcontractCode: 'SC-NY-SUP-BAD',
        vendorName: 'Ghost Glass Supply',
        role: 'SUPPLIER',
        parentSubcontractId: 'sub_missing_parent',
        contractSumCents: '5000000',
        retainageBps: 500,
      },
    });
    assert.equal(badSup.status, 404);
    assert.equal(badSup.json.error, 'PARENT_SUBCONTRACT_NOT_FOUND');

    const dupCode = await reqJson(baseUrl, 'POST', '/api/subcontracts', {
      key: 'lf_controller_key',
      body: {
        projectId: 'prj_ca_tower',
        subcontractCode: 'SC-CA-001',
        vendorName: 'Dup Code Co',
        role: 'TIER1_SUB',
        contractSumCents: '1000000',
      },
    });
    assert.equal(dupCode.status, 409);
    assert.equal(dupCode.json.error, 'DUPLICATE_SUBCONTRACT_CODE');
  });

  await t.test('58. Portal Invite Creation returns live PIN & GET /api/portal/invites never leaks pinHash', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      key: 'lf_controller_key',
      body: { subcontractId: ilSubId, pin: '492817' },
    });
    assert.equal(inv.status, 201);
    assert.equal(inv.json.pin, '492817');

    const list = await reqJson(baseUrl, 'GET', '/api/portal/invites', { key: 'lf_admin_key' });
    assert.equal(list.status, 200);
    assert.ok(list.json.invites.every((i) => i.pinHash === undefined));

    const auth = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      key: null,
      body: { inviteId: inv.json.id, pin: '492817' },
    });
    assert.equal(auth.status, 200);
    assert.equal(auth.json.stateCode, 'IL');
  });

  await t.test('59. BigInt Large Construction Volume Precision ($100B+ contract sum with zero float drift)', async () => {
    const bigPrj = await reqJson(baseUrl, 'POST', '/api/projects', {
      body: {
        projectCode: 'PRJ-MEGA-01',
        name: 'Transcontinental Giga-Campus',
        stateCode: 'CA',
        contractSumCents: '9007199254740999', // exceeds Number.MAX_SAFE_INTEGER!
        defaultRetainageBps: 1000,
      },
    });
    assert.equal(bigPrj.status, 201);
    assert.equal(bigPrj.json.contractSumCents, '9007199254740999');
    bigProjectId = bigPrj.json.id;

    const bigSub = await reqJson(baseUrl, 'POST', '/api/subcontracts', {
      body: {
        projectId: bigProjectId,
        subcontractCode: 'SC-MEGA-01',
        vendorName: 'Mega Concrete JV',
        role: 'TIER1_SUB',
        contractSumCents: '9007199254740999',
        retainageBps: 1000,
      },
    });
    const bigPa = await reqJson(baseUrl, 'POST', '/api/pay-apps', {
      body: {
        subcontractId: bigSub.json.id,
        drawNumber: 1,
        workCompletedThisPeriodCents: '9007199254740995',
      },
    });
    assert.equal(bigPa.status, 201);
    // 10% of 9007199254740995 = 900719925474099.5 -> half-up = 900719925474100
    assert.equal(bigPa.json.cumulativeRetainageCents, '900719925474100');
    assert.equal(bigPa.json.currentPaymentDueCents, '8106479329266895');
    assert.equal(BigInt(bigPa.json.cumulativeRetainageCents) + BigInt(bigPa.json.currentPaymentDueCents), 9007199254740995n);
  });

  await t.test('60. AtomicStore Cold-Restart Persistence preserves projects, LFDR1 draws, JWKS, vault & audit chain', async () => {
    await closeServer(server);
    server = createAppServer({ dataFile, allowLocalhostWebhooks: true });
    baseUrl = await listenServer(server);

    const ov = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.auditChainValid, true);
    assert.ok(ov.json.kpis.certifiedDrawsCount >= 3);

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/draw?projectCode=PRJ-CA-2026-01&drawNumber=1');
    assert.equal(gate.json.decision, 'PASS');

    const jwks = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { key: null });
    assert.equal(jwks.json.keys.length, 2);
    assert.equal(verifyDrawPackageCertificate(drawCaCertToken, jwks.json).valid, true);

    const bigPrjList = await reqJson(baseUrl, 'GET', '/api/projects');
    assert.ok(bigPrjList.json.projects.some((p) => p.id === bigProjectId && p.contractSumCents === '9007199254740999'));
  });
});
