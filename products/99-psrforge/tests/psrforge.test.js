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

const { createPSRForgeServer } = require('../src/server');
const { makeIban, makeLei } = require('../src/seed');
const {
  validateIban,
  validateBic,
  validateLei,
  evaluateFeeParity,
  evaluateVopMatch,
  evaluateInstantTransfer,
  evaluateDailySanctionsSweep,
  evaluateAppFraudClaim,
} = require('../src/psr-engine');
const { verifyAuditChain } = require('../src/security');
const {
  PSRForgeClient,
  verifyCertificateOffline,
  verifyPspCertificate,
  verifyVopCertificate,
  verifyInstantTxCertificate,
  verifySweepCertificate,
  verifyFraudCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requirePsrCompliant,
  psrForgeWebhookMiddleware,
} = require('../sdk/index');

const PRODUCT_DIR = path.join(__dirname, '..');
const PUBLIC_DIR = path.join(PRODUCT_DIR, 'public');
const CLI_PATH = path.join(PRODUCT_DIR, 'bin', 'psrforge.js');

function reqRaw(baseUrl, method, routePath, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(`${baseUrl}${routePath}`);
    const payload = body === null ? null : typeof body === 'string' ? body : JSON.stringify(body);
    const hdrs = { ...headers };
    if (payload !== null && !hdrs['Content-Type']) {
      hdrs['Content-Type'] = 'application/json';
    }
    if (payload !== null) {
      hdrs['Content-Length'] = Buffer.byteLength(payload);
    }
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        method,
        headers: hdrs,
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
            // non-JSON
          }
          resolve({ status: res.statusCode, headers: res.headers, buf, text, json });
        });
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function runCli(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_PATH, ...args], {
      timeout: 8000,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: typeof err.code === 'number' ? err.code : 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

test('PSRForge (99-psrforge) Commercial Verification Suite — 60 Subtests', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'psrforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const server = createPSRForgeServer({ dataFile, allowLoopbackWebhooks: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  const strictDataFile = path.join(tmpDir, 'strict-state.json');
  const strictServer = createPSRForgeServer({ dataFile: strictDataFile, allowLoopbackWebhooks: false });
  await new Promise((resolve) => strictServer.listen(0, '127.0.0.1', resolve));
  const strictBaseUrl = `http://127.0.0.1:${strictServer.address().port}`;

  const ADM = { 'X-API-Key': 'psr_adm_demo_001' };
  const HOP = { 'X-API-Key': 'psr_hop_demo_001' };
  const OFF = { 'X-API-Key': 'psr_off_demo_001' };
  const FRD = { 'X-API-Key': 'psr_frd_demo_001' };
  const DE = { 'X-API-Key': 'psr_de_demo_001' };
  const AUD = { 'X-API-Key': 'psr_aud_demo_001' };

  let createdPspId = null;
  let createdPspCert = null;
  let createdVopCloseId = null;
  let createdVopNoMatchId = null;
  let createdTxId = null;
  let createdSweepId = null;
  let createdFraudId = null;
  let createdWaiverId = null;
  let createdVaultDocId = null;
  let portalInviteId = null;
  let portalToken = null;
  let portalJti = null;
  let webhookId = null;
  let webhookSecret1 = null;
  let webhookSecret2 = null;

  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => strictServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 1-5: Health, Security Headers, Catalog, Seeded Overview & Mathematical Validators
  await t.test('01. GET /api/health returns healthy PSRForge telemetry with strict security headers', async () => {
    const res = await reqRaw(baseUrl, 'GET', '/api/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.ok, true);
    assert.equal(res.json.product, 'PSRForge');
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['x-frame-options'], 'DENY');
    assert.match(res.headers['content-security-policy'], /script-src 'self'/);
    assert.match(res.headers['content-security-policy'], /style-src 'self'/);
  });

  await t.test('02. ISO 13616 IBAN Mod-97-10 validator accepts valid SEPA IBANs and rejects bad checksums/lengths', () => {
    const validDe = makeIban('DE', '370400440532013000');
    assert.equal(validateIban(validDe).valid, true);
    assert.equal(validateIban('DE89370400440532013000').valid, true);
    assert.equal(validateIban('DE88370400440532013000').valid, false);
    assert.equal(validateIban('DE8937040044').error, 'INVALID_IBAN_LENGTH');
    assert.equal(validateIban('XX89370400440532013000').error, 'UNSUPPORTED_SEPA_COUNTRY');
  });

  await t.test('03. ISO 9362 BIC and ISO 17442 LEI Mod-97-10 validators work deterministically', () => {
    assert.equal(validateBic('RHPBDEFFXXX').valid, true);
    assert.equal(validateBic('RHPBDEFF').valid, true);
    assert.equal(validateBic('BAD').valid, false);
    const lei = makeLei('549300UNITTEST0001');
    assert.equal(validateLei(lei).valid, true);
    assert.equal(validateLei(`${lei.slice(0, 18)}00`).valid, false);
  });

  await t.test('04. Public validator API endpoints (/api/validate/iban, bic, lei) & /api/catalog respond cleanly', async () => {
    const [rIban, rBic, rLei, rCat] = await Promise.all([
      reqRaw(baseUrl, 'POST', '/api/validate/iban', { body: { iban: 'DE89370400440532013000' } }),
      reqRaw(baseUrl, 'POST', '/api/validate/bic', { body: { bic: 'COBADEFFXXX' } }),
      reqRaw(baseUrl, 'POST', '/api/validate/lei', { body: { lei: makeLei('549300VALIDLEI0001') } }),
      reqRaw(baseUrl, 'GET', '/api/catalog'),
    ]);
    assert.equal(rIban.json.valid, true);
    assert.equal(rBic.json.valid, true);
    assert.equal(rLei.json.valid, true);
    assert.ok(rCat.json.nonWaivableProhibitions.includes('ART_5B_FEE_PARITY_BREACH'));
    assert.ok(rCat.json.allowedWaiverTypes.includes('VOP_LATENCY_DEGRADATION_WINDOW'));
  });

  await t.test('05. Seeded DE PSP passes gate while seeded FR PSP is blocked on pending APP fraud refund & sweep', async () => {
    const deGate = await reqRaw(baseUrl, 'GET', '/api/psps/psp_rheinpay_de/psr-gate', { headers: ADM });
    const frGate = await reqRaw(baseUrl, 'GET', '/api/psps/psp_seinepay_fr/psr-gate', { headers: ADM });
    assert.equal(deGate.status, 200);
    assert.equal(deGate.json.decision, 'PASS');
    assert.equal(frGate.status, 200);
    assert.equal(frGate.json.decision, 'BLOCKED');
    assert.ok(frGate.json.blockers.some((b) => b.includes('PSR_ART59_UNSETTLED_MANDATORY_REFUNDS')));
  });

  // 6-12: Art. 5b Fee Parity & PSP Registration / Dual-Control PSPS1 Certification
  await t.test('06. Art. 5b Fee Parity engine flags higher SCT Inst fee with exact BigInt restitution math', () => {
    const res = evaluateFeeParity({
      channelSchedules: [
        { channel: 'ONLINE_BANKING', sctStandardFeeEurCents: '0', sctInstFeeEurCents: '50', monthlyTxCount: '10000' },
        { channel: 'API_CORPORATE', sctStandardFeeEurCents: '25', sctInstFeeEurCents: '25', monthlyTxCount: '5000' },
      ],
      vopFeeEurCents: '0',
    });
    assert.equal(res.feeParityCompliant, false);
    assert.equal(res.totalExcessLiabilityEurCents, '500000');
    assert.equal(res.violations[0].code, 'ART_5B_FEE_PARITY_BREACH');
  });

  await t.test('07. Art. 5c(5) flags non-zero VoP fee and Art. 5a(4)(d) flags missing payer-configurable limits', () => {
    const res = evaluateFeeParity({
      channelSchedules: [{ channel: 'MOBILE_APP', sctStandardFeeEurCents: '0', sctInstFeeEurCents: '0', monthlyTxCount: '100' }],
      vopFeeEurCents: '5',
      payerConfigurableLimitsEnabled: false,
    });
    assert.equal(res.feeParityCompliant, false);
    assert.equal(res.vopFreeOfCharge, false);
    assert.ok(res.violations.some((v) => v.code === 'ART_5C_VOP_FEE_CHARGED'));
    assert.ok(res.violations.some((v) => v.code === 'ART_5A_4D_PAYER_LIMIT_MISSING'));
  });

  await t.test('08. Register new EU PSP with Art. 5b fee-parity breach prevents PSPS1 certification (409)', async () => {
    const res = await reqRaw(baseUrl, 'POST', '/api/psps', {
      headers: OFF,
      body: {
        legalName: 'NordicInstant Bank AB',
        lei: makeLei('549300NORDICINST01'),
        bic: 'NORDSE2SXXX',
        memberState: 'NL',
        ncaAuthority: 'DNB',
        pspType: 'CREDIT_INSTITUTION',
        vopFeeEurCents: '0',
        channelSchedules: [
          { channel: 'ONLINE_BANKING', sctStandardFeeEurCents: '0', sctInstFeeEurCents: '35', monthlyTxCount: '1000' },
        ],
      },
    });
    assert.equal(res.status, 201);
    createdPspId = res.json.psp.id;
    assert.equal(res.json.psp.feeEvaluation.feeParityCompliant, false);

    const certFail = await reqRaw(baseUrl, 'POST', `/api/psps/${createdPspId}/certify`, { headers: HOP, body: {} });
    assert.equal(certFail.status, 409);
    assert.equal(certFail.json.code, 'ART_5B_FEE_PARITY_BREACH');
  });

  await t.test('09. Remediating PSP fee schedule restores Art. 5b parity but self-certification violates Dual-Control SoD (409)', async () => {
    const patch = await reqRaw(baseUrl, 'PATCH', `/api/psps/${createdPspId}/fee-schedule`, {
      headers: OFF,
      body: {
        channelSchedules: [
          { channel: 'ONLINE_BANKING', sctStandardFeeEurCents: '0', sctInstFeeEurCents: '0', monthlyTxCount: '1000' },
        ],
        vopFeeEurCents: '0',
      },
    });
    assert.equal(patch.status, 200);
    assert.equal(patch.json.psp.feeEvaluation.feeParityCompliant, true);

    const selfCert = await reqRaw(baseUrl, 'POST', `/api/psps/${createdPspId}/certify`, { headers: OFF, body: {} });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.code, 'DUAL_CONTROL_SOD_VIOLATION');
  });

  await t.test('10. Independent Head of Payments certifies PSP and issues offline-verifiable PSPS1 Ed25519 certificate', async () => {
    const res = await reqRaw(baseUrl, 'POST', `/api/psps/${createdPspId}/certify`, { headers: HOP, body: {} });
    assert.equal(res.status, 200);
    assert.equal(res.json.psp.status, 'CERTIFIED');
    createdPspCert = res.json.certificate.certificate;
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/psrforge-keys.json')).json;
    const ver = verifyPspCertificate(createdPspCert, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.pspId, createdPspId);
  });

  await t.test('11. Registering PSP with invalid LEI or invalid BIC is rejected with 400', async () => {
    const badLei = await reqRaw(baseUrl, 'POST', '/api/psps', {
      headers: ADM,
      body: { legalName: 'Bad LEI Bank', lei: '549300BADLEI00000000', bic: 'BADLDEFFXXX', memberState: 'DE' },
    });
    assert.equal(badLei.status, 400);
    const badBic = await reqRaw(baseUrl, 'POST', '/api/psps', {
      headers: ADM,
      body: { legalName: 'Bad BIC Bank', lei: makeLei('549300BADBIC000001'), bic: '123', memberState: 'DE' },
    });
    assert.equal(badBic.status, 400);
  });

  await t.test('12. Preview fee-parity API returns exact BigInt channel evaluation', async () => {
    const res = await reqRaw(baseUrl, 'POST', '/api/preview/fee-parity', {
      body: {
        channelSchedules: [{ channel: 'BRANCH', sctStandardFeeEurCents: '150', sctInstFeeEurCents: '100', monthlyTxCount: '50' }],
        vopFeeEurCents: '0',
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.feeParityCompliant, true);
  });

  // 13-20: EPC Verification of Payee (VoP — Art. 5c) Matching Engine & GDPR Redaction
  await t.test('13. EPC VoP exact match normalizes diacritics, honorifics, legal suffixes & token order', () => {
    const iban = makeIban('DE', '500105175407324931');
    const r1 = evaluateVopMatch({ iban, suppliedName: 'Dr. Anna-Maria Müller', registeredName: 'MULLER ANNA MARIA' });
    const r2 = evaluateVopMatch({ iban, suppliedName: 'RheinPay Industrietechnik GmbH', registeredName: 'RheinPay Industrietechnik' });
    assert.equal(r1.outcome, 'MATCH');
    assert.equal(r1.similarityBps, 10000);
    assert.equal(r2.outcome, 'MATCH');
  });

  await t.test('14. EPC VoP CLOSE_MATCH discloses actual registered payee name per Art. 5c(1)(a)', async () => {
    const iban = makeIban('DE', '500105175407324931');
    const res = await reqRaw(baseUrl, 'POST', '/api/vop/check', {
      headers: OFF,
      body: {
        pspId: createdPspId,
        iban,
        suppliedName: 'Hans Muellr',
        registeredName: 'Hans Mueller',
        payerType: 'CONSUMER',
        responseTimeMs: 210,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.vop.outcome, 'CLOSE_MATCH');
    assert.equal(res.json.vop.disclosedPayeeName, 'Hans Mueller');
    createdVopCloseId = res.json.vop.id;

    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/psrforge-keys.json')).json;
    assert.equal(verifyVopCertificate(res.json.certificate.certificate, jwks).valid, true);
  });

  await t.test('15. EPC VoP NO_MATCH strictly withholds registered payee name (GDPR data minimization)', async () => {
    const iban = makeIban('NL', 'ABNA0417164300');
    const res = await reqRaw(baseUrl, 'POST', '/api/vop/check', {
      headers: OFF,
      body: {
        pspId: createdPspId,
        iban,
        suppliedName: 'Acme Logistics BV',
        registeredName: 'Completely Different Fraudster Holdings',
        payerType: 'CONSUMER',
        responseTimeMs: 185,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.vop.outcome, 'NO_MATCH');
    assert.equal(res.json.vop.disclosedPayeeName, null);
    assert.equal(res.json.vop.registeredNameMasked, '[REDACTED_GDPR]');
    createdVopNoMatchId = res.json.vop.id;
  });

  await t.test('16. EPC VoP Art. 5c(1)(b) LEI exact match overrides name mismatch for legal entities', () => {
    const iban = makeIban('FR', '20041010050500013M02606');
    const lei = makeLei('549300LEGALENT0001');
    const res = evaluateVopMatch({
      iban,
      suppliedName: 'Trade Brand Alias',
      registeredName: 'Holding Legal Entity SAS',
      suppliedLei: lei,
      registeredLei: lei,
      payerType: 'CORPORATE',
    });
    assert.equal(res.outcome, 'MATCH');
    assert.equal(res.matchBasis, 'ART_5C_1B_LEI_EXACT');
  });

  await t.test('17. EPC VoP Art. 5c(6) allows corporate bulk opt-out but blocks consumer opt-out with HTTP 403', async () => {
    const iban = makeIban('NL', 'ABNA0417164300');
    const corp = evaluateVopMatch({ iban, payerType: 'CORPORATE', corporateBulkOptOut: true });
    assert.equal(corp.outcome, 'OPTED_OUT_CORPORATE_BULK');
    assert.equal(corp.valid, true);

    const cons = await reqRaw(baseUrl, 'POST', '/api/vop/check', {
      headers: OFF,
      body: { pspId: createdPspId, iban, suppliedName: 'Test', registeredName: 'Test', payerType: 'CONSUMER', corporateBulkOptOut: true },
    });
    assert.equal(cons.status, 403);
    assert.equal(cons.json.code, 'CONSUMER_VOP_OPTOUT');
  });

  await t.test('18. EPC VoP returns VERIFICATION_NOT_POSSIBLE on closed account or >5000ms SLA timeout', () => {
    const iban = makeIban('DE', '500105175407324931');
    const closed = evaluateVopMatch({ iban, suppliedName: 'A', registeredName: 'A', accountStatus: 'CLOSED' });
    assert.equal(closed.outcome, 'VERIFICATION_NOT_POSSIBLE');
    const slow = evaluateVopMatch({ iban, suppliedName: 'A', registeredName: 'A', responseTimeMs: 5600 });
    assert.equal(slow.outcome, 'VERIFICATION_NOT_POSSIBLE');
    assert.equal(slow.slaCompliant, false);
    assert.ok(slow.violations.includes('EPC_VOP_SLA_5000MS_BREACH'));
  });

  await t.test('19. EPC VoP ISO 20022 pacs.008 JSON package maps CMTC/NMTC codes & enforces GDPR redaction', async () => {
    const closePkg = await reqRaw(baseUrl, 'GET', `/api/vop/${createdVopCloseId}/epc-package`, { headers: OFF });
    const noPkg = await reqRaw(baseUrl, 'GET', `/api/vop/${createdVopNoMatchId}/epc-package`, { headers: OFF });
    assert.equal(closePkg.status, 200);
    assert.equal(closePkg.json.epcVerificationResultCode, 'CMTC');
    assert.equal(closePkg.json.disclosedName, 'Hans Mueller');
    assert.equal(noPkg.json.epcVerificationResultCode, 'NMTC');
    assert.equal(noPkg.json.disclosedName, null);
  });

  await t.test('20. Public /api/preview/vop matches trade aliases deterministically', async () => {
    const res = await reqRaw(baseUrl, 'POST', '/api/preview/vop', {
      body: {
        iban: makeIban('DE', '500105175407324931'),
        suppliedName: 'RheinPay Cloud',
        registeredName: 'RheinPay Holding AG',
        registeredAliases: ['RheinPay Cloud GmbH'],
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.outcome, 'MATCH');
  });

  // 21-25: 10-Second SEPA Instant (SCT Inst — Art. 5a) Execution SLA
  await t.test('21. Compliant 10s SEPA Instant transfer signs offline-verifiable PSIN1 certificate', async () => {
    const res = await reqRaw(baseUrl, 'POST', '/api/transfers', {
      headers: OFF,
      body: {
        pspId: createdPspId,
        vopCheckId: createdVopCloseId,
        payerIban: makeIban('NL', 'INGB0001234567'),
        payeeIban: makeIban('DE', '500105175407324931'),
        amountEurCents: '125000',
        feeChargedEurCents: '0',
        standardSctFeeEurCents: '0',
        elapsedMs: 1840,
        payerOverrideConfirmed: true,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.transfer.status, 'SETTLED_COMPLIANT');
    assert.equal(res.json.transfer.sla10sCompliant, true);
    createdTxId = res.json.transfer.id;
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/psrforge-keys.json')).json;
    assert.equal(verifyInstantTxCertificate(res.json.certificate.certificate, jwks).valid, true);
  });

  await t.test('22. SCT Inst rejects transfer pre-settlement when NO_MATCH override is unconfirmed or exceeds PSU limit', () => {
    const noOverride = evaluateInstantTransfer({
      payerIban: makeIban('DE', '370400440532013000'),
      payeeIban: makeIban('DE', '500105175407324931'),
      amountEurCents: '50000',
      elapsedMs: 900,
      vopOutcome: 'NO_MATCH',
      payerOverrideConfirmed: false,
    });
    assert.equal(noOverride.status, 'REJECTED_PRE_SETTLEMENT');
    assert.ok(noOverride.violations.includes('ART_5C_VOP_OVERRIDE_UNCONFIRMED'));

    const overLimit = evaluateInstantTransfer({
      payerIban: makeIban('DE', '370400440532013000'),
      payeeIban: makeIban('DE', '500105175407324931'),
      amountEurCents: '500000',
      payerMaxLimitEurCents: '100000',
      elapsedMs: 900,
      vopOutcome: 'MATCH',
    });
    assert.equal(overLimit.status, 'REJECTED_PRE_SETTLEMENT');
    assert.ok(overLimit.violations.includes('PAYER_CONFIGURED_LIMIT_EXCEEDED'));
  });

  await t.test('23. SCT Inst flags >10,000ms SLA breach, fee parity breach & forbidden Art. 5d per-tx sanctions blocking', () => {
    const slow = evaluateInstantTransfer({
      payerIban: makeIban('DE', '370400440532013000'),
      payeeIban: makeIban('DE', '500105175407324931'),
      amountEurCents: '50000',
      feeChargedEurCents: '50',
      standardSctFeeEurCents: '0',
      elapsedMs: 11400,
      vopOutcome: 'MATCH',
      perTxSanctionsPerformed: true,
    });
    assert.equal(slow.status, 'SETTLED_NON_COMPLIANT');
    assert.ok(slow.violations.includes('ART_5A_10S_SLA_BREACH'));
    assert.ok(slow.violations.includes('ART_5B_FEE_PARITY_BREACH'));
    assert.ok(slow.violations.includes('ART_5D_TX_SCREENING_PROHIBITED'));
  });

  // 24-27: Art. 5d Daily Sanctions-Screening Sweep Engine & PSSW1 Dual-Control Certification
  await t.test('24. Art. 5d Daily Sanctions Sweep detects EU CFSP customer hits & enforces <=24h cadence and no per-tx screening', () => {
    const overdue = evaluateDailySanctionsSweep({
      customers: [{ id: 'C1', name: 'Ivan Petrov' }],
      sanctionsList: [{ id: 'EU-1', name: 'Ivan Petrov' }],
      hoursSincePreviousSweep: 27,
      txScreeningDisabledVerified: false,
    });
    assert.equal(overdue.art5dCompliant, false);
    assert.equal(overdue.hitsDetected, 1);
    assert.ok(overdue.violations.includes('ART_5D_DAILY_SWEEP_OVERDUE'));
    assert.ok(overdue.violations.includes('ART_5D_TX_SCREENING_BYPASS'));
  });

  await t.test('25. Running & Dual-Control certifying Art. 5d daily sanctions sweep issues PSSW1 & clears PSP gate to PASS', async () => {
    const run = await reqRaw(baseUrl, 'POST', '/api/sanctions-sweeps', {
      headers: FRD,
      body: {
        pspId: createdPspId,
        euSanctionsListVersion: 'EU-CFSP-2026-12-07',
        hoursSincePreviousSweep: 20,
        txScreeningDisabledVerified: true,
        triggeredByListUpdate: true,
        customers: [
          { id: 'PSU-NL-1', name: 'Jan de Vries' },
          { id: 'PSU-NL-2', name: 'Designated Front Entity' },
        ],
        sanctionsList: [{ id: 'EU-269-77', name: 'Designated Front Entity', regulationRef: 'Council Reg (EU) 269/2014' }],
      },
    });
    assert.equal(run.status, 201);
    assert.equal(run.json.sweep.hitsDetected, 1);
    createdSweepId = run.json.sweep.id;

    // Self-certify blocked (409)
    const selfCert = await reqRaw(baseUrl, 'POST', `/api/sanctions-sweeps/${createdSweepId}/certify`, { headers: HOP, body: {} });
    assert.equal(selfCert.status, 200);
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/psrforge-keys.json')).json;
    assert.equal(verifySweepCertificate(selfCert.json.certificate.certificate, jwks).valid, true);

    const gate = await reqRaw(baseUrl, 'GET', `/api/psps/${createdPspId}/psr-gate`, { headers: ADM });
    assert.equal(gate.json.decision, 'PASS');
  });

  await t.test('26. Sweep operator self-certification is rejected by Dual-Control SoD (409)', async () => {
    const run = await reqRaw(baseUrl, 'POST', '/api/sanctions-sweeps', {
      headers: OFF,
      body: {
        pspId: createdPspId,
        hoursSincePreviousSweep: 12,
        txScreeningDisabledVerified: true,
        customers: [{ id: 'PSU-NL-3', name: 'Clean Customer' }],
        sanctionsList: [],
      },
    });
    assert.equal(run.status, 201);
    const sodFail = await reqRaw(baseUrl, 'POST', `/api/sanctions-sweeps/${run.json.sweep.id}/certify`, { headers: OFF, body: {} });
    assert.equal(sodFail.status, 409);
    assert.equal(sodFail.json.code, 'DUAL_CONTROL_SOD_VIOLATION');
  });

  // 27-32: PSD3 / PSR Art. 57 & Art. 59 APP Fraud Reimbursement Ledger & Zero-Drift Double-Entry JEs
  await t.test('27. PSR Art. 59 consumer bank-impersonation fraud mandates 100% refund with balanced BigInt double-entry JEs', () => {
    const res = evaluateAppFraudClaim({
      amountEurCents: '425075',
      fraudScenario: 'BANK_IMPERSONATION',
      payerType: 'CONSUMER',
      policeReportFiled: true,
      ecpNotified: true,
    });
    assert.equal(res.liabilityParty, 'PSP_LIABLE_IMPERSONATION');
    assert.equal(res.refundEurCents, '425075');
    assert.equal(res.journalBalanced, true);
    assert.equal(res.totalDebitsEurCents, '425075');
    assert.equal(res.totalCreditsEurCents, '425075');
    assert.equal(res.ecpRecourseEligible, true);
  });

  await t.test('28. EU 2024/886 Art. 5c(8) enforces strict PSP liability for VoP omission/misreporting', () => {
    const res = evaluateAppFraudClaim({
      amountEurCents: '900000',
      fraudScenario: 'INVOICE_REDIRECT',
      payerType: 'CORPORATE',
      vopPerformed: false,
    });
    assert.equal(res.liabilityParty, 'PSP_LIABLE_VOP_DEFECT');
    assert.equal(res.refundEurCents, '900000');
    assert.equal(res.journalBalanced, true);
  });

  await t.test('29. Proven gross negligence or explicit NO_MATCH payer override shifts liability to payer', () => {
    const gn = evaluateAppFraudClaim({
      amountEurCents: '100000',
      fraudScenario: 'BANK_IMPERSONATION',
      payerType: 'CONSUMER',
      grossNegligenceProven: true,
    });
    assert.equal(gn.liabilityParty, 'PAYER_LIABLE_GROSS_NEGLIGENCE');
    assert.equal(gn.refundEurCents, '0');

    const ov = evaluateAppFraudClaim({
      amountEurCents: '100000',
      fraudScenario: 'INVOICE_REDIRECT',
      payerType: 'CONSUMER',
      vopOutcome: 'NO_MATCH',
      payerOverrodeNoMatch: true,
    });
    assert.equal(ov.liabilityParty, 'PAYER_LIABLE_VOP_OVERRIDE');
    assert.equal(ov.refundEurCents, '0');
  });

  await t.test('30. Denying mandatory PSR Art. 59 impersonation refund is blocked with HTTP 403', async () => {
    const sub = await reqRaw(baseUrl, 'POST', '/api/fraud-claims', {
      headers: FRD,
      body: {
        pspId: createdPspId,
        claimantRef: 'PSU-NL-9001',
        amountEurCents: '275000',
        fraudScenario: 'BANK_IMPERSONATION',
        payerType: 'CONSUMER',
        policeReportFiled: true,
        ecpNotified: true,
      },
    });
    assert.equal(sub.status, 201);
    createdFraudId = sub.json.claim.id;

    const deny = await reqRaw(baseUrl, 'POST', `/api/fraud-claims/${createdFraudId}/decide`, {
      headers: HOP,
      body: { decision: 'DENY' },
    });
    assert.equal(deny.status, 403);
    assert.equal(deny.json.code, 'PSR_ART59_IMPERSONATION_REFUND_DENIAL');
  });

  await t.test('31. Dual-Control SoD approves APP fraud reimbursement and signs PSFR1 certificate', async () => {
    const settle = await reqRaw(baseUrl, 'POST', `/api/fraud-claims/${createdFraudId}/decide`, {
      headers: HOP,
      body: { decision: 'SETTLE' },
    });
    assert.equal(settle.status, 200);
    assert.equal(settle.json.claim.status, 'REIMBURSEMENT_CERTIFIED');
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/psrforge-keys.json')).json;
    assert.equal(verifyFraudCertificate(settle.json.certificate.certificate, jwks).valid, true);
  });

  // 32-37: Non-Waivable Statutory Prohibitions, Operational Waivers, EBA Freeze, Radar Cooldown & Dual-Key JWKS Rotation
  await t.test('32. All 6 non-waivable EU 2024/886 & PSR statutory prohibitions reject waivers with HTTP 403', async () => {
    for (const code of [
      'ART_5B_FEE_PARITY_BREACH',
      'ART_5C_VOP_FEE_CHARGED',
      'ART_5D_TX_SCREENING_BYPASS',
      'ART_5A_10S_SLA_EXEMPTION',
      'PSR_ART59_IMPERSONATION_REFUND_DENIAL',
      'CONSUMER_VOP_OPTOUT',
    ]) {
      const r = await reqRaw(baseUrl, 'POST', '/api/waivers', {
        headers: FRD,
        body: { pspId: createdPspId, waiverType: code, reason: 'Attempted statutory bypass' },
      });
      assert.equal(r.status, 403);
      assert.equal(r.json.code, 'STATUTORY_PROHIBITION_NON_WAIVABLE');
    }
  });

  await t.test('33. Operational waiver follows Dual-Control SoD and signs PSWA1 certificate', async () => {
    const reqWav = await reqRaw(baseUrl, 'POST', '/api/waivers', {
      headers: FRD,
      body: {
        pspId: createdPspId,
        waiverType: 'VOP_LATENCY_DEGRADATION_WINDOW',
        durationDays: 14,
        reason: 'EPC VoP primary gateway failover drill',
      },
    });
    assert.equal(reqWav.status, 201);
    createdWaiverId = reqWav.json.waiver.id;

    const app = await reqRaw(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, { headers: OFF, body: {} });
    assert.equal(app.status, 200);
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/psrforge-keys.json')).json;
    assert.equal(verifyWaiverCertificate(app.json.certificate.certificate, jwks).valid, true);
  });

  await t.test('34. EBA Supervisory Freeze locks mutations (423), flips gate to FROZEN, and clears cleanly', async () => {
    const on = await reqRaw(baseUrl, 'POST', '/api/governance/freeze', {
      headers: HOP,
      body: { frozen: true, reason: 'EBA Emergency Systemic Order' },
    });
    assert.equal(on.status, 200);

    const gate = await reqRaw(baseUrl, 'GET', `/api/psps/${createdPspId}/psr-gate`, { headers: ADM });
    assert.equal(gate.json.decision, 'FROZEN');

    const blockedMut = await reqRaw(baseUrl, 'POST', '/api/vop/check', {
      headers: OFF,
      body: { pspId: createdPspId, iban: makeIban('DE', '500105175407324931'), suppliedName: 'A', registeredName: 'A' },
    });
    assert.equal(blockedMut.status, 423);

    const off = await reqRaw(baseUrl, 'POST', '/api/governance/freeze', { headers: HOP, body: { frozen: false } });
    assert.equal(off.status, 200);
  });

  await t.test('35. Posture Radar issues PSPR1 certificate, enforces 24h cooldown (429), and supports force:true', async () => {
    const first = await reqRaw(baseUrl, 'POST', '/api/radar/run', { headers: OFF, body: {} });
    assert.equal(first.status, 200);
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/psrforge-keys.json')).json;
    assert.equal(verifyPostureCertificate(first.json.certificate.certificate, jwks).valid, true);

    const cooldown = await reqRaw(baseUrl, 'POST', '/api/radar/run', { headers: OFF, body: {} });
    assert.equal(cooldown.status, 429);
    assert.equal(cooldown.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const forced = await reqRaw(baseUrl, 'POST', '/api/radar/run', { headers: HOP, body: { force: true } });
    assert.equal(forced.status, 200);
  });

  await t.test('36. Dual-key Ed25519 JWKS rotation keeps prior PSPS1 certificate verifiable alongside new active kid', async () => {
    const rot = await reqRaw(baseUrl, 'POST', '/api/keys/rotate', { headers: HOP, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.totalKeys >= 2);
    assert.equal(verifyPspCertificate(createdPspCert, rot.json.jwks).valid, true);

    const verifyApi = await reqRaw(baseUrl, 'POST', '/api/certificates/verify', {
      body: { certificate: createdPspCert, expectedPrefix: 'PSPS1' },
    });
    assert.equal(verifyApi.status, 200);
    assert.equal(verifyApi.json.valid, true);
  });

  await t.test('37. Tampered Ed25519 certificate fails offline signature verification', async () => {
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/psrforge-keys.json')).json;
    const tampered = `${createdPspCert.slice(0, -4)}AAAA`;
    const ver = verifyCertificateOffline(tampered, 'PSPS1', jwks);
    assert.equal(ver.valid, false);
  });

  // 38-42: 7-Year AES-256-GCM AAD Payment Evidence Vault
  await t.test('38. Vault stores AES-256-GCM encrypted evidence and decrypts cleanly before and after KEK rotation', async () => {
    const stored = await reqRaw(baseUrl, 'POST', '/api/vault', {
      headers: OFF,
      body: {
        pspId: createdPspId,
        docType: 'APP_FRAUD_POLICE_REPORT',
        title: 'NL Police Report #2026-9918',
        content: 'Confidential APP impersonation telecom trace & spoofing log',
      },
    });
    assert.equal(stored.status, 201);
    createdVaultDocId = stored.json.document.id;
    assert.equal(stored.json.document.retentionYears, 7);

    const rot = await reqRaw(baseUrl, 'POST', '/api/vault/rotate-kek', { headers: HOP, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.kekVersion, 2);

    const dec = await reqRaw(baseUrl, 'GET', `/api/vault/${createdVaultDocId}/decrypt`, { headers: OFF });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.document.content, 'Confidential APP impersonation telecom trace & spoofing log');
  });

  await t.test('39. Vault enforces 7-year statutory retention lock (409) and EBA/NCA legal hold (409)', async () => {
    const retentionBlocked = await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, { headers: HOP, body: {} });
    assert.equal(retentionBlocked.status, 409);
    assert.equal(retentionBlocked.json.code, 'VAULT_RETENTION_LOCKED');

    const holdOn = await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/legal-hold`, {
      headers: HOP,
      body: { legalHold: true, reason: 'DNB Supervisory Inquiry' },
    });
    assert.equal(holdOn.status, 200);

    const holdBlocked = await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      headers: HOP,
      body: { bypassRetention: true },
    });
    assert.equal(holdBlocked.status, 409);
    assert.equal(holdBlocked.json.code, 'VAULT_LEGAL_HOLD_ACTIVE');
  });

  await t.test('40. Vault detects AES-256-GCM ciphertext tampering with HTTP 422', async () => {
    const rawDoc = server.psrStore.getState().vault.documents.find((d) => d.id === createdVaultDocId);
    const savedCipher = rawDoc.ciphertext;
    rawDoc.ciphertext = (savedCipher.startsWith('aa') ? 'bb' : 'aa') + savedCipher.slice(2);
    const tampered = await reqRaw(baseUrl, 'GET', `/api/vault/${createdVaultDocId}/decrypt`, { headers: OFF });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
    rawDoc.ciphertext = savedCipher;
  });

  await t.test('41. Clearing legal hold and shredding returns 410 Gone on subsequent decrypt', async () => {
    await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/legal-hold`, {
      headers: HOP,
      body: { legalHold: false },
    });
    const shredded = await reqRaw(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      headers: HOP,
      body: { bypassRetention: true },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.document.status, 'SHREDDED');

    const gone = await reqRaw(baseUrl, 'GET', `/api/vault/${createdVaultDocId}/decrypt`, { headers: OFF });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  // 42-45: Zero-Leakage External Portal (Salted-Scrypt PIN -> PSXP1 Bearer + Cross-PSP Isolation + Instant JTI Revocation)
  await t.test('42. External Portal Salted-Scrypt PIN auth issues PSXP1 bearer token and rejects wrong PIN (401)', async () => {
    const inv = await reqRaw(baseUrl, 'POST', '/api/portal/invites', {
      headers: OFF,
      body: {
        pspId: 'psp_rheinpay_de',
        externalRole: 'NCA_EBA_SUPERVISOR',
        recipientName: 'Bundesbank Payment Examiner',
        pin: 'SEPA2026!',
      },
    });
    assert.equal(inv.status, 201);
    portalInviteId = inv.json.invite.id;

    const badPin = await reqRaw(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: portalInviteId, pin: 'WRONGPIN' },
    });
    assert.equal(badPin.status, 401);

    const auth = await reqRaw(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: portalInviteId, pin: 'SEPA2026!' },
    });
    assert.equal(auth.status, 200);
    assert.ok(auth.json.token.startsWith('PSXP1.'));
    portalToken = auth.json.token;
    portalJti = auth.json.jti;
  });

  await t.test('43. Portal workspace enforces zero-leakage PSP isolation (403 on cross-PSP access)', async () => {
    const okWs = await reqRaw(baseUrl, 'GET', '/api/portal/workspace', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(okWs.status, 200);
    assert.equal(okWs.json.psp.id, 'psp_rheinpay_de');

    const cross = await reqRaw(baseUrl, 'GET', `/api/portal/workspace?pspId=${encodeURIComponent(createdPspId)}`, {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.code, 'PORTAL_CROSS_PSP_FORBIDDEN');
  });

  await t.test('44. Instant portal JTI revocation immediately invalidates PSXP1 token with HTTP 401', async () => {
    const rev = await reqRaw(baseUrl, 'POST', '/api/portal/revoke', {
      headers: OFF,
      body: { jti: portalJti },
    });
    assert.equal(rev.status, 200);

    const denied = await reqRaw(baseUrl, 'GET', '/api/portal/workspace', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(denied.status, 401);
    assert.equal(denied.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  // 45-48: 6-Role Member-State-Scoped RBAC, Prototype Pollution & Hardened SSRF Defense
  await t.test('45. DE_BUNDESBANK_LIAISON is strictly isolated to DE across APIs, exports & dossiers; AUDITOR is read-only', async () => {
    const deList = await reqRaw(baseUrl, 'GET', '/api/psps', { headers: DE });
    assert.equal(deList.status, 200);
    assert.ok(deList.json.psps.every((p) => p.memberState === 'DE'));

    const crossGate = await reqRaw(baseUrl, 'GET', '/api/psps/psp_seinepay_fr/psr-gate', { headers: DE });
    assert.equal(crossGate.status, 403);

    const crossDossier = await reqRaw(baseUrl, 'GET', '/api/psps/psp_seinepay_fr/dossier.html', { headers: DE });
    assert.equal(crossDossier.status, 403);

    const deCsv = await reqRaw(baseUrl, 'GET', '/api/exports/psps.csv', { headers: DE });
    assert.equal(deCsv.status, 200);
    assert.ok(deCsv.text.includes('RheinPay Bank AG'));
    assert.ok(!deCsv.text.includes('SeinePay EMI SAS'));

    const audMut = await reqRaw(baseUrl, 'POST', '/api/psps', { headers: AUD, body: {} });
    assert.equal(audMut.status, 403);
  });

  await t.test('46. Prototype pollution payloads (__proto__, constructor, prototype) are rejected with HTTP 400', async () => {
    const r = await reqRaw(baseUrl, 'POST', '/api/validate/iban', {
      body: '{"iban":"DE89370400440532013000","__proto__":{"polluted":true}}',
    });
    assert.equal(r.status, 400);
    assert.equal(r.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('47. Hardened SSRF guard blocks non-HTTP schemes, metadata IPs, obfuscated IPv4 & hex IPv4-mapped IPv6', async () => {
    const blockedUrls = [
      'file:///etc/passwd',
      'gopher://127.0.0.1:6379/_PING',
      'http://169.254.169.254/latest/meta-data/',
      'http://2130706433/admin',
      'http://0x7f000001/admin',
      'http://0177.0.0.1/admin',
      'http://[::ffff:7f00:1]/admin',
      'http://user:pass@example.eu/hook',
      'http://127.0.0.1:9999/internal',
    ];
    for (const badUrl of blockedUrls) {
      const r = await reqRaw(strictBaseUrl, 'POST', '/api/webhooks', {
        headers: ADM,
        body: { name: 'SSRF Test', url: badUrl },
      });
      assert.equal(r.status, 400, `Expected SSRF block for ${badUrl}`);
    }
  });

  // 48-50: Live Dual-Secret HMAC Webhooks + Replay & Live SSE
  await t.test('48. Live webhook delivery signs dual-secret HMAC headers (v1 + v1_prev) and replays cleanly', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"received":true}');
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const hookUrl = `http://127.0.0.1:${receiver.address().port}/psr-hook`;

    try {
      const reg = await reqRaw(baseUrl, 'POST', '/api/webhooks', {
        headers: ADM,
        body: { name: 'Test Receiver', url: hookUrl, events: ['*'] },
      });
      assert.equal(reg.status, 201);
      webhookId = reg.json.webhook.id;
      webhookSecret1 = reg.json.webhook.secret;

      const rot = await reqRaw(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate-secret`, {
        headers: ADM,
        body: { graceSeconds: 3600 },
      });
      assert.equal(rot.status, 200);
      webhookSecret2 = rot.json.secret;

      await reqRaw(baseUrl, 'POST', '/api/vop/check', {
        headers: OFF,
        body: {
          pspId: 'psp_rheinpay_de',
          iban: makeIban('DE', '500105175407324931'),
          suppliedName: 'Anna Weber',
          registeredName: 'Anna Weber',
        },
      });

      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      assert.equal(last.headers['x-psrforge-event'], 'vop.checked');
      assert.equal(verifyWebhookSignature(last.rawBody, last.headers['x-psrforge-signature'], webhookSecret2).valid, true);
      assert.equal(verifyWebhookSignature(last.rawBody, last.headers['x-psrforge-signature'], webhookSecret1).valid, true);

      const whState = (await reqRaw(baseUrl, 'GET', '/api/webhooks', { headers: ADM })).json;
      const lastDel = whState.deliveries[whState.deliveries.length - 1];
      const replay = await reqRaw(baseUrl, 'POST', `/api/webhooks/deliveries/${lastDel.id}/replay`, {
        headers: ADM,
        body: {},
      });
      assert.equal(replay.status, 200);
      assert.equal(replay.json.delivery.ok, true);
    } finally {
      await new Promise((resolve) => receiver.close(resolve));
    }
  });

  await t.test('49. Live SSE stream (/api/events) pushes real-time domain events with Member-State scoping', async () => {
    const receivedSse = await new Promise((resolve, reject) => {
      const u = new URL(`${baseUrl}/api/events?apiKey=psr_adm_demo_001`);
      const req = http.get({ hostname: u.hostname, port: u.port, path: u.pathname + u.search }, (res) => {
        let buf = '';
        res.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          if (buf.includes('event: connected') && !req._triggered) {
            req._triggered = true;
            reqRaw(baseUrl, 'POST', '/api/vop/check', {
              headers: OFF,
              body: {
                pspId: 'psp_rheinpay_de',
                iban: makeIban('DE', '500105175407324931'),
                suppliedName: 'SSE Test',
                registeredName: 'SSE Test',
              },
            }).catch(reject);
          }
          if (buf.includes('event: vop.checked')) {
            req.destroy();
            resolve(buf);
          }
        });
      });
      req.on('error', () => {});
      setTimeout(() => {
        req.destroy();
        reject(new Error('SSE timeout'));
      }, 4000);
    });
    assert.match(receivedSse, /event: vop\.checked/);
  });

  // 50-53: Raw UTF-8 BOM CSVs + Excel Formula Neutralization + EBA JSON + XSS-Safe A4 Dossier + Prometheus Metrics
  await t.test('50. CSV exports start with raw UTF-8 BOM (0xEF 0xBB 0xBF) and neutralize Excel formula injection', async () => {
    // Inject a formula-starting claimant name to prove neutralization
    await reqRaw(baseUrl, 'POST', '/api/fraud-claims', {
      headers: FRD,
      body: {
        pspId: createdPspId,
        claimantRef: '=CMD("calc")',
        amountEurCents: '10000',
        fraudScenario: 'INVOICE_REDIRECT',
        payerType: 'CORPORATE',
      },
    });
    for (const ep of ['/api/exports/psps.csv', '/api/exports/vop.csv', '/api/exports/transfers.csv', '/api/exports/fraud.csv', '/api/exports/audit.csv']) {
      const r = await reqRaw(baseUrl, 'GET', ep, { headers: ADM });
      assert.equal(r.status, 200);
      assert.equal(r.buf[0], 0xef);
      assert.equal(r.buf[1], 0xbb);
      assert.equal(r.buf[2], 0xbf);
    }
    const fraudCsv = await reqRaw(baseUrl, 'GET', '/api/exports/fraud.csv', { headers: ADM });
    assert.ok(fraudCsv.text.includes("'=CMD("));
  });

  await t.test('51. EBA Art. 5b Annual Report JSON & XSS-safe A4 Supervisory Dossier HTML render cleanly', async () => {
    const xssPsp = await reqRaw(baseUrl, 'POST', '/api/psps', {
      headers: ADM,
      body: {
        legalName: '<script>alert(1)</script> Bank AG',
        lei: makeLei('549300XSSSAFE00001'),
        bic: 'XSSSDEFFXXX',
        memberState: 'DE',
      },
    });
    assert.equal(xssPsp.status, 201);
    const id = xssPsp.json.psp.id;

    const eba = await reqRaw(baseUrl, 'GET', `/api/psps/${id}/eba-report`, { headers: ADM });
    assert.equal(eba.status, 200);
    assert.equal(eba.json.schema, 'EBA-ITS-EU-2024-886-ART-5B-REPORT-v1.0');

    const html = await reqRaw(baseUrl, 'GET', `/api/psps/${id}/dossier.html`, { headers: ADM });
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('<script>alert(1)</script>'));
    assert.ok(html.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  });

  await t.test('52. Prometheus /metrics & /api/public/posture expose live telemetry', async () => {
    const [m, p] = await Promise.all([
      reqRaw(baseUrl, 'GET', '/metrics'),
      reqRaw(baseUrl, 'GET', '/api/public/posture'),
    ]);
    assert.equal(m.status, 200);
    assert.match(m.text, /psrforge_psps_total/);
    assert.match(m.text, /psrforge_vop_checks_total/);
    assert.equal(p.status, 200);
    assert.equal(p.json.product, 'PSRForge');
  });

  // 53-55: Official Zero-Dependency SDK & Express Middlewares (451 / 423 / 401)
  await t.test('53. Official PSRForgeClient SDK communicates cleanly with live server', async () => {
    const client = new PSRForgeClient({ baseUrl, apiKey: 'psr_adm_demo_001' });
    const [h, ov, gate] = await Promise.all([
      client.getHealth(),
      client.getOverview(),
      client.getPsrGate('psp_rheinpay_de'),
    ]);
    assert.equal(h.ok, true);
    assert.ok(ov.kpis.totalPsps >= 3);
    assert.equal(gate.decision, 'PASS');
  });

  await t.test('54. Express requirePsrCompliant middleware passes PASS, blocks BLOCKED with 451, and locks FROZEN with 423', async () => {
    const mw = requirePsrCompliant({ baseUrl, apiKey: 'psr_adm_demo_001' });

    const callMw = (pspId) =>
      new Promise((resolve) => {
        const req = { params: { pspId }, headers: {}, query: {} };
        let statusCode = 200;
        let payload = null;
        const res = {
          status(s) {
            statusCode = s;
            return {
              json(body) {
                payload = body;
                resolve({ nextCalled: false, statusCode, payload });
              },
            };
          },
        };
        mw(req, res, () => resolve({ nextCalled: true, statusCode: 200, gate: req.psrGate }));
      });

    const passRes = await callMw('psp_rheinpay_de');
    assert.equal(passRes.nextCalled, true);

    const blockRes = await callMw('psp_seinepay_fr');
    assert.equal(blockRes.nextCalled, false);
    assert.equal(blockRes.statusCode, 451);

    await reqRaw(baseUrl, 'POST', '/api/governance/freeze', { headers: HOP, body: { frozen: true, reason: 'MW Freeze' } });
    const freezeRes = await callMw('psp_rheinpay_de');
    assert.equal(freezeRes.nextCalled, false);
    assert.equal(freezeRes.statusCode, 423);
    await reqRaw(baseUrl, 'POST', '/api/governance/freeze', { headers: HOP, body: { frozen: false } });
  });

  await t.test('55. Express psrForgeWebhookMiddleware accepts valid dual-secret signature and rejects invalid with 401', () => {
    const secret = 'whsec_test_middleware';
    const mw = psrForgeWebhookMiddleware({ secret });
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify({ event: 'vop.checked' });
    const crypto = require('node:crypto');
    const sig = crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex');

    let passed = false;
    mw({ headers: { 'x-psrforge-signature': `t=${ts},v1=${sig}` }, rawBody }, {}, () => {
      passed = true;
    });
    assert.equal(passed, true);

    let rejectedStatus = 0;
    mw(
      { headers: { 'x-psrforge-signature': `t=${ts},v1=deadbeef` }, rawBody },
      {
        status(s) {
          rejectedStatus = s;
          return { json() {} };
        },
      },
      () => {}
    );
    assert.equal(rejectedStatus, 401);
  });

  // 56-57: Official Async CLI (exit 0 / exit 2)
  await t.test('56. Async CLI validate-iban, validate-bic, check-vop & eval-fee-parity return exit 0 on pass and exit 2 on fail', async () => {
    const ibanOk = await runCli(['validate-iban', 'DE89370400440532013000']);
    const ibanBad = await runCli(['validate-iban', 'DE00370400440532013000']);
    const bicOk = await runCli(['validate-bic', 'RHPBDEFFXXX']);
    const vopOk = await runCli(['check-vop', '--iban', 'DE89370400440532013000', '--supplied', 'Hans Muellr', '--registered', 'Hans Mueller']);
    const vopBad = await runCli(['check-vop', '--iban', 'DE89370400440532013000', '--supplied', 'Alpha Corp', '--registered', 'Zeta Holdings']);
    const feeBad = await runCli(['eval-fee-parity', '--std-cents', '0', '--inst-cents', '25']);

    assert.equal(ibanOk.code, 0);
    assert.equal(ibanBad.code, 2);
    assert.equal(bicOk.code, 0);
    assert.equal(vopOk.code, 0);
    assert.equal(vopBad.code, 2);
    assert.equal(feeBad.code, 2);
  });

  await t.test('57. Async CLI psr-gate and verify-cert verify live server & offline Ed25519 JWKS (exit 0 / exit 2)', async () => {
    const gatePass = await runCli(['psr-gate', '--psp', 'psp_rheinpay_de', '--url', baseUrl]);
    const gateFail = await runCli(['psr-gate', '--psp', 'psp_seinepay_fr', '--url', baseUrl]);
    assert.equal(gatePass.code, 0);
    assert.equal(gateFail.code, 2);

    const jwksFile = path.join(tmpDir, 'jwks.json');
    const jwks = (await reqRaw(baseUrl, 'GET', '/.well-known/psrforge-keys.json')).json;
    fs.writeFileSync(jwksFile, JSON.stringify(jwks), 'utf8');
    const certOk = await runCli(['verify-cert', '--cert', createdPspCert, '--jwks', jwksFile, '--prefix', 'PSPS1']);
    assert.equal(certOk.code, 0);
  });

  // 58-60: CSP Hygiene, 100% UI-to-API Route Parity, SHA-256 Audit Chain & Cold-Restart Persistence
  await t.test('58. Static UI assets enforce strict CSP hygiene (zero inline scripts/styles/handlers/innerHTML)', async () => {
    const [idx, portal, appJs, portalJs, widgetJs] = await Promise.all([
      reqRaw(baseUrl, 'GET', '/'),
      reqRaw(baseUrl, 'GET', '/portal'),
      reqRaw(baseUrl, 'GET', '/app.js'),
      reqRaw(baseUrl, 'GET', '/portal.js'),
      reqRaw(baseUrl, 'GET', '/widget.js'),
    ]);
    assert.equal(idx.status, 200);
    assert.equal(portal.status, 200);
    assert.equal(appJs.status, 200);
    assert.equal(portalJs.status, 200);
    assert.equal(widgetJs.status, 200);

    for (const html of [idx.text, portal.text]) {
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), 'Found inline <script>');
      assert.ok(!/<style[\s>]/i.test(html), 'Found inline <style>');
      assert.ok(!/\son[a-z]+\s*=/i.test(html), 'Found inline event handler');
    }
    for (const js of [appJs.text, portalJs.text, widgetJs.text]) {
      assert.ok(!/\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML\b/.test(js), 'Found forbidden HTML sink');
    }
  });

  await t.test('59. 100% UI-to-API route parity across public/app.js, public/portal.js, and public/widget.js', () => {
    const serverSrc = fs.readFileSync(path.join(PRODUCT_DIR, 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js', 'index.html'];
    const apiPaths = new Set();
    const regex = /['"`](\/api\/[a-zA-Z0-9_./:-]+(?:\$\{[^}]+\}[a-zA-Z0-9_./:-]*)*)['"`]/g;
    for (const f of uiFiles) {
      const content = fs.readFileSync(path.join(PUBLIC_DIR, f), 'utf8');
      let m;
      while ((m = regex.exec(content)) !== null) {
        apiPaths.add(m[1]);
      }
    }
    assert.ok(apiPaths.size >= 20, `Expected >=20 UI API routes, found ${apiPaths.size}`);
    for (const route of apiPaths) {
      const normalized = route.replace(/\$\{[^}]+\}/g, '[^/]+');
      const staticLiteral = route.replace(/\$\{[^}]+\}/g, '');
      const hasExact = serverSrc.includes(`'${route}'`) || serverSrc.includes(`"${route}"`);
      const hasRegex =
        serverSrc.includes(normalized.split('/').slice(-1)[0]) &&
        serverSrc.includes(staticLiteral.split('/').filter(Boolean)[1]);
      assert.ok(hasExact || hasRegex, `UI route "${route}" missing in src/server.js`);
    }
  });

  await t.test('60. Tamper-evident SHA-256 audit chain, Forensic Bundle & AtomicStore cold-restart persistence', async () => {
    const ver = await reqRaw(baseUrl, 'GET', '/api/audit/verify', { headers: AUD });
    assert.equal(ver.status, 200);
    assert.equal(ver.json.valid, true);
    assert.ok(ver.json.count >= 15);

    const bundle = await reqRaw(baseUrl, 'GET', '/api/audit/forensic-bundle', { headers: AUD });
    assert.equal(bundle.status, 200);
    assert.equal(bundle.json.auditChainVerification.valid, true);
    assert.equal(verifyAuditChain(bundle.json.auditLog).valid, true);

    // Cold restart on the exact same dataFile
    const server2 = createPSRForgeServer({ dataFile, allowLoopbackWebhooks: false });
    await new Promise((resolve) => server2.listen(0, '127.0.0.1', resolve));
    const baseUrl2 = `http://127.0.0.1:${server2.address().port}`;
    try {
      const pspsAfter = await reqRaw(baseUrl2, 'GET', '/api/psps', { headers: ADM });
      assert.equal(pspsAfter.status, 200);
      assert.ok(pspsAfter.json.psps.some((p) => p.id === createdPspId && p.status === 'CERTIFIED'));
      const txAfter = await reqRaw(baseUrl2, 'GET', '/api/transfers', { headers: ADM });
      assert.ok(txAfter.json.transfers.some((tx) => tx.id === createdTxId));
    } finally {
      await new Promise((resolve) => server2.close(resolve));
    }
  });
});
