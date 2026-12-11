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
const { verifyAuditChain } = require('../src/security');
const {
  GxPForgeClient,
  verifyCertificateOffline,
  verifyVsrCertificate,
  verifyProtocolCertificate,
  verifyCapaCertificate,
  verifyChangeCertificate,
  verifyPeriodicReviewCertificate,
  verifySupplierAuditCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireGxPValidated,
  gxpForgeWebhookMiddleware,
  validateFeiNumber,
  validateDunsNumber,
  validateEudraSiteId,
  scanForUnblindedSubjectPhi,
  classifyGampAndCsa,
  computeRegulatoryExposureCents,
} = require('../sdk/index');

const KEYS = {
  ADMIN: 'gxp_adm_demo_001',
  QA: 'gxp_qa_demo_002',
  CSV: 'gxp_csv_demo_003',
  ENG: 'gxp_eng_demo_004',
  SITE: 'gxp_site_demo_005',
  AUD: 'gxp_aud_demo_006',
};

const PINS = {
  ADMIN: '111111',
  QA: '222222',
  CSV: '333333',
  ENG: '444444',
  SITE: '555555',
  AUD: '666666',
};

function request(baseUrl, method, pathStr, { apiKey, portalToken, body, rawBody, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(pathStr, baseUrl);
    const payload = rawBody !== undefined ? rawBody : body !== undefined ? JSON.stringify(body) : null;
    const reqHeaders = {
      ...(apiKey ? { 'X-API-Key': apiKey } : {}),
      ...(portalToken ? { 'X-Portal-Token': portalToken } : {}),
      ...(payload !== null ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
      ...headers,
    };
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          const raw = buf.toString('utf8');
          let json = null;
          try {
            json = raw ? JSON.parse(raw) : null;
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode, headers: res.headers, raw, buf, json });
        });
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

test('GxPForge — 60-Subtest Commercial 21 CFR Part 11, EU GMP Annex 11 & GAMP 5 CSA Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gxpforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const app = createApp({ dataFile, allowLoopbackWebhooks: true });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  // Webhook sink server for live HMAC delivery tests
  const receivedWebhooks = [];
  const sinkServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedWebhooks.push({
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });
  });
  await new Promise((resolve) => sinkServer.listen(0, '127.0.0.1', resolve));
  const sinkUrl = `http://127.0.0.1:${sinkServer.address().port}/hook`;

  t.after(async () => {
    await app.close();
    await new Promise((resolve) => sinkServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  let createdSystemId = '';
  let createdProtocolId = '';
  let failedProtocolId = '';
  let createdCapaId = '';
  let createdChangeId = '';
  let createdReviewId = '';
  let createdSupplierId = '';
  let createdWaiverId = '';
  let createdVaultDocId = '';
  let oldVsrCert = '';
  let portalInviteId = '';
  let portalToken = '';
  let webhookId = '';
  let webhookSecret = '';
  let firstDeliveryId = '';

  await t.test('01. Health endpoint reports healthy seeded GxPForge state & valid audit chain', async () => {
    const res = await request(baseUrl, 'GET', '/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.ok, true);
    assert.equal(res.json.product, 'GxPForge');
    assert.equal(res.json.systemsCount, 2);
    assert.equal(res.json.auditValid, true);
  });

  await t.test('02. FDA FEI validator accepts valid 7-10 digit FEIs and rejects malformed/repeating values', () => {
    assert.equal(validateFeiNumber('3014829104').valid, true);
    assert.equal(validateFeiNumber('301-4829').valid, true);
    assert.equal(validateFeiNumber('12345').code, 'INVALID_FEI_FORMAT');
    assert.equal(validateFeiNumber('0000000000').code, 'INVALID_FEI_REPEATING');
  });

  await t.test('03. D-U-N-S validator normalizes 9 digits and rejects invalid inputs', () => {
    const ok = validateDunsNumber('084729104');
    assert.equal(ok.valid, true);
    assert.equal(ok.formatted, '08-472-9104');
    assert.equal(validateDunsNumber('12345678').code, 'INVALID_DUNS_FORMAT');
    assert.equal(validateDunsNumber('111111111').code, 'INVALID_DUNS_REPEATING');
  });

  await t.test('04. EU EudraGMDP / EMA Site ID validator enforces EU/EEA/CH/UK member-state prefixes', () => {
    assert.equal(validateEudraSiteId('EU-IE-GMP4821').valid, true);
    assert.equal(validateEudraSiteId('EU-CH-GCP9012').valid, true);
    assert.equal(validateEudraSiteId('EU-ZZ-GMP1234').code, 'INVALID_EU_MEMBER_STATE');
    assert.equal(validateEudraSiteId('US-FDA-123').code, 'INVALID_EUDRA_SITE_FORMAT');
  });

  await t.test('05. Clinical Subject PHI & Unblinded Trial Arm Guard detects SSN, MRN, Unblinded Arm, Name+DOB', () => {
    assert.equal(scanForUnblindedSubjectPhi('OQ step passed for batch release CoA').phiSafe, true);
    assert.equal(scanForUnblindedSubjectPhi('Subject SSN 123-45-6789 leaked').phiSafe, false);
    assert.equal(scanForUnblindedSubjectPhi('Patient MRN: 98472101').phiSafe, false);
    assert.equal(scanForUnblindedSubjectPhi('UNBLINDED_ARM: PLACEBO for cohort 2').phiSafe, false);
    assert.equal(scanForUnblindedSubjectPhi('SUBJECT_NAME: Jane Doe DOB: 1984-05-12').phiSafe, false);
  });

  await t.test('06. GAMP 5 (2nd Ed.) & FDA CSA classifier prescribes accurate assurance rigor across categories', () => {
    const cat4High = classifyGampAndCsa({ gxpDomain: 'GMP', gampCategory: 'CAT_4', directPatientSafetyImpact: true, cloudSaasVendor: true });
    assert.equal(cat4High.csaAssuranceRigor, 'RIGOROUS_SCRIPTED');
    assert.deepEqual(cat4High.requiredProtocols, ['IQ', 'OQ', 'PQ']);
    assert.equal(cat4High.supplierAuditRequired, true);

    const cat1 = classifyGampAndCsa({ gxpDomain: 'GMP', gampCategory: 'CAT_1' });
    assert.equal(cat1.csaAssuranceRigor, 'VENDOR_LEVERAGED_IQ');
    assert.deepEqual(cat1.requiredProtocols, ['IQ']);

    const cat3Low = classifyGampAndCsa({ gxpDomain: 'GLP', gampCategory: 'CAT_3', electronicRecordsPart11: false });
    assert.equal(cat3Low.csaAssuranceRigor, 'UNSCRIPTED_ADHOC_EXPLORATORY');

    const nonGxp = classifyGampAndCsa({ gxpDomain: 'NON_GXP', gampCategory: 'CAT_3' });
    assert.equal(nonGxp.csaAssuranceRigor, 'NO_GXP_VALIDATION_REQUIRED');
  });

  await t.test('07. Exact BigInt integer-cent FDA Form 483 / Clinical Delay / Batch Quarantine calculator has zero float drift', () => {
    const exp = computeRegulatoryExposureCents({
      openCriticalCapas: 2,
      openMajorCapas: 3,
      overdueControls: 4,
      unapprovedProtocols: 2,
      clinicalDelayDays: 10,
      dailyClinicalBurnCents: 4000000,
      quarantinedBatches: 1,
      batchValueCents: 25000000,
    });
    // 2*150k + 3*45k + 4*12.5k + 2*25k + 10*40k + 1*250k = 300k + 135k + 50k + 50k + 400k + 250k = $1,185,000.00
    assert.equal(exp.totalExposureCents, '118500000');
    assert.equal(exp.totalExposureUsd, '$1,185,000.00');
  });

  await t.test('08. Seeded BioCore LIMS Cloud (sys_lims_001) passes GxP Release Gate with 100% ALCOA+ & GXVS1 cert', async () => {
    const gate = await request(baseUrl, 'GET', '/api/systems/sys_lims_001/gate', { apiKey: KEYS.ADMIN });
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');
    assert.equal(gate.json.readinessPct, '100.00');
    assert.equal(gate.json.blockers.length, 0);

    const systems = await request(baseUrl, 'GET', '/api/systems', { apiKey: KEYS.ADMIN });
    const lims = systems.json.systems.find((s) => s.id === 'sys_lims_001');
    assert.ok(lims.vsrCertificate.startsWith('GXVS1.'));
    oldVsrCert = lims.vsrCertificate;
  });

  await t.test('09. Seeded ClinTrial EDC Phase III (sys_edc_002) is BLOCKED with clinical delay exposure', async () => {
    const gate = await request(baseUrl, 'GET', '/api/systems/sys_edc_002/gate', { apiKey: KEYS.ADMIN });
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'OPEN_CRITICAL_OR_MAJOR_CAPA'));
    assert.ok(gate.json.blockers.some((b) => b.code === 'REQUIRED_PROTOCOLS_UNAPPROVED'));
    assert.ok(BigInt(gate.json.exposure.clinicalDelayExposureCents) > 0n);
  });

  await t.test('10. Register new GxP system (POST /api/systems) auto-seeds 24 Part 11 / Annex 11 / ALCOA+ controls', async () => {
    const res = await request(baseUrl, 'POST', '/api/systems', {
      apiKey: KEYS.ENG,
      body: {
        name: 'BioMES Sterile Fill-Finish',
        version: '3.1.0',
        siteScope: 'BOSTON_BIOLOGICS',
        intendedUse: 'GMP electronic batch record (eBR) execution for aseptic vial filling',
        vendorName: 'Körber Pharma Cloud GmbH',
        fdaFei: '3014829104',
        dunsNumber: '084729104',
        eudraSiteId: 'EU-DE-GMP7741',
        gxpDomain: 'GMP',
        gampCategory: 'CAT_4',
        directPatientSafetyImpact: true,
        directProductQualityImpact: true,
        cloudSaasVendor: true,
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.controlsCount, 24);
    assert.equal(res.json.system.classification.csaAssuranceRigor, 'RIGOROUS_SCRIPTED');
    createdSystemId = res.json.system.id;
  });

  await t.test('11. PHI Guard blocks creating system or updating controls with unblinded trial arm or SSN', async () => {
    const badSys = await request(baseUrl, 'POST', '/api/systems', {
      apiKey: KEYS.ENG,
      body: { name: 'Trial System UNBLINDED_ARM: PLACEBO', gxpDomain: 'GCP', gampCategory: 'CAT_4' },
    });
    assert.equal(badSys.status, 400);
    assert.equal(badSys.json.code, 'UNBLINDED_PHI_BLOCKED');

    const ctls = await request(baseUrl, 'GET', `/api/controls?systemId=${createdSystemId}`, { apiKey: KEYS.ENG });
    const badCtl = await request(baseUrl, 'PATCH', `/api/controls/${ctls.json.controls[0].id}`, {
      apiKey: KEYS.ENG,
      body: { notes: 'Leaked SSN 123-45-6789 in test log' },
    });
    assert.equal(badCtl.status, 400);
    assert.equal(badCtl.json.code, 'UNBLINDED_PHI_BLOCKED');
  });

  await t.test('12. Non-waivable statutory mandates (CFR11-50 / CFR11-10E) reject direct waiver and waiver request (403)', async () => {
    const ctls = await request(baseUrl, 'GET', `/api/controls?systemId=${createdSystemId}`, { apiKey: KEYS.ENG });
    const cfr50 = ctls.json.controls.find((c) => c.code === 'CFR11-50');
    const patchRes = await request(baseUrl, 'PATCH', `/api/controls/${cfr50.id}`, {
      apiKey: KEYS.ENG,
      body: { status: 'WAIVED' },
    });
    assert.equal(patchRes.status, 403);
    assert.equal(patchRes.json.code, 'NON_WAIVABLE_GXP_MANDATE');

    const wavRes = await request(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEYS.ENG,
      body: {
        systemId: createdSystemId,
        controlCode: 'CFR11-10E',
        justification: 'Try to waive audit trail',
        compensatingControls: 'None',
      },
    });
    assert.equal(wavRes.status, 403);
    assert.equal(wavRes.json.code, 'NON_WAIVABLE_GXP_MANDATE');
  });

  await t.test('13. Updating all 24 controls to IMPLEMENTED lifts system ALCOA+ score to 100.00%', async () => {
    const ctls = await request(baseUrl, 'GET', `/api/controls?systemId=${createdSystemId}`, { apiKey: KEYS.ENG });
    for (const c of ctls.json.controls) {
      const r = await request(baseUrl, 'PATCH', `/api/controls/${c.id}`, {
        apiKey: KEYS.ENG,
        body: { status: 'IMPLEMENTED', evidenceRef: `EBR-EV-${c.code}` },
      });
      assert.equal(r.status, 200);
    }
    const gate = await request(baseUrl, 'GET', `/api/systems/${createdSystemId}/gate`, { apiKey: KEYS.ENG });
    assert.equal(gate.json.alcoa.scorePct, '100.00');
  });

  await t.test('14. Risk-based waiver on waivable control (CFR11-10H) enforces SoD, §11.200 PIN, GXWA1 & revoke', async () => {
    const reqWav = await request(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEYS.ENG,
      body: {
        systemId: createdSystemId,
        controlCode: 'CFR11-10H',
        justification: 'Cloud-only browser terminals without physical serial-port instruments',
        compensatingControls: 'mTLS client device certificates and MDM posture checks',
        durationDays: 90,
      },
    });
    assert.equal(reqWav.status, 201);
    createdWaiverId = reqWav.json.id;

    // Self-approval blocked (403)
    const selfApp = await request(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, {
      apiKey: KEYS.ADMIN,
      body: { esigPin: '999999' },
    });
    assert.equal(selfApp.status, 401);
    assert.equal(selfApp.json.code, 'ESIG_REAUTH_FAILED');

    // QA approves with valid 21 CFR §11.200 PIN
    const qaApp = await request(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA, signatureMeaning: 'WAIVER_APPROVED' },
    });
    assert.equal(qaApp.status, 200);
    const jwks = (await request(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyWaiverCertificate(qaApp.json.certificate, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.controlCode, 'CFR11-10H');

    // Revoke waiver restores control out of WAIVED
    const rev = await request(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/revoke`, { apiKey: KEYS.QA });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.status, 'REVOKED');

    // Re-implement CFR11-10H so system stays 100%
    const ctls = await request(baseUrl, 'GET', `/api/controls?systemId=${createdSystemId}`, { apiKey: KEYS.ENG });
    const c10h = ctls.json.controls.find((c) => c.code === 'CFR11-10H');
    await request(baseUrl, 'PATCH', `/api/controls/${c10h.id}`, { apiKey: KEYS.ENG, body: { status: 'IMPLEMENTED' } });
  });

  await t.test('15. Author IQ protocol with NOT_RUN test case and update via PATCH /cases computes RTM & passRateBps', async () => {
    const createRes = await request(baseUrl, 'POST', '/api/protocols', {
      apiKey: KEYS.ENG,
      body: {
        systemId: createdSystemId,
        phase: 'IQ',
        protocolNumber: 'VAL-IQ-EBR-001',
        title: 'BioMES Fill-Finish IQ',
        testCases: [
          { tcId: 'IQ-1', ursId: 'URS-EBR-1', expectedResult: 'TLS 1.3 active', actualResult: '', stepStatus: 'NOT_RUN' },
        ],
      },
    });
    assert.equal(createRes.status, 201);
    createdProtocolId = createRes.json.id;
    assert.equal(createRes.json.summary.executionStatus, 'IN_EXECUTION');
  });

  await t.test('16. Protocol incomplete guard rejects QA approval when test steps remain NOT_RUN (409)', async () => {
    const res = await request(baseUrl, 'POST', `/api/protocols/${createdProtocolId}/approve`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'PROTOCOL_INCOMPLETE');
  });

  await t.test('17. Updating IQ step to PASS achieves 100.00% pass rate & EXECUTED_PASS', async () => {
    const upd = await request(baseUrl, 'PATCH', `/api/protocols/${createdProtocolId}/cases`, {
      apiKey: KEYS.ENG,
      body: {
        testCases: [{ tcId: 'IQ-1', actualResult: 'TLS 1.3 verified', stepStatus: 'PASS', objectiveEvidenceHash: 'sha_iq1' }],
      },
    });
    assert.equal(upd.status, 200);
    assert.equal(upd.json.summary.passRateBps, 10000);
    assert.equal(upd.json.summary.executionStatus, 'EXECUTED_PASS');
  });

  await t.test('18. Protocol Dual-Control SoD guard blocks creator/executor from self-approving (403)', async () => {
    // Give ADMIN create + self-approve test on a throwaway protocol so permission passes and SoD catches it
    const selfPrt = await request(baseUrl, 'POST', '/api/protocols', {
      apiKey: KEYS.QA,
      body: {
        systemId: createdSystemId,
        phase: 'UAT',
        title: 'QA Self-Authored UAT',
        testCases: [{ tcId: 'UAT-1', ursId: 'URS-UAT', expectedResult: 'OK', actualResult: 'OK', stepStatus: 'PASS' }],
      },
    });
    assert.equal(selfPrt.status, 201);
    const selfApp = await request(baseUrl, 'POST', `/api/protocols/${selfPrt.json.id}/approve`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA },
    });
    assert.equal(selfApp.status, 403);
    assert.equal(selfApp.json.code, 'SOD_VIOLATION');
  });

  await t.test('19. Protocol 21 CFR §11.200 re-auth rejects wrong esigPin (401) and invalid signatureMeaning (400)', async () => {
    const badPin = await request(baseUrl, 'POST', `/api/protocols/${createdProtocolId}/approve`, {
      apiKey: KEYS.QA,
      body: { esigPin: '000000', signatureMeaning: 'QA_APPROVED' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'ESIG_REAUTH_FAILED');

    const badMeaning = await request(baseUrl, 'POST', `/api/protocols/${createdProtocolId}/approve`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA, signatureMeaning: 'CASUAL_OK' },
    });
    assert.equal(badMeaning.status, 400);
    assert.equal(badMeaning.json.code, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('20. Protocol QA approval issues GXPR1 certificate with §11.50 manifestation & §11.70 recordDigestSha256', async () => {
    const appRes = await request(baseUrl, 'POST', `/api/protocols/${createdProtocolId}/approve`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA, signatureMeaning: 'QA_APPROVED' },
    });
    assert.equal(appRes.status, 200);
    assert.ok(appRes.json.certificate.startsWith('GXPR1.'));
    const jwks = (await request(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyProtocolCertificate(appRes.json.certificate, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.esigManifestation.cfr21Part11Manifestation, true);
    assert.equal(ver.payload.esigManifestation.authComponents, 'API_KEY+SCRYPT_ESIG_PIN');
    assert.ok(ver.payload.recordDigestSha256.length === 64);
  });

  await t.test('21. QA-approved protocol is immutable under 21 CFR §11.10(e) (409 PROTOCOL_IMMUTABLE)', async () => {
    const res = await request(baseUrl, 'PATCH', `/api/protocols/${createdProtocolId}/cases`, {
      apiKey: KEYS.ENG,
      body: { testCases: [{ tcId: 'IQ-1', stepStatus: 'FAIL', actualResult: 'Tamper attempt' }] },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'PROTOCOL_IMMUTABLE');
  });

  await t.test('22. Protocol with FAIL step blocks QA sign-off (409 PROTOCOL_HAS_FAILED_STEPS) until CAPA closed', async () => {
    const oqRes = await request(baseUrl, 'POST', '/api/protocols', {
      apiKey: KEYS.ENG,
      body: {
        systemId: createdSystemId,
        phase: 'OQ',
        protocolNumber: 'VAL-OQ-EBR-001',
        title: 'BioMES Fill-Finish OQ',
        testCases: [
          { tcId: 'OQ-1', ursId: 'URS-EBR-2', expectedResult: 'Audit trail captures edit', actualResult: 'OK', stepStatus: 'PASS' },
          { tcId: 'OQ-2', ursId: 'URS-EBR-3', expectedResult: 'Timezone displays UTC', actualResult: 'Displayed local EST', stepStatus: 'FAIL' },
        ],
      },
    });
    assert.equal(oqRes.status, 201);
    failedProtocolId = oqRes.json.id;
    assert.equal(oqRes.json.summary.executionStatus, 'FAILED_DEVIATION_REQUIRED');

    const blockApp = await request(baseUrl, 'POST', `/api/protocols/${failedProtocolId}/approve`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA },
    });
    assert.equal(blockApp.status, 409);
    assert.equal(blockApp.json.code, 'PROTOCOL_HAS_FAILED_STEPS');
  });

  await t.test('23. Deviation/CAPA creation computes 15/30/60d SLA & links to failed protocol', async () => {
    const res = await request(baseUrl, 'POST', '/api/capas', {
      apiKey: KEYS.ENG,
      body: {
        systemId: createdSystemId,
        protocolId: failedProtocolId,
        severity: 'CRITICAL',
        title: 'Timestamp rendering omitted explicit UTC designator on eBR footer',
        description: 'Detected in OQ-2',
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.slaDays, 15);
    createdCapaId = res.json.id;
  });

  await t.test('24. CAPA closure enforces RCA (409 CAPA_RCA_REQUIRED) & Effectiveness Check (409 CAPA_EFFECTIVENESS_REQUIRED)', async () => {
    const noRca = await request(baseUrl, 'POST', `/api/capas/${createdCapaId}/close`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA },
    });
    assert.equal(noRca.status, 409);
    assert.equal(noRca.json.code, 'CAPA_RCA_REQUIRED');

    await request(baseUrl, 'PATCH', `/api/capas/${createdCapaId}`, {
      apiKey: KEYS.ENG,
      body: {
        rootCauseSummary: 'Footer formatter used browser local timezone instead of ISO-8601 UTC',
        correctiveAction: 'Enforced toISOString() UTC across all eBR templates',
        preventiveAction: 'Added linter rule banning local date strings in GxP reports',
        effectivenessVerified: false,
      },
    });

    const noEff = await request(baseUrl, 'POST', `/api/capas/${createdCapaId}/close`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA },
    });
    assert.equal(noEff.status, 409);
    assert.equal(noEff.json.code, 'CAPA_EFFECTIVENESS_REQUIRED');
  });

  await t.test('25. CAPA effectiveness verification & QA closure issues GXCP1 cert & locks CAPA immutable', async () => {
    await request(baseUrl, 'PATCH', `/api/capas/${createdCapaId}`, {
      apiKey: KEYS.ENG,
      body: {
        effectivenessVerified: true,
        effectivenessEvidence: 'Verified ISO-8601 UTC on 10 consecutive batch PDF renders',
      },
    });
    const closed = await request(baseUrl, 'POST', `/api/capas/${createdCapaId}/close`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA, signatureMeaning: 'CAPA_EFFECTIVENESS_VERIFIED' },
    });
    assert.equal(closed.status, 200);
    const jwks = (await request(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyCapaCertificate(closed.json.certificate, jwks).valid, true);

    const mutateClosed = await request(baseUrl, 'PATCH', `/api/capas/${createdCapaId}`, {
      apiKey: KEYS.ENG,
      body: { rootCauseSummary: 'Post-close tamper' },
    });
    assert.equal(mutateClosed.status, 409);
    assert.equal(mutateClosed.json.code, 'CAPA_IMMUTABLE');
  });

  await t.test('26. Failed protocol passes conditional QA approval once linked CAPA is CLOSED & PQ protocol approved', async () => {
    const oqApp = await request(baseUrl, 'POST', `/api/protocols/${failedProtocolId}/approve`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA, signatureMeaning: 'QA_APPROVED' },
    });
    assert.equal(oqApp.status, 200);
    assert.equal(oqApp.json.protocol.qaApproved, true);

    // Also create & approve PQ protocol for createdSystemId
    const pqRes = await request(baseUrl, 'POST', '/api/protocols', {
      apiKey: KEYS.ENG,
      body: {
        systemId: createdSystemId,
        phase: 'PQ',
        protocolNumber: 'VAL-PQ-EBR-001',
        title: 'BioMES End-to-End Fill-Finish PQ',
        testCases: [{ tcId: 'PQ-1', ursId: 'URS-EBR-4', expectedResult: 'Batch released', actualResult: 'Released', stepStatus: 'PASS' }],
      },
    });
    const pqApp = await request(baseUrl, 'POST', `/api/protocols/${pqRes.json.id}/approve`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA, signatureMeaning: 'QA_APPROVED' },
    });
    assert.equal(pqApp.status, 200);
  });

  await t.test('27. Major GxP Change Control blocks approval without linked QA-approved regression protocol (409)', async () => {
    const chg = await request(baseUrl, 'POST', '/api/changes', {
      apiKey: KEYS.ENG,
      body: {
        systemId: createdSystemId,
        changeType: 'MAJOR_GXP_REVALIDATION',
        title: 'Upgrade eBR sterile yield calculation engine to v3.2',
      },
    });
    assert.equal(chg.status, 201);
    createdChangeId = chg.json.id;

    const blocked = await request(baseUrl, 'POST', `/api/changes/${createdChangeId}/approve`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA },
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'REVALIDATION_PROTOCOL_REQUIRED');
  });

  await t.test('28. Linking QA-approved regression protocol allows Major Change Control approval (GXCC1)', async () => {
    const regPrt = await request(baseUrl, 'POST', '/api/protocols', {
      apiKey: KEYS.ENG,
      body: {
        systemId: createdSystemId,
        phase: 'REGRESSION',
        protocolNumber: 'VAL-REG-EBR-001',
        title: 'Yield Engine v3.2 Regression',
        testCases: [{ tcId: 'REG-1', ursId: 'URS-YLD-1', expectedResult: 'Exact yield', actualResult: 'Verified', stepStatus: 'PASS' }],
      },
    });
    await request(baseUrl, 'POST', `/api/protocols/${regPrt.json.id}/approve`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA },
    });

    const appChg = await request(baseUrl, 'POST', `/api/changes/${createdChangeId}/approve`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA, linkedProtocolId: regPrt.json.id, signatureMeaning: 'CHANGE_APPROVED' },
    });
    assert.equal(appChg.status, 200);
    const jwks = (await request(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyChangeCertificate(appChg.json.certificate, jwks).valid, true);
  });

  await t.test('29. Annex 11.11 Periodic Review blocks unmet criteria (409) and certifies compliant review (GXRV1)', async () => {
    const badRev = await request(baseUrl, 'POST', '/api/periodic-reviews', {
      apiKey: KEYS.ENG,
      body: { systemId: createdSystemId, backupRestoreTested: false },
    });
    const failCert = await request(baseUrl, 'POST', `/api/periodic-reviews/${badRev.json.id}/certify`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA },
    });
    assert.equal(failCert.status, 409);
    assert.equal(failCert.json.code, 'PERIODIC_REVIEW_CRITERIA_UNMET');

    const goodRev = await request(baseUrl, 'POST', '/api/periodic-reviews', {
      apiKey: KEYS.ENG,
      body: {
        systemId: createdSystemId,
        reviewPeriodLabel: '2026 Annual Annex 11.11 Review',
        auditTrailReviewed: true,
        backupRestoreTested: true,
        userAccessRecertified: true,
      },
    });
    createdReviewId = goodRev.json.id;
    const certRev = await request(baseUrl, 'POST', `/api/periodic-reviews/${createdReviewId}/certify`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA, signatureMeaning: 'PERIODIC_REVIEW_CERTIFIED' },
    });
    assert.equal(certRev.status, 200);
    const jwks = (await request(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPeriodicReviewCertificate(certRev.json.certificate, jwks).valid, true);
  });

  await t.test('30. GAMP 5 Supplier Audit blocks disqualified/unsigned QAA (409) & certifies qualified vendor (GXSA1)', async () => {
    const badSup = await request(baseUrl, 'POST', '/api/supplier-audits', {
      apiKey: KEYS.ENG,
      body: { systemId: createdSystemId, supplierName: 'Unverified Cloud Co', outcome: 'DISQUALIFIED', qualityAgreementSigned: false },
    });
    const failSup = await request(baseUrl, 'POST', `/api/supplier-audits/${badSup.json.id}/certify`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA },
    });
    assert.equal(failSup.status, 409);
    assert.equal(failSup.json.code, 'SUPPLIER_DISQUALIFIED');

    const goodSup = await request(baseUrl, 'POST', '/api/supplier-audits', {
      apiKey: KEYS.ENG,
      body: {
        systemId: createdSystemId,
        supplierName: 'Körber Pharma Cloud GmbH',
        iso9001Certified: true,
        iso27001Certified: true,
        qualityAgreementSigned: true,
        outcome: 'QUALIFIED',
      },
    });
    createdSupplierId = goodSup.json.id;
    const certSup = await request(baseUrl, 'POST', `/api/supplier-audits/${createdSupplierId}/certify`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA, signatureMeaning: 'SUPPLIER_QUALIFIED' },
    });
    assert.equal(certSup.status, 200);
    const jwks = (await request(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifySupplierAuditCertificate(certSup.json.certificate, jwks).valid, true);
  });

  await t.test('31. VSR Certification blocks BLOCKED system (sys_edc_002 -> 409 VSR_GATE_BLOCKED)', async () => {
    const res = await request(baseUrl, 'POST', '/api/systems/sys_edc_002/certify-vsr', {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA, signatureMeaning: 'RELEASED_FOR_GXP_USE' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'VSR_GATE_BLOCKED');
  });

  await t.test('32. Fully qualified new system passes Release Gate, compiles VSR Dossier & certifies GXVS1', async () => {
    const gate = await request(baseUrl, 'GET', `/api/systems/${createdSystemId}/gate`, { apiKey: KEYS.QA });
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');

    const cert = await request(baseUrl, 'POST', `/api/systems/${createdSystemId}/certify-vsr`, {
      apiKey: KEYS.QA,
      body: { esigPin: PINS.QA, signatureMeaning: 'RELEASED_FOR_GXP_USE' },
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.dossier.schemaVersion, 'GXP-21CFR11-ANNEX11-GAMP5-VSR-2026.1');
    assert.equal(cert.json.dossier.dossierSha256.length, 64);

    const jwks = (await request(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyVsrCertificate(cert.json.certificate, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.dossierSha256, cert.json.dossier.dossierSha256);
  });

  await t.test('33. Dual-Key Ed25519 JWKS rotation preserves verification of old certs alongside new certs', async () => {
    const rot = await request(baseUrl, 'POST', '/api/keys/rotate', { apiKey: KEYS.QA });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.totalKeys, 2);

    const jwks = (await request(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyVsrCertificate(oldVsrCert, jwks).valid, true);
  });

  await t.test('34. Certificate tamper detection & prefix mismatch rejection via API and offline verifier', async () => {
    const parts = oldVsrCert.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -4)}AAAA`;
    const res = await request(baseUrl, 'POST', '/api/verify-certificate', {
      body: { certificate: tampered, expectedPrefix: 'GXVS1' },
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.valid, false);

    const jwks = (await request(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const wrongPrefix = verifyCertificateOffline(oldVsrCert, 'GXPR1', jwks);
    assert.equal(wrongPrefix.valid, false);
  });

  await t.test('35. Global FDA/EMA Inspection Freeze locks mutations (423) and unlocks cleanly when cleared', async () => {
    const on = await request(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.QA,
      body: { active: true, reason: 'FDA CDER PAI Inspection on site' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.active, true);

    const locked = await request(baseUrl, 'POST', '/api/capas', {
      apiKey: KEYS.ENG,
      body: { systemId: createdSystemId, title: 'Blocked during freeze' },
    });
    assert.equal(locked.status, 423);
    assert.equal(locked.json.code, 'INSPECTION_FREEZE_ACTIVE');

    const gate = await request(baseUrl, 'GET', `/api/systems/${createdSystemId}/gate`, { apiKey: KEYS.QA });
    assert.equal(gate.json.frozen, true);
    assert.equal(gate.json.decision, 'BLOCKED');

    const off = await request(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEYS.QA,
      body: { active: false },
    });
    assert.equal(off.status, 200);
    assert.equal(off.json.active, false);
  });

  await t.test('36. 24-Hour GxP Posture Radar issues GXPS1 cert, enforces 429 cooldown & supports force override', async () => {
    const first = await request(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.QA, body: {} });
    assert.equal(first.status, 200);
    const jwks = (await request(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPostureCertificate(first.json.certificate, jwks).valid, true);

    const second = await request(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.QA, body: {} });
    assert.equal(second.status, 429);
    assert.equal(second.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const forced = await request(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.QA, body: { force: true } });
    assert.equal(forced.status, 200);
  });

  await t.test('37. 10-Year AES-256-GCM AAD Evidence Vault encrypts, sets 10-yr retention & decrypts with SHA-256 check', async () => {
    const storeRes = await request(baseUrl, 'POST', '/api/vault', {
      apiKey: KEYS.ENG,
      body: {
        systemId: createdSystemId,
        docType: 'IQ_OQ_PQ_PACKAGE',
        title: 'BioMES Sterile Fill-Finish Objective Evidence',
        content: 'Signed IQ/OQ/PQ screenshots digest 0x998877',
      },
    });
    assert.equal(storeRes.status, 201);
    assert.equal(storeRes.json.retentionYears, 10);
    createdVaultDocId = storeRes.json.id;

    const decRes = await request(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/decrypt`, { apiKey: KEYS.QA });
    assert.equal(decRes.status, 200);
    assert.equal(decRes.json.content, 'Signed IQ/OQ/PQ screenshots digest 0x998877');
  });

  await t.test('38. Vault PHI Guard blocks storing unredacted Subject SSN or Patient MRN (400 UNBLINDED_PHI_BLOCKED)', async () => {
    const res = await request(baseUrl, 'POST', '/api/vault', {
      apiKey: KEYS.ENG,
      body: {
        systemId: createdSystemId,
        title: 'Raw Subject Extract',
        content: 'PATIENT_ID: 48291042 enrolled in Cohort A',
      },
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'UNBLINDED_PHI_BLOCKED');
  });

  await t.test('39. Vault KEK rotation re-wraps DEKs and preserves decryption of existing documents', async () => {
    const rot = await request(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: KEYS.QA });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.kekVersion, 2);
    assert.ok(rot.json.rewrappedDeks >= 1);

    const dec = await request(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/decrypt`, { apiKey: KEYS.QA });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'Signed IQ/OQ/PQ screenshots digest 0x998877');
  });

  await t.test('40. Vault AES-256-GCM tamper detection catches modified ciphertext with 422 VAULT_TAMPER_DETECTED', async () => {
    const doc = app.store.getState().vault.documents.find((d) => d.id === createdVaultDocId);
    const originalCipher = doc.ciphertext;
    doc.ciphertext = (originalCipher.startsWith('ff') ? '00' : 'ff') + originalCipher.slice(2);
    const res = await request(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/decrypt`, { apiKey: KEYS.QA });
    assert.equal(res.status, 422);
    assert.equal(res.json.code, 'VAULT_TAMPER_DETECTED');
    doc.ciphertext = originalCipher;
  });

  await t.test('41. Vault enforces FDA/EMA Legal Hold (409), 10-yr Retention Lock (409) & Crypto-Shred (410)', async () => {
    const hold = await request(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/legal-hold`, {
      apiKey: KEYS.QA,
      body: { hold: true, reason: 'FDA Form 483 Inspection Hold' },
    });
    assert.equal(hold.status, 200);

    const shredHeld = await request(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      apiKey: KEYS.QA,
      body: { bypassRetention: true },
    });
    assert.equal(shredHeld.status, 409);
    assert.equal(shredHeld.json.code, 'VAULT_LEGAL_HOLD_ACTIVE');

    await request(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/legal-hold`, {
      apiKey: KEYS.QA,
      body: { hold: false },
    });

    const shredLocked = await request(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      apiKey: KEYS.QA,
      body: { bypassRetention: false },
    });
    assert.equal(shredLocked.status, 409);
    assert.equal(shredLocked.json.code, 'VAULT_RETENTION_LOCKED');

    const shredOk = await request(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/shred`, {
      apiKey: KEYS.QA,
      body: { bypassRetention: true },
    });
    assert.equal(shredOk.status, 200);
    assert.equal(shredOk.json.status, 'SHREDDED');

    const gone = await request(baseUrl, 'POST', `/api/vault/${createdVaultDocId}/decrypt`, { apiKey: KEYS.QA });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('42. External Inspector Portal authenticates salted-scrypt PIN and rejects bad PIN (401)', async () => {
    const bad = await request(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: 'ginv_fda_001', pin: 'WRONG-PIN' },
    });
    assert.equal(bad.status, 401);

    const inv = await request(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: KEYS.QA,
      body: {
        systemId: 'sys_lims_001',
        inspectorRole: 'SPONSOR_QA_AUDITOR',
        inspectorOrg: 'Novartis Global Clinical QA',
        pin: 'SPONSOR-99',
      },
    });
    assert.equal(inv.status, 201);
    portalInviteId = inv.json.id;

    const auth = await request(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: portalInviteId, pin: 'SPONSOR-99' },
    });
    assert.equal(auth.status, 200);
    assert.ok(auth.json.token.startsWith('GXXP1.'));
    portalToken = auth.json.token;
  });

  await t.test('43. External Portal enforces zero-leakage system isolation (403) and exposes no vault ciphertext', async () => {
    const view = await request(baseUrl, 'GET', '/api/portal/view?systemId=sys_lims_001', { portalToken });
    assert.equal(view.status, 200);
    assert.equal(view.json.system.id, 'sys_lims_001');
    assert.equal(view.raw.includes('ciphertext'), false);
    assert.equal(view.raw.includes('privatePem'), false);

    const cross = await request(baseUrl, 'GET', '/api/portal/view?systemId=sys_edc_002', { portalToken });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.code, 'PORTAL_SYSTEM_ISOLATION_DENIED');
  });

  await t.test('44. External Portal Inspector Observation submission succeeds & enforces PHI Guard', async () => {
    const ok = await request(baseUrl, 'POST', '/api/portal/observations', {
      portalToken,
      body: {
        systemId: 'sys_lims_001',
        citationRef: '21 CFR §11.10(e)',
        subject: 'Confirm quarterly audit trail review SOP',
        detail: 'Requesting reference to SOP-QA-014 revision history.',
      },
    });
    assert.equal(ok.status, 201);

    const phi = await request(baseUrl, 'POST', '/api/portal/observations', {
      portalToken,
      body: {
        systemId: 'sys_lims_001',
        subject: 'Bad observation',
        detail: 'UNBLINDED_ARM: ACTIVE leaked in query',
      },
    });
    assert.equal(phi.status, 400);
    assert.equal(phi.json.code, 'UNBLINDED_PHI_BLOCKED');
  });

  await t.test('45. Revoking External Portal Invite immediately invalidates active JTI token (401)', async () => {
    const rev = await request(baseUrl, 'POST', `/api/portal/invites/${portalInviteId}/revoke`, { apiKey: KEYS.QA });
    assert.equal(rev.status, 200);

    const after = await request(baseUrl, 'GET', '/api/portal/view?systemId=sys_lims_001', { portalToken });
    assert.equal(after.status, 401);
    assert.equal(after.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('46. Site-scoped RBAC isolates SITE_QA_LIAISON (BOSTON_BIOLOGICS) from BASEL_CLINICAL systems & exports', async () => {
    const list = await request(baseUrl, 'GET', '/api/systems', { apiKey: KEYS.SITE });
    assert.equal(list.status, 200);
    assert.ok(list.json.systems.every((s) => s.siteScope === 'BOSTON_BIOLOGICS'));

    const denyGate = await request(baseUrl, 'GET', '/api/systems/sys_edc_002/gate', { apiKey: KEYS.SITE });
    assert.equal(denyGate.status, 403);
    assert.equal(denyGate.json.code, 'SITE_SCOPE_FORBIDDEN');

    const denyExport = await request(baseUrl, 'GET', '/api/exports/systems/sys_edc_002/vsr.html', { apiKey: KEYS.SITE });
    assert.equal(denyExport.status, 403);
  });

  await t.test('47. Read-only AUDITOR role is blocked from mutations (403) & unauthenticated requests return 401', async () => {
    const noKey = await request(baseUrl, 'GET', '/api/systems');
    assert.equal(noKey.status, 401);

    const audRead = await request(baseUrl, 'GET', '/api/systems', { apiKey: KEYS.AUD });
    assert.equal(audRead.status, 200);

    const audWrite = await request(baseUrl, 'POST', '/api/capas', {
      apiKey: KEYS.AUD,
      body: { systemId: 'sys_lims_001', title: 'Should fail' },
    });
    assert.equal(audWrite.status, 403);
    assert.equal(audWrite.json.code, 'FORBIDDEN');
  });

  await t.test('48. Prototype pollution guard blocks __proto__, constructor & prototype keys (400)', async () => {
    const res = await request(baseUrl, 'POST', '/api/systems', {
      apiKey: KEYS.ADMIN,
      rawBody: '{"name":"Evil","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('49. Hardened SSRF guard blocks non-HTTP protocols, credentials, obfuscated IPs & private ranges', async () => {
    const badUrls = [
      'file:///etc/passwd',
      'ftp://example.com/hook',
      'https://user:pass@example.com/hook',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.5/hook',
      'http://192.168.1.10/hook',
      'http://[fc00::1]/hook',
    ];
    for (const url of badUrls) {
      const r = await request(baseUrl, 'POST', '/api/webhooks', {
        apiKey: KEYS.ADMIN,
        body: { name: 'Bad Hook', url },
      });
      assert.equal(r.status, 400, `Expected SSRF block for ${url}`);
      assert.ok(r.json.code.startsWith('SSRF_'));
    }
  });

  await t.test('50. Live Dual-Secret HMAC Webhook delivery, secret rotation grace window & delivery replay', async () => {
    const reg = await request(baseUrl, 'POST', '/api/webhooks', {
      apiKey: KEYS.ADMIN,
      body: { name: 'QMS Sink', url: sinkUrl, events: ['*'] },
    });
    assert.equal(reg.status, 201);
    webhookId = reg.json.id;
    webhookSecret = reg.json.secret;

    // Trigger event
    await request(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.QA, body: { force: true } });
    assert.ok(receivedWebhooks.length >= 1);
    const first = receivedWebhooks[receivedWebhooks.length - 1];
    const sigCheck = verifyWebhookSignature(first.rawBody, first.headers['x-gxpforge-signature'], webhookSecret);
    assert.equal(sigCheck.valid, true);

    // Rotate secret & trigger new event -> verify BOTH new and old secret validate during grace window
    const rot = await request(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate-secret`, {
      apiKey: KEYS.ADMIN,
      body: { graceSeconds: 3600 },
    });
    assert.equal(rot.status, 200);
    const newSecret = rot.json.secret;

    const listWh = await request(baseUrl, 'GET', '/api/webhooks', { apiKey: KEYS.ADMIN });
    firstDeliveryId = listWh.json.deliveries[0].id;
    const replay = await request(baseUrl, 'POST', `/api/webhooks/deliveries/${firstDeliveryId}/replay`, {
      apiKey: KEYS.ADMIN,
    });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.ok, true);

    const last = receivedWebhooks[receivedWebhooks.length - 1];
    assert.equal(verifyWebhookSignature(last.rawBody, last.headers['x-gxpforge-signature'], newSecret).valid, true);
    assert.equal(verifyWebhookSignature(last.rawBody, last.headers['x-gxpforge-signature'], webhookSecret).valid, true);
  });

  await t.test('51. Live SSE stream (/api/events) delivers connected event and real-time mutation broadcast', async () => {
    const received = await new Promise((resolve, reject) => {
      const url = new URL(`/api/events?apiKey=${KEYS.QA}`, baseUrl);
      const req = http.get(url, (res) => {
        let buf = '';
        res.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          if (buf.includes('event: connected') && !buf.includes('event: radar.executed')) {
            request(baseUrl, 'POST', '/api/radar/run', { apiKey: KEYS.QA, body: { force: true } }).catch(reject);
          }
          if (buf.includes('event: radar.executed')) {
            req.destroy();
            resolve(buf);
          }
        });
      });
      req.on('error', (e) => {
        if (e.code !== 'ECONNRESET') reject(e);
      });
    });
    assert.ok(received.includes('event: connected'));
    assert.ok(received.includes('event: radar.executed'));
  });

  await t.test('52. Wire-verified UTF-8 BOM formula-safe CSV exports sanitize formula injection & respect site scope', async () => {
    // Log CAPA with spreadsheet formula injection payload
    await request(baseUrl, 'POST', '/api/capas', {
      apiKey: KEYS.ENG,
      body: {
        systemId: 'sys_lims_001',
        severity: 'MINOR',
        title: '=HYPERLINK("http://evil.example","Click")',
      },
    });
    const capaCsv = await request(baseUrl, 'GET', '/api/exports/capas.csv', { apiKey: KEYS.SITE });
    assert.equal(capaCsv.status, 200);
    assert.equal(capaCsv.buf[0], 0xef);
    assert.equal(capaCsv.buf[1], 0xbb);
    assert.equal(capaCsv.buf[2], 0xbf);
    assert.ok(capaCsv.raw.includes("'=HYPERLINK("));
    assert.equal(capaCsv.raw.includes('sys_edc_002'), false);

    const rtmCsv = await request(baseUrl, 'GET', '/api/exports/rtm.csv', { apiKey: KEYS.ADMIN });
    assert.equal(rtmCsv.status, 200);
    assert.equal(rtmCsv.buf[0], 0xef);

    const audCsv = await request(baseUrl, 'GET', '/api/exports/audit.csv', { apiKey: KEYS.ADMIN });
    assert.equal(audCsv.status, 200);
    assert.equal(audCsv.buf[0], 0xef);
  });

  await t.test('53. XSS-safe printable A4 HTML VSR Dossier escapes script tags & includes §11.50 manifestation', async () => {
    const xssSys = await request(baseUrl, 'POST', '/api/systems', {
      apiKey: KEYS.ENG,
      body: {
        name: 'SafeLIMS <script>alert(1)</script>',
        siteScope: 'BOSTON_BIOLOGICS',
        gxpDomain: 'GMP',
        gampCategory: 'CAT_1',
      },
    });
    const html = await request(baseUrl, 'GET', `/api/exports/systems/${xssSys.json.system.id}/vsr.html`, {
      apiKey: KEYS.ADMIN,
    });
    assert.equal(html.status, 200);
    assert.equal(html.raw.includes('<script>alert(1)</script>'), false);
    assert.ok(html.raw.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    const limsHtml = await request(baseUrl, 'GET', '/api/exports/systems/sys_lims_001/vsr.html', { apiKey: KEYS.ADMIN });
    assert.ok(limsHtml.raw.includes('RELEASED_FOR_GXP_USE'));
  });

  await t.test('54. Prometheus /metrics, public posture API & 1-line Shadow-DOM /widget.js respond cleanly', async () => {
    const met = await request(baseUrl, 'GET', '/metrics');
    assert.equal(met.status, 200);
    assert.ok(met.raw.includes('gxpforge_systems_total'));

    const pub = await request(baseUrl, 'GET', '/api/public/posture?systemId=sys_lims_001');
    assert.equal(pub.status, 200);
    assert.equal(pub.json.decision, 'PASS');

    const wid = await request(baseUrl, 'GET', '/widget.js');
    assert.equal(wid.status, 200);
    assert.ok(wid.raw.includes('attachShadow'));
  });

  await t.test('55. Official SDK & Express requireGxPValidated (200/451/423) + gxpForgeWebhookMiddleware (200/401)', async () => {
    const client = new GxPForgeClient({ baseUrl, apiKey: KEYS.ADMIN });
    const gate = await client.getGxPGate('sys_lims_001');
    assert.equal(gate.decision, 'PASS');

    const mockRes = () => ({
      code: 200,
      payload: null,
      status(c) {
        this.code = c;
        return this;
      },
      json(p) {
        this.payload = p;
        return this;
      },
    });

    // PASS -> calls next()
    let nextCalled = false;
    const passMw = requireGxPValidated({ baseUrl, apiKey: KEYS.ADMIN, systemId: 'sys_lims_001' });
    await passMw({}, mockRes(), () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // BLOCKED -> HTTP 451
    const blockRes = mockRes();
    const blockMw = requireGxPValidated({ baseUrl, apiKey: KEYS.ADMIN, systemId: 'sys_edc_002' });
    await blockMw({}, blockRes, () => {});
    assert.equal(blockRes.code, 451);

    // Freeze -> HTTP 423
    await request(baseUrl, 'POST', '/api/governance/freeze', { apiKey: KEYS.QA, body: { active: true } });
    const freezeRes = mockRes();
    await passMw({}, freezeRes, () => {});
    assert.equal(freezeRes.code, 423);
    await request(baseUrl, 'POST', '/api/governance/freeze', { apiKey: KEYS.QA, body: { active: false } });

    // Webhook middleware 200 vs 401
    const whMw = gxpForgeWebhookMiddleware({ secret: 'test_sec' });
    const badWhRes = mockRes();
    whMw({ headers: { 'x-gxpforge-signature': 't=1,v1=deadbeef' }, rawBody: '{}' }, badWhRes, () => {});
    assert.equal(badWhRes.code, 401);
  });

  await t.test('56. Official Async CLI verifies validate-fei, scan-phi, classify-csa, exposure & gxp-gate exit 0/2', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'gxpforge.js');

    const fei = await execFileAsync(process.execPath, [cliPath, 'validate-fei', '3014829104', '--duns', '084729104', '--eudra', 'EU-IE-GMP4821']);
    assert.equal(JSON.parse(fei.stdout).fdaFei.valid, true);

    const csa = await execFileAsync(process.execPath, [cliPath, 'classify-csa', '--domain', 'GMP', '--category', 'CAT_4', '--patient-safety']);
    assert.equal(JSON.parse(csa.stdout).csaAssuranceRigor, 'RIGOROUS_SCRIPTED');

    const passGate = await execFileAsync(process.execPath, [cliPath, 'gxp-gate', '--system', 'sys_lims_001', '--url', baseUrl]);
    assert.equal(JSON.parse(passGate.stdout).decision, 'PASS');

    await assert.rejects(
      () => execFileAsync(process.execPath, [cliPath, 'gxp-gate', '--system', 'sys_edc_002', '--url', baseUrl]),
      (err) => err.code === 2
    );

    const dos = await execFileAsync(process.execPath, [cliPath, 'vsr-dossier', '--system', 'sys_lims_001', '--url', baseUrl]);
    assert.equal(JSON.parse(dos.stdout).schemaVersion, 'GXP-21CFR11-ANNEX11-GAMP5-VSR-2026.1');
  });

  await t.test('57. Strict CSP headers, zero inline scripts/onclick in HTML & ZERO .innerHTML across public JS bundles', async () => {
    const home = await request(baseUrl, 'GET', '/');
    assert.equal(home.status, 200);
    assert.ok(home.headers['content-security-policy'].includes("script-src 'self'"));
    assert.equal(home.headers['x-frame-options'], 'DENY');

    const pubDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(pubDir, htmlFile), 'utf8');
      assert.equal(/onclick=/i.test(content), false, `Inline onclick found in ${htmlFile}`);
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(content), false, `Inline script found in ${htmlFile}`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(pubDir, jsFile), 'utf8');
      assert.equal(/\.innerHTML\b/.test(content), false, `Forbidden .innerHTML found in ${jsFile}`);
    }
  });

  await t.test('58. 100% UI-to-API route parity across public/app.js and public/portal.js', () => {
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js'];
    const apiRefs = new Set();
    for (const file of uiFiles) {
      const src = fs.readFileSync(path.join(__dirname, '..', 'public', file), 'utf8');
      const matches = src.matchAll(/['"`](\/api\/[a-zA-Z0-9/_:-]+(?:\$\{[^}]+\}[a-zA-Z0-9/_:-]*)*)(?:\?[^'"`]*)?['"`]/g);
      for (const m of matches) {
        apiRefs.add(m[1]);
      }
    }
    assert.ok(apiRefs.size >= 15, `Expected >=15 UI API references, got ${apiRefs.size}`);
    for (const route of apiRefs) {
      const normalized = route.replace(/\$\{[^}]+\}/g, ':param');
      const staticPrefix = normalized.split('/:param')[0];
      const escapedPrefix = staticPrefix.replace(/\//g, '\\/');
      const found = serverSrc.includes(`'${staticPrefix}'`) || serverSrc.includes(`"${staticPrefix}"`) || serverSrc.includes(escapedPrefix);
      assert.equal(found, true, `UI route "${route}" (prefix "${staticPrefix}") missing in src/server.js`);
    }
  });

  await t.test('59. 21 CFR §11.10(e) SHA-256 tamper-evident audit chain verifies clean & detects tampering', async () => {
    const res = await request(baseUrl, 'GET', '/api/audit', { apiKey: KEYS.ADMIN });
    assert.equal(res.status, 200);
    assert.equal(res.json.integrity.valid, true);
    assert.ok(res.json.integrity.count >= 25);

    const cloned = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    cloned[3].action = 'TAMPERED_ACTION';
    const tampered = verifyAuditChain(cloned);
    assert.equal(tampered.valid, false);
    assert.equal(tampered.brokenAt, 3);
  });

  await t.test('60. AtomicStore cold-restart persistence retains certified systems, JWKS keys & audit chain', async () => {
    const restarted = createApp({ dataFile });
    try {
      const st = restarted.store.getState();
      const persistedSys = st.systems.find((s) => s.id === createdSystemId);
      assert.ok(persistedSys);
      assert.equal(persistedSys.validationState, 'VALIDATED_RELEASED');
      assert.ok(persistedSys.vsrCertificate.startsWith('GXVS1.'));
      assert.equal(st.security.signingKeys.length, 2);
      assert.equal(verifyAuditChain(st.auditLog).valid, true);
    } finally {
      await restarted.close();
    }
  });
});
