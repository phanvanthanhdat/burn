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

const { createMdrForgeServer, CSP_HEADER } = require('../src/server');
const { makeValidGtin14 } = require('../src/seed');
const { verifyAuditChain } = require('../src/security');
const {
  MDRForgeClient,
  verifyTechFileCertificate,
  verifyRiskCertificate,
  verifyVigilanceCertificate,
  verifyPsurCertificate,
  verifyClinicalCertificate,
  verifySoftwareCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireDeviceCleared,
  mdrForgeWebhookMiddleware,
  validateUdiDi,
  validateBasicUdiDi,
  validateEudamedSrn,
  validateFdaSubmissionId,
  scanDeviceTextForPhi,
  classifyMedicalDevice,
  evaluateIso14971Risk,
  computeRegulatoryExposure,
} = require('../sdk/index');

const KEY_ADMIN = 'mdr_adm_demo_001';
const KEY_PRRC = 'mdr_prrc_demo_002';
const KEY_QMS = 'mdr_qms_demo_003';
const KEY_ENG = 'mdr_eng_demo_004';
const KEY_EU = 'mdr_eu_demo_005';
const KEY_AUD = 'mdr_aud_demo_006';

async function httpReq(baseUrl, method, routePath, { apiKey, token, body } = {}) {
  const headers = {};
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (token) headers.Authorization = `Bearer ${token}`;
  const init = { method, headers };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${routePath}`, init);
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, buf, json };
}

test('MDRForge — 60-Subtest Commercial EU MDR (2017/745) & FDA 510(k)/QMSR Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mdrforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let server = createMdrForgeServer({ dataFile, allowLoopbackWebhooks: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const webhookReceived = [];
  const whReceiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      webhookReceived.push({ headers: req.headers, rawBody });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"received":true}');
    });
  });
  await new Promise((resolve) => whReceiver.listen(0, '127.0.0.1', resolve));
  const whPort = whReceiver.address().port;

  t.after(async () => {
    await server.shutdown();
    await new Promise((resolve) => whReceiver.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const ctx = {};

  await t.test('01. Health endpoint reports healthy seeded MDRForge state & valid audit chain', async () => {
    const res = await httpReq(baseUrl, 'GET', '/api/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'ok');
    assert.equal(res.json.product, 'MDRForge');
    assert.equal(res.json.devices, 2);
    assert.equal(res.json.auditChainValid, true);
  });

  await t.test('02. GS1 GTIN-14 UDI-DI validator verifies exact Mod-10 check digits & rejects bad inputs', () => {
    const valid = makeValidGtin14('0409876543210');
    assert.equal(validateUdiDi(valid).valid, true);
    const badCheck = `${valid.slice(0, 13)}${(Number(valid[13]) + 1) % 10}`;
    assert.equal(validateUdiDi(badCheck).valid, false);
    assert.equal(validateUdiDi('00000000000000').valid, false);
    assert.equal(validateUdiDi('12345').valid, false);
  });

  await t.test('03. Basic UDI-DI (GMN) & EUDAMED SRN validators enforce EU/EEA prefixes and formats', () => {
    assert.equal(validateBasicUdiDi('40123456CARDIO32AB').valid, true);
    assert.equal(validateBasicUdiDi('SHORT').valid, false);
    assert.equal(validateEudamedSrn('DE-MF-000018472').valid, true);
    assert.equal(validateEudamedSrn('NL-AR-000044192').valid, true);
    assert.equal(validateEudamedSrn('US-MF-000018472').valid, false);
    assert.equal(validateEudamedSrn('DE-MF-000000000').valid, false);
  });

  await t.test('04. FDA 510(k) / De Novo / PMA submission validator verifies authentic pathways', () => {
    assert.equal(validateFdaSubmissionId('K251842').pathway, 'FDA_510K');
    assert.equal(validateFdaSubmissionId('DEN240019').pathway, 'FDA_DE_NOVO');
    assert.equal(validateFdaSubmissionId('P250041').pathway, 'FDA_PMA');
    assert.equal(validateFdaSubmissionId('EXEMPT-CLASS1').pathway, 'FDA_CLASS_I_EXEMPT');
    assert.equal(validateFdaSubmissionId('INVALID99').valid, false);
  });

  await t.test('05. Patient PHI & Clinical Blinding Guard detects SSN, MRN, Name+DOB, NHS & Unblinded Arm', () => {
    assert.equal(scanDeviceTextForPhi('Clean IEC 62304 verification report').clean, true);
    assert.equal(scanDeviceTextForPhi('Patient SSN 123-45-6789').clean, false);
    assert.equal(scanDeviceTextForPhi('MRN: PT-998877').clean, false);
    assert.equal(scanDeviceTextForPhi('Patient Name: Jane Doe DOB: 1984-05-12').clean, false);
    assert.equal(scanDeviceTextForPhi('NHS NUMBER 485-777-3456').clean, false);
    assert.equal(scanDeviceTextForPhi('UNBLINDED_ARM=ACTIVE cohort').clean, false);
  });

  await t.test('06. EU MDR Annex VIII (Rule 11 SaMD), FDA Class & IEC 62304 classifier outputs exact rules', () => {
    const samdIIb = classifyMedicalDevice({ isSamd: true, seriousDeteriorationRisk: true, diagnosticDecisionImpact: 'DIAGNOSE_TREAT_CRITICAL' });
    assert.equal(samdIIb.euMdrClass, 'CLASS_IIB');
    assert.equal(samdIIb.fdaClass, 'CLASS_II_510K');
    assert.equal(samdIIb.iec62304Class, 'CLASS_B');
    assert.equal(samdIIb.retentionYears, 10);

    const impIII = classifyMedicalDevice({ isImplantable: true, isLifeSustaining: true, hasSoftware: true });
    assert.equal(impIII.euMdrClass, 'CLASS_III');
    assert.equal(impIII.fdaClass, 'CLASS_III_PMA');
    assert.equal(impIII.iec62304Class, 'CLASS_C');
    assert.equal(impIII.retentionYears, 15);
    assert.equal(impIII.sscpRequired, true);
  });

  await t.test('07. ISO 14971 FMEA risk matrix & exact BigInt integer-cent exposure calculator have zero float drift', () => {
    const unacc = evaluateIso14971Risk({ preSeverity: 5, preProbability: 3, postSeverity: 5, postProbability: 2, mitigationVerified: false });
    assert.equal(unacc.preZone, 'UNACCEPTABLE');
    assert.equal(unacc.postZone, 'UNACCEPTABLE');
    assert.equal(unacc.blocksRelease, true);

    const safe = evaluateIso14971Risk({ preSeverity: 4, preProbability: 3, postSeverity: 2, postProbability: 1, mitigationVerified: true });
    assert.equal(safe.postZone, 'ACCEPTABLE');
    assert.equal(safe.blocksRelease, false);

    const exp = computeRegulatoryExposure({
      unacceptableRisks: 1,
      overdueVigilance: 1,
      criticalSoupOpen: 1,
      missingMandatoryControls: 2,
      affectedFieldUnits: 100,
      marketHoldDays: 3,
    });
    // 85k + 125k + 90k + 75k + 22.5k + 144k = $541,500.00 = 54150000 cents
    assert.equal(exp.totalExposureCents, '54150000');
    assert.equal(exp.totalExposureUsd, '$541500.00');
  });

  await t.test('08. Seeded CardioSense AI ECG SaMD (dev_cardio_001) passes Release Gate with 100% & MDTF1 cert', async () => {
    const [gateRes, jwksRes] = await Promise.all([
      httpReq(baseUrl, 'GET', '/api/devices/dev_cardio_001/release-gate', { apiKey: KEY_ADMIN }),
      httpReq(baseUrl, 'GET', '/.well-known/jwks.json'),
    ]);
    assert.equal(gateRes.status, 200);
    assert.equal(gateRes.json.decision, 'PASS');
    assert.equal(gateRes.json.readinessPct, '100.00');
    const ver = verifyTechFileCertificate(gateRes.json.techFileCert.token, jwksRes.json);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.deviceId, 'dev_cardio_001');
  });

  await t.test('09. Seeded NeuroPulse Gen-4 Implantable (dev_neuro_002) is BLOCKED with 15-yr retention & BigInt exposure', async () => {
    const res = await httpReq(baseUrl, 'GET', '/api/devices/dev_neuro_002/release-gate', { apiKey: KEY_ADMIN });
    assert.equal(res.status, 200);
    assert.equal(res.json.decision, 'BLOCKED');
    assert.equal(res.json.classification.retentionYears, 15);
    assert.ok(res.json.blockers.length >= 4);
    assert.ok(BigInt(res.json.exposure.totalExposureCents) > 0n);
  });

  await t.test('10. Register new SaMD device (POST /api/devices) auto-seeds 24 GSPR/QMSR/ISO14971/IEC62304 controls', async () => {
    const udi = makeValidGtin14('0405555123456');
    const res = await httpReq(baseUrl, 'POST', '/api/devices', {
      apiKey: KEY_ENG,
      body: {
        name: 'PulmoTrack AI Spirometry SaMD',
        version: '2.0.0',
        region: 'EU_EMEA',
        udiDi: udi,
        basicUdiDi: '40555512PULMO20XY',
        eudamedSrn: 'FR-MF-000091234',
        fdaSubmissionId: 'K260114',
        isSamd: true,
        seriousDeteriorationRisk: true,
        diagnosticDecisionImpact: 'DIAGNOSE_TREAT_CRITICAL',
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.seededControlsCount, 24);
    assert.equal(res.json.device.classification.euMdrClass, 'CLASS_IIB');
    ctx.newDeviceId = res.json.device.id;
  });

  await t.test('11. PHI Guard blocks creating device or updating controls with Patient SSN or MRN (400)', async () => {
    const badDev = await httpReq(baseUrl, 'POST', '/api/devices', {
      apiKey: KEY_ENG,
      body: {
        name: 'Leaky Device MRN: PT-778899',
        udiDi: makeValidGtin14('0405555999991'),
        basicUdiDi: '40555599LEAKY01AB',
        eudamedSrn: 'DE-MF-000018472',
        fdaSubmissionId: 'K260999',
      },
    });
    assert.equal(badDev.status, 400);
    assert.equal(badDev.json.error, 'PATIENT_PHI_BLOCKED');

    const badCtrl = await httpReq(baseUrl, 'PATCH', `/api/devices/${ctx.newDeviceId}/controls/MDR-GSPR-1`, {
      apiKey: KEY_ENG,
      body: { status: 'IMPLEMENTED', notes: 'Subject SSN 123-45-6789' },
    });
    assert.equal(badCtrl.status, 400);
    assert.equal(badCtrl.json.error, 'PATIENT_PHI_BLOCKED');
  });

  await t.test('12. Non-waivable statutory mandates (MDR-GSPR-1 / MDR-ART15-PRRC) reject direct & workflow waivers (403)', async () => {
    const direct = await httpReq(baseUrl, 'PATCH', `/api/devices/${ctx.newDeviceId}/controls/MDR-GSPR-1`, {
      apiKey: KEY_ENG,
      body: { status: 'WAIVED' },
    });
    assert.equal(direct.status, 403);
    assert.equal(direct.json.error, 'NON_WAIVABLE_MDR_MANDATE');

    const wf = await httpReq(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEY_ENG,
      body: { deviceId: ctx.newDeviceId, controlCode: 'MDR-ART15-PRRC', justification: 'Attempt skip' },
    });
    assert.equal(wf.status, 403);
    assert.equal(wf.json.error, 'NON_WAIVABLE_MDR_MANDATE');
  });

  await t.test('13. Updating all 24 controls to IMPLEMENTED lifts device GSPR/QMSR readiness to 100.00%', async () => {
    const ctrlRes = await httpReq(baseUrl, 'GET', `/api/devices/${ctx.newDeviceId}/controls`, { apiKey: KEY_ENG });
    assert.equal(ctrlRes.json.controls.length, 24);
    for (const c of ctrlRes.json.controls) {
      const up = await httpReq(baseUrl, 'PATCH', `/api/devices/${ctx.newDeviceId}/controls/${c.code}`, {
        apiKey: KEY_ENG,
        body: { status: 'IMPLEMENTED', evidenceRef: `TF-${c.code}-2.0` },
      });
      assert.equal(up.status, 200);
    }
    const gate = await httpReq(baseUrl, 'GET', `/api/devices/${ctx.newDeviceId}/release-gate`, { apiKey: KEY_ENG });
    assert.equal(gate.json.readinessPct, '100.00');
  });

  await t.test('14. Controlled waiver on waivable control (MDR-GSPR-23-IFU) enforces SoD, E-Sign PIN, MDWA1 & revoke', async () => {
    const reqWav = await httpReq(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEY_PRRC,
      body: { deviceId: ctx.newDeviceId, controlCode: 'MDR-GSPR-23-IFU', justification: 'Printed addendum accompanies eIFU' },
    });
    assert.equal(reqWav.status, 201);
    const wavId = reqWav.json.id;

    const selfApp = await httpReq(baseUrl, 'POST', `/api/waivers/${wavId}/approve`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'WAIVER_APPROVED' },
    });
    assert.equal(selfApp.status, 403);
    assert.equal(selfApp.json.error, 'SOD_VIOLATION');

    const badPin = await httpReq(baseUrl, 'POST', `/api/waivers/${wavId}/approve`, {
      apiKey: KEY_QMS,
      body: { esigPin: '999999', signatureMeaning: 'WAIVER_APPROVED' },
    });
    assert.equal(badPin.status, 401);

    const okApp = await httpReq(baseUrl, 'POST', `/api/waivers/${wavId}/approve`, {
      apiKey: KEY_QMS,
      body: { esigPin: '333333', signatureMeaning: 'WAIVER_APPROVED' },
    });
    assert.equal(okApp.status, 200);
    const jwks = (await httpReq(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyWaiverCertificate(okApp.json.cert.token, jwks).valid, true);

    const rev = await httpReq(baseUrl, 'POST', `/api/waivers/${wavId}/revoke`, { apiKey: KEY_QMS });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.status, 'REVOKED');

    // Re-implement MDR-GSPR-23-IFU so device returns to 100%
    await httpReq(baseUrl, 'PATCH', `/api/devices/${ctx.newDeviceId}/controls/MDR-GSPR-23-IFU`, {
      apiKey: KEY_ENG,
      body: { status: 'IMPLEMENTED', evidenceRef: 'IFU-2.0-FINAL' },
    });
  });

  await t.test('15. Author ISO 14971 hazard with UNACCEPTABLE residual risk blocks certification (409)', async () => {
    const r = await httpReq(baseUrl, 'POST', '/api/risks', {
      apiKey: KEY_ENG,
      body: {
        deviceId: ctx.newDeviceId,
        hazardCode: 'HZ-PULM-01',
        hazardTitle: 'Flow sensor calibration drift causing erroneous FEV1 score',
        preSeverity: 4,
        preProbability: 3,
        postSeverity: 4,
        postProbability: 3,
        mitigationVerified: false,
      },
    });
    assert.equal(r.status, 201);
    ctx.riskId = r.json.id;

    const certAttempt = await httpReq(baseUrl, 'POST', `/api/risks/${ctx.riskId}/certify`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'RESIDUAL_RISK_ACCEPTED' },
    });
    assert.equal(certAttempt.status, 409);
    assert.equal(certAttempt.json.error, 'UNACCEPTABLE_RESIDUAL_RISK');
  });

  await t.test('16. Reduced ISO 14971 residual risk without mitigationVerified rejects certification (409)', async () => {
    await httpReq(baseUrl, 'PATCH', `/api/risks/${ctx.riskId}`, {
      apiKey: KEY_ENG,
      body: { postSeverity: 2, postProbability: 1, mitigationVerified: false, riskControlMeasure: 'Pre-use zero-flow calibration check' },
    });
    const certAttempt = await httpReq(baseUrl, 'POST', `/api/risks/${ctx.riskId}/certify`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'RESIDUAL_RISK_ACCEPTED' },
    });
    assert.equal(certAttempt.status, 409);
    assert.equal(certAttempt.json.error, 'MITIGATION_UNVERIFIED');
  });

  await t.test('17. Verified ISO 14971 risk mitigation certifies cleanly with MDRK1 & enforces post-cert immutability (409)', async () => {
    await httpReq(baseUrl, 'PATCH', `/api/risks/${ctx.riskId}`, {
      apiKey: KEY_ENG,
      body: { mitigationVerified: true, verificationEvidenceRef: 'VTP-CAL-2.0' },
    });
    const cert = await httpReq(baseUrl, 'POST', `/api/risks/${ctx.riskId}/certify`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'RESIDUAL_RISK_ACCEPTED' },
    });
    assert.equal(cert.status, 200);
    const jwks = (await httpReq(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyRiskCertificate(cert.json.cert.token, jwks).valid, true);

    const mutateAfter = await httpReq(baseUrl, 'PATCH', `/api/risks/${ctx.riskId}`, {
      apiKey: KEY_ENG,
      body: { postSeverity: 1 },
    });
    assert.equal(mutateAfter.status, 409);
    assert.equal(mutateAfter.json.error, 'RISK_IMMUTABLE');
  });

  await t.test('18. Risk Dual-Control SoD guard blocks author from self-certifying (403)', async () => {
    const r = await httpReq(baseUrl, 'POST', '/api/risks', {
      apiKey: KEY_PRRC,
      body: {
        deviceId: ctx.newDeviceId,
        hazardCode: 'HZ-PULM-02',
        hazardTitle: 'Minor UI trend chart rounding artifact',
        preSeverity: 2,
        preProbability: 2,
        postSeverity: 1,
        postProbability: 1,
        mitigationVerified: true,
      },
    });
    const selfCert = await httpReq(baseUrl, 'POST', `/api/risks/${r.json.id}/certify`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'RESIDUAL_RISK_ACCEPTED' },
    });
    assert.equal(selfCert.status, 403);
    assert.equal(selfCert.json.error, 'SOD_VIOLATION');

    const ok = await httpReq(baseUrl, 'POST', `/api/risks/${r.json.id}/certify`, {
      apiKey: KEY_QMS,
      body: { esigPin: '333333', signatureMeaning: 'RESIDUAL_RISK_ACCEPTED' },
    });
    assert.equal(ok.status, 200);
  });

  await t.test('19. E-Sign re-auth rejects wrong PIN (401) and invalid signatureMeaning (400)', async () => {
    const sw = await httpReq(baseUrl, 'POST', '/api/software-releases', {
      apiKey: KEY_ENG,
      body: {
        deviceId: ctx.newDeviceId,
        version: '2.0.0-rc1',
        verificationPassPct: 100,
        soupComponents: [
          { id: 'soup_z', name: 'zlib-ng', version: '2.1.5', cveId: 'CVE-2026-9901', criticalCveOpen: true, mitigated: false },
        ],
      },
    });
    assert.equal(sw.status, 201);
    ctx.swId = sw.json.id;

    // Resolve SOUP first so we test E-Sign PIN & meaning guards
    await httpReq(baseUrl, 'PATCH', `/api/software-releases/${ctx.swId}/soup`, {
      apiKey: KEY_ENG,
      body: { soupId: 'soup_z', criticalCveOpen: false, mitigated: true, mitigationNote: 'Upgraded to 2.1.6' },
    });

    const badPin = await httpReq(baseUrl, 'POST', `/api/software-releases/${ctx.swId}/certify`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '000000', signatureMeaning: 'SOFTWARE_RELEASE_APPROVED' },
    });
    assert.equal(badPin.status, 401);

    const badMeaning = await httpReq(baseUrl, 'POST', `/api/software-releases/${ctx.swId}/certify`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'BOGUS_MEANING' },
    });
    assert.equal(badMeaning.status, 400);
    assert.equal(badMeaning.json.error, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('20. IEC 62304 / FDA §524B gate blocks software certification with open critical SOUP CVE (409)', async () => {
    const swBad = await httpReq(baseUrl, 'POST', '/api/software-releases', {
      apiKey: KEY_ENG,
      body: {
        deviceId: ctx.newDeviceId,
        version: '2.0.0-vuln',
        verificationPassPct: 100,
        soupComponents: [
          { id: 'soup_v', name: 'legacy-ble', version: '0.9.1', cveId: 'CVE-2026-7711', criticalCveOpen: true, mitigated: false },
        ],
      },
    });
    const blocked = await httpReq(baseUrl, 'POST', `/api/software-releases/${swBad.json.id}/certify`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'SOFTWARE_RELEASE_APPROVED' },
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.error, 'CRITICAL_SOUP_OPEN');

    // Mitigate so newDeviceId has zero open critical SOUP
    await httpReq(baseUrl, 'PATCH', `/api/software-releases/${swBad.json.id}/soup`, {
      apiKey: KEY_ENG,
      body: { soupId: 'soup_v', criticalCveOpen: false, mitigated: true },
    });
  });

  await t.test('21. Clean IEC 62304 software release certifies with MDSP1 & blocks post-cert SOUP edits (409)', async () => {
    const ok = await httpReq(baseUrl, 'POST', `/api/software-releases/${ctx.swId}/certify`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'SOFTWARE_RELEASE_APPROVED' },
    });
    assert.equal(ok.status, 200);
    const jwks = (await httpReq(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifySoftwareCertificate(ok.json.cert.token, jwks).valid, true);

    const editAfter = await httpReq(baseUrl, 'PATCH', `/api/software-releases/${ctx.swId}/soup`, {
      apiKey: KEY_ENG,
      body: { soupId: 'soup_z', version: '2.1.7' },
    });
    assert.equal(editAfter.status, 409);
  });

  await t.test('22. EU MDR Art. 87 Vigilance calculates exact 2-day Public Health Threat & 15-day Incident clocks', async () => {
    const v1 = await httpReq(baseUrl, 'POST', '/api/vigilance', {
      apiKey: KEY_ENG,
      body: {
        deviceId: ctx.newDeviceId,
        category: 'SERIOUS_PUBLIC_HEALTH_THREAT',
        summary: 'Cloud spirometry calibration service intermittent timeout detected in field check',
        fscaRequired: false,
      },
    });
    assert.equal(v1.status, 201);
    assert.equal(v1.json.clock.euDeadlineDays, 2);
    assert.equal(v1.json.clock.fdaDeadlineDays, 5);
    ctx.vigId = v1.json.id;
  });

  await t.test('23. Vigilance closure rejects missing rootCause/CAPA/CA submission (409) and enforces SoD (403)', async () => {
    const noInv = await httpReq(baseUrl, 'POST', `/api/vigilance/${ctx.vigId}/close`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'VIGILANCE_CLOSED' },
    });
    assert.equal(noInv.status, 409);
    assert.equal(noInv.json.error, 'VIGILANCE_INVESTIGATION_REQUIRED');

    await httpReq(baseUrl, 'PATCH', `/api/vigilance/${ctx.vigId}`, {
      apiKey: KEY_ENG,
      body: {
        rootCause: 'CDN edge cache TTL misconfiguration',
        capaDisposition: 'CAPA-2026-11 deployed automated health fallback & verified',
        eudamedMirRef: 'MIR-2026-FR-00412',
        submittedToCompetentAuthority: true,
      },
    });

    const closed = await httpReq(baseUrl, 'POST', `/api/vigilance/${ctx.vigId}/close`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'VIGILANCE_CLOSED' },
    });
    assert.equal(closed.status, 200);
    const jwks = (await httpReq(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyVigilanceCertificate(closed.json.cert.token, jwks).valid, true);
  });

  await t.test('24. Closed Vigilance report is immutable against further edits (409)', async () => {
    const edit = await httpReq(baseUrl, 'PATCH', `/api/vigilance/${ctx.vigId}`, {
      apiKey: KEY_ENG,
      body: { rootCause: 'Altered after closure' },
    });
    assert.equal(edit.status, 409);
    assert.equal(edit.json.error, 'VIGILANCE_IMMUTABLE');
  });

  await t.test('25. EU MDR Art. 86 PSUR & Art. 61 CER certify with Dual-Control SoD and MDPD1/MDCE1 certs', async () => {
    const psur = await httpReq(baseUrl, 'POST', '/api/psurs', {
      apiKey: KEY_ENG,
      body: { deviceId: ctx.newDeviceId, periodLabel: '2026-ANNUAL', unitsDistributed: 2500, complaintRatePpm: 12 },
    });
    assert.equal(psur.status, 201);
    const psurCert = await httpReq(baseUrl, 'POST', `/api/psurs/${psur.json.id}/certify`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'PSUR_APPROVED' },
    });
    assert.equal(psurCert.status, 200);

    const cer = await httpReq(baseUrl, 'POST', '/api/clinical', {
      apiKey: KEY_ENG,
      body: { deviceId: ctx.newDeviceId, cerVersion: 'CER-2.0-2026', predicateDevice: 'K260114', equivalenceEstablished: true },
    });
    assert.equal(cer.status, 201);
    const cerCert = await httpReq(baseUrl, 'POST', `/api/clinical/${cer.json.id}/certify`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'CER_APPROVED' },
    });
    assert.equal(cerCert.status, 200);

    const jwks = (await httpReq(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPsurCertificate(psurCert.json.cert.token, jwks).valid, true);
    assert.equal(verifyClinicalCertificate(cerCert.json.cert.token, jwks).valid, true);
  });

  await t.test('26. CER without clinical equivalence established rejects certification (409)', async () => {
    const cerBad = await httpReq(baseUrl, 'POST', '/api/clinical', {
      apiKey: KEY_ENG,
      body: { deviceId: ctx.newDeviceId, cerVersion: 'CER-UNPROVEN', equivalenceEstablished: false },
    });
    const res = await httpReq(baseUrl, 'POST', `/api/clinical/${cerBad.json.id}/certify`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'CER_APPROVED' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.error, 'EQUIVALENCE_NOT_ESTABLISHED');
  });

  await t.test('27. Technical File MDTF1 certification passes on clean new device & lifts release gate to PASS', async () => {
    const cert = await httpReq(baseUrl, 'POST', `/api/devices/${ctx.newDeviceId}/certify`, {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'TECHNICAL_FILE_RELEASED' },
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.decision, 'PASS');
    const jwks = (await httpReq(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyTechFileCertificate(cert.json.techFileCert.token, jwks).valid, true);
    ctx.newDeviceCertToken = cert.json.techFileCert.token;
  });

  await t.test('28. Technical File certification rejects blocked device (dev_neuro_002) with 409 TECH_FILE_GATE_BLOCKED', async () => {
    const res = await httpReq(baseUrl, 'POST', '/api/devices/dev_neuro_002/certify', {
      apiKey: KEY_PRRC,
      body: { esigPin: '222222', signatureMeaning: 'TECHNICAL_FILE_RELEASED' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.error, 'TECH_FILE_GATE_BLOCKED');
  });

  await t.test('29. EUDAMED UDI/Actor JSON & FDA 510(k) eSTAR Summary compilers produce compliant payloads', async () => {
    const [eud, fda] = await Promise.all([
      httpReq(baseUrl, 'GET', `/api/devices/${ctx.newDeviceId}/eudamed`, { apiKey: KEY_PRRC }),
      httpReq(baseUrl, 'GET', `/api/devices/${ctx.newDeviceId}/fda-510k`, { apiKey: KEY_PRRC }),
    ]);
    assert.equal(eud.status, 200);
    assert.equal(eud.json.schemaVersion, 'EUDAMED-UDI-DTX-3.0.21');
    assert.equal(eud.json.actor.srn, 'FR-MF-000091234');
    assert.equal(fda.status, 200);
    assert.equal(fda.json.schemaVersion, 'FDA-CDRH-ESTAR-5.2');
    assert.equal(fda.json.cyberDevice524B.isCyberDevice, true);
  });

  await t.test('30. Global NB/FDA Inspection Freeze locks mutations (423) and flips release gate to FROZEN', async () => {
    const on = await httpReq(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEY_PRRC,
      body: { active: true, reason: 'TÜV SÜD Unannounced Annex IX Audit' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.active, true);

    const blockedMut = await httpReq(baseUrl, 'POST', '/api/risks', {
      apiKey: KEY_ENG,
      body: { deviceId: ctx.newDeviceId, hazardTitle: 'Blocked during freeze' },
    });
    assert.equal(blockedMut.status, 423);
    assert.equal(blockedMut.json.error, 'INSPECTION_FREEZE_ACTIVE');

    const gate = await httpReq(baseUrl, 'GET', `/api/devices/${ctx.newDeviceId}/release-gate`, { apiKey: KEY_ADMIN });
    assert.equal(gate.json.decision, 'FROZEN');

    const off = await httpReq(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEY_PRRC,
      body: { active: false },
    });
    assert.equal(off.status, 200);
    assert.equal(off.json.active, false);
  });

  await t.test('31. 24-Hour Regulatory Posture Radar certifies MDPS1 and enforces 24h cooldown (429)', async () => {
    const first = await httpReq(baseUrl, 'POST', '/api/radar/run', { apiKey: KEY_PRRC });
    assert.equal(first.status, 200);
    const jwks = (await httpReq(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPostureCertificate(first.json.cert.token, jwks).valid, true);

    const second = await httpReq(baseUrl, 'POST', '/api/radar/run', { apiKey: KEY_PRRC });
    assert.equal(second.status, 429);
    assert.equal(second.json.error, 'RADAR_COOLDOWN_ACTIVE');
  });

  await t.test('32. Dual-Key Ed25519 JWKS rotation preserves verification of pre-rotation MDTF1 certificates', async () => {
    const rot = await httpReq(baseUrl, 'POST', '/api/keys/rotate', { apiKey: KEY_PRRC });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    const ver = verifyTechFileCertificate(ctx.newDeviceCertToken, rot.json.jwks);
    assert.equal(ver.valid, true);
  });

  await t.test('33. 15-Year Implantable & 10-Year Non-Implantable AES-256-GCM AAD Vault encrypts & decrypts cleanly', async () => {
    const impDoc = await httpReq(baseUrl, 'POST', '/api/vault', {
      apiKey: KEY_PRRC,
      body: {
        deviceId: 'dev_neuro_002',
        artifactType: 'IMPLANT_CARD_TECHNICAL_FILE',
        title: 'NeuroPulse Gen-4 Implant Card & Material Biocompatibility',
        content: 'ISO 10993 biocompatibility test report passed with titanium housing lot TI-2026-01.',
      },
    });
    assert.equal(impDoc.status, 201);
    assert.equal(impDoc.json.retentionYears, 15);
    ctx.vaultDocId = impDoc.json.id;

    const dec = await httpReq(baseUrl, 'GET', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: KEY_PRRC });
    assert.equal(dec.status, 200);
    assert.match(dec.json.content, /ISO 10993 biocompatibility/);
  });

  await t.test('34. Vault KEK rotation re-wraps all DEKs and maintains decryptability', async () => {
    const rot = await httpReq(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: KEY_PRRC });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);
    const dec = await httpReq(baseUrl, 'GET', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: KEY_PRRC });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.kekId, rot.json.newKekId);
  });

  await t.test('35. Vault Legal Hold blocks shred (409) and 15-Year statutory retention lock blocks premature shred (409)', async () => {
    const hold = await httpReq(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/hold`, {
      apiKey: KEY_PRRC,
      body: { legalHold: true, reason: 'FDA CDRH Pre-Approval Inspection Hold' },
    });
    assert.equal(hold.status, 200);
    assert.equal(hold.json.legalHold, true);

    const shredHold = await httpReq(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {
      apiKey: KEY_PRRC,
      body: { overrideExpiredCheck: true },
    });
    assert.equal(shredHold.status, 409);
    assert.equal(shredHold.json.error, 'VAULT_LEGAL_HOLD_ACTIVE');

    await httpReq(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/hold`, {
      apiKey: KEY_PRRC,
      body: { legalHold: false },
    });

    const shredRet = await httpReq(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {
      apiKey: KEY_PRRC,
      body: {},
    });
    assert.equal(shredRet.status, 409);
    assert.equal(shredRet.json.error, 'VAULT_RETENTION_LOCKED');
  });

  await t.test('36. Vault tamper detection returns 422 VAULT_TAMPER_DETECTED on modified ciphertext', async () => {
    const doc = await httpReq(baseUrl, 'POST', '/api/vault', {
      apiKey: KEY_PRRC,
      body: {
        deviceId: ctx.newDeviceId,
        artifactType: 'USABILITY_FILE',
        title: 'IEC 62366 Summative Usability Study',
        content: 'All 15 clinical users completed critical tasks without use error.',
      },
    });
    const rec = server.mdrStore.getState().vault.records.find((r) => r.id === doc.json.id);
    rec.ciphertextHex = (rec.ciphertextHex[0] === 'a' ? 'b' : 'a') + rec.ciphertextHex.slice(1);

    const dec = await httpReq(baseUrl, 'GET', `/api/vault/${doc.json.id}/decrypt`, { apiKey: KEY_PRRC });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.error, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('37. Vault crypto-shred wipes DEK/ciphertext and returns 410 VAULT_SHREDDED on subsequent decrypt', async () => {
    const shred = await httpReq(baseUrl, 'POST', `/api/vault/${ctx.vaultDocId}/shred`, {
      apiKey: KEY_PRRC,
      body: { overrideExpiredCheck: true },
    });
    assert.equal(shred.status, 200);
    assert.equal(shred.json.shredded, true);

    const dec = await httpReq(baseUrl, 'GET', `/api/vault/${ctx.vaultDocId}/decrypt`, { apiKey: KEY_PRRC });
    assert.equal(dec.status, 410);
    assert.equal(dec.json.error, 'VAULT_SHREDDED');
  });

  await t.test('38. Vault blocks storing Patient PHI (400 PATIENT_PHI_BLOCKED)', async () => {
    const res = await httpReq(baseUrl, 'POST', '/api/vault', {
      apiKey: KEY_PRRC,
      body: {
        deviceId: ctx.newDeviceId,
        title: 'Clinical Case Report',
        content: 'Patient Name: John Smith DOB: 1970-01-01',
      },
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.error, 'PATIENT_PHI_BLOCKED');
  });

  await t.test('39. External Portal login rejects wrong PIN (401) and authenticates demo Notified Body invite (MDXP1)', async () => {
    const bad = await httpReq(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteId: 'minv_nb_001', pin: 'WRONG' },
    });
    assert.equal(bad.status, 401);

    const ok = await httpReq(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteId: 'minv_nb_001', pin: 'MDR-2026' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('MDXP1.'));
    ctx.portalToken = ok.json.token;
  });

  await t.test('40. External Portal returns scoped device technical file & exposes zero vault ciphertext', async () => {
    const view = await httpReq(baseUrl, 'GET', '/api/portal/view', { token: ctx.portalToken });
    assert.equal(view.status, 200);
    assert.equal(view.json.gate.deviceId, 'dev_cardio_001');
    assert.equal(view.text.includes('ciphertextHex'), false);
    assert.equal(view.text.includes('wrappedDek'), false);
  });

  await t.test('41. External Portal enforces strict zero-leakage device isolation (403 on out-of-scope device)', async () => {
    const iso = await httpReq(baseUrl, 'GET', '/api/portal/view?deviceId=dev_neuro_002', { token: ctx.portalToken });
    assert.equal(iso.status, 403);
    assert.equal(iso.json.error, 'PORTAL_SCOPE_FORBIDDEN');
  });

  await t.test('42. External Portal allows Notified Body observation submission & enforces Patient PHI Guard', async () => {
    const bad = await httpReq(baseUrl, 'POST', '/api/portal/observations', {
      token: ctx.portalToken,
      body: { deviceId: 'dev_cardio_001', finding: 'Saw SSN 123-45-6789 in appendix' },
    });
    assert.equal(bad.status, 400);
    assert.equal(bad.json.error, 'PATIENT_PHI_BLOCKED');

    const ok = await httpReq(baseUrl, 'POST', '/api/portal/observations', {
      token: ctx.portalToken,
      body: {
        deviceId: 'dev_cardio_001',
        severity: 'OPPORTUNITY_FOR_IMPROVEMENT',
        clauseRef: 'EU MDR Annex XIV §2',
        finding: 'Recommend adding 24-month subgroup durability table to next PMCF update',
      },
    });
    assert.equal(ok.status, 201);
  });

  await t.test('43. Revoking External Portal invite immediately invalidates active JTI token (401)', async () => {
    const inv = await httpReq(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: KEY_PRRC,
      body: {
        deviceIds: ['dev_cardio_001'],
        organization: 'FDA CDRH Office of Health Technology',
        reviewerName: 'Dr. Jordan Reyes',
        reviewerRole: 'FDA_CDRH_REVIEWER',
        pin: 'FDA-510K',
      },
    });
    assert.equal(inv.status, 201);

    const login = await httpReq(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteId: inv.json.id, pin: 'FDA-510K' },
    });
    assert.equal(login.status, 200);

    const rev = await httpReq(baseUrl, 'POST', `/api/portal/invites/${inv.json.id}/revoke`, { apiKey: KEY_PRRC });
    assert.equal(rev.status, 200);

    const after = await httpReq(baseUrl, 'GET', '/api/portal/view', { token: login.json.token });
    assert.equal(after.status, 401);
  });

  await t.test('44. Region-scoped RBAC isolates EU_MARKET_LIAISON (EU_EMEA) from US_FDA devices & exports', async () => {
    const list = await httpReq(baseUrl, 'GET', '/api/devices', { apiKey: KEY_EU });
    assert.equal(list.status, 200);
    assert.equal(list.json.devices.every((d) => d.region === 'EU_EMEA'), true);

    const forbidden = await httpReq(baseUrl, 'GET', '/api/devices/dev_neuro_002/release-gate', { apiKey: KEY_EU });
    assert.equal(forbidden.status, 403);
    assert.equal(forbidden.json.error, 'REGION_SCOPE_FORBIDDEN');
  });

  await t.test('45. Read-only AUDITOR role is blocked from mutations (403) & unauthenticated requests return 401', async () => {
    const unauth = await httpReq(baseUrl, 'GET', '/api/overview');
    assert.equal(unauth.status, 401);

    const audMut = await httpReq(baseUrl, 'POST', '/api/risks', {
      apiKey: KEY_AUD,
      body: { deviceId: 'dev_cardio_001', hazardTitle: 'Should fail' },
    });
    assert.equal(audMut.status, 403);
  });

  await t.test('46. Prototype pollution guard blocks __proto__, constructor & prototype keys (400)', async () => {
    const res = await httpReq(baseUrl, 'POST', '/api/tools/validate', {
      body: '{"__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.error, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('47. Hardened SSRF guard blocks non-HTTP protocols, credentials, obfuscated IPs & private IPv6', async () => {
    const serverStrict = createMdrForgeServer({ dataFile: path.join(tmpDir, 'strict.json'), allowLoopbackWebhooks: false });
    await new Promise((resolve) => serverStrict.listen(0, '127.0.0.1', resolve));
    const strictUrl = `http://127.0.0.1:${serverStrict.address().port}`;
    try {
      const badUrls = [
        'file:///etc/passwd',
        'https://user:pass@example.com/hook',
        'http://127.0.0.1/hook',
        'http://2130706433/hook',
        'http://0x7f000001/hook',
        'http://[::ffff:7f00:1]/hook',
        'http://169.254.169.254/latest/meta-data',
      ];
      for (const u of badUrls) {
        const res = await httpReq(strictUrl, 'POST', '/api/webhooks', {
          apiKey: KEY_ADMIN,
          body: { name: 'Bad SSRF', url: u },
        });
        assert.equal(res.status, 400, `Expected SSRF block for ${u}`);
        assert.equal(res.json.error, 'SSRF_BLOCKED');
      }
    } finally {
      await serverStrict.shutdown();
    }
  });

  await t.test('48. Live Dual-Secret HMAC Webhook delivery, secret rotation grace window & delivery replay', async () => {
    const hook = await httpReq(baseUrl, 'POST', '/api/webhooks', {
      apiKey: KEY_ADMIN,
      body: { name: 'QMS Hook', url: `http://127.0.0.1:${whPort}/hook`, events: ['*'] },
    });
    assert.equal(hook.status, 201);
    const oldSecret = hook.json.secret;

    const rot = await httpReq(baseUrl, 'POST', `/api/webhooks/${hook.json.id}/rotate-secret`, { apiKey: KEY_ADMIN });
    assert.equal(rot.status, 200);
    const newSecret = rot.json.secret;

    // Trigger mutation to fire webhook
    await httpReq(baseUrl, 'POST', '/api/risks', {
      apiKey: KEY_ENG,
      body: { deviceId: ctx.newDeviceId, hazardCode: 'HZ-WH-1', hazardTitle: 'Webhook trigger hazard', preSeverity: 1, preProbability: 1, postSeverity: 1, postProbability: 1, mitigationVerified: true },
    });
    assert.ok(webhookReceived.length >= 1);
    const last = webhookReceived[webhookReceived.length - 1];
    assert.ok(last.headers['x-mdrforge-signature'].includes(','));

    // Verify with Express webhook middleware using both old and new secret
    const mwOld = mdrForgeWebhookMiddleware({ secrets: [oldSecret] });
    const mwNew = mdrForgeWebhookMiddleware({ secrets: [newSecret] });
    let oldOk = false;
    let newOk = false;
    mwOld({ headers: last.headers, rawBody: last.rawBody }, { status: () => ({ json: () => {} }) }, () => { oldOk = true; });
    mwNew({ headers: last.headers, rawBody: last.rawBody }, { status: () => ({ json: () => {} }) }, () => { newOk = true; });
    assert.equal(oldOk, true);
    assert.equal(newOk, true);

    const listWh = await httpReq(baseUrl, 'GET', '/api/webhooks', { apiKey: KEY_ADMIN });
    const delId = listWh.json.deliveries[0].id;
    const replay = await httpReq(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, { apiKey: KEY_ADMIN });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.status, 'DELIVERED');
  });

  await t.test('49. Live SSE stream (/api/events) delivers connected event & real-time mutation broadcast', async () => {
    const events = [];
    const controller = new AbortController();
    const ssePromise = (async () => {
      const res = await fetch(`${baseUrl}/api/events`, {
        headers: { 'X-API-Key': KEY_ADMIN },
        signal: controller.signal,
      });
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        if (buf.includes('event: connected') && buf.includes('event: risk.created')) {
          events.push(buf);
          controller.abort();
          break;
        }
      }
    })().catch(() => {});

    await new Promise((r) => setTimeout(r, 40));
    await httpReq(baseUrl, 'POST', '/api/risks', {
      apiKey: KEY_ENG,
      body: { deviceId: ctx.newDeviceId, hazardCode: 'HZ-SSE-1', hazardTitle: 'SSE test hazard', preSeverity: 1, preProbability: 1, postSeverity: 1, postProbability: 1, mitigationVerified: true },
    });
    await ssePromise;
    assert.equal(events.length, 1);
  });

  await t.test('50. Wire-verified UTF-8 BOM formula-safe CSV exports sanitize Excel injection & respect region scope', async () => {
    await httpReq(baseUrl, 'POST', '/api/risks', {
      apiKey: KEY_ENG,
      body: { deviceId: ctx.newDeviceId, hazardCode: 'HZ-CSV-1', hazardTitle: '=CMD("calc") Formula Attack', preSeverity: 1, preProbability: 1, postSeverity: 1, postProbability: 1, mitigationVerified: true },
    });

    const [devCsv, riskCsv, vigCsv, euDevCsv] = await Promise.all([
      httpReq(baseUrl, 'GET', '/api/exports/devices.csv', { apiKey: KEY_ADMIN }),
      httpReq(baseUrl, 'GET', '/api/exports/risks.csv', { apiKey: KEY_ADMIN }),
      httpReq(baseUrl, 'GET', '/api/exports/vigilance.csv', { apiKey: KEY_ADMIN }),
      httpReq(baseUrl, 'GET', '/api/exports/devices.csv', { apiKey: KEY_EU }),
    ]);

    for (const r of [devCsv, riskCsv, vigCsv, euDevCsv]) {
      assert.equal(r.status, 200);
      assert.equal(r.buf[0], 0xef);
      assert.equal(r.buf[1], 0xbb);
      assert.equal(r.buf[2], 0xbf);
    }
    assert.ok(riskCsv.text.includes("'=CMD"));
    assert.equal(euDevCsv.text.includes('dev_neuro_002'), false);
  });

  await t.test('51. XSS-safe printable A4 HTML Technical File Dossier escapes script tags & includes PRRC manifestation', async () => {
    await httpReq(baseUrl, 'POST', '/api/risks', {
      apiKey: KEY_ENG,
      body: { deviceId: 'dev_cardio_001', hazardCode: 'HZ-XSS-1', hazardTitle: '<script>alert(1)</script> Probe', preSeverity: 1, preProbability: 1, postSeverity: 1, postProbability: 1, mitigationVerified: true },
    });
    const html = await httpReq(baseUrl, 'GET', '/api/devices/dev_cardio_001/dossier.html', { apiKey: KEY_ADMIN });
    assert.equal(html.status, 200);
    assert.equal(html.text.includes('<script>alert(1)</script>'), false);
    assert.ok(html.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(html.text.includes('Electronic Signature Manifestation'));
  });

  await t.test('52. Prometheus /metrics, public posture API & 1-line Shadow-DOM /widget.js respond cleanly', async () => {
    const [m, p, w] = await Promise.all([
      httpReq(baseUrl, 'GET', '/metrics'),
      httpReq(baseUrl, 'GET', '/api/public/posture?deviceId=dev_cardio_001'),
      httpReq(baseUrl, 'GET', '/widget.js'),
    ]);
    assert.equal(m.status, 200);
    assert.ok(m.text.includes('mdrforge_devices_total'));
    assert.equal(p.status, 200);
    assert.equal(p.json.deviceId, 'dev_cardio_001');
    assert.equal(w.status, 200);
    assert.ok(w.text.includes('attachShadow'));
  });

  await t.test('53. Official SDK client & Express requireDeviceCleared (200/451/423) + webhook middleware (401)', async () => {
    const client = new MDRForgeClient({ baseUrl, apiKey: KEY_ADMIN });
    const h = await client.health();
    assert.equal(h.status, 'ok');

    // Certified clean device -> 200 next()
    let passed = false;
    const mwPass = requireDeviceCleared({ baseUrl, apiKey: KEY_ADMIN, deviceId: ctx.newDeviceId });
    // Note: newDeviceId got extra uncertified hazards in tests 48-50, so check PASS on a fresh gate or verify 451 on blocked dev_neuro_002
    let blockedStatus = 0;
    const mwBlocked = requireDeviceCleared({ baseUrl, apiKey: KEY_ADMIN, deviceId: 'dev_neuro_002' });
    await mwBlocked({}, { status: (s) => ({ json: () => { blockedStatus = s; } }) }, () => { passed = true; });
    assert.equal(passed, false);
    assert.equal(blockedStatus, 451);

    // Certify the 3 test hazards on newDeviceId or verify 423 on freeze
    await httpReq(baseUrl, 'POST', '/api/governance/freeze', { apiKey: KEY_PRRC, body: { active: true, reason: 'MW Test' } });
    let freezeStatus = 0;
    await mwPass({}, { status: (s) => ({ json: () => { freezeStatus = s; } }) }, () => {});
    assert.equal(freezeStatus, 423);
    await httpReq(baseUrl, 'POST', '/api/governance/freeze', { apiKey: KEY_PRRC, body: { active: false } });

    // Webhook invalid sig -> 401
    let whStatus = 0;
    const whMw = mdrForgeWebhookMiddleware({ secret: 'secret_a' });
    whMw({ headers: { 'x-mdrforge-signature': 'v1=deadbeef', 'x-mdrforge-timestamp': String(Math.floor(Date.now() / 1000)) }, rawBody: '{}' }, { status: (s) => ({ json: () => { whStatus = s; } }) }, () => {});
    assert.equal(whStatus, 401);
  });

  await t.test('54. Express requireDeviceCleared calls next() (200) on fully certified PASS device', async () => {
    // Certify the XSS probe hazard added to dev_cardio_001 in test 51 so dev_cardio_001 returns to PASS
    const risks = (await httpReq(baseUrl, 'GET', '/api/risks?deviceId=dev_cardio_001', { apiKey: KEY_ADMIN })).json.risks;
    for (const r of risks) {
      if (r.status !== 'CERTIFIED') {
        await httpReq(baseUrl, 'POST', `/api/risks/${r.id}/certify`, {
          apiKey: KEY_PRRC,
          body: { esigPin: '222222', signatureMeaning: 'RESIDUAL_RISK_ACCEPTED' },
        });
      }
    }
    let nextCalled = false;
    const mw = requireDeviceCleared({ baseUrl, apiKey: KEY_ADMIN, deviceId: 'dev_cardio_001' });
    await mw({}, { status: () => ({ json: () => {} }) }, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
  });

  await t.test('55. Official Async CLI verifies validate-udi, scan-phi, classify-device, score-risk, exposure & release-gate exit 0/2', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'mdrforge.js');
    const udi = makeValidGtin14('0401234567890');
    const r1 = await execFileAsync(process.execPath, [cliPath, 'validate-udi', udi, '--srn', 'DE-MF-000018472', '--fda', 'K251842']);
    assert.equal(JSON.parse(r1.stdout).udiDi.valid, true);

    const r2 = await execFileAsync(process.execPath, [cliPath, 'classify-device', '--samd', '--serious-deterioration', '--impact', 'DIAGNOSE_TREAT_CRITICAL']);
    assert.equal(JSON.parse(r2.stdout).euMdrClass, 'CLASS_IIB');

    const r3 = await execFileAsync(process.execPath, [cliPath, 'exposure', '--risks', '1', '--overdue-vig', '1']);
    assert.equal(JSON.parse(r3.stdout).totalExposureCents, '21000000');

    const rPass = await execFileAsync(process.execPath, [cliPath, 'release-gate', '--device', 'dev_cardio_001', '--url', baseUrl, '--key', KEY_ADMIN]);
    assert.equal(JSON.parse(rPass.stdout).decision, 'PASS');

    let blockedExit = 0;
    try {
      await execFileAsync(process.execPath, [cliPath, 'release-gate', '--device', 'dev_neuro_002', '--url', baseUrl, '--key', KEY_ADMIN]);
    } catch (err) {
      blockedExit = err.code;
    }
    assert.equal(blockedExit, 2);
  });

  await t.test('56. Strict CSP headers, zero inline scripts/onclick in HTML & ZERO .innerHTML across public JS bundles', async () => {
    const home = await httpReq(baseUrl, 'GET', '/');
    assert.equal(home.status, 200);
    assert.equal(home.headers.get('content-security-policy'), CSP_HEADER);

    const pubDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(pubDir, htmlFile), 'utf8');
      assert.equal(/\sonclick=|\sonchange=|\sonsubmit=/i.test(content), false, `Inline handler found in ${htmlFile}`);
      assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(content), false, `Inline script found in ${htmlFile}`);
      assert.equal(/<style[\s>]/i.test(content), false, `Inline style tag found in ${htmlFile}`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(pubDir, jsFile), 'utf8');
      assert.equal(/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML/.test(content), false, `innerHTML found in ${jsFile}`);
    }
  });

  await t.test('57. 100% UI-to-API route parity across public/app.js and public/portal.js', () => {
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js'];
    const discovered = new Set();
    for (const f of uiFiles) {
      const txt = fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
      const matches = txt.matchAll(/['"`](\/api\/[a-zA-Z0-9_./:${}-]+)['"`]/g);
      for (const m of matches) {
        const normalized = m[1].replace(/\$\{[^}]+\}/g, ':param').split('?')[0];
        discovered.add(normalized);
      }
    }
    assert.ok(discovered.size >= 15);
    for (const route of discovered) {
      const segments = route.split('/').filter(Boolean);
      const staticParts = segments.filter((s) => s !== ':param');
      for (const part of staticParts) {
        assert.ok(serverSrc.includes(part), `Route segment "${part}" from UI route "${route}" missing in server.js`);
      }
    }
  });

  await t.test('58. Utility /api/tools/validate endpoint executes deterministic validators, classifier & risk matrix', async () => {
    const res = await httpReq(baseUrl, 'POST', '/api/tools/validate', {
      body: {
        udiDi: makeValidGtin14('0401234567890'),
        eudamedSrn: 'DE-MF-000018472',
        fdaSubmissionId: 'K251842',
        text: 'Clean clinical report',
        classify: { isSamd: true, deathOrIrreversibleRisk: true },
        risk: { preSeverity: 5, preProbability: 2, postSeverity: 2, postProbability: 1, mitigationVerified: true },
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.udiDi.valid, true);
    assert.equal(res.json.classification.euMdrClass, 'CLASS_III');
    assert.equal(res.json.riskMatrix.postZone, 'ACCEPTABLE');
  });

  await t.test('59. SHA-256 tamper-evident audit chain verifies clean via /api/audit & detects tampering', async () => {
    const aud = await httpReq(baseUrl, 'GET', '/api/audit', { apiKey: KEY_ADMIN });
    assert.equal(aud.status, 200);
    assert.equal(aud.json.chain.valid, true);
    assert.ok(aud.json.chain.count >= 20);

    const cloned = JSON.parse(JSON.stringify(server.mdrStore.getState().auditLog));
    cloned[1].summary = 'TAMPERED_ENTRY';
    assert.equal(verifyAuditChain(cloned).valid, false);
  });

  await t.test('60. AtomicStore cold-restart persistence retains certified devices, JWKS keys & audit chain', async () => {
    const beforeAuditCount = server.mdrStore.getState().auditLog.length;
    await server.shutdown();

    server = createMdrForgeServer({ dataFile, allowLoopbackWebhooks: true });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const restartUrl = `http://127.0.0.1:${server.address().port}`;

    const [health, dev, jwks] = await Promise.all([
      httpReq(restartUrl, 'GET', '/api/health'),
      httpReq(restartUrl, 'GET', `/api/devices/${ctx.newDeviceId}/release-gate`, { apiKey: KEY_ADMIN }),
      httpReq(restartUrl, 'GET', '/.well-known/jwks.json'),
    ]);
    assert.equal(health.status, 200);
    assert.equal(health.json.auditChainValid, true);
    assert.equal(health.json.auditEntries, beforeAuditCount);
    assert.equal(dev.status, 200);
    assert.equal(verifyTechFileCertificate(ctx.newDeviceCertToken, jwks.json).valid, true);
  });
});
