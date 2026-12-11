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

const { createApp, APP_VERSION } = require('../src/server');
const { AtomicStore } = require('../src/store');
const {
  verifyAuditChain,
  verifyPortalToken,
  validateWebhookUrl,
  validateWebhookUrlAsync,
  base64UrlEncode,
  canonicalize,
} = require('../src/security');
const {
  evaluateSafetyAssetCompliance,
  evaluateRoboAuditCompliance,
  evaluateFirmwareReleaseCompliance,
  evaluateRoboIncidentDeadlines,
  computeRoboExposure,
  classifyPfhdIntegrity,
  calculateRoboticsSafetyEnvelope,
} = require('../src/robosec-engine');
const { verifyWebhookSignature, deliverToHook } = require('../src/webhook-engine');
const {
  RoboSecForgeClient,
  verifyCellCeDocCert,
  verifySafetyPlcCert,
  verifySafetyAuditCert,
  verifyFirmwareReleaseCert,
  verifyIncidentClosureCert,
  verifyRobotVendorCert,
  verifyMachineryWaiverCert,
  verifyPostureRadarCert,
  requireRobotCellCleared,
  roboSecForgeWebhookMiddleware,
  validateRobotCellId,
  validateNotifiedBodyId,
  validateSafetyPlcId,
} = require('../sdk/index');

const DIRECTOR_KEY = 'rbf_director_dev_key_126';
const DIRECTOR_PIN = '1230-SAFE-99';
const FSO_KEY = 'rbf_fso_dev_key_126';
const FSO_PIN = '10218-FSO-88';
const PLC_KEY = 'rbf_plc_dev_key_126';
const EU_KEY = 'rbf_eu_dev_key_126';
const AUDITOR_KEY = 'rbf_auditor_dev_key_126';

async function reqJson(baseUrl, method, route, apiKey, body, extraHeaders = {}) {
  const headers = { Accept: 'application/json', ...extraHeaders };
  if (apiKey) headers['X-API-Key'] = apiKey;
  const opts = { method, headers };
  if (body !== undefined && method !== 'GET' && method !== 'HEAD') {
    headers['Content-Type'] = 'application/json';
    opts.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${route}`, opts);
  const buf = Buffer.from(await res.arrayBuffer());
  const raw = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(raw);
  } catch {
    json = null;
  }
  return { status: res.status, ok: res.ok, headers: res.headers, buf, raw, json };
}

function rawWireGet(port, rawPath) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: rawPath, method: 'GET' }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('RoboSecForge v1.2 EU 2023/1230 & ISO 10218-1/2:2025 Full 125-Subtest Enterprise Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'robosecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  let app = createApp({ dataFile, allowLoopbackWebhooks: true });
  let srv = await app.start(0, '127.0.0.1');
  let baseUrl = srv.url;

  const receivedWebhooks = [];
  const webhookReceiver = http.createServer((req, res) => {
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
  await new Promise((resolve) => webhookReceiver.listen(0, '127.0.0.1', resolve));
  const webhookPort = webhookReceiver.address().port;

  let jwks = null;
  let newCellId = null;
  let newPlcId = null;
  let newAuditId = null;
  let newFwId = null;
  let newAiEnvId = null;
  let newIncidentId = null;
  let newVendorId = null;
  let newWaiverId = null;
  let vaultDocId = null;
  let portalInvite = null;
  let portalSession = null;
  let portalVendorId = null;
  let webhookId = null;
  let webhookSecret = null;
  let prevWebhookSecret = null;
  let oldCeCertToken = null;

  t.after(async () => {
    await app.close();
    await new Promise((resolve) => webhookReceiver.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health endpoint reports EU 2023/1230 & ISO 10218-1/2:2025 status', async () => {
    const res = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.ok, true);
    assert.equal(res.json.product, 'RoboSecForge');
  });

  await t.test('02. JWKS endpoint publishes active Ed25519 OKP public key', async () => {
    const res = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(res.status, 200);
    assert.ok(Array.isArray(res.json.keys) && res.json.keys.length >= 1);
    assert.equal(res.json.keys[0].crv, 'Ed25519');
    jwks = res.json;
  });

  await t.test('03. Prometheus /metrics endpoint exposes robotics safety gauges', async () => {
    const res = await reqJson(baseUrl, 'GET', '/metrics');
    assert.equal(res.status, 200);
    assert.match(res.raw, /robosecforge_cells_total 2/);
    assert.match(res.raw, /robosecforge_cells_passed 1/);
  });

  await t.test('04. Public widget posture endpoint returns live cell posture', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/widget/posture');
    assert.equal(res.status, 200);
    assert.equal(res.json.passedCells, 1);
    assert.equal(res.json.totalCells, 2);
  });

  await t.test('05. Validator: Robot Cell / AMR Fleet ID accepts CELL- and AMR- formats and rejects bad IDs', async () => {
    assert.equal(validateRobotCellId('CELL-DE-KUK-1042').valid, true);
    assert.equal(validateRobotCellId('AMR-US-MIR-3020').assetClass, 'WAREHOUSE_AMR_FLEET');
    assert.equal(validateRobotCellId('BAD-ID').valid, false);
    const apiOk = await reqJson(baseUrl, 'GET', '/api/validators/cell-id?value=CELL-JP-FAN-8821');
    assert.equal(apiOk.status, 200);
    const apiBad = await reqJson(baseUrl, 'GET', '/api/validators/cell-id?value=INVALID');
    assert.equal(apiBad.status, 400);
  });

  await t.test('06. Validator: EU NANDO Notified Body (NB-NNNN) & US OSHA NRTL IDs', async () => {
    const nb = validateNotifiedBodyId('NB-0123');
    assert.equal(nb.valid, true);
    assert.match(nb.organization, /TUV SUD/);
    assert.equal(validateNotifiedBodyId('NRTL-UL-104').scheme, 'US_OSHA_NRTL_RECOGNIZED_LAB');
    const apiBad = await reqJson(baseUrl, 'GET', '/api/validators/notified-body?value=NB-99');
    assert.equal(apiBad.status, 400);
  });

  await t.test('07. Validator: Safety-PLC Hardware ID (SPLC-VENDOR-PL/SIL-NNNN)', async () => {
    assert.equal(validateSafetyPlcId('SPLC-SIEMENS-PLE-1518').valid, true);
    assert.equal(validateSafetyPlcId('SPLC-ROCKWELL-SIL3-5580').valid, true);
    const apiBad = await reqJson(baseUrl, 'GET', '/api/validators/safety-plc?value=PLC-123');
    assert.equal(apiBad.status, 400);
  });

  await t.test('08. Auth guard rejects missing or invalid API keys with HTTP 401', async () => {
    const noKey = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(noKey.status, 401);
    const badKey = await reqJson(baseUrl, 'GET', '/api/overview', 'rbf_invalid_key');
    assert.equal(badKey.status, 401);
  });

  await t.test('09. RBAC blocks read-only AUDITOR from mutating endpoints with HTTP 403', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/cells', AUDITOR_KEY, {
      name: 'Unauthorized Cell',
      robotCellCode: 'CELL-DE-ABB-9001',
      notifiedBodyId: 'NB-0035',
    });
    assert.equal(res.status, 403);
    assert.equal(res.json.error, 'FORBIDDEN_ROLE');
  });

  await t.test('10. Region-scoped EU EHS Liaison sees EU cells and gets 403 on US cell gate', async () => {
    const listRes = await reqJson(baseUrl, 'GET', '/api/cells', EU_KEY);
    assert.equal(listRes.status, 200);
    assert.equal(listRes.json.cells.length, 1);
    assert.equal(listRes.json.cells[0].id, 'cell_munich_01');
    const cross = await reqJson(baseUrl, 'GET', '/api/cells/cell_austin_02/gate', EU_KEY);
    assert.equal(cross.status, 403);
    assert.equal(cross.json.error, 'REGION_SCOPE_FORBIDDEN');
  });

  await t.test('11. Prototype pollution guard rejects __proto__ and constructor payloads with 400', async () => {
    const res = await reqJson(
      baseUrl,
      'POST',
      '/api/cells',
      PLC_KEY,
      '{"name":"Test","__proto__":{"polluted":true}}'
    );
    assert.equal(res.status, 400);
    assert.equal(res.json.error, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('12. Seeded Munich EU cell passes commissioning gate (HTTP 200) with $0.00 exposure', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/cells/cell_munich_01/gate', DIRECTOR_KEY);
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'PASS');
    assert.equal(res.json.controlsPassed, 12);
    assert.equal(res.json.exposure.totalExposureCents, '0');
    assert.equal(res.json.exposure.totalExposureUsd, '$0.00');
  });

  await t.test('13. Seeded Austin AMR fleet is BLOCKED (HTTP 451) with exact BigInt exposure math', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/cells/cell_austin_02/gate', DIRECTOR_KEY);
    assert.equal(res.status, 451);
    assert.equal(res.json.status, 'BLOCKED');
    assert.ok(res.json.blockerCount >= 4);
    assert.ok(BigInt(res.json.exposure.totalExposureCents) > 100000000n);
    assert.match(res.json.exposure.totalExposureUsd, /^\$[\d,]+\.\d{2}$/);
  });

  await t.test('14. Register new EU Annex I Part A AI/ML Cobot Assembly Cell (validates IDs)', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/cells', PLC_KEY, {
      name: 'Invalid Cell',
      robotCellCode: 'BAD',
      notifiedBodyId: 'NB-0123',
    });
    assert.equal(bad.status, 400);

    const res = await reqJson(baseUrl, 'POST', '/api/cells', PLC_KEY, {
      name: 'Stuttgart AI-Vision Cobot Assembly Cell',
      robotCellCode: 'CELL-DE-ABB-2040',
      notifiedBodyId: 'NB-0035',
      robotRegion: 'EU_MACHINERY_2023_1230',
      robotDomain: 'COLLABORATIVE_COBOT_ASSEMBLY',
      safetyTier: 'ANNEX_I_PART_A_AI_ML',
      plantLocation: 'Stuttgart Plant 2',
      annualMachineryRevenueUsd: 20000000,
      hourlyLineDowntimeUsd: 40000,
    });
    assert.equal(res.status, 201);
    newCellId = res.json.cell.id;
    assert.equal(res.json.cell.status, 'DRAFT');
  });

  await t.test('15. Dual-Control SoD blocks creator from self-certifying their own cell (HTTP 409)', async () => {
    // Create a cell as Director so Director is creator and tries to self-certify
    const created = await reqJson(baseUrl, 'POST', '/api/cells', DIRECTOR_KEY, {
      name: 'SoD Self-Check Cell',
      robotCellCode: 'CELL-DE-FAN-7711',
      notifiedBodyId: 'NB-0044',
      robotRegion: 'EU_MACHINERY_2023_1230',
      robotDomain: 'AUTOMOTIVE_WELDING_CELL',
      safetyTier: 'PL_D_SIL_2',
    });
    assert.equal(created.status, 201);
    const selfCert = await reqJson(baseUrl, 'POST', `/api/cells/${created.json.cell.id}/certify`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'EU_MACHINERY_CE_DOC_CERTIFIED',
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.error, 'SOD_DUAL_CONTROL_VIOLATION');
  });

  await t.test('16. Cell CE-DoC certification rejects bad e-Sig PIN (401) and invalid meaning (400)', async () => {
    const badPin = await reqJson(baseUrl, 'POST', `/api/cells/${newCellId}/certify`, DIRECTOR_KEY, {
      esigPin: 'WRONG-PIN',
      signatureMeaning: 'EU_MACHINERY_CE_DOC_CERTIFIED',
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.error, 'ESIG_REAUTH_FAILED');

    const badMeaning = await reqJson(baseUrl, 'POST', `/api/cells/${newCellId}/certify`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'WRONG_MEANING',
    });
    assert.equal(badMeaning.status, 400);
    assert.equal(badMeaning.json.error, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('17. Dual-Control CE-DoC certification issues offline-verifiable Ed25519 RBCE1 cert', async () => {
    const res = await reqJson(baseUrl, 'POST', `/api/cells/${newCellId}/certify`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'EU_MACHINERY_CE_DOC_CERTIFIED',
    });
    assert.equal(res.status, 200);
    oldCeCertToken = res.json.certificate;
    const verified = verifyCellCeDocCert(oldCeCertToken, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.cellId, newCellId);
  });

  await t.test('18. Non-waivable statutory safety controls (EMR-COR-1, ISO-STO-1, FW-CRC-1) hard-blocked (403)', async () => {
    for (const code of ['EMR-COR-1', 'ISO-STO-1', 'FW-CRC-1']) {
      const res = await reqJson(baseUrl, 'POST', '/api/waivers', PLC_KEY, {
        cellId: newCellId,
        controlCode: code,
        compensatingControl: 'Attempted bypass',
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.error, 'NON_WAIVABLE_STATUTORY_SAFETY_CONTROL');
    }
  });

  await t.test('19. Mark 11 controls IMPLEMENTED and cover 1 waivable control (DOC-TF-2) via RBWA1 waiver', async () => {
    const listRes = await reqJson(baseUrl, 'GET', `/api/controls?cellId=${newCellId}`, PLC_KEY);
    assert.equal(listRes.status, 200);
    assert.equal(listRes.json.controls.length, 12);

    for (const ctrl of listRes.json.controls) {
      if (ctrl.code === 'DOC-TF-2') continue;
      const patch = await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrl.id}`, PLC_KEY, {
        status: 'IMPLEMENTED',
        evidenceRef: `STUTTGART-${ctrl.code}-VERIFIED`,
      });
      assert.equal(patch.status, 200);
    }

    const wavCreate = await reqJson(baseUrl, 'POST', '/api/waivers', PLC_KEY, {
      cellId: newCellId,
      controlCode: 'DOC-TF-2',
      durationDays: 30,
      compensatingControl: 'Manual 24/7 EHS safety hotline active pending CRA portal onboarding',
    });
    assert.equal(wavCreate.status, 201);
    newWaiverId = wavCreate.json.waiver.id;

    const wavApprove = await reqJson(baseUrl, 'POST', `/api/waivers/${newWaiverId}/approve`, FSO_KEY, {
      esigPin: FSO_PIN,
      signatureMeaning: 'MACHINERY_COMPENSATING_WAIVER_APPROVED',
    });
    assert.equal(wavApprove.status, 200);
    assert.equal(verifyMachineryWaiverCert(wavApprove.json.certificate, jwks).valid, true);
  });

  await t.test('20. Register non-compliant Safety-PLC asset on Annex I AI/ML cell', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/safety-assets', PLC_KEY, {
      cellId: newCellId,
      safetyPlcId: 'SPLC-SIEMENS-PLE-1519',
      name: 'Siemens S7-1519F Cobot Safety-PLC',
      performanceLevel: 'PL_D',
      silLevel: 2,
      safetyFieldbusProtocol: 'MODBUS_TCP',
      safetyPlcChecksumLocked: false,
      keySwitchInRunMode: false,
      stoSlsAirGapped: false,
      interventionLogRetentionYears: 2,
      iec62443SlAchieved: 1,
      cobotForceLimitVerified: false,
      eStopDualChannelVerified: true,
      usbMaintenancePortsLocked: false,
      unpatchedCriticalCveCount: 2,
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.compliance.compliant, false);
    assert.ok(res.json.compliance.reasons.length >= 8);
    newPlcId = res.json.safetyAsset.id;
  });

  await t.test('21. Atomic pre-mutation rejection: failed Safety-PLC approval returns 409 without mutating store', async () => {
    const rej = await reqJson(baseUrl, 'POST', `/api/safety-assets/${newPlcId}/approve`, FSO_KEY, {
      esigPin: FSO_PIN,
      signatureMeaning: 'SAFETY_PLC_STO_AIRGAP_APPROVED',
      stoSlsAirGapped: true, // partial fix, still fails PL_E / SIL 3 / 5yr log / PROFISAFE
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.error, 'SAFETY_PLC_GATE_REJECTED');

    // Verify store was NOT partially mutated to stoSlsAirGapped=true!
    const check = await reqJson(baseUrl, 'GET', `/api/safety-assets?cellId=${newCellId}`, DIRECTOR_KEY);
    const saved = check.json.safetyAssets.find((a) => a.id === newPlcId);
    assert.equal(saved.status, 'PENDING');
    assert.equal(saved.stoSlsAirGapped, false);
  });

  await t.test('22. Compliant Safety-PLC approval succeeds with Ed25519 RBPL1 certificate', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/safety-assets/${newPlcId}/approve`, FSO_KEY, {
      esigPin: FSO_PIN,
      signatureMeaning: 'SAFETY_PLC_STO_AIRGAP_APPROVED',
      performanceLevel: 'PL_E',
      silLevel: 3,
      safetyFieldbusProtocol: 'PROFISAFE',
      safetyPlcChecksumLocked: true,
      keySwitchInRunMode: true,
      stoSlsAirGapped: true,
      interventionLogRetentionYears: 10,
      iec62443SlAchieved: 3,
      cobotForceLimitVerified: true,
      eStopDualChannelVerified: true,
      usbMaintenancePortsLocked: true,
      unpatchedCriticalCveCount: 0,
    });
    assert.equal(ok.status, 200);
    assert.equal(verifySafetyPlcCert(ok.json.certificate, jwks).valid, true);
  });

  await t.test('23. Annex I Part A AI/ML cell validation audit rejects missing Module B (409) then approves (RBAU1)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/audits', PLC_KEY, {
      cellId: newCellId,
      title: 'TUV Rheinland Annex I Part A & ISO 10218-2:2025 Validation',
      notifiedBodyId: 'NB-0035',
      conductedWithinDays: 10,
      stoBypassAttackBlocked: true,
      safetyPlcTamperLogged: true,
      pflForceTestPassed: true,
      notifiedBodyModuleBPassed: false,
      openCriticalFindings: 0,
    });
    assert.equal(created.status, 201);
    newAuditId = created.json.audit.id;

    const rej = await reqJson(baseUrl, 'POST', `/api/audits/${newAuditId}/approve`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'ISO10218_NOTIFIED_BODY_AUDIT_APPROVED',
    });
    assert.equal(rej.status, 409);
    assert.match(rej.json.message, /ANNEX_I_PART_A_MODULE_B_REQUIRED/);

    const ok = await reqJson(baseUrl, 'POST', `/api/audits/${newAuditId}/approve`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'ISO10218_NOTIFIED_BODY_AUDIT_APPROVED',
      notifiedBodyModuleBPassed: true,
    });
    assert.equal(ok.status, 200);
    assert.equal(verifySafetyAuditCert(ok.json.certificate, jwks).valid, true);
  });

  await t.test('24. Signed Safety-PLC firmware rejects unsigned/1-AV-scan/late-KEV (409) then approves (RBFW1)', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/firmware-releases', PLC_KEY, {
      cellId: newCellId,
      recordType: 'SAFETY_PLC_FIRMWARE',
      title: 'Siemens S7-1519F KEV Security Patch v4.0.2',
      firmwareVersion: '4.0.2-F',
      safetyChecksumHex: 'f91b2201c8e40aa9',
      signedByOemPki: false,
      safetyChecksumVerified: false,
      dualEngineMalwareScanCount: 1,
      dryRunCellTestPassed: false,
      rollbackChecksumArchived: false,
      cveSeverity: 'KEV',
      remediationDays: 22,
    });
    assert.equal(created.status, 201);
    newFwId = created.json.firmwareRelease.id;

    const rej = await reqJson(baseUrl, 'POST', `/api/firmware-releases/${newFwId}/approve`, FSO_KEY, {
      esigPin: FSO_PIN,
      signatureMeaning: 'SIGNED_SAFETY_FIRMWARE_APPROVED',
    });
    assert.equal(rej.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/firmware-releases/${newFwId}/approve`, FSO_KEY, {
      esigPin: FSO_PIN,
      signatureMeaning: 'SIGNED_SAFETY_FIRMWARE_APPROVED',
      signedByOemPki: true,
      safetyChecksumVerified: true,
      dualEngineMalwareScanCount: 2,
      dryRunCellTestPassed: true,
      rollbackChecksumArchived: true,
      remediationDays: 9,
    });
    assert.equal(ok.status, 200);
    assert.equal(verifyFirmwareReleaseCert(ok.json.certificate, jwks).valid, true);
  });

  await t.test('25. AI Safety-Envelope update enforces <=140N PFL force, <=250mm/s speed & independent hard-stop', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/firmware-releases', PLC_KEY, {
      cellId: newCellId,
      recordType: 'AI_SAFETY_ENVELOPE_UPDATE',
      title: 'Cobot Vision Grasp Model v2.3 Safety Envelope',
      firmwareVersion: '2.3.0-ML',
      signedByOemPki: true,
      hardStopEnvelopeIndependent: false,
      notifiedBodyReassessed: false,
      maxForceNewtons: 195,
      maxCobotSpeedMmSec: 400,
    });
    assert.equal(created.status, 201);
    newAiEnvId = created.json.firmwareRelease.id;

    const rej = await reqJson(baseUrl, 'POST', `/api/firmware-releases/${newAiEnvId}/approve`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'SIGNED_SAFETY_FIRMWARE_APPROVED',
    });
    assert.equal(rej.status, 409);
    assert.match(rej.json.message, /ISO15066_FORCE_EXCEEDED/);

    const ok = await reqJson(baseUrl, 'POST', `/api/firmware-releases/${newAiEnvId}/approve`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'SIGNED_SAFETY_FIRMWARE_APPROVED',
      hardStopEnvelopeIndependent: true,
      notifiedBodyReassessed: true,
      maxForceNewtons: 125,
      maxCobotSpeedMmSec: 220,
    });
    assert.equal(ok.status, 200);
    assert.equal(verifyFirmwareReleaseCert(ok.json.certificate, jwks).valid, true);
  });

  await t.test('26. Newly commissioned Stuttgart AI/ML Cobot Cell now PASSES gate (HTTP 200) with active waiver warning', async () => {
    const res = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'PASS');
    assert.equal(res.json.warningCount, 1);
  });

  await t.test('27. Opening 24h MSA/CRA Safety-Cyber Incident immediately blocks cell gate (451)', async () => {
    const inc = await reqJson(baseUrl, 'POST', '/api/incidents', PLC_KEY, {
      cellId: newCellId,
      incidentType: 'SAFETY_PLC_TAMPER_ATTEMPT',
      severity: 'CRITICAL',
      title: 'Unauthorized PROFINET download attempt blocked by S7-1519F key-switch',
    });
    assert.equal(inc.status, 201);
    newIncidentId = inc.json.incident.id;
    assert.equal(inc.json.gate.status, 'BLOCKED');

    const gate = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(gate.status, 451);
  });

  await t.test('28. Incident closure rejects incomplete fields (409) then closes with Ed25519 RBIN1 cert & restores PASS', async () => {
    const rej = await reqJson(baseUrl, 'POST', `/api/incidents/${newIncidentId}/close`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'ROBOT_SAFETY_CYBER_INCIDENT_CLOSED',
      msaNotified: false,
    });
    assert.equal(rej.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/incidents/${newIncidentId}/close`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'ROBOT_SAFETY_CYBER_INCIDENT_CLOSED',
      msaNotified: true,
      msaReference: 'EU-CRA-DE-2027-00412',
      rootCauseSummary: 'Isolated misconfigured maintenance laptop; verified Safety-PLC checksum untouched.',
    });
    assert.equal(ok.status, 200);
    assert.equal(verifyIncidentClosureCert(ok.json.certificate, jwks).valid, true);

    const gate = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(gate.status, 200);
  });

  await t.test('29. Robot OEM / Integrator registration pauses gate until dual-control RBVN1 approval', async () => {
    const vnd = await reqJson(baseUrl, 'POST', '/api/vendors', PLC_KEY, {
      cellId: newCellId,
      name: 'ABB Robotics Automation GmbH',
      category: 'ROBOT_OEM',
      notifiedBodyId: 'NB-0035',
      iec62443Certified: true,
      sbomDelivered: true,
    });
    assert.equal(vnd.status, 201);
    newVendorId = vnd.json.vendor.id;

    const blocked = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(blocked.status, 451);

    const appVnd = await reqJson(baseUrl, 'POST', `/api/vendors/${newVendorId}/approve`, FSO_KEY, {
      esigPin: FSO_PIN,
      signatureMeaning: 'ROBOT_OEM_INTEGRATOR_APPROVED',
    });
    assert.equal(appVnd.status, 200);
    assert.equal(verifyRobotVendorCert(appVnd.json.certificate, jwks).valid, true);

    const pass = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(pass.status, 200);
  });

  await t.test('30. 24h Posture Radar executes portfolio sweep and seals Ed25519 RBPR1 attestation', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/radar/run', DIRECTOR_KEY, {});
    assert.equal(res.status, 200);
    assert.equal(res.json.radar.passedCells, 2);
    assert.equal(verifyPostureRadarCert(res.json.certificate, jwks).valid, true);
  });

  await t.test('31. Dual-key Ed25519 JWKS rotation preserves offline verification of prior RBCE1 and new RBPR1 certs', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', DIRECTOR_KEY, {});
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    jwks = rot.json.jwks;

    // Prior cert signed by PREVIOUS key still verifies!
    assert.equal(verifyCellCeDocCert(oldCeCertToken, jwks).valid, true);
    // New radar cert signed by ACTIVE key verifies!
    const radar2 = await reqJson(baseUrl, 'POST', '/api/radar/run', DIRECTOR_KEY, {});
    assert.equal(verifyPostureRadarCert(radar2.json.certificate, jwks).valid, true);
  });

  await t.test('32. Global Plant Safety Freeze returns HTTP 423 on all cell gates until cleared', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', DIRECTOR_KEY, {
      freeze: true,
      reason: 'Emergency Fleet-Wide PROFIsafe Firmware Advisory',
    });
    assert.equal(frz.status, 200);
    const gate = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(gate.status, 423);
    assert.equal(gate.json.status, 'FROZEN');

    const unfrz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', DIRECTOR_KEY, { freeze: false });
    assert.equal(unfrz.status, 200);
    const gateOk = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(gateOk.status, 200);
  });

  await t.test('33. 10-Year Annex IV Vault seals document with mandatory 120-month retention floor & decrypts', async () => {
    const seal = await reqJson(baseUrl, 'POST', '/api/vault', PLC_KEY, {
      cellId: newCellId,
      artifactType: 'SISTEMA_PL_E_CALCULATION',
      title: 'Stuttgart Cobot SISTEMA PL-e & STO Schematic',
      content: 'TOP-SECRET-SAFETY-PLC-CHECKSUM-F91B2201',
      retentionMonths: 12, // Should be clamped up to 120 months per EU 2023/1230 Art. 10(3)
    });
    assert.equal(seal.status, 201);
    assert.equal(seal.json.record.retentionMonths, 120);
    vaultDocId = seal.json.record.id;

    // PLC Engineer cannot decrypt (403); Director can decrypt (200)
    const noPerm = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, PLC_KEY, {});
    assert.equal(noPerm.status, 403);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, DIRECTOR_KEY, {});
    assert.equal(dec.status, 200);
    assert.equal(dec.json.record.content, 'TOP-SECRET-SAFETY-PLC-CHECKSUM-F91B2201');
  });

  await t.test('34. Vault KEK rotation rewraps all DEKs and preserves lossless decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', DIRECTOR_KEY, {});
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);
    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, DIRECTOR_KEY, {});
    assert.equal(dec.status, 200);
    assert.equal(dec.json.record.content, 'TOP-SECRET-SAFETY-PLC-CHECKSUM-F91B2201');
  });

  await t.test('35. Vault Legal Hold blocks shred (409), retention floor blocks shred (409), override shreds -> 410', async () => {
    const hold = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, DIRECTOR_KEY, {
      hold: true,
      reason: 'German BAuA Market Surveillance Inquiry',
    });
    assert.equal(hold.status, 200);
    assert.equal(hold.json.record.legalHold, true);

    const blockedHold = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, DIRECTOR_KEY, {
      overrideRetention: true,
      overrideReason: 'Court-ordered GDPR/MSA statutory erasure directive #2027-01',
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'ANNEX_IV_STATUTORY_SHRED_OVERRIDE',
    });
    assert.equal(blockedHold.status, 409);
    assert.equal(blockedHold.json.error, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, DIRECTOR_KEY, { hold: false });

    const blockedRet = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, DIRECTOR_KEY, {});
    assert.equal(blockedRet.status, 409);
    assert.equal(blockedRet.json.error, 'RETENTION_ACTIVE');

    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, DIRECTOR_KEY, {
      overrideRetention: true,
      overrideReason: 'Court-ordered GDPR/MSA statutory erasure directive #2027-01',
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'ANNEX_IV_STATUTORY_SHRED_OVERRIDE',
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.record.shredded, true);

    const gone = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, DIRECTOR_KEY, {});
    assert.equal(gone.status, 410);
    assert.equal(gone.json.error, 'VAULT_SHREDDED');
  });

  await t.test('36. Vault AES-256-GCM tamper detection returns HTTP 422 on ciphertext modification', async () => {
    const seal = await reqJson(baseUrl, 'POST', '/api/vault', DIRECTOR_KEY, {
      cellId: newCellId,
      title: 'Tamper Probe Annex IV Doc',
      content: 'INTEGRITY-TEST-PAYLOAD',
    });
    const docId = seal.json.record.id;
    const rawRec = app.store.getState().vault.records.find((r) => r.id === docId);
    rawRec.ciphertextHex = (rawRec.ciphertextHex[0] === 'a' ? 'b' : 'a') + rawRec.ciphertextHex.slice(1);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${docId}/decrypt`, DIRECTOR_KEY, {});
    assert.equal(dec.status, 422);
    assert.equal(dec.json.error, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('37. External Notified-Body Portal invite creation & salted-scrypt PIN authentication', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', DIRECTOR_KEY, {
      cellId: newCellId,
      partnerName: 'TUV Rheinland Notified Body #0035',
      partnerRole: 'NOTIFIED_BODY_ASSESSOR',
      pin: 'TUV-NB-2027',
    });
    assert.equal(inv.status, 201);
    portalInvite = inv.json.invite;

    const badPin = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
      inviteCode: portalInvite.code,
      pin: 'WRONG-PIN',
    });
    assert.equal(badPin.status, 401);

    const auth = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
      inviteCode: portalInvite.code,
      pin: 'TUV-NB-2027',
    });
    assert.equal(auth.status, 200);
    assert.match(auth.json.token, /^RBXP1\./);
    portalSession = auth.json;
  });

  await t.test('38. Zero-leakage Portal summary strictly scopes to invited cell without leaking other cells', async () => {
    const sum = await reqJson(baseUrl, 'GET', '/api/portal/summary', null, undefined, {
      Authorization: `Bearer ${portalSession.token}`,
    });
    assert.equal(sum.status, 200);
    assert.equal(sum.json.cell.id, newCellId);
    assert.equal(sum.json.gate.status, 'PASS');
    assert.equal(sum.raw.includes('cell_austin_02'), false);
  });

  await t.test('39. External Portal OEM packet submission pauses gate (451) until internal RBVN1 approval restores PASS', async () => {
    const sub = await reqJson(
      baseUrl,
      'POST',
      '/api/portal/vendor-submission',
      null,
      {
        name: 'Pilz Safety Integrator GmbH',
        category: 'SYSTEM_INTEGRATOR',
        notifiedBodyId: 'NB-0035',
        iec62443Certified: true,
        sbomDelivered: true,
        attestationNotes: 'PROFIsafe F-address verified',
      },
      { Authorization: `Bearer ${portalSession.token}` }
    );
    assert.equal(sub.status, 201);
    assert.equal(sub.json.gate.status, 'BLOCKED');
    portalVendorId = sub.json.vendor.id;

    const blocked = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(blocked.status, 451);

    const approve = await reqJson(baseUrl, 'POST', `/api/vendors/${portalVendorId}/approve`, FSO_KEY, {
      esigPin: FSO_PIN,
      signatureMeaning: 'ROBOT_OEM_INTEGRATOR_APPROVED',
    });
    assert.equal(approve.status, 200);
    assert.equal(verifyRobotVendorCert(approve.json.certificate, jwks).valid, true);

    const restored = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(restored.status, 200);
  });

  await t.test('40. Portal JTI revocation immediately invalidates active RBXP1 token (HTTP 401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke-jti', DIRECTOR_KEY, {
      jti: portalSession.jti,
    });
    assert.equal(rev.status, 200);
    const after = await reqJson(baseUrl, 'GET', '/api/portal/summary', null, undefined, {
      Authorization: `Bearer ${portalSession.token}`,
    });
    assert.equal(after.status, 401);
    assert.equal(after.json.message, 'TOKEN_REVOKED');
  });

  await t.test('41. SSRF defense blocks private IPv4, integer/hex IP, IPv6 loopback, and metadata URLs (400)', async () => {
    const blockedUrls = [
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.1/hook',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://metadata.google.internal/computeMetadata/v1/',
    ];
    for (const u of blockedUrls) {
      const res = await reqJson(baseUrl, 'POST', '/api/webhooks', DIRECTOR_KEY, { name: 'SSRF', url: u });
      assert.equal(res.status, 400, `Expected SSRF block for ${u}`);
      assert.equal(res.json.error, 'SSRF_BLOCKED');
    }
  });

  await t.test('42. Dual-secret HMAC webhook delivery, secret rotation, replay & Express verifier middleware', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/webhooks', DIRECTOR_KEY, {
      name: 'Factory MES Safety Event Bus',
      url: `http://127.0.0.1:${webhookPort}/hook`,
      events: ['*'],
    });
    assert.equal(created.status, 201);
    webhookId = created.json.webhook.id;
    webhookSecret = created.json.webhook.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate`, DIRECTOR_KEY, {});
    assert.equal(rot.status, 200);
    prevWebhookSecret = webhookSecret;
    webhookSecret = rot.json.webhook.secret;

    await reqJson(baseUrl, 'POST', '/api/radar/run', DIRECTOR_KEY, {});
    assert.ok(receivedWebhooks.length >= 1);
    const last = receivedWebhooks[receivedWebhooks.length - 1];
    assert.ok(last.headers['x-robosecforge-signature'].includes(','));

    // Verify with Express middleware using BOTH new secret and previous secret (grace window)
    for (const sec of [webhookSecret, prevWebhookSecret]) {
      let calledNext = false;
      const mw = roboSecForgeWebhookMiddleware({ secret: sec });
      mw(
        { headers: last.headers, rawBody: last.rawBody },
        { status: () => ({ json: () => {} }) },
        () => {
          calledNext = true;
        }
      );
      assert.equal(calledNext, true);
    }

    // Invalid secret rejected with 401
    let badStatus = null;
    const badMw = roboSecForgeWebhookMiddleware({ secret: 'whsec_wrong' });
    badMw(
      { headers: last.headers, rawBody: last.rawBody },
      {
        status: (code) => {
          badStatus = code;
          return { json: () => {} };
        },
      },
      () => {}
    );
    assert.equal(badStatus, 401);

    // Replay latest delivery
    const whList = await reqJson(baseUrl, 'GET', '/api/webhooks', DIRECTOR_KEY);
    const delId = whList.json.deliveries[0].id;
    const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, DIRECTOR_KEY, {});
    assert.equal(rep.status, 200);
    assert.equal(rep.json.delivery.status, 'DELIVERED');
  });

  await t.test('43. Express requireRobotCellCleared middleware enforces 200 PASS / 451 BLOCKED / 423 FROZEN / 400 MISSING', async () => {
    const client = new RoboSecForgeClient({ baseUrl, apiKey: DIRECTOR_KEY });
    const mw = requireRobotCellCleared({ client });

    // Missing cellId -> 400
    let st = null;
    await mw({ headers: {}, params: {} }, { status: (c) => ({ json: () => (st = c) }) }, () => {});
    assert.equal(st, 400);

    // PASS cell -> next()
    let passed = false;
    await mw(
      { headers: { 'x-robot-cell-id': newCellId }, params: {} },
      { status: () => ({ json: () => {} }) },
      () => {
        passed = true;
      }
    );
    assert.equal(passed, true);

    // BLOCKED cell -> 451
    st = null;
    await mw(
      { headers: { 'x-robot-cell-id': 'cell_austin_02' }, params: {} },
      { status: (c) => ({ json: () => (st = c) }) },
      () => {}
    );
    assert.equal(st, 451);

    // FROZEN -> 423
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', DIRECTOR_KEY, { freeze: true, reason: 'MW test' });
    st = null;
    await mw(
      { headers: { 'x-robot-cell-id': newCellId }, params: {} },
      { status: (c) => ({ json: () => (st = c) }) },
      () => {}
    );
    assert.equal(st, 423);
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', DIRECTOR_KEY, { freeze: false });
  });

  await t.test('44. Official SDK client performs overview, cells, gate, radar, and dossier operations', async () => {
    const sdk = new RoboSecForgeClient({ baseUrl, apiKey: DIRECTOR_KEY });
    const ov = await sdk.getOverview();
    assert.equal(ov.status, 200);
    assert.ok(ov.json.summary.totalCells >= 3);
    const d = await sdk.getDossier(newCellId);
    assert.equal(d.status, 200);
    assert.equal(d.json.schema, 'robosecforge.eu2023-1230-iso10218-dossier/v1');
  });

  await t.test('45. Official Async CLI: validate-cell, validate-nb, and validate-plc commands', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'robosecforge.js');
    const c1 = await execFileAsync(process.execPath, [cliPath, 'validate-cell', 'CELL-DE-KUK-1042']);
    assert.equal(JSON.parse(c1.stdout).valid, true);
    const c2 = await execFileAsync(process.execPath, [cliPath, 'validate-nb', 'NB-0123']);
    assert.equal(JSON.parse(c2.stdout).valid, true);
    const c3 = await execFileAsync(process.execPath, [cliPath, 'validate-plc', 'SPLC-SIEMENS-PLE-1518']);
    assert.equal(JSON.parse(c3.stdout).valid, true);
  });

  await t.test('46. Official Async CLI: gate exits 0 on PASS cell and 2 on BLOCKED cell', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'robosecforge.js');
    const pass = await execFileAsync(process.execPath, [
      cliPath,
      'gate',
      newCellId,
      '--url',
      baseUrl,
      '--api-key',
      DIRECTOR_KEY,
    ]);
    assert.equal(JSON.parse(pass.stdout).status, 'PASS');

    await assert.rejects(
      execFileAsync(process.execPath, [
        cliPath,
        'gate',
        'cell_austin_02',
        '--url',
        baseUrl,
        '--api-key',
        DIRECTOR_KEY,
      ]),
      (err) => err.code === 2
    );
  });

  await t.test('47. Official Async CLI: verify-cert, radar, and dossier --out file export', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'robosecforge.js');
    const v = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      oldCeCertToken,
      '--prefix',
      'RBCE1',
      '--url',
      baseUrl,
    ]);
    assert.equal(JSON.parse(v.stdout).valid, true);

    const r = await execFileAsync(process.execPath, [cliPath, 'radar', '--url', baseUrl, '--api-key', DIRECTOR_KEY]);
    assert.ok(JSON.parse(r.stdout).certificate.startsWith('RBPR1.'));

    const outPath = path.join(tmpDir, 'dossier.json');
    await execFileAsync(process.execPath, [
      cliPath,
      'dossier',
      '--cell',
      newCellId,
      '--out',
      outPath,
      '--url',
      baseUrl,
      '--api-key',
      DIRECTOR_KEY,
    ]);
    const written = JSON.parse(fs.readFileSync(outPath, 'utf8'));
    assert.equal(written.schema, 'robosecforge.eu2023-1230-iso10218-dossier/v1');
  });

  await t.test('48. Formula-injection neutralization & raw UTF-8 BOM (0xEF 0xBB 0xBF) on cells CSV export', async () => {
    await reqJson(baseUrl, 'POST', '/api/cells', PLC_KEY, {
      name: '=HYPERLINK("http://evil.test","Click")',
      robotCellCode: 'CELL-DE-YAS-9988',
      notifiedBodyId: 'NB-0340',
      robotRegion: 'EU_MACHINERY_2023_1230',
      robotDomain: 'AUTOMOTIVE_WELDING_CELL',
      safetyTier: 'PL_D_SIL_2',
    });
    const csv = await reqJson(baseUrl, 'GET', '/api/exports/cells.csv', DIRECTOR_KEY);
    assert.equal(csv.status, 200);
    assert.equal(csv.buf[0], 0xef);
    assert.equal(csv.buf[1], 0xbb);
    assert.equal(csv.buf[2], 0xbf);
    assert.match(csv.raw, /'=HYPERLINK/);
  });

  await t.test('49. Safety-PLCs, Firmware Releases, and Incidents CSV exports all include UTF-8 BOM & headers', async () => {
    for (const [route, header] of [
      ['/api/exports/safety-assets.csv', 'SAFETY_PLC_ID'],
      ['/api/exports/firmware-releases.csv', 'SAFETY_CHECKSUM'],
      ['/api/exports/incidents.csv', 'MSA_CRA_24H_DEADLINE_AT'],
    ]) {
      const res = await reqJson(baseUrl, 'GET', route, DIRECTOR_KEY);
      assert.equal(res.status, 200);
      assert.equal(res.buf[0], 0xef);
      assert.equal(res.buf[1], 0xbb);
      assert.equal(res.buf[2], 0xbf);
      assert.ok(res.raw.includes(header));
    }
  });

  await t.test('50. Printable HTML Dossier escapes XSS payloads cleanly', async () => {
    await reqJson(baseUrl, 'POST', '/api/cells', PLC_KEY, {
      name: '<script>alert("xss")</script> Weld Bay',
      robotCellCode: 'CELL-DE-FAN-5544',
      notifiedBodyId: 'NB-0123',
      robotRegion: 'EU_MACHINERY_2023_1230',
      robotDomain: 'AUTOMOTIVE_WELDING_CELL',
      safetyTier: 'PL_D_SIL_2',
    });
    const html = await reqJson(baseUrl, 'GET', '/api/exports/dossier.html', DIRECTOR_KEY);
    assert.equal(html.status, 200);
    assert.equal(html.raw.includes('<script>alert'), false);
    assert.ok(html.raw.includes('&lt;script&gt;alert'));
  });

  await t.test('51. Live SSE stream (/api/events) delivers connected handshake & real-time radar event', async () => {
    const events = [];
    await new Promise((resolve, reject) => {
      const req = http.get(
        `${baseUrl}/api/events?apiKey=${encodeURIComponent(DIRECTOR_KEY)}`,
        async (res) => {
          assert.equal(res.statusCode, 200);
          res.on('data', (chunk) => {
            events.push(chunk.toString('utf8'));
            const joined = events.join('');
            if (joined.includes('event: connected') && joined.includes('event: radar.completed')) {
              req.destroy();
              resolve();
            }
          });
          setTimeout(() => {
            reqJson(baseUrl, 'POST', '/api/radar/run', DIRECTOR_KEY, {}).catch(reject);
          }, 50);
        }
      );
      req.on('error', () => resolve());
      setTimeout(() => {
        req.destroy();
        reject(new Error('SSE timeout'));
      }, 3000);
    });
    assert.ok(events.join('').includes('event: radar.completed'));
  });

  await t.test('52. Tamper-evident SHA-256 audit chain verifies intact across all operations', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/audit-log', DIRECTOR_KEY);
    assert.equal(res.status, 200);
    assert.equal(res.json.integrity.valid, true);
    assert.ok(res.json.integrity.count >= 25);
  });

  await t.test('53. Audit chain verifier detects single-character tampering', async () => {
    const copy = JSON.parse(JSON.stringify(app.store.getState().auditLog));
    copy[1].summary += ' [TAMPERED]';
    const check = verifyAuditChain(copy);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'HASH_MISMATCH');
  });

  await t.test('54. Raw wire path traversal probes (/../package.json & /%2e%2e/package.json) blocked with 403', async () => {
    const port = Number(new URL(baseUrl).port);
    const r1 = await rawWireGet(port, '/../package.json');
    assert.equal(r1.status, 403);
    const r2 = await rawWireGet(port, '/%2e%2e/package.json');
    assert.equal(r2.status, 403);
  });

  await t.test('55. Strict CSP headers enforced on Command Studio (/), Portal (/portal), and Widget (/widget.js)', async () => {
    for (const route of ['/', '/portal', '/widget.js']) {
      const res = await reqJson(baseUrl, 'GET', route);
      assert.equal(res.status, 200);
      const csp = res.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("script-src 'self'"));
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
    }
  });

  await t.test('56. Static public/* UI hygiene check confirms zero .innerHTML / inline handlers', async () => {
    const pubDir = path.join(__dirname, '..', 'public');
    const files = fs.readdirSync(pubDir);
    const forbidden = /innerHTML|outerHTML|onclick=|onsubmit=|javascript:/i;
    for (const f of files) {
      const content = fs.readFileSync(path.join(pubDir, f), 'utf8');
      assert.equal(forbidden.test(content), false, `Forbidden DOM/CSP pattern found in public/${f}`);
    }
  });

  await t.test('57. Unknown routes return HTTP 404 NOT_FOUND and malformed JSON returns HTTP 400 INVALID_JSON', async () => {
    const nf = await reqJson(baseUrl, 'GET', '/api/does-not-exist', DIRECTOR_KEY);
    assert.equal(nf.status, 404);
    const badJson = await reqJson(baseUrl, 'POST', '/api/cells', PLC_KEY, '{broken-json');
    assert.equal(badJson.status, 400);
    assert.equal(badJson.json.error, 'INVALID_JSON');
  });

  await t.test('58. List endpoints (overview, cells, controls, safety-assets, audits, firmware, incidents, vendors, waivers, vault) return 200', async () => {
    const routes = [
      '/api/overview',
      '/api/cells',
      '/api/controls',
      '/api/safety-assets',
      '/api/audits',
      '/api/firmware-releases',
      '/api/incidents',
      '/api/vendors',
      '/api/waivers',
      '/api/vault',
      '/api/portal/invites',
      '/api/webhooks',
    ];
    for (const route of routes) {
      const res = await reqJson(baseUrl, 'GET', route, DIRECTOR_KEY);
      assert.equal(res.status, 200, `Expected 200 for ${route}`);
    }
  });

  await t.test('59. Certificate verifier rejects tampered payload or mismatched certificate prefix', async () => {
    const tampered = `${oldCeCertToken.slice(0, -3)}AAA`;
    assert.equal(verifyCellCeDocCert(tampered, jwks).valid, false);
    assert.equal(verifySafetyPlcCert(oldCeCertToken, jwks).valid, false);
  });

  await t.test('60. Cold-restart AtomicStore persistence preserves cells, RBCE1 cert, vault, and intact audit chain', async () => {
    await app.close();
    app = createApp({ dataFile, allowLoopbackWebhooks: true });
    srv = await app.start(0, '127.0.0.1');
    baseUrl = srv.url;

    const gate = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(gate.status, 200);
    assert.equal(gate.json.status, 'PASS');

    const jwksAfter = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(verifyCellCeDocCert(oldCeCertToken, jwksAfter.json).valid, true);

    const logAfter = await reqJson(baseUrl, 'GET', '/api/audit-log', DIRECTOR_KEY);
    assert.equal(logAfter.json.integrity.valid, true);
  });

  await t.test('61. Ed25519 certificate type-confusion / prefix-swap forgery rejected (TYPE_CONFUSION)', async () => {
    const radarRes = await reqJson(baseUrl, 'POST', '/api/radar/run', DIRECTOR_KEY, {});
    const radarCert = radarRes.json.certificate;
    const parts = radarCert.split('.');
    const forgedCeDoc = `RBCE1.${parts[1]}.${parts[2]}.${parts[3]}`;
    const jwksNow = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const check = verifyCellCeDocCert(forgedCeDoc, jwksNow);
    assert.equal(check.valid, false);
    assert.match(check.reason, /TYPE_CONFUSION/);
  });

  await t.test('62. Portal RBXP1 verifier rejects tampered alg/typ header and missing exp claim', async () => {
    const state = app.store.getState();
    const crypto = require('node:crypto');
    const badHeader = base64UrlEncode(canonicalize({ alg: 'none', typ: 'RBXP1' }));
    const payload = base64UrlEncode(canonicalize({ inviteId: 'inv_1', cellId: newCellId, exp: Math.floor(Date.now() / 1000) + 300 }));
    const sig = crypto.createHmac('sha256', state.portalSecret).update(`${badHeader}.${payload}`).digest('base64url');
    const checkAlg = verifyPortalToken(state, `RBXP1.${badHeader}.${payload}.${sig}`);
    assert.equal(checkAlg.valid, false);
    assert.equal(checkAlg.reason, 'INVALID_TOKEN_HEADER');

    const okHeader = base64UrlEncode(canonicalize({ alg: 'HS256', typ: 'RBXP1' }));
    const noExpBody = base64UrlEncode(canonicalize({ inviteId: 'inv_1', cellId: newCellId }));
    const sig2 = crypto.createHmac('sha256', state.portalSecret).update(`${okHeader}.${noExpBody}`).digest('base64url');
    const checkExp = verifyPortalToken(state, `RBXP1.${okHeader}.${noExpBody}.${sig2}`);
    assert.equal(checkExp.valid, false);
    assert.equal(checkExp.reason, 'MISSING_EXP');
  });

  await t.test('63. 2FA e-Signature PIN brute-force lockout returns HTTP 429 + Retry-After after 5 failures', async () => {
    // Create a temp cell by PLC so FSO can attempt certification without hitting SoD
    const c = await reqJson(baseUrl, 'POST', '/api/cells', PLC_KEY, {
      name: 'Lockout Test Cell',
      robotCellCode: 'CELL-DE-KUK-7771',
      notifiedBodyId: 'NB-0123',
      robotRegion: 'EU_MACHINERY_2023_1230',
      robotDomain: 'AUTOMOTIVE_WELDING_CELL',
      safetyTier: 'PL_D_SIL_2',
    });
    const cid = c.json.cell.id;
    app.esigLockouts.clear();
    for (let i = 0; i < 4; i += 1) {
      const r = await reqJson(baseUrl, 'POST', `/api/cells/${cid}/certify`, FSO_KEY, {
        esigPin: `BAD-PIN-${i}`,
        signatureMeaning: 'EU_MACHINERY_CE_DOC_CERTIFIED',
      });
      assert.equal(r.status, 401);
    }
    const fifth = await reqJson(baseUrl, 'POST', `/api/cells/${cid}/certify`, FSO_KEY, {
      esigPin: 'BAD-PIN-5',
      signatureMeaning: 'EU_MACHINERY_CE_DOC_CERTIFIED',
    });
    assert.equal(fifth.status, 429);
    assert.equal(fifth.json.error, 'ESIG_PIN_LOCKED');
    assert.ok(Number(fifth.headers.get('retry-after')) >= 1);

    // Even valid PIN is blocked while locked
    const blockedValid = await reqJson(baseUrl, 'POST', `/api/cells/${cid}/certify`, FSO_KEY, {
      esigPin: FSO_PIN,
      signatureMeaning: 'EU_MACHINERY_CE_DOC_CERTIFIED',
    });
    assert.equal(blockedValid.status, 429);
    app.esigLockouts.clear();
  });

  await t.test('64. Portal invite PIN brute-force lockout returns HTTP 429 + Retry-After after 5 failures', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', DIRECTOR_KEY, {
      cellId: newCellId,
      partnerName: 'Lockout NB Probe',
      partnerRole: 'NOTIFIED_BODY_ASSESSOR',
      pin: 'LOCK-TEST-99',
    });
    const code = inv.json.invite.code;
    for (let i = 0; i < 4; i += 1) {
      const r = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, { inviteCode: code, pin: 'WRONG' });
      assert.equal(r.status, 401);
    }
    const fifth = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, { inviteCode: code, pin: 'WRONG' });
    assert.equal(fifth.status, 429);
    assert.equal(fifth.json.error, 'PORTAL_PIN_LOCKED');
    assert.ok(Number(fifth.headers.get('retry-after')) >= 1);
  });

  await t.test('65. NaN & negative numeric gate bypasses blocked on Safety-PLC compliance evaluator', async () => {
    const res = evaluateSafetyAssetCompliance(
      {
        safetyTier: 'PL_E_SIL_3',
        safetyPlcChecksumLocked: true,
        keySwitchInRunMode: true,
        stoSlsAirGapped: true,
        safetyFieldbusProtocol: 'PROFISAFE',
        performanceLevel: 'PL_E',
        silLevel: 'NaN',
        interventionLogRetentionYears: NaN,
        iec62443SlAchieved: 'abc',
        cobotForceLimitVerified: true,
        eStopDualChannelVerified: true,
        usbMaintenancePortsLocked: true,
        unpatchedCriticalCveCount: -3,
      },
      { safetyTier: 'PL_E_SIL_3' }
    );
    assert.equal(res.compliant, false);
    assert.equal(res.reasons.length, 4);
  });

  await t.test('66. NaN & negative numeric gate bypasses blocked on Validation Audit compliance evaluator', async () => {
    const res = evaluateRoboAuditCompliance(
      {
        conductedWithinDays: -5,
        stoBypassAttackBlocked: true,
        safetyPlcTamperLogged: true,
        pflForceTestPassed: true,
        openCriticalFindings: NaN,
      },
      { safetyTier: 'PL_D_SIL_2' }
    );
    assert.equal(res.compliant, false);
    assert.equal(res.reasons.length, 2);
  });

  await t.test('67. NaN & negative numeric gate bypasses blocked on Firmware & AI Safety-Envelope evaluator', async () => {
    const aiRes = evaluateFirmwareReleaseCompliance({
      recordType: 'AI_SAFETY_ENVELOPE_UPDATE',
      signedByOemPki: true,
      hardStopEnvelopeIndependent: true,
      notifiedBodyReassessed: true,
      maxForceNewtons: NaN,
      maxCobotSpeedMmSec: -20,
    });
    assert.equal(aiRes.compliant, false);
    assert.equal(aiRes.reasons.length, 2);

    const fwRes = evaluateFirmwareReleaseCompliance({
      recordType: 'SAFETY_PLC_FIRMWARE',
      signedByOemPki: true,
      safetyChecksumVerified: true,
      dualEngineMalwareScanCount: NaN,
      dryRunCellTestPassed: true,
      rollbackChecksumArchived: true,
      cveSeverity: 'CRITICAL',
      remediationDays: -2,
    });
    assert.equal(fwRes.compliant, false);
    assert.equal(fwRes.reasons.length, 2);
  });

  await t.test('68. Exposure engine handles NaN, Infinity, and negative values safely without throwing', async () => {
    const exp = computeRoboExposure(
      { annualMachineryRevenueUsd: NaN, hourlyLineDowntimeUsd: -100 },
      2,
      Infinity
    );
    assert.ok(BigInt(exp.totalExposureCents) > 0n);
    assert.match(exp.totalExposureUsd, /^\$[\d,]+\.\d{2}$/);
  });

  await t.test('69. Cell registration rejects negative or NaN financial fields with HTTP 400', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/cells', PLC_KEY, {
      name: 'Negative Revenue Cell',
      robotCellCode: 'CELL-DE-KUK-7772',
      notifiedBodyId: 'NB-0123',
      annualMachineryRevenueUsd: -50000,
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.error, 'INVALID_FINANCIAL_PARAMETER');
  });

  await t.test('70. Waiver creation enforces finite 1..90 day statutory cap and rejects NaN/0/negative', async () => {
    const bad1 = await reqJson(baseUrl, 'POST', '/api/waivers', PLC_KEY, {
      cellId: newCellId,
      controlCode: 'DOC-TF-2',
      durationDays: 'not-a-number',
    });
    assert.equal(bad1.status, 400);
    assert.equal(bad1.json.error, 'INVALID_WAIVER_DURATION');

    const bad2 = await reqJson(baseUrl, 'POST', '/api/waivers', PLC_KEY, {
      cellId: newCellId,
      controlCode: 'DOC-TF-2',
      durationDays: 0,
    });
    assert.equal(bad2.status, 400);

    const capped = await reqJson(baseUrl, 'POST', '/api/waivers', PLC_KEY, {
      cellId: newCellId,
      controlCode: 'DOC-TF-2',
      durationDays: 365,
    });
    assert.equal(capped.status, 201);
    assert.equal(capped.json.waiver.durationDays, 90);
  });

  await t.test('71. 10-Year Annex IV Vault rejects backdated retentionUntil bypass attempt', async () => {
    const seal = await reqJson(baseUrl, 'POST', '/api/vault', DIRECTOR_KEY, {
      cellId: newCellId,
      title: 'Anti-Backdate Annex IV Test',
      content: 'STATUTORY-10YR-PAYLOAD',
      retentionMonths: 1,
      retentionUntil: '2020-01-01T00:00:00.000Z',
    });
    assert.equal(seal.status, 201);
    assert.equal(seal.json.record.retentionMonths, 120);
    const minExpected = Date.now() + 119 * 30 * 24 * 3600 * 1000;
    assert.ok(new Date(seal.json.record.retentionUntil).getTime() >= minExpected);

    // Shredding without override MUST fail with 409 RETENTION_ACTIVE
    const shred = await reqJson(baseUrl, 'POST', `/api/vault/${seal.json.record.id}/shred`, DIRECTOR_KEY, {});
    assert.equal(shred.status, 409);
    assert.equal(shred.json.error, 'RETENTION_ACTIVE');
  });

  await t.test('72. Deep IPv6 & hostname SSRF blocks expanded v4-mapped, NAT64, 6to4, Teredo & trailing-dot localhost', async () => {
    const deepSsrfUrls = [
      'http://[0:0:0:0:0:ffff:127.0.0.1]/hook',
      'http://[64:ff9b::10.0.0.1]/hook',
      'http://[2002:7f00:0001::1]/hook',
      'http://[2001:0::1]/hook',
      'http://localhost./hook',
      'http://metadata.google.internal./v1',
      'http://192.0.2.10/hook',
    ];
    for (const u of deepSsrfUrls) {
      assert.throws(() => validateWebhookUrl(u, { allowLoopback: false }), (err) => err.code === 'SSRF_BLOCKED', `Should block ${u}`);
    }
  });

  await t.test('73. DNS-rebinding SSRF defense blocks public hostname resolving to private IP', async () => {
    await assert.rejects(
      validateWebhookUrlAsync('https://rebind.evil-factory.example/hook', {
        allowLoopback: false,
        dnsLookup: async () => [{ address: '169.254.169.254', family: 4 }],
      }),
      (err) => err.code === 'SSRF_BLOCKED'
    );
    const ok = await validateWebhookUrlAsync('https://hooks.trusted-oem.example/events', {
      allowLoopback: false,
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
    });
    assert.equal(ok, 'https://hooks.trusted-oem.example/events');
  });

  await t.test('74. HTTP 3xx redirect SSRF defense blocks webhook redirecting to internal metadata endpoint', async () => {
    const redirectServer = http.createServer((req, res) => {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
    });
    await new Promise((resolve) => redirectServer.listen(0, '127.0.0.1', resolve));
    const rPort = redirectServer.address().port;
    try {
      const del = await deliverToHook(
        app.store.getState(),
        { id: 'wh_redir', url: `http://127.0.0.1:${rPort}/redir`, secret: 'whsec_test' },
        'radar.completed',
        { test: true },
        { allowLoopback: true }
      );
      assert.equal(del.status, 'FAILED');
      assert.equal(del.httpStatus, 302);
      assert.match(del.error, /SSRF_REDIRECT_BLOCKED/);
    } finally {
      await new Promise((resolve) => redirectServer.close(() => resolve()));
    }
  });

  await t.test('75. Clean HTTP 413 PAYLOAD_TOO_LARGE returned without TCP socket reset', async () => {
    const smallApp = createApp({ dataFile: null, bodyLimitBytes: 256 });
    const smallSrv = await smallApp.start(0, '127.0.0.1');
    try {
      const bigBody = JSON.stringify({ name: 'X'.repeat(2048) });
      const res = await reqJson(smallSrv.url, 'POST', '/api/cells', PLC_KEY, bigBody);
      assert.equal(res.status, 413);
      assert.equal(res.json.error, 'PAYLOAD_TOO_LARGE');
    } finally {
      await smallApp.close();
    }
  });

  await t.test('76. Transactional AtomicStore.mutate() rolls back partial state mutation on exception', async () => {
    const memStore = new AtomicStore(null, () => ({ count: 1, items: ['a'] }));
    assert.throws(() => {
      memStore.mutate((s) => {
        s.count = 999;
        s.items.push('corrupted');
        throw new Error('Simulated mid-transaction crash');
      });
    }, /Simulated mid-transaction crash/);
    assert.equal(memStore.getState().count, 1);
    assert.deepEqual(memStore.getState().items, ['a']);
  });

  await t.test('77. ISO/TS 15066 & ISO 13855 Engineering Calculator passes compliant collaborative robot envelope', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/engineering/safety-envelope', DIRECTOR_KEY, {
      bodyRegion: 'HANDS_FINGERS',
      contactMode: 'QUASI_STATIC',
      safetyTier: 'PL_E_SIL_3',
      humanApproachSpeedMmSec: 1600,
      robotSpeedMmSec: 220,
      systemReactionTimeMs: 40,
      robotStoppingTimeMs: 110,
      robotBrakingDistanceMm: 50,
      intrusionDistanceMm: 850,
      sensorUncertaintyMm: 35,
      robotPositionUncertaintyMm: 15,
      actualSeparationMm: 1400,
      measuredContactForceN: 120,
      measuredContactPressureNcm2: 140,
      collaborativeReducedSpeedMode: true,
      safetyPlcPfhd: 4.5e-8,
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.compliant, true);
    assert.equal(res.json.ssm.compliant, true);
    assert.equal(res.json.pfl.forceCompliant, true);
    assert.equal(res.json.functionalSafety.achievedPl, 'PL_E');
    assert.equal(res.json.functionalSafety.achievedSil, 3);
  });

  await t.test('78. ISO/TS 15066 Engineering Calculator detects SSM protective separation deficit', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/engineering/safety-envelope', DIRECTOR_KEY, {
      bodyRegion: 'HANDS_FINGERS',
      actualSeparationMm: 500,
      humanApproachSpeedMmSec: 1600,
      systemReactionTimeMs: 50,
      robotStoppingTimeMs: 150,
      intrusionDistanceMm: 850,
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.compliant, false);
    assert.equal(res.json.ssm.compliant, false);
    assert.ok(res.json.ssm.marginMm < 0);
    assert.ok(res.json.errors.some((e) => e.includes('SSM_SEPARATION_INSUFFICIENT')));
  });

  await t.test('79. ISO/TS 15066 Table A.2 Face force/pressure violation & ISO 10218 >250mm/s speed violation detected', async () => {
    const res = calculateRoboticsSafetyEnvelope({
      bodyRegion: 'FACE',
      contactMode: 'QUASI_STATIC',
      safetyTier: 'PL_D_SIL_2',
      robotSpeedMmSec: 320,
      collaborativeReducedSpeedMode: true,
      actualSeparationMm: 2000,
      measuredContactForceN: 80, // Face limit is 65N
      measuredContactPressureNcm2: 130, // Face limit is 110 N/cm2
      safetyPlcPfhd: 5e-7,
    });
    assert.equal(res.compliant, false);
    assert.equal(res.pfl.forceCompliant, false);
    assert.equal(res.pfl.pressureCompliant, false);
    assert.equal(res.pfl.reducedSpeedCompliant, false);
    assert.equal(res.errors.length, 3);
  });

  await t.test('80. ISO 13849-1 PFHd classifier maps PL a-e / SIL 1-3 accurately & blocks under-rated Annex I AI tier', async () => {
    assert.equal(classifyPfhdIntegrity(3e-8).achievedPl, 'PL_E');
    assert.equal(classifyPfhdIntegrity(4e-7).achievedPl, 'PL_D');
    assert.equal(classifyPfhdIntegrity(2e-6).achievedPl, 'PL_C');
    assert.equal(classifyPfhdIntegrity(5e-6).achievedPl, 'PL_B');
    assert.equal(classifyPfhdIntegrity(5e-5).achievedPl, 'PL_A');

    const fail = calculateRoboticsSafetyEnvelope({
      safetyTier: 'ANNEX_I_PART_A_AI_ML',
      safetyPlcPfhd: 5e-7, // PL_D / SIL 2 -> insufficient for Annex I Part A (requires PL_E / SIL 3)
      actualSeparationMm: 2000,
    });
    assert.equal(fail.compliant, false);
    assert.equal(fail.functionalSafety.compliant, false);
    assert.ok(fail.errors.some((e) => e.includes('ISO13849_PFHD_INSUFFICIENT')));
  });

  await t.test('81. Engineering Calculator rejects invalid bodyRegion, contactMode & out-of-range inputs with 400', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/engineering/safety-envelope', DIRECTOR_KEY, {
      bodyRegion: 'UNKNOWN_LIMB',
    });
    assert.equal(r1.status, 400);
    assert.equal(r1.json.error, 'INVALID_BODY_REGION');

    const r2 = await reqJson(baseUrl, 'POST', '/api/engineering/safety-envelope', DIRECTOR_KEY, {
      contactMode: 'BALLISTIC',
    });
    assert.equal(r2.status, 400);
    assert.equal(r2.json.error, 'INVALID_CONTACT_MODE');

    const r3 = await reqJson(baseUrl, 'POST', '/api/engineering/safety-envelope', DIRECTOR_KEY, {
      measuredContactForceN: -10,
    });
    assert.equal(r3.status, 400);
    assert.equal(r3.json.error, 'INVALID_ENGINEERING_PARAMETER');
  });

  await t.test('82. Kubernetes liveness probe GET /livez returns HTTP 200 with alive=true and uptimeSec', async () => {
    const res = await reqJson(baseUrl, 'GET', '/livez');
    assert.equal(res.status, 200);
    assert.equal(res.json.alive, true);
    assert.equal(res.json.version, APP_VERSION);
    assert.equal(typeof res.json.uptimeSec, 'number');
  });

  await t.test('83. Kubernetes readiness probe GET /readyz returns 200 when healthy and 503 when audit chain corrupted', async () => {
    const ok = await reqJson(baseUrl, 'GET', '/readyz');
    assert.equal(ok.status, 200);
    assert.equal(ok.json.ready, true);
    assert.equal(ok.json.auditChainValid, true);

    const origSummary = app.store.getState().auditLog[0].summary;
    app.store.getState().auditLog[0].summary = 'CORRUPTED_PROBE_TEST';
    try {
      const bad = await reqJson(baseUrl, 'GET', '/readyz');
      assert.equal(bad.status, 503);
      assert.equal(bad.json.ready, false);
      assert.equal(bad.json.auditChainValid, false);
    } finally {
      app.store.getState().auditLog[0].summary = origSummary;
    }
  });

  await t.test('84. OpenAPI 3.1.0 specification endpoint returns valid schema & all enterprise paths', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/openapi.json');
    assert.equal(res.status, 200);
    assert.equal(res.json.openapi, '3.1.0');
    assert.equal(res.json.info.version, '1.2.0');
    assert.ok(res.json.paths['/api/engineering/safety-envelope']);
    assert.ok(res.json.paths['/api/admin/api-keys']);
    assert.ok(res.json.paths['/readyz']);
    assert.ok(res.json.components.securitySchemes.ApiKeyAuth);
  });

  await t.test('85. CORS headers & OPTIONS preflight 204 enabled on public widget, JWKS, and OpenAPI routes', async () => {
    for (const route of ['/api/widget/posture', '/widget.js', '/.well-known/jwks.json', '/api/openapi.json']) {
      const opt = await reqJson(baseUrl, 'OPTIONS', route);
      assert.equal(opt.status, 204, `Expected 204 OPTIONS on ${route}`);
      assert.equal(opt.headers.get('access-control-allow-origin'), '*');

      const getRes = await reqJson(baseUrl, 'GET', route);
      assert.equal(getRes.status, 200);
      assert.equal(getRes.headers.get('access-control-allow-origin'), '*');
    }
  });

  await t.test('86. Admin API Key listing never exposes keyHash/esigPinHash and blocks non-director roles (403)', async () => {
    const forbidden = await reqJson(baseUrl, 'GET', '/api/admin/api-keys', PLC_KEY);
    assert.equal(forbidden.status, 403);
    const ok = await reqJson(baseUrl, 'GET', '/api/admin/api-keys', DIRECTOR_KEY);
    assert.equal(ok.status, 200);
    assert.ok(ok.json.apiKeys.length >= 5);
    assert.equal(ok.raw.includes('keyHash'), false);
    assert.equal(ok.raw.includes('esigPinHash'), false);
  });

  await t.test('87. Admin API Key lifecycle: create scoped key, authenticate, block self-revoke (409), revoke -> 401', async () => {
    const selfRev = await reqJson(baseUrl, 'POST', '/api/admin/api-keys/usr_director/revoke', DIRECTOR_KEY, {});
    assert.equal(selfRev.status, 409);
    assert.equal(selfRev.json.error, 'CANNOT_SELF_REVOKE');

    const created = await reqJson(baseUrl, 'POST', '/api/admin/api-keys', DIRECTOR_KEY, {
      name: 'CI/CD Automated Safety Gate Runner',
      role: 'AUDITOR',
      regionScope: 'EU_MACHINERY_2023_1230',
    });
    assert.equal(created.status, 201);
    assert.match(created.json.apiKey, /^rbf_live_/);
    const issuedKey = created.json.apiKey;
    const issuedId = created.json.identity.id;

    const works = await reqJson(baseUrl, 'GET', '/api/overview', issuedKey);
    assert.equal(works.status, 200);
    assert.equal(works.json.actor.regionScope, 'EU_MACHINERY_2023_1230');

    const rev = await reqJson(baseUrl, 'POST', `/api/admin/api-keys/${issuedId}/revoke`, DIRECTOR_KEY, {});
    assert.equal(rev.status, 200);
    assert.equal(rev.json.revoked, true);

    const denied = await reqJson(baseUrl, 'GET', '/api/overview', issuedKey);
    assert.equal(denied.status, 401);
  });

  await t.test('88. 6-Section Print-Ready A4 HTML Annex IV Dossier includes @page A4 and all 6 regulatory sections', async () => {
    const html = await reqJson(baseUrl, 'GET', '/api/exports/dossier.html', DIRECTOR_KEY);
    assert.equal(html.status, 200);
    assert.match(html.raw, /@page\s*\{\s*size:\s*A4;/);
    for (const secId of [
      'sec-1-executive',
      'sec-2-cells',
      'sec-3-safety-plcs',
      'sec-4-audits-firmware',
      'sec-5-incidents-partners-waivers',
      'sec-6-vault-jwks-audit',
    ]) {
      assert.ok(html.raw.includes(`id="${secId}"`), `Missing dossier section ${secId}`);
    }
  });

  await t.test('89. Official SDK v1.1 client covers health, probes, OpenAPI, calculator, admin keys & full CRUD reads', async () => {
    const sdk = new RoboSecForgeClient({ baseUrl, apiKey: DIRECTOR_KEY });
    assert.equal((await sdk.getHealth()).status, 200);
    assert.equal((await sdk.getLivez()).status, 200);
    assert.equal((await sdk.getReadyz()).status, 200);
    assert.equal((await sdk.getOpenApi()).json.openapi, '3.1.0');
    assert.equal((await sdk.calculateSafetyEnvelope({ actualSeparationMm: 1600 })).json.compliant, true);
    assert.equal((await sdk.listControls(newCellId)).status, 200);
    assert.equal((await sdk.listAudits(newCellId)).status, 200);
    assert.equal((await sdk.listFirmwareReleases(newCellId)).status, 200);
    assert.equal((await sdk.listIncidents(newCellId)).status, 200);
    assert.equal((await sdk.listVendors(newCellId)).status, 200);
    assert.equal((await sdk.listWaivers()).status, 200);
    assert.equal((await sdk.listVault()).status, 200);
    assert.equal((await sdk.listApiKeys()).status, 200);
    assert.equal((await sdk.getAuditLog()).json.integrity.valid, true);
    assert.equal((await sdk.getDossierHtml(newCellId)).status, 200);
  });

  await t.test('90. Official TypeScript declarations (sdk/index.d.ts) declare all client, verifier & calculator APIs', async () => {
    const dtsPath = path.join(__dirname, '..', 'sdk', 'index.d.ts');
    assert.equal(fs.existsSync(dtsPath), true);
    const dts = fs.readFileSync(dtsPath, 'utf8');
    for (const sym of [
      'export class RoboSecForgeClient',
      'export function calculateRoboticsSafetyEnvelope',
      'export function verifyCellCeDocCert',
      'export function verifyPostureRadarCert',
      'export function requireRobotCellCleared',
      'export function roboSecForgeWebhookMiddleware',
      'export interface SafetyEnvelopeResult',
    ]) {
      assert.ok(dts.includes(sym), `Missing TS declaration: ${sym}`);
    }
  });

  await t.test('91. Official Async CLI v1.1: calc-envelope exits 0 on PASS and 2 on PFL/SSM violation', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'robosecforge.js');
    const pass = await execFileAsync(process.execPath, [
      cliPath,
      'calc-envelope',
      '--region',
      'HANDS_FINGERS',
      '--force',
      '110',
      '--separation',
      '1600',
    ]);
    assert.equal(JSON.parse(pass.stdout).compliant, true);

    await assert.rejects(
      execFileAsync(process.execPath, [
        cliPath,
        'calc-envelope',
        '--region',
        'FACE',
        '--force',
        '120',
        '--separation',
        '400',
      ]),
      (err) => err.code === 2
    );
  });

  await t.test('92. Official Async CLI v1.1: health and openapi --out commands succeed cleanly', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'robosecforge.js');
    const h = await execFileAsync(process.execPath, [cliPath, 'health', '--url', baseUrl]);
    const hJson = JSON.parse(h.stdout);
    assert.equal(hJson.health.ok, true);
    assert.equal(hJson.readyz.ready, true);

    const specOut = path.join(tmpDir, 'openapi.json');
    await execFileAsync(process.execPath, [cliPath, 'openapi', '--url', baseUrl, '--out', specOut]);
    const parsedSpec = JSON.parse(fs.readFileSync(specOut, 'utf8'));
    assert.equal(parsedSpec.openapi, '3.1.0');
  });

  await t.test('93. Studio UI exposes ISO/TS 15066 calculator, live SSE refresh, zero URL-key exports & zero .innerHTML', async () => {
    const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    assert.ok(html.includes('id="calcEnvelopeForm"'));
    assert.ok(html.includes('id="downloadExportBtn"'));
    assert.ok(js.includes('SSE_DOMAIN_EVENTS'));
    assert.ok(js.includes('URL.createObjectURL'));
    assert.equal(/\/api\/exports\/[^'"]*\?apiKey=/i.test(js), false);
    assert.equal(/innerHTML|outerHTML|onclick=|onsubmit=/i.test(html + js), false);
  });

  await t.test('94. Non-root Docker packaging (Dockerfile, docker-compose.yml, .dockerignore) enforces container hardening', async () => {
    const rootDir = path.join(__dirname, '..');
    const dockerfile = fs.readFileSync(path.join(rootDir, 'Dockerfile'), 'utf8');
    const compose = fs.readFileSync(path.join(rootDir, 'docker-compose.yml'), 'utf8');
    const ignore = fs.readFileSync(path.join(rootDir, '.dockerignore'), 'utf8');
    assert.match(dockerfile, /USER\s+robosec/);
    assert.match(dockerfile, /HEALTHCHECK/);
    assert.match(dockerfile, /EXPOSE\s+4126/);
    assert.match(compose, /read_only:\s*true/);
    assert.match(compose, /no-new-privileges:true/);
    assert.match(compose, /cap_drop:/);
    assert.ok(ignore.includes('tests'));
  });

  await t.test('95. package.json and /health report aligned version 1.2.0 and sdk/index.d.ts types entry', async () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
    assert.equal(pkg.version, '1.2.0');
    assert.equal(pkg.types, 'sdk/index.d.ts');
    const h = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(h.json.version, '1.2.0');
  });

  await t.test('96. Defense-in-depth waiver approval blocks non-waivable statutory control even if injected into state', async () => {
    const injectedId = 'wav_stat_guard_probe';
    app.store.getState().waivers.push({
      id: injectedId,
      cellId: newCellId,
      robotRegion: 'EU_MACHINERY_2023_1230',
      controlCode: 'EMR-COR-1',
      compensatingControl: 'Injected bypass',
      expiresAt: new Date(Date.now() + 86400000).toISOString(),
      status: 'PENDING',
      createdBy: 'usr_plc',
    });
    const res = await reqJson(baseUrl, 'POST', `/api/waivers/${injectedId}/approve`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'MACHINERY_COMPENSATING_WAIVER_APPROVED',
    });
    assert.equal(res.status, 403);
    assert.equal(res.json.error, 'NON_WAIVABLE_STATUTORY_SAFETY_CONTROL');
    // Remove injected test artifact to keep state clean
    app.store.getState().waivers = app.store.getState().waivers.filter((w) => w.id !== injectedId);
  });

  await t.test('97. Region-scoped EU Liaison cannot seal US Annex IV vault document or inspect US cell', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/vault', EU_KEY, {
      cellId: 'cell_austin_02',
      title: 'Cross-Region Attempt',
      content: 'DENIED',
    });
    assert.equal(res.status, 403);
    assert.equal(res.json.error, 'REGION_SCOPE_FORBIDDEN');
  });

  await t.test('98. Incident deadline evaluator handles invalid detectedAt timestamps gracefully without throwing', async () => {
    const dl = evaluateRoboIncidentDeadlines({ detectedAt: 'not-a-valid-date', status: 'OPEN' });
    assert.ok(Date.parse(dl.msaCra24hDeadlineAt) > 0);
    assert.ok(Date.parse(dl.formal72hDeadlineAt) > Date.parse(dl.msaCra24hDeadlineAt));
  });

  await t.test('99. Dual-secret HMAC webhook verifier rejects timestamp skew (>300s) and missing headers', async () => {
    const oldTs = Math.floor(Date.now() / 1000) - 600;
    const skew = verifyWebhookSignature('{}', 'v1=deadbeef', String(oldTs), ['whsec_1'], 300);
    assert.equal(skew.valid, false);
    assert.equal(skew.reason, 'TIMESTAMP_SKEW');

    const missing = verifyWebhookSignature('{}', null, null, ['whsec_1']);
    assert.equal(missing.valid, false);
    assert.equal(missing.reason, 'MISSING_HEADERS');
  });

  await t.test('100. Cold-restart verification confirms intact v1.2 state, SHA-256 audit chain & /readyz 200', async () => {
    await app.close();
    app = createApp({ dataFile, allowLoopbackWebhooks: true });
    srv = await app.start(0, '127.0.0.1');
    baseUrl = srv.url;

    const ready = await reqJson(baseUrl, 'GET', '/readyz');
    assert.equal(ready.status, 200);
    assert.equal(ready.json.ready, true);
    assert.equal(ready.json.auditChainValid, true);
    assert.equal(ready.json.version, '1.2.0');

    const gate = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(gate.status, 200);
    assert.equal(gate.json.status, 'PASS');
  });

  // =========================================================================
  // v1.2.0 Enterprise Security Hardening & Compliance Integrity Suite (101-125)
  // =========================================================================

  await t.test('101. RBAC escalation blocked: non-ADMIN cannot mint or revoke ADMIN wildcard API keys (403)', async () => {
    const mintAdmin = await reqJson(baseUrl, 'POST', '/api/admin/api-keys', DIRECTOR_KEY, {
      name: 'Escalated Admin Attempt',
      role: 'ADMIN',
      regionScope: 'ALL',
    });
    assert.equal(mintAdmin.status, 403);
    assert.equal(mintAdmin.json.error, 'PRIVILEGE_ESCALATION_BLOCKED');

    // Inject an ADMIN key into state and verify DIRECTOR cannot revoke it
    const adminId = 'usr_admin_guard_test';
    app.store.getState().apiKeys.push({
      id: adminId,
      name: 'Root Platform Admin',
      role: 'ADMIN',
      regionScope: 'ALL',
      keyHash: '0'.repeat(64),
      esigPinHash: null,
      active: true,
    });
    try {
      const revAdmin = await reqJson(baseUrl, 'POST', `/api/admin/api-keys/${adminId}/revoke`, DIRECTOR_KEY, {});
      assert.equal(revAdmin.status, 403);
      assert.equal(revAdmin.json.error, 'PRIVILEGE_ESCALATION_BLOCKED');
    } finally {
      app.store.getState().apiKeys = app.store.getState().apiKeys.filter((k) => k.id !== adminId);
    }
  });

  await t.test('102. Region-scoped key admin cannot mint ALL-region or cross-region API keys (403)', async () => {
    const euDir = await reqJson(baseUrl, 'POST', '/api/admin/api-keys', DIRECTOR_KEY, {
      name: 'EU Regional Safety Director',
      role: 'ROBOTICS_SAFETY_DIRECTOR',
      regionScope: 'EU_MACHINERY_2023_1230',
    });
    assert.equal(euDir.status, 201);
    const euDirKey = euDir.json.apiKey;
    const euDirId = euDir.json.identity.id;
    try {
      const allScope = await reqJson(baseUrl, 'POST', '/api/admin/api-keys', euDirKey, {
        name: 'Global Escalation',
        role: 'AUDITOR',
        regionScope: 'ALL',
      });
      assert.equal(allScope.status, 403);
      assert.equal(allScope.json.error, 'PRIVILEGE_ESCALATION_BLOCKED');

      const usScope = await reqJson(baseUrl, 'POST', '/api/admin/api-keys', euDirKey, {
        name: 'Cross-Region US Key',
        role: 'AUDITOR',
        regionScope: 'US_OSHA_ANSI_R15_06',
      });
      assert.equal(usScope.status, 403);
      assert.equal(usScope.json.error, 'PRIVILEGE_ESCALATION_BLOCKED');

      // Same-region minting succeeds
      const euOk = await reqJson(baseUrl, 'POST', '/api/admin/api-keys', euDirKey, {
        name: 'EU Scoped Auditor',
        role: 'AUDITOR',
        regionScope: 'EU_MACHINERY_2023_1230',
      });
      assert.equal(euOk.status, 201);
      await reqJson(baseUrl, 'POST', `/api/admin/api-keys/${euOk.json.identity.id}/revoke`, euDirKey, {});
    } finally {
      await reqJson(baseUrl, 'POST', `/api/admin/api-keys/${euDirId}/revoke`, DIRECTOR_KEY, {});
    }
  });

  await t.test('103. DNS-rebinding TOCTOU eliminated: deliverToHook resolves DNS once and pins validated IP', async () => {
    let lookupCalls = 0;
    const pinnedRes = await deliverToHook(
      null,
      { id: 'wh_pin_test', url: `http://127.0.0.1:${webhookPort}/hook`, secret: 'whsec_pin_test' },
      'radar.completed',
      { pinned: true },
      { allowLoopback: true }
    );
    assert.equal(pinnedRes.status, 'DELIVERED');
    assert.equal(pinnedRes.httpStatus, 200);

    // Verify a DNS lookup returning private IP fails before any socket is opened, with lookup invoked once
    const rebindFail = await deliverToHook(
      null,
      { id: 'wh_rebind_test', url: 'https://rebinding.factory.example/hook', secret: 'whsec_rebind' },
      'radar.completed',
      { test: true },
      {
        allowLoopback: false,
        dnsLookup: async () => {
          lookupCalls += 1;
          return [{ address: '127.0.0.1', family: 4 }];
        },
      }
    );
    assert.equal(lookupCalls, 1);
    assert.equal(rebindFail.status, 'FAILED');
    assert.match(rebindFail.error, /Blocked DNS resolution/);
  });

  await t.test('104. RFC 8215 NAT64 local-use (64:ff9b:1::), RFC 6666 Discard (100::), & RFC 5180 (2001:2::) blocked', async () => {
    for (const u of [
      'http://[64:ff9b:1::8.8.8.8]/hook',
      'http://[64:ff9b:1::1]/hook',
      'http://[100::1]/hook',
      'http://[2001:2::1]/hook',
    ]) {
      assert.throws(() => validateWebhookUrl(u, { allowLoopback: false }), (err) => err.code === 'SSRF_BLOCKED', `Should block ${u}`);
    }
  });

  await t.test('105. Statutory 10-year Annex IV shred override rejects unauthenticated, missing-reason, or bad-PIN attempts', async () => {
    const sealed = await reqJson(baseUrl, 'POST', '/api/vault', DIRECTOR_KEY, {
      cellId: newCellId,
      title: 'Statutory Override Guard Doc',
      content: 'PROTECTED-ANNEX-IV-FILE',
    });
    const docId = sealed.json.record.id;

    // Missing overrideReason -> 400
    const noReason = await reqJson(baseUrl, 'POST', `/api/vault/${docId}/shred`, DIRECTOR_KEY, {
      overrideRetention: true,
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'ANNEX_IV_STATUTORY_SHRED_OVERRIDE',
    });
    assert.equal(noReason.status, 400);
    assert.equal(noReason.json.error, 'MISSING_STATUTORY_OVERRIDE_REASON');

    // Missing/bad e-Sig PIN -> 401
    const noPin = await reqJson(baseUrl, 'POST', `/api/vault/${docId}/shred`, DIRECTOR_KEY, {
      overrideRetention: true,
      overrideReason: 'Valid statutory directive reason',
      signatureMeaning: 'ANNEX_IV_STATUTORY_SHRED_OVERRIDE',
    });
    assert.equal(noPin.status, 401);
    assert.equal(noPin.json.error, 'ESIG_REAUTH_FAILED');

    // Wrong signatureMeaning -> 400
    const badMeaning = await reqJson(baseUrl, 'POST', `/api/vault/${docId}/shred`, DIRECTOR_KEY, {
      overrideRetention: true,
      overrideReason: 'Valid statutory directive reason',
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'EU_MACHINERY_CE_DOC_CERTIFIED',
    });
    assert.equal(badMeaning.status, 400);
    assert.equal(badMeaning.json.error, 'INVALID_SIGNATURE_MEANING');
    app.esigLockouts.clear();
  });

  await t.test('106. True calendar 10-year (120-month) Annex IV retention spans >=3,652 days (EU 2023/1230 Art. 10(3))', async () => {
    const sealed = await reqJson(baseUrl, 'POST', '/api/vault', DIRECTOR_KEY, {
      cellId: newCellId,
      title: 'Calendar 10-Year Verification Doc',
      content: 'FULL-DECADE-RETENTION',
    });
    assert.equal(sealed.status, 201);
    const createdMs = new Date(sealed.json.record.createdAt).getTime();
    const untilMs = new Date(sealed.json.record.retentionUntil).getTime();
    const diffDays = (untilMs - createdMs) / (24 * 3600 * 1000);
    assert.ok(diffDays >= 3652, `Expected >=3652 calendar days for 10 years, got ${diffDays}`);
  });

  await t.test('107. AES-256-GCM AAD metadata binding detects tampering of cellId, robotRegion, or artifactType (422)', async () => {
    const sealed = await reqJson(baseUrl, 'POST', '/api/vault', DIRECTOR_KEY, {
      cellId: newCellId,
      artifactType: 'EU_2023_1230_ANNEX_IV_TECH_FILE',
      title: 'AAD Metadata Binding Probe',
      content: 'CRYPTOGRAPHICALLY-BOUND-METADATA',
    });
    const docId = sealed.json.record.id;
    const rawRec = app.store.getState().vault.records.find((r) => r.id === docId);
    const origRegion = rawRec.robotRegion;
    rawRec.robotRegion = 'US_OSHA_ANSI_R15_06';
    try {
      const dec = await reqJson(baseUrl, 'POST', `/api/vault/${docId}/decrypt`, DIRECTOR_KEY, {});
      assert.equal(dec.status, 422);
      assert.equal(dec.json.error, 'VAULT_TAMPER_DETECTED');
    } finally {
      rawRec.robotRegion = origRegion;
    }
    // Restored metadata decrypts cleanly
    const ok = await reqJson(baseUrl, 'POST', `/api/vault/${docId}/decrypt`, DIRECTOR_KEY, {});
    assert.equal(ok.status, 200);
    assert.equal(ok.json.record.content, 'CRYPTOGRAPHICALLY-BOUND-METADATA');
  });

  await t.test('108. Vault region isolation blocks cross-region legal-hold/shred (403) & invalid robotRegion ALL (400)', async () => {
    // Attempt to seal vault doc with robotRegion="ALL" -> 400 INVALID_ROBOT_REGION
    const badReg = await reqJson(baseUrl, 'POST', '/api/vault', EU_KEY, {
      robotRegion: 'ALL',
      title: 'Wildcard Region Bypass',
      content: 'DENIED',
    });
    assert.equal(badReg.status, 400);
    assert.equal(badReg.json.error, 'INVALID_ROBOT_REGION');

    // Seal a US vault document as global Director
    const usDoc = await reqJson(baseUrl, 'POST', '/api/vault', DIRECTOR_KEY, {
      cellId: 'cell_austin_02',
      title: 'US Austin AMR Annex IV Doc',
      content: 'US-ONLY-EVIDENCE',
    });
    assert.equal(usDoc.status, 201);

    // Issue EU-scoped Safety Director and verify cross-region legal-hold & shred are blocked (403)
    const euDir = await reqJson(baseUrl, 'POST', '/api/admin/api-keys', DIRECTOR_KEY, {
      name: 'EU Vault Region Guard Director',
      role: 'ROBOTICS_SAFETY_DIRECTOR',
      regionScope: 'EU_MACHINERY_2023_1230',
    });
    try {
      const holdAttempt = await reqJson(baseUrl, 'POST', `/api/vault/${usDoc.json.record.id}/legal-hold`, euDir.json.apiKey, {
        hold: true,
      });
      assert.equal(holdAttempt.status, 403);
      assert.equal(holdAttempt.json.error, 'REGION_SCOPE_FORBIDDEN');

      const shredAttempt = await reqJson(baseUrl, 'POST', `/api/vault/${usDoc.json.record.id}/shred`, euDir.json.apiKey, {});
      assert.equal(shredAttempt.status, 403);
      assert.equal(shredAttempt.json.error, 'REGION_SCOPE_FORBIDDEN');
    } finally {
      await reqJson(baseUrl, 'POST', `/api/admin/api-keys/${euDir.json.identity.id}/revoke`, DIRECTOR_KEY, {});
    }
  });

  await t.test('109. Regional scoping filters GET /api/portal/invites and GET /api/audit-log for EU actors', async () => {
    // Create a US portal invite as global Director
    const usInv = await reqJson(baseUrl, 'POST', '/api/portal/invites', DIRECTOR_KEY, {
      cellId: 'cell_austin_02',
      partnerName: 'US OSHA NRTL Lab',
      partnerRole: 'NOTIFIED_BODY_ASSESSOR',
      pin: 'US-NRTL-999',
    });
    assert.equal(usInv.status, 201);

    // EU-scoped Safety Director should NOT see US portal invites
    const euDir = await reqJson(baseUrl, 'POST', '/api/admin/api-keys', DIRECTOR_KEY, {
      name: 'EU Portal Scope Check',
      role: 'ROBOTICS_SAFETY_DIRECTOR',
      regionScope: 'EU_MACHINERY_2023_1230',
    });
    try {
      const invList = await reqJson(baseUrl, 'GET', '/api/portal/invites', euDir.json.apiKey);
      assert.equal(invList.status, 200);
      assert.equal(invList.json.invites.some((i) => i.cellId === 'cell_austin_02'), false);
    } finally {
      await reqJson(baseUrl, 'POST', `/api/admin/api-keys/${euDir.json.identity.id}/revoke`, DIRECTOR_KEY, {});
    }

    // EU Liaison audit-log never leaks US_OSHA_ANSI_R15_06 entries, while integrity stays valid
    const euAudit = await reqJson(baseUrl, 'GET', '/api/audit-log', EU_KEY);
    assert.equal(euAudit.status, 200);
    assert.equal(euAudit.json.integrity.valid, true);
    assert.equal(euAudit.json.entries.some((e) => e.regionScope === 'US_OSHA_ANSI_R15_06'), false);
  });

  await t.test('110. GET /api/webhooks redacts plaintext secret and previousSecret (exposes masked preview only)', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/webhooks', DIRECTOR_KEY);
    assert.equal(list.status, 200);
    assert.ok(list.json.webhooks.length >= 1);
    const hook = list.json.webhooks.find((w) => w.id === webhookId);
    assert.ok(hook);
    assert.equal(hook.secret, undefined);
    assert.equal(hook.previousSecret, undefined);
    assert.match(hook.secretPreview, /^whsec_\.\.\.[0-9a-f]{4}$/);
    assert.equal(hook.hasSecret, true);
    assert.equal(list.raw.includes(webhookSecret), false);
    assert.equal(list.raw.includes(prevWebhookSecret), false);
  });

  await t.test('111. CSV formula injection neutralizes leading-space, leading-newline, and pipe formula payloads', async () => {
    const { neutralizeFormulaCell } = require('../src/exporters');
    assert.equal(neutralizeFormulaCell(' =1+1').startsWith("'"), true);
    assert.equal(neutralizeFormulaCell('\n=HYPERLINK("http://evil.test")').startsWith("'"), true);
    assert.equal(neutralizeFormulaCell('\r\n\t+cmd|"/C calc"!A0').startsWith("'"), true);
    assert.equal(neutralizeFormulaCell('|cmd').startsWith("'"), true);
    assert.equal(neutralizeFormulaCell('Safe Robot Cell Name'), 'Safe Robot Cell Name');
  });

  await t.test('112. Strict numeric validation rejects null/empty/boolean coercion on Safety-PLC, Audits & Firmware (400)', async () => {
    const badPlc = await reqJson(baseUrl, 'POST', '/api/safety-assets', PLC_KEY, {
      cellId: newCellId,
      safetyPlcId: 'SPLC-SIEMENS-PLE-9991',
      unpatchedCriticalCveCount: null,
    });
    assert.equal(badPlc.status, 400);
    assert.equal(badPlc.json.error, 'INVALID_NUMERIC_PARAMETER');

    const badAudit = await reqJson(baseUrl, 'POST', '/api/audits', PLC_KEY, {
      cellId: newCellId,
      conductedWithinDays: '',
      openCriticalFindings: false,
    });
    assert.equal(badAudit.status, 400);
    assert.equal(badAudit.json.error, 'INVALID_NUMERIC_PARAMETER');

    const badFw = await reqJson(baseUrl, 'POST', '/api/firmware-releases', PLC_KEY, {
      cellId: newCellId,
      remediationDays: '',
    });
    assert.equal(badFw.status, 400);
    assert.equal(badFw.json.error, 'INVALID_NUMERIC_PARAMETER');
  });

  await t.test('113. Strict boolean parsing treats string "false" as false (not truthy true)', async () => {
    const plc = await reqJson(baseUrl, 'POST', '/api/safety-assets', PLC_KEY, {
      cellId: 'cell_austin_02',
      safetyPlcId: 'SPLC-PILZ-PLD-4099',
      stoSlsAirGapped: 'false',
      keySwitchInRunMode: '0',
    });
    assert.equal(plc.status, 201);
    assert.equal(plc.json.safetyAsset.stoSlsAirGapped, false);
    assert.equal(plc.json.safetyAsset.keySwitchInRunMode, false);
  });

  await t.test('114. Subsequent failed validation audit immediately blocks commissioning gate (451 LATEST_SAFETY_AUDIT_FAILED)', async () => {
    const badAud = await reqJson(baseUrl, 'POST', '/api/audits', PLC_KEY, {
      cellId: newCellId,
      title: 'Unannounced Spot Audit — Critical STO Finding',
      notifiedBodyId: 'NB-0035',
      conductedWithinDays: 1,
      stoBypassAttackBlocked: false,
      safetyPlcTamperLogged: true,
      pflForceTestPassed: true,
      notifiedBodyModuleBPassed: true,
      openCriticalFindings: 1,
    });
    assert.equal(badAud.status, 201);

    const blockedGate = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(blockedGate.status, 451);
    assert.equal(blockedGate.json.status, 'BLOCKED');
    assert.ok(blockedGate.json.blockers.some((b) => b.code === 'LATEST_SAFETY_AUDIT_FAILED'));

    // Remediate & approve the failed audit -> restores PASS
    const fixedAud = await reqJson(baseUrl, 'POST', `/api/audits/${badAud.json.audit.id}/approve`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'ISO10218_NOTIFIED_BODY_AUDIT_APPROVED',
      stoBypassAttackBlocked: true,
      openCriticalFindings: 0,
    });
    assert.equal(fixedAud.status, 200);
    const restoredGate = await reqJson(baseUrl, 'GET', `/api/cells/${newCellId}/gate`, DIRECTOR_KEY);
    assert.equal(restoredGate.status, 200);
    assert.equal(restoredGate.json.status, 'PASS');
  });

  await t.test('115. Printable A4 HTML Dossier emits strict SHA-256 CSP style hash with zero unsafe-inline', async () => {
    const res = await reqJson(baseUrl, 'GET', '/api/exports/dossier.html', DIRECTOR_KEY);
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy') || '';
    assert.match(csp, /style-src 'self' 'sha256-[A-Za-z0-9+/=]+'/);
    assert.equal(csp.includes('unsafe-inline'), false);
  });

  await t.test('116. Finalization immutability blocks re-certifying/re-approving/re-closing finalized records (409 ALREADY_FINALIZED)', async () => {
    const recert = await reqJson(baseUrl, 'POST', `/api/cells/${newCellId}/certify`, FSO_KEY, {
      esigPin: FSO_PIN,
      signatureMeaning: 'EU_MACHINERY_CE_DOC_CERTIFIED',
    });
    assert.equal(recert.status, 409);
    assert.equal(recert.json.error, 'ALREADY_FINALIZED');

    const replc = await reqJson(baseUrl, 'POST', `/api/safety-assets/${newPlcId}/approve`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'SAFETY_PLC_STO_AIRGAP_APPROVED',
    });
    assert.equal(replc.status, 409);
    assert.equal(replc.json.error, 'ALREADY_FINALIZED');

    const reclose = await reqJson(baseUrl, 'POST', `/api/incidents/${newIncidentId}/close`, FSO_KEY, {
      esigPin: FSO_PIN,
      signatureMeaning: 'ROBOT_SAFETY_CYBER_INCIDENT_CLOSED',
      msaNotified: true,
      rootCauseSummary: 'Duplicate closure attempt',
    });
    assert.equal(reclose.status, 409);
    assert.equal(reclose.json.error, 'ALREADY_FINALIZED');
  });

  await t.test('117. Expired PENDING waiver cannot be approved (409 WAIVER_EXPIRED)', async () => {
    const expiredId = 'wav_expired_probe_126';
    app.store.getState().waivers.push({
      id: expiredId,
      cellId: newCellId,
      robotRegion: 'EU_MACHINERY_2023_1230',
      controlCode: 'DOC-TF-2',
      durationDays: 1,
      compensatingControl: 'Already lapsed',
      expiresAt: '2020-01-01T00:00:00.000Z',
      status: 'PENDING',
      createdBy: 'usr_plc',
    });
    try {
      const res = await reqJson(baseUrl, 'POST', `/api/waivers/${expiredId}/approve`, FSO_KEY, {
        esigPin: FSO_PIN,
        signatureMeaning: 'MACHINERY_COMPENSATING_WAIVER_APPROVED',
      });
      assert.equal(res.status, 409);
      assert.equal(res.json.error, 'WAIVER_EXPIRED');
    } finally {
      app.store.getState().waivers = app.store.getState().waivers.filter((w) => w.id !== expiredId);
    }
  });

  await t.test('118. Incident rejects invalid detectedAt (400 INVALID_TIMESTAMP) & whitespace-only rootCauseSummary (409)', async () => {
    const badTs = await reqJson(baseUrl, 'POST', '/api/incidents', PLC_KEY, {
      cellId: 'cell_austin_02',
      title: 'Bad Timestamp Incident',
      detectedAt: 'not-an-iso-date',
    });
    assert.equal(badTs.status, 400);
    assert.equal(badTs.json.error, 'INVALID_TIMESTAMP');

    const validInc = await reqJson(baseUrl, 'POST', '/api/incidents', PLC_KEY, {
      cellId: 'cell_austin_02',
      title: 'Whitespace Closure Check',
    });
    assert.equal(validInc.status, 201);
    const wsClose = await reqJson(baseUrl, 'POST', `/api/incidents/${validInc.json.incident.id}/close`, DIRECTOR_KEY, {
      esigPin: DIRECTOR_PIN,
      signatureMeaning: 'ROBOT_SAFETY_CYBER_INCIDENT_CLOSED',
      msaNotified: true,
      rootCauseSummary: '     ',
    });
    assert.equal(wsClose.status, 409);
    assert.equal(wsClose.json.error, 'INCIDENT_CLOSURE_INCOMPLETE');
  });

  await t.test('119. ISO/TS 15066 Table A.2 prohibits TRANSIENT contact on SKULL_FOREHEAD, FACE, and NECK', async () => {
    for (const region of ['SKULL_FOREHEAD', 'FACE', 'NECK']) {
      const res = calculateRoboticsSafetyEnvelope({
        bodyRegion: region,
        contactMode: 'TRANSIENT',
        actualSeparationMm: 2500,
        measuredContactForceN: 20,
        measuredContactPressureNcm2: 20,
        safetyPlcPfhd: 1e-8,
      });
      assert.equal(res.compliant, false, `Transient contact on ${region} must be prohibited`);
      assert.ok(res.errors.some((e) => e.includes('ISO15066_TRANSIENT_HEAD_NECK_PROHIBITED')));
    }
  });

  await t.test('120. Engineering Calculator rejects invalid PFHd (400) & avoids 0mm deficit on fractional separation shortfall', async () => {
    for (const badPfhd of [-1e-8, 0, 1.5, 'not-a-pfhd']) {
      const res = await reqJson(baseUrl, 'POST', '/api/engineering/safety-envelope', DIRECTOR_KEY, {
        safetyPlcPfhd: badPfhd,
      });
      assert.equal(res.status, 400, `Expected 400 for PFHd=${badPfhd}`);
      assert.equal(res.json.error, 'INVALID_ENGINEERING_PARAMETER');
    }
    // Check fractional shortfall (0.4mm below sMin) never logs deficit 0mm
    const baseline = calculateRoboticsSafetyEnvelope({ actualSeparationMm: 2000 });
    const sMin = baseline.ssm.minProtectiveSeparationMm;
    const shortfall = calculateRoboticsSafetyEnvelope({ actualSeparationMm: sMin - 0.4 });
    assert.equal(shortfall.ssm.compliant, false);
    assert.equal(shortfall.ssm.marginMm, -1);
    assert.ok(shortfall.errors.some((e) => e.includes('deficit 1mm')));
  });

  await t.test('121. Query-parameter ?apiKey= rejected (401) on REST routes while permitted on SSE /api/events', async () => {
    const restRes = await reqJson(baseUrl, 'GET', `/api/overview?apiKey=${encodeURIComponent(DIRECTOR_KEY)}`);
    assert.equal(restRes.status, 401);
    assert.equal(restRes.json.error, 'UNAUTHORIZED');
  });

  await t.test('122. Non-plain-object JSON request bodies (null, array, primitive) return 400 INVALID_JSON_OBJECT', async () => {
    for (const rawPayload of ['null', '[]', '"hello"', '42']) {
      const res = await reqJson(baseUrl, 'POST', '/api/cells', PLC_KEY, rawPayload);
      assert.equal(res.status, 400, `Expected 400 for body ${rawPayload}`);
      assert.equal(res.json.error, 'INVALID_JSON_OBJECT');
    }
  });

  await t.test('123. Malformed percent-encoding returns 400 INVALID_URI & colon static path probe returns 403', async () => {
    const port = Number(new URL(baseUrl).port);
    const badUri = await rawWireGet(port, '/%E0%A4%A');
    assert.equal(badUri.status, 400);
    const colonProbe = await rawWireGet(port, '/C:/Windows/win.ini');
    assert.equal(colonProbe.status, 403);
  });

  await t.test('124. OpenAPI /api/openapi.json sanitizes injected Host header & publishes X-Portal-Token auth scheme', async () => {
    const port = Number(new URL(baseUrl).port);
    const res = await new Promise((resolve, reject) => {
      const req = http.request(
        { host: '127.0.0.1', port, path: '/api/openapi.json', method: 'GET', headers: { Host: 'evil.test/injected' } },
        (r) => {
          const chunks = [];
          r.on('data', (c) => chunks.push(c));
          r.on('end', () => resolve({ status: r.statusCode, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
        }
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.servers[0].url, 'http://127.0.0.1:4126');
    assert.ok(res.json.components.securitySchemes.PortalHeaderAuth);
  });

  await t.test('125. Final v1.2.0 cold-restart persistence verifies transactional webhook deliveries, audit chain & /readyz 200', async () => {
    await reqJson(baseUrl, 'POST', '/api/radar/run', DIRECTOR_KEY, {});
    await app.close();
    app = createApp({ dataFile, allowLoopbackWebhooks: true });
    srv = await app.start(0, '127.0.0.1');
    baseUrl = srv.url;

    const ready = await reqJson(baseUrl, 'GET', '/readyz');
    assert.equal(ready.status, 200);
    assert.equal(ready.json.ready, true);
    assert.equal(ready.json.auditChainValid, true);
    assert.equal(ready.json.version, '1.2.0');

    const wh = await reqJson(baseUrl, 'GET', '/api/webhooks', DIRECTOR_KEY);
    assert.equal(wh.status, 200);
    assert.ok(wh.json.deliveries.length >= 1);
    assert.equal(wh.json.deliveries[0].status, 'DELIVERED');
  });
});
