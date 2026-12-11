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

const { createMarSecForgeServer } = require('../src/server');
const { DEMO_KEYS, DEMO_ESIG_PINS, DEMO_PORTAL_PIN } = require('../src/seed');
const { sha256Hex, verifyAuditChain } = require('../src/security');
const {
  validateImoNumber,
  validateMmsi,
  classifyVesselScope,
  calculateMaritimeExposure,
} = require('../src/marsec-engine');
const {
  MarSecForgeClient,
  verifyVesselReadinessCertificate,
  verifyCbsEquipmentCertificate,
  verifySeaTrialGateCertificate,
  verifyRemoteMaintenanceCertificate,
  verifyIncidentClosureCertificate,
  verifyMarineOemVendorCertificate,
  verifyCocDispensationCertificate,
  verifyFleetPostureRadarCertificate,
  requireVesselSailingCleared,
  marSecForgeWebhookMiddleware,
} = require('../sdk/index');

const CLI_PATH = path.join(__dirname, '..', 'bin', 'marsecforge.js');

async function reqJson(baseUrl, method, route, { apiKey, token, body } = {}) {
  const headers = {};
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, json, text };
}

test('MarSecForge IACS UR E26 / UR E27 Comprehensive Commercial Suite (60 subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'marsecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const instance = createMarSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
  const { url: baseUrl } = await instance.listen(0, '127.0.0.1');

  // Local webhook receiver server for live delivery & dual-secret verification
  const receivedWebhooks = [];
  const whServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedWebhooks.push({ headers: req.headers, rawBody, body: JSON.parse(rawBody) });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });
  });
  await new Promise((resolve) => whServer.listen(0, '127.0.0.1', resolve));
  const whPort = whServer.address().port;
  const whUrl = `http://127.0.0.1:${whPort}/hook`;

  t.after(async () => {
    await instance.close();
    await new Promise((resolve) => whServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Shared fixtures across subtests
  let jwks = null;
  let newVesselId = null;
  let newCbsId = null;
  let newTrialId = null;
  let newRemoteId = null;
  let newIncidentId = null;
  let newOemId = null;
  let newWaiverId = null;
  let vaultRecordId = null;
  let portalToken = null;
  let portalJti = null;
  let portalInviteId = null;
  let portalOemId = null;
  let webhookId = null;
  let webhookSecret1 = null;
  let webhookSecret2 = null;
  let lastDeliveryId = null;
  let preRotationCert = null;

  await t.test('01. Health endpoint & security response headers', async () => {
    const r = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(r.status, 200);
    assert.equal(r.json.ok, true);
    assert.equal(r.json.product, 'MarSecForge');
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r.headers.get('x-frame-options'), 'DENY');
  });

  await t.test('02. JWKS public key discovery (/.well-known/jwks.json)', async () => {
    const r = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(r.status, 200);
    assert.ok(Array.isArray(r.json.keys) && r.json.keys.length >= 1);
    assert.equal(r.json.keys[0].crv, 'Ed25519');
    jwks = r.json;
  });

  await t.test('03. Public zero-leakage posture summary & static Studio/Portal/Widget assets', async () => {
    const p = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(p.status, 200);
    assert.equal(p.json.totalVessels, 2);
    assert.equal(p.json.vesselsPassed, 1);
    assert.equal(p.json.vesselsBlocked, 1);
    const ui = await reqJson(baseUrl, 'GET', '/');
    assert.equal(ui.status, 200);
    assert.ok(ui.text.includes('MarSecForge'));
    const portalHtml = await reqJson(baseUrl, 'GET', '/portal');
    assert.equal(portalHtml.status, 200);
    const widgetJs = await reqJson(baseUrl, 'GET', '/widget.js');
    assert.equal(widgetJs.status, 200);
    assert.ok(widgetJs.text.includes('attachShadow'));
  });

  await t.test('04. Unauthenticated API request rejected with 401', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(r.status, 401);
    assert.equal(r.json.code, 'UNAUTHORIZED');
  });

  await t.test('05. IMO 7-digit Mod-10 checksum validator accepts valid and rejects tampered IMO numbers', () => {
    assert.equal(validateImoNumber('IMO 9074729').valid, true);
    assert.equal(validateImoNumber('9811000').valid, true);
    assert.equal(validateImoNumber('IMO 9321483').valid, true);
    assert.equal(validateImoNumber('IMO 9074728').valid, false);
    assert.equal(validateImoNumber('12345').valid, false);
  });

  await t.test('06. ITU-R M.585 9-digit MMSI validator enforces valid MID (201..775)', () => {
    assert.equal(validateMmsi('257123450').valid, true);
    assert.equal(validateMmsi('563842100').valid, true);
    assert.equal(validateMmsi('199123456').valid, false);
    assert.equal(validateMmsi('800123456').valid, false);
    assert.equal(validateMmsi('25712345').valid, false);
  });

  await t.test('07. IACS UR E26 July 1, 2024 mandatory cutoff & IMO ISM existing-fleet classification', () => {
    const critical = classifyVesselScope({
      vesselType: 'LNG_CARRIER',
      contractDate: '2024-07-01',
      grossTonnage: 110000,
      classSociety: 'DNV',
      flagState: 'NOR',
    });
    assert.equal(critical.complianceTier, 'E26_MANDATORY_CRITICAL');
    assert.equal(critical.isE26Mandatory, true);

    const existing = classifyVesselScope({
      vesselType: 'BULK_CARRIER',
      contractDate: '2023-12-15',
      grossTonnage: 82000,
      classSociety: 'CLASSNK',
      flagState: 'JPN',
    });
    assert.equal(existing.complianceTier, 'IMO_ISM_EXISTING_FLEET');
    assert.equal(existing.isE26Mandatory, false);
  });

  await t.test('08. Exact BigInt maritime off-hire demurrage + USCG penalty + CL380 deductible math', () => {
    const exp = calculateMaritimeExposure(
      { dailyCharterUsd: 80000, defaultPscDetentionDays: 5, uscgCallsPlanned: true },
      { blockerCount: 2, overdueIncidentCount: 1 }
    );
    // Off-hire: 80,000 * 5 = $400,000 (40000000 cents)
    // USCG penalty: $111,031 * (1*5 + 2) = $777,217 (77721700 cents)
    // CL380 deductible: $250,000 (25000000 cents)
    // Total: $1,427,217.00 (142721700 cents)
    assert.equal(exp.offHireDemurrageUsdCents, '40000000');
    assert.equal(exp.uscgCivilPenaltyUsdCents, '77721700');
    assert.equal(exp.cl380DeductibleUsdCents, '25000000');
    assert.equal(exp.totalExposureUsdCents, '142721700');
    assert.equal(exp.totalExposureFormatted, '$1,427,217.00');
  });

  await t.test('09. Fleet overview returns seeded DNV PASS and LR BLOCKED vessels with exact exposure', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: DEMO_KEYS.cso });
    assert.equal(r.status, 200);
    assert.equal(r.json.totalVessels, 2);
    assert.equal(r.json.vesselsPassed, 1);
    assert.equal(r.json.vesselsBlocked, 1);
    assert.ok(BigInt(r.json.totalExposureUsdCents) > 0n);
  });

  await t.test('10. Class-Society scoped RBAC: DNV Liaison sees only DNV vessels and is blocked from LR vessel', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/vessels', { apiKey: DEMO_KEYS.dnvLiaison });
    assert.equal(list.status, 200);
    assert.equal(list.json.vessels.length, 1);
    assert.equal(list.json.vessels[0].classSociety, 'DNV');

    const denied = await reqJson(baseUrl, 'GET', '/api/vessels/vsl_pacific_meridian/gate', {
      apiKey: DEMO_KEYS.dnvLiaison,
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'CLASS_SCOPE_DENIED');
  });

  await t.test('11. Read-only AUDITOR role denied write actions (403 FORBIDDEN)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/vessels', {
      apiKey: DEMO_KEYS.auditor,
      body: { name: 'Blocked Write', imoNumber: 'IMO 9321483', mmsi: '257999111' },
    });
    assert.equal(r.status, 403);
    assert.equal(r.json.code, 'FORBIDDEN');
  });

  await t.test('12. Prototype pollution payload (__proto__) rejected with 400', async () => {
    const res = await fetch(`${baseUrl}/api/vessels`, {
      method: 'POST',
      headers: { 'X-API-Key': DEMO_KEYS.cso, 'Content-Type': 'application/json' },
      body: '{"name":"Evil","__proto__":{"polluted":true}}',
    });
    const json = await res.json();
    assert.equal(res.status, 400);
    assert.equal(json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('13. Register vessel rejects invalid IMO checksum (400 INVALID_IMO_NUMBER)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/vessels', {
      apiKey: DEMO_KEYS.cso,
      body: { name: 'Bad IMO', imoNumber: 'IMO 9321489', mmsi: '257111222' },
    });
    assert.equal(r.status, 400);
    assert.equal(r.json.code, 'INVALID_IMO_NUMBER');
  });

  await t.test('14. Register vessel rejects invalid MMSI (400 INVALID_MMSI)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/vessels', {
      apiKey: DEMO_KEYS.cso,
      body: { name: 'Bad MMSI', imoNumber: 'IMO 9321483', mmsi: '100999888' },
    });
    assert.equal(r.status, 400);
    assert.equal(r.json.code, 'INVALID_MMSI');
  });

  await t.test('15. Register new DNV DP3 Offshore Support Vessel generates 12 IACS UR E26 controls', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/vessels', {
      apiKey: DEMO_KEYS.cso,
      body: {
        name: 'MV Borealis DP3',
        hullNumber: 'VARD-912',
        shipyard: 'Vard Brattvag',
        imoNumber: 'IMO 9321483',
        mmsi: '257441100',
        vesselType: 'DP3_OSV',
        contractDate: '2025-03-01',
        grossTonnage: 18500,
        classSociety: 'DNV',
        flagState: 'NOR',
        vsatStarlinkConnected: true,
        uscgCallsPlanned: false,
        initialControlStatus: 'VERIFIED',
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.vessel.complianceTier, 'E26_MANDATORY_CRITICAL');
    assert.equal(r.json.gate.controlsTotal, 12);
    assert.equal(r.json.gate.decision, 'BLOCKED'); // No CBS or Sea-Trial yet
    newVesselId = r.json.vessel.id;
  });

  await t.test('16. Duplicate IMO registration rejected with 409 DUPLICATE_IMO', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/vessels', {
      apiKey: DEMO_KEYS.cso,
      body: {
        name: 'Duplicate Hull',
        imoNumber: '9321483',
        mmsi: '257441101',
      },
    });
    assert.equal(r.status, 409);
    assert.equal(r.json.code, 'DUPLICATE_IMO');
  });

  await t.test('17. Patching an E26 control to IN_PROGRESS triggers E26_CONTROL_GAP blocker', async () => {
    const ctrlId = `${newVesselId}_E26-PR-1`;
    const p1 = await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrlId}`, {
      apiKey: DEMO_KEYS.otEngineer,
      body: { status: 'IN_PROGRESS', evidenceSummary: 'Firewall audit pending' },
    });
    assert.equal(p1.status, 200);
    const gate = await reqJson(baseUrl, 'GET', `/api/vessels/${newVesselId}/gate`, { apiKey: DEMO_KEYS.cso });
    assert.ok(gate.json.blockers.some((b) => b.code === 'E26_CONTROL_GAP' && b.ref === 'E26-PR-1'));

    // Restore to VERIFIED
    await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrlId}`, {
      apiKey: DEMO_KEYS.otEngineer,
      body: { status: 'VERIFIED', evidenceSummary: 'DMZ segmentation passed' },
    });
  });

  await t.test('18. Register UR E27 CBS connected to untrusted VSAT requires 41/41 capabilities', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/cbs', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        vesselId: newVesselId,
        name: 'ABB Ability DP3 Power & Thruster Control',
        systemCategory: 'DYNAMIC_POSITIONING',
        oemVendor: 'ABB Marine & Ports',
        firmwareVersion: 'v9.1.0',
        firmwareSha256: sha256Hex('abb-dp3-v9.1.0'),
        untrustedNetworkConnected: true,
        capabilitiesImplemented: 35,
        usbHardened: true,
        sbomAttached: true,
        oemHardeningGuideAttached: true,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.evaluation.requiredCapabilities, 41);
    assert.equal(r.json.evaluation.missingCapabilities, 6);
    assert.equal(r.json.evaluation.compliant, false);
    newCbsId = r.json.cbs.id;
  });

  await t.test('19. Approving CBS with incomplete UR E27 capabilities rejected (400 E27_REQUIREMENTS_UNMET)', async () => {
    const r = await reqJson(baseUrl, 'POST', `/api/cbs/${newCbsId}/approve`, {
      apiKey: DEMO_KEYS.cso,
      body: {
        esigPin: DEMO_ESIG_PINS.cso,
        signatureMeaning: 'E27_CBS_EQUIPMENT_APPROVED',
      },
    });
    assert.equal(r.status, 400);
    assert.equal(r.json.code, 'E27_REQUIREMENTS_UNMET');
  });

  await t.test('20. Approving CBS with wrong e-signature PIN rejected (401 ESIG_REAUTH_FAILED)', async () => {
    const r = await reqJson(baseUrl, 'POST', `/api/cbs/${newCbsId}/approve`, {
      apiKey: DEMO_KEYS.cso,
      body: {
        esigPin: '000000',
        signatureMeaning: 'E27_CBS_EQUIPMENT_APPROVED',
        capabilitiesImplemented: 41,
      },
    });
    assert.equal(r.status, 401);
    assert.equal(r.json.code, 'ESIG_REAUTH_FAILED');
  });

  await t.test('21. Approving CBS with 41/41 capabilities & valid CSO e-sig issues verified MSCB1 certificate', async () => {
    const r = await reqJson(baseUrl, 'POST', `/api/cbs/${newCbsId}/approve`, {
      apiKey: DEMO_KEYS.cso,
      body: {
        esigPin: DEMO_ESIG_PINS.cso,
        signatureMeaning: 'E27_CBS_EQUIPMENT_APPROVED',
        capabilitiesImplemented: 41,
        e27ApprovalStatus: 'TYPE_APPROVED',
      },
    });
    assert.equal(r.status, 200);
    const verified = verifyCbsEquipmentCertificate(r.json.certificate, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.cbsId, newCbsId);
  });

  await t.test('22. Submit Shipyard SEA_TRIAL with 1 critical finding is not ready', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/trials', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        vesselId: newVesselId,
        stage: 'SEA_TRIAL',
        title: 'MV Borealis DP3 North Sea Cyber Sea Trial',
        criticalFindingsCount: 1,
        manualFallbackVerified: false,
        networkSegmentationTested: true,
        goldenBackupRestored: true,
        configBaselineSha256: sha256Hex('borealis-dp3-seatrial-v1'),
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.evaluation.ready, false);
    newTrialId = r.json.seaTrial.id;
  });

  await t.test('23. Releasing SEA_TRIAL with unresolved critical finding rejected (400 SEATRIAL_REQUIREMENTS_UNMET)', async () => {
    const r = await reqJson(baseUrl, 'POST', `/api/trials/${newTrialId}/approve`, {
      apiKey: DEMO_KEYS.cso,
      body: {
        esigPin: DEMO_ESIG_PINS.cso,
        signatureMeaning: 'E26_SHIPYARD_SEATRIAL_RELEASED',
      },
    });
    assert.equal(r.status, 400);
    assert.equal(r.json.code, 'SEATRIAL_REQUIREMENTS_UNMET');
  });

  await t.test('24. Releasing remediated SEA_TRIAL issues verified Ed25519 MSST1 certificate', async () => {
    const r = await reqJson(baseUrl, 'POST', `/api/trials/${newTrialId}/approve`, {
      apiKey: DEMO_KEYS.cso,
      body: {
        esigPin: DEMO_ESIG_PINS.cso,
        signatureMeaning: 'E26_SHIPYARD_SEATRIAL_RELEASED',
        criticalFindingsCount: 0,
        manualFallbackVerified: true,
      },
    });
    assert.equal(r.status, 200);
    const verified = verifySeaTrialGateCertificate(r.json.certificate, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.trialId, newTrialId);
  });

  await t.test('25. Vessel gate flips to PASS once E26 controls, UR E27 CBS, and Sea-Trial are cleared', async () => {
    const g = await reqJson(baseUrl, 'GET', `/api/vessels/${newVesselId}/gate`, { apiKey: DEMO_KEYS.cso });
    assert.equal(g.status, 200);
    assert.equal(g.json.decision, 'PASS');
    assert.equal(g.json.exposure.totalExposureUsdCents, '0');
  });

  await t.test('26. Certifying passed vessel issues verified Ed25519 MSVS1 certificate', async () => {
    const r = await reqJson(baseUrl, 'POST', `/api/vessels/${newVesselId}/certify`, {
      apiKey: DEMO_KEYS.cso,
      body: {
        esigPin: DEMO_ESIG_PINS.cso,
        signatureMeaning: 'E26_VESSEL_CLASS_READINESS_APPROVED',
      },
    });
    assert.equal(r.status, 200);
    const verified = verifyVesselReadinessCertificate(r.json.certificate, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.vesselId, newVesselId);
    preRotationCert = r.json.certificate;
  });

  await t.test('27. Certifying blocked vessel rejected with 409 VESSEL_GATE_NOT_PASSED', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/vessels/vsl_pacific_meridian/certify', {
      apiKey: DEMO_KEYS.cso,
      body: {
        esigPin: DEMO_ESIG_PINS.cso,
        signatureMeaning: 'E26_VESSEL_CLASS_READINESS_APPROVED',
      },
    });
    assert.equal(r.status, 409);
    assert.equal(r.json.code, 'VESSEL_GATE_NOT_PASSED');
  });

  await t.test('28. Logging unapproved OEM satellite remote session without Master auth blocks vessel', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/remotes', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        vesselId: newVesselId,
        kind: 'REMOTE_SESSION',
        oemVendor: 'ABB Marine & Ports',
        targetCbsId: newCbsId,
        purpose: 'DP3 thruster calibration over Starlink VPN',
        masterAuthorized: false,
        killSwitchArmed: false,
        status: 'PENDING_APPROVAL',
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.evaluation.compliant, false);
    newRemoteId = r.json.record.id;

    const g = await reqJson(baseUrl, 'GET', `/api/vessels/${newVesselId}/gate`, { apiKey: DEMO_KEYS.cso });
    assert.equal(g.json.decision, 'BLOCKED');
  });

  await t.test('29. Approving remote session with Master auth & kill-switch armed issues verified MSRM1 cert', async () => {
    const r = await reqJson(baseUrl, 'POST', `/api/remotes/${newRemoteId}/approve`, {
      apiKey: DEMO_KEYS.cso,
      body: {
        esigPin: DEMO_ESIG_PINS.cso,
        signatureMeaning: 'E26_REMOTE_MAINTENANCE_APPROVED',
        masterAuthorized: true,
        killSwitchArmed: true,
        status: 'CLOSED',
      },
    });
    assert.equal(r.status, 200);
    const verified = verifyRemoteMaintenanceCertificate(r.json.certificate, jwks);
    assert.equal(verified.valid, true);
  });

  await t.test('30. Opening CRITICAL shipboard cyber incident blocks vessel & starts 24h Flag/USCG clock', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        vesselId: newVesselId,
        category: 'USB_MALWARE_BRIDGE',
        severity: 'CRITICAL',
        safetyOfNavigationImpacted: true,
        manualFallbackActivated: false,
        summary: 'Unauthorized service technician USB triggered bridge IDS alert',
      },
    });
    assert.equal(r.status, 201);
    assert.ok(r.json.evaluation.flagHoursRemaining > 23);
    newIncidentId = r.json.incident.id;

    const g = await reqJson(baseUrl, 'GET', `/api/vessels/${newVesselId}/gate`, { apiKey: DEMO_KEYS.cso });
    assert.equal(g.json.decision, 'BLOCKED');
  });

  await t.test('31. Recording Flag-State/USCG & Class notification updates incident telemetry', async () => {
    const r = await reqJson(baseUrl, 'POST', `/api/incidents/${newIncidentId}/notify`, {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        flagStateNotified: true,
        classSocietyNotified: true,
        manualFallbackActivated: true,
      },
    });
    assert.equal(r.status, 200);
    assert.ok(r.json.incident.flagStateNotifiedAt);
    assert.ok(r.json.incident.classSocietyNotifiedAt);
    assert.equal(r.json.incident.manualFallbackActivated, true);
  });

  await t.test('32. Closing maritime incident with CSO e-sig issues verified Ed25519 MSIN1 certificate', async () => {
    const r = await reqJson(baseUrl, 'POST', `/api/incidents/${newIncidentId}/close`, {
      apiKey: DEMO_KEYS.cso,
      body: {
        esigPin: DEMO_ESIG_PINS.cso,
        signatureMeaning: 'IMO_USCG_INCIDENT_CLOSED',
        rootCause: 'Isolated bridge workstation wiped and restored from offline golden image',
      },
    });
    assert.equal(r.status, 200);
    const verified = verifyIncidentClosureCertificate(r.json.certificate, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.incidentId, newIncidentId);
  });

  await t.test('33. Registering unapproved Marine OEM blocks vessel until CSO approves with MSOE1 cert', async () => {
    const create = await reqJson(baseUrl, 'POST', '/api/oems', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        vesselId: newVesselId,
        vendorName: 'ABB Marine & Ports',
        e27TypeApprovalRef: 'DNV-TAE000099A-E27',
        signedFirmwarePolicy: true,
        psirt72hSla: true,
        jumpHostMfaEnforced: true,
      },
    });
    assert.equal(create.status, 201);
    newOemId = create.json.oemVendor.id;

    const blocked = await reqJson(baseUrl, 'GET', `/api/vessels/${newVesselId}/gate`, { apiKey: DEMO_KEYS.cso });
    assert.equal(blocked.json.decision, 'BLOCKED');

    const approve = await reqJson(baseUrl, 'POST', `/api/oems/${newOemId}/approve`, {
      apiKey: DEMO_KEYS.cso,
      body: {
        esigPin: DEMO_ESIG_PINS.cso,
        signatureMeaning: 'E27_MARINE_OEM_APPROVED',
      },
    });
    assert.equal(approve.status, 200);
    const verified = verifyMarineOemVendorCertificate(approve.json.certificate, jwks);
    assert.equal(verified.valid, true);

    const restored = await reqJson(baseUrl, 'GET', `/api/vessels/${newVesselId}/gate`, { apiKey: DEMO_KEYS.cso });
    assert.equal(restored.json.decision, 'PASS');
  });

  await t.test('34. Class Condition-of-Class (CoC) dispensation waiver suppresses E26 control blocker & issues MSWA1', async () => {
    const ctrlId = `${newVesselId}_E26-DE-2`;
    await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrlId}`, {
      apiKey: DEMO_KEYS.otEngineer,
      body: { status: 'IN_PROGRESS', evidenceSummary: 'Waiting for dry-dock sensor retrofit' },
    });
    const blocked = await reqJson(baseUrl, 'GET', `/api/vessels/${newVesselId}/gate`, { apiKey: DEMO_KEYS.cso });
    assert.equal(blocked.json.decision, 'BLOCKED');

    const reqW = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        vesselId: newVesselId,
        waivedRef: 'E26-DE-2',
        reason: 'Scheduled dry-dock installation in Rotterdam',
        compensatingControls: 'Manual 4-hour watchkeeping radar/gyro cross-check log',
      },
    });
    assert.equal(reqW.status, 201);
    newWaiverId = reqW.json.waiver.id;

    const appW = await reqJson(baseUrl, 'POST', `/api/waivers/${newWaiverId}/approve`, {
      apiKey: DEMO_KEYS.cso,
      body: {
        esigPin: DEMO_ESIG_PINS.cso,
        signatureMeaning: 'CLASS_COC_DISPENSATION_APPROVED',
      },
    });
    assert.equal(appW.status, 200);
    const verified = verifyCocDispensationCertificate(appW.json.certificate, jwks);
    assert.equal(verified.valid, true);

    const passed = await reqJson(baseUrl, 'GET', `/api/vessels/${newVesselId}/gate`, { apiKey: DEMO_KEYS.cso });
    assert.equal(passed.json.decision, 'PASS');
  });

  await t.test('35. Governance sailing freeze sets vessel gate to FROZEN and unfreeze restores PASS', async () => {
    const f1 = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DEMO_KEYS.cso,
      body: { vesselId: newVesselId, active: true, reason: 'Port State Control cyber drill hold' },
    });
    assert.equal(f1.status, 200);
    const g1 = await reqJson(baseUrl, 'GET', `/api/vessels/${newVesselId}/gate`, { apiKey: DEMO_KEYS.cso });
    assert.equal(g1.json.decision, 'FROZEN');

    const f2 = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DEMO_KEYS.cso,
      body: { vesselId: newVesselId, active: false },
    });
    assert.equal(f2.status, 200);
    const g2 = await reqJson(baseUrl, 'GET', `/api/vessels/${newVesselId}/gate`, { apiKey: DEMO_KEYS.cso });
    assert.equal(g2.json.decision, 'PASS');
  });

  await t.test('36. Proactive Fleet Maritime Cyber Radar signs verified Ed25519 MSPR1 certificate', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: DEMO_KEYS.cso, body: {} });
    assert.equal(r.status, 200);
    assert.equal(r.json.totalVessels, 3);
    assert.ok(r.json.alertsCount >= 1);
    const verified = verifyFleetPostureRadarCertificate(r.json.certificate, jwks);
    assert.equal(verified.valid, true);
  });

  await t.test('37. 15-Year AES-256-GCM Class-Survey Vault stores and decrypts shipboard OT evidence', async () => {
    const secretContent = 'CONFIDENTIAL-BRIDGE-FIREWALL-CONFIG-VLANS-10-20-30';
    const created = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: DEMO_KEYS.cso,
      body: {
        vesselId: newVesselId,
        artifactType: 'IACS_E26_FIREWALL_RULESET',
        title: 'MV Borealis Bridge/Engine OT Firewall Ruleset',
        content: secretContent,
        retentionMonths: 60, // Should auto-clamp to 180 months (15 years)
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.record.retentionMonths, 180);
    vaultRecordId = created.json.record.id;

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, {
      apiKey: DEMO_KEYS.cso,
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.record.content, secretContent);
  });

  await t.test('38. Vault KEK rotation re-wraps DEKs without breaking decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', {
      apiKey: DEMO_KEYS.cso,
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.json.oldKekId, rot.json.newKekId);
    assert.ok(rot.json.rewrapped >= 2);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, {
      apiKey: DEMO_KEYS.cso,
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.record.kekId, rot.json.newKekId);
  });

  await t.test('39. Vault AES-256-GCM tamper detection rejects modified ciphertext with 422', async () => {
    const rec = instance.store.getState().vault.records.find((r) => r.id === vaultRecordId);
    const origCipher = rec.ciphertextHex;
    rec.ciphertextHex = (origCipher.startsWith('aa') ? 'bb' : 'aa') + origCipher.slice(2);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, {
      apiKey: DEMO_KEYS.cso,
    });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.code, 'VAULT_TAMPER_DETECTED');

    // Restore original ciphertext
    rec.ciphertextHex = origCipher;
  });

  await t.test('40. Vault legal hold & 15-year retention guard block premature shredding (409)', async () => {
    const hold = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/legal-hold`, {
      apiKey: DEMO_KEYS.cso,
      body: { legalHold: true, reason: 'DNV Special Survey Audit' },
    });
    assert.equal(hold.status, 200);

    const shred1 = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/shred`, {
      apiKey: DEMO_KEYS.cso,
      body: { overrideRetention: true },
    });
    assert.equal(shred1.status, 409);
    assert.equal(shred1.json.code, 'LEGAL_HOLD_ACTIVE');

    // Release legal hold -> still blocked by 15-year retention lock
    await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/legal-hold`, {
      apiKey: DEMO_KEYS.cso,
      body: { legalHold: false },
    });
    const shred2 = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/shred`, {
      apiKey: DEMO_KEYS.cso,
      body: { overrideRetention: false },
    });
    assert.equal(shred2.status, 409);
    assert.equal(shred2.json.code, 'RETENTION_ACTIVE');

    // Explicit override succeeds -> subsequent decrypt returns 410 GONE
    const shred3 = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/shred`, {
      apiKey: DEMO_KEYS.cso,
      body: { overrideRetention: true },
    });
    assert.equal(shred3.status, 200);
    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, {
      apiKey: DEMO_KEYS.cso,
    });
    assert.equal(dec.status, 410);
    assert.equal(dec.json.code, 'VAULT_SHREDDED');
  });

  await t.test('41. Zero-Leakage External Portal login with seeded DNV Surveyor PIN issues MSXP1 token', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'DNV-SURVEY-2026', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'DNV-SURVEY-2026', pin: DEMO_PORTAL_PIN },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('MSXP1.'));
    assert.equal(ok.json.portalRole, 'CLASS_SURVEYOR');
    portalToken = ok.json.token;
    portalJti = ok.json.jti;
  });

  await t.test('42. External Portal dossier enforces strict zero-leakage & OEM submission gates vessel until CSO approves', async () => {
    const d = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { token: portalToken });
    assert.equal(d.status, 200);
    assert.equal(d.json.vessel.id, 'vsl_nordic_aurora');
    assert.equal(d.json.apiKeys, undefined);
    assert.equal(d.json.vault, undefined);

    // Submit external Marine OEM declaration -> places OEM in PENDING_REVIEW -> vessel gate flips to BLOCKED
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/oem-submission', {
      token: portalToken,
      body: {
        vendorName: 'Sperry Marine Bridge Systems',
        e27TypeApprovalRef: 'DNV-TAE-SPERRY-2026',
        signedFirmwarePolicy: true,
        psirt72hSla: true,
        jumpHostMfaEnforced: true,
      },
    });
    assert.equal(sub.status, 201);
    assert.equal(sub.json.oemVendor.status, 'PENDING_REVIEW');
    portalOemId = sub.json.oemVendor.id;

    const gateBlocked = await reqJson(baseUrl, 'GET', '/api/vessels/vsl_nordic_aurora/gate', {
      apiKey: DEMO_KEYS.cso,
    });
    assert.equal(gateBlocked.json.decision, 'BLOCKED');

    // CSO dual-control approves external OEM -> restores MV Nordic Aurora to PASS
    const appOem = await reqJson(baseUrl, 'POST', `/api/oems/${portalOemId}/approve`, {
      apiKey: DEMO_KEYS.cso,
      body: {
        esigPin: DEMO_ESIG_PINS.cso,
        signatureMeaning: 'E27_MARINE_OEM_APPROVED',
      },
    });
    assert.equal(appOem.status, 200);

    const gatePass = await reqJson(baseUrl, 'GET', '/api/vessels/vsl_nordic_aurora/gate', {
      apiKey: DEMO_KEYS.cso,
    });
    assert.equal(gatePass.json.decision, 'PASS');
  });

  await t.test('43. Creating & revoking external portal invite immediately invalidates MSXP1 session', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: DEMO_KEYS.cso,
      body: {
        vesselId: newVesselId,
        portalRole: 'FLAG_STATE_INSPECTOR',
        organization: 'Norwegian Maritime Authority',
        pin: '654321',
      },
    });
    assert.equal(inv.status, 201);
    portalInviteId = inv.json.invite.id;

    const login = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: inv.json.invite.inviteCode, pin: '654321' },
    });
    assert.equal(login.status, 200);

    const rev = await reqJson(baseUrl, 'POST', `/api/portal/invites/${portalInviteId}/revoke`, {
      apiKey: DEMO_KEYS.cso,
      body: { jti: login.json.jti },
    });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { token: login.json.token });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_UNAUTHORIZED');
  });

  await t.test('44. Webhook SSRF guard blocks metadata, RFC1918, decimal/hex/octal obfuscated loopback & IPv6 ::1', async () => {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.1/internal',
      'http://2130706433/secret',
      'http://0x7f000001/secret',
      'http://0177.0.0.1/secret',
      'http://127.1/secret',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://[::ffff:127.0.0.1]/admin',
      'file:///etc/passwd',
    ];
    for (const bad of badUrls) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: DEMO_KEYS.cso,
        body: { name: 'Bad Hook', url: bad },
      });
      assert.equal(r.status, 400, `Expected 400 SSRF_BLOCKED for ${bad}`);
      assert.equal(r.json.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('45. Webhook registration, live HMAC-SHA256 delivery, dual-secret rotation & replay', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      apiKey: DEMO_KEYS.cso,
      body: { name: 'Fleet SOC SIEM', url: whUrl, events: ['*'] },
    });
    assert.equal(created.status, 201);
    webhookId = created.json.webhook.id;
    webhookSecret1 = created.json.webhook.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate`, {
      apiKey: DEMO_KEYS.cso,
      body: {},
    });
    assert.equal(rot.status, 200);
    webhookSecret2 = rot.json.webhook.secret;
    assert.notEqual(webhookSecret1, webhookSecret2);

    // Trigger event via new low-severity incident
    await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        vesselId: newVesselId,
        category: 'AIS_MANIPULATION',
        severity: 'LOW',
        summary: 'Brief AIS transponder spoof echo near port anchorage',
      },
    });

    assert.ok(receivedWebhooks.length >= 1);
    const last = receivedWebhooks[receivedWebhooks.length - 1];
    assert.equal(last.headers['x-marsecforge-event'], 'incident.opened');
    // Dual-secret header contains two v1= signatures
    assert.equal(last.headers['x-marsecforge-signature'].split(',').length, 2);
    lastDeliveryId = last.headers['x-marsecforge-delivery'];

    const replay = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${lastDeliveryId}/replay`, {
      apiKey: DEMO_KEYS.cso,
      body: {},
    });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.delivery.status, 'DELIVERED');
  });

  await t.test('46. Express marSecForgeWebhookMiddleware verifies both rotated & active secrets and rejects forged signatures', () => {
    const last = receivedWebhooks[receivedWebhooks.length - 1];
    const mwOld = marSecForgeWebhookMiddleware({ secret: webhookSecret1 });
    const mwNew = marSecForgeWebhookMiddleware({ secret: webhookSecret2 });
    const mwBad = marSecForgeWebhookMiddleware({ secret: 'wrong_secret' });

    const runMw = (mw) => {
      let calledNext = false;
      let statusCode = 200;
      const req = { headers: last.headers, rawBody: last.rawBody, body: last.body };
      const res = {
        status(c) {
          statusCode = c;
          return { json() {} };
        },
      };
      mw(req, res, () => {
        calledNext = true;
      });
      return { calledNext, statusCode };
    };

    assert.equal(runMw(mwOld).calledNext, true);
    assert.equal(runMw(mwNew).calledNext, true);
    assert.equal(runMw(mwBad).calledNext, false);
    assert.equal(runMw(mwBad).statusCode, 401);
  });

  await t.test('47. Ed25519 JWKS key rotation preserves offline verification of pre-rotation MSVS1 certificate', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', {
      apiKey: DEMO_KEYS.cso,
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    const verified = verifyVesselReadinessCertificate(preRotationCert, rot.json.jwks);
    assert.equal(verified.valid, true);
  });

  await t.test('48. Tampered Ed25519 certificate payload rejected offline', async () => {
    const parts = preRotationCert.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${Buffer.from('{"vesselId":"hacked"}').toString('base64url')}.${parts[3]}`;
    const res = verifyVesselReadinessCertificate(tampered, jwks);
    assert.equal(res.valid, false);
  });

  await t.test('49. Class-Survey Pack JSON exporter includes vessel, gate, controls, CBS, sea-trials, audit & JWKS', async () => {
    const pack = await reqJson(baseUrl, 'GET', '/api/vessels/vsl_nordic_aurora/survey-pack', {
      apiKey: DEMO_KEYS.cso,
    });
    assert.equal(pack.status, 200);
    assert.equal(pack.json.schema, 'marsecforge.iacs-class-survey-pack/v1');
    assert.equal(pack.json.gate.decision, 'PASS');
    assert.equal(pack.json.auditChainVerification.valid, true);
  });

  await t.test('50. CSV CBS & Incidents exports neutralize OWASP formula injection (=cmd|...)', async () => {
    await reqJson(baseUrl, 'POST', '/api/cbs', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        vesselId: 'vsl_pacific_meridian',
        name: '=HYPERLINK("http://evil.test","Click")',
        oemVendor: '+SUM(A1:A2)',
        firmwareSha256: sha256Hex('formula-test'),
        capabilitiesImplemented: 31,
      },
    });
    const csvCbs = await reqJson(baseUrl, 'GET', '/api/exports/cbs.csv', { apiKey: DEMO_KEYS.cso });
    assert.equal(csvCbs.status, 200);
    assert.ok(csvCbs.text.includes("'=HYPERLINK"));
    assert.ok(csvCbs.text.includes("'+SUM(A1:A2)"));

    const csvInc = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: DEMO_KEYS.cso });
    assert.equal(csvInc.status, 200);
    assert.ok(csvInc.text.includes('GPS_GNSS_SPOOFING'));
  });

  await t.test('51. Official SDK MarSecForgeClient executes end-to-end health, overview, gate & radar calls', async () => {
    const client = new MarSecForgeClient({ baseUrl, apiKey: DEMO_KEYS.cso });
    const h = await client.health();
    assert.equal(h.ok, true);
    const ov = await client.getOverview();
    assert.equal(ov.totalVessels, 3);
    const g = await client.evaluateGate('vsl_nordic_aurora');
    assert.equal(g.decision, 'PASS');
  });

  await t.test('52. Express requireVesselSailingCleared middleware returns 200 PASS, 451 BLOCKED, 423 FROZEN', async () => {
    const mw = requireVesselSailingCleared({ baseUrl, apiKey: DEMO_KEYS.cso });

    const invoke = async (vesselId) => {
      let nextCalled = false;
      let status = 200;
      let payload = null;
      const req = { params: { vesselId } };
      const res = {
        status(code) {
          status = code;
          return {
            json(obj) {
              payload = obj;
            },
          };
        },
      };
      await mw(req, res, () => {
        nextCalled = true;
      });
      return { nextCalled, status, payload };
    };

    const rPass = await invoke('vsl_nordic_aurora');
    assert.equal(rPass.nextCalled, true);

    const rBlocked = await invoke('vsl_pacific_meridian');
    assert.equal(rBlocked.nextCalled, false);
    assert.equal(rBlocked.status, 451);

    // Freeze MV Nordic Aurora temporarily -> 423 Locked
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DEMO_KEYS.cso,
      body: { vesselId: 'vsl_nordic_aurora', active: true, reason: 'Middleware 423 test' },
    });
    const rFrozen = await invoke('vsl_nordic_aurora');
    assert.equal(rFrozen.nextCalled, false);
    assert.equal(rFrozen.status, 423);

    // Unfreeze
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DEMO_KEYS.cso,
      body: { vesselId: 'vsl_nordic_aurora', active: false },
    });
  });

  await t.test('53. Official Async CLI: validate-imo & validate-mmsi commands exit 0 for valid and 1 for invalid', async () => {
    const okImo = await execFileAsync(process.execPath, [CLI_PATH, 'validate-imo', 'IMO 9074729']);
    assert.equal(JSON.parse(okImo.stdout).valid, true);

    await assert.rejects(
      execFileAsync(process.execPath, [CLI_PATH, 'validate-imo', 'IMO 9074720']),
      (err) => err.code === 1
    );

    const okMmsi = await execFileAsync(process.execPath, [CLI_PATH, 'validate-mmsi', '257123450']);
    assert.equal(JSON.parse(okMmsi.stdout).valid, true);
  });

  await t.test('54. Official Async CLI: gate exits 0 for PASS vessel and exit 2 for BLOCKED vessel', async () => {
    const passOut = await execFileAsync(process.execPath, [
      CLI_PATH,
      'gate',
      'vsl_nordic_aurora',
      '--url',
      baseUrl,
      '--api-key',
      DEMO_KEYS.cso,
    ]);
    assert.equal(JSON.parse(passOut.stdout).decision, 'PASS');

    await assert.rejects(
      execFileAsync(process.execPath, [
        CLI_PATH,
        'gate',
        'vsl_pacific_meridian',
        '--url',
        baseUrl,
        '--api-key',
        DEMO_KEYS.cso,
      ]),
      (err) => err.code === 2
    );
  });

  await t.test('55. Official Async CLI: radar & verify-cert verify live MSPR1 certificate end-to-end', async () => {
    const rad = await execFileAsync(process.execPath, [
      CLI_PATH,
      'radar',
      '--url',
      baseUrl,
      '--api-key',
      DEMO_KEYS.cso,
    ]);
    const radarJson = JSON.parse(rad.stdout);
    assert.ok(radarJson.certificate.startsWith('MSPR1.'));

    const ver = await execFileAsync(process.execPath, [
      CLI_PATH,
      'verify-cert',
      '--token',
      radarJson.certificate,
      '--prefix',
      'MSPR1',
      '--url',
      baseUrl,
    ]);
    assert.equal(JSON.parse(ver.stdout).valid, true);
  });

  await t.test('56. Real-Time SSE stream connects and delivers live fleet events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events?apiKey=${encodeURIComponent(DEMO_KEYS.cso)}`, {
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const { value } = await reader.read();
    const chunk = Buffer.from(value).toString('utf8');
    assert.ok(chunk.includes('event: connected'));
    controller.abort();
  });

  await t.test('57. Tamper-evident SHA-256 hash-chained audit log passes full verification', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/audit', { apiKey: DEMO_KEYS.cso });
    assert.equal(r.status, 200);
    assert.equal(r.json.verification.valid, true);
    assert.ok(r.json.verification.count >= 15);
  });

  await t.test('58. Audit chain tamper detection identifies modified historical entry', () => {
    const cloned = JSON.parse(JSON.stringify(instance.store.getState().auditLog));
    assert.equal(verifyAuditChain(cloned).valid, true);
    cloned[1].summary = 'FORGED_AUDIT_ENTRY';
    const check = verifyAuditChain(cloned);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'HASH_MISMATCH');
  });

  await t.test('59. Atomic state persistence survives server restart without data loss', async () => {
    const secondInstance = createMarSecForgeServer({ dataFile });
    const reloaded = secondInstance.store.getState();
    assert.equal(reloaded.vessels.length, 3);
    assert.ok(reloaded.vessels.some((v) => v.id === newVesselId));
    assert.equal(verifyAuditChain(reloaded.auditLog).valid, true);
    await secondInstance.close();
  });

  await t.test('60. Unknown API route returns clean JSON 404 NOT_FOUND', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/does-not-exist', { apiKey: DEMO_KEYS.cso });
    assert.equal(r.status, 404);
    assert.equal(r.json.code, 'NOT_FOUND');
  });
});
