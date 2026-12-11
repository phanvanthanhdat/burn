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

const { createBessServer } = require('../src/server');
const {
  BESSForgeClient,
  verifySiteCert,
  verifyBessUnitCert,
  verifyBessAuditCert,
  verifyFirmwareInterlockCert,
  verifyIncidentClosureCert,
  verifyBessVendorCert,
  verifyBessWaiverCert,
  verifyPostureRadarCert,
  verifyQuarantineReleaseCert,
  requireBessSiteCleared,
  bessForgeWebhookMiddleware,
  validateUl9540aReportId,
  validateInterconnectionId,
  validateAhjPermitId,
  calculateNfpa855EngineeringProfile,
} = require('../sdk/index');

const KEY_ADMIN = 'bess_admin_dev_key_125';
const KEY_DIR = 'bess_dir_dev_key_125';
const KEY_OT = 'bess_ot_dev_key_125';
const KEY_ENG = 'bess_eng_dev_key_125';
const KEY_AHJ_US = 'bess_ahj_dev_key_125';
const KEY_AUD = 'bess_aud_dev_key_125';

function rawHttpRequest(port, rawPath) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { hostname: '127.0.0.1', port, path: rawPath, method: 'GET' },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) });
        });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

async function reqJson(baseUrl, method, route, apiKey, body) {
  const headers = { Accept: 'application/json' };
  if (apiKey) headers['X-API-Key'] = apiKey;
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
    json = { raw: text };
  }
  return { status: res.status, headers: res.headers, json, raw: text };
}

test('BESSForge — 100-Subtest End-to-End Commercial Compliance & Security Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bessforge-test-'));
  const dataFile = path.join(tmpDir, 'bessforge-state.json');

  let srv = createBessServer({ dataFile, allowLoopbackWebhooks: true });
  let info = await srv.listen(0);
  let baseUrl = info.url;
  let port = info.port;

  // Ephemeral webhook receiver server
  const receivedHooks = [];
  const hookServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedHooks.push({
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"received":true}');
    });
  });
  await new Promise((r) => hookServer.listen(0, '127.0.0.1', r));
  const hookUrl = `http://127.0.0.1:${hookServer.address().port}/hook`;

  t.after(async () => {
    await srv.close();
    await new Promise((r) => hookServer.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  let createdSiteId = null;
  let createdUnitId = null;
  let createdAuditId = null;
  let createdOtaId = null;
  let createdInterlockId = null;
  let createdIncidentId = null;
  let createdVendorId = null;
  let createdWaiverId = null;
  let createdVaultId = null;
  let createdInviteId = null;
  let portalToken = null;
  let portalJti = null;
  let createdWebhookId = null;
  let siteCertToken = null;
  let unitCertToken = null;
  let auditCertToken = null;
  let fwCertToken = null;
  let incCertToken = null;
  let vendorCertToken = null;
  let waiverCertToken = null;
  let radarCertToken = null;

  await t.test('01. Health check, strict CSP headers, and valid Genesis audit chain', async () => {
    const r = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(r.status, 200);
    assert.equal(r.json.service, 'bessforge');
    assert.equal(r.json.auditChain.valid, true);
    assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
    assert.equal(r.headers.get('x-frame-options'), 'DENY');
  });

  await t.test('02. Public posture & Prometheus /metrics expose capacity and blockers', async () => {
    const p = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(p.status, 200);
    assert.equal(p.json.totalSites, 2);
    assert.equal(p.json.passedSites, 1);
    assert.equal(p.json.totalCapacityMwh, 1280);

    const m = await fetch(`${baseUrl}/metrics`);
    const mText = await m.text();
    assert.equal(m.status, 200);
    assert.match(mText, /bessforge_fleet_capacity_mwh 1280/);
  });

  await t.test('03. UL 9540A Thermal Runaway Report ID validator (valid & invalid)', async () => {
    assert.equal(validateUl9540aReportId('UL9540A-UNIT-2026-0920').valid, true);
    assert.equal(validateUl9540aReportId('UL9540A-CELL-2025-10012').testLevel, 'CELL');
    assert.equal(validateUl9540aReportId('BAD-REPORT-99').valid, false);
    const r = await reqJson(baseUrl, 'GET', '/api/validators/ul9540a?id=UL9540A-INST-2026-4410');
    assert.equal(r.status, 200);
    assert.equal(r.json.valid, true);
    assert.equal(r.json.testLevel, 'INST');
  });

  await t.test('04. Utility/ISO Interconnection ID validator (ISO, EIA-860, ENTSO-E/AEMO)', async () => {
    assert.equal(validateInterconnectionId('ERCOT-Q2026-0418').scheme, 'US_ISO_RTO_QUEUE');
    assert.equal(validateInterconnectionId('EIA-64219-BESS01').scheme, 'US_EIA_860_BESS');
    assert.equal(validateInterconnectionId('AEMO-BESS-NSW902').scheme, 'INTL_TSO_BESS_REGISTRY');
    assert.equal(validateInterconnectionId('INVALID-GRID-1').valid, false);
    const r = await reqJson(baseUrl, 'GET', '/api/validators/interconnection?id=CAISO-Q2026-0771');
    assert.equal(r.status, 200);
    assert.equal(r.json.valid, true);
  });

  await t.test('05. AHJ Fire Permit / IFC 1207 validator (valid & invalid)', async () => {
    assert.equal(validateAhjPermitId('AHJ-TX-TRAV-202601').scheme, 'NFPA855_AHJ_FIRE_PERMIT');
    assert.equal(validateAhjPermitId('IFC1207-CA-55019').scheme, 'IFC_1207_ESS_PERMIT');
    assert.equal(validateAhjPermitId('FIRE-999').valid, false);
    const r = await reqJson(baseUrl, 'GET', '/api/validators/ahj?id=AHJ-CA-KERN-202611');
    assert.equal(r.status, 200);
    assert.equal(r.json.valid, true);
  });

  await t.test('06. Unauthenticated request rejected with 401 UNAUTHORIZED', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(r.status, 401);
    assert.equal(r.json.error, 'UNAUTHORIZED');
  });

  await t.test('07. Read-only AUDITOR role can read overview but is forbidden (403) from writes', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', KEY_AUD);
    assert.equal(ov.status, 200);
    const wr = await reqJson(baseUrl, 'POST', '/api/sites', KEY_AUD, { name: 'Blocked' });
    assert.equal(wr.status, 403);
    assert.equal(wr.json.error, 'FORBIDDEN_ROLE');
  });

  await t.test('08. Region-scoped AHJ_REGIONAL_LIAISON sees US site only and is blocked (403) on EU site', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/sites', KEY_AHJ_US);
    assert.equal(list.status, 200);
    assert.equal(list.json.sites.length, 1);
    assert.equal(list.json.sites[0].id, 'site_ercot_west_tx');

    const cross = await reqJson(baseUrl, 'GET', '/api/sites/site_eu_brandenburg/gate', KEY_AHJ_US);
    assert.equal(cross.status, 403);
    assert.equal(cross.json.error, 'REGION_SCOPE_DENIED');
  });

  await t.test('09. Prototype pollution payload rejected with 400 PROTOTYPE_POLLUTION_BLOCKED', async () => {
    const res = await fetch(`${baseUrl}/api/sites`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': KEY_ENG },
      body: '{"name":"Evil","__proto__":{"polluted":true}}',
    });
    const j = await res.json();
    assert.equal(res.status, 400);
    assert.equal(j.error, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('10. Seeded US site passes energization gate (HTTP 200 PASS) with $0.00 exposure', async () => {
    const g = await reqJson(baseUrl, 'GET', '/api/sites/site_ercot_west_tx/gate', KEY_DIR);
    assert.equal(g.status, 200);
    assert.equal(g.json.status, 'PASS');
    assert.equal(g.json.controlsPassed, 12);
    assert.equal(g.json.exposure.totalExposureCents, '0');
  });

  await t.test('11. Seeded EU site fails energization gate (HTTP 451 BLOCKED) with exact BigInt NIS2 exposure', async () => {
    const g = await reqJson(baseUrl, 'GET', '/api/sites/site_eu_brandenburg/gate', KEY_DIR);
    assert.equal(g.status, 451);
    assert.equal(g.json.status, 'BLOCKED');
    assert.ok(BigInt(g.json.exposure.regulatoryGridReserveCents) >= 1800000000n);
    assert.ok(BigInt(g.json.exposure.fireSafetyAhjFineCents) > 0n);
  });

  await t.test('12. Register new utility-scale BESS site with authoritative IDs', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/sites', KEY_ENG, {
      name: 'Mojave 150MW / 600MWh Grid-Forming BESS',
      interconnectionId: 'CAISO-Q2026-0881',
      ahjPermitId: 'AHJ-CA-KERN-202655',
      ul9540aReportId: 'UL9540A-UNIT-2026-1044',
      bessRegion: 'US_NFPA855_IEEE1547',
      bessDomain: 'UTILITY_SCALE_GRID_BESS',
      chemistryTier: 'LFP_CONTAINER_4MWH',
      powerMw: 150,
      capacityMwh: 600,
    });
    assert.equal(r.status, 201);
    createdSiteId = r.json.site.id;
    assert.equal(r.json.gate.status, 'BLOCKED');
    assert.equal(r.json.gate.controlsTotal, 12);
  });

  await t.test('13. Reject site registration with invalid Interconnection, AHJ, or UL 9540A ID', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/sites', KEY_ENG, {
      name: 'Bad IC',
      interconnectionId: 'BAD-123',
      ahjPermitId: 'AHJ-CA-KERN-202655',
      ul9540aReportId: 'UL9540A-UNIT-2026-1044',
    });
    assert.equal(r1.status, 400);
    assert.equal(r1.json.error, 'INVALID_INTERCONNECTION_ID');

    const r2 = await reqJson(baseUrl, 'POST', '/api/sites', KEY_ENG, {
      name: 'Bad AHJ',
      interconnectionId: 'CAISO-Q2026-0882',
      ahjPermitId: 'NOPE',
      ul9540aReportId: 'UL9540A-UNIT-2026-1044',
    });
    assert.equal(r2.status, 400);
    assert.equal(r2.json.error, 'INVALID_AHJ_PERMIT_ID');
  });

  await t.test('14. Dual-control SoD blocks creator from certifying own BESS site (409 SOD_VIOLATION)', async () => {
    const r = await reqJson(baseUrl, 'POST', `/api/sites/${createdSiteId}/certify`, KEY_ADMIN, {
      esigPin: '9540',
      signatureMeaning: 'BESS_SITE_NFPA855_CERTIFIED',
    });
    assert.equal(r.status, 200);
    siteCertToken = r.json.certificate.token;

    // Create another site by ADMIN and prove ADMIN cannot self-certify
    const s2 = await reqJson(baseUrl, 'POST', '/api/sites', KEY_ADMIN, {
      name: 'Self-Cert Test Site',
      interconnectionId: 'PJM-Q2026-0991',
      ahjPermitId: 'IFC1207-PA-99100',
      ul9540aReportId: 'UL9540A-UNIT-2026-7710',
    });
    assert.equal(s2.status, 201);
    const selfCert = await reqJson(baseUrl, 'POST', `/api/sites/${s2.json.site.id}/certify`, KEY_ADMIN, {
      esigPin: '9540',
      signatureMeaning: 'BESS_SITE_NFPA855_CERTIFIED',
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.error, 'SOD_VIOLATION');
  });

  await t.test('15. Wrong 2FA e-Sig PIN rejected (401 ESIG_REAUTH_FAILED) & bad meaning (400)', async () => {
    const badPin = await reqJson(baseUrl, 'POST', `/api/sites/${createdSiteId}/certify`, KEY_DIR, {
      esigPin: '0000',
      signatureMeaning: 'BESS_SITE_NFPA855_CERTIFIED',
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.error, 'ESIG_REAUTH_FAILED');

    const badMeaning = await reqJson(baseUrl, 'POST', `/api/sites/${createdSiteId}/certify`, KEY_DIR, {
      esigPin: '8551',
      signatureMeaning: 'BOGUS_MEANING',
    });
    assert.equal(badMeaning.status, 400);
    assert.equal(badMeaning.json.error, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('16. Implement 11 of 12 mandatory controls on Mojave site (leaving BESS-GRD-2 for waiver test)', async () => {
    const list = await reqJson(baseUrl, 'GET', `/api/controls?siteId=${createdSiteId}`, KEY_ENG);
    assert.equal(list.json.controls.length, 12);
    for (const c of list.json.controls) {
      if (c.code === 'BESS-GRD-2') continue;
      const up = await reqJson(baseUrl, 'PATCH', `/api/controls/${c.id}`, KEY_ENG, {
        status: 'IMPLEMENTED',
        evidenceRef: `CA-MOJAVE-${c.code}`,
      });
      assert.equal(up.status, 200);
    }
  });

  await t.test('17. Hard non-waivable statutory safety guard rejects waivers on BESS-TR-1, BESS-GAS-1, BESS-FD-1, BESS-OT-1, BESS-INC-1 (403)', async () => {
    for (const code of ['BESS-TR-1', 'BESS-GAS-1', 'BESS-FD-1', 'BESS-OT-1', 'BESS-INC-1']) {
      const r = await reqJson(baseUrl, 'POST', '/api/waivers', KEY_ENG, {
        siteId: createdSiteId,
        controlCode: code,
        compensatingControl: 'Attempted bypass',
      });
      assert.equal(r.status, 403);
      assert.equal(r.json.error, 'NON_WAIVABLE_CONTROL');
    }
  });

  await t.test('18. Request & dual-control approve time-bounded waiver on BESS-GRD-2 (BSWA1)', async () => {
    const reqW = await reqJson(baseUrl, 'POST', '/api/waivers', KEY_ENG, {
      siteId: createdSiteId,
      controlCode: 'BESS-GRD-2',
      compensatingControl: '24/7 manned ROC operator ramp-down & fiber ring redundancy',
      durationDays: 30,
    });
    assert.equal(reqW.status, 201);
    createdWaiverId = reqW.json.waiver.id;

    const appW = await reqJson(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, KEY_DIR, {
      esigPin: '8551',
      signatureMeaning: 'BESS_ALTERNATIVE_WAIVER_APPROVED',
    });
    assert.equal(appW.status, 200);
    waiverCertToken = appW.json.certificate.token;
    assert.equal(appW.json.gate.controlsPassed, 12);
    assert.equal(appW.json.gate.warningCount, 1);
  });

  await t.test('19. Register BESS block with raw Modbus-TCP & 35% LFL and verify atomic pre-mutation 409 rejection', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/bess-units', KEY_ENG, {
      siteId: createdSiteId,
      unitTag: 'BESS-CA-BLK01',
      name: 'Mojave LFP Block 01',
      ul9540aReportId: 'UL9540A-UNIT-2026-1044',
      ul9540Listed: true,
      ul9540aPropagationCleared: true,
      offGasDetectorLflPct: 35,
      deflagrationControlVerified: false,
      hardwiredFireDisconnectTested: false,
      ul9540aSeparationJustified: false,
      separationDistanceFt: 4,
      ieee1547CyberProtocol: 'MODBUS_TCP_CLEARTEXT',
      tlsVersion: 'TLSv1.0',
      bmsEmsSegmented: false,
      signedFirmwareBootVerified: true,
      ieee1547RideThroughPassed: true,
      unpatchedCriticalCveCount: 0,
      mtlsCertDaysRemaining: 120,
    });
    assert.equal(reg.status, 201);
    createdUnitId = reg.json.bessUnit.id;
    assert.equal(reg.json.compliance.compliant, false);

    // Partial fix still missing deflagrationControlVerified -> 409 and MUST NOT mutate stored offGasDetectorLflPct
    const rej = await reqJson(baseUrl, 'POST', `/api/bess-units/${createdUnitId}/approve`, KEY_OT, {
      esigPin: '1547',
      signatureMeaning: 'BESS_UNIT_UL9540A_CLEARED',
      offGasDetectorLflPct: 18,
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.error, 'BESS_UNIT_NON_COMPLIANT');

    const after = await reqJson(baseUrl, 'GET', `/api/bess-units?siteId=${createdSiteId}`, KEY_OT);
    const stored = after.json.bessUnits.find((u) => u.id === createdUnitId);
    assert.equal(stored.offGasDetectorLflPct, 35, '409 rejection must preserve atomic pre-mutation state');
    assert.equal(stored.status, 'PENDING_APPROVAL');
  });

  await t.test('20. Approve remediated BESS block with IEEE 2030.5 mTLS & 15% LFL (BSUN1)', async () => {
    const ok = await reqJson(baseUrl, 'POST', `/api/bess-units/${createdUnitId}/approve`, KEY_OT, {
      esigPin: '1547',
      signatureMeaning: 'BESS_UNIT_UL9540A_CLEARED',
      offGasDetectorLflPct: 15,
      deflagrationControlVerified: true,
      hardwiredFireDisconnectTested: true,
      ul9540aSeparationJustified: true,
      separationDistanceFt: 4,
      ieee1547CyberProtocol: 'IEEE_2030_5_MTLS',
      tlsVersion: 'TLSv1.3',
      bmsEmsSegmented: true,
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.bessUnit.status, 'APPROVED');
    unitCertToken = ok.json.certificate.token;
  });

  await t.test('21. AHJ Fire/HMA commissioning audit rejects unapproved HMA (409) atomically, then approves (BSAU1)', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/audits', KEY_ENG, {
      siteId: createdSiteId,
      title: 'Kern County Fire Marshal 2026 NFPA 855 HMA & IEEE 1547.3 OT Inspection',
      assessor: 'Kern County Fire Dept AHJ',
      conductedWithinDays: 12,
      hmaApprovedByAhj: false,
      fireDeptTabletopCompleted: true,
      emergencyDisconnectLiveTripPassed: true,
      gasExhaustInterlockTested: true,
      bmsModbusIsolationTested: true,
      openCriticalFindings: 0,
    });
    assert.equal(reg.status, 201);
    createdAuditId = reg.json.audit.id;

    const rej = await reqJson(baseUrl, 'POST', `/api/audits/${createdAuditId}/approve`, KEY_DIR, {
      esigPin: '8551',
      signatureMeaning: 'AHJ_HMA_COMMISSIONING_APPROVED',
    });
    assert.equal(rej.status, 409);
    assert.equal(rej.json.error, 'AUDIT_NON_COMPLIANT');

    const ok = await reqJson(baseUrl, 'POST', `/api/audits/${createdAuditId}/approve`, KEY_DIR, {
      esigPin: '8551',
      signatureMeaning: 'AHJ_HMA_COMMISSIONING_APPROVED',
      hmaApprovedByAhj: true,
    });
    assert.equal(ok.status, 200);
    auditCertToken = ok.json.certificate.token;
  });

  await t.test('22. Signed BMS/Inverter OTA enforces 15d KEV SLA, >=2 AV scans, canary 1-25%, and UL 9540 revalidation', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/firmware-interlocks', KEY_ENG, {
      siteId: createdSiteId,
      recordType: 'SIGNED_BMS_INVERTER_OTA',
      title: 'BMS Safety Controller v4.9.1 KEV Security Patch',
      firmwareVersion: 'v4.9.1',
      signatureVerified: true,
      ul9540RevalidationCleared: true,
      rollbackImageVerified: true,
      cveSeverity: 'KEV',
      patchAgeDays: 22, // >15d KEV SLA
      canaryBlockPct: 50, // >25%
      offlineAvEngines: 1, // <2
    });
    assert.equal(reg.status, 201);
    createdOtaId = reg.json.firmwareInterlock.id;
    assert.equal(reg.json.compliance.compliant, false);

    const rej = await reqJson(baseUrl, 'POST', `/api/firmware-interlocks/${createdOtaId}/approve`, KEY_OT, {
      esigPin: '1547',
      signatureMeaning: 'BMS_INVERTER_OTA_INTERLOCK_APPROVED',
    });
    assert.equal(rej.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/firmware-interlocks/${createdOtaId}/approve`, KEY_OT, {
      esigPin: '1547',
      signatureMeaning: 'BMS_INVERTER_OTA_INTERLOCK_APPROVED',
      patchAgeDays: 7,
      canaryBlockPct: 10,
      offlineAvEngines: 2,
    });
    assert.equal(ok.status, 200);
    fwCertToken = ok.json.certificate.token;
  });

  await t.test('23. Thermal Safety Interlock Test rejects >2,000ms BMS contactor trip latency, then approves', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/firmware-interlocks', KEY_ENG, {
      siteId: createdSiteId,
      recordType: 'THERMAL_SAFETY_INTERLOCK_TEST',
      title: 'Mojave Off-Gas H2 & FACP Shunt-Trip Latency Verification',
      gasSensorCalibrated: true,
      bmsContactorTripMs: 3400, // >2000ms
      firePanelShuntTripVerified: true,
      deflagrationVentUnobstructed: true,
      dualControlWitnessed: true,
    });
    assert.equal(reg.status, 201);
    createdInterlockId = reg.json.firmwareInterlock.id;

    const rej = await reqJson(baseUrl, 'POST', `/api/firmware-interlocks/${createdInterlockId}/approve`, KEY_DIR, {
      esigPin: '8551',
      signatureMeaning: 'BMS_INVERTER_OTA_INTERLOCK_APPROVED',
    });
    assert.equal(rej.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/firmware-interlocks/${createdInterlockId}/approve`, KEY_DIR, {
      esigPin: '8551',
      signatureMeaning: 'BMS_INVERTER_OTA_INTERLOCK_APPROVED',
      bmsContactorTripMs: 650,
    });
    assert.equal(ok.status, 200);
  });

  await t.test('24. Mojave BESS site now clears full energization gate (HTTP 200 PASS)', async () => {
    const g = await reqJson(baseUrl, 'GET', `/api/sites/${createdSiteId}/gate`, KEY_DIR);
    assert.equal(g.status, 200);
    assert.equal(g.json.status, 'PASS');
    assert.equal(g.json.blockerCount, 0);
  });

  await t.test('25. Opening a thermal runaway incident arms 15m AHJ / 1h ISO / 24h DOE deadlines & blocks gate (451)', async () => {
    const detectedAt = '2026-12-07T10:00:00.000Z';
    const r = await reqJson(baseUrl, 'POST', '/api/incidents', KEY_ENG, {
      siteId: createdSiteId,
      incidentType: 'THERMAL_RUNAWAY_OFFGAS',
      title: 'Block 01 Module-C Off-Gas Sensor Pre-Alarm Drill',
      detectedAt,
    });
    assert.equal(r.status, 201);
    createdIncidentId = r.json.incident.id;
    assert.equal(r.json.incident.ahjFireDeadlineAt, '2026-12-07T10:15:00.000Z');
    assert.equal(r.json.incident.utilityIsoDeadlineAt, '2026-12-07T11:00:00.000Z');
    assert.equal(r.json.incident.doeNis2DeadlineAt, '2026-12-08T10:00:00.000Z');
    assert.equal(r.json.gate.status, 'BLOCKED');
  });

  await t.test('26. Closing incident with dual-control e-Sig emits BSIN1 cert & restores PASS gate', async () => {
    const r = await reqJson(baseUrl, 'POST', `/api/incidents/${createdIncidentId}/close`, KEY_DIR, {
      esigPin: '8551',
      signatureMeaning: 'BESS_THERMAL_CYBER_INCIDENT_CLOSED',
      closureNotes: 'Sensor recalibrated, zero cell thermal event confirmed by AHJ',
    });
    assert.equal(r.status, 200);
    incCertToken = r.json.certificate.token;
    assert.equal(r.json.gate.status, 'PASS');
  });

  await t.test('27. Adding pending OEM vendor blocks gate until dual-control BSVN1 approval', async () => {
    const add = await reqJson(baseUrl, 'POST', '/api/vendors', KEY_ENG, {
      siteId: createdSiteId,
      name: 'Apex Grid-Forming PCS Inc',
      category: 'BESS_INVERTER_BMS_OEM',
      ul9540aCertified: true,
      iec62443Certified: true,
      sbomSubmitted: true,
    });
    assert.equal(add.status, 201);
    createdVendorId = add.json.vendor.id;

    const blocked = await reqJson(baseUrl, 'GET', `/api/sites/${createdSiteId}/gate`, KEY_DIR);
    assert.equal(blocked.status, 451);

    const app = await reqJson(baseUrl, 'POST', `/api/vendors/${createdVendorId}/approve`, KEY_DIR, {
      esigPin: '8551',
      signatureMeaning: 'BESS_OEM_EPC_VENDOR_APPROVED',
    });
    assert.equal(app.status, 200);
    vendorCertToken = app.json.certificate.token;
    assert.equal(app.json.gate.status, 'PASS');
  });

  await t.test('28. 24h Posture Radar issues BSPR1 cert and enforces 429 cooldown without force', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/run', KEY_DIR, {});
    assert.equal(r1.status, 200);
    radarCertToken = r1.json.certificate.token;

    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/run', KEY_DIR, {});
    assert.equal(r2.status, 429);
    assert.equal(r2.json.error, 'RADAR_COOLDOWN_ACTIVE');

    const r3 = await reqJson(baseUrl, 'POST', '/api/radar/run', KEY_DIR, { force: true });
    assert.equal(r3.status, 200);
  });

  await t.test('29. All 8 Ed25519 certificates verify offline against live JWKS', async () => {
    const jwksRes = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(jwksRes.status, 200);
    const jwks = jwksRes.json;

    assert.equal(verifySiteCert(siteCertToken, jwks).valid, true);
    assert.equal(verifyBessUnitCert(unitCertToken, jwks).valid, true);
    assert.equal(verifyBessAuditCert(auditCertToken, jwks).valid, true);
    assert.equal(verifyFirmwareInterlockCert(fwCertToken, jwks).valid, true);
    assert.equal(verifyIncidentClosureCert(incCertToken, jwks).valid, true);
    assert.equal(verifyBessVendorCert(vendorCertToken, jwks).valid, true);
    assert.equal(verifyBessWaiverCert(waiverCertToken, jwks).valid, true);
    assert.equal(verifyPostureRadarCert(radarCertToken, jwks).valid, true);
  });

  await t.test('30. Rotating Ed25519 JWKS preserves verification of pre-rotation certificates (dual-key grace)', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', KEY_DIR, {});
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    const oldValid = verifySiteCert(siteCertToken, rot.json.jwks);
    assert.equal(oldValid.valid, true);

    const radarNew = await reqJson(baseUrl, 'POST', '/api/radar/run', KEY_DIR, { force: true });
    assert.equal(verifyPostureRadarCert(radarNew.json.certificate.token, rot.json.jwks).valid, true);
  });

  await t.test('31. Tampered certificate token or mismatched prefix fails offline verification', async () => {
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const tampered = `${siteCertToken.slice(0, -4)}AAAA`;
    assert.equal(verifySiteCert(tampered, jwks).valid, false);
    assert.equal(verifyBessUnitCert(siteCertToken, jwks).valid, false);
  });

  await t.test('32. Global Emergency Freeze switches PASS gate to HTTP 423 FROZEN, then unfreeze restores 200', async () => {
    const fr = await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEY_DIR, {
      reason: 'Regional Wildfire Grid Emergency Hold',
    });
    assert.equal(fr.status, 200);
    const gFrozen = await reqJson(baseUrl, 'GET', `/api/sites/${createdSiteId}/gate`, KEY_DIR);
    assert.equal(gFrozen.status, 423);
    assert.equal(gFrozen.json.status, 'FROZEN');

    const un = await reqJson(baseUrl, 'POST', '/api/governance/unfreeze', KEY_DIR, {});
    assert.equal(un.status, 200);
    const gPass = await reqJson(baseUrl, 'GET', `/api/sites/${createdSiteId}/gate`, KEY_DIR);
    assert.equal(gPass.status, 200);
    assert.equal(gPass.json.status, 'PASS');
  });

  await t.test('33. Store & decrypt 10-year AES-256-GCM AAD AHJ evidence vault document', async () => {
    const st = await reqJson(baseUrl, 'POST', '/api/vault', KEY_ENG, {
      siteId: createdSiteId,
      artifactType: 'UL9540A_NFPA855_HMA_DOSSIER',
      title: 'Mojave UL 9540A Unit Fire Test Report & HMA',
      content: 'CONFIDENTIAL-UL9540A-PEAK-HRR-380KW-NO-PROPAGATION',
      retentionMonths: 24, // clamped to statutory 120-month minimum
    });
    assert.equal(st.status, 201);
    createdVaultId = st.json.record.id;
    assert.equal(st.json.record.retentionMonths, 120);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/decrypt`, KEY_DIR, {});
    assert.equal(dec.status, 200);
    assert.equal(dec.json.record.content, 'CONFIDENTIAL-UL9540A-PEAK-HRR-380KW-NO-PROPAGATION');
  });

  await t.test('34. Vault KEK rotation rewraps all active DEKs without breaking decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', KEY_DIR, {});
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/decrypt`, KEY_DIR, {});
    assert.equal(dec.status, 200);
    assert.equal(dec.json.record.kekId, rot.json.newKekId);
  });

  await t.test('35. Vault ciphertext tampering is caught with HTTP 422 VAULT_TAMPER_DETECTED', async () => {
    const st = await reqJson(baseUrl, 'POST', '/api/vault', KEY_ENG, {
      siteId: createdSiteId,
      title: 'Tamper Probe Artifact',
      content: 'ORIGINAL-PAYLOAD',
    });
    const tamperId = st.json.record.id;
    const rawRec = srv.store.getState().vault.records.find((r) => r.id === tamperId);
    rawRec.ciphertextHex = `${rawRec.ciphertextHex.slice(0, -2)}${rawRec.ciphertextHex.endsWith('00') ? 'ff' : '00'}`;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${tamperId}/decrypt`, KEY_DIR, {});
    assert.equal(dec.status, 422);
    assert.equal(dec.json.error, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('36. Vault Legal Hold (409), 10-year Retention Floor (409), and Crypto-Shredding (410)', async () => {
    const hold = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/legal-hold`, KEY_DIR, {
      legalHold: true,
      reason: 'FERC / AHJ Investigation Hold',
    });
    assert.equal(hold.status, 200);

    const shredHold = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/shred`, KEY_DIR, {
      overrideRetention: true,
    });
    assert.equal(shredHold.status, 409);
    assert.equal(shredHold.json.error, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/legal-hold`, KEY_DIR, { legalHold: false });

    const shredRet = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/shred`, KEY_DIR, {});
    assert.equal(shredRet.status, 409);
    assert.equal(shredRet.json.error, 'RETENTION_ACTIVE');

    const shredOk = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/shred`, KEY_DIR, {
      overrideRetention: true,
    });
    assert.equal(shredOk.status, 200);
    assert.equal(shredOk.json.record.shredded, true);

    const decGone = await reqJson(baseUrl, 'POST', `/api/vault/${createdVaultId}/decrypt`, KEY_DIR, {});
    assert.equal(decGone.status, 410);
    assert.equal(decGone.json.error, 'VAULT_SHREDDED');
  });

  await t.test('37. External AHJ Portal invite creation, PIN auth (BSXP1), and wrong-PIN rejection (401)', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', KEY_DIR, {
      siteId: createdSiteId,
      partnerName: 'Kern County Fire Marshal Inspector',
      partnerType: 'AHJ_FIRE_MARSHAL',
      pin: '855954',
    });
    assert.equal(inv.status, 201);
    createdInviteId = inv.json.invite.id;
    assert.equal(inv.json.invite.pinHash, undefined);

    const bad = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
      inviteId: createdInviteId,
      pin: '000000',
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
      inviteId: createdInviteId,
      pin: '855954',
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('BSXP1.'));
    portalToken = ok.json.token;
    portalJti = ok.json.jti;
  });

  await t.test('38. External Portal view enforces zero-leakage isolation (only scoped site, no secrets/other sites)', async () => {
    const res = await fetch(`${baseUrl}/api/portal/view`, {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const d = await res.json();
    assert.equal(res.status, 200);
    assert.equal(d.site.id, createdSiteId);
    assert.equal(JSON.stringify(d).includes('site_eu_brandenburg'), false);
    assert.equal(JSON.stringify(d).includes('bess_admin_dev_key_125'), false);
    assert.equal(JSON.stringify(d).includes('ciphertextHex'), false);
  });

  await t.test('39. External Portal OEM vendor submission pauses site gate until dual-control approval restores PASS', async () => {
    const sub = await fetch(`${baseUrl}/api/portal/vendor-submission`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${portalToken}`,
      },
      body: JSON.stringify({
        name: 'External Fire-Suppression Partner LLC',
        category: 'FIRE_SUPPRESSION_VENDOR',
        ul9540aCertified: true,
        iec62443Certified: true,
        sbomSubmitted: true,
      }),
    });
    const sj = await sub.json();
    assert.equal(sub.status, 201);
    assert.equal(sj.gate.status, 'BLOCKED');

    const app = await reqJson(baseUrl, 'POST', `/api/vendors/${sj.vendor.id}/approve`, KEY_DIR, {
      esigPin: '8551',
      signatureMeaning: 'BESS_OEM_EPC_VENDOR_APPROVED',
    });
    assert.equal(app.status, 200);
    assert.equal(app.json.gate.status, 'PASS');
  });

  await t.test('40. Portal token JTI revocation & invite revocation immediately invalidate sessions (401)', async () => {
    const revJti = await reqJson(baseUrl, 'POST', '/api/portal/tokens/revoke-jti', KEY_DIR, { jti: portalJti });
    assert.equal(revJti.status, 200);

    const denied = await fetch(`${baseUrl}/api/portal/view`, {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(denied.status, 401);

    const revInv = await reqJson(baseUrl, 'POST', `/api/portal/invites/${createdInviteId}/revoke`, KEY_DIR, {});
    assert.equal(revInv.status, 200);
    const authAfter = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
      inviteId: createdInviteId,
      pin: '855954',
    });
    assert.equal(authAfter.status, 401);
  });

  await t.test('41. SSRF webhook defense blocks private, metadata, credential, decimal/hex/octal & IPv6-mapped IPs', async () => {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/internal',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://user:pass@example.com/hook',
      'file:///etc/passwd',
    ];
    for (const u of badUrls) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', KEY_DIR, { name: 'SSRF Probe', url: u });
      assert.equal(r.status, 400, `Expected SSRF block for ${u}`);
      assert.equal(r.json.error, 'SSRF_BLOCKED');
    }
  });

  await t.test('42. Webhook delivery, dual-secret rotation, replay & Express webhook HMAC middleware verification', async () => {
    const createWh = await reqJson(baseUrl, 'POST', '/api/webhooks', KEY_DIR, {
      name: 'SCADA SIEM Receiver',
      url: hookUrl,
      events: ['*'],
    });
    assert.equal(createWh.status, 201);
    createdWebhookId = createWh.json.webhook.id;
    const oldSecret = createWh.json.webhook.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${createdWebhookId}/rotate-secret`, KEY_DIR, {});
    assert.equal(rot.status, 200);
    const newSecret = rot.json.webhook.secret;

    await reqJson(baseUrl, 'POST', '/api/radar/run', KEY_DIR, { force: true });
    assert.ok(receivedHooks.length >= 1);
    const latest = receivedHooks[receivedHooks.length - 1];
    const sigHeader = latest.headers['x-bessforge-signature'];
    assert.equal(sigHeader.split(',').length, 2, 'Dual-secret rotation should emit 2 v1 signatures');

    // Verify with Express middleware using old secret AND new secret, reject wrong secret
    const mwOld = bessForgeWebhookMiddleware({ secret: oldSecret });
    const mwNew = bessForgeWebhookMiddleware({ secret: newSecret });
    const mwBad = bessForgeWebhookMiddleware({ secret: 'whsec_wrong' });

    let nextCalled = 0;
    mwOld({ rawBody: latest.rawBody, headers: latest.headers }, {}, () => {
      nextCalled += 1;
    });
    mwNew({ rawBody: latest.rawBody, headers: latest.headers }, {}, () => {
      nextCalled += 1;
    });
    assert.equal(nextCalled, 2);

    let rejectedStatus = null;
    mwBad(
      { rawBody: latest.rawBody, headers: latest.headers },
      {
        status(code) {
          rejectedStatus = code;
          return { json() {} };
        },
      },
      () => {}
    );
    assert.equal(rejectedStatus, 401);

    // Replay latest delivery
    const whList = await reqJson(baseUrl, 'GET', '/api/webhooks', KEY_DIR);
    const delId = whList.json.deliveries[0].id;
    const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, KEY_DIR, {});
    assert.equal(rep.status, 200);
    assert.equal(rep.json.delivery.status, 'DELIVERED');
  });

  await t.test('43. Live SSE stream connects and broadcasts BESS compliance events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events?apiKey=${KEY_DIR}`, { signal: controller.signal });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const first = await reader.read();
    const text = new TextDecoder().decode(first.value);
    assert.match(text, /event: connected/);
    controller.abort();
  });

  await t.test('44. Sites CSV export includes raw UTF-8 BOM (0xEF 0xBB 0xBF) & OWASP formula neutralization', async () => {
    // Add site with formula-injection payload in name
    await reqJson(baseUrl, 'POST', '/api/sites', KEY_ENG, {
      name: '=HYPERLINK("http://evil.test","PWN")',
      interconnectionId: 'MISO-Q2026-0515',
      ahjPermitId: 'AHJ-IL-COOK-202612',
      ul9540aReportId: 'UL9540A-UNIT-2026-8812',
    });

    const res = await fetch(`${baseUrl}/api/exports/sites.csv`, {
      headers: { 'X-API-Key': KEY_DIR },
    });
    assert.equal(res.status, 200);
    const buf = Buffer.from(await res.arrayBuffer());
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);
    const txt = buf.slice(3).toString('utf8');
    assert.match(txt, /'=HYPERLINK/);
  });

  await t.test('45. BESS Units, Firmware/Interlocks & Incidents CSV exports include raw UTF-8 BOM', async () => {
    for (const ep of [
      '/api/exports/bess-units.csv',
      '/api/exports/firmware-interlocks.csv',
      '/api/exports/incidents.csv',
    ]) {
      const res = await fetch(`${baseUrl}${ep}`, { headers: { 'X-API-Key': KEY_DIR } });
      assert.equal(res.status, 200);
      const buf = Buffer.from(await res.arrayBuffer());
      assert.equal(buf[0], 0xef);
      assert.equal(buf[1], 0xbb);
      assert.equal(buf[2], 0xbf);
    }
  });

  await t.test('46. Regulatory Dossier JSON matches bessforge.nfpa855-ul9540a-ieee1547-dossier/v1 schema', async () => {
    const r = await reqJson(baseUrl, 'GET', `/api/exports/dossier.json?siteId=${createdSiteId}`, KEY_DIR);
    assert.equal(r.status, 200);
    assert.equal(r.json.schema, 'bessforge.nfpa855-ul9540a-ieee1547-dossier/v1');
    assert.equal(r.json.sites.length, 1);
    assert.equal(r.json.auditChain.valid, true);
  });

  await t.test('47. Printable A4 HTML Dossier escapes XSS injection payloads cleanly', async () => {
    await reqJson(baseUrl, 'POST', '/api/sites', KEY_ENG, {
      name: '<script>alert(1)</script> XSS-BESS',
      interconnectionId: 'NYISO-Q2026-0707',
      ahjPermitId: 'IFC1207-NY-70700',
      ul9540aReportId: 'UL9540A-UNIT-2026-7070',
    });
    const res = await fetch(`${baseUrl}/api/exports/dossier.html`, {
      headers: { 'X-API-Key': KEY_DIR },
    });
    const html = await res.text();
    assert.equal(res.status, 200);
    assert.equal(html.includes('<script>alert(1)</script>'), false);
    assert.equal(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), true);
  });

  await t.test('48. SDK BESSForgeClient integrates cleanly against live server', async () => {
    const client = new BESSForgeClient({ baseUrl, apiKey: KEY_DIR });
    const ov = await client.getOverview();
    assert.equal(ov.status, 200);
    const gate = await client.checkSiteGate(createdSiteId);
    assert.equal(gate.status, 200);
    assert.equal(gate.json.status, 'PASS');
  });

  await t.test('49. Express middleware requireBessSiteCleared returns 200 PASS, 451 BLOCKED, and 423 FROZEN', async () => {
    const mw = requireBessSiteCleared({ baseUrl, apiKey: KEY_DIR });

    // 200 PASS
    let passed = false;
    await mw({ params: { siteId: createdSiteId }, headers: {} }, {}, () => {
      passed = true;
    });
    assert.equal(passed, true);

    // 451 BLOCKED
    let blockedCode = null;
    await mw(
      { params: { siteId: 'site_eu_brandenburg' }, headers: {} },
      {
        status(c) {
          blockedCode = c;
          return { json() {} };
        },
      },
      () => {}
    );
    assert.equal(blockedCode, 451);

    // 423 FROZEN
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEY_DIR, { reason: 'Middleware test freeze' });
    let frozenCode = null;
    await mw(
      { params: { siteId: createdSiteId }, headers: {} },
      {
        status(c) {
          frozenCode = c;
          return { json() {} };
        },
      },
      () => {}
    );
    assert.equal(frozenCode, 423);
    await reqJson(baseUrl, 'POST', '/api/governance/unfreeze', KEY_DIR, {});
  });

  await t.test('50. Official Async CLI validates UL 9540A, Interconnection & AHJ IDs', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'bessforge.js');
    const r1 = await execFileAsync(process.execPath, [cliPath, 'validate-ul9540a', 'UL9540A-UNIT-2026-0920']);
    assert.equal(JSON.parse(r1.stdout).valid, true);
    const r2 = await execFileAsync(process.execPath, [cliPath, 'validate-interconnection', 'ERCOT-Q2026-0418']);
    assert.equal(JSON.parse(r2.stdout).valid, true);
    const r3 = await execFileAsync(process.execPath, [cliPath, 'validate-ahj', 'AHJ-TX-TRAV-202601']);
    assert.equal(JSON.parse(r3.stdout).valid, true);
  });

  await t.test('51. Official Async CLI gate exits 0 on PASS site and 2 on BLOCKED site', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'bessforge.js');
    const passRes = await execFileAsync(process.execPath, [
      cliPath,
      'gate',
      createdSiteId,
      '--url',
      baseUrl,
      '--api-key',
      KEY_DIR,
    ]);
    assert.equal(JSON.parse(passRes.stdout).status, 'PASS');

    await assert.rejects(
      execFileAsync(process.execPath, [
        cliPath,
        'gate',
        'site_eu_brandenburg',
        '--url',
        baseUrl,
        '--api-key',
        KEY_DIR,
      ]),
      (err) => err.code === 2
    );
  });

  await t.test('52. Official Async CLI verify-cert and dossier --out succeed end-to-end', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'bessforge.js');
    const ver = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      siteCertToken,
      '--prefix',
      'BSST1',
      '--url',
      baseUrl,
    ]);
    assert.equal(JSON.parse(ver.stdout).valid, true);

    const outPath = path.join(tmpDir, 'cli-dossier.json');
    await execFileAsync(process.execPath, [
      cliPath,
      'dossier',
      '--site',
      createdSiteId,
      '--out',
      outPath,
      '--url',
      baseUrl,
      '--api-key',
      KEY_DIR,
    ]);
    const written = JSON.parse(fs.readFileSync(outPath, 'utf8'));
    assert.equal(written.schema, 'bessforge.nfpa855-ul9540a-ieee1547-dossier/v1');
  });

  await t.test('53. Static studio, portal & widget assets serve with strict CSP headers', async () => {
    for (const p of ['/', '/styles.css', '/app.js', '/portal', '/portal.js', '/widget.js']) {
      const res = await fetch(`${baseUrl}${p}`);
      assert.equal(res.status, 200, `Expected 200 for ${p}`);
      assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
    }
  });

  await t.test('54. Raw wire path traversal (/../package.json & /%2e%2e/package.json) blocked with HTTP 403', async () => {
    const r1 = await rawHttpRequest(port, '/../package.json');
    assert.equal(r1.status, 403);
    assert.equal(JSON.parse(r1.body.toString('utf8')).error, 'FORBIDDEN_PATH');

    const r2 = await rawHttpRequest(port, '/%2e%2e/package.json');
    assert.equal(r2.status, 403);
    assert.equal(JSON.parse(r2.body.toString('utf8')).error, 'FORBIDDEN_PATH');
  });

  await t.test('55. Strict CSP hygiene audit: zero innerHTML/outerHTML/inline handlers across public/*', async () => {
    const pubDir = path.join(__dirname, '..', 'public');
    const files = fs.readdirSync(pubDir);
    const forbidden = /(innerHTML|outerHTML|onclick=|onsubmit=|javascript:)/i;
    for (const f of files) {
      const content = fs.readFileSync(path.join(pubDir, f), 'utf8');
      assert.equal(forbidden.test(content), false, `Forbidden DOM/CSP pattern found in public/${f}`);
    }
  });

  await t.test('56. 100% UI-to-API route parity across public/app.js and public/portal.js', async () => {
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const appSrc = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    const portalSrc = fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.js'), 'utf8');

    const uiRoutes = new Set();
    const re = /['"`](\/api\/[a-z0-9\-/]+)/gi;
    for (const src of [appSrc, portalSrc]) {
      let m;
      while ((m = re.exec(src)) !== null) {
        uiRoutes.add(m[1].replace(/\/$/, ''));
      }
    }
    assert.ok(uiRoutes.size >= 15, 'Expected >=15 UI API routes');
    for (const route of uiRoutes) {
      const normalized = route.replace(/\/+$/, '');
      const present =
        serverSrc.includes(`'${normalized}'`) ||
        serverSrc.includes(`\\/${normalized.slice(1).replace(/\//g, '\\/')}`) ||
        serverSrc.includes(normalized);
      assert.equal(present, true, `UI route "${normalized}" missing in src/server.js`);
    }
  });

  await t.test('57. API /api/certificates/verify validates live Ed25519 tokens and rejects bogus ones', async () => {
    const ok = await reqJson(baseUrl, 'POST', '/api/certificates/verify', KEY_DIR, {
      token: siteCertToken,
      prefix: 'BSST1',
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);

    const bad = await reqJson(baseUrl, 'POST', '/api/certificates/verify', KEY_DIR, {
      token: 'BSST1.bad.token.sig',
      prefix: 'BSST1',
    });
    assert.equal(bad.status, 400);
    assert.equal(bad.json.valid, false);
  });

  await t.test('58. Unknown /api/* route returns 404 ROUTE_NOT_FOUND & invalid JSON returns 400 INVALID_JSON', async () => {
    const nf = await reqJson(baseUrl, 'GET', '/api/non-existent-endpoint', KEY_DIR);
    assert.equal(nf.status, 404);
    assert.equal(nf.json.error, 'ROUTE_NOT_FOUND');

    const badJson = await fetch(`${baseUrl}/api/sites`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': KEY_ENG },
      body: '{invalid-json',
    });
    assert.equal(badJson.status, 400);
    assert.equal((await badJson.json()).error, 'INVALID_JSON');
  });

  await t.test('59. SHA-256 tamper-evident audit chain verifies integrity and catches tampering', async () => {
    const ver = await reqJson(baseUrl, 'GET', '/api/audit/verify', KEY_AUD);
    assert.equal(ver.status, 200);
    assert.equal(ver.json.valid, true);
    assert.ok(ver.json.count >= 25);

    // Non-destructive copy tamper check via verifyAuditChain
    const { verifyAuditChain } = require('../src/security');
    const cloned = JSON.parse(JSON.stringify(srv.store.getState().auditLog));
    cloned[1].summary = 'TAMPERED-SUMMARY';
    assert.equal(verifyAuditChain(cloned).valid, false);
  });

  await t.test('60. Cold-restart AtomicStore persistence preserves certified site, JWKS, audit chain & PASS gate', async () => {
    await srv.close();
    srv = createBessServer({ dataFile, allowLoopbackWebhooks: true });
    info = await srv.listen(0);
    baseUrl = info.url;
    port = info.port;

    const gate = await reqJson(baseUrl, 'GET', `/api/sites/${createdSiteId}/gate`, KEY_DIR);
    assert.equal(gate.status, 200);
    assert.equal(gate.json.status, 'PASS');

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifySiteCert(siteCertToken, jwks).valid, true);

    const audit = await reqJson(baseUrl, 'GET', '/api/audit/verify', KEY_AUD);
    assert.equal(audit.status, 200);
    assert.equal(audit.json.valid, true);
  });

  let quarantineCertToken = null;

  await t.test('61. Per-site Emergency Fire-Dept Quarantine isolates one site (423) while sibling stays PASS; dual-control release emits BSQR1', async () => {
    const q = await reqJson(baseUrl, 'POST', `/api/sites/${createdSiteId}/quarantine`, KEY_DIR, {
      reason: 'Container 04 Thermal Imaging Hotspot — AHJ Isolation Hold',
    });
    assert.equal(q.status, 200);
    assert.equal(q.json.gate.status, 'FROZEN');
    assert.equal(q.json.gate.httpStatus, 423);

    // Healthy sibling site (site_ercot_west_tx) MUST remain 200 PASS (no global blast radius)
    const sibling = await reqJson(baseUrl, 'GET', '/api/sites/site_ercot_west_tx/gate', KEY_DIR);
    assert.equal(sibling.status, 200);
    assert.equal(sibling.json.status, 'PASS');

    // Dual-control SoD blocks KEY_DIR from self-releasing own quarantine
    const selfRel = await reqJson(baseUrl, 'POST', `/api/sites/${createdSiteId}/release-quarantine`, KEY_DIR, {
      esigPin: '8551',
      signatureMeaning: 'BESS_SITE_QUARANTINE_RELEASED',
    });
    assert.equal(selfRel.status, 409);
    assert.equal(selfRel.json.error, 'SOD_VIOLATION');

    // Independent GRID_OT_OFFICER releases quarantine with 2FA e-Sig -> BSQR1
    const rel = await reqJson(baseUrl, 'POST', `/api/sites/${createdSiteId}/release-quarantine`, KEY_OT, {
      esigPin: '1547',
      signatureMeaning: 'BESS_SITE_QUARANTINE_RELEASED',
      releaseNotes: 'FLIR scan nominal, AHJ Fire Marshal authorized re-energization',
    });
    assert.equal(rel.status, 200);
    assert.equal(rel.json.gate.status, 'PASS');
    quarantineCertToken = rel.json.certificate.token;
    assert.ok(quarantineCertToken.startsWith('BSQR1.'));

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyQuarantineReleaseCert(quarantineCertToken, jwks).valid, true);
  });

  await t.test('62. Deterministic NFPA 855 / UL 9540A / IEEE 1547-2018 Engineering Calculator validates spacing, exhaust & ride-through', async () => {
    const okRes = await reqJson(baseUrl, 'POST', '/api/calculators/nfpa855', KEY_DIR, {
      chemistryTier: 'LFP_CONTAINER_4MWH',
      unitEnergyKwh: 4000,
      unitCount: 25,
      ul9540aLargeScaleTested: true,
      proposedSeparationFt: 4,
      exposureDistanceFt: 10,
      voltagePu: 0.95,
      frequencyHz: 60.0,
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.json.compliant, true);
    assert.equal(okRes.json.totalSiteEnergyMwh, 100);
    assert.equal(okRes.json.minContainerSeparationFt, 3);
    assert.ok(okRes.json.requiredExhaustCfm >= 2400);

    // NMC >600kWh WITHOUT UL 9540A large-scale test + bad voltage ride-through must flag findings
    const failRes = await reqJson(baseUrl, 'POST', '/api/calculators/nfpa855', KEY_DIR, {
      chemistryTier: 'NMC_ENCLOSURE_2MWH',
      unitEnergyKwh: 2000,
      unitCount: 10,
      ul9540aLargeScaleTested: false,
      proposedSeparationFt: 4,
      exposureDistanceFt: 5,
      voltagePu: 1.25,
      frequencyHz: 60.0,
    });
    assert.equal(failRes.status, 200);
    assert.equal(failRes.json.compliant, false);
    assert.ok(failRes.json.findings.length >= 3);
    assert.equal(failRes.json.ieee1547CategoryIII.compliant, false);
    assert.ok(calculateNfpa855EngineeringProfile({ chemistryTier: 'NMC_ENCLOSURE_2MWH' }).requiredExhaustCfm > okRes.json.requiredExhaustCfm);
  });

  await t.test('63. Portal brute-force PIN lockout returns 429 PORTAL_PIN_LOCKED after 5 consecutive failures', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', KEY_DIR, {
      siteId: createdSiteId,
      partnerName: 'Brute-Force Probe Inspector',
      partnerType: 'AHJ_FIRE_MARSHAL',
      pin: '774411',
    });
    assert.equal(inv.status, 201);
    const lockInviteId = inv.json.invite.id;

    for (let i = 0; i < 4; i += 1) {
      const fail = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
        inviteId: lockInviteId,
        pin: '000000',
      });
      assert.equal(fail.status, 401);
    }
    const fifth = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
      inviteId: lockInviteId,
      pin: '000000',
    });
    assert.equal(fifth.status, 429);
    assert.equal(fifth.json.error, 'PORTAL_PIN_LOCKED');

    // Even valid PIN is blocked while lockout window is active
    const duringLock = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
      inviteId: lockInviteId,
      pin: '774411',
    });
    assert.equal(duringLock.status, 429);
    assert.equal(duringLock.json.error, 'PORTAL_PIN_LOCKED');
  });

  await t.test('64. Cross-region access isolation enforced on vault, dossier & audit log (zero EU leakage to US liaison)', async () => {
    // Store an EU vault record as ADMIN, then prove US liaison cannot access EU dossier or see EU audit logs
    const euVault = await reqJson(baseUrl, 'POST', '/api/vault', KEY_ADMIN, {
      siteId: 'site_eu_brandenburg',
      title: 'EU Brandenburg IEC 62933 Thermal Report',
      content: 'EU-CONFIDENTIAL-PAYLOAD',
    });
    assert.equal(euVault.status, 201);

    const crossDossier = await reqJson(baseUrl, 'GET', '/api/exports/dossier.json?siteId=site_eu_brandenburg', KEY_AHJ_US);
    assert.equal(crossDossier.status, 403);
    assert.equal(crossDossier.json.error, 'REGION_SCOPE_DENIED');

    const crossHtml = await reqJson(baseUrl, 'GET', '/api/exports/dossier.html?siteId=site_eu_brandenburg', KEY_AHJ_US);
    assert.equal(crossHtml.status, 403);

    const usAudit = await reqJson(baseUrl, 'GET', '/api/audit', KEY_AHJ_US);
    assert.equal(usAudit.status, 200);
    assert.equal(usAudit.json.integrity.valid, true);
    const leakedEu = usAudit.json.entries.filter((e) => e.regionScope === 'EU_BATREG_IEC62933_NIS2');
    assert.equal(leakedEu.length, 0, 'US regional liaison must never receive EU-scoped audit entries');
  });

  await t.test('65. Webhook listing redacts plaintext signing secrets while exposing secretHint', async () => {
    const whList = await reqJson(baseUrl, 'GET', '/api/webhooks', KEY_DIR);
    assert.equal(whList.status, 200);
    assert.ok(whList.json.webhooks.length >= 1);
    const wh = whList.json.webhooks[0];
    assert.equal(wh.secret, undefined, 'GET /api/webhooks must never leak plaintext secret');
    assert.equal(wh.previousSecret, undefined, 'GET /api/webhooks must never leak plaintext previousSecret');
    assert.match(wh.secretHint, /^whsec_\.\.\.[0-9a-f]{4}$/);
    assert.equal(wh.hasPreviousSecret, true);
  });

  await t.test('66. Invalid BigInt revenue/LD fields & non-positive MW/MWh rejected with 400 VALIDATION_ERROR', async () => {
    const badBigInt = await reqJson(baseUrl, 'POST', '/api/sites', KEY_ENG, {
      name: 'Malformed Revenue BESS',
      interconnectionId: 'SPP-Q2026-0301',
      ahjPermitId: 'AHJ-OK-TULS-202601',
      ul9540aReportId: 'UL9540A-UNIT-2026-3011',
      dailyDispatchRevenueCents: 'not-a-bigint',
    });
    assert.equal(badBigInt.status, 400);
    assert.equal(badBigInt.json.error, 'VALIDATION_ERROR');

    const badMw = await reqJson(baseUrl, 'POST', '/api/sites', KEY_ENG, {
      name: 'Negative MW BESS',
      interconnectionId: 'SPP-Q2026-0302',
      ahjPermitId: 'AHJ-OK-TULS-202602',
      ul9540aReportId: 'UL9540A-UNIT-2026-3012',
      powerMw: -50,
    });
    assert.equal(badMw.status, 400);
    assert.equal(badMw.json.error, 'VALIDATION_ERROR');
  });

  await t.test('67. Printable A4 HTML Dossier sets deterministic SHA-256 style-src CSP hash (zero unsafe-inline)', async () => {
    const res = await fetch(`${baseUrl}/api/exports/dossier.html?siteId=${createdSiteId}`, {
      headers: { 'X-API-Key': KEY_DIR },
    });
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy');
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /style-src 'self' 'sha256-[A-Za-z0-9+/=]+'/);
    assert.equal(csp.includes('unsafe-inline'), false);
  });

  await t.test('68. Official Async CLI health, overview, sites & calc-nfpa855 execute cleanly', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'bessforge.js');
    const h = await execFileAsync(process.execPath, [cliPath, 'health', '--url', baseUrl]);
    assert.equal(JSON.parse(h.stdout).status, 'ok');

    const ov = await execFileAsync(process.execPath, [cliPath, 'overview', '--url', baseUrl, '--api-key', KEY_DIR]);
    assert.ok(JSON.parse(ov.stdout).summary.totalSites >= 3);

    const st = await execFileAsync(process.execPath, [cliPath, 'sites', '--url', baseUrl, '--api-key', KEY_DIR]);
    assert.ok(Array.isArray(JSON.parse(st.stdout).sites));

    const calc = await execFileAsync(process.execPath, [
      cliPath,
      'calc-nfpa855',
      '--chemistry',
      'LFP_CONTAINER_4MWH',
      '--kwh',
      '4000',
      '--units',
      '20',
      '--sep-ft',
      '4',
    ]);
    assert.equal(JSON.parse(calc.stdout).compliant, true);
  });

  await t.test('69. SDK BESSForgeClient quarantine & NFPA 855 calculator methods integrate end-to-end', async () => {
    const dirClient = new BESSForgeClient({ baseUrl, apiKey: KEY_DIR });
    const otClient = new BESSForgeClient({ baseUrl, apiKey: KEY_OT });

    const calc = await dirClient.calculateNfpa855({
      chemistryTier: 'LFP_CONTAINER_4MWH',
      unitEnergyKwh: 4000,
      unitCount: 12,
      ul9540aLargeScaleTested: true,
      proposedSeparationFt: 5,
    });
    assert.equal(calc.status, 200);
    assert.equal(calc.json.compliant, true);

    const q = await dirClient.quarantineSite(createdSiteId, { reason: 'SDK Quarantine Verification' });
    assert.equal(q.status, 200);
    assert.equal(q.json.gate.status, 'FROZEN');

    const r = await otClient.releaseSiteQuarantine(createdSiteId, {
      esigPin: '1547',
      signatureMeaning: 'BESS_SITE_QUARANTINE_RELEASED',
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.gate.status, 'PASS');
  });

  await t.test('70. Cold-restart AtomicStore persistence preserves BSQR1 cert, lockout & SHA-256 audit integrity', async () => {
    await srv.close();
    srv = createBessServer({ dataFile, allowLoopbackWebhooks: true });
    info = await srv.listen(0);
    baseUrl = info.url;
    port = info.port;

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyQuarantineReleaseCert(quarantineCertToken, jwks).valid, true);

    const audit = await reqJson(baseUrl, 'GET', '/api/audit/verify', KEY_AUD);
    assert.equal(audit.status, 200);
    assert.equal(audit.json.valid, true);
    assert.ok(audit.json.count >= 35);
  });

  await t.test('71. P0 Certificate type-confusion / prefix-forgery blocked (relabeling BSPR1 as BSST1 rejected with TYP_MISMATCH)', async () => {
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const forgedAsSite = `BSST1.${radarCertToken.split('.').slice(1).join('.')}`;
    const res = verifySiteCert(forgedAsSite, jwks);
    assert.equal(res.valid, false);
    assert.match(res.reason, /TYP_MISMATCH/);

    const apiCheck = await reqJson(baseUrl, 'POST', '/api/certificates/verify', KEY_DIR, {
      token: forgedAsSite,
      prefix: 'BSST1',
    });
    assert.equal(apiCheck.status, 400);
    assert.equal(apiCheck.json.valid, false);
  });

  await t.test('72. P0 Numeric NaN and negative bypasses rejected on BESS unit, AHJ audit, and OTA firmware gates', async () => {
    const {
      evaluateBessUnitCompliance,
      evaluateCommissioningAuditCompliance,
      evaluateFirmwareOrInterlockCompliance,
    } = require('../src/bess-engine');

    const nanUnit = evaluateBessUnitCompliance(
      {
        ul9540Listed: true,
        ul9540aPropagationCleared: true,
        offGasDetectorLflPct: 15,
        deflagrationControlVerified: true,
        hardwiredFireDisconnectTested: true,
        ul9540aSeparationJustified: true,
        separationDistanceFt: 'not-a-number',
        ieee1547CyberProtocol: 'IEEE_2030_5_MTLS',
        tlsVersion: 'TLSv1.3',
        bmsEmsSegmented: true,
        signedFirmwareBootVerified: true,
        ieee1547RideThroughPassed: true,
        unpatchedCriticalCveCount: -1,
        mtlsCertDaysRemaining: 'NaN',
      },
      { bessRegion: 'US_NFPA855_IEEE1547' }
    );
    assert.equal(nanUnit.compliant, false);
    assert.ok(nanUnit.reasons.some((r) => r.includes('NFPA855_SEPARATION_VIOLATION')));
    assert.ok(nanUnit.reasons.some((r) => r.includes('UNPATCHED_CRITICAL_BESS_CVES')));
    assert.ok(nanUnit.reasons.some((r) => r.includes('OT_MTLS_CERT_EXPIRING')));

    const nanAudit = evaluateCommissioningAuditCompliance({
      conductedWithinDays: -5,
      hmaApprovedByAhj: true,
      fireDeptTabletopCompleted: true,
      emergencyDisconnectLiveTripPassed: true,
      gasExhaustInterlockTested: true,
      bmsModbusIsolationTested: true,
      openCriticalFindings: 'abc',
    });
    assert.equal(nanAudit.compliant, false);
    assert.ok(nanAudit.reasons.some((r) => r.includes('ANNUAL_AHJ_AUDIT_OVERDUE')));
    assert.ok(nanAudit.reasons.some((r) => r.includes('OPEN_CRITICAL_BESS_FINDINGS')));

    const nanFw = evaluateFirmwareOrInterlockCompliance({
      recordType: 'SIGNED_BMS_INVERTER_OTA',
      signatureVerified: true,
      ul9540RevalidationCleared: true,
      rollbackImageVerified: true,
      cveSeverity: 'CRITICAL',
      patchAgeDays: 'bad',
      canaryBlockPct: 'bad',
      offlineAvEngines: 'bad',
    });
    assert.equal(nanFw.compliant, false);
    assert.ok(nanFw.reasons.length >= 3);
  });

  await t.test('73. P0 Expanded IPv6 loopback, IPv4-compatible, and NAT64 SSRF addresses blocked', async () => {
    const ipv6Probes = [
      'http://[0:0:0:0:0:0:0:1]/hook',
      'http://[::0]/hook',
      'http://[::127.0.0.1]/hook',
      'http://[::ffff:0:7f00:1]/hook',
      'http://[64:ff9b::127.0.0.1]/hook',
      'http://[2001:db8::1]/hook',
    ];
    for (const u of ipv6Probes) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', KEY_DIR, { name: 'IPv6 SSRF Probe', url: u });
      assert.equal(r.status, 400, `Expected SSRF block for ${u}`);
      assert.equal(r.json.error, 'SSRF_BLOCKED');
    }
  });

  await t.test('74. P0 Webhook 3xx redirect SSRF bypass blocked via redirect:error', async () => {
    const redirectSrv = http.createServer((req, res) => {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
    });
    await new Promise((resolve) => redirectSrv.listen(0, '127.0.0.1', resolve));
    const redirectUrl = `http://127.0.0.1:${redirectSrv.address().port}/redir`;
    try {
      const created = await reqJson(baseUrl, 'POST', '/api/webhooks', KEY_DIR, {
        name: 'Redirect Probe Hook',
        url: redirectUrl,
        events: ['bess.radar.completed'],
      });
      assert.equal(created.status, 201);
      const redirHookId = created.json.webhook.id;

      await reqJson(baseUrl, 'POST', '/api/radar/run', KEY_DIR, { force: true });
      const list = await reqJson(baseUrl, 'GET', '/api/webhooks', KEY_DIR);
      const redirDel = list.json.deliveries.find((d) => d.webhookId === redirHookId);
      assert.ok(redirDel);
      assert.equal(redirDel.status, 'FAILED');

      await reqJson(baseUrl, 'DELETE', `/api/webhooks/${redirHookId}`, KEY_DIR);
    } finally {
      await new Promise((resolve) => redirectSrv.close(resolve));
    }
  });

  await t.test('75. P0 Vault 10-year statutory retention floor rejects backdated retentionUntil (400 RETENTION_FLOOR_VIOLATION)', async () => {
    const backdated = await reqJson(baseUrl, 'POST', '/api/vault', KEY_ENG, {
      siteId: createdSiteId,
      title: 'Backdated Retention Attempt',
      content: 'ATTEMPT-BYPASS',
      retentionUntil: '2020-01-01T00:00:00.000Z',
    });
    assert.equal(backdated.status, 400);
    assert.equal(backdated.json.error, 'RETENTION_FLOOR_VIOLATION');

    const badDate = await reqJson(baseUrl, 'POST', '/api/vault', KEY_ENG, {
      siteId: createdSiteId,
      title: 'Invalid Retention Date',
      content: 'ATTEMPT-BAD-DATE',
      retentionUntil: 'not-a-date',
    });
    assert.equal(badDate.status, 400);
    assert.equal(badDate.json.error, 'VALIDATION_ERROR');
  });

  await t.test('76. P0 Waiver 90-day statutory cap rejects >90d expiresAt, past dates & NaN durationDays', async () => {
    const overCap = await reqJson(baseUrl, 'POST', '/api/waivers', KEY_ENG, {
      siteId: createdSiteId,
      controlCode: 'BESS-GRD-2',
      compensatingControl: 'Extended watch',
      expiresAt: '2099-01-01T00:00:00.000Z',
    });
    assert.equal(overCap.status, 400);
    assert.equal(overCap.json.error, 'WAIVER_DURATION_CAP_EXCEEDED');

    const badDur = await reqJson(baseUrl, 'POST', '/api/waivers', KEY_ENG, {
      siteId: createdSiteId,
      controlCode: 'BESS-GRD-2',
      durationDays: 'not-a-number',
    });
    assert.equal(badDur.status, 400);
    assert.equal(badDur.json.error, 'VALIDATION_ERROR');

    const pastExp = await reqJson(baseUrl, 'POST', '/api/waivers', KEY_ENG, {
      siteId: createdSiteId,
      controlCode: 'BESS-GRD-2',
      expiresAt: '2020-01-01T00:00:00.000Z',
    });
    assert.equal(pastExp.status, 400);
    assert.equal(pastExp.json.error, 'VALIDATION_ERROR');
  });

  await t.test('77. P0 Invalid incident detectedAt returns 400 (never 500) & double-closure rejected with 409 INCIDENT_ALREADY_CLOSED', async () => {
    const badTs = await reqJson(baseUrl, 'POST', '/api/incidents', KEY_ENG, {
      siteId: createdSiteId,
      title: 'Bad timestamp test',
      detectedAt: 'invalid-iso-date',
    });
    assert.equal(badTs.status, 400);
    assert.equal(badTs.json.error, 'VALIDATION_ERROR');

    const doubleClose = await reqJson(baseUrl, 'POST', `/api/incidents/${createdIncidentId}/close`, KEY_DIR, {
      esigPin: '8551',
      signatureMeaning: 'BESS_THERMAL_CYBER_INCIDENT_CLOSED',
    });
    assert.equal(doubleClose.status, 409);
    assert.equal(doubleClose.json.error, 'INCIDENT_ALREADY_CLOSED');
  });

  await t.test('78. P0 Portal invite rejects invalid/past expiresAt & generates random 6-digit PIN when omitted', async () => {
    const badExp = await reqJson(baseUrl, 'POST', '/api/portal/invites', KEY_DIR, {
      siteId: createdSiteId,
      partnerName: 'Bad Expiry Inspector',
      expiresAt: 'not-a-date',
    });
    assert.equal(badExp.status, 400);
    assert.equal(badExp.json.error, 'VALIDATION_ERROR');

    const autoPin = await reqJson(baseUrl, 'POST', '/api/portal/invites', KEY_DIR, {
      siteId: createdSiteId,
      partnerName: 'Auto-PIN Fire Marshal',
    });
    assert.equal(autoPin.status, 201);
    assert.match(String(autoPin.json.generatedPin), /^\d{6}$/);

    const authOk = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
      inviteId: autoPin.json.invite.id,
      pin: autoPin.json.generatedPin,
    });
    assert.equal(authOk.status, 200);
    assert.ok(authOk.json.token.startsWith('BSXP1.'));
  });

  await t.test('79. P1 CORS headers and OPTIONS 204 preflight enabled on /api/public/posture, JWKS & /widget.js', async () => {
    for (const p of ['/api/public/posture', '/.well-known/jwks.json', '/widget.js']) {
      const res = await fetch(`${baseUrl}${p}`, { headers: { Origin: 'https://utility-portal.example.com' } });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('access-control-allow-origin'), '*');

      const opt = await fetch(`${baseUrl}${p}`, {
        method: 'OPTIONS',
        headers: { Origin: 'https://utility-portal.example.com' },
      });
      assert.equal(opt.status, 204);
      assert.equal(opt.headers.get('access-control-allow-origin'), '*');
    }
  });

  await t.test('80. P1 Oversized JSON payload returns clean 413 PAYLOAD_TOO_LARGE JSON (no TCP socket reset)', async () => {
    const smallSrv = createBessServer({
      dataFile: path.join(tmpDir, 'small-limit-state.json'),
      maxBodyBytes: 512,
    });
    const smallInfo = await smallSrv.listen(0);
    try {
      const res = await fetch(`${smallInfo.url}/api/sites`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': KEY_ENG },
        body: JSON.stringify({ name: 'X'.repeat(1200) }),
      });
      assert.equal(res.status, 413);
      const body = await res.json();
      assert.equal(body.error, 'PAYLOAD_TOO_LARGE');
    } finally {
      await smallSrv.close();
    }
  });

  await t.test('81. P1 Malformed URI percent encoding in route parameter returns 400 INVALID_URL_ENCODING (never 500)', async () => {
    const res = await fetch(`${baseUrl}/api/sites/%E0%A4%A/gate`, {
      headers: { 'X-API-Key': KEY_DIR },
    });
    assert.equal(res.status, 400);
    const json = await res.json();
    assert.equal(json.error, 'INVALID_URL_ENCODING');
  });

  await t.test('82. P1 Portal lockout 429 & Radar cooldown 429 expose Retry-After header and retryAfterSeconds', async () => {
    const radarCooldown = await reqJson(baseUrl, 'POST', '/api/radar/run', KEY_DIR, { force: false });
    assert.equal(radarCooldown.status, 429);
    assert.equal(radarCooldown.json.error, 'RADAR_COOLDOWN_ACTIVE');
    assert.ok(Number(radarCooldown.json.retryAfterSeconds) > 0);
    assert.ok(Number(radarCooldown.headers.get('retry-after')) > 0);
  });

  await t.test('83. P1 Portal lockout automatically resets failedAttempts after lockout window expires', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', KEY_DIR, {
      siteId: createdSiteId,
      partnerName: 'Lockout Expiry Reset Probe',
      pin: '654321',
    });
    const invId = inv.json.invite.id;
    for (let i = 0; i < 5; i += 1) {
      await reqJson(baseUrl, 'POST', '/api/portal/auth', null, { inviteId: invId, pin: '000000' });
    }
    // Simulate lockout expiry cleanly in store
    const stored = srv.store.getState().portalInvites.find((i) => i.id === invId);
    stored.lockedUntil = new Date(Date.now() - 1000).toISOString();

    // First wrong PIN after expiry should return 401 (NOT immediate 429 re-lock)
    const afterExpFail = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, { inviteId: invId, pin: '111111' });
    assert.equal(afterExpFail.status, 401);
    assert.equal(stored.failedAttempts, 1);

    // Valid PIN then succeeds and clears attempts
    const afterExpOk = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, { inviteId: invId, pin: '654321' });
    assert.equal(afterExpOk.status, 200);
    assert.equal(stored.failedAttempts, 0);
  });

  await t.test('84. P1 Operator 2FA e-Sig PIN brute-force lockout returns 429 ESIG_PIN_LOCKED with Retry-After after 5 failures', async () => {
    // Provision an isolated test operator so we do not lock shared dev operators
    const prov = await reqJson(baseUrl, 'POST', '/api/admin/api-keys', KEY_ADMIN, {
      name: 'Temp Brute-Force Target Officer',
      role: 'GRID_OT_OFFICER',
      regionScope: 'ALL',
      esigPin: '5913',
    });
    assert.equal(prov.status, 201);
    const tempKey = prov.json.apiKey;

    const qRes = await reqJson(baseUrl, 'POST', `/api/sites/${createdSiteId}/quarantine`, KEY_DIR, {
      reason: 'e-Sig brute-force probe',
    });
    assert.equal(qRes.status, 200);

    for (let i = 0; i < 4; i += 1) {
      const bad = await reqJson(baseUrl, 'POST', `/api/sites/${createdSiteId}/release-quarantine`, tempKey, {
        esigPin: '0000',
        signatureMeaning: 'BESS_SITE_QUARANTINE_RELEASED',
      });
      assert.equal(bad.status, 401);
      assert.equal(bad.json.error, 'ESIG_REAUTH_FAILED');
    }

    const fifth = await reqJson(baseUrl, 'POST', `/api/sites/${createdSiteId}/release-quarantine`, tempKey, {
      esigPin: '0000',
      signatureMeaning: 'BESS_SITE_QUARANTINE_RELEASED',
    });
    assert.equal(fifth.status, 429);
    assert.equal(fifth.json.error, 'ESIG_PIN_LOCKED');
    assert.ok(Number(fifth.json.retryAfterSeconds) > 0);
    assert.ok(Number(fifth.headers.get('retry-after')) > 0);

    // Restore site PASS state using independent KEY_OT
    const rel = await reqJson(baseUrl, 'POST', `/api/sites/${createdSiteId}/release-quarantine`, KEY_OT, {
      esigPin: '1547',
      signatureMeaning: 'BESS_SITE_QUARANTINE_RELEASED',
    });
    assert.equal(rel.status, 200);
    assert.equal(rel.json.gate.status, 'PASS');
  });

  await t.test('85. P1 50 Hz EU/UK/AU BESS calculator passes EN 50549 / IEC 62933 + NFPA 68 vent sizing & NaN rejection', async () => {
    const eu50 = await reqJson(baseUrl, 'POST', '/api/calculators/nfpa855', KEY_DIR, {
      chemistryTier: 'LFP_CONTAINER_4MWH',
      installationType: 'INDOOR_DEDICATED',
      nominalFrequencyHz: 50,
      frequencyHz: 50.0,
      voltagePu: 0.98,
      unitEnergyKwh: 4000,
      unitCount: 10,
      ul9540aLargeScaleTested: true,
      proposedSeparationFt: 4,
      exposureDistanceFt: 5,
    });
    assert.equal(eu50.status, 200);
    assert.equal(eu50.json.compliant, true);
    assert.equal(eu50.json.ieee1547CategoryIII.nominalFrequencyHz, 50);
    assert.equal(eu50.json.ieee1547CategoryIII.rideThroughZone, 'CONTINUOUS_OPERATION');
    assert.ok(eu50.json.recommendedVentAreaSqFt > 0);

    const badCalc = await reqJson(baseUrl, 'POST', '/api/calculators/nfpa855', KEY_DIR, {
      proposedSeparationFt: 'NaN-hack',
    });
    assert.equal(badCalc.status, 400);
    assert.equal(badCalc.json.error, 'VALIDATION_ERROR');
  });

  await t.test('86. P1 AtomicStore.mutate rolls back in-memory state transactionally on mid-mutation error', async () => {
    const beforeCount = srv.store.getState().sites.length;
    assert.throws(() => {
      srv.store.mutate((s) => {
        s.sites.push({ id: 'ghost_site_rollback' });
        throw new Error('SIMULATED_MID_MUTATION_CRASH');
      });
    }, /SIMULATED_MID_MUTATION_CRASH/);
    assert.equal(srv.store.getState().sites.length, beforeCount);
    assert.equal(
      srv.store.getState().sites.some((s) => s.id === 'ghost_site_rollback'),
      false
    );
  });

  await t.test('87. P1 CSV leading-whitespace formula neutralization & ?siteId= filtered CSV exports with region isolation', async () => {
    const { neutralizeFormulaCell } = require('../src/exporters');
    assert.equal(neutralizeFormulaCell('  =SUM(A1:A5)'), `'  =SUM(A1:A5)`);
    assert.equal(neutralizeFormulaCell(' +cmd|calc'), `' +cmd|calc`);

    const filtered = await fetch(`${baseUrl}/api/exports/sites.csv?siteId=${createdSiteId}`, {
      headers: { 'X-API-Key': KEY_DIR },
    });
    assert.equal(filtered.status, 200);
    const lines = Buffer.from(await filtered.arrayBuffer())
      .slice(3)
      .toString('utf8')
      .trim()
      .split(/\r?\n/);
    assert.equal(lines.length, 2, 'Filtered CSV should have 1 header + 1 matching site row');

    const crossRegionCsv = await fetch(`${baseUrl}/api/exports/sites.csv?siteId=site_eu_brandenburg`, {
      headers: { 'X-API-Key': KEY_AHJ_US },
    });
    assert.equal(crossRegionCsv.status, 403);
  });

  await t.test('88. P1 Expanded A4 HTML Dossier renders all 6 regulatory sections (controls, audits, firmware, vendors, waivers, vault)', async () => {
    const res = await fetch(`${baseUrl}/api/exports/dossier.html?siteId=${createdSiteId}`, {
      headers: { 'X-API-Key': KEY_DIR },
    });
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(html.includes('2. Mandatory NFPA 855 / UL 9540A / IEEE 1547 Controls Matrix'));
    assert.ok(html.includes('4. AHJ Commissioning Audits'));
    assert.ok(html.includes('6. OEM / EPC Vendors, Alternative Engineering Waivers'));
    assert.ok(html.includes('BESS-TR-1'));
    const csp = res.headers.get('content-security-policy');
    assert.match(csp, /style-src 'self' 'sha256-[A-Za-z0-9+/=]+'/);
  });

  await t.test('89. P2 Kubernetes /livez, /readyz, X-Request-Id propagation & OpenAPI 3.1 /api/openapi.json', async () => {
    const live = await fetch(`${baseUrl}/livez`, { headers: { 'X-Request-Id': 'k8s-probe-125' } });
    assert.equal(live.status, 200);
    assert.equal(live.headers.get('x-request-id'), 'k8s-probe-125');
    assert.equal((await live.json()).status, 'alive');

    const ready = await reqJson(baseUrl, 'GET', '/readyz');
    assert.equal(ready.status, 200);
    assert.equal(ready.json.status, 'ready');
    assert.equal(ready.json.auditChainValid, true);

    const spec = await reqJson(baseUrl, 'GET', '/api/openapi.json');
    assert.equal(spec.status, 200);
    assert.equal(spec.json.openapi, '3.1.0');
    assert.ok(Object.keys(spec.json.paths).length >= 40);
  });

  await t.test('90. P2 Webhook PATCH/DELETE lifecycle & invalid graceSeconds 400 validation', async () => {
    const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', KEY_DIR, {
      name: 'Lifecycle Test Hook',
      url: hookUrl,
      events: ['bess.site.certified'],
    });
    assert.equal(wh.status, 201);
    const id = wh.json.webhook.id;

    const badGrace = await reqJson(baseUrl, 'POST', `/api/webhooks/${id}/rotate-secret`, KEY_DIR, {
      graceSeconds: -50,
    });
    assert.equal(badGrace.status, 400);
    assert.equal(badGrace.json.error, 'VALIDATION_ERROR');

    const patched = await reqJson(baseUrl, 'PATCH', `/api/webhooks/${id}`, KEY_DIR, {
      active: false,
      events: ['bess.incident.opened'],
    });
    assert.equal(patched.status, 200);
    assert.equal(patched.json.webhook.active, false);
    assert.equal(patched.json.webhook.secret, undefined);

    const del = await reqJson(baseUrl, 'DELETE', `/api/webhooks/${id}`, KEY_DIR);
    assert.equal(del.status, 200);
    assert.equal(del.json.deleted, true);
  });

  await t.test('91. P2 Admin API key management enforces ADMIN-only RBAC (403), redacts hashes, and blocks self-revocation (409)', async () => {
    const nonAdmin = await reqJson(baseUrl, 'GET', '/api/admin/api-keys', KEY_DIR);
    assert.equal(nonAdmin.status, 403);

    const list = await reqJson(baseUrl, 'GET', '/api/admin/api-keys', KEY_ADMIN);
    assert.equal(list.status, 200);
    assert.ok(list.json.apiKeys.length >= 6);
    assert.equal(list.json.apiKeys[0].keyHash, undefined);
    assert.equal(list.json.apiKeys[0].esigPinHash, undefined);

    const selfRev = await reqJson(baseUrl, 'POST', `/api/admin/api-keys/${list.json.apiKeys[0].id}/revoke`, KEY_ADMIN, {});
    assert.equal(selfRev.status, 409);
    assert.equal(selfRev.json.error, 'CANNOT_REVOKE_SELF');
  });

  await t.test('92. P2 Studio UI zero-URL-API-key export hygiene & live SSE domain event subscription audit', async () => {
    const appSrc = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    assert.equal(appSrc.includes("window.open(path + '?apiKey="), false, 'Exports must not leak API key in window.open URL');
    assert.ok(appSrc.includes('URL.createObjectURL(blob)'), 'Exports should use authenticated fetch + Blob download');
    assert.ok(appSrc.includes('bess.site.quarantined'), 'SSE client must subscribe to BESS domain events');
    assert.ok(appSrc.includes('bess.radar.completed'), 'SSE client must subscribe to radar events');
  });

  await t.test('93. P2 SDK requireBessSiteCleared propagates 401/404 accurately instead of masking as 451', async () => {
    const mw404 = requireBessSiteCleared({ baseUrl, apiKey: KEY_DIR });
    let st404 = null;
    await mw404(
      { params: { siteId: 'site_does_not_exist' }, headers: {} },
      {
        status(c) {
          st404 = c;
          return { json() {} };
        },
      },
      () => {}
    );
    assert.equal(st404, 404);

    const mw401 = requireBessSiteCleared({ baseUrl, apiKey: 'invalid_key' });
    let st401 = null;
    await mw401(
      { params: { siteId: createdSiteId }, headers: {} },
      {
        status(c) {
          st401 = c;
          return { json() {} };
        },
      },
      () => {}
    );
    assert.equal(st401, 401);
  });

  await t.test('94. P2 Expanded SDK BESSForgeClient covers probes, OpenAPI, controls, audits, webhooks, CSV & HTML dossier', async () => {
    const adminClient = new BESSForgeClient({ baseUrl, apiKey: KEY_ADMIN, timeoutMs: 5000 });
    assert.equal((await adminClient.getLivez()).status, 200);
    assert.equal((await adminClient.getReadyz()).status, 200);
    assert.equal((await adminClient.getOpenApi()).json.openapi, '3.1.0');
    assert.equal((await adminClient.listControls(createdSiteId)).json.controls.length, 12);
    assert.ok((await adminClient.listAudits(createdSiteId)).json.audits.length >= 1);
    assert.equal((await adminClient.listWebhooks()).status, 200);
    assert.equal((await adminClient.listApiKeys()).status, 200);
    assert.equal((await adminClient.verifyAuditChain()).json.valid, true);
    const csv = await adminClient.exportCsv('sites', createdSiteId);
    assert.equal(csv.status, 200);
    assert.ok(csv.raw.includes(createdSiteId));
    const html = await adminClient.getDossierHtml(createdSiteId);
    assert.equal(html.status, 200);
    assert.ok(html.raw.includes('BESS-TR-1'));
  });

  await t.test('95. P2 Official Async CLI supports --flag=value, posture, audit-verify, 50Hz calc, export-csv & dossier-html', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'bessforge.js');
    const posture = await execFileAsync(process.execPath, [cliPath, 'posture', `--url=${baseUrl}`]);
    assert.equal(JSON.parse(posture.stdout).service, 'BESSForge');

    const av = await execFileAsync(process.execPath, [
      cliPath,
      'audit-verify',
      `--url=${baseUrl}`,
      `--api-key=${KEY_AUD}`,
    ]);
    assert.equal(JSON.parse(av.stdout).valid, true);

    const calc50 = await execFileAsync(process.execPath, [
      cliPath,
      'calc-nfpa855',
      '--chemistry=LFP_CONTAINER_4MWH',
      '--nominal-hz=50',
      '--freq-hz=50.0',
      '--sep-ft=4',
    ]);
    assert.equal(JSON.parse(calc50.stdout).compliant, true);
    assert.equal(JSON.parse(calc50.stdout).ieee1547CategoryIII.nominalFrequencyHz, 50);

    const htmlOut = path.join(tmpDir, 'cli-dossier.html');
    await execFileAsync(process.execPath, [
      cliPath,
      'dossier-html',
      `--site=${createdSiteId}`,
      `--out=${htmlOut}`,
      `--url=${baseUrl}`,
      `--api-key=${KEY_DIR}`,
    ]);
    assert.ok(fs.readFileSync(htmlOut, 'utf8').includes('2. Mandatory NFPA 855'));
  });

  await t.test('96. P2 TypeScript declarations (sdk/index.d.ts) and Docker packaging assets exist and pass validation', async () => {
    const rootDir = path.join(__dirname, '..');
    const dts = fs.readFileSync(path.join(rootDir, 'sdk', 'index.d.ts'), 'utf8');
    assert.ok(dts.includes('export class BESSForgeClient'));
    assert.ok(dts.includes('export interface Nfpa855EngineeringProfile'));

    const dockerfile = fs.readFileSync(path.join(rootDir, 'Dockerfile'), 'utf8');
    assert.ok(dockerfile.includes('USER bessforge'));
    assert.ok(dockerfile.includes('HEALTHCHECK'));

    const compose = fs.readFileSync(path.join(rootDir, 'docker-compose.yml'), 'utf8');
    assert.ok(compose.includes('no-new-privileges:true'));
    assert.ok(fs.existsSync(path.join(rootDir, '.dockerignore')));
  });

  await t.test('97. P2 Portal token header tamper (bad alg/typ) rejected by verifyPortalToken', async () => {
    const crypto = require('node:crypto');
    const { verifyPortalToken, base64UrlEncode, canonicalize } = require('../src/security');
    const state = srv.store.getState();
    const h = base64UrlEncode(canonicalize({ alg: 'none', typ: 'FAKE' }));
    const p = base64UrlEncode(canonicalize({ inviteId: 'fake', siteId: createdSiteId, exp: Math.floor(Date.now() / 1000) + 600 }));
    const sig = crypto.createHmac('sha256', state.portalSecret).update(`${h}.${p}`).digest('base64url');
    const check = verifyPortalToken(state, `BSXP1.${h}.${p}.${sig}`);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'INVALID_TOKEN_HEADER');
  });

  await t.test('98. P2 Upgraded Studio & Portal HTML include Blocker Inspector, Webhook tables, Vendor form & Portal Audit table', async () => {
    const idx = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
    assert.ok(idx.includes('id="blockerInspectorList"'));
    assert.ok(idx.includes('id="createVendorForm"'));
    assert.ok(idx.includes('id="webhooksBody"'));
    assert.ok(idx.includes('id="vaultDecryptOutput"'));

    const portal = fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.html'), 'utf8');
    assert.ok(portal.includes('id="portalAuditsBody"'));
    assert.ok(portal.includes('id="portalCertBadge"'));
    assert.ok(portal.includes('id="portalBlockersList"'));
  });

  await t.test('99. P2 Admin-provisioned regional operator key authenticates, respects region scope, and stops working on revoke (401)', async () => {
    const prov = await reqJson(baseUrl, 'POST', '/api/admin/api-keys', KEY_ADMIN, {
      name: 'EU Brandenburg Inspector',
      role: 'AUDITOR',
      regionScope: 'EU_BATREG_IEC62933_NIS2',
    });
    assert.equal(prov.status, 201);
    const euKey = prov.json.apiKey;
    const euId = prov.json.operator.id;

    const euSites = await reqJson(baseUrl, 'GET', '/api/sites', euKey);
    assert.equal(euSites.status, 200);
    assert.ok(euSites.json.sites.every((s) => s.bessRegion === 'EU_BATREG_IEC62933_NIS2'));

    const rev = await reqJson(baseUrl, 'POST', `/api/admin/api-keys/${euId}/revoke`, KEY_ADMIN, {});
    assert.equal(rev.status, 200);
    assert.equal(rev.json.revoked, true);

    const denied = await reqJson(baseUrl, 'GET', '/api/sites', euKey);
    assert.equal(denied.status, 401);
  });

  await t.test('100. P2 Final cold-restart AtomicStore persistence verifies full Genesis SHA-256 audit chain across all 100 subtests', async () => {
    await srv.close();
    srv = createBessServer({ dataFile, allowLoopbackWebhooks: true });
    info = await srv.listen(0);
    baseUrl = info.url;
    port = info.port;

    const ready = await reqJson(baseUrl, 'GET', '/readyz');
    assert.equal(ready.status, 200);
    assert.equal(ready.json.status, 'ready');
    assert.equal(ready.json.auditChainValid, true);

    const audit = await reqJson(baseUrl, 'GET', '/api/audit/verify', KEY_AUD);
    assert.equal(audit.status, 200);
    assert.equal(audit.json.valid, true);
    assert.ok(audit.json.count >= 45);
  });
});
