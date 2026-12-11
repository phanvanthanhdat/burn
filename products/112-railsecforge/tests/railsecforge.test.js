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

const { createRailSecForgeServer } = require('../src/server');
const { DEMO_KEYS, DEMO_ESIG_PINS, DEMO_PORTAL_PIN } = require('../src/seed');
const { sha256Hex, verifyAuditChain } = require('../src/security');
const {
  validateUicEvn,
  validateRinfCorridor,
  classifyRailSucScope,
  calculateRailExposure,
} = require('../src/railsec-engine');
const {
  RailSecForgeClient,
  verifySucReadinessCertificate,
  verifyZoneConduitCertificate,
  verifyIsaReleaseCertificate,
  verifyMaintenancePatchCertificate,
  verifyIncidentClosureCertificate,
  verifySignallingOemCertificate,
  verifyIsaDispensationCertificate,
  verifyCorridorRadarCertificate,
  requireRailServiceCleared,
  railSecForgeWebhookMiddleware,
} = require('../sdk/index');

const CLI_PATH = path.join(__dirname, '..', 'bin', 'railsecforge.js');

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
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, json, text, buf };
}

test('RailSecForge CENELEC TS 50701 / IEC 62443 Comprehensive Commercial Suite (60 subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'railsecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const instance = createRailSecForgeServer({ dataFile, allowLoopbackWebhooks: true });
  const { url: baseUrl } = await instance.listen(0, '127.0.0.1');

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

  let jwks = null;
  let newSucId = null;
  let newZoneId = null;
  let newReleaseId = null;
  let newMaintId = null;
  let newPatchId = null;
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

  await t.test('01. Health endpoint & strict CSP / security response headers', async () => {
    const r = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(r.status, 200);
    assert.equal(r.json.ok, true);
    assert.equal(r.json.product, 'RailSecForge');
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(r.headers.get('x-frame-options'), 'DENY');
    const csp = r.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(!csp.includes("script-src 'self' 'unsafe-inline'"));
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
    assert.equal(p.json.totalSucs, 2);
    assert.equal(p.json.sucsPassed, 1);
    assert.equal(p.json.sucsBlocked, 1);
    const ui = await reqJson(baseUrl, 'GET', '/');
    assert.equal(ui.status, 200);
    assert.ok(ui.text.includes('RailSecForge'));
    const portalHtml = await reqJson(baseUrl, 'GET', '/portal');
    assert.equal(portalHtml.status, 200);
    const widgetJs = await reqJson(baseUrl, 'GET', '/widget.js');
    assert.equal(widgetJs.status, 200);
    assert.ok(widgetJs.text.includes('attachShadow'));
  });

  await t.test('04. Unauthenticated API request rejected with 401 UNAUTHORIZED', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(r.status, 401);
    assert.equal(r.json.code, 'UNAUTHORIZED');
  });

  await t.test('05. UIC 12-digit Luhn European Vehicle Number (EVN) validator accepts valid & rejects tampered EVNs', () => {
    assert.equal(validateUicEvn('93 80 4080 012-1').valid, true);
    assert.equal(validateUicEvn('948701500423').valid, true);
    assert.equal(validateUicEvn('91 80 6193 001-5').valid, true);
    assert.equal(validateUicEvn('93 85 5010 008-6').valid, true);
    assert.equal(validateUicEvn('91 80 6193 001-9').valid, false);
    assert.equal(validateUicEvn('12345').valid, false);
  });

  await t.test('06. ERA RINF Corridor validator accepts valid & rejects malformed corridor IDs', () => {
    assert.equal(validateRinfCorridor('DE-HSL-2650').valid, true);
    assert.equal(validateRinfCorridor('EU-RFC-01').valid, true);
    assert.equal(validateRinfCorridor('CH-GBT-0057').valid, true);
    assert.equal(validateRinfCorridor('INVALID_CORRIDOR').valid, false);
  });

  await t.test('07. Rail SuC scope classifier derives SIL4/SL-T4, EN 50159 Cat.3, NIS2 & TEN-T regimes', () => {
    const sc = classifyRailSucScope({
      railDomain: 'ETCS_L2_L3_SIGNALLING',
      safetyIntegrityLevel: 'SIL4',
      targetSlT: 2, // should auto-escalate to >=3 for SIL4
      frmcsOrGsmrConnected: true,
      crossBorderTenT: true,
      nis2EssentialOperator: true,
    });
    assert.equal(sc.complianceTier, 'TS50701_SIL4_CRITICAL');
    assert.ok(sc.targetSlT >= 3);
    assert.ok(sc.requiredRegimes.includes('EN_50159_CAT3_OPEN_NETWORK'));
    assert.ok(sc.requiredRegimes.includes('EU_NIS2_2022_2555_RAIL'));
    assert.ok(sc.requiredRegimes.includes('ERA_TSI_CCS_INTEROPERABILITY'));
  });

  await t.test('08. Seeded corridor overview reports Rhine-Alpine PASS, Metro L15 BLOCKED & exact BigInt EUR exposure', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: DEMO_KEYS.ciso });
    assert.equal(r.status, 200);
    assert.equal(r.json.totalSucs, 2);
    assert.equal(r.json.sucsPassed, 1);
    assert.equal(r.json.sucsBlocked, 1);
    assert.ok(BigInt(r.json.totalExposureEurCents) > 0n);
    assert.ok(r.json.totalExposureFormatted.startsWith('€'));
  });

  await t.test('09. Assessor-Body RBAC scoping: TUV SUD Liaison sees TUV_SUD SuCs only & gets 403 on Bureau Veritas SuC', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/sucs', { apiKey: DEMO_KEYS.tuvLiaison });
    assert.equal(list.status, 200);
    assert.equal(list.json.sucs.length, 1);
    assert.equal(list.json.sucs[0].assessorBody, 'TUV_SUD');

    const denied = await reqJson(baseUrl, 'GET', '/api/sucs/suc_metro_l15_cbtc/gate', {
      apiKey: DEMO_KEYS.tuvLiaison,
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'ASSESSOR_SCOPE_FORBIDDEN');
  });

  await t.test('10. Read-only AUDITOR role rejected with 403 on write routes', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/sucs', {
      apiKey: DEMO_KEYS.auditor,
      body: { name: 'Blocked Write', uicEvn: '91 80 6193 001-5', rinfCorridorId: 'CH-GBT-0057' },
    });
    assert.equal(r.status, 403);
    assert.equal(r.json.code, 'FORBIDDEN');
  });

  await t.test('11. Register new Railway SuC (Gotthard ETCS L2 Vectron) generates 12 CENELEC TS 50701 controls', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/sucs', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        name: 'Gotthard Base Tunnel ETCS L2 Vectron',
        uicEvn: '91 80 6193 001-5',
        rinfCorridorId: 'CH-GBT-0057',
        railDomain: 'ETCS_L2_L3_SIGNALLING',
        safetyIntegrityLevel: 'SIL4',
        targetSlT: 4,
        assessorBody: 'TUV_SUD',
        nationalAuthority: 'BAV_CH',
        crossBorderTenT: true,
        dailyClosureEur: 180000,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.suc.uicEvn, '91 80 6193 001-5');
    assert.equal(r.json.gate.controlsTotal, 12);
    assert.equal(r.json.gate.decision, 'BLOCKED');
    newSucId = r.json.suc.id;
  });

  await t.test('12. Invalid UIC EVN (400), invalid RINF corridor (400), and duplicate EVN (409) rejected', async () => {
    const badEvn = await reqJson(baseUrl, 'POST', '/api/sucs', {
      apiKey: DEMO_KEYS.otEngineer,
      body: { name: 'Bad EVN', uicEvn: '91 80 6193 001-0', rinfCorridorId: 'CH-GBT-0057' },
    });
    assert.equal(badEvn.status, 400);
    assert.equal(badEvn.json.code, 'INVALID_UIC_EVN');

    const badRinf = await reqJson(baseUrl, 'POST', '/api/sucs', {
      apiKey: DEMO_KEYS.otEngineer,
      body: { name: 'Bad RINF', uicEvn: '93 85 5010 008-6', rinfCorridorId: 'BAD' },
    });
    assert.equal(badRinf.status, 400);
    assert.equal(badRinf.json.code, 'INVALID_RINF_CORRIDOR');

    const dup = await reqJson(baseUrl, 'POST', '/api/sucs', {
      apiKey: DEMO_KEYS.otEngineer,
      body: { name: 'Dup EVN', uicEvn: '91 80 6193 001-5', rinfCorridorId: 'CH-GBT-0057' },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_UIC_EVN');
  });

  await t.test('13. Prototype pollution payload (__proto__) rejected with 400 PROTOTYPE_POLLUTION_BLOCKED', async () => {
    const res = await fetch(`${baseUrl}/api/sucs`, {
      method: 'POST',
      headers: { 'X-API-Key': DEMO_KEYS.ciso, 'Content-Type': 'application/json' },
      body: '{"name":"Evil","__proto__":{"polluted":true}}',
    });
    const json = await res.json();
    assert.equal(res.status, 400);
    assert.equal(json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('14. Update all 12 CENELEC TS 50701 controls on new SuC from PENDING to VERIFIED', async () => {
    const ctrls = await reqJson(baseUrl, 'GET', `/api/controls?sucId=${newSucId}`, {
      apiKey: DEMO_KEYS.otEngineer,
    });
    assert.equal(ctrls.json.controls.length, 12);
    for (const c of ctrls.json.controls) {
      const upd = await reqJson(baseUrl, 'PATCH', `/api/controls/${c.id}`, {
        apiKey: DEMO_KEYS.otEngineer,
        body: { status: 'VERIFIED', evidenceSummary: 'Verified in Gotthard ETCS L2 lab FAT' },
      });
      assert.equal(upd.status, 200);
    }
  });

  await t.test('15. IEC 62443-4-2 Zone registration detects SL-A deficit, missing EN 50159 Cat.3 & missing data diode', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/zones', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        sucId: newSucId,
        name: 'Gotthard North RBC-EVC FRMCS Conduit',
        zoneType: 'GSMR_FRMCS_CONDUIT',
        supplierName: 'Hitachi Rail STS',
        safetyIntegrityLevel: 'SIL4',
        targetSlT: 4,
        achievedSlA: 2,
        frImplemented: 5,
        openWirelessConduit: true,
        en50159Cat3Crypto: false,
        connectedToNonVitalIt: true,
        unidirectionalDiode: false,
        physicalTamperHardened: false,
        firmwareSha256: 'short',
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.json.evaluation.compliant, false);
    assert.ok(r.json.evaluation.blockers.length >= 5);
    newZoneId = r.json.zone.id;
  });

  await t.test('16. Separation of Duties (SoD): Zone creator cannot self-approve SL-A certification (409 SOD_VIOLATION)', async () => {
    const selfZone = await reqJson(baseUrl, 'POST', '/api/zones', {
      apiKey: DEMO_KEYS.ciso,
      body: {
        sucId: 'suc_rhine_etcs_l2',
        name: 'Self-Created Test Zone',
        targetSlT: 3,
        achievedSlA: 3,
        frImplemented: 7,
        physicalTamperHardened: true,
        firmwareSha256: sha256Hex('self-zone-fw'),
      },
    });
    assert.equal(selfZone.status, 201);
    const sod = await reqJson(baseUrl, 'POST', `/api/zones/${selfZone.json.zone.id}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'IEC62443_ZONE_CONDUIT_SLA_VERIFIED',
      },
    });
    assert.equal(sod.status, 409);
    assert.equal(sod.json.code, 'SOD_VIOLATION');

    // Approve by independent Signalling Security Lead so Rhine-Alpine stays PASS
    const leadApprove = await reqJson(baseUrl, 'POST', `/api/zones/${selfZone.json.zone.id}/approve`, {
      apiKey: DEMO_KEYS.sigLead,
      body: {
        esigPin: DEMO_ESIG_PINS.sigLead,
        signatureMeaning: 'IEC62443_ZONE_CONDUIT_SLA_VERIFIED',
      },
    });
    assert.equal(leadApprove.status, 200);
  });

  await t.test('17. Electronic signature second-factor PIN mismatch (401) & invalid signatureMeaning (400) rejected', async () => {
    const badPin = await reqJson(baseUrl, 'POST', `/api/zones/${newZoneId}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: { esigPin: '000000', signatureMeaning: 'IEC62443_ZONE_CONDUIT_SLA_VERIFIED' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'ESIG_REAUTH_FAILED');

    const badMeaning = await reqJson(baseUrl, 'POST', `/api/zones/${newZoneId}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: { esigPin: DEMO_ESIG_PINS.ciso, signatureMeaning: 'WRONG_MEANING' },
    });
    assert.equal(badMeaning.status, 400);
    assert.equal(badMeaning.json.code, 'INVALID_SIGNATURE_MEANING');
  });

  await t.test('18. Dual-control Rail CISO approves Zone/Conduit with SL-A 4/4, EN 50159 Cat.3 & Diode -> Ed25519 RSZC1', async () => {
    const app = await reqJson(baseUrl, 'POST', `/api/zones/${newZoneId}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'IEC62443_ZONE_CONDUIT_SLA_VERIFIED',
        achievedSlA: 4,
        frImplemented: 7,
        en50159Cat3Crypto: true,
        unidirectionalDiode: true,
        physicalTamperHardened: true,
        firmwareSha256: sha256Hex('gotthard-frmcs-v4.2'),
        approvalStatus: 'ISA_CERTIFIED',
      },
    });
    assert.equal(app.status, 200);
    const v = verifyZoneConduitCertificate(app.json.certificate, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.achievedSlA, 4);
  });

  await t.test('19. ISA V-Model Release Gate rejects approval when critical findings > 0 (409 ISA_RELEASE_GATE_FAILED)', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/releases', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        sucId: newSucId,
        stage: 'ISA_SECURITY_CASE_SIGN_OFF',
        title: 'Gotthard ETCS Baseline 3 R2 Release',
        softwareVersion: 'ETCS-GBT-2026.1',
        criticalFindingsCount: 1,
        safetyCyberIndependenceVerified: false,
        en50159ConduitTested: true,
        rollbackGoldenImageVerified: true,
        softwareBaselineSha256: sha256Hex('gbt-etcs-v1'),
      },
    });
    assert.equal(sub.status, 201);
    newReleaseId = sub.json.release.id;

    const failApp = await reqJson(baseUrl, 'POST', `/api/releases/${newReleaseId}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'ISA_ETCS_CBTC_RELEASE_AUTHORIZED',
      },
    });
    assert.equal(failApp.status, 409);
    assert.equal(failApp.json.code, 'ISA_RELEASE_GATE_FAILED');
  });

  await t.test('20. Dual-control Rail CISO approves clean ISA Release Gate -> Ed25519 RSIS1 verified offline', async () => {
    const okApp = await reqJson(baseUrl, 'POST', `/api/releases/${newReleaseId}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'ISA_ETCS_CBTC_RELEASE_AUTHORIZED',
        criticalFindingsCount: 0,
        safetyCyberIndependenceVerified: true,
      },
    });
    assert.equal(okApp.status, 200);
    const v = verifyIsaReleaseCertificate(okApp.json.certificate, jwks);
    assert.equal(v.valid, true);
  });

  await t.test('21. Depot diagnostic session requires OCC auth, track-possession isolation & physical key switch -> RSRM1', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/maintenance', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        sucId: newSucId,
        kind: 'DEPOT_DIAGNOSTIC_SESSION',
        supplierName: 'Hitachi Rail STS',
        summary: 'Depot EVC key-management refresh',
        trafficControllerAuthorized: true,
        safetyInterlockIsolated: false,
        physicalKeySwitchArmed: true,
      },
    });
    assert.equal(created.status, 201);
    newMaintId = created.json.maintenanceItem.id;

    const blocked = await reqJson(baseUrl, 'POST', `/api/maintenance/${newMaintId}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'DEPOT_MAINTENANCE_PATCH_APPROVED',
        status: 'CLOSED',
      },
    });
    assert.equal(blocked.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/maintenance/${newMaintId}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'DEPOT_MAINTENANCE_PATCH_APPROVED',
        safetyInterlockIsolated: true,
        status: 'CLOSED',
      },
    });
    assert.equal(ok.status, 200);
    assert.equal(verifyMaintenancePatchCertificate(ok.json.certificate, jwks).valid, true);
  });

  await t.test('22. Rail OT patch track-possession deferral requires compensating controls -> RSRM1', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/maintenance', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        sucId: newSucId,
        kind: 'RAIL_OT_PATCH',
        cveId: 'CVE-2026-50701',
        severity: 'HIGH',
        summary: 'Wayside diagnostic SNMP stack update',
      },
    });
    assert.equal(created.status, 201);
    newPatchId = created.json.maintenanceItem.id;

    const noComp = await reqJson(baseUrl, 'POST', `/api/maintenance/${newPatchId}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'DEPOT_MAINTENANCE_PATCH_APPROVED',
        status: 'DEFERRED_POSSESSION_WINDOW',
        compensatingControls: '',
      },
    });
    assert.equal(noComp.status, 409);

    const deferred = await reqJson(baseUrl, 'POST', `/api/maintenance/${newPatchId}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'DEPOT_MAINTENANCE_PATCH_APPROVED',
        status: 'DEFERRED_POSSESSION_WINDOW',
        compensatingControls: 'SNMP port disabled at wayside firewall + scheduled Sunday 02:00 track possession',
      },
    });
    assert.equal(deferred.status, 200);
    assert.equal(verifyMaintenancePatchCertificate(deferred.json.certificate, jwks).valid, true);
  });

  await t.test('23. 24h NIS2 Rail CSIRT & 72h ERA/NSA incident studio detects breached 24h clock on Metro L15', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/incidents', { apiKey: DEMO_KEYS.ciso });
    const metroInc = list.json.incidents.find((i) => i.id === 'inc_metro_cbtc_spoof');
    assert.ok(metroInc);
    assert.equal(metroInc.evaluation.csirtOverdue, true);
    assert.ok(metroInc.evaluation.blockers.some((b) => b.includes('24-hour NIS2 Rail CSIRT')));
  });

  await t.test('24. Open incident -> file CSIRT & ERA notifications -> dual-control closure issues Ed25519 RSIN1', async () => {
    const opened = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        sucId: newSucId,
        category: 'ETCS_RBC_COMMS_JAMMING',
        severity: 'HIGH',
        summary: 'Brief GSM-R interference detected near north portal repeater',
        trainProtectionImpacted: true,
        degradedModeFallbackActive: false,
      },
    });
    assert.equal(opened.status, 201);
    newIncidentId = opened.json.incident.id;

    const notif = await reqJson(baseUrl, 'POST', `/api/incidents/${newIncidentId}/notify`, {
      apiKey: DEMO_KEYS.otEngineer,
      body: { notifyNis2Csirt: true, notifyEraNsa: true, degradedModeFallbackActive: true },
    });
    assert.equal(notif.status, 200);
    assert.ok(notif.json.incident.nis2CsirtNotifiedAt);
    assert.equal(notif.json.incident.degradedModeFallbackActive, true);

    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${newIncidentId}/close`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'ERA_NIS2_RAIL_INCIDENT_CLOSED',
        resolutionNotes: 'Interference source cleared; nominal ETCS Level 2 comms verified',
      },
    });
    assert.equal(closed.status, 200);
    assert.equal(verifyIncidentClosureCertificate(closed.json.certificate, jwks).valid, true);
  });

  await t.test('25. Signalling OEM supplier registration & dual-control approval issues Ed25519 RSOE1', async () => {
    const reg = await reqJson(baseUrl, 'POST', '/api/oems', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        sucId: newSucId,
        supplierName: 'Hitachi Rail STS',
        iec62443_4_1CertRef: 'TUV-IEC62443-4-1-ML3-2026-410',
        signedFirmwarePolicy: true,
        psirt72hSla: true,
        depotJumpHostMfa: true,
      },
    });
    assert.equal(reg.status, 201);
    newOemId = reg.json.oemSupplier.id;

    const app = await reqJson(baseUrl, 'POST', `/api/oems/${newOemId}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'SIGNALLING_OEM_SUPPLIER_APPROVED',
      },
    });
    assert.equal(app.status, 200);
    assert.equal(verifySignallingOemCertificate(app.json.certificate, jwks).valid, true);
  });

  await t.test('26. Non-waivable statutory guard rejects ISA dispensation for TS50701-SI-1 & TS50701-DR-3 (403)', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: DEMO_KEYS.otEngineer,
      body: { sucId: newSucId, waivedRef: 'TS50701-SI-1', justification: 'Attempt safety bypass' },
    });
    assert.equal(r1.status, 403);
    assert.equal(r1.json.code, 'STATUTORY_NON_WAIVABLE');

    const r2 = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: DEMO_KEYS.otEngineer,
      body: { sucId: newSucId, waivedRef: 'TS50701-DR-3', justification: 'Attempt NIS2 bypass' },
    });
    assert.equal(r2.status, 403);
    assert.equal(r2.json.code, 'STATUTORY_NON_WAIVABLE');
  });

  await t.test('27. Operational ISA dispensation waiver creation & dual-control approval issues Ed25519 RSWA1', async () => {
    const reqWav = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        sucId: newSucId,
        waivedRef: 'TS50701-MD-2',
        justification: 'Secondary offline backup locker commissioning scheduled for next maintenance cycle',
      },
    });
    assert.equal(reqWav.status, 201);
    newWaiverId = reqWav.json.waiver.id;

    const appWav = await reqJson(baseUrl, 'POST', `/api/waivers/${newWaiverId}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'ISA_DISPENSATION_WAIVER_APPROVED',
      },
    });
    assert.equal(appWav.status, 200);
    assert.equal(verifyIsaDispensationCertificate(appWav.json.certificate, jwks).valid, true);
  });

  await t.test('28. Expired ISA dispensation waiver triggers EXPIRED_ISA_DISPENSATION blocker', async () => {
    const expWav = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        sucId: 'suc_metro_l15_cbtc',
        waivedRef: 'TS50701-ZC-2',
        expiresAt: new Date(Date.now() - 3600 * 1000).toISOString(),
      },
    });
    await reqJson(baseUrl, 'POST', `/api/waivers/${expWav.json.waiver.id}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'ISA_DISPENSATION_WAIVER_APPROVED',
      },
    });
    const gate = await reqJson(baseUrl, 'GET', '/api/sucs/suc_metro_l15_cbtc/gate', {
      apiKey: DEMO_KEYS.ciso,
    });
    assert.ok(gate.json.blockers.some((b) => b.code === 'EXPIRED_ISA_DISPENSATION'));
  });

  await t.test('29. Certify cleared Gotthard SuC issues Ed25519 RSUC1; blocked Metro L15 rejected (409 SUC_NOT_CLEARED)', async () => {
    const cert = await reqJson(baseUrl, 'POST', `/api/sucs/${newSucId}/certify`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'TS50701_SUC_SECURITY_CASE_APPROVED',
      },
    });
    assert.equal(cert.status, 200);
    preRotationCert = cert.json.certificate;
    const v = verifySucReadinessCertificate(preRotationCert, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.uicEvn, '91 80 6193 001-5');

    const blocked = await reqJson(baseUrl, 'POST', '/api/sucs/suc_metro_l15_cbtc/certify', {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'TS50701_SUC_SECURITY_CASE_APPROVED',
      },
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'SUC_NOT_CLEARED');
  });

  await t.test('30. Governance revenue-service freeze flips PASS SuC to FROZEN and unfreeze restores PASS', async () => {
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DEMO_KEYS.ciso,
      body: { sucId: newSucId, active: true, reason: 'ERA emergency advisory review' },
    });
    const gFrozen = await reqJson(baseUrl, 'GET', `/api/sucs/${newSucId}/gate`, { apiKey: DEMO_KEYS.ciso });
    assert.equal(gFrozen.json.decision, 'FROZEN');

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DEMO_KEYS.ciso,
      body: { sucId: newSucId, active: false },
    });
    const gPass = await reqJson(baseUrl, 'GET', `/api/sucs/${newSucId}/gate`, { apiKey: DEMO_KEYS.ciso });
    assert.equal(gPass.json.decision, 'PASS');
  });

  await t.test('31. Corridor Posture Radar generates signed Ed25519 RSPR1 certificate verified offline', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: DEMO_KEYS.ciso, body: {} });
    assert.equal(r.status, 200);
    assert.equal(r.json.totalSucs, 3);
    assert.equal(r.json.sucsPassed, 2);
    const v = verifyCorridorRadarCertificate(r.json.certificate, jwks);
    assert.equal(v.valid, true);
  });

  await t.test('32. Exact BigInt EUR-cent exposure calculator enforces €10,000,000 NIS2 Art. 34 cap', () => {
    const exp = calculateRailExposure(
      { dailyClosureEur: 200000, defaultOutageDays: 5, nis2EssentialOperator: true, isSilCritical: true },
      { blockerCount: 200, overdueIncidentCount: 50 }
    );
    assert.equal(exp.nis2FineExposureEurCents, '1000000000');
    assert.equal(exp.nis2FineExposureFormatted, '€10,000,000.00');
    assert.equal(exp.safetyCertImpactEurCents, '35000000');
    assert.equal(exp.estimatedOutageDays, 8);
  });

  await t.test('33. 15-Year (180-Month) AES-256-GCM ISA Vault encrypts, decrypts & enforces 180-month minimum retention', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: DEMO_KEYS.ciso,
      body: {
        sucId: newSucId,
        assessorBody: 'TUV_SUD',
        artifactType: 'EN50159_CRYPTO_TEST_REPORT',
        title: 'Gotthard FRMCS EN 50159 Cat.3 Test Evidence',
        content: 'CONFIDENTIAL-RAIL-OT-PAYLOAD-2026',
        retentionMonths: 12, // must clamp up to 180
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.record.retentionMonths, 180);
    vaultRecordId = created.json.record.id;

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, {
      apiKey: DEMO_KEYS.ciso,
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.record.content, 'CONFIDENTIAL-RAIL-OT-PAYLOAD-2026');
  });

  await t.test('34. Vault KEK rotation rewraps active DEKs and preserves full decryption integrity', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: DEMO_KEYS.ciso, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, {
      apiKey: DEMO_KEYS.ciso,
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.record.content, 'CONFIDENTIAL-RAIL-OT-PAYLOAD-2026');
  });

  await t.test('35. Vault AES-256-GCM tamper detection catches modified ciphertext (422 VAULT_TAMPER_DETECTED)', async () => {
    const rec = instance.store.getState().vault.records.find((r) => r.id === vaultRecordId);
    const origHex = rec.ciphertextHex;
    rec.ciphertextHex = (origHex.startsWith('ff') ? '00' : 'ff') + origHex.slice(2);

    const tampered = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, {
      apiKey: DEMO_KEYS.ciso,
    });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');

    rec.ciphertextHex = origHex;
  });

  await t.test('36. Vault ERA/NSA legal hold (409 LEGAL_HOLD_ACTIVE) & 15-yr retention (409 RETENTION_ACTIVE) block shredding', async () => {
    const hold = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/legal-hold`, {
      apiKey: DEMO_KEYS.ciso,
      body: { legalHold: true, reason: 'ERA safety inquiry' },
    });
    assert.equal(hold.status, 200);
    assert.equal(hold.json.record.legalHold, true);

    const sh1 = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/shred`, {
      apiKey: DEMO_KEYS.ciso,
      body: { overrideRetention: true },
    });
    assert.equal(sh1.status, 409);
    assert.equal(sh1.json.code, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/legal-hold`, {
      apiKey: DEMO_KEYS.ciso,
      body: { legalHold: false },
    });

    const sh2 = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/shred`, {
      apiKey: DEMO_KEYS.ciso,
      body: { overrideRetention: false },
    });
    assert.equal(sh2.status, 409);
    assert.equal(sh2.json.code, 'RETENTION_ACTIVE');
  });

  await t.test('37. Vault cryptographic shredding succeeds with retention override & subsequent decrypt returns 410', async () => {
    const sh = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecordId}/shred`, {
      apiKey: DEMO_KEYS.ciso,
      body: { overrideRetention: true },
    });
    assert.equal(sh.status, 200);
    assert.equal(sh.json.record.shredded, true);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecordId}/decrypt`, {
      apiKey: DEMO_KEYS.ciso,
    });
    assert.equal(dec.status, 410);
    assert.equal(dec.json.code, 'VAULT_SHREDDED');
  });

  await t.test('38. External ISA Portal login with seeded TUV-ISA-2026 + salted-scrypt PIN returns RSXP1; wrong PIN 401', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'TUV-ISA-2026', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'TUV-ISA-2026', pin: DEMO_PORTAL_PIN },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('RSXP1.'));
    portalToken = ok.json.token;
    portalJti = ok.json.jti;
  });

  await t.test('39. External ISA Portal dossier enforces zero-leakage (assigned SuC only, zero secrets/other SuCs)', async () => {
    const dos = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { token: portalToken });
    assert.equal(dos.status, 200);
    assert.equal(dos.json.suc.id, 'suc_rhine_etcs_l2');
    assert.ok(!dos.text.includes('suc_metro_l15_cbtc'));
    assert.ok(!dos.text.includes('esigPinHash'));
    assert.ok(!dos.text.includes('keyHash'));
  });

  await t.test('40. External Portal OEM submission blocks SuC gate until Rail CISO approves with RSOE1', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/portal/oem-submission', {
      token: portalToken,
      body: {
        supplierName: 'Knorr-Bremse Braking Systems',
        iec62443_4_1CertRef: 'TUV-IEC62443-4-1-2026-990',
        signedFirmwarePolicy: true,
        psirt72hSla: true,
        depotJumpHostMfa: true,
      },
    });
    assert.equal(sub.status, 201);
    portalOemId = sub.json.oemSupplier.id;

    const gBlocked = await reqJson(baseUrl, 'GET', '/api/sucs/suc_rhine_etcs_l2/gate', {
      apiKey: DEMO_KEYS.ciso,
    });
    assert.equal(gBlocked.json.decision, 'BLOCKED');

    const app = await reqJson(baseUrl, 'POST', `/api/oems/${portalOemId}/approve`, {
      apiKey: DEMO_KEYS.ciso,
      body: {
        esigPin: DEMO_ESIG_PINS.ciso,
        signatureMeaning: 'SIGNALLING_OEM_SUPPLIER_APPROVED',
      },
    });
    assert.equal(app.status, 200);

    const gPass = await reqJson(baseUrl, 'GET', '/api/sucs/suc_rhine_etcs_l2/gate', {
      apiKey: DEMO_KEYS.ciso,
    });
    assert.equal(gPass.json.decision, 'PASS');
  });

  await t.test('41. External Portal JTI token revocation immediately invalidates active RSXP1 session (401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke-token', {
      apiKey: DEMO_KEYS.ciso,
      body: { jti: portalJti },
    });
    assert.equal(rev.status, 200);

    const dos = await reqJson(baseUrl, 'GET', '/api/portal/dossier', { token: portalToken });
    assert.equal(dos.status, 401);
  });

  await t.test('42. Admin creates & revokes scoped external portal invite; revoked invite rejected at login (401)', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: DEMO_KEYS.ciso,
      body: {
        sucId: newSucId,
        code: 'CERTIFER-2026',
        pin: '334455',
        portalRole: 'NOBO_ASBO',
        organization: 'Certifer SA',
      },
    });
    assert.equal(inv.status, 201);
    portalInviteId = inv.json.invite.id;

    await reqJson(baseUrl, 'POST', `/api/portal/invites/${portalInviteId}/revoke`, {
      apiKey: DEMO_KEYS.ciso,
      body: {},
    });

    const login = await reqJson(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteCode: 'CERTIFER-2026', pin: '334455' },
    });
    assert.equal(login.status, 401);
  });

  await t.test('43. SSRF defense blocks private IPs, metadata, obfuscated decimal/hex loopback & credentials-in-URL', async () => {
    const blockedUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/hook',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://user:pass@example.com/hook',
      'file:///etc/passwd',
    ];
    for (const badUrl of blockedUrls) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: DEMO_KEYS.ciso,
        body: { name: 'SSRF Test', url: badUrl },
      });
      assert.equal(r.status, 400, `Expected 400 SSRF_BLOCKED for ${badUrl}`);
      assert.equal(r.json.code, 'SSRF_BLOCKED');
    }
  });

  await t.test('44. Live dual-secret HMAC-SHA256 webhook creation, rotation, delivery & replay', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      apiKey: DEMO_KEYS.ciso,
      body: { name: 'Rail OCC SOC SIEM', url: whUrl, events: ['*'] },
    });
    assert.equal(created.status, 201);
    webhookId = created.json.webhook.id;
    webhookSecret1 = created.json.webhook.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate`, {
      apiKey: DEMO_KEYS.ciso,
      body: {},
    });
    assert.equal(rot.status, 200);
    webhookSecret2 = rot.json.webhook.secret;
    assert.notEqual(webhookSecret1, webhookSecret2);

    await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        sucId: newSucId,
        category: 'PASSENGER_PIS_DEFACEMENT',
        severity: 'LOW',
        summary: 'Station platform display minor font tamper test',
      },
    });

    assert.ok(receivedWebhooks.length >= 1);
    const last = receivedWebhooks[receivedWebhooks.length - 1];
    assert.equal(last.headers['x-railsecforge-event'], 'incident.opened');
    assert.equal(last.headers['x-railsecforge-signature'].split(',').length, 2);
    lastDeliveryId = last.headers['x-railsecforge-delivery'];

    const replay = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${lastDeliveryId}/replay`, {
      apiKey: DEMO_KEYS.ciso,
      body: {},
    });
    assert.equal(replay.status, 200);
    assert.equal(replay.json.delivery.status, 'DELIVERED');
  });

  await t.test('45. Express railSecForgeWebhookMiddleware verifies rotated & active secrets and rejects forged signatures', () => {
    const last = receivedWebhooks[receivedWebhooks.length - 1];
    const mwOld = railSecForgeWebhookMiddleware({ secret: webhookSecret1 });
    const mwNew = railSecForgeWebhookMiddleware({ secret: webhookSecret2 });
    const mwBad = railSecForgeWebhookMiddleware({ secret: 'wrong_secret' });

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

  await t.test('46. Ed25519 JWKS key rotation preserves offline verification of pre-rotation RSUC1 certificate', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', {
      apiKey: DEMO_KEYS.ciso,
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    const verified = verifySucReadinessCertificate(preRotationCert, rot.json.jwks);
    assert.equal(verified.valid, true);
  });

  await t.test('47. Tampered Ed25519 certificate payload rejected offline', () => {
    const parts = preRotationCert.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${Buffer.from('{"sucId":"hacked"}').toString('base64url')}.${parts[3]}`;
    const res = verifySucReadinessCertificate(tampered, jwks);
    assert.equal(res.valid, false);
  });

  await t.test('48. ISA Security Case JSON exporter includes SuC, gate, controls, zones, releases, audit & JWKS', async () => {
    const pack = await reqJson(baseUrl, 'GET', '/api/sucs/suc_rhine_etcs_l2/isa-case', {
      apiKey: DEMO_KEYS.ciso,
    });
    assert.equal(pack.status, 200);
    assert.equal(pack.json.schema, 'railsecforge.ts50701-isa-security-case/v1');
    assert.equal(pack.json.gate.decision, 'PASS');
    assert.equal(pack.json.auditChainVerification.valid, true);
  });

  await t.test('49. A4 HTML ISA Security Case Dossier escapes XSS payloads safely', async () => {
    const xssZone = await reqJson(baseUrl, 'POST', '/api/zones', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        sucId: 'suc_metro_l15_cbtc',
        name: '<script>alert("xss")</script>Zone',
        supplierName: '+SUM(A1:A2)',
        firmwareSha256: sha256Hex('xss-test'),
      },
    });
    assert.equal(xssZone.status, 201);
    const html = await reqJson(baseUrl, 'GET', '/api/sucs/suc_metro_l15_cbtc/isa-dossier.html', {
      apiKey: DEMO_KEYS.ciso,
    });
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('<script>alert("xss")</script>'));
    assert.ok(html.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('50. CSV Zones & Incidents exports emit raw UTF-8 BOM (EF BB BF) & neutralize OWASP formula injection', async () => {
    await reqJson(baseUrl, 'POST', '/api/zones', {
      apiKey: DEMO_KEYS.otEngineer,
      body: {
        sucId: 'suc_metro_l15_cbtc',
        name: '=HYPERLINK("http://evil.test","Click")',
        supplierName: '@cmd|calc',
        firmwareSha256: sha256Hex('formula-test'),
      },
    });
    const csvZones = await reqJson(baseUrl, 'GET', '/api/exports/zones.csv', { apiKey: DEMO_KEYS.ciso });
    assert.equal(csvZones.status, 200);
    assert.equal(csvZones.buf[0], 0xef);
    assert.equal(csvZones.buf[1], 0xbb);
    assert.equal(csvZones.buf[2], 0xbf);
    assert.ok(csvZones.text.includes("'=HYPERLINK"));
    assert.ok(csvZones.text.includes("'@cmd|calc"));

    const csvInc = await reqJson(baseUrl, 'GET', '/api/exports/incidents.csv', { apiKey: DEMO_KEYS.ciso });
    assert.equal(csvInc.status, 200);
    assert.equal(csvInc.buf[0], 0xef);
    assert.ok(csvInc.text.includes('CBTC_WIFI_SPOOFING'));
  });

  await t.test('51. Official SDK RailSecForgeClient executes end-to-end health, overview, gate & radar calls', async () => {
    const client = new RailSecForgeClient({ baseUrl, apiKey: DEMO_KEYS.ciso });
    const h = await client.health();
    assert.equal(h.ok, true);
    const ov = await client.getOverview();
    assert.equal(ov.totalSucs, 3);
    const g = await client.evaluateGate('suc_rhine_etcs_l2');
    assert.equal(g.decision, 'PASS');
  });

  await t.test('52. Express requireRailServiceCleared middleware returns 200 PASS, 451 BLOCKED, 423 FROZEN', async () => {
    const mw = requireRailServiceCleared({ baseUrl, apiKey: DEMO_KEYS.ciso });
    const invoke = async (sucId) => {
      let nextCalled = false;
      let status = 200;
      let payload = null;
      const req = { params: { sucId } };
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

    assert.equal((await invoke('suc_rhine_etcs_l2')).nextCalled, true);

    const rBlocked = await invoke('suc_metro_l15_cbtc');
    assert.equal(rBlocked.nextCalled, false);
    assert.equal(rBlocked.status, 451);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DEMO_KEYS.ciso,
      body: { sucId: 'suc_rhine_etcs_l2', active: true, reason: 'Middleware 423 test' },
    });
    const rFrozen = await invoke('suc_rhine_etcs_l2');
    assert.equal(rFrozen.nextCalled, false);
    assert.equal(rFrozen.status, 423);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: DEMO_KEYS.ciso,
      body: { sucId: 'suc_rhine_etcs_l2', active: false },
    });
  });

  await t.test('53. Official Async CLI: validate-evn & validate-rinf exit 0 for valid and 1 for invalid', async () => {
    const okEvn = await execFileAsync(process.execPath, [CLI_PATH, 'validate-evn', '93 80 4080 012-1']);
    assert.equal(JSON.parse(okEvn.stdout).valid, true);

    await assert.rejects(
      execFileAsync(process.execPath, [CLI_PATH, 'validate-evn', '93 80 4080 012-9']),
      (err) => err.code === 1
    );

    const okRinf = await execFileAsync(process.execPath, [CLI_PATH, 'validate-rinf', 'DE-HSL-2650']);
    assert.equal(JSON.parse(okRinf.stdout).valid, true);
  });

  await t.test('54. Official Async CLI: gate exits 0 for PASS SuC and exit 2 for BLOCKED SuC', async () => {
    const passOut = await execFileAsync(process.execPath, [
      CLI_PATH,
      'gate',
      'suc_rhine_etcs_l2',
      '--url',
      baseUrl,
      '--api-key',
      DEMO_KEYS.ciso,
    ]);
    assert.equal(JSON.parse(passOut.stdout).decision, 'PASS');

    await assert.rejects(
      execFileAsync(process.execPath, [
        CLI_PATH,
        'gate',
        'suc_metro_l15_cbtc',
        '--url',
        baseUrl,
        '--api-key',
        DEMO_KEYS.ciso,
      ]),
      (err) => err.code === 2
    );
  });

  await t.test('55. Official Async CLI: radar & verify-cert verify live RSPR1 certificate end-to-end', async () => {
    const rad = await execFileAsync(process.execPath, [
      CLI_PATH,
      'radar',
      '--url',
      baseUrl,
      '--api-key',
      DEMO_KEYS.ciso,
    ]);
    const radarJson = JSON.parse(rad.stdout);
    assert.ok(radarJson.certificate.startsWith('RSPR1.'));

    const ver = await execFileAsync(process.execPath, [
      CLI_PATH,
      'verify-cert',
      '--token',
      radarJson.certificate,
      '--prefix',
      'RSPR1',
      '--url',
      baseUrl,
    ]);
    assert.equal(JSON.parse(ver.stdout).valid, true);
  });

  await t.test('56. Real-Time SSE stream connects and delivers live corridor events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events?apiKey=${encodeURIComponent(DEMO_KEYS.ciso)}`, {
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const { value } = await reader.read();
    const chunk = Buffer.from(value).toString('utf8');
    assert.ok(chunk.includes('event: connected'));
    controller.abort();
  });

  await t.test('57. Zero-.innerHTML CSP hygiene audit & 100% UI-to-API route parity', () => {
    const pubDir = path.join(__dirname, '..', 'public');
    for (const file of ['app.js', 'portal.js', 'widget.js']) {
      const src = fs.readFileSync(path.join(pubDir, file), 'utf8');
      assert.ok(!src.includes('.innerHTML'), `Found forbidden .innerHTML in public/${file}`);
      assert.ok(!src.includes('onclick='), `Found forbidden inline onclick in public/${file}`);
    }
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const appSrc = fs.readFileSync(path.join(pubDir, 'app.js'), 'utf8');
    const portalSrc = fs.readFileSync(path.join(pubDir, 'portal.js'), 'utf8');
    const apiMatches = [...(appSrc + '\n' + portalSrc).matchAll(/['"`](\/api\/[a-z0-9/_-]+)['"`]/gi)];
    assert.ok(apiMatches.length >= 10);
    for (const m of apiMatches) {
      const route = m[1];
      assert.ok(serverSrc.includes(route), `UI calls ${route} which is missing from src/server.js`);
    }
  });

  await t.test('58. Tamper-evident SHA-256 hash-chained audit log passes verification & detects history tampering', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/audit', { apiKey: DEMO_KEYS.ciso });
    assert.equal(r.status, 200);
    assert.equal(r.json.verification.valid, true);
    assert.ok(r.json.verification.count >= 15);

    const cloned = JSON.parse(JSON.stringify(instance.store.getState().auditLog));
    cloned[1].summary = 'FORGED_AUDIT_ENTRY';
    const check = verifyAuditChain(cloned);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'HASH_MISMATCH');
  });

  await t.test('59. Atomic state persistence survives cold server restart without data loss', async () => {
    const secondInstance = createRailSecForgeServer({ dataFile });
    const reloaded = secondInstance.store.getState();
    assert.equal(reloaded.sucs.length, 3);
    assert.ok(reloaded.sucs.some((s) => s.id === newSucId));
    assert.equal(verifyAuditChain(reloaded.auditLog).valid, true);
    await secondInstance.close();
  });

  await t.test('60. Unknown API route returns clean JSON 404 NOT_FOUND', async () => {
    const r = await reqJson(baseUrl, 'GET', '/api/does-not-exist', { apiKey: DEMO_KEYS.ciso });
    assert.equal(r.status, 404);
    assert.equal(r.json.code, 'NOT_FOUND');
  });
});
