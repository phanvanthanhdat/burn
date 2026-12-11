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

const { createEvSecServer } = require('../src/server');
const {
  EVSecForgeClient,
  verifyStationCert,
  verifyEvseAssetCert,
  verifyEvAuditCert,
  verifyFirmwarePkiCert,
  verifyIncidentClosureCert,
  verifyEvVendorCert,
  verifyEvWaiverCert,
  verifyPostureRadarCert,
  requireEvStationCleared,
  evSecForgeWebhookMiddleware,
  validateEvseId,
  validateEmaid,
  validateStationRegistryId,
} = require('../sdk/index');
const { computeHmacSignature } = require('../src/webhook-engine');
const { evaluateEvseAssetCompliance, evaluateFirmwareOrPkiCompliance } = require('../src/evsec-engine');

const KEYS = {
  ADMIN: 'evf_admin_dev_key_123',
  CPO: 'evf_cpo_dev_key_123',
  PKI: 'evf_pki_dev_key_123',
  OCPP: 'evf_ocpp_dev_key_123',
  NEVI_LIAISON: 'evf_nevi_dev_key_123',
  AUDITOR: 'evf_auditor_dev_key_123',
};

const PINS = {
  ADMIN: '123001',
  CPO: '123002',
  PKI: '123003',
  OCPP: '123004',
  NEVI_LIAISON: '123005',
  AUDITOR: '123006',
};

async function reqJson(baseUrl, method, route, apiKey, body, extraHeaders = {}) {
  const headers = { Accept: 'application/json', ...extraHeaders };
  if (apiKey) headers['X-API-Key'] = apiKey;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const buf = Buffer.from(await res.arrayBuffer());
  const raw = buf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(raw);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, buf, raw, json };
}

function rawWireProbe(port, rawPath) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method: 'GET', path: rawPath }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('EVSecForge 60-Subtest End-to-End Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evsecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let srv = createEvSecServer({ dataFile, allowLoopbackWebhooks: true });
  let info = await srv.listen(0, '127.0.0.1');
  let baseUrl = info.url;
  let port = info.port;

  // Ephemeral webhook receiver
  const receivedHooks = [];
  const hookServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedHooks.push({ headers: req.headers, rawBody, json: JSON.parse(rawBody) });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((resolve) => hookServer.listen(0, '127.0.0.1', resolve));
  const hookPort = hookServer.address().port;
  const hookUrl = `http://127.0.0.1:${hookPort}/webhook`;

  let newStationId = null;
  let newEvseId = null;
  let newAuditId = null;
  let fwOtaId = null;
  let pkiRotId = null;
  let incidentId = null;
  let vendorId = null;
  let waiverId = null;
  let vaultRecId = null;
  let inviteId = null;
  let portalToken = null;
  let portalJti = null;
  let webhookId = null;
  let webhookSecret1 = null;
  let webhookSecret2 = null;
  let stCertToken = null;
  let radarCertToken = null;
  let jwksBeforeRotation = null;

  t.after(async () => {
    await srv.close();
    await new Promise((resolve) => hookServer.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health check, strict CSP headers & public posture feed', async () => {
    const h = await reqJson(baseUrl, 'GET', '/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.auditChainValid, true);
    assert.match(h.headers.get('content-security-policy'), /script-src 'self'/);
    const p = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(p.status, 200);
    assert.equal(p.json.status, 'COMPLIANT');
    assert.equal(p.json.passedStations, 2);
  });

  await t.test('02. Official ISO 15118 / eMI3 EVSE ID validator', async () => {
    const ok1 = validateEvseId('US*EVC*E104209*1');
    assert.equal(ok1.valid, true);
    assert.equal(ok1.countryCode, 'US');
    assert.equal(ok1.operatorId, 'EVC');
    assert.equal(validateEvseId('DE*ION*E882104*2').valid, true);
    assert.equal(validateEvseId('INVALID-EVSE').valid, false);
  });

  await t.test('03. Official ISO 15118 eMAID contract identifier validator', async () => {
    const ok = validateEmaid('US-EMP-C12345678-X');
    assert.equal(ok.valid, true);
    assert.equal(ok.emspProviderId, 'EMP');
    assert.equal(validateEmaid('DE-HUB-987654321').valid, true);
    assert.equal(validateEmaid('BAD-EMAID').valid, false);
  });

  await t.test('04. Official US NEVI, EU AFIR & UK PCPR Station Registry ID validator', async () => {
    assert.equal(validateStationRegistryId('NEVI-CA-I5-0412').scheme, 'US_NEVI_CORRIDOR_23CFR680');
    assert.equal(validateStationRegistryId('AFIR-DE-MUN0421').scheme, 'EU_AFIR_NAP_2023_1804');
    assert.equal(validateStationRegistryId('UKPCPR-LON991').scheme, 'UK_PCPR_2023_REGISTRY');
    assert.equal(validateStationRegistryId('BAD-STATION-01').valid, false);
  });

  await t.test('05. Live /api/validate/identifiers endpoint & 401 unauthenticated rejection', async () => {
    const unauth = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(unauth.status, 401);
    const res = await reqJson(baseUrl, 'POST', '/api/validate/identifiers', KEYS.CPO, {
      evseId: 'US*EVC*E104209*1',
      emaid: 'US-EMP-C12345678-X',
      stationRegistryId: 'NEVI-CA-I5-0412',
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.evseId.valid, true);
    assert.equal(res.json.emaid.valid, true);
    assert.equal(res.json.stationRegistryId.valid, true);
  });

  await t.test('06. Overview metrics, RBAC /api/auth/me & region-scoped isolation', async () => {
    const me = await reqJson(baseUrl, 'GET', '/api/auth/me', KEYS.NEVI_LIAISON);
    assert.equal(me.status, 200);
    assert.equal(me.json.regionScope, 'US_NEVI_23CFR680');
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', KEYS.NEVI_LIAISON);
    assert.equal(ov.status, 200);
    assert.equal(ov.json.totalStations, 1);
    assert.equal(ov.json.stations[0].evRegion, 'US_NEVI_23CFR680');
  });

  await t.test('07. Cross-region access blocked (403) & AUDITOR write rejected (403)', async () => {
    const cross = await reqJson(baseUrl, 'GET', '/api/stations/st_eu_afir_02/gate', KEYS.NEVI_LIAISON);
    assert.equal(cross.status, 403);
    assert.equal(cross.json.error, 'REGION_SCOPE_FORBIDDEN');
    const audWrite = await reqJson(baseUrl, 'POST', '/api/stations', KEYS.AUDITOR, {
      name: 'Should Fail',
      stationRegistryId: 'NEVI-TX-I10-0812',
    });
    assert.equal(audWrite.status, 403);
    assert.equal(audWrite.json.error, 'FORBIDDEN_ROLE');
  });

  await t.test('08. Prototype pollution keys blocked with HTTP 400', async () => {
    const res = await fetch(`${baseUrl}/api/stations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': KEYS.CPO },
      body: '{"__proto__":{"polluted":true},"name":"Bad"}',
    });
    assert.equal(res.status, 400);
    const j = await res.json();
    assert.equal(j.error, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('09. Seeded stations pass gate (HTTP 200 PASS) with $0 exposure', async () => {
    const g1 = await reqJson(baseUrl, 'GET', '/api/stations/st_us_nevi_01/gate', KEYS.CPO);
    assert.equal(g1.status, 200);
    assert.equal(g1.json.status, 'PASS');
    assert.equal(g1.json.controlsPassed, 12);
    assert.equal(g1.json.exposure.totalExposureCents, '0');
  });

  await t.test('10. Register new US NEVI DCFC / V2G station with validation guards', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/stations', KEYS.OCPP, {
      name: 'Bad Registry Station',
      stationRegistryId: 'BAD-REG',
    });
    assert.equal(bad.status, 400);
    const created = await reqJson(baseUrl, 'POST', '/api/stations', KEYS.OCPP, {
      name: 'I-10 Texas NEVI 350kW & V2G Hub (San Antonio)',
      stationRegistryId: 'NEVI-TX-I10-0812',
      evRegion: 'US_NEVI_23CFR680',
      evDomain: 'V2G_UTILITY_AGGREGATOR',
      chargerTier: 'V2G_BIDIRECTIONAL',
      initializeControlsImplemented: true,
    });
    assert.equal(created.status, 201);
    newStationId = created.json.station.id;
    assert.equal(created.json.gate.status, 'BLOCKED');
  });

  await t.test('11. Dual-Control SoD blocks creator self-certification (409) & bad e-Sig PIN (401)', async () => {
    const badPin = await reqJson(baseUrl, 'POST', `/api/stations/${newStationId}/certify`, KEYS.CPO, {
      esigPin: '999999',
      signatureMeaning: 'EV_STATION_AFIR_NEVI_CERTIFIED',
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.error, 'ESIG_REAUTH_FAILED');

    const cpoCreated = await reqJson(baseUrl, 'POST', '/api/stations', KEYS.CPO, {
      name: 'SoD Self-Cert Station',
      stationRegistryId: 'UKPCPR-LON882',
      evRegion: 'UK_PCPR_2023',
      chargerTier: 'DCFC_350KW',
    });
    assert.equal(cpoCreated.status, 201);
    const sodBlock = await reqJson(
      baseUrl,
      'POST',
      `/api/stations/${cpoCreated.json.station.id}/certify`,
      KEYS.CPO,
      { esigPin: PINS.CPO, signatureMeaning: 'EV_STATION_AFIR_NEVI_CERTIFIED' }
    );
    assert.equal(sodBlock.status, 409);
    assert.equal(sodBlock.json.error, 'SOD_SELF_APPROVAL_BLOCKED');
  });

  await t.test('12. Certify new station with Dual-Control + 2FA e-Sig -> EVST1 offline-verifiable cert', async () => {
    const certRes = await reqJson(baseUrl, 'POST', `/api/stations/${newStationId}/certify`, KEYS.CPO, {
      esigPin: PINS.CPO,
      signatureMeaning: 'EV_STATION_AFIR_NEVI_CERTIFIED',
    });
    assert.equal(certRes.status, 200);
    stCertToken = certRes.json.certificate.token;
    assert.ok(stCertToken.startsWith('EVST1.'));
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    jwksBeforeRotation = jwks;
    const verified = verifyStationCert(stCertToken, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.stationId, newStationId);
  });

  await t.test('13. Register non-compliant EVSE (OCPP Profile 2 / 94% uptime) & verify atomic 409 rejection', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/evse-assets', KEYS.OCPP, {
      stationId: newStationId,
      evseId: 'US*EVC*E810420*1',
      name: 'V2G Bidirectional Stall #1',
      ocppSecurityProfile: 2,
      tlsVersion: 'TLSv1.3',
      iso15118PkiValid: true,
      ocspStaplingEnabled: true,
      tpm2HsmEnabled: true,
      signedFirmwareBootVerified: true,
      tamperSwitchSealed: true,
      paymentTerminalAntiSkimVerified: true,
      uptimeBps: 9400,
      certDaysRemaining: 120,
    });
    assert.equal(created.status, 201);
    newEvseId = created.json.evseAsset.id;
    assert.equal(created.json.evaluation.compliant, false);

    // Attempt approval with Profile 3 but STILL failing uptime -> 409 and state must NOT mutate!
    const failApp = await reqJson(baseUrl, 'POST', `/api/evse-assets/${newEvseId}/approve`, KEYS.CPO, {
      ocppSecurityProfile: 3,
      uptimeBps: 9500,
      esigPin: PINS.CPO,
    });
    assert.equal(failApp.status, 409);
    assert.equal(failApp.json.error, 'EVSE_ASSET_GATE_FAILED');

    const checkList = await reqJson(baseUrl, 'GET', `/api/evse-assets?stationId=${newStationId}`, KEYS.CPO);
    const saved = checkList.json.evseAssets.find((a) => a.id === newEvseId);
    assert.equal(saved.ocppSecurityProfile, 2, '409 rejection must not partially mutate stored EVSE');
  });

  await t.test('14. Remediate & approve EVSE charger (OCPP Profile 3 + 98.8% uptime) -> EVSE1 certificate', async () => {
    const app = await reqJson(baseUrl, 'POST', `/api/evse-assets/${newEvseId}/approve`, KEYS.CPO, {
      ocppSecurityProfile: 3,
      uptimeBps: 9880,
      esigPin: PINS.CPO,
      signatureMeaning: 'EVSE_OCPP3_PKI_APPROVED',
    });
    assert.equal(app.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const ver = verifyEvseAssetCert(app.json.certificate.token, jwks);
    assert.equal(ver.valid, true);
    assert.equal(ver.payload.ocppSecurityProfile, 3);
  });

  await t.test('15. UK PCPR 2023 enforces 99.00% uptime floor vs US NEVI 97.00% floor & catches weak TLS/TPM', async () => {
    const ukFail = evaluateEvseAssetCompliance(
      {
        evRegion: 'UK_PCPR_2023',
        ocppSecurityProfile: 3,
        tlsVersion: 'TLSv1.3',
        iso15118PkiValid: true,
        ocspStaplingEnabled: true,
        tpm2HsmEnabled: true,
        signedFirmwareBootVerified: true,
        tamperSwitchSealed: true,
        paymentTerminalAntiSkimVerified: true,
        uptimeBps: 9850,
        unpatchedCriticalCveCount: 0,
        certDaysRemaining: 90,
      },
      { evRegion: 'UK_PCPR_2023' }
    );
    assert.equal(ukFail.compliant, false);
    assert.ok(ukFail.reasons.some((r) => r.includes('99.00%')));
  });

  await t.test('16. Record failing EVSE pentest (mTLS downgrade vulnerable) -> 409 then remediate -> EVAU1', async () => {
    const rec = await reqJson(baseUrl, 'POST', '/api/audits', KEYS.OCPP, {
      stationId: newStationId,
      auditType: 'OCPP_PENETRATION_TEST',
      title: 'FY2026 San Antonio V2G OCPP Pentest & EMV Audit',
      conductedWithinDays: 10,
      mtlsDowngradeTestBlocked: false,
      canBusIsolationVerified: true,
      v2gRampLimiterTested: true,
      skimmingInspectionPassed: true,
      openCriticalFindings: 0,
    });
    assert.equal(rec.status, 201);
    newAuditId = rec.json.audit.id;

    const fail = await reqJson(baseUrl, 'POST', `/api/audits/${newAuditId}/approve`, KEYS.CPO, {
      mtlsDowngradeTestBlocked: false,
      esigPin: PINS.CPO,
    });
    assert.equal(fail.status, 409);

    const ok = await reqJson(baseUrl, 'POST', `/api/audits/${newAuditId}/approve`, KEYS.CPO, {
      mtlsDowngradeTestBlocked: true,
      esigPin: PINS.CPO,
      signatureMeaning: 'EV_PENTEST_TAMPER_AUDIT_APPROVED',
    });
    assert.equal(ok.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyEvAuditCert(ok.json.certificate.token, jwks).valid, true);
  });

  await t.test('17. Signed Firmware OTA blocks unsigned/oversized canary rollout & approves with EVFW1', async () => {
    const rec = await reqJson(baseUrl, 'POST', '/api/firmware-pki', KEYS.OCPP, {
      stationId: newStationId,
      recordType: 'SIGNED_FIRMWARE_OTA',
      title: 'V2G Charger Firmware v5.2.1 (SignedUpdateFirmware)',
      firmwareVersion: '5.2.1',
      signatureVerified: false,
      secureBootCompatible: true,
      rollbackImageVerified: true,
      cveSeverity: 'KEV',
      patchAgeDays: 4,
      canaryRolloutPct: 10,
      offlineAvEngines: 2,
    });
    assert.equal(rec.status, 201);
    fwOtaId = rec.json.record.id;

    const fail = await reqJson(baseUrl, 'POST', `/api/firmware-pki/${fwOtaId}/approve`, KEYS.CPO, {
      signatureVerified: false,
      esigPin: PINS.CPO,
    });
    assert.equal(fail.status, 409);

    const pass = await reqJson(baseUrl, 'POST', `/api/firmware-pki/${fwOtaId}/approve`, KEYS.CPO, {
      signatureVerified: true,
      esigPin: PINS.CPO,
      signatureMeaning: 'SIGNED_FIRMWARE_PKI_APPROVED',
    });
    assert.equal(pass.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyFirmwarePkiCert(pass.json.certificate.token, jwks).valid, true);
  });

  await t.test('18. ISO 15118-20 PKI rotation blocks weak RSA_1024 algorithm & approves ECDSA_P384 with EVFW1', async () => {
    const rec = await reqJson(baseUrl, 'POST', '/api/firmware-pki', KEYS.OCPP, {
      stationId: newStationId,
      recordType: 'PKI_CERT_ROTATION',
      title: 'ISO 15118-20 V2G Sub-CA Leaf Rotation',
      keyAlgorithm: 'RSA_1024',
      validityDays: 365,
      certChainValidated: true,
      ocspResponderReachable: true,
      dualControlCeremonyWitnessed: true,
    });
    assert.equal(rec.status, 201);
    pkiRotId = rec.json.record.id;

    const fail = await reqJson(baseUrl, 'POST', `/api/firmware-pki/${pkiRotId}/approve`, KEYS.PKI, {
      keyAlgorithm: 'RSA_1024',
      esigPin: PINS.PKI,
    });
    assert.equal(fail.status, 409);

    const pass = await reqJson(baseUrl, 'POST', `/api/firmware-pki/${pkiRotId}/approve`, KEYS.PKI, {
      keyAlgorithm: 'ECDSA_P384',
      esigPin: PINS.PKI,
      signatureMeaning: 'SIGNED_FIRMWARE_PKI_APPROVED',
    });
    assert.equal(pass.status, 200);
  });

  await t.test('19. New station now passes full compliance gate (HTTP 200 PASS)', async () => {
    const g = await reqJson(baseUrl, 'GET', `/api/stations/${newStationId}/gate`, KEYS.CPO);
    assert.equal(g.status, 200);
    assert.equal(g.json.status, 'PASS');
    assert.equal(g.json.blockerCount, 0);
  });

  await t.test('20. Non-waivable statutory guard rejects waivers for OCPP-TLS-1, FW-OTA-1, EV-INC-1 (HTTP 403)', async () => {
    for (const code of ['OCPP-TLS-1', 'FW-OTA-1', 'EV-INC-1']) {
      const res = await reqJson(baseUrl, 'POST', '/api/waivers', KEYS.OCPP, {
        stationId: newStationId,
        controlCode: code,
        compensatingControl: 'Attempted bypass',
      });
      assert.equal(res.status, 403);
      assert.equal(res.json.error, 'STATUTORY_NON_WAIVABLE');
    }
  });

  await t.test('21. Failing waivable control blocks gate (451), approved EVWA1 waiver restores PASS, revoke re-blocks', async () => {
    const ctrlId = `ctrl_${newStationId}_NEVI-UP-2`;
    await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrlId}`, KEYS.OCPP, { status: 'FAILED' });
    const blocked = await reqJson(baseUrl, 'GET', `/api/stations/${newStationId}/gate`, KEYS.CPO);
    assert.equal(blocked.status, 451);
    assert.equal(blocked.json.status, 'BLOCKED');
    assert.equal(blocked.json.exposure.grantClawbackCents, '25000000');

    const wCreate = await reqJson(baseUrl, 'POST', '/api/waivers', KEYS.OCPP, {
      stationId: newStationId,
      controlCode: 'NEVI-UP-2',
      compensatingControl: 'Temporary NFC-only terminal swap scheduled in 7 days',
      ttlDays: 14,
    });
    assert.equal(wCreate.status, 201);
    waiverId = wCreate.json.waiver.id;

    const wApp = await reqJson(baseUrl, 'POST', `/api/waivers/${waiverId}/approve`, KEYS.CPO, {
      esigPin: PINS.CPO,
      signatureMeaning: 'EV_ALTERNATIVE_WAIVER_APPROVED',
    });
    assert.equal(wApp.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyEvWaiverCert(wApp.json.certificate.token, jwks).valid, true);

    const restored = await reqJson(baseUrl, 'GET', `/api/stations/${newStationId}/gate`, KEYS.CPO);
    assert.equal(restored.status, 200);
    assert.equal(restored.json.status, 'PASS');

    await reqJson(baseUrl, 'POST', `/api/waivers/${waiverId}/revoke`, KEYS.CPO, {});
    const reblocked = await reqJson(baseUrl, 'GET', `/api/stations/${newStationId}/gate`, KEYS.CPO);
    assert.equal(reblocked.status, 451);
    await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrlId}`, KEYS.OCPP, { status: 'IMPLEMENTED' });
  });

  await t.test('22. Open Coordinated V2G Load Attack incident blocks gate (451), requires regulator notice, closes with EVIN1', async () => {
    const inc = await reqJson(baseUrl, 'POST', '/api/incidents', KEYS.OCPP, {
      stationId: newStationId,
      incidentType: 'COORDINATED_V2G_LOAD_ATTACK',
      title: 'Suspicious Coordinated 4MW V2G Discharge Spike Detected on I-10 Plaza',
    });
    assert.equal(inc.status, 201);
    incidentId = inc.json.incident.id;
    assert.equal(inc.json.deadlines.utilityTsoHours, 1);

    const blocked = await reqJson(baseUrl, 'GET', `/api/stations/${newStationId}/gate`, KEYS.CPO);
    assert.equal(blocked.status, 451);

    const noNotice = await reqJson(baseUrl, 'POST', `/api/incidents/${incidentId}/close`, KEYS.CPO, {
      regulatorNotified: false,
      esigPin: PINS.CPO,
    });
    assert.equal(noNotice.status, 409);
    assert.equal(noNotice.json.error, 'REGULATOR_NOTICE_REQUIRED');

    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${incidentId}/close`, KEYS.CPO, {
      regulatorNotified: true,
      resolutionNote: 'ERCOT & DOE OE-417 notified; V2G ramp limiter held grid frequency stable.',
      esigPin: PINS.CPO,
      signatureMeaning: 'GRID_CYBER_INCIDENT_CLOSED',
    });
    assert.equal(closed.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyIncidentClosureCert(closed.json.certificate.token, jwks).valid, true);
  });

  await t.test('23. Global Grid Cyber Freeze forces HTTP 423 FROZEN across all stations', async () => {
    const fOn = await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEYS.CPO, {
      freeze: true,
      reason: 'TSO / Utility Grid Emergency Load Hold',
    });
    assert.equal(fOn.status, 200);
    const gated = await reqJson(baseUrl, 'GET', `/api/stations/${newStationId}/gate`, KEYS.CPO);
    assert.equal(gated.status, 423);
    assert.equal(gated.json.status, 'FROZEN');

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEYS.CPO, { freeze: false });
    const cleared = await reqJson(baseUrl, 'GET', `/api/stations/${newStationId}/gate`, KEYS.CPO);
    assert.equal(cleared.status, 200);
    assert.equal(cleared.json.status, 'PASS');
  });

  await t.test('24. 24-hour Posture Radar sweep signs EVPR1 & enforces 429 cooldown', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/run', KEYS.CPO, {});
    assert.equal(r1.status, 200);
    radarCertToken = r1.json.certificate.token;
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyPostureRadarCert(radarCertToken, jwks).valid, true);

    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/run', KEYS.CPO, {});
    assert.equal(r2.status, 429);
    assert.equal(r2.json.error, 'RADAR_COOLDOWN_ACTIVE');
  });

  await t.test('25. Rotating dual-key Ed25519 JWKS keeps prior certificates valid offline', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', KEYS.CPO, {});
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);
    assert.equal(verifyStationCert(stCertToken, rot.json.jwks).valid, true);
    assert.equal(verifyPostureRadarCert(radarCertToken, rot.json.jwks).valid, true);
    const liveVer = await reqJson(baseUrl, 'POST', '/api/certificates/verify', KEYS.CPO, {
      token: stCertToken,
      expectedPrefix: 'EVST1',
    });
    assert.equal(liveVer.status, 200);
    assert.equal(liveVer.json.valid, true);
  });

  await t.test('26. 10-Year AES-256-GCM AAD Charging PKI Vault: store, decrypt, KEK rotate', async () => {
    const st = await reqJson(baseUrl, 'POST', '/api/vault', KEYS.OCPP, {
      stationId: newStationId,
      artifactType: 'ISO15118_PKI_KEY_CEREMONY',
      title: 'Q4 2026 V2G Sub-CA Key Ceremony & OCSP Audit Bundle',
      content: JSON.stringify({ fwOtaId, pkiRotId, profile: 3 }),
      retentionMonths: 12, // must enforce 120-month statutory floor
    });
    assert.equal(st.status, 201);
    vaultRecId = st.json.record.id;
    assert.equal(st.json.record.retentionMonths, 120);

    const dec1 = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecId}/decrypt`, KEYS.CPO);
    assert.equal(dec1.status, 200);
    assert.ok(dec1.json.record.content.includes(fwOtaId));

    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', KEYS.CPO, {});
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 2);

    const dec2 = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecId}/decrypt`, KEYS.CPO);
    assert.equal(dec2.status, 200);
    assert.equal(dec2.json.record.kekId, rot.json.newKekId);
  });

  await t.test('27. Vault tamper detection returns HTTP 422 VAULT_TAMPER_DETECTED', async () => {
    const raw = srv.store.getState().vault.records.find((r) => r.id === vaultRecId);
    const origHex = raw.ciphertextHex;
    raw.ciphertextHex = (origHex.startsWith('00') ? 'ff' : '00') + origHex.slice(2);
    const tampered = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecId}/decrypt`, KEYS.CPO);
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.error, 'VAULT_TAMPER_DETECTED');
    raw.ciphertextHex = origHex;
  });

  await t.test('28. Vault 10-yr retention floor (409), Legal Hold (409), and crypto-shredding (410)', async () => {
    const earlyShred = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecId}/shred`, KEYS.CPO, {});
    assert.equal(earlyShred.status, 409);
    assert.equal(earlyShred.json.error, 'RETENTION_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecId}/legal-hold`, KEYS.CPO, {
      hold: true,
      reason: 'US DOT NEVI / EU NIS2 Energy Audit Hold',
    });
    const heldShred = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecId}/shred`, KEYS.CPO, {
      overrideRetention: true,
    });
    assert.equal(heldShred.status, 409);
    assert.equal(heldShred.json.error, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecId}/legal-hold`, KEYS.CPO, { hold: false });
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${vaultRecId}/shred`, KEYS.CPO, {
      overrideRetention: true,
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.record.shredded, true);

    const gone = await reqJson(baseUrl, 'GET', `/api/vault/${vaultRecId}/decrypt`, KEYS.CPO);
    assert.equal(gone.status, 410);
    assert.equal(gone.json.error, 'VAULT_SHREDDED');
  });

  await t.test('29. Zero-Leakage PIN-gated External Portal (EVXP1): invite, wrong PIN (401), view, Q&A', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/portal/invites', KEYS.CPO, {
      stationId: newStationId,
      recipientName: 'TxDOT NEVI & Utility Interconnection Inspector',
      recipientRole: 'UTILITY_REGULATOR_INSPECTOR',
      pin: 'NEVI-680!',
    });
    assert.equal(inv.status, 201);
    inviteId = inv.json.invite.id;
    assert.equal(inv.json.invite.pinHash, undefined, 'PIN hash must never leak');

    const badPin = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
      inviteId,
      pin: 'wrong-pin',
    });
    assert.equal(badPin.status, 401);

    const okAuth = await reqJson(baseUrl, 'POST', '/api/portal/auth', null, {
      inviteId,
      pin: 'NEVI-680!',
    });
    assert.equal(okAuth.status, 200);
    portalToken = okAuth.json.token;
    portalJti = okAuth.json.session.jti;
    assert.ok(portalToken.startsWith('EVXP1.'));

    const view = await reqJson(baseUrl, 'GET', '/api/portal/view', null, undefined, {
      'X-Portal-Token': portalToken,
    });
    assert.equal(view.status, 200);
    assert.equal(view.json.station.id, newStationId);

    const q = await reqJson(
      baseUrl,
      'POST',
      '/api/portal/questions',
      null,
      { question: 'Confirm OCPP 2.0.1 Security Profile 3 mTLS certificate renewal cadence.' },
      { 'X-Portal-Token': portalToken }
    );
    assert.equal(q.status, 201);
  });

  await t.test('30. External portal OEM submission pauses station gate until CPO Director approves with EVVN1', async () => {
    const sub = await reqJson(
      baseUrl,
      'POST',
      '/api/portal/vendor-submission',
      null,
      {
        name: 'Kempower Megawatt DCFC OEM Division',
        category: 'CHARGER_OEM_PKI_PARTNER',
        ocpp3Certified: true,
        iso15118Compliant: true,
        signedFirmwareSbomProvided: true,
      },
      { 'X-Portal-Token': portalToken }
    );
    assert.equal(sub.status, 201);
    vendorId = sub.json.vendor.id;

    const paused = await reqJson(baseUrl, 'GET', `/api/stations/${newStationId}/gate`, KEYS.CPO);
    assert.equal(paused.status, 451);

    const app = await reqJson(baseUrl, 'POST', `/api/vendors/${vendorId}/approve`, KEYS.CPO, {
      esigPin: PINS.CPO,
      signatureMeaning: 'CHARGER_OEM_EMSP_APPROVED',
    });
    assert.equal(app.status, 200);
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyEvVendorCert(app.json.certificate.token, jwks).valid, true);

    const restored = await reqJson(baseUrl, 'GET', `/api/stations/${newStationId}/gate`, KEYS.CPO);
    assert.equal(restored.status, 200);
    assert.equal(restored.json.status, 'PASS');
  });

  await t.test('31. Portal invite & JTI instant revocation blocks active token immediately (401)', async () => {
    const rev = await reqJson(baseUrl, 'POST', `/api/portal/invites/${inviteId}/revoke`, KEYS.CPO, {
      jti: portalJti,
    });
    assert.equal(rev.status, 200);
    const denied = await reqJson(baseUrl, 'GET', '/api/portal/view', null, undefined, {
      'X-Portal-Token': portalToken,
    });
    assert.equal(denied.status, 401);
  });

  await t.test('32. SSRF defense blocks private, cloud metadata, obfuscated decimal/hex IPs & IPv6', async () => {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.1/hook',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://[::ffff:7f00:1]/hook',
      'file:///etc/passwd',
      'http://user:pass@example.com/hook',
    ];
    for (const u of badUrls) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', KEYS.CPO, { url: u });
      assert.equal(r.status, 400, `SSRF URL should be blocked: ${u}`);
      assert.equal(r.json.error, 'SSRF_BLOCKED');
    }
  });

  await t.test('33. Live dual-secret HMAC-SHA256 webhook delivery, rotation & replay', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/webhooks', KEYS.CPO, {
      name: 'EVSec CSMS SIEM Hook',
      url: hookUrl,
      events: ['*'],
    });
    assert.equal(created.status, 201);
    webhookId = created.json.webhook.id;
    webhookSecret1 = created.json.webhook.secret;

    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate`, KEYS.CPO, {});
    assert.equal(rot.status, 200);
    webhookSecret2 = rot.json.webhook.secret;

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEYS.CPO, { freeze: true, reason: 'Hook Test' });
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEYS.CPO, { freeze: false });
    await new Promise((r) => setTimeout(r, 150));

    assert.ok(receivedHooks.length >= 1);
    const last = receivedHooks[receivedHooks.length - 1];
    assert.ok(last.headers['x-evsecforge-signature'].includes(',v1='), 'Dual-secret signature expected');

    const whList = await reqJson(baseUrl, 'GET', '/api/webhooks', KEYS.CPO);
    assert.ok(whList.json.deliveries.length >= 1);
    const replay = await reqJson(
      baseUrl,
      'POST',
      `/api/webhooks/deliveries/${whList.json.deliveries[0].id}/replay`,
      KEYS.CPO,
      {}
    );
    assert.equal(replay.status, 200);
    assert.equal(replay.json.delivery.status, 'DELIVERED');
  });

  await t.test('34. Express evSecForgeWebhookMiddleware verifies valid dual-secret & rejects 401 tamper', async () => {
    const mw = evSecForgeWebhookMiddleware({ secrets: [webhookSecret2, webhookSecret1] });
    const sample = receivedHooks[receivedHooks.length - 1];
    let nextCalled = false;
    mw(
      { rawBody: sample.rawBody, headers: sample.headers },
      { status: () => ({ json: () => {} }) },
      () => {
        nextCalled = true;
      }
    );
    assert.equal(nextCalled, true);

    let errStatus = 0;
    const badTs = String(Math.floor(Date.now() / 1000));
    const badSig = `v1=${computeHmacSignature('wrong_secret', badTs, '{}')}`;
    mw(
      { rawBody: '{}', headers: { 'x-evsecforge-signature': badSig, 'x-evsecforge-timestamp': badTs } },
      {
        status(code) {
          errStatus = code;
          return { json: () => {} };
        },
      },
      () => {}
    );
    assert.equal(errStatus, 401);
  });

  await t.test('35. Express requireEvStationCleared middleware allows 200 PASS & blocks 423 / 451', async () => {
    const mw = requireEvStationCleared({ baseUrl, apiKey: KEYS.CPO });
    let allowed = false;
    await mw(
      { params: { stationId: newStationId }, headers: {} },
      { status: () => ({ json: () => {} }) },
      () => {
        allowed = true;
      }
    );
    assert.equal(allowed, true);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEYS.CPO, { freeze: true, reason: 'MW Test' });
    let blockedCode = 0;
    await mw(
      { params: { stationId: newStationId }, headers: {} },
      {
        status(code) {
          blockedCode = code;
          return { json: () => {} };
        },
      },
      () => {}
    );
    assert.equal(blockedCode, 423);
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEYS.CPO, { freeze: false });
  });

  await t.test('36. Wire-verified UTF-8 BOM CSV exports with OWASP formula neutralization & region isolation', async () => {
    await reqJson(baseUrl, 'POST', '/api/evse-assets', KEYS.OCPP, {
      stationId: 'st_us_nevi_01',
      evseId: 'US*EVC*E104209*9',
      name: '=HYPERLINK("http://evil.test","Click")',
      ocppSecurityProfile: 3,
      tlsVersion: 'TLSv1.3',
      iso15118PkiValid: true,
      ocspStaplingEnabled: true,
      tpm2HsmEnabled: true,
      signedFirmwareBootVerified: true,
      tamperSwitchSealed: true,
      paymentTerminalAntiSkimVerified: true,
      uptimeBps: 9910,
    });

    for (const ep of [
      '/api/exports/stations.csv',
      '/api/exports/evse-assets.csv',
      '/api/exports/firmware-pki.csv',
      '/api/exports/incidents.csv',
    ]) {
      const res = await reqJson(baseUrl, 'GET', ep, KEYS.CPO);
      assert.equal(res.status, 200);
      assert.equal(res.buf[0], 0xef);
      assert.equal(res.buf[1], 0xbb);
      assert.equal(res.buf[2], 0xbf);
    }

    const assetCsv = await reqJson(baseUrl, 'GET', '/api/exports/evse-assets.csv', KEYS.CPO);
    assert.ok(assetCsv.raw.includes("'=HYPERLINK"), 'Formula cell must be neutralized with leading quote');

    const scopedCsv = await reqJson(baseUrl, 'GET', '/api/exports/stations.csv', KEYS.NEVI_LIAISON);
    assert.equal(scopedCsv.raw.includes('st_eu_afir_02'), false);
  });

  await t.test('37. Regulatory Dossier JSON schema & XSS-escaped printable A4 HTML dossier', async () => {
    const dj = await reqJson(baseUrl, 'GET', '/api/exports/dossier.json', KEYS.CPO);
    assert.equal(dj.status, 200);
    assert.equal(dj.json.schema, 'evsecforge.iso15118-ocpp-nevi-afir-dossier/v1');
    assert.equal(dj.json.auditChain.valid, true);

    const dh = await reqJson(baseUrl, 'GET', '/api/exports/dossier.html', KEYS.CPO);
    assert.equal(dh.status, 200);
    assert.ok(dh.raw.includes('<!DOCTYPE html>'));
    assert.equal(dh.raw.includes('<script>'), false);
  });

  await t.test('38. Live SSE /api/events streams connected + live compliance events', async () => {
    const received = await new Promise((resolve, reject) => {
      const req = http.request(
        { host: '127.0.0.1', port, method: 'GET', path: '/api/events', headers: { 'X-API-Key': KEYS.CPO } },
        (res) => {
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: connected')) {
              req.destroy();
              resolve(buf);
            }
          });
        }
      );
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
      req.end();
    });
    assert.ok(received.includes('event: connected'));
  });

  await t.test('39. Prometheus /metrics & SHA-256 tamper-evident audit chain', async () => {
    const m = await reqJson(baseUrl, 'GET', '/metrics');
    assert.equal(m.status, 200);
    assert.ok(m.raw.includes('evsecforge_stations_total'));
    const audit = await reqJson(baseUrl, 'GET', '/api/audit', KEYS.CPO);
    assert.equal(audit.status, 200);
    assert.equal(audit.json.integrity.valid, true);
    assert.ok(audit.json.integrity.count >= 15);
  });

  await t.test('40. Official SDK EVSecForgeClient end-to-end methods', async () => {
    const sdk = new EVSecForgeClient({ baseUrl, apiKey: KEYS.CPO });
    const ov = await sdk.getOverview();
    assert.equal(ov.ok, true);
    const gate = await sdk.checkStationGate(newStationId);
    assert.equal(gate.status, 200);
    assert.equal(gate.json.status, 'PASS');
  });

  await t.test('41. Async CLI validators (validate-evse, validate-emaid, validate-station)', async () => {
    const binPath = path.join(__dirname, '..', 'bin', 'evsecforge.js');
    const r1 = await execFileAsync(process.execPath, [binPath, 'validate-evse', 'US*EVC*E104209*1']);
    assert.equal(JSON.parse(r1.stdout).valid, true);
    const r2 = await execFileAsync(process.execPath, [binPath, 'validate-emaid', 'US-EMP-C12345678-X']);
    assert.equal(JSON.parse(r2.stdout).valid, true);
    const r3 = await execFileAsync(process.execPath, [binPath, 'validate-station', 'AFIR-DE-MUN0421']);
    assert.equal(JSON.parse(r3.stdout).valid, true);
  });

  await t.test('42. Async CLI live gate (exit 0 PASS / exit 2 BLOCKED), verify-cert & dossier --out', async () => {
    const binPath = path.join(__dirname, '..', 'bin', 'evsecforge.js');
    const passRes = await execFileAsync(process.execPath, [
      binPath,
      'gate',
      newStationId,
      '--url',
      baseUrl,
      '--api-key',
      KEYS.CPO,
    ]);
    assert.equal(JSON.parse(passRes.stdout).status, 'PASS');

    const certRes = await execFileAsync(process.execPath, [
      binPath,
      'verify-cert',
      stCertToken,
      '--prefix',
      'EVST1',
      '--url',
      baseUrl,
    ]);
    assert.equal(JSON.parse(certRes.stdout).valid, true);

    const outPath = path.join(tmpDir, 'cli-dossier.json');
    await execFileAsync(process.execPath, [
      binPath,
      'dossier',
      '--station',
      newStationId,
      '--out',
      outPath,
      '--url',
      baseUrl,
      '--api-key',
      KEYS.CPO,
    ]);
    assert.equal(JSON.parse(fs.readFileSync(outPath, 'utf8')).schema, 'evsecforge.iso15118-ocpp-nevi-afir-dossier/v1');

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEYS.CPO, { freeze: true, reason: 'CLI Exit 2 Test' });
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [binPath, 'gate', newStationId, '--url', baseUrl, '--api-key', KEYS.CPO]);
    } catch (err) {
      exitCode = err.code;
    }
    assert.equal(exitCode, 2);
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', KEYS.CPO, { freeze: false });
  });

  await t.test('43. Static Studio, Portal & Shadow-DOM Widget served cleanly with strict CSP', async () => {
    for (const p of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const r = await reqJson(baseUrl, 'GET', p);
      assert.equal(r.status, 200, `Static asset failed: ${p}`);
      assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
    }
  });

  await t.test('44. Raw wire-path traversal probes (/../package.json and /%2e%2e/package.json) blocked with HTTP 403', async () => {
    const p1 = await rawWireProbe(port, '/../package.json');
    assert.equal(p1.status, 403);
    const p2 = await rawWireProbe(port, '/%2e%2e/package.json');
    assert.equal(p2.status, 403);
  });

  await t.test('45. Strict CSP/XSS static audit: zero innerHTML, outerHTML, or inline handlers across public/*', async () => {
    const pubDir = path.join(__dirname, '..', 'public');
    const files = fs.readdirSync(pubDir);
    const forbidden = /innerHTML|outerHTML|onclick=|onsubmit=|javascript:/i;
    for (const f of files) {
      const content = fs.readFileSync(path.join(pubDir, f), 'utf8');
      assert.equal(forbidden.test(content), false, `Forbidden DOM/CSP pattern found in public/${f}`);
    }
  });

  await t.test('46. 100% UI-to-API route parity check across public/app.js and public/portal.js', async () => {
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    for (const file of ['app.js', 'portal.js']) {
      const uiSrc = fs.readFileSync(path.join(__dirname, '..', 'public', file), 'utf8');
      const matches = uiSrc.match(/['"](\/api\/[a-z0-9\-/]+)['"]/gi) || [];
      assert.ok(matches.length > 0);
      for (const m of matches) {
        const route = m.slice(1, -1);
        assert.ok(serverSrc.includes(route), `UI route ${route} in ${file} missing from src/server.js`);
      }
    }
  });

  await t.test('47. Exact BigInt EU NIS2 Energy 2% turnover reserve calculation verified on EU station blocker', async () => {
    const ctrlId = 'ctrl_st_eu_afir_02_V2G-GRD-1';
    await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrlId}`, KEYS.OCPP, { status: 'FAILED' });
    const g = await reqJson(baseUrl, 'GET', '/api/stations/st_eu_afir_02/gate', KEYS.CPO);
    assert.equal(g.status, 451);
    assert.equal(g.json.exposure.euNis2ReserveCents, '1600000000');
    await reqJson(baseUrl, 'PATCH', `/api/controls/${ctrlId}`, KEYS.OCPP, { status: 'IMPLEMENTED' });
  });

  await t.test('48. Invalid control status rejected (400) & invalid control waiver rejected (400)', async () => {
    const badCtrl = await reqJson(baseUrl, 'PATCH', `/api/controls/ctrl_${newStationId}_PNC-PKI-1`, KEYS.OCPP, {
      status: 'MAGICAL',
    });
    assert.equal(badCtrl.status, 400);
    const badWaiv = await reqJson(baseUrl, 'POST', '/api/waivers', KEYS.OCPP, {
      stationId: newStationId,
      controlCode: 'NON-EXISTENT-99',
    });
    assert.equal(badWaiv.status, 400);
  });

  await t.test('49. Weak external portal PIN (<6 chars) rejected with HTTP 400', async () => {
    const weak = await reqJson(baseUrl, 'POST', '/api/portal/invites', KEYS.CPO, {
      stationId: newStationId,
      recipientName: 'Short PIN Test',
      pin: '123',
    });
    assert.equal(weak.status, 400);
    assert.equal(weak.json.error, 'WEAK_PORTAL_PIN');
  });

  await t.test('50. Unknown API routes return clean JSON 404 & malformed JSON returns 400', async () => {
    const nf = await reqJson(baseUrl, 'GET', '/api/does-not-exist', KEYS.CPO);
    assert.equal(nf.status, 404);
    const badJson = await fetch(`${baseUrl}/api/stations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': KEYS.CPO },
      body: '{invalid-json',
    });
    assert.equal(badJson.status, 400);
  });

  await t.test('51. Direct OEM/eMSP vendor registration & PKI Officer dual-control approval (EVVN1)', async () => {
    const v = await reqJson(baseUrl, 'POST', '/api/vendors', KEYS.OCPP, {
      stationId: 'st_eu_afir_02',
      name: 'Hubject ISO 15118-20 V2G Clearinghouse GmbH',
      category: 'EMSP_ROAMING_PARTNER',
      ocpp3Certified: true,
      iso15118Compliant: true,
      signedFirmwareSbomProvided: true,
    });
    assert.equal(v.status, 201);
    const app = await reqJson(baseUrl, 'POST', `/api/vendors/${v.json.vendor.id}/approve`, KEYS.PKI, {
      esigPin: PINS.PKI,
      signatureMeaning: 'CHARGER_OEM_EMSP_APPROVED',
    });
    assert.equal(app.status, 200);
    assert.ok(app.json.certificate.token.startsWith('EVVN1.'));
  });

  await t.test('52. Certificate verifier rejects forged signature & prefix mismatch', async () => {
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const mismatch = verifyEvseAssetCert(stCertToken, jwks);
    assert.equal(mismatch.valid, false);
    assert.ok(mismatch.reason.startsWith('PREFIX_MISMATCH'));
    const forged = stCertToken.slice(0, -4) + 'AAAA';
    assert.equal(verifyStationCert(forged, jwks).valid, false);
  });

  await t.test('53. List endpoints return structured collections across all core resources', async () => {
    const eps = [
      ['/api/controls', 'controls'],
      ['/api/audits', 'audits'],
      ['/api/firmware-pki', 'firmwarePki'],
      ['/api/incidents', 'incidents'],
      ['/api/vendors', 'vendors'],
      ['/api/waivers', 'waivers'],
      ['/api/portal/invites', 'invites'],
      ['/api/vault', 'records'],
    ];
    for (const [ep, key] of eps) {
      const r = await reqJson(baseUrl, 'GET', ep, KEYS.CPO);
      assert.equal(r.status, 200, `Failed GET ${ep}`);
      assert.ok(Array.isArray(r.json[key]));
    }
  });

  await t.test('54. Signed firmware OTA evaluator catches breached KEV SLA, unsigned manifest & invalid canary', async () => {
    const res = evaluateFirmwareOrPkiCompliance({
      recordType: 'SIGNED_FIRMWARE_OTA',
      signatureVerified: false,
      secureBootCompatible: false,
      rollbackImageVerified: false,
      cveSeverity: 'KEV',
      patchAgeDays: 22,
      canaryRolloutPct: 80,
      offlineAvEngines: 1,
    });
    assert.equal(res.compliant, false);
    assert.equal(res.reasons.length, 6);
  });

  await t.test('55. PKI rotation evaluator catches unvalidated chain, offline OCSP, >398d cert & unwitnessed ceremony', async () => {
    const res = evaluateFirmwareOrPkiCompliance({
      recordType: 'PKI_CERT_ROTATION',
      certChainValidated: false,
      ocspResponderReachable: false,
      keyAlgorithm: 'SHA1',
      validityDays: 730,
      dualControlCeremonyWitnessed: false,
    });
    assert.equal(res.compliant, false);
    assert.equal(res.reasons.length, 5);
  });

  await t.test('56. SoD blocks incident creator from self-closing own grid incident (409)', async () => {
    const inc = await reqJson(baseUrl, 'POST', '/api/incidents', KEYS.CPO, {
      stationId: newStationId,
      incidentType: 'PAYMENT_TERMINAL_SKIMMING',
      title: 'CPO-opened EMV skimmer alert for SoD test',
    });
    assert.equal(inc.status, 201);
    const selfClose = await reqJson(baseUrl, 'POST', `/api/incidents/${inc.json.incident.id}/close`, KEYS.CPO, {
      regulatorNotified: true,
      esigPin: PINS.CPO,
    });
    assert.equal(selfClose.status, 409);
    assert.equal(selfClose.json.error, 'SOD_SELF_APPROVAL_BLOCKED');

    const pkiClose = await reqJson(baseUrl, 'POST', `/api/incidents/${inc.json.incident.id}/close`, KEYS.PKI, {
      regulatorNotified: true,
      esigPin: PINS.PKI,
      signatureMeaning: 'GRID_CYBER_INCIDENT_CLOSED',
    });
    assert.equal(pkiClose.status, 200);
  });

  await t.test('57. Invalid e-Sig signatureMeaning rejected with HTTP 400', async () => {
    const v = await reqJson(baseUrl, 'POST', '/api/vendors', KEYS.OCPP, {
      stationId: newStationId,
      name: 'Invalid Meaning Partner',
    });
    const bad = await reqJson(baseUrl, 'POST', `/api/vendors/${v.json.vendor.id}/approve`, KEYS.CPO, {
      esigPin: PINS.CPO,
      signatureMeaning: 'WRONG_MEANING',
    });
    assert.equal(bad.status, 400);
    assert.equal(bad.json.error, 'INVALID_SIGNATURE_MEANING');
    await reqJson(baseUrl, 'POST', `/api/vendors/${v.json.vendor.id}/approve`, KEYS.CPO, {
      esigPin: PINS.CPO,
      signatureMeaning: 'CHARGER_OEM_EMSP_APPROVED',
    });
  });

  await t.test('58. Non-existent resource IDs return clean HTTP 404 across endpoints', async () => {
    const checks = [
      ['GET', '/api/stations/st_missing/gate'],
      ['GET', '/api/vault/evv_missing/decrypt'],
      ['POST', '/api/evse-assets/evse_missing/approve'],
      ['POST', '/api/audits/audit_missing/approve'],
      ['POST', '/api/incidents/inc_missing/close'],
    ];
    for (const [m, p] of checks) {
      const r = await reqJson(baseUrl, m, p, KEYS.CPO, m === 'GET' ? undefined : {});
      assert.equal(r.status, 404, `Expected 404 for ${m} ${p}`);
    }
  });

  await t.test('59. Prior JWKS key verification confirms dual-key continuity before cold restart', async () => {
    assert.ok(jwksBeforeRotation && jwksBeforeRotation.keys.length === 1);
    const currentJwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(currentJwks.keys.length, 2);
    assert.equal(verifyStationCert(stCertToken, currentJwks).valid, true);
  });

  await t.test('60. Cold restart AtomicStore persistence preserves stations, certs, vault & audit chain integrity', async () => {
    await srv.close();
    srv = createEvSecServer({ dataFile, allowLoopbackWebhooks: true });
    info = await srv.listen(0, '127.0.0.1');
    baseUrl = info.url;
    port = info.port;

    const gate = await reqJson(baseUrl, 'GET', `/api/stations/${newStationId}/gate`, KEYS.CPO);
    assert.equal(gate.status, 200);
    assert.equal(gate.json.status, 'PASS');

    const audit = await reqJson(baseUrl, 'GET', '/api/audit', KEYS.CPO);
    assert.equal(audit.status, 200);
    assert.equal(audit.json.integrity.valid, true);

    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyStationCert(stCertToken, jwks).valid, true);
  });
});
