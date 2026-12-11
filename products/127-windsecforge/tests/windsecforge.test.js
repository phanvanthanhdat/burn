'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const { createApp } = require('../src/server');
const { DEMO_API_KEYS, DEMO_ESIG_PINS, buildValidEic } = require('../src/seed');
const {
  computeEicCheckChar,
  validateEntsoEic,
  validateIec61400Id,
  validateEiaPlantCode,
  classifyNercCipImpact,
  classifyNis2EntityTier,
  evaluateTurbineNodeGate,
  evaluateFirmwareOtaGate,
  calculateWindExposure,
} = require('../src/windsec-engine');
const { sha256Hex, verifyCertificateWithJwks, validateWebhookUrl, verifyAuditChain } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const { csvCell } = require('../src/exporters');
const { sanitizeHostHeader } = require('../src/openapi');
const { WindSecForgeClient } = require('../sdk');

async function startEphemeralApp(opts = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'windsecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const app = createApp({ dataFile, allowLoopbackWebhooks: Boolean(opts.allowLoopbackWebhooks) });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    app,
    baseUrl,
    dataFile,
    cleanup: async () => {
      await app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

async function httpReq(baseUrl, method, urlPath, { apiKey, bearer, body, headers = {} } = {}) {
  const hdrs = { ...headers };
  if (apiKey) hdrs['X-API-Key'] = apiKey;
  if (bearer) hdrs.Authorization = `Bearer ${bearer}`;
  if (body !== undefined) hdrs['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers: hdrs,
    body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, headers: res.headers, text, json };
}

test('1. ENTSO-E EIC Mod-37 Validator, IEC 61400-25 ID, EIA Plant Code & Tier Classification', async (t) => {
  await t.test('computes and validates official 16-char ENTSO-E EIC check character', () => {
    const valid = buildValidEic('10W1001A1001N01');
    const res = validateEntsoEic(valid);
    assert.equal(res.valid, true);
    assert.equal(res.issuingOffice, '10');
    assert.equal(res.objectType, 'W');
    assert.equal(res.objectTypeName, 'RESOURCE_OBJECT_WIND_FARM');
  });

  await t.test('rejects tampered ENTSO-E EIC check character', () => {
    const valid = buildValidEic('10W1001A1001N01');
    const badCheck = valid[15] === 'A' ? 'B' : 'A';
    const res = validateEntsoEic(`${valid.slice(0, 15)}${badCheck}`);
    assert.equal(res.valid, false);
    assert.match(res.reason, /mismatch/i);
  });

  await t.test('rejects malformed EIC format and invalid object type', () => {
    assert.equal(validateEntsoEic('10Q1001A1001N01A').valid, false);
    assert.equal(validateEntsoEic('SHORT').valid, false);
  });

  await t.test('detects forbidden hyphen check character in ENTSO-E spec', () => {
    // Find a prefix yielding checkVal === 36 (sum % 37 === 1)
    let foundNull = false;
    for (let n = 0; n < 37; n += 1) {
      const suffix = String(n).padStart(2, '0');
      const chk = computeEicCheckChar(`10W1001A1001N${suffix}`);
      if (chk === null) {
        foundNull = true;
        assert.equal(validateEntsoEic(`10W1001A1001N${suffix}-`).valid, false);
        break;
      }
    }
    assert.equal(foundNull, true);
  });

  await t.test('validates IEC 61400-25 WPP, WTG, and OSS identifiers', () => {
    assert.equal(validateIec61400Id('WPP-DK-NSDGR01').valid, true);
    assert.equal(validateIec61400Id('WPP-GB-DOGGERB-WTG-042').valid, true);
    assert.equal(validateIec61400Id('WPP-DE-BALTIC2-OSS-001').valid, true);
    assert.equal(validateIec61400Id('BAD-ID-123').valid, false);
  });

  await t.test('validates US EIA-860 Plant Codes', () => {
    assert.equal(validateEiaPlantCode('64289').valid, true);
    assert.equal(validateEiaPlantCode(null).valid, true);
    assert.equal(validateEiaPlantCode('0').valid, false);
    assert.equal(validateEiaPlantCode('1234567').valid, false);
    assert.equal(validateEiaPlantCode('ABC').valid, false);
  });

  await t.test('classifies NERC CIP Impact Rating & EU NIS2 Essential Entity Tier', () => {
    assert.equal(classifyNercCipImpact(1600, true, false).tier, 'HIGH');
    assert.equal(classifyNercCipImpact(120, false, false).tier, 'MEDIUM');
    assert.equal(classifyNercCipImpact(40, false, false).tier, 'LOW');
    assert.equal(classifyNis2EntityTier(120, true).tier, 'ESSENTIAL_ENTITY');
    assert.equal(classifyNis2EntityTier(25, false).tier, 'IMPORTANT_ENTITY');
  });
});

test('2. Exact BigInt Statutory & Financial Exposure Math', async (t) => {
  await t.test('computes exact EU NIS2 2% vs €10M floor, FERC $1,544,521/day, curtailment & overspeed reserve', () => {
    const exp = calculateWindExposure({
      installedMw: 1000,
      annualTurnoverCents: 80000000000n, // €800M -> 2% = €16M > €10M floor
      capacityFactorBps: 5000, // 50%
      wholesalePriceCentsPerMwh: 10000, // €100/MWh
      outageHours: 24, // 1000 * 0.5 * 100 * 24 = €1,200,000 = 120,000,000 cents
      nercViolationDays: 2, // 2 * $1,544,521 = $3,089,042 = 308,904,200 cents
      unisolatedSafetyPlcCount: 2, // 2 * €1,850,000 = €3,700,000 = 370,000,000 cents
      nis2Tier: 'ESSENTIAL_ENTITY',
      usNercApplicable: true,
    });
    assert.equal(exp.nis2PenaltyCapCents, '1600000000');
    assert.equal(exp.nercPenaltyCents, '308904200');
    assert.equal(exp.curtailmentLossCents, '120000000');
    assert.equal(exp.safetyPlcOverspeedReserveCents, '370000000');
    assert.equal(exp.totalExposureCents, String(1600000000n + 308904200n + 120000000n + 370000000n));
  });

  await t.test('enforces €10,000,000 NIS2 Essential Entity statutory floor for smaller turnover', () => {
    const exp = calculateWindExposure({
      installedMw: 200,
      annualTurnoverCents: 10000000000n, // €100M -> 2% = €2M < €10M floor
      nis2Tier: 'ESSENTIAL_ENTITY',
      usNercApplicable: false,
    });
    assert.equal(exp.nis2PenaltyCapCents, '1000000000');
    assert.equal(exp.nercPenaltyCents, '0');
  });
});

test('3. Pitch/Yaw Safety-PLC, HVDC Substation & Signed Rotor Firmware OTA Gates (Unit)', async (t) => {
  await t.test('blocks Pitch Safety-PLC with cellular exposure & bypassable overspeed interlock', () => {
    const res = evaluateTurbineNodeGate({
      nodeRole: 'PITCH_SAFETY_PLC',
      protocol: 'IEC_61400_25_MMS',
      safetyPlcAirGapped: false,
      directInternetOrCellular: true,
      hardwareOverspeedInterlockIsolated: false,
      iec62351TlsOrHmacEnabled: true,
      sharedOemCredentialsDisabled: false,
      openCisaKevCount: 1,
      maxKevAgeDays: 20,
      iec62443SlAchieved: 2,
    });
    assert.equal(res.gateStatus, 'BLOCKED');
    const codes = res.hardBlocks.map((b) => b.code);
    assert.ok(codes.includes('PITCH_YAW_SAFETY_PLC_DIRECT_INTERNET'));
    assert.ok(codes.includes('HARDWARE_OVERSPEED_INTERLOCK_BYPASSED'));
    assert.ok(codes.includes('SHARED_OEM_VENDOR_CREDENTIALS'));
    assert.ok(codes.includes('UNPATCHED_CISA_KEV_OVERDUE'));
  });

  await t.test('blocks HVDC Converter PLC with unencrypted IEC 61850 GOOSE', () => {
    const res = evaluateTurbineNodeGate({
      nodeRole: 'HVDC_CONVERTER_PLC',
      protocol: 'IEC_61850_GOOSE',
      safetyPlcAirGapped: true,
      directInternetOrCellular: false,
      hardwareOverspeedInterlockIsolated: true,
      iec62351TlsOrHmacEnabled: false,
      sharedOemCredentialsDisabled: true,
      iec62443SlAchieved: 4,
    });
    assert.equal(res.gateStatus, 'BLOCKED');
    assert.ok(res.hardBlocks.some((b) => b.code === 'HVDC_SUBSTATION_UNENCRYPTED_PROTO'));
  });

  await t.test('blocks unsigned, no-SBOM, failed-HIL, oversized-canary, or high-wind Rotor OTA', () => {
    const res = evaluateFirmwareOtaGate({
      targetNodeRole: 'PITCH_SAFETY_PLC',
      signatureVerified: false,
      signatureAlg: 'SHA1',
      firmwareSha256: 'bad',
      sbomSha256: '',
      rollbackSha256: '',
      hilBenchPassed: false,
      canaryTurbinePercent: 50,
      windSpeedMs: 18.5,
      turbinesFeathered: false,
    });
    assert.equal(res.gateStatus, 'BLOCKED');
    assert.equal(res.hardBlocks.length, 7);
  });

  await t.test('passes properly signed, HIL-verified, low-wind feathered canary Rotor OTA', () => {
    const res = evaluateFirmwareOtaGate({
      targetNodeRole: 'ROTOR_CONTROLLER',
      signatureVerified: true,
      signatureAlg: 'Ed25519',
      firmwareSha256: sha256Hex('fw'),
      sbomSha256: sha256Hex('sbom'),
      rollbackSha256: sha256Hex('rollback'),
      hilBenchPassed: true,
      canaryTurbinePercent: 4,
      windSpeedMs: 8.2,
      turbinesFeathered: true,
    });
    assert.equal(res.gateStatus, 'PASS');
    assert.equal(res.hardBlocks.length, 0);
  });
});

test('4. Full End-to-End WindSecForge API, Lifecycle, Certificates, Vault, Portal & Hardening', async (t) => {
  const ctx = await startEphemeralApp({ allowLoopbackWebhooks: true });
  t.after(async () => ctx.cleanup());

  const { baseUrl } = ctx;
  const adminKey = DEMO_API_KEYS.ADMIN;
  const cisoKey = DEMO_API_KEYS.WIND_OT_CISO;
  const scadaKey = DEMO_API_KEYS.SCADA_FIELD_ENGINEER;
  const ercotKey = DEMO_API_KEYS.GRID_ZONE_OPERATOR;
  const auditorKey = DEMO_API_KEYS.AUDITOR;
  const cisoPin = DEMO_ESIG_PINS.WIND_OT_CISO;

  await t.test('GET /api/health, /.well-known/jwks.json, /api/widget-summary & /api/exports/openapi.json', async () => {
    const h = await httpReq(baseUrl, 'GET', '/api/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.farms, 3);

    const jwks = await httpReq(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);

    const w = await httpReq(baseUrl, 'GET', '/api/widget-summary');
    assert.equal(w.status, 200);
    assert.equal(w.json.totalInstalledMw, 2280);

    const oa = await httpReq(baseUrl, 'GET', '/api/exports/openapi.json');
    assert.equal(oa.status, 200);
    assert.equal(oa.json.openapi, '3.1.0');
    assert.equal(sanitizeHostHeader('evil.com/injected\r\n'), '127.0.0.1:4127');
    assert.equal(sanitizeHostHeader('wind.example.com:8443'), 'wind.example.com:8443');

    // Verify raw HTTP Host header injection is sanitized on /api/exports/openapi.json
    const rawOa = await new Promise((resolve, reject) => {
      const u = new URL(baseUrl);
      const req = http.request(
        { hostname: u.hostname, port: u.port, path: '/api/exports/openapi.json', method: 'GET', headers: { Host: 'evil.com/path' } },
        (res) => {
          let buf = '';
          res.on('data', (c) => (buf += c));
          res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(buf) }));
        }
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(rawOa.status, 200);
    assert.equal(rawOa.json.servers[0].url, 'http://127.0.0.1:4127');
  });

  await t.test('enforces authentication, forbids ?apiKey= on REST, and allows ?apiKey= on SSE', async () => {
    const unauth = await httpReq(baseUrl, 'GET', '/api/overview');
    assert.equal(unauth.status, 401);

    const queryAttempt = await httpReq(baseUrl, 'GET', `/api/overview?apiKey=${cisoKey}`);
    assert.equal(queryAttempt.status, 401);
    assert.equal(queryAttempt.json.code, 'QUERY_API_KEY_FORBIDDEN');

    const ctrl = new AbortController();
    const sseRes = await fetch(`${baseUrl}/api/events?apiKey=${encodeURIComponent(cisoKey)}`, {
      signal: ctrl.signal,
    });
    assert.equal(sseRes.status, 200);
    assert.match(sseRes.headers.get('content-type'), /text\/event-stream/);
    const reader = sseRes.body.getReader();
    const chunk = await reader.read();
    const text = new TextDecoder().decode(chunk.value);
    assert.match(text, /event: connected/);
    ctrl.abort();
  });

  await t.test('verifies seeded WSFC1, WSND1, WSAU1, WSOT1, WSVN1 certificates offline against JWKS', async () => {
    const jwks = (await httpReq(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const farms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: cisoKey })).json.farms;
    const northSea = farms.find((f) => f.iec61400WppId === 'WPP-DK-NSDGR01');
    assert.equal(northSea.status, 'CERTIFIED');
    assert.equal(verifyCertificateWithJwks(northSea.certificationCert, 'WSFC1', jwks).valid, true);

    const nodes = (await httpReq(baseUrl, 'GET', `/api/nodes?farmId=${northSea.id}`, { apiKey: cisoKey })).json.nodes;
    assert.equal(verifyCertificateWithJwks(nodes[0].approvalCert, 'WSND1', jwks).valid, true);

    const audits = (await httpReq(baseUrl, 'GET', `/api/audits?farmId=${northSea.id}`, { apiKey: cisoKey })).json.audits;
    assert.equal(verifyCertificateWithJwks(audits[0].approvalCert, 'WSAU1', jwks).valid, true);

    const otas = (await httpReq(baseUrl, 'GET', `/api/ota?farmId=${northSea.id}`, { apiKey: cisoKey })).json.otaReleases;
    assert.equal(verifyCertificateWithJwks(otas[0].approvalCert, 'WSOT1', jwks).valid, true);

    const vendors = (await httpReq(baseUrl, 'GET', `/api/vendors?farmId=${northSea.id}`, { apiKey: cisoKey })).json.vendors;
    assert.equal(verifyCertificateWithJwks(vendors[0].approvalCert, 'WSVN1', jwks).valid, true);
  });

  await t.test('enforces cross-grid-zone isolation for US_ERCOT_ONSHORE operator across farms, nodes, vault, audit', async () => {
    const ercotFarms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: ercotKey })).json.farms;
    assert.equal(ercotFarms.length, 1);
    assert.equal(ercotFarms[0].gridZone, 'US_ERCOT_ONSHORE');

    const allFarms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: cisoKey })).json.farms;
    const northSea = allFarms.find((f) => f.gridZone === 'NORTH_SEA_OFFSHORE');

    const forbiddenFarm = await httpReq(baseUrl, 'GET', `/api/farms/${northSea.id}`, { apiKey: ercotKey });
    assert.equal(forbiddenFarm.status, 403);
    assert.equal(forbiddenFarm.json.code, 'GRID_ZONE_FORBIDDEN');

    const ercotVault = (await httpReq(baseUrl, 'GET', '/api/vault', { apiKey: ercotKey })).json.records;
    assert.ok(ercotVault.every((r) => r.gridZone === 'US_ERCOT_ONSHORE'));

    const allVault = (await httpReq(baseUrl, 'GET', '/api/vault', { apiKey: cisoKey })).json.records;
    const nsDoc = allVault.find((r) => r.gridZone === 'NORTH_SEA_OFFSHORE');
    const forbiddenDecrypt = await httpReq(baseUrl, 'POST', `/api/vault/${nsDoc.id}/decrypt`, { apiKey: ercotKey });
    assert.equal(forbiddenDecrypt.status, 403);

    const audWrite = await httpReq(baseUrl, 'POST', '/api/farms', { apiKey: auditorKey, body: { name: 'No' } });
    assert.equal(audWrite.status, 403);
  });

  await t.test('blocks prototype pollution & strict type coercion on numeric/boolean fields', async () => {
    const poll = await httpReq(baseUrl, 'POST', '/api/farms', {
      apiKey: cisoKey,
      body: '{"name":"Bad","__proto__":{"polluted":true}}',
    });
    assert.equal(poll.status, 400);
    assert.equal(poll.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');

    const coerced = await httpReq(baseUrl, 'POST', '/api/farms', {
      apiKey: cisoKey,
      body: {
        name: 'Coerced Wind',
        gridZone: 'NORTH_SEA_OFFSHORE',
        iec61400WppId: 'WPP-GB-COERC1',
        entsoEicCode: buildValidEic('10W1001A1001C01'),
        installedMw: '500', // string instead of number -> must reject!
        turbineCount: 40,
      },
    });
    assert.equal(coerced.status, 400);
    assert.equal(coerced.json.code, 'INVALID_NUMBER');
  });

  await t.test('complete new wind farm lifecycle: register -> controls -> safety node -> audit regression -> pass audit -> OEM -> waiver -> certify (WSFC1)', async () => {
    // 1. Register new UK Dogger Offshore Wind Farm
    const reg = await httpReq(baseUrl, 'POST', '/api/farms', {
      apiKey: scadaKey,
      body: {
        name: 'Dogger Bank South Array 900 MW',
        gridZone: 'UK_DOGGR_OFFSHORE',
        farmType: 'OFFSHORE_FIXED_BOTTOM',
        iec61400WppId: 'WPP-GB-DGBNK04',
        entsoEicCode: buildValidEic('48W00000DGBNK04'),
        tsoOperator: 'National Grid ESO UK',
        turbineOem: 'GE Vernova Haliade-X 15 MW',
        installedMw: 900,
        turbineCount: 60,
        hasHvdcInterconnect: true,
        blackStartCapable: false,
      },
    });
    assert.equal(reg.status, 201);
    const farmId = reg.json.farm.id;

    // 2. Non-waivable safety control IEC61400-25-02 MUST be rejected
    const badWaiver = await httpReq(baseUrl, 'POST', '/api/waivers', {
      apiKey: scadaKey,
      body: {
        farmId,
        controlCode: 'IEC61400-25-02',
        justification: 'Try to bypass pitch air-gap',
        compensatingControl: 'None',
        durationDays: 30,
      },
    });
    assert.equal(badWaiver.status, 409);
    assert.equal(badWaiver.json.code, 'NON_WAIVABLE_SAFETY_CONTROL');

    // 3. Valid waiver on non-invariant control CER-2022-01 -> approve (WSWV1)
    const wReq = await httpReq(baseUrl, 'POST', '/api/waivers', {
      apiKey: scadaKey,
      body: {
        farmId,
        controlCode: 'CER-2022-01',
        justification: 'Subsea cable DTS fiber splice scheduled for summer weather window',
        compensatingControl: '24/7 AIS maritime geofence radar & guard vessel patrol',
        durationDays: 45,
      },
    });
    assert.equal(wReq.status, 201);
    const wApp = await httpReq(baseUrl, 'POST', `/api/waivers/${wReq.json.waiver.id}/approve`, {
      apiKey: cisoKey,
      body: { esigPin: cisoPin, signatureMeaning: 'WIND_OT_COMPENSATING_WAIVER_APPROVED' },
    });
    assert.equal(wApp.status, 200);
    assert.ok(wApp.json.waiver.approvalCert.startsWith('WSWV1.'));

    // 4. Mark all remaining 17 controls PASS
    const controls = (await httpReq(baseUrl, 'GET', `/api/controls?farmId=${farmId}`, { apiKey: scadaKey })).json.controls;
    for (const c of controls) {
      if (c.code === 'CER-2022-01') continue;
      const u = await httpReq(baseUrl, 'PATCH', `/api/controls/${c.id}`, {
        apiKey: scadaKey,
        body: { status: 'PASS', evidenceRef: `EVID-${c.code}`, notes: 'Verified' },
      });
      assert.equal(u.status, 200);
    }

    // 5. Register a BLOCKED Pitch Safety-PLC and confirm approval is blocked (409)
    const badNode = await httpReq(baseUrl, 'POST', '/api/nodes', {
      apiKey: scadaKey,
      body: {
        farmId,
        name: 'WTG-010 Unsafe Pitch PLC',
        iec61400NodeId: 'WPP-GB-DGBNK04-WTG-010',
        nodeRole: 'PITCH_SAFETY_PLC',
        logicalNode: 'WROT',
        protocol: 'IEC_61400_25_MMS',
        safetyPlcAirGapped: false,
        directInternetOrCellular: true,
        hardwareOverspeedInterlockIsolated: true,
        iec62351TlsOrHmacEnabled: true,
        sharedOemCredentialsDisabled: true,
        iec62443SlAchieved: 3,
      },
    });
    assert.equal(badNode.status, 201);
    assert.equal(badNode.json.node.gateEvaluation.gateStatus, 'BLOCKED');
    const blockApprove = await httpReq(baseUrl, 'POST', `/api/nodes/${badNode.json.node.id}/approve`, {
      apiKey: cisoKey,
      body: { esigPin: cisoPin, signatureMeaning: 'TURBINE_SAFETY_PLC_NODE_APPROVED' },
    });
    assert.equal(blockApprove.status, 409);
    assert.equal(blockApprove.json.code, 'SAFETY_PLC_GATE_BLOCKED');

    // Remove the unsafe node via new clean farm for clean certification test, OR test regression gate here:
    // Record a PASS audit first, then a newer FAIL audit to prove audit regression blocks certification!
    const aPass = await httpReq(baseUrl, 'POST', '/api/audits', {
      apiKey: scadaKey,
      body: {
        farmId,
        title: 'Initial HVDC Substation Audit',
        auditorOrg: 'TUV Rheinland',
        verdict: 'PASS',
        criticalFindings: 0,
        conductedAt: '2026-01-15T00:00:00.000Z',
      },
    });
    assert.equal(aPass.status, 201);
    await httpReq(baseUrl, 'POST', `/api/audits/${aPass.json.audit.id}/approve`, {
      apiKey: cisoKey,
      body: { esigPin: cisoPin, signatureMeaning: 'HVDC_SUBSTATION_AUDIT_APPROVED' },
    });

    const aFail = await httpReq(baseUrl, 'POST', '/api/audits', {
      apiKey: scadaKey,
      body: {
        farmId,
        title: 'Follow-Up Pentest Regression',
        auditorOrg: 'DNV',
        verdict: 'FAIL',
        criticalFindings: 2,
        conductedAt: '2026-06-01T00:00:00.000Z',
      },
    });
    assert.equal(aFail.status, 201);

    const farmGet = await httpReq(baseUrl, 'GET', `/api/farms/${farmId}`, { apiKey: cisoKey });
    assert.ok(farmGet.json.posture.blockers.includes('LATEST_HVDC_AUDIT_FAILED'));

    const certBlocked = await httpReq(baseUrl, 'POST', `/api/farms/${farmId}/certify`, {
      apiKey: cisoKey,
      body: { esigPin: cisoPin, signatureMeaning: 'WIND_FARM_GRID_CLEARANCE_CERTIFIED' },
    });
    assert.equal(certBlocked.status, 409);
    assert.equal(certBlocked.json.code, 'GRID_CLEARANCE_GATE_BLOCKED');

    // Also test a clean farm reaching CERTIFIED and 409 ALREADY_FINALIZED on re-certify
    const cleanReg = await httpReq(baseUrl, 'POST', '/api/farms', {
      apiKey: cisoKey,
      body: {
        name: 'Hornsea Clean Cert Array',
        gridZone: 'UK_DOGGR_OFFSHORE',
        farmType: 'OFFSHORE_FIXED_BOTTOM',
        iec61400WppId: 'WPP-GB-HRNSA05',
        entsoEicCode: buildValidEic('48W00000HRNSA05'),
        installedMw: 750,
        turbineCount: 50,
      },
    });
    const cleanId = cleanReg.json.farm.id;
    const cleanCtrls = (await httpReq(baseUrl, 'GET', `/api/controls?farmId=${cleanId}`, { apiKey: cisoKey })).json.controls;
    for (const c of cleanCtrls) {
      await httpReq(baseUrl, 'PATCH', `/api/controls/${c.id}`, { apiKey: cisoKey, body: { status: 'PASS' } });
    }
    const cleanNode = await httpReq(baseUrl, 'POST', '/api/nodes', {
      apiKey: cisoKey,
      body: {
        farmId: cleanId,
        name: 'WTG-001 Clean Pitch PLC',
        iec61400NodeId: 'WPP-GB-HRNSA05-WTG-001',
        nodeRole: 'PITCH_SAFETY_PLC',
        logicalNode: 'WROT',
        protocol: 'HARDWIRED_SIL2_LOOP',
        safetyPlcAirGapped: true,
        directInternetOrCellular: false,
        hardwareOverspeedInterlockIsolated: true,
        iec62351TlsOrHmacEnabled: true,
        sharedOemCredentialsDisabled: true,
        iec62443SlAchieved: 4,
      },
    });
    await httpReq(baseUrl, 'POST', `/api/nodes/${cleanNode.json.node.id}/approve`, {
      apiKey: cisoKey,
      body: { esigPin: cisoPin, signatureMeaning: 'TURBINE_SAFETY_PLC_NODE_APPROVED' },
    });
    const cleanAudit = await httpReq(baseUrl, 'POST', '/api/audits', {
      apiKey: cisoKey,
      body: { farmId: cleanId, title: 'Clean HVDC Audit', auditorOrg: 'DNV', verdict: 'PASS', criticalFindings: 0 },
    });
    await httpReq(baseUrl, 'POST', `/api/audits/${cleanAudit.json.audit.id}/approve`, {
      apiKey: cisoKey,
      body: { esigPin: cisoPin, signatureMeaning: 'HVDC_SUBSTATION_AUDIT_APPROVED' },
    });
    const cleanVendor = await httpReq(baseUrl, 'POST', '/api/vendors', {
      apiKey: cisoKey,
      body: {
        farmId: cleanId,
        name: 'Siemens Gamesa Offshore',
        vendorType: 'TURBINE_OEM',
        iso27001OrIec62443Certified: true,
        jitVpnEnforced: true,
        sbomDeliveryContractual: true,
      },
    });
    await httpReq(baseUrl, 'POST', `/api/vendors/${cleanVendor.json.vendor.id}/approve`, {
      apiKey: cisoKey,
      body: { esigPin: cisoPin, signatureMeaning: 'TURBINE_OEM_INTEGRATOR_APPROVED' },
    });

    // Wrong e-Sig PIN must fail 401
    const badPin = await httpReq(baseUrl, 'POST', `/api/farms/${cleanId}/certify`, {
      apiKey: cisoKey,
      body: { esigPin: '000000', signatureMeaning: 'WIND_FARM_GRID_CLEARANCE_CERTIFIED' },
    });
    assert.equal(badPin.status, 401);

    const certOk = await httpReq(baseUrl, 'POST', `/api/farms/${cleanId}/certify`, {
      apiKey: cisoKey,
      body: { esigPin: cisoPin, signatureMeaning: 'WIND_FARM_GRID_CLEARANCE_CERTIFIED' },
    });
    assert.equal(certOk.status, 200);
    assert.ok(certOk.json.farm.certificationCert.startsWith('WSFC1.'));

    // Re-certifying or mutating control on CERTIFIED farm must return 409 ALREADY_FINALIZED
    const recert = await httpReq(baseUrl, 'POST', `/api/farms/${cleanId}/certify`, {
      apiKey: cisoKey,
      body: { esigPin: cisoPin, signatureMeaning: 'WIND_FARM_GRID_CLEARANCE_CERTIFIED' },
    });
    assert.equal(recert.status, 409);
    assert.equal(recert.json.code, 'ALREADY_FINALIZED');

    const mutCtrl = await httpReq(baseUrl, 'PATCH', `/api/controls/${cleanCtrls[0].id}`, {
      apiKey: cisoKey,
      body: { status: 'FAIL' },
    });
    assert.equal(mutCtrl.status, 409);
    assert.equal(mutCtrl.json.code, 'ALREADY_FINALIZED');
  });

  await t.test('Signed Rotor OTA lifecycle + Emergency OTA Freeze Kill-Switch (423)', async () => {
    const farms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: cisoKey })).json.farms;
    const targetFarm = farms[0];

    // Activate freeze -> staging OTA must return 423 OTA_FREEZE_ACTIVE
    const frz = await httpReq(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: cisoKey,
      body: { active: true, reason: 'TSO Baltic Cyber Storm Watch' },
    });
    assert.equal(frz.status, 200);
    assert.equal(frz.json.governance.otaFreezeActive, true);

    const frozenStage = await httpReq(baseUrl, 'POST', '/api/ota', {
      apiKey: scadaKey,
      body: {
        farmId: targetFarm.id,
        releaseVersion: 'v7.0.0',
        targetNodeRole: 'PITCH_SAFETY_PLC',
        signatureAlg: 'Ed25519',
        signatureVerified: true,
        firmwareSha256: sha256Hex('bin7'),
        sbomSha256: sha256Hex('sbom7'),
        rollbackSha256: sha256Hex('rb7'),
        hilBenchPassed: true,
        turbinesFeathered: true,
        canaryTurbinePercent: 3,
        windSpeedMs: 6.5,
      },
    });
    assert.equal(frozenStage.status, 423);
    assert.equal(frozenStage.json.code, 'OTA_FREEZE_ACTIVE');

    // Lift freeze -> stage -> approve (WSOT1) -> deploy -> abort
    await httpReq(baseUrl, 'POST', '/api/governance/freeze', { apiKey: cisoKey, body: { active: false } });

    const staged = await httpReq(baseUrl, 'POST', '/api/ota', {
      apiKey: scadaKey,
      body: {
        farmId: targetFarm.id,
        releaseVersion: 'v7.0.1-pitch-signed',
        targetNodeRole: 'PITCH_SAFETY_PLC',
        signatureAlg: 'Ed25519',
        signatureVerified: true,
        firmwareSha256: sha256Hex('bin701'),
        sbomSha256: sha256Hex('sbom701'),
        rollbackSha256: sha256Hex('rb701'),
        hilBenchPassed: true,
        turbinesFeathered: true,
        canaryTurbinePercent: 3,
        windSpeedMs: 6.5,
      },
    });
    assert.equal(staged.status, 201);
    const otaId = staged.json.ota.id;

    const appOta = await httpReq(baseUrl, 'POST', `/api/ota/${otaId}/approve`, {
      apiKey: cisoKey,
      body: { esigPin: cisoPin, signatureMeaning: 'ROTOR_FIRMWARE_OTA_RELEASE_APPROVED' },
    });
    assert.equal(appOta.status, 200);
    assert.ok(appOta.json.ota.approvalCert.startsWith('WSOT1.'));

    const dep = await httpReq(baseUrl, 'POST', `/api/ota/${otaId}/deploy`, { apiKey: cisoKey, body: {} });
    assert.equal(dep.status, 200);
    assert.equal(dep.json.ota.status, 'DEPLOYED');

    const ab = await httpReq(baseUrl, 'POST', `/api/ota/${otaId}/abort`, {
      apiKey: cisoKey,
      body: { reason: 'Unexpected pitch actuator telemetry jitter on canary WTG-003' },
    });
    assert.equal(ab.status, 200);
    assert.equal(ab.json.ota.status, 'ABORTED');
  });

  await t.test('1h TSO / 24h EU NIS2 Incident lifecycle -> WSIN1 cert & post-close immutability', async () => {
    const farms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: cisoKey })).json.farms;
    const baltic = farms.find((f) => f.gridZone === 'BALTIC_OFFSHORE');
    const incList = (await httpReq(baseUrl, 'GET', `/api/incidents?farmId=${baltic.id}`, { apiKey: cisoKey })).json.incidents;
    const incId = incList[0].id;

    // Premature close without TSO & NIS2 filings MUST be blocked
    const badClose = await httpReq(baseUrl, 'POST', `/api/incidents/${incId}/close`, {
      apiKey: cisoKey,
      body: { rootCause: 'Attempt early close', esigPin: cisoPin, signatureMeaning: 'TSO_NIS2_GRID_INCIDENT_CLOSED' },
    });
    assert.equal(badClose.status, 409);
    assert.equal(badClose.json.code, 'TSO_NOTIFICATION_REQUIRED');

    // Log TSO 1h + NIS2 24h + 72h filings
    const upd = await httpReq(baseUrl, 'PATCH', `/api/incidents/${incId}`, {
      apiKey: cisoKey,
      body: {
        markTsoNotified: true,
        markNis2EarlyWarning: true,
        markNis2Notification: true,
        status: 'CONTAINED',
        containmentSummary: 'Cellular router physically disconnected; nacelle fiber isolated.',
      },
    });
    assert.equal(upd.status, 200);
    assert.ok(upd.json.incident.tsoNotifiedAt);

    // Close incident with e-Sig -> WSIN1 certificate
    const closed = await httpReq(baseUrl, 'POST', `/api/incidents/${incId}/close`, {
      apiKey: cisoKey,
      body: {
        rootCause: 'Contractor left temporary LTE maintenance dongle attached to WTG-019 switch.',
        esigPin: cisoPin,
        signatureMeaning: 'TSO_NIS2_GRID_INCIDENT_CLOSED',
      },
    });
    assert.equal(closed.status, 200);
    assert.ok(closed.json.incident.closureCert.startsWith('WSIN1.'));

    // Re-updating closed incident must return 409 ALREADY_FINALIZED
    const mutateClosed = await httpReq(baseUrl, 'PATCH', `/api/incidents/${incId}`, {
      apiKey: cisoKey,
      body: { containmentSummary: 'Tamper after close' },
    });
    assert.equal(mutateClosed.status, 409);
    assert.equal(mutateClosed.json.code, 'ALREADY_FINALIZED');
  });

  await t.test('10-Year AES-256-GCM Vault: store, calendar 10-yr floor (>=3652d), KEK rotate, AAD tamper detection, legal hold & 2FA e-Sig shred override', async () => {
    const farms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: cisoKey })).json.farms;
    const farm = farms[0];

    const stored = await httpReq(baseUrl, 'POST', '/api/vault', {
      apiKey: cisoKey,
      body: {
        farmId: farm.id,
        artifactType: 'HVDC_PROTECTION_RELAY_CONFIG',
        title: 'HVDC Protection Relay Backup',
        content: 'relay-secret-config-v1',
        retentionMonths: 12, // must clamp up to 120 months!
      },
    });
    assert.equal(stored.status, 201);
    const doc = stored.json.document;
    assert.equal(doc.retentionMonths, 120);
    const daysDiff = (new Date(doc.retentionUntil).getTime() - new Date(doc.createdAt).getTime()) / (24 * 3600 * 1000);
    assert.ok(daysDiff >= 3652, `Expected true calendar 10-yr retention >= 3652 days, got ${daysDiff}`);

    // Rotate KEK & verify decryption still succeeds
    const rot = await httpReq(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: cisoKey, body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrapped >= 1);

    const dec = await httpReq(baseUrl, 'POST', `/api/vault/${doc.id}/decrypt`, { apiKey: cisoKey, body: {} });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.document.content, 'relay-secret-config-v1');

    // Legal hold blocks shred (409 VAULT_LEGAL_HOLD)
    await httpReq(baseUrl, 'POST', `/api/vault/${doc.id}/legal-hold`, {
      apiKey: cisoKey,
      body: { hold: true, reason: 'ENTSO-E Inquiry' },
    });
    const heldShred = await httpReq(baseUrl, 'POST', `/api/vault/${doc.id}/shred`, { apiKey: cisoKey, body: {} });
    assert.equal(heldShred.status, 409);
    assert.equal(heldShred.json.code, 'VAULT_LEGAL_HOLD');

    // Release hold -> normal shred blocked by 10-yr retention floor (409 VAULT_RETENTION_ACTIVE)
    await httpReq(baseUrl, 'POST', `/api/vault/${doc.id}/legal-hold`, { apiKey: cisoKey, body: { hold: false } });
    const retShred = await httpReq(baseUrl, 'POST', `/api/vault/${doc.id}/shred`, { apiKey: cisoKey, body: {} });
    assert.equal(retShred.status, 409);
    assert.equal(retShred.json.code, 'VAULT_RETENTION_ACTIVE');

    // Override without e-Sig PIN must fail 401
    const noEsigShred = await httpReq(baseUrl, 'POST', `/api/vault/${doc.id}/shred`, {
      apiKey: cisoKey,
      body: { overrideRetention: true },
    });
    assert.equal(noEsigShred.status, 401);

    // Override WITH 2FA e-Sig WIND_OT_STATUTORY_SHRED_OVERRIDE succeeds -> decrypt returns 410
    const okShred = await httpReq(baseUrl, 'POST', `/api/vault/${doc.id}/shred`, {
      apiKey: cisoKey,
      body: { overrideRetention: true, esigPin: cisoPin, signatureMeaning: 'WIND_OT_STATUTORY_SHRED_OVERRIDE' },
    });
    assert.equal(okShred.status, 200);
    assert.equal(okShred.json.document.shredded, true);

    const decGone = await httpReq(baseUrl, 'POST', `/api/vault/${doc.id}/decrypt`, { apiKey: cisoKey, body: {} });
    assert.equal(decGone.status, 410);

    // Live-metadata AAD tamper test: mutate gridZone directly in store -> decrypt MUST fail 422 VAULT_TAMPER_DETECTED!
    const doc2 = (await httpReq(baseUrl, 'POST', '/api/vault', {
      apiKey: cisoKey,
      body: { farmId: farm.id, artifactType: 'SCADA_PCAP', title: 'Tamper Target', content: 'sensitive-ot-pcap' },
    })).json.document;
    const rawRec = ctx.app.store.getState().vault.records.find((r) => r.id === doc2.id);
    rawRec.artifactType = 'TAMPERED_TYPE';
    const tampered = await httpReq(baseUrl, 'POST', `/api/vault/${doc2.id}/decrypt`, { apiKey: cisoKey, body: {} });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('Zero-Leakage TSO/OEM Portal: PIN unlock, strict single-farm scope, WSPA1 receipt & revocation', async () => {
    const farms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: cisoKey })).json.farms;
    const northSea = farms.find((f) => f.iec61400WppId === 'WPP-DK-NSDGR01');

    const created = await httpReq(baseUrl, 'POST', '/api/portal/invites', {
      apiKey: cisoKey,
      body: {
        farmId: northSea.id,
        recipientName: 'Lars Mikkelsen',
        recipientOrg: 'TenneT Offshore',
        recipientRole: 'TSO_INSPECTOR',
        pin: '314159',
        ttlHours: 48,
      },
    });
    assert.equal(created.status, 201);
    const inviteId = created.json.invite.id;

    // Wrong PIN -> 401
    const badPin = await httpReq(baseUrl, 'POST', '/api/portal/verify-pin', {
      body: { inviteId, pin: '000000' },
    });
    assert.equal(badPin.status, 401);

    // Valid PIN -> WSXP1 token -> Zero-Leakage Dossier strictly contains only North Sea farm
    const unlocked = await httpReq(baseUrl, 'POST', '/api/portal/verify-pin', {
      body: { inviteId, pin: '314159' },
    });
    assert.equal(unlocked.status, 200);
    const token = unlocked.json.token;
    assert.ok(token.startsWith('WSXP1.'));

    const dossier = await httpReq(baseUrl, 'GET', '/api/portal/dossier', { bearer: token });
    assert.equal(dossier.status, 200);
    assert.equal(dossier.json.farm.id, northSea.id);
    assert.equal(dossier.text.includes('WPP-DE-BLTKR02'), false, 'Zero-leakage violated: leaked Baltic farm!');
    assert.equal(dossier.text.includes('WPP-US-TXPRM03'), false, 'Zero-leakage violated: leaked ERCOT farm!');

    // Sign Ed25519 WSPA1 Acknowledgment Receipt & verify via /api/certificates/verify
    const ack = await httpReq(baseUrl, 'POST', '/api/portal/acknowledge', {
      bearer: token,
      body: { note: 'TenneT verified HVDC data-diode & WSFC1' },
    });
    assert.equal(ack.status, 200);
    assert.ok(ack.json.acknowledgmentCert.startsWith('WSPA1.'));

    const ver = await httpReq(baseUrl, 'POST', '/api/certificates/verify', {
      body: { token: ack.json.acknowledgmentCert, expectedPrefix: 'WSPA1' },
    });
    assert.equal(ver.status, 200);
    assert.equal(ver.json.valid, true);

    // Revoke invite -> immediate 401 on dossier
    await httpReq(baseUrl, 'POST', `/api/portal/invites/${inviteId}/revoke`, { apiKey: cisoKey, body: {} });
    const afterRevoke = await httpReq(baseUrl, 'GET', '/api/portal/dossier', { bearer: token });
    assert.equal(afterRevoke.status, 401);
  });

  await t.test('SSRF defense, HMAC-SHA256 webhook delivery, secret redaction, rotation & replay', async () => {
    // SSRF checks (private IPv4, metadata, IPv6 RFC 8215/6666/5180, obfuscated octal/decimal, credentials)
    for (const evil of [
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.5/hook',
      'http://2130706433/hook',
      'http://0177.0.0.1/hook',
      'http://[::1]/hook',
      'http://[64:ff9b::1]/hook',
      'http://[100::1]/hook',
      'http://[2001:2::1]/hook',
      'http://user:pass@example.com/hook',
    ]) {
      assert.throws(() => validateWebhookUrl(evil, { allowLoopback: false }), /SSRF_BLOCKED|Blocked|Disallowed|Credentials/i);
    }

    // Start local receiver to test signed webhook delivery + secret rotation + replay
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const rxPort = receiver.address().port;

    try {
      const created = await httpReq(baseUrl, 'POST', '/api/webhooks', {
        apiKey: cisoKey,
        body: { name: 'TSO SIEM Hook', url: `http://127.0.0.1:${rxPort}/ingest`, events: ['*'] },
      });
      assert.equal(created.status, 201);
      const hookId = created.json.webhook.id;
      const secret1 = created.json.secret;

      // GET /api/webhooks MUST redact secret
      const listed = await httpReq(baseUrl, 'GET', '/api/webhooks', { apiKey: cisoKey });
      assert.equal(listed.json.webhooks[0].secret, undefined);
      assert.ok(listed.json.webhooks[0].secretMasked.startsWith('whsec_'));

      // Rotate secret -> dual-signature grace period
      const rot = await httpReq(baseUrl, 'POST', `/api/webhooks/${hookId}/rotate`, { apiKey: cisoKey, body: {} });
      const secret2 = rot.json.secret;
      assert.notEqual(secret1, secret2);

      // Trigger radar event -> delivers webhook signed with BOTH secret2 and secret1
      await httpReq(baseUrl, 'POST', '/api/radar/run', { apiKey: cisoKey, body: {} });
      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      assert.equal(
        verifyWebhookSignature(last.body, last.headers['x-windsecforge-signature'], last.headers['x-windsecforge-timestamp'], [secret2]).valid,
        true
      );
      assert.equal(
        verifyWebhookSignature(last.body, last.headers['x-windsecforge-signature'], last.headers['x-windsecforge-timestamp'], [secret1]).valid,
        true
      );

      // Replay delivery
      const dels = (await httpReq(baseUrl, 'GET', '/api/webhooks/deliveries', { apiKey: cisoKey })).json.deliveries;
      const rep = await httpReq(baseUrl, 'POST', `/api/webhooks/deliveries/${dels[0].id}/replay`, { apiKey: cisoKey, body: {} });
      assert.equal(rep.status, 200);
      assert.equal(rep.json.delivery.status, 'DELIVERED');
    } finally {
      await new Promise((resolve) => receiver.close(resolve));
    }
  });

  await t.test('Exports: A4 HTML dossier SHA-256 CSP (no unsafe-inline), CSV formula neutralization, ENTSO-E NCCS JSON & NDJSON audit', async () => {
    assert.equal(csvCell('=cmd|"/C calc"!A0'), "'=cmd|\"/C calc\"!A0".includes('"') ? `"'=cmd|""/C calc""!A0"` : "'=cmd");
    assert.ok(csvCell('   +1+1').startsWith("'"));
    assert.ok(csvCell('\n@SUM(A1:A2)').startsWith(`"'\n`));

    const farms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: cisoKey })).json.farms;
    const ns = farms.find((f) => f.iec61400WppId === 'WPP-DK-NSDGR01');

    const htmlRes = await httpReq(baseUrl, 'GET', `/api/exports/farms/${ns.id}/dossier.html`, { apiKey: cisoKey });
    assert.equal(htmlRes.status, 200);
    const csp = htmlRes.headers.get('content-security-policy');
    assert.match(csp, /style-src 'sha256-/);
    assert.equal(csp.includes('unsafe-inline'), false);

    const csvRes = await httpReq(baseUrl, 'GET', `/api/exports/farms/${ns.id}/compliance.csv`, { apiKey: cisoKey });
    assert.equal(csvRes.status, 200);
    assert.match(csvRes.text, /IEC61400-25-02/);

    const nccsRes = await httpReq(baseUrl, 'GET', `/api/exports/farms/${ns.id}/entso-e-nccs.json`, { apiKey: cisoKey });
    assert.equal(nccsRes.status, 200);
    assert.equal(nccsRes.json.schema, 'urn:windsecforge:entso-e-nccs:eu-2024-1366:v1');

    const ndjsonRes = await httpReq(baseUrl, 'GET', '/api/exports/audit.ndjson', { apiKey: cisoKey });
    assert.equal(ndjsonRes.status, 200);
    assert.ok(ndjsonRes.text.trim().split('\n').length >= 10);
  });

  await t.test('RBAC API Key Escalation Guard, Signing Key Rotation, Static Path Containment & Audit Chain Integrity', async () => {
    // WIND_OT_CISO cannot mint an ADMIN or WIND_OT_CISO key (escalation blocked!)
    const esc = await httpReq(baseUrl, 'POST', '/api/api-keys', {
      apiKey: cisoKey,
      body: { name: 'Rogue Admin', role: 'ADMIN', gridZone: 'ALL' },
    });
    assert.equal(esc.status, 403);
    assert.equal(esc.json.code, 'API_KEY_ESCALATION_BLOCKED');

    // ADMIN can mint & revoke a lower-privilege SCADA engineer key
    const issued = await httpReq(baseUrl, 'POST', '/api/api-keys', {
      apiKey: adminKey,
      body: { name: 'Temp Offshore Tech', role: 'SCADA_FIELD_ENGINEER', gridZone: 'NORTH_SEA_OFFSHORE' },
    });
    assert.equal(issued.status, 201);
    const newKey = issued.json.apiKey;
    const newId = issued.json.record.id;

    const okCall = await httpReq(baseUrl, 'GET', '/api/overview', { apiKey: newKey });
    assert.equal(okCall.status, 200);

    await httpReq(baseUrl, 'POST', `/api/api-keys/${newId}/revoke`, { apiKey: adminKey, body: {} });
    const afterRev = await httpReq(baseUrl, 'GET', '/api/overview', { apiKey: newKey });
    assert.equal(afterRev.status, 401);

    // Rotate Ed25519 Signing Key -> JWKS keeps ACTIVE + PREVIOUS so old WSFC1 still verifies!
    const rotKey = await httpReq(baseUrl, 'POST', '/api/keys/rotate', { apiKey: cisoKey, body: {} });
    assert.equal(rotKey.status, 200);
    assert.equal(rotKey.json.jwks.keys.length, 2);

    const farms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: cisoKey })).json.farms;
    const ns = farms.find((f) => f.iec61400WppId === 'WPP-DK-NSDGR01');
    assert.equal(WindSecForgeClient.verifyCertificateOffline(ns.certificationCert, 'WSFC1', rotKey.json.jwks).valid, true);

    // Static UI served & path traversal blocked
    const ui = await httpReq(baseUrl, 'GET', '/');
    assert.equal(ui.status, 200);
    assert.match(ui.text, /WindSecForge/);
    const trav = await httpReq(baseUrl, 'GET', '/..%2fpackage.json');
    assert.ok(trav.status === 403 || trav.status === 404);

    // Audit chain intact
    const chain = await httpReq(baseUrl, 'GET', '/api/audit/verify', { apiKey: cisoKey });
    assert.equal(chain.status, 200);
    assert.equal(chain.json.valid, true);
    assert.ok(chain.json.count >= 25);
  });

  await t.test('SDK Client & CLI smoke tests', async () => {
    const sdk = new WindSecForgeClient({ baseUrl, apiKey: cisoKey });
    const ov = await sdk.getOverview();
    assert.equal(ov.product, 'WindSecForge');
    assert.ok(ov.totalInstalledMw >= 2280);

    const eic = buildValidEic('10W1001A1001T99');
    const cliEic = execFileSync(process.execPath, [path.resolve(__dirname, '../bin/windsecforge.js'), 'validate-eic', eic], {
      encoding: 'utf8',
    });
    assert.equal(JSON.parse(cliEic).valid, true);

    const cliExp = execFileSync(
      process.execPath,
      [path.resolve(__dirname, '../bin/windsecforge.js'), 'exposure', '--mw', '800', '--hours', '12', '--nerc-days', '1'],
      { encoding: 'utf8' }
    );
    assert.equal(JSON.parse(cliExp).nercPenaltyCents, '154452100');
  });

  await t.test('5. Extended Edge Cases: Duplicate WPP, Vendor SCRM Block, Critical Audit Guard, Expired Waiver, Wrong e-Sig Meaning, Tampered Audit Chain, Static CSP & Persistence', async (st) => {
    await st.test('rejects duplicate IEC 61400-25 WPP ID with 409', async () => {
      const dup = await httpReq(baseUrl, 'POST', '/api/farms', {
        apiKey: cisoKey,
        body: {
          name: 'Dup North Sea',
          gridZone: 'NORTH_SEA_OFFSHORE',
          iec61400WppId: 'WPP-DK-NSDGR01',
          entsoEicCode: buildValidEic('10W1001A1001D99'),
          installedMw: 500,
          turbineCount: 30,
        },
      });
      assert.equal(dup.status, 409);
      assert.equal(dup.json.code, 'DUPLICATE_WPP_ID');
    });

    await st.test('blocks Turbine OEM approval when JIT VPN or contractual SBOM is false', async () => {
      const farms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: cisoKey })).json.farms;
      const v = await httpReq(baseUrl, 'POST', '/api/vendors', {
        apiKey: scadaKey,
        body: {
          farmId: farms[0].id,
          name: 'Unvetted SCADA Contractor',
          vendorType: 'SCADA_INTEGRATOR',
          iso27001OrIec62443Certified: false,
          jitVpnEnforced: false,
          sbomDeliveryContractual: false,
        },
      });
      assert.equal(v.status, 201);
      const appV = await httpReq(baseUrl, 'POST', `/api/vendors/${v.json.vendor.id}/approve`, {
        apiKey: cisoKey,
        body: { esigPin: cisoPin, signatureMeaning: 'TURBINE_OEM_INTEGRATOR_APPROVED' },
      });
      assert.equal(appV.status, 409);
      assert.equal(appV.json.code, 'VENDOR_SCRM_BLOCKED');
    });

    await st.test('rejects HVDC audit verdict PASS when criticalFindings > 0', async () => {
      const farms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: cisoKey })).json.farms;
      const res = await httpReq(baseUrl, 'POST', '/api/audits', {
        apiKey: scadaKey,
        body: {
          farmId: farms[0].id,
          title: 'Contradictory Audit',
          auditorOrg: 'DNV',
          verdict: 'PASS',
          criticalFindings: 3,
        },
      });
      assert.equal(res.status, 409);
      assert.equal(res.json.code, 'INVALID_VERDICT_FOR_FINDINGS');
    });

    await st.test('rejects approving an already-expired compensating waiver', async () => {
      const farms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: cisoKey })).json.farms;
      const baltic = farms.find((f) => f.gridZone === 'BALTIC_OFFSHORE');
      const w = await httpReq(baseUrl, 'POST', '/api/waivers', {
        apiKey: scadaKey,
        body: {
          farmId: baltic.id,
          controlCode: 'IEC62351-02',
          justification: 'PKI HSM delivery delay',
          compensatingControl: 'Static pinned TLS certs',
          durationDays: 10,
          expiresAt: '2020-01-01T00:00:00.000Z',
        },
      });
      assert.equal(w.status, 201);
      const app = await httpReq(baseUrl, 'POST', `/api/waivers/${w.json.waiver.id}/approve`, {
        apiKey: cisoKey,
        body: { esigPin: cisoPin, signatureMeaning: 'WIND_OT_COMPENSATING_WAIVER_APPROVED' },
      });
      assert.equal(app.status, 409);
      assert.equal(app.json.code, 'WAIVER_EXPIRED');
    });

    await st.test('rejects mismatched e-Sig signatureMeaning on approval', async () => {
      const farms = (await httpReq(baseUrl, 'GET', '/api/farms', { apiKey: cisoKey })).json.farms;
      const baltic = farms.find((f) => f.gridZone === 'BALTIC_OFFSHORE');
      const okAudit = await httpReq(baseUrl, 'POST', '/api/audits', {
        apiKey: scadaKey,
        body: { farmId: baltic.id, title: 'Meaning Check Audit', auditorOrg: 'TUV', verdict: 'PASS', criticalFindings: 0 },
      });
      const badMeaning = await httpReq(baseUrl, 'POST', `/api/audits/${okAudit.json.audit.id}/approve`, {
        apiKey: cisoKey,
        body: { esigPin: cisoPin, signatureMeaning: 'WIND_FARM_GRID_CLEARANCE_CERTIFIED' },
      });
      assert.equal(badMeaning.status, 400);
      assert.equal(badMeaning.json.code, 'INVALID_SIGNATURE_MEANING');
    });

    await st.test('rejects stale webhook timestamp skew and forged HMAC signatures', () => {
      const oldTs = Math.floor(Date.now() / 1000) - 900;
      const skew = verifyWebhookSignature('{}', 'v1=deadbeef', String(oldTs), ['sec']);
      assert.equal(skew.valid, false);
      assert.equal(skew.reason, 'TIMESTAMP_SKEW');

      const nowTs = Math.floor(Date.now() / 1000);
      const badSig = verifyWebhookSignature('{"a":1}', 'v1=0000000000000000000000000000000000000000000000000000000000000000', String(nowTs), ['sec']);
      assert.equal(badSig.valid, false);
      assert.equal(badSig.reason, 'SIGNATURE_MISMATCH');
    });

    await st.test('serves all static UI assets with strict security headers and CSP', async () => {
      for (const asset of ['/styles.css', '/app.js', '/portal.html', '/portal.js', '/widget.js']) {
        const res = await httpReq(baseUrl, 'GET', asset);
        assert.equal(res.status, 200, `Asset ${asset} failed`);
        assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
        assert.equal(res.headers.get('x-frame-options'), 'DENY');
        assert.match(res.headers.get('content-security-policy'), /default-src 'self'/);
      }
    });

    await st.test('detects tampering in SHA-256 audit hash chain', () => {
      const cloned = JSON.parse(JSON.stringify(ctx.app.store.getState().auditLog));
      assert.equal(verifyAuditChain(cloned).valid, true);
      cloned[2].summary = 'TAMPERED ENTRY';
      const broken = verifyAuditChain(cloned);
      assert.equal(broken.valid, false);
      assert.equal(broken.reason, 'HASH_MISMATCH');
    });

    await st.test('persists full state atomically across server reload', async () => {
      const reloaded = createApp({ dataFile: ctx.dataFile });
      try {
        const state = reloaded.store.getState();
        assert.ok(state.farms.length >= 5);
        assert.equal(verifyAuditChain(state.auditLog).valid, true);
      } finally {
        await reloaded.close();
      }
    });
  });
});
