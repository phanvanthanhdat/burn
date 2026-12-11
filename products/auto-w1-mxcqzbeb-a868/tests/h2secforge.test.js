import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { createApp } from '../src/server.js';
import {
  generateEicCode,
  validateEicCode,
  validateHrsStationId,
  validateDoeH2HubOrFrsId,
  validateElectrolyzerAssetId,
  validateAtexCertificate,
  validateSaeJ2601Profile,
  classifyFacilityScope,
} from '../src/h2sec-engine.js';
import {
  generateTotpCode,
  verifyAuditChain,
  verifyCertificate,
  validateWebhookUrl,
  sanitizeHostHeader,
} from '../src/security.js';
import { verifyWebhookSignature } from '../src/webhook-engine.js';
import { DOSSIER_CSS_SHA256, sanitizeCsvCell } from '../src/exporters.js';
import { H2SecForgeClient, createReleaseGateMiddleware } from '../sdk/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ADMIN_KEY = 'h2sf_test_admin_key_999';
const OPERATOR_KEY = 'h2sf_test_operator_key_999';
const AUDITOR_KEY = 'h2sf_test_auditor_key_999';
const TOTP_SECRET = crypto.randomBytes(20).toString('hex');

let app;
let baseUrl;
let adminClient;
let operatorClient;
let auditorClient;

test.before(async () => {
  app = createApp({
    dataFile: null, // Pure in-memory isolated test run
    adminKey: ADMIN_KEY,
    operatorKey: OPERATOR_KEY,
    auditorKey: AUDITOR_KEY,
    totpSecret: TOTP_SECRET,
    seed: true,
    allowLoopbackWebhooks: false,
    dryRunWebhooks: true,
  });
  const started = await app.listen(0, '127.0.0.1');
  baseUrl = started.url;
  adminClient = new H2SecForgeClient({ baseUrl, apiKey: ADMIN_KEY });
  operatorClient = new H2SecForgeClient({ baseUrl, apiKey: OPERATOR_KEY });
  auditorClient = new H2SecForgeClient({ baseUrl, apiKey: AUDITOR_KEY });
});

test.after(async () => {
  if (app) await app.close();
});

// =========================================================================
// 1. Authentic Hydrogen Domain Validators (Tests 1-10)
// =========================================================================

test('01. ENTSO-E/ENTSO-G 16-char EIC Mod-37 generator & validator pass', () => {
  const eic = generateEicCode('21W000000H2TEST');
  const res = validateEicCode(eic);
  assert.equal(res.valid, true);
  assert.equal(res.objectType, 'W');
  assert.equal(res.normalized, eic);
});

test('02. EIC validator rejects tampered Mod-37 check character', () => {
  const eic = generateEicCode('21W000000H2TEST');
  const badChar = eic[15] === 'A' ? 'B' : 'A';
  const tampered = eic.slice(0, 15) + badChar;
  const res = validateEicCode(tampered);
  assert.equal(res.valid, false);
  assert.match(res.error, /Mod-37/);
});

test('03. EU AFIR / eMI3 HRS Station ID validator accepts valid & rejects malformed', () => {
  const ok = validateHrsStationId('DE*H2M*H00412');
  assert.equal(ok.valid, true);
  assert.equal(ok.country, 'DE');
  assert.equal(validateHrsStationId('DE-H2M-00412').valid, false);
});

test('04. US DOE H2Hub & 12-digit EPA FRS ID validator works for both formats', () => {
  const hub = validateDoeH2HubOrFrsId('H2H-US-TX-00412');
  assert.equal(hub.valid, true);
  assert.equal(hub.format, 'DOE_H2HUB');
  const frs = validateDoeH2HubOrFrsId('110071234567');
  assert.equal(frs.valid, true);
  assert.equal(frs.format, 'EPA_FRS');
  assert.equal(validateDoeH2HubOrFrsId('BAD-ID').valid, false);
});

test('05. ISO 22734 Electrolyzer Asset ID validator distinguishes PEM/ALK/SOEC/AEM', () => {
  const pem = validateElectrolyzerAssetId('ELZ-PEM-STK01-0001');
  assert.equal(pem.valid, true);
  assert.equal(pem.technology, 'PEM');
  assert.equal(validateElectrolyzerAssetId('ELZ-COAL-STK01-0001').valid, false);
});

test('06. ATEX / IECEx validator enforces Gas Group IIC for Hydrogen (rejects IIA/IIB)', () => {
  const iic = validateAtexCertificate('IECEx PTB 24.0018X', 'IIC', 'T1');
  assert.equal(iic.valid, true);
  assert.equal(iic.hydrogenSafe, true);
  const iib = validateAtexCertificate('DEKRA 24ATEX0142X', 'IIB', 'T3');
  assert.equal(iib.valid, true);
  assert.equal(iib.hydrogenSafe, false);
  assert.match(iib.reason, /UNSAFE FOR HYDROGEN/);
});

test('07. SAE J2601 / ISO 19880-1 H70-T40 validator passes nominal bounds', () => {
  const ok = validateSaeJ2601Profile('H70-T40', { measuredMpa: 82.0, preCoolTempC: -38, tankTempC: 76, flowRateGps: 55 });
  assert.equal(ok.valid, true);
  assert.equal(ok.violations.length, 0);
});

test('08. SAE J2601 validator flags over-pressure (>87.5 MPa) & thermal runaway (>85°C)', () => {
  const bad = validateSaeJ2601Profile('H70-T40', { measuredMpa: 91.2, preCoolTempC: -20, tankTempC: 89, flowRateGps: 75 });
  assert.equal(bad.valid, false);
  assert.equal(bad.violations.length, 4);
});

test('09. Regulatory scope classifier detects EU NIS2 Essential + Seveso Upper-Tier (>=50t)', () => {
  const scope = classifyFacilityScope({
    id: 'test-eu',
    jurisdiction: 'EU',
    facilityType: 'ELECTROLYZER_PLANT',
    electrolyzerCapacityMw: 100,
    onSiteStorageKg: 55000,
    employeeCount: 300,
    annualTurnoverEur: 120_000_000,
    rfnboEligible: true,
  });
  assert.equal(scope.nis2Class, 'ESSENTIAL_ENTITY_ANNEX_I_1E');
  assert.equal(scope.sevesoTier, 'UPPER_TIER_50T');
  assert.equal(scope.hazardTier, 'TIER_1_CATASTROPHIC_UPPER');
  assert.ok(scope.frameworks.includes('EU RED III RFNBO (2023/1184)'));
});

test('10. Regulatory scope classifier detects US OSHA PSM & EPA RMP (>=4,536 kg / 10,000 lb)', () => {
  const scope = classifyFacilityScope({
    id: 'test-us',
    jurisdiction: 'US',
    facilityType: 'HRS_REFUELING',
    onSiteStorageKg: 4600,
    ira45vClaimed: true,
  });
  assert.equal(scope.oshaPsmTriggered, true);
  assert.equal(scope.epaRmpTriggered, true);
  assert.equal(scope.nis2Class, 'OUT_OF_SCOPE');
  assert.ok(scope.frameworks.includes('NFPA 2 (Hydrogen Technologies Code)'));
});

// =========================================================================
// 2. Auth, Health, RBAC & Seeded Overview (Tests 11-16)
// =========================================================================

test('11. Public /health and /.well-known/jwks.json respond with valid Ed25519 JWKS', async () => {
  const h = await adminClient.health();
  assert.equal(h.status, 200);
  assert.equal(h.data.product, 'H2SecForge');
  assert.equal(h.data.facilities, 2);

  const jwks = await adminClient.getJwks();
  assert.equal(jwks.status, 200);
  assert.ok(Array.isArray(jwks.data.keys) && jwks.data.keys.length >= 1);
  assert.equal(jwks.data.keys[0].crv, 'Ed25519');
});

test('12. Unauthenticated API request returns HTTP 401', async () => {
  const anon = new H2SecForgeClient({ baseUrl });
  const res = await anon.getOverview();
  assert.equal(res.status, 401);
});

test('13. Auditor role can read overview/controls but is forbidden (403) from mutations', async () => {
  const ov = await auditorClient.getOverview();
  assert.equal(ov.status, 200);
  assert.equal(ov.data.kpis.auditChainValid, true);

  const mut = await auditorClient.registerFacility({ name: 'Unauthorized Plant' });
  assert.equal(mut.status, 403);
});

test('14. Operator role cannot execute admin-only key rotation or emergency freeze (403)', async () => {
  const freeze = await operatorClient.toggleEmergencyFreeze(true, 'Not allowed');
  assert.equal(freeze.status, 403);

  const res = await fetch(`${baseUrl}/api/v1/keys/rotate`, {
    method: 'POST',
    headers: { 'x-api-key': OPERATOR_KEY },
  });
  assert.equal(res.status, 403);
});

test('15. OpenAPI 3.1 sanitizes malicious Host header injection', async () => {
  assert.equal(sanitizeHostHeader('evil.com"><script>alert(1)</script>', 'safe:4160'), 'safe:4160');
  const res = await fetch(`${baseUrl}/api/v1/openapi.json`);
  assert.equal(res.status, 200);
  const spec = await res.json();
  assert.equal(spec.openapi, '3.1.0');
  assert.ok(spec.paths['/api/v1/facilities/{id}/safety-gate']);
});

test('16. Domain validators HTTP endpoint inspects multiple identifiers in one call', async () => {
  const res = await fetch(`${baseUrl}/api/v1/validators/inspect`, {
    method: 'POST',
    headers: { 'x-api-key': OPERATOR_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      eicCode: generateEicCode('21W000000H2INS1'),
      hrsStationId: 'NL*H2P*H00088',
      usFacilityId: 'H2H-US-CA-00105',
      electrolyzerAssetId: 'ELZ-SOEC-HT01-0009',
      atexCertificateId: 'IECEx PTB 24.0018X',
      atexGasGroup: 'IIC',
      atexTempClass: 'T1',
      saeProfile: 'H70-HD',
      saeTelemetry: { measuredMpa: 80, preCoolTempC: -37, tankTempC: 72, flowRateGps: 110 },
    }),
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.results.eicCode.valid, true);
  assert.equal(body.results.hrsStationId.valid, true);
  assert.equal(body.results.usFacilityId.valid, true);
  assert.equal(body.results.electrolyzerAssetId.valid, true);
  assert.equal(body.results.atex.hydrogenSafe, true);
  assert.equal(body.results.saeJ2601.valid, true);
});

// =========================================================================
// 3. Facility Registration & 5-Hard-Block Safety-PLC / ATEX Gate (Tests 17-24)
// =========================================================================

let testFacilityId;

test('17. Register new Hybrid Electrolyzer+HRS Facility issues offline-verifiable H2SC1 certificate', async () => {
  const eic = generateEicCode('21W000000H2NEW1');
  const res = await operatorClient.registerFacility({
    name: 'Rotterdam Port 60 MW PEM + H70 Hub',
    jurisdiction: 'EU_US_DUAL',
    facilityType: 'HYBRID_ELECTROLYZER_HRS',
    eicCode: eic,
    hrsStationId: 'NL*RTM*H00701',
    usFacilityId: '110099887766',
    electrolyzerAssetId: 'ELZ-PEM-RTM1-0001',
    electrolyzerCapacityMw: 60,
    onSiteStorageKg: 52000,
    dailyOutputKg: 24000,
    employeeCount: 180,
    annualTurnoverEur: 95_000_000,
    rfnboEligible: true,
    ira45vClaimed: true,
  });
  assert.equal(res.status, 201);
  testFacilityId = res.data.facility.id;
  assert.equal(res.data.facility.scope.sevesoTier, 'UPPER_TIER_50T');
  assert.equal(res.data.facility.scope.oshaPsmTriggered, true);

  const ver = await adminClient.verifyCertificateOffline(res.data.certificate.token, 'H2SC1');
  assert.equal(ver.valid, true);
  assert.equal(ver.payload.facilityId, testFacilityId);
});

test('18. Facility registration rejects invalid EIC Mod-37 check digit (400)', async () => {
  const res = await operatorClient.registerFacility({
    name: 'Bad EIC Plant',
    eicCode: '21W000000H2NEW1Z',
  });
  assert.equal(res.status, 400);
});

test('19. Safety-PLC Gate PASSES when all 5 Hydrogen safety invariants hold & signs H2SG1', async () => {
  const res = await operatorClient.evaluateSafetyGate(testFacilityId, {
    h2InO2TripPct: 1.0,
    o2InH2TripPct: 1.0,
    gasCrossoverHardwiredSis: true,
    gasSisSil: 3,
    safetyPlcAirGapped: true,
    keySwitchLockedRun: true,
    controlPlaneAuthenticated: true,
    rogueCellularModemPresent: false,
    atexZone: 'ZONE_1',
    atexCertificateId: 'IECEx PTB 24.0018X',
    atexGasGroup: 'IIC',
    atexTempClass: 'T1',
    h2LeakTripPct: 1.0,
    ventilationInterlocked: true,
    hasHighPressureDispensing: true,
    saeProfile: 'H70-HD',
    maxConfiguredMpa: 85.0,
    preCoolTempC: -38,
    maxTankTempCutoffC: 82,
    maxFlowRateGps: 115,
    mechanicalPrvVerified: true,
    irdaTamperAbortEnabled: true,
    isElectrolyzer: true,
    stackDpInterlock: true,
    autoN2PurgeVerified: true,
    rectifierEmergencyDcDisconnect: true,
    remoteBypassDisabled: true,
    opticalFlameDetectorPresent: true,
  });
  assert.equal(res.status, 200);
  assert.equal(res.data.gate.decision, 'APPROVED');
  assert.equal(res.data.gate.hardBlockCount, 0);
  const ver = await adminClient.verifyCertificateOffline(res.data.certificate.token, 'H2SG1');
  assert.equal(ver.valid, true);
});

test('20. Safety-PLC Gate triggers HB-H2-01 (Gas-Crossover SIS >2.0% LFL or software bypass)', async () => {
  const res = await operatorClient.evaluateSafetyGate(testFacilityId, {
    h2InO2TripPct: 2.8,
    gasCrossoverHardwiredSis: false,
    gasSisSil: 1,
    safetyPlcAirGapped: true,
    keySwitchLockedRun: true,
    controlPlaneAuthenticated: true,
    atexZone: 'ZONE_1',
    atexCertificateId: 'IECEx PTB 24.0018X',
    atexGasGroup: 'IIC',
    atexTempClass: 'T1',
    ventilationInterlocked: true,
    saeProfile: 'H70-T40',
    mechanicalPrvVerified: true,
    irdaTamperAbortEnabled: true,
    stackDpInterlock: true,
    autoN2PurgeVerified: true,
    rectifierEmergencyDcDisconnect: true,
    remoteBypassDisabled: true,
  });
  assert.equal(res.status, 423);
  assert.ok(res.data.gate.hardBlocks.some((b) => b.code === 'HB-H2-01'));
});

test('21. Safety-PLC Gate triggers HB-H2-02 (Rogue cellular modem / unlocked key-switch)', async () => {
  const res = await operatorClient.evaluateSafetyGate(testFacilityId, {
    h2InO2TripPct: 1.0,
    gasCrossoverHardwiredSis: true,
    gasSisSil: 2,
    safetyPlcAirGapped: true,
    keySwitchLockedRun: false,
    controlPlaneAuthenticated: true,
    rogueCellularModemPresent: true,
    atexZone: 'ZONE_1',
    atexCertificateId: 'IECEx PTB 24.0018X',
    atexGasGroup: 'IIC',
    atexTempClass: 'T1',
    ventilationInterlocked: true,
    saeProfile: 'H70-T40',
    mechanicalPrvVerified: true,
    irdaTamperAbortEnabled: true,
    stackDpInterlock: true,
    autoN2PurgeVerified: true,
    rectifierEmergencyDcDisconnect: true,
    remoteBypassDisabled: true,
  });
  assert.equal(res.status, 423);
  assert.ok(res.data.gate.hardBlocks.some((b) => b.code === 'HB-H2-02'));
});

test('22. Safety-PLC Gate triggers HB-H2-03 (ATEX Group IIB unsafe for Hydrogen in Zone 1)', async () => {
  const res = await operatorClient.evaluateSafetyGate(testFacilityId, {
    h2InO2TripPct: 1.0,
    gasCrossoverHardwiredSis: true,
    gasSisSil: 2,
    safetyPlcAirGapped: true,
    keySwitchLockedRun: true,
    controlPlaneAuthenticated: true,
    atexZone: 'ZONE_1',
    atexCertificateId: 'DEKRA 24ATEX0142X',
    atexGasGroup: 'IIB',
    atexTempClass: 'T1',
    ventilationInterlocked: true,
    saeProfile: 'H70-T40',
    mechanicalPrvVerified: true,
    irdaTamperAbortEnabled: true,
    stackDpInterlock: true,
    autoN2PurgeVerified: true,
    rectifierEmergencyDcDisconnect: true,
    remoteBypassDisabled: true,
  });
  assert.equal(res.status, 423);
  assert.ok(res.data.gate.hardBlocks.some((b) => b.code === 'HB-H2-03'));
});

test('23. Safety-PLC Gate triggers HB-H2-04 (SAE J2601 missing IrDA tamper abort / over-temp)', async () => {
  const res = await operatorClient.evaluateSafetyGate(testFacilityId, {
    h2InO2TripPct: 1.0,
    gasCrossoverHardwiredSis: true,
    gasSisSil: 2,
    safetyPlcAirGapped: true,
    keySwitchLockedRun: true,
    controlPlaneAuthenticated: true,
    atexZone: 'ZONE_1',
    atexCertificateId: 'IECEx PTB 24.0018X',
    atexGasGroup: 'IIC',
    atexTempClass: 'T1',
    ventilationInterlocked: true,
    hasHighPressureDispensing: true,
    saeProfile: 'H70-T40',
    maxTankTempCutoffC: 92,
    mechanicalPrvVerified: true,
    irdaTamperAbortEnabled: false,
    stackDpInterlock: true,
    autoN2PurgeVerified: true,
    rectifierEmergencyDcDisconnect: true,
    remoteBypassDisabled: true,
  });
  assert.equal(res.status, 423);
  assert.ok(res.data.gate.hardBlocks.some((b) => b.code === 'HB-H2-04'));
});

test('24. Safety-PLC Gate triggers HB-H2-05 (Missing Stack ΔP / Auto N2-Purge / Remote Bypass Lockout)', async () => {
  const res = await operatorClient.evaluateSafetyGate(testFacilityId, {
    h2InO2TripPct: 1.0,
    gasCrossoverHardwiredSis: true,
    gasSisSil: 2,
    safetyPlcAirGapped: true,
    keySwitchLockedRun: true,
    controlPlaneAuthenticated: true,
    atexZone: 'ZONE_1',
    atexCertificateId: 'IECEx PTB 24.0018X',
    atexGasGroup: 'IIC',
    atexTempClass: 'T1',
    ventilationInterlocked: true,
    saeProfile: 'H70-T40',
    mechanicalPrvVerified: true,
    irdaTamperAbortEnabled: true,
    isElectrolyzer: true,
    stackDpInterlock: false,
    autoN2PurgeVerified: false,
    rectifierEmergencyDcDisconnect: true,
    remoteBypassDisabled: false,
  });
  assert.equal(res.status, 423);
  assert.ok(res.data.gate.hardBlocks.some((b) => b.code === 'HB-H2-05'));
});

// =========================================================================
// 4. Signed Firmware OTA Gate, Freeze Kill-Switch & Middleware (Tests 25-30)
// =========================================================================

function validFirmwarePayload() {
  return {
    targetAssetId: 'ELZ-PEM-RTM1-0001',
    firmwareVersion: '4.2.1-sil3',
    signatureAlgorithm: 'Ed25519',
    signatureVerified: true,
    sha256Digest: 'a'.repeat(64),
    sbomFormat: 'CycloneDX-1.6',
    sbomDigest: 'b'.repeat(64),
    cisaKevCount: 0,
    criticalCveCount: 0,
    hilTestPassed: true,
    hilEsdTripMs: 210,
    canaryPercent: 5,
    stackPressureBarG: 0.2,
    activeFuelingInProgress: false,
    n2InertedMaintenanceState: true,
    requestedBy: 'alice.eng@rotterdamh2.eu',
    approvedBy: 'bob.safety@rotterdamh2.eu',
    approverTotpCode: generateTotpCode(TOTP_SECRET),
  };
}

test('25. Firmware OTA Gate APPROVES depressurized N2-inerted signed firmware with 2FA & signs H2FW1', async () => {
  const res = await operatorClient.evaluateFirmwareGate(testFacilityId, validFirmwarePayload());
  assert.equal(res.status, 200);
  assert.equal(res.data.gate.decision, 'APPROVED');
  const ver = await adminClient.verifyCertificateOffline(res.data.certificate.token, 'H2FW1');
  assert.equal(ver.valid, true);
});

test('26. Firmware OTA Gate BLOCKS pressurized stack (>1 bar(g)) or active fueling (423)', async () => {
  const p = validFirmwarePayload();
  p.stackPressureBarG = 30.0;
  p.activeFuelingInProgress = true;
  p.n2InertedMaintenanceState = false;
  const res = await operatorClient.evaluateFirmwareGate(testFacilityId, p);
  assert.equal(res.status, 423);
  assert.ok(res.data.gate.blocks.some((b) => b.code === 'FW-PRESSURIZED-OP'));
});

test('27. Firmware OTA Gate BLOCKS self-approval, bad TOTP, CISA KEV, slow HIL (>500ms), canary >10%', async () => {
  const p = validFirmwarePayload();
  p.approvedBy = p.requestedBy;
  p.approverTotpCode = '000000';
  p.cisaKevCount = 1;
  p.hilEsdTripMs = 850;
  p.canaryPercent = 25;
  const res = await operatorClient.evaluateFirmwareGate(testFacilityId, p);
  assert.equal(res.status, 423);
  const codes = res.data.gate.blocks.map((b) => b.code);
  assert.ok(codes.includes('FW-DUAL-CONTROL'));
  assert.ok(codes.includes('FW-2FA'));
  assert.ok(codes.includes('FW-VULN'));
  assert.ok(codes.includes('FW-HIL-ESD'));
  assert.ok(codes.includes('FW-CANARY'));
});

test('28. Global Emergency Freeze Kill-Switch blocks even valid OTA with HTTP 451', async () => {
  const on = await adminClient.toggleEmergencyFreeze(true, 'H2 sensor excursion in Bay B');
  assert.equal(on.status, 200);
  assert.equal(on.data.emergencyFreeze.active, true);

  const blocked = await operatorClient.evaluateFirmwareGate(testFacilityId, validFirmwarePayload());
  assert.equal(blocked.status, 451);
  assert.ok(blocked.data.gate.blocks.some((b) => b.code === 'FW-FREEZE'));

  const off = await adminClient.toggleEmergencyFreeze(false);
  assert.equal(off.status, 200);
  assert.equal(off.data.emergencyFreeze.active, false);
});

test('29. SDK Express/Connect Release-Gate Middleware allows APPROVED & blocks 423', async () => {
  const mw = createReleaseGateMiddleware(operatorClient, { facilityId: testFacilityId });
  let nextCalled = false;
  const mockResOk = { statusCode: 200, setHeader() {}, end() {} };
  await mw({ body: validFirmwarePayload() }, mockResOk, () => { nextCalled = true; });
  assert.equal(nextCalled, true);

  let endedBody = '';
  const mockResFail = { statusCode: 200, setHeader() {}, end(b) { endedBody = b; } };
  const bad = validFirmwarePayload();
  bad.stackPressureBarG = 40;
  await mw({ body: bad }, mockResFail, () => { throw new Error('Should not call next'); });
  assert.equal(mockResFail.statusCode, 423);
  assert.equal(JSON.parse(endedBody).blocked, true);
});

test('30. SDK Release-Gate Middleware returns 451 during Emergency Freeze', async () => {
  await adminClient.toggleEmergencyFreeze(true, 'Middleware freeze test');
  const mw = createReleaseGateMiddleware(operatorClient, { facilityId: testFacilityId });
  const mockRes = { statusCode: 200, setHeader() {}, end() {} };
  await mw({ body: validFirmwarePayload() }, mockRes, () => { throw new Error('Should not pass during freeze'); });
  assert.equal(mockRes.statusCode, 451);
  await adminClient.toggleEmergencyFreeze(false);
});

// =========================================================================
// 5. RFNBO & US IRA §45V BigInt Telemetry Engine (Tests 31-35)
// =========================================================================

test('31. RFNBO & IRA §45V Tier 1 ($3.00/kg) exact BigInt math & H2RF1 certificate', async () => {
  const res = await operatorClient.verifyRfnboBatch(testFacilityId, {
    biddingZone: 'NL',
    hydrogenKg: 2000,
    electricityKwh: 104000, // 52,000 Wh/kg
    renewableSharePct: 100,
    gridEmissionFactorGPerKwh: 0,
    embodiedGPerKg: 200,
    hourlyCorrelationVerified: true,
    biddingZoneMatched: true,
    meterCalibrationValid: true,
    meterSignatureVerified: true,
  });
  assert.equal(res.status, 201);
  const b = res.data.batch;
  assert.equal(b.specificEnergyWhPerKg, '52000');
  assert.equal(b.totalCarbonIntensityGPerKg, '200');
  assert.equal(b.rfnboQualified, true);
  assert.equal(b.ira45vTier, 'TIER_1_300C');
  assert.equal(b.total45vCreditUsdCents, '600000'); // 2,000 kg * $3.00 = $6,000.00 = 600,000 cents

  const ver = await adminClient.verifyCertificateOffline(res.data.certificate.token, 'H2RF1');
  assert.equal(ver.valid, true);
});

test('32. RFNBO engine rejects high-carbon grid mix exceeding 3,380 g CO2e/kg ceiling', async () => {
  const res = await operatorClient.verifyRfnboBatch(testFacilityId, {
    biddingZone: 'DE-LU',
    hydrogenKg: 1000,
    electricityKwh: 55000, // 55 kWh/kg
    renewableSharePct: 75, // 25% grid @ 350 g/kWh => 4,812 g/kg grid + 200 embodied = 5,012 g/kg
    gridEmissionFactorGPerKwh: 350,
    embodiedGPerKg: 200,
    hourlyCorrelationVerified: true,
    biddingZoneMatched: true,
    meterCalibrationValid: true,
    meterSignatureVerified: true,
  });
  assert.equal(res.status, 201);
  assert.equal(res.data.batch.rfnboQualified, false);
  assert.equal(res.data.batch.ira45vTier, 'INELIGIBLE');
  assert.equal(res.data.batch.total45vCreditUsdCents, '0');
});

test('33. RFNBO engine catches thermodynamic meter-tampering (<35 kWh/kg LHV violation)', async () => {
  const res = await operatorClient.verifyRfnboBatch(testFacilityId, {
    hydrogenKg: 1000,
    electricityKwh: 20000, // 20 kWh/kg is physically impossible (below 33.33 kWh/kg LHV!)
    renewableSharePct: 100,
    embodiedGPerKg: 100,
    hourlyCorrelationVerified: true,
    biddingZoneMatched: true,
    meterCalibrationValid: true,
    meterSignatureVerified: true,
  });
  assert.equal(res.status, 201);
  assert.equal(res.data.batch.rfnboQualified, false);
  assert.ok(res.data.batch.integrityFailures.some((f) => /Thermodynamic meter-tamper/.test(f)));
});

test('34. RFNBO engine rejects unverified hourly correlation & strips 45V credit', async () => {
  const res = await operatorClient.verifyRfnboBatch(testFacilityId, {
    hydrogenKg: 500,
    electricityKwh: 26000,
    renewableSharePct: 100,
    embodiedGPerKg: 150,
    hourlyCorrelationVerified: false,
    biddingZoneMatched: true,
    meterCalibrationValid: true,
    meterSignatureVerified: true,
  });
  assert.equal(res.status, 201);
  assert.equal(res.data.batch.rfnboQualified, false);
  assert.equal(res.data.batch.total45vCreditUsdCents, '0');
});

test('35. IRA §45V Tier 2 ($1.00/kg) exact calculation for 1,200 g CO2e/kg batch', async () => {
  const res = await operatorClient.verifyRfnboBatch(testFacilityId, {
    hydrogenKg: 1000,
    electricityKwh: 50000, // 50 kWh/kg
    renewableSharePct: 95, // 5% grid @ 400 g/kWh => 1,000 g/kg + 200 embodied = 1,200 g/kg
    gridEmissionFactorGPerKwh: 400,
    embodiedGPerKg: 200,
    hourlyCorrelationVerified: true,
    biddingZoneMatched: true,
    meterCalibrationValid: true,
    meterSignatureVerified: true,
  });
  assert.equal(res.status, 201);
  assert.equal(res.data.batch.totalCarbonIntensityGPerKg, '1200');
  assert.equal(res.data.batch.rfnboQualified, true);
  assert.equal(res.data.batch.ira45vTier, 'TIER_2_100C');
  assert.equal(res.data.batch.total45vCreditUsdCents, '100000'); // $1,000.00
});

// =========================================================================
// 6. Incident Studio, 18-Control Matrix, Waivers, Vendors & Audit Pack (Tests 36-42)
// =========================================================================

test('36. Incident Studio computes exact statutory clocks (15m/24h/72h) & BigInt USD/EUR exposure + H2IN1', async () => {
  const res = await operatorClient.declareIncident(testFacilityId, {
    title: 'Unauthorized Modbus Write Attempt to Stack-2 Rectifier PLC',
    severity: 'CRITICAL',
    h2ReleaseDetected: false,
    esdActivated: true,
    estimatedOutageHours: 48,
    h2PriceUsdPerKg: 7.0,
    willfulViolationCount: 2,
    compromised45vKg: 10000,
  });
  assert.equal(res.status, 201);
  const inc = res.data.incident;
  assert.ok(inc.deadlines.ahjFireDeptImmediate15m);
  assert.ok(inc.deadlines.euNis2EarlyWarning24h);
  assert.ok(inc.deadlines.euNis2CsirtNotification72h);
  // NIS2 floor max(€10M, 2% of €95M = €1.9M) => €10,000,000.00 = 1_000_000_000 cents
  assert.equal(inc.exposure.nis2StatutoryCeilingEurCents, '1000000000');
  // 45V recapture = 10,000 kg * 300 cents = 3,000,000 cents
  assert.equal(inc.exposure.recapture45vUsdCents, '3000000');
  const ver = await adminClient.verifyCertificateOffline(res.data.certificate.token, 'H2IN1');
  assert.equal(ver.valid, true);
});

test('37. Non-Waivable Safety Invariant H2-01..H2-04 CANNOT be waived via control PATCH or waivers API (423)', async () => {
  const patchRes = await operatorClient.assessControl(testFacilityId, 'H2-01', { status: 'WAIVED' });
  assert.equal(patchRes.status, 423);

  const wvrRes = await fetch(`${baseUrl}/api/v1/facilities/${testFacilityId}/waivers`, {
    method: 'POST',
    headers: { 'x-api-key': ADMIN_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ controlId: 'H2-03', justification: 'Attempting illegal ATEX IIC waiver' }),
  });
  assert.equal(wvrRes.status, 423);
});

test('38. Non-safety control H2-16 CAN receive time-bound Admin risk waiver with H2WV1 certificate', async () => {
  const wvrRes = await fetch(`${baseUrl}/api/v1/facilities/${testFacilityId}/waivers`, {
    method: 'POST',
    headers: { 'x-api-key': ADMIN_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      controlId: 'H2-16',
      justification: 'Facility uses gaseous tube-trailers only; cryogenic LH2 tank commissioning pending Q3.',
      compensatingControls: 'Daily pressure-relief inspection & perimeter H2 sensors',
    }),
  });
  assert.equal(wvrRes.status, 201);
  const body = await wvrRes.json();
  const ver = await adminClient.verifyCertificateOffline(body.certificate.token, 'H2WV1');
  assert.equal(ver.valid, true);
});

test('39. Control Audit Regression Gate flags PASS -> FAIL transitions', async () => {
  const p1 = await operatorClient.assessControl(testFacilityId, 'H2-06', { status: 'PASS', notes: 'OPC-UA SignAndEncrypt ok' });
  assert.equal(p1.status, 200);
  assert.equal(p1.data.regressionDetected, false);

  const p2 = await operatorClient.assessControl(testFacilityId, 'H2-06', { status: 'FAIL', notes: 'Unauthenticated Modbus port 502 found' });
  assert.equal(p2.status, 200);
  assert.equal(p2.data.regressionDetected, true);
  assert.equal(p2.data.summary.regressions.length, 1);
  assert.equal(p2.data.summary.auditReady, false);

  // Restore to PASS
  await operatorClient.assessControl(testFacilityId, 'H2-06', { status: 'PASS', notes: 'Port 502 blocked on firewall' });
});

test('40. OEM Vendor Attestation issues offline-verifiable H2VN1 certificate', async () => {
  const res = await fetch(`${baseUrl}/api/v1/facilities/${testFacilityId}/vendors`, {
    method: 'POST',
    headers: { 'x-api-key': OPERATOR_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      vendorName: 'Linde / ITM Power PEM & H70 Dispenser OEM',
      equipmentType: 'H70_DISPENSER_AND_PEM_STACK',
      iec62443Certified: true,
      sbomDelivered: true,
      atexGroupIicCertified: true,
      remoteBackdoorFreeAttested: true,
    }),
  });
  assert.equal(res.status, 201);
  const body = await res.json();
  const ver = await adminClient.verifyCertificateOffline(body.certificate.token, 'H2VN1');
  assert.equal(ver.valid, true);
});

test('41. Signed Audit Pack issues offline-verifiable H2PA1 certificate with audit chain headHash', async () => {
  const res = await operatorClient.issueAuditPack(testFacilityId);
  assert.equal(res.status, 201);
  const ver = await adminClient.verifyCertificateOffline(res.data.certificate.token, 'H2PA1');
  assert.equal(ver.valid, true);
  assert.match(ver.payload.auditHeadHash, /^[a-f0-9]{64}$/);
});

test('42. Ed25519 Signing Key Rotation preserves offline verification of BOTH pre-rotation & post-rotation certs', async () => {
  const prePack = await operatorClient.issueAuditPack(testFacilityId);
  const rotRes = await fetch(`${baseUrl}/api/v1/keys/rotate`, {
    method: 'POST',
    headers: { 'x-api-key': ADMIN_KEY },
  });
  assert.equal(rotRes.status, 200);
  const rotBody = await rotRes.json();
  assert.ok(rotBody.totalKeysInJwks >= 2);

  const postPack = await operatorClient.issueAuditPack(testFacilityId);
  assert.notEqual(prePack.data.certificate.kid, postPack.data.certificate.kid);

  const verPre = await adminClient.verifyCertificateOffline(prePack.data.certificate.token, 'H2PA1');
  const verPost = await adminClient.verifyCertificateOffline(postPack.data.certificate.token, 'H2PA1');
  assert.equal(verPre.valid, true);
  assert.equal(verPost.valid, true);
});

// =========================================================================
// 7. 10-Year AES-256-GCM AAD Vault, KEK Rotation, Legal Hold & 2FA Shred (Tests 43-47)
// =========================================================================

let vaultEvidenceId;

test('43. Vault stores AES-256-GCM evidence enforcing >=3,652-day (10-yr) retention & verifies SHA-256 on decrypt', async () => {
  const res = await fetch(`${baseUrl}/api/v1/vault/evidence`, {
    method: 'POST',
    headers: { 'x-api-key': OPERATOR_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      facilityId: testFacilityId,
      category: 'sil3-fat-report',
      filename: 'rotterdam-esd-fat.json',
      content: { esdMs: 192, sil: 3, inspector: 'DNV' },
      retentionDays: 100, // Should be floored up to 3,652 days!
    }),
  });
  assert.equal(res.status, 201);
  const created = await res.json();
  vaultEvidenceId = created.evidence.id;
  assert.equal(created.evidence.retentionDays, 3652);

  const getRes = await fetch(`${baseUrl}/api/v1/vault/evidence/${vaultEvidenceId}`, {
    headers: { 'x-api-key': AUDITOR_KEY },
  });
  assert.equal(getRes.status, 200);
  const retrieved = await getRes.json();
  assert.equal(JSON.parse(retrieved.content).esdMs, 192);
  assert.equal(retrieved.verifiedSha256, created.evidence.sha256);
});

test('44. Vault KEK Rotation re-wraps all items cleanly & preserves decryption integrity', async () => {
  const rot = await fetch(`${baseUrl}/api/v1/vault/rotate-kek`, {
    method: 'POST',
    headers: { 'x-api-key': ADMIN_KEY },
  });
  assert.equal(rot.status, 200);
  const rotBody = await rot.json();
  assert.notEqual(rotBody.previousKekId, rotBody.activeKekId);
  assert.ok(rotBody.rewrappedCount >= 2);

  const getRes = await fetch(`${baseUrl}/api/v1/vault/evidence/${vaultEvidenceId}`, {
    headers: { 'x-api-key': ADMIN_KEY },
  });
  assert.equal(getRes.status, 200);
  const item = await getRes.json();
  assert.equal(item.meta.kekId, rotBody.activeKekId);
  assert.equal(JSON.parse(item.content).sil, 3);
});

test('45. Vault Legal Hold blocks shred (423) and re-encrypts with live-metadata AAD', async () => {
  const hold = await fetch(`${baseUrl}/api/v1/vault/evidence/${vaultEvidenceId}/legal-hold`, {
    method: 'PATCH',
    headers: { 'x-api-key': ADMIN_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ legalHold: true }),
  });
  assert.equal(hold.status, 200);

  const shredAttempt = await fetch(`${baseUrl}/api/v1/vault/evidence/${vaultEvidenceId}/shred`, {
    method: 'POST',
    headers: { 'x-api-key': ADMIN_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      requestedBy: 'ops1',
      approver: 'cso1',
      totpCode: generateTotpCode(TOTP_SECRET),
      reason: 'Legal hold must block this attempt',
    }),
  });
  assert.equal(shredAttempt.status, 423);

  // Release legal hold for next test
  await fetch(`${baseUrl}/api/v1/vault/evidence/${vaultEvidenceId}/legal-hold`, {
    method: 'PATCH',
    headers: { 'x-api-key': ADMIN_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ legalHold: false }),
  });
});

test('46. Vault shred requires Dual-Control + valid 2FA TOTP during 10-year retention lock', async () => {
  const badTotp = await fetch(`${baseUrl}/api/v1/vault/evidence/${vaultEvidenceId}/shred`, {
    method: 'POST',
    headers: { 'x-api-key': ADMIN_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ requestedBy: 'ops1', approver: 'cso1', totpCode: '999999', reason: 'Duplicate erroneous upload cleanup' }),
  });
  assert.equal(badTotp.status, 403);

  const ok = await fetch(`${baseUrl}/api/v1/vault/evidence/${vaultEvidenceId}/shred`, {
    method: 'POST',
    headers: { 'x-api-key': ADMIN_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      requestedBy: 'ops1',
      approver: 'cso1',
      totpCode: generateTotpCode(TOTP_SECRET),
      reason: 'Superseded draft FAT file replaced by final signed DNV report',
    }),
  });
  assert.equal(ok.status, 200);
  const body = await ok.json();
  assert.equal(body.evidence.shredded, true);
});

test('47. Vault refuses retrieval of cryptographically shredded evidence', async () => {
  const res = await fetch(`${baseUrl}/api/v1/vault/evidence/${vaultEvidenceId}`, {
    headers: { 'x-api-key': ADMIN_KEY },
  });
  assert.equal(res.status, 500);
  const body = await res.json();
  assert.match(body.error, /shredded/i);
});

// =========================================================================
// 8. Zero-Leakage Regulator Portal, SSRF Webhooks, Exports, UI & CLI (Tests 48-55)
// =========================================================================

test('48. Zero-Leakage Regulator Portal authenticates H2PT1 + PIN, leaks zero secrets & supports JTI revocation', async () => {
  const issueRes = await fetch(`${baseUrl}/api/v1/portal/tokens`, {
    method: 'POST',
    headers: { 'x-api-key': ADMIN_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ facilityId: testFacilityId, pin: 'TUV-2026-H2', recipient: 'TÜV Rheinland Inspector', ttlHours: 24 }),
  });
  assert.equal(issueRes.status, 201);
  const { token, jti } = await issueRes.json();

  // Bad PIN fails
  const badPin = await fetch(`${baseUrl}/api/v1/portal/view`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token, pin: 'WRONG-PIN' }),
  });
  assert.equal(badPin.status, 401);

  // Good PIN succeeds and contains ZERO internal secrets
  const goodView = await fetch(`${baseUrl}/api/v1/portal/view`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token, pin: 'TUV-2026-H2' }),
  });
  assert.equal(goodView.status, 200);
  const rawView = await goodView.text();
  assert.equal(rawView.includes(ADMIN_KEY), false);
  assert.equal(rawView.includes(TOTP_SECRET), false);
  assert.equal(rawView.includes('ciphertextB64'), false);
  const parsed = JSON.parse(rawView);
  assert.equal(parsed.portalScope, 'ZERO_LEAKAGE_REGULATOR_VIEW');

  // Revoke JTI immediately invalidates token
  const rev = await fetch(`${baseUrl}/api/v1/portal/tokens/${jti}/revoke`, {
    method: 'POST',
    headers: { 'x-api-key': ADMIN_KEY },
  });
  assert.equal(rev.status, 200);

  const afterRevoke = await fetch(`${baseUrl}/api/v1/portal/view`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token, pin: 'TUV-2026-H2' }),
  });
  assert.equal(afterRevoke.status, 401);
});

test('49. SSRF Defense blocks localhost, RFC1918 private IPs, AWS metadata & IPv6 loopback on webhook registration', async () => {
  for (const badUrl of [
    'http://127.0.0.1:8080/hook',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.1/internal',
    'http://192.168.1.5/plc',
    'http://[::1]/hook',
    'http://localhost/admin',
    'file:///etc/passwd',
  ]) {
    assert.equal(validateWebhookUrl(badUrl).valid, false, `Should block ${badUrl}`);
  }
  const apiRes = await fetch(`${baseUrl}/api/v1/webhooks`, {
    method: 'POST',
    headers: { 'x-api-key': OPERATOR_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data/' }),
  });
  assert.equal(apiRes.status, 400);
});

test('50. Webhook registration redacts secret on GET & supports dual-secret rotation grace window', async () => {
  const reg = await fetch(`${baseUrl}/api/v1/webhooks`, {
    method: 'POST',
    headers: { 'x-api-key': OPERATOR_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'https://soc.example.com/h2secforge-hook', events: ['safety_gate.blocked', 'incident.declared'] }),
  });
  assert.equal(reg.status, 201);
  const created = await reg.json();
  const initialSecret = created.webhook.initialSecret;
  assert.ok(initialSecret.startsWith('whsec_'));

  // List redacts raw secret
  const listRes = await fetch(`${baseUrl}/api/v1/webhooks`, { headers: { 'x-api-key': AUDITOR_KEY } });
  const listText = await listRes.text();
  assert.equal(listText.includes(initialSecret), false);

  // Rotate secret
  const rotRes = await fetch(`${baseUrl}/api/v1/webhooks/${created.webhook.id}/rotate`, {
    method: 'POST',
    headers: { 'x-api-key': ADMIN_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ graceMinutes: 30 }),
  });
  assert.equal(rotRes.status, 200);
  const rotated = await rotRes.json();
  assert.equal(rotated.webhook.hasGraceSecret, true);
  assert.notEqual(rotated.webhook.newSecret, initialSecret);

  // Verify HMAC helper accepts both old & new secret during grace
  const bodyStr = '{"test":1}';
  const ts = Math.floor(Date.now() / 1000);
  const sig = crypto.createHmac('sha256', initialSecret).update(`${ts}.${bodyStr}`).digest('hex');
  assert.equal(verifyWebhookSignature(bodyStr, `t=${ts},v1=${sig}`, [rotated.webhook.newSecret, initialSecret]), true);
});

test('51. OWASP Formula-Neutralized UTF-8 BOM CSV Exporters neutralize =, +, -, @ injection cells', async () => {
  assert.equal(sanitizeCsvCell('=CMD("calc")'), "'=CMD(\"calc\")".includes(',') ? `"'=CMD(""calc"")"` : `"'=CMD(""calc"")"`);
  assert.ok(sanitizeCsvCell('+1+2').startsWith("'+"));
  assert.ok(sanitizeCsvCell('@SUM(A1)').startsWith("'@"));

  await operatorClient.assessControl(testFacilityId, 'H2-18', { status: 'PASS', notes: '=HYPERLINK("http://evil.test")' });
  const csvRes = await fetch(`${baseUrl}/api/v1/exports/controls.csv?facilityId=${testFacilityId}`, {
    headers: { 'x-api-key': AUDITOR_KEY },
  });
  assert.equal(csvRes.status, 200);
  const csvBuf = Buffer.from(await csvRes.arrayBuffer());
  assert.deepEqual([...csvBuf.subarray(0, 3)], [0xEF, 0xBB, 0xBF]); // Raw UTF-8 BOM bytes
  const csv = csvBuf.toString('utf8');
  assert.ok(csv.includes("'=HYPERLINK"));
});

test('52. Printable A4 HTML Compliance Dossier enforces SHA-256 CSP style hash with zero unsafe-inline', async () => {
  const res = await fetch(`${baseUrl}/api/v1/facilities/${testFacilityId}/dossier.html`, {
    headers: { 'x-api-key': AUDITOR_KEY },
  });
  assert.equal(res.status, 200);
  const csp = res.headers.get('content-security-policy');
  assert.ok(csp.includes(`'sha256-${DOSSIER_CSS_SHA256}'`));
  assert.equal(csp.includes('unsafe-inline'), false);
  const html = await res.text();
  assert.ok(html.includes('H2SecForge — Hydrogen OT Compliance Dossier'));
  assert.ok(html.includes('Rotterdam Port 60 MW PEM + H70 Hub'));
});

test('53. Tamper-evident SHA-256 Audit Chain passes verify API & detects in-place tampering', async () => {
  const res = await adminClient.verifyAuditChain();
  assert.equal(res.status, 200);
  assert.equal(res.data.valid, true);
  assert.ok(res.data.count >= 10);

  // Clone chain & tamper with 1 record to verify cryptographic detection
  const cloned = JSON.parse(JSON.stringify(app.store.getState().auditChain));
  cloned[0].summary = 'TAMPERED ENTRY';
  const bad = verifyAuditChain(cloned);
  assert.equal(bad.valid, false);
  assert.equal(bad.brokenAt, 0);
});

test('54. Operator Studio UI, Regulator Portal UI, Shadow-DOM Widget & Public Widget JSON serve cleanly', async () => {
  const ui = await fetch(`${baseUrl}/`);
  assert.equal(ui.status, 200);
  const uiCsp = ui.headers.get('content-security-policy');
  assert.ok(uiCsp.includes("script-src 'self'"));
  assert.equal(uiCsp.includes('unsafe-inline'), false);

  const portal = await fetch(`${baseUrl}/portal.html`);
  assert.equal(portal.status, 200);

  const widgetJs = await fetch(`${baseUrl}/widget.js`);
  assert.equal(widgetJs.status, 200);
  assert.equal(widgetJs.headers.get('access-control-allow-origin'), '*');

  const widgetJson = await fetch(`${baseUrl}/api/v1/widget/fac_nordhydro_01`);
  assert.equal(widgetJson.status, 200);
  const wData = await widgetJson.json();
  assert.equal(wData.facilityId, 'fac_nordhydro_01');
  assert.equal(wData.safetyGateDecision, 'APPROVED');

  const widgetBlocked = await fetch(`${baseUrl}/api/v1/widget/${testFacilityId}`);
  assert.equal(widgetBlocked.status, 200);
  const wBlocked = await widgetBlocked.json();
  assert.equal(wBlocked.safetyGateDecision, 'BLOCKED');
});

test('55. CLI validates EIC Mod-37, ATEX IIC & SAE J2601 cleanly via subprocess', () => {
  const cliPath = path.resolve(__dirname, '..', 'bin', 'h2secforge.js');
  const genOut = JSON.parse(execFileSync(process.execPath, [cliPath, 'gen-eic', '21W000000H2CLI1'], { encoding: 'utf8' }));
  const valOut = JSON.parse(execFileSync(process.execPath, [cliPath, 'validate-eic', genOut.eic], { encoding: 'utf8' }));
  assert.equal(valOut.valid, true);

  const atexOut = JSON.parse(execFileSync(process.execPath, [cliPath, 'validate-atex', 'IECEx PTB 24.0018X', 'IIC', 'T1'], { encoding: 'utf8' }));
  assert.equal(atexOut.hydrogenSafe, true);

  const saeOut = JSON.parse(execFileSync(process.execPath, [cliPath, 'validate-sae', 'H70-T40', '82', '-38', '75'], { encoding: 'utf8' }));
  assert.equal(saeOut.valid, true);
});
