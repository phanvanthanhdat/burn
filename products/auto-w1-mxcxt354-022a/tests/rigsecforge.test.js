import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createRigSecForgeServer } from '../src/server.js';
import { DataStore } from '../src/store.js';
import {
  computeTotp,
  verifyAuditChain,
  verifyCertificate,
} from '../src/security.js';
import {
  classifyOffshoreFacility,
  evaluateBopSafetyGate,
  evaluateFirmwareOtaGate,
  evaluateOffshoreIncident,
  evaluateOffshoreTelemetry,
  generateValidImoNumber,
  validateApiWellNumber,
  validateBseeComplexId,
  validateImoNumber,
  validateNordicUkFieldId,
  validateOffshoreAssetId,
} from '../src/rig-engine.js';
import { DOSSIER_STYLE_SHA256 } from '../src/exporters.js';
import { RigSecForgeClient, createRigReleaseGateMiddleware } from '../sdk/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '../bin/rigsecforge.js');

const TEST_API_KEY = 'rgsf_test_key_9f8e7d6c5b4a';
const TEST_TOTP_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

let app;
let baseUrl;
let client;

test.before(async () => {
  app = createRigSecForgeServer({
    apiKey: TEST_API_KEY,
    seedOptions: { totpSecret: TEST_TOTP_SECRET },
  });
  const started = await app.start(0, '127.0.0.1');
  baseUrl = started.baseUrl;
  client = new RigSecForgeClient({ baseUrl, apiKey: TEST_API_KEY });
});

test.after(async () => {
  if (app) await app.stop();
});

async function rawFetch(route, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.auth !== false && !headers['X-API-Key'] && !headers.Authorization) {
    headers['X-API-Key'] = TEST_API_KEY;
  }
  if (options.body !== undefined && typeof options.body !== 'string') {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(`${baseUrl}${route}`, {
    method: options.method || 'GET',
    headers,
    body:
      options.body === undefined
        ? undefined
        : typeof options.body === 'string'
          ? options.body
          : JSON.stringify(options.body),
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, ok: res.ok, headers: res.headers, text, json };
}

// =========================================================================
// 1. DOMAIN VALIDATORS & CLASSIFICATION ENGINE
// =========================================================================

test('01. API-14 Well Number validator accepts Federal OCS & rejects invalid codes', () => {
  const ok = validateApiWellNumber('60-817-40123-00-00');
  assert.equal(ok.valid, true);
  assert.equal(ok.isFederalOcs, true);
  assert.equal(ok.normalized, '60-817-40123-00-00');

  assert.equal(validateApiWellNumber('99-817-40123-00-00').valid, false);
  assert.equal(validateApiWellNumber('60-000-40123-00-00').valid, false);
  assert.equal(validateApiWellNumber('60-817-00000-00-00').valid, false);
  assert.equal(validateApiWellNumber('12345').valid, false);
});

test('02. BSEE OPID/Complex validator accepts valid IDs & rejects 00000', () => {
  const full = validateBseeComplexId('BSEE-OP-02481-C104');
  assert.equal(full.valid, true);
  assert.equal(full.operatorId, '02481');
  assert.equal(full.complexId, '104');

  const bare = validateBseeComplexId('02481');
  assert.equal(bare.valid, true);
  assert.equal(bare.normalized, 'BSEE-OP-02481');

  assert.equal(validateBseeComplexId('BSEE-OP-00000').valid, false);
  assert.equal(validateBseeComplexId('INVALID-ID').valid, false);
});

test('03. IMO Mod-10 check-digit generator & validator enforces checksum', () => {
  const imo = generateValidImoNumber('962152');
  const valid = validateImoNumber(imo);
  assert.equal(valid.valid, true);
  assert.equal(valid.normalized, imo);

  const badCheck = (valid.checkDigit + 1) % 10;
  const invalid = validateImoNumber(`IMO 962152${badCheck}`);
  assert.equal(invalid.valid, false);
  assert.match(invalid.error, /Invalid IMO Mod-10 check digit/);
});

test('04. Norway NPDID, UK NSTA & Offshore Asset ID validators', () => {
  assert.equal(validateNordicUkFieldId('NPDID-4481920').authority, 'NORWAY_HAVTIL_NPD');
  assert.equal(validateNordicUkFieldId('UKNSTA-CNS-2104').authority, 'UK_NSTA_HSE');
  assert.equal(validateNordicUkFieldId('BAD-123').valid, false);

  assert.equal(validateOffshoreAssetId('BOP-MUX-BLUE01').valid, true);
  assert.equal(validateOffshoreAssetId('FPSO-ESD-TUR01').valid, true);
  assert.equal(validateOffshoreAssetId('UNKNOWN-01-02').valid, false);
});

test('05. Offshore Facility classifier maps HPHT, Ultra-Deepwater & jurisdictional frameworks', () => {
  const drillship = classifyOffshoreFacility({
    facilityType: 'DRILLSHIP',
    jurisdiction: 'US_OCS',
    waterDepthMeters: 2450,
    wellPressurePsi: 14800,
    hydrocarbonInventoryTonnes: 320,
    h2sPresent: true,
    crewPob: 185,
  });
  assert.equal(drillship.isHpht, true);
  assert.equal(drillship.isUltraDeepwater, true);
  assert.equal(drillship.riskTier, 'CRITICAL_MAJOR_HAZARD_HPHT');
  assert.equal(drillship.sevesoStatus, 'SEVESO_UPPER_TIER_EQUIV');
  assert.ok(drillship.applicableFrameworks.includes('API STD 53 (BOP Well Control)'));
  assert.ok(drillship.applicableFrameworks.includes('US BSEE 30 CFR Part 250 (SEMS & Well Control)'));

  const norwayFpso = classifyOffshoreFacility({
    facilityType: 'FPSO_VESSEL',
    jurisdiction: 'NORWAY_NCS',
    waterDepthMeters: 350,
    wellPressurePsi: 5500,
    hydrocarbonInventoryTonnes: 80,
  });
  assert.equal(norwayFpso.riskTier, 'HIGH_TIER_OFFSHORE');
  assert.ok(norwayFpso.applicableFrameworks.includes('Norway Havtil / NORSOK Z-015 / NOROG 104 / D-010'));
  assert.ok(norwayFpso.applicableFrameworks.includes('SOLAS / ISGOTT Inert Gas System'));
});

// =========================================================================
// 2. SAFETY-PLC, FIRMWARE OTA, TELEMETRY & INCIDENT ENGINES
// =========================================================================

test('06. 5-Hard-Block BOP/Safety-PLC Gate passes clean input & blocks all 5 invariants', () => {
  const pass = evaluateBopSafetyGate({
    deadmanAutoshearActive: true,
    bopClosureTimeSec: 28,
    wanBopActuationEnabled: false,
    safetyPlcKeySwitch: 'RUN',
    iec62443Sl3Diode: true,
    rogueVsatCellularBridge: false,
    lmrpEqdInterlockActive: true,
    subseaScmAuthenticated: true,
    dualPressureBarrierVerified: true,
    h2sTripPpm: 25,
    lelTripPct: 35,
    delugeUnbypassed: true,
    fpsoIgsO2Pct: 3.8,
    tandemOffloadingEsdSec: 20,
  });
  assert.equal(pass.passed, true);
  assert.equal(pass.httpStatus, 200);
  assert.equal(pass.blocks.length, 0);

  const failAll = evaluateBopSafetyGate({
    deadmanAutoshearActive: false,
    bopClosureTimeSec: 52,
    wanBopActuationEnabled: true,
    safetyPlcKeySwitch: 'REMOTE',
    iec62443Sl3Diode: false,
    rogueVsatCellularBridge: true,
    lmrpEqdInterlockActive: false,
    subseaScmAuthenticated: false,
    dualPressureBarrierVerified: false,
    h2sTripPpm: 80,
    lelTripPct: 55,
    delugeUnbypassed: false,
    fpsoIgsO2Pct: 7.2,
    tandemOffloadingEsdSec: 42,
  });
  assert.equal(failAll.passed, false);
  assert.equal(failAll.httpStatus, 423);
  assert.deepEqual(
    failAll.blocks.map((b) => b.code),
    ['HB-RIG-01', 'HB-RIG-02', 'HB-RIG-03', 'HB-RIG-04', 'HB-RIG-05']
  );
});

test('07. Firmware OTA Gate enforces Ed25519/SHA256/SBOM/0-KEV/HIL<=500ms/Canary<=10%/Well-Safe & HTTP 451 freeze', () => {
  const validPayload = {
    firmwareVersion: 'bop-mux-v4.2.1',
    signatureAlg: 'ED25519',
    sha256Digest: 'a'.repeat(64),
    sbomFormat: 'CYCLONEDX-1.6',
    cisaKevCount: 0,
    criticalCveCount: 0,
    hilResponseMs: 220,
    canaryPct: 5,
    outOfHoleOrBarrierVerified: true,
    dualBarrierTested: true,
    lotoApplied: true,
  };
  const ok = evaluateFirmwareOtaGate(validPayload, false);
  assert.equal(ok.approved, true);
  assert.equal(ok.httpStatus, 200);

  const frozen = evaluateFirmwareOtaGate(validPayload, true);
  assert.equal(frozen.approved, false);
  assert.equal(frozen.httpStatus, 451);

  const bad = evaluateFirmwareOtaGate(
    { ...validPayload, signatureAlg: 'MD5', cisaKevCount: 1, hilResponseMs: 650, canaryPct: 25, lotoApplied: false },
    false
  );
  assert.equal(bad.approved, false);
  assert.equal(bad.httpStatus, 423);
  assert.ok(bad.reasons.length >= 5);
});

test('08. Exact BigInt Telemetry detects nominal, underpressure, spoof, kick, gas ESD, IGS & replay freeze', () => {
  const nominal = evaluateOffshoreTelemetry({
    bopAccumulatorPsi: 3150,
    wellheadAnnulusPsi: 4200,
    mudPitGainBbl: 1.5,
    flowOutMinusInPct: 0.4,
    h2sPpm: 0.5,
    lelPct: 1.5,
    fpsoTankO2Pct: 3.6,
    dailyProductionBopd: 45000,
    oilPriceUsdPerBbl: 78.5,
  });
  assert.equal(nominal.status, 'NOMINAL');
  assert.equal(nominal.cargoEconomics.dailyRevenueUsdCents, '353250000');

  const hazards = evaluateOffshoreTelemetry({
    bopAccumulatorPsi: 2400,
    wellheadAnnulusPsi: 29000,
    mudPitGainBbl: 14.5,
    h2sPpm: 60,
    lelPct: 45,
    fpsoTankO2Pct: 9.2,
  });
  const codes = hazards.anomalies.map((a) => a.code);
  assert.ok(codes.includes('BOP_ACCUM_UNDERPRESSURE'));
  assert.ok(codes.includes('WELLHEAD_PRESSURE_SPOOF'));
  assert.ok(codes.includes('WELL_KICK_DETECTED'));
  assert.ok(codes.includes('GAS_HAZARD_ESD_TRIP'));
  assert.ok(codes.includes('FPSO_IGS_EXPLOSION_HAZARD'));

  const replay = evaluateOffshoreTelemetry({
    bopAccumulatorPsi: 3150,
    wellheadAnnulusPsi: 4200,
    mudPitGainBbl: 1.5,
    previousSamples: [
      { bopAccumulatorPsi: 3150, wellheadAnnulusPsi: 4200, mudPitGainBbl: 1.5 },
      { bopAccumulatorPsi: 3150, wellheadAnnulusPsi: 4200, mudPitGainBbl: 1.5 },
    ],
  });
  assert.equal(replay.status, 'CRITICAL_REPLAY_TAMPER');
  assert.ok(replay.anomalies.some((a) => a.code === 'SENSOR_REPLAY_FREEZE_DETECTED'));
});

test('09. Exact BigInt Offshore Incident SLA clocks & statutory financial exposure math', () => {
  const res = evaluateOffshoreIncident({
    detectedAt: '2026-12-10T00:00:00.000Z',
    severity: 'CRITICAL',
    outageDays: 4,
    rigDayRateUsd: 500000,
    deferredBopd: 30000,
    oilPriceUsdPerBbl: 80,
    bseeViolationDays: 4,
    annualTurnoverEur: 1000000000, // EUR 1B -> 2% = EUR 20M > EUR 10M floor
  });
  assert.equal(res.clocks.length, 5);
  assert.equal(res.clocks[0].deadline, '2026-12-10T00:15:00.000Z');
  assert.equal(res.clocks[1].deadline, '2026-12-10T01:00:00.000Z');
  // BSEE: 4 * 5435200 = 21740800 cents; Rig: 4 * 500000 * 100 = 200000000; Prod: 4 * 30000 * 8000 = 960000000
  // Total USD cents = 1181740800
  assert.equal(res.financialExposure.bseePenaltyUsdCents, '21740800');
  assert.equal(res.financialExposure.rigSpreadOffHireUsdCents, '200000000');
  assert.equal(res.financialExposure.deferredProductionUsdCents, '960000000');
  assert.equal(res.financialExposure.totalUsdCents, '1181740800');
  assert.equal(res.financialExposure.totalEurCents, '2000000000');
});

// =========================================================================
// 3. HTTP API AUTH, FACILITIES, GATES, EMERGENCY FREEZE & TELEMETRY
// =========================================================================

test('10. Protected endpoints reject missing/invalid X-API-Key with HTTP 401; public discovery works', async () => {
  const unauth = await rawFetch('/api/v1/facilities', { auth: false });
  assert.equal(unauth.status, 401);

  const wrongKey = await rawFetch('/api/v1/facilities', {
    auth: false,
    headers: { 'X-API-Key': 'wrong-key' },
  });
  assert.equal(wrongKey.status, 401);

  const health = await rawFetch('/api/v1/health', { auth: false });
  assert.equal(health.status, 200);
  assert.equal(health.json.ok, true);
  assert.equal(health.json.service, 'RigSecForge');
  assert.equal(health.json.auditChainIntact, true);
});

test('11. POST /api/v1/facilities validates identifiers & signs offline-verifiable RGSC1 cert', async () => {
  const bad = await rawFetch('/api/v1/facilities', {
    method: 'POST',
    body: { name: 'Bad Rig', imoNumber: 'IMO 1234569' },
  });
  assert.equal(bad.status, 400);

  const validImo = generateValidImoNumber('981234');
  const created = await client.registerFacility({
    name: 'Atlantic Sentinel Semi-Sub MODU',
    facilityType: 'SEMISUB_MODU',
    jurisdiction: 'US_OCS',
    apiWellNumber: '60-817-49901-00-00',
    bseeComplexId: 'BSEE-OP-04120-C305',
    imoNumber: validImo,
    primaryAssetId: 'RIG-MODU-ATL01',
    waterDepthMeters: 1850,
    wellPressurePsi: 12500,
    hydrocarbonInventoryTonnes: 260,
  });
  assert.equal(created.status, 201);
  assert.equal(created.data.certificate.certType, 'RGSC1');

  const jwksRes = await client.getJwks();
  const offline = RigSecForgeClient.verifyCertificateOffline(
    created.data.certificate.token,
    jwksRes.data,
    { expectedPrefix: 'RGSC1' }
  );
  assert.equal(offline.valid, true);
  assert.equal(offline.payload.facilityId, created.data.facility.id);
});

test('12. POST /api/v1/gates/safety-plc returns HTTP 200 on PASS and HTTP 423 on Hard-Block with RGSG1 cert', async () => {
  const pass = await client.evaluateBopSafetyGate({
    facilityId: 'fac_gom_deepwater_01',
    bopClosureTimeSec: 30,
    safetyPlcKeySwitch: 'RUN',
    h2sTripPpm: 20,
    lelTripPct: 30,
    fpsoIgsO2Pct: 3.5,
  });
  assert.equal(pass.status, 200);
  assert.equal(pass.data.result.verdict, 'PASS');
  assert.equal(pass.data.certificate.certType, 'RGSG1');

  const blocked = await client.evaluateBopSafetyGate({
    facilityId: 'fac_gom_deepwater_01',
    safetyPlcKeySwitch: 'PROGRAM',
    wanBopActuationEnabled: true,
  });
  assert.equal(blocked.status, 423);
  assert.equal(blocked.data.result.verdict, 'BLOCKED');
  assert.ok(blocked.data.result.blocks.some((b) => b.code === 'HB-RIG-01'));
  assert.ok(blocked.data.result.blocks.some((b) => b.code === 'HB-RIG-02'));
});

test('13. POST /api/v1/gates/firmware-ota enforces HTTP 200 / 423 & Global Emergency Freeze HTTP 451', async () => {
  const goodOta = {
    facilityId: 'fac_gom_deepwater_01',
    firmwareVersion: 'esd-plc-v3.1.0',
    signatureAlg: 'ED25519',
    sha256Digest: 'b'.repeat(64),
    sbomFormat: 'CYCLONEDX-1.6',
    cisaKevCount: 0,
    criticalCveCount: 0,
    hilResponseMs: 180,
    canaryPct: 5,
    outOfHoleOrBarrierVerified: true,
    dualBarrierTested: true,
    lotoApplied: true,
  };
  const ok = await client.evaluateFirmwareOtaGate(goodOta);
  assert.equal(ok.status, 200);
  assert.equal(ok.data.certificate.certType, 'RGFW1');

  // Emergency Freeze rejects missing/bad TOTP
  const badFreeze = await client.toggleEmergencyFreeze({ active: true, totpCode: '000000' });
  assert.equal(badFreeze.status, 403);

  // Activate Emergency Freeze with valid RFC 6238 TOTP
  const totp = computeTotp(TEST_TOTP_SECRET);
  const freezeOn = await client.toggleEmergencyFreeze({
    active: true,
    reason: 'Suspected subsea telemetry spoof in GoM Block 817',
    totpCode: totp,
  });
  assert.equal(freezeOn.status, 200);
  assert.equal(freezeOn.data.emergencyFreeze, true);

  // OTA Gate must now return HTTP 451
  const blocked451 = await client.evaluateFirmwareOtaGate(goodOta);
  assert.equal(blocked451.status, 451);
  assert.equal(blocked451.data.result.verdict, 'EMERGENCY_FREEZE_ACTIVE');

  // Lift Emergency Freeze
  const freezeOff = await client.toggleEmergencyFreeze({ active: false, totpCode: computeTotp(TEST_TOTP_SECRET) });
  assert.equal(freezeOff.status, 200);
  assert.equal(freezeOff.data.emergencyFreeze, false);
});

test('14. POST /api/v1/telemetry/offshore & POST /api/v1/incidents sign RGCR1 & RGIN1 certificates', async () => {
  const tel = await client.evaluateOffshoreTelemetry({
    facilityId: 'fac_gom_deepwater_01',
    bopAccumulatorPsi: 3180,
    wellheadAnnulusPsi: 4400,
    mudPitGainBbl: 1.0,
    h2sPpm: 0.2,
    lelPct: 1.0,
    fpsoTankO2Pct: 3.4,
  });
  assert.equal(tel.status, 200);
  assert.equal(tel.data.result.status, 'NOMINAL');
  assert.equal(tel.data.certificate.certType, 'RGCR1');

  const inc = await client.recordIncident({
    facilityId: 'fac_gom_deepwater_01',
    title: 'Unauthorized VSAT bridge probe toward Drilling Cyber-Chair',
    severity: 'CRITICAL',
    outageDays: 2,
    rigDayRateUsd: 450000,
  });
  assert.equal(inc.status, 201);
  assert.equal(inc.data.certificate.certType, 'RGIN1');
  assert.equal(inc.data.evaluation.clocks.length, 5);
});

// =========================================================================
// 4. 18-CONTROL MATRIX, NON-WAIVABLE RIG-01..04 & 2FA WAIVERS
// =========================================================================

test('15. 18-Control Matrix rejects waivers on NON-WAIVABLE RIG-01..RIG-04 with HTTP 403', async () => {
  const totp = computeTotp(TEST_TOTP_SECRET);
  for (const ctrlId of ['RIG-01', 'RIG-02', 'RIG-03', 'RIG-04']) {
    const res = await rawFetch('/api/v1/waivers', {
      method: 'POST',
      body: {
        facilityId: 'fac_gom_deepwater_01',
        controlId: ctrlId,
        totpCode: totp,
        justification: 'Attempted safety bypass',
      },
    });
    assert.equal(res.status, 403);
    assert.equal(res.json.nonWaivable, true);
  }
});

test('16. Control regression fails Audit Regression Gate & valid 2FA waiver on RIG-11 restores gate', async () => {
  const failRes = await rawFetch('/api/v1/controls/fac_uk_platform_03/RIG-11', {
    method: 'PATCH',
    body: { status: 'FAIL', notes: 'USB kiosk scanner offline awaiting spare' },
  });
  assert.equal(failRes.status, 200);
  assert.equal(failRes.json.posture.auditRegressionGatePassed, false);
  assert.equal(failRes.json.posture.failCount, 1);

  // Bad TOTP rejected
  const badWaiver = await rawFetch('/api/v1/waivers', {
    method: 'POST',
    body: { facilityId: 'fac_uk_platform_03', controlId: 'RIG-11', totpCode: '123456' },
  });
  assert.equal(badWaiver.status, 403);

  // Valid TOTP issues RGWV1 waiver and restores gate
  const okWaiver = await rawFetch('/api/v1/waivers', {
    method: 'POST',
    body: {
      facilityId: 'fac_uk_platform_03',
      controlId: 'RIG-11',
      totpCode: computeTotp(TEST_TOTP_SECRET),
      durationDays: 14,
      justification: 'Physical USB port locks verified by OIM until replacement arrives',
    },
  });
  assert.equal(okWaiver.status, 201);
  assert.equal(okWaiver.json.certificate.certType, 'RGWV1');
  assert.equal(okWaiver.json.posture.auditRegressionGatePassed, true);
  assert.equal(okWaiver.json.posture.waivedCount, 1);
});

test('17. Contractor / BOP OEM attestation endpoint signs RGVN1 certificate', async () => {
  const res = await rawFetch('/api/v1/vendors', {
    method: 'POST',
    body: {
      name: 'Nordic Subsea ROV & Umbilical Controls AS',
      category: 'SUBSEA_INTEGRATOR',
      facilityId: 'fac_ncs_fpso_02',
      iec62443Certified: true,
    },
  });
  assert.equal(res.status, 201);
  assert.equal(res.json.certificate.certType, 'RGVN1');
});

// =========================================================================
// 5. 15-YEAR AES-256-GCM LIVE-METADATA AAD EVIDENCE VAULT
// =========================================================================

test('18. Vault enforces >=5,479-day retention, unseals cleanly & detects Live-Metadata AAD tampering', async () => {
  const sealed = await rawFetch('/api/v1/vault/evidence', {
    method: 'POST',
    body: {
      facilityId: 'fac_gom_deepwater_01',
      title: 'BSEE 30 CFR 250.734 Shear-Ram Calibration Log',
      category: 'BOP_TEST_LOG',
      retentionDays: 30, // must clamp up to >= 5479
      legalHold: false,
      content: { ramClosureSec: 27.4, accumulatorPsi: 3190 },
    },
  });
  assert.equal(sealed.status, 201);
  assert.ok(sealed.json.evidence.retentionDays >= 5479);
  const evId = sealed.json.evidence.id;

  // List never exposes ciphertext or KEK keyHex
  const list = await rawFetch('/api/v1/vault/evidence');
  assert.equal(list.status, 200);
  assert.equal(list.text.includes('ciphertextHex'), false);
  assert.equal(list.text.includes('keyHex'), false);

  // Clean unseal
  const unsealed = await rawFetch(`/api/v1/vault/evidence/${evId}/unseal`);
  assert.equal(unsealed.status, 200);
  assert.equal(unsealed.json.verifiedAad, true);
  assert.equal(JSON.parse(unsealed.json.content).ramClosureSec, 27.4);

  // Tamper live metadata directly in backing store -> GCM AAD must catch it (HTTP 409)
  const rawRec = app.store.data.vaultEvidence.find((e) => e.id === evId);
  const origCategory = rawRec.category;
  rawRec.category = 'TAMPERED_CATEGORY';
  const tampered = await rawFetch(`/api/v1/vault/evidence/${evId}/unseal`);
  assert.equal(tampered.status, 409);
  assert.equal(tampered.json.tamperDetected, true);
  rawRec.category = origCategory; // restore
});

test('19. Vault Legal Hold re-encrypts AAD, blocks shred (HTTP 423), KEK rotates cleanly & 2FA shred zeroes data', async () => {
  const sealed = await rawFetch('/api/v1/vault/evidence', {
    method: 'POST',
    body: {
      facilityId: 'fac_ncs_fpso_02',
      title: 'Havtil NOROG 104 Firewall Audit Snapshot',
      category: 'HAVTIL_AUDIT',
      legalHold: true,
      content: 'CONFIDENTIAL_OFFSHORE_SNAPSHOT_DATA',
    },
  });
  const evId = sealed.json.evidence.id;

  // KEK Rotation re-encrypts active records seamlessly
  const rot = await rawFetch('/api/v1/vault/rotate-kek', { method: 'POST', body: {} });
  assert.equal(rot.status, 200);
  assert.equal(rot.json.activeVersion, 2);
  assert.ok(rot.json.reEncryptedCount >= 2);

  // Verify unseal still succeeds on KEK v2
  const unsealV2 = await rawFetch(`/api/v1/vault/evidence/${evId}/unseal`);
  assert.equal(unsealV2.status, 200);
  assert.equal(unsealV2.json.evidence.kekVersion, 2);
  assert.equal(unsealV2.json.content, 'CONFIDENTIAL_OFFSHORE_SNAPSHOT_DATA');

  // Shred without 2FA rejected (HTTP 403)
  const noTotp = await rawFetch(`/api/v1/vault/evidence/${evId}/shred`, {
    method: 'POST',
    body: { totpCode: '000000' },
  });
  assert.equal(noTotp.status, 403);

  // Shred under Legal Hold blocked (HTTP 423)
  const holdBlocked = await rawFetch(`/api/v1/vault/evidence/${evId}/shred`, {
    method: 'POST',
    body: { totpCode: computeTotp(TEST_TOTP_SECRET) },
  });
  assert.equal(holdBlocked.status, 423);

  // Release Legal Hold (re-encrypts AAD) then shred cleanly
  const release = await rawFetch(`/api/v1/vault/evidence/${evId}/legal-hold`, {
    method: 'POST',
    body: { legalHold: false },
  });
  assert.equal(release.status, 200);
  assert.equal(release.json.evidence.legalHold, false);

  const shredded = await rawFetch(`/api/v1/vault/evidence/${evId}/shred`, {
    method: 'POST',
    body: { totpCode: computeTotp(TEST_TOTP_SECRET) },
  });
  assert.equal(shredded.status, 200);
  assert.equal(shredded.json.evidence.shredded, true);

  // Subsequent unseal returns HTTP 410 Gone
  const gone = await rawFetch(`/api/v1/vault/evidence/${evId}/unseal`);
  assert.equal(gone.status, 410);
});

// =========================================================================
// 6. ED25519 JWKS ROTATION, ZERO-LEAKAGE PORTAL & WEBHOOK SSRF GUARD
// =========================================================================

test('20. Ed25519 JWKS key rotation preserves historical cert verification & rejects tampered tokens', async () => {
  const packBefore = await client.sealAuditPack('fac_gom_deepwater_01');
  assert.equal(packBefore.status, 200);
  const oldToken = packBefore.data.certificate.token;

  const rotated = await rawFetch('/api/v1/keys/rotate', { method: 'POST', body: {} });
  assert.equal(rotated.status, 200);
  assert.equal(rotated.json.totalKeys, 2);

  const packAfter = await client.sealAuditPack('fac_gom_deepwater_01');
  assert.equal(packAfter.status, 200);
  const newToken = packAfter.data.certificate.token;

  const jwks = (await client.getJwks()).data;
  assert.equal(RigSecForgeClient.verifyCertificateOffline(oldToken, jwks, { expectedPrefix: 'RGPA1' }).valid, true);
  assert.equal(RigSecForgeClient.verifyCertificateOffline(newToken, jwks, { expectedPrefix: 'RGPA1' }).valid, true);

  // Tamper payload segment -> signature must fail
  const [p, b, s] = newToken.split('.');
  const tamperedToken = `${p}.${b.slice(0, -2)}AA.${s}`;
  assert.equal(RigSecForgeClient.verifyCertificateOffline(tamperedToken, jwks).valid, false);
});

test('21. Zero-Leakage Regulator Portal verifies RGPT1 + PIN, leaks zero secrets & enforces revocation', async () => {
  const issued = await rawFetch('/api/v1/portal/tokens', {
    method: 'POST',
    body: {
      facilityId: 'fac_gom_deepwater_01',
      regulatorName: 'USCG OCS Officer in Charge',
      pin: '849201',
      durationDays: 7,
    },
  });
  assert.equal(issued.status, 201);
  const { portalId, token } = issued.json;

  // Wrong PIN rejected
  const wrongPin = await rawFetch('/api/v1/portal/inspect', {
    auth: false,
    method: 'POST',
    body: { token, pin: '000000' },
  });
  assert.equal(wrongPin.status, 403);

  // Correct PIN succeeds with ZERO secrets leaked
  const ok = await rawFetch('/api/v1/portal/inspect', {
    auth: false,
    method: 'POST',
    body: { token, pin: '849201' },
  });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.facility.id, 'fac_gom_deepwater_01');
  assert.equal(ok.json.auditIntegrity.intact, true);
  for (const forbidden of ['privatePem', 'keyHex', 'totpSecret', 'pinHash', 'primarySecret', 'ciphertextHex', TEST_API_KEY]) {
    assert.equal(ok.text.includes(forbidden), false, `Portal response leaked forbidden token: ${forbidden}`);
  }

  // Revoke token -> portal inspection & remote cert verify must reject
  const rev = await rawFetch(`/api/v1/portal/tokens/${portalId}/revoke`, { method: 'POST', body: {} });
  assert.equal(rev.status, 200);

  const afterRevoke = await rawFetch('/api/v1/portal/inspect', {
    auth: false,
    method: 'POST',
    body: { token, pin: '849201' },
  });
  assert.equal(afterRevoke.status, 403);

  const certVerify = await client.verifyCertificateRemote(token, 'RGPT1');
  assert.equal(certVerify.data.valid, false);
  assert.equal(certVerify.data.revoked, true);
});

test('22. SSRF-Hardened Webhooks block private/loopback/metadata IPs, redact secrets & support dual-secret rotation', async () => {
  const ssrfUrls = [
    'http://127.0.0.1:8080/hook',
    'http://169.254.169.254/latest/meta-data/',
    'http://localhost/admin',
    'http://[::1]/hook',
    'http://10.0.0.5/internal',
    'https://user:pass@hooks.example.com/alert',
  ];
  for (const url of ssrfUrls) {
    const blocked = await rawFetch('/api/v1/webhooks', {
      method: 'POST',
      body: { name: 'SSRF Attempt', url },
    });
    assert.equal(blocked.status, 400, `Expected SSRF block for ${url}`);
  }

  const reg = await rawFetch('/api/v1/webhooks', {
    method: 'POST',
    body: {
      name: 'Offshore SOC Pager',
      url: 'https://soc.offshore-operator.example/webhooks/rigsecforge',
      events: ['*'],
    },
  });
  assert.equal(reg.status, 201);
  const whId = reg.json.webhook.id;
  const rawSecret = reg.json.initialSecretOneTime;
  assert.ok(rawSecret.startsWith('whsec_'));

  // GET /api/v1/webhooks must NEVER leak raw secret
  const list = await rawFetch('/api/v1/webhooks');
  assert.equal(list.status, 200);
  assert.equal(list.text.includes(rawSecret), false);

  // Rotate secret & verify dual-secret header signing on dispatch
  const rot = await rawFetch(`/api/v1/webhooks/${whId}/rotate-secret`, { method: 'POST', body: {} });
  assert.equal(rot.status, 200);
  assert.equal(rot.json.webhook.secondarySecretActive, true);

  const dispatch = await rawFetch('/api/v1/webhooks/test-dispatch', {
    method: 'POST',
    body: { event: 'gate.safety_plc.blocked', payload: { block: 'HB-RIG-01' } },
  });
  assert.equal(dispatch.status, 200);
  assert.equal(dispatch.json.deliveries.length, 1);
  assert.equal(dispatch.json.deliveries[0].status, 'QUEUED_SIGNED');
  assert.equal(dispatch.json.deliveries[0].hasPrevSignature, true);
});

// =========================================================================
// 7. DOSSIER SHA-256 CSP, OWASP CSV, OPENAPI HOST SANITIZATION, UI & SSE
// =========================================================================

test('23. Printable A4 Regulatory Dossier enforces Dynamic SHA-256 CSP style hash (zero unsafe-inline)', async () => {
  const res = await rawFetch('/api/v1/dossier/fac_gom_deepwater_01');
  assert.equal(res.status, 200);
  const csp = res.headers.get('content-security-policy') || '';
  assert.ok(csp.includes(`'sha256-${DOSSIER_STYLE_SHA256}'`));
  assert.equal(csp.includes('unsafe-inline'), false);
  assert.ok(res.text.includes('RigSecForge Offshore Regulatory Compliance Dossier'));
  assert.ok(res.text.includes('GoM Explorer VII'));
});

test('24. OWASP Formula-Neutralized UTF-8 BOM CSV exports neutralize Excel formula injection', async () => {
  // Record an incident with malicious Excel formula title
  await client.recordIncident({
    facilityId: 'fac_gom_deepwater_01',
    title: '=CMD|\' /C calc\'!A0',
    severity: 'HIGH',
  });

  const csvRes = await rawFetch('/api/v1/exports/csv?type=incidents');
  assert.equal(csvRes.status, 200);
  assert.ok(csvRes.text.startsWith('\uFEFF'), 'CSV must start with UTF-8 BOM');
  assert.ok(csvRes.text.includes("'=CMD"), 'Leading = must be neutralized with single quote');

  const facCsv = await rawFetch('/api/v1/exports/csv?type=facilities');
  assert.equal(facCsv.status, 200);
  assert.ok(facCsv.text.includes('GoM Explorer VII'));

  const ctrlCsv = await rawFetch('/api/v1/exports/csv?type=controls&facilityId=fac_gom_deepwater_01');
  assert.equal(ctrlCsv.status, 200);
  assert.ok(ctrlCsv.text.includes('RIG-01'));

  const auditCsv = await rawFetch('/api/v1/exports/csv?type=audit');
  assert.equal(auditCsv.status, 200);
  assert.ok(auditCsv.text.includes('SYSTEM_INITIALIZED'));
});

test('25. OpenAPI 3.1 sanitizes malicious Host header & static UI assets serve with strict CSP', async () => {
  const apiSpec = await rawFetch('/api/v1/openapi.json', {
    auth: false,
    headers: { Host: 'evil.example/inject?x=1' },
  });
  assert.equal(apiSpec.status, 200);
  assert.equal(apiSpec.json.openapi, '3.1.0');
  assert.equal(apiSpec.json.servers[0].url, 'http://127.0.0.1:4134');

  for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
    const res = await rawFetch(asset, { auth: false });
    assert.equal(res.status, 200, `Expected 200 for ${asset}`);
    if (asset === '/' || asset === '/portal') {
      const csp = res.headers.get('content-security-policy') || '';
      assert.equal(csp.includes('unsafe-inline'), false);
    }
  }

  const widgetData = await rawFetch('/api/v1/widget/fac_gom_deepwater_01', { auth: false });
  assert.equal(widgetData.status, 200);
  assert.equal(widgetData.json.facilityId, 'fac_gom_deepwater_01');
  assert.equal(widgetData.json.auditChainIntact, true);
});

test('26. Tamper-Evident SHA-256 Audit Chain verifies intact & catches mutation', async () => {
  const res = await rawFetch('/api/v1/audit-chain');
  assert.equal(res.status, 200);
  assert.equal(res.json.verification.intact, true);
  assert.ok(res.json.entries.length >= 10);

  const cloned = JSON.parse(JSON.stringify(res.json.entries));
  cloned[1].action = 'TAMPERED_ACTION';
  const check = verifyAuditChain(cloned);
  assert.equal(check.intact, false);
  assert.equal(check.brokenIndex, 1);
});

test('27. Real-Time SSE stream emits connected frame and live gate broadcasts', async () => {
  const controller = new AbortController();
  const res = await fetch(`${baseUrl}/api/v1/events`, {
    headers: { 'X-API-Key': TEST_API_KEY },
    signal: controller.signal,
  });
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type') || '', /text\/event-stream/);

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  const first = await reader.read();
  const firstText = decoder.decode(first.value);
  assert.ok(firstText.includes('event: connected'));

  // Trigger a telemetry event to verify live broadcast
  const telPromise = client.evaluateOffshoreTelemetry({
    facilityId: 'fac_gom_deepwater_01',
    bopAccumulatorPsi: 3160,
  });
  const second = await reader.read();
  await telPromise;
  const secondText = decoder.decode(second.value);
  assert.ok(secondText.includes('event: telemetry.offshore'));

  controller.abort();
});

// =========================================================================
// 8. EXPRESS RELEASE-GATE MIDDLEWARE, CLI & ATOMIC STORE PERSISTENCE
// =========================================================================

test('28. SDK Express Release-Gate Middleware enforces HTTP 200 (next), HTTP 423 (blocked) & HTTP 451 (freeze)', async () => {
  const middleware = createRigReleaseGateMiddleware({ client });

  function makeMockRes() {
    return {
      statusCode: 200,
      payload: null,
      status(code) {
        this.statusCode = code;
        return this;
      },
      json(body) {
        this.payload = body;
        return this;
      },
    };
  }

  // Case 1: Compliant unit -> calls next()
  let nextCalled = false;
  const reqPass = { headers: { 'x-rig-facility-id': 'fac_gom_deepwater_01' } };
  const resPass = makeMockRes();
  await middleware(reqPass, resPass, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, true);
  assert.equal(reqPass.rigSecForgeGate.facilityId, 'fac_gom_deepwater_01');
  assert.equal(reqPass.rigSecForgeGate.scorePct, 100);

  // Case 2: Regress a control on fac_gom_deepwater_01 -> HTTP 423
  await rawFetch('/api/v1/controls/fac_gom_deepwater_01/RIG-01', {
    method: 'PATCH',
    body: { status: 'FAIL' },
  });
  const resBlocked = makeMockRes();
  await middleware({ headers: { 'x-rig-facility-id': 'fac_gom_deepwater_01' } }, resBlocked, () => {
    assert.fail('next() must not be called when control fails');
  });
  assert.equal(resBlocked.statusCode, 423);

  // Restore control
  await rawFetch('/api/v1/controls/fac_gom_deepwater_01/RIG-01', {
    method: 'PATCH',
    body: { status: 'PASS' },
  });

  // Case 3: Emergency Freeze active -> HTTP 451
  await client.toggleEmergencyFreeze({ active: true, reason: 'Drill test', totpCode: computeTotp(TEST_TOTP_SECRET) });
  const resFrozen = makeMockRes();
  await middleware({ headers: { 'x-rig-facility-id': 'fac_gom_deepwater_01' } }, resFrozen, () => {
    assert.fail('next() must not be called during Emergency Freeze');
  });
  assert.equal(resFrozen.statusCode, 451);

  await client.toggleEmergencyFreeze({ active: false, totpCode: computeTotp(TEST_TOTP_SECRET) });
});

test('29. CLI commands (validate, classify, telemetry-check, health, verify-cert) execute with expected exit codes', async () => {
  const validImo = generateValidImoNumber('962152');
  const valOut = execFileSync(
    process.execPath,
    [CLI_PATH, 'validate', '--api-well', '60-817-40123-00-00', '--imo', validImo, '--asset', 'BOP-MUX-BLUE01'],
    { encoding: 'utf8' }
  );
  assert.equal(JSON.parse(valOut).allValid, true);

  const clsOut = execFileSync(
    process.execPath,
    [CLI_PATH, 'classify', '--type', 'DRILLSHIP', '--jurisdiction', 'US_OCS', '--depth', '2400', '--psi', '15000'],
    { encoding: 'utf8' }
  );
  assert.equal(JSON.parse(clsOut).riskTier, 'CRITICAL_MAJOR_HAZARD_HPHT');

  const telOut = execFileSync(
    process.execPath,
    [CLI_PATH, 'telemetry-check', '--bop-psi', '3150', '--well-psi', '4200', '--pit-gain', '1.0'],
    { encoding: 'utf8' }
  );
  assert.equal(JSON.parse(telOut).status, 'NOMINAL');

  const healthOut = execFileSync(
    process.execPath,
    [CLI_PATH, 'health', '--url', baseUrl],
    { encoding: 'utf8' }
  );
  assert.equal(JSON.parse(healthOut).ok, true);

  const pack = await client.sealAuditPack('fac_gom_deepwater_01');
  const certOut = execFileSync(
    process.execPath,
    [CLI_PATH, 'verify-cert', '--token', pack.data.certificate.token, '--url', baseUrl],
    { encoding: 'utf8' }
  );
  assert.equal(JSON.parse(certOut).valid, true);
});

test('30. Crash-Resilient Atomic JSON DataStore persists and reloads state with intact audit chain', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rigsecforge-store-'));
  const filePath = path.join(tmpDir, 'state.json');
  try {
    const store1 = new DataStore({ filePath });
    const initialKid = store1.getActiveSigningKey().kid;
    store1.data.meta.freezeReason = 'PersistenceCheck';
    store1.save();

    const store2 = new DataStore({ filePath });
    assert.equal(store2.getActiveSigningKey().kid, initialKid);
    assert.equal(store2.data.meta.freezeReason, 'PersistenceCheck');
    assert.equal(verifyAuditChain(store2.data.auditChain).intact, true);
    assert.equal(store2.data.facilities.length, 3);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('31. Malformed JSON & oversized payloads (>1MB) return HTTP 400 and HTTP 413', async () => {
  const badJson = await rawFetch('/api/v1/facilities', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{broken-json',
  });
  assert.equal(badJson.status, 400);

  const huge = await rawFetch('/api/v1/vault/evidence', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content: 'X'.repeat(1024 * 1024 + 512) }),
  });
  assert.equal(huge.status, 413);
});

test('32. Seeded demo portal token (ptl_demo_bsee_01 / PIN 250734) works out-of-the-box & verifyCertificate checks prefix', async () => {
  const seededPortal = app.store.data.portalTokens.find((p) => p.id === 'ptl_demo_bsee_01');
  assert.ok(seededPortal && seededPortal.token);

  const wrongPrefix = verifyCertificate(seededPortal.token, app.store.data.signingKeys, {
    expectedPrefix: 'RGPA1',
  });
  assert.equal(wrongPrefix.valid, false);

  const res = await rawFetch('/api/v1/portal/inspect', {
    auth: false,
    method: 'POST',
    body: { token: seededPortal.token, pin: '250734' },
  });
  assert.equal(res.status, 200);
  assert.equal(res.json.portalSession.regulatorName, 'BSEE Gulf of Mexico District Inspector');
});
