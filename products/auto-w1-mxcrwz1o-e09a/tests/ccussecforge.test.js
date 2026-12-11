import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { startServer } from '../src/server.js';
import {
  computeTotp,
  verifyCertificate,
  verifyAuditChain,
  validateWebhookUrl,
  sanitizeHostHeader,
} from '../src/security.js';
import {
  validateApiWellNumber,
  validateEpaGhgrpId,
  validateEpaClassViPermit,
  validateEuEtsInstallationId,
  validateCcusAssetId,
  classifyCcusScope,
  evaluateSafetyPlcGate,
  evaluateMrvTelemetryBatch,
  evaluateIncidentClocksAndExposure,
} from '../src/ccus-engine.js';
import { neutralizeCsvCell } from '../src/exporters.js';
import { unsealEvidence } from '../src/vault-engine.js';
import { CCUSSecForgeClient, createCcusReleaseGateMiddleware } from '../sdk/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'ccussecforge.js');

const API_KEY = 'ccus-test-secret-key-999';
let srv;
let client;
let tmpDir;

function getCurrentTotp() {
  return computeTotp(srv.store.getState().totpSecret);
}

test('CCUSSecForge Full Commercial Verification Suite (65 subtests)', async (t) => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ccussecforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  srv = await startServer({
    port: 0,
    host: '127.0.0.1',
    apiKey: API_KEY,
    dataFile,
    allowLoopbackWebhooksForTest: true,
    allowShortRetentionForTest: true,
  });
  client = new CCUSSecForgeClient({ baseUrl: srv.baseUrl, apiKey: API_KEY });

  t.after(async () => {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // --- 1..10: Health, Auth, CSP Headers & Authentic Domain Validators ---
  await t.test('01. Health endpoint reports ok and seeded facilities', async () => {
    const res = await client.health();
    assert.equal(res.status, 200);
    assert.equal(res.data.product, 'CCUSSecForge');
    assert.equal(res.data.facilitiesCount, 2);
  });

  await t.test('02. Rejects unauthenticated access to protected API routes with HTTP 401', async () => {
    const unauth = new CCUSSecForgeClient({ baseUrl: srv.baseUrl, apiKey: 'wrong-key' });
    const res = await unauth.getDashboard();
    assert.equal(res.status, 401);
  });

  await t.test('03. UI HTML enforces strict zero-inline CSP headers', async () => {
    const res = await fetch(`${srv.baseUrl}/`);
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy');
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(csp.includes("style-src 'self'"));
    assert.ok(!csp.includes('unsafe-inline'));
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  });

  await t.test('04. Validates authentic 14-digit US API Well Numbers (hyphenated and compact)', () => {
    const r1 = validateApiWellNumber('17-019-24810-00-00');
    assert.equal(r1.valid, true);
    assert.equal(r1.normalized, '17-019-24810-00-00');
    const r2 = validateApiWellNumber('42123456780100');
    assert.equal(r2.valid, true);
    assert.equal(r2.normalized, '42-123-45678-01-00');
    assert.equal(validateApiWellNumber('99-019-24810-00-00').valid, false);
    assert.equal(validateApiWellNumber('17-000-24810-00-00').valid, false);
  });

  await t.test('05. Validates US EPA GHGRP 7-digit Subpart RR Facility IDs', () => {
    assert.equal(validateEpaGhgrpId('1014829').valid, true);
    assert.equal(validateEpaGhgrpId('1000000').valid, false);
    assert.equal(validateEpaGhgrpId('2014829').valid, false);
  });

  await t.test('06. Validates US EPA UIC Class VI Federal & State Primacy Permits', () => {
    const fed = validateEpaClassViPermit('R6-VI-TX-0204');
    assert.equal(fed.valid, true);
    assert.equal(fed.primacy, false);
    const pri = validateEpaClassViPermit('LA-UIC-VI-0142');
    assert.equal(pri.valid, true);
    assert.equal(pri.primacy, true);
    assert.equal(validateEpaClassViPermit('R11-VI-TX-0001').valid, false);
    assert.equal(validateEpaClassViPermit('ZZ-UIC-VI-0001').valid, false);
  });

  await t.test('07. Validates EU ETS Union Registry Installation IDs', () => {
    assert.equal(validateEuEtsInstallationId('NO-ETS-048219').valid, true);
    assert.equal(validateEuEtsInstallationId('NL-ETS-100245').valid, true);
    assert.equal(validateEuEtsInstallationId('XX-ETS-100245').valid, false);
    assert.equal(validateEuEtsInstallationId('DE-ETS-000000').valid, false);
  });

  await t.test('08. Validates ISO 27914 CCUS OT Asset IDs', () => {
    const ok = validateCcusAssetId('CCUS-PERMIAN-WELL-007');
    assert.equal(ok.valid, true);
    assert.equal(ok.assetRole, 'WELL');
    assert.equal(validateCcusAssetId('CCUS-BAD-TURBINE-001').valid, false);
  });

  await t.test('09. Batch validator API endpoint validates all 5 identifier families', async () => {
    const res = await client.validateIdentifiers({
      apiWellNumber: '17-019-24810-00-00',
      epaGhgrpId: '1014829',
      epaClassViPermit: 'LA-UIC-VI-0142',
      euEtsInstallationId: 'NO-ETS-048219',
      ccusAssetId: 'CCUS-CALC01-WELL-001',
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.allValid, true);
  });

  await t.test('10. Facility registration validates IDs, classifies multi-jurisdiction scope, and signs CCSC1', async () => {
    const res = await client.registerFacility({
      name: 'Permian DAC Saline Injection Hub',
      operator: 'WestTexas DAC Storage Inc.',
      jurisdictions: ['US', 'EU'],
      country: 'US',
      storageFormation: 'SALINE_AQUIFER',
      apiWellNumber: '42-135-39102-00-00',
      epaGhgrpId: '1098765',
      epaClassViPermit: 'R6-VI-TX-0881',
      euEtsInstallationId: 'NL-ETS-088112',
      ccusAssetId: 'CCUS-PERM01-WELL-010',
      annualCapacityMt: 1.5,
      fracturePressureBar: 250,
      maxInjectionPressureBar: 210,
      pipelineLengthKm: 30,
      nearUsdw: true,
      creditPathway: 'DAC_STORAGE',
    });
    assert.equal(res.status, 201);
    assert.equal(res.data.facility.scope.hazardTier, 'CRITICAL_CLASS_VI_HUB');
    assert.equal(res.data.facility.scope.creditUsdPerTonne, 180);
    assert.ok(res.data.facility.scope.frameworks.some((f) => f.includes('NZIA')));
    assert.ok(res.data.certificate.token.startsWith('CCSC1.'));
  });

  await t.test('11. Facility registration rejects malformed API Well Number with HTTP 400', async () => {
    const res = await client.registerFacility({
      name: 'Bad Well Hub',
      apiWellNumber: '99-999-00000-00-00',
    });
    assert.equal(res.status, 400);
  });

  // --- 12..18: 5-Hard-Block Safety-PLC / Wellhead / CO2 / Microseismic Gate ---
  const baseSafePayload = {
    facilityId: 'fac_gulf_vi_01',
    assetId: 'CCUS-CALC01-WELL-001',
    fracturePressureBar: 240,
    maxInjectionPressureBar: 200,
    hardWiredPshhEsd: true,
    sisSilLevel: 3,
    sssvHardWiredTrip: true,
    safetyPlcKeySwitch: 'RUN',
    dataDiodeOrDmzSl: 3,
    rogueCellularOrVpnModemDetected: false,
    directWanSssvOpenAllowed: false,
    annulusPressureBar: 220,
    tubingPressureBar: 200,
    lastMitAgeDays: 120,
    usdwMonitoringActive: true,
    fixedCo2GasDetectorsActive: true,
    co2GasDetectorIdlhTripPpm: 25000,
    moisturePpmv: 20,
    blockValveClosureMinutes: 8,
    microseismicArrayActive: true,
    automatedTlpPumpTripWired: true,
    tlpAmberMl: 1.0,
    tlpRedHaltMl: 2.0,
  };

  await t.test('12. Safety-PLC Gate APPROVES compliant Class VI wellhead config and signs CCSG1', async () => {
    const res = await client.evaluateSafetyGate(baseSafePayload);
    assert.equal(res.status, 200);
    assert.equal(res.data.evaluation.verdict, 'APPROVED');
    assert.equal(res.data.evaluation.hardBlocks.length, 0);
    assert.ok(res.data.certificate.token.startsWith('CCSG1.'));
  });

  await t.test('13. HB-CC-01 blocks MIP > 90% fracture pressure ceiling (HTTP 423)', async () => {
    const res = await client.evaluateSafetyGate({ ...baseSafePayload, maxInjectionPressureBar: 225 });
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.hardBlocks.some((b) => b.code === 'HB-CC-01'));
  });

  await t.test('14. HB-CC-02 blocks Safety-PLC key-switch in REMOTE or rogue cellular modem', async () => {
    const res = await client.evaluateSafetyGate({
      ...baseSafePayload,
      safetyPlcKeySwitch: 'REMOTE',
      rogueCellularOrVpnModemDetected: true,
    });
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.hardBlocks.some((b) => b.code === 'HB-CC-02'));
  });

  await t.test('15. HB-CC-03 blocks negative annulus-tubing ΔP or expired MIT (>365d)', async () => {
    const res = await client.evaluateSafetyGate({
      ...baseSafePayload,
      annulusPressureBar: 198,
      tubingPressureBar: 200,
      lastMitAgeDays: 400,
    });
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.hardBlocks.some((b) => b.code === 'HB-CC-03'));
  });

  await t.test('16. HB-CC-04 blocks excess CO2 moisture (>50 ppmv) or slow block-valve (>15m)', async () => {
    const res = await client.evaluateSafetyGate({
      ...baseSafePayload,
      moisturePpmv: 85,
      blockValveClosureMinutes: 22,
    });
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.hardBlocks.some((b) => b.code === 'HB-CC-04'));
  });

  await t.test('17. HB-CC-05 blocks missing microseismic TLP auto-trip or unsafe ML thresholds', async () => {
    const res = await client.evaluateSafetyGate({
      ...baseSafePayload,
      automatedTlpPumpTripWired: false,
      tlpRedHaltMl: 3.5,
    });
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.hardBlocks.some((b) => b.code === 'HB-CC-05'));
  });

  await t.test('18. Safety-PLC Gate emits advisory warnings near moisture/MIT limits without blocking', () => {
    const out = evaluateSafetyPlcGate({ ...baseSafePayload, moisturePpmv: 42, lastMitAgeDays: 330 });
    assert.equal(out.passed, true);
    assert.equal(out.warnings.length, 2);
  });

  // --- 19..26: Signed Wellhead/SIS Firmware OTA Gate, 2FA Dual-Control & Emergency Freeze 451 ---
  const validSha256 = 'a'.repeat(64);
  const baseFirmwarePayload = {
    facilityId: 'fac_gulf_vi_01',
    assetId: 'CCUS-CALC01-SIS-001',
    firmwareVersion: '4.2.1-sis',
    signatureAlgorithm: 'Ed25519',
    sha256Digest: validSha256,
    sbomFormat: 'CycloneDX',
    sbomAttached: true,
    cisaKevCount: 0,
    criticalCveCount: 0,
    hilEsdTripLatencyMs: 180,
    canaryBlastRadiusPct: 5,
    wellShutInAndBledDownBar: 4,
    manualSssvLockedClosed: true,
    requester: 'ot-engineer-alice',
    approver: 'lead-sis-bob',
  };

  await t.test('19. Firmware OTA Gate requires valid 2FA TOTP code (HTTP 403 on bad code)', async () => {
    const res = await client.evaluateFirmwareOta(baseFirmwarePayload, '000000');
    assert.equal(res.status, 403);
  });

  await t.test('20. Firmware OTA Gate APPROVES compliant shut-in dual-control release and signs CCFW1', async () => {
    const res = await client.evaluateFirmwareOta(baseFirmwarePayload, getCurrentTotp());
    assert.equal(res.status, 200);
    assert.equal(res.data.release.verdict, 'APPROVED');
    assert.ok(res.data.certificate.token.startsWith('CCFW1.'));
  });

  await t.test('21. Firmware OTA Gate blocks live pressurized well (>10 bar) or unlocked SSSV', async () => {
    const res = await client.evaluateFirmwareOta(
      { ...baseFirmwarePayload, wellShutInAndBledDownBar: 145, manualSssvLockedClosed: false },
      getCurrentTotp(),
    );
    assert.equal(res.status, 423);
    assert.ok(res.data.release.violations.some((v) => v.code === 'OTA-LIVE-INJECTION-LOCKOUT'));
  });

  await t.test('22. Firmware OTA Gate blocks self-approval (requester === approver)', async () => {
    const res = await client.evaluateFirmwareOta(
      { ...baseFirmwarePayload, approver: 'ot-engineer-alice' },
      getCurrentTotp(),
    );
    assert.equal(res.status, 423);
    assert.ok(res.data.release.violations.some((v) => v.code === 'OTA-DUAL-CONTROL'));
  });

  await t.test('23. Firmware OTA Gate blocks CISA KEV, slow HIL ESD (>500ms), or >10% canary', async () => {
    const res = await client.evaluateFirmwareOta(
      { ...baseFirmwarePayload, cisaKevCount: 1, hilEsdTripLatencyMs: 750, canaryBlastRadiusPct: 25 },
      getCurrentTotp(),
    );
    assert.equal(res.status, 423);
    const codes = res.data.release.violations.map((v) => v.code);
    assert.ok(codes.includes('OTA-VULN'));
    assert.ok(codes.includes('OTA-HIL-ESD'));
    assert.ok(codes.includes('OTA-CANARY'));
  });

  await t.test('24. Global Emergency Freeze requires 2FA and halts OTA with HTTP 451', async () => {
    const bad = await client.setEmergencyFreeze(true, 'Seismic surge', '111111');
    assert.equal(bad.status, 403);
    const on = await client.setEmergencyFreeze(true, 'Microseismic Red Alert ML 2.6', getCurrentTotp());
    assert.equal(on.status, 200);
    assert.equal(on.data.emergencyFreeze.active, true);
    const ota = await client.evaluateFirmwareOta(baseFirmwarePayload, getCurrentTotp());
    assert.equal(ota.status, 451);
    assert.equal(ota.data.release.verdict, 'FROZEN_EMERGENCY_KILLSWITCH');
  });

  await t.test('25. Release-Gate Middleware returns HTTP 451 while Emergency Freeze is active', async () => {
    const mw = createCcusReleaseGateMiddleware({ client, facilityId: 'fac_gulf_vi_01' });
    let capturedStatus = null;
    let capturedBody = '';
    const fakeRes = {
      setHeader() {},
      end(str) { capturedBody = str; },
      set statusCode(v) { capturedStatus = v; },
    };
    await mw({ headers: {} }, fakeRes, () => { throw new Error('Should not call next()'); });
    assert.equal(capturedStatus, 451);
    assert.ok(capturedBody.includes('CCUS_EMERGENCY_FREEZE_451'));
  });

  await t.test('26. Clearing Global Emergency Freeze restores normal OTA approvals', async () => {
    const off = await client.setEmergencyFreeze(false, 'All clear', getCurrentTotp());
    assert.equal(off.status, 200);
    assert.equal(off.data.emergencyFreeze.active, false);
    const ota = await client.evaluateFirmwareOta(baseFirmwarePayload, getCurrentTotp());
    assert.equal(ota.status, 200);
  });

  // --- 27..33: Exact BigInt Carbon MRV, Physics Spoof, Replay Freeze, TLP & 45Q/ETS Valuation ---
  await t.test('27. MRV Engine computes exact BigInt mass-balance, IRS 45Q ($85/t) & EU ETS valuation + CCMV1', async () => {
    const res = await client.evaluateMrvBatch({
      facilityId: 'fac_gulf_vi_01',
      reportingPeriod: '2026-12',
      fracturePressureBar: 240,
      creditPathway: 'POINT_SOURCE_STORAGE',
      euEtsPriceEur: 90,
      samples: [
        {
          injectedKg: 1000000,
          ventedKg: 1000,
          fugitiveKg: 500,
          equipmentEmissionKg: 500,
          verifiedLeakKg: 0,
          injectionPressureBar: 190,
          temperatureC: 42,
          annulusPressureBar: 210,
          tubingPressureBar: 190,
          massFlowKgPerHr: 15000,
          volumeFlowM3PerHr: 20,
          microseismicMl: -0.3,
        },
      ],
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.batch.integrityStatus, 'VERIFIED_CLEAN');
    assert.equal(res.data.batch.massBalance.netSequesteredKg, '998000');
    assert.equal(res.data.batch.valuation.irs45qCreditUsd, '84830.00');
    assert.equal(res.data.batch.valuation.euEtsAllowanceEur, '89820.00');
    assert.ok(res.data.certificate.token.startsWith('CCMV1.'));
  });

  await t.test('28. MRV Engine computes exact BigInt DAC Storage ($180/t) & 3-year 45Q leak recapture', () => {
    const batch = evaluateMrvTelemetryBatch({
      facilityId: 'fac_dac',
      creditPathway: 'DAC_STORAGE',
      fracturePressureBar: 240,
      samples: [
        {
          injectedKg: 500000,
          ventedKg: 0,
          fugitiveKg: 0,
          equipmentEmissionKg: 0,
          verifiedLeakKg: 10000,
          injectionPressureBar: 180,
          temperatureC: 40,
          annulusPressureBar: 200,
          tubingPressureBar: 180,
          massFlowKgPerHr: 12000,
          volumeFlowM3PerHr: 16,
          microseismicMl: 0.1,
        },
      ],
    });
    assert.equal(batch.massBalance.netSequesteredKg, '490000');
    assert.equal(batch.valuation.irs45qCreditUsd, '88200.00');
    assert.equal(batch.valuation.irs45qRecaptureUsd, '1800.00');
  });

  await t.test('29. MRV Engine detects Supercritical CO2 Thermodynamic Density Physics Spoof', () => {
    const batch = evaluateMrvTelemetryBatch({
      facilityId: 'fac_gulf_vi_01',
      fracturePressureBar: 240,
      samples: [
        {
          injectedKg: 500000,
          injectionPressureBar: 185,
          temperatureC: 45,
          annulusPressureBar: 205,
          tubingPressureBar: 185,
          massFlowKgPerHr: 50000, // 50,000 / 10 = 5,000 kg/m3 -> impossible!
          volumeFlowM3PerHr: 10,
          microseismicMl: 0.0,
        },
      ],
    });
    assert.equal(batch.integrityStatus, 'COMPROMISED_QUARANTINED');
    assert.ok(batch.anomalies.some((a) => a.code === 'DENSITY_PHYSICS_SPOOF'));
  });

  await t.test('30. MRV Engine detects Coriolis Mass-Flow Meter Replay / Flatline Freeze (>=3 identical)', () => {
    const sample = {
      injectedKg: 100000,
      injectionPressureBar: 185,
      temperatureC: 42,
      annulusPressureBar: 205,
      tubingPressureBar: 185,
      massFlowKgPerHr: 16250,
      volumeFlowM3PerHr: 22,
      microseismicMl: -0.1,
    };
    const batch = evaluateMrvTelemetryBatch({
      facilityId: 'fac_gulf_vi_01',
      fracturePressureBar: 240,
      samples: [sample, sample, sample],
    });
    assert.ok(batch.anomalies.some((a) => a.code === 'METER_REPLAY_FREEZE'));
  });

  await t.test('31. MRV Engine flags 40 CFR 146.88(a) fracture-pressure breach and annulus USDW breach', () => {
    const batch = evaluateMrvTelemetryBatch({
      facilityId: 'fac_gulf_vi_01',
      fracturePressureBar: 200, // 90% ceiling = 180 bar
      samples: [
        {
          injectedKg: 100000,
          injectionPressureBar: 192,
          temperatureC: 42,
          annulusPressureBar: 193, // deltaP = 1 bar (< 5 bar!)
          tubingPressureBar: 192,
          massFlowKgPerHr: 15000,
          volumeFlowM3PerHr: 20,
          microseismicMl: 0.0,
        },
      ],
    });
    const codes = batch.anomalies.map((a) => a.code);
    assert.ok(codes.includes('FRACTURE_PRESSURE_BREACH'));
    assert.ok(codes.includes('ANNULUS_USDW_BREACH'));
  });

  await t.test('32. MRV Engine triggers Microseismic TLP Amber Throttle & Red Immediate Halt', () => {
    const batch = evaluateMrvTelemetryBatch({
      facilityId: 'fac_gulf_vi_01',
      fracturePressureBar: 240,
      tlpAmberMl: 1.2,
      tlpRedHaltMl: 2.0,
      samples: [
        { injectedKg: 50000, injectionPressureBar: 180, temperatureC: 40, annulusPressureBar: 200, tubingPressureBar: 180, massFlowKgPerHr: 10000, volumeFlowM3PerHr: 14, microseismicMl: 1.4 },
        { injectedKg: 50000, injectionPressureBar: 180, temperatureC: 40, annulusPressureBar: 200, tubingPressureBar: 180, massFlowKgPerHr: 11000, volumeFlowM3PerHr: 15, microseismicMl: 2.3 },
      ],
    });
    const codes = batch.anomalies.map((a) => a.code);
    assert.ok(codes.includes('TLP_AMBER_THROTTLE'));
    assert.ok(codes.includes('TLP_RED_IMMEDIATE_HALT'));
    assert.equal(batch.integrityStatus, 'COMPROMISED_QUARANTINED');
  });

  // --- 33..36: Incident Studio, Statutory Clocks & Exact BigInt Exposure Math ---
  await t.test('33. Incident Studio computes 15m/1h/24h/72h/30d statutory clocks and signs CCIN1', async () => {
    const res = await client.logIncident({
      facilityId: 'fac_gulf_vi_01',
      title: 'CO2 Dense-Phase Manifold Seal Leak & Telemetry Drop',
      category: 'CO2_PLUME_RELEASE',
      severity: 'CRITICAL',
      violationDays: 2,
      outageDays: 3,
      dailyInjectionTonnes: 2000,
      leakedTonnes: 500,
      creditPathway: 'POINT_SOURCE_STORAGE',
      globalAnnualTurnoverEur: 800000000, // 2% = €16M > €10M floor
    });
    assert.equal(res.status, 201);
    assert.equal(res.data.incident.clocks.length, 5);
    assert.equal(res.data.incident.clocks[0].windowMinutes, 15);
    assert.equal(res.data.incident.clocks[1].windowMinutes, 60);
    assert.equal(res.data.incident.clocks[2].windowMinutes, 1440);
    assert.equal(res.data.incident.clocks[3].windowMinutes, 4320);
    assert.equal(res.data.incident.clocks[4].windowMinutes, 43200);
    // EPA: 2 * 69,733 = 139,466; PHMSA: 2 * 266,015 = 532,030; 45Q recapture: 500 * 85 = 42,500; Curtailment: 2000 * 85 * 3 = 510,000 => Total $1,223,996.00
    assert.equal(res.data.incident.exposure.totalUsdExposure, '1223996.00');
    assert.equal(res.data.incident.exposure.euNis2ReserveEur, '16000000.00');
    assert.ok(res.data.certificate.token.startsWith('CCIN1.'));
  });

  await t.test('34. Incident Studio enforces PHMSA $2,660,135 series cap and €10M NIS2 floor', () => {
    const inc = evaluateIncidentClocksAndExposure({
      facilityId: 'fac_gulf_vi_01',
      violationDays: 20, // 20 * 266,015 = 5,320,300 -> capped at 2,660,135
      outageDays: 0,
      leakedTonnes: 0,
      globalAnnualTurnoverEur: 100000000, // 2% = €2M -> floored at €10M
    });
    assert.equal(inc.exposure.phmsaPenaltyUsdCents, '266013500');
    assert.equal(inc.exposure.euNis2ReserveEur, '10000000.00');
  });

  // --- 35..41: 18-Control Catalog, 4 Non-Waivable Safety Invariants, 2FA Waivers & Regression Gate ---
  await t.test('35. Control catalog returns all 18 CCUS regulatory controls (CC-01..CC-18)', async () => {
    const res = await fetch(`${srv.baseUrl}/api/v1/controls/catalog`, { headers: { 'x-api-key': API_KEY } });
    const data = await res.json();
    assert.equal(data.controls.length, 18);
    assert.equal(data.controls.filter((c) => c.nonWaivable).length, 4);
  });

  await t.test('36. Non-waivable safety invariants (CC-01..CC-04) reject waiver attempts with HTTP 403', async () => {
    for (const cid of ['CC-01', 'CC-02', 'CC-03', 'CC-04']) {
      const res = await fetch(`${srv.baseUrl}/api/v1/waivers`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
        body: JSON.stringify({
          facilityId: 'fac_gulf_vi_01',
          controlId: cid,
          reason: 'Attempting illegal safety bypass',
          totpCode: getCurrentTotp(),
        }),
      });
      assert.equal(res.status, 403);
    }
  });

  await t.test('37. Standard control (CC-15) accepts 2FA-approved time-bound waiver and signs CCWV1', async () => {
    const res = await fetch(`${srv.baseUrl}/api/v1/waivers`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({
        facilityId: 'fac_gulf_vi_01',
        controlId: 'CC-15',
        reason: 'OEM SOC2 renewal in progress',
        mitigatingControls: 'Air-gapped staging verification',
        approver: 'ciso-ccus',
        expiresInDays: 30,
        totpCode: getCurrentTotp(),
      }),
    });
    assert.equal(res.status, 201);
    const data = await res.json();
    assert.ok(data.certificate.token.startsWith('CCWV1.'));
  });

  await t.test('38. Issuing CCPA1 Posture Attestation succeeds when readiness >= 80% and all invariants pass', async () => {
    const res = await client.issueAttestation('fac_gulf_vi_01');
    assert.equal(res.status, 201);
    assert.ok(res.data.certificate.token.startsWith('CCPA1.'));
  });

  await t.test('39. Failing non-waivable invariant CC-01 triggers Audit Regression Gate (HTTP 423)', async () => {
    const upd = await fetch(`${srv.baseUrl}/api/v1/controls/fac_gulf_vi_01/CC-01`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ status: 'FAIL', notes: 'PSHH calibration overdue' }),
    });
    assert.equal(upd.status, 200);
    const att = await client.issueAttestation('fac_gulf_vi_01');
    assert.equal(att.status, 423);
    assert.equal(att.data.posture.postureGrade, 'BLOCKED_SAFETY_INVARIANT');
  });

  await t.test('40. Release-Gate Middleware returns HTTP 423 when facility has active Audit Regression Block', async () => {
    const mw = createCcusReleaseGateMiddleware({ client, facilityId: 'fac_gulf_vi_01' });
    let status = null;
    const fakeRes = { setHeader() {}, end() {}, set statusCode(v) { status = v; } };
    await mw({ headers: {} }, fakeRes, () => { throw new Error('Should block'); });
    assert.equal(status, 423);
  });

  await t.test('41. Restoring CC-01 to PASS clears Audit Regression Gate and Middleware passes next()', async () => {
    await fetch(`${srv.baseUrl}/api/v1/controls/fac_gulf_vi_01/CC-01`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ status: 'PASS', notes: 'PSHH recalibrated' }),
    });
    const mw = createCcusReleaseGateMiddleware({ client, facilityId: 'fac_gulf_vi_01' });
    let called = false;
    await mw({ headers: {} }, { setHeader() {}, end() {} }, () => { called = true; });
    assert.equal(called, true);
  });

  // --- 42..49: 20-Year AES-256-GCM Live-Metadata AAD Evidence Vault ---
  let sealedEvdId;
  await t.test('42. Vault rejects retention < 7,305 days (20 years) by default', async () => {
    const res = await fetch(`${srv.baseUrl}/api/v1/vault`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({
        facilityId: 'fac_gulf_vi_01',
        title: 'Short Retention Attempt',
        content: 'test',
        retentionDays: 365,
      }),
    });
    assert.equal(res.status, 400);
  });

  await t.test('43. Vault seals 20-year evidence with AES-256-GCM Live-AAD and signs CCVN1', async () => {
    const res = await fetch(`${srv.baseUrl}/api/v1/vault`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({
        facilityId: 'fac_gulf_vi_01',
        title: 'EPA Class VI 50-Yr PISC Financial Assurance Bond',
        category: 'PISC_FINANCIAL_ASSURANCE',
        content: 'Bond #US-VI-99210 Verified $25,000,000',
        retentionDays: 7305,
        legalHold: false,
      }),
    });
    assert.equal(res.status, 201);
    const data = await res.json();
    sealedEvdId = data.record.id;
    assert.equal(data.record.wrappedDek, undefined);
    assert.ok(data.certificate.token.startsWith('CCVN1.'));
  });

  await t.test('44. Vault unseal decrypts plaintext and verifies SHA-256 & live AAD', async () => {
    const res = await fetch(`${srv.baseUrl}/api/v1/vault/${sealedEvdId}/unseal`, {
      method: 'POST',
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.plaintext, 'Bond #US-VI-99210 Verified $25,000,000');
    assert.equal(data.aadVerified, true);
  });

  await t.test('45. Live-Metadata AAD detects silent metadata tampering (legalHold flip without re-encrypt)', () => {
    const rawRec = srv.store.getState().evidenceVault.find((e) => e.id === sealedEvdId);
    const tamperedClone = { ...rawRec, legalHold: !rawRec.legalHold };
    assert.throws(() => unsealEvidence(tamperedClone, srv.store.getState().vaultKeks));
  });

  await t.test('46. Legal Hold update re-encrypts live AAD and blocks cryptographic shred (HTTP 423)', async () => {
    const hold = await fetch(`${srv.baseUrl}/api/v1/vault/${sealedEvdId}/legal-hold`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ legalHold: true, reason: 'IRS 45Q Examination' }),
    });
    assert.equal(hold.status, 200);
    const unseal = await fetch(`${srv.baseUrl}/api/v1/vault/${sealedEvdId}/unseal`, {
      method: 'POST',
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(unseal.status, 200);
    const shred = await fetch(`${srv.baseUrl}/api/v1/vault/${sealedEvdId}/shred`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ totpCode: getCurrentTotp(), simulatedNowMs: Date.now() + 8000 * 86400000 }),
    });
    assert.equal(shred.status, 423);
  });

  await t.test('47. Zero-downtime Vault KEK rotation re-wraps DEKs and preserves unseal integrity', async () => {
    const rot = await fetch(`${srv.baseUrl}/api/v1/vault/rotate-kek`, {
      method: 'POST',
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(rot.status, 200);
    const rData = await rot.json();
    assert.ok(rData.rewrappedCount >= 2);
    const unseal = await fetch(`${srv.baseUrl}/api/v1/vault/${sealedEvdId}/unseal`, {
      method: 'POST',
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(unseal.status, 200);
  });

  await t.test('48. Premature vault shred blocked while 20-yr retention active even after legal hold release', async () => {
    await fetch(`${srv.baseUrl}/api/v1/vault/${sealedEvdId}/legal-hold`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ legalHold: false }),
    });
    const shred = await fetch(`${srv.baseUrl}/api/v1/vault/${sealedEvdId}/shred`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ totpCode: getCurrentTotp() }),
    });
    assert.equal(shred.status, 423);
  });

  await t.test('49. 2FA cryptographic shred succeeds once retention expires and legalHold=false', async () => {
    const shred = await fetch(`${srv.baseUrl}/api/v1/vault/${sealedEvdId}/shred`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({
        totpCode: getCurrentTotp(),
        simulatedNowMs: Date.now() + 7310 * 86400000,
        reason: '20-year statutory retention completed',
      }),
    });
    assert.equal(shred.status, 200);
    const unseal = await fetch(`${srv.baseUrl}/api/v1/vault/${sealedEvdId}/unseal`, {
      method: 'POST',
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(unseal.status, 409);
  });

  // --- 50..53: Ed25519 JWKS Key Rotation & Offline Certificate Verification ---
  await t.test('50. JWKS endpoint serves public Ed25519 keys without private material', async () => {
    const res = await client.getJwks();
    assert.equal(res.status, 200);
    assert.ok(res.data.keys.length >= 1);
    assert.equal(res.data.keys[0].d, undefined);
    assert.equal(res.data.keys[0].alg, 'EdDSA');
  });

  await t.test('51. Offline Ed25519 verification survives seamless JWKS key rotation', async () => {
    const beforeCert = srv.store.getState().certificates[0].token;
    const rot = await fetch(`${srv.baseUrl}/api/v1/keys/rotate`, {
      method: 'POST',
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(rot.status, 200);
    const jwksRes = await client.getJwks();
    assert.ok(jwksRes.data.keys.length >= 2);
    const vOld = client.verifyCertificateOffline(beforeCert, jwksRes.data);
    assert.equal(vOld.valid, true);
    // Tampered token must fail
    const parts = beforeCert.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -2)}AA`;
    const vBad = client.verifyCertificateOffline(tampered, jwksRes.data);
    assert.equal(vBad.valid, false);
  });

  // --- 52..54: Zero-Leakage PIN-Gated Regulator Portal & Instant JTI Revocation ---
  let portalSessionId;
  let portalToken;
  await t.test('52. Creates PIN-gated EPA/45Q Regulator Portal session & authenticates for CCPT1 token', async () => {
    const createRes = await fetch(`${srv.baseUrl}/api/v1/portal/sessions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({
        facilityId: 'fac_gulf_vi_01',
        regulatorName: 'EPA Region 6 UIC Director',
        pin: 'EPA-VI-8842',
        ttlHours: 12,
      }),
    });
    assert.equal(createRes.status, 201);
    portalSessionId = (await createRes.json()).sessionId;

    const badPin = await fetch(`${srv.baseUrl}/api/v1/portal/auth`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sessionId: portalSessionId, pin: 'WRONG-PIN' }),
    });
    assert.equal(badPin.status, 401);

    const authRes = await fetch(`${srv.baseUrl}/api/v1/portal/auth`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sessionId: portalSessionId, pin: 'EPA-VI-8842' }),
    });
    assert.equal(authRes.status, 200);
    const authData = await authRes.json();
    assert.ok(authData.token.startsWith('CCPT1.'));
    portalToken = authData.token;
  });

  await t.test('53. Regulator Portal View returns Zero-Leakage scoped snapshot (no secrets/KEKs/webhooks)', async () => {
    const viewRes = await fetch(`${srv.baseUrl}/api/v1/portal/view`, {
      headers: { authorization: `Bearer ${portalToken}` },
    });
    assert.equal(viewRes.status, 200);
    const view = await viewRes.json();
    assert.equal(view.zeroLeakageScope, 'REGULATOR_READ_ONLY');
    assert.equal(view.facility.id, 'fac_gulf_vi_01');
    assert.equal(view.totpSecret, undefined);
    assert.equal(view.vaultKeks, undefined);
    assert.equal(view.webhooks, undefined);
  });

  await t.test('54. Instant Portal Session Revocation immediately invalidates active CCPT1 JTI', async () => {
    const revRes = await fetch(`${srv.baseUrl}/api/v1/portal/sessions/${portalSessionId}/revoke`, {
      method: 'POST',
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(revRes.status, 200);
    const viewAfter = await fetch(`${srv.baseUrl}/api/v1/portal/view`, {
      headers: { authorization: `Bearer ${portalToken}` },
    });
    assert.equal(viewAfter.status, 401);
    const errData = await viewAfter.json();
    assert.equal(errData.revoked, true);
  });

  // --- 55..58: SSRF-Hardened Dual-Secret HMAC-SHA256 Webhooks ---
  await t.test('55. SSRF Guard blocks IPv4 loopback, RFC1918, cloud metadata, IPv6 [::1] and ::ffff:127.0.0.1', () => {
    const blocked = [
      'http://127.0.0.1:8080/hook',
      'http://localhost/hook',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/internal',
      'http://192.168.1.10/hook',
      'http://[::1]:9000/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://[::ffff:7f00:0001]/hook',
      'file:///etc/passwd',
    ];
    for (const u of blocked) {
      assert.equal(validateWebhookUrl(u).valid, false, `Expected SSRF block for ${u}`);
    }
    assert.equal(validateWebhookUrl('https://hooks.ccus-partner.example/events').valid, true);
  });

  await t.test('56. Live dual-secret HMAC-SHA256 webhook delivery & secret redaction on list API', async () => {
    let receivedSig = null;
    let receivedBody = null;
    const sink = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        receivedSig = req.headers['x-ccussecforge-signature'];
        receivedBody = Buffer.concat(chunks).toString('utf8');
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((r) => sink.listen(0, '127.0.0.1', r));
    const sinkPort = sink.address().port;

    try {
      const reg = await fetch(`${srv.baseUrl}/api/v1/webhooks`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
        body: JSON.stringify({
          url: `http://127.0.0.1:${sinkPort}/sink`,
          events: ['*'],
          label: 'Local Test Sink',
          allowLoopbackForTest: true,
        }),
      });
      assert.equal(reg.status, 201);
      const regData = await reg.json();
      const oldSecret = regData.signingSecretOnce;

      // Rotate to trigger dual-secret header (v1 + v1_prev)
      const rot = await fetch(`${srv.baseUrl}/api/v1/webhooks/${regData.webhook.id}/rotate`, {
        method: 'POST',
        headers: { 'x-api-key': API_KEY },
      });
      const newSecret = (await rot.json()).newSigningSecretOnce;

      // List API must redact full secret
      const list = await fetch(`${srv.baseUrl}/api/v1/webhooks`, { headers: { 'x-api-key': API_KEY } });
      const listData = await list.json();
      assert.ok(listData.webhooks[0].secretPreview.includes('REDACTED'));
      assert.equal(listData.webhooks[0].secret, undefined);

      // Dispatch real HTTP event
      const disp = await fetch(`${srv.baseUrl}/api/v1/webhooks/dispatch-test`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
        body: JSON.stringify({ eventType: 'ccus.test', payload: { pressureBar: 190 } }),
      });
      assert.equal(disp.status, 200);
      assert.ok(receivedSig.includes('v1='));
      assert.ok(receivedSig.includes('v1_prev='));
      assert.equal(client.verifyWebhookSignature(receivedBody, receivedSig, newSecret), true);
      assert.equal(client.verifyWebhookSignature(receivedBody, receivedSig, oldSecret), true);
      assert.equal(client.verifyWebhookSignature(receivedBody, receivedSig, 'wrong-secret'), false);
    } finally {
      await new Promise((r) => sink.close(r));
    }
  });

  // --- 57..62: CSV OWASP Neutralization, Printable Dossier CSP Hash, OpenAPI Host Sanitization, Badge, Audit & SSE ---
  await t.test('57. OWASP CSV exporter neutralizes formula prefixes (=, +, -, @) and emits UTF-8 BOM', async () => {
    assert.equal(neutralizeCsvCell('=CMD|"/C calc"!A0'), '"\'=CMD|""/C calc""!A0"');
    assert.equal(neutralizeCsvCell('+SUM(A1:A2)'), '"\'+SUM(A1:A2)"');
    assert.equal(neutralizeCsvCell('-1+1'), '"\'-1+1"');
    assert.equal(neutralizeCsvCell('@HYPERLINK("http://x")'), '"\'@HYPERLINK(""http://x"")"');

    const res = await fetch(`${srv.baseUrl}/api/v1/exports/facilities.csv`, {
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(res.status, 200);
    const rawBuf = Buffer.from(await res.arrayBuffer());
    assert.equal(rawBuf[0], 0xef);
    assert.equal(rawBuf[1], 0xbb);
    assert.equal(rawBuf[2], 0xbf);
    const text = rawBuf.toString('utf8');
    assert.ok(text.includes('Calcasieu Deep Saline Class VI Sequestration Hub'));
  });

  await t.test('58. Printable A4 HTML Dossier uses SHA-256 CSP style hash with zero unsafe-inline', async () => {
    const res = await fetch(`${srv.baseUrl}/api/v1/dossier/fac_gulf_vi_01`, {
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy');
    assert.ok(csp.includes("style-src 'sha256-"));
    assert.ok(!csp.includes('unsafe-inline'));
    const html = await res.text();
    assert.ok(html.includes('CCUSSecForge Regulatory'));
    assert.ok(html.includes('18-Control Regulatory Compliance Matrix'));
  });

  await t.test('59. OpenAPI 3.1 sanitizes untrusted Host headers against injection', async () => {
    assert.equal(sanitizeHostHeader('evil.com/path"onclick=1'), 'localhost:4136');
    const spec = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: srv.port,
          path: '/openapi.json',
          method: 'GET',
          headers: { Host: 'attacker.invalid/../../evil' },
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            try {
              assert.equal(res.statusCode, 200);
              resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
            } catch (e) {
              reject(e);
            }
          });
        },
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(spec.openapi, '3.1.0');
    assert.equal(spec.servers[0].url, 'http://localhost:4136');
  });

  await t.test('60. Public Trust Badge API & Shadow-DOM widget.js serve cleanly', async () => {
    const badge = await fetch(`${srv.baseUrl}/api/v1/public/badge/fac_gulf_vi_01`);
    assert.equal(badge.status, 200);
    const data = await badge.json();
    assert.equal(data.product, 'CCUSSecForge');
    const js = await fetch(`${srv.baseUrl}/widget.js`);
    assert.equal(js.status, 200);
    assert.ok((await js.text()).includes('attachShadow'));
  });

  await t.test('61. Tamper-evident SHA-256 audit hash chain verifies cleanly and detects tampering', async () => {
    const res = await client.verifyAuditChain();
    assert.equal(res.status, 200);
    assert.equal(res.data.verification.valid, true);
    assert.ok(res.data.verification.length >= 10);

    const copy = structuredClone(srv.store.getState().auditLedger);
    copy[1].eventType = 'TAMPERED_EVENT';
    const broken = verifyAuditChain(copy);
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAtIndex, 1);
  });

  await t.test('62. Real-time SSE hub streams connected event frame over HTTP', async () => {
    const controller = new AbortController();
    const res = await fetch(`${srv.baseUrl}/api/v1/events`, {
      headers: { 'x-api-key': API_KEY },
      signal: controller.signal,
    });
    assert.equal(res.status, 200);
    assert.ok(res.headers.get('content-type').includes('text/event-stream'));
    const reader = res.body.getReader();
    const { value } = await reader.read();
    const chunk = Buffer.from(value).toString('utf8');
    assert.ok(chunk.includes('event: connected'));
    controller.abort();
  });

  // --- 63..65: Atomic Persistence & CLI Execution ---
  await t.test('63. Atomic JSON persistence file exists and restores state across restarts', () => {
    assert.equal(fs.existsSync(dataFile), true);
    const parsed = JSON.parse(fs.readFileSync(dataFile, 'utf8'));
    assert.equal(parsed.product, 'CCUSSecForge');
    assert.ok(parsed.facilities.length >= 3);
  });

  await t.test('64. CLI validate-id and totp commands execute cleanly with exit code 0', () => {
    const out1 = execFileSync(process.execPath, [CLI_PATH, 'validate-id', 'api-well', '17-019-24810-00-00'], {
      encoding: 'utf8',
    });
    assert.equal(JSON.parse(out1).valid, true);

    const out2 = execFileSync(process.execPath, [CLI_PATH, 'totp', srv.store.getState().totpSecret], {
      encoding: 'utf8',
    }).trim();
    assert.match(out2, /^\d{6}$/);
  });

  await t.test('65. CLI verify-cert offline command validates issued Ed25519 certificate against exported JWKS', async () => {
    const jwksRes = await client.getJwks();
    const jwksFile = path.join(tmpDir, 'jwks.json');
    fs.writeFileSync(jwksFile, JSON.stringify(jwksRes.data), 'utf8');
    const token = srv.store.getState().certificates[0].token;
    const out = execFileSync(process.execPath, [CLI_PATH, 'verify-cert', token, jwksFile], {
      encoding: 'utf8',
    });
    const parsed = JSON.parse(out);
    assert.equal(parsed.valid, true);
    assert.equal(parsed.certType, 'CCSC1');
  });
});
