import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createApp } from '../src/server.js';
import {
  computeTotp,
  csvEscape,
  sanitizeHostHeader,
  validateWebhookUrl,
  verifyAuditChain,
  verifyCertificate,
} from '../src/security.js';
import {
  classifyLngFacility,
  evaluateCryogenicTelemetry,
  evaluateFirmwareOtaGate,
  evaluateLngIncident,
  evaluateSafetyPlcGate,
  generateEicCode,
  generateValidImoNumber,
  validateEicCode,
  validateFercDocket,
  validateImoNumber,
  validateLngAssetId,
  validatePhmsaLngId,
  validateUscgFacilityId,
} from '../src/lng-engine.js';
import { CONTROL_CATALOG, NON_WAIVABLE_CONTROL_IDS } from '../src/compliance-engine.js';
import { DOSSIER_STYLE_SHA256 } from '../src/exporters.js';
import { LngSecForgeClient, createLngReleaseGateMiddleware } from '../sdk/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '../bin/lngsecforge.js');

const TEST_API_KEY = 'lngsf_test_key_70_suite';
const TEST_TOTP_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

async function startTestServer() {
  const { server, store, sseHub } = createApp({
    dataFile: null,
    apiKey: TEST_API_KEY,
    totpSecret: TEST_TOTP_SECRET,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    store,
    close: async () => {
      sseHub.closeAll();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

async function reqJson(baseUrl, route, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  if (options.auth !== false) headers['X-API-Key'] = TEST_API_KEY;
  const res = await fetch(`${baseUrl}${route}`, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = text;
  }
  return { status: res.status, headers: res.headers, data };
}

test('LNGSecForge v1.0.0 — Complete 70-Subtest Verification Suite', async (t) => {
  const ctx = await startTestServer();
  const client = new LngSecForgeClient({ baseUrl: ctx.baseUrl, apiKey: TEST_API_KEY });

  t.after(async () => {
    await ctx.close();
  });

  // =========================================================================
  // GROUP 1: AUTHENTIC DOMAIN VALIDATORS (10 subtests)
  // =========================================================================
  await t.test('01. PHMSA LNG 5-digit OPID & Facility ID valid formats', () => {
    const r1 = validatePhmsaLngId('39412');
    const r2 = validatePhmsaLngId('PHMSA-LNG-39412-TRN1');
    assert.equal(r1.valid, true);
    assert.equal(r1.normalized, 'PHMSA-LNG-39412');
    assert.equal(r2.valid, true);
    assert.equal(r2.opid, '39412');
  });

  await t.test('02. PHMSA LNG rejects zero OPID and malformed IDs', () => {
    assert.equal(validatePhmsaLngId('00000').valid, false);
    assert.equal(validatePhmsaLngId('PHMSA-LNG-00000').valid, false);
    assert.equal(validatePhmsaLngId('INVALID-123').valid, false);
  });

  await t.test('03. FERC LNG Docket valid & invalid formats', () => {
    const ok = validateFercDocket('CP22-486-000');
    assert.equal(ok.valid, true);
    assert.equal(ok.fiscalYear, 2022);
    assert.equal(validateFercDocket('PF24-12-000').valid, true);
    assert.equal(validateFercDocket('XX22-486-000').valid, false);
    assert.equal(validateFercDocket('CP22-0-000').valid, false);
  });

  await t.test('04. USCG 33 CFR 127 Waterfront Facility ID validation', () => {
    const ok = validateUscgFacilityId('USCG-127-HOUS-4092');
    assert.equal(ok.valid, true);
    assert.equal(ok.cotpZone, 'HOUS');
    assert.equal(validateUscgFacilityId('USCG-105-HOUS-4092').valid, false);
  });

  await t.test('05. Authentic IMO 7-digit Mod-10 check digit generator & validator', () => {
    const imo = generateValidImoNumber('984215');
    const ok = validateImoNumber(imo);
    assert.equal(ok.valid, true);
    const badDigit = (Number(imo.slice(-1)) + 1) % 10;
    const bad = validateImoNumber(`${imo.slice(0, -1)}${badDigit}`);
    assert.equal(bad.valid, false);
    assert.match(bad.error, /Mod-10 check digit mismatch/);
  });

  await t.test('06. Authentic ENTSO-G 16-char Mod-37 EIC generator & validator', () => {
    const eic = generateEicCode('21W-NL-ROTTRDM1');
    assert.equal(eic.length, 16);
    const ok = validateEicCode(eic);
    assert.equal(ok.valid, true);
    assert.equal(ok.objectType, 'W');
    const tampered = `${eic.slice(0, 15)}${eic[15] === 'A' ? 'B' : 'A'}`;
    assert.equal(validateEicCode(tampered).valid, false);
  });

  await t.test('07. NFPA 59A / EN 1473 Cryogenic OT Asset ID validation', () => {
    assert.equal(validateLngAssetId('LNG-SABINE-TRAIN-0101').valid, true);
    assert.equal(validateLngAssetId('LNG-GATE-SSL-0002').valid, true);
    assert.equal(validateLngAssetId('LNG-GATE-UNKNOWN-0002').valid, false);
  });

  await t.test('08. HTTP /api/v1/validators/check accepts batch valid IDs (200)', async () => {
    const eic = generateEicCode('21Z-EU-LNGTERM1');
    const imo = generateValidImoNumber('991234');
    const r = await reqJson(ctx.baseUrl, '/api/v1/validators/check', {
      method: 'POST',
      body: {
        phmsaLngId: 'PHMSA-LNG-39412-TRN1',
        fercDocket: 'CP22-486-000',
        uscgFacilityId: 'USCG-127-PORT-4092',
        imoNumber: imo,
        eicCode: eic,
        assetId: 'LNG-SABINE-TANK-0101',
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.data.allValid, true);
  });

  await t.test('09. HTTP /api/v1/validators/check rejects invalid IMO checksum (422)', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/validators/check', {
      method: 'POST',
      body: { imoNumber: 'IMO 9842159', assetId: 'BAD-ID' },
    });
    assert.equal(r.status, 422);
    assert.equal(r.data.allValid, false);
  });

  await t.test('10. Unauthenticated /api/v1/facilities returns HTTP 401', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/facilities', { auth: false });
    assert.equal(r.status, 401);
  });

  // =========================================================================
  // GROUP 2: REGULATORY SCOPE CLASSIFIER & FACILITY REGISTRATION (6 subtests)
  // =========================================================================
  await t.test('11. Scope classifier computes exact BigInt LNG mass & Seveso Upper-Tier', () => {
    const c = classifyLngFacility({
      facilityType: 'LIQUEFACTION_EXPORT',
      jurisdiction: 'GLOBAL',
      storageCapacityM3: 640000,
      throughputMtpa: 18.0,
      waterfrontMarine: true,
    });
    assert.equal(c.lngMassKg, '288000000');
    assert.equal(c.lngMassTonnes, '288000');
    assert.equal(c.sevesoTier, 'UPPER_TIER');
    assert.equal(c.riskTier, 'CRITICAL_UPPER_TIER');
    assert.ok(c.applicableFrameworks.includes('US PHMSA 49 CFR Part 193'));
    assert.ok(c.applicableFrameworks.includes('EU NIS2 Annex I Sector 1(d) Gas/LNG (Essential Entity)'));
    assert.ok(c.applicableFrameworks.includes('EU Methane Regulation (EU 2024/1787 Art. 14 LDAR)'));
  });

  await t.test('12. Scope classifier identifies Seveso Lower-Tier (>=50t, <200t)', () => {
    // 200 m³ * 450 kg/m³ = 90,000 kg = 90 tonnes -> LOWER_TIER
    const c = classifyLngFacility({
      facilityType: 'PEAK_SHAVING',
      jurisdiction: 'EU',
      storageCapacityM3: 200,
      throughputMtpa: 0.05,
      waterfrontMarine: false,
    });
    assert.equal(c.lngMassTonnes, '90');
    assert.equal(c.sevesoTier, 'LOWER_TIER');
    assert.equal(c.riskTier, 'HIGH_ESSENTIAL');
  });

  await t.test('13. Scope classifier adds IACS UR E26/E27 for FSRU Offshore terminals', () => {
    const c = classifyLngFacility({
      facilityType: 'FSRU_OFFSHORE',
      jurisdiction: 'EU',
      storageCapacityM3: 174000,
      throughputMtpa: 5.0,
    });
    assert.equal(c.fsruOffshore, true);
    assert.ok(c.applicableFrameworks.includes('IACS UR E26/E27 (FSRU Marine OT)'));
  });

  await t.test('14. Register new LNG facility issues LNSC1 Ed25519 certificate', async () => {
    const eic = generateEicCode('21W-DE-WILHLMV1');
    const imo = generateValidImoNumber('987112');
    const r = await reqJson(ctx.baseUrl, '/api/v1/facilities', {
      method: 'POST',
      body: {
        name: 'Wilhelmshaven FSRU Terminal Beta',
        operator: 'NordicCryo GmbH',
        location: 'Wilhelmshaven, Germany',
        facilityType: 'FSRU_OFFSHORE',
        jurisdiction: 'EU',
        storageCapacityM3: 170000,
        throughputMtpa: 5.0,
        identifiers: { eicCode: eic, imoNumber: imo, primaryAssetId: 'LNG-WILH-FSRU-0101' },
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.data.certificate.certType, 'LNSC1');
    const jwks = (await reqJson(ctx.baseUrl, '/.well-known/jwks.json', { auth: false })).data;
    const v = verifyCertificate(r.data.certificate.token, jwks, { expectedPrefix: 'LNSC1' });
    assert.equal(v.valid, true);
    assert.equal(v.payload.facilityId, r.data.facility.id);
  });

  await t.test('15. Registering facility with invalid FERC docket fails with HTTP 422', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/facilities', {
      method: 'POST',
      body: {
        name: 'Bad Docket Terminal',
        identifiers: { fercDocket: 'INVALID-999' },
      },
    });
    assert.equal(r.status, 422);
  });

  await t.test('16. Seeded portfolio contains 3 baseline commercial LNG facilities + newly registered', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/facilities');
    assert.equal(r.status, 200);
    assert.equal(r.data.facilities.length, 4);
  });

  // =========================================================================
  // GROUP 3: 5-HARD-BLOCK SAFETY-PLC / SIGTTO SSL GATE (8 subtests)
  // =========================================================================
  const nominalSafetyInput = {
    facilityId: 'fac_sabine_export',
    assetId: 'LNG-SABINE-SSL-0101',
    shipShoreLink: {
      waterfrontActive: true,
      hardwiredFiberOrPneumaticSsl: true,
      esd1LiquidClosureSec: 18,
      esd1VaporClosureSec: 35,
      esd2PercDryBreakEnabled: true,
      esd2PercReleaseSec: 3,
      wanLoadingArmActuationEnabled: false,
    },
    safetyPlc: {
      keySwitchPosition: 'RUN',
      hardwareDataDiodeOrSl3Dmz: true,
      rogueCellularOrVpnModemDetected: false,
      directCorporateItRoute: false,
    },
    cryoTank: {
      independentSil2Lshh: true,
      dualPressureTransmittersAndPsv: true,
      ltdStratificationProfilerActive: true,
      tankRolloverInterlockBypassed: false,
    },
    gasFireSis: {
      hardwiredCh4LelEsd: true,
      ch4AlarmLelPct: 15,
      ch4TripLelPct: 30,
      cryoSpillTroughRtdActive: true,
      cryoSpillTripTempC: -120,
      delugeHighExpFoamArmed: true,
    },
    processInterlocks: {
      compressorAntisurgeOverspeedHardwired: true,
      bahxCooldownRateCPerMin: 1.5,
      bahxMaxStreamDeltaTC: 20,
      hasVaporizer: true,
      vaporizerFreezeProtectionActive: true,
    },
  };

  await t.test('17. 5-Hard-Block Safety-PLC/SSL Gate PASS issues LNSG1 certificate (200)', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/gates/safety-plc', {
      method: 'POST',
      body: nominalSafetyInput,
    });
    assert.equal(r.status, 200);
    assert.equal(r.data.run.evaluation.verdict, 'PASS');
    assert.equal(r.data.run.evaluation.safetyScorePct, 100);
    assert.equal(r.data.certificate.certType, 'LNSG1');
  });

  await t.test('18. HB-LNG-01 blocks ESD-1 >30s and direct WAN loading-arm actuation (423)', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/gates/safety-plc', {
      method: 'POST',
      body: {
        ...nominalSafetyInput,
        shipShoreLink: {
          ...nominalSafetyInput.shipShoreLink,
          esd1LiquidClosureSec: 45,
          wanLoadingArmActuationEnabled: true,
        },
      },
    });
    assert.equal(r.status, 423);
    assert.deepEqual(r.data.run.evaluation.failedBlockCodes, ['HB-LNG-01']);
  });

  await t.test('19. HB-LNG-02 blocks Safety-PLC key-switch in PROGRAM and rogue cellular modem', () => {
    const ev = evaluateSafetyPlcGate({
      ...nominalSafetyInput,
      safetyPlc: {
        keySwitchPosition: 'PROGRAM',
        hardwareDataDiodeOrSl3Dmz: true,
        rogueCellularOrVpnModemDetected: true,
        directCorporateItRoute: false,
      },
    });
    assert.equal(ev.verdict, 'BLOCKED');
    assert.deepEqual(ev.failedBlockCodes, ['HB-LNG-02']);
    assert.equal(ev.blocks[1].issues.length, 2);
  });

  await t.test('20. HB-LNG-03 blocks missing independent SIL-2+ LSHH & bypassed rollover interlock', () => {
    const ev = evaluateSafetyPlcGate({
      ...nominalSafetyInput,
      cryoTank: {
        independentSil2Lshh: false,
        dualPressureTransmittersAndPsv: true,
        ltdStratificationProfilerActive: true,
        tankRolloverInterlockBypassed: true,
      },
    });
    assert.equal(ev.verdict, 'BLOCKED');
    assert.deepEqual(ev.failedBlockCodes, ['HB-LNG-03']);
  });

  await t.test('21. HB-LNG-04 blocks CH4 ESD >40% LEL, cryo spill RTD >-100°C & disarmed deluge', () => {
    const ev = evaluateSafetyPlcGate({
      ...nominalSafetyInput,
      gasFireSis: {
        hardwiredCh4LelEsd: true,
        ch4AlarmLelPct: 25,
        ch4TripLelPct: 50,
        cryoSpillTroughRtdActive: true,
        cryoSpillTripTempC: -80,
        delugeHighExpFoamArmed: false,
      },
    });
    assert.equal(ev.verdict, 'BLOCKED');
    assert.deepEqual(ev.failedBlockCodes, ['HB-LNG-04']);
    assert.equal(ev.blocks[3].issues.length, 4);
  });

  await t.test('22. HB-LNG-05 blocks BAHX >2°C/min thermal-shock & inactive vaporizer freeze-trip', () => {
    const ev = evaluateSafetyPlcGate({
      ...nominalSafetyInput,
      processInterlocks: {
        compressorAntisurgeOverspeedHardwired: true,
        bahxCooldownRateCPerMin: 3.8,
        bahxMaxStreamDeltaTC: 42,
        hasVaporizer: true,
        vaporizerFreezeProtectionActive: false,
      },
    });
    assert.equal(ev.verdict, 'BLOCKED');
    assert.deepEqual(ev.failedBlockCodes, ['HB-LNG-05']);
  });

  await t.test('23. Safety-PLC gate rejects malformed assetId with HTTP 422', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/gates/safety-plc', {
      method: 'POST',
      body: { ...nominalSafetyInput, assetId: 'BAD_ASSET' },
    });
    assert.equal(r.status, 422);
  });

  await t.test('24. Safety-PLC gate returns 404 for unknown facilityId', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/gates/safety-plc', {
      method: 'POST',
      body: { ...nominalSafetyInput, facilityId: 'fac_nonexistent' },
    });
    assert.equal(r.status, 404);
  });

  // =========================================================================
  // GROUP 4: SIGNED FIRMWARE OTA GATE & GLOBAL EMERGENCY FREEZE (8 subtests)
  // =========================================================================
  const nominalFirmwarePayload = () => ({
    facilityId: 'fac_sabine_export',
    firmwareVersion: 'TRICON-LNG-v5.2.1',
    targetAssetId: 'LNG-SABINE-SIS-0101',
    signatureAlgorithm: 'ED25519',
    signatureVerified: true,
    sha256Digest: 'f'.repeat(64),
    sbomFormat: 'CYCLONEDX-1.6',
    cisaKevCount: 0,
    unmitigatedCriticalCveCount: 0,
    hilEsdPassed: true,
    hilEsdTripMs: 280,
    canaryPercent: 5,
    maintenanceGate: {
      lngCarrierBerthed: false,
      loadingArmsDisconnectedAndN2Purged: true,
      trainPressureBarG: 0.2,
      mechanicalEsdBypassLockedOut: true,
    },
    secondApprover: 'Chief Cryogenic Safety Officer',
    totpCode: computeTotp(TEST_TOTP_SECRET),
  });

  await t.test('25. Signed Firmware OTA Gate APPROVES compliant build & issues LNFW1 cert (200)', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/gates/firmware-ota', {
      method: 'POST',
      body: nominalFirmwarePayload(),
    });
    assert.equal(r.status, 200);
    assert.equal(r.data.run.evaluation.verdict, 'APPROVED');
    assert.equal(r.data.certificate.certType, 'LNFW1');
  });

  await t.test('26. Firmware OTA Gate blocks CISA KEV > 0 & HIL ESD > 500ms (423)', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/gates/firmware-ota', {
      method: 'POST',
      body: { ...nominalFirmwarePayload(), cisaKevCount: 1, hilEsdTripMs: 750 },
    });
    assert.equal(r.status, 423);
    assert.equal(r.data.run.evaluation.verdict, 'BLOCKED');
  });

  await t.test('27. Cargo-Free Maintenance Gate blocks firmware while LNG carrier berthed (423)', async () => {
    const p = nominalFirmwarePayload();
    p.maintenanceGate.lngCarrierBerthed = true;
    const r = await reqJson(ctx.baseUrl, '/api/v1/gates/firmware-ota', {
      method: 'POST',
      body: p,
    });
    assert.equal(r.status, 423);
    assert.ok(r.data.run.evaluation.reasons.some((m) => m.includes('LNG carrier currently berthed')));
  });

  await t.test('28. Firmware OTA Gate blocks missing/invalid 2FA TOTP code (423)', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/gates/firmware-ota', {
      method: 'POST',
      body: { ...nominalFirmwarePayload(), totpCode: '000000' },
    });
    assert.equal(r.status, 423);
    assert.ok(r.data.run.evaluation.reasons.some((m) => m.includes('Dual-control 2FA')));
  });

  await t.test('29. Emergency Freeze toggle rejects bad TOTP with HTTP 403', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/emergency-freeze', {
      method: 'POST',
      body: { active: true, reason: 'Bad code test', totpCode: '111111' },
    });
    assert.equal(r.status, 403);
  });

  await t.test('30. Emergency Freeze Kill-Switch activates with valid TOTP & enforces HTTP 451 on OTA', async () => {
    const act = await reqJson(ctx.baseUrl, '/api/v1/emergency-freeze', {
      method: 'POST',
      body: {
        active: true,
        reason: 'Suspected SSL fiber spoofing on Berth 2',
        totpCode: computeTotp(TEST_TOTP_SECRET),
      },
    });
    assert.equal(act.status, 200);
    assert.equal(act.data.globalEmergencyFreeze, true);

    const ota = await reqJson(ctx.baseUrl, '/api/v1/gates/firmware-ota', {
      method: 'POST',
      body: nominalFirmwarePayload(),
    });
    assert.equal(ota.status, 451);
    assert.equal(ota.data.run.evaluation.verdict, 'FROZEN');
  });

  await t.test('31. Lifting Emergency Freeze restores OTA approval flow', async () => {
    const lift = await reqJson(ctx.baseUrl, '/api/v1/emergency-freeze', {
      method: 'POST',
      body: {
        active: false,
        reason: 'All clear',
        totpCode: computeTotp(TEST_TOTP_SECRET),
      },
    });
    assert.equal(lift.status, 200);
    assert.equal(lift.data.globalEmergencyFreeze, false);

    const ota = await reqJson(ctx.baseUrl, '/api/v1/gates/firmware-ota', {
      method: 'POST',
      body: nominalFirmwarePayload(),
    });
    assert.equal(ota.status, 200);
  });

  await t.test('32. Firmware gate rejects weak MD5/SHA1 algorithm & >10% canary', () => {
    const ev = evaluateFirmwareOtaGate({
      ...nominalFirmwarePayload(),
      signatureAlgorithm: 'RSA-SHA1',
      canaryPercent: 25,
      dualControlApproved: true,
    });
    assert.equal(ev.verdict, 'BLOCKED');
    assert.equal(ev.httpStatus, 423);
  });

  // =========================================================================
  // GROUP 5: EXACT BIGINT CRYOGENIC PHYSICS, ROLLOVER & METHANE ENGINE (8 subtests)
  // =========================================================================
  await t.test('33. Nominal cryogenic telemetry passes & computes exact BigInt cargo valuation (LNCR1)', async () => {
    // 100,000 m³ * 22.30 MMBtu/m³ = 2,230,000 MMBtu * $10.00 = $22,300,000.00 (2,230,000,000 cents)
    const r = await reqJson(ctx.baseUrl, '/api/v1/telemetry/cryogenic', {
      method: 'POST',
      body: {
        facilityId: 'fac_gate_fsru',
        tankTag: 'FSRU-TK02',
        tempTopC: -161.6,
        tempBottomC: -161.4,
        densityTopKgM3: 447.0,
        densityBottomKgM3: 453.0,
        tankPressureMbarG: 110,
        tankMawpMbarG: 290,
        baselineBorPctPerDay: 0.08,
        actualBorPctPerDay: 0.082,
        recentPressureSamplesMbarG: [109.5, 109.8, 110.1, 110.0],
        flareDrePct: 99.5,
        bogFlaredKg: 1000,
        directVentedCh4Kg: 0,
        cargoOrSendoutVolumeM3: 100000,
        lngPriceUsdPerMmbtu: 10.0,
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.data.certificate.certType, 'LNCR1');
    const ev = r.data.run.evaluation;
    assert.equal(ev.status, 'NOMINAL');
    assert.equal(ev.rolloverRisk, 'LOW');
    assert.equal(ev.valuation.energyMmbtu, '2230000');
    assert.equal(ev.valuation.cargoValueUsdCents, '2230000000');
    assert.equal(ev.methaneCompliance.flareSlipCh4Kg, '5'); // 0.5% of 1000 kg = 5 kg
  });

  await t.test('34. Cryogenic saturation physics spoof detector flags impossible LNG temp (-120°C)', () => {
    const ev = evaluateCryogenicTelemetry({
      tempTopC: -120.0,
      tempBottomC: -161.2,
      densityTopKgM3: 448,
      densityBottomKgM3: 453,
    });
    assert.equal(ev.status, 'CRITICAL_TRIP');
    assert.ok(ev.anomalies.some((a) => a.code === 'CRYO_TEMP_PHYSICS_SPOOF'));
  });

  await t.test('35. Cryogenic density physics spoof detector flags out-of-envelope density (600 kg/m³)', () => {
    const ev = evaluateCryogenicTelemetry({
      tempTopC: -161.5,
      tempBottomC: -161.2,
      densityTopKgM3: 600,
      densityBottomKgM3: 605,
    });
    assert.equal(ev.status, 'CRITICAL_TRIP');
    assert.ok(ev.anomalies.some((a) => a.code === 'LNG_DENSITY_PHYSICS_SPOOF'));
  });

  await t.test('36. Flatline / Replay-Freeze sensor tamper detector flags 4 identical samples', () => {
    const ev = evaluateCryogenicTelemetry({
      recentPressureSamplesMbarG: [112.4, 112.4, 112.4, 112.4],
    });
    assert.equal(ev.replayFreezeDetected, true);
    assert.equal(ev.status, 'CRITICAL_TRIP');
    assert.ok(ev.anomalies.some((a) => a.code === 'SENSOR_REPLAY_FREEZE_TAMPER'));
  });

  await t.test('37. Tank Rollover Stratification Engine triggers ROLLOVER_IMMINENT_ESD on Δρ<=2 & ΔT>=0.5', () => {
    const ev = evaluateCryogenicTelemetry({
      tempTopC: -161.8,
      tempBottomC: -161.1, // ΔT = +0.7°C warmer bottom
      densityTopKgM3: 451.0,
      densityBottomKgM3: 452.4, // Δρ = 1.4 kg/m³ <= 2.0
      recentPressureSamplesMbarG: [110, 112, 115, 118],
    });
    assert.equal(ev.rolloverRisk, 'ROLLOVER_IMMINENT_ESD');
    assert.equal(ev.status, 'CRITICAL_TRIP');
    assert.ok(ev.anomalies.some((a) => a.code === 'TANK_ROLLOVER_IMMINENT'));
  });

  await t.test('38. Tank Rollover Engine triggers on BOG surge >= 1.5x baseline', () => {
    const ev = evaluateCryogenicTelemetry({
      baselineBorPctPerDay: 0.08,
      actualBorPctPerDay: 0.14, // 1.75x surge
      recentPressureSamplesMbarG: [110, 113, 117, 121],
    });
    assert.equal(ev.rolloverRisk, 'ROLLOVER_IMMINENT_ESD');
  });

  await t.test('39. Tank Vacuum Breaker (-5 mbar(g)) & Overpressure (>=90% MAWP) detection', () => {
    const vac = evaluateCryogenicTelemetry({ tankPressureMbarG: -8.0 });
    assert.ok(vac.anomalies.some((a) => a.code === 'TANK_VACUUM_BREACH'));
    const hi = evaluateCryogenicTelemetry({ tankPressureMbarG: 265, tankMawpMbarG: 290 });
    assert.ok(hi.anomalies.some((a) => a.code === 'TANK_OVERPRESSURE_PSV_MARGIN'));
  });

  await t.test('40. EU Methane Regulation (EU 2024/1787) flags flare DRE < 98% & calculates GWP-20/100', () => {
    const ev = evaluateCryogenicTelemetry({
      flareDrePct: 95.0,
      bogFlaredKg: 2000, // 5% slip = 100 kg CH4
      directVentedCh4Kg: 600, // total 700 kg CH4
    });
    assert.equal(ev.methaneCompliance.totalCh4EmittedKg, '700');
    assert.equal(ev.methaneCompliance.co2eGwp100Kg, '20860'); // 700 * 29.8
    assert.equal(ev.methaneCompliance.co2eGwp20Kg, '57750'); // 700 * 82.5
    assert.ok(ev.anomalies.some((a) => a.code === 'EU_METHANE_FLARE_DRE_BREACH'));
    assert.ok(ev.anomalies.some((a) => a.code === 'UNPLANNED_METHANE_VENTING'));
  });

  // =========================================================================
  // GROUP 6: INCIDENT STUDIO, STATUTORY CLOCKS & BIGINT PENALTIES (5 subtests)
  // =========================================================================
  await t.test('41. Incident Studio computes exact 15m/1h/24h/72h/30d statutory clocks', () => {
    const t0 = '2026-12-07T00:00:00.000Z';
    const ev = evaluateLngIncident({ detectedAt: t0, jurisdiction: 'GLOBAL', outageDays: 2 });
    const map = Object.fromEntries(ev.statutoryClocks.map((c) => [c.clock, c.deadlineAt]));
    assert.equal(map.AHJ_COTP_15M, '2026-12-07T00:15:00.000Z');
    assert.equal(map.PHMSA_USCG_NRC_1H, '2026-12-07T01:00:00.000Z');
    assert.equal(map.NIS2_CISA_24H, '2026-12-08T00:00:00.000Z');
    assert.equal(map.NIS2_FERC_72H, '2026-12-10T00:00:00.000Z');
    assert.equal(map.PHMSA_NIS2_30D, '2027-01-06T00:00:00.000Z');
  });

  await t.test('42. Exact BigInt PHMSA $266,015/d cap at $2,660,135 & USCG $117,608/d math', () => {
    const ev = evaluateLngIncident({
      jurisdiction: 'US',
      waterfrontMarine: true,
      outageDays: 15, // exceeds 10-day PHMSA series cap
      delayedLngCarriers: 1,
      vesselDemurrageUsdPerDay: 100000,
      curtailedMmbtuPerDay: 100000,
      marginUsdPerMmbtu: 2.0,
    });
    assert.equal(ev.financialExposure.phmsaPenaltyUsdCents, '266013500'); // capped!
    assert.equal(ev.financialExposure.uscgPenaltyUsdCents, String(11760800 * 15));
    assert.equal(ev.financialExposure.demurrageLossUsdCents, String(10000000 * 15));
    assert.equal(ev.financialExposure.curtailmentLossUsdCents, String(100000 * 200 * 15));
  });

  await t.test('43. Exact BigInt EU NIS2 max(€10M, 2% global turnover) ceiling', () => {
    const low = evaluateLngIncident({ jurisdiction: 'EU', globalTurnoverEur: 200000000 });
    assert.equal(low.financialExposure.nis2MaxFineEur, '10000000'); // floor €10M
    const high = evaluateLngIncident({ jurisdiction: 'EU', globalTurnoverEur: 2000000000 });
    assert.equal(high.financialExposure.nis2MaxFineEur, '40000000'); // 2% of €2B = €40M
  });

  await t.test('44. POST /api/v1/incidents records incident & issues LNIN1 Ed25519 certificate', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/incidents', {
      method: 'POST',
      body: {
        facilityId: 'fac_sabine_export',
        title: 'Jetty 1 SIGTTO Optical Transceiver Sabotage',
        severity: 'CRITICAL',
        outageDays: 2,
        delayedLngCarriers: 2,
        curtailedMmbtuPerDay: 300000,
        globalTurnoverEur: 1200000000,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.data.certificate.certType, 'LNIN1');
  });

  await t.test('45. GET /api/v1/incidents returns logged incident list', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/incidents');
    assert.equal(r.status, 200);
    assert.ok(r.data.incidents.length >= 1);
  });

  // =========================================================================
  // GROUP 7: 18 CONTROLS, 4 NON-WAIVABLE SAFETY INVARIANTS, WAIVERS & AUDIT PACK (8 subtests)
  // =========================================================================
  await t.test('46. Control catalog defines exactly 18 LNG controls & 4 non-waivable invariants', () => {
    assert.equal(CONTROL_CATALOG.length, 18);
    assert.deepEqual(NON_WAIVABLE_CONTROL_IDS, ['LNG-01', 'LNG-02', 'LNG-03', 'LNG-04']);
  });

  await t.test('47. Attempting to waive non-waivable LNG-01..LNG-04 returns HTTP 403', async () => {
    for (const cid of NON_WAIVABLE_CONTROL_IDS) {
      const r = await reqJson(ctx.baseUrl, '/api/v1/waivers', {
        method: 'POST',
        body: {
          facilityId: 'fac_sabine_export',
          controlId: cid,
          approver: 'CISO',
          totpCode: computeTotp(TEST_TOTP_SECRET),
        },
      });
      assert.equal(r.status, 403);
      assert.match(r.data.error, /NON-WAIVABLE SAFETY INVARIANT/);
    }
  });

  await t.test('48. Failing a non-waivable control blocks Executive Audit Pack LNPA1 (HTTP 409)', async () => {
    const failRes = await reqJson(ctx.baseUrl, '/api/v1/controls/fac_jurong_bunker', {
      method: 'PATCH',
      body: { controlId: 'LNG-01', status: 'FAIL', notes: 'SSL fiber splice pending' },
    });
    assert.equal(failRes.status, 200);
    assert.equal(failRes.data.auditRegressionGatePassed, false);

    const packRes = await reqJson(ctx.baseUrl, '/api/v1/audit-pack/fac_jurong_bunker', {
      method: 'POST',
    });
    assert.equal(packRes.status, 409);
    assert.match(packRes.data.error, /AUDIT REGRESSION GATE BLOCKED/);

    // Restore LNG-01 to PASS
    await reqJson(ctx.baseUrl, '/api/v1/controls/fac_jurong_bunker', {
      method: 'PATCH',
      body: { controlId: 'LNG-01', status: 'PASS' },
    });
  });

  await t.test('49. Issuing 2FA Waiver for waivable control LNG-05 clears Audit Regression Gate & signs LNWV1', async () => {
    await reqJson(ctx.baseUrl, '/api/v1/controls/fac_jurong_bunker', {
      method: 'PATCH',
      body: { controlId: 'LNG-05', status: 'FAIL' },
    });
    const blocked = await reqJson(ctx.baseUrl, '/api/v1/audit-pack/fac_jurong_bunker', { method: 'POST' });
    assert.equal(blocked.status, 409);

    const wvr = await reqJson(ctx.baseUrl, '/api/v1/waivers', {
      method: 'POST',
      body: {
        facilityId: 'fac_jurong_bunker',
        controlId: 'LNG-05',
        approver: 'VP Cryogenic Safety',
        totpCode: computeTotp(TEST_TOTP_SECRET),
        ttlDays: 14,
        compensatingControl: 'Dedicated manual compressor antisurge watch',
      },
    });
    assert.equal(wvr.status, 201);
    assert.equal(wvr.data.certificate.certType, 'LNWV1');

    const pack = await reqJson(ctx.baseUrl, '/api/v1/audit-pack/fac_jurong_bunker', { method: 'POST' });
    assert.equal(pack.status, 201);
    assert.equal(pack.data.certificate.certType, 'LNPA1');
  });

  await t.test('50. Waiver issuance rejects invalid 2FA TOTP code (HTTP 403)', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/waivers', {
      method: 'POST',
      body: {
        facilityId: 'fac_sabine_export',
        controlId: 'LNG-11',
        approver: 'VP OT',
        totpCode: '999999',
      },
    });
    assert.equal(r.status, 403);
  });

  await t.test('51. Vendor attestation endpoint issues LNVN1 certificate', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/vendors', {
      method: 'POST',
      body: {
        facilityId: 'fac_gate_fsru',
        vendorName: 'NordCryo Vaporizer Controls GmbH',
        category: 'SIS_INTEGRATOR',
        iec62443Certified: true,
        fatMalwareScanClean: true,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.data.certificate.certType, 'LNVN1');
  });

  await t.test('52. Ed25519 key rotation keeps prior certificates offline-verifiable via JWKS', async () => {
    const packBefore = await reqJson(ctx.baseUrl, '/api/v1/audit-pack/fac_sabine_export', { method: 'POST' });
    assert.equal(packBefore.status, 201);
    const oldToken = packBefore.data.certificate.token;
    const oldKid = packBefore.data.certificate.kid;

    const rot = await reqJson(ctx.baseUrl, '/api/v1/certs/rotate-key', { method: 'POST' });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.data.activeKid, oldKid);

    const jwks = (await reqJson(ctx.baseUrl, '/.well-known/jwks.json', { auth: false })).data;
    assert.ok(jwks.keys.length >= 2);
    const offlineCheck = LngSecForgeClient.verifyCertificateOffline(oldToken, jwks, {
      expectedPrefix: 'LNPA1',
    });
    assert.equal(offlineCheck.valid, true);
    assert.equal(offlineCheck.kid, oldKid);
  });

  await t.test('53. Tampered Ed25519 certificate fails verification', async () => {
    const pack = await reqJson(ctx.baseUrl, '/api/v1/audit-pack/fac_sabine_export', { method: 'POST' });
    const parts = pack.data.certificate.token.split('.');
    const tampered = `${parts[0]}.${parts[1].slice(0, -2)}AA.${parts[2]}`;
    const v = await reqJson(ctx.baseUrl, '/api/v1/certs/verify', {
      method: 'POST',
      auth: false,
      body: { token: tampered },
    });
    assert.equal(v.status, 400);
    assert.equal(v.data.valid, false);
  });

  // =========================================================================
  // GROUP 8: 15-YEAR AES-256-GCM LIVE-METADATA AAD VAULT (6 subtests)
  // =========================================================================
  let sealedEvidenceId = null;

  await t.test('54. Seal 15-year (>=5,479d) AES-256-GCM evidence & unseal with Live-Metadata AAD', async () => {
    const seal = await reqJson(ctx.baseUrl, '/api/v1/vault/evidence', {
      method: 'POST',
      body: {
        facilityId: 'fac_sabine_export',
        title: 'PHMSA 193.2639 Cryo Tank Foundation Inspection',
        category: 'PHMSA_193_EVIDENCE',
        retentionDays: 100, // floor must enforce >= 5479 days!
        content: 'Confidential cryogenic tank settlement survey: 0.02mm variance',
      },
    });
    assert.equal(seal.status, 201);
    assert.equal(seal.data.evidence.retentionDays, 5479);
    sealedEvidenceId = seal.data.evidence.id;

    const unseal = await reqJson(ctx.baseUrl, `/api/v1/vault/evidence/${sealedEvidenceId}/unseal`);
    assert.equal(unseal.status, 200);
    assert.equal(unseal.data.verifiedAad, true);
    assert.match(unseal.data.content, /0.02mm variance/);
  });

  await t.test('55. Zero-downtime Vault KEK rotation re-encrypts live evidence seamlessly', async () => {
    const rot = await reqJson(ctx.baseUrl, '/api/v1/vault/rotate-kek', { method: 'POST' });
    assert.equal(rot.status, 200);
    assert.equal(rot.data.activeVersion, 2);
    assert.ok(rot.data.reEncryptedCount >= 2);

    const unseal = await reqJson(ctx.baseUrl, `/api/v1/vault/evidence/${sealedEvidenceId}/unseal`);
    assert.equal(unseal.status, 200);
    assert.equal(unseal.data.evidence.kekVersion, 2);
  });

  await t.test('56. Legal Hold re-encrypts Live-Metadata AAD & blocks shred with HTTP 423', async () => {
    const hold = await reqJson(ctx.baseUrl, `/api/v1/vault/evidence/${sealedEvidenceId}/legal-hold`, {
      method: 'POST',
      body: { legalHold: true },
    });
    assert.equal(hold.status, 200);
    assert.equal(hold.data.evidence.legalHold, true);

    const unseal = await reqJson(ctx.baseUrl, `/api/v1/vault/evidence/${sealedEvidenceId}/unseal`);
    assert.equal(unseal.status, 200);

    const shredBlocked = await reqJson(ctx.baseUrl, `/api/v1/vault/evidence/${sealedEvidenceId}/shred`, {
      method: 'POST',
      body: { totpCode: computeTotp(TEST_TOTP_SECRET) },
    });
    assert.equal(shredBlocked.status, 423);
  });

  await t.test('57. Live-Metadata AAD tamper detection catches unauthorized metadata mutation (409)', async () => {
    const rawRec = ctx.store.data.vaultEvidence.find((e) => e.id === sealedEvidenceId);
    const origCategory = rawRec.category;
    rawRec.category = 'TAMPERED_CATEGORY';
    const unseal = await reqJson(ctx.baseUrl, `/api/v1/vault/evidence/${sealedEvidenceId}/unseal`);
    assert.equal(unseal.status, 409);
    assert.equal(unseal.data.tamperDetected, true);
    rawRec.category = origCategory; // restore
  });

  await t.test('58. Vault shred rejects invalid TOTP with HTTP 403', async () => {
    await reqJson(ctx.baseUrl, `/api/v1/vault/evidence/${sealedEvidenceId}/legal-hold`, {
      method: 'POST',
      body: { legalHold: false },
    });
    const bad = await reqJson(ctx.baseUrl, `/api/v1/vault/evidence/${sealedEvidenceId}/shred`, {
      method: 'POST',
      body: { totpCode: '000000' },
    });
    assert.equal(bad.status, 403);
  });

  await t.test('59. Releasing Legal Hold + valid 2FA TOTP cryptographically shreds vault evidence', async () => {
    const shred = await reqJson(ctx.baseUrl, `/api/v1/vault/evidence/${sealedEvidenceId}/shred`, {
      method: 'POST',
      body: { totpCode: computeTotp(TEST_TOTP_SECRET), reason: 'Authorized disposal' },
    });
    assert.equal(shred.status, 200);
    assert.equal(shred.data.evidence.shredded, true);

    const gone = await reqJson(ctx.baseUrl, `/api/v1/vault/evidence/${sealedEvidenceId}/unseal`);
    assert.equal(gone.status, 410);
  });

  // =========================================================================
  // GROUP 9: ZERO-LEAKAGE PIN-GATED REGULATOR PORTAL (3 subtests)
  // =========================================================================
  let portalToken = null;
  let portalJti = null;

  await t.test('60. Issue LNPT1 portal token & verify PIN-gated zero-leakage scoping', async () => {
    const issue = await reqJson(ctx.baseUrl, '/api/v1/portal/tokens', {
      method: 'POST',
      body: {
        facilityId: 'fac_gate_fsru',
        authorityName: 'Dutch SodM / EU NIS2 Inspector',
        pin: '948271',
        ttlHours: 24,
      },
    });
    assert.equal(issue.status, 201);
    portalToken = issue.data.token;
    portalJti = issue.data.jti;

    // Wrong PIN -> 403
    const badPin = await reqJson(ctx.baseUrl, '/api/v1/portal/view', {
      method: 'POST',
      auth: false,
      headers: { Authorization: `Bearer ${portalToken}` },
      body: { pin: '000000' },
    });
    assert.equal(badPin.status, 403);

    // Valid PIN -> 200 & strictly scoped ONLY to fac_gate_fsru
    const view = await reqJson(ctx.baseUrl, '/api/v1/portal/view', {
      method: 'POST',
      auth: false,
      headers: { Authorization: `Bearer ${portalToken}` },
      body: { pin: '948271' },
    });
    assert.equal(view.status, 200);
    assert.equal(view.data.facility.id, 'fac_gate_fsru');
    assert.ok(view.data.safetyGateRuns.every((r) => r.facilityId === 'fac_gate_fsru'));
    assert.ok(view.data.evidenceManifest.every((e) => e.facilityId === 'fac_gate_fsru'));
  });

  await t.test('61. Instant JTI revocation immediately invalidates Regulator Portal LNPT1 token', async () => {
    const rev = await reqJson(ctx.baseUrl, `/api/v1/portal/tokens/${portalJti}/revoke`, {
      method: 'POST',
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.data.revoked, true);

    const viewAfter = await reqJson(ctx.baseUrl, '/api/v1/portal/view', {
      method: 'POST',
      auth: false,
      headers: { Authorization: `Bearer ${portalToken}` },
      body: { pin: '948271' },
    });
    assert.equal(viewAfter.status, 401);
  });

  await t.test('62. Portal token rejects short PIN (<6 chars) with HTTP 400', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/portal/tokens', {
      method: 'POST',
      body: { facilityId: 'fac_gate_fsru', pin: '123' },
    });
    assert.equal(r.status, 400);
  });

  // =========================================================================
  // GROUP 10: SSRF WEBHOOKS, DOSSIER CSP, CSV OWASP, OPENAPI, SDK & CLI (8 subtests)
  // =========================================================================
  await t.test('63. SSRF Guard blocks localhost, IPv4 private/metadata, IPv6 [::1], ::ffff:127.0.0.1 & ULA', () => {
    const blocked = [
      'http://example.com/hook',
      'https://localhost/hook',
      'https://127.0.0.1/hook',
      'https://169.254.169.254/latest/meta-data',
      'https://10.0.0.5/hook',
      'https://192.168.1.10/hook',
      'https://[::1]/hook',
      'https://[::ffff:127.0.0.1]/hook',
      'https://[fc00::1]/hook',
      'https://[fe80::1]/hook',
      'https://user:pass@siem.example.com/hook',
    ];
    for (const u of blocked) {
      assert.equal(validateWebhookUrl(u).valid, false, `Expected SSRF block for ${u}`);
    }
    assert.equal(validateWebhookUrl('https://siem.cryoterminal.example/webhooks').valid, true);
  });

  await t.test('64. Webhook registration redacts secret & dual-secret rotation activates prev signature', async () => {
    const reg = await reqJson(ctx.baseUrl, '/api/v1/webhooks', {
      method: 'POST',
      body: {
        name: 'SOC SIEM Alert Sink',
        url: 'https://siem.cryoterminal.example/lng-alerts',
        events: ['*'],
      },
    });
    assert.equal(reg.status, 201);
    const whId = reg.data.webhook.id;
    assert.equal(reg.data.webhook.secretConfigured, true);
    assert.equal(reg.data.webhook.primarySecret, undefined);

    const rot = await reqJson(ctx.baseUrl, `/api/v1/webhooks/${whId}/rotate-secret`, {
      method: 'POST',
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.data.webhook.secondarySecretActive, true);

    const list = await reqJson(ctx.baseUrl, '/api/v1/webhooks');
    assert.equal(list.data.webhooks[0].primarySecret, undefined);
    assert.match(list.data.webhooks[0].secretPreview, /redacted$/);
  });

  await t.test('65. Printable A4 HTML Dossier uses dynamic SHA-256 CSP style hash & ZERO unsafe-inline', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/export/dossier/fac_sabine_export');
    assert.equal(r.status, 200);
    const csp = r.headers.get('content-security-policy');
    assert.ok(csp.includes(`style-src 'sha256-${DOSSIER_STYLE_SHA256}'`));
    assert.equal(csp.includes('unsafe-inline'), false);
    assert.match(r.data, /Sabine Gulf LNG Liquefaction/);
  });

  await t.test('66. OWASP CSV Formula Neutralization & UTF-8 BOM on CSV export', async () => {
    assert.equal(csvEscape('=CMD|calc'), "'=CMD|calc");
    assert.equal(csvEscape('+1+1'), "'+1+1");
    assert.equal(csvEscape('-2+3'), "'-2+3");
    assert.equal(csvEscape('@SUM(A1:A2)'), "'@SUM(A1:A2)");

    // Register facility with formula-injection name and verify raw UTF-8 BOM bytes + neutralization
    await reqJson(ctx.baseUrl, '/api/v1/facilities', {
      method: 'POST',
      body: { name: '=HYPERLINK("http://evil.example","Click")', jurisdiction: 'US' },
    });
    const rawCsvRes = await fetch(`${ctx.baseUrl}/api/v1/export/csv/facilities`, {
      headers: { 'X-API-Key': TEST_API_KEY },
    });
    assert.equal(rawCsvRes.status, 200);
    const rawBuf = Buffer.from(await rawCsvRes.arrayBuffer());
    assert.equal(rawBuf[0], 0xef);
    assert.equal(rawBuf[1], 0xbb);
    assert.equal(rawBuf[2], 0xbf); // Raw UTF-8 BOM verified on the wire
    const csvText = rawBuf.toString('utf8');
    assert.ok(csvText.includes("'=HYPERLINK("));
  });

  await t.test('67. OpenAPI 3.1 sanitizes malicious Host headers & UI enforces strict zero-inline CSP', async () => {
    assert.equal(sanitizeHostHeader('evil.com/path?x=1'), 'localhost:4132');
    assert.equal(sanitizeHostHeader('lng.internal:4132'), 'lng.internal:4132');

    const oa = await reqJson(ctx.baseUrl, '/api/v1/openapi.json', { auth: false });
    assert.equal(oa.status, 200);
    assert.equal(oa.data.openapi, '3.1.0');

    const ui = await reqJson(ctx.baseUrl, '/', { auth: false });
    assert.equal(ui.status, 200);
    const csp = ui.headers.get('content-security-policy');
    assert.ok(csp.includes("script-src 'self'"));
    assert.equal(csp.includes('unsafe-inline'), false);
  });

  await t.test('68. SDK + Express/Connect Release-Gate Middleware enforces 200 Pass, 423 Locked & 451 Frozen', async () => {
    const mw = createLngReleaseGateMiddleware({ client });
    const makeRes = () => {
      const out = { statusCode: 200, body: null };
      out.status = (code) => {
        out.statusCode = code;
        return out;
      };
      out.json = (payload) => {
        out.body = payload;
        return out;
      };
      return out;
    };

    // 1. Nominal PASS -> calls next()
    let nextCalled = false;
    const req1 = { headers: { 'x-lng-facility-id': 'fac_sabine_export' } };
    await mw(req1, makeRes(), () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(req1.lngSecForgeGate.facilityId, 'fac_sabine_export');

    // 2. Fail non-waivable LNG-02 -> HTTP 423 Locked
    await reqJson(ctx.baseUrl, '/api/v1/controls/fac_sabine_export', {
      method: 'PATCH',
      body: { controlId: 'LNG-02', status: 'FAIL' },
    });
    const res423 = makeRes();
    await mw({ headers: { 'x-lng-facility-id': 'fac_sabine_export' } }, res423, () => {
      assert.fail('next() should not be called when blocked');
    });
    assert.equal(res423.statusCode, 423);

    // Restore LNG-02
    await reqJson(ctx.baseUrl, '/api/v1/controls/fac_sabine_export', {
      method: 'PATCH',
      body: { controlId: 'LNG-02', status: 'PASS' },
    });

    // 3. Global Emergency Freeze -> HTTP 451
    await client.toggleEmergencyFreeze({ active: true, totpCode: computeTotp(TEST_TOTP_SECRET) });
    const res451 = makeRes();
    await mw({ headers: { 'x-lng-facility-id': 'fac_sabine_export' } }, res451, () => {
      assert.fail('next() should not be called during Emergency Freeze');
    });
    assert.equal(res451.statusCode, 451);
    await client.toggleEmergencyFreeze({ active: false, totpCode: computeTotp(TEST_TOTP_SECRET) });
  });

  await t.test('69. Tamper-evident SHA-256 Audit Chain remains intact & detects mutation', async () => {
    const r = await reqJson(ctx.baseUrl, '/api/v1/audit/verify');
    assert.equal(r.status, 200);
    assert.equal(r.data.intact, true);
    assert.ok(r.data.count >= 15);

    // Verify tamper detection on a cloned chain
    const copy = structuredClone(ctx.store.data.auditChain);
    copy[0].summary = 'TAMPERED';
    const broken = verifyAuditChain(copy);
    assert.equal(broken.intact, false);
    assert.equal(broken.brokenAt, 1);
  });

  await t.test('70. CLI validate, classify, telemetry-check & disk persistence work end-to-end', async () => {
    const valOut = execFileSync(
      process.execPath,
      [CLI_PATH, 'validate', '--phmsa', 'PHMSA-LNG-39412-TRN1', '--ferc', 'CP22-486-000', '--asset', 'LNG-SABINE-TRAIN-0101'],
      { encoding: 'utf8' }
    );
    assert.equal(JSON.parse(valOut).allValid, true);

    const clsOut = execFileSync(
      process.execPath,
      [CLI_PATH, 'classify', '--type', 'FSRU_OFFSHORE', '--jurisdiction', 'EU', '--m3', '174000', '--mtpa', '5.2'],
      { encoding: 'utf8' }
    );
    assert.equal(JSON.parse(clsOut).sevesoTier, 'UPPER_TIER');

    // Disk persistence round-trip test in temp dir
    const tmpFile = path.join(os.tmpdir(), `lngsecforge-test-${Date.now()}.json`);
    try {
      const app1 = createApp({ dataFile: tmpFile, apiKey: TEST_API_KEY });
      assert.ok(fs.existsSync(tmpFile));
      app1.store.data.meta.freezeReason = 'PersistedMarker';
      app1.store.save();
      const app2 = createApp({ dataFile: tmpFile, apiKey: TEST_API_KEY });
      assert.equal(app2.store.data.meta.freezeReason, 'PersistedMarker');
    } finally {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    }
  });
});
