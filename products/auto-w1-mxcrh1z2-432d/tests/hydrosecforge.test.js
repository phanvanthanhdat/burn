import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import crypto from 'node:crypto';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { createHydroSecServer } from '../src/server.js';
import {
  computeTotp,
  verifyCertificate,
  verifyAuditChain,
  validateWebhookUrl,
} from '../src/security.js';
import {
  generateValidEic,
  validateEic,
  validateNidId,
  validateFercProjectNumber,
  validateIcoldId,
  validateEiaPlantCode,
  validateHydroAssetId,
  classifyDamRegulatoryScope,
  evaluateSpillwaySafetyGate,
  evaluateTelemetryBatch,
  computeIncidentClocksAndExposure,
} from '../src/hydrosec-engine.js';
import { HYDRO_CONTROL_CATALOG } from '../src/compliance-engine.js';
import { MIN_RETENTION_DAYS } from '../src/vault-engine.js';
import { HydroSecForgeClient, hydroReleaseGateMiddleware } from '../sdk/index.js';

const API_KEY = 'hsf-test-secret-key';

function tempDataPath(tag) {
  return path.join(os.tmpdir(), `hydrosecforge-${tag}-${process.pid}-${crypto.randomBytes(4).toString('hex')}.json`);
}

async function startTestServer(options = {}) {
  const dataFile = tempDataPath('srv');
  const instance = createHydroSecServer({
    dataFile,
    apiKey: API_KEY,
    dryRunWebhooks: true,
    ...options,
  });
  await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
  const { port } = instance.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const client = new HydroSecForgeClient({ baseUrl, apiKey: API_KEY, actor: 'test-runner' });
  return {
    ...instance,
    baseUrl,
    client,
    dataFile,
    cleanup: async () => {
      await instance.close();
      try {
        if (fs.existsSync(dataFile)) fs.unlinkSync(dataFile);
      } catch {
        // ignore temp cleanup errors
      }
    },
  };
}

test('HydroSecForge Comprehensive Verification Suite (60 Automated Tests)', async (t) => {
  const ctx = await startTestServer();
  t.after(async () => {
    await ctx.cleanup();
  });

  // --- 1..8: Authentic Hydroelectric & Dam Safety Domain Validators ---
  await t.test('01. USACE NIDID accepts valid state codes and rejects invalid state or 00000 serial', () => {
    assert.equal(validateNidId('WA00263').valid, true);
    assert.equal(validateNidId('PR00014').valid, true);
    assert.equal(validateNidId('ZZ00263').valid, false);
    assert.equal(validateNidId('CA00000').valid, false);
    assert.equal(validateNidId('WA263').valid, false);
  });

  await t.test('02. FERC Project Number validates P-NNNNN and sub-docket P-NNNNN-NNN', () => {
    assert.equal(validateFercProjectNumber('P-02145').valid, true);
    assert.equal(validateFercProjectNumber('P-12345-002').valid, true);
    assert.equal(validateFercProjectNumber('P-0000').valid, false);
    assert.equal(validateFercProjectNumber('X-02145').valid, false);
  });

  await t.test('03. ICOLD World Register ID validates ISO2-NNNNN and rejects 00000', () => {
    assert.equal(validateIcoldId('CH-00142').valid, true);
    assert.equal(validateIcoldId('US-04821').valid, true);
    assert.equal(validateIcoldId('FR-00000').valid, false);
    assert.equal(validateIcoldId('USA-04821').valid, false);
  });

  await t.test('04. ENTSO-E 16-char Mod-37 EIC generator produces valid check char and detects corruption', () => {
    const eic = generateValidEic('17', 'W', 'RHONEHYD0099');
    assert.equal(eic.length, 16);
    assert.equal(validateEic(eic).valid, true);
    const corrupted = `${eic.slice(0, 15)}${eic[15] === 'A' ? 'B' : 'A'}`;
    assert.equal(validateEic(corrupted).valid, false);
  });

  await t.test('05. EIA Plant Code validates 1-6 positive digits only', () => {
    assert.equal(validateEiaPlantCode('6142').valid, true);
    assert.equal(validateEiaPlantCode('0').valid, false);
    assert.equal(validateEiaPlantCode('1234567').valid, false);
    assert.equal(validateEiaPlantCode('AB12').valid, false);
  });

  await t.test('06. Hydro Asset ID validates TURB/PSH/GATE/PEN/PIEZO/PLC/GOV/MIV/SUB types', () => {
    assert.equal(validateHydroAssetId('CASC-GATE-01').valid, true);
    assert.equal(validateHydroAssetId('ALPS-PSH-UNIT4').valid, true);
    assert.equal(validateHydroAssetId('CASC-GOV-02').valid, true);
    assert.equal(validateHydroAssetId('CASC-UNKNOWN-01').valid, false);
  });

  await t.test('07. Multi-jurisdiction scope classifier detects FERC Part 12D, NERC High/Medium BES & ICOLD large dam', () => {
    const highBes = classifyDamRegulatoryScope({
      jurisdiction: 'US_FERC',
      damHeightMeters: 165,
      reservoirCapacityMillionM3: 1200,
      installedCapacityMw: 1800,
      hazardPotential: 'HIGH',
      downstreamPopulationAtRisk: 50000,
    });
    assert.equal(highBes.fercPart12DApplicable, true);
    assert.equal(highBes.nercBesImpact, 'HIGH_BES');
    assert.equal(highBes.icoldLargeDam, true);
    assert.equal(highBes.riskTier, 'CRITICAL_NATIONAL_INFRASTRUCTURE');
  });

  await t.test('08. EU NIS2 Annex I Sector 1(a) Electricity & EU CER Critical Dam scope triggers for Alpine PSH', () => {
    const euScope = classifyDamRegulatoryScope({
      jurisdiction: 'EU_NIS2_CER',
      damHeightMeters: 86,
      reservoirCapacityMillionM3: 92,
      installedCapacityMw: 680,
      hazardPotential: 'HIGH',
      isPumpedStorage: true,
      downstreamPopulationAtRisk: 6400,
    });
    assert.equal(euScope.euNis2Essential, true);
    assert.equal(euScope.euCerCriticalDam, true);
    assert.equal(euScope.fercPart12DApplicable, false);
    assert.ok(euScope.mandates.includes('EU_CER_DIRECTIVE_2022_2557_CRITICAL_DAM'));
  });

  // --- 9..15: 5-Hard-Block Spillway Gate, Governor & Penstock Safety-PLC Air-Gap Gate ---
  const cleanSafetyPayload = {
    assetId: 'CASC-GATE-01',
    gateLocalRemoteKeySwitch: true,
    gateHardwiredDeadmanPermissive: true,
    gateMechanicalLimitSwitch: true,
    directWanGateOpenAllowed: false,
    safetyPlcKeySwitchPosition: 'RUN',
    otDataDiodeOrDmz: true,
    iec62443SlLevel: 3,
    rogueCellularOrVendorModemDetected: false,
    hardwiredOverspeedTrip: true,
    overspeedTripPercent: 135,
    emergencyWicketGateCloseIndependent: true,
    governorSilLevel: 3,
    mivHardwiredExcessVelocityTrip: true,
    surgeProtectionVerified: true,
    pshHardwareModeInterlock: true,
    downstreamWarningSirenHardwired: true,
  };

  await t.test('09. Safety Gate PASSES cleanly when all 5 hard blocks are satisfied', async () => {
    const res = await ctx.client.evaluateSafetyGate('dam_cascade_gorge', cleanSafetyPayload);
    assert.equal(res.status, 200);
    assert.equal(res.data.evaluation.verdict, 'SAFE_TO_OPERATE');
    assert.equal(res.data.evaluation.hardBlocks.length, 0);
    assert.ok(res.data.certificate.token.startsWith('HYSG1.'));
  });

  await t.test('10. HB-HY-01 HARD BLOCKS direct WAN spillway gate remote open (Bowman Dam anti-pattern)', async () => {
    const res = await ctx.client.evaluateSafetyGate('dam_cascade_gorge', {
      ...cleanSafetyPayload,
      directWanGateOpenAllowed: true,
    });
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.hardBlocks.some((b) => b.code === 'HB-HY-01'));
  });

  await t.test('11. HB-HY-02 HARD BLOCKS Safety-PLC key-switch in PROGRAM or rogue cellular modem', async () => {
    const res = await ctx.client.evaluateSafetyGate('dam_cascade_gorge', {
      ...cleanSafetyPayload,
      safetyPlcKeySwitchPosition: 'PROGRAM',
      rogueCellularOrVendorModemDetected: true,
    });
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.hardBlocks.some((b) => b.code === 'HB-HY-02'));
  });

  await t.test('12. HB-HY-03 HARD BLOCKS missing/excessive turbine governor overspeed trip (>140% RPM)', async () => {
    const res = await ctx.client.evaluateSafetyGate('dam_cascade_gorge', {
      ...cleanSafetyPayload,
      overspeedTripPercent: 155,
    });
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.hardBlocks.some((b) => b.code === 'HB-HY-03'));
  });

  await t.test('13. HB-HY-04 HARD BLOCKS high-head penstock (>30m) lacking hard-wired MIV excess-velocity trip', async () => {
    const res = await ctx.client.evaluateSafetyGate('dam_cascade_gorge', {
      ...cleanSafetyPayload,
      mivHardwiredExcessVelocityTrip: false,
    });
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.hardBlocks.some((b) => b.code === 'HB-HY-04'));
  });

  await t.test('14. HB-HY-05 HARD BLOCKS Pumped-Storage unit missing phase-reversal hardware interlock', async () => {
    const res = await ctx.client.evaluateSafetyGate('dam_alpine_psh', {
      ...cleanSafetyPayload,
      assetId: 'ALPS-PSH-01',
      pshHardwareModeInterlock: false,
    });
    assert.equal(res.status, 423);
    assert.ok(res.data.evaluation.hardBlocks.some((b) => b.code === 'HB-HY-05'));
  });

  await t.test('15. Safety Gate emits overdue warnings for >365d spillway exercise & >30d hoist backup test', () => {
    const ev = evaluateSpillwaySafetyGate(
      { grossHeadMeters: 90, hazardPotential: 'HIGH', isPumpedStorage: false },
      { ...cleanSafetyPayload, lastGateExerciseDaysAgo: 400, backupGeneratorTestedDaysAgo: 45 },
    );
    assert.equal(ev.passed, true);
    assert.equal(ev.warnings.length, 2);
  });

  // --- 16..21: BigInt Hydraulic Power Physics & Dam Instrumentation (DSI) Telemetry Engine ---
  await t.test('16. Telemetry Integrity PASSES realistic hydraulic generation & piezometer batch (HYTI1)', async () => {
    const res = await ctx.client.evaluateTelemetry('dam_cascade_gorge', {
      turbineFlowM3s: 420,
      grossHeadMeters: 94,
      reportedPowerKw: 350000,
      piezometerUpliftKpa: 300,
      designUpliftLimitKpa: 480,
      headwaterChangeMeters: 0.7,
      piezometerSeriesKpa: [295, 297, 299, 300],
      weirSeepageLps: 11,
      baselineSeepageLps: 10.5,
      seepageTurbid: false,
      commandedSpillwayGateMm: 0,
      tailraceSurgeMm: 10,
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.telemetry.integrityVerified, true);
    assert.ok(res.data.certificate.token.startsWith('HYTI1.'));
  });

  await t.test('17. Telemetry detects IMPOSSIBLE_HYDRAULIC_EFFICIENCY (>96% rho*g*Q*H meter spoof)', async () => {
    // 420 m3/s * 94m * 9.80665 * 0.96 = ~371,683 kW max; reporting 410,000 kW violates physics!
    const res = await ctx.client.evaluateTelemetry('dam_cascade_gorge', {
      turbineFlowM3s: 420,
      grossHeadMeters: 94,
      reportedPowerKw: 410000,
      piezometerUpliftKpa: 300,
      designUpliftLimitKpa: 480,
    });
    assert.equal(res.status, 422);
    assert.ok(res.data.telemetry.anomalies.some((a) => a.code === 'IMPOSSIBLE_HYDRAULIC_EFFICIENCY'));
  });

  await t.test('18. Telemetry detects PIEZOMETER_FLATLINE_SPOOF when readings freeze during >=0.5m headwater shift', () => {
    const res = evaluateTelemetryBatch(
      { grossHeadMeters: 94 },
      {
        turbineFlowM3s: 200,
        grossHeadMeters: 94,
        reportedPowerKw: 150000,
        piezometerUpliftKpa: 310,
        designUpliftLimitKpa: 480,
        headwaterChangeMeters: 1.2,
        piezometerSeriesKpa: [310, 310, 310, 310, 310],
      },
    );
    assert.equal(res.integrityVerified, false);
    assert.ok(res.anomalies.some((a) => a.code === 'PIEZOMETER_FLATLINE_SPOOF'));
  });

  await t.test('19. Telemetry detects UPLIFT_THRESHOLD_EXCEEDED triggering EAP_CONDITION_B', () => {
    const res = evaluateTelemetryBatch(
      { grossHeadMeters: 94 },
      {
        turbineFlowM3s: 200,
        grossHeadMeters: 94,
        reportedPowerKw: 150000,
        piezometerUpliftKpa: 525,
        designUpliftLimitKpa: 480,
      },
    );
    const hit = res.anomalies.find((a) => a.code === 'UPLIFT_THRESHOLD_EXCEEDED');
    assert.ok(hit);
    assert.equal(hit.eapCondition, 'EAP_CONDITION_B');
  });

  await t.test('20. Telemetry detects SEEPAGE_PIPING_ALERT triggering EAP_CONDITION_A on turbid >2x seepage', () => {
    const res = evaluateTelemetryBatch(
      { grossHeadMeters: 94 },
      {
        turbineFlowM3s: 100,
        grossHeadMeters: 94,
        reportedPowerKw: 70000,
        weirSeepageLps: 28,
        baselineSeepageLps: 10,
        seepageTurbid: true,
      },
    );
    const hit = res.anomalies.find((a) => a.code === 'SEEPAGE_PIPING_ALERT');
    assert.ok(hit);
    assert.equal(hit.eapCondition, 'EAP_CONDITION_A');
  });

  await t.test('21. Telemetry detects UNCOMMANDED_SPILLWAY_RELEASE_SUSPECTED on closed gate + >=600mm tailrace surge', () => {
    const res = evaluateTelemetryBatch(
      { grossHeadMeters: 94 },
      {
        turbineFlowM3s: 100,
        grossHeadMeters: 94,
        reportedPowerKw: 70000,
        commandedSpillwayGateMm: 0,
        tailraceSurgeMm: 850,
      },
    );
    const hit = res.anomalies.find((a) => a.code === 'UNCOMMANDED_SPILLWAY_RELEASE_SUSPECTED');
    assert.ok(hit);
    assert.equal(hit.eapCondition, 'EAP_CONDITION_A');
  });

  // --- 22..29: Signed Hydro PLC/Governor Firmware OTA Release Gate + Emergency Freeze 451 ---
  const validSha256 = crypto.createHash('sha256').update('governor-fw-v4.2.1').digest('hex');

  function validFirmwarePayload() {
    const totpCode = computeTotp(ctx.store.getState().totpSecret);
    return {
      damId: 'dam_cascade_gorge',
      assetId: 'CASC-GOV-01',
      version: '4.2.1',
      signatureAlgorithm: 'Ed25519',
      sha256Digest: validSha256,
      sbomFormat: 'CycloneDX',
      cisaKevCount: 0,
      criticalCveCount: 0,
      hilEsdResponseMs: 185,
      canaryPercent: 10,
      unitDewateredOrStoplogIsolated: true,
      mechanicalBrakeApplied: true,
      leadControlsEngineer: 'alice.chen@hydro.org',
      damSafetyOfficer: 'elena.vance@hydro.org',
      totpCode,
    };
  }

  await t.test('22. Signed Firmware OTA Gate APPROVES compliant de-watered dual-control release (HYFW1)', async () => {
    const res = await ctx.client.evaluateFirmwareRelease(validFirmwarePayload());
    assert.equal(res.status, 201);
    assert.equal(res.data.release.approved, true);
    assert.ok(res.data.certificate.token.startsWith('HYFW1.'));
  });

  await t.test('23. Firmware Gate BLOCKS (423) live flashing without de-watering/stoplog isolation & mechanical brake', async () => {
    const res = await ctx.client.evaluateFirmwareRelease({
      ...validFirmwarePayload(),
      unitDewateredOrStoplogIsolated: false,
    });
    assert.equal(res.status, 423);
    assert.equal(res.data.release.approved, false);
  });

  await t.test('24. Firmware Gate BLOCKS (423) non-zero CISA KEV or Critical CVE or HIL >500ms', async () => {
    const res = await ctx.client.evaluateFirmwareRelease({
      ...validFirmwarePayload(),
      cisaKevCount: 1,
      hilEsdResponseMs: 650,
    });
    assert.equal(res.status, 423);
    assert.ok(res.data.release.reasons.length >= 2);
  });

  await t.test('25. Firmware Gate BLOCKS (423) separation-of-duties violation (same Controls Lead & DSO)', async () => {
    const res = await ctx.client.evaluateFirmwareRelease({
      ...validFirmwarePayload(),
      damSafetyOfficer: 'alice.chen@hydro.org',
    });
    assert.equal(res.status, 423);
    assert.ok(res.data.release.reasons.some((r) => r.includes('separation of duties')));
  });

  await t.test('26. Firmware Gate BLOCKS (423) invalid 2FA TOTP code', async () => {
    const res = await ctx.client.evaluateFirmwareRelease({
      ...validFirmwarePayload(),
      totpCode: '000000',
    });
    assert.equal(res.status, 423);
    assert.ok(res.data.release.reasons.some((r) => r.includes('TOTP')));
  });

  await t.test('27. Firmware Gate BLOCKS (423) canary scope >10% or unsupported signature algorithm', async () => {
    const res = await ctx.client.evaluateFirmwareRelease({
      ...validFirmwarePayload(),
      canaryPercent: 25,
      signatureAlgorithm: 'MD5-RSA',
    });
    assert.equal(res.status, 423);
  });

  await t.test('28. Global Emergency Freeze Kill-Switch returns HTTP 451 for all firmware releases', async () => {
    const fOn = await ctx.client.setEmergencyFreeze(true, 'Spring snowmelt flood alert — lock all PLC changes');
    assert.equal(fOn.status, 200);
    assert.equal(fOn.data.emergencyFreeze.active, true);

    const blocked = await ctx.client.evaluateFirmwareRelease(validFirmwarePayload());
    assert.equal(blocked.status, 451);
    assert.equal(blocked.data.release.verdict, 'BLOCKED_EMERGENCY_FREEZE');
  });

  await t.test('29. Lifting Global Emergency Freeze restores firmware release gate operation', async () => {
    const fOff = await ctx.client.setEmergencyFreeze(false);
    assert.equal(fOff.status, 200);
    assert.equal(fOff.data.emergencyFreeze.active, false);

    const ok = await ctx.client.evaluateFirmwareRelease(validFirmwarePayload());
    assert.equal(ok.status, 201);
  });

  // --- 30..33: Hydro Cyber-Physical & EAP Incident Studio + Exact BigInt Financial Exposure ---
  await t.test('30. EAP Condition A incident computes 15m/1h/24h/72h/30d statutory clocks & issues HYIN1', async () => {
    const detectedAt = '2026-12-07T04:00:00.000Z';
    const res = await ctx.client.declareIncident({
      damId: 'dam_cascade_gorge',
      category: 'UNCOMMANDED_SPILLWAY_RELEASE',
      eapCondition: 'EAP_CONDITION_A',
      detectedAt,
      estimatedOutageHours: 48,
      curtailedMw: 420,
      wholesaleUsdPerMwh: 100,
      violationDays: 2,
      evacuationRemediationReserveUsd: 500000,
      summary: 'Spillway Gate 3 telemetry anomaly + uncommanded actuator command blocked by local key-switch',
    });
    assert.equal(res.status, 201);
    assert.equal(res.data.incident.clocks.eapConditionA15MinDeadline, '2026-12-07T04:15:00.000Z');
    assert.equal(res.data.incident.clocks.fercAndEisac1HourDeadline, '2026-12-07T05:00:00.000Z');
    assert.equal(res.data.incident.clocks.nis2AndCisa24HourDeadline, '2026-12-08T04:00:00.000Z');
    assert.equal(res.data.incident.clocks.csirtAndFercWritten72HourDeadline, '2026-12-10T04:00:00.000Z');
    assert.ok(res.data.certificate.token.startsWith('HYIN1.'));
  });

  await t.test('31. Exact BigInt FERC ($27,500/d) + NERC BES ($1,544,521/d) + curtailment exposure math is exact to the cent', () => {
    const out = computeIncidentClocksAndExposure(
      { installedCapacityMw: 420, regulatoryScope: { fercPart12DApplicable: true, nercBesImpact: 'MEDIUM_BES', euNis2Essential: false } },
      {
        eapCondition: 'EAP_CONDITION_B',
        violationDays: 2,
        curtailedMw: 420,
        estimatedOutageHours: 10,
        wholesaleUsdPerMwh: 100,
        evacuationRemediationReserveUsd: 100000,
      },
    );
    // FERC: 2 * 27,500 = $55,000 (5500000 cents)
    // NERC: 2 * 1,544,521 = $3,089,042 (308904200 cents)
    // Curtailment: 420 * 10 * 100 = $420,000 (42000000 cents)
    // Evacuation: $100,000 (10000000 cents)
    // Total: $3,664,042.00 (366404200 cents)
    assert.equal(out.financialExposure.fercCivilPenaltyUsdCents, '5500000');
    assert.equal(out.financialExposure.nercBesPenaltyUsdCents, '308904200');
    assert.equal(out.financialExposure.curtailmentLossUsdCents, '42000000');
    assert.equal(out.financialExposure.totalExposureUsdCents, '366404200');
    assert.equal(out.financialExposure.totalExposureUsdFormatted, '$3,664,042.00');
    assert.equal(out.clocks.eapConditionA15MinDeadline, null);
  });

  await t.test('32. Exact BigInt EU NIS2 Art. 34 penalty floor enforces max(€10M, 2% global turnover)', () => {
    const smallUtility = computeIncidentClocksAndExposure(
      { installedCapacityMw: 680, regulatoryScope: { fercPart12DApplicable: false, nercBesImpact: 'NOT_APPLICABLE', euNis2Essential: true } },
      { annualGlobalTurnoverEur: 200000000 }, // 2% = €4M < €10M floor
    );
    assert.equal(smallUtility.financialExposure.nis2StatutoryCapEurFormatted, '€10,000,000.00');

    const largeUtility = computeIncidentClocksAndExposure(
      { installedCapacityMw: 680, regulatoryScope: { fercPart12DApplicable: false, nercBesImpact: 'NOT_APPLICABLE', euNis2Essential: true } },
      { annualGlobalTurnoverEur: 1200000000 }, // 2% = €24M > €10M floor
    );
    assert.equal(largeUtility.financialExposure.nis2StatutoryCapEurFormatted, '€24,000,000.00');
  });

  await t.test('33. Registering a new hydro dam via API validates identifiers & issues HYSC1 certificate', async () => {
    const eic = generateValidEic('10', 'W', 'NORHYDRO0088');
    const bad = await ctx.client.registerDam({ name: 'Bad Dam', nidId: 'XX99999' });
    assert.equal(bad.status, 400);

    const good = await ctx.client.registerDam({
      name: 'Fjord Crest Hydro Station',
      operator: 'Nordic Hydropower AS',
      jurisdiction: 'EU_NIS2_CER',
      icoldId: 'NO-00882',
      eicCode: eic,
      installedCapacityMw: 210,
      damHeightMeters: 74,
      grossHeadMeters: 185,
      reservoirCapacityMillionM3: 140,
      hazardPotential: 'HIGH',
      downstreamPopulationAtRisk: 2100,
    });
    assert.equal(good.status, 201);
    assert.ok(good.data.certificate.token.startsWith('HYSC1.'));
  });

  // --- 34..39: 18-Control Catalog, 4 Non-Waivable Invariants (403), Waivers (HYWV1), Regression Gate & HYPA1 ---
  await t.test('34. Catalog contains exactly 18 controls (HY-01..HY-18) with 4 non-waivable invariants', () => {
    assert.equal(HYDRO_CONTROL_CATALOG.length, 18);
    const nonWaivable = HYDRO_CONTROL_CATALOG.filter((c) => c.nonWaivable).map((c) => c.id);
    assert.deepEqual(nonWaivable, ['HY-01', 'HY-02', 'HY-03', 'HY-04']);
  });

  await t.test('35. Attempting to waive any non-waivable safety invariant (HY-01..HY-04) returns HTTP 403', async () => {
    const totpCode = computeTotp(ctx.store.getState().totpSecret);
    for (const ctrlId of ['HY-01', 'HY-02', 'HY-03', 'HY-04']) {
      const res = await ctx.client.requestWaiver('dam_cascade_gorge', {
        controlId: ctrlId,
        compensatingControl: 'Attempted bypass',
        durationDays: 14,
        totpCode,
      });
      assert.equal(res.status, 403);
      assert.equal(res.data.code, 'NON_WAIVABLE_SAFETY_INVARIANT');
    }
  });

  await t.test('36. Waiving non-invariant control (HY-14) with valid 2FA TOTP succeeds and issues HYWV1', async () => {
    await ctx.client.assessControl('dam_alpine_psh', 'HY-14', { status: 'FAIL', notes: 'Vendor patch scheduled next outage' });
    const totpCode = computeTotp(ctx.store.getState().totpSecret);
    const res = await ctx.client.requestWaiver('dam_alpine_psh', {
      controlId: 'HY-14',
      compensatingControl: 'Air-gapped firewall ACL + daily IDS review until outage window',
      durationDays: 30,
      totpCode,
    });
    assert.equal(res.status, 201);
    assert.ok(res.data.certificate.token.startsWith('HYWV1.'));
    const posture = await ctx.client.getPosture('dam_alpine_psh');
    const c14 = posture.data.posture.controls.find((c) => c.id === 'HY-14');
    assert.equal(c14.effectiveStatus, 'WAIVED');
  });

  await t.test('37. Audit Regression Gate triggers when a previously PASS control regresses to FAIL', async () => {
    await ctx.client.assessControl('dam_alpine_psh', 'HY-11', { status: 'PASS', notes: 'Gate stroke OK' });
    const reg = await ctx.client.assessControl('dam_alpine_psh', 'HY-11', { status: 'FAIL', notes: 'Backup hoist battery degraded' });
    assert.equal(reg.status, 200);
    assert.equal(reg.data.assessment.regressedFromPass, true);
    assert.equal(reg.data.posture.auditRegressionGateBlocked, true);
    assert.equal(reg.data.posture.postureVerdict, 'BLOCKED_AUDIT_REGRESSION');
  });

  await t.test('38. Safety Invariant Failure blocks posture with BLOCKED_SAFETY_INVARIANT_FAILURE', async () => {
    const res = await ctx.client.assessControl('dam_alpine_psh', 'HY-01', { status: 'FAIL', notes: 'Key-switch fault' });
    assert.equal(res.data.posture.postureVerdict, 'BLOCKED_SAFETY_INVARIANT_FAILURE');
    assert.equal(res.data.posture.auditRegressionGateBlocked, true);
  });

  await t.test('39. Posture endpoint issues offline-verifiable HYPA1 attestation certificate', async () => {
    const res = await ctx.client.getPosture('dam_cascade_gorge');
    assert.equal(res.status, 200);
    assert.ok(res.data.attestationCertificate.token.startsWith('HYPA1.'));
    const verified = await ctx.client.verifyCertificateOffline(res.data.attestationCertificate.token, { expectedPrefix: 'HYPA1' });
    assert.equal(verified.valid, true);
  });

  // --- 40..46: 15-Year (>=5,479d) AES-256-GCM Live-Metadata AAD Evidence Vault ---
  let testEvidenceId = null;

  await t.test('40. Evidence Vault rejects retention < 5,479 days (15 years FERC Part 12D floor)', async () => {
    const res = await ctx.client.sealEvidence({
      damId: 'dam_cascade_gorge',
      title: 'Short Retention Reject',
      content: 'test',
      retentionDays: 365,
    });
    assert.equal(res.status, 400);
    assert.ok(res.data.error.includes(String(MIN_RETENTION_DAYS)));
  });

  await t.test('41. Evidence Vault seals 15-year AES-256-GCM evidence with live AAD & issues HYVN1', async () => {
    const res = await ctx.client.sealEvidence({
      damId: 'dam_cascade_gorge',
      title: 'Spillway Gate 1-6 Ultrasonic Trunnion & PLC Ladder Hash',
      category: 'SPILLWAY_INSPECTION',
      content: JSON.stringify({ trunnionPinOk: true, plcHash: validSha256 }),
      retentionDays: MIN_RETENTION_DAYS,
    });
    assert.equal(res.status, 201);
    assert.ok(res.data.certificate.token.startsWith('HYVN1.'));
    testEvidenceId = res.data.evidence.id;

    const unseal = await ctx.client.unsealEvidence(testEvidenceId);
    assert.equal(unseal.status, 200);
    assert.equal(unseal.data.aadVerified, true);
    assert.ok(unseal.data.plaintext.includes('trunnionPinOk'));
  });

  await t.test('42. Live-Metadata AAD detects in-place metadata tampering (category/damId alteration fails GCM auth tag)', async () => {
    const rec = ctx.store.getState().evidenceVault.find((e) => e.id === testEvidenceId);
    const origCategory = rec.category;
    rec.category = 'TAMPERED_CATEGORY';
    const failRes = await ctx.client.unsealEvidence(testEvidenceId);
    assert.equal(failRes.status, 422);
    // Restore original metadata and confirm clean decryption
    rec.category = origCategory;
    const okRes = await ctx.client.unsealEvidence(testEvidenceId);
    assert.equal(okRes.status, 200);
  });

  await t.test('43. Vault KEK rotation re-wraps all DEKs transparently and preserves decryption', async () => {
    const beforeKek = ctx.store.getActiveKek().kekId;
    const rot = await fetch(`${ctx.baseUrl}/api/vault/rotate-kek`, {
      method: 'POST',
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(rot.status, 200);
    const rotData = await rot.json();
    assert.notEqual(rotData.newKekId, beforeKek);
    assert.ok(rotData.rewrappedCount >= 2);

    const unseal = await ctx.client.unsealEvidence(testEvidenceId);
    assert.equal(unseal.status, 200);
    assert.equal(unseal.data.aadVerified, true);
  });

  await t.test('44. Legal Hold updates live AAD cleanly and blocks cryptographic shredding (HTTP 423)', async () => {
    const holdRes = await fetch(`${ctx.baseUrl}/api/vault/evidence/${testEvidenceId}/legal-hold`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ legalHold: true, reason: 'FERC Part 12D Board Inquiry' }),
    });
    assert.equal(holdRes.status, 200);
    const unseal = await ctx.client.unsealEvidence(testEvidenceId);
    assert.equal(unseal.status, 200);

    const totpCode = computeTotp(ctx.store.getState().totpSecret);
    const shredRes = await fetch(`${ctx.baseUrl}/api/vault/evidence/${testEvidenceId}/shred`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ totpCode, reason: 'Attempt while on hold' }),
    });
    assert.equal(shredRes.status, 423);
  });

  await t.test('45. Shredding before 15-year retention expiry is blocked (423) even after Legal Hold lifted', async () => {
    await fetch(`${ctx.baseUrl}/api/vault/evidence/${testEvidenceId}/legal-hold`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ legalHold: false }),
    });
    const totpCode = computeTotp(ctx.store.getState().totpSecret);
    const shredRes = await fetch(`${ctx.baseUrl}/api/vault/evidence/${testEvidenceId}/shred`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ totpCode }),
    });
    assert.equal(shredRes.status, 423);
  });

  await t.test('46. Expired non-held evidence can be cryptographically shredded with valid 2FA TOTP', async () => {
    const shortRes = await ctx.client.sealEvidence({
      damId: 'dam_cascade_gorge',
      title: 'Expired Temp Evidence',
      content: 'ephemeral-test',
      retentionDays: -1,
      allowShortRetentionForTest: true,
    });
    assert.equal(shortRes.status, 201);
    const id = shortRes.data.evidence.id;

    // Missing/wrong 2FA rejected (401)
    const bad2fa = await fetch(`${ctx.baseUrl}/api/vault/evidence/${id}/shred`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ totpCode: '123456' }),
    });
    assert.equal(bad2fa.status, 401);

    // Valid 2FA shreds cleanly
    const totpCode = computeTotp(ctx.store.getState().totpSecret);
    const okShred = await fetch(`${ctx.baseUrl}/api/vault/evidence/${id}/shred`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ totpCode, reason: 'Retention expired cleanly' }),
    });
    assert.equal(okShred.status, 200);
    const afterUnseal = await ctx.client.unsealEvidence(id);
    assert.equal(afterUnseal.status, 422);
  });

  // --- 47..48: Ed25519 Key Rotation & Offline JWKS Verification ---
  await t.test('47. Ed25519 JWKS key rotation preserves offline verification of prior certificates', async () => {
    const dam = ctx.store.getState().dams[0];
    const oldToken = dam.scopeCertificate;
    const rot = await fetch(`${ctx.baseUrl}/api/keys/rotate`, {
      method: 'POST',
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(rot.status, 200);
    const rotData = await rot.json();
    assert.ok(rotData.jwks.keys.length >= 2);

    // Old cert signed with retired key STILL verifies offline against JWKS
    const oldVerify = verifyCertificate(oldToken, rotData.jwks, { expectedPrefix: 'HYSC1' });
    assert.equal(oldVerify.valid, true);

    // Tampered token fails verification
    const tampered = `${oldToken.slice(0, -4)}AAAA`;
    assert.equal(verifyCertificate(tampered, rotData.jwks).valid, false);
  });

  await t.test('48. Tamper-evident SHA-256 hash-chained audit ledger verifies intact and detects tampering', async () => {
    const okRes = await ctx.client.verifyAuditChain();
    assert.equal(okRes.status, 200);
    assert.equal(okRes.data.valid, true);
    assert.ok(okRes.data.length >= 10);

    // Clone & tamper one entry to confirm detection
    const copy = JSON.parse(JSON.stringify(ctx.store.getState().auditLedger));
    copy[1].actor = 'malicious-editor';
    const broken = verifyAuditChain(copy);
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAtIndex, 1);
  });

  // --- 49..51: Zero-Leakage PIN-Gated Regulator / FERC IC Portal (HYPT1 + JTI Revocation) ---
  await t.test('49. Regulator Portal session enforces PIN check, issues HYPT1 & returns zero internal secrets', async () => {
    const createRes = await fetch(`${ctx.baseUrl}/api/portal/sessions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({
        damId: 'dam_cascade_gorge',
        regulatorName: 'FERC Region X Inspector',
        role: 'FERC_IC_REVIEWER',
        pin: '849201',
        ttlHours: 12,
      }),
    });
    assert.equal(createRes.status, 201);
    const { session } = await createRes.json();

    // Wrong PIN rejected
    const badLogin = await fetch(`${ctx.baseUrl}/api/portal/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sessionId: session.id, pin: '000000' }),
    });
    assert.equal(badLogin.status, 401);

    // Correct PIN issues HYPT1
    const okLogin = await fetch(`${ctx.baseUrl}/api/portal/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sessionId: session.id, pin: '849201' }),
    });
    assert.equal(okLogin.status, 200);
    const loginData = await okLogin.json();
    assert.ok(loginData.token.startsWith('HYPT1.'));

    // View scoped facility — assert ZERO secret leakage
    const viewRes = await fetch(`${ctx.baseUrl}/api/portal/view`, {
      headers: { 'x-portal-token': loginData.token },
    });
    assert.equal(viewRes.status, 200);
    const viewText = await viewRes.text();
    assert.equal(viewText.includes('totpSecret'), false);
    assert.equal(viewText.includes('privatePem'), false);
    assert.equal(viewText.includes('vaultKeks'), false);
    assert.equal(viewText.includes('wrappedDek'), false);
    assert.equal(viewText.includes('dam_alpine_psh'), false);

    // Revoke by JTI -> instant 401
    const revRes = await fetch(`${ctx.baseUrl}/api/portal/sessions/${encodeURIComponent(loginData.jti)}/revoke`, {
      method: 'POST',
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(revRes.status, 200);

    const afterRevoke = await fetch(`${ctx.baseUrl}/api/portal/view`, {
      headers: { 'x-portal-token': loginData.token },
    });
    assert.equal(afterRevoke.status, 401);
  });

  await t.test('50. Unauthenticated /api/* requests without valid x-api-key are rejected with HTTP 401', async () => {
    const r1 = await fetch(`${ctx.baseUrl}/api/dams`);
    assert.equal(r1.status, 401);
    const r2 = await fetch(`${ctx.baseUrl}/api/dams`, { headers: { 'x-api-key': 'wrong-key' } });
    assert.equal(r2.status, 401);
  });

  // --- 51..53: SSRF Protection (incl. IPv6 bracketed [::1]) & Dual-Secret HMAC Webhooks ---
  await t.test('51. SSRF guard blocks IPv4/IPv6 loopback including [::1], metadata 169.254.169.254, RFC1918 & ::ffff:127.0.0.1', () => {
    const blockedUrls = [
      'http://127.0.0.1:8080/hook',
      'http://localhost/hook',
      'http://[::1]:4000/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/internal',
      'http://192.168.1.20/plc',
      'http://172.16.4.1/scada',
      'http://metadata.google.internal/computeMetadata/v1/',
      'file:///etc/passwd',
    ];
    for (const u of blockedUrls) {
      assert.equal(validateWebhookUrl(u).valid, false, `Expected SSRF block for ${u}`);
    }
    assert.equal(validateWebhookUrl('https://alerts.hydroutility.example/webhook').valid, true);
  });

  await t.test('52. Webhook registration redacts secrets in GET list & supports zero-downtime dual-secret rotation', async () => {
    const bad = await fetch(`${ctx.baseUrl}/api/webhooks`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ url: 'http://[::1]:9999/ssrf' }),
    });
    assert.equal(bad.status, 400);

    const good = await fetch(`${ctx.baseUrl}/api/webhooks`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ url: 'https://siem.hydroutility.example/events', events: ['*'] }),
    });
    assert.equal(good.status, 201);
    const created = await good.json();
    assert.ok(created.signingSecretOnce.startsWith('whsec_'));

    const listRes = await fetch(`${ctx.baseUrl}/api/webhooks`, { headers: { 'x-api-key': API_KEY } });
    const listText = await listRes.text();
    assert.equal(listText.includes(created.signingSecretOnce), false);

    const rotRes = await fetch(`${ctx.baseUrl}/api/webhooks/${created.webhook.id}/rotate`, {
      method: 'POST',
      headers: { 'x-api-key': API_KEY },
    });
    assert.equal(rotRes.status, 200);
    const rotData = await rotRes.json();
    assert.equal(rotData.webhook.hasPreviousSecret, true);
    assert.notEqual(rotData.newSigningSecretOnce, created.signingSecretOnce);
  });

  // --- 53..57: CSV Formula Neutralization, Printable A4 Dossier CSP Hash, OpenAPI Host Sanitization & Strict UI CSP ---
  await t.test('53. OWASP CSV export includes UTF-8 BOM and neutralizes formula injection (=, +, -, @)', async () => {
    await ctx.client.registerDam({
      name: '=cmd|"/C calc"!A0',
      operator: '+HYPERLINK("http://evil")',
      jurisdiction: 'US_FERC',
      installedCapacityMw: 50,
      damHeightMeters: 25,
      grossHeadMeters: 20,
      hazardPotential: 'LOW',
    });
    const res = await fetch(`${ctx.baseUrl}/api/exports/dams.csv`, { headers: { 'x-api-key': API_KEY } });
    assert.equal(res.status, 200);
    const rawBuf = Buffer.from(await res.arrayBuffer());
    assert.deepEqual([...rawBuf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
    const text = rawBuf.toString('utf8');
    assert.ok(text.includes(`"'=cmd|`));
  });

  await t.test('54. Printable A4 HTML Dossier enforces SHA-256 CSP style hash with zero unsafe-inline', async () => {
    const res = await fetch(`${ctx.baseUrl}/api/dams/dam_cascade_gorge/dossier`, { headers: { 'x-api-key': API_KEY } });
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("style-src 'sha256-"));
    assert.equal(csp.includes('unsafe-inline'), false);
    const html = await res.text();
    assert.ok(html.includes('Cascade Gorge Hydroelectric Dam'));
    assert.ok(html.includes('HYPA1.'));
  });

  await t.test('55. OpenAPI 3.1 endpoint sanitizes malicious Host headers against Host Header Injection', async () => {
    const { port } = ctx.server.address();
    const spec = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port,
          path: '/api/openapi.json',
          method: 'GET',
          headers: { Host: 'evil.com/path?x=1' },
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))));
        },
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(spec.openapi, '3.1.0');
    assert.equal(spec.servers[0].url, 'http://localhost:4135');
  });

  await t.test('56. Operator Studio UI & Regulator Portal enforce strict zero-inline CSP and serve static assets', async () => {
    for (const p of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const res = await fetch(`${ctx.baseUrl}${p}`);
      assert.equal(res.status, 200, `Expected 200 for ${p}`);
      const csp = res.headers.get('content-security-policy') || '';
      assert.equal(csp.includes('unsafe-inline'), false, `CSP for ${p} must not contain unsafe-inline`);
      assert.ok(csp.includes("script-src 'self'"));
    }
  });

  await t.test('57. Public Trust Badge API returns safe summary without leaking internal secrets', async () => {
    const res = await fetch(`${ctx.baseUrl}/api/public/trust-badge?damId=dam_cascade_gorge`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.damId, 'dam_cascade_gorge');
    assert.equal(data.auditChainValid, true);
    assert.equal(data.totpSecret, undefined);
  });

  // --- 58..60: Express/Connect 423/451 Release-Gate Middleware & CLI ---
  await t.test('58. hydroReleaseGateMiddleware allows compliant dam, returns 423 on regressed dam & 451 on Emergency Freeze', async () => {
    const mwPass = hydroReleaseGateMiddleware({ client: ctx.client, damId: 'dam_cascade_gorge', minScorePercent: 75 });
    let nextCalled = false;
    const reqPass = { headers: {} };
    const resPass = { statusCode: 200, setHeader() {}, end() {} };
    await mwPass(reqPass, resPass, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.ok(reqPass.hydroPosture.scorePercent >= 75);

    // Regressed dam (dam_alpine_psh had HY-01 FAIL & HY-11 regression) -> 423 Locked
    const mwLocked = hydroReleaseGateMiddleware({ client: ctx.client, damId: 'dam_alpine_psh', minScorePercent: 80 });
    const resLocked = { statusCode: 200, body: '', setHeader() {}, end(b) { this.body = b; } };
    await mwLocked({ headers: {} }, resLocked, () => {
      assert.fail('Should not call next() when locked');
    });
    assert.equal(resLocked.statusCode, 423);

    // Emergency Freeze -> 451 Unavailable For Legal Reasons
    await ctx.client.setEmergencyFreeze(true, 'Middleware 451 test');
    const resFreeze = { statusCode: 200, body: '', setHeader() {}, end(b) { this.body = b; } };
    await mwPass({ headers: {} }, resFreeze, () => {
      assert.fail('Should not call next() during emergency freeze');
    });
    assert.equal(resFreeze.statusCode, 451);
    await ctx.client.setEmergencyFreeze(false);
  });

  await t.test('59. CLI validate, gen-eic and telemetry commands execute cleanly with accurate exit codes', () => {
    const cliPath = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Z]:)/, '$1')), '..', 'bin', 'hydrosecforge.js');
    const eicOut = JSON.parse(execFileSync(process.execPath, [cliPath, 'gen-eic', '--lio', '17', '--type', 'W', '--body', 'RHONE0000001'], { encoding: 'utf8' }));
    assert.equal(eicOut.validation.valid, true);

    const valOut = JSON.parse(
      execFileSync(
        process.execPath,
        [cliPath, 'validate', '--nid', 'WA00263', '--ferc', 'P-02145', '--icold', 'US-04821', '--eic', eicOut.eic, '--eia', '6142', '--asset', 'CASC-GATE-01'],
        { encoding: 'utf8' },
      ),
    );
    assert.equal(valOut.allValid, true);

    const telOut = JSON.parse(
      execFileSync(process.execPath, [cliPath, 'telemetry', '--flow', '420', '--head', '94', '--power', '350000'], { encoding: 'utf8' }),
    );
    assert.equal(telOut.integrityVerified, true);
  });

  await t.test('60. Persistence reload recovers dams, sealed 15-yr vault, JWKS & intact SHA-256 audit chain from disk', async () => {
    const persistedPath = ctx.dataFile;
    assert.equal(fs.existsSync(persistedPath), true);
    const reloaded = createHydroSecServer({ dataFile: persistedPath, apiKey: API_KEY });
    try {
      const st = reloaded.store.getState();
      assert.ok(st.dams.length >= 3);
      assert.ok(st.evidenceVault.length >= 2);
      const chain = verifyAuditChain(st.auditLedger);
      assert.equal(chain.valid, true);
    } finally {
      await reloaded.close();
    }
  });
});
