import {
  classifyCcusScope,
  evaluateSafetyPlcGate,
  evaluateMrvTelemetryBatch,
} from './ccus-engine.js';
import { initializeDefaultControlAssessments } from './compliance-engine.js';
import { sealEvidence } from './vault-engine.js';
import { signCertificate, AUDIT_GENESIS_HASH, createAuditEntry } from './security.js';

/**
 * CCUSSecForge Seed Bootstrap
 * Seeds two realistic commercial CCUS hubs (US Gulf Coast EPA Class VI + EU North Sea CCS/NZIA),
 * baseline safety-PLC gate checks, verified MRV batch, 20-year AES-256-GCM sealed evidence,
 * Ed25519 certificates, and tamper-evident genesis audit trail.
 */

export function seedInitialState(state) {
  const activeKey = state.signingKeys[0];
  const activeKek = state.vaultKeks[0];

  const facilities = [
    {
      id: 'fac_gulf_vi_01',
      name: 'Calcasieu Deep Saline Class VI Sequestration Hub',
      operator: 'Pelican Carbon Storage LLC',
      jurisdictions: ['US'],
      country: 'US',
      region: 'Louisiana (EPA Region 6 / Primacy)',
      storageFormation: 'SALINE_AQUIFER',
      apiWellNumber: '17-019-24810-00-00',
      epaGhgrpId: '1014829',
      epaClassViPermit: 'LA-UIC-VI-0142',
      euEtsInstallationId: null,
      ccusAssetId: 'CCUS-CALC01-WELL-001',
      annualCapacityMt: 2.4,
      fracturePressureBar: 240,
      maxInjectionPressureBar: 195,
      pipelineLengthKm: 42,
      nearUsdw: true,
      creditPathway: 'POINT_SOURCE_STORAGE',
      createdAt: new Date().toISOString(),
    },
    {
      id: 'fac_northsea_ccs_02',
      name: 'Skagerrak Offshore NZIA CO2 Storage Complex',
      operator: 'NordicSequestration AS',
      jurisdictions: ['EU', 'NO'],
      country: 'NO',
      region: 'North Sea Continental Shelf',
      storageFormation: 'DEPLETED_HYDROCARBON',
      apiWellNumber: null,
      epaGhgrpId: null,
      epaClassViPermit: null,
      euEtsInstallationId: 'NO-ETS-048219',
      ccusAssetId: 'CCUS-SKAG02-SIS-002',
      annualCapacityMt: 3.8,
      fracturePressureBar: 280,
      maxInjectionPressureBar: 220,
      pipelineLengthKm: 110,
      nearUsdw: false,
      creditPathway: 'DAC_STORAGE',
      createdAt: new Date().toISOString(),
    },
  ];

  for (const fac of facilities) {
    fac.scope = classifyCcusScope(fac);
    state.facilities.push(fac);
    state.controlAssessments[fac.id] = initializeDefaultControlAssessments(fac.id);

    const scopeCert = signCertificate(
      'CCSC1',
      {
        facilityId: fac.id,
        facilityName: fac.name,
        hazardTier: fac.scope.hazardTier,
        frameworks: fac.scope.frameworks,
      },
      activeKey,
    );
    state.certificates.push({
      jti: scopeCert.jti,
      certType: scopeCert.certType,
      kid: scopeCert.kid,
      issuedAt: scopeCert.issuedAt,
      payloadHash: scopeCert.payloadHash,
      token: scopeCert.token,
    });
  }

  // Baseline passing Safety-PLC & Wellhead Interlock Gate for Calcasieu Hub
  const baselineGate = evaluateSafetyPlcGate({
    facilityId: 'fac_gulf_vi_01',
    assetId: 'CCUS-CALC01-WELL-001',
    fracturePressureBar: 240,
    maxInjectionPressureBar: 195,
    hardWiredPshhEsd: true,
    sisSilLevel: 3,
    sssvHardWiredTrip: true,
    safetyPlcKeySwitch: 'RUN',
    dataDiodeOrDmzSl: 3,
    rogueCellularOrVpnModemDetected: false,
    directWanSssvOpenAllowed: false,
    annulusPressureBar: 215,
    tubingPressureBar: 195,
    lastMitAgeDays: 94,
    usdwMonitoringActive: true,
    fixedCo2GasDetectorsActive: true,
    co2GasDetectorIdlhTripPpm: 25000,
    moisturePpmv: 22,
    blockValveClosureMinutes: 6,
    microseismicArrayActive: true,
    automatedTlpPumpTripWired: true,
    tlpAmberMl: 1.0,
    tlpRedHaltMl: 2.0,
  });
  state.safetyEvaluations.push(baselineGate);

  // Baseline Verified Carbon MRV Batch (Supercritical dense-phase CO2 ~750 kg/m3)
  const baselineMrv = evaluateMrvTelemetryBatch({
    facilityId: 'fac_gulf_vi_01',
    reportingPeriod: '2026-11',
    fracturePressureBar: 240,
    creditPathway: 'POINT_SOURCE_STORAGE',
    euEtsPriceEur: 85,
    tlpAmberMl: 1.0,
    tlpRedHaltMl: 2.0,
    samples: [
      {
        injectedKg: 420000,
        ventedKg: 450,
        fugitiveKg: 120,
        equipmentEmissionKg: 80,
        verifiedLeakKg: 0,
        injectionPressureBar: 188,
        temperatureC: 42,
        annulusPressureBar: 208,
        tubingPressureBar: 188,
        massFlowKgPerHr: 17500,
        volumeFlowM3PerHr: 23.2,
        microseismicMl: -0.4,
      },
      {
        injectedKg: 432000,
        ventedKg: 380,
        fugitiveKg: 110,
        equipmentEmissionKg: 75,
        verifiedLeakKg: 0,
        injectionPressureBar: 191,
        temperatureC: 43,
        annulusPressureBar: 211,
        tubingPressureBar: 191,
        massFlowKgPerHr: 18000,
        volumeFlowM3PerHr: 24.1,
        microseismicMl: -0.2,
      },
    ],
  });
  state.mrvBatches.push(baselineMrv);

  // Baseline 20-year AES-256-GCM sealed MIT & AoR Dossier
  const evd = sealEvidence({
    facilityId: 'fac_gulf_vi_01',
    title: '2026 Annual EPA Class VI Mechanical Integrity Test (MIT) & Annulus Pressure Log',
    category: 'EPA_CLASS_VI_MIT_RECORD',
    content: JSON.stringify({
      permit: 'LA-UIC-VI-0142',
      apiWell: '17-019-24810-00-00',
      annulusPressureTestBar: 215,
      pressureDrop24hPct: 0.12,
      result: 'PASS_NO_USDW_LEAK',
    }),
    retentionDays: 7305,
    legalHold: true,
    uploadedBy: 'chief-reservoir-engineer',
    activeKek,
  });
  state.evidenceVault.push(evd);

  // Genesis tamper-evident audit entry
  const auditEntry = createAuditEntry(
    AUDIT_GENESIS_HASH,
    'SYSTEM_BOOTSTRAP_SEEDED',
    'system',
    'fac_gulf_vi_01',
    { facilities: 2, baselineMrvId: baselineMrv.id, evidenceId: evd.id },
  );
  state.auditLedger.push(auditEntry);
}
