import { generateId, signCertificate, createAuditEntry, AUDIT_GENESIS_HASH } from './security.js';
import {
  classifyDamRegulatoryScope,
  evaluateSpillwaySafetyGate,
  evaluateTelemetryBatch,
  generateValidEic,
} from './hydrosec-engine.js';
import { HYDRO_CONTROL_CATALOG } from './compliance-engine.js';
import { sealEvidence, MIN_RETENTION_DAYS } from './vault-engine.js';

/**
 * Seeds HydroSecForge with two realistic flagship hydroelectric facilities:
 *  1) Cascade Gorge Dam (US FERC Part 12D High-Hazard 420 MW Conventional Hydro, WA00263 / P-02145)
 *  2) Val d'Isere Pumped-Storage Reservoir (EU NIS2/CER 680 MW Reversible PSH, FR-00419 / Mod-37 EIC)
 */
export function seedInitialState(state) {
  const activeKey = state.signingKeys[0];
  const activeKek = state.vaultKeks[0];

  const euEic = generateValidEic('17', 'W', 'ALPSPSH00419');

  const dam1Base = {
    id: 'dam_cascade_gorge',
    name: 'Cascade Gorge Hydroelectric Dam',
    operator: 'Pacific Northwest Public Power Authority',
    jurisdiction: 'US_FERC',
    nidId: 'WA00263',
    fercProjectNumber: 'P-02145',
    icoldId: 'US-04821',
    eicCode: null,
    eiaPlantCode: '6142',
    damType: 'CONCRETE_ARCH_GRAVITY',
    installedCapacityMw: 420,
    damHeightMeters: 118,
    grossHeadMeters: 94,
    reservoirCapacityMillionM3: 485,
    spillwayGateCount: 6,
    hazardPotential: 'HIGH',
    downstreamPopulationAtRisk: 18500,
    isPumpedStorage: false,
    isBlackstartResource: true,
    createdAt: new Date().toISOString(),
  };
  dam1Base.regulatoryScope = classifyDamRegulatoryScope(dam1Base);
  const dam1Cert = signCertificate('HYSC1', {
    damId: dam1Base.id,
    name: dam1Base.name,
    nidId: dam1Base.nidId,
    fercProjectNumber: dam1Base.fercProjectNumber,
    riskTier: dam1Base.regulatoryScope.riskTier,
    mandates: dam1Base.regulatoryScope.mandates,
  }, activeKey);
  dam1Base.scopeCertificate = dam1Cert.token;

  const dam2Base = {
    id: 'dam_alpine_psh',
    name: 'Val d\'Isere Pumped-Storage Cascade',
    operator: 'EuroGrid Alpine Hydro S.A.',
    jurisdiction: 'EU_NIS2_CER',
    nidId: null,
    fercProjectNumber: null,
    icoldId: 'FR-00419',
    eicCode: euEic,
    eiaPlantCode: null,
    damType: 'ROCKFILL_UPPER_RESERVOIR_PSH',
    installedCapacityMw: 680,
    damHeightMeters: 86,
    grossHeadMeters: 310,
    reservoirCapacityMillionM3: 92,
    spillwayGateCount: 3,
    hazardPotential: 'HIGH',
    downstreamPopulationAtRisk: 6400,
    isPumpedStorage: true,
    isBlackstartResource: true,
    createdAt: new Date().toISOString(),
  };
  dam2Base.regulatoryScope = classifyDamRegulatoryScope(dam2Base);
  const dam2Cert = signCertificate('HYSC1', {
    damId: dam2Base.id,
    name: dam2Base.name,
    icoldId: dam2Base.icoldId,
    eicCode: dam2Base.eicCode,
    riskTier: dam2Base.regulatoryScope.riskTier,
    mandates: dam2Base.regulatoryScope.mandates,
  }, activeKey);
  dam2Base.scopeCertificate = dam2Cert.token;

  state.dams.push(dam1Base, dam2Base);
  state.certificates.push(
    { jti: dam1Cert.jti, certType: dam1Cert.certType, kid: dam1Cert.kid, issuedAt: dam1Cert.issuedAt, payloadHash: dam1Cert.payloadHash, token: dam1Cert.token },
    { jti: dam2Cert.jti, certType: dam2Cert.certType, kid: dam2Cert.kid, issuedAt: dam2Cert.issuedAt, payloadHash: dam2Cert.payloadHash, token: dam2Cert.token },
  );

  // Seed clean safety evaluation for Cascade Gorge Dam
  const safetyRes = evaluateSpillwaySafetyGate(dam1Base, {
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
    downstreamWarningSirenHardwired: true,
    lastGateExerciseDaysAgo: 92,
    backupGeneratorTestedDaysAgo: 14,
  });
  const safetyCert = signCertificate('HYSG1', {
    damId: dam1Base.id,
    verdict: safetyRes.verdict,
    safetyScore: safetyRes.safetyScore,
    hardBlockCount: safetyRes.hardBlocks.length,
  }, activeKey);
  state.safetyEvaluations.push({
    id: generateId('sfg'),
    damId: dam1Base.id,
    assetId: 'CASC-GATE-01',
    ...safetyRes,
    certificate: safetyCert.token,
  });
  state.certificates.push({
    jti: safetyCert.jti,
    certType: safetyCert.certType,
    kid: safetyCert.kid,
    issuedAt: safetyCert.issuedAt,
    payloadHash: safetyCert.payloadHash,
    token: safetyCert.token,
  });

  // Seed healthy hydraulic & piezometer telemetry batch for Cascade Gorge Dam
  const telRes = evaluateTelemetryBatch(dam1Base, {
    turbineFlowM3s: 420,
    grossHeadMeters: 94,
    reportedPowerKw: 352000, // ~90.9% efficiency (well under 96% theoretical max)
    piezometerUpliftKpa: 310,
    designUpliftLimitKpa: 480,
    headwaterChangeMeters: 0.8,
    piezometerSeriesKpa: [305, 307, 309, 310],
    weirSeepageLps: 11.2,
    baselineSeepageLps: 10.5,
    seepageTurbid: false,
    commandedSpillwayGateMm: 0,
    tailraceSurgeMm: 18,
  });
  const telCert = signCertificate('HYTI1', {
    damId: dam1Base.id,
    verdict: telRes.verdict,
    reportedPowerKw: telRes.physics.reportedPowerKw,
    theoreticalMaxKw: telRes.physics.theoreticalMaxKw,
    anomaliesCount: telRes.anomalies.length,
  }, activeKey);
  state.telemetryBatches.push({
    id: generateId('tel'),
    damId: dam1Base.id,
    ...telRes,
    certificate: telCert.token,
  });
  state.certificates.push({
    jti: telCert.jti,
    certType: telCert.certType,
    kid: telCert.kid,
    issuedAt: telCert.issuedAt,
    payloadHash: telCert.payloadHash,
    token: telCert.token,
  });

  // Seed 15-year sealed FERC Part 12D Independent Consultant dossier evidence
  const evd = sealEvidence({
    damId: dam1Base.id,
    title: '2026 FERC Part 12D Comprehensive Assessment & Spillway PLC Air-Gap Baseline',
    category: 'FERC_PART_12D_DOSSIER',
    content: JSON.stringify({
      project: 'P-02145',
      nidId: 'WA00263',
      cdse: 'Dr. Elena Vance, PE',
      independentConsultant: 'HydroSafe Engineering LLP',
      spillwayPlcRunLockVerified: true,
      pfmaCyberFailureModesReviewed: true,
    }),
    retentionDays: MIN_RETENTION_DAYS,
    legalHold: false,
    uploadedBy: 'cdse-vance',
    activeKek,
  });
  const evdCert = signCertificate('HYVN1', {
    evidenceId: evd.id,
    damId: evd.damId,
    contentSha256: evd.contentSha256,
    retentionUntil: evd.retentionUntil,
  }, activeKey);
  evd.certificate = evdCert.token;
  state.evidenceVault.push(evd);
  state.certificates.push({
    jti: evdCert.jti,
    certType: evdCert.certType,
    kid: evdCert.kid,
    issuedAt: evdCert.issuedAt,
    payloadHash: evdCert.payloadHash,
    token: evdCert.token,
  });

  // Seed 18 controls for Cascade Gorge Dam (16 PASS, 2 NOT_ASSESSED -> crisp realistic baseline)
  state.controlAssessments[dam1Base.id] = {};
  for (let i = 0; i < HYDRO_CONTROL_CATALOG.length; i += 1) {
    const ctrl = HYDRO_CONTROL_CATALOG[i];
    if (i < 16) {
      state.controlAssessments[dam1Base.id][ctrl.id] = {
        status: 'PASS',
        evidenceId: evd.id,
        notes: 'Verified during 2026 FERC Part 12D / NERC CIP site audit.',
        updatedAt: new Date().toISOString(),
        updatedBy: 'cdse-vance',
        everPassed: true,
        regressedFromPass: false,
      };
    }
  }

  // Genesis audit entry
  const genesis = createAuditEntry(AUDIT_GENESIS_HASH, 'HYDROSECFORGE_INITIALIZED', 'system', dam1Base.id, {
    seededDams: 2,
    seededEvidence: 1,
  });
  state.auditLedger.push(genesis);
}
