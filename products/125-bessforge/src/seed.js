'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  signCertificate,
  ensurePortalSecret,
  appendAudit,
} = require('./security');
const { MANDATORY_CONTROLS, evaluateBessIncidentDeadlines } = require('./bess-engine');
const { ensureVaultKeys, storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date().toISOString();

  const state = {
    version: '1.0.0',
    createdAt: now,
    governance: {
      globalFreeze: false,
      freezeReason: null,
      frozenBy: null,
      frozenAt: null,
    },
    radar: {
      lastRunAt: null,
      lastCert: null,
      history: [],
    },
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    apiKeys: [
      {
        id: 'usr_admin',
        name: 'Elena Vance (BESSForge Global Admin)',
        role: 'ADMIN',
        regionScope: 'ALL',
        keyHash: sha256Hex('bess_admin_dev_key_125'),
        esigPinHash: hashSecretPin('9540'),
        active: true,
      },
      {
        id: 'usr_director',
        name: 'Marcus Cole (BESS Safety Director)',
        role: 'BESS_SAFETY_DIRECTOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('bess_dir_dev_key_125'),
        esigPinHash: hashSecretPin('8551'),
        active: true,
      },
      {
        id: 'usr_grid_ot',
        name: 'Priya Nair (Grid OT & IEEE 1547 Officer)',
        role: 'GRID_OT_OFFICER',
        regionScope: 'ALL',
        keyHash: sha256Hex('bess_ot_dev_key_125'),
        esigPinHash: hashSecretPin('1547'),
        active: true,
      },
      {
        id: 'usr_bms_eng',
        name: 'Devon Brooks (BMS Commissioning Engineer)',
        role: 'BMS_COMMISSIONING_ENGINEER',
        regionScope: 'ALL',
        keyHash: sha256Hex('bess_eng_dev_key_125'),
        esigPinHash: hashSecretPin('6900'),
        active: true,
      },
      {
        id: 'usr_ahj_us',
        name: 'Hannah Reyes (US NFPA 855 AHJ Liaison)',
        role: 'AHJ_REGIONAL_LIAISON',
        regionScope: 'US_NFPA855_IEEE1547',
        keyHash: sha256Hex('bess_ahj_dev_key_125'),
        esigPinHash: hashSecretPin('1207'),
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Soren Lindqvist (Independent AHJ / ISO Auditor)',
        role: 'AUDITOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('bess_aud_dev_key_125'),
        esigPinHash: null,
        active: true,
      },
    ],
    sites: [],
    controls: [],
    bessUnits: [],
    audits: [],
    firmwareInterlocks: [],
    incidents: [],
    vendors: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);
  ensureVaultKeys(state);

  // Site 1: Certified & PASS Utility-Scale US ERCOT LFP BESS
  const site1 = {
    id: 'site_ercot_west_tx',
    name: 'Permian Mesa 200MW / 800MWh Grid-Forming BESS',
    interconnectionId: 'ERCOT-Q2026-0418',
    ahjPermitId: 'AHJ-TX-TRAV-202601',
    ul9540aReportId: 'UL9540A-UNIT-2026-0920',
    bessRegion: 'US_NFPA855_IEEE1547',
    bessDomain: 'UTILITY_SCALE_GRID_BESS',
    chemistryTier: 'LFP_CONTAINER_4MWH',
    powerMw: 200,
    capacityMwh: 800,
    dailyDispatchRevenueCents: '4800000',
    estimatedOutageDays: 4,
    interconnectionLdCents: '50000000',
    annualRevenueCents: '85000000000',
    status: 'CERTIFIED',
    createdBy: 'usr_bms_eng',
    certifiedBy: 'usr_director',
    certifiedAt: now,
    certificate: null,
    createdAt: now,
  };
  site1.certificate = signCertificate(state, 'BSST1', {
    siteId: site1.id,
    interconnectionId: site1.interconnectionId,
    ahjPermitId: site1.ahjPermitId,
    ul9540aReportId: site1.ul9540aReportId,
    bessRegion: site1.bessRegion,
    certifiedBy: 'usr_director',
    signatureMeaning: 'BESS_SITE_NFPA855_CERTIFIED',
    certifiedAt: now,
  });

  // Site 2: Commissioning / BLOCKED EU Hybrid NMC BESS
  const site2 = {
    id: 'site_eu_brandenburg',
    name: 'Brandenburg Ost 120MW / 480MWh Solar+Storage BESS',
    interconnectionId: 'ENTSOE-BESS-DE4012',
    ahjPermitId: 'AHJ-DE-BRB-202608',
    ul9540aReportId: 'UL9540A-UNIT-2026-1440',
    bessRegion: 'EU_BATREG_IEC62933_NIS2',
    bessDomain: 'SOLAR_PLUS_STORAGE_HYBRID',
    chemistryTier: 'NMC_ENCLOSURE_2MWH',
    powerMw: 120,
    capacityMwh: 480,
    dailyDispatchRevenueCents: '3600000',
    estimatedOutageDays: 6,
    interconnectionLdCents: '75000000',
    annualRevenueCents: '90000000000',
    status: 'COMMISSIONING',
    createdBy: 'usr_bms_eng',
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
    createdAt: now,
  };

  state.sites.push(site1, site2);

  // Controls for Site 1 (all 12 IMPLEMENTED) and Site 2 (10 IMPLEMENTED, 2 GAPS)
  for (const def of MANDATORY_CONTROLS) {
    state.controls.push({
      id: `ctrl_${site1.id}_${def.code}`,
      siteId: site1.id,
      bessRegion: site1.bessRegion,
      code: def.code,
      pillar: def.pillar,
      title: def.title,
      clause: def.clause,
      nonWaivable: def.nonWaivable,
      status: 'IMPLEMENTED',
      evidenceRef: `NFPA855-TX-2026-${def.code}`,
      updatedBy: 'usr_bms_eng',
      updatedAt: now,
    });
    const isGap = def.code === 'BESS-GAS-1' || def.code === 'BESS-OT-2';
    state.controls.push({
      id: `ctrl_${site2.id}_${def.code}`,
      siteId: site2.id,
      bessRegion: site2.bessRegion,
      code: def.code,
      pillar: def.pillar,
      title: def.title,
      clause: def.clause,
      nonWaivable: def.nonWaivable,
      status: isGap ? 'GAP' : 'IMPLEMENTED',
      evidenceRef: isGap ? '' : `IEC62933-DE-2026-${def.code}`,
      updatedBy: 'usr_bms_eng',
      updatedAt: now,
    });
  }

  // Compliant BESS Container Block for Site 1
  const unit1 = {
    id: 'unit_tx_blk01',
    siteId: site1.id,
    bessRegion: site1.bessRegion,
    unitTag: 'BESS-TX-BLK01',
    name: 'MegaPack-LFP Block 01 + Grid-Forming PCS Inverter',
    ul9540aReportId: 'UL9540A-UNIT-2026-0920',
    ul9540Listed: true,
    ul9540aPropagationCleared: true,
    offGasDetectorLflPct: 15,
    deflagrationControlVerified: true,
    hardwiredFireDisconnectTested: true,
    ul9540aSeparationJustified: true,
    separationDistanceFt: 4,
    ieee1547CyberProtocol: 'IEEE_2030_5_MTLS',
    tlsVersion: 'TLSv1.3',
    bmsEmsSegmented: true,
    signedFirmwareBootVerified: true,
    ieee1547RideThroughPassed: true,
    unpatchedCriticalCveCount: 0,
    mtlsCertDaysRemaining: 280,
    status: 'APPROVED',
    createdBy: 'usr_bms_eng',
    approvedBy: 'usr_grid_ot',
    approvedAt: now,
    certificate: null,
    createdAt: now,
  };
  unit1.certificate = signCertificate(state, 'BSUN1', {
    unitId: unit1.id,
    siteId: unit1.siteId,
    unitTag: unit1.unitTag,
    ul9540aReportId: unit1.ul9540aReportId,
    ieee1547CyberProtocol: unit1.ieee1547CyberProtocol,
    approvedBy: 'usr_grid_ot',
    signatureMeaning: 'BESS_UNIT_UL9540A_CLEARED',
    approvedAt: now,
  });

  // Non-compliant BESS Block for Site 2 (raw Modbus-TCP + 35% LFL)
  const unit2 = {
    id: 'unit_de_blk04',
    siteId: site2.id,
    bessRegion: site2.bessRegion,
    unitTag: 'BESS-DE-BLK04',
    name: 'Brandenburg NMC Enclosure 04 (Commissioning)',
    ul9540aReportId: 'UL9540A-UNIT-2026-1440',
    ul9540Listed: true,
    ul9540aPropagationCleared: true,
    offGasDetectorLflPct: 35,
    deflagrationControlVerified: false,
    hardwiredFireDisconnectTested: false,
    ul9540aSeparationJustified: false,
    separationDistanceFt: 6,
    ieee1547CyberProtocol: 'MODBUS_TCP_CLEARTEXT',
    tlsVersion: 'NONE',
    bmsEmsSegmented: false,
    signedFirmwareBootVerified: true,
    ieee1547RideThroughPassed: true,
    unpatchedCriticalCveCount: 2,
    mtlsCertDaysRemaining: 10,
    status: 'PENDING_APPROVAL',
    createdBy: 'usr_bms_eng',
    approvedBy: null,
    approvedAt: null,
    certificate: null,
    createdAt: now,
  };
  state.bessUnits.push(unit1, unit2);

  // Approved AHJ / HMA Commissioning Audit for Site 1
  const audit1 = {
    id: 'aud_tx_ahj_2026',
    siteId: site1.id,
    bessRegion: site1.bessRegion,
    title: '2026 Travis County Fire Marshal NFPA 855 HMA & IEEE 1547.3 OT Audit',
    assessor: 'Travis County AHJ + GridSec Labs PE',
    conductedWithinDays: 28,
    hmaApprovedByAhj: true,
    fireDeptTabletopCompleted: true,
    emergencyDisconnectLiveTripPassed: true,
    gasExhaustInterlockTested: true,
    bmsModbusIsolationTested: true,
    openCriticalFindings: 0,
    status: 'APPROVED',
    createdBy: 'usr_bms_eng',
    approvedBy: 'usr_director',
    approvedAt: now,
    certificate: null,
    createdAt: now,
  };
  audit1.certificate = signCertificate(state, 'BSAU1', {
    auditId: audit1.id,
    siteId: audit1.siteId,
    assessor: audit1.assessor,
    approvedBy: 'usr_director',
    signatureMeaning: 'AHJ_HMA_COMMISSIONING_APPROVED',
    approvedAt: now,
  });
  state.audits.push(audit1);

  // Approved Thermal Safety Interlock Test for Site 1
  const fw1 = {
    id: 'fwi_tx_interlock_01',
    siteId: site1.id,
    bessRegion: site1.bessRegion,
    recordType: 'THERMAL_SAFETY_INTERLOCK_TEST',
    title: 'Q4 Off-Gas H2 Sensor Calibration & 840ms BMS DC Contactor Shunt-Trip Test',
    gasSensorCalibrated: true,
    bmsContactorTripMs: 840,
    firePanelShuntTripVerified: true,
    deflagrationVentUnobstructed: true,
    dualControlWitnessed: true,
    status: 'APPROVED',
    createdBy: 'usr_bms_eng',
    approvedBy: 'usr_grid_ot',
    approvedAt: now,
    certificate: null,
    createdAt: now,
  };
  fw1.certificate = signCertificate(state, 'BSFW1', {
    recordId: fw1.id,
    siteId: fw1.siteId,
    recordType: fw1.recordType,
    bmsContactorTripMs: fw1.bmsContactorTripMs,
    approvedBy: 'usr_grid_ot',
    signatureMeaning: 'BMS_INVERTER_OTA_INTERLOCK_APPROVED',
    approvedAt: now,
  });
  state.firmwareInterlocks.push(fw1);

  // Open Incident on Site 2 (Thermal Off-Gas Alert)
  const dl2 = evaluateBessIncidentDeadlines({
    detectedAt: now,
    incidentType: 'THERMAL_RUNAWAY_OFFGAS',
  });
  state.incidents.push({
    id: 'inc_de_offgas_01',
    siteId: site2.id,
    bessRegion: site2.bessRegion,
    incidentType: 'THERMAL_RUNAWAY_OFFGAS',
    title: 'Enclosure 04 Rack-B Elevated H2 Off-Gas Pre-Alarm (28% LFL) During FAT',
    severity: 'CRITICAL',
    status: 'OPEN',
    detectedAt: now,
    ahjFireDeadlineAt: dl2.ahjFireDeadlineAt,
    utilityIsoDeadlineAt: dl2.utilityIsoDeadlineAt,
    doeNis2DeadlineAt: dl2.doeNis2DeadlineAt,
    fullReportDeadlineAt: dl2.fullReportDeadlineAt,
    createdBy: 'usr_bms_eng',
    closedBy: null,
    closedAt: null,
    closureNotes: null,
    certificate: null,
    createdAt: now,
  });

  // Approved OEM Vendor on Site 1, Pending EPC on Site 2
  const ven1 = {
    id: 'ven_tx_oem_01',
    siteId: site1.id,
    bessRegion: site1.bessRegion,
    name: 'VoltGrid PCS & LFP Systems Corp',
    category: 'BESS_INVERTER_BMS_OEM',
    ul9540aCertified: true,
    iec62443Certified: true,
    sbomSubmitted: true,
    status: 'APPROVED',
    createdBy: 'usr_bms_eng',
    approvedBy: 'usr_director',
    approvedAt: now,
    certificate: null,
    createdAt: now,
  };
  ven1.certificate = signCertificate(state, 'BSVN1', {
    vendorId: ven1.id,
    siteId: ven1.siteId,
    name: ven1.name,
    approvedBy: 'usr_director',
    signatureMeaning: 'BESS_OEM_EPC_VENDOR_APPROVED',
    approvedAt: now,
  });

  const ven2 = {
    id: 'ven_de_epc_02',
    siteId: site2.id,
    bessRegion: site2.bessRegion,
    name: 'NordStorage EPC Integrations GmbH',
    category: 'EPC_COMMISSIONING_INTEGRATOR',
    ul9540aCertified: true,
    iec62443Certified: false,
    sbomSubmitted: false,
    status: 'PENDING_APPROVAL',
    createdBy: 'usr_bms_eng',
    approvedBy: null,
    approvedAt: null,
    certificate: null,
    createdAt: now,
  };
  state.vendors.push(ven1, ven2);

  // Encrypted AHJ / UL 9540A Evidence Vault Document
  storeVaultDocument(
    state,
    {
      siteId: site1.id,
      bessRegion: site1.bessRegion,
      artifactType: 'UL9540A_NFPA855_HMA_DOSSIER',
      title: 'Permian Mesa UL 9540A Unit Fire Test Report & AHJ Hazard Mitigation Analysis',
      content: JSON.stringify({
        reportId: 'UL9540A-UNIT-2026-0920',
        ahjPermitId: 'AHJ-TX-TRAV-202601',
        peakHeatReleaseKw: 412,
        propagationObserved: false,
        maxH2LflTripPct: 15,
        fireDeptDisconnectTested: true,
      }),
      retentionMonths: 120,
    },
    { id: 'usr_bms_eng' }
  );

  appendAudit(state, {
    action: 'SYSTEM_SEEDED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'bessforge',
    summary: 'Initialized BESSForge NFPA 855 / UL 9540A / IEEE 1547 compliance studio with 2 utility-scale BESS sites',
    details: { sites: 2, controls: state.controls.length, units: state.bessUnits.length },
  });

  return state;
}

module.exports = { createInitialState };
