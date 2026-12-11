'use strict';

const {
  ensureSigningKeys,
  signCertificate,
  hashPin,
  appendAudit,
} = require('./security');
const { ensureVaultState, storeVaultDocument } = require('./vault-engine');
const { evaluateHealthHazard } = require('./triage-engine');

function createInitialState() {
  const now = Date.now();
  const state = {
    meta: {
      product: 'RecallForge',
      version: '1.0.0',
      company: 'Apex MedTech & Hardware Manufacturing Inc.',
      createdAt: new Date(now).toISOString(),
    },
    apiKeys: {
      rf_admin_key: {
        id: 'usr_admin',
        name: 'Global Recall Admin',
        email: 'admin@apexhardware.io',
        role: 'ADMIN',
        regionScope: 'GLOBAL',
      },
      rf_qa_director_key: {
        id: 'usr_qa_director',
        name: 'VP Quality & Safety',
        email: 'qa.director@apexhardware.io',
        role: 'QA_DIRECTOR',
        regionScope: 'GLOBAL',
      },
      rf_counsel_key: {
        id: 'usr_counsel',
        name: 'Chief Regulatory Counsel',
        email: 'counsel@apexhardware.io',
        role: 'REGULATORY_COUNSEL',
        regionScope: 'GLOBAL',
      },
      rf_coord_key: {
        id: 'usr_coord',
        name: 'Recall Coordinator',
        email: 'coordinator@apexhardware.io',
        role: 'RECALL_COORDINATOR',
        regionScope: 'GLOBAL',
      },
      rf_eu_mgr_key: {
        id: 'usr_eu_mgr',
        name: 'EU Regional Ops Manager',
        email: 'eu.ops@apexhardware.io',
        role: 'REGIONAL_OPS_MGR',
        regionScope: ['EU'],
      },
      rf_auditor_key: {
        id: 'usr_auditor',
        name: 'External FDA/ISO 13485 Auditor',
        email: 'auditor@notifiedbody.org',
        role: 'AUDITOR',
        regionScope: 'GLOBAL',
      },
    },
    governance: {
      globalFreeze: false,
      freezeReason: null,
      freezeUpdatedAt: null,
      freezeUpdatedBy: null,
      lastMockRecallAt: new Date(now - 90 * 24 * 3600 * 1000).toISOString(),
      lastRadarRunAt: null,
      lastRadarCertificate: null,
      lastRadarSummary: null,
    },
    recalls: [],
    lots: [],
    shipments: [],
    filings: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVaultState(state);

  const systemActor = { id: 'system', name: 'RecallForge Seed', email: 'system@recallforge.local', role: 'ADMIN' };

  // 1. Active US Class I Battery Thermal Runaway Recall (CPSC 15(b), 24h clock, Level A)
  const usLaunchedAt = new Date(now - 6 * 3600 * 1000).toISOString();
  const usDeadlineAt = new Date(now + 18 * 3600 * 1000).toISOString();
  const hheUs1 = evaluateHealthHazard({
    authority: 'CPSC_15B',
    severity: 'FATAL_OR_PERMANENT',
    probability: 'MODERATE',
    vulnerablePopulation: false,
    injuriesReported: 2,
    deathsReported: 0,
  });
  const usLaunchCert = signCertificate(state, 'RFLC1', {
    recallId: 'rcl_demo_us_class1',
    recallCode: 'RCL-2026-US-001',
    sku: 'BAT-PRO-9000',
    region: 'US',
    authority: 'CPSC_15B',
    recallClass: 'CLASS_I',
    hheRiskScore: hheUs1.hheRiskScore,
    effectivenessLevel: 'LEVEL_A',
    recallDepth: 'CONSUMER',
    statutoryDeadlineAt: usDeadlineAt,
    authoredBy: 'coordinator@apexhardware.io',
    approvedBy: 'qa.director@apexhardware.io',
  });

  state.recalls.push({
    id: 'rcl_demo_us_class1',
    recallCode: 'RCL-2026-US-001',
    sku: 'BAT-PRO-9000',
    productName: 'Apex Lithium PowerPack Pro 9000',
    defectSummary: 'Separator micro-short in cathode cell batch causing thermal runaway and fire hazard during fast charging.',
    region: 'US',
    authority: 'CPSC_15B',
    statute: hheUs1.statute,
    recallClass: 'CLASS_I',
    hhe: hheUs1,
    effectivenessLevel: 'LEVEL_A',
    minEffectivenessBps: 10000,
    minMassBalanceBps: 9500,
    recallDepth: 'CONSUMER',
    publicPressRelease: true,
    agencyReportSlaHours: 24,
    subRecallInstructions: true,
    status: 'ACTIVE_RECALL',
    createdBy: 'coordinator@apexhardware.io',
    createdByIdentity: 'usr_coord',
    createdAt: new Date(now - 8 * 3600 * 1000).toISOString(),
    launchedAt: usLaunchedAt,
    statutoryDeadlineAt: usDeadlineAt,
    launchedBy: 'qa.director@apexhardware.io',
    launchedByIdentity: 'usr_qa_director',
    launchCertificate: usLaunchCert,
    closedAt: null,
    closedBy: null,
    closureCertificate: null,
  });

  state.lots.push({
    id: 'lot_demo_b01',
    recallId: 'rcl_demo_us_class1',
    sku: 'BAT-PRO-9000',
    region: 'US',
    lotNumber: 'LOT-2026-B01',
    manufacturingPlant: 'Austin-Fab-02',
    manufacturedDate: new Date(now - 45 * 24 * 3600 * 1000).toISOString(),
    manufacturedUnits: '1000',
    quarantinedInPlantUnits: '200',
    shippedUnits: '800',
    unitCostCents: '4500',
    createdBy: 'coordinator@apexhardware.io',
    createdAt: usLaunchedAt,
  });

  state.shipments.push(
    {
      id: 'shp_demo_us_west',
      recallId: 'rcl_demo_us_class1',
      lotId: 'lot_demo_b01',
      lotNumber: 'LOT-2026-B01',
      sku: 'BAT-PRO-9000',
      region: 'US',
      distributorId: 'dist_us_west',
      distributorName: 'Pacific Volt Distribution LLC',
      distributorEmail: 'safety@pacificvolt.example',
      consigneeType: 'DISTRIBUTOR',
      shippedUnits: '500',
      noticeStatus: 'DISPATCHED',
      noticeChannel: 'CERTIFIED_MAIL_AND_PHONE',
      noticeDispatchedAt: usLaunchedAt,
      followUpAttempts: [],
      responseStatus: 'RESPONDED_VERIFIED',
      respondedAt: new Date(now - 2 * 3600 * 1000).toISOString(),
      respondedBy: 'safety@pacificvolt.example',
      returnedUnits: '350',
      destroyedUnits: '100',
      correctedUnits: '0',
      verifiedZeroStockUnits: '0',
      soldToEndUserUnits: '50',
      subRecallSent: true,
      destructionProofRef: 'CERT-DEST-PV-2026-88',
      notes: 'All 50 retail buyers notified via consumer sub-recall bulletin.',
      createdBy: 'coordinator@apexhardware.io',
      createdAt: usLaunchedAt,
    },
    {
      id: 'shp_demo_us_east',
      recallId: 'rcl_demo_us_class1',
      lotId: 'lot_demo_b01',
      lotNumber: 'LOT-2026-B01',
      sku: 'BAT-PRO-9000',
      region: 'US',
      distributorId: 'dist_us_east',
      distributorName: 'Atlantic Electro Supply Corp',
      distributorEmail: 'recall@atlanticelectro.example',
      consigneeType: 'DISTRIBUTOR',
      shippedUnits: '300',
      noticeStatus: 'DISPATCHED',
      noticeChannel: 'CERTIFIED_MAIL_AND_PHONE',
      noticeDispatchedAt: usLaunchedAt,
      followUpAttempts: [],
      responseStatus: 'PENDING_RESPONSE',
      respondedAt: null,
      respondedBy: null,
      returnedUnits: '0',
      destroyedUnits: '0',
      correctedUnits: '0',
      verifiedZeroStockUnits: '0',
      soldToEndUserUnits: '0',
      subRecallSent: false,
      destructionProofRef: null,
      notes: '',
      createdBy: 'coordinator@apexhardware.io',
      createdAt: usLaunchedAt,
    }
  );

  // 2. Active EU Class II Medical Sensor Recall (EU Safety Gate / MDR)
  const euLaunchedAt = new Date(now - 18 * 3600 * 1000).toISOString();
  const euDeadlineAt = new Date(now + 54 * 3600 * 1000).toISOString();
  const hheEu2 = evaluateHealthHazard({
    authority: 'EU_SAFETY_GATE',
    severity: 'SERIOUS_REVERSIBLE',
    probability: 'LOW',
    vulnerablePopulation: true,
    injuriesReported: 0,
    deathsReported: 0,
  });
  const euLaunchCert = signCertificate(state, 'RFLC1', {
    recallId: 'rcl_demo_eu_class2',
    recallCode: 'RCL-2026-EU-002',
    sku: 'MED-SNS-400',
    region: 'EU',
    authority: 'EU_SAFETY_GATE',
    recallClass: 'CLASS_II',
    hheRiskScore: hheEu2.hheRiskScore,
    effectivenessLevel: 'LEVEL_B',
    recallDepth: 'RETAIL',
    statutoryDeadlineAt: euDeadlineAt,
    authoredBy: 'eu.ops@apexhardware.io',
    approvedBy: 'qa.director@apexhardware.io',
  });

  state.recalls.push({
    id: 'rcl_demo_eu_class2',
    recallCode: 'RCL-2026-EU-002',
    sku: 'MED-SNS-400',
    productName: 'Apex Clinical Oximeter Sensor v4',
    defectSummary: 'Firmware v4.12 cold-boot calibration offset of +2.5% SpO2 requiring field firmware patch.',
    region: 'EU',
    authority: 'EU_SAFETY_GATE',
    statute: hheEu2.statute,
    recallClass: 'CLASS_II',
    hhe: hheEu2,
    effectivenessLevel: 'LEVEL_B',
    minEffectivenessBps: 7500,
    minMassBalanceBps: 8500,
    recallDepth: 'RETAIL',
    publicPressRelease: false,
    agencyReportSlaHours: 72,
    subRecallInstructions: true,
    status: 'ACTIVE_RECALL',
    createdBy: 'eu.ops@apexhardware.io',
    createdByIdentity: 'usr_eu_mgr',
    createdAt: new Date(now - 20 * 3600 * 1000).toISOString(),
    launchedAt: euLaunchedAt,
    statutoryDeadlineAt: euDeadlineAt,
    launchedBy: 'qa.director@apexhardware.io',
    launchedByIdentity: 'usr_qa_director',
    launchCertificate: euLaunchCert,
    closedAt: null,
    closedBy: null,
    closureCertificate: null,
  });

  state.lots.push({
    id: 'lot_demo_e02',
    recallId: 'rcl_demo_eu_class2',
    sku: 'MED-SNS-400',
    region: 'EU',
    lotNumber: 'LOT-2026-E02',
    manufacturingPlant: 'Munich-Med-01',
    manufacturedDate: new Date(now - 60 * 24 * 3600 * 1000).toISOString(),
    manufacturedUnits: '400',
    quarantinedInPlantUnits: '100',
    shippedUnits: '300',
    unitCostCents: '8500',
    createdBy: 'eu.ops@apexhardware.io',
    createdAt: euLaunchedAt,
  });

  state.shipments.push({
    id: 'shp_demo_eu_dach',
    recallId: 'rcl_demo_eu_class2',
    lotId: 'lot_demo_e02',
    lotNumber: 'LOT-2026-E02',
    sku: 'MED-SNS-400',
    region: 'EU',
    distributorId: 'dist_eu_dach',
    distributorName: 'RheinMed Klinik Versorgung GmbH',
    distributorEmail: 'fsca@rheinmed.example',
    consigneeType: 'HOSPITAL_DISTRIBUTOR',
    shippedUnits: '300',
    noticeStatus: 'DISPATCHED',
    noticeChannel: 'PORTAL_ACK_SIGNED',
    noticeDispatchedAt: euLaunchedAt,
    followUpAttempts: [],
    responseStatus: 'PENDING_RESPONSE',
    respondedAt: null,
    respondedBy: null,
    returnedUnits: '0',
    destroyedUnits: '0',
    correctedUnits: '0',
    verifiedZeroStockUnits: '0',
    soldToEndUserUnits: '0',
    subRecallSent: false,
    destructionProofRef: null,
    notes: '',
    createdBy: 'eu.ops@apexhardware.io',
    createdAt: euLaunchedAt,
  });

  // 3. Historical Closed Class III Recall (Clean SKU PKG-KIT-100 for Stop-Ship Gate PASS demo)
  const closedAt = new Date(now - 30 * 24 * 3600 * 1000).toISOString();
  const hheClosed = evaluateHealthHazard({
    authority: 'FDA_21CFR7',
    severity: 'MINOR_OR_QUALITY',
    probability: 'LOW',
    vulnerablePopulation: false,
    injuriesReported: 0,
    deathsReported: 0,
  });
  const closedCert = signCertificate(state, 'RFCL1', {
    recallId: 'rcl_demo_us_closed',
    recallCode: 'RCL-2025-US-099',
    sku: 'PKG-KIT-100',
    region: 'US',
    authority: 'FDA_21CFR7',
    recallClass: 'CLASS_III',
    effectivenessLevel: 'LEVEL_C',
    effectivenessResponseBps: 10000,
    massBalanceBps: 10000,
    totalManufacturedUnits: '200',
    accountedTotalUnits: '200',
    unaccountedUnits: '0',
    certifiedFilingCount: 1,
    closedBy: 'qa.director@apexhardware.io',
    agencyTerminationRef: 'FDA-TERM-2025-099',
  });

  state.recalls.push({
    id: 'rcl_demo_us_closed',
    recallCode: 'RCL-2025-US-099',
    sku: 'PKG-KIT-100',
    productName: 'Apex Accessory Carrying Kit',
    defectSummary: 'Outer retail carton barcode misprint (no safety impact).',
    region: 'US',
    authority: 'FDA_21CFR7',
    statute: hheClosed.statute,
    recallClass: 'CLASS_III',
    hhe: hheClosed,
    effectivenessLevel: 'LEVEL_C',
    minEffectivenessBps: 5000,
    minMassBalanceBps: 7500,
    recallDepth: 'WHOLESALE',
    publicPressRelease: false,
    agencyReportSlaHours: 240,
    subRecallInstructions: true,
    status: 'TERMINATED_CLOSED',
    createdBy: 'coordinator@apexhardware.io',
    createdByIdentity: 'usr_coord',
    createdAt: new Date(now - 45 * 24 * 3600 * 1000).toISOString(),
    launchedAt: new Date(now - 44 * 24 * 3600 * 1000).toISOString(),
    statutoryDeadlineAt: new Date(now - 34 * 24 * 3600 * 1000).toISOString(),
    launchedBy: 'qa.director@apexhardware.io',
    launchedByIdentity: 'usr_qa_director',
    launchCertificate: null,
    closedAt,
    closedBy: 'qa.director@apexhardware.io',
    agencyTerminationRef: 'FDA-TERM-2025-099',
    closureCertificate: closedCert,
  });

  // Seeded Distributor Portal Invite for Atlantic Electro Supply Corp (PIN: 842916)
  state.portalInvites.push({
    id: 'inv_demo_dist_east',
    recallId: 'rcl_demo_us_class1',
    distributorId: 'dist_us_east',
    distributorName: 'Atlantic Electro Supply Corp',
    region: 'US',
    pinHash: hashPin('842916'),
    active: true,
    createdBy: 'coordinator@apexhardware.io',
    createdAt: usLaunchedAt,
  });

  // Seeded 7-Year Regulatory Evidence Vault document
  storeVaultDocument(state, systemActor, {
    id: 'vdoc_demo_hhe_lab',
    entityId: 'oem_apex_hardware',
    region: 'US',
    recallId: 'rcl_demo_us_class1',
    docType: 'HHE_LAB_REPORT',
    title: 'UL-2054 Thermal Runaway Failure Analysis — LOT-2026-B01',
    content: 'Certified thermal chamber forensic report confirming separator micro-short on LOT-2026-B01 cells.',
    legalHold: true,
    legalHoldReason: 'CPSC §15(b) & 21 CFR Part 7 7-Year Statutory Retention Hold',
  });

  appendAudit(state, {
    action: 'system.initialized',
    actor: systemActor,
    targetId: 'recallforge',
    details: { recallsSeeded: state.recalls.length, shipmentsSeeded: state.shipments.length },
  });

  return state;
}

module.exports = { createInitialState };
