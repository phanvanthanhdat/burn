'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  signCertificate,
  appendAudit,
} = require('./security');
const { MANDATORY_CONTROLS } = require('./robosec-engine');
const { ensureVaultKeys, storeVaultDocument } = require('./vault-engine');

const DEFAULT_API_KEYS = [
  {
    id: 'usr_director',
    name: 'Dr. Helena Lindqvist (Robotics Safety Director)',
    role: 'ROBOTICS_SAFETY_DIRECTOR',
    regionScope: 'ALL',
    rawKey: 'rbf_director_dev_key_126',
    esigPin: '1230-SAFE-99',
  },
  {
    id: 'usr_fso',
    name: 'Markus Weber (TUV Functional Safety Officer)',
    role: 'FUNCTIONAL_SAFETY_OFFICER',
    regionScope: 'ALL',
    rawKey: 'rbf_fso_dev_key_126',
    esigPin: '10218-FSO-88',
  },
  {
    id: 'usr_plc',
    name: 'Kenji Takahashi (Lead Safety-PLC & OT Engineer)',
    role: 'PLC_OT_ENGINEER',
    regionScope: 'ALL',
    rawKey: 'rbf_plc_dev_key_126',
    esigPin: '15066-PLC-77',
  },
  {
    id: 'usr_eu_ehs',
    name: 'Claire Moreau (EU 2023/1230 Regional EHS Liaison)',
    role: 'REGIONAL_EHS_LIAISON',
    regionScope: 'EU_MACHINERY_2023_1230',
    rawKey: 'rbf_eu_dev_key_126',
    esigPin: '2027-EU-66',
  },
  {
    id: 'usr_auditor',
    name: 'External Notified-Body Read-Only Auditor',
    role: 'AUDITOR',
    regionScope: 'ALL',
    rawKey: 'rbf_auditor_dev_key_126',
    esigPin: null,
  },
];

function createInitialState() {
  const now = new Date().toISOString();
  const state = {
    schemaVersion: 'robosecforge.state/v1',
    createdAt: now,
    governance: {
      globalFreeze: false,
      freezeReason: null,
      frozenAt: null,
      frozenBy: null,
    },
    apiKeys: DEFAULT_API_KEYS.map((u) => ({
      id: u.id,
      name: u.name,
      role: u.role,
      regionScope: u.regionScope,
      keyHash: sha256Hex(u.rawKey),
      esigPinHash: u.esigPin ? hashSecretPin(u.esigPin) : null,
      active: true,
    })),
    signingKeys: [],
    portalSecret: null,
    portalInvites: [],
    revokedJtis: [],
    cells: [],
    controls: [],
    safetyAssets: [],
    audits: [],
    firmwareReleases: [],
    incidents: [],
    vendors: [],
    waivers: [],
    radarRuns: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
    vault: null,
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);
  ensureVaultKeys(state);

  // Cell 1: Fully compliant EU 2023/1230 Automotive Welding & Cobot Cell (PASS)
  const cell1 = {
    id: 'cell_munich_01',
    name: 'Munich EV Body-in-White KUKA Welding & Cobot Cell',
    robotCellCode: 'CELL-DE-KUK-1042',
    notifiedBodyId: 'NB-0123',
    robotRegion: 'EU_MACHINERY_2023_1230',
    robotDomain: 'AUTOMOTIVE_WELDING_CELL',
    safetyTier: 'PL_E_SIL_3',
    plantLocation: 'Munich Plant 4, Bavaria, Germany',
    annualMachineryRevenueUsd: 24000000,
    hourlyLineDowntimeUsd: 52000,
    status: 'CERTIFIED',
    createdBy: 'usr_plc',
    certifiedBy: 'usr_director',
    certifiedAt: now,
    createdAt: now,
  };
  const cell1Cert = signCertificate(state, 'RBCE1', {
    cellId: cell1.id,
    robotCellCode: cell1.robotCellCode,
    notifiedBodyId: cell1.notifiedBodyId,
    safetyTier: cell1.safetyTier,
    certifiedBy: 'usr_director',
    certifiedAt: now,
  });
  cell1.ceDocCertToken = cell1Cert.token;
  cell1.ceDocCertKid = cell1Cert.kid;

  // Cell 2: Blocked US Warehouse AMR Fleet (missing controls & unapproved Safety-PLC -> BLOCKED)
  const cell2 = {
    id: 'cell_austin_02',
    name: 'Austin Fulfillment Center Autonomous AMR Fleet',
    robotCellCode: 'AMR-US-MIR-3020',
    notifiedBodyId: 'NRTL-UL-104',
    robotRegion: 'US_OSHA_ANSI_R15_06',
    robotDomain: 'WAREHOUSE_AMR_AGV_FLEET',
    safetyTier: 'PL_D_SIL_2',
    plantLocation: 'Austin Logistics Hub, Texas, USA',
    annualMachineryRevenueUsd: 15000000,
    hourlyLineDowntimeUsd: 38000,
    status: 'DRAFT',
    createdBy: 'usr_plc',
    certifiedBy: null,
    certifiedAt: null,
    createdAt: now,
  };

  state.cells.push(cell1, cell2);

  // Controls for Cell 1 (all 12 IMPLEMENTED) & Cell 2 (partial)
  for (const def of MANDATORY_CONTROLS) {
    state.controls.push({
      id: `ctrl_${cell1.id}_${def.code}`,
      cellId: cell1.id,
      robotRegion: cell1.robotRegion,
      code: def.code,
      pillar: def.pillar,
      title: def.title,
      clause: def.clause,
      nonWaivable: def.nonWaivable,
      status: 'IMPLEMENTED',
      evidenceRef: `EU2023-1230-EVID-${def.code}`,
      updatedBy: 'usr_plc',
      updatedAt: now,
    });
    state.controls.push({
      id: `ctrl_${cell2.id}_${def.code}`,
      cellId: cell2.id,
      robotRegion: cell2.robotRegion,
      code: def.code,
      pillar: def.pillar,
      title: def.title,
      clause: def.clause,
      nonWaivable: def.nonWaivable,
      status: def.nonWaivable ? 'IN_PROGRESS' : 'IMPLEMENTED',
      evidenceRef: def.nonWaivable ? 'PENDING_STO_AIRGAP_VERIFY' : `OSHA-EVID-${def.code}`,
      updatedBy: 'usr_plc',
      updatedAt: now,
    });
  }

  // Safety-PLC Asset for Cell 1 (APPROVED)
  const plc1 = {
    id: 'splc_munich_01',
    cellId: cell1.id,
    robotRegion: cell1.robotRegion,
    safetyTier: cell1.safetyTier,
    safetyPlcId: 'SPLC-SIEMENS-PLE-1518',
    name: 'Siemens S7-1518F-4 PN/DP Safety-PLC & PROFIsafe STO Master',
    performanceLevel: 'PL_E',
    silLevel: 3,
    safetyFieldbusProtocol: 'PROFISAFE',
    safetyPlcChecksumLocked: true,
    safetyChecksumHex: 'a4f9c28e110b7d31',
    keySwitchInRunMode: true,
    stoSlsAirGapped: true,
    interventionLogRetentionYears: 10,
    iec62443SlAchieved: 3,
    cobotForceLimitVerified: true,
    eStopDualChannelVerified: true,
    usbMaintenancePortsLocked: true,
    unpatchedCriticalCveCount: 0,
    status: 'APPROVED',
    createdBy: 'usr_plc',
    approvedBy: 'usr_fso',
    approvedAt: now,
    createdAt: now,
  };
  const plc1Cert = signCertificate(state, 'RBPL1', {
    assetId: plc1.id,
    cellId: cell1.id,
    safetyPlcId: plc1.safetyPlcId,
    performanceLevel: plc1.performanceLevel,
    silLevel: plc1.silLevel,
    approvedBy: 'usr_fso',
    approvedAt: now,
  });
  plc1.certToken = plc1Cert.token;
  plc1.certKid = plc1Cert.kid;

  // Safety-PLC Asset for Cell 2 (PENDING, intentionally non-compliant for realistic radar)
  const plc2 = {
    id: 'splc_austin_02',
    cellId: cell2.id,
    robotRegion: cell2.robotRegion,
    safetyTier: cell2.safetyTier,
    safetyPlcId: 'SPLC-PILZ-PLD-4000',
    name: 'Pilz PNOZmulti 2 AMR Fleet Safety Controller',
    performanceLevel: 'PL_D',
    silLevel: 2,
    safetyFieldbusProtocol: 'CIP_SAFETY',
    safetyPlcChecksumLocked: false,
    safetyChecksumHex: '0000000000000000',
    keySwitchInRunMode: false,
    stoSlsAirGapped: false,
    interventionLogRetentionYears: 2,
    iec62443SlAchieved: 1,
    cobotForceLimitVerified: true,
    eStopDualChannelVerified: true,
    usbMaintenancePortsLocked: false,
    unpatchedCriticalCveCount: 1,
    status: 'PENDING',
    createdBy: 'usr_plc',
    approvedBy: null,
    approvedAt: null,
    createdAt: now,
  };
  state.safetyAssets.push(plc1, plc2);

  // Approved Annual Safety-Cyber Validation Audit for Cell 1
  const audit1 = {
    id: 'aud_munich_01',
    cellId: cell1.id,
    robotRegion: cell1.robotRegion,
    title: 'TUV SUD Annual ISO 10218-2:2025 & EU 2023/1230 §1.1.9 Validation',
    notifiedBodyId: 'NB-0123',
    conductedWithinDays: 42,
    stoBypassAttackBlocked: true,
    safetyPlcTamperLogged: true,
    pflForceTestPassed: true,
    notifiedBodyModuleBPassed: true,
    openCriticalFindings: 0,
    status: 'APPROVED',
    createdBy: 'usr_plc',
    approvedBy: 'usr_director',
    approvedAt: now,
    createdAt: now,
  };
  const audit1Cert = signCertificate(state, 'RBAU1', {
    auditId: audit1.id,
    cellId: cell1.id,
    notifiedBodyId: audit1.notifiedBodyId,
    approvedBy: 'usr_director',
    approvedAt: now,
  });
  audit1.certToken = audit1Cert.token;
  audit1.certKid = audit1Cert.kid;
  state.audits.push(audit1);

  // Approved Signed Safety-PLC Firmware for Cell 1
  const fw1 = {
    id: 'fw_munich_01',
    cellId: cell1.id,
    robotRegion: cell1.robotRegion,
    recordType: 'SAFETY_PLC_FIRMWARE',
    title: 'Siemens S7-1518F Fail-Safe Firmware v3.1.4 & KUKA KSS 8.7.6 Signed Bundle',
    firmwareVersion: '3.1.4-F-SIGNED',
    safetyChecksumHex: 'a4f9c28e110b7d31',
    signedByOemPki: true,
    safetyChecksumVerified: true,
    dualEngineMalwareScanCount: 2,
    dryRunCellTestPassed: true,
    rollbackChecksumArchived: true,
    cveSeverity: 'HIGH',
    remediationDays: 7,
    status: 'APPROVED',
    createdBy: 'usr_plc',
    approvedBy: 'usr_fso',
    approvedAt: now,
    createdAt: now,
  };
  const fw1Cert = signCertificate(state, 'RBFW1', {
    releaseId: fw1.id,
    cellId: cell1.id,
    firmwareVersion: fw1.firmwareVersion,
    approvedBy: 'usr_fso',
    approvedAt: now,
  });
  fw1.certToken = fw1Cert.token;
  fw1.certKid = fw1Cert.kid;
  state.firmwareReleases.push(fw1);

  // Approved Robot OEM Partner for Cell 1
  const vendor1 = {
    id: 'vnd_kuka_01',
    cellId: cell1.id,
    robotRegion: cell1.robotRegion,
    name: 'KUKA Robotics GmbH (Certified Integrator & OEM)',
    category: 'ROBOT_OEM',
    notifiedBodyId: 'NB-0123',
    iec62443Certified: true,
    sbomDelivered: true,
    status: 'APPROVED',
    createdBy: 'usr_plc',
    approvedBy: 'usr_director',
    approvedAt: now,
    createdAt: now,
  };
  const vendor1Cert = signCertificate(state, 'RBVN1', {
    vendorId: vendor1.id,
    cellId: cell1.id,
    name: vendor1.name,
    approvedBy: 'usr_director',
    approvedAt: now,
  });
  vendor1.certToken = vendor1Cert.token;
  vendor1.certKid = vendor1Cert.kid;
  state.vendors.push(vendor1);

  // Seed 10-Year Annex IV Technical File Document in AES-256-GCM Vault
  storeVaultDocument(
    state,
    {
      cellId: cell1.id,
      robotRegion: cell1.robotRegion,
      artifactType: 'EU_2023_1230_ANNEX_IV_TECH_FILE',
      title: 'Munich KUKA Welding Cell EU 2023/1230 Annex IV Technical File & SISTEMA PL-e Proof',
      content: JSON.stringify({
        regulation: 'EU 2023/1230',
        cellCode: cell1.robotCellCode,
        notifiedBody: 'NB-0123',
        safetyPlcChecksum: 'a4f9c28e110b7d31',
        iso13849PerformanceLevel: 'PL_E',
        iec62061Sil: 3,
        stoStopTimeMs: 42,
      }),
      retentionMonths: 120,
    },
    { id: 'usr_director' }
  );

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'robosecforge',
    summary: 'Initialized RoboSecForge EU 2023/1230 & ISO 10218-1/2:2025 baseline state',
    details: { cells: 2, controls: state.controls.length },
  });

  return state;
}

module.exports = {
  DEFAULT_API_KEYS,
  createInitialState,
};
