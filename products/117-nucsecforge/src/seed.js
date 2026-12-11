'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  ensurePortalSecret,
  signCertificate,
  appendAudit,
} = require('./security');
const {
  classifyNuclearFacilityScope,
  buildDefaultNuclearControls,
} = require('./nucsec-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date();
  const nowIso = now.toISOString();
  const future90d = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString();
  const past6h = new Date(Date.now() - 6 * 3600 * 1000).toISOString();
  const past45d = new Date(Date.now() - 45 * 24 * 3600 * 1000).toISOString();

  const state = {
    meta: {
      product: 'NucSecForge',
      version: '1.0.0',
      standards: [
        'US NRC 10 CFR 73.54 Protection of Digital Computer & Communication Systems',
        'US NRC Regulatory Guide 5.71 & NEI 08-09 5-Level DCSA & PMMD Controls',
        'US NRC 10 CFR 73.77 Cyber Security Event Notifications (1h / 4h / 8h Clocks)',
        'US NRC 10 CFR 73.21 Safeguards Information (SGI) & 10 CFR Part 21 Class 1E Supply Chain',
        'IAEA Nuclear Security Series No. 17 (NSS-17) & IEC 62645 Computer Security for Nuclear Power Plants',
      ],
      createdAt: nowIso,
    },
    apiKeys: [
      {
        id: 'usr_nuc_director',
        name: 'Dr. Eleanor Vance (Nuclear Cyber Security Director — CSAT)',
        role: 'NUCLEAR_CYBER_DIRECTOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('nsf_director_demo_key_2026'),
        esigPinHash: hashSecretPin('735411'),
        active: true,
      },
      {
        id: 'usr_admin',
        name: 'Nuclear Fleet Compliance Platform Administrator',
        role: 'ADMIN',
        regionScope: 'ALL',
        keyHash: sha256Hex('nsf_admin_demo_key_2026'),
        esigPinHash: hashSecretPin('735402'),
        active: true,
      },
      {
        id: 'usr_plant_sec_mgr',
        name: 'Marcus Halvorsen (Plant Security & SGI Manager)',
        role: 'PLANT_SECURITY_MANAGER',
        regionScope: 'ALL',
        keyHash: sha256Hex('nsf_sec_mgr_demo_key_2026'),
        esigPinHash: hashSecretPin('737703'),
        active: true,
      },
      {
        id: 'usr_csat_eng',
        name: 'Priya Subramanian (Principal Class 1E I&C & CSAT Engineer)',
        role: 'CSAT_IC_ENGINEER',
        regionScope: 'ALL',
        keyHash: sha256Hex('nsf_csat_eng_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_nrc_r1_liaison',
        name: 'US NRC Region I Licensing & Cyber Compliance Liaison',
        role: 'NRC_REGION_LIAISON',
        regionScope: 'US_NRC_REGION_I',
        keyHash: sha256Hex('nsf_r1_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Independent NRC NSIR / IAEA IPPAS Nuclear Cyber Auditor',
        role: 'AUDITOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('nsf_auditor_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    facilities: [],
    controls: [],
    cdaAssets: [],
    cspAudits: [],
    pmmdChangeItems: [],
    incidents: [],
    class1eVendors: [],
    waivers: [],
    freezes: [],
    radarRuns: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);

  // Facility 1: US NRC Region I Dual-Unit PWR Station — FULLY COMPLIANT (PASS)
  const r1Scope = classifyNuclearFacilityScope({
    facilityDomain: 'COMMERCIAL_LWR_NPP',
    nuclearRegion: 'US_NRC_REGION_I',
    leadRegulator: 'US_NRC_NSIR',
    reactorUnitsCount: 2,
    ratedThermalMw: 6822.0,
    dcsaLevel4AirGapPct: 100.0,
    pmmdScanCompliancePct: 100.0,
    cdaInventoryCoveragePct: 100.0,
    dailyOutageLossUsd: 1350000,
  });

  const r1Facility = {
    id: 'fac_us_susquehanna_pwr_01',
    name: 'Chesapeake Ridge Nuclear Generating Station (Units 1 & 2 PWR)',
    operatorName: 'Atlantic Nuclear Power Generation LLC',
    nrcDocket: '05000348',
    nrcDocketFormatted: '050-00348',
    iaeaPrisId: 'US-0348',
    licenseNumber: 'NPF-42',
    ...r1Scope,
    cspPlanRef: 'NRC-CSP-REV7-05000348',
    createdBy: 'usr_nuc_director',
    createdAt: nowIso,
  };

  // Facility 2: US NRC Region IV Advanced SMR & Fuel Station — BLOCKED (Level 4 Data-Diode Bypass + Unlocked Key-Switch + Overdue 1h NRC 73.77 Attack + Overdue 30-day CSIA CVE)
  const r4Scope = classifyNuclearFacilityScope({
    facilityDomain: 'SMALL_MODULAR_REACTOR_SMR',
    nuclearRegion: 'US_NRC_REGION_IV',
    leadRegulator: 'US_NRC_NSIR',
    reactorUnitsCount: 4,
    ratedThermalMw: 1200.0,
    dcsaLevel4AirGapPct: 72.0,
    pmmdScanCompliancePct: 84.0,
    cdaInventoryCoveragePct: 91.5,
    dailyOutageLossUsd: 540000,
  });

  const r4Facility = {
    id: 'fac_us_cascadia_smr_02',
    name: 'Cascadia Basin Small Modular Reactor (SMR-300) Station',
    operatorName: 'Pacific Advanced Nuclear Corp.',
    nrcDocket: '05200049',
    nrcDocketFormatted: '052-00049',
    iaeaPrisId: 'US-0529',
    licenseNumber: 'NPF-97',
    ...r4Scope,
    cspPlanRef: 'NRC-CSP-REV2-05200049-REMED',
    createdBy: 'usr_csat_eng',
    createdAt: nowIso,
  };

  state.facilities.push(r1Facility, r4Facility);

  // 12 Controls per facility
  const r1Controls = buildDefaultNuclearControls(r1Facility.id, r1Facility.nuclearRegion, 'VERIFIED');
  const r4Controls = buildDefaultNuclearControls(r4Facility.id, r4Facility.nuclearRegion, 'VERIFIED');
  for (const ctrl of r4Controls) {
    if (ctrl.code === 'NUC-DCSA-1' || ctrl.code === 'NUC-PMMD-1' || ctrl.code === 'NUC-CDA-2') {
      ctrl.status = 'IN_PROGRESS';
      ctrl.evidenceSummary = 'Pending hardware data-diode installation, PMMD dual-kiosk firmware lock, and Class 1E key-switch verification';
    }
  }
  state.controls.push(...r1Controls, ...r4Controls);

  // Critical Digital Assets (CDAs)
  const r1Cda = {
    id: 'cda_us_rps_class1e_01',
    facilityId: r1Facility.id,
    nuclearRegion: r1Facility.nuclearRegion,
    name: 'Unit 1 Digital Reactor Protection System (RPS) & ESFAS Class 1E Voting Rack',
    dcsaLevel: 'LEVEL_4_SAFETY_EP',
    ssepFunction: 'SAFETY_CLASS_1E',
    vendorName: 'Westinghouse Common Q / Triconex Class 1E Safety PLC',
    hardwareDataDiodeEnforced: true,
    zeroInboundConnectivity: true,
    physicalKeySwitchLocked: true,
    usbPortsPhysicallyBlocked: true,
    pmmdDualKioskEnforced: true,
    firmwareSha256: sha256Hex('westinghouse-commonq-rps-unit1-golden-2026'),
    approvalStatus: 'APPROVED',
    createdBy: 'usr_csat_eng',
    approvedBy: 'usr_nuc_director',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  r1Cda.certificate = signCertificate(state, 'NSCD1', {
    cdaId: r1Cda.id,
    facilityId: r1Facility.id,
    nrcDocket: r1Facility.nrcDocket,
    dcsaLevel: r1Cda.dcsaLevel,
    approvedBy: 'usr_nuc_director',
  }).token;

  const r4Cda = {
    id: 'cda_us_smr_dcs_02',
    facilityId: r4Facility.id,
    nuclearRegion: r4Facility.nuclearRegion,
    name: 'SMR Module 2 Safety Instrumentation & Cooling Control PLC (NON-ISOLATED)',
    dcsaLevel: 'LEVEL_4_SAFETY_EP',
    ssepFunction: 'SAFETY_CLASS_1E',
    vendorName: 'Legacy Modular I&C Controller Suite',
    hardwareDataDiodeEnforced: false,
    zeroInboundConnectivity: false,
    physicalKeySwitchLocked: false,
    usbPortsPhysicallyBlocked: false,
    pmmdDualKioskEnforced: false,
    firmwareSha256: sha256Hex('cascadia-smr-mod2-draft-fw'),
    approvalStatus: 'PENDING_CSAT',
    createdBy: 'usr_csat_eng',
    createdAt: nowIso,
  };
  state.cdaAssets.push(r1Cda, r4Cda);

  // CSP Inspection Audits
  const r1Audit = {
    id: 'aud_us_nrc_triennial_2026',
    facilityId: r1Facility.id,
    nuclearRegion: r1Facility.nuclearRegion,
    stage: 'NRC_TRIENNIAL_CYBER_INSPECTION',
    title: 'Chesapeake Ridge 2026 NRC IP 71130.10 Triennial Cyber Security Inspection & DCSA Verification',
    level4DirectInboundPaths: 0,
    pmmdDualKioskPassRatePct: 100.0,
    cdaInventoryCoveragePct: 100.0,
    logRetentionMonths: 48,
    unresolvedCriticalFindings: 0,
    minorObservationsCount: 1,
    manualScramFallbackVerified: true,
    goldenBackupSha256: sha256Hex('chesapeake-airgapped-class1e-golden-backup-2026'),
    status: 'APPROVED',
    createdBy: 'usr_csat_eng',
    approvedBy: 'usr_nuc_director',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  r1Audit.certificate = signCertificate(state, 'NSAU1', {
    auditId: r1Audit.id,
    facilityId: r1Facility.id,
    stage: r1Audit.stage,
    level4DirectInboundPaths: 0,
    pmmdDualKioskPassRatePct: 100,
  }).token;

  const r4Audit = {
    id: 'aud_us_smr_dcsa_gap_2026',
    facilityId: r4Facility.id,
    nuclearRegion: r4Facility.nuclearRegion,
    stage: 'NEI_08_09_CSP_ANNUAL_REVIEW',
    title: 'Cascadia SMR 2026 NEI 08-09 DCSA Boundary & PMMD Kiosk Audit (FINDINGS OPEN)',
    level4DirectInboundPaths: 2,
    pmmdDualKioskPassRatePct: 84.0,
    cdaInventoryCoveragePct: 91.5,
    logRetentionMonths: 18,
    unresolvedCriticalFindings: 3,
    minorObservationsCount: 4,
    manualScramFallbackVerified: false,
    goldenBackupSha256: sha256Hex('cascadia-smr-draft-recovery-backup'),
    status: 'PENDING_APPROVAL',
    createdBy: 'usr_csat_eng',
    createdAt: nowIso,
  };
  state.cspAudits.push(r1Audit, r4Audit);

  // PMMD Transfers & CSIA Vulnerability Patch SLAs
  state.pmmdChangeItems.push(
    {
      id: 'pmmd_us_r1_cal_01',
      facilityId: r1Facility.id,
      nuclearRegion: r1Facility.nuclearRegion,
      kind: 'PMMD_MEDIA_TRANSFER',
      title: 'Unit 1 Core Exit Thermocouple Calibration Table Update via Dual-Kiosk Air-Gap (WO-2026-411)',
      vendorName: 'Westinghouse Nuclear Services',
      dualAvKioskScanned: true,
      cleanScanEnginesCount: 3,
      mediaSanitizedPostUse: true,
      csatAuthorized: true,
      esigTicketApproved: true,
      noWirelessBluetoothEnabled: true,
      transferPayloadSha256: sha256Hex('unit1-cet-calibration-table-2026-verified'),
      expiresAt: future90d,
      status: 'APPROVED',
      createdBy: 'usr_csat_eng',
      approvedBy: 'usr_nuc_director',
      createdAt: nowIso,
    },
    {
      id: 'csia_us_smr_cve_01',
      facilityId: r4Facility.id,
      nuclearRegion: r4Facility.nuclearRegion,
      kind: 'CDA_CSIA_PATCH',
      title: 'Critical Level 3 Historian OPC-UA Gateway Remote Code Execution Vulnerability (CSIA-2026-09)',
      cveId: 'CVE-2025-41022',
      severity: 'CRITICAL',
      discoveredAt: past45d,
      compensatingControls: '',
      status: 'OPEN',
      createdBy: 'usr_csat_eng',
      createdAt: nowIso,
    }
  );

  // 10 CFR 73.77 Cyber Attack Incidents (Cascadia SMR has an active overdue 1-hour NRC 73.77(a)(1) event!)
  state.incidents.push({
    id: 'inc_us_smr_diode_01',
    facilityId: r4Facility.id,
    nuclearRegion: r4Facility.nuclearRegion,
    category: 'DATA_DIODE_BYPASS_TAMPERING',
    notificationTier: 'TIER_1H_ACTIVE_ATTACK',
    severity: 'CRITICAL',
    status: 'OPEN',
    detectedAt: past6h,
    nrcOpsCenterNotifiedAt: null,
    ssepSafeShutdownVerified: false,
    summary: 'Unauthorized dual-homed engineering bridge detected bypassing Level 3/4 optical data diode during SMR Module 2 commissioning',
    createdBy: 'usr_csat_eng',
    createdAt: past6h,
  });

  // Class 1E Safety I&C Vendors
  const westinghouseVendor = {
    id: 'vnd_westinghouse_class1e',
    facilityId: r1Facility.id,
    nuclearRegion: r1Facility.nuclearRegion,
    vendorName: 'Westinghouse Electric Company — Class 1E Safety I&C Division',
    productLine: 'Common Q Digital Reactor Protection System (RPS) & Optical Data Diodes',
    suppliesClass1E: true,
    nrc10Cfr21Compliant: true,
    cfatCyberTested: true,
    signedFirmwareSbom: true,
    foreignControlCleared: true,
    status: 'APPROVED',
    createdBy: 'usr_csat_eng',
    approvedBy: 'usr_nuc_director',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  westinghouseVendor.certificate = signCertificate(state, 'NSVN1', {
    vendorId: westinghouseVendor.id,
    vendorName: westinghouseVendor.vendorName,
    facilityId: r1Facility.id,
  }).token;
  state.class1eVendors.push(westinghouseVendor);

  // External Portal Invite for US NRC Resident Inspector
  state.portalInvites.push({
    id: 'inv_nrc_resident_2026',
    inviteCode: 'NRC-RESIDENT-2026',
    pinHash: hashSecretPin('735419'),
    portalRole: 'NRC_RESIDENT_INSPECTOR',
    organization: 'US Nuclear Regulatory Commission — Region I Resident Inspector Office',
    facilityId: r1Facility.id,
    nuclearRegion: r1Facility.nuclearRegion,
    status: 'ACTIVE',
    expiresAt: future90d,
    createdBy: 'usr_nuc_director',
    createdAt: nowIso,
  });

  // Seeded 20-Year AES-256-GCM SGI Vault Document
  storeVaultDocument(
    state,
    {
      facilityId: r1Facility.id,
      nuclearRegion: r1Facility.nuclearRegion,
      artifactType: 'NRC_CSP_SGI_DOSSIER',
      title: 'Chesapeake Ridge 10 CFR 73.54 / 73.21 SGI DCSA Level 4 Hardware Data-Diode Wiring & PMMD Kiosk Proof',
      content: JSON.stringify({
        nrcDocket: r1Facility.nrcDocket,
        iaeaPrisId: r1Facility.iaeaPrisId,
        licenseNumber: r1Facility.licenseNumber,
        cspPlanRef: r1Facility.cspPlanRef,
        dcsaLevel4AirGapPct: 100.0,
        pmmdScanCompliancePct: 100.0,
        verifiedAt: nowIso,
      }),
      retentionMonths: 240,
    },
    { id: 'usr_nuc_director' }
  );

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'nucsecforge',
    summary: 'Initialized NucSecForge US NRC 10 CFR 73.54 / RG 5.71 & IAEA NSS-17 / IEC 62645 demo workspace',
    details: { facilities: 2, controls: state.controls.length },
  });

  return state;
}

module.exports = { createInitialState };
