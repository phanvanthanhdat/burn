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
  classifyChemFacilityScope,
  buildDefaultChemControls,
} = require('./chemsec-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date();
  const nowIso = now.toISOString();
  const future90d = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString();
  const past30h = new Date(Date.now() - 30 * 3600 * 1000).toISOString();
  const past45d = new Date(Date.now() - 45 * 24 * 3600 * 1000).toISOString();

  const state = {
    meta: {
      product: 'ChemSecForge',
      version: '1.0.0',
      standards: [
        'DHS CISA CFATS (6 CFR Part 27 RBPS 8 & RBPS 12)',
        'US EPA Risk Management Plan (RMP 40 CFR Part 68)',
        'OSHA Process Safety Management (PSM 29 CFR 1910.119)',
        'IEC 61511 Safety Instrumented Systems (SIS) & IEC 62443',
        'EU Seveso III Directive (2012/18/EU) & UK COMAH',
      ],
      createdAt: nowIso,
    },
    apiKeys: [
      {
        id: 'usr_plant_ciso',
        name: 'Elena Vance (Chief Chemical Plant OT Security Officer)',
        role: 'PLANT_CISO',
        regionScope: 'ALL',
        keyHash: sha256Hex('csf_ciso_demo_key_2026'),
        esigPinHash: hashSecretPin('615111'),
        active: true,
      },
      {
        id: 'usr_admin',
        name: 'Chemical Complex System Administrator',
        role: 'ADMIN',
        regionScope: 'ALL',
        keyHash: sha256Hex('csf_admin_demo_key_2026'),
        esigPinHash: hashSecretPin('680002'),
        active: true,
      },
      {
        id: 'usr_psm_director',
        name: 'Marcus Sterling (Process Safety & IEC 61511 SIS Director)',
        role: 'PROCESS_SAFETY_DIRECTOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('csf_psm_dir_demo_key_2026'),
        esigPinHash: hashSecretPin('272303'),
        active: true,
      },
      {
        id: 'usr_sis_eng',
        name: 'Priya Nair (Lead Safety Instrumented Systems / DCS Engineer)',
        role: 'SIS_OT_ENGINEER',
        regionScope: 'ALL',
        keyHash: sha256Hex('csf_sis_eng_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_gulf_liaison',
        name: 'US Gulf Coast CFATS / EPA RMP Regional Liaison',
        role: 'REGIONAL_COMPLIANCE_LIAISON',
        regionScope: 'US_DHS_CFATS_GULF_COAST',
        keyHash: sha256Hex('csf_gulf_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Independent DHS CFATS / EPA RMP Third-Party Auditor',
        role: 'AUDITOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('csf_auditor_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    facilities: [],
    controls: [],
    sisAssets: [],
    phaReviews: [],
    mocPatchItems: [],
    incidents: [],
    sisVendors: [],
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

  // Facility 1: Baytown Ethylene Cracker & Ammonia Complex — FULLY COMPLIANT (PASS) — US_DHS_CFATS_GULF_COAST
  const baytownScope = classifyChemFacilityScope({
    facilityDomain: 'PETROCHEMICAL_CRACKER_REFINERY',
    primaryCoiCas: '7664-41-7',
    primaryCoiName: 'Anhydrous Ammonia',
    coiQuantityLbs: 450000,
    thresholdQuantityLbs: 10000,
    rmpProgramLevel: 'PROGRAM_3',
    sisSilLevel: 'SIL_3',
    chemRegion: 'US_DHS_CFATS_GULF_COAST',
    leadRegulator: 'DHS_CISA_CFATS',
    dailyShutdownLossUsd: 520000,
    annualCapacityKta: 850.0,
  });

  const baytownFacility = {
    id: 'fac_baytown_ethylene_01',
    name: 'Baytown Ethylene Cracker & Ammonia Synthesis Complex',
    operatorName: 'Gulf Petrochemical & Synthesis Corp.',
    epaRmpId: '100000482915',
    epaRmpFormatted: '1000-0048-2915',
    ...baytownScope,
    sspApprovalRef: 'DHS-CFATS-SSP-2025-TX-4829',
    createdBy: 'usr_plant_ciso',
    createdAt: nowIso,
  };

  // Facility 2: Midwest Chlor-Alkali & Phosgene Plant — BLOCKED (Key-Switch in PROGRAM mode + Shared BPCS/SIS + Expired 5-Yr PHA + Overdue 15m NRC / 24h CISA + KEV Patch) — US_DHS_CFATS_MIDWEST
  const midwestScope = classifyChemFacilityScope({
    facilityDomain: 'CHLOR_ALKALI_CHEMICAL_PLANT',
    primaryCoiCas: '7782-50-5',
    primaryCoiName: 'Chlorine',
    coiQuantityLbs: 185000,
    thresholdQuantityLbs: 2500,
    rmpProgramLevel: 'PROGRAM_3',
    sisSilLevel: 'SIL_3',
    chemRegion: 'US_DHS_CFATS_MIDWEST',
    leadRegulator: 'US_EPA_RMP_OEM',
    dailyShutdownLossUsd: 410000,
    annualCapacityKta: 310.0,
  });

  const midwestFacility = {
    id: 'fac_midwest_chloralkali_02',
    name: 'Midwest Chlor-Alkali & Phosgene Liquefaction Facility',
    operatorName: 'Heartland Industrial Chemicals LLC',
    epaRmpId: '100000739204',
    epaRmpFormatted: '1000-0073-9204',
    ...midwestScope,
    sspApprovalRef: 'DHS-CFATS-SSP-2020-OH-EXPIRED',
    createdBy: 'usr_sis_eng',
    createdAt: nowIso,
  };

  state.facilities.push(baytownFacility, midwestFacility);

  // Controls
  const baytownControls = buildDefaultChemControls(baytownFacility.id, baytownFacility.chemRegion, 'VERIFIED');
  const midwestControls = buildDefaultChemControls(midwestFacility.id, midwestFacility.chemRegion, 'VERIFIED');
  for (const ctrl of midwestControls) {
    if (ctrl.code === 'CHEM-SIS-1' || ctrl.code === 'CHEM-SIS-2') {
      ctrl.status = 'IN_PROGRESS';
      ctrl.evidenceSummary = 'Pending BPCS/SIS engineering workstation separation and physical Triconex key-switch RUN-mode lock';
    }
  }
  state.controls.push(...baytownControls, ...midwestControls);

  // IEC 61511 Safety PLCs & BPCS/DCS Assets
  const baytownSis = {
    id: 'sis_baytown_triconex_01',
    facilityId: baytownFacility.id,
    chemRegion: baytownFacility.chemRegion,
    name: 'Ethylene Cracker Furnace Emergency Shutdown (ESD) Triconex SIL-3 PLC',
    assetType: 'IEC61511_SAFETY_PLC',
    vendorName: 'Schneider Electric Triconex',
    silLevel: 'SIL_3',
    purdueLevel: 1,
    isSafetyInstrumentedSystem: true,
    bpcsSisAirGapped: true,
    safetyPlcKeySwitchRunLocked: true,
    noDirectInternetExposure: true,
    unidirectionalDiodeOrDmz: true,
    phishingResistantMfa: true,
    passiveOtDpiActive: true,
    firmwareSha256: sha256Hex('triconex-tricon-cx-baytown-sil3-golden-2026'),
    approvalStatus: 'APPROVED',
    createdBy: 'usr_sis_eng',
    approvedBy: 'usr_plant_ciso',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  baytownSis.certificate = signCertificate(state, 'CSIS1', {
    assetId: baytownSis.id,
    facilityId: baytownFacility.id,
    epaRmpId: baytownFacility.epaRmpId,
    approvedBy: 'usr_plant_ciso',
  }).token;

  const midwestSis = {
    id: 'sis_midwest_cl2_plc_02',
    facilityId: midwestFacility.id,
    chemRegion: midwestFacility.chemRegion,
    name: 'Chlorine Liquefaction Compressor & Scrubbing Tower Safety PLC #2',
    assetType: 'IEC61511_SAFETY_PLC',
    vendorName: 'Legacy Dual-Homed SIS Integrator',
    silLevel: 'SIL_3',
    purdueLevel: 1,
    isSafetyInstrumentedSystem: true,
    bpcsSisAirGapped: false,
    safetyPlcKeySwitchRunLocked: false,
    noDirectInternetExposure: false,
    unidirectionalDiodeOrDmz: false,
    phishingResistantMfa: false,
    passiveOtDpiActive: false,
    firmwareSha256: sha256Hex('midwest-legacy-sis-program-mode-v1'),
    approvalStatus: 'PENDING_CISO',
    createdBy: 'usr_sis_eng',
    createdAt: nowIso,
  };
  state.sisAssets.push(baytownSis, midwestSis);

  // 5-Year EPA RMP Cyber-PHA, CFATS SSP & Hardwired ESD Drills
  const baytownPha = {
    id: 'pha_baytown_rmp_2026',
    facilityId: baytownFacility.id,
    chemRegion: baytownFacility.chemRegion,
    stage: 'EPA_RMP_5YR_REVAL',
    title: 'Baytown Complex 2026 5-Year EPA RMP Cyber-PHA, CFATS RBPS-8 & Hardwired ESD Drill',
    rmpPhaAgeDays: 365,
    cfatsRbps12VettingCurrent: true,
    unresolvedHighRiskLopaFindings: 0,
    minorObservationsCount: 1,
    hardwiredEsdDrillVerified: true,
    esdSafeStateSeconds: 22,
    offlineGoldenSisBackupVerified: true,
    goldenSisBackupSha256: sha256Hex('baytown-airgapped-triconex-golden-2026'),
    status: 'APPROVED',
    createdBy: 'usr_sis_eng',
    approvedBy: 'usr_plant_ciso',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  baytownPha.certificate = signCertificate(state, 'CSPH1', {
    reviewId: baytownPha.id,
    facilityId: baytownFacility.id,
    stage: baytownPha.stage,
    rmpPhaAgeDays: baytownPha.rmpPhaAgeDays,
  }).token;

  const midwestPha = {
    id: 'pha_midwest_expired_rmp',
    facilityId: midwestFacility.id,
    chemRegion: midwestFacility.chemRegion,
    stage: 'EPA_RMP_5YR_REVAL',
    title: 'Midwest Chlor-Alkali 5-Year EPA RMP Cyber-PHA Revalidation (OVERDUE)',
    rmpPhaAgeDays: 1920,
    cfatsRbps12VettingCurrent: false,
    unresolvedHighRiskLopaFindings: 2,
    minorObservationsCount: 4,
    hardwiredEsdDrillVerified: false,
    esdSafeStateSeconds: 95,
    offlineGoldenSisBackupVerified: false,
    goldenSisBackupSha256: sha256Hex('midwest-draft-sis-backup'),
    status: 'PENDING_APPROVAL',
    createdBy: 'usr_sis_eng',
    createdAt: nowIso,
  };
  state.phaReviews.push(baytownPha, midwestPha);

  // SIS MOC Maintenance Windows & CISA KEV OT Patch SLAs
  state.mocPatchItems.push(
    {
      id: 'moc_baytown_turnaround_01',
      facilityId: baytownFacility.id,
      chemRegion: baytownFacility.chemRegion,
      kind: 'SIS_MOC_MAINTENANCE_WINDOW',
      title: 'Planned Turnaround Triconex Proof-Test Calibration (MOC-2026-041)',
      vendorName: 'Schneider Electric Triconex',
      processSafetyManagerAuthorized: true,
      mocTicketApproved: true,
      mfaAndJumpHostRecorded: true,
      noRemoteSisBypassAllowed: true,
      expiresAt: future90d,
      status: 'APPROVED',
      createdBy: 'usr_sis_eng',
      approvedBy: 'usr_plant_ciso',
      createdAt: nowIso,
    },
    {
      id: 'moc_midwest_kev_patch_01',
      facilityId: midwestFacility.id,
      chemRegion: midwestFacility.chemRegion,
      kind: 'CHEM_OT_PATCH',
      title: 'CISA KEV Critical Chemical DCS Engineering Workstation & OPC UA RCE Patch',
      cveId: 'CVE-2024-21762',
      severity: 'CRITICAL',
      discoveredAt: past45d,
      compensatingControls: '',
      status: 'OPEN',
      createdBy: 'usr_sis_eng',
      createdAt: nowIso,
    }
  );

  // Incidents (Midwest has an active overdue 15m NRC + 24h CISA incident!)
  state.incidents.push({
    id: 'inc_midwest_triton_01',
    facilityId: midwestFacility.id,
    chemRegion: midwestFacility.chemRegion,
    category: 'SIS_SAFETY_PLC_INTRUSION',
    severity: 'CRITICAL',
    status: 'OPEN',
    involvesToxicReleaseOrEsdTrip: true,
    detectedAt: past30h,
    nrcEpaNotifiedAt: null,
    cisaCfatsNotifiedAt: null,
    hardwiredEsdSafeStateVerified: false,
    summary: 'Unauthorized TriStation protocol write attempt detected against Chlorine Compressor Safety PLC while key-switch was in PROGRAM mode, triggering spurious ESD trip',
    createdBy: 'usr_sis_eng',
    createdAt: past30h,
  });

  // SIS / DCS Integrators & Vendors
  const triconexVendor = {
    id: 'vnd_triconex_baytown',
    facilityId: baytownFacility.id,
    chemRegion: baytownFacility.chemRegion,
    vendorName: 'Schneider Electric Triconex Safety Systems',
    productLine: 'Tricon CX SIL-3 Safety PLC & TriStation 1131',
    iec61511Certified: true,
    rbps12PersonnelVetted: true,
    signedFirmwarePolicy: true,
    cisa24hAdvisorySla: true,
    status: 'APPROVED',
    createdBy: 'usr_sis_eng',
    approvedBy: 'usr_plant_ciso',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  triconexVendor.certificate = signCertificate(state, 'CSVN1', {
    vendorId: triconexVendor.id,
    vendorName: triconexVendor.vendorName,
    facilityId: baytownFacility.id,
  }).token;
  state.sisVendors.push(triconexVendor);

  // External Portal Invite for DHS CISA CFATS Chemical Security Inspector
  state.portalInvites.push({
    id: 'inv_dhs_baytown_2026',
    inviteCode: 'DHS-GC-2026',
    pinHash: hashSecretPin('615119'),
    portalRole: 'DHS_CFATS_INSPECTOR',
    organization: 'DHS CISA — Chemical Security Assessment Division (Gulf Coast)',
    facilityId: baytownFacility.id,
    chemRegion: baytownFacility.chemRegion,
    status: 'ACTIVE',
    expiresAt: future90d,
    createdBy: 'usr_plant_ciso',
    createdAt: nowIso,
  });

  // Seeded 10-Year AES-256-GCM CVI Evidence Vault Document
  storeVaultDocument(
    state,
    {
      facilityId: baytownFacility.id,
      chemRegion: baytownFacility.chemRegion,
      artifactType: 'CFATS_SSP_CVI_DOSSIER',
      title: 'Baytown Complex CFATS RBPS-8 SSP & Triconex SIL-3 Physical Key-Switch Audit (CVI)',
      content: JSON.stringify({
        epaRmpId: baytownFacility.epaRmpFormatted,
        primaryCoiCas: baytownFacility.primaryCoiCas,
        sspRef: baytownFacility.sspApprovalRef,
        sisAirGap: 'Physical Owl/Waterfall unidirectional data diode + Triconex key-switch locked in RUN',
        verifiedAt: nowIso,
      }),
      retentionMonths: 120,
    },
    { id: 'usr_plant_ciso' }
  );

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'chemsecforge',
    summary: 'Initialized ChemSecForge DHS CISA CFATS / EPA RMP & IEC 61511 SIS demo workspace',
    details: { facilities: 2, controls: state.controls.length },
  });

  return state;
}

module.exports = { createInitialState };
