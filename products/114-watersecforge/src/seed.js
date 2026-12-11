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
  classifyWaterUtilityScope,
  buildDefaultWaterControls,
} = require('./watersec-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date();
  const nowIso = now.toISOString();
  const future90d = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString();
  const past30h = new Date(Date.now() - 30 * 3600 * 1000).toISOString();
  const past45d = new Date(Date.now() - 45 * 24 * 3600 * 1000).toISOString();

  const state = {
    meta: {
      product: 'WaterSecForge',
      version: '1.0.0',
      standards: [
        'US EPA AWIA Section 2013 (42 U.S.C. §300i-2)',
        'Safe Drinking Water Act (SDWA) Sanitary Survey',
        'Clean Water Act NPDES 40 CFR Part 122',
        'CISA / EPA / WaterISAC 24h Reporting',
        'EU NIS2 & CER Directive Essential Water Entities',
      ],
      createdAt: nowIso,
    },
    apiKeys: [
      {
        id: 'usr_utility_ciso',
        name: 'Claire Morales (Chief Water Utility Security Officer)',
        role: 'UTILITY_CISO',
        regionScope: 'ALL',
        keyHash: sha256Hex('wsf_ciso_demo_key_2026'),
        esigPinHash: hashSecretPin('201301'),
        active: true,
      },
      {
        id: 'usr_admin',
        name: 'District System Administrator',
        role: 'ADMIN',
        regionScope: 'ALL',
        keyHash: sha256Hex('wsf_admin_demo_key_2026'),
        esigPinHash: hashSecretPin('141402'),
        active: true,
      },
      {
        id: 'usr_scada_director',
        name: 'Arthur Chen (Director of Water SCADA & Treatment Operations)',
        role: 'WATER_SCADA_DIRECTOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('wsf_director_demo_key_2026'),
        esigPinHash: hashSecretPin('300203'),
        active: true,
      },
      {
        id: 'usr_ot_eng',
        name: 'Hannah Reyes (Treatment Plant PLC / Telemetry Engineer)',
        role: 'WATER_OT_ENGINEER',
        regionScope: 'ALL',
        keyHash: sha256Hex('wsf_ot_eng_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_epa_region4',
        name: 'EPA Region 4 Southeast Primacy Liaison',
        role: 'PRIMACY_REGION_LIAISON',
        regionScope: 'EPA_REGION_4_SOUTHEAST',
        keyHash: sha256Hex('wsf_epa_r4_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Independent State Primacy / Sanitary Survey Auditor',
        role: 'AUDITOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('wsf_auditor_demo_key_2026'),
        esigPinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    utilities: [],
    controls: [],
    otAssets: [],
    surveys: [],
    otAccessItems: [],
    incidents: [],
    scadaIntegrators: [],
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

  // Utility 1: Tampa Bay Regional Surface Water Plant — FULLY COMPLIANT (PASS) — EPA_REGION_4_SOUTHEAST
  const tampaScope = classifyWaterUtilityScope({
    utilityDomain: 'SURFACE_WATER_TREATMENT_PLANT',
    populationServed: 425000,
    hasChemicalDosing: true,
    epaRegion: 'EPA_REGION_4_SOUTHEAST',
    leadRegulator: 'US_EPA_OW',
    dailyBwaCostUsd: 215000,
    dailyFlowMgd: 88.5,
  });

  const tampaUtility = {
    id: 'util_tampa_wtp_01',
    name: 'Tampa Bay Regional Surface Water Treatment Plant',
    operatorName: 'Gulf Coast Municipal Water Authority',
    pwsid: 'FL6521315',
    npdesPermitId: 'FL0020940',
    ...tampaScope,
    rraCertRef: 'EPA-AWIA-2025-FL6521315-RRA2',
    createdBy: 'usr_utility_ciso',
    createdAt: nowIso,
  };

  // Utility 2: Pacific Valley Municipal Water & POTW — BLOCKED (Expired RRA + Missing Chem Interlock + 24h CISA Overdue + KEV Patch SLA) — EPA_REGION_9_PACIFIC
  const pacificScope = classifyWaterUtilityScope({
    utilityDomain: 'WASTEWATER_TREATMENT_POTW',
    populationServed: 185000,
    hasChemicalDosing: true,
    epaRegion: 'EPA_REGION_9_PACIFIC',
    leadRegulator: 'STATE_PRIMACY_DEP',
    dailyBwaCostUsd: 175000,
    dailyFlowMgd: 54.0,
  });

  const pacificUtility = {
    id: 'util_pacific_potw_02',
    name: 'Pacific Valley Regional Water Reclamation & Lift-Station District',
    operatorName: 'Pacific Valley Sanitation & Water District',
    pwsid: 'CA1910067',
    npdesPermitId: 'CA0109991',
    ...pacificScope,
    rraCertRef: 'EPA-AWIA-2020-CA1910067-EXPIRED',
    createdBy: 'usr_ot_eng',
    createdAt: nowIso,
  };

  state.utilities.push(tampaUtility, pacificUtility);

  // Controls
  const tampaControls = buildDefaultWaterControls(tampaUtility.id, tampaUtility.epaRegion, 'VERIFIED');
  const pacificControls = buildDefaultWaterControls(pacificUtility.id, pacificUtility.epaRegion, 'VERIFIED');
  for (const ctrl of pacificControls) {
    if (ctrl.code === 'EPA-SSV-2' || ctrl.code === 'EPA-DOS-1') {
      ctrl.status = 'IN_PROGRESS';
      ctrl.evidenceSummary = 'Pending removal of cellular modem direct HMI exposure and NaOH max-feed hardwired relay';
    }
  }
  state.controls.push(...tampaControls, ...pacificControls);

  // Water OT & Chemical-Dosing PLC Assets
  const tampaAsset = {
    id: 'ot_tampa_chlorine_plc',
    utilityId: tampaUtility.id,
    epaRegion: tampaUtility.epaRegion,
    name: 'Clearwell Chlorine & Sodium Hydroxide Dosing PLC #1',
    assetType: 'CHEMICAL_DOSING_PLC',
    vendorName: 'Rockwell Automation Water Systems',
    purdueLevel: 1,
    controlsChemicalDosing: true,
    noDirectInternetExposure: true,
    defaultCredentialsEliminated: true,
    itOtSegmentedDmz: true,
    phishingResistantMfa: true,
    hardwareDosingInterlockVerified: true,
    passiveOtMonitoringActive: true,
    firmwareSha256: sha256Hex('rockwell-controllogix-tampa-cl2-naoh-golden-2026'),
    approvalStatus: 'APPROVED',
    createdBy: 'usr_ot_eng',
    approvedBy: 'usr_utility_ciso',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  tampaAsset.certificate = signCertificate(state, 'WSOT1', {
    assetId: tampaAsset.id,
    utilityId: tampaUtility.id,
    pwsid: tampaUtility.pwsid,
    approvedBy: 'usr_utility_ciso',
  }).token;

  const pacificAsset = {
    id: 'ot_pacific_naoh_hmi',
    utilityId: pacificUtility.id,
    epaRegion: pacificUtility.epaRegion,
    name: 'Headworks Chlorine Contact & Booster Station Unitronics HMI',
    assetType: 'CHEMICAL_DOSING_PLC',
    vendorName: 'Legacy Cellular SCADA Integrator',
    purdueLevel: 1,
    controlsChemicalDosing: true,
    noDirectInternetExposure: false,
    defaultCredentialsEliminated: false,
    itOtSegmentedDmz: false,
    phishingResistantMfa: false,
    hardwareDosingInterlockVerified: false,
    passiveOtMonitoringActive: false,
    firmwareSha256: sha256Hex('pacific-legacy-unitronics-hmi-v2'),
    approvalStatus: 'PENDING_CISO',
    createdBy: 'usr_ot_eng',
    createdAt: nowIso,
  };
  state.otAssets.push(tampaAsset, pacificAsset);

  // AWIA 5-Year RRA/ERP & EPA 8-Category Sanitary Surveys
  const tampaSurvey = {
    id: 'srv_tampa_awia_2026',
    utilityId: tampaUtility.id,
    epaRegion: tampaUtility.epaRegion,
    stage: 'EPA_SANITARY_SURVEY_8CAT',
    title: 'Tampa Bay WTP 2026 EPA 8-Category Sanitary Survey & AWIA Cycle-2 RRA/ERP',
    rraAgeDays: 410,
    erpCertifiedWithin6Months: true,
    significantDeficienciesCount: 0,
    minorFindingsCount: 1,
    manualChemicalAndValveOpVerified: true,
    manualSwitchoverMinutes: 14,
    offlineGoldenPlcBackupVerified: true,
    goldenPlcBackupSha256: sha256Hex('tampa-bay-airgapped-plc-golden-2026'),
    status: 'APPROVED',
    createdBy: 'usr_ot_eng',
    approvedBy: 'usr_utility_ciso',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  tampaSurvey.certificate = signCertificate(state, 'WSSV1', {
    surveyId: tampaSurvey.id,
    utilityId: tampaUtility.id,
    stage: tampaSurvey.stage,
    rraAgeDays: tampaSurvey.rraAgeDays,
  }).token;

  const pacificSurvey = {
    id: 'srv_pacific_overdue_rra',
    utilityId: pacificUtility.id,
    epaRegion: pacificUtility.epaRegion,
    stage: 'AWIA_RRA_5YR_CERT',
    title: 'Pacific Valley 5-Year AWIA RRA Recertification (OVERDUE)',
    rraAgeDays: 1940,
    erpCertifiedWithin6Months: false,
    significantDeficienciesCount: 2,
    minorFindingsCount: 5,
    manualChemicalAndValveOpVerified: false,
    manualSwitchoverMinutes: 55,
    offlineGoldenPlcBackupVerified: false,
    goldenPlcBackupSha256: sha256Hex('pacific-draft-backup'),
    status: 'PENDING_APPROVAL',
    createdBy: 'usr_ot_eng',
    createdAt: nowIso,
  };
  state.surveys.push(tampaSurvey, pacificSurvey);

  // Integrator Remote Sessions & CISA KEV Water OT Patch SLAs
  state.otAccessItems.push(
    {
      id: 'ot_tampa_session_01',
      utilityId: tampaUtility.id,
      epaRegion: tampaUtility.epaRegion,
      kind: 'INTEGRATOR_REMOTE_SESSION',
      title: 'Rockwell Turbidity Analyzer & Filter Backwash Calibration',
      vendorName: 'Rockwell Automation Water Systems',
      chiefOperatorAuthorized: true,
      mfaAndJumpHostRecorded: true,
      noSharedTeamviewerOrDirectPlc: true,
      expiresAt: future90d,
      status: 'APPROVED',
      createdBy: 'usr_ot_eng',
      approvedBy: 'usr_utility_ciso',
      createdAt: nowIso,
    },
    {
      id: 'ot_pacific_kev_patch_01',
      utilityId: pacificUtility.id,
      epaRegion: pacificUtility.epaRegion,
      kind: 'WATER_OT_PATCH',
      title: 'CISA KEV Critical Unitronics Vision PLC Default Password & RCE Firmware Patch',
      cveId: 'CVE-2023-6448',
      severity: 'CRITICAL',
      discoveredAt: past45d,
      compensatingControls: '',
      status: 'OPEN',
      createdBy: 'usr_ot_eng',
      createdAt: nowIso,
    }
  );

  // Incidents (Pacific Valley has an overdue 24h CISA/WaterISAC/EPA incident!)
  state.incidents.push({
    id: 'inc_pacific_dosing_01',
    utilityId: pacificUtility.id,
    epaRegion: pacificUtility.epaRegion,
    category: 'CHEM_DOSING_SETPOINT_TAMPER',
    severity: 'CRITICAL',
    status: 'OPEN',
    detectedAt: past30h,
    cisaWaterIsacNotifiedAt: null,
    epaPrimacyNotifiedAt: null,
    manualFallbackSafeWaterVerified: false,
    summary: 'Unauthorized remote cursor attempted to alter Sodium Hydroxide dosing setpoint from 100 ppm to 11,100 ppm on HMI #2',
    createdBy: 'usr_ot_eng',
    createdAt: past30h,
  });

  // Water SCADA Integrators
  const rockwellIntegrator = {
    id: 'int_rockwell_tampa',
    utilityId: tampaUtility.id,
    epaRegion: tampaUtility.epaRegion,
    vendorName: 'Rockwell Automation Water Systems',
    productLine: 'PlantPAx Water SCADA & ControlLogix Safety PLCs',
    awwaG430Compliant: true,
    signedFirmwarePolicy: true,
    waterIsac24hSla: true,
    status: 'APPROVED',
    createdBy: 'usr_ot_eng',
    approvedBy: 'usr_utility_ciso',
    approvedAt: nowIso,
    createdAt: nowIso,
  };
  rockwellIntegrator.certificate = signCertificate(state, 'WSVN1', {
    integratorId: rockwellIntegrator.id,
    vendorName: rockwellIntegrator.vendorName,
    utilityId: tampaUtility.id,
  }).token;
  state.scadaIntegrators.push(rockwellIntegrator);

  // External Portal Invite for State Primacy Agency / EPA Sanitary Surveyor
  state.portalInvites.push({
    id: 'inv_epa_tampa_2026',
    inviteCode: 'EPA-FL-2026',
    pinHash: hashSecretPin('652131'),
    portalRole: 'STATE_PRIMACY_INSPECTOR',
    organization: 'Florida DEP — Drinking Water Sanitary Survey Division (EPA Region 4)',
    utilityId: tampaUtility.id,
    epaRegion: tampaUtility.epaRegion,
    status: 'ACTIVE',
    expiresAt: future90d,
    createdBy: 'usr_utility_ciso',
    createdAt: nowIso,
  });

  // Seeded Vault Document (10-Year AES-256-GCM AWIA RRA/ERP & Sanitary Survey Evidence)
  storeVaultDocument(
    state,
    {
      utilityId: tampaUtility.id,
      epaRegion: tampaUtility.epaRegion,
      artifactType: 'AWIA_RRA_ERP_CERTIFICATION',
      title: 'Tampa Bay WTP AWIA §2013 Cycle-2 RRA & Hardwired NaOH Interlock Schematic (CVI)',
      content: JSON.stringify({
        pwsid: tampaUtility.pwsid,
        rraRef: tampaUtility.rraCertRef,
        hardwiredInterlock: 'Physical 4-20mA current limiter + high-pH trip relay isolated from SCADA',
        verifiedAt: nowIso,
      }),
      retentionMonths: 120,
    },
    { id: 'usr_utility_ciso' }
  );

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'watersecforge',
    summary: 'Initialized WaterSecForge US EPA AWIA §2013 / SDWA & EU NIS2 Water SCADA demo workspace',
    details: { utilities: 2, controls: state.controls.length },
  });

  return state;
}

module.exports = { createInitialState };
