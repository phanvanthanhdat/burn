'use strict';

const {
  sha256Hex,
  hashSecretPin,
  ensureSigningKeys,
  signCertificate,
  ensurePortalSecret,
  appendAudit,
} = require('./security');
const {
  evaluateTaraScenario,
  evaluateOtaIntegrity,
  createProgramBaselineControls,
} = require('./autosec-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date().toISOString();
  const future3y = new Date(Date.now() + 1095 * 86400 * 1000).toISOString();
  const future1y = new Date(Date.now() + 365 * 86400 * 1000).toISOString();
  const future14d = new Date(Date.now() + 14 * 86400 * 1000).toISOString();

  const state = {
    meta: {
      product: 'AutoSecForge',
      version: '1.0.0',
      standards: ['ISO/SAE 21434:2021', 'UNECE R155 (CSMS)', 'UNECE R156 (SUMS / RXSWIN)'],
      createdAt: now,
    },
    apiKeys: [
      {
        id: 'usr_admin',
        name: 'Elena Rostova (Chief CSMS Admin)',
        role: 'ADMIN',
        regionScope: 'ALL',
        keyHash: sha256Hex('autosec_adm_demo_001'),
        esigPinHash: hashSecretPin('9001'),
        active: true,
      },
      {
        id: 'usr_csms',
        name: 'Marcus Weber (CSMS Officer)',
        role: 'CSMS_OFFICER',
        regionScope: 'ALL',
        keyHash: sha256Hex('autosec_csms_demo_001'),
        esigPinHash: hashSecretPin('2141'),
        active: true,
      },
      {
        id: 'usr_vsec',
        name: 'Kenji Takahashi (Vehicle Security Lead)',
        role: 'VEHICLE_SECURITY_LEAD',
        regionScope: 'ALL',
        keyHash: sha256Hex('autosec_vsec_demo_001'),
        esigPinHash: hashSecretPin('2142'),
        active: true,
      },
      {
        id: 'usr_ota',
        name: 'Sofia Lindqvist (OTA Release Engineer — EU)',
        role: 'OTA_RELEASE_ENGINEER',
        regionScope: 'EU_UNECE',
        keyHash: sha256Hex('autosec_ota_demo_001'),
        esigPinHash: hashSecretPin('2143'),
        active: true,
      },
      {
        id: 'usr_homolog',
        name: 'David Chen (Homologation Manager — US)',
        role: 'APAC_EU_HOMOLOGATION_MGR',
        regionScope: 'US_NHTSA',
        keyHash: sha256Hex('autosec_hom_demo_001'),
        esigPinHash: hashSecretPin('2144'),
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Claire Dubois (TUV External Auditor)',
        role: 'AUDITOR',
        regionScope: 'ALL',
        keyHash: sha256Hex('autosec_aud_demo_001'),
        esigPinHash: null,
        active: true,
      },
    ],
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    governance: {
      globalFreeze: false,
      globalFreezeReason: null,
      regionFreezes: {},
    },
    lastRadarRunAt: null,
    radarHistory: [],
    programs: [],
    controls: [],
    taraThreats: [],
    otaPackages: [],
    supplierCias: [],
    psirtIncidents: [],
    pentests: [],
    waivers: [],
    portalInvites: [],
    portalInquiries: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);

  // Program 1: Fully compliant EU UNECE EV SDV Platform -> Gate PASS
  const prog1 = {
    id: 'prog_sdv_ev_01',
    name: 'VoltDrive SDV-X9 EV Platform (Central ADAS/Gateway ECU)',
    oemName: 'VoltDrive Mobility GmbH',
    ecuArchitecture: 'CENTRAL_ZONAL_SDV',
    region: 'EU_UNECE',
    uneceCategory: 'M1',
    referenceVin: '1HGCM82633A004352',
    rxswin: 'R156-00-SDVX9-2026-V03.04',
    eMark: 'E1*155R00/00*0412*01',
    fleetSize: 45000,
    perVehicleRemediationCents: 38000,
    csmsCertified: true,
    csmsCertToken: null,
    csmsCertExpiresAt: future3y,
    csmsCertifiedBy: 'usr_csms',
    csmsEsig: {
      printedName: 'Marcus Weber (CSMS Officer)',
      actorId: 'usr_csms',
      role: 'CSMS_OFFICER',
      signatureMeaning: 'CSMS_CERTIFICATE_APPROVED',
      signedAt: now,
    },
    createdBy: 'usr_ota',
    createdAt: now,
  };
  const csmsCert1 = signCertificate(state, 'ASCS1', {
    programId: prog1.id,
    name: prog1.name,
    eMark: prog1.eMark,
    rxswin: prog1.rxswin,
    region: prog1.region,
    technicalService: 'TUV-SUD-AUTO-CSMS',
    esig: prog1.csmsEsig,
    expiresAt: future3y,
  });
  prog1.csmsCertToken = csmsCert1.token;
  prog1.csmsCertKid = csmsCert1.kid;

  // Program 2: Blocked US/Global L3 ADAS Controller -> Gate BLOCKED
  const prog2 = {
    id: 'prog_adas_l3_02',
    name: 'AegisPilot L3 Highway ADAS Domain Controller',
    oemName: 'Aegis Autonomous Motors Inc.',
    ecuArchitecture: 'DUAL_SOC_ADAS_L3',
    region: 'US_NHTSA',
    uneceCategory: 'M1',
    referenceVin: '5YJSA1E22MF123456',
    rxswin: 'R157-00-AEGIS-2026-V01.02',
    eMark: 'E4*155R00/00*0881*00',
    fleetSize: 18500,
    perVehicleRemediationCents: 65000,
    csmsCertified: false,
    csmsCertToken: null,
    csmsCertExpiresAt: null,
    csmsCertifiedBy: null,
    createdBy: 'usr_homolog',
    createdAt: now,
  };

  state.programs.push(prog1, prog2);

  const p1Controls = createProgramBaselineControls(prog1.id, prog1.region, 'PASS').map((c) => ({
    ...c,
    evidenceRef: `EVD-${c.code}-VERIFIED`,
    updatedBy: 'usr_csms',
  }));
  const p2Controls = createProgramBaselineControls(prog2.id, prog2.region, 'PASS').map((c) => {
    if (c.code === 'CSMS-05' || c.code === 'CSMS-11' || c.code === 'CSMS-12') {
      return { ...c, status: 'FAIL', evidenceRef: null, updatedBy: 'usr_homolog' };
    }
    return { ...c, evidenceRef: `EVD-${c.code}-PRELIM`, updatedBy: 'usr_homolog' };
  });
  state.controls.push(...p1Controls, ...p2Controls);

  // Seeded TARA threats
  const tara1Eval = evaluateTaraScenario({
    impact: { safety: 'SEVERE', financial: 'MAJOR', operational: 'SEVERE', privacy: 'MODERATE' },
    attackVector: 'REMOTE_BACKEND_OTA',
    attackPotential: {
      elapsedTime: 'LE_1_WEEK',
      expertise: 'PROFICIENT',
      knowledge: 'RESTRICTED',
      windowOfOpportunity: 'EASY',
      equipment: 'STANDARD',
    },
    postMitigationPotential: {
      elapsedTime: 'GT_6_MONTHS',
      expertise: 'MULTIPLE_EXPERTS',
      knowledge: 'STRICTLY_CONFIDENTIAL',
      windowOfOpportunity: 'DIFFICULT',
      equipment: 'MULTIPLE_BESPOKE',
    },
    riskTreatment: 'REDUCE',
  });
  const tara1 = {
    id: 'tara_sdv_ota_01',
    programId: prog1.id,
    region: prog1.region,
    assetName: 'Central Gateway & OTA Bootloader',
    damageScenario: 'Unauthorized firmware flash disabling regenerative braking',
    threatScenario: 'Spoofed OTA manifest injection via compromised CDN',
    r155Category: '4.3.3',
    r155Mitigations: ['M10', 'M11', 'M13'],
    securityControl: 'HSM-backed Ed25519 Uptane verification + monotonic anti-rollback fuse',
    evaluation: tara1Eval,
    status: 'APPROVED',
    approvedBy: 'usr_vsec',
    approvedAt: now,
    createdBy: 'usr_ota',
    createdAt: now,
  };
  const tara1Cert = signCertificate(state, 'ASTA1', {
    taraId: tara1.id,
    programId: prog1.id,
    assetName: tara1.assetName,
    r155Category: tara1.r155Category,
    cal: tara1Eval.cal,
    residualRiskValue: tara1Eval.effectiveRiskValue,
  });
  tara1.approvalCertToken = tara1Cert.token;

  const tara2Eval = evaluateTaraScenario({
    impact: { safety: 'SEVERE', financial: 'SEVERE', operational: 'SEVERE', privacy: 'MODERATE' },
    attackVector: 'REMOTE_BACKEND_OTA',
    attackPotential: {
      elapsedTime: 'LE_1_DAY',
      expertise: 'PROFICIENT',
      knowledge: 'PUBLIC',
      windowOfOpportunity: 'UNLIMITED',
      equipment: 'STANDARD',
    },
    riskTreatment: 'REDUCE',
  });
  const tara2 = {
    id: 'tara_adas_can_02',
    programId: prog2.id,
    region: prog2.region,
    assetName: 'L3 Steering & Braking CAN-FD Bus',
    damageScenario: 'Unintended lateral steering torque at highway speed',
    threatScenario: 'Remote CAN-FD frame injection via unauthenticated TCU diagnostic bridge',
    r155Category: '4.3.2',
    r155Mitigations: [],
    securityControl: 'Pending AUTOSAR SecOC MAC rollout',
    evaluation: tara2Eval,
    status: 'PENDING_REVIEW',
    approvalCertToken: null,
    createdBy: 'usr_homolog',
    createdAt: now,
  };
  state.taraThreats.push(tara1, tara2);

  // Seeded OTA packages
  const ota1Input = {
    ecuTarget: 'CENTRAL_GATEWAY_ECU',
    rxswin: 'R156-00-SDVX9-2026-V03.04',
    previousRxswin: 'R156-00-SDVX9-2026-V03.03',
    previousSecurityVersion: 14,
    securityVersion: 15,
    imageSha256: sha256Hex('voltdrive-sdvx9-v0304-signed-firmware'),
    cryptographicSignaturePresent: true,
    minBatterySocPercent: 40,
    affectsTypeApproval: true,
    safetyRelevant: true,
    requiresStandstillSafeState: true,
    rollbackTested: true,
    userNotificationEnabled: true,
  };
  const ota1 = {
    id: 'ota_sdv_v0304',
    programId: prog1.id,
    region: prog1.region,
    ...ota1Input,
    integrityCheck: evaluateOtaIntegrity(ota1Input),
    status: 'APPROVED_RELEASED',
    approvedBy: 'usr_csms',
    approvedAt: now,
    createdBy: 'usr_ota',
    createdAt: now,
  };
  ota1.releaseCertToken = signCertificate(state, 'ASOT1', {
    otaId: ota1.id,
    programId: prog1.id,
    ecuTarget: ota1.ecuTarget,
    rxswin: ota1.rxswin,
    securityVersion: ota1.securityVersion,
    imageSha256: ota1.imageSha256,
  }).token;

  const ota2Input = {
    ecuTarget: 'ADAS_L3_DOMAIN',
    rxswin: 'R157-00-AEGIS-2026-V01.02',
    previousRxswin: 'R157-00-AEGIS-2026-V01.02',
    previousSecurityVersion: 4,
    securityVersion: 4,
    imageSha256: sha256Hex('aegispilot-l3-v0102-unsigned'),
    cryptographicSignaturePresent: false,
    minBatterySocPercent: 15,
    affectsTypeApproval: true,
    safetyRelevant: true,
    requiresStandstillSafeState: false,
    rollbackTested: false,
    userNotificationEnabled: false,
  };
  const ota2 = {
    id: 'ota_adas_failed_02',
    programId: prog2.id,
    region: prog2.region,
    ...ota2Input,
    integrityCheck: evaluateOtaIntegrity(ota2Input),
    status: 'FAILED_INTEGRITY',
    releaseCertToken: null,
    createdBy: 'usr_homolog',
    createdAt: now,
  };
  state.otaPackages.push(ota1, ota2);

  // Seeded Tier-1 Supplier CIA
  const cia1 = {
    id: 'cia_bosch_gw_01',
    programId: prog1.id,
    region: prog1.region,
    supplierName: 'EuroDrive Tier-1 Electronics AG',
    tier: 'TIER_1',
    ecuSupplied: 'Central Zonal Gateway & HSM Module',
    iso21434Certified: true,
    tisaxLabel: 'AL3',
    psirtSlaHours: 24,
    sbomDelivered: true,
    expiresAt: future1y,
    status: 'APPROVED',
    approvedBy: 'usr_csms',
    approvedAt: now,
    createdBy: 'usr_ota',
    createdAt: now,
  };
  cia1.certToken = signCertificate(state, 'ASCI1', {
    ciaId: cia1.id,
    programId: prog1.id,
    supplierName: cia1.supplierName,
    ecuSupplied: cia1.ecuSupplied,
    tisaxLabel: cia1.tisaxLabel,
    psirtSlaHours: cia1.psirtSlaHours,
  }).token;
  state.supplierCias.push(cia1);

  // Seeded Pentest for Program 1
  const pt1 = {
    id: 'pt_sdv_tuv_01',
    programId: prog1.id,
    region: prog1.region,
    labName: 'TUV-SUD Automotive Cyber Lab Munich',
    scope: 'CAN-FD, DoIP Automotive Ethernet, UWB Keyfob, OTA Uptane Client',
    targetCal: 'CAL4',
    fuzzingHours: 240,
    openCriticalFindings: 0,
    openHighFindings: 0,
    status: 'CERTIFIED',
    certifiedBy: 'usr_vsec',
    certifiedAt: now,
    createdBy: 'usr_ota',
    createdAt: now,
  };
  pt1.certToken = signCertificate(state, 'ASPN1', {
    pentestId: pt1.id,
    programId: prog1.id,
    labName: pt1.labName,
    targetCal: pt1.targetCal,
    fuzzingHours: pt1.fuzzingHours,
  }).token;
  state.pentests.push(pt1);

  // Seeded Open PSIRT Incident on Program 2
  const inc2 = {
    id: 'psirt_adas_cve_01',
    programId: prog2.id,
    region: prog2.region,
    cveId: 'CVE-2026-41209',
    ecuAffected: 'TCU_5G_TELEMATICS',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    activelyExploited: true,
    summary: 'Unauthenticated UDS diagnostic bridge allows remote CAN-FD injection into steering ECU',
    detectedAt: now,
    taaNotifyDeadlineAt: new Date(Date.now() + 72 * 3600 * 1000).toISOString(),
    taaNotifiedAt: null,
    remediationOtaId: null,
    fleetPatchedPercent: 0,
    status: 'OPEN',
    closureCertToken: null,
    createdBy: 'usr_homolog',
    createdAt: now,
  };
  state.psirtIncidents.push(inc2);

  // Seeded External Portal Invite (Scoped ONLY to prog_sdv_ev_01)
  state.portalInvites.push({
    id: 'inv_tuv_001',
    partnerName: 'TUV SUD Type-Approval Technical Service',
    partnerRole: 'TYPE_APPROVAL_TECH_SERVICE',
    programIds: [prog1.id],
    pinHash: hashSecretPin('214349'),
    status: 'ACTIVE',
    expiresAt: future14d,
    createdBy: 'usr_csms',
    createdAt: now,
  });

  // Seeded 15-Year AES-256-GCM Evidence Vault Document
  storeVaultDocument(
    state,
    {
      programId: prog1.id,
      region: prog1.region,
      artifactType: 'UNECE_R155_CSMS_TECHNICAL_FILE',
      title: 'VoltDrive SDV-X9 UNECE R155 CSMS & ISO 21434 Type-Approval Package',
      content: JSON.stringify({
        eMark: prog1.eMark,
        rxswin: prog1.rxswin,
        technicalService: 'TUV-SUD-AUTO-CSMS',
        iso21434AuditPass: true,
      }),
      retentionMonths: 180,
    },
    { id: 'usr_csms' }
  );

  appendAudit(state, {
    action: 'FACTORY_SEED_INITIALIZED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    regionScope: 'ALL',
    resourceType: 'system',
    resourceId: 'autosecforge',
    summary: 'Initialized AutoSecForge ISO/SAE 21434 & UNECE R155/R156 demo environment',
  });

  return state;
}

module.exports = { createInitialState };
