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
  createProgramBaselineControls,
  evaluateSraThreat,
  evaluateFlsRelease,
  evaluateEccairsSla,
  computeCrc32Hex,
} = require('./avsec-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const now = new Date();
  const nowIso = now.toISOString();
  const eightyHoursAgoIso = new Date(now.getTime() - 80 * 3600 * 1000).toISOString();
  const tenHoursAgoIso = new Date(now.getTime() - 10 * 3600 * 1000).toISOString();
  const expires24m = new Date(now.getTime() + 720 * 24 * 3600 * 1000).toISOString();

  const state = {
    version: '1.0.0',
    product: 'AvSecForge',
    createdAt: nowIso,
    signingKeys: [],
    portalSecret: null,
    revokedJtis: [],
    governance: {
      globalFreeze: false,
      globalFreezeReason: null,
      authorityFreezes: {},
    },
    lastRadarRunAt: null,
    radarHistory: [],
    apiKeys: [
      {
        id: 'usr_admin',
        name: 'Elena Vance (Accountable Manager)',
        role: 'ADMIN',
        authorityScope: 'ALL',
        keyHash: sha256Hex('avsec_admin_demo_key_109'),
        esigPinHash: hashSecretPin('884219'),
        active: true,
      },
      {
        id: 'usr_isrm',
        name: 'Marcus Lindholm (Part-IS ISRM Manager)',
        role: 'ISRM_MANAGER',
        authorityScope: 'ALL',
        keyHash: sha256Hex('avsec_isrm_demo_key_109'),
        esigPinHash: hashSecretPin('731904'),
        active: true,
      },
      {
        id: 'usr_der',
        name: 'Dr. Claire Moreau (EASA CVE / FAA DER)',
        role: 'CVE_DER_LEAD',
        authorityScope: 'ALL',
        keyHash: sha256Hex('avsec_der_demo_key_109'),
        esigPinHash: hashSecretPin('619482'),
        active: true,
      },
      {
        id: 'usr_fls',
        name: 'Henrik Bauer (FLS Software Release Eng)',
        role: 'FLS_RELEASE_ENGINEER',
        authorityScope: 'ALL',
        keyHash: sha256Hex('avsec_fls_demo_key_109'),
        esigPinHash: hashSecretPin('520173'),
        active: true,
      },
      {
        id: 'usr_eu_camo',
        name: 'Sophie Laurent (EASA EU CAMO Lead)',
        role: 'REGIONAL_CAMO_LEAD',
        authorityScope: 'EASA_EU',
        keyHash: sha256Hex('avsec_eu_camo_demo_key_109'),
        esigPinHash: hashSecretPin('418269'),
        active: true,
      },
      {
        id: 'usr_auditor',
        name: 'Liam OConnor (Competent Authority Auditor)',
        role: 'AUDITOR',
        authorityScope: 'ALL',
        keyHash: sha256Hex('avsec_auditor_demo_key_109'),
        esigPinHash: hashSecretPin('309154'),
        active: true,
      },
    ],
    programs: [],
    controls: [],
    sraThreats: [],
    flsPackages: [],
    suppliers: [],
    occurrences: [],
    pentests: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);

  // Program 1: Fully certified & PASSING EASA EU A350-900 FMS program
  const a350Cert = signCertificate(state, 'AVIS1', {
    programId: 'prog_a350_fms',
    programName: 'AeroStar A350-900 NextGen FMS & IMA Core',
    orgApprovalNumber: 'EASA.21J.0412',
    referenceIcao24: '3C6442',
    authority: 'EASA_EU',
    standard: 'EASA_PART_IS_2022_1645_2023_203',
    expiresAt: expires24m,
  });

  state.programs.push(
    {
      id: 'prog_a350_fms',
      name: 'AeroStar A350-900 NextGen FMS & IMA Core',
      organizationName: 'AeroStar Avionics GmbH (DOA)',
      aircraftModel: 'A350-900',
      aircraftCategory: 'CS_25_LARGE_AEROPLANE',
      authority: 'EASA_EU',
      referenceIcao24: '3C6442',
      icaoAllocation: 'DE_EASA',
      activeFlsPartNumber: 'FLS-A350-FMS-04.2.1',
      orgApprovalNumber: 'EASA.21J.0412',
      orgScopeType: 'DESIGN_ORG_DOA',
      fleetAircraftCount: 64,
      aogDailyCostCents: 18500000,
      estimatedGroundedDays: 3,
      ismsCertified: true,
      ismsCertToken: a350Cert.token,
      ismsCertExpiresAt: expires24m,
      ismsCertifiedBy: 'usr_der',
      ismsCertifiedAt: nowIso,
      createdBy: 'usr_fls',
      createdAt: nowIso,
    },
    {
      id: 'prog_evtol_fbw',
      name: 'SkyPulse VX-4 eVTOL Fly-By-Wire & Telemetry Suite',
      organizationName: 'SkyPulse Urban Mobility Inc.',
      aircraftModel: 'VX-4 eVTOL',
      aircraftCategory: 'SC_VTOL_POWERED_LIFT',
      authority: 'FAA_US',
      referenceIcao24: 'A4B91C',
      icaoAllocation: 'US_FAA',
      activeFlsPartNumber: 'FLS-VX4E-FBW-01.8.0',
      orgApprovalNumber: 'FAA.TC.T00048NY',
      orgScopeType: 'FAA_TC',
      fleetAircraftCount: 18,
      aogDailyCostCents: 9500000,
      estimatedGroundedDays: 4,
      ismsCertified: false,
      ismsCertToken: null,
      ismsCertExpiresAt: null,
      ismsCertifiedBy: null,
      createdBy: 'usr_fls',
      createdAt: nowIso,
    },
    {
      id: 'prog_b787_satcom',
      name: 'PacificJet B787-9 Ka-Band SATCOM & EFB Gateway',
      organizationName: 'PacificJet Engineering & MRO',
      aircraftModel: 'B787-9',
      aircraftCategory: 'CS_25_LARGE_AEROPLANE',
      authority: 'APAC_CAA',
      referenceIcao24: '8804A2',
      icaoAllocation: 'VN_CAAV',
      activeFlsPartNumber: 'FLS-B787-SAT-03.1.4',
      orgApprovalNumber: 'CAAV.AMO.0145',
      orgScopeType: 'CAAV_AMO',
      fleetAircraftCount: 12,
      aogDailyCostCents: 16000000,
      estimatedGroundedDays: 2,
      ismsCertified: false,
      ismsCertToken: null,
      ismsCertExpiresAt: null,
      ismsCertifiedBy: null,
      createdBy: 'usr_fls',
      createdAt: nowIso,
    }
  );

  // Controls
  state.controls.push(
    ...createProgramBaselineControls('prog_a350_fms', 'EASA_EU', 'PASS'),
    ...createProgramBaselineControls('prog_evtol_fbw', 'FAA_US', 'IN_PROGRESS'),
    ...createProgramBaselineControls('prog_b787_satcom', 'APAC_CAA', 'IN_PROGRESS')
  );

  // Seeded SRA Threats
  const a350SraEval = evaluateSraThreat({
    safetyEffect: 'CATASTROPHIC',
    attackPath: 'MAINTENANCE_ARINC615A',
    attackPotential: {
      elapsedTime: 'LE_1_MONTH',
      expertise: 'EXPERT',
      knowledge: 'CONFIDENTIAL',
      windowOfOpportunity: 'MODERATE',
      equipment: 'SPECIALIZED',
    },
    riskTreatment: 'MITIGATE',
    mitigationVerified: true,
  });
  const a350SraCert = signCertificate(state, 'AVSR1', {
    sraId: 'sra_a350_01',
    programId: 'prog_a350_fms',
    assetName: 'FMS ARINC 615A Data Loader Port',
    salLevel: a350SraEval.salLevel,
    requiredDal: a350SraEval.requiredDal,
    residualRisk: a350SraEval.residualRisk,
  });

  const evtolSraEval = evaluateSraThreat({
    safetyEffect: 'CATASTROPHIC',
    attackPath: 'REMOTE_SATCOM_ACARS',
    attackPotential: {
      elapsedTime: 'LE_1_WEEK',
      expertise: 'PROFICIENT',
      knowledge: 'RESTRICTED',
      windowOfOpportunity: 'EASY',
      equipment: 'STANDARD',
    },
    riskTreatment: 'MITIGATE',
    mitigationVerified: false,
  });

  state.sraThreats.push(
    {
      id: 'sra_a350_01',
      programId: 'prog_a350_fms',
      authority: 'EASA_EU',
      threatCategoryId: 'AV-T02',
      assetName: 'FMS ARINC 615A Data Loader Port',
      attackScenario: 'Unsigned or rolled-back nav-database load injected via cockpit maintenance bus',
      safetyEffect: a350SraEval.safetyEffect,
      requiredDal: a350SraEval.requiredDal,
      attackPath: a350SraEval.attackPath,
      attackPotential: {
        elapsedTime: 'LE_1_MONTH',
        expertise: 'EXPERT',
        knowledge: 'CONFIDENTIAL',
        windowOfOpportunity: 'MODERATE',
        equipment: 'SPECIALIZED',
      },
      totalAttackPotential: a350SraEval.totalAttackPotential,
      feasibility: a350SraEval.feasibility,
      salLevel: a350SraEval.salLevel,
      riskLevel: a350SraEval.riskLevel,
      riskTreatment: 'MITIGATE',
      mitigationControl: 'Hardware Root-of-Trust Ed25519 ARINC 827 verification + dual Weight-on-Wheels discrete interlock',
      mitigationVerified: true,
      residualRisk: a350SraEval.residualRisk,
      blocksAirworthiness: a350SraEval.blocksAirworthiness,
      status: 'APPROVED',
      approvalCertToken: a350SraCert.token,
      approvedBy: 'usr_der',
      approvedAt: nowIso,
      createdBy: 'usr_fls',
      createdAt: nowIso,
    },
    {
      id: 'sra_evtol_01',
      programId: 'prog_evtol_fbw',
      authority: 'FAA_US',
      threatCategoryId: 'AV-T01',
      assetName: 'VX-4 Triple-Redundant Fly-By-Wire Bus',
      attackScenario: 'Unauthenticated telemetry uplink command injection into primary actuator control loop',
      safetyEffect: evtolSraEval.safetyEffect,
      requiredDal: evtolSraEval.requiredDal,
      attackPath: evtolSraEval.attackPath,
      attackPotential: {
        elapsedTime: 'LE_1_WEEK',
        expertise: 'PROFICIENT',
        knowledge: 'RESTRICTED',
        windowOfOpportunity: 'EASY',
        equipment: 'STANDARD',
      },
      totalAttackPotential: evtolSraEval.totalAttackPotential,
      feasibility: evtolSraEval.feasibility,
      salLevel: evtolSraEval.salLevel,
      riskLevel: evtolSraEval.riskLevel,
      riskTreatment: 'MITIGATE',
      mitigationControl: 'Pending hardware data-diode isolation and mTLS mutual authentication',
      mitigationVerified: false,
      residualRisk: evtolSraEval.residualRisk,
      blocksAirworthiness: evtolSraEval.blocksAirworthiness,
      status: 'OPEN',
      approvalCertToken: null,
      approvedBy: null,
      approvedAt: null,
      createdBy: 'usr_fls',
      createdAt: nowIso,
    }
  );

  // Seeded FLS Packages
  const a350Sha = sha256Hex('FLS-A350-FMS-04.2.1-GOLDEN-IMAGE');
  const a350Crc = computeCrc32Hex('LOAD.LUH:FLS-A350-FMS-04.2.1');
  const a350FlsEval = evaluateFlsRelease({
    flsPartNumber: 'FLS-A350-FMS-04.2.1',
    previousFlsPartNumber: 'FLS-A350-FMS-04.2.0',
    dalLevel: 'DAL_A',
    previousSecurityVersion: 41,
    securityVersion: 42,
    packageSha256: a350Sha,
    luhCrc32: a350Crc,
    arinc827SignaturePresent: true,
    weightOnWheelsInterlockVerified: true,
    rollbackVerified: true,
    mcdcCoverageVerified: true,
    scrApproved: true,
    affectsTypeDesign: true,
  });
  const a350FlsCert = signCertificate(state, 'AVFL1', {
    flsId: 'fls_a350_0421',
    programId: 'prog_a350_fms',
    flsPartNumber: 'FLS-A350-FMS-04.2.1',
    dalLevel: 'DAL_A',
    securityVersion: 42,
    packageSha256: a350Sha,
    luhCrc32: a350Crc,
  });
  state.flsPackages.push({
    id: 'fls_a350_0421',
    programId: 'prog_a350_fms',
    authority: 'EASA_EU',
    lruTarget: 'FMS-NG Primary Flight Management Computer',
    flsPartNumber: 'FLS-A350-FMS-04.2.1',
    previousFlsPartNumber: 'FLS-A350-FMS-04.2.0',
    dalLevel: 'DAL_A',
    previousSecurityVersion: 41,
    securityVersion: 42,
    packageSha256: a350Sha,
    luhCrc32: a350Crc,
    arinc827SignaturePresent: true,
    weightOnWheelsInterlockVerified: true,
    rollbackVerified: true,
    mcdcCoverageVerified: true,
    scrApproved: true,
    affectsTypeDesign: true,
    evaluation: a350FlsEval,
    status: 'RELEASED',
    releaseCertToken: a350FlsCert.token,
    approvedBy: 'usr_der',
    approvedAt: nowIso,
    createdBy: 'usr_fls',
    createdAt: nowIso,
  });

  // Seeded Suppliers
  const supCert = signCertificate(state, 'AVSP1', {
    supplierId: 'sup_thales_ima',
    programId: 'prog_a350_fms',
    supplierName: 'EuroAvionics Core Systems SAS',
    lruComponent: 'IMA Core Compute Module (CPM-4)',
  });
  state.suppliers.push({
    id: 'sup_thales_ima',
    programId: 'prog_a350_fms',
    authority: 'EASA_EU',
    supplierName: 'EuroAvionics Core Systems SAS',
    supplierType: 'TIER1_AVIONICS_OEM',
    lruComponent: 'IMA Core Compute Module (CPM-4)',
    partIsFlowdownSigned: true,
    sbomDelivered: true,
    do326aEvidenceAttached: true,
    status: 'APPROVED',
    attestationCertToken: supCert.token,
    approvedBy: 'usr_isrm',
    approvedAt: nowIso,
    createdBy: 'usr_fls',
    createdAt: nowIso,
  });

  // Seeded Occurrences (1 overdue 80h ECCAIRS2 on VX-4 eVTOL, 1 within-SLA on B787 SATCOM)
  const occ1 = {
    id: 'occ_evtol_overdue',
    programId: 'prog_evtol_fbw',
    authority: 'FAA_US',
    title: 'Unauthorized telemetry packet injection anomaly during VX-4 ground hover test',
    safetyEffect: 'HAZARDOUS',
    affectedLru: 'Telemetry Gateway Module',
    avionicsIntegrityCompromised: true,
    eccairsRefNumber: null,
    detectedAt: eightyHoursAgoIso,
    eccairsReportedAt: null,
    status: 'OPEN',
    containmentSummary: 'Isolated flight-test aircraft on hangar apron pending DER review',
    closureCertToken: null,
    closedBy: null,
    closedAt: null,
    createdBy: 'usr_fls',
    createdAt: eightyHoursAgoIso,
  };
  occ1.sla = evaluateEccairsSla(occ1);

  const occ2 = {
    id: 'occ_b787_satcom',
    programId: 'prog_b787_satcom',
    authority: 'APAC_CAA',
    title: 'Anomalous TLS certificate mismatch on cabin Ka-Band SATCOM modem',
    safetyEffect: 'MINOR',
    affectedLru: 'Ka-Band SATCOM Modem',
    avionicsIntegrityCompromised: false,
    eccairsRefNumber: 'ECCAIRS2-VN-2026-00912',
    detectedAt: tenHoursAgoIso,
    eccairsReportedAt: nowIso,
    status: 'OPEN',
    containmentSummary: 'Revoked compromised ground modem cert and rotated pin-set',
    closureCertToken: null,
    closedBy: null,
    closedAt: null,
    createdBy: 'usr_fls',
    createdAt: tenHoursAgoIso,
  };
  occ2.sla = evaluateEccairsSla(occ2);
  state.occurrences.push(occ1, occ2);

  // Seeded Avionics Bench Pentest
  const ptCert = signCertificate(state, 'AVPT1', {
    pentestId: 'pt_a350_hil',
    programId: 'prog_a350_fms',
    testScope: 'DO-356A A350 FMS Iron-Bird HIL Bench & ARINC 615A Fuzzing',
    labName: 'AeroCert Accredited Avionics Lab Munich',
  });
  state.pentests.push({
    id: 'pt_a350_hil',
    programId: 'prog_a350_fms',
    authority: 'EASA_EU',
    testScope: 'DO-356A A350 FMS Iron-Bird HIL Bench & ARINC 615A Fuzzing',
    labName: 'AeroCert Accredited Avionics Lab Munich',
    criticalFindingsOpen: 0,
    highFindingsOpen: 0,
    status: 'CERTIFIED',
    verificationCertToken: ptCert.token,
    certifiedBy: 'usr_der',
    certifiedAt: nowIso,
    createdBy: 'usr_fls',
    createdAt: nowIso,
  });

  // Seeded Encrypted Airworthiness Vault Evidence
  storeVaultDocument(
    state,
    {
      programId: 'prog_a350_fms',
      authority: 'EASA_EU',
      artifactType: 'DO326A_PSECAC_SUMMARY',
      title: 'A350-900 FMS Plan for Security Aspects of Certification (PSecAC Rev 4.2)',
      content: JSON.stringify({
        docId: 'PSECAC-A350-FMS-4.2',
        approval: 'EASA.21J.0412',
        salAchieved: 'SAL_3',
        dalLevel: 'DAL_A',
        arinc665Crc32: a350Crc,
      }),
    },
    { id: 'usr_der' }
  );

  // Seeded Zero-Leakage DER Portal Invite (PIN: AVSEC-DER-2026)
  state.portalInvites.push({
    id: 'inv_der_a350',
    programId: 'prog_a350_fms',
    authority: 'EASA_EU',
    recipientName: 'EASA Certification Team / FAA DER Reviewer',
    recipientRole: 'EASA_FAA_DER',
    pinHash: hashSecretPin('AVSEC-DER-2026'),
    status: 'ACTIVE',
    expiresAt: expires24m,
    createdBy: 'usr_isrm',
    createdAt: nowIso,
  });

  appendAudit(state, {
    action: 'FACTORY_BOOTSTRAPPED',
    actorId: 'system',
    actorRole: 'SYSTEM',
    authorityScope: 'ALL',
    resourceType: 'system',
    resourceId: 'avsecforge',
    summary: 'Initialized AvSecForge EASA Part-IS & DO-326A/DO-355 compliance studio with 3 aircraft programs',
  });

  return state;
}

module.exports = { createInitialState };
