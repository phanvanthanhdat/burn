'use strict';

const {
  createInitialControlStates,
  calculateSprsScore,
  lintEnclaveSsp,
  evaluateDfarsIncidentSla,
} = require('./cmmc-engine');
const {
  ensureSigningKeys,
  issueCertificate,
  hashPin,
  appendAudit,
} = require('./security');
const { ensureVault, storeVaultDocument } = require('./vault-engine');

const DEMO_API_KEYS = {
  cmmc_adm_demo_001: { id: 'usr_admin', name: 'Col. Vance (Admin)', role: 'ADMIN', branchScope: 'ALL' },
  cmmc_fso_demo_002: { id: 'usr_fso', name: 'Elena Vance (FSO/CISO)', role: 'FSO_CISO', branchScope: 'ALL' },
  cmmc_aff_demo_003: { id: 'usr_affirm', name: 'Marcus Hale (Affirming Official)', role: 'AFFIRMING_OFFICIAL', branchScope: 'ALL' },
  cmmc_issm_demo_004: { id: 'usr_issm', name: 'Priya Nair (ISSM Engineer)', role: 'ISSM_ENGINEER', branchScope: 'ALL' },
  cmmc_navy_demo_005: { id: 'usr_navy', name: 'Cmdr. Reyes (Navy Liaison)', role: 'NAVY_PROGRAM_LIAISON', branchScope: 'NAVY' },
  cmmc_aud_demo_006: { id: 'usr_auditor', name: 'C3PAO Observer (Auditor)', role: 'AUDITOR', branchScope: 'ALL' },
};

function createInitialState() {
  const state = {
    apiKeys: { ...DEMO_API_KEYS },
    security: {},
    governance: {
      dodAuditFreeze: false,
      freezeReason: null,
      freezeUpdatedAt: null,
      freezeUpdatedBy: null,
    },
    enclaves: [],
    assessments: [],
    poams: [],
    incidents: [],
    subcontractors: [],
    waivers: [],
    radarRuns: [],
    portalInvites: [],
    portalRfis: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVault(state);

  const now = new Date();
  const nowIso = now.toISOString();
  const seedActor = DEMO_API_KEYS.cmmc_issm_demo_004;
  const affirmActor = DEMO_API_KEYS.cmmc_aff_demo_003;

  // Enclave 1: ARMY — Fully Certified 110/110 MET, SPRS +110, PASS DoD Award Gate
  const armyControls = createInitialControlStates('ALL_MET');
  const encArmy = {
    id: 'enc_army_001',
    name: 'Apex Defense — Army Tactical Avionics CUI Enclave',
    cageCode: '1A2B3',
    samUei: 'ZQ8M4N9P2R7T',
    targetLevel: 'LEVEL_2_C3PAO',
    contractBranch: 'ARMY',
    assetCategory: 'CUI_ENCLAVE',
    sspVersion: '2026.4',
    boundaryDescription: 'AWS GovCloud (US-West) FedRAMP High / IL4 isolated CUI enclave for Army aviation telemetry',
    usesExternalCsp: true,
    fedrampModerateEquivalent: true,
    fips140ValidatedCrypto: true,
    cuiCategories: ['CTI', 'EXPT', 'ITAR_EAR'],
    status: 'CERTIFIED',
    controlStates: armyControls,
    createdAt: nowIso,
    updatedAt: nowIso,
    createdBy: seedActor.id,
    certifiedAt: nowIso,
    certifiedBy: affirmActor.id,
    sprsAttestationStale: false,
    lastAffirmedAt: nowIso,
  };
  encArmy.sspLint = lintEnclaveSsp(encArmy);
  const armyScore = calculateSprsScore(encArmy.controlStates, { targetLevel: encArmy.targetLevel });
  const armySspCert = issueCertificate(state, 'CMSP1', {
    enclaveId: encArmy.id,
    cageCode: encArmy.cageCode,
    samUei: encArmy.samUei,
    sspVersion: encArmy.sspVersion,
    targetLevel: encArmy.targetLevel,
    contractBranch: encArmy.contractBranch,
    fedrampModerateEquivalent: true,
    fips140ValidatedCrypto: true,
    sprsScoreAtCert: armyScore.sprsScore,
    certifiedBy: affirmActor.id,
  });
  encArmy.sspCertificate = armySspCert.certificate;

  const asmArmy = {
    id: 'asm_army_001',
    enclaveId: encArmy.id,
    cageCode: encArmy.cageCode,
    contractBranch: encArmy.contractBranch,
    assessmentType: 'C3PAO_CERTIFICATION',
    assessorOrg: 'IronShield Accredited C3PAO LLC',
    targetLevel: encArmy.targetLevel,
    sprsScore: armyScore.sprsScore,
    metCount: armyScore.metCount,
    notMetCount: armyScore.notMetCount,
    complianceBps: armyScore.complianceBps,
    certificationStatus: armyScore.certificationStatus,
    nonPoamableGapCount: 0,
    poamEligibleGapCount: 0,
    status: 'AFFIRMED',
    assessedAt: nowIso,
    assessedBy: seedActor.id,
    affirmedAt: nowIso,
    affirmedBy: affirmActor.id,
  };
  const armySprsCert = issueCertificate(state, 'CMSR1', {
    assessmentId: asmArmy.id,
    enclaveId: encArmy.id,
    cageCode: encArmy.cageCode,
    samUei: encArmy.samUei,
    contractBranch: encArmy.contractBranch,
    sprsScore: armyScore.sprsScore,
    metCount: armyScore.metCount,
    certificationStatus: armyScore.certificationStatus,
    affirmedBy: affirmActor.id,
  });
  asmArmy.certificate = armySprsCert.certificate;
  encArmy.sprsAttestationCertificate = armySprsCert.certificate;
  encArmy.lastAssessmentId = asmArmy.id;

  // Enclave 2: NAVY — Conditional Certification Eligible (108/110 MET, 2 eligible 1-pt gaps covered by active 180-day POA&Ms, SPRS +108)
  const navyControls = createInitialControlStates('ALL_MET');
  navyControls['AT.L2-3.2.3'] = {
    status: 'NOT_MET',
    implementationNotes: 'Insider threat training module rollout scheduled for shipyard engineers',
    evidenceRef: null,
    updatedAt: nowIso,
    updatedBy: seedActor.id,
  };
  navyControls['AC.L2-3.1.11'] = {
    status: 'NOT_MET',
    implementationNotes: 'Auto session termination policy pending VDI broker upgrade',
    evidenceRef: null,
    updatedAt: nowIso,
    updatedBy: seedActor.id,
  };
  const encNavy = {
    id: 'enc_navy_002',
    name: 'Poseidon Marine Systems — Navy Submarine CAD Enclave',
    cageCode: '4K9M2',
    samUei: 'W7B3C8D5F2G9',
    targetLevel: 'LEVEL_2_C3PAO',
    contractBranch: 'NAVY',
    assetCategory: 'CUI_ENCLAVE',
    sspVersion: '2026.2',
    boundaryDescription: 'On-premises air-gapped CAD/PLM enclave with Azure Government FedRAMP High backup vault',
    usesExternalCsp: true,
    fedrampModerateEquivalent: true,
    fips140ValidatedCrypto: true,
    cuiCategories: ['CTI', 'NOFORN_CUI'],
    status: 'CERTIFIED',
    controlStates: navyControls,
    createdAt: nowIso,
    updatedAt: nowIso,
    createdBy: seedActor.id,
    certifiedAt: nowIso,
    certifiedBy: affirmActor.id,
    sprsAttestationStale: false,
    lastAffirmedAt: nowIso,
  };
  encNavy.sspLint = lintEnclaveSsp(encNavy);

  const due90 = new Date(now.getTime() + 90 * 86400 * 1000).toISOString();
  const cap180 = new Date(now.getTime() + 180 * 86400 * 1000).toISOString();
  const poamNavy1 = {
    id: 'poam_navy_001',
    enclaveId: encNavy.id,
    cageCode: encNavy.cageCode,
    contractBranch: encNavy.contractBranch,
    controlId: 'AT.L2-3.2.3',
    controlWeight: 1,
    weaknessDescription: 'Insider threat awareness training missing for 14 new naval CAD engineers',
    remediationPlan: 'Deploy LMS insider threat training & collect signed completion rosters',
    milestoneOwner: 'usr_navy',
    estimatedCostCents: '450000',
    openedAt: nowIso,
    dueDate: due90,
    statutoryCapDate: cap180,
    status: 'OPEN',
    evidenceVaultDocId: null,
    closeoutCertificate: null,
    createdAt: nowIso,
    createdBy: seedActor.id,
    closedAt: null,
    closedBy: null,
  };
  const poamNavy2 = {
    id: 'poam_navy_002',
    enclaveId: encNavy.id,
    cageCode: encNavy.cageCode,
    contractBranch: encNavy.contractBranch,
    controlId: 'AC.L2-3.1.11',
    controlWeight: 1,
    weaknessDescription: 'Legacy CAD VDI sessions lack automatic 15-minute inactivity termination',
    remediationPlan: 'Upgrade Citrix VDA GPO to enforce hard 15-minute session disconnect',
    milestoneOwner: 'usr_navy',
    estimatedCostCents: '825000',
    openedAt: nowIso,
    dueDate: due90,
    statutoryCapDate: cap180,
    status: 'OPEN',
    evidenceVaultDocId: null,
    closeoutCertificate: null,
    createdAt: nowIso,
    createdBy: seedActor.id,
    closedAt: null,
    closedBy: null,
  };
  const navyScore = calculateSprsScore(encNavy.controlStates, {
    targetLevel: encNavy.targetLevel,
    poams: [poamNavy1, poamNavy2],
  });
  const navySspCert = issueCertificate(state, 'CMSP1', {
    enclaveId: encNavy.id,
    cageCode: encNavy.cageCode,
    samUei: encNavy.samUei,
    sspVersion: encNavy.sspVersion,
    targetLevel: encNavy.targetLevel,
    contractBranch: encNavy.contractBranch,
    fedrampModerateEquivalent: true,
    fips140ValidatedCrypto: true,
    sprsScoreAtCert: navyScore.sprsScore,
    certifiedBy: affirmActor.id,
  });
  encNavy.sspCertificate = navySspCert.certificate;

  const asmNavy = {
    id: 'asm_navy_002',
    enclaveId: encNavy.id,
    cageCode: encNavy.cageCode,
    contractBranch: encNavy.contractBranch,
    assessmentType: 'C3PAO_CONDITIONAL',
    assessorOrg: 'Aegis Federal C3PAO',
    targetLevel: encNavy.targetLevel,
    sprsScore: navyScore.sprsScore,
    metCount: navyScore.metCount,
    notMetCount: navyScore.notMetCount,
    complianceBps: navyScore.complianceBps,
    certificationStatus: navyScore.certificationStatus,
    nonPoamableGapCount: 0,
    poamEligibleGapCount: 2,
    status: 'AFFIRMED',
    assessedAt: nowIso,
    assessedBy: seedActor.id,
    affirmedAt: nowIso,
    affirmedBy: affirmActor.id,
  };
  const navySprsCert = issueCertificate(state, 'CMSR1', {
    assessmentId: asmNavy.id,
    enclaveId: encNavy.id,
    cageCode: encNavy.cageCode,
    samUei: encNavy.samUei,
    contractBranch: encNavy.contractBranch,
    sprsScore: navyScore.sprsScore,
    metCount: navyScore.metCount,
    certificationStatus: navyScore.certificationStatus,
    affirmedBy: affirmActor.id,
  });
  asmNavy.certificate = navySprsCert.certificate;
  encNavy.sprsAttestationCertificate = navySprsCert.certificate;
  encNavy.lastAssessmentId = asmNavy.id;

  // Enclave 3: AIR_FORCE — Non-Compliant (Partial MFA -3, Partial Non-FIPS Crypto -3, Uncertified SSP)
  const afControls = createInitialControlStates('ALL_MET');
  afControls['IA.L2-3.5.3'] = {
    status: 'PARTIAL',
    implementationNotes: 'MFA enforced for remote VPN only; local console MFA pending',
    evidenceRef: null,
    updatedAt: nowIso,
    updatedBy: seedActor.id,
  };
  afControls['SC.L2-3.13.11'] = {
    status: 'PARTIAL',
    implementationNotes: 'TLS 1.3 enabled but OpenSSL module not yet switched to FIPS 140-3 validated provider',
    evidenceRef: null,
    updatedAt: nowIso,
    updatedBy: seedActor.id,
  };
  const encAf = {
    id: 'enc_af_003',
    name: 'Stratos Propulsion — Air Force Test Telemetry Enclave',
    cageCode: '7P3X8',
    samUei: 'K9V2L6M4N8Q1',
    targetLevel: 'LEVEL_2_C3PAO',
    contractBranch: 'AIR_FORCE',
    assetCategory: 'CUI_ENCLAVE',
    sspVersion: '0.9-draft',
    boundaryDescription: 'Hybrid test-stand telemetry cluster awaiting FIPS 140-3 module cutover',
    usesExternalCsp: false,
    fedrampModerateEquivalent: true,
    fips140ValidatedCrypto: false,
    cuiCategories: ['CTI'],
    status: 'DRAFT',
    sspCertificate: null,
    sprsAttestationCertificate: null,
    sprsAttestationStale: true,
    controlStates: afControls,
    createdAt: nowIso,
    updatedAt: nowIso,
    createdBy: seedActor.id,
  };
  encAf.sspLint = lintEnclaveSsp(encAf);

  state.enclaves.push(encArmy, encNavy, encAf);
  state.assessments.push(asmArmy, asmNavy);
  state.poams.push(poamNavy1, poamNavy2);

  // Seeded DFARS 252.204-7012 cyber incident on AF enclave (open within 72h)
  const incSeed = {
    id: 'inc_af_001',
    enclaveId: encAf.id,
    cageCode: encAf.cageCode,
    contractBranch: encAf.contractBranch,
    contractNumber: 'FA8650-26-C-4410',
    summary: 'Suspicious unauthorized SSH probe detected on telemetry relay host',
    severity: 'HIGH',
    cuiCompromised: true,
    maliciousSoftwareIsolated: true,
    forensicImagesPreserved: true,
    mediumAssuranceCertVerified: true,
    primeContractorNotified: true,
    dibnetCaseNumber: null,
    discoveredAt: new Date(now.getTime() - 12 * 3600 * 1000).toISOString(),
    dibnetSubmittedAt: null,
    status: 'OPEN',
    closureCertificate: null,
    createdAt: nowIso,
    createdBy: seedActor.id,
  };
  incSeed.sla = evaluateDfarsIncidentSla(incSeed);
  state.incidents.push(incSeed);

  // Seeded verified subcontractor for Army enclave
  const subArmy = {
    id: 'sub_army_001',
    enclaveId: encArmy.id,
    contractBranch: encArmy.contractBranch,
    name: 'Precision Aero-Machining Corp',
    cageCode: '8R4T6',
    samUei: 'P3Q7R9S2T4V8',
    handlesCui: true,
    certifiedLevel: 'LEVEL_2_C3PAO',
    sprsScore: 105,
    dfars7012FlowdownAccepted: true,
    dfars7021FlowdownAccepted: true,
    certExpiresAt: new Date(now.getTime() + 500 * 86400 * 1000).toISOString(),
    status: 'VERIFIED',
    verifiedAt: nowIso,
    verifiedBy: affirmActor.id,
    createdAt: nowIso,
    createdBy: seedActor.id,
  };
  subArmy.verificationCertificate = issueCertificate(state, 'CMSC1', {
    subcontractorId: subArmy.id,
    enclaveId: encArmy.id,
    cageCode: subArmy.cageCode,
    samUei: subArmy.samUei,
    certifiedLevel: subArmy.certifiedLevel,
    sprsScore: subArmy.sprsScore,
    verifiedBy: affirmActor.id,
  }).certificate;
  state.subcontractors.push(subArmy);

  // Seeded encrypted CUI evidence document
  storeVaultDocument(
    state,
    {
      enclaveId: encArmy.id,
      contractBranch: encArmy.contractBranch,
      docType: 'SSP_ARTIFACT',
      cuiMarking: 'CUI//SP-CTI',
      title: 'Apex Defense Army Enclave SSP v2026.4 Network Boundary Diagram & FIPS Certificate',
      content: JSON.stringify({
        enclaveId: encArmy.id,
        fipsModuleCert: 'NIST-CMVP-4712',
        fedrampBodyOfEvidence: 'AWS-GovCloud-High-2026',
      }),
    },
    seedActor
  );

  // Seeded C3PAO external portal invite (PIN: C3PAO-2026)
  state.portalInvites.push({
    id: 'pinv_c3pao_001',
    enclaveId: encArmy.id,
    enclaveName: encArmy.name,
    cageCode: encArmy.cageCode,
    contractBranch: encArmy.contractBranch,
    assessorRole: 'C3PAO_LEAD_ASSESSOR',
    recipientName: 'Lead CCA — IronShield C3PAO',
    recipientOrg: 'IronShield Accredited C3PAO LLC',
    pinHash: hashPin('C3PAO-2026'),
    status: 'ACTIVE',
    activeJtis: [],
    createdAt: nowIso,
    createdBy: affirmActor.id,
    revokedAt: null,
  });

  appendAudit(state, 'FACTORY_SEED_INITIALIZED', DEMO_API_KEYS.cmmc_adm_demo_001, {
    enclaves: state.enclaves.length,
    poams: state.poams.length,
    incidents: state.incidents.length,
  });

  return state;
}

module.exports = {
  DEMO_API_KEYS,
  createInitialState,
};
