'use strict';

const {
  ensureSigningKeys,
  issueCertificate,
  appendAudit,
} = require('./security');
const {
  computeLeiCheckDigits,
  lintIctContractClauses,
  classifyMajorIctIncident,
  buildIncidentProvisionJournalEntries,
} = require('./dora-engine');
const { ensureVault, storeVaultDocument } = require('./vault-engine');
const { compileEsaRoiPackage } = require('./resilience-engine');

function makeValidLei(base18) {
  return `${base18}${computeLeiCheckDigits(base18)}`;
}

const FULL_ART30_CLAUSES = {
  serviceDescription: true,
  dataLocations: true,
  dataProtectionAndAvailability: true,
  slaTargets: true,
  incidentAssistance: true,
  cooperationWithAuthorities: true,
  terminationRights: true,
  securityTrainingAwareness: true,
  unrestrictedAuditRights: true,
  subcontractingApprovalAndFlowdown: true,
  exitStrategyAndTransitionPeriod: true,
  tlptParticipationClause: true,
  businessContinuityTesting: true,
  noticePeriodForMaterialChanges: true,
};

function createInitialState() {
  const state = {
    entities: [],
    functions: [],
    providers: [],
    contracts: [],
    roiFilings: [],
    incidents: [],
    tlptExercises: [],
    waivers: [],
    radarRuns: [],
    lastRadarRunAt: null,
    governance: {
      globalFreeze: false,
      frozenMemberStates: [],
      freezeReason: null,
      updatedAt: new Date().toISOString(),
    },
    portalInvites: [],
    portalSubmissions: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
    security: {},
    vault: null,
  };

  ensureSigningKeys(state);
  ensureVault(state);

  const seedActor = { id: 'seed_cro', role: 'DORA_CRO', memberStateScope: 'ALL' };
  const seedVerifier = { id: 'seed_risk_lead', role: 'ICT_RISK_LEAD', memberStateScope: 'ALL' };

  const leiDeBank = makeValidLei('529900RHEINPAYDE01');
  const leiFrIns = makeValidLei('969500LUMIEREAFR02');
  const leiEuCloud = makeValidLei('529900EUROCLOUDG01');
  const leiNordicCore = makeValidLei('549300NORDICCORE02');
  const leiQuickHost = makeValidLei('549300QUICKHOSTU03');
  const leiRedTeam = makeValidLei('529900TIBERREDTM04');

  const entDe = {
    id: 'ent_seed_de_bank',
    name: 'RheinPay Payments GmbH',
    lei: leiDeBank,
    memberState: 'DE',
    entityType: 'PAYMENT_INSTITUTION',
    esa: 'EBA',
    ncaName: 'BaFin (Germany)',
    tlptMandatory: true,
    totalAssetsEurCents: '450000000000',
    createdAt: '2026-01-10T09:00:00.000Z',
    createdBy: seedActor.id,
  };

  const entFr = {
    id: 'ent_seed_fr_ins',
    name: 'Lumiere Assurance SA',
    lei: leiFrIns,
    memberState: 'FR',
    entityType: 'INSURANCE_UNDERTAKING',
    esa: 'EIOPA',
    ncaName: 'ACPR (France)',
    tlptMandatory: false,
    totalAssetsEurCents: '185000000000',
    createdAt: '2026-01-12T09:00:00.000Z',
    createdBy: seedActor.id,
  };

  state.entities.push(entDe, entFr);

  state.functions.push(
    {
      id: 'fn_seed_sepa_clearing',
      entityId: entDe.id,
      memberState: 'DE',
      name: 'SEPA Instant Payment Clearing & Settlement',
      criticality: 'CIF',
      licensedActivity: 'PSD2 Payment Execution',
      rtoMinutes: 60,
      rpoMinutes: 5,
      discontinuedImpact: 'HIGH',
      createdAt: '2026-01-11T09:00:00.000Z',
      createdBy: seedActor.id,
    },
    {
      id: 'fn_seed_core_ledger',
      entityId: entDe.id,
      memberState: 'DE',
      name: 'Customer Safeguarding Core Ledger',
      criticality: 'CIF',
      licensedActivity: 'PSD2 Account Safeguarding',
      rtoMinutes: 120,
      rpoMinutes: 15,
      discontinuedImpact: 'HIGH',
      createdAt: '2026-01-11T09:30:00.000Z',
      createdBy: seedActor.id,
    },
    {
      id: 'fn_seed_fr_claims',
      entityId: entFr.id,
      memberState: 'FR',
      name: 'Policyholder Claims Intake Portal',
      criticality: 'NON_CIF',
      licensedActivity: 'Claims Administration',
      rtoMinutes: 1440,
      rpoMinutes: 240,
      discontinuedImpact: 'LOW',
      createdAt: '2026-01-13T10:00:00.000Z',
      createdBy: seedActor.id,
    }
  );

  const prvEuCloud = {
    id: 'prv_seed_eucloud',
    name: 'EuroCloud Infrastructure AG',
    lei: leiEuCloud,
    hqCountry: 'DE',
    ultimateParentLei: leiEuCloud,
    isCtppDesignated: true,
    substitutability: 'HIGH_COMPLEXITY',
    createdAt: '2026-01-10T10:00:00.000Z',
    createdBy: seedActor.id,
  };

  const prvNordic = {
    id: 'prv_seed_nordiccore',
    name: 'NordicCore Processing AB',
    lei: leiNordicCore,
    hqCountry: 'SE',
    ultimateParentLei: null,
    isCtppDesignated: false,
    substitutability: 'MEDIUM',
    createdAt: '2026-01-10T10:30:00.000Z',
    createdBy: seedActor.id,
  };

  const prvQuickHost = {
    id: 'prv_seed_quickhost',
    name: 'QuickHost Unregulated LLC',
    lei: leiQuickHost,
    hqCountry: 'US',
    ultimateParentLei: null,
    isCtppDesignated: false,
    substitutability: 'EASILY_SUBSTITUTABLE',
    createdAt: '2026-01-14T11:00:00.000Z',
    createdBy: seedActor.id,
  };

  state.providers.push(prvEuCloud, prvNordic, prvQuickHost);

  const vaultDocTlpt = storeVaultDocument(
    state,
    {
      entityId: entDe.id,
      memberState: 'DE',
      docType: 'TIBER_EU_TLPT_ATTESTATION',
      title: 'RheinPay 2026 TIBER-DE Red-Team Summary & Purple-Team Closure Report',
      content: JSON.stringify({
        exercise: 'TIBER-DE-2026-001',
        entityLei: entDe.lei,
        testerLei: leiRedTeam,
        criticalFindingsClosed: 2,
        residualCriticalFindings: 0,
      }),
      legalHold: true,
      legalHoldReason: 'DORA Art. 26 5-Year Supervisory Retention',
    },
    seedActor
  );

  const ctr1Lint = lintIctContractClauses({
    supportsCif: true,
    clauses: FULL_ART30_CLAUSES,
    subcontractors: [
      { rank: 2, name: 'EuroCloud Frankfurt Tier-4 DC', lei: leiEuCloud, country: 'DE' },
    ],
    dataStorageCountries: ['DE', 'NL'],
    thirdCountryTransferSafeguard: true,
    exitPlanTestedAt: '2026-03-15',
  });

  const ctr2Lint = lintIctContractClauses({
    supportsCif: true,
    clauses: FULL_ART30_CLAUSES,
    subcontractors: [
      { rank: 2, name: 'EuroCloud Infrastructure AG (Sub-processor)', lei: leiEuCloud, country: 'DE' },
    ],
    dataStorageCountries: ['SE', 'DE'],
    thirdCountryTransferSafeguard: true,
    exitPlanTestedAt: '2026-04-01',
  });

  const ctr3Lint = lintIctContractClauses({
    supportsCif: true,
    clauses: {
      serviceDescription: true,
      dataLocations: true,
      dataProtectionAndAvailability: true,
      slaTargets: true,
      incidentAssistance: true,
      cooperationWithAuthorities: true,
      terminationRights: true,
      securityTrainingAwareness: true,
      unrestrictedAuditRights: false,
      subcontractingApprovalAndFlowdown: false,
      exitStrategyAndTransitionPeriod: false,
      tlptParticipationClause: false,
      businessContinuityTesting: true,
      noticePeriodForMaterialChanges: true,
    },
    subcontractors: [],
    dataStorageCountries: ['US'],
    thirdCountryTransferSafeguard: false,
    exitPlanTestedAt: null,
  });

  state.contracts.push(
    {
      id: 'ctr_seed_de_eucloud',
      contractRef: 'DORA-DE-2026-001',
      entityId: entDe.id,
      memberState: 'DE',
      providerId: prvEuCloud.id,
      functionIds: ['fn_seed_sepa_clearing'],
      ictServiceType: 'S04',
      supportsCif: true,
      annualSpendCents: '85000000',
      currency: 'EUR',
      startDate: '2026-01-01',
      endDate: '2028-12-31',
      dataStorageCountries: ['DE', 'NL'],
      thirdCountryTransferSafeguard: true,
      exitPlanTestedAt: '2026-03-15',
      clauses: { ...FULL_ART30_CLAUSES },
      subcontractors: [
        { rank: 2, name: 'EuroCloud Frankfurt Tier-4 DC', lei: leiEuCloud, country: 'DE' },
      ],
      vaultDocId: vaultDocTlpt.id,
      lintResult: ctr1Lint,
      status: 'VERIFIED',
      createdAt: '2026-01-15T09:00:00.000Z',
      createdBy: seedActor.id,
      verifiedAt: '2026-01-16T14:00:00.000Z',
      verifiedBy: seedVerifier.id,
    },
    {
      id: 'ctr_seed_de_nordic',
      contractRef: 'DORA-DE-2026-002',
      entityId: entDe.id,
      memberState: 'DE',
      providerId: prvNordic.id,
      functionIds: ['fn_seed_core_ledger'],
      ictServiceType: 'S06',
      supportsCif: true,
      annualSpendCents: '55000000',
      currency: 'EUR',
      startDate: '2026-01-01',
      endDate: '2028-12-31',
      dataStorageCountries: ['SE', 'DE'],
      thirdCountryTransferSafeguard: true,
      exitPlanTestedAt: '2026-04-01',
      clauses: { ...FULL_ART30_CLAUSES },
      subcontractors: [
        { rank: 2, name: 'EuroCloud Infrastructure AG (Sub-processor)', lei: leiEuCloud, country: 'DE' },
      ],
      vaultDocId: null,
      lintResult: ctr2Lint,
      status: 'VERIFIED',
      createdAt: '2026-01-18T09:00:00.000Z',
      createdBy: seedActor.id,
      verifiedAt: '2026-01-19T11:00:00.000Z',
      verifiedBy: seedVerifier.id,
    },
    {
      id: 'ctr_seed_fr_noncompliant',
      contractRef: 'DORA-FR-2026-009',
      entityId: entFr.id,
      memberState: 'FR',
      providerId: prvQuickHost.id,
      functionIds: ['fn_seed_fr_claims'],
      ictServiceType: 'S18',
      supportsCif: true,
      annualSpendCents: '22000000',
      currency: 'EUR',
      startDate: '2026-02-01',
      endDate: '2027-02-01',
      dataStorageCountries: ['US'],
      thirdCountryTransferSafeguard: false,
      exitPlanTestedAt: null,
      clauses: {
        serviceDescription: true,
        dataLocations: true,
        dataProtectionAndAvailability: true,
        slaTargets: true,
        incidentAssistance: true,
        cooperationWithAuthorities: true,
        terminationRights: true,
        securityTrainingAwareness: true,
        unrestrictedAuditRights: false,
        subcontractingApprovalAndFlowdown: false,
        exitStrategyAndTransitionPeriod: false,
        tlptParticipationClause: false,
        businessContinuityTesting: true,
        noticePeriodForMaterialChanges: true,
      },
      subcontractors: [],
      vaultDocId: null,
      lintResult: ctr3Lint,
      status: 'DRAFT',
      createdAt: '2026-02-02T09:00:00.000Z',
      createdBy: seedActor.id,
      verifiedAt: null,
      verifiedBy: null,
    }
  );

  const tlptSeed = {
    id: 'tlpt_seed_de_2026',
    exerciseRef: 'TIBER-DE-2026-001',
    entityId: entDe.id,
    memberState: 'DE',
    framework: 'TIBER-EU',
    testerType: 'EXTERNAL',
    testerName: 'CertGuard Red-Team GmbH',
    testerLei: leiRedTeam,
    ncaInternalApprovalRef: null,
    scopeFunctionIds: ['fn_seed_sepa_clearing', 'fn_seed_core_ledger'],
    includedCtppProviderIds: [prvEuCloud.id],
    completedAt: '2026-05-15T12:00:00.000Z',
    nextDueAt: '2029-05-14T12:00:00.000Z',
    openCriticalFindings: 0,
    openHighFindings: 1,
    vaultDocId: vaultDocTlpt.id,
    status: 'SEALED',
    createdAt: '2026-05-16T09:00:00.000Z',
    createdBy: seedActor.id,
    sealedAt: '2026-05-18T10:00:00.000Z',
    sealedBy: seedVerifier.id,
  };
  tlptSeed.certificate = issueCertificate(state, 'DRTL1', {
    tlptId: tlptSeed.id,
    exerciseRef: tlptSeed.exerciseRef,
    entityLei: entDe.lei,
    testerLei: leiRedTeam,
    framework: 'TIBER-EU',
    nextDueAt: tlptSeed.nextDueAt,
    vaultDocId: vaultDocTlpt.id,
    sealedBy: seedVerifier.id,
  });
  state.tlptExercises.push(tlptSeed);

  const seedIncClassified = classifyMajorIctIncident({
    criticalServicesAffected: true,
    maliciousUnauthorizedAccess: false,
    clientsAffectedCount: 125000,
    clientsAffectedBps: 1450,
    serviceDowntimeMinutes: 185,
    incidentDurationMinutes: 240,
    affectedMemberStates: ['DE', 'AT', 'NL'],
    dataLossImpact: false,
    estimatedLossCents: '18500000',
    reputationalImpact: true,
    detectedAt: '2026-06-01T08:00:00.000Z',
    classifiedAt: '2026-06-01T09:00:00.000Z',
    intermediateSubmittedAt: '2026-06-03T12:00:00.000Z',
  });
  const seedInc = {
    id: 'inc_seed_sepa_outage',
    entityId: entDe.id,
    memberState: 'DE',
    title: 'SEPA Instant Clearing Gateway Latency & Failover Disruption',
    rootCauseCategory: 'THIRD_PARTY_ICT_FAILURE',
    providerId: prvEuCloud.id,
    detectedAt: '2026-06-01T08:00:00.000Z',
    classifiedAt: '2026-06-01T09:00:00.000Z',
    classification: seedIncClassified.classification,
    isMajor: seedIncClassified.isMajor,
    triggerBasis: seedIncClassified.triggerBasis,
    criticalServicesAffected: true,
    maliciousUnauthorizedAccess: false,
    triggeredCriteria: seedIncClassified.triggeredCriteria,
    clientsAffectedCount: 125000,
    clientsAffectedBps: 1450,
    serviceDowntimeMinutes: 185,
    incidentDurationMinutes: 240,
    affectedMemberStates: ['DE', 'AT', 'NL'],
    dataLossImpact: false,
    reputationalImpact: true,
    estimatedLossCents: '18500000',
    insuranceRecoveryCents: '5000000',
    deadlines: seedIncClassified.deadlines,
    stages: {
      initial: {
        submittedAt: '2026-06-01T11:30:00.000Z',
        submittedBy: seedActor.id,
        summary: 'Initial 4h BaFin notification submitted via MVP Portal',
        ncaReceiptRef: 'BAFIN-DORA-2026-4410',
        onTime: true,
      },
      intermediate: {
        submittedAt: '2026-06-03T12:00:00.000Z',
        submittedBy: seedActor.id,
        summary: '72h intermediate root-cause & recovery update',
        ncaReceiptRef: 'BAFIN-DORA-2026-4410-INT',
        onTime: true,
      },
      final: {
        submittedAt: '2026-06-25T15:00:00.000Z',
        submittedBy: seedActor.id,
        summary: '30-day final post-incident remediation report & loss reconciliation',
        ncaReceiptRef: 'BAFIN-DORA-2026-4410-FIN',
        onTime: true,
      },
    },
    journalEntries: null,
    status: 'CERTIFIED_FINAL',
    createdAt: '2026-06-01T09:05:00.000Z',
    createdBy: seedActor.id,
    certifiedAt: '2026-06-26T10:00:00.000Z',
    certifiedBy: seedVerifier.id,
  };
  seedInc.journalEntries = buildIncidentProvisionJournalEntries(seedInc);
  seedInc.certificate = issueCertificate(state, 'DRIN1', {
    incidentId: seedInc.id,
    entityId: entDe.id,
    entityLei: entDe.lei,
    classification: seedInc.classification,
    triggerBasis: seedInc.triggerBasis,
    estimatedLossCents: seedInc.estimatedLossCents,
    glBalanced: seedInc.journalEntries.balanced,
    initialOnTime: true,
    intermediateOnTime: true,
    finalOnTime: true,
    certifiedBy: seedVerifier.id,
  });
  state.incidents.push(seedInc);

  const roiPkg = compileEsaRoiPackage(state, entDe.id);
  const seedRoi = {
    id: 'roi_seed_de_2026_q1',
    reportingPeriod: '2026-Q1',
    maintainingEntityId: entDe.id,
    maintainingEntityLei: entDe.lei,
    memberState: 'DE',
    esa: 'EBA',
    scopeEntityId: entDe.id,
    roiPackage: roiPkg,
    status: 'SEALED',
    createdAt: '2026-04-05T09:00:00.000Z',
    createdBy: seedActor.id,
    sealedAt: '2026-04-06T11:00:00.000Z',
    sealedBy: seedVerifier.id,
  };
  seedRoi.certificate = issueCertificate(state, 'DRRI1', {
    filingId: seedRoi.id,
    reportingPeriod: seedRoi.reportingPeriod,
    maintainingEntityLei: entDe.lei,
    esa: 'EBA',
    entitiesCount: roiPkg.B_01_02_entities.length,
    contractsCount: roiPkg.B_02_01_contracts.length,
    providersCount: roiPkg.B_05_01_providers.length,
    hhiBps: roiPkg.B_07_01_assessments.hhiBps,
    sealedBy: seedVerifier.id,
  });
  state.roiFilings.push(seedRoi);

  appendAudit(state, 'FACTORY_SEED_INITIALIZED', seedActor, {
    entities: state.entities.length,
    providers: state.providers.length,
    contracts: state.contracts.length,
    roiFilings: state.roiFilings.length,
  });

  return state;
}

module.exports = { createInitialState, makeValidLei, FULL_ART30_CLAUSES };
