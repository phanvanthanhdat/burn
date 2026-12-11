'use strict';

const { ensureSigningKeys, appendAudit } = require('./security');
const { ensureVault, storeVaultDocument } = require('./vault-engine');
const {
  makeValidLei,
  evaluateCompanyScope,
  lintSupplierContract,
  scoreAdverseImpact,
  evaluateClimateTransitionPlan,
  computeGrievanceDeadlines,
} = require('./csddd-engine');

const FULL_ART10_CLAUSES = {
  codeOfConductCascade: true,
  independentThirdPartyVerification: true,
  capCooperationClause: true,
  grievanceAccessNotice: true,
  nonRetaliationGuarantee: true,
  fairSmeCostSharing: true,
};

function createInitialState() {
  const nowIso = new Date().toISOString();
  const state = {
    entities: [],
    suppliers: [],
    impacts: [],
    grievances: [],
    climatePlans: [],
    statements: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    radar: { lastRunAt: null, runs: [] },
    governance: {
      globalFreeze: false,
      freezeReason: null,
      memberStateFreezes: {},
    },
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVault(state);

  const deLei = makeValidLei('529900RHEINMACHDE1');
  const frLei = makeValidLei('969500LUMIEREAPPFR');

  const deEntity = {
    id: 'ent_seed_de_oem',
    name: 'RheinMachinen Industriewerke AG',
    lei: deLei,
    memberState: 'DE',
    sector: 'INDUSTRIAL_MANUFACTURING',
    scope: evaluateCompanyScope({
      isEuEntity: true,
      memberState: 'DE',
      employeeCount: 6400,
      germanyEmployees: 4200,
      globalTurnoverEurCents: '185000000000',
    }),
    createdAt: nowIso,
    createdBy: 'seed_system',
  };

  const frEntity = {
    id: 'ent_seed_fr_apparel',
    name: 'Maison Lumiere Textiles SAS',
    lei: frLei,
    memberState: 'FR',
    sector: 'APPAREL_TEXTILES',
    scope: evaluateCompanyScope({
      isEuEntity: true,
      memberState: 'FR',
      employeeCount: 3500,
      germanyEmployees: 180,
      globalTurnoverEurCents: '98000000000',
    }),
    createdAt: nowIso,
    createdBy: 'seed_system',
  };

  state.entities.push(deEntity, frEntity);

  const supDe1 = {
    id: 'sup_seed_de_precision',
    entityId: deEntity.id,
    memberState: 'DE',
    supplierRef: 'SUP-DE-2026-001',
    name: 'Bavaria Precision Alloys GmbH',
    lei: makeValidLei('529900BAVARIAALLOY'),
    countryCode: 'DE',
    sector: 'METALS_MINING',
    tier: 'TIER_1_DIRECT',
    isSme: true,
    smeAuditCostBorneByBuyer: true,
    annualSpendEurCents: '4200000000',
    clauses: { ...FULL_ART10_CLAUSES },
    contractLint: lintSupplierContract({
      isSme: true,
      clauses: FULL_ART10_CLAUSES,
      smeAuditCostBorneByBuyer: true,
    }),
    status: 'VERIFIED',
    verifiedAt: nowIso,
    verifiedBy: 'cso_seed',
    disengagementRecord: null,
    createdAt: nowIso,
    createdBy: 'seed_system',
  };

  const supFr1 = {
    id: 'sup_seed_fr_mill',
    entityId: frEntity.id,
    memberState: 'FR',
    supplierRef: 'SUP-FR-2026-001',
    name: 'Delta Cotton Dyeing Mills Ltd',
    lei: null,
    countryCode: 'BD',
    sector: 'APPAREL_TEXTILES',
    tier: 'TIER_1_DIRECT',
    isSme: true,
    smeAuditCostBorneByBuyer: false,
    annualSpendEurCents: '1900000000',
    clauses: {
      codeOfConductCascade: true,
      independentThirdPartyVerification: true,
      capCooperationClause: false,
      grievanceAccessNotice: false,
      nonRetaliationGuarantee: false,
      fairSmeCostSharing: false,
    },
    contractLint: lintSupplierContract({
      isSme: true,
      clauses: {
        codeOfConductCascade: true,
        independentThirdPartyVerification: true,
        capCooperationClause: false,
        grievanceAccessNotice: false,
        nonRetaliationGuarantee: false,
        fairSmeCostSharing: false,
      },
      smeAuditCostBorneByBuyer: false,
    }),
    status: 'PENDING_VERIFICATION',
    verifiedAt: null,
    verifiedBy: null,
    disengagementRecord: null,
    createdAt: nowIso,
    createdBy: 'seed_system',
  };

  state.suppliers.push(supDe1, supFr1);

  const seedVaultDoc = storeVaultDocument(
    state,
    {
      entityId: deEntity.id,
      memberState: 'DE',
      docType: 'THIRD_PARTY_AUDIT_REPORT',
      title: 'SA8000 / ISO 45001 Independent Verification Report — Bavaria Precision Alloys',
      content: JSON.stringify({
        auditor: 'TUV Rheinland Independent Social Assurance',
        supplierRef: supDe1.supplierRef,
        findings: 'Zero forced/child labor; OHS ventilation remediated',
        date: nowIso,
      }),
    },
    { id: 'seed_system', role: 'SYSTEM', memberStateScope: 'ALL' }
  );

  const frImpactScore = scoreAdverseImpact({
    rightCode: 'HR_FORCED_LABOR',
    isActual: true,
    scale: 4,
    scope: 4,
    irremediability: 5,
    likelihood: 5,
  });

  state.impacts.push({
    id: 'imp_seed_fr_forced_labor',
    entityId: frEntity.id,
    memberState: 'FR',
    supplierId: supFr1.id,
    reportingYear: 2026,
    summary: 'Passport retention & excessive recruitment fees detected at Tier-1 textile mill',
    ...frImpactScore,
    remediationProvisionEurCents: '25000000',
    status: 'OPEN',
    cap: {
      planSummary: 'Immediate passport return & full recruitment fee reimbursement within 30 days',
      owner: 'fr_sustainability_lead',
      dueAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(),
      status: 'IN_PROGRESS',
      evidenceVaultDocId: null,
      supplierSubmittedNotes: [],
      updatedAt: nowIso,
      updatedBy: 'seed_system',
    },
    verificationCert: null,
    verifiedAt: null,
    verifiedBy: null,
    createdAt: nowIso,
    createdBy: 'seed_system',
  });

  const deClimateEval = evaluateClimateTransitionPlan({
    baseYear: 2024,
    baseScope1Tonnes: '12000',
    baseScope2Tonnes: '8000',
    baseScope3Tonnes: '180000',
    currentTotalTonnes: '185000',
    target2030Bps: 4500,
    target2035Bps: 6000,
    target2040Bps: 7500,
    target2045Bps: 8500,
    target2050Bps: 9200,
    decarbCapexEurCents: '4500000000',
    reliesOnOffsetsForTarget: false,
    includesScope3: true,
    fossilFuelPhaseOutDisclosed: true,
    boardOversightAssigned: true,
  });

  state.climatePlans.push({
    id: 'ctp_seed_de_2026',
    entityId: deEntity.id,
    memberState: 'DE',
    reportingYear: 2026,
    title: 'RheinMachinen Art. 22 Paris 1.5C Climate Transition Plan (2026)',
    evaluation: deClimateEval,
    status: 'DRAFT',
    certificationCert: null,
    glJournal: null,
    certifiedAt: null,
    certifiedBy: null,
    createdAt: nowIso,
    createdBy: 'seed_system',
  });

  const deadlines = computeGrievanceDeadlines(nowIso);
  state.grievances.push({
    id: 'grv_seed_de_ohs',
    entityId: deEntity.id,
    memberState: 'DE',
    supplierId: supDe1.id,
    stakeholderType: 'TRADE_UNION',
    rightCode: 'HR_OHS_SAFETY',
    anonymous: false,
    description: 'Request for quarterly air-quality monitoring logs at smelting line B',
    retaliationReported: false,
    reporterKeyHash: 'seed_locked_hash',
    status: 'RESOLVED',
    submittedAt: nowIso,
    ...deadlines,
    acknowledgedAt: nowIso,
    triagedAt: nowIso,
    resolvedAt: nowIso,
    substantiated: true,
    linkedImpactId: null,
    messages: [
      { id: 'gmsg_seed_1', sender: 'REPORTER', body: 'Quarterly air-quality logs requested.', createdAt: nowIso },
      { id: 'gmsg_seed_2', sender: 'OMBUDS:seed_system', body: `Uploaded verified audit ${seedVaultDoc.id}.`, createdAt: nowIso },
    ],
  });

  appendAudit(state, 'SYSTEM_SEEDED', { id: 'seed_system', role: 'SYSTEM', memberStateScope: 'ALL' }, {
    entities: state.entities.length,
    suppliers: state.suppliers.length,
    impacts: state.impacts.length,
    seedVaultDocId: seedVaultDoc.id,
  });

  return state;
}

module.exports = {
  FULL_ART10_CLAUSES,
  createInitialState,
};
