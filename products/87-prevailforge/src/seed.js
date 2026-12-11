'use strict';

const { ensureSigningKeys, hashPin, appendAudit } = require('./security');
const { ensureVaultState, storeVaultDocument } = require('./vault-engine');
const {
  createProject,
  createSubcontractor,
  createWageDetermination,
  certifyWageDetermination,
  submitCertifiedPayroll,
  certifyPayroll,
} = require('./payroll-engine');
const { recordRapGfeRequest } = require('./ira-engine');

function createInitialState() {
  const state = {
    meta: { product: 'PrevailForge', version: '1.0.0', createdAt: new Date().toISOString() },
    governance: {
      auditFreezeActive: false,
      auditFreezeReason: null,
      auditFreezeUpdatedAt: null,
    },
    apiKeys: [
      { key: 'pf_admin_key', id: 'usr_admin', name: 'Platform Admin', email: 'admin@prevailforge.local', role: 'ADMIN', stateScope: 'ALL' },
      { key: 'pf_cfo_key', id: 'usr_cfo', name: 'Construction CFO', email: 'cfo@prevailforge.local', role: 'COMPLIANCE_CFO', stateScope: 'ALL' },
      { key: 'pf_mgr_key', id: 'usr_mgr', name: 'Labor Compliance Mgr', email: 'labor@prevailforge.local', role: 'LABOR_COMPLIANCE_MGR', stateScope: 'ALL' },
      { key: 'pf_eng_key', id: 'usr_eng', name: 'Project Field Engineer', email: 'eng@prevailforge.local', role: 'PROJECT_ENGINEER', stateScope: 'ALL' },
      { key: 'pf_ca_key', id: 'usr_ca', name: 'California DIR Specialist', email: 'ca.dir@prevailforge.local', role: 'STATE_COMPLIANCE_MGR', stateScope: ['CA'] },
      { key: 'pf_auditor_key', id: 'usr_aud', name: 'External DOL/IRS Auditor', email: 'auditor@prevailforge.local', role: 'AUDITOR', stateScope: 'ALL' },
    ],
    projects: [],
    subcontractors: [],
    wageDeterminations: [],
    payrolls: [],
    rapRequests: [],
    iraAttestations: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    radar: { lastSweepAt: null, history: [] },
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVaultState(state);

  const mgr = state.apiKeys[2];
  const cfo = state.apiKeys[1];
  const eng = state.apiKeys[3];

  // 1. Seeded California Utility-Scale Solar EPC (IRA 5x Tax Credit — COMPLIANT)
  const projCaSolar = createProject(state, mgr, {
    id: 'proj_ca_solar',
    projectCode: 'SOLAR-CA-250MW',
    name: 'Mojave 250MW Utility Solar & BESS EPC',
    stateCode: 'CA',
    county: 'Kern County',
    regimeCode: 'IRA_PWA',
    ownerAgency: 'SunGrid Clean Energy Holdings LLC',
    constructionStartYear: 2025,
    contractValueCents: '8500000000',
    taxCreditValueCents: '2550000000',
  });

  // 2. Seeded Texas Battery Storage EPC (IRA PWA — AT RISK, <15% apprentice ratio until GFE or apprentice payroll)
  const projTxBess = createProject(state, mgr, {
    id: 'proj_tx_bess',
    projectCode: 'BESS-TX-100MW',
    name: 'ERCOT West 100MW Grid Battery Storage',
    stateCode: 'TX',
    county: 'Pecos County',
    regimeCode: 'IRA_PWA',
    ownerAgency: 'LoneStar Storage Partners',
    constructionStartYear: 2025,
    contractValueCents: '4200000000',
    taxCreditValueCents: '1260000000',
  });

  // 3. Seeded New York Transit Substation (NYSDOL Article 8)
  const projNySub = createProject(state, mgr, {
    id: 'proj_ny_sub',
    projectCode: 'TRANSIT-NY-SUB4',
    name: 'Metro East Traction Power Substation #4',
    stateCode: 'NY',
    county: 'Queens County',
    regimeCode: 'NY_NYSDOL',
    ownerAgency: 'Metropolitan Transit Authority',
    constructionStartYear: 2026,
    contractValueCents: '3100000000',
    taxCreditValueCents: '0',
  });

  const subSolar = createSubcontractor(state, mgr, {
    id: 'sub_ca_elec',
    projectId: projCaSolar.id,
    legalName: 'Pacific Grid Electrical & Solar Inc.',
    ein: '94-3829104',
    tradeScope: 'High-Voltage Electrical & Inverter Commissioning',
    contactEmail: 'payroll@pacificgrid.example',
    tier: 1,
  });

  const subTx = createSubcontractor(state, mgr, {
    id: 'sub_tx_mech',
    projectId: projTxBess.id,
    legalName: 'Permian Industrial Mechanical LLC',
    ein: '75-6194022',
    tradeScope: 'BESS Enclosure & Cooling Piping',
    contactEmail: 'compliance@permianmech.example',
    tier: 1,
  });

  const subNy = createSubcontractor(state, mgr, {
    id: 'sub_ny_iron',
    projectId: projNySub.id,
    legalName: 'Empire Structural Steel & Iron Corp.',
    ein: '13-4810293',
    tradeScope: 'Structural Steel & Busbar Rigging',
    contactEmail: 'payroll@empiresteel.example',
    tier: 1,
  });

  const wdCa = createWageDetermination(state, mgr, {
    id: 'wd_ca_2026',
    projectId: projCaSolar.id,
    wdNumber: 'CA20260018',
    modNumber: 4,
    constructionType: 'HEAVY',
    effectiveDate: '2026-01-15',
    rates: [
      {
        craftCode: 'ELECTRICIAN_JW',
        craftTitle: 'Inside Wireman / Electrician (Journeyworker)',
        baseRateCents: 6000,
        fringeRateCents: 2500,
        apprenticeFringeCents: 2500,
        maxApprenticesPerJw: 1,
        defaultApprenticeStepBps: 6000,
      },
      {
        craftCode: 'LABORER_GRP1',
        craftTitle: 'Construction Laborer Group 1',
        baseRateCents: 4000,
        fringeRateCents: 1800,
        apprenticeFringeCents: 1800,
        maxApprenticesPerJw: 1,
        defaultApprenticeStepBps: 6500,
      },
    ],
  });
  certifyWageDetermination(state, cfo, wdCa.id);

  const wdTx = createWageDetermination(state, mgr, {
    id: 'wd_tx_2026',
    projectId: projTxBess.id,
    wdNumber: 'TX20260041',
    modNumber: 2,
    constructionType: 'HEAVY',
    effectiveDate: '2026-02-01',
    rates: [
      {
        craftCode: 'ELECTRICIAN_JW',
        craftTitle: 'Electrician (Heavy/Solar)',
        baseRateCents: 4400,
        fringeRateCents: 1400,
        apprenticeFringeCents: 1400,
        maxApprenticesPerJw: 1,
        defaultApprenticeStepBps: 6000,
      },
      {
        craftCode: 'IRONWORKER_JW',
        craftTitle: 'Structural Ironworker',
        baseRateCents: 4200,
        fringeRateCents: 1500,
        apprenticeFringeCents: 1500,
        maxApprenticesPerJw: 1,
        defaultApprenticeStepBps: 6500,
      },
    ],
  });
  certifyWageDetermination(state, cfo, wdTx.id);

  const wdNy = createWageDetermination(state, mgr, {
    id: 'wd_ny_2026',
    projectId: projNySub.id,
    wdNumber: 'NY20260009',
    modNumber: 1,
    constructionType: 'BUILDING',
    effectiveDate: '2026-01-01',
    rates: [
      {
        craftCode: 'IRONWORKER_JW',
        craftTitle: 'Structural Ironworker (Local 40)',
        baseRateCents: 5800,
        fringeRateCents: 3800,
        apprenticeFringeCents: 3800,
        maxApprenticesPerJw: 1,
        defaultApprenticeStepBps: 6000,
      },
    ],
  });
  certifyWageDetermination(state, cfo, wdNy.id);

  // Certified clean CA Solar payroll with 25% apprentice ratio (40h apprentice / 160h total -> 2500 bps >= 1500 bps)
  const prCa1 = submitCertifiedPayroll(state, eng, {
    id: 'wh347_ca_w1',
    projectId: projCaSolar.id,
    subcontractorId: subSolar.id,
    wdId: wdCa.id,
    weekEndingDate: '2026-10-03',
    statementOfComplianceSigned: true,
    signerName: 'Elena Vance',
    signerTitle: 'Controller, Pacific Grid Electrical',
    lines: [
      {
        workerId: 'W-101',
        workerName: 'Marcus Chen',
        craftCode: 'ELECTRICIAN_JW',
        isApprentice: false,
        straightHoursH: 4000,
        otHoursH: 0,
        dtHoursH: 0,
        paidBaseRateCents: 6000,
        paidBonaFideFringeCents: 2500,
        paidCashInLieuCents: 0,
      },
      {
        workerId: 'W-102',
        workerName: 'Sofia Alvarez',
        craftCode: 'ELECTRICIAN_JW',
        isApprentice: false,
        straightHoursH: 4000,
        otHoursH: 0,
        dtHoursH: 0,
        paidBaseRateCents: 6200,
        paidBonaFideFringeCents: 2300,
        paidCashInLieuCents: 0,
      },
      {
        workerId: 'W-103',
        workerName: 'Devon Brooks',
        craftCode: 'LABORER_GRP1',
        isApprentice: false,
        straightHoursH: 4000,
        otHoursH: 0,
        dtHoursH: 0,
        paidBaseRateCents: 4000,
        paidBonaFideFringeCents: 1800,
        paidCashInLieuCents: 0,
      },
      {
        workerId: 'W-104',
        workerName: 'Liam Patel',
        craftCode: 'ELECTRICIAN_JW',
        isApprentice: true,
        apprenticeRegId: 'CA-DAS-2025-88412',
        apprenticeStepBps: 6000,
        straightHoursH: 4000,
        otHoursH: 0,
        dtHoursH: 0,
        paidBaseRateCents: 3600,
        paidBonaFideFringeCents: 2500,
        paidCashInLieuCents: 0,
      },
    ],
  });
  certifyPayroll(state, cfo, prCa1.id);

  // TX BESS payroll with 0% apprentice hours and 4 workers (triggers both 15% ratio shortfall and 4-worker participation check until cured/GFE)
  const prTx1 = submitCertifiedPayroll(state, eng, {
    id: 'wh347_tx_w1',
    projectId: projTxBess.id,
    subcontractorId: subTx.id,
    wdId: wdTx.id,
    weekEndingDate: '2026-10-03',
    statementOfComplianceSigned: true,
    signerName: 'Ray Morales',
    signerTitle: 'Payroll Admin, Permian Mechanical',
    lines: [
      { workerId: 'T-201', workerName: 'Carlos Diaz', craftCode: 'ELECTRICIAN_JW', isApprentice: false, straightHoursH: 4000, otHoursH: 0, dtHoursH: 0, paidBaseRateCents: 4400, paidBonaFideFringeCents: 1400, paidCashInLieuCents: 0 },
      { workerId: 'T-202', workerName: 'Hannah Cole', craftCode: 'ELECTRICIAN_JW', isApprentice: false, straightHoursH: 4000, otHoursH: 0, dtHoursH: 0, paidBaseRateCents: 4400, paidBonaFideFringeCents: 1400, paidCashInLieuCents: 0 },
      { workerId: 'T-203', workerName: 'Jake Turner', craftCode: 'IRONWORKER_JW', isApprentice: false, straightHoursH: 4000, otHoursH: 0, dtHoursH: 0, paidBaseRateCents: 4200, paidBonaFideFringeCents: 1500, paidCashInLieuCents: 0 },
      { workerId: 'T-204', workerName: 'Omar Farooq', craftCode: 'IRONWORKER_JW', isApprentice: false, straightHoursH: 4000, otHoursH: 0, dtHoursH: 0, paidBaseRateCents: 4200, paidBonaFideFringeCents: 1500, paidCashInLieuCents: 0 },
    ],
  });
  certifyPayroll(state, cfo, prTx1.id);

  // Certified NY Substation payroll
  const prNy1 = submitCertifiedPayroll(state, eng, {
    id: 'wh347_ny_w1',
    projectId: projNySub.id,
    subcontractorId: subNy.id,
    wdId: wdNy.id,
    weekEndingDate: '2026-10-03',
    statementOfComplianceSigned: true,
    signerName: 'Denise Kowalski',
    signerTitle: 'Comptroller, Empire Steel',
    lines: [
      { workerId: 'N-301', workerName: 'Anthony Russo', craftCode: 'IRONWORKER_JW', isApprentice: false, straightHoursH: 4000, otHoursH: 400, dtHoursH: 0, paidBaseRateCents: 5800, paidBonaFideFringeCents: 3800, paidCashInLieuCents: 0 },
    ],
  });
  certifyPayroll(state, cfo, prNy1.id);

  // Record a valid RAP dispatch record on CA Solar
  recordRapGfeRequest(state, mgr, {
    id: 'rap_ca_demo',
    projectId: projCaSolar.id,
    subcontractorId: subSolar.id,
    rapName: 'IBEW Local 428 Kern County JATC',
    rapProgramId: 'CA-DAS-428-JATC',
    craftCode: 'ELECTRICIAN_JW',
    apprenticesRequested: 2,
    requestDate: '2026-09-15',
    responseStatus: 'APPROVED_DISPATCHED',
    businessDaysWaited: 2,
  });

  // Seeded Vault Record
  storeVaultDocument(state, mgr, {
    id: 'vdoc_seed_fringe_trust',
    subcontractorId: subSolar.id,
    projectId: projCaSolar.id,
    stateCode: 'CA',
    payrollId: prCa1.id,
    docType: 'BONA_FIDE_FRINGE_TRUST',
    title: 'Pacific Grid ERISA Health & Pension Trust Determination Letter (2026)',
    content: 'ERISA Trust Plan #0049218 - Annualized Employer Contribution Verified $25.00/hr across 2080h/yr.',
    legalHold: true,
    legalHoldReason: '7-Year IRS §45(b)(7) & DOL 29 CFR §5.5 Statutory Retention',
  });

  // Seeded Subcontractor Portal Invites
  state.portalInvites.push({
    id: 'inv_demo_sub_solar',
    projectId: projCaSolar.id,
    projectCode: projCaSolar.projectCode,
    subcontractorId: subSolar.id,
    subcontractorName: subSolar.legalName,
    stateCode: projCaSolar.stateCode,
    contactEmail: subSolar.contactEmail,
    pinHash: hashPin('742819'),
    active: true,
    createdAt: new Date().toISOString(),
  });
  state.portalInvites.push({
    id: 'inv_demo_sub_tx',
    projectId: projTxBess.id,
    projectCode: projTxBess.projectCode,
    subcontractorId: subTx.id,
    subcontractorName: subTx.legalName,
    stateCode: projTxBess.stateCode,
    contactEmail: subTx.contactEmail,
    pinHash: hashPin('519204'),
    active: true,
    createdAt: new Date().toISOString(),
  });

  appendAudit(state, {
    action: 'system.seeded',
    actor: { name: 'system', role: 'SYSTEM' },
    details: { projects: state.projects.length, payrolls: state.payrolls.length },
  });

  return state;
}

module.exports = { createInitialState };
