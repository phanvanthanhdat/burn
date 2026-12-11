'use strict';

const { ensureSigningKeys, hashApiKey, appendAudit } = require('./security');
const { computeMateriality, createEntity, createAccount, createControl } = require('./scoping-engine');
const { recordWalkthrough, reviewWalkthrough, recordTestRun, reviewTestRun } = require('./testing-engine');
const { logDeficiency } = require('./deficiency-engine');
const { storeVaultArtifact } = require('./vault-engine');
const { createAuditorPortalInvite } = require('./governance-engine');

const DEMO_API_KEYS = [
  {
    rawKey: 'sox_adm_demo_master_key_0001',
    id: 'key_admin',
    name: 'Elena Vance (VP Compliance Admin)',
    email: 'elena.vance@novacloud.io',
    role: 'admin',
    entityIds: null,
  },
  {
    rawKey: 'sox_cfo_demo_exec_key_0002',
    id: 'key_cfo',
    name: 'Marcus Sterling (CFO)',
    email: 'marcus.sterling@novacloud.io',
    role: 'cfo_approver',
    entityIds: null,
  },
  {
    rawKey: 'sox_ia_demo_manager_key_0003',
    id: 'key_ia',
    name: 'Priya Nair (Internal Audit Manager)',
    email: 'priya.nair@novacloud.io',
    role: 'ia_manager',
    entityIds: null,
  },
  {
    rawKey: 'sox_ctl_demo_owner_key_0004',
    id: 'key_owner',
    name: 'Daniel Cho (Revenue Controller)',
    email: 'daniel.cho@novacloud.io',
    role: 'control_owner',
    entityIds: null,
  },
  {
    rawKey: 'sox_aud_demo_ext_key_0005',
    id: 'key_ext_auditor',
    name: 'Claire Bennett (Big-4 PCAOB Partner)',
    email: 'claire.bennett@big4-audit.example',
    role: 'external_auditor',
    entityIds: null,
  },
  {
    rawKey: 'sox_obs_vn_only_key_0006',
    id: 'key_vn_observer',
    name: 'Minh Tran (VN Subsidiary Finance Observer)',
    email: 'minh.tran@novacloud.vn',
    role: 'entity_observer',
    entityIds: ['ent_vn_eng'],
  },
];

function createInitialState() {
  const state = {
    organization: {
      name: 'NovaCloud Inc. (Series D Pre-IPO SOX 404 Program)',
      ticker: 'NVCL (Pre-IPO)',
      fiscalYearEnd: '12-31',
      framework: 'COSO 2013 + PCAOB AS 2201',
    },
    activePeriod: '2026-FY',
    apiKeys: DEMO_API_KEYS.map((k) => ({
      id: k.id,
      name: k.name,
      email: k.email,
      role: k.role,
      entityIds: k.entityIds,
      keyHash: hashApiKey(k.rawKey),
      active: true,
    })),
    materiality: {},
    entities: [],
    accounts: [],
    controls: [],
    walkthroughs: [],
    testRuns: [],
    deficiencies: [],
    subCertifications: [],
    waivers: [],
    pbcRequests: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    governance: {
      lockedPeriods: [],
      auditFreeze: { active: false, reason: 'Normal operations', updatedBy: 'system', updatedAt: new Date().toISOString() },
    },
    radar: { lastRunAt: null, sweeps: [] },
    auditLog: [],
  };

  ensureSigningKeys(state);

  // 1. Quantitative Materiality ($120M SaaS revenue -> OM 1% = $1.2M, PM 75% = $900k, SAD 5% = $60k)
  state.materiality['2026-FY'] = computeMateriality({
    period: '2026-FY',
    benchmark: 'REVENUE',
    baseCents: 12000000000, // $120,000,000.00
    overallBps: 100, // 1.00% -> $1,200,000.00
    performanceRatioBps: 7500, // 75% -> $900,000.00
    sadRatioBps: 500, // 5% -> $60,000.00
  });
  state.materiality['2026-Q3'] = computeMateriality({
    period: '2026-Q3',
    benchmark: 'REVENUE',
    baseCents: 12000000000,
    overallBps: 100,
    performanceRatioBps: 7500,
    sadRatioBps: 500,
  });

  // 2. Entities
  createEntity(
    state,
    {
      id: 'ent_us_hq',
      name: 'NovaCloud Inc. (US HQ)',
      country: 'US',
      erpSystem: 'NetSuite OneWorld',
      revenueCents: 8400000000,
      pretaxIncomeCents: 1450000000,
      totalAssetsCents: 16200000000,
      inScopeTier: 'FULL_SCOPE',
    },
    'system'
  );
  createEntity(
    state,
    {
      id: 'ent_eu_de',
      name: 'NovaCloud GmbH (Germany)',
      country: 'DE',
      erpSystem: 'NetSuite OneWorld',
      revenueCents: 2100000000,
      pretaxIncomeCents: 280000000,
      totalAssetsCents: 3100000000,
      inScopeTier: 'FULL_SCOPE',
    },
    'system'
  );
  createEntity(
    state,
    {
      id: 'ent_uk_sales',
      name: 'NovaCloud UK Ltd',
      country: 'GB',
      erpSystem: 'NetSuite OneWorld',
      revenueCents: 1500000000,
      pretaxIncomeCents: 190000000,
      totalAssetsCents: 1850000000,
      inScopeTier: 'SPECIFIC_SCOPE',
    },
    'system'
  );
  createEntity(
    state,
    {
      id: 'ent_vn_eng',
      name: 'NovaCloud Vietnam Engineering Center',
      country: 'VN',
      erpSystem: 'NetSuite OneWorld',
      revenueCents: 0,
      pretaxIncomeCents: 45000000,
      totalAssetsCents: 620000000,
      inScopeTier: 'SPECIFIC_SCOPE',
    },
    'system'
  );

  // 3. Financial Statement Accounts (FSLA)
  createAccount(
    state,
    {
      id: 'fsla_rev',
      code: '4000',
      name: 'SaaS Subscription Revenue (ASC 606)',
      entityId: 'ent_us_hq',
      period: '2026-FY',
      balanceCents: 8400000000,
      fraudRisk: true,
      complexAccounting: true,
      assertions: ['EXISTENCE_OCCURRENCE', 'COMPLETENESS', 'VALUATION_ALLOCATION'],
    },
    'system'
  );
  createAccount(
    state,
    {
      id: 'fsla_defrev',
      code: '2400',
      name: 'Deferred Revenue & Contract Liabilities',
      entityId: 'ent_us_hq',
      period: '2026-FY',
      balanceCents: 3650000000,
      complexAccounting: true,
      assertions: ['COMPLETENESS', 'VALUATION_ALLOCATION'],
    },
    'system'
  );
  createAccount(
    state,
    {
      id: 'fsla_ap',
      code: '2100',
      name: 'Cloud Hosting COGS & Accrued AP',
      entityId: 'ent_eu_de',
      period: '2026-FY',
      balanceCents: 1180000000,
      assertions: ['COMPLETENESS', 'VALUATION_ALLOCATION'],
    },
    'system'
  );
  createAccount(
    state,
    {
      id: 'fsla_sbc',
      code: '6200',
      name: 'Payroll & Stock-Based Compensation (ASC 718)',
      entityId: 'ent_us_hq',
      period: '2026-FY',
      balanceCents: 2940000000,
      complexAccounting: true,
      assertions: ['EXISTENCE_OCCURRENCE', 'VALUATION_ALLOCATION', 'PRESENTATION_DISCLOSURE'],
    },
    'system'
  );
  createAccount(
    state,
    {
      id: 'fsla_vn_cost',
      code: '5400',
      name: 'VN R&D Cost-Plus Payroll & Capex',
      entityId: 'ent_vn_eng',
      period: '2026-FY',
      balanceCents: 520000000,
      relatedPartyFlag: true,
      assertions: ['COMPLETENESS', 'VALUATION_ALLOCATION'],
    },
    'system'
  );

  // 4. Risk & Control Matrix (RCM) — 2 ITGCs + 6 Business Process Controls
  createControl(
    state,
    {
      id: 'CTL-ITGC-01',
      code: 'ITGC-AC-01',
      title: 'Quarterly NetSuite ERP & Billing Privileged User Access Review',
      description: 'IT Security and Finance jointly review all NetSuite admin and billing roles quarterly and revoke terminated/excess users within 24h.',
      entityId: 'ent_us_hq',
      period: '2026-FY',
      processArea: 'ITGC_ACCESS_CHANGE',
      cosoComponent: 'CONTROL_ACTIVITIES',
      controlType: 'ITGC',
      frequency: 'QUARTERLY',
      riskRating: 'HIGH',
      nature: 'DETECTIVE',
      isKey: true,
      ownerEmail: 'secops@novacloud.io',
      reviewerEmail: 'elena.vance@novacloud.io',
    },
    'system'
  );

  createControl(
    state,
    {
      id: 'CTL-ITGC-02',
      code: 'ITGC-CM-02',
      title: 'ERP & Billing Engine Change Management Dual-Approval Gate',
      description: 'All production NetSuite scripts and billing logic deployments require peer code review, UAT sign-off, and non-developer release promotion.',
      entityId: 'ent_us_hq',
      period: '2026-FY',
      processArea: 'ITGC_ACCESS_CHANGE',
      cosoComponent: 'CONTROL_ACTIVITIES',
      controlType: 'ITGC',
      frequency: 'MONTHLY',
      riskRating: 'HIGH',
      nature: 'PREVENTIVE',
      isKey: true,
      ownerEmail: 'devops@novacloud.io',
      reviewerEmail: 'elena.vance@novacloud.io',
    },
    'system'
  );

  createControl(
    state,
    {
      id: 'CTL-REV-01',
      code: 'O2C-REV-01',
      title: 'Automated ASC 606 Deferred-to-Recognized Revenue Schedule Posting',
      description: 'NetSuite ARM automatically amortizes subscription contracts daily across service period based on locked Salesforce order start/end dates.',
      entityId: 'ent_us_hq',
      accountId: 'fsla_rev',
      period: '2026-FY',
      processArea: 'O2C_REVENUE',
      cosoComponent: 'CONTROL_ACTIVITIES',
      controlType: 'AUTOMATED',
      frequency: 'AUTOMATED',
      riskRating: 'HIGH',
      nature: 'PREVENTIVE',
      isKey: true,
      assertions: ['EXISTENCE_OCCURRENCE', 'VALUATION_ALLOCATION'],
      ipeSourceReport: 'NetSuite ARM Revenue Waterfall Schedule (Saved Search #NS-ARM-406)',
      itgcDependencyIds: ['CTL-ITGC-01', 'CTL-ITGC-02'],
      ownerEmail: 'daniel.cho@novacloud.io',
      reviewerEmail: 'marcus.sterling@novacloud.io',
    },
    'system'
  );

  createControl(
    state,
    {
      id: 'CTL-REV-02',
      code: 'O2C-REV-02',
      title: 'Enterprise SaaS Contract Non-Standard Term Technical Accounting Review (MRC)',
      description: 'Revenue Controller reviews all enterprise contracts > $100k ACV for non-standard SLA credits, termination clauses, and SSP allocation.',
      entityId: 'ent_us_hq',
      accountId: 'fsla_defrev',
      period: '2026-FY',
      processArea: 'O2C_REVENUE',
      cosoComponent: 'CONTROL_ACTIVITIES',
      controlType: 'IT_DEPENDENT_MANUAL',
      frequency: 'MONTHLY',
      riskRating: 'HIGH',
      nature: 'DETECTIVE',
      isKey: true,
      isManagementReviewControl: true,
      precisionCents: 10000000, // $100,000 investigation threshold (< $900k PM)
      assertions: ['COMPLETENESS', 'VALUATION_ALLOCATION'],
      ipeSourceReport: 'Salesforce Closed-Won >$100k Bookings Export (SFDC-RPT-606)',
      itgcDependencyIds: ['CTL-ITGC-01'],
      ownerEmail: 'daniel.cho@novacloud.io',
      reviewerEmail: 'marcus.sterling@novacloud.io',
    },
    'system'
  );

  createControl(
    state,
    {
      id: 'CTL-R2R-01',
      code: 'R2R-JE-01',
      title: 'Manual Journal Entry Dual-Control Segregation & Supporting Evidence Review',
      description: 'Every manual journal entry posted in NetSuite requires an independent Controller approval with attached calculation workpaper.',
      entityId: 'ent_us_hq',
      accountId: 'fsla_rev',
      period: '2026-FY',
      processArea: 'R2R_CLOSE',
      cosoComponent: 'CONTROL_ACTIVITIES',
      controlType: 'IT_DEPENDENT_MANUAL',
      frequency: 'MONTHLY',
      riskRating: 'HIGH',
      nature: 'PREVENTIVE',
      isKey: true,
      assertions: ['EXISTENCE_OCCURRENCE', 'COMPLETENESS', 'VALUATION_ALLOCATION'],
      ipeSourceReport: 'NetSuite Manual JE Population Audit Trail (#NS-JE-901)',
      itgcDependencyIds: ['CTL-ITGC-01'],
      ownerEmail: 'daniel.cho@novacloud.io',
      reviewerEmail: 'marcus.sterling@novacloud.io',
    },
    'system'
  );

  createControl(
    state,
    {
      id: 'CTL-P2P-01',
      code: 'P2P-AP-01',
      title: 'Monthly Cloud Infrastructure Accrual & Unbilled AWS/GCP Reconciliation',
      description: 'EU Finance reconciles AWS/GCP CUR usage statements against posted invoices and books unbilled accruals above $25k.',
      entityId: 'ent_eu_de',
      accountId: 'fsla_ap',
      period: '2026-FY',
      processArea: 'P2P_PROCUREMENT',
      cosoComponent: 'CONTROL_ACTIVITIES',
      controlType: 'MANUAL',
      frequency: 'MONTHLY',
      riskRating: 'MODERATE',
      nature: 'DETECTIVE',
      isKey: true,
      isManagementReviewControl: true,
      precisionCents: 2500000, // $25,000
      assertions: ['COMPLETENESS', 'VALUATION_ALLOCATION'],
      ownerEmail: 'eu.controller@novacloud.io',
      reviewerEmail: 'marcus.sterling@novacloud.io',
    },
    'system'
  );

  createControl(
    state,
    {
      id: 'CTL-PAY-01',
      code: 'PAY-SBC-01',
      title: 'Quarterly ASC 718 Stock-Based Compensation Expense & Cap Table Tie-Out',
      description: 'Finance reconciles equity grant vesting schedules and 409A fair value inputs to quarterly SBC journal entries.',
      entityId: 'ent_us_hq',
      accountId: 'fsla_sbc',
      period: '2026-FY',
      processArea: 'PAYROLL_EQUITY',
      cosoComponent: 'CONTROL_ACTIVITIES',
      controlType: 'MANUAL',
      frequency: 'QUARTERLY',
      riskRating: 'MODERATE',
      nature: 'DETECTIVE',
      isKey: true,
      assertions: ['VALUATION_ALLOCATION', 'PRESENTATION_DISCLOSURE'],
      ownerEmail: 'daniel.cho@novacloud.io',
      reviewerEmail: 'marcus.sterling@novacloud.io',
    },
    'system'
  );

  createControl(
    state,
    {
      id: 'CTL-VN-01',
      code: 'VN-RD-01',
      title: 'Vietnam R&D Center Monthly Payroll & Intercompany Cost-Plus Reconciliation',
      description: 'VN Finance Manager reconciles payroll register and local statutory filings to the monthly intercompany cost-plus recharge invoice.',
      entityId: 'ent_vn_eng',
      accountId: 'fsla_vn_cost',
      period: '2026-FY',
      processArea: 'R2R_CLOSE',
      cosoComponent: 'CONTROL_ACTIVITIES',
      controlType: 'MANUAL',
      frequency: 'MONTHLY',
      riskRating: 'LOW',
      nature: 'DETECTIVE',
      isKey: true,
      assertions: ['COMPLETENESS', 'VALUATION_ALLOCATION'],
      ownerEmail: 'minh.tran@novacloud.vn',
      reviewerEmail: 'daniel.cho@novacloud.io',
    },
    'system'
  );

  // 5. Encrypted 7-Year Workpaper Vault Artifacts
  const wp1 = storeVaultArtifact(
    state,
    {
      id: 'soxwp_itgc_uar_q3',
      entityId: 'ent_us_hq',
      controlId: 'CTL-ITGC-01',
      period: '2026-FY',
      category: 'ITGC_UAR_EVIDENCE',
      filename: 'Q3-2026-NetSuite-UAR-Population-Signoff.txt',
      content: 'Population: 42 active NetSuite admin/finance users. 2 terminated contractors revoked within 4 hours. Signed by CISO & Controller.',
      legalHold: true,
      retentionYears: 7,
    },
    'elena.vance@novacloud.io'
  );

  const wp2 = storeVaultArtifact(
    state,
    {
      id: 'soxwp_arm_walkthrough',
      entityId: 'ent_us_hq',
      controlId: 'CTL-REV-01',
      period: '2026-FY',
      category: 'WALKTHROUGH_EVIDENCE',
      filename: 'ASC606-ARM-Walkthrough-Contract-98412.txt',
      content: 'Walkthrough traced Contract #98412 ($480,000 ACV, 24-month term) from Salesforce Opp -> NetSuite ARM -> GL 4000 ($20,000/mo exact). IPE completeness & accuracy verified.',
      legalHold: false,
      retentionYears: 7,
    },
    'daniel.cho@novacloud.io'
  );

  // 6. Seed Certified Walkthroughs & Certified TOE Runs (so ITGCs + most key controls are EFFECTIVE)
  const effectiveSeedControls = [
    { id: 'CTL-ITGC-01', sample: 2, ipe: false },
    { id: 'CTL-ITGC-02', sample: 5, ipe: false },
    { id: 'CTL-REV-01', sample: 1, ipe: true },
    { id: 'CTL-REV-02', sample: 5, ipe: true },
    { id: 'CTL-R2R-01', sample: 5, ipe: true },
    { id: 'CTL-PAY-01', sample: 2, ipe: false },
    { id: 'CTL-VN-01', sample: 2, ipe: false },
  ];

  for (const item of effectiveSeedControls) {
    const wt = recordWalkthrough(
      state,
      {
        controlId: item.id,
        period: '2026-FY',
        transactionRef: `TXN-${item.id}-2026`,
        ipeVerified: item.ipe,
        evidenceArtifactIds: [wp1.id, wp2.id],
        designConclusion: 'EFFECTIVE',
      },
      'daniel.cho@novacloud.io'
    );
    reviewWalkthrough(state, wt.id, { notes: 'Verified design effectiveness & IPE controls' }, 'priya.nair@novacloud.io');

    const toe = recordTestRun(
      state,
      {
        controlId: item.id,
        period: '2026-FY',
        phase: 'YEAR_END',
        testedSampleCount: item.sample,
        exceptionsCount: 0,
        ipeCompletenessChecked: item.ipe,
        ipeAccuracyChecked: item.ipe,
        evidenceArtifactIds: [wp1.id],
        conclusion: 'EFFECTIVE',
        notes: 'Zero exceptions observed across PCAOB sample.',
      },
      'priya.nair@novacloud.io'
    );
    reviewTestRun(state, toe.id, { notes: 'Independent senior review passed' }, 'elena.vance@novacloud.io');
  }

  // CTL-P2P-01 has a realistic operating exception (1 missing accrual sign-off -> Significant Deficiency under remediation)
  const wtP2p = recordWalkthrough(
    state,
    {
      controlId: 'CTL-P2P-01',
      period: '2026-FY',
      transactionRef: 'TXN-P2P-2026-08',
      ipeVerified: false,
      designConclusion: 'EFFECTIVE',
    },
    'eu.controller@novacloud.io'
  );
  reviewWalkthrough(state, wtP2p.id, { notes: 'Design effective' }, 'priya.nair@novacloud.io');

  const toeP2p = recordTestRun(
    state,
    {
      controlId: 'CTL-P2P-01',
      period: '2026-FY',
      phase: 'INTERIM',
      testedSampleCount: 3,
      exceptionsCount: 1,
      conclusion: 'INEFFECTIVE',
      notes: '1 of 3 monthly cloud accrual reconciliations lacked CFO sign-off before close cutoff.',
    },
    'priya.nair@novacloud.io'
  );
  reviewTestRun(state, toeP2p.id, { notes: 'Exception confirmed; logged as deficiency' }, 'elena.vance@novacloud.io');

  // 7. Seed 1 Open Significant Deficiency on CTL-P2P-01 (Exposure $950,000 >= $900,000 PM, < $1.2M OM -> SD)
  logDeficiency(
    state,
    {
      id: 'def_p2p_accrual_01',
      controlId: 'CTL-P2P-01',
      accountId: 'fsla_ap',
      period: '2026-FY',
      deficiencyType: 'OPERATING',
      title: 'Delayed CFO review sign-off on Q3 AWS unbilled cloud accrual',
      rootCause: 'Close checklist lacked hard ERP posting lock pending secondary review.',
      remediationPlan: 'Enforce NetSuite accrual approval workflow and re-test 2 consecutive monthly closes.',
      maxPotentialMisstatementCents: 95000000, // $950,000 -> SD (>= $900k PM, < $1.2M OM)
      likelihood: 'REASONABLY_POSSIBLE',
      prudentOfficialFlag: true,
    },
    'priya.nair@novacloud.io'
  );

  // 8. Seed External Big-4 Auditor Portal Invite (PIN: 404900)
  createAuditorPortalInvite(
    state,
    {
      id: 'audinv_big4_fy26',
      firmName: 'Deloitte & Touche LLP (PCAOB ICFR Team)',
      auditorEmail: 'claire.bennett@big4-audit.example',
      period: '2026-FY',
      entityIds: ['ent_us_hq', 'ent_eu_de', 'ent_uk_sales', 'ent_vn_eng'],
      pin: '404900',
    },
    'elena.vance@novacloud.io'
  );

  // 9. Seed 1 Open PBC Request from Big-4 Auditor
  state.pbcRequests.push({
    id: 'pbc_rev_ipe_001',
    period: '2026-FY',
    entityId: 'ent_us_hq',
    controlId: 'CTL-REV-01',
    subject: 'IPE Parameter Screenshot for Saved Search #NS-ARM-406',
    question: 'Please confirm report query parameters and record-count tie-out to Trial Balance GL 4000 for Q3/Q4.',
    status: 'OPEN',
    askedBy: 'Deloitte & Touche LLP (claire.bennett@big4-audit.example)',
    askedAt: new Date().toISOString(),
    response: null,
    respondedBy: null,
    respondedAt: null,
  });

  appendAudit(state, {
    action: 'workspace.seeded',
    actor: 'system',
    targetId: '2026-FY',
    details: { organization: state.organization.name, controls: state.controls.length },
  });

  return state;
}

module.exports = {
  DEMO_API_KEYS,
  createInitialState,
};
