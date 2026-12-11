'use strict';

const {
  ensureSigningKeys,
  ensurePortalSecret,
  hashPin,
  appendAudit,
} = require('./security');
const { ensureVaultState, storeVaultDocument } = require('./vault-engine');
const { createMisclassAssessment, certifyMisclassAssessment } = require('./misclass-engine');
const { ingestContractorInvoice, createPayoutBatch, certifyPayoutBatch } = require('./payout-engine');

function createSeededState() {
  const state = {
    version: '1.0.0',
    organization: {
      id: 'org_acme_global',
      name: 'Acme Cloud Labs Inc.',
      einMasked: '**-***8421',
      baseCurrency: 'USD',
      taxYear: 2026,
    },
    apiKeys: [
      { key: 'pf_admin_demo_key_2026', id: 'usr_admin', name: 'Sarah Chen (VP Finance)', role: 'ADMIN', scopedCountries: [] },
      { key: 'pf_controller_demo_key_2026', id: 'usr_controller', name: 'David Ross (Controller)', role: 'CONTROLLER', scopedCountries: [] },
      { key: 'pf_legal_demo_key_2026', id: 'usr_legal', name: 'Elena Vance (General Counsel)', role: 'LEGAL_COUNSEL', scopedCountries: [] },
      { key: 'pf_people_demo_key_2026', id: 'usr_people', name: 'Marcus Patel (People Ops)', role: 'PEOPLE_OPS', scopedCountries: [] },
      { key: 'pf_vn_mgr_demo_key_2026', id: 'usr_vn_mgr', name: 'Minh Nguyen (VN Country Mgr)', role: 'COUNTRY_MANAGER', scopedCountries: ['VN'] },
      { key: 'pf_auditor_demo_key_2026', id: 'usr_auditor', name: 'KPMG External Tax Auditor', role: 'AUDITOR', scopedCountries: [] },
    ],
    globalAuditFreeze: {
      active: false,
      reason: null,
      activatedBy: null,
      activatedAt: null,
    },
    contractors: [
      {
        id: 'ctr_us_maya',
        legalName: 'Maya Lin Consulting LLC',
        email: 'maya@lin-arch.example',
        country: 'US',
        entityType: 'ENTITY',
        isUsPerson: true,
        usSourcedServices: true,
        defaultCurrency: 'USD',
        annualContractValueCents: 14400000, // $144,000
        status: 'ACTIVE',
        taxForm: {
          id: 'taxf_maya_w9',
          formType: 'W9',
          tinType: 'EIN',
          tinMasked: '**-***4419',
          tinStatus: 'VERIFIED',
          irsBNoticeActive: false,
          legalNameOnForm: 'Maya Lin Consulting LLC',
          signedAt: '2026-01-08',
          expiresOn: null,
          submittedBy: 'usr_people',
          submittedAt: '2026-01-08T10:00:00.000Z',
        },
        misclassRiskTier: 'LOW',
        misclassScore: 10,
        misclassDetermination: 'SAFE_CONTRACTOR',
        misclassCertified: false,
        latestAssessmentId: null,
        createdAt: '2026-01-08T10:00:00.000Z',
      },
      {
        id: 'ctr_uk_oliver',
        legalName: 'Oliver Grant Tech Ltd',
        email: 'oliver@grant-uk.example',
        country: 'GB',
        entityType: 'ENTITY',
        isUsPerson: false,
        usSourcedServices: false,
        defaultCurrency: 'GBP',
        annualContractValueCents: 16500000, // $165,000
        status: 'ACTIVE',
        taxForm: {
          id: 'taxf_oliver_w8',
          formType: 'W8BEN_E',
          countryOfResidence: 'GB',
          foreignTinMasked: '***-9021',
          treatyClaimed: true,
          treatyArticle: 'US-UK Tax Treaty Art. 7 / Art. 14',
          signedAt: '2025-03-14',
          expiresOn: '2028-12-31',
          submittedBy: 'usr_people',
          submittedAt: '2025-03-14T10:00:00.000Z',
        },
        misclassRiskTier: 'CRITICAL',
        misclassScore: 82,
        misclassDetermination: 'INSIDE_IR35',
        misclassCertified: false,
        latestAssessmentId: null,
        createdAt: '2024-02-01T10:00:00.000Z',
      },
      {
        id: 'ctr_us_derek',
        legalName: 'Derek Vance Growth Advisory',
        email: 'derek@vance-growth.example',
        country: 'US',
        entityType: 'INDIVIDUAL',
        isUsPerson: true,
        usSourcedServices: true,
        defaultCurrency: 'USD',
        annualContractValueCents: 6000000, // $60,000
        status: 'ACTIVE',
        taxForm: null, // Missing W-9 -> triggers 24% IRS §3406 Backup Withholding!
        misclassRiskTier: 'LOW',
        misclassScore: 12,
        misclassDetermination: 'SAFE_CONTRACTOR',
        misclassCertified: false,
        latestAssessmentId: null,
        createdAt: '2026-03-01T10:00:00.000Z',
      },
      {
        id: 'ctr_vn_linh',
        legalName: 'Linh Tran Systems Studio',
        email: 'linh@saigon-dev.example',
        country: 'VN',
        entityType: 'INDIVIDUAL',
        isUsPerson: false,
        usSourcedServices: false,
        defaultCurrency: 'VND',
        annualContractValueCents: 7200000, // $72,000
        status: 'ACTIVE',
        taxForm: {
          id: 'taxf_linh_w8',
          formType: 'W8BEN',
          countryOfResidence: 'VN',
          foreignTinMasked: '***-8841',
          treatyClaimed: false,
          treatyArticle: 'Foreign-Source Services (IRC §862(a)(3))',
          signedAt: '2023-06-15',
          expiresOn: '2026-12-31', // Expiring within 30 days of 2026-12-06!
          submittedBy: 'usr_vn_mgr',
          submittedAt: '2023-06-15T09:00:00.000Z',
        },
        misclassRiskTier: 'LOW',
        misclassScore: 8,
        misclassDetermination: 'SAFE_CONTRACTOR',
        misclassCertified: false,
        latestAssessmentId: null,
        createdAt: '2023-06-15T09:00:00.000Z',
      },
    ],
    assessments: [],
    invoices: [],
    payoutBatches: [],
    journalEntries: [],
    taxFilings: [],
    waivers: [],
    disputes: [],
    portalInvites: [],
    revokedPortalJtis: {},
    webhooks: [],
    webhookDeliveries: [],
    lastRadarSweepAt: null,
    lastRadarSweep: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);
  ensureVaultState(state);

  const peopleActor = state.apiKeys[3];
  const legalActor = state.apiKeys[2];
  const controllerActor = state.apiKeys[1];
  const adminActor = state.apiKeys[0];

  // Seed Misclassification Assessments (Certified PFMC1 for Maya & Oliver)
  const mMaya = createMisclassAssessment(state, peopleActor, {
    id: 'mca_seed_maya',
    contractorId: 'ctr_us_maya',
    framework: 'US_IRS_DOL',
    annualSpendCents: 14400000,
    factors: {
      fixedSchedule: false,
      directSupervision: false,
      companyToolsProvided: false,
      noRightOfSubstitution: false,
      integratedIntoCoreTeam: false,
      singleClientShareBps: 3500,
      paidByTimeNotDeliverable: false,
      reimbursedExpenses: false,
      noOpportunityForProfitLoss: false,
      tenureMonths: 10,
      indefiniteTerm: false,
      receivesEmployeeBenefits: false,
      hasSalesContractAuthority: false,
      exclusiveNonCompete: false,
    },
    notes: 'Independent US LLC serving 3 enterprise clients on milestone deliverables.',
  });
  certifyMisclassAssessment(state, legalActor, mMaya.id, 'Verified independent status under IRS Common Law & DOL tests.');

  const mOliver = createMisclassAssessment(state, peopleActor, {
    id: 'mca_seed_oliver',
    contractorId: 'ctr_uk_oliver',
    framework: 'UK_IR35',
    annualSpendCents: 16500000,
    factors: {
      fixedSchedule: true,
      directSupervision: true,
      companyToolsProvided: true,
      noRightOfSubstitution: true,
      integratedIntoCoreTeam: true,
      singleClientShareBps: 10000,
      paidByTimeNotDeliverable: true,
      reimbursedExpenses: true,
      noOpportunityForProfitLoss: true,
      tenureMonths: 34,
      indefiniteTerm: true,
      receivesEmployeeBenefits: false,
      hasSalesContractAuthority: false,
      exclusiveNonCompete: true,
    },
    notes: 'UK Principal Engineer embedded full-time for 34 months without substitution rights.',
  });
  certifyMisclassAssessment(state, legalActor, mOliver.id, 'Classified INSIDE_IR35 — EOR conversion required before further contractor payouts.');

  // Seed Historical Certified Payout Batch (2026-10) for Maya & Derek (demonstrating 0% vs 24% IRS §3406 backup withholding)
  const invMayaOct = ingestContractorInvoice(state, peopleActor, {
    id: 'inv_seed_maya_oct',
    idempotencyKey: 'seed-maya-2026-10',
    contractorId: 'ctr_us_maya',
    period: '2026-10',
    milestoneTitle: 'Zero-Trust IAM Architecture Blueprint',
    invoiceNumber: 'MLC-2026-101',
    currency: 'USD',
    amountMinor: 1200000, // $12,000.00
  }).invoice;

  const invDerekOct = ingestContractorInvoice(state, peopleActor, {
    id: 'inv_seed_derek_oct',
    idempotencyKey: 'seed-derek-2026-10',
    contractorId: 'ctr_us_derek',
    period: '2026-10',
    milestoneTitle: 'Enterprise PLG Funnel Audit',
    invoiceNumber: 'DVG-2026-044',
    currency: 'USD',
    amountMinor: 500000, // $5,000.00 -> 24% ($1,200.00) backup withheld!
  }).invoice;

  const batchOct = createPayoutBatch(state, peopleActor, {
    id: 'pbat_seed_2026_10',
    period: '2026-10',
    title: 'October 2026 Global Contractor Settlement',
    invoiceIds: [invMayaOct.id, invDerekOct.id],
  });
  certifyPayoutBatch(state, controllerActor, batchOct.id);

  // Seed Pending Approved Invoice for Vietnam contractor (2026-11)
  ingestContractorInvoice(state, state.apiKeys[4], {
    id: 'inv_seed_linh_nov',
    idempotencyKey: 'seed-linh-2026-11',
    contractorId: 'ctr_vn_linh',
    period: '2026-11',
    milestoneTitle: 'Distributed Ledger Telemetry Pipeline',
    invoiceNumber: 'LTS-2026-118',
    currency: 'VND',
    amountMinor: 150000000, // 150,000,000 VND @ 39 microUSD = $5,850.00
  });

  // Seed 7-Year IRS Encrypted Vault Documents
  storeVaultDocument(state, peopleActor, {
    id: 'vdoc_seed_maya_w9',
    contractorId: 'ctr_us_maya',
    docType: 'W9',
    title: 'Signed Form W-9 (2026) — Maya Lin Consulting LLC',
    taxYear: 2026,
    content: 'IRS Form W-9 | Name: Maya Lin Consulting LLC | EIN: XX-XXX4419 | Status: Exempt/LLC | Signed: 2026-01-08',
    legalHold: true,
  });
  storeVaultDocument(state, state.apiKeys[4], {
    id: 'vdoc_seed_linh_w8',
    contractorId: 'ctr_vn_linh',
    docType: 'W8BEN',
    title: 'Signed Form W-8BEN (2023-2026) — Linh Tran',
    taxYear: 2026,
    content: 'IRS Form W-8BEN | Beneficial Owner: Linh Tran | Country: VN | Signed: 2023-06-15 | Expires: 2026-12-31',
    legalHold: true,
  });

  // Seed Salted-Scrypt PIN-Gated Contractor Portal Invites
  state.portalInvites.push(
    {
      id: 'pinv_maya_2026',
      inviteCode: 'MAYA-2026-PORTAL',
      contractorId: 'ctr_us_maya',
      contractorName: 'Maya Lin Consulting LLC',
      pinHash: hashPin('739204'),
      active: true,
      createdBy: adminActor.id,
      createdAt: new Date().toISOString(),
    },
    {
      id: 'pinv_linh_2026',
      inviteCode: 'LINH-2026-PORTAL',
      contractorId: 'ctr_vn_linh',
      contractorName: 'Linh Tran Systems Studio',
      pinHash: hashPin('518429'),
      active: true,
      createdBy: adminActor.id,
      createdAt: new Date().toISOString(),
    }
  );

  appendAudit(state, adminActor, 'system.seeded', 'org_acme_global', {
    contractors: state.contractors.length,
    certifiedBatches: 1,
  });

  return state;
}

module.exports = { createSeededState };
