'use strict';

const {
  ensureSigningKeys,
  hashApiKey,
  hashPin,
  appendAudit,
} = require('./security');
const { ensureVaultState, storeVaultArtifact } = require('./vault-engine');
const { registerPartner, createAgreement, signAgreement } = require('./agreement-engine');
const { ingestTransaction, postAccrualJournal, lockPeriodAccrual } = require('./accrual-engine');
const { allocateMdfBudget, submitMdfClaim, reviewMdfClaim, submitSpaBillbackClaim } = require('./mdf-billback-engine');
const { ensureGovernanceState, generateSettlement, certifySettlement } = require('./settlement-engine');

const DEMO_KEYS = {
  ADMIN: 'rf_admin_demo_key_2026',
  CONTROLLER: 'rf_controller_demo_key_2026',
  CHANNEL_OPS: 'rf_channel_demo_key_2026',
  FINANCE_ANALYST: 'rf_analyst_demo_key_2026',
  PARTNER_MANAGER_VN: 'rf_vn_mgr_demo_key_2026',
  AUDITOR: 'rf_auditor_demo_key_2026',
};

function createSeedState() {
  const state = {
    meta: {
      product: 'RebateForge',
      version: '1.0.0',
      initializedAt: new Date().toISOString(),
    },
    apiKeys: [],
    partners: [],
    agreements: [],
    transactions: [],
    journalEntries: [],
    accrualLocks: [],
    mdfBudgets: [],
    mdfClaims: [],
    spaClaims: [],
    settlements: [],
    disputes: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVaultState(state);
  ensureGovernanceState(state);

  const roles = [
    {
      id: 'key_admin',
      name: 'Alicia Vance (VP Finance)',
      email: 'alicia.vance@rebateforge.io',
      role: 'ADMIN',
      partnerIds: null,
      raw: DEMO_KEYS.ADMIN,
    },
    {
      id: 'key_controller',
      name: 'Marcus Chen (Corporate Controller)',
      email: 'marcus.chen@rebateforge.io',
      role: 'CONTROLLER',
      partnerIds: null,
      raw: DEMO_KEYS.CONTROLLER,
    },
    {
      id: 'key_channel',
      name: 'Elena Rostova (Channel Ops Lead)',
      email: 'elena.rostova@rebateforge.io',
      role: 'CHANNEL_OPS',
      partnerIds: null,
      raw: DEMO_KEYS.CHANNEL_OPS,
    },
    {
      id: 'key_analyst',
      name: 'Devon Brooks (RevOps Analyst)',
      email: 'devon.brooks@rebateforge.io',
      role: 'FINANCE_ANALYST',
      partnerIds: null,
      raw: DEMO_KEYS.FINANCE_ANALYST,
    },
    {
      id: 'key_vn_mgr',
      name: 'Minh Nguyen (VN Partner Manager)',
      email: 'minh.nguyen@rebateforge.io',
      role: 'PARTNER_MANAGER',
      partnerIds: ['prt_saigon_vn'],
      raw: DEMO_KEYS.PARTNER_MANAGER_VN,
    },
    {
      id: 'key_auditor',
      name: 'Priya Patel (External CPA Auditor)',
      email: 'priya.patel@big4audit.io',
      role: 'AUDITOR',
      partnerIds: null,
      raw: DEMO_KEYS.AUDITOR,
    },
  ];

  for (const r of roles) {
    state.apiKeys.push({
      id: r.id,
      name: r.name,
      email: r.email,
      role: r.role,
      partnerIds: r.partnerIds,
      keyHash: hashApiKey(r.raw),
      keyPrefix: r.raw.slice(0, 12),
      active: true,
      createdAt: new Date().toISOString(),
    });
  }

  const channelActor = { id: 'key_channel', name: 'Elena Rostova (Channel Ops Lead)', role: 'CHANNEL_OPS' };
  const controllerActor = { id: 'key_controller', name: 'Marcus Chen (Corporate Controller)', role: 'CONTROLLER' };
  const analystActor = { id: 'key_analyst', name: 'Devon Brooks (RevOps Analyst)', role: 'FINANCE_ANALYST' };
  const adminActor = { id: 'key_admin', name: 'Alicia Vance (VP Finance)', role: 'ADMIN' };

  // 1. Partners
  registerPartner(
    state,
    {
      id: 'prt_apex_na',
      code: 'APEX-NA',
      name: 'Apex Industrial Supply NA',
      type: 'DISTRIBUTOR',
      region: 'NA',
      country: 'US',
      tier: 'PLATINUM',
      currency: 'USD',
      taxId: 'US-84-2910482',
      contactEmail: 'rebates@apexindustrial.example',
      priorYearBaselineCents: 40000000,
    },
    channelActor
  );
  registerPartner(
    state,
    {
      id: 'prt_nordic_eu',
      code: 'NORDIC-EU',
      name: 'Nordic Cloud Distributors EU',
      type: 'VAR',
      region: 'EU',
      country: 'SE',
      tier: 'GOLD',
      currency: 'EUR',
      taxId: 'SE556703748501',
      contactEmail: 'finance@nordicdist.example',
      priorYearBaselineCents: 20000000,
    },
    channelActor
  );
  registerPartner(
    state,
    {
      id: 'prt_saigon_vn',
      code: 'SAIGON-VN',
      name: 'Saigon Tech Resellers VN',
      type: 'RESELLER',
      region: 'APAC',
      country: 'VN',
      tier: 'SILVER',
      currency: 'USD',
      taxId: '0312456789',
      contactEmail: 'channel@saigontech.example',
      priorYearBaselineCents: 8000000,
    },
    channelActor
  );

  // 2. Historical Cleared Quarter (2026-Q3) for Apex NA — ready-to-pass gate demo
  createAgreement(
    state,
    {
      id: 'agr_apex_retro_q3',
      partnerId: 'prt_apex_na',
      name: 'Apex NA Q3 2026 Retroactive Volume Program',
      period: '2026-Q3',
      rebateType: 'RETROACTIVE_TIER',
      currency: 'USD',
      effectiveFrom: '2026-07-01',
      effectiveTo: '2026-09-30',
      tiers: [
        { label: 'Tier 1 Base', minCents: 0, maxCents: 10000000, rateBps: 200 },
        { label: 'Tier 2 Silver', minCents: 10000000, maxCents: 25000000, rateBps: 400 },
        { label: 'Tier 3 Platinum Cliff', minCents: 25000000, maxCents: null, rateBps: 600 },
      ],
      asc606ConstraintBps: 0,
      maxPayoutCents: 5000000,
      excludeSpaFromVolume: true,
    },
    channelActor
  );
  signAgreement(state, 'agr_apex_retro_q3', controllerActor, 'Approved for Q3 2026 channel plan');
  ingestTransaction(
    state,
    {
      id: 'txn_apex_q3_01',
      partnerId: 'prt_apex_na',
      period: '2026-Q3',
      invoiceNumber: 'INV-Q3-8801',
      sku: 'HW-CORE-500',
      txType: 'INVOICE',
      txDate: '2026-08-18',
      amountCents: 18000000,
      units: 180,
      idempotencyKey: 'seed-apex-q3-01',
    },
    analystActor
  );
  postAccrualJournal(state, { partnerId: 'prt_apex_na', period: '2026-Q3', memo: 'Q3 final ASC 606 accrual' }, analystActor);
  lockPeriodAccrual(state, { partnerId: 'prt_apex_na', period: '2026-Q3' }, controllerActor);
  const q3Stl = generateSettlement(
    state,
    { id: 'stl_apex_q3_01', partnerId: 'prt_apex_na', period: '2026-Q3', settlementMethod: 'CREDIT_MEMO' },
    analystActor
  );
  certifySettlement(state, q3Stl.id, controllerActor, 'Q3 2026 settlement reconciled and certified');

  // 3. Active Current Quarter (2026-Q4) Agreements
  createAgreement(
    state,
    {
      id: 'agr_apex_retro_q4',
      partnerId: 'prt_apex_na',
      name: 'Apex NA Q4 2026 Retroactive Volume Program',
      period: '2026-Q4',
      rebateType: 'RETROACTIVE_TIER',
      currency: 'USD',
      effectiveFrom: '2026-10-01',
      effectiveTo: '2026-12-31',
      tiers: [
        { label: 'Tier 1 Base', minCents: 0, maxCents: 10000000, rateBps: 200 },
        { label: 'Tier 2 Silver', minCents: 10000000, maxCents: 25000000, rateBps: 400 },
        { label: 'Tier 3 Platinum Cliff', minCents: 25000000, maxCents: null, rateBps: 600 },
      ],
      excludedSkus: ['PROMO-CLEARANCE'],
      asc606ConstraintBps: 500, // 5% variable-consideration constraint haircut
      maxPayoutCents: 5000000,
      excludeSpaFromVolume: true,
    },
    channelActor
  );
  signAgreement(state, 'agr_apex_retro_q4', controllerActor, 'Signed Q4 retroactive tier contract');

  createAgreement(
    state,
    {
      id: 'agr_apex_spa_q4',
      partnerId: 'prt_apex_na',
      name: 'Apex NA Q4 Ship-and-Debit SPA (Acme Mfg)',
      period: '2026-Q4',
      rebateType: 'SPA_BILLBACK',
      currency: 'USD',
      effectiveFrom: '2026-10-01',
      effectiveTo: '2026-12-31',
      spaItems: [
        {
          sku: 'HW-EDGE-900',
          authorizedEndCustomer: 'Acme Manufacturing',
          standardWholesaleCents: 120000,
          spaAuthorizedCents: 95000,
          maxUnits: 200,
        },
      ],
    },
    channelActor
  );
  signAgreement(state, 'agr_apex_spa_q4', controllerActor, 'Authorized competitive deal SPA');

  createAgreement(
    state,
    {
      id: 'agr_nordic_marginal_q4',
      partnerId: 'prt_nordic_eu',
      name: 'Nordic EU Q4 Marginal Stepped Rebate',
      period: '2026-Q4',
      rebateType: 'MARGINAL_TIER',
      currency: 'EUR',
      effectiveFrom: '2026-10-01',
      effectiveTo: '2026-12-31',
      tiers: [
        { label: 'Slab 1', minCents: 0, maxCents: 10000000, rateBps: 300 },
        { label: 'Slab 2', minCents: 10000000, maxCents: 30000000, rateBps: 500 },
        { label: 'Slab 3', minCents: 30000000, maxCents: null, rateBps: 750 },
      ],
      asc606ConstraintBps: 0,
      excludeSpaFromVolume: true,
    },
    channelActor
  );
  signAgreement(state, 'agr_nordic_marginal_q4', controllerActor, 'Signed Nordic EU marginal program');

  createAgreement(
    state,
    {
      id: 'agr_saigon_yoy_q4',
      partnerId: 'prt_saigon_vn',
      name: 'Saigon VN Q4 YoY Growth Accelerator',
      period: '2026-Q4',
      rebateType: 'YOY_GROWTH',
      currency: 'USD',
      effectiveFrom: '2026-10-01',
      effectiveTo: '2026-12-31',
      baselineCents: 8000000,
      targetGrowthBps: 1500, // +15% => $92,000 target
      kickerRateBps: 500, // 5% on incremental above $80k
      kickerAppliesTo: 'INCREMENTAL',
      asc606ConstraintBps: 0,
    },
    channelActor
  );
  signAgreement(state, 'agr_saigon_yoy_q4', controllerActor, 'Signed Saigon VN growth program');

  // 4. Q4 Transactions (Apex right near $250k cliff: $220k net eligible!)
  ingestTransaction(
    state,
    {
      id: 'txn_apex_q4_01',
      partnerId: 'prt_apex_na',
      period: '2026-Q4',
      invoiceNumber: 'INV-Q4-1001',
      sku: 'HW-CORE-500',
      txType: 'INVOICE',
      txDate: '2026-10-20',
      amountCents: 14000000,
      units: 140,
      idempotencyKey: 'seed-apex-q4-01',
    },
    analystActor
  );
  ingestTransaction(
    state,
    {
      id: 'txn_apex_q4_02',
      partnerId: 'prt_apex_na',
      period: '2026-Q4',
      invoiceNumber: 'INV-Q4-1042',
      sku: 'HW-CORE-500',
      txType: 'INVOICE',
      txDate: '2026-11-12',
      amountCents: 9000000,
      units: 90,
      idempotencyKey: 'seed-apex-q4-02',
    },
    analystActor
  );
  ingestTransaction(
    state,
    {
      id: 'txn_apex_q4_cm01',
      partnerId: 'prt_apex_na',
      period: '2026-Q4',
      invoiceNumber: 'CM-Q4-1099',
      sku: 'HW-CORE-500',
      txType: 'CREDIT_MEMO',
      txDate: '2026-11-22',
      amountCents: 1000000, // -$10,000 return clawback => net $220,000!
      units: 10,
      idempotencyKey: 'seed-apex-q4-cm01',
    },
    analystActor
  );
  ingestTransaction(
    state,
    {
      id: 'txn_nordic_q4_01',
      partnerId: 'prt_nordic_eu',
      period: '2026-Q4',
      invoiceNumber: 'EU-Q4-2001',
      sku: 'SW-ENT-LIC',
      txType: 'INVOICE',
      txDate: '2026-11-05',
      amountCents: 16000000, // €160,000 => €100k*3% (€3k) + €60k*5% (€3k) = €6,000
      units: 160,
      currency: 'EUR',
      idempotencyKey: 'seed-nordic-q4-01',
    },
    analystActor
  );
  ingestTransaction(
    state,
    {
      id: 'txn_saigon_q4_01',
      partnerId: 'prt_saigon_vn',
      period: '2026-Q4',
      invoiceNumber: 'VN-Q4-3001',
      sku: 'SW-PRO-BUNDLE',
      txType: 'INVOICE',
      txDate: '2026-11-15',
      amountCents: 10000000, // $100,000 vs $80,000 baseline (+25% >= +15%) => $20k * 5% = $1,000
      units: 200,
      idempotencyKey: 'seed-saigon-q4-01',
    },
    analystActor
  );

  // 5. MDF Budgets, Claims & SPA Billbacks
  allocateMdfBudget(
    state,
    {
      id: 'mdf_apex_q4',
      partnerId: 'prt_apex_na',
      period: '2026-Q4',
      currency: 'USD',
      allocatedCents: 2500000, // $25,000 Q4 MDF fund
      coPayReimbursementBps: 5000, // 50% co-op match
      claimDeadline: '2027-01-31',
    },
    channelActor
  );
  allocateMdfBudget(
    state,
    {
      id: 'mdf_nordic_q4',
      partnerId: 'prt_nordic_eu',
      period: '2026-Q4',
      currency: 'EUR',
      allocatedCents: 1500000,
      coPayReimbursementBps: 5000,
      claimDeadline: '2027-01-31',
    },
    channelActor
  );

  const apexClaim = submitMdfClaim(
    state,
    {
      id: 'mdfc_apex_expo',
      budgetId: 'mdf_apex_q4',
      partnerId: 'prt_apex_na',
      activityName: 'North America Industrial Automation Expo Booth',
      category: 'TRADESHOW',
      vendorName: 'McCormick Expo Services',
      vendorInvoiceNumber: 'EXPO-2026-7712',
      spendCents: 1200000, // $12,000 spend -> $6,000 reimbursable (50%)
      proofSummary: 'Booth photo, badge scan CSV (214 MQLs), paid wire receipt EXPO-2026-7712',
      submittedDate: '2026-11-28',
    },
    channelActor
  );
  reviewMdfClaim(state, apexClaim.id, 'APPROVED', controllerActor, 'PoP verified against booth receipt & MQL log');

  submitSpaBillbackClaim(
    state,
    {
      id: 'spa_apex_acme_01',
      agreementId: 'agr_apex_spa_q4',
      sku: 'HW-EDGE-900',
      endCustomer: 'Acme Manufacturing',
      distributorInvoiceNumber: 'POS-ACME-4410',
      shipDate: '2026-11-18',
      units: 40, // 40 * $250 = $10,000 billback
    },
    channelActor
  );

  // 6. Initial Q4 Accrual JE for Apex
  postAccrualJournal(
    state,
    { partnerId: 'prt_apex_na', period: '2026-Q4', memo: 'November 2026 ASC 606 variable-consideration accrual' },
    analystActor
  );

  // 7. Encrypted Vault Contract with 7-year IRS/SOX legal hold
  storeVaultArtifact(
    state,
    {
      id: 'rbdoc_apex_msa_q4',
      partnerId: 'prt_apex_na',
      referenceId: 'agr_apex_retro_q4',
      category: 'REBATE_CONTRACT',
      filename: 'Apex-NA-2026-Q4-Signed-Rebate-Schedule.txt',
      mimeType: 'text/plain',
      content: 'SIGNED REBATE SCHEDULE: Apex Industrial Supply NA | 2026-Q4 Retroactive Tiers 2%/4%/6% | Anti-SPA Stacking Active.',
      legalHold: true,
      retentionYears: 7,
    },
    adminActor
  );

  // 8. Seed Partner Portal Invite for Apex NA (PIN: 482910)
  state.portalInvites.push({
    id: 'inv_apex_q4',
    inviteCode: 'APEX-Q4-PORTAL',
    partnerId: 'prt_apex_na',
    partnerName: 'Apex Industrial Supply NA',
    contactEmail: 'rebates@apexindustrial.example',
    pinHash: hashPin('482910'),
    active: true,
    createdBy: adminActor.name,
    createdAt: new Date().toISOString(),
  });

  appendAudit(state, {
    action: 'factory.seed_completed',
    actor: adminActor,
    targetId: '78-rebateforge',
    details: { partners: state.partners.length, agreements: state.agreements.length },
  });

  return state;
}

module.exports = {
  DEMO_KEYS,
  createSeedState,
};
