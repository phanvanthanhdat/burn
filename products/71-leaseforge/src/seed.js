'use strict';

const { ensureSigningKeys, hashApiKey } = require('./security');
const { registerEntity, createLease } = require('./schedule-engine');
const { ensureVaultState, storeVaultArtifact } = require('./vault-engine');

const DEMO_KEYS = {
  admin: 'lf_adm_demo_admin_key_71leaseforge',
  cfo: 'lf_cfo_demo_cfo_key_71leaseforge',
  controller: 'lf_ctl_demo_controller_key_71leaseforge',
  accountant: 'lf_acc_demo_accountant_key_71leaseforge',
  auditor: 'lf_aud_demo_auditor_key_71leaseforge',
  readonly: 'lf_ro_demo_readonly_key_71leaseforge',
};

function createDemoState() {
  const state = {
    version: '1.0.0',
    entities: [],
    leases: [],
    periodCloses: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    radarHistory: [],
    auditLog: [],
    apiKeys: [
      {
        id: 'key_demo_admin',
        name: 'Demo Admin',
        role: 'admin',
        entityIds: [],
        keyPrefix: DEMO_KEYS.admin.slice(0, 12),
        keyHash: hashApiKey(DEMO_KEYS.admin),
        revoked: false,
        createdBy: 'seed',
        createdAt: '2026-01-01T00:00:00.000Z',
      },
      {
        id: 'key_demo_cfo',
        name: 'Elena Vance (CFO)',
        role: 'cfo',
        entityIds: [],
        keyPrefix: DEMO_KEYS.cfo.slice(0, 12),
        keyHash: hashApiKey(DEMO_KEYS.cfo),
        revoked: false,
        createdBy: 'seed',
        createdAt: '2026-01-01T00:00:00.000Z',
      },
      {
        id: 'key_demo_controller',
        name: 'Marcus Chen (Controller)',
        role: 'controller',
        entityIds: ['ent_us_hq', 'ent_eu_sub'],
        keyPrefix: DEMO_KEYS.controller.slice(0, 12),
        keyHash: hashApiKey(DEMO_KEYS.controller),
        revoked: false,
        createdBy: 'seed',
        createdAt: '2026-01-01T00:00:00.000Z',
      },
      {
        id: 'key_demo_accountant',
        name: 'Priya Nair (Senior Accountant)',
        role: 'accountant',
        entityIds: ['ent_us_hq'],
        keyPrefix: DEMO_KEYS.accountant.slice(0, 12),
        keyHash: hashApiKey(DEMO_KEYS.accountant),
        revoked: false,
        createdBy: 'seed',
        createdAt: '2026-01-01T00:00:00.000Z',
      },
      {
        id: 'key_demo_auditor',
        name: 'KPMG External Audit Liaison',
        role: 'auditor',
        entityIds: ['ent_us_hq'],
        keyPrefix: DEMO_KEYS.auditor.slice(0, 12),
        keyHash: hashApiKey(DEMO_KEYS.auditor),
        revoked: false,
        createdBy: 'seed',
        createdAt: '2026-01-01T00:00:00.000Z',
      },
      {
        id: 'key_demo_readonly',
        name: 'FP&A Viewer',
        role: 'readonly',
        entityIds: ['ent_us_hq'],
        keyPrefix: DEMO_KEYS.readonly.slice(0, 12),
        keyHash: hashApiKey(DEMO_KEYS.readonly),
        revoked: false,
        createdBy: 'seed',
        createdAt: '2026-01-01T00:00:00.000Z',
      },
    ],
  };

  ensureSigningKeys(state);
  ensureVaultState(state);

  registerEntity(
    state,
    {
      id: 'ent_us_hq',
      name: 'Acme Cloud Inc. (US GAAP)',
      currency: 'USD',
      defaultStandard: 'ASC_842',
      fiscalYearEndMonth: 12,
      leaseLiabilityCovenantCapCents: 350000000, // $3.5M covenant cap
      materialModificationThresholdCents: 2500000, // $25k SoD threshold
    },
    'seed'
  );

  registerEntity(
    state,
    {
      id: 'ent_eu_sub',
      name: 'Acme Cloud GmbH (IFRS 16)',
      currency: 'EUR',
      defaultStandard: 'IFRS_16',
      fiscalYearEndMonth: 12,
      leaseLiabilityCovenantCapCents: 150000000, // EUR 1.5M cap
      materialModificationThresholdCents: 2000000,
    },
    'seed'
  );

  // 1. ASC 842 Operating Lease: SF HQ Office (60 months, 2 months rent-free, 3% annual escalation, IDC + TI allowance)
  const sfOffice = createLease(
    state,
    {
      id: 'lse_sf_hq',
      entityId: 'ent_us_hq',
      contractCode: 'US-HQ-2026-001',
      name: 'San Francisco HQ — 548 Market St Floor 9',
      lessorName: 'Pacific Tower REIT LLC',
      assetClass: 'REAL_ESTATE',
      standard: 'ASC_842',
      commencementDate: '2026-01-01',
      termMonths: 60,
      monthlyPaymentCents: 2500000, // $25,000/mo
      rentFreeMonths: 2,
      annualEscalationBps: 300, // 3.00% annual escalation
      ibrBps: 650, // 6.50% IBR
      paymentTiming: 'ADVANCE',
      initialDirectCostsCents: 1800000, // $18,000 broker commission
      prepaidRentCents: 0,
      leaseIncentivesCents: 3000000, // $30,000 TI allowance
      fairValueCents: 650000000, // $6.5M building suite FV
      remainingEconomicLifeMonths: 360,
      renewalNoticeDate: '2026-12-30',
    },
    'seed'
  );

  // 2. ASC 842 Finance Lease: NVIDIA H200 GPU Cluster (36 months, >= 75% economic life + purchase option)
  createLease(
    state,
    {
      id: 'lse_gpu_cluster',
      entityId: 'ent_us_hq',
      contractCode: 'US-INFRA-2026-002',
      name: 'Dedicated AI GPU Bare-Metal Rack Cluster',
      lessorName: 'CoreCompute Equipment Finance',
      assetClass: 'EQUIPMENT',
      standard: 'ASC_842',
      commencementDate: '2026-01-01',
      termMonths: 36,
      monthlyPaymentCents: 1200000, // $12,000/mo
      ibrBps: 725, // 7.25%
      paymentTiming: 'ARREARS',
      fairValueCents: 40000000, // $400k FV -> PV ~97% -> Finance
      remainingEconomicLifeMonths: 42, // 36/42 = 85.7% >= 75%
      purchaseOptionReasonablyCertain: true,
    },
    'seed'
  );

  // 3. ASC 842 Short-Term Practical Expedient Lease (10 months off-balance-sheet)
  createLease(
    state,
    {
      id: 'lse_nyc_popup',
      entityId: 'ent_us_hq',
      contractCode: 'US-TMP-2026-003',
      name: 'NYC Enterprise Summit Pop-Up Suite',
      lessorName: 'Midtown Flex Spaces Inc.',
      assetClass: 'REAL_ESTATE',
      standard: 'ASC_842',
      commencementDate: '2026-03-01',
      termMonths: 10,
      monthlyPaymentCents: 450000, // $4,500/mo
      ibrBps: 650,
      paymentTiming: 'ADVANCE',
      electShortTermExpedient: true,
    },
    'seed'
  );

  // 4. IFRS 16 Single-Model Lease: Berlin Engineering Hub (48 months)
  createLease(
    state,
    {
      id: 'lse_berlin_hub',
      entityId: 'ent_eu_sub',
      contractCode: 'EU-BER-2026-001',
      name: 'Berlin Mitte Engineering Hub',
      lessorName: 'Spree Immobilien AG',
      assetClass: 'REAL_ESTATE',
      currency: 'EUR',
      standard: 'IFRS_16',
      commencementDate: '2026-01-01',
      termMonths: 48,
      monthlyPaymentCents: 1400000, // EUR 14,000/mo
      annualEscalationBps: 200,
      ibrBps: 480, // 4.80%
      paymentTiming: 'ADVANCE',
      fairValueCents: 420000000,
      remainingEconomicLifeMonths: 300,
    },
    'seed'
  );

  // 5. IFRS 16 Low-Value Asset Exemption (<= $5,000 when new)
  createLease(
    state,
    {
      id: 'lse_eu_copier',
      entityId: 'ent_eu_sub',
      contractCode: 'EU-LV-2026-002',
      name: 'Office Multifunction Copier Fleet Unit',
      lessorName: 'EuroPrint Lease GmbH',
      assetClass: 'IT_HARDWARE',
      currency: 'EUR',
      standard: 'IFRS_16',
      commencementDate: '2026-01-01',
      termMonths: 24,
      monthlyPaymentCents: 18500, // EUR 185/mo
      ibrBps: 480,
      fairValueCents: 420000, // EUR 4,200 <= $5,000 threshold
      electLowValueExpedient: true,
    },
    'seed'
  );

  // Seed encrypted executed lease contract under 7-year SOX legal hold
  storeVaultArtifact(
    state,
    {
      id: 'art_sf_hq_msa',
      entityId: 'ent_us_hq',
      leaseId: sfOffice.id,
      category: 'LEASE_CONTRACT',
      filename: 'US-HQ-2026-001-Executed-Lease.txt',
      mimeType: 'text/plain',
      content: 'EXECUTED COMMERCIAL LEASE AGREEMENT: 548 Market St Floor 9, San Francisco, CA. Term: 60 Months. Base Rent: $25,000/mo, 2 months abated, 3% annual escalation, $30,000 TI allowance.',
      legalHold: true,
    },
    'seed'
  );

  return state;
}

module.exports = { createDemoState, DEMO_KEYS };
