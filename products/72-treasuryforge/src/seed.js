'use strict';

const { ensureSigningKeys, hashApiKey, hashPin, appendAudit } = require('./security');
const { DEFAULT_FX_MICROS, createBankAccount } = require('./cash-ledger-engine');
const { addForecastItem } = require('./forecast-engine');
const { createCovenant } = require('./covenant-engine');
const { storeVaultArtifact } = require('./vault-engine');

function createSeedState() {
  const state = {
    version: 1,
    product: 'TreasuryForge',
    createdAt: new Date().toISOString(),
    fxRatesMicros: { ...DEFAULT_FX_MICROS },
    policy: {
      maxSingleBankShareBps: 3500, // 35% cap per non-sovereign bank
      maxUninsuredPerBankCents: 100_000_000, // $1,000,000 max uninsured per charter
      operatingBufferCents: 50_000_000, // $500,000 minimum operating checking buffer
      benchmarkYieldBps: 500, // 5.00% US T-Bill benchmark
    },
    entities: [
      {
        id: 'ent_us_hq',
        name: 'Acme Cloud Inc. (US HQ)',
        jurisdiction: 'US-DE',
        functionalCurrency: 'USD',
      },
      {
        id: 'ent_eu_sub',
        name: 'Acme Cloud GmbH (EU)',
        jurisdiction: 'DE',
        functionalCurrency: 'EUR',
      },
    ],
    apiKeys: [
      {
        id: 'key_admin_demo',
        name: 'Treasury Admin',
        role: 'ADMIN',
        entityIds: [],
        prefix: 'tf_adm_demo_',
        keyHash: hashApiKey('tf_adm_demo_admin_key_72treasuryforge'),
        active: true,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'key_cfo_demo',
        name: 'Jane Doe (CFO)',
        role: 'CFO',
        entityIds: ['ent_us_hq', 'ent_eu_sub'],
        prefix: 'tf_cfo_demo_',
        keyHash: hashApiKey('tf_cfo_demo_key'),
        active: true,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'key_treasurer_demo',
        name: 'Alex Rivera (Treasurer)',
        role: 'TREASURER',
        entityIds: ['ent_us_hq'],
        prefix: 'tf_trs_demo_',
        keyHash: hashApiKey('tf_trs_demo_key'),
        active: true,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'key_controller_demo',
        name: 'Sam Patel (Controller)',
        role: 'CONTROLLER',
        entityIds: ['ent_us_hq'],
        prefix: 'tf_ctl_demo_',
        keyHash: hashApiKey('tf_ctl_demo_key'),
        active: true,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'key_auditor_demo',
        name: 'External Auditor',
        role: 'AUDITOR',
        entityIds: ['ent_us_hq'],
        prefix: 'tf_aud_demo_',
        keyHash: hashApiKey('tf_aud_demo_key'),
        active: true,
        createdAt: new Date().toISOString(),
      },
      {
        id: 'key_lender_demo',
        name: 'Venture Debt Lender Viewer',
        role: 'LENDER_VIEWER',
        entityIds: ['ent_us_hq'],
        prefix: 'tf_lnd_demo_',
        keyHash: hashApiKey('tf_lnd_demo_key'),
        active: true,
        createdAt: new Date().toISOString(),
      },
    ],
    accounts: [],
    transactions: [],
    sweeps: [],
    forecastItems: [],
    covenants: [],
    covenantCertifications: [],
    waivers: [],
    radarHistory: [],
    radarLastRunByScope: {},
    portalInvites: [
      {
        id: 'inv_lender_demo',
        entityId: 'ent_us_hq',
        recipientName: 'Marcus Vance (Debt Portfolio VP)',
        recipientOrg: 'Horizon Venture Credit Partners',
        recipientEmail: 'mvance@horizoncredit.example',
        pinHash: hashPin('842910'),
        active: true,
        expiresAt: new Date(Date.now() + 90 * 86400 * 1000).toISOString(),
        createdBy: 'seed',
        createdAt: new Date().toISOString(),
      },
    ],
    portalComments: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);

  // Seed realistic US HQ + EU Sub multi-bank treasury accounts
  // Intentionally includes excess uninsured cash at Regional Operating Bank to demonstrate live FDIC Radar & Sweep recommendations
  createBankAccount(
    state,
    {
      id: 'acct_us_mercury_ops',
      entityId: 'ent_us_hq',
      name: 'Mercury Operating Checking',
      institutionName: 'Evolve Bank & Trust',
      charterId: 'evolve_fdic_1299',
      fdicCertNumber: '1299',
      accountType: 'CHECKING',
      insuranceScheme: 'FDIC_250K',
      currency: 'USD',
      balanceCents: 210_000_000, // $2,100,000 ($1,850,000 uninsured!)
      yieldBps: 15, // 0.15%
      accountNumber: '882100449182',
      creditRating: 'BBB+',
    },
    'seed'
  );

  createBankAccount(
    state,
    {
      id: 'acct_us_mercury_payroll',
      entityId: 'ent_us_hq',
      name: 'Mercury Payroll Checking',
      institutionName: 'Evolve Bank & Trust',
      charterId: 'evolve_fdic_1299', // Same FDIC charter! Shares the $250k FDIC cap!
      fdicCertNumber: '1299',
      accountType: 'CHECKING',
      insuranceScheme: 'FDIC_250K',
      currency: 'USD',
      balanceCents: 45_000_000, // $450,000
      yieldBps: 10,
      accountNumber: '882100449555',
      creditRating: 'BBB+',
    },
    'seed'
  );

  createBankAccount(
    state,
    {
      id: 'acct_us_jpm_ops',
      entityId: 'ent_us_hq',
      name: 'JPMorgan Primary Operating',
      institutionName: 'JPMorgan Chase Bank, N.A.',
      charterId: 'jpm_fdic_628',
      fdicCertNumber: '628',
      accountType: 'CHECKING',
      insuranceScheme: 'FDIC_250K',
      currency: 'USD',
      balanceCents: 95_000_000, // $950,000 ($700k uninsured, within $1M cap)
      yieldBps: 50,
      accountNumber: '400192837461',
      creditRating: 'AA-',
    },
    'seed'
  );

  createBankAccount(
    state,
    {
      id: 'acct_us_fidelity_mmf',
      entityId: 'ent_us_hq',
      name: 'Fidelity US Treasury Only MMF (FDLXX)',
      institutionName: 'Fidelity Institutional Treasury',
      charterId: 'us_treasury_sovereign',
      accountType: 'MMF_TREASURY',
      insuranceScheme: 'US_TREASURY_DIRECT',
      currency: 'USD',
      balanceCents: 480_000_000, // $4,800,000 (100% sovereign backed)
      yieldBps: 505, // 5.05%
      accountNumber: 'Z91028374',
      creditRating: 'AAA',
    },
    'seed'
  );

  createBankAccount(
    state,
    {
      id: 'acct_us_ics_sweep',
      entityId: 'ent_us_hq',
      name: 'IntraFi ICS Reciprocal Insured Sweep',
      institutionName: 'IntraFi Network ICS',
      charterId: 'intrafi_ics_network',
      accountType: 'SWEEP_ICS',
      insuranceScheme: 'FDIC_ICS_INSURED',
      insuredCapOverrideCents: 2_500_000_000, // $25M insured
      currency: 'USD',
      balanceCents: 150_000_000, // $1,500,000
      yieldBps: 475, // 4.75%
      accountNumber: 'ICS-772819',
      creditRating: 'AA',
    },
    'seed'
  );

  createBankAccount(
    state,
    {
      id: 'acct_us_escrow',
      entityId: 'ent_us_hq',
      name: 'HQ Lease Letter-of-Credit Escrow',
      institutionName: 'JPMorgan Chase Bank, N.A.',
      charterId: 'jpm_fdic_628',
      fdicCertNumber: '628',
      accountType: 'RESTRICTED_ESCROW',
      insuranceScheme: 'FDIC_250K',
      currency: 'USD',
      balanceCents: 25_000_000, // $250,000 restricted
      yieldBps: 200,
      restricted: true,
      accountNumber: '400192837999',
      creditRating: 'AA-',
    },
    'seed'
  );

  createBankAccount(
    state,
    {
      id: 'acct_eu_db_ops',
      entityId: 'ent_eu_sub',
      name: 'Deutsche Bank EUR Operating',
      institutionName: 'Deutsche Bank AG',
      charterId: 'db_de_bafin',
      accountType: 'CHECKING',
      insuranceScheme: 'EU_DGS_100K',
      currency: 'EUR',
      balanceCents: 60_000_000, // €600,000 (~$651,000 USD)
      yieldBps: 180,
      accountNumber: 'DE89370400440532013000',
      creditRating: 'A',
    },
    'seed'
  );

  // Seed 13-week cash-flow forecast lines for US HQ
  addForecastItem(
    state,
    {
      id: 'fcf_saas_ar',
      entityId: 'ent_us_hq',
      label: 'Enterprise SaaS AR Collections',
      category: 'AR_COLLECTIONS',
      direction: 'INFLOW',
      cadence: 'WEEKLY',
      startWeek: 1,
      currency: 'USD',
      amountCents: 11_500_000, // $115k/wk
    },
    'seed'
  );
  addForecastItem(
    state,
    {
      id: 'fcf_payroll',
      entityId: 'ent_us_hq',
      label: 'Bi-Weekly US Payroll & Taxes',
      category: 'PAYROLL',
      direction: 'OUTFLOW',
      cadence: 'BIWEEKLY',
      startWeek: 1,
      currency: 'USD',
      amountCents: 26_000_000, // $260k every 2 weeks
    },
    'seed'
  );
  addForecastItem(
    state,
    {
      id: 'fcf_cloud_infra',
      entityId: 'ent_us_hq',
      label: 'AWS & AI GPU Infrastructure',
      category: 'CLOUD_INFRA',
      direction: 'OUTFLOW',
      cadence: 'MONTHLY',
      startWeek: 2,
      currency: 'USD',
      amountCents: 14_000_000, // $140k/mo
    },
    'seed'
  );
  addForecastItem(
    state,
    {
      id: 'fcf_debt_interest',
      entityId: 'ent_us_hq',
      label: 'Horizon Venture Debt Interest',
      category: 'DEBT_SERVICE',
      direction: 'OUTFLOW',
      cadence: 'MONTHLY',
      startWeek: 4,
      currency: 'USD',
      amountCents: 4_500_000, // $45k/mo
    },
    'seed'
  );
  addForecastItem(
    state,
    {
      id: 'fcf_annual_enterprise_renewal',
      entityId: 'ent_us_hq',
      label: 'Fortune-500 Annual Prepayment',
      category: 'AR_COLLECTIONS',
      direction: 'INFLOW',
      cadence: 'ONE_TIME',
      startWeek: 6,
      currency: 'USD',
      amountCents: 35_000_000, // $350k one-time inflow
    },
    'seed'
  );

  // Seed Venture Debt Covenants for US HQ ($5,000,000 facility)
  createCovenant(
    state,
    {
      id: 'cov_min_cash',
      entityId: 'ent_us_hq',
      facilityId: 'fac_svb_vd_01',
      lenderName: 'Horizon Venture Credit Partners',
      name: 'Minimum Unrestricted Cash Balance',
      metric: 'MIN_UNRESTRICTED_CASH',
      thresholdValue: 400_000_000, // $4,000,000 min unrestricted cash
      debtPrincipalCents: 500_000_000,
      hardGate: true,
    },
    'seed'
  );
  createCovenant(
    state,
    {
      id: 'cov_min_runway',
      entityId: 'ent_us_hq',
      facilityId: 'fac_svb_vd_01',
      lenderName: 'Horizon Venture Credit Partners',
      name: 'Minimum Liquidity Runway (12 Months)',
      metric: 'MIN_RUNWAY_MONTHS',
      thresholdValue: 12,
      debtPrincipalCents: 500_000_000,
      hardGate: true,
    },
    'seed'
  );
  createCovenant(
    state,
    {
      id: 'cov_liq_to_debt',
      entityId: 'ent_us_hq',
      facilityId: 'fac_svb_vd_01',
      lenderName: 'Horizon Venture Credit Partners',
      name: 'Unrestricted Liquidity-to-Debt Ratio (>= 1.50x)',
      metric: 'MIN_LIQUIDITY_TO_DEBT_BPS',
      thresholdValue: 15_000, // 1.50x
      debtPrincipalCents: 500_000_000,
      hardGate: true,
    },
    'seed'
  );
  createCovenant(
    state,
    {
      id: 'cov_max_burn',
      entityId: 'ent_us_hq',
      facilityId: 'fac_svb_vd_01',
      lenderName: 'Horizon Venture Credit Partners',
      name: 'Maximum Monthly Net Cash Burn ($450k)',
      metric: 'MAX_MONTHLY_NET_BURN',
      thresholdValue: 45_000_000,
      debtPrincipalCents: 500_000_000,
      hardGate: false,
    },
    'seed'
  );

  // Seed encrypted Bank Mandate & Venture Debt Credit Agreement in AES-256-GCM AAD Vault
  storeVaultArtifact(
    state,
    {
      id: 'art_wire_mandate_01',
      entityId: 'ent_us_hq',
      accountId: 'acct_us_jpm_ops',
      category: 'BANK_MANDATE',
      filename: 'jpm-dual-signature-wire-mandate-2026.txt',
      content: 'BOARD RESOLUTION: All outbound wires >= $50,000 require dual electronic authorization by Treasurer + CFO.',
      legalHold: true,
    },
    'seed'
  );
  storeVaultArtifact(
    state,
    {
      id: 'art_credit_agreement_01',
      entityId: 'ent_us_hq',
      accountId: null,
      category: 'CREDIT_AGREEMENT',
      filename: 'horizon-venture-debt-5m-covenant-schedule.txt',
      content: 'FACILITY: $5,000,000 Senior Term Loan. Section 6.7 Financial Covenants: Min Unrestricted Cash $4.0M; Liquidity/Debt >= 1.50x.',
      legalHold: true,
    },
    'seed'
  );

  appendAudit(state, {
    action: 'factory.seed_initialized',
    actor: 'seed',
    details: { entities: state.entities.length, accounts: state.accounts.length, covenants: state.covenants.length },
  });

  return state;
}

module.exports = { createSeedState };
