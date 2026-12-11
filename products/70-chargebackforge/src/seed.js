'use strict';

const crypto = require('node:crypto');
const { ensureSigningKeys, ensurePortalSecret, appendAudit } = require('./security');
const { ensureVaultState, storeVaultArtifact } = require('./vault-engine');
const { registerMid, processPreDisputeAlert } = require('./vamp-engine');
const { recordHistoricalTransaction } = require('./ce3-engine');
const { ingestDispute, attachEvidence, submitRepresentment, resolveDisputeOutcome } = require('./dispute-engine');

const DEMO_KEYS = {
  admin: 'cb_adm_demo_admin_key_chargebackforge_2026',
  risk_manager: 'cb_rsk_demo_risk_key_chargebackforge_2026',
  finance: 'cb_fin_demo_finance_key_chargebackforge_2026',
  analyst: 'cb_ops_demo_analyst_key_chargebackforge_2026',
  acquirer: 'cb_acq_demo_acquirer_key_chargebackforge_2026',
  observer: 'cb_obs_demo_observer_key_chargebackforge_2026',
};

function createDemoState() {
  const nowMs = Date.now();
  const daysAgo = (d) => new Date(nowMs - d * 86400000).toISOString();
  const daysAhead = (d) => new Date(nowMs + d * 86400000).toISOString();

  const state = {
    version: '1.0.0',
    workspaceName: 'ChargebackForge SaaS & Payments Studio',
    createdAt: new Date(nowMs).toISOString(),
    signingKeys: [],
    portalHmacSecret: null,
    revokedJtis: {},
    freeze: {
      globalFrozen: false,
      reason: null,
      updatedAt: null,
      updatedBy: null,
    },
    apiKeys: [
      {
        id: 'key_demo_admin',
        name: 'Primary Risk & Payments Admin',
        role: 'admin',
        prefix: DEMO_KEYS.admin.slice(0, 12),
        keyHash: crypto.createHash('sha256').update(DEMO_KEYS.admin).digest('hex'),
        merchantScopes: ['*'],
        active: true,
        createdAt: new Date(nowMs).toISOString(),
        createdBy: 'system:seed',
      },
      {
        id: 'key_demo_risk',
        name: 'Head of Fraud & Risk',
        role: 'risk_manager',
        prefix: DEMO_KEYS.risk_manager.slice(0, 12),
        keyHash: crypto.createHash('sha256').update(DEMO_KEYS.risk_manager).digest('hex'),
        merchantScopes: ['*'],
        active: true,
        createdAt: new Date(nowMs).toISOString(),
        createdBy: 'system:seed',
      },
      {
        id: 'key_demo_finance',
        name: 'Controller & Treasury Approver',
        role: 'finance',
        prefix: DEMO_KEYS.finance.slice(0, 12),
        keyHash: crypto.createHash('sha256').update(DEMO_KEYS.finance).digest('hex'),
        merchantScopes: ['*'],
        active: true,
        createdAt: new Date(nowMs).toISOString(),
        createdBy: 'system:seed',
      },
      {
        id: 'key_demo_analyst',
        name: 'Chargeback Operations Analyst',
        role: 'analyst',
        prefix: DEMO_KEYS.analyst.slice(0, 12),
        keyHash: crypto.createHash('sha256').update(DEMO_KEYS.analyst).digest('hex'),
        merchantScopes: ['*'],
        active: true,
        createdAt: new Date(nowMs).toISOString(),
        createdBy: 'system:seed',
      },
      {
        id: 'key_demo_acquirer',
        name: 'Acquirer Liaison (Read-Only)',
        role: 'acquirer',
        prefix: DEMO_KEYS.acquirer.slice(0, 12),
        keyHash: crypto.createHash('sha256').update(DEMO_KEYS.acquirer).digest('hex'),
        merchantScopes: ['MID-SAAS-US-01'],
        active: true,
        createdAt: new Date(nowMs).toISOString(),
        createdBy: 'system:seed',
      },
      {
        id: 'key_demo_observer',
        name: 'Executive Metrics Observer',
        role: 'observer',
        prefix: DEMO_KEYS.observer.slice(0, 12),
        keyHash: crypto.createHash('sha256').update(DEMO_KEYS.observer).digest('hex'),
        merchantScopes: ['*'],
        active: true,
        createdAt: new Date(nowMs).toISOString(),
        createdBy: 'system:seed',
      },
    ],
    mids: [],
    historicalTransactions: [],
    disputes: [],
    ce3Matches: [],
    preDisputeAlerts: [],
    waivers: [],
    portalInvites: [],
    certificates: [],
    webhooks: [],
    webhookDeliveries: [],
    radarCooldowns: {},
    lastRadarSweep: null,
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);
  ensureVaultState(state);

  const seedActor = { id: 'system:seed', role: 'admin' };

  // MID 1: Healthy flagship SaaS MID
  registerMid(
    state,
    {
      merchantId: 'MID-SAAS-US-01',
      dbaName: 'CloudScale SaaS Inc.',
      acquirerName: 'Stripe Acquiring US',
      mcc: '5734',
      currency: 'USD',
      vampWarningBps: 90,
      vampExcessiveBps: 150,
      vampMinEvents: 10,
      rdrAutoRefundMaxCents: 5000,
      highValueApprovalCents: 100000,
      monthlyStats: {
        visaSettledCount: 4000,
        visaTc40FraudCount: 12,
        visaTc15DisputeCount: 8,
        visaCe3DeflectedCount: 3,
        visaRdrDeflectedCount: 4,
        visaEnumeratedAuthCount: 12,
        visaTotalAuthCount: 5200,
        mcSettledCount: 1500,
        mcChargebackCount: 5,
        mcEthocaDeflectedCount: 1,
      },
    },
    seedActor
  );

  // MID 2: Early Warning Subscription MID
  registerMid(
    state,
    {
      merchantId: 'MID-SUB-EU-02',
      dbaName: 'NordicFlow Subscriptions EU',
      acquirerName: 'Adyen NV',
      mcc: '5817',
      currency: 'USD',
      vampWarningBps: 90,
      vampExcessiveBps: 150,
      vampMinEvents: 10,
      rdrAutoRefundMaxCents: 4000,
      highValueApprovalCents: 100000,
      monthlyStats: {
        visaSettledCount: 2000,
        visaTc40FraudCount: 15,
        visaTc15DisputeCount: 10,
        visaCe3DeflectedCount: 2,
        visaRdrDeflectedCount: 2,
        visaEnumeratedAuthCount: 18,
        visaTotalAuthCount: 2600,
        mcSettledCount: 900,
        mcChargebackCount: 4,
        mcEthocaDeflectedCount: 0,
      },
    },
    seedActor
  );

  // Seed qualifying 120-365d undisputed Visa historical transactions for CE 3.0 demo
  recordHistoricalTransaction(
    state,
    {
      externalTxId: 'ch_hist_ce3_001',
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      cardFingerprint: 'fp_visa_acme_9911',
      amountCents: 49900,
      settledAt: daysAgo(155),
      accountId: 'acct_acme_corp',
      ipAddress: '203.0.113.45',
      deviceId: 'dev_mac_acme_01',
      shippingAddress: '500 Market St, San Francisco, CA 94105',
    },
    seedActor
  );
  recordHistoricalTransaction(
    state,
    {
      externalTxId: 'ch_hist_ce3_002',
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      cardFingerprint: 'fp_visa_acme_9911',
      amountCents: 49900,
      settledAt: daysAgo(215),
      accountId: 'acct_acme_corp',
      ipAddress: '203.0.113.45',
      deviceId: 'dev_mac_acme_01',
      shippingAddress: '500 Market St, San Francisco, CA 94105',
    },
    seedActor
  );

  // Dispute 1: Visa 10.4 CE 3.0 Qualified — already submitted & WON (proves recovery ledger)
  const d1 = ingestDispute(
    state,
    {
      externalDisputeId: 'dp_visa_ce3_won_01',
      externalTxId: 'ch_disp_ce3_01',
      merchantId: 'MID-SAAS-US-01',
      network: 'VISA',
      reasonCode: '10.4',
      disputedAmountCents: 49900,
      cardLast4: '9911',
      cardFingerprint: 'fp_visa_acme_9911',
      customerEmail: 'billing@acmecorp.example',
      transactionAt: daysAgo(10),
      respondByAt: daysAhead(18),
      avsMatch: true,
      cvvMatch: true,
      footprints: {
        accountId: 'acct_acme_corp',
        ipAddress: '203.0.113.45',
        deviceId: 'dev_mac_acme_01',
        shippingAddress: '500 Market St, San Francisco, CA 94105',
      },
      narrative: 'Recurring enterprise seat renewal matched via Visa CE 3.0 with two undisputed settled transactions >120d prior.',
    },
    seedActor
  ).dispute;
  submitRepresentment(state, d1.id, {}, seedActor);
  resolveDisputeOutcome(state, d1.id, { outcome: 'WON', notes: 'Issuer accepted Visa CE 3.0 liability shift.' }, seedActor);

  // Dispute 2: High-value ($2,400) Mastercard 4853 Cancelled Recurring — Open & drafting for live studio demo
  const d2 = ingestDispute(
    state,
    {
      externalDisputeId: 'dp_mc_4853_open_02',
      externalTxId: 'ch_disp_mc_02',
      merchantId: 'MID-SUB-EU-02',
      network: 'MASTERCARD',
      reasonCode: '4853',
      disputedAmountCents: 240000,
      cardLast4: '5100',
      cardFingerprint: 'fp_mc_nordic_5100',
      customerEmail: 'ops@nordicclient.example',
      transactionAt: daysAgo(8),
      respondByAt: daysAhead(24),
      avsMatch: true,
      cvvMatch: true,
      narrative: 'Annual SaaS plan auto-renewed per signed Order Form; customer continued API usage 6 days post-renewal.',
    },
    seedActor
  ).dispute;

  const vlt1 = storeVaultArtifact(
    state,
    {
      title: 'Signed Enterprise SaaS Order Form & Cancellation Terms',
      category: 'signed_tos',
      disputeId: d2.id,
      merchantId: 'MID-SUB-EU-02',
      plaintext: 'Order Form #OF-2026-884 signed electronically by ops@nordicclient.example. Auto-renewal 30-day notice acknowledged.',
      legalHold: true,
    },
    seedActor
  );

  attachEvidence(
    state,
    d2.id,
    {
      type: 'SIGNED_TOS',
      summary: 'Signed Order Form #OF-2026-884 with explicit 30-day renewal notice clause.',
      vaultArtifactId: vlt1.id,
    },
    seedActor
  );

  // Seed 1 RDR Pre-Dispute Auto-Deflection
  processPreDisputeAlert(
    state,
    {
      externalAlertId: 'rdr_verifi_demo_01',
      merchantId: 'MID-SAAS-US-01',
      provider: 'VERIFI_RDR',
      network: 'VISA',
      reasonCode: '13.2',
      amountCents: 2900,
      cardLast4: '4242',
    },
    seedActor
  );

  appendAudit(state, {
    actor: seedActor,
    action: 'FACTORY_DEMO_SEED_COMPLETED',
    resourceType: 'workspace',
    resourceId: 'chargebackforge',
    details: { mids: state.mids.length, disputes: state.disputes.length },
  });

  return state;
}

module.exports = {
  DEMO_KEYS,
  createDemoState,
};
