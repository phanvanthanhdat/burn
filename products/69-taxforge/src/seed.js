'use strict';

const { ensureSigningKeys, ensurePortalSecret, appendAudit } = require('./security');
const { ensureVaultState } = require('./vault-engine');
const { registerJurisdiction, recordSaleTransaction } = require('./nexus-engine');
const { createExemptionCertificate } = require('./exemption-engine');
const { prepareFilingReturn, approveAndLockFiling, markReturnRemitted } = require('./filing-engine');
const { createCpaPortalInvite } = require('./governance-engine');

function createInitialState() {
  const state = {
    version: '1.0.0',
    createdAt: new Date().toISOString(),
    workspace: {
      name: 'CloudScale SaaS Inc.',
      homeCountry: 'US',
      homeState: 'DE',
    },
    apiKeys: [
      { key: 'tf_adm_demo_2026', id: 'cfo_admin', name: 'Chief Financial Officer', role: 'admin', active: true },
      { key: 'tf_ctl_demo_2026', id: 'controller_tax', name: 'Corporate Tax Controller', role: 'reviewer', active: true },
      { key: 'tf_cpa_demo_2026', id: 'external_cpa', name: 'External CPA Partner', role: 'reviewer', active: true },
      { key: 'tf_aud_demo_2026', id: 'tax_auditor', name: 'Indirect Tax Auditor', role: 'auditor', active: true },
    ],
    signingKeys: [],
    portalHmacSecret: null,
    revokedJtis: {},
    registrations: {},
    physicalNexus: {},
    transactions: [],
    exemptions: [],
    returns: [],
    waivers: [],
    portalInvites: [],
    certificates: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
    vault: null,
    lastRadarSweepAt: null,
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);
  ensureVaultState(state);

  const controller = { id: 'controller_tax', name: 'Corporate Tax Controller', role: 'reviewer' };
  const cpa = { id: 'external_cpa', name: 'External CPA Partner', role: 'reviewer' };

  // 1. Register Texas (US-TX) & EU-DE / EU-FR (OSS)
  registerJurisdiction(state, 'US-TX', { permitNumber: 'TX-32088491022', filingFrequency: 'QUARTERLY' }, controller);
  registerJurisdiction(state, 'EU-FR', { permitNumber: 'EU372094812', filingFrequency: 'QUARTERLY' }, controller);

  // 2. Seed Exemption Certificates (1 verified TX resale cert + 1 expiring-soon WA nonprofit cert)
  createExemptionCertificate(
    state,
    {
      id: 'exm_acme_tx_resale',
      customerId: 'cust_lone_star_reseller',
      customerName: 'Lone Star Cloud Distributors LLC',
      jurisdictionCode: 'US-TX',
      formType: 'TX_01_339',
      exemptionReason: 'RESALE',
      exemptionNumber: 'TX-RES-8841201',
      expiresAt: new Date(Date.now() + 365 * 86400 * 1000).toISOString(),
      documentContent: 'Signed Texas Sales and Use Tax Resale Certificate (Form 01-339) — Lone Star Cloud Distributors LLC.',
      autoVerify: true,
      legalHold: true,
    },
    controller
  );

  createExemptionCertificate(
    state,
    {
      id: 'exm_cascadia_edu_wa',
      customerId: 'cust_cascadia_edu',
      customerName: 'Cascadia Open Research Foundation',
      jurisdictionCode: 'US-WA',
      formType: 'NONPROFIT_501C3',
      exemptionReason: 'NONPROFIT_501C3',
      exemptionNumber: 'WA-NP-994120',
      expiresAt: new Date(Date.now() + 14 * 86400 * 1000).toISOString(),
      documentContent: 'IRS 501(c)(3) Determination Letter & WA Exemption Certificate — Cascadia Open Research Foundation.',
      autoVerify: true,
      legalHold: true,
    },
    controller
  );

  // 3. Seed realistic multi-jurisdiction SaaS transactions
  // TX Taxable B2B SaaS (80% taxable base at 8.25% -> $100k * 0.80 * 0.0825 = $6,600)
  recordSaleTransaction(
    state,
    {
      id: 'txn_tx_enterprise_01',
      externalInvoiceId: 'INV-2026-TX-001',
      customerId: 'cust_austin_ops',
      customerName: 'Austin Robotics Corp.',
      buyerCountry: 'US',
      buyerState: 'TX',
      buyerType: 'B2B',
      periodKey: '2026-Q3',
      amountCents: 10000000,
    },
    controller
  );

  // TX Exempt Resale customer (0% due to exm_acme_tx_resale)
  recordSaleTransaction(
    state,
    {
      id: 'txn_tx_exempt_02',
      externalInvoiceId: 'INV-2026-TX-002',
      customerId: 'cust_lone_star_reseller',
      customerName: 'Lone Star Cloud Distributors LLC',
      buyerCountry: 'US',
      buyerState: 'TX',
      buyerType: 'B2B',
      periodKey: '2026-Q3',
      amountCents: 5000000,
    },
    controller
  );

  // NY Unregistered Economic Nexus Cliff EXCEEDED ($540,000 across 115 tx > $500k AND 100 tx!)
  recordSaleTransaction(
    state,
    {
      id: 'txn_ny_cliff_01',
      externalInvoiceId: 'INV-2026-NY-BATCH',
      customerId: 'cust_manhattan_fin',
      customerName: 'Manhattan Quantitative SaaS Partners',
      buyerCountry: 'US',
      buyerState: 'NY',
      buyerType: 'B2B',
      periodKey: '2026-Q4',
      amountCents: 54000000,
      syntheticTxCount: 115,
    },
    controller
  );

  // WA Approaching 80% Economic Nexus ($86,000 / $100,000 = 86.0%)
  recordSaleTransaction(
    state,
    {
      id: 'txn_wa_approaching_01',
      externalInvoiceId: 'INV-2026-WA-001',
      customerId: 'cust_seattle_ai',
      customerName: 'Puget Sound AI Labs Inc.',
      buyerCountry: 'US',
      buyerState: 'WA',
      buyerType: 'B2B',
      periodKey: '2026-Q4',
      amountCents: 8600000,
    },
    controller
  );

  // CA Non-Taxable SaaS ($620,000 gross, $0 SaaS tax due per CA Reg 1502)
  recordSaleTransaction(
    state,
    {
      id: 'txn_ca_saas_01',
      externalInvoiceId: 'INV-2026-CA-001',
      customerId: 'cust_sf_enterprise',
      customerName: 'Pacific Data Systems Inc.',
      buyerCountry: 'US',
      buyerState: 'CA',
      buyerType: 'B2B',
      periodKey: '2026-Q4',
      amountCents: 62000000,
    },
    controller
  );

  // Germany EU Art. 196 B2B Reverse Charge (Valid DE VAT DE294817367 -> 0% VAT)
  recordSaleTransaction(
    state,
    {
      id: 'txn_de_b2b_rc_01',
      externalInvoiceId: 'INV-2026-DE-001',
      customerId: 'cust_nordstern_de',
      customerName: 'Nordstern Analytics GmbH',
      buyerCountry: 'DE',
      buyerType: 'B2B',
      taxIdType: 'EU_VAT',
      taxId: 'DE294817367',
      periodKey: '2026-Q4',
      amountCents: 4200000,
    },
    controller
  );

  // France EU OSS B2C Consumer (20% FR VAT collected under registered EU-FR OSS)
  recordSaleTransaction(
    state,
    {
      id: 'txn_fr_b2c_oss_01',
      externalInvoiceId: 'INV-2026-FR-001',
      customerId: 'cust_paris_indie',
      customerName: 'Atelier Lumiere Studio (B2C)',
      buyerCountry: 'FR',
      buyerType: 'B2C',
      periodKey: '2026-Q4',
      amountCents: 1500000,
    },
    controller
  );

  // Vietnam B2B FCT Self-Accounted (Valid VN MST 0315248910)
  recordSaleTransaction(
    state,
    {
      id: 'txn_vn_b2b_01',
      externalInvoiceId: 'INV-2026-VN-001',
      customerId: 'cust_saigon_tech',
      customerName: 'SaigonPay Digital Commerce JSC',
      buyerCountry: 'VN',
      buyerType: 'B2B',
      taxIdType: 'VN_MST',
      taxId: '0315248910',
      periodKey: '2026-Q4',
      amountCents: 2800000,
    },
    controller
  );

  // 4. Prepare & Remit TX 2026-Q3 Return (demonstrates Dual-Control Lock + TXFL1 + Remittance)
  prepareFilingReturn(
    state,
    {
      id: 'ret_tx_2026_q3',
      jurisdictionCode: 'US-TX',
      periodKey: '2026-Q3',
      dueDate: new Date(Date.now() + 25 * 86400 * 1000).toISOString(),
      notes: 'Q3 Texas Sales & Use Tax Return (80% SaaS Data Processing Base)',
    },
    controller
  );
  approveAndLockFiling(state, 'ret_tx_2026_q3', { notes: 'CPA verified 80% TX base & resale cert exm_acme_tx_resale.' }, cpa);
  markReturnRemitted(state, 'ret_tx_2026_q3', { remittanceRef: 'TX-WEBFILE-99481022' }, controller);

  // 5. Prepare EU-FR 2026-Q4 Pending Dual-Control Return
  prepareFilingReturn(
    state,
    {
      id: 'ret_eufr_2026_q4',
      jurisdictionCode: 'EU-FR',
      periodKey: '2026-Q4',
      dueDate: new Date(Date.now() + 30 * 86400 * 1000).toISOString(),
      notes: 'Q4 EU One-Stop Shop (OSS) France B2C Digital VAT Return',
    },
    controller
  );

  // 6. Seed CPA Portal Invite (PIN: 692026)
  const seededInvite = createCpaPortalInvite(
    state,
    {
      cpaFirmName: 'Summit SaaS Tax CPAs LLP',
      contactEmail: 'indirect.tax@summitcpas.example.com',
      pin: '692026',
      ttlHours: 168,
    },
    controller
  );
  state.seededDemoPortalInviteId = seededInvite.invite.id;

  appendAudit(state, {
    actor: 'system',
    action: 'FACTORY_DEMO_SEED_COMPLETED',
    resourceType: 'workspace',
    resourceId: 'taxforge',
    details: {
      transactionsCount: state.transactions.length,
      exemptionsCount: state.exemptions.length,
      returnsCount: state.returns.length,
    },
  });

  return state;
}

module.exports = { createInitialState };
