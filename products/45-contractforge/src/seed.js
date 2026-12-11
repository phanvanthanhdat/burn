'use strict';

const { addDaysUtc, formatUtcDate } = require('./security');
const { ensurePlaybookSeeded } = require('./playbook-engine');
const { createContract, approveContractDeviation, executeContract, createCounterpartyPortal } = require('./lifecycle-engine');
const { createObligation } = require('./radar-engine');
const { submitRedlineProposal } = require('./redline-engine');

function seedDemoWorkspace(store) {
  ensurePlaybookSeeded(store);

  if (store.state.apiKeys.length > 0 && store.state.contracts.length > 0) {
    return null;
  }

  const demoKeys = {
    admin: store.registerApiKey({
      label: 'Workspace Admin Master Key',
      role: 'admin',
      createdBy: 'bootstrap',
      rawKeyOverride: 'ct_adm_demo_master_key_00000000000000000001'
    }).rawKey,
    legal_counsel: store.registerApiKey({
      label: 'General Counsel Key',
      role: 'legal_counsel',
      createdBy: 'bootstrap',
      rawKeyOverride: 'ct_leg_demo_legal_key_000000000000000000002'
    }).rawKey,
    finance_approver: store.registerApiKey({
      label: 'VP Finance Approver Key',
      role: 'finance_approver',
      createdBy: 'bootstrap',
      rawKeyOverride: 'ct_fin_demo_finance_key_0000000000000000003'
    }).rawKey,
    revops_owner: store.registerApiKey({
      label: 'RevOps Deal Desk Key',
      role: 'revops_owner',
      createdBy: 'bootstrap',
      rawKeyOverride: 'ct_rev_demo_revops_key_00000000000000000004'
    }).rawKey,
    auditor: store.registerApiKey({
      label: 'External SOC2 Auditor Key',
      role: 'auditor',
      createdBy: 'bootstrap',
      rawKeyOverride: 'ct_aud_demo_auditor_key_0000000000000000005'
    }).rawKey,
    observer: store.registerApiKey({
      label: 'Read-Only Observer Key',
      role: 'observer',
      createdBy: 'bootstrap',
      rawKeyOverride: 'ct_obs_demo_observer_key_000000000000000006'
    }).rawKey
  };

  const today = formatUtcDate(Date.now());

  // 1. Executed Enterprise Sell-Side MSA (Standard Low Risk)
  const ctr1 = createContract(store, {
    id: 'ctr_globex_msa',
    title: 'Enterprise SaaS MSA & Order Form — Globex Financial',
    counterparty: 'Globex Financial Inc.',
    counterpartyEmail: 'legal@globex.example',
    contractType: 'MSA',
    direction: 'SELL_SIDE',
    governingLaw: 'Delaware, USA',
    startDate: addDaysUtc(today, -310),
    endDate: addDaysUtc(today, 55),
    acvUsd: 144000,
    termMonths: 12,
    paymentTerms: 'Net 30',
    autoRenew: true,
    noticePeriodDays: 30,
    cpiCapBps: 500,
    liabilityCapType: '12mo',
    ownerEmail: 'ae@acme.example',
    submittedBy: 'revops@acme.example',
    internalNotes: 'Key Q4 expansion logo; willing to extend 5% multi-year discount if renewed early.',
    internalWalkAwayCents: 12_500_000,
    bodyText: [
      'MASTER SUBSCRIPTION AGREEMENT — GLOBEX FINANCIAL INC.',
      '1. Fees & Payment: Annual upfront Net 30. Renewal price increase shall not exceed 5% CPI cap.',
      '2. Limitation of Liability: Mutual cap equal to twelve (12) months fees paid in the preceding 12 months.',
      '3. Data Protection: GDPR Standard Contractual Clauses apply with 72 hours breach notice and 30 days deletion.',
      '4. SLA: 99.9% monthly uptime; 10% of monthly fees credit as sole and exclusive remedy.',
      '5. Renewal: 30 days prior written notice to opt out of renewal.'
    ].join('\n')
  }, 'revops@acme.example');

  approveContractDeviation(store, ctr1.id, {
    track: 'FINANCE',
    justification: 'ACV $144k verified against enterprise rate card and Net 30 upfront billing.'
  }, { actorEmail: 'cfo@acme.example', actorRole: 'finance_approver' });
  executeContract(store, ctr1.id, { counterpartySigner: 'GC Maria Vance' }, { actorEmail: 'counsel@acme.example', actorRole: 'legal_counsel' });

  // 2. High-Risk Sell-Side MSA in Negotiation (Uncapped Liability + Work-for-Hire + 24h DPA)
  const ctr2 = createContract(store, {
    id: 'ctr_initech_msa',
    title: 'Global Banking MSA & DPA — Initech Holdings',
    counterparty: 'Initech Holdings PLC',
    counterpartyEmail: 'procurement@initech.example',
    contractType: 'MSA',
    direction: 'SELL_SIDE',
    governingLaw: 'England and Wales',
    startDate: today,
    endDate: addDaysUtc(today, 365),
    acvUsd: 220000,
    termMonths: 12,
    paymentTerms: 'Net 60',
    autoRenew: false,
    noticePeriodDays: 30,
    cpiCapBps: 400,
    liabilityCapType: 'uncapped',
    ownerEmail: 'ae.enterprise@acme.example',
    submittedBy: 'ae.enterprise@acme.example',
    internalNotes: 'CONFIDENTIAL: Counterparty pushed unlimited liability on first redline; fallback floor is 2x Supercap.',
    internalWalkAwayCents: 19_000_000,
    bodyText: [
      'ENTERPRISE MASTER SERVICES AGREEMENT — INITECH HOLDINGS PLC',
      '1. Limitation of Liability: Vendor assumes unlimited liability for data security and IP claims.',
      '2. Data Privacy: Vendor must deliver breach notice within 24 hours and permit onsite audit right.',
      '3. Payment Terms: Invoiced Net 60 upon PO issuance.',
      '4. Intellectual Property: Vendor retains all right, title, and interest in core platform.'
    ].join('\n')
  }, 'ae.enterprise@acme.example');

  submitRedlineProposal(store, ctr2, {
    clauseType: 'LIMITATION_OF_LIABILITY',
    originalText: '1. Limitation of Liability: Vendor assumes unlimited liability for data security and IP claims.',
    proposedText: '1. Limitation of Liability: Vendor liability for Data Breach and IP Indemnity shall be capped at a 2x supercap (24 months fees paid).',
    rationale: 'Aligned with Initech vendor risk committee tier-1 fallback.'
  }, { actorEmail: 'counsel@initech.example', origin: 'COUNTERPARTY_PORTAL' });

  // 3. Buy-Side SaaS Vendor Auto-Renewal & 12% Price-Escalator Trap (Urgent Kill-Switch Candidate!)
  const ctr3 = createContract(store, {
    id: 'ctr_legacycrm_vendor',
    title: 'CRM Enterprise License — LegacyCRM Cloud',
    counterparty: 'LegacyCRM Corp',
    counterpartyEmail: 'renewals@legacycrm.example',
    contractType: 'VENDOR_SAAS',
    direction: 'BUY_SIDE',
    governingLaw: 'California, USA',
    startDate: addDaysUtc(today, -295),
    endDate: addDaysUtc(today, 70),
    acvUsd: 96000,
    termMonths: 12,
    paymentTerms: 'Net 30',
    autoRenew: true,
    noticePeriodDays: 60, // Opt-out deadline is 10 days from today!
    cpiCapBps: 1200, // 12% escalator trap
    liabilityCapType: '12mo',
    ownerEmail: 'it.procurement@acme.example',
    submittedBy: 'it.procurement@acme.example',
    internalNotes: 'Seat utilization dropped to 54%; trigger Kill-Switch before 60-day lock-in window closes!',
    bodyText: [
      'VENDOR SAAS SUBSCRIPTION — LEGACYCRM CORP',
      '1. Term & Auto-Renewal: Renews automatically unless written notice is provided 60 days prior to expiration.',
      '2. Pricing Escalator: Annual renewal subject to 12% increase without price cap.',
      '3. Liability: Capped at 12 months fees.'
    ].join('\n')
  }, 'it.procurement@acme.example');
  approveContractDeviation(store, ctr3.id, {
    track: 'LEGAL',
    justification: 'Legacy agreement imported into ContractForge for renewal kill-switch tracking.'
  }, { actorEmail: 'counsel@acme.example', actorRole: 'legal_counsel' });
  approveContractDeviation(store, ctr3.id, {
    track: 'FINANCE',
    justification: 'Approved historical import; flagged for mandatory opt-out before notice deadline.'
  }, { actorEmail: 'cfo@acme.example', actorRole: 'finance_approver' });
  executeContract(store, ctr3.id, { counterpartySigner: 'LegacyCRM Billing' }, { actorEmail: 'counsel@acme.example', actorRole: 'legal_counsel' });

  // 4. Buy-Side Cloud Observability Contract with 90-day Notice Window (Action 60D)
  const ctr4 = createContract(store, {
    id: 'ctr_datadock_vendor',
    title: 'APM & Log Ingestion Commit — DataDock Inc.',
    counterparty: 'DataDock Inc.',
    counterpartyEmail: 'billing@datadock.example',
    contractType: 'VENDOR_SAAS',
    direction: 'BUY_SIDE',
    governingLaw: 'New York, USA',
    startDate: addDaysUtc(today, -230),
    endDate: addDaysUtc(today, 135),
    acvUsd: 78000,
    termMonths: 12,
    paymentTerms: 'Net 30',
    autoRenew: true,
    noticePeriodDays: 90, // Opt-out deadline in 45 days
    cpiCapBps: 700,
    liabilityCapType: '12mo',
    ownerEmail: 'sre.lead@acme.example',
    submittedBy: 'sre.lead@acme.example',
    internalNotes: 'Monitor overage ingestion before opt-out deadline.',
    bodyText: [
      'ANNUAL COMMITMENT ORDER — DATADOCK INC.',
      '1. Auto-Renewal: Automatically renews unless cancelled ninety (90) days prior to end of term.',
      '2. Escalator: Annual uplift capped at 7%.'
    ].join('\n')
  }, 'sre.lead@acme.example');
  approveContractDeviation(store, ctr4.id, {
    track: 'LEGAL',
    justification: 'Historical vendor contract onboarded.'
  }, { actorEmail: 'counsel@acme.example', actorRole: 'legal_counsel' });
  approveContractDeviation(store, ctr4.id, {
    track: 'FINANCE',
    justification: 'Tracked for Q1 budget optimization.'
  }, { actorEmail: 'cfo@acme.example', actorRole: 'finance_approver' });
  executeContract(store, ctr4.id, { counterpartySigner: 'DataDock Enterprise' }, { actorEmail: 'counsel@acme.example', actorRole: 'legal_counsel' });

  // Seed Contractual Obligations
  createObligation(store, {
    contractId: ctr1.id,
    category: 'SOC2_REPORT_DELIVERY',
    title: 'Deliver Annual SOC2 Type II Report to Globex InfoSec',
    description: 'Section 7.2 requires annual delivery of audited SOC2 Type II report within 15 days of issuance.',
    ownerEmail: 'security@acme.example',
    dueDate: addDaysUtc(today, -4), // Overdue!
    severity: 'CRITICAL',
    financialPenaltyCents: 1_200_000, // $12,000 SLA/breach credit exposure
    recurringIntervalDays: 365
  }, 'counsel@acme.example');

  createObligation(store, {
    contractId: ctr1.id,
    category: 'INSURANCE_COI_RENEWAL',
    title: 'Submit $5M Cyber Liability COI Renewal Certificate',
    description: 'Annual proof of Cyber/E&O insurance coverage.',
    ownerEmail: 'finance@acme.example',
    dueDate: addDaysUtc(today, 12), // Due soon!
    severity: 'HIGH',
    financialPenaltyCents: 0,
    recurringIntervalDays: 365
  }, 'counsel@acme.example');

  createObligation(store, {
    contractId: ctr3.id,
    category: 'PRICE_LOCK_REVIEW',
    title: 'Audit LegacyCRM Active Seats & Dispatch Opt-Out Notice',
    description: 'Evaluate seat utilization and trigger auto-renewal kill-switch before 60-day deadline.',
    ownerEmail: 'it.procurement@acme.example',
    dueDate: addDaysUtc(today, 5),
    severity: 'HIGH',
    financialPenaltyCents: 1_152_000 // 12% uplift penalty if missed
  }, 'cfo@acme.example');

  // Provision a demo Counterparty Review Portal for Initech negotiation
  const portalRes = createCounterpartyPortal(store, {
    contractId: ctr2.id,
    counterpartyEmail: 'counsel@initech.example',
    pin: '202699'
  }, 'counsel@acme.example');

  return { demoKeys, demoPortalToken: portalRes.token, demoPortalPin: '202699' };
}

module.exports = { seedDemoWorkspace };
