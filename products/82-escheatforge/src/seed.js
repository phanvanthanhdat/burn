'use strict';

const { ensureSigningKeys, hashPin } = require('./security');
const { registerPropertyItem, dispatchDueDiligence, certifyDueDiligence } = require('./property-engine');
const { prepareStateFiling, certifyAndRemitFiling } = require('./filing-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const state = {
    product: 'EscheatForge',
    version: '1.0.0',
    workspaceName: 'Meridian Fintech Payments Inc.',
    createdAt: new Date().toISOString(),
    holder: {
      entityId: 'ent_meridian_us',
      legalName: 'Meridian Fintech Payments Inc.',
      fein: '84-1928374',
      domicileState: 'DE',
      contactEmail: 'escheatment@meridianfintech.example',
    },
    apiKeys: {
      ef_admin_key: { id: 'usr_admin', name: 'Claire Bennett (Admin)', email: 'admin@meridianfintech.io', role: 'ADMIN', stateScope: 'ALL' },
      ef_director_key: { id: 'usr_director', name: 'David Park (Compliance Director)', email: 'director@meridianfintech.io', role: 'COMPLIANCE_DIRECTOR', stateScope: 'ALL' },
      ef_controller_key: { id: 'usr_controller', name: 'Rachel Kim (Treasury Controller)', email: 'controller@meridianfintech.io', role: 'TREASURY_CONTROLLER', stateScope: 'ALL' },
      ef_analyst_key: { id: 'usr_analyst', name: 'Jordan Lee (Escheat Analyst)', email: 'analyst@meridianfintech.io', role: 'ESCHEAT_ANALYST', stateScope: 'ALL' },
      ef_ca_mgr_key: { id: 'usr_ca_mgr', name: 'Sofia Alvarez (CA State Filing Mgr)', email: 'ca-filing@meridianfintech.io', role: 'STATE_FILING_MGR', stateScope: 'CA' },
      ef_auditor_key: { id: 'usr_auditor', name: 'Nathaniel Brooks (External Auditor)', email: 'auditor@ruupa-audit.example', role: 'AUDITOR', stateScope: 'ALL' },
    },
    customRules: [],
    items: [],
    dueDiligenceNotices: [],
    filings: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    governance: {
      asOfDate: '2026-09-15T00:00:00.000Z',
      globalFreeze: { active: false, reason: '', updatedBy: 'system', updatedAt: null },
      lastRadarRunAt: null,
      latestPosture: null,
    },
    auditLog: [],
    security: {},
  };

  ensureSigningKeys(state);

  const director = state.apiKeys.ef_director_key;
  const controller = state.apiKeys.ef_controller_key;
  const analyst = state.apiKeys.ef_analyst_key;

  // 1. Historical DE item cleanly remitted in closed 2025-SPRING filing (proves 423 FILING_LOCKED)
  const deClosed = registerPropertyItem(state, analyst, {
    id: 'prop_de_2025_closed',
    externalRef: 'CHK-DE-2023-001',
    propertyType: 'CK01',
    description: 'Uncashed final payroll check (DE 2025 Spring remitted)',
    amountCents: 31000,
    ownerId: 'own_marcus_de',
    ownerName: 'Marcus Vance',
    ownerAddress: '1201 Market St',
    ownerCity: 'Wilmington',
    ownerState: 'DE',
    ownerZip: '19801',
    originationDate: '2023-10-01T00:00:00.000Z',
    lastActivityDate: '2023-10-01T00:00:00.000Z',
  });
  const ddClosed = dispatchDueDiligence(state, analyst, deClosed.id, {
    mailClass: 'FIRST_CLASS_MAIL',
    trackingNumber: 'USPS-DE-2024-8891',
    sentAt: '2024-12-10T00:00:00.000Z',
  });
  certifyDueDiligence(state, director, ddClosed.notice.id, { notes: 'DE 2025 Spring statutory DD verified' });
  const de2025Filing = prepareStateFiling(state, controller, {
    id: 'fil_demo_de_2025',
    stateCode: 'DE',
    cycleKey: '2025-SPRING',
    itemIds: [deClosed.id],
  });
  certifyAndRemitFiling(state, director, de2025Filing.id, {
    stateConfirmationNumber: 'DE-VDA-2025-00412',
    notes: '2025 Spring Delaware NAUPA II filing remitted on time',
  });

  // 2. CA Payroll check in 2026-FALL requiring due diligence ($145 >= $50)
  registerPropertyItem(state, analyst, {
    id: 'prop_ca_payroll',
    externalRef: 'PAY-CA-2025-104',
    propertyType: 'CK01',
    description: 'Uncashed commission payroll check — Elena Morales',
    amountCents: 14500,
    ownerId: 'own_elena_ca',
    ownerName: 'Elena Morales',
    ownerEmail: 'elena.morales@example.com',
    ownerAddress: '548 Market St Apt 4B',
    ownerCity: 'San Francisco',
    ownerState: 'CA',
    ownerZip: '94104',
    originationDate: '2025-07-01T00:00:00.000Z',
    lastActivityDate: '2025-07-01T00:00:00.000Z',
  });

  // 3. CA De Minimis Aggregate Vendor Check ($18.50 < $25 CA aggregate limit & < $50 DD threshold)
  registerPropertyItem(state, analyst, {
    id: 'prop_ca_aggregate',
    externalRef: 'AP-CA-2023-209',
    propertyType: 'CK15',
    description: 'Uncashed small vendor reimbursement check',
    amountCents: 1850,
    ownerId: 'own_pacific_ca',
    ownerName: 'Pacific Coffee Roasters LLC',
    ownerAddress: '880 Harrison St',
    ownerCity: 'San Francisco',
    ownerState: 'CA',
    ownerZip: '94107',
    originationDate: '2023-05-10T00:00:00.000Z',
    lastActivityDate: '2023-05-10T00:00:00.000Z',
  });

  // 4. NY High-Value Customer Credit ($1,850 >= $1,000 NY Certified Mail Return Receipt requirement!)
  registerPropertyItem(state, analyst, {
    id: 'prop_ny_highval',
    externalRef: 'CR-NY-2023-511',
    propertyType: 'MS08',
    description: 'Dormant customer SaaS prepayment credit balance',
    amountCents: 185000,
    ownerId: 'own_hudson_ny',
    ownerName: 'Hudson Quant Advisors LP',
    ownerAddress: '350 Madison Ave Fl 12',
    ownerCity: 'New York',
    ownerState: 'NY',
    ownerZip: '10017',
    originationDate: '2023-08-01T00:00:00.000Z',
    lastActivityDate: '2023-08-01T00:00:00.000Z',
  });

  // 5. Unknown-Address Refund -> Texas v. NJ 2nd Priority Fallback to DE (OVERDUE_UNREMITTED past 2026-03-01)
  registerPropertyItem(state, analyst, {
    id: 'prop_de_overdue_fallback',
    externalRef: 'REF-UNK-2021-077',
    propertyType: 'MS09',
    description: 'Unclaimed merchant payout refund — unknown address (DE domicile fallback)',
    amountCents: 62000,
    ownerId: 'own_global_unk',
    ownerName: 'Global Freight Partners',
    ownerAddress: '',
    ownerCity: '',
    ownerState: '',
    ownerCountry: 'UNKNOWN',
    originationDate: '2021-01-15T00:00:00.000Z',
    lastActivityDate: '2021-01-15T00:00:00.000Z',
  });

  // 6. CA Non-Expiring Gift Card (Statutorily Exempt under Cal. Civ. Code §1749.5)
  registerPropertyItem(state, analyst, {
    id: 'prop_ca_giftcard',
    externalRef: 'GC-CA-2022-901',
    propertyType: 'SD01',
    description: 'Unredeemed promotional stored-value gift card (no expiry/fees)',
    amountCents: 25000,
    ownerId: 'own_sierra_ca',
    ownerName: 'Sierra Digital Retail',
    ownerState: 'CA',
    hasExpirationOrFees: false,
    originationDate: '2022-03-01T00:00:00.000Z',
    lastActivityDate: '2022-03-01T00:00:00.000Z',
  });

  // 7. OH Ongoing B2B Credit Balance (Statutorily Exempt under Ohio ORC §169.01(B)(2))
  registerPropertyItem(state, analyst, {
    id: 'prop_oh_b2b',
    externalRef: 'B2B-OH-2020-332',
    propertyType: 'MS08',
    description: 'Active B2B vendor volume credit (Ohio B2B statutory exemption)',
    amountCents: 420000,
    ownerId: 'own_midwest_oh',
    ownerName: 'Midwest Tooling Corp',
    ownerState: 'OH',
    isB2bEntity: true,
    hasActiveBusinessRelationship: true,
    originationDate: '2020-06-01T00:00:00.000Z',
    lastActivityDate: '2020-06-01T00:00:00.000Z',
  });

  // 8. TX Active Non-Dormant Vendor Check (Dormancy 2028-11-01 -> Premature Escheatment Guard Target)
  registerPropertyItem(state, analyst, {
    id: 'prop_tx_active',
    externalRef: 'AP-TX-2025-882',
    propertyType: 'CK15',
    description: 'Recent uncashed vendor check (still within 3-yr TX active window)',
    amountCents: 38000,
    ownerId: 'own_lonestar_tx',
    ownerName: 'LoneStar Cloud LLC',
    ownerAddress: '600 Congress Ave',
    ownerCity: 'Austin',
    ownerState: 'TX',
    ownerZip: '78701',
    originationDate: '2025-11-01T00:00:00.000Z',
    lastActivityDate: '2025-11-01T00:00:00.000Z',
  });

  // 9. Demo Zero-Leakage Owner Reactivation Portal Invite (Elena Morales, PIN: 739204)
  state.portalInvites.push({
    id: 'inv_demo_owner_ca',
    ownerId: 'own_elena_ca',
    ownerName: 'Elena Morales',
    stateCode: 'CA',
    pinHash: hashPin('739204'),
    active: true,
    createdAt: new Date().toISOString(),
  });

  // 10. Seeded 10-Year RUUPA AES-256-GCM Evidence Document
  storeVaultDocument(state, director, {
    id: 'vdoc_demo_de_receipt',
    entityId: 'ent_meridian_us',
    stateCode: 'DE',
    filingId: de2025Filing.id,
    docType: 'STATE_REMITTANCE_RECEIPT',
    title: 'Delaware 2025 Spring NAUPA II Filing Confirmation & ACH Receipt',
    content: 'DE-OFFICE-OF-UNCLAIMED-PROPERTY | CONFIRMATION: DE-VDA-2025-00412 | AMOUNT: $310.00 | STATUS: ACCEPTED',
    legalHold: true,
  });

  return state;
}

module.exports = { createInitialState };
