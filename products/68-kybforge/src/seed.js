'use strict';

const { ensureSigningKeys, ensurePortalSecret, appendAudit } = require('./security');
const { computeLeiCheckDigits } = require('./registry-engine');
const { upsertUboNode, addUboEdge } = require('./ubo-engine');
const { createApplication, attachDocument, approveApplication } = require('./application-engine');
const { createPortalInvite } = require('./governance-engine');
const { ensureVaultState } = require('./vault-engine');

function createInitialState() {
  const state = {
    version: '1.0.0',
    createdAt: new Date().toISOString(),
    apiKeys: [
      { key: 'kb_adm_demo_2026', id: 'admin_compliance', name: 'Chief Compliance Officer', role: 'admin', active: true },
      { key: 'kb_rev_demo_2026', id: 'analyst_kyb', name: 'Senior KYB Analyst', role: 'reviewer', active: true },
      { key: 'kb_sec_demo_2026', id: 'mlro_officer', name: 'MLRO Approver', role: 'reviewer', active: true },
      { key: 'kb_aud_demo_2026', id: 'external_auditor', name: 'BSA/AML Examiner', role: 'auditor', active: true },
    ],
    signingKeys: [],
    portalHmacSecret: null,
    revokedJtis: {},
    applications: [],
    uboNodes: [],
    uboEdges: [],
    waivers: [],
    portalInvites: [],
    certificates: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
    vault: null,
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);
  ensureVaultState(state);

  const analyst = { id: 'analyst_kyb', name: 'Senior KYB Analyst', role: 'reviewer' };
  const mlro = { id: 'mlro_officer', name: 'MLRO Approver', role: 'reviewer' };

  // 1. Acme Cloud Systems Inc. (US Corp, Low Risk, Valid EIN + LEI, Verified UBOs + Control Person, APPROVED)
  const acmeLei = computeLeiCheckDigits('549300ACMECLOUD001');
  createApplication(
    state,
    {
      id: 'app_acme_cloud',
      legalName: 'Acme Cloud Systems Inc.',
      dbaName: 'AcmeCloud',
      entityType: 'c_corp',
      incorporationCountry: 'US',
      operatingCountry: 'US',
      incorporatedAt: '2020-03-10T00:00:00.000Z',
      registeredAddress: '548 Market Street, Suite 41200, San Francisco, CA 94104',
      taxIdType: 'US_EIN',
      taxId: '84-2910452',
      lei: acmeLei,
      registryStanding: 'GOOD_STANDING',
      mcc: '5734',
      website: 'https://acmecloud.example.com',
      expectedMonthlyVolumeCents: 25000000,
    },
    analyst
  );

  upsertUboNode(
    state,
    {
      id: 'per_acme_ceo',
      name: 'Elena Rostova',
      nodeType: 'natural_person',
      country: 'US',
      applicationId: 'app_acme_cloud',
      role: 'ceo',
      isControlPerson: true,
      idVerified: true,
    },
    analyst
  );
  upsertUboNode(
    state,
    {
      id: 'per_acme_cto',
      name: 'Marcus Chen',
      nodeType: 'natural_person',
      country: 'US',
      applicationId: 'app_acme_cloud',
      role: 'cto',
      isControlPerson: false,
      idVerified: true,
    },
    analyst
  );
  addUboEdge(state, { ownerNodeId: 'per_acme_ceo', ownedNodeId: 'ent_app_acme_cloud', ownershipBps: 6000 }, analyst);
  addUboEdge(state, { ownerNodeId: 'per_acme_cto', ownedNodeId: 'ent_app_acme_cloud', ownershipBps: 4000 }, analyst);

  attachDocument(
    state,
    'app_acme_cloud',
    { docType: 'articles_of_incorporation', title: 'Delaware Certificate of Incorporation', content: 'Certified DE Filing #7821901 — Acme Cloud Systems Inc.', autoVerify: true, legalHold: true },
    analyst
  );
  attachDocument(
    state,
    'app_acme_cloud',
    { docType: 'tax_id_letter', title: 'IRS CP-575 EIN Letter', content: 'IRS EIN Assignment 84-2910452 for Acme Cloud Systems Inc.', autoVerify: true },
    analyst
  );
  attachDocument(
    state,
    'app_acme_cloud',
    { docType: 'beneficial_ownership_declaration', title: 'FinCEN CDD UBO Certification', content: 'Signed by Elena Rostova (60%) and Marcus Chen (40%).', autoVerify: true },
    analyst
  );
  attachDocument(
    state,
    'app_acme_cloud',
    { docType: 'ubo_government_id', title: 'Verified Passport & Driver License Packet', content: 'IDV Match Pass for Elena Rostova & Marcus Chen.', autoVerify: true },
    analyst
  );
  approveApplication(state, 'app_acme_cloud', { notes: 'Clean US SaaS enterprise onboarding.' }, mlro);

  // 2. SaigonPay Digital Commerce JSC (Vietnam JSC, Valid VN MST MOD-11, 2-Layer Holding UBO Graph, IN_REVIEW)
  createApplication(
    state,
    {
      id: 'app_saigon_pay',
      legalName: 'SaigonPay Digital Commerce JSC',
      entityType: 'jsc',
      incorporationCountry: 'VN',
      operatingCountry: 'VN',
      incorporatedAt: '2022-05-20T00:00:00.000Z',
      registeredAddress: '72 Le Thanh Ton, District 1, Ho Chi Minh City, Vietnam',
      taxIdType: 'VN_MST',
      taxId: '0315248910',
      registryStanding: 'ACTIVE',
      mcc: '5999',
      website: 'https://saigonpay.example.vn',
      expectedMonthlyVolumeCents: 45000000,
    },
    analyst
  );

  upsertUboNode(
    state,
    {
      id: 'ent_mekong_holdco',
      name: 'Mekong Ventures Holding Pte. Ltd.',
      nodeType: 'legal_entity',
      country: 'SG',
      applicationId: 'app_saigon_pay',
      role: 'holding_company',
    },
    analyst
  );
  upsertUboNode(
    state,
    {
      id: 'per_nguyen_minh',
      name: 'Nguyen Quang Minh',
      nodeType: 'natural_person',
      country: 'VN',
      applicationId: 'app_saigon_pay',
      role: 'ceo',
      isControlPerson: true,
      idVerified: true,
    },
    analyst
  );
  upsertUboNode(
    state,
    {
      id: 'per_tran_linh',
      name: 'Tran Thuy Linh',
      nodeType: 'natural_person',
      country: 'VN',
      applicationId: 'app_saigon_pay',
      role: 'shareholder',
      isControlPerson: false,
      idVerified: true,
    },
    analyst
  );
  // Multi-layer graph: Mekong HoldCo owns 60% of SaigonPay; Minh owns 50% of Mekong (30% indirect) + 15% direct = 45%!
  // Linh owns 50% of Mekong (30% indirect) + 25% direct = 55%!
  addUboEdge(state, { ownerNodeId: 'ent_mekong_holdco', ownedNodeId: 'ent_app_saigon_pay', ownershipBps: 6000 }, analyst);
  addUboEdge(state, { ownerNodeId: 'per_nguyen_minh', ownedNodeId: 'ent_mekong_holdco', ownershipBps: 5000 }, analyst);
  addUboEdge(state, { ownerNodeId: 'per_tran_linh', ownedNodeId: 'ent_mekong_holdco', ownershipBps: 5000 }, analyst);
  addUboEdge(state, { ownerNodeId: 'per_nguyen_minh', ownedNodeId: 'ent_app_saigon_pay', ownershipBps: 1500 }, analyst);
  addUboEdge(state, { ownerNodeId: 'per_tran_linh', ownedNodeId: 'ent_app_saigon_pay', ownershipBps: 2500 }, analyst);

  attachDocument(
    state,
    'app_saigon_pay',
    { docType: 'articles_of_incorporation', title: 'Vietnam Enterprise Registration Certificate (ERC)', content: 'HCMC DPI ERC #0315248910 — SaigonPay Digital Commerce JSC.', autoVerify: true },
    analyst
  );
  attachDocument(
    state,
    'app_saigon_pay',
    { docType: 'tax_id_letter', title: 'Vietnam MST Tax Registration Certificate', content: 'MST 0315248910 verified active.', autoVerify: true },
    analyst
  );
  attachDocument(
    state,
    'app_saigon_pay',
    { docType: 'beneficial_ownership_declaration', title: 'Beneficial Ownership Declaration Form', content: 'Declares Nguyen Quang Minh (45%) and Tran Thuy Linh (55%).', autoVerify: true },
    analyst
  );
  // Deliberately leave ubo_government_id for portal demo or test upload!

  // 3. Meridian Offshore Treasury Ltd. (Cayman KY, MCC 6051 Crypto VASP, PEP UBO -> HIGH / EDD_REQUIRED)
  createApplication(
    state,
    {
      id: 'app_cayman_fintech',
      legalName: 'Meridian Offshore Treasury Ltd.',
      entityType: 'exempted_company',
      incorporationCountry: 'KY',
      operatingCountry: 'AE',
      incorporatedAt: '2024-11-01T00:00:00.000Z',
      registeredAddress: 'PO Box 309, Ugland House, Grand Cayman KY1-1104',
      taxIdType: 'UK_CRN',
      taxId: 'FC041822',
      registryStanding: 'ACTIVE',
      mcc: '6051',
      expectedMonthlyVolumeCents: 180000000,
    },
    analyst
  );
  upsertUboNode(
    state,
    {
      id: 'per_meridian_pep',
      name: 'Viktor Al-Mansoor',
      nodeType: 'natural_person',
      country: 'AE',
      applicationId: 'app_cayman_fintech',
      role: 'director',
      isControlPerson: true,
      pep: true,
      idVerified: true,
    },
    analyst
  );
  addUboEdge(state, { ownerNodeId: 'per_meridian_pep', ownedNodeId: 'ent_app_cayman_fintech', ownershipBps: 10000 }, analyst);
  attachDocument(
    state,
    'app_cayman_fintech',
    { docType: 'articles_of_incorporation', title: 'Cayman Certificate of Incorporation', content: 'Cayman Islands Exempted Company Registry #CR-88412.', autoVerify: true },
    analyst
  );

  // 4. Nordstern Analytics GmbH (Germany DE, valid DE VAT DE294817367, APPROVED but OVERDUE Periodic Review)
  createApplication(
    state,
    {
      id: 'app_berlin_saas',
      legalName: 'Nordstern Analytics GmbH',
      entityType: 'gmbh',
      incorporationCountry: 'DE',
      operatingCountry: 'DE',
      incorporatedAt: '2019-08-12T00:00:00.000Z',
      registeredAddress: 'Friedrichstrasse 114A, 10117 Berlin, Germany',
      taxIdType: 'EU_VAT',
      taxId: 'DE294817367',
      registryStanding: 'ACTIVE',
      mcc: '5734',
      expectedMonthlyVolumeCents: 32000000,
    },
    analyst
  );
  upsertUboNode(
    state,
    {
      id: 'per_nordstern_md',
      name: 'Lukas Weber',
      nodeType: 'natural_person',
      country: 'DE',
      applicationId: 'app_berlin_saas',
      role: 'managing_director',
      isControlPerson: true,
      idVerified: true,
    },
    analyst
  );
  addUboEdge(state, { ownerNodeId: 'per_nordstern_md', ownedNodeId: 'ent_app_berlin_saas', ownershipBps: 10000 }, analyst);
  attachDocument(state, 'app_berlin_saas', { docType: 'articles_of_incorporation', title: 'Handelsregister HRB 214902 B', content: 'Amtsgericht Charlottenburg HRB 214902 B.', autoVerify: true }, analyst);
  attachDocument(state, 'app_berlin_saas', { docType: 'tax_id_letter', title: 'BZSt USt-IdNr Confirmation', content: 'DE294817367 active VAT ID.', autoVerify: true }, analyst);
  attachDocument(state, 'app_berlin_saas', { docType: 'beneficial_ownership_declaration', title: 'Transparenzregister Extract', content: 'Lukas Weber 100% UBO.', autoVerify: true }, analyst);
  attachDocument(state, 'app_berlin_saas', { docType: 'ubo_government_id', title: 'German Personalausweis Verified', content: 'IDV Verified for Lukas Weber.', autoVerify: true }, analyst);
  const pastDueIso = new Date(Date.now() - 45 * 86400 * 1000).toISOString();
  approveApplication(state, 'app_berlin_saas', { notes: 'Initial EU onboarding.', periodicReviewDueAt: pastDueIso }, mlro);

  // 5. Crimson Horizon Trading FZCO (Prohibited jurisdiction IR + Sanctioned UBO -> PROHIBITED_HOLD)
  createApplication(
    state,
    {
      id: 'app_crimson_shell',
      legalName: 'Crimson Horizon Trading FZCO',
      entityType: 'llc',
      incorporationCountry: 'IR',
      operatingCountry: 'IR',
      incorporatedAt: '2026-10-01T00:00:00.000Z',
      registeredAddress: 'Virtual Office Unit 9, Tehran',
      taxIdType: 'US_EIN',
      taxId: '07-0000000',
      registryStanding: 'ACTIVE',
      mcc: 'SHELL_BANK',
      expectedMonthlyVolumeCents: 90000000,
    },
    analyst
  );
  upsertUboNode(
    state,
    {
      id: 'per_crimson_sdn',
      name: 'Saeed Darvish',
      nodeType: 'natural_person',
      country: 'IR',
      applicationId: 'app_crimson_shell',
      role: 'director',
      isControlPerson: true,
      sanctioned: true,
      idVerified: false,
    },
    analyst
  );
  addUboEdge(state, { ownerNodeId: 'per_crimson_sdn', ownedNodeId: 'ent_app_crimson_shell', ownershipBps: 10000 }, analyst);

  // Seed one deterministic Counterparty Portal Invite for SaigonPay (PIN: 482910)
  const seededInvite = createPortalInvite(
    state,
    {
      applicationId: 'app_saigon_pay',
      contactName: 'Nguyen Quang Minh',
      contactEmail: 'minh@saigonpay.example.vn',
      pin: '482910',
      ttlHours: 168,
    },
    analyst
  );
  state.seededDemoPortalInviteId = seededInvite.invite.id;

  appendAudit(state, {
    actor: 'system',
    action: 'FACTORY_DEMO_SEED_COMPLETED',
    resourceType: 'workspace',
    resourceId: 'kybforge',
    details: { applicationsCount: state.applications.length, uboNodesCount: state.uboNodes.length },
  });

  return state;
}

module.exports = { createInitialState };
