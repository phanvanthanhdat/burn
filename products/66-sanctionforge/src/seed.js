'use strict';

const { ensureSigningKeys, ensurePortalSecret, appendAudit } = require('./security');
const { ensureVaultState, storeArtifact } = require('./vault-engine');
const { upsertWatchlistEntry, refreshWatchlistMeta } = require('./watchlist-engine');
const { upsertCorporateEntity, addOwnershipEdge } = require('./ownership-engine');
const { upsertAccount, screenSubject } = require('./screening-engine');
const { registerSoftwareProduct } = require('./export-engine');
const { createAuditorPortal } = require('./governance-engine');

const DEMO_API_KEYS = {
  sf_adm_demo_2026: { id: 'admin_elena', name: 'Elena Vance (Admin)', role: 'admin' },
  sf_cco_demo_2026: { id: 'cco_marcus', name: 'Marcus Thorne (CCO)', role: 'cco' },
  sf_anl_demo_2026: { id: 'analyst_priya', name: 'Priya Nair (Screening Analyst)', role: 'analyst' },
  sf_exp_demo_2026: { id: 'export_david', name: 'David Kim (Export Control Officer)', role: 'export_officer' },
  sf_aud_demo_2026: { id: 'auditor_claire', name: 'Claire Moreau (External Auditor)', role: 'auditor' },
  sf_obs_demo_2026: { id: 'observer_sam', name: 'Sam Rivera (Observer)', role: 'observer' },
};

function createInitialState() {
  const state = {
    workspace: {
      organizationName: 'Acme Cloud Infrastructure, Inc.',
      jurisdiction: 'US-DE',
      complianceFramework: 'OFAC / BIS EAR / EU Dual-Use / UK OFSI / UN',
      createdAt: new Date().toISOString(),
    },
    apiKeys: { ...DEMO_API_KEYS },
    signingKeys: [],
    portalHmacSecret: null,
    revokedJtis: {},
    freeze: { active: false, reason: null, updatedAt: null, updatedBy: null },
    watchlistEntries: [],
    watchlistMeta: null,
    uboEntities: [],
    uboEdges: [],
    accounts: [],
    screenings: [],
    hits: [],
    falsePositiveAllowlist: [],
    exportProducts: [],
    exportEvaluations: [],
    waivers: [],
    portals: [],
    webhooks: [],
    webhookDeliveries: [],
    certificates: {},
    latestPostureCertId: null,
    radarCooldowns: {},
    lastRadarSweep: null,
    vault: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensurePortalSecret(state);
  ensureVaultState(state);

  const actor = DEMO_API_KEYS.sf_adm_demo_2026;

  // 1. Seed multi-regime Sanctions Watchlists (synthetic representative entries)
  upsertWatchlistEntry(state, {
    id: 'wle_ofac_volga',
    listSource: 'OFAC_SDN',
    program: 'RUSSIA-EO14024',
    entityType: 'organization',
    primaryName: 'Volga Defense Microelectronics JSC',
    aliases: ['Volga Microelectronics', 'Volga Defense Tech', 'V.D.M. JSC'],
    countries: ['RU'],
    identifiers: ['TAX-RU-7701982211'],
    domains: ['volga-micro.example'],
    wallets: ['0xdeadbeef00000000000000000000000000005050'],
  }, actor);

  upsertWatchlistEntry(state, {
    id: 'wle_ofac_korsakov',
    listSource: 'OFAC_SDN',
    program: 'CYBER2',
    entityType: 'individual',
    primaryName: 'Viktor Aleksandrovich Korsakov',
    aliases: ['Victor Korsakov', 'Viktor Korsakoff', 'Korsakov Viktor'],
    countries: ['RU', 'CY'],
    identifiers: ['PASS-RU-99881122'],
  }, actor);

  upsertWatchlistEntry(state, {
    id: 'wle_bis_helios',
    listSource: 'BIS_ENTITY_LIST',
    program: 'EAR-PART744',
    entityType: 'organization',
    primaryName: 'Helios Quantum Photonics Co. Ltd.',
    aliases: ['Helios Photonics', 'Helios Quantum Lab'],
    countries: ['CN'],
    domains: ['helios-quantum.example'],
  }, actor);

  upsertWatchlistEntry(state, {
    id: 'wle_eu_caspian',
    listSource: 'EU_CONSOLIDATED',
    program: 'EU-IRAN-267',
    entityType: 'organization',
    primaryName: 'Caspian Maritime Logistics S.A.',
    aliases: ['Caspian Maritime', 'Caspian Shipping Logistics'],
    countries: ['IR', 'AE'],
  }, actor);

  upsertWatchlistEntry(state, {
    id: 'wle_ofsi_aurora',
    listSource: 'UK_OFSI',
    program: 'UK-BELARUS',
    entityType: 'organization',
    primaryName: 'Aurora Heavy Systems Holdings',
    aliases: ['Aurora Heavy', 'Aurora Systems Minsk'],
    countries: ['BY'],
  }, actor);

  refreshWatchlistMeta(state);

  // 2. Seed Multi-Tier UBO Ownership Graph (demonstrates OFAC 50% Rule Aggregation & Chaining!)
  upsertCorporateEntity(state, {
    id: 'ent_sdn_volga',
    name: 'Volga Defense Microelectronics JSC',
    country: 'RU',
    directlySanctioned: true,
    watchlistEntryId: 'wle_ofac_volga',
  }, actor);

  upsertCorporateEntity(state, {
    id: 'ent_sdn_korsakov',
    name: 'Viktor Aleksandrovich Korsakov',
    entityType: 'individual',
    country: 'RU',
    directlySanctioned: true,
    watchlistEntryId: 'wle_ofac_korsakov',
  }, actor);

  upsertCorporateEntity(state, {
    id: 'ent_holdco_baltic',
    name: 'Baltic Horizon Holdings Ltd.',
    country: 'CY',
    directlySanctioned: false,
  }, actor);

  upsertCorporateEntity(state, {
    id: 'ent_sub_nordic',
    name: 'Nordic Compute Cloud GmbH',
    country: 'DE',
    directlySanctioned: false,
    accountId: 'acc_nordic_shell',
  }, actor);

  upsertCorporateEntity(state, {
    id: 'ent_minority_ventures',
    name: 'Meridian Data Analytics Ltd.',
    country: 'SG',
    directlySanctioned: false,
    accountId: 'acc_meridian_warn',
  }, actor);

  // Volga (SDN) 35% + Korsakov (SDN) 25% = 60% of Baltic Horizon -> Baltic Horizon is BLOCKED under OFAC 50% Rule!
  addOwnershipEdge(state, { ownerEntityId: 'ent_sdn_volga', ownedEntityId: 'ent_holdco_baltic', ownershipBps: 3500, evidenceRef: 'CY-REG-2025-110' }, actor);
  addOwnershipEdge(state, { ownerEntityId: 'ent_sdn_korsakov', ownedEntityId: 'ent_holdco_baltic', ownershipBps: 2500, evidenceRef: 'CY-REG-2025-111' }, actor);
  // Baltic Horizon (now Blocked!) owns 70% of Nordic Compute Cloud -> Nordic Compute Cloud is ALSO Blocked (7000 bps chained)!
  addOwnershipEdge(state, { ownerEntityId: 'ent_holdco_baltic', ownedEntityId: 'ent_sub_nordic', ownershipBps: 7000, evidenceRef: 'DE-HRB-90412' }, actor);
  // Volga (SDN) owns 30% of Meridian Data Analytics -> 3000 bps HIGH_RISK_UBO_WARNING (<50%, >=25%)
  addOwnershipEdge(state, { ownerEntityId: 'ent_sdn_volga', ownedEntityId: 'ent_minority_ventures', ownershipBps: 3000, evidenceRef: 'SG-ACRA-8821' }, actor);

  // 3. Seed B2B Accounts
  upsertAccount(state, {
    id: 'acc_stripe_clean',
    legalName: 'Northstar Payments Platform Inc.',
    accountType: 'enterprise_customer',
    country: 'US',
    ipCountry: 'US',
    contactEmail: 'compliance@northstar-payments.example',
    annualContractValueCents: 24000000,
    internalLegalNotes: 'Clean US Delaware C-Corp verified via Secretary of State filing.',
  }, actor);

  upsertAccount(state, {
    id: 'acc_fuzzy_hit',
    legalName: 'Victor Korsakoff Advisory LLC',
    accountType: 'enterprise_customer',
    country: 'AE',
    ipCountry: 'AE',
    contactEmail: 'vk@korsakoff-advisory.example',
    annualContractValueCents: 8500000,
    internalLegalNotes: 'PRIVILEGED: Potential transliterated SDN alias match requiring CCO review.',
  }, actor);

  upsertAccount(state, {
    id: 'acc_nordic_shell',
    legalName: 'Nordic Compute Cloud GmbH',
    accountType: 'enterprise_customer',
    country: 'DE',
    ipCountry: 'DE',
    uboEntityId: 'ent_sub_nordic',
    contactEmail: 'ops@nordic-compute.example',
    annualContractValueCents: 18000000,
    internalLegalNotes: 'PRIVILEGED: Blocked via 2-tier OFAC 50% Rule ownership through Baltic Horizon.',
  }, actor);

  upsertAccount(state, {
    id: 'acc_meridian_warn',
    legalName: 'Meridian Data Analytics Ltd.',
    accountType: 'enterprise_customer',
    country: 'SG',
    ipCountry: 'SG',
    uboEntityId: 'ent_minority_ventures',
    contactEmail: 'legal@meridian-data.example',
    annualContractValueCents: 12000000,
    internalLegalNotes: 'Enhanced due diligence: 30% minority SDN stake (<50% threshold).',
  }, actor);

  // Run initial baseline screenings
  screenSubject(state, { accountId: 'acc_stripe_clean' }, actor);
  screenSubject(state, { accountId: 'acc_fuzzy_hit' }, actor);
  screenSubject(state, { accountId: 'acc_nordic_shell' }, actor);
  screenSubject(state, { accountId: 'acc_meridian_warn' }, actor);

  // 4. Seed BIS EAR / ECCN Software Export Products
  registerSoftwareProduct(state, {
    id: 'prd_acme_kms',
    name: 'Acme Zero-Trust KMS Cloud',
    version: '3.4.0',
    productType: 'saas_cloud',
    usesEncryption: true,
    symmetricKeyBits: 256,
    asymmetricKeyBits: 4096,
    isMassMarket: false,
    isOpenSourcePublic: false,
  }, DEMO_API_KEYS.sf_exp_demo_2026);

  registerSoftwareProduct(state, {
    id: 'prd_acme_sdk',
    name: 'Acme Analytics Desktop & SDK',
    version: '2.1.0',
    productType: 'mass_market_software',
    usesEncryption: true,
    symmetricKeyBits: 256,
    asymmetricKeyBits: 2048,
    isMassMarket: true,
  }, DEMO_API_KEYS.sf_exp_demo_2026);

  registerSoftwareProduct(state, {
    id: 'prd_acme_docs',
    name: 'Acme Public Telemetry Collector',
    version: '1.8.0',
    productType: 'utility',
    usesEncryption: false,
  }, DEMO_API_KEYS.sf_exp_demo_2026);

  // 5. Seed Encrypted KYC / OFAC License Vault Artifact with 5-Year OFAC Legal Hold
  storeArtifact(state, {
    title: 'Northstar Payments KYB Certificate of Incorporation & UBO Attestation',
    category: 'kyc_ubo_dossier',
    accountId: 'acc_stripe_clean',
    content: JSON.stringify({
      legalName: 'Northstar Payments Platform Inc.',
      ein: '84-9910221',
      beneficialOwners: [{ name: 'Jordan Lee', ownershipPct: 62 }, { name: 'Avery Chen', ownershipPct: 38 }],
      verifiedBy: 'cco_marcus',
    }),
    legalHold: true,
    legalHoldReason: 'OFAC 31 C.F.R. §501.601 Mandatory 5-Year Recordkeeping Hold',
    retentionYears: 5,
  }, DEMO_API_KEYS.sf_cco_demo_2026);

  // 6. Seed Zero-Leakage PIN-Gated Bank / Enterprise Auditor Portal
  createAuditorPortal(state, {
    slug: 'bank-kyb-audit-2026',
    title: 'First Commercial Bank & Enterprise Procurement Sanctions Audit Room',
    auditorOrg: 'First Commercial Bank Correspondent Compliance',
    pin: '20265050',
  }, DEMO_API_KEYS.sf_cco_demo_2026);

  appendAudit(state, {
    actor,
    action: 'WORKSPACE_BOOTSTRAPPED',
    resourceType: 'workspace',
    resourceId: 'acme_cloud',
    details: { organizationName: state.workspace.organizationName },
  });

  return state;
}

module.exports = {
  DEMO_API_KEYS,
  createInitialState,
};
