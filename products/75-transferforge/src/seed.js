'use strict';

const { ensureSigningKeys, hashApiKey } = require('./security');
const { DEFAULT_FX_TO_USD_MICROS, registerEntity } = require('./entity-engine');
const { createBenchmarkStudy, sealBenchmarkStudy } = require('./benchmark-engine');
const { createAgreement, recordIntercompanyTransaction } = require('./tp-engine');
const { ensureGovernance } = require('./governance-engine');
const { ensureVaultState, storeVaultArtifact } = require('./vault-engine');

const DEMO_KEYS = [
  {
    rawKey: 'tp_adm_demo_master_key_0001',
    id: 'key_admin',
    name: 'Global Tax Admin',
    role: 'ADMIN',
    entityIds: null, // unrestricted
  },
  {
    rawKey: 'tp_dir_demo_taxdir_key_0002',
    id: 'key_tax_director',
    name: 'VP Global Tax Director',
    role: 'TAX_DIRECTOR',
    entityIds: null,
  },
  {
    rawKey: 'tp_ctl_demo_controller_key_0003',
    id: 'key_controller',
    name: 'Group Consolidation Controller',
    role: 'CONTROLLER',
    entityIds: null,
  },
  {
    rawKey: 'tp_anl_demo_analyst_key_0004',
    id: 'key_analyst',
    name: 'Senior Transfer Pricing Analyst',
    role: 'TP_ANALYST',
    entityIds: null,
  },
  {
    rawKey: 'tp_aud_demo_auditor_key_0005',
    id: 'key_auditor',
    name: 'Internal Tax Audit Reviewer',
    role: 'EXTERNAL_AUDITOR',
    entityIds: null,
  },
  {
    rawKey: 'tp_obs_demo_vn_only_key_0006',
    id: 'key_vn_observer',
    name: 'Vietnam Subsidiary Observer',
    role: 'ENTITY_OBSERVER',
    entityIds: ['ent_vn_rd'],
  },
];

function createSeedState() {
  const state = {
    product: 'TransferForge',
    version: '1.0.0',
    fxRates: { ...DEFAULT_FX_TO_USD_MICROS },
    apiKeys: DEMO_KEYS.map((k) => ({
      id: k.id,
      name: k.name,
      role: k.role,
      entityIds: k.entityIds,
      keyHash: hashApiKey(k.rawKey),
      active: true,
    })),
    entities: [],
    benchmarks: [],
    agreements: [],
    transactions: [],
    localFiles: [],
    waivers: [],
    radarSweeps: [],
    portalInvites: [],
    idrRequests: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureGovernance(state);
  ensureVaultState(state);

  const seedAdmin = { id: 'seed_admin', name: 'Global Tax Admin', role: 'ADMIN' };
  const seedReviewer = { id: 'seed_director', name: 'VP Global Tax Director', role: 'TAX_DIRECTOR' };

  // 1. Cross-Border SaaS Group Corporate Entities
  registerEntity(
    state,
    {
      id: 'ent_us_hq',
      name: 'CloudScale Technologies Inc. (US HQ)',
      country: 'US',
      taxId: 'US-EIN-84-2910442',
      functionalProfile: 'ENTREPRENEUR_IP_OWNER',
      currency: 'USD',
      citRateBps: 2100,
      dempeWeightBps: 7500,
      headcount: 110,
      thirdPartyRevenueUsdCents: 1850000000, // $18.5M
      tangibleAssetsUsdCents: 210000000,
      incomeTaxPaidUsdCents: 195000000,
    },
    seedAdmin
  );

  registerEntity(
    state,
    {
      id: 'ent_ie_emea',
      name: 'CloudScale EMEA IP & Ops Ltd (Ireland)',
      country: 'IE',
      taxId: 'IE-3849201KH',
      functionalProfile: 'ENTREPRENEUR_IP_OWNER',
      currency: 'EUR',
      citRateBps: 1250,
      dempeWeightBps: 2500,
      headcount: 42,
      thirdPartyRevenueUsdCents: 1120000000, // $11.2M
      tangibleAssetsUsdCents: 95000000,
      incomeTaxPaidUsdCents: 74000000,
    },
    seedAdmin
  );

  registerEntity(
    state,
    {
      id: 'ent_vn_rd',
      name: 'CloudScale Vietnam Engineering Co., Ltd (Contract R&D)',
      country: 'VN',
      taxId: '0316928471',
      functionalProfile: 'CONTRACT_RD',
      currency: 'USD',
      citRateBps: 2000,
      dempeWeightBps: 0,
      headcount: 85,
      thirdPartyRevenueUsdCents: 0,
      tangibleAssetsUsdCents: 48000000,
      incomeTaxPaidUsdCents: 14500000,
    },
    seedAdmin
  );

  registerEntity(
    state,
    {
      id: 'ent_de_lrd',
      name: 'CloudScale Deutschland GmbH (LRD Sales)',
      country: 'DE',
      taxId: 'DE-298471029',
      functionalProfile: 'LIMITED_RISK_DISTRIBUTOR',
      currency: 'EUR',
      citRateBps: 3000,
      dempeWeightBps: 0,
      headcount: 28,
      thirdPartyRevenueUsdCents: 640000000, // $6.4M
      tangibleAssetsUsdCents: 31000000,
      incomeTaxPaidUsdCents: 22000000,
    },
    seedAdmin
  );

  // 2. Sealed OECD Arm's-Length Comparable Benchmark Studies (TPBM1)
  const bmRd = createBenchmarkStudy(
    state,
    {
      id: 'bm_apac_rd_2026',
      title: 'APAC Software Contract R&D Net Cost-Plus Study (FY2026)',
      method: 'COST_PLUS',
      pliMetric: 'NET_COST_PLUS',
      databaseSource: 'BvD Orbis APAC Software SIC 7371',
      region: 'APAC',
      studyDate: '2026-01-15',
      validUntil: '2029-01-15',
      comparables: [
        { name: 'Saigon DevSystems JSC', country: 'VN', sicCode: '7371', pliBps: 620, accepted: true },
        { name: 'Penang Cloud Labs Sdn Bhd', country: 'MY', sicCode: '7371', pliBps: 740, accepted: true },
        { name: 'Manila Enterprise Code Inc.', country: 'PH', sicCode: '7371', pliBps: 850, accepted: true },
        { name: 'Bangalore SaaS Engineering Pvt', country: 'IN', sicCode: '7371', pliBps: 980, accepted: true },
        { name: 'Singapore Systems R&D Pte Ltd', country: 'SG', sicCode: '7371', pliBps: 1140, accepted: true },
        { name: 'Rejected Captive Subsidiary Ltd', country: 'VN', sicCode: '7371', pliBps: 200, accepted: false, rejectionReason: 'Controlled >25% related-party ownership' },
      ],
    },
    seedAdmin
  );
  sealBenchmarkStudy(state, bmRd.id, seedReviewer, 'Independently validated Q1=7.40%, Median=8.50%, Q3=9.80%');

  const bmRoyalty = createBenchmarkStudy(
    state,
    {
      id: 'bm_global_ip_royalty_2026',
      title: 'Global Enterprise SaaS Platform IP Royalty CUP Study (FY2026)',
      method: 'CUP_ROYALTY',
      pliMetric: 'ROYALTY_ON_SALES',
      databaseSource: 'RoyaltyStat / ktMINE SaaS IP License Agreements',
      region: 'GLOBAL',
      studyDate: '2026-02-01',
      validUntil: '2029-02-01',
      comparables: [
        { name: 'Third-Party SaaS Core License A', country: 'US', sicCode: '7372', pliBps: 1000, accepted: true },
        { name: 'Third-Party SaaS Core License B', country: 'IE', sicCode: '7372', pliBps: 1200, accepted: true },
        { name: 'Third-Party SaaS Core License C', country: 'US', sicCode: '7372', pliBps: 1400, accepted: true },
        { name: 'Third-Party SaaS Core License D', country: 'GB', sicCode: '7372', pliBps: 1600, accepted: true },
        { name: 'Third-Party SaaS Core License E', country: 'DE', sicCode: '7372', pliBps: 1850, accepted: true },
      ],
    },
    seedAdmin
  );
  sealBenchmarkStudy(state, bmRoyalty.id, seedReviewer, 'Independently validated Q1=12.00%, Median=14.00%, Q3=16.00%');

  const bmLrd = createBenchmarkStudy(
    state,
    {
      id: 'bm_eu_lrd_2026',
      title: 'EU Limited-Risk Software Distributor TNMM Operating Margin Study (FY2026)',
      method: 'TNMM_OM',
      pliMetric: 'OPERATING_MARGIN',
      databaseSource: 'BvD Amadeus EU Software Distribution NACE 4651',
      region: 'EU',
      studyDate: '2026-01-20',
      validUntil: '2029-01-20',
      comparables: [
        { name: 'Rhein Software Vertrieb GmbH', country: 'DE', sicCode: '5045', pliBps: 210, accepted: true },
        { name: 'Benelux Cloud Distribution BV', country: 'NL', sicCode: '5045', pliBps: 280, accepted: true },
        { name: 'Nordic SaaS Channel AB', country: 'SE', sicCode: '5045', pliBps: 360, accepted: true },
        { name: 'Alpine Tech Sales AG', country: 'AT', sicCode: '5045', pliBps: 460, accepted: true },
        { name: 'Iberia Enterprise Software SL', country: 'ES', sicCode: '5045', pliBps: 590, accepted: true },
      ],
    },
    seedAdmin
  );
  sealBenchmarkStudy(state, bmLrd.id, seedReviewer, 'Independently validated Q1=2.80%, Median=3.60%, Q3=4.60%');

  // 3. Intercompany Agreements
  createAgreement(
    state,
    {
      id: 'agr_vn_us_rd',
      title: 'VN -> US Contract R&D Services Agreement (Cost + 8.5%)',
      providerEntityId: 'ent_vn_rd',
      recipientEntityId: 'ent_us_hq',
      txType: 'CONTRACT_RD',
      method: 'COST_PLUS',
      currency: 'USD',
      contractedRateBps: 850,
      whtRateBps: 500, // 5% Vietnam-US service WHT
      benchmarkId: 'bm_apac_rd_2026',
      effectiveFrom: '2026-01-01',
      effectiveTo: '2028-12-31',
    },
    seedAdmin
  );

  createAgreement(
    state,
    {
      id: 'agr_us_ie_royalty',
      title: 'US -> IE Platform IP Licensing Royalty Agreement (14.0%)',
      providerEntityId: 'ent_us_hq',
      recipientEntityId: 'ent_ie_emea',
      txType: 'IP_ROYALTY',
      method: 'CUP_ROYALTY',
      currency: 'USD',
      contractedRateBps: 1400,
      whtRateBps: 0, // US-Ireland Treaty Art. 12: 0% royalty WHT
      benchmarkId: 'bm_global_ip_royalty_2026',
      effectiveFrom: '2026-01-01',
      effectiveTo: '2028-12-31',
    },
    seedAdmin
  );

  createAgreement(
    state,
    {
      id: 'agr_ie_de_lrd',
      title: 'IE -> DE Limited Risk Distribution Agreement (Target 3.6% OM)',
      providerEntityId: 'ent_ie_emea',
      recipientEntityId: 'ent_de_lrd',
      txType: 'LRD_DISTRIBUTION',
      method: 'TNMM_OM',
      currency: 'EUR',
      contractedRateBps: 360,
      whtRateBps: 0,
      benchmarkId: 'bm_eu_lrd_2026',
      effectiveFrom: '2026-01-01',
      effectiveTo: '2028-12-31',
    },
    seedAdmin
  );

  createAgreement(
    state,
    {
      id: 'agr_ie_us_mgmt',
      title: 'IE -> US EMEA Shared Services Support (Cost + 8.0%)',
      providerEntityId: 'ent_ie_emea',
      recipientEntityId: 'ent_us_hq',
      txType: 'MANAGEMENT_FEE',
      method: 'COST_PLUS',
      currency: 'USD',
      contractedRateBps: 800,
      whtRateBps: 0,
      benchmarkId: 'bm_apac_rd_2026',
      effectiveFrom: '2026-01-01',
      effectiveTo: '2028-12-31',
    },
    seedAdmin
  );

  // 4. Period 2026-Q3 Seeded Transactions (3 Arm's-Length + 1 Out-of-IQR LRD for demo & true-up testing)
  recordIntercompanyTransaction(
    state,
    {
      id: 'tx_q3_vn_rd',
      period: '2026-Q3',
      agreementId: 'agr_vn_us_rd',
      currency: 'USD',
      baseCents: 60000000, // $600,000 VN R&D cost base -> billed $651,000 (8.50% markup, right on median)
      description: 'Q3 2026 Vietnam Engineering Contract R&D Cost-Plus Charge',
    },
    seedAdmin
  );

  recordIntercompanyTransaction(
    state,
    {
      id: 'tx_q3_us_ie_royalty',
      period: '2026-Q3',
      agreementId: 'agr_us_ie_royalty',
      currency: 'USD',
      baseCents: 280000000, // $2.8M EMEA net revenue -> $392,000 IP royalty (14.00%, median)
      description: 'Q3 2026 US->IE Core Platform IP Royalty',
    },
    seedAdmin
  );

  recordIntercompanyTransaction(
    state,
    {
      id: 'tx_q3_ie_us_mgmt',
      period: '2026-Q3',
      agreementId: 'agr_ie_us_mgmt',
      currency: 'USD',
      baseCents: 10000000, // $100k EMEA support cost -> $108,000 charge (offsets US->IE royalty in bilateral netting!)
      description: 'Q3 2026 IE->US EMEA Shared Services Cost-Plus',
    },
    seedAdmin
  );

  recordIntercompanyTransaction(
    state,
    {
      id: 'tx_q3_ie_de_lrd_oor',
      period: '2026-Q3',
      agreementId: 'agr_ie_de_lrd',
      currency: 'EUR',
      baseCents: 150000000, // EUR 1.5M German LRD sales
      operatingProfitCents: 1500000, // EUR 15k EBIT -> 1.00% OM (100 bps < Q1 280 bps -> OUT_OF_RANGE!)
      description: 'Q3 2026 Germany LRD Pre-True-Up Operating Margin Test',
    },
    seedAdmin
  );

  // 5. Encrypted Vault Seed Artifact (10-Year Statutory Tax Hold)
  storeVaultArtifact(
    state,
    {
      id: 'tpdoc_seed_master_rd',
      entityId: 'ent_vn_rd',
      agreementId: 'agr_vn_us_rd',
      period: '2026-Q3',
      category: 'INTERCOMPANY_AGREEMENT',
      filename: 'VN-US-Contract-RD-MSA-2026.txt',
      mimeType: 'text/plain',
      content: 'SIGNED INTERCOMPANY CONTRACT R&D AGREEMENT\nProvider: CloudScale Vietnam Engineering Co., Ltd\nRecipient: CloudScale Technologies Inc. (US HQ)\nPricing: Net Cost Plus 8.50% (OECD IQR 7.40%-9.80%, Decree 132 Compliant)\nIP Ownership: 100% DEMPE & Economic Ownership vested in US HQ.',
      legalHold: true,
    },
    seedAdmin
  );

  return state;
}

module.exports = {
  DEMO_KEYS,
  createSeedState,
};
