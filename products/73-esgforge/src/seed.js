'use strict';

const { ensureSigningKeys, hashApiKey, appendAudit } = require('./security');
const { ensureFactors } = require('./factor-engine');
const { createEntity, recordActivity, registerRec, retireRecToPeriod } = require('./carbon-ledger-engine');
const { createInitiative, registerSupplier } = require('./target-engine');
const { storeVaultArtifact } = require('./vault-engine');
const { createPortalInvite } = require('./assurance-engine');

const DEMO_API_KEYS = [
  {
    id: 'key_adm_01',
    name: 'Super Admin (CSO / VP Sustainability)',
    role: 'SUPER_ADMIN',
    rawKey: 'esg_adm_demo_master_key_0001',
    entityIds: [],
  },
  {
    id: 'key_mgr_02',
    name: 'Sustainability Lead (ESG Program Manager)',
    role: 'SUSTAINABILITY_LEAD',
    rawKey: 'esg_mgr_demo_lead_key_0002',
    entityIds: [],
  },
  {
    id: 'key_anl_03',
    name: 'Carbon Analyst (US HQ Entity Scoped)',
    role: 'CARBON_ANALYST',
    rawKey: 'esg_anl_demo_data_key_0003',
    entityIds: ['ent_us_hq'],
  },
  {
    id: 'key_aud_04',
    name: 'Assurance Reviewer (Independent ISO 14064 / CPA)',
    role: 'ASSURANCE_REVIEWER',
    rawKey: 'esg_aud_demo_assure_key_0004',
    entityIds: [],
  },
  {
    id: 'key_sup_05',
    name: 'Procurement Ops (Supplier ESG Collector)',
    role: 'PROCUREMENT_OPS',
    rawKey: 'esg_sup_demo_procure_key_0005',
    entityIds: [],
  },
  {
    id: 'key_obs_06',
    name: 'Executive Observer (Read-Only Board View)',
    role: 'OBSERVER',
    rawKey: 'esg_obs_demo_view_key_0006',
    entityIds: [],
  },
];

function createSeedState() {
  const state = {
    meta: {
      product: 'ESGForge',
      version: '1.0.0',
      createdAt: new Date().toISOString(),
    },
    apiKeys: DEMO_API_KEYS.map((k) => ({
      id: k.id,
      name: k.name,
      role: k.role,
      keyHash: hashApiKey(k.rawKey),
      prefix: k.rawKey.slice(0, 12),
      entityIds: k.entityIds,
      active: true,
    })),
    entities: [],
    factors: [],
    activities: [],
    recs: [],
    recRetirements: [],
    targets: [],
    initiatives: [],
    suppliers: [],
    baseYearEvents: [],
    periodLocks: [],
    disclosures: [],
    waivers: [],
    radarSweeps: [],
    rfpQuestions: [
      {
        id: 'rfp_q1',
        framework: 'GHG Protocol / CSRD ESRS E1-6',
        category: 'GHG_INVENTORY',
        question: 'Do you measure and report annual Scope 1, Scope 2 (Location & Market-Based), and Scope 3 GHG emissions?',
        templateAnswer:
          'Yes. {{entityName}} tracks exact integer-gram GHG Protocol inventories across Scope 1 ({{scope1Tonnes}} tCO2e), Scope 2 Location-Based ({{scope2LocationTonnes}} tCO2e) / Market-Based ({{scope2MarketTonnes}} tCO2e), and Scope 3 ({{scope3Tonnes}} tCO2e) for {{period}}, totaling {{totalMarketTonnes}} tCO2e (Market-Based).',
      },
      {
        id: 'rfp_q2',
        framework: 'CSRD ESRS E1-5 / RE100',
        category: 'RENEWABLE_ENERGY',
        question: 'What percentage of your purchased electricity is matched with verifiable renewable energy certificates (RECs/GOs)?',
        templateAnswer:
          'For {{period}}, {{recCoveragePct}}% of Scope 2 purchased electricity is matched with market-boundary-aligned, vintage-verified RECs/GOs with zero double-counting controls.',
      },
      {
        id: 'rfp_q3',
        framework: 'SBTi / ISSB IFRS S2',
        category: 'CLIMATE_TARGETS',
        question: 'Has your organization set science-based near-term emissions reduction targets aligned with a 1.5°C pathway?',
        templateAnswer:
          'Yes. {{entityName}} tracks an SBTi 1.5°C linear reduction pathway (4.2%/yr from {{baseYear}} base year). Current {{period}} trajectory status: {{sbtiStatus}}.',
      },
      {
        id: 'rfp_q4',
        framework: 'EcoVadis / ISAE 3000',
        category: 'ASSURANCE_QUALITY',
        question: 'How do you verify GHG data quality and third-party assurance readiness?',
        templateAnswer:
          'Weighted PCAF/GHG Data Quality Score is {{weightedDqs}} (1=best, 5=proxy). CSRD/ISSB S2 readiness score is {{readinessPct}}% with cryptographic Ed25519 assurance status: {{assuranceStatus}}.',
      },
    ],
    portalInvites: [],
    buyerQuestions: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureFactors(state);

  // 1. Entities (US HQ, EU Subsidiary, APAC 51% Equity-Share JV)
  createEntity(
    state,
    {
      id: 'ent_us_hq',
      name: 'CloudScale Inc. — US HQ',
      country: 'US',
      marketBoundary: 'US',
      boundaryMethod: 'OPERATIONAL_CONTROL',
      equityShareBps: 10000,
      annualRevenueUsd: 42000000,
      fteCount: 185,
      activeCustomers: 620,
      baseYear: 'FY2024',
      baseYearEmissionsGrams: 460000000, // 460.000 tCO2e
      internalCarbonPriceCentsPerTonne: 8500, // $85.00 / tCO2e
    },
    'seed'
  );

  createEntity(
    state,
    {
      id: 'ent_eu_gmbh',
      name: 'CloudScale Europe GmbH',
      country: 'DE',
      marketBoundary: 'EU',
      boundaryMethod: 'OPERATIONAL_CONTROL',
      equityShareBps: 10000,
      annualRevenueUsd: 14000000,
      fteCount: 52,
      activeCustomers: 210,
      baseYear: 'FY2024',
      baseYearEmissionsGrams: 135000000, // 135.000 tCO2e
      internalCarbonPriceCentsPerTonne: 9500, // $95.00 / tCO2e (EU ETS aligned)
    },
    'seed'
  );

  createEntity(
    state,
    {
      id: 'ent_apac_jv',
      name: 'CloudScale APAC Delivery JV (51% Equity)',
      country: 'VN',
      marketBoundary: 'APAC',
      boundaryMethod: 'EQUITY_SHARE',
      equityShareBps: 5100, // 51.00% GHG equity share
      annualRevenueUsd: 6000000,
      fteCount: 24,
      activeCustomers: 85,
      baseYear: 'FY2024',
      baseYearEmissionsGrams: 60000000,
      internalCarbonPriceCentsPerTonne: 5000,
    },
    'seed'
  );

  // 2. Seed AES-256-GCM Encrypted Evidence Vault Artifacts
  const billUs = storeVaultArtifact(
    state,
    {
      id: 'evd_us_pge_fy26',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      scope: 'SCOPE_2',
      category: 'UTILITY_BILL',
      filename: 'pge-sf-hq-fy2026-metered.txt',
      content: 'PG&E Commercial Account #88412-CA | Period FY2026 | Metered Consumption: 240,000 kWh | Grid Subregion: US-CAMX',
      legalHold: true,
    },
    'seed'
  );

  const cloudUs = storeVaultArtifact(
    state,
    {
      id: 'evd_us_aws_ccf_fy26',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      scope: 'SCOPE_3',
      category: 'CLOUD_CARBON_STATEMENT',
      filename: 'aws-customer-carbon-footprint-fy2026.json',
      content: JSON.stringify({ provider: 'AWS', region: 'us-east-1', vcpuHours: 48000000, gpuHours: 24000, methodology: 'CCF-2025' }),
      legalHold: true,
    },
    'seed'
  );

  const recUsEvd = storeVaultArtifact(
    state,
    {
      id: 'evd_us_rec_mrets_fy26',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      scope: 'SCOPE_2',
      category: 'REC_RETIREMENT_CERT',
      filename: 'mrets-green-e-wind-retirement-2026.txt',
      content: 'M-RETS Certificate Serial MRETS-US-WIND-2026-00912 | Volume: 200,000 kWh | Vintage: 2026 | Market: US',
      legalHold: true,
    },
    'seed'
  );

  const billEu = storeVaultArtifact(
    state,
    {
      id: 'evd_eu_vattenfall_fy26',
      entityId: 'ent_eu_gmbh',
      period: 'FY2026',
      scope: 'SCOPE_2',
      category: 'UTILITY_BILL',
      filename: 'vattenfall-berlin-fy2026.txt',
      content: 'Vattenfall Europe Sales GmbH | Berlin HQ | FY2026 Metered Electricity: 90,000 kWh | Grid: EU-DE',
      legalHold: true,
    },
    'seed'
  );

  // 3. Seed Scope 1, 2, 3 Activities for FY2026 (US HQ)
  recordActivity(
    state,
    {
      id: 'act_us_s1_natgas',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      activityDate: '2026-03-15',
      factorCode: 'S1_NATGAS_THERM',
      description: 'San Francisco HQ HVAC Natural Gas Heating',
      facility: 'SF-HQ',
      quantity: 3200, // 3,200 therms -> 16.979 tCO2e
      dqs: 2,
      evidenceArtifactId: billUs.id,
    },
    'seed'
  );

  recordActivity(
    state,
    {
      id: 'act_us_s1_diesel',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      activityDate: '2026-05-01',
      factorCode: 'S1_DIESEL_LITER',
      description: 'HQ Backup Diesel Generator Monthly Testing',
      facility: 'SF-HQ',
      quantity: 600, // 600 L -> 1.613 tCO2e
      dqs: 2,
      evidenceArtifactId: billUs.id,
    },
    'seed'
  );

  recordActivity(
    state,
    {
      id: 'act_us_s2_grid_ca',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      activityDate: '2026-06-30',
      factorCode: 'S2_GRID_US_CAMX',
      description: 'SF HQ Office Metered Electricity (PG&E)',
      facility: 'SF-HQ',
      quantity: 240000, // 240 MWh -> Loc 54.240t, Residual 74.880t
      dqs: 1,
      evidenceArtifactId: billUs.id,
    },
    'seed'
  );

  recordActivity(
    state,
    {
      id: 'act_us_s3_aws_compute',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      activityDate: '2026-06-30',
      factorCode: 'S3_CLOUD_AWS_US_EAST_VCPU_HR',
      description: 'AWS us-east-1 Production Cluster Compute',
      facility: 'AWS-US-EAST-1',
      quantity: 48000000, // 48M vCPU-hrs -> 96.000 tCO2e
      dqs: 2,
      evidenceArtifactId: cloudUs.id,
    },
    'seed'
  );

  recordActivity(
    state,
    {
      id: 'act_us_s3_ai_gpu',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      activityDate: '2026-06-30',
      factorCode: 'S3_CLOUD_AI_GPU_HR',
      description: 'Cloud AI Model Inference & Fine-Tuning GPU Cluster',
      facility: 'AWS-US-EAST-1',
      quantity: 24000, // 24k GPU-hrs -> 5.040 tCO2e
      dqs: 2,
      evidenceArtifactId: cloudUs.id,
    },
    'seed'
  );

  recordActivity(
    state,
    {
      id: 'act_us_s3_saas_spend',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      activityDate: '2026-06-30',
      factorCode: 'S3_SPEND_SAAS_USD',
      description: 'Cat 1 Purchased Enterprise SaaS & Data Infrastructure',
      facility: 'CORPORATE',
      quantity: 950000, // $950k -> 90.250 tCO2e
      dqs: 3,
      evidenceArtifactId: cloudUs.id,
    },
    'seed'
  );

  recordActivity(
    state,
    {
      id: 'act_us_s3_flights',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      activityDate: '2026-07-10',
      factorCode: 'S3_FLIGHT_LONG_ECON_PKM',
      description: 'Enterprise Sales & Customer On-Site Air Travel',
      facility: 'CORPORATE',
      quantity: 320000, // 320k pkm -> 62.400 tCO2e
      dqs: 3,
    },
    'seed'
  );

  recordActivity(
    state,
    {
      id: 'act_us_s3_laptops',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      activityDate: '2026-04-20',
      factorCode: 'S3_CAP_LAPTOP_UNIT',
      description: 'New-Hire & Refresh Engineering Laptops (Embodied LCA)',
      facility: 'SF-HQ',
      quantity: 65, // 65 laptops -> 17.615 tCO2e
      dqs: 3,
    },
    'seed'
  );

  recordActivity(
    state,
    {
      id: 'act_us_s3_remote',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      activityDate: '2026-06-30',
      factorCode: 'S3_REMOTE_WORK_DAY',
      description: 'Remote Engineering Home-Office Energy (Cat 7)',
      facility: 'REMOTE-US',
      quantity: 22000, // 22k workdays -> 58.520 tCO2e
      dqs: 4,
    },
    'seed'
  );

  // EU GmbH FY2026 Activities
  recordActivity(
    state,
    {
      id: 'act_eu_s2_de_grid',
      entityId: 'ent_eu_gmbh',
      period: 'FY2026',
      activityDate: '2026-06-30',
      factorCode: 'S2_GRID_EU_DE',
      description: 'Berlin Office Purchased Electricity (Vattenfall)',
      facility: 'BERLIN-HQ',
      quantity: 90000, // 90 MWh -> Loc 31.410t, Residual 50.040t
      dqs: 1,
      evidenceArtifactId: billEu.id,
    },
    'seed'
  );

  recordActivity(
    state,
    {
      id: 'act_eu_s3_gcp',
      entityId: 'ent_eu_gmbh',
      period: 'FY2026',
      activityDate: '2026-06-30',
      factorCode: 'S3_CLOUD_GCP_EU_VCPU_HR',
      description: 'GCP europe-west1 GDPR Customer Workloads',
      facility: 'GCP-EU-WEST1',
      quantity: 18000000, // 18M vCPU-hrs -> 18.000 tCO2e
      dqs: 2,
      evidenceArtifactId: billEu.id,
    },
    'seed'
  );

  // APAC 51% Equity-Share JV Activity (demonstrates exact 5100 bps equity scaling!)
  recordActivity(
    state,
    {
      id: 'act_apac_s2_vn_grid',
      entityId: 'ent_apac_jv',
      period: 'FY2026',
      activityDate: '2026-06-30',
      factorCode: 'S2_GRID_AP_VN',
      description: 'Ho Chi Minh City Delivery Center Electricity (51% Equity Share)',
      facility: 'HCMC-HUB',
      quantity: 100000, // 100 MWh * 659 g/kWh * 51% = 33,609,000 g = 33.609 tCO2e
      dqs: 2,
    },
    'seed'
  );

  // 4. Register & Retire RECs / EU GOs for Scope 2 Dual-Reporting
  const recUs = registerRec(
    state,
    {
      id: 'rec_us_wind_2026',
      entityId: 'ent_us_hq',
      serialNumber: 'MRETS-US-WIND-2026-00912',
      instrumentType: 'GREEN_E_REC',
      energySource: 'WIND',
      registry: 'M-RETS',
      marketBoundary: 'US',
      vintageYear: 2026,
      totalKwh: 200000,
      evidenceArtifactId: recUsEvd.id,
    },
    'seed'
  );

  retireRecToPeriod(
    state,
    {
      recId: recUs.id,
      entityId: 'ent_us_hq',
      period: 'FY2026',
      marketBoundary: 'US',
      kwh: 180000, // 180k / 240k = 75.00% REC coverage! 20,000 kWh remains unretired
    },
    'seed'
  );

  const recEu = registerRec(
    state,
    {
      id: 'rec_eu_go_2026',
      entityId: 'ent_eu_gmbh',
      serialNumber: 'AIB-EU-HYDRO-2026-44108',
      instrumentType: 'EU_GO',
      energySource: 'HYDRO',
      registry: 'AIB-EECS',
      marketBoundary: 'EU',
      vintageYear: 2026,
      totalKwh: 90000,
      evidenceArtifactId: billEu.id,
    },
    'seed'
  );

  retireRecToPeriod(
    state,
    {
      recId: recEu.id,
      entityId: 'ent_eu_gmbh',
      period: 'FY2026',
      marketBoundary: 'EU',
      kwh: 90000, // 100% EU Market-Based Renewable Electricity!
    },
    'seed'
  );

  // 5. SBTi Targets & Decarbonization Initiatives
  state.targets.push(
    {
      id: 'tgt_us_sbti',
      entityId: 'ent_us_hq',
      pathway: 'SBTI_1_5C_NEAR_TERM',
      baseYear: 'FY2024',
      baseYearGrams: 460000000,
      annualReductionBps: 420,
      targetYear: 'FY2030',
      netZeroYear: 'FY2050',
    },
    {
      id: 'tgt_eu_sbti',
      entityId: 'ent_eu_gmbh',
      pathway: 'SBTI_1_5C_NEAR_TERM',
      baseYear: 'FY2024',
      baseYearGrams: 135000000,
      annualReductionBps: 420,
      targetYear: 'FY2030',
      netZeroYear: 'FY2050',
    }
  );

  createInitiative(
    state,
    {
      id: 'ini_us_arm_graviton',
      entityId: 'ent_us_hq',
      title: 'Migrate 60% AWS us-east-1 Fleet to ARM Graviton4 & Low-Carbon Region',
      scope: 'SCOPE_3',
      annualAbatementGrams: 34000000, // 34.000 tCO2e/yr
      costCents: -1800000, // Net cost savings (-$18,000/yr)!
      status: 'IN_PROGRESS',
      targetQuarter: 'FY2026-Q4',
      owner: 'VP Infrastructure',
    },
    'seed'
  );

  createInitiative(
    state,
    {
      id: 'ini_us_100_recs',
      entityId: 'ent_us_hq',
      title: 'Retire Remaining 60 MWh Green-e Wind RECs for 100% US Scope 2 Match',
      scope: 'SCOPE_2',
      annualAbatementGrams: 18720000, // 18.720 tCO2e/yr
      costCents: 45000, // $450
      status: 'PLANNED',
      targetQuarter: 'FY2026-Q4',
      owner: 'Sustainability Lead',
    },
    'seed'
  );

  // 6. Scope 3 Suppliers
  registerSupplier(
    state,
    {
      id: 'sup_aws_us',
      entityId: 'ent_us_hq',
      name: 'Amazon Web Services (AWS)',
      category: 'CAT_1_CLOUD_COMPUTE',
      annualSpendUsd: 1450000,
      sbtiCommitted: true,
      cdpScore: 'A-',
      ecoVadisScore: 76,
      dataStatus: 'PRIMARY_VERIFIED',
      primaryIntensityGramsPerUsd: 66,
      contactEmail: 'sustainability@aws.example.com',
    },
    'seed'
  );

  registerSupplier(
    state,
    {
      id: 'sup_snowflake_us',
      entityId: 'ent_us_hq',
      name: 'Snowflake Cloud Data Platform',
      category: 'CAT_1_PURCHASED_GOODS',
      annualSpendUsd: 420000,
      sbtiCommitted: true,
      cdpScore: 'B',
      ecoVadisScore: 68,
      dataStatus: 'REQUESTED',
      contactEmail: 'esg@snowflake.example.com',
    },
    'seed'
  );

  registerSupplier(
    state,
    {
      id: 'sup_travelcorp_us',
      entityId: 'ent_us_hq',
      name: 'Global Corporate Travel Partners',
      category: 'CAT_6_BUSINESS_TRAVEL',
      annualSpendUsd: 280000,
      sbtiCommitted: false,
      cdpScore: 'C',
      ecoVadisScore: 54,
      dataStatus: 'SPEND_PROXY',
      contactEmail: 'accounts@travelcorp.example.com',
    },
    'seed'
  );

  // 7. Pre-seeded Enterprise Buyer RFP Portal Invite (Zero-Leakage)
  createPortalInvite(
    state,
    {
      id: 'inv_rfp_demo_01',
      entityId: 'ent_us_hq',
      period: 'FY2026',
      buyerCompany: 'GlobalBank Procurement & ESG Office',
      buyerEmail: 'esg-rfp@globalbank.example.com',
      rfpReference: 'RFP-2026-CLOUD-8841',
      pin: '842910',
    },
    'seed'
  );

  appendAudit(state, {
    action: 'factory.seed_completed',
    actor: 'seed',
    details: { entities: state.entities.length, factors: state.factors.length, activities: state.activities.length },
  });

  return state;
}

module.exports = {
  DEMO_API_KEYS,
  createSeedState,
};
