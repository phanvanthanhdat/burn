'use strict';

const { ensureSigningKeys, hashApiKey, appendAudit } = require('./security');
const { createRequirementTemplate } = require('./requirement-engine');
const { registerVendor, submitCoi, verifyAndSealCoi } = require('./coi-engine');
const { createBrokerInvite } = require('./governance-engine');
const { storeVaultArtifact } = require('./vault-engine');

function offsetDaysUtc(daysDelta) {
  return new Date(Date.now() + daysDelta * 86400 * 1000).toISOString().slice(0, 10);
}

const DEMO_API_KEYS = [
  {
    id: 'key_adm_01',
    name: 'Master Risk Admin',
    role: 'admin',
    entityIds: [],
    rawKey: 'ci_adm_demo_master_key_0001',
  },
  {
    id: 'key_rsk_02',
    name: 'Chief Risk Manager',
    role: 'risk_manager',
    entityIds: [],
    rawKey: 'ci_rsk_demo_manager_key_0002',
  },
  {
    id: 'key_prc_03',
    name: 'US Procurement Buyer',
    role: 'procurement',
    entityIds: ['ent_us_hq'],
    rawKey: 'ci_prc_demo_buyer_key_0003',
  },
  {
    id: 'key_apf_04',
    name: 'US AP Finance Controller',
    role: 'ap_finance',
    entityIds: ['ent_us_hq'],
    rawKey: 'ci_apf_demo_finance_key_0004',
  },
  {
    id: 'key_aud_05',
    name: 'External Insurance Auditor',
    role: 'auditor',
    entityIds: [],
    rawKey: 'ci_aud_demo_auditor_key_0005',
  },
  {
    id: 'key_obs_06',
    name: 'EU Operations Observer',
    role: 'observer',
    entityIds: ['ent_eu_ops'],
    rawKey: 'ci_obs_demo_eu_only_key_0006',
  },
];

function createInitialState() {
  const state = {
    product: 'COIForge',
    version: '1.0.0',
    createdAt: new Date().toISOString(),
    entities: [
      {
        id: 'ent_us_hq',
        name: 'Apex Cloud Systems Inc.',
        jurisdiction: 'US-DE',
        certificateHolderName: 'Apex Cloud Systems Inc.',
        certificateHolderAddress: '548 Market St, Suite 41000, San Francisco, CA 94104',
      },
      {
        id: 'ent_eu_ops',
        name: 'Apex Cloud Europe GmbH',
        jurisdiction: 'DE',
        certificateHolderName: 'Apex Cloud Europe GmbH',
        certificateHolderAddress: 'Friedrichstrasse 114A, 10117 Berlin, Germany',
      },
    ],
    apiKeys: DEMO_API_KEYS.map((k) => ({
      id: k.id,
      name: k.name,
      role: k.role,
      entityIds: k.entityIds,
      prefix: k.rawKey.slice(0, 12),
      keyHash: hashApiKey(k.rawKey),
      active: true,
      createdAt: new Date().toISOString(),
    })),
    customCarriers: [],
    templates: [],
    vendors: [],
    cois: [],
    waivers: [],
    radarHistory: [],
    brokerInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    governance: {
      globalApFreeze: false,
      globalApFreezeReason: null,
      radarLastSweepByEntity: {},
    },
    auditLog: [],
  };

  ensureSigningKeys(state);

  // 1. Requirement Templates (all limits in exact integer USD cents)
  createRequirementTemplate(
    state,
    {
      id: 'tpl_saas_tier1',
      name: 'Tier 1 — Enterprise SaaS & Data Subprocessor',
      riskTier: 'TIER_1_CRITICAL',
      description: 'Mandatory Cyber $5M, Tech E&O $5M, CGL $2M/$4M (Umbrella stackable), AM Best A- floor',
      minAmBestRating: 'A-',
      requireAdmittedCarrier: false,
      allowUmbrellaStacking: true,
      requireExactCertHolder: true,
      requireClaimsMadeRetroContinuity: true,
      cureWindowDays: 15,
      requiredLines: [
        { line: 'CGL', minPerOccurrenceCents: 200000000, minAggregateCents: 400000000, maxDeductibleCents: 5000000 },
        { line: 'CYBER', minPerOccurrenceCents: 500000000, minAggregateCents: 500000000, maxDeductibleCents: 10000000 },
        { line: 'TECH_EO', minPerOccurrenceCents: 500000000, minAggregateCents: 500000000, maxDeductibleCents: 10000000 },
      ],
      requiredEndorsements: ['CG_20_10', 'CG_20_01', 'CG_24_04', 'NOC_30'],
    },
    'seed:system'
  );

  createRequirementTemplate(
    state,
    {
      id: 'tpl_gc_tier2',
      name: 'Tier 2 — General Contractor & On-Site Construction',
      riskTier: 'TIER_2_HIGH',
      description: 'CGL $2M/$4M, Auto $1M CSL, Statutory WC, CG 20 10 + CG 20 37 Completed Ops + WC Waiver',
      minAmBestRating: 'A-',
      requireAdmittedCarrier: true,
      allowUmbrellaStacking: true,
      requireExactCertHolder: true,
      requireClaimsMadeRetroContinuity: true,
      cureWindowDays: 10,
      requiredLines: [
        { line: 'CGL', minPerOccurrenceCents: 200000000, minAggregateCents: 400000000, maxDeductibleCents: 2500000 },
        { line: 'AUTO', minPerOccurrenceCents: 100000000, minAggregateCents: 100000000, maxDeductibleCents: 1000000 },
        { line: 'WC', minPerOccurrenceCents: 100000000, minAggregateCents: 100000000, maxDeductibleCents: 1000000, requireStatutory: true },
      ],
      requiredEndorsements: ['CG_20_10', 'CG_20_37', 'CG_20_01', 'CG_24_04', 'WC_00_03_13', 'NOC_30'],
    },
    'seed:system'
  );

  createRequirementTemplate(
    state,
    {
      id: 'tpl_logistics_tier3',
      name: 'Tier 3 — Commercial Fleet & Logistics Carrier',
      riskTier: 'TIER_3_FLEET',
      description: 'CGL $1M/$2M, Auto $2M CSL (Umbrella stackable), Statutory WC, AM Best A- floor',
      minAmBestRating: 'A-',
      requireAdmittedCarrier: false,
      allowUmbrellaStacking: true,
      requireExactCertHolder: true,
      requireClaimsMadeRetroContinuity: false,
      cureWindowDays: 15,
      requiredLines: [
        { line: 'CGL', minPerOccurrenceCents: 100000000, minAggregateCents: 200000000, maxDeductibleCents: 2500000 },
        { line: 'AUTO', minPerOccurrenceCents: 200000000, minAggregateCents: 200000000, maxDeductibleCents: 2500000 },
        { line: 'WC', minPerOccurrenceCents: 100000000, minAggregateCents: 100000000, maxDeductibleCents: 1000000, requireStatutory: true },
      ],
      requiredEndorsements: ['CG_20_10', 'CG_24_04', 'NOC_30'],
    },
    'seed:system'
  );

  createRequirementTemplate(
    state,
    {
      id: 'tpl_advisor_tier4',
      name: 'Tier 4 — Advisory & Low-Risk Consultant',
      riskTier: 'TIER_4_LOW',
      description: 'CGL $1M/$2M, Tech E&O $1M/$2M, AM Best B++ floor',
      minAmBestRating: 'B++',
      requireAdmittedCarrier: false,
      allowUmbrellaStacking: true,
      requireExactCertHolder: true,
      requireClaimsMadeRetroContinuity: true,
      cureWindowDays: 30,
      requiredLines: [
        { line: 'CGL', minPerOccurrenceCents: 100000000, minAggregateCents: 200000000, maxDeductibleCents: 5000000 },
        { line: 'TECH_EO', minPerOccurrenceCents: 100000000, minAggregateCents: 200000000, maxDeductibleCents: 5000000 },
      ],
      requiredEndorsements: ['CG_20_10', 'NOC_30'],
    },
    'seed:system'
  );

  // 2. Demo Vendors covering all 4 realistic commercial states
  // Vendor A: COMPLIANT via Umbrella Tower Stacking (CGL $1M/$2M + Umbrella $5M/$5M >= $2M/$4M) & Sealed CIVR1
  registerVendor(
    state,
    {
      id: 'vnd_cloudscale',
      entityId: 'ent_us_hq',
      name: 'CloudScale Infrastructure LLC',
      category: 'SAAS_SUBPROCESSOR',
      templateId: 'tpl_saas_tier1',
      contractStartDate: '2025-01-15',
      annualSpendCents: 48000000,
      brokerName: 'Marsh Tech Risk Desk',
      brokerEmail: 'certs@marshtech.example',
      internalRiskNotes: 'Tier-1 SOC2 subprocessor; umbrella tower verified.',
    },
    'seed:system'
  );

  const cloudCoi = submitCoi(
    state,
    {
      id: 'coi_cloudscale_v1',
      vendorId: 'vnd_cloudscale',
      certificateNumber: 'ACORD-2026-CS-8810',
      issueDate: offsetDaysUtc(-45),
      certificateHolderName: 'Apex Cloud Systems Inc.',
      certificateHolderAddress: '548 Market St, Suite 41000, San Francisco, CA 94104',
      policies: [
        {
          line: 'CGL',
          policyNumber: 'CHB-CGL-991042',
          carrierNaic: '20281',
          coverageType: 'OCCURRENCE',
          effectiveDate: offsetDaysUtc(-60),
          expirationDate: offsetDaysUtc(305),
          perOccurrenceCents: 100000000,
          aggregateCents: 200000000,
          deductibleCents: 1000000,
          endorsements: ['CG_20_10', 'CG_20_01', 'CG_24_04', 'NOC_30'],
        },
        {
          line: 'UMBRELLA',
          policyNumber: 'CHB-UMB-991043',
          carrierNaic: '20281',
          coverageType: 'OCCURRENCE',
          effectiveDate: offsetDaysUtc(-60),
          expirationDate: offsetDaysUtc(305),
          perOccurrenceCents: 500000000,
          aggregateCents: 500000000,
          deductibleCents: 1000000,
          underlyingLines: ['CGL', 'AUTO'],
          endorsements: ['NOC_30'],
        },
        {
          line: 'CYBER',
          policyNumber: 'COL-CYB-554012',
          carrierNaic: '29874',
          coverageType: 'CLAIMS_MADE',
          effectiveDate: offsetDaysUtc(-60),
          expirationDate: offsetDaysUtc(305),
          retroactiveDate: '2023-01-01',
          perOccurrenceCents: 500000000,
          aggregateCents: 500000000,
          deductibleCents: 5000000,
          endorsements: ['NOC_30'],
        },
        {
          line: 'TECH_EO',
          policyNumber: 'BEZ-EO-778210',
          carrierNaic: '37540',
          coverageType: 'CLAIMS_MADE',
          effectiveDate: offsetDaysUtc(-60),
          expirationDate: offsetDaysUtc(305),
          retroactiveDate: '2023-01-01',
          perOccurrenceCents: 500000000,
          aggregateCents: 500000000,
          deductibleCents: 5000000,
          endorsements: ['NOC_30'],
        },
      ],
    },
    'US Procurement Buyer',
    'BROKER_EMAIL_INGEST'
  );
  verifyAndSealCoi(state, cloudCoi.coi.id, 'Chief Risk Manager');

  // Vendor B: NON_COMPLIANT (CGL limit shortfall, weak B- carrier on Auto, missing CG_20_37, excess deductible)
  registerVendor(
    state,
    {
      id: 'vnd_buildright',
      entityId: 'ent_us_hq',
      name: 'BuildRight Commercial Contractors Inc.',
      category: 'GENERAL_CONTRACTOR',
      templateId: 'tpl_gc_tier2',
      contractStartDate: '2025-06-01',
      annualSpendCents: 125000000,
      brokerName: 'Aon Construction Desk',
      brokerEmail: 'coi@aonbuild.example',
      internalRiskNotes: 'HQ tenant-improvement contractor; high slip-and-fall exposure.',
    },
    'seed:system'
  );

  submitCoi(
    state,
    {
      id: 'coi_buildright_v1',
      vendorId: 'vnd_buildright',
      certificateNumber: 'ACORD-2026-BR-2041',
      issueDate: offsetDaysUtc(-20),
      certificateHolderName: 'Apex Cloud Systems Inc.',
      policies: [
        {
          line: 'CGL',
          policyNumber: 'TRV-CGL-33109',
          carrierNaic: '25658',
          coverageType: 'OCCURRENCE',
          effectiveDate: offsetDaysUtc(-30),
          expirationDate: offsetDaysUtc(335),
          perOccurrenceCents: 100000000, // Shortfall $1M vs $2M req (no umbrella)
          aggregateCents: 200000000, // Shortfall $2M vs $4M req
          deductibleCents: 5000000, // Exceeds $25k max deductible
          endorsements: ['CG_20_10', 'CG_20_01', 'CG_24_04', 'NOC_30'], // Missing CG_20_37
        },
        {
          line: 'AUTO',
          policyNumber: 'TCR-AUT-11092',
          carrierNaic: '99101', // B- carrier below A- floor!
          coverageType: 'OCCURRENCE',
          effectiveDate: offsetDaysUtc(-30),
          expirationDate: offsetDaysUtc(335),
          perOccurrenceCents: 100000000,
          aggregateCents: 100000000,
          deductibleCents: 500000,
          endorsements: ['NOC_30'],
        },
        {
          line: 'WC',
          policyNumber: 'HRF-WC-88401',
          carrierNaic: '19682',
          coverageType: 'OCCURRENCE',
          effectiveDate: offsetDaysUtc(-30),
          expirationDate: offsetDaysUtc(335),
          perOccurrenceCents: 100000000,
          aggregateCents: 100000000,
          deductibleCents: 0,
          statutory: true,
          endorsements: ['WC_00_03_13'],
        },
      ],
    },
    'US Procurement Buyer',
    'INTERNAL_API'
  );

  // Vendor C: EXPIRING_SOON (Auto policy expires in 12 days -> 15-day renewal cliff)
  registerVendor(
    state,
    {
      id: 'vnd_swiftfreight',
      entityId: 'ent_us_hq',
      name: 'SwiftFreight Logistics LLC',
      category: 'LOGISTICS_CARRIER',
      templateId: 'tpl_logistics_tier3',
      contractStartDate: '2025-03-01',
      annualSpendCents: 31000000,
      brokerName: 'Gallagher Transport Desk',
      brokerEmail: 'renewals@gallagherfleet.example',
      internalRiskNotes: 'Server rack freight transport; renewal pending.',
    },
    'seed:system'
  );

  submitCoi(
    state,
    {
      id: 'coi_swiftfreight_v1',
      vendorId: 'vnd_swiftfreight',
      certificateNumber: 'ACORD-2025-SF-7712',
      issueDate: offsetDaysUtc(-353),
      certificateHolderName: 'Apex Cloud Systems Inc.',
      policies: [
        {
          line: 'CGL',
          policyNumber: 'ZUR-CGL-60211',
          carrierNaic: '16535',
          coverageType: 'OCCURRENCE',
          effectiveDate: offsetDaysUtc(-353),
          expirationDate: offsetDaysUtc(12),
          perOccurrenceCents: 100000000,
          aggregateCents: 200000000,
          deductibleCents: 1000000,
          endorsements: ['CG_20_10', 'CG_24_04', 'NOC_30'],
        },
        {
          line: 'AUTO',
          policyNumber: 'ZUR-AUT-60212',
          carrierNaic: '16535',
          coverageType: 'OCCURRENCE',
          effectiveDate: offsetDaysUtc(-353),
          expirationDate: offsetDaysUtc(12),
          perOccurrenceCents: 200000000,
          aggregateCents: 200000000,
          deductibleCents: 1000000,
          endorsements: ['NOC_30'],
        },
        {
          line: 'WC',
          policyNumber: 'ZUR-WC-60213',
          carrierNaic: '16535',
          coverageType: 'OCCURRENCE',
          effectiveDate: offsetDaysUtc(-353),
          expirationDate: offsetDaysUtc(12),
          perOccurrenceCents: 100000000,
          aggregateCents: 100000000,
          deductibleCents: 0,
          statutory: true,
          endorsements: ['NOC_30'],
        },
      ],
    },
    'US Procurement Buyer',
    'INTERNAL_API'
  );

  // Vendor D: EU Entity, EXPIRED_LAPSED + Claims-Made Retroactive Date Gap
  registerVendor(
    state,
    {
      id: 'vnd_eurodev',
      entityId: 'ent_eu_ops',
      name: 'NordicDev Engineering GmbH',
      category: 'SAAS_SUBPROCESSOR',
      templateId: 'tpl_saas_tier1',
      contractStartDate: '2024-02-01',
      annualSpendCents: 29000000,
      brokerName: 'Funk Gruppe Berlin',
      brokerEmail: 'coi@funkgruppe.example',
      internalRiskNotes: 'EU subprocessor — lapsed Cyber policy triggered AP block.',
    },
    'seed:system'
  );

  submitCoi(
    state,
    {
      id: 'coi_eurodev_v1',
      vendorId: 'vnd_eurodev',
      certificateNumber: 'ACORD-2025-ND-1190',
      issueDate: offsetDaysUtc(-380),
      certificateHolderName: 'Apex Cloud Europe GmbH',
      policies: [
        {
          line: 'CGL',
          policyNumber: 'ALZ-CGL-44901',
          carrierNaic: '21415',
          coverageType: 'OCCURRENCE',
          effectiveDate: offsetDaysUtc(-380),
          expirationDate: offsetDaysUtc(180),
          perOccurrenceCents: 200000000,
          aggregateCents: 400000000,
          deductibleCents: 1000000,
          endorsements: ['CG_20_10', 'CG_20_01', 'CG_24_04', 'NOC_30'],
        },
        {
          line: 'CYBER',
          policyNumber: 'ALZ-CYB-44902',
          carrierNaic: '21415',
          coverageType: 'CLAIMS_MADE',
          effectiveDate: offsetDaysUtc(-380),
          expirationDate: offsetDaysUtc(-14), // Expired 14 days ago!
          retroactiveDate: '2025-01-01', // Retro gap after contractStartDate 2024-02-01!
          perOccurrenceCents: 500000000,
          aggregateCents: 500000000,
          deductibleCents: 5000000,
          endorsements: ['NOC_30'],
        },
        {
          line: 'TECH_EO',
          policyNumber: 'ALZ-EO-44903',
          carrierNaic: '21415',
          coverageType: 'CLAIMS_MADE',
          effectiveDate: offsetDaysUtc(-380),
          expirationDate: offsetDaysUtc(180),
          retroactiveDate: '2023-06-01',
          perOccurrenceCents: 500000000,
          aggregateCents: 500000000,
          deductibleCents: 5000000,
          endorsements: ['NOC_30'],
        },
      ],
    },
    'Master Risk Admin',
    'INTERNAL_API'
  );

  // Pre-seeded AES-256-GCM Encrypted ACORD 25 Certificate in Vault
  storeVaultArtifact(
    state,
    {
      id: 'doc_acord_cloudscale_01',
      entityId: 'ent_us_hq',
      vendorId: 'vnd_cloudscale',
      coiId: 'coi_cloudscale_v1',
      category: 'ACORD_25_CERT',
      filename: 'ACORD25-CloudScale-2026.txt',
      mimeType: 'text/plain',
      content: 'ACORD 25 CERTIFICATE OF LIABILITY INSURANCE | INSURED: CloudScale Infrastructure LLC | HOLDER: Apex Cloud Systems Inc. | CHUBB NAIC 20281 | UMBRELLA $5M | CYBER $5M',
      legalHold: true,
    },
    'seed:system'
  );

  // Pre-seeded Broker Renewal Portal Invite for BuildRight (PIN: 739204)
  createBrokerInvite(
    state,
    {
      id: 'inv_broker_demo_01',
      vendorId: 'vnd_buildright',
      brokerName: 'Aon Construction Desk',
      brokerEmail: 'coi@aonbuild.example',
      pin: '739204',
      ttlDays: 60,
    },
    'seed:system'
  );

  appendAudit(state, {
    action: 'system.seeded',
    actor: 'seed:system',
    targetId: 'coiforge_v1',
    details: { entities: state.entities.length, templates: state.templates.length, vendors: state.vendors.length },
  });

  return state;
}

module.exports = {
  DEMO_API_KEYS,
  createInitialState,
};
