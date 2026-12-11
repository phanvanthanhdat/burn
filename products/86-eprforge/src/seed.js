'use strict';

const { ensureSigningKeys, hashPin, appendAudit } = require('./security');
const { registerProRegistration, createSkuBom, certifySkuBom, ingestSalesVolume } = require('./bom-engine');
const { prepareDeclaration, certifyDeclaration, runComplianceRadar } = require('./filing-engine');
const { storeVaultDocument } = require('./vault-engine');

function createInitialState() {
  const systemActor = { id: 'usr_system', name: 'EPRForge Seed', email: 'system@eprforge.local', role: 'ADMIN' };
  const engActor = { id: 'usr_eng', name: 'Hana Sato (Packaging Eng)', email: 'eng@eprforge.local', role: 'PACKAGING_ENG' };
  const cfoActor = { id: 'usr_cfo', name: 'Clara Richter (Sustainability CFO)', email: 'cfo@eprforge.local', role: 'SUSTAINABILITY_CFO' };

  const state = {
    meta: {
      product: 'EPRForge',
      version: '1.0.0',
      createdAt: new Date().toISOString(),
    },
    apiKeys: [
      { key: 'epr_admin_key', id: 'usr_admin', name: 'Global EPR Admin', email: 'admin@eprforge.local', role: 'ADMIN', jurisdictionScope: 'ALL' },
      { key: 'epr_cfo_key', id: 'usr_cfo', name: 'Clara Richter (Sustainability CFO)', email: 'cfo@eprforge.local', role: 'SUSTAINABILITY_CFO', jurisdictionScope: 'ALL' },
      { key: 'epr_mgr_key', id: 'usr_mgr', name: 'Julian Weber (EPR Compliance Mgr)', email: 'mgr@eprforge.local', role: 'EPR_COMPLIANCE_MGR', jurisdictionScope: 'ALL' },
      { key: 'epr_eng_key', id: 'usr_eng', name: 'Hana Sato (Packaging Eng)', email: 'eng@eprforge.local', role: 'PACKAGING_ENG', jurisdictionScope: 'ALL' },
      { key: 'epr_eu_de_key', id: 'usr_de', name: 'Lukas Meyer (DE VerpackG Mgr)', email: 'de@eprforge.local', role: 'REGIONAL_EPR_MGR', jurisdictionScope: 'DE' },
      { key: 'epr_auditor_key', id: 'usr_auditor', name: 'Nadia Patel (External Auditor)', email: 'auditor@eprforge.local', role: 'AUDITOR', jurisdictionScope: 'ALL' },
    ],
    governance: {
      globalAuditFreeze: false,
      freezeReason: null,
      freezeUpdatedBy: null,
      freezeUpdatedAt: null,
    },
    registrations: [],
    boms: [],
    salesVolumes: [],
    declarations: [],
    exceptions: [],
    journalEntries: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
    radar: {},
  };

  ensureSigningKeys(state);

  // 1. Seed 4 Active PRO Registrations across DE, FR, UK, US_CA (US_OR intentionally unregistered for gate demo)
  registerProRegistration(state, systemActor, {
    id: 'pro_de_lucid',
    jurisdictionCode: 'DE',
    stream: 'PACKAGING',
    uin: 'DE5489201134782',
    proAuthority: 'ZSVR LUCID + Interseroh+',
    entityLegalName: 'NordicEco Consumer GmbH',
    annualRevenueCents: 2800000000,
  });

  registerProRegistration(state, systemActor, {
    id: 'pro_fr_citeo',
    jurisdictionCode: 'FR',
    stream: 'PACKAGING',
    uin: 'FR294810_01KXYZ',
    proAuthority: 'CITEO / ADEME SYDEREP',
    entityLegalName: 'NordicEco France SAS',
    annualRevenueCents: 1900000000,
  });

  registerProRegistration(state, systemActor, {
    id: 'pro_uk_packuk',
    jurisdictionCode: 'UK',
    stream: 'PACKAGING',
    uin: 'UK-EPR-992104',
    proAuthority: 'PackUK / Defra RPD',
    entityLegalName: 'NordicEco UK Ltd',
    annualRevenueCents: 350000000, // £3.5M -> Large Producer if >=50t, else Small/Exempt
  });

  registerProRegistration(state, systemActor, {
    id: 'pro_ca_sb54',
    jurisdictionCode: 'US_CA',
    stream: 'PACKAGING',
    uin: 'US-CA-CAA-7712',
    proAuthority: 'Circular Action Alliance (CAA)',
    entityLegalName: 'NordicEco North America Inc.',
    annualRevenueCents: 4200000000,
  });

  // 2. Seed 4 realistic Multi-Layer Packaging, WEEE & Battery SKU BOMs
  const bomEco = createSkuBom(state, engActor, {
    id: 'bom_eco_bottle',
    skuCode: 'SKU-ECO-BOTTLE-500',
    productName: 'HydraPure 500ml Recycled PET Bottle',
    supplierId: 'sup_pack_nordic',
    targetJurisdictions: ['DE', 'FR', 'UK', 'US_CA'],
    hasTrimanLabel: true,
    components: [
      {
        layer: 'PRIMARY',
        componentName: '50% PCR Clear PET Bottle',
        materialCode: 'PET_RIGID_CLEAR',
        weightGrams: 40,
        pcrPercent: 50,
        pcrCertRef: 'GRS-2026-PET-8821',
        isRecyclableDesign: true,
      },
      {
        layer: 'SECONDARY',
        componentName: 'FSC Corrugated Retail Carton',
        materialCode: 'PAPER_CORRUGATED',
        weightGrams: 120,
        pcrPercent: 80,
        pcrCertRef: 'FSC-MIX-2026-4410',
        isRecyclableDesign: true,
      },
      {
        layer: 'TERTIARY',
        componentName: 'Corrugated Master Shipper Share',
        materialCode: 'PAPER_CORRUGATED',
        weightGrams: 40,
        pcrPercent: 60,
        pcrCertRef: 'FSC-MIX-2026-4410',
        isRecyclableDesign: true,
      },
    ],
  });
  certifySkuBom(state, cfoActor, bomEco.id);

  const bomHub = createSkuBom(state, engActor, {
    id: 'bom_smart_hub',
    skuCode: 'SKU-SMART-HUB-V2',
    productName: 'AeroSense Smart Home Sensor Hub v2',
    supplierId: 'sup_elec_shenzhen',
    targetJurisdictions: ['DE', 'FR', 'EU_BATT'],
    hasTrimanLabel: true,
    hasWheeledBinMark: true,
    components: [
      {
        layer: 'PRIMARY',
        componentName: 'Molded Pulp & Corrugated Retail Box',
        materialCode: 'PAPER_CORRUGATED',
        weightGrams: 180,
        pcrPercent: 65,
        pcrCertRef: 'FSC-2026-9910',
        isRecyclableDesign: true,
      },
      {
        layer: 'SECONDARY',
        componentName: 'LDPE Anti-Static Dust Bag',
        materialCode: 'LDPE_FLEXIBLE_FILM',
        weightGrams: 12,
        pcrPercent: 0,
        isRecyclableDesign: true,
      },
      {
        layer: 'WEEE',
        componentName: 'Cat. 6 Small IT PCB & Enclosure',
        materialCode: 'WEEE_SMALL_IT',
        weightGrams: 220,
        pcrPercent: 0,
        isRecyclableDesign: true,
      },
      {
        layer: 'BATTERY',
        componentName: '18650 Portable Li-Ion Cell',
        materialCode: 'BATTERY_LI_ION',
        weightGrams: 48,
        pcrPercent: 0,
        isRecyclableDesign: true,
      },
    ],
  });
  certifySkuBom(state, cfoActor, bomHub.id);

  // Draft SKU with PVC + Carbon Black malus (uncertified -> blocks Marketplace Gate)
  createSkuBom(state, engActor, {
    id: 'bom_lux_pvc_draft',
    skuCode: 'SKU-LUX-TRAY-PVC',
    productName: 'Obsidian Cosmetic Gift Tray (PVC + Carbon Black)',
    supplierId: 'sup_pack_nordic',
    targetJurisdictions: ['DE', 'FR'],
    hasTrimanLabel: true,
    components: [
      {
        layer: 'PRIMARY',
        componentName: 'Black PVC Blister Clamshell',
        materialCode: 'PVC_PACKAGING',
        weightGrams: 85,
        pcrPercent: 0,
        hasCarbonBlack: true,
        isRecyclableDesign: false,
      },
      {
        layer: 'SECONDARY',
        componentName: 'Rigid Display Sleeve',
        materialCode: 'PAPER_CORRUGATED',
        weightGrams: 95,
        pcrPercent: 0,
        isRecyclableDesign: true,
      },
    ],
  });

  // Draft SKU containing EPS Foam targeted at US_CA -> triggers CRITICAL CA SB 54 prohibition!
  createSkuBom(state, engActor, {
    id: 'bom_ca_eps_blocked',
    skuCode: 'SKU-CA-COOLER-EPS',
    productName: 'ColdChain Insulated EPS Shipping Cooler',
    supplierId: 'sup_foam_west',
    targetJurisdictions: ['US_CA'],
    hasTrimanLabel: false,
    components: [
      {
        layer: 'PRIMARY',
        componentName: 'Expanded Polystyrene Foam Liner',
        materialCode: 'EPS_FOAM',
        weightGrams: 450,
        pcrPercent: 0,
        isRecyclableDesign: false,
      },
    ],
  });

  // 3. Seed Placed-on-Market Sales Batches
  ingestSalesVolume(state, engActor, {
    id: 'sls_de_q4_eco',
    idempotencyKey: 'seed-de-q4-eco',
    jurisdictionCode: 'DE',
    reportingPeriod: '2026-Q4',
    channel: 'AMAZON_DE_FBA',
    skuCode: 'SKU-ECO-BOTTLE-500',
    unitsSold: 120000, // 120k * 200g = 24,000,000g (24 metric tonnes)
  });

  ingestSalesVolume(state, engActor, {
    id: 'sls_fr_q3_eco',
    idempotencyKey: 'seed-fr-q3-eco',
    jurisdictionCode: 'FR',
    reportingPeriod: '2026-Q3',
    channel: 'ZALANDO_FR',
    skuCode: 'SKU-ECO-BOTTLE-500',
    unitsSold: 80000,
  });

  ingestSalesVolume(state, engActor, {
    id: 'sls_ca_q4_eco',
    idempotencyKey: 'seed-ca-q4-eco',
    jurisdictionCode: 'US_CA',
    reportingPeriod: '2026-Q4',
    channel: 'DIRECT_DTC_US',
    skuCode: 'SKU-ECO-BOTTLE-500',
    unitsSold: 60000,
  });

  // 4. Prepare DE Q4 declaration (awaiting CFO certification) & certify historical FR Q3 declaration (period locked!)
  prepareDeclaration(state, engActor, {
    id: 'decl_de_2026_q4',
    declarationNumber: 'PRO-DE-2026-Q4',
    jurisdictionCode: 'DE',
    reportingPeriod: '2026-Q4',
  });

  const frQ3 = prepareDeclaration(state, engActor, {
    id: 'decl_fr_2026_q3',
    declarationNumber: 'PRO-FR-2026-Q3',
    jurisdictionCode: 'FR',
    reportingPeriod: '2026-Q3',
  });
  certifyDeclaration(state, cfoActor, frQ3.declaration.id);

  // 5. Seed encrypted 7-year PCR Lab Certificate in Vault under legal hold
  storeVaultDocument(state, engActor, {
    id: 'vdoc_seed_pcr_grs',
    supplierId: 'sup_pack_nordic',
    jurisdictionCode: 'DE',
    skuId: bomEco.id,
    docType: 'PCR_LAB_CERT',
    title: 'GRS 4.0 Verified 50% Post-Consumer Recycled PET Lab Certificate',
    content: JSON.stringify({
      certRef: 'GRS-2026-PET-8821',
      supplier: 'NordicPack Resin AB',
      resinType: 'rPET Food-Grade Clear',
      verifiedPcrPercent: 50,
      labAccreditation: 'ISO/IEC 17025 Control Union',
      validUntil: '2027-12-31',
    }),
    legalHold: true,
    legalHoldReason: '7-Year EU PPWR & ZSVR LUCID Eco-Modulation Bonus Verification Hold',
  });

  // 6. Seed Demo Supplier Packaging Declaration Portal Invite (PIN: 834912)
  state.portalInvites.push({
    id: 'inv_demo_sup_pack',
    supplierId: 'sup_pack_nordic',
    supplierName: 'NordicPack Resin & Cartons AB',
    jurisdictionCode: 'DE',
    contactEmail: 'compliance@nordicpack-demo.example',
    pinHash: hashPin('834912'),
    active: true,
    createdBy: 'system@eprforge.local',
    createdAt: new Date().toISOString(),
  });

  // Run initial radar with past timestamp so immediate API test can also verify 24h cooldown or fresh run cleanly
  runComplianceRadar(state, systemActor, { asOfDate: '2026-12-06', force: true });
  state.radar.lastRunAt = new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString();

  appendAudit(state, {
    action: 'system.seeded',
    actor: systemActor,
    details: {
      registrations: state.registrations.length,
      boms: state.boms.length,
      salesVolumes: state.salesVolumes.length,
      declarations: state.declarations.length,
    },
  });

  return state;
}

module.exports = { createInitialState };
