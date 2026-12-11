'use strict';

const { ensureSigningKeys, hashApiKey, appendAudit } = require('./security');
const { createSkuClassification, approveSkuClassification } = require('./classifier-engine');
const { createOriginAssessment, certifyOriginCertificate } = require('./origin-engine');
const { createShipmentEntry, certifyShipmentEntry } = require('./landed-cost-engine');
const { createBrokerInvite, authenticateBrokerInvite, submitBrokerQuery } = require('./governance-engine');
const { storeVaultArtifact } = require('./vault-engine');

const DEMO_KEYS = [
  {
    rawKey: 'tf_adm_demo_master_key_0001',
    id: 'usr_admin',
    name: 'Elena Vance (VP Trade Compliance)',
    email: 'elena.vance@apexrobotics.io',
    role: 'ADMIN',
    importerIds: null,
  },
  {
    rawKey: 'tf_trd_demo_officer_key_0002',
    id: 'usr_trade_officer',
    name: 'Marcus Chen (Licensed Customs Broker)',
    email: 'marcus.chen@apexrobotics.io',
    role: 'TRADE_OFFICER',
    importerIds: null,
  },
  {
    rawKey: 'tf_cls_demo_analyst_key_0003',
    id: 'usr_classifier',
    name: 'Priya Nair (HS Classification Specialist)',
    email: 'priya.nair@apexrobotics.io',
    role: 'CLASSIFIER',
    importerIds: null,
  },
  {
    rawKey: 'tf_sup_demo_ops_key_0004',
    id: 'usr_supply_ops',
    name: 'David Morales (Global Supply Ops)',
    email: 'david.morales@apexrobotics.io',
    role: 'SUPPLY_OPS',
    importerIds: null,
  },
  {
    rawKey: 'tf_brk_demo_ext_key_0005',
    id: 'usr_ext_broker',
    name: 'Sarah Jenkins (Expeditors Brokerage)',
    email: 'sarah.jenkins@expeditors-demo.com',
    role: 'EXTERNAL_BROKER',
    importerIds: ['imp_us_hq', 'imp_eu_gmbh'],
  },
  {
    rawKey: 'tf_obs_vn_only_key_0006',
    id: 'usr_vn_observer',
    name: 'Minh Nguyen (VN Plant Trade Observer)',
    email: 'minh.nguyen@apexrobotics.vn',
    role: 'ENTITY_OBSERVER',
    importerIds: ['imp_vn_mfg'],
  },
];

function createInitialState() {
  const state = {
    meta: {
      product: 'TariffForge',
      version: '1.0.0',
      createdAt: new Date().toISOString(),
    },
    importers: [
      {
        id: 'imp_us_hq',
        name: 'Apex Robotics Inc. (US IOR)',
        country: 'US',
        iorNumber: '94-3819204-00',
        eori: null,
        bondType: 'CONTINUOUS_50K',
      },
      {
        id: 'imp_eu_gmbh',
        name: 'Apex Robotics GmbH (EU EORI)',
        country: 'DE',
        iorNumber: null,
        eori: 'DE948271645019283',
        bondType: 'EU_DEFERMENT_ACCOUNT',
      },
      {
        id: 'imp_vn_mfg',
        name: 'Apex Precision VN Co., Ltd (VN Exporter/Importer)',
        country: 'VN',
        iorNumber: '0316928471',
        eori: null,
        bondType: 'VN_EPE_CUSTOMS',
      },
    ],
    apiKeys: DEMO_KEYS.map((k) => ({
      id: k.id,
      name: k.name,
      email: k.email,
      role: k.role,
      importerIds: k.importerIds,
      keyHash: hashApiKey(k.rawKey),
      keyPrefix: k.rawKey.slice(0, 12),
    })),
    skus: [],
    originCertificates: [],
    shipments: [],
    waivers: [],
    radarSnapshots: [],
    brokerInvites: [],
    brokerQueries: [],
    webhooks: [],
    webhookDeliveries: [],
    governance: {
      auditFreezeActive: false,
      auditFreezeReason: null,
      lastRadarRunAt: null,
    },
    auditLog: [],
  };

  ensureSigningKeys(state);

  const classifier = DEMO_KEYS[2];
  const tradeOfficer = DEMO_KEYS[1];
  const supplyOps = DEMO_KEYS[3];
  const admin = DEMO_KEYS[0];

  // 1. Approved US IoT Gateway (MX -> US under USMCA)
  const skuGateway = createSkuClassification(
    state,
    {
      id: 'sku_iot_gw_01',
      importerId: 'imp_us_hq',
      skuCode: 'APX-IOT-GW4',
      productName: 'Apex Industrial WiFi/LoRa IoT Edge Gateway',
      description: 'Multi-protocol wireless ethernet telemetry gateway with embedded PCB transceiver',
      hsCode: '8517.62.00',
      originCountry: 'MX',
      griJustification: 'GRI 1 & Section XVI Note 2(a): apparatus for transmission/reception of digital telemetry data.',
      materialComposition: [
        { material: 'PCBA Electronics', shareBps: 6500 },
        { material: 'Polycarbonate Housing', shareBps: 2500 },
        { material: 'Copper Antenna & Connectors', shareBps: 1000 },
      ],
      mfnDutyBps: 0,
      usSection301Bps: 2500,
      pgaFlags: ['FCC'],
      pgaClearances: ['FCC'],
      unitValueCents: 18500,
      reviewerEmail: tradeOfficer.email,
    },
    classifier
  );
  approveSkuClassification(state, skuGateway.id, { notes: 'Verified FCC Part 15 ID & HTS 8517.62.00' }, tradeOfficer);

  // 2. Approved US EV Charger Power Module (MX -> US USMCA eligible, MFN 1.5% + Sec 301 25% if CN)
  const skuEvCharger = createSkuClassification(
    state,
    {
      id: 'sku_ev_pwr_02',
      importerId: 'imp_us_hq',
      skuCode: 'APX-EVSE-22KW',
      productName: 'Apex 22kW EV Fast Charger Static Power Converter Module',
      description: 'AC/DC high-efficiency static power converter inverter module for commercial EVSE stations',
      hsCode: '8504.40.95',
      originCountry: 'MX',
      griJustification: 'GRI 1: static power conversion module classified in heading 8504.40.95.',
      materialComposition: [
        { material: 'SiC Power Stage & PCB', shareBps: 5500 },
        { material: 'Copper Magnetics', shareBps: 3000 },
        { material: 'Aluminum Heatsink', shareBps: 1500 },
      ],
      mfnDutyBps: 150,
      usSection301Bps: 2500,
      pgaFlags: ['FCC', 'DOE'],
      pgaClearances: ['FCC', 'DOE'],
      unitValueCents: 64000,
      reviewerEmail: tradeOfficer.email,
    },
    classifier
  );
  approveSkuClassification(state, skuEvCharger.id, { notes: 'USMCA power module verified' }, tradeOfficer);

  // 3. Approved EU CNC Aluminum Chassis (VN -> DE under EVFTA + EU CBAM Scope!)
  const skuAluChassis = createSkuClassification(
    state,
    {
      id: 'sku_alu_enc_03',
      importerId: 'imp_eu_gmbh',
      skuCode: 'APX-CNC-ALU6061',
      productName: 'Precision CNC Machined 6061 Aluminum Robotic Chassis',
      description: 'Anodized CNC aluminum alloy enclosure housing for industrial automation controller',
      hsCode: '7616.99.51',
      originCountry: 'VN',
      griJustification: 'GRI 1 & Chapter 76 Note 1: machined aluminum enclosure classified in 7616.99.51; EU CBAM scope applies.',
      materialComposition: [
        { material: 'Aluminum Alloy 6061', shareBps: 9400 },
        { material: 'Stainless Inserts', shareBps: 600 },
      ],
      mfnDutyBps: 600,
      usSection301Bps: 2500,
      usSection232Bps: 2500,
      cbamScope: true,
      embeddedCo2eKgPerUnit: 42.5,
      pgaFlags: [],
      pgaClearances: [],
      bindingRulingRef: 'DE-BTI-2026-004819',
      unitValueCents: 22000,
      reviewerEmail: tradeOfficer.email,
    },
    classifier
  );
  approveSkuClassification(state, skuAluChassis.id, { notes: 'EU BTI & CBAM embedded emissions verified' }, tradeOfficer);

  // 4. Approved VN Plant Sub-Assembly (scoped to imp_vn_mfg for entity-scoped RBAC testing)
  const skuVnHarness = createSkuClassification(
    state,
    {
      id: 'sku_vn_pcb_04',
      importerId: 'imp_vn_mfg',
      skuCode: 'APX-VN-CTRL-A1',
      productName: 'VN Plant Industrial Robotic Arm Controller Assembly',
      description: 'Automated servo controller assembly manufactured in Ho Chi Minh City EPE facility',
      hsCode: '8479.50.00',
      originCountry: 'VN',
      griJustification: 'GRI 1 & Chapter 84 Note 7: dedicated industrial robot controller unit under 8479.50.',
      materialComposition: [
        { material: 'Electronics & Servo Drive', shareBps: 7000 },
        { material: 'Aluminum Frame', shareBps: 3000 },
      ],
      mfnDutyBps: 250,
      pgaFlags: ['FCC'],
      pgaClearances: ['FCC'],
      unitValueCents: 95000,
      reviewerEmail: tradeOfficer.email,
    },
    classifier
  );
  approveSkuClassification(state, skuVnHarness.id, { notes: 'VN EPE HS code verified' }, tradeOfficer);

  // 5. Certified USMCA Certificate of Origin (MX -> US for APX-EVSE-22KW)
  const cooUsmca = createOriginAssessment(
    state,
    {
      id: 'coo_usmca_evse_01',
      importerId: 'imp_us_hq',
      skuId: skuEvCharger.id,
      ftaCode: 'USMCA',
      exportCountry: 'MX',
      importCountry: 'US',
      exporterName: 'Apex Monterrey Power Systems S.A. de C.V.',
      rvcMethod: 'BUILD_DOWN',
      transactionValueCents: 64000,
      bom: [
        { partNumber: 'MX-PCB-01', description: 'Monterrey SMT Power Board', hsCode: '8534.00', originCountry: 'MX', valueCents: 24000 },
        { partNumber: 'US-SIC-02', description: 'US SiC MOSFET Die', hsCode: '8541.29', originCountry: 'US', valueCents: 18000 },
        { partNumber: 'KR-CAP-03', description: 'Film Capacitor Bank', hsCode: '8532.25', originCountry: 'KR', valueCents: 12000 },
      ],
    },
    supplyOps
  );
  certifyOriginCertificate(state, cooUsmca.id, { notes: 'USMCA 81.25% RVC + CTH verified' }, tradeOfficer);

  // 6. Certified EVFTA Certificate of Origin (VN -> DE for APX-CNC-ALU6061)
  const cooEvfta = createOriginAssessment(
    state,
    {
      id: 'coo_evfta_alu_02',
      importerId: 'imp_eu_gmbh',
      skuId: skuAluChassis.id,
      ftaCode: 'EVFTA',
      exportCountry: 'VN',
      importCountry: 'DE',
      exporterName: 'Apex Precision VN Co., Ltd',
      rvcMethod: 'BUILD_DOWN',
      transactionValueCents: 22000,
      bom: [
        { partNumber: 'VN-CNC-01', description: 'VN CNC Billet & Machining', hsCode: '7604.29', originCountry: 'VN', valueCents: 14500 },
        { partNumber: 'JP-INS-02', description: 'Stainless Thread Inserts', hsCode: '7318.15', originCountry: 'JP', valueCents: 4500 },
      ],
    },
    supplyOps
  );
  certifyOriginCertificate(state, cooEvfta.id, { notes: 'EVFTA 79.54% RVC + CTH verified' }, tradeOfficer);

  // 7. Certified Shipments (TFLC1)
  const shpUs = createShipmentEntry(
    state,
    {
      id: 'shp_us_usmca_01',
      entryNumber: 'CBP-7501-2026-001',
      importerId: 'imp_us_hq',
      skuId: skuEvCharger.id,
      originCountry: 'MX',
      destCountry: 'US',
      portOfEntry: 'USLRD',
      transportMode: 'TRUCK',
      incoterm: 'FOB',
      quantity: 100,
      unitValueCents: 64000,
      freightCents: 185000,
      insuranceCents: 24000,
      originCertId: cooUsmca.id,
      brokerageFeeCents: 17500,
    },
    supplyOps
  );
  certifyShipmentEntry(state, shpUs.id, { notes: 'USMCA zero duty + MPF exempt verified' }, tradeOfficer);

  const shpEu = createShipmentEntry(
    state,
    {
      id: 'shp_eu_cbam_02',
      entryNumber: 'DE-ATLAS-2026-002',
      importerId: 'imp_eu_gmbh',
      skuId: skuAluChassis.id,
      originCountry: 'VN',
      destCountry: 'DE',
      portOfEntry: 'DEHAM',
      transportMode: 'OCEAN',
      incoterm: 'CIF',
      quantity: 200,
      unitValueCents: 22000,
      freightCents: 310000,
      insuranceCents: 45000,
      originCertId: cooEvfta.id,
      euEtsPriceCentsPerTonne: 8500,
      originCarbonCreditCentsPerTonne: 500,
      brokerageFeeCents: 22000,
    },
    supplyOps
  );
  certifyShipmentEntry(state, shpEu.id, { notes: 'EVFTA 0% duty + EU CBAM verified' }, tradeOfficer);

  // 8. AES-256-GCM 5-Year CBP Vault Artifacts
  storeVaultArtifact(
    state,
    {
      id: 'cbpdoc_inv_usmca_01',
      importerId: 'imp_us_hq',
      referenceId: shpUs.id,
      category: 'COMMERCIAL_INVOICE',
      filename: 'CI-2026-001-USMCA-EVSE.txt',
      mimeType: 'text/plain',
      content: 'COMMERCIAL INVOICE #CI-2026-001 | Exporter: Apex Monterrey Power Systems | SKU: APX-EVSE-22KW | Qty: 100 | FOB: $64,000.00 | USMCA Blanket Origin Attestation Attached.',
      legalHold: true,
    },
    admin
  );

  storeVaultArtifact(
    state,
    {
      id: 'cbpdoc_cbam_vn_02',
      importerId: 'imp_eu_gmbh',
      referenceId: shpEu.id,
      category: 'CBAM_EMISSIONS_DECLARATION',
      filename: 'CBAM-Q4-2026-VN-ALU6061.txt',
      mimeType: 'text/plain',
      content: 'VERIFIED EU CBAM INSTALLATION REPORT | Plant: Apex Precision VN | HS 7616.99.51 | Embedded CO2e: 42.5 kg/unit | Carbon Price Paid in Origin: EUR 5.00/tCO2e.',
      legalHold: true,
    },
    admin
  );

  // 9. Broker Portal Invite & Sample Inquiry (scoped strictly to imp_us_hq)
  createBrokerInvite(
    state,
    {
      id: 'brkinv_expeditors_us',
      brokerFirm: 'Expeditors International (US Customs Brokerage)',
      brokerEmail: 'entry-desk@expeditors-demo.com',
      importerIds: ['imp_us_hq'],
      pin: '750199',
    },
    admin
  );

  const sampleSession = authenticateBrokerInvite(state, 'brkinv_expeditors_us', '750199');
  submitBrokerQuery(state, sampleSession.token, {
    importerId: 'imp_us_hq',
    entryNumber: 'CBP-7501-2026-001',
    subject: 'USMCA Blanket Period Confirmation',
    question: 'Please confirm Monterrey supplier blanket period covers Q1-Q4 2026 for HTS 8504.40.95.',
  });

  appendAudit(state, {
    action: 'factory.seed_completed',
    actor: 'system',
    targetId: 'tariffforge',
    details: { importers: state.importers.length, skus: state.skus.length, shipments: state.shipments.length },
  });

  return state;
}

module.exports = {
  DEMO_KEYS,
  createInitialState,
};
