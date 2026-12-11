'use strict';

const { ensureSigningKeys } = require('./security');
const { computeGtin14CheckDigit } = require('./espr-engine');
const { ensureVaultState, storeVaultDocument } = require('./vault-engine');
const {
  registerOperator,
  registerProduct,
  submitAssessment,
  verifyAssessment,
  draftPassport,
  sealPassport,
  recordRepairEvent,
  recordUnsoldGoodsEvent,
  draftUnsoldDisclosure,
  certifyUnsoldDisclosure,
  createPortalInvite,
} = require('./passport-engine');

function gtin14(prefix13) {
  return `${prefix13}${computeGtin14CheckDigit(prefix13)}`;
}

function createInitialState() {
  const state = {
    meta: {
      product: 'DPPForge',
      version: '1.0.0',
      regulation: 'EU ESPR (Regulation EU 2024/1781)',
      createdAt: new Date().toISOString(),
    },
    governance: {
      globalFreeze: { active: false, reason: null, updatedBy: 'system', updatedAt: new Date().toISOString() },
      lastRadarRunAt: null,
    },
    security: {},
    vault: {},
    operators: [],
    products: [],
    assessments: [],
    passports: [],
    unsoldEvents: [],
    disclosures: [],
    waivers: [],
    radarHistory: [],
    portalInvites: [],
    portalMessages: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVaultState(state);

  const seedCreator = { id: 'usr_seed_eng', email: 'ecodesign@dppforge.eu', role: 'ECODESIGN_ENGINEER', memberStateScope: 'ALL' };
  const seedDirector = { id: 'usr_seed_dir', email: 'director@dppforge.eu', role: 'ESPR_DIRECTOR', memberStateScope: 'ALL' };

  // Operator 1: French Large Apparel & Footwear Brand (Subject to July 19, 2026 Annex VII Destruction Ban!)
  const opFr = registerOperator(state, seedDirector, {
    id: 'op_atelier_fr',
    legalName: 'Atelier Lumiere Textile SAS',
    eori: 'FR88420193400018',
    operatorRole: 'MANUFACTURER',
    companySize: 'LARGE',
    gln: '3012345678901',
    contactEmail: 'espr@atelier-lumiere.fr',
  });

  // Operator 2: German Large Consumer Electronics & Appliances OEM
  const opDe = registerOperator(state, seedDirector, {
    id: 'op_nordwerk_de',
    legalName: 'NordWerk Elektronika GmbH',
    eori: 'DE77519028412009',
    operatorRole: 'MANUFACTURER',
    companySize: 'LARGE',
    gln: '4012345678902',
    contactEmail: 'dpp@nordwerk.de',
  });

  // Operator 3: Italian Medium Footwear Maker (Annex VII Ban deferred to 2030)
  const opIt = registerOperator(state, seedDirector, {
    id: 'op_calzature_it',
    legalName: 'Calzature Verona S.r.l.',
    eori: 'IT09481230981',
    operatorRole: 'MANUFACTURER',
    companySize: 'MEDIUM',
    gln: '8012345678903',
    contactEmail: 'sustainability@calzature-verona.it',
  });

  // Seed encrypted evidence document in 7-year AES-256-GCM vault
  const labDocFr = storeVaultDocument(state, seedCreator, {
    id: 'vdoc_seed_fr_lab',
    operatorId: opFr.id,
    memberState: opFr.memberState,
    docType: 'LAB_TEST_REPORT',
    title: 'OEKO-TEX & REACH Annex XVII Chemical Test Report — Organic Merino Parka',
    content: JSON.stringify({
      lab: 'Eurofins Textile Testing France',
      reportNo: 'EF-2026-99412',
      pfasPpb: 0,
      azoDyesPpm: 0,
      crViPpm: 0,
      recycledFiberVerifiedPct: 42.5,
    }),
    legalHold: true,
    legalHoldReason: 'EU ESPR Art. 10(4) 7-Year Technical File Hold',
  });

  const labDocDe = storeVaultDocument(state, seedCreator, {
    id: 'vdoc_seed_de_rep',
    operatorId: opDe.id,
    memberState: opDe.memberState,
    docType: 'REPAIRABILITY_DOSSIER',
    title: 'AGEC / EU Ecodesign Repairability & Durability Technical Dossier — NordPhone M5',
    content: JSON.stringify({
      lab: 'TUV Rheinland Product Safety',
      reportNo: 'TR-2026-44102',
      dropTestCycles: 180,
      batteryEnduranceCycles: 1200,
      sparePartsGuaranteeYears: 8,
    }),
    legalHold: true,
    legalHoldReason: 'EU ESPR Art. 10(4) Technical Documentation Hold',
  });

  // Product 1: French Organic Merino Circular Parka (TEXTILES_APPAREL)
  const prodParka = registerProduct(state, seedCreator, {
    id: 'prod_fr_parka',
    operatorId: opFr.id,
    sku: 'AL-PRK-2026-01',
    name: 'Atelier Circular Wool-Recycled Parka',
    brand: 'Atelier Lumiere',
    productGroup: 'TEXTILES_APPAREL',
    gtin14: gtin14('0301234500101'),
    defaultGranularity: 'BATCH',
    countryOfOrigin: 'PT',
    careAndEndOfLifeInstructions: 'Wash cold 30C gentle cycle; use free Atelier repair voucher; return worn garment for fiber-to-fiber recycling.',
    disassemblyGuide: 'Removable snap buttons & mono-material recycled polyester zipper; single-stitch seams allow 90-second trim separation for shredding.',
    sparePartsCatalog: [
      { partCode: 'ZIP-REC-65', name: 'Recycled YKK Zipper 65cm', priceEurCents: 650, deliveryDays: 5 },
      { partCode: 'BTN-SNP-08', name: 'Brass Snap Button Kit (8 pcs)', priceEurCents: 320, deliveryDays: 3 },
    ],
    supplierUnitCostEurCents: 6200,
  });

  // Product 2: German Modular Smartphone (CONSUMER_ELECTRONICS)
  const prodPhone = registerProduct(state, seedCreator, {
    id: 'prod_de_phone',
    operatorId: opDe.id,
    sku: 'NW-M5-256GB',
    name: 'NordPhone M5 Modular 5G Smartphone',
    brand: 'NordWerk',
    productGroup: 'CONSUMER_ELECTRONICS',
    gtin14: gtin14('0401234500202'),
    defaultGranularity: 'ITEM',
    countryOfOrigin: 'DE',
    careAndEndOfLifeInstructions: 'Use 80% charge-limit mode for battery longevity; update OS through 2034; recycle via WEEE collection point.',
    disassemblyGuide: 'Standard Phillips #00 screws (11x); zero glued battery; modular OLED screen, USB-C daughterboard & camera replaceable in <8 minutes.',
    sparePartsCatalog: [
      { partCode: 'NW-BAT-4800', name: 'User-Replaceable 4800mAh Li-Ion Battery', priceEurCents: 3900, deliveryDays: 4 },
      { partCode: 'NW-DSP-OLED', name: '6.3-inch Modular OLED Display Assembly', priceEurCents: 8900, deliveryDays: 5 },
      { partCode: 'NW-USBC-MOD', name: 'USB-C Charging Port Daughterboard', priceEurCents: 1800, deliveryDays: 3 },
    ],
    supplierUnitCostEurCents: 24500,
  });

  // Product 3: Italian Footwear Boot (FOOTWEAR — draft workflow demo)
  registerProduct(state, seedCreator, {
    id: 'prod_it_boot',
    operatorId: opIt.id,
    sku: 'CV-BOOT-88',
    name: 'Verona Resoleable Goodyear-Welt Boot',
    brand: 'Calzature Verona',
    productGroup: 'FOOTWEAR',
    gtin14: gtin14('0801234500303'),
    defaultGranularity: 'BATCH',
    countryOfOrigin: 'IT',
    careAndEndOfLifeInstructions: 'Condition leather seasonally; Goodyear-welt outsole resoleable up to 4 times at any cobbler.',
    disassemblyGuide: 'Stitched Goodyear welt construction without permanent cemented shank; outsole detaches cleanly for replacement.',
    sparePartsCatalog: [
      { partCode: 'CV-SOLE-VIB', name: 'Recycled Rubber Replacement Outsole Pair', priceEurCents: 2400, deliveryDays: 7 },
    ],
    supplierUnitCostEurCents: 7800,
  });

  // Assessments & Dual-Control Verification
  const asmFr = submitAssessment(state, seedCreator, {
    id: 'asm_seed_fr_parka',
    productId: prodParka.id,
    reportingYear: 2026,
    documentationHundredths: 860,
    disassemblyHundredths: 820,
    sparePartsAvailabilityHundredths: 800,
    sparePartsPriceRatioHundredths: 900,
    durabilityReliabilityHundredths: 840,
    sparePartsCommitmentYears: 6,
    materials: [
      { name: 'Recycled Wool Blend', massGrams: 520, recycledGrams: 320, recyclableGrams: 480 },
      { name: 'Recycled Polyester Lining', massGrams: 280, recycledGrams: 220, recyclableGrams: 260 },
      { name: 'Brass Fasteners', massGrams: 40, recycledGrams: 20, recyclableGrams: 40 },
    ],
    substances: [],
    cradleToGateGramsCo2e: 14200,
    waterLiters: 1850,
    evidenceVaultDocId: labDocFr.id,
  });
  verifyAssessment(state, seedDirector, asmFr.id, { notes: 'Verified OEKO-TEX & ESPR Textile circularity metrics' });

  const asmDe = submitAssessment(state, seedCreator, {
    id: 'asm_seed_de_phone',
    productId: prodPhone.id,
    reportingYear: 2026,
    documentationHundredths: 940,
    disassemblyHundredths: 920,
    sparePartsAvailabilityHundredths: 900,
    productPriceEurCents: 69900,
    sparePartsBasketEurCents: 8900,
    durabilityReliabilityHundredths: 880,
    sparePartsCommitmentYears: 8,
    softwareUpdateYears: 8,
    materials: [
      { name: 'Recycled Aluminum Chassis', massGrams: 68, recycledGrams: 62, recyclableGrams: 68 },
      { name: 'Electronics & PCB', massGrams: 52, recycledGrams: 10, recyclableGrams: 42 },
      { name: 'Modular Battery Pack', massGrams: 65, recycledGrams: 16, recyclableGrams: 60 },
    ],
    substances: [
      { casNumber: '7439-92-1', name: 'Lead (RoHS Annex III exempted solder)', componentName: 'RF Shield Solder', massMicrograms: 240000, svhcCandidate: true },
    ],
    cradleToGateGramsCo2e: 48500,
    waterLiters: 920,
    evidenceVaultDocId: labDocDe.id,
  });
  verifyAssessment(state, seedDirector, asmDe.id, { notes: 'Verified French/EU Repairability Index Grade A (9.01/10)' });

  // Draft & Seal DPPs (Dual-Control SoD)
  const dppFr = draftPassport(state, seedCreator, {
    id: 'dpp_seed_fr_parka',
    productId: prodParka.id,
    assessmentId: asmFr.id,
    granularity: 'BATCH',
    batchNumber: 'LOT-2026-FW01',
    warrantyMonths: 36,
    reportingYear: 2026,
  });
  sealPassport(state, seedDirector, dppFr.id);

  const dppDe = draftPassport(state, seedCreator, {
    id: 'dpp_seed_de_phone',
    productId: prodPhone.id,
    assessmentId: asmDe.id,
    granularity: 'ITEM',
    serialNumber: 'NWM5-2026-000841',
    warrantyMonths: 36,
    reportingYear: 2026,
  });
  sealPassport(state, seedDirector, dppDe.id);

  // Sample Lifecycle Repair Event on NordPhone M5
  recordRepairEvent(state, seedCreator, dppDe.id, {
    eventType: 'REFURBISHMENT',
    repairerName: 'Berlin Independent Right-to-Repair Hub',
    partsReplaced: ['NW-BAT-4800'],
    summary: 'Preventive battery swap after 900 cycles; device recertified Grade A.',
  });

  // Sample Circular Unsold-Goods Diversion Event for French Apparel Operator (Compliant — Zero Destruction!)
  recordUnsoldGoodsEvent(state, seedCreator, {
    id: 'uns_seed_fr_donate',
    operatorId: opFr.id,
    productId: prodParka.id,
    eventDate: '2026-08-12',
    units: 120,
    unitMassGrams: 840,
    unitFairValueEurCents: 9500,
    treatmentOutcome: 'DONATED_CHARITY',
    recipientPartner: 'Emmaus France Circular Textile Network',
    notes: 'End-of-season unsold overstock diverted 100% to charity per ESPR Art. 25.',
  });

  // Sample Art. 24 Annual Disclosure for German Electronics Operator (Certified & Locked for 2025 historical baseline)
  recordUnsoldGoodsEvent(state, seedCreator, {
    id: 'uns_seed_de_2025',
    operatorId: opDe.id,
    productId: prodPhone.id,
    eventDate: '2025-11-20',
    units: 45,
    unitMassGrams: 185,
    unitFairValueEurCents: 38000,
    treatmentOutcome: 'PREPARED_FOR_REUSE',
    recipientPartner: 'BackMarket EU Certified Refurbisher',
    notes: 'Returned demo units refurbished for secondary EU market.',
  });
  const discDe2025 = draftUnsoldDisclosure(state, seedCreator, {
    id: 'disc_seed_de_2025',
    operatorId: opDe.id,
    reportingYear: 2025,
  });
  certifyUnsoldDisclosure(state, seedDirector, discDe2025.id);

  // Sample External Portal Invite (Independent Repairer for NordWerk Germany)
  createPortalInvite(state, seedDirector, {
    id: 'pinv_seed_repairer_de',
    operatorId: opDe.id,
    stakeholderType: 'REPAIRER',
    partnerName: 'Berlin Independent Right-to-Repair Hub',
    email: 'bench@berlin-repair.de',
    pin: 'REPAIR2026',
  });

  return state;
}

module.exports = { createInitialState };
