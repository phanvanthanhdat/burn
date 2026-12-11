'use strict';

const { ensureSigningKeys, hashPin, appendAudit } = require('./security');
const { ensureVaultState, storeVaultDocument } = require('./vault-engine');
const {
  registerImporter,
  registerInstallation,
  submitEmissionsDisclosure,
  verifyEmissionsDisclosure,
  recordImportConsignment,
  purchaseCertificates,
} = require('./declaration-engine');

function createSeedState() {
  const state = {
    meta: {
      product: 'CBAMForge',
      version: '1.0.0',
      regulation: 'EU 2023/956 (CBAM Definitive Regime 2026-2034)',
      createdAt: new Date().toISOString(),
    },
    config: {
      weeklyEtsPriceEurCents: '7500', // €75.00 / tCO2e
      penaltyEurCentsPerTonne: '10000', // €100.00 / tCO2e Art. 26 statutory penalty
    },
    importers: [],
    installations: [],
    emissionsDisclosures: [],
    imports: [],
    certificateTransactions: [],
    declarations: [],
    waivers: [],
    radarRuns: [],
    governance: {
      globalFreeze: { active: false, reason: null, updatedBy: null, updatedAt: null },
      memberStateFreezes: {},
    },
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    vault: {},
    security: {},
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVaultState(state);

  const seedAdmin = { id: 'usr_seed_admin', email: 'director@cbamforge.eu', role: 'ADMIN', memberStateScope: 'ALL' };
  const seedVerifier = { id: 'usr_seed_verifier', email: 'verifier@tuv-cbam.eu', role: 'CARBON_ENGINEER', memberStateScope: 'ALL' };

  // 3 EU Importers across DE, NL, FR
  const impDe = registerImporter(state, seedAdmin, {
    id: 'imp_de_stahl',
    eori: 'DE451092837164501',
    legalName: 'RheinMetallbau & Stahl GmbH',
    cbamAccountNumber: 'CBAM-DE-882104',
    declarantStatus: 'AUTHORIZED',
    holdingThresholdBps: 5000,
    contactEmail: 'cbam@rheinmetallbau.de',
  });

  const impNl = registerImporter(state, seedAdmin, {
    id: 'imp_nl_rotterdam',
    eori: 'NL821945012B01',
    legalName: 'Rotterdam EuroMetals & Agri B.V.',
    cbamAccountNumber: 'CBAM-NL-449012',
    declarantStatus: 'AUTHORIZED',
    holdingThresholdBps: 5000,
    contactEmail: 'customs@rotterdam-eurometals.nl',
  });

  const impFr = registerImporter(state, seedAdmin, {
    id: 'imp_fr_atelier',
    eori: 'FR58412398765',
    legalName: 'Atelier Loire Acier SAS',
    cbamAccountNumber: 'CBAM-FR-110283',
    declarantStatus: 'PENDING',
    holdingThresholdBps: 5000,
    contactEmail: 'ops@loire-acier.fr',
  });

  // 4 Non-EU Production Installations
  const instTr = registerInstallation(state, seedAdmin, {
    id: 'inst_tr_eaf',
    name: 'Anatolia Green EAF Steelworks A.S.',
    operatorName: 'Anatolia Steel Group',
    countryCode: 'TR',
    unLocode: 'TRIZM',
    sector: 'IRON_STEEL',
    productionRoute: 'EAF',
    accreditedVerifierName: 'TUV SUD ISO 14065',
    verifierAccreditationId: 'DAkkS-CBAM-14065-01',
    originCarbonScheme: 'TR-ETS-PILOT',
  });

  const instUae = registerInstallation(state, seedAdmin, {
    id: 'inst_uae_alu',
    name: 'Emirates Primary Smelter LLC',
    operatorName: 'Gulf Aluminum Holdings',
    countryCode: 'AE',
    unLocode: 'AEDXB',
    sector: 'ALUMINUM',
    productionRoute: 'PRIMARY_SMELTING',
    accreditedVerifierName: 'SGS ISO 14065',
    verifierAccreditationId: 'SAS-CBAM-14065-88',
    originCarbonScheme: null,
  });

  const instMa = registerInstallation(state, seedAdmin, {
    id: 'inst_ma_fert',
    name: 'Atlas Phosphate & Urea Complex',
    operatorName: 'Atlas AgriChem S.A.',
    countryCode: 'MA',
    unLocode: 'MACAS',
    sector: 'FERTILIZERS',
    productionRoute: 'HABER_BOSCH',
    accreditedVerifierName: 'Bureau Veritas ISO 14065',
    verifierAccreditationId: 'COFRAC-CBAM-14065-19',
    originCarbonScheme: null,
  });

  const instUk = registerInstallation(state, seedAdmin, {
    id: 'inst_uk_steel',
    name: 'Sheffield Electric Steel Ltd',
    operatorName: 'Yorkshire Metals PLC',
    countryCode: 'GB',
    unLocode: 'GBSHF',
    sector: 'IRON_STEEL',
    productionRoute: 'EAF',
    accreditedVerifierName: 'BSI Assurance ISO 14065',
    verifierAccreditationId: 'UKAS-CBAM-14065-04',
    originCarbonScheme: 'UK ETS',
  });

  // Verified Emissions Disclosures (Dual-Control SoD: seedAdmin submits, seedVerifier verifies -> CBEM1)
  const emTr = submitEmissionsDisclosure(state, seedAdmin, {
    id: 'em_tr_hrc_2026',
    installationId: instTr.id,
    cnCode: '72081000',
    reportingYear: 2026,
    productionRoute: 'EAF',
    directSeeGco2ePerUnit: 820000, // 0.820 tCO2e/t rolling + EAF
    indirectSeeGco2ePerUnit: 240000,
    precursors: [
      {
        cnCode: '72071114',
        name: 'EAF Steel Slab Precursor',
        consumptionBps: 10800, // 1.08 t slab per 1.00 t HRC
        directSeeGco2ePerUnit: 950000,
        indirectSeeGco2ePerUnit: 110000,
      },
    ],
  });
  verifyEmissionsDisclosure(state, seedVerifier, emTr.id, {
    verifierAccreditationId: instTr.verifierAccreditationId,
    notes: 'Site visit & mass-balance verified under EU Implementing Reg 2023/1773',
  });

  const emMa = submitEmissionsDisclosure(state, seedAdmin, {
    id: 'em_ma_urea_2026',
    installationId: instMa.id,
    cnCode: '31021010',
    reportingYear: 2026,
    productionRoute: 'HABER_BOSCH',
    directSeeGco2ePerUnit: 1890000,
    indirectSeeGco2ePerUnit: 115000,
    precursors: [],
  });
  verifyEmissionsDisclosure(state, seedVerifier, emMa.id, {
    verifierAccreditationId: instMa.verifierAccreditationId,
    notes: 'Ammonia-to-urea process emissions verified',
  });

  const emUk = submitEmissionsDisclosure(state, seedAdmin, {
    id: 'em_uk_hrc_2026',
    installationId: instUk.id,
    cnCode: '72081000',
    reportingYear: 2026,
    productionRoute: 'EAF',
    directSeeGco2ePerUnit: 1620000,
    indirectSeeGco2ePerUnit: 180000,
    precursors: [],
  });
  verifyEmissionsDisclosure(state, seedVerifier, emUk.id, {
    verifierAccreditationId: instUk.verifierAccreditationId,
    notes: 'UK ETS installation report cross-verified',
  });

  // Seed Import Consignments
  // 1) DE Importer: 400 tonnes HRC Steel from Turkey (ACTUAL_VERIFIED)
  recordImportConsignment(state, seedAdmin, {
    id: 'imp_lot_de_01',
    mrn: '26DE00019283746501',
    importerId: impDe.id,
    installationId: instTr.id,
    disclosureId: emTr.id,
    cnCode: '72081000',
    reportingYear: 2026,
    quarter: 'Q1',
    netMassKg: 400000,
    originCountry: 'TR',
  });

  // 2) DE Importer: 200 tonnes Primary Aluminum from UAE (DEFAULT_FALLBACK +10% 2026 markup)
  recordImportConsignment(state, seedAdmin, {
    id: 'imp_lot_de_02',
    mrn: '26DE00019283746502',
    importerId: impDe.id,
    installationId: instUae.id,
    cnCode: '76011000',
    reportingYear: 2026,
    quarter: 'Q1',
    netMassKg: 200000,
    methodology: 'DEFAULT_FALLBACK',
    originCountry: 'AE',
  });

  // Purchase enough CBAM certificates for DE Importer to exceed 50% Q1 holding rule cleanly
  purchaseCertificates(state, seedAdmin, {
    id: 'cert_tx_de_buy_01',
    importerId: impDe.id,
    reportingYear: 2026,
    quantityCertificates: 450,
    unitPriceEurCents: 7500,
    registryRef: 'EU-CBAM-BUY-DE-2026Q1',
  });

  // 3) NL Importer: 300 tonnes Urea from Morocco (Direct + Indirect covered!)
  recordImportConsignment(state, seedAdmin, {
    id: 'imp_lot_nl_01',
    mrn: '26NL00088192011401',
    importerId: impNl.id,
    installationId: instMa.id,
    disclosureId: emMa.id,
    cnCode: '31021010',
    reportingYear: 2026,
    quarter: 'Q1',
    netMassKg: 300000,
    originCountry: 'MA',
  });

  // 4) NL Importer: 250 tonnes Steel from UK with verified UK ETS carbon price paid!
  recordImportConsignment(state, seedAdmin, {
    id: 'imp_lot_nl_02',
    mrn: '26NL00088192011402',
    importerId: impNl.id,
    installationId: instUk.id,
    disclosureId: emUk.id,
    cnCode: '72081000',
    reportingYear: 2026,
    quarter: 'Q1',
    netMassKg: 250000,
    originCountry: 'GB',
    originCarbonPricePaid: {
      schemeName: 'UK ETS',
      countryCode: 'GB',
      amountLocalCents: 300000, // GBP 3,000.00 paid
      rebateLocalCents: 20000,  // GBP 200.00 free-allocation rebate netted out
      fxMicroEurPerUnit: 1180000, // 1.180000 EUR/GBP
      verified: true,
    },
  });

  purchaseCertificates(state, seedAdmin, {
    id: 'cert_tx_nl_buy_01',
    importerId: impNl.id,
    reportingYear: 2026,
    quantityCertificates: 250,
    unitPriceEurCents: 7500,
    registryRef: 'EU-CBAM-BUY-NL-2026Q1',
  });

  // 5) FR Small Importer: 32 tonnes Steel (Exempt under 50-tonne Omnibus de minimis!)
  recordImportConsignment(state, seedAdmin, {
    id: 'imp_lot_fr_01',
    mrn: '26FR00055432109801',
    importerId: impFr.id,
    installationId: instTr.id,
    disclosureId: emTr.id,
    cnCode: '72081000',
    reportingYear: 2026,
    quarter: 'Q1',
    netMassKg: 32000,
    originCountry: 'TR',
  });

  // Seed Zero-Leakage External Portal Invites (Non-EU Producer + Accredited Verifier)
  state.portalInvites.push(
    {
      id: 'inv_prod_tr',
      role: 'NON_EU_PRODUCER',
      organizationName: 'Anatolia Green EAF Steelworks A.S.',
      contactEmail: 'esg@anatolia-steel.tr',
      installationIds: [instTr.id],
      pinHash: hashPin('202692'),
      active: true,
      createdAt: new Date().toISOString(),
    },
    {
      id: 'inv_verif_tuv',
      role: 'ACCREDITED_VERIFIER',
      organizationName: 'TUV SUD ISO 14065 CBAM Verification',
      contactEmail: 'cbam.audit@tuvsud.eu',
      installationIds: [instTr.id, instUae.id],
      pinHash: hashPin('922026'),
      active: true,
      createdAt: new Date().toISOString(),
    }
  );

  // Seed AES-256-GCM AAD 7-Year Evidence Vault Documents
  storeVaultDocument(state, seedAdmin, {
    id: 'vdoc_tr_verif',
    installationId: instTr.id,
    importerId: impDe.id,
    memberState: 'DE',
    docType: 'ISO14065_VERIFICATION_REPORT',
    title: 'Anatolia EAF 2026 Accredited Verification Opinion (DAkkS-CBAM-14065-01)',
    content: JSON.stringify({
      installationId: instTr.id,
      verifier: 'TUV SUD ISO 14065',
      materiality: '1.8% (< 5% threshold)',
      opinion: 'UNQUALIFIED_VERIFIED',
      directSeeTco2ePerTonne: '1.846000',
    }),
    legalHold: true,
    legalHoldReason: 'EU 2023/956 Art. 19 7-Year CBAM Statutory Verification Retention',
  });

  storeVaultDocument(state, seedAdmin, {
    id: 'vdoc_uk_ets_receipt',
    installationId: instUk.id,
    importerId: impNl.id,
    memberState: 'NL',
    docType: 'ORIGIN_CARBON_PRICE_RECEIPT',
    title: 'UK ETS Registry Surrender & Carbon Price Payment Certificate 2026',
    content: JSON.stringify({
      scheme: 'UK ETS',
      netPaidGbp: '2800.00',
      fxRateEur: '1.180000',
      verifiedBy: 'BSI Assurance ISO 14065',
    }),
    legalHold: false,
  });

  appendAudit(state, {
    action: 'system.seeded',
    actor: seedAdmin,
    targetId: 'cbamforge',
    details: { importers: state.importers.length, installations: state.installations.length, imports: state.imports.length },
  });

  return state;
}

module.exports = { createSeedState };
