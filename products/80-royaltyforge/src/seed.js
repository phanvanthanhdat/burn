'use strict';

const {
  ensureSigningKeys,
  hashPin,
  appendAudit,
} = require('./security');
const {
  createLicensor,
  createAgreement,
  certifyAgreement,
} = require('./agreement-engine');
const { ingestSalesEvent } = require('./royalty-engine');
const {
  prepareRoyaltyStatement,
  certifyRoyaltyStatement,
  openRoyaltyDispute,
} = require('./settlement-engine');
const { ensureVaultState, storeVaultDocument } = require('./vault-engine');

function createSeededState() {
  const state = {
    meta: {
      product: 'RoyaltyForge',
      version: '1.0.0',
      createdAt: new Date().toISOString(),
    },
    apiKeys: [
      {
        id: 'usr_admin',
        name: 'Elena Vance (VP Finance & Licensing)',
        email: 'elena@royaltyforge.local',
        role: 'ADMIN',
        territoryScope: 'GLOBAL',
        key: 'rf_admin_demo_key_2026',
      },
      {
        id: 'usr_controller',
        name: 'Marcus Sterling (Corporate Controller)',
        email: 'marcus@royaltyforge.local',
        role: 'CONTROLLER',
        territoryScope: 'GLOBAL',
        key: 'rf_controller_demo_key_2026',
      },
      {
        id: 'usr_legal',
        name: 'Sophia Park (IP General Counsel)',
        email: 'sophia@royaltyforge.local',
        role: 'LEGAL_COUNSEL',
        territoryScope: 'GLOBAL',
        key: 'rf_legal_demo_key_2026',
      },
      {
        id: 'usr_ops',
        name: 'Daniel Brooks (Royalty Accounting Lead)',
        email: 'daniel@royaltyforge.local',
        role: 'LICENSING_OPS',
        territoryScope: 'GLOBAL',
        key: 'rf_ops_demo_key_2026',
      },
      {
        id: 'usr_apac_mgr',
        name: 'Kenji Sato (APAC Licensing Director)',
        email: 'kenji@royaltyforge.local',
        role: 'TERRITORY_MANAGER',
        territoryScope: 'APAC',
        key: 'rf_apac_mgr_demo_key_2026',
      },
      {
        id: 'usr_auditor',
        name: 'Deloitte IP Royalty Auditor',
        email: 'audit@deloitte-demo.local',
        role: 'AUDITOR',
        territoryScope: 'GLOBAL',
        key: 'rf_auditor_demo_key_2026',
      },
    ],
    licensors: [],
    agreements: [],
    salesEvents: [],
    statements: [],
    disputes: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    radarSweeps: [],
    governance: {
      auditFreezeActive: false,
      auditFreezeReason: null,
      lastRadarSweepAt: null,
    },
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVaultState(state);

  const opsActor = state.apiKeys[3];
  const legalActor = state.apiKeys[2];
  const controllerActor = state.apiKeys[1];

  // 1. Licensors across US, JP, DE, VN
  const licUsSdk = createLicensor(state, opsActor, {
    id: 'lic_us_neural',
    legalName: 'NeuralCore Audio Labs Inc.',
    email: 'royalties@neuralcore.example',
    country: 'US',
    entityType: 'SDK_VENDOR',
    defaultCurrency: 'USD',
    w9OnFile: true,
    payoutMethod: 'ACH_DOMESTIC',
  });

  const licJpGame = createLicensor(state, opsActor, {
    id: 'lic_jp_kuro',
    legalName: 'Kurogane Interactive Studio KK',
    email: 'finance@kurogane.jp.example',
    country: 'JP',
    entityType: 'STUDIO',
    defaultCurrency: 'USD',
    w8BenOnFile: true,
    w8BenExpiresAt: '2028-12-31T23:59:59.000Z',
    taxTreatyRateBps: 0, // US-Japan Art. 12 0%
    payoutMethod: 'WIRE_SWIFT',
  });

  const licDePatent = createLicensor(state, opsActor, {
    id: 'lic_de_fraun',
    legalName: 'RheinCodec Patent Holdings GmbH',
    email: 'licensing@rheincodec.de.example',
    country: 'DE',
    entityType: 'PATENT_HOLDER',
    defaultCurrency: 'USD',
    w8BenOnFile: true,
    w8BenExpiresAt: '2028-06-30T23:59:59.000Z',
    taxTreatyRateBps: 0,
    payoutMethod: 'SEPA_WIRE',
  });

  const licVnBrand = createLicensor(state, opsActor, {
    id: 'lic_vn_saigon',
    legalName: 'Saigon Mythos IP Collective JSC',
    email: 'treasury@saigonmythos.vn.example',
    country: 'VN',
    entityType: 'BRAND_OWNER',
    defaultCurrency: 'USD',
    w8BenOnFile: false, // Missing W-8BEN-E -> 30% statutory fallback WHT!
    taxTreatyRateBps: 1000,
    payoutMethod: 'WIRE_SWIFT',
  });

  // 2. Agreements (4 distinct IP structures)
  const agrSdk = createAgreement(state, opsActor, {
    id: 'agr_sdk_marginal',
    licensorId: licUsSdk.id,
    title: 'NeuralCore Spatial DSP SDK — Global OEM License',
    ipType: 'SOFTWARE_SDK',
    calculationBasis: 'NET_RECEIPTS',
    tierMode: 'MARGINAL',
    tiers: [
      { minCents: 0, maxCents: 10000000, rateBps: 1000 },       // $0 - $100k @ 10%
      { minCents: 10000000, maxCents: 50000000, rateBps: 1250 }, // $100k - $500k @ 12.5%
      { minCents: 50000000, maxCents: null, rateBps: 1500 },    // $500k+ @ 15%
    ],
    maxDeductionCapBps: 2000,
    currency: 'USD',
    territoryScope: 'GLOBAL',
    excludedCountries: ['KP', 'IR'],
    channels: ['DIRECT', 'OEM_EMBEDDED', 'SAAS_RESELLER'],
    advanceCents: 0,
    minimumGuaranteeCents: 1500000, // $15,000 annual MG
    recoupmentRateBps: 10000,
    reserveForReturnsBps: 1000, // 10% reserve held 2 quarters
    reserveHoldPeriods: 2,
    effectiveFrom: '2026-01-01',
    effectiveTo: '2028-12-31',
    splits: [
      { payeeId: 'lic_us_neural', payeeName: 'NeuralCore Audio Labs Inc.', shareBps: 7000 },
      { payeeId: 'co_us_founder', payeeName: 'Dr. Alan Vance (Co-Inventor Trust)', shareBps: 3000 },
    ],
  });
  certifyAgreement(state, legalActor, agrSdk.id);

  const agrGame1 = createAgreement(state, opsActor, {
    id: 'agr_jp_game_alpha',
    licensorId: licJpGame.id,
    title: 'Ronin Blade Chronicles — Console & Steam Publishing',
    ipType: 'VIDEO_GAME',
    calculationBasis: 'NET_RECEIPTS',
    tierMode: 'MARGINAL',
    tiers: [
      { minCents: 0, maxCents: 20000000, rateBps: 2000 },
      { minCents: 20000000, maxCents: null, rateBps: 2500 },
    ],
    maxDeductionCapBps: 3000,
    currency: 'USD',
    territoryScope: 'GLOBAL',
    channels: ['STEAM', 'APP_STORE', 'DIRECT'],
    advanceCents: 2500000, // $25,000 upfront advance
    minimumGuaranteeCents: 2500000,
    recoupmentRateBps: 10000,
    crossCollateralAllowed: true,
    crossCollateralGroupId: 'XCOL-KURO-MASTER-2026',
    reserveForReturnsBps: 0,
    effectiveFrom: '2026-01-01',
    effectiveTo: '2029-12-31',
  });
  certifyAgreement(state, legalActor, agrGame1.id);

  const agrGame2 = createAgreement(state, opsActor, {
    id: 'agr_jp_game_dlc',
    licensorId: licJpGame.id,
    title: 'Ronin Blade: Shadow Expansion DLC (Cross-Collateralized)',
    ipType: 'VIDEO_GAME',
    calculationBasis: 'NET_RECEIPTS',
    tierMode: 'FLAT',
    tiers: [{ minCents: 0, maxCents: null, rateBps: 2000 }],
    maxDeductionCapBps: 3000,
    currency: 'USD',
    territoryScope: 'GLOBAL',
    channels: ['STEAM', 'DIRECT'],
    advanceCents: 500000, // $5,000 advance on DLC
    minimumGuaranteeCents: 500000,
    recoupmentRateBps: 10000,
    crossCollateralAllowed: true,
    crossCollateralGroupId: 'XCOL-KURO-MASTER-2026',
    reserveForReturnsBps: 0,
    effectiveFrom: '2026-01-01',
    effectiveTo: '2029-12-31',
  });
  certifyAgreement(state, legalActor, agrGame2.id);

  const agrPatent = createAgreement(state, opsActor, {
    id: 'agr_de_patent_frand',
    licensorId: licDePatent.id,
    title: 'HEVC-Lite Hardware Codec — FRAND Per-Unit License',
    ipType: 'PATENT_FRAND',
    calculationBasis: 'PER_UNIT_FIXED',
    tierMode: 'FLAT',
    perUnitRateCents: 85, // $0.85 per shipped unit
    maxDeductionCapBps: 0,
    currency: 'USD',
    territoryScope: 'GLOBAL',
    channels: ['OEM_EMBEDDED', 'DIRECT'],
    advanceCents: 0,
    minimumGuaranteeCents: 0,
    effectiveFrom: '2026-01-01',
    effectiveTo: '2030-12-31',
  });
  certifyAgreement(state, legalActor, agrPatent.id);

  const agrBrand = createAgreement(state, opsActor, {
    id: 'agr_vn_brand_cliff',
    licensorId: licVnBrand.id,
    title: 'Saigon Mythos — APAC Apparel & Collectibles Merchandising',
    ipType: 'CONSUMER_BRAND',
    calculationBasis: 'GROSS_SALES',
    tierMode: 'RETROACTIVE_CLIFF',
    tiers: [
      { minCents: 0, maxCents: 10000000, rateBps: 800 },
      { minCents: 10000000, maxCents: null, rateBps: 1200 },
    ],
    maxDeductionCapBps: 1500,
    currency: 'USD',
    territoryScope: 'APAC',
    channels: ['RETAIL', 'DIRECT'],
    advanceCents: 1000000,
    minimumGuaranteeCents: 1000000,
    effectiveFrom: '2026-01-01',
    effectiveTo: '2027-12-31',
  });
  certifyAgreement(state, legalActor, agrBrand.id);

  // 3. Initial Q1 2026 Sales & Certified Statement for SDK + Game
  ingestSalesEvent(state, opsActor, {
    id: 'sale_seed_sdk_q1',
    externalSaleId: 'EXT-SDK-2026Q1-001',
    agreementId: agrSdk.id,
    period: '2026-Q1',
    saleDate: '2026-03-15',
    sku: 'DSP-OEM-PRO',
    country: 'US',
    channel: 'OEM_EMBEDDED',
    unitsSold: 1200,
    grossSalesCents: 15000000, // $150,000 gross
    platformFeeCents: 1500000, // $15,000 fee (10%, under 20% cap)
    returnsCents: 500000,      // $5,000 returns -> net receipts $130,000
  });
  const stmtSdkQ1 = prepareRoyaltyStatement(state, opsActor, {
    id: 'stmt_seed_sdk_q1',
    agreementId: agrSdk.id,
    period: '2026-Q1',
  });
  certifyRoyaltyStatement(state, controllerActor, stmtSdkQ1.id);

  ingestSalesEvent(state, opsActor, {
    id: 'sale_seed_game_q1',
    externalSaleId: 'EXT-GAME-2026Q1-001',
    agreementId: agrGame1.id,
    period: '2026-Q1',
    saleDate: '2026-03-20',
    sku: 'RONIN-STEAM-BASE',
    country: 'JP',
    channel: 'STEAM',
    unitsSold: 3500,
    grossSalesCents: 10000000, // $100,000 gross
    platformFeeCents: 3000000, // $30,000 Steam 30% -> $70,000 net -> $14,000 earned -> recoups $14k of $25k advance!
  });
  const stmtGameQ1 = prepareRoyaltyStatement(state, opsActor, {
    id: 'stmt_seed_game_q1',
    agreementId: agrGame1.id,
    period: '2026-Q1',
  });
  certifyRoyaltyStatement(state, controllerActor, stmtGameQ1.id);

  // 4. Seed Vaulted Executed IP Agreements
  storeVaultDocument(state, legalActor, {
    id: 'vdoc_seed_sdk_msa',
    licensorId: licUsSdk.id,
    agreementId: agrSdk.id,
    docType: 'EXECUTED_LICENSE_AGREEMENT',
    title: 'Signed NeuralCore DSP OEM Master License Agreement (2026-2028)',
    content: 'EXECUTED MASTER IP LICENSE: NeuralCore Audio Labs Inc. Grants global non-exclusive OEM SDK rights with 10%/12.5%/15% marginal net-receipts royalty.',
    legalHold: true,
    legalHoldReason: '7-Year Statutory IP Licensing & Royalty Audit Retention',
  });

  storeVaultDocument(state, legalActor, {
    id: 'vdoc_seed_jp_w8bene',
    licensorId: licJpGame.id,
    agreementId: agrGame1.id,
    docType: 'W8BEN_E',
    title: 'Kurogane Interactive Studio KK — IRS Form W-8BEN-E (US-JP Art. 12 0% Treaty)',
    content: 'FORM W-8BEN-E: Beneficial owner Kurogane Interactive Studio KK, Tokyo, Japan. Claims 0% royalty withholding under US-Japan Income Tax Treaty Article 12.',
    legalHold: true,
    legalHoldReason: 'IRS 26 CFR §1.1441-1 / 7-Year Treaty Documentation Retention',
  });

  // 5. Seed a Demo Licensor Portal Invite (PIN: 884210)
  state.portalInvites.push({
    id: 'pinv_seed_kuro',
    licensorId: licJpGame.id,
    licensorName: licJpGame.legalName,
    contactEmail: licJpGame.email,
    pinHash: hashPin('884210'),
    status: 'ACTIVE',
    activeJtis: [],
    createdBy: opsActor.name,
    createdAt: new Date().toISOString(),
  });

  // 6. Seed a Medium-severity inquiry (non-blocking)
  openRoyaltyDispute(state, opsActor, {
    id: 'dsp_seed_inquiry',
    agreementId: agrSdk.id,
    statementId: stmtSdkQ1.id,
    category: 'DEDUCTION_INQUIRY',
    severity: 'MEDIUM',
    description: 'Clarification on Q1 OEM distributor freight deduction breakdown',
    claimedUnderpaymentCents: 25000,
  });

  appendAudit(state, {
    action: 'factory.seeded',
    actor: 'system',
    targetId: 'royaltyforge',
    details: { licensors: state.licensors.length, agreements: state.agreements.length, statements: state.statements.length },
  });

  return state;
}

module.exports = { createSeededState };
