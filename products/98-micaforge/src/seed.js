'use strict';

const { ensureSigningKeys, issueCertificate, appendAudit } = require('./security');
const {
  computeLeiCheckDigits,
  computeDtiCheckChar,
  evaluateCaspPrudential,
  evaluateTokenReserve,
  validateWhitepaper,
  evaluateTravelRuleTransfer,
  WHITEPAPER_SECTIONS,
} = require('./mica-engine');
const { storeVaultDocument } = require('./vault-engine');

function makeLei(base18) {
  return `${base18}${computeLeiCheckDigits(base18)}`;
}

function makeDti(base8) {
  return `${base8}${computeDtiCheckChar(base8)}`;
}

function makeFullSections(category, prefix) {
  const out = {};
  for (const sec of WHITEPAPER_SECTIONS[category]) {
    out[sec] = `${prefix} — Statutory MiCA ${category} disclosure for ${sec} compliant with EU 2023/1114.`;
  }
  return out;
}

function createSeededState() {
  const nowIso = new Date().toISOString();
  const state = {
    meta: {
      product: 'MiCAForge',
      version: '1.0.0',
      regulation: 'EU 2023/1114 (MiCA) & EU 2023/1113 (TFR)',
      createdAt: nowIso,
    },
    apiKeys: [
      { key: 'mica_adm_demo_001', id: 'usr_admin', name: 'Global MiCA Admin', role: 'ADMIN', memberStateScope: 'ALL' },
      { key: 'mica_mlro_demo_001', id: 'usr_mlro', name: 'Chief MLRO & Compliance', role: 'MLRO', memberStateScope: 'ALL' },
      { key: 'mica_off_demo_001', id: 'usr_officer', name: 'EU MiCA Officer', role: 'MICA_OFFICER', memberStateScope: 'ALL' },
      { key: 'mica_trs_demo_001', id: 'usr_treasury', name: 'Reserve Treasury Officer', role: 'TREASURY_OFFICER', memberStateScope: 'ALL' },
      { key: 'mica_de_demo_001', id: 'usr_bafin', name: 'DE BaFin Liaison', role: 'DE_BAFIN_LIAISON', memberStateScope: 'DE' },
      { key: 'mica_aud_demo_001', id: 'usr_auditor', name: 'Independent Reserve Auditor', role: 'AUDITOR', memberStateScope: 'ALL' },
    ],
    governance: {
      supervisoryFreeze: false,
      freezeReason: null,
      frozenAt: null,
      frozenBy: null,
      lastRadarRunAt: null,
      radarHistory: [],
    },
    casps: [],
    reserves: [],
    whitepapers: [],
    transfers: [],
    waivers: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);

  const systemActor = { id: 'usr_admin', role: 'ADMIN', memberStateScope: 'ALL' };

  // 1. Fully Compliant German Class 3 CASP + EMT Issuer (BaFin Authorized)
  const leiDe = makeLei('529900RHINECASP001');
  const prudentialDe = evaluateCaspPrudential({
    services: ['TRADING_PLATFORM', 'CUSTODY_ADMINISTRATION', 'EXCHANGE_FOR_FUNDS', 'TRANSFER_SERVICES'],
    fixedOverheadsEurCents: '480000000', // EUR 4.8M -> 25% = EUR 1.2M
    availableOwnFundsEurCents: '165000000', // EUR 1.65M (>= 1.2M required)
    annualTurnoverEurCents: '2400000000', // EUR 24M
  });
  const caspDe = {
    id: 'casp_de_rhine',
    legalName: 'Rhine Digital Markets GmbH',
    lei: leiDe,
    memberState: 'DE',
    ncaName: 'BaFin',
    authorizationNumber: 'BAFIN-MICA-2026-0042',
    authorizationStatus: 'AUTHORIZED',
    passportedMemberStates: ['DE', 'FR', 'NL', 'AT', 'LU'],
    clientAssetSegregationVerified: true,
    services: prudentialDe.services,
    fixedOverheadsEurCents: '480000000',
    availableOwnFundsEurCents: '165000000',
    annualTurnoverEurCents: '2400000000',
    prudential: prudentialDe,
    certificate: null,
    createdAt: nowIso,
    createdBy: 'usr_admin',
  };
  caspDe.certificate = issueCertificate(state, 'MCAC1', {
    caspId: caspDe.id,
    lei: caspDe.lei,
    memberState: caspDe.memberState,
    prudentialClass: prudentialDe.prudentialClass,
    requiredOwnFundsEurCents: prudentialDe.requiredOwnFundsEurCents,
    availableOwnFundsEurCents: prudentialDe.availableOwnFundsEurCents,
    authorizationStatus: caspDe.authorizationStatus,
  }).certificate;
  state.casps.push(caspDe);

  // 2. Non-Compliant French Class 2 CASP (Capital shortfall + pending reserve shortfall demo)
  const leiFr = makeLei('969500SEINECASP002');
  const prudentialFr = evaluateCaspPrudential({
    services: ['CUSTODY_ADMINISTRATION', 'EXCHANGE_FOR_CRYPTO', 'TRANSFER_SERVICES'],
    fixedOverheadsEurCents: '200000000', // EUR 2M -> 25% = EUR 500k
    availableOwnFundsEurCents: '32000000', // EUR 320k (< 500k required -> FAIL)
    annualTurnoverEurCents: '900000000', // EUR 9M
  });
  const caspFr = {
    id: 'casp_fr_seine',
    legalName: 'Seine Crypto Custody SAS',
    lei: leiFr,
    memberState: 'FR',
    ncaName: 'AMF / ACPR',
    authorizationNumber: 'AMF-CASP-PENDING-088',
    authorizationStatus: 'UNDER_REVIEW',
    passportedMemberStates: ['FR'],
    clientAssetSegregationVerified: true,
    services: prudentialFr.services,
    fixedOverheadsEurCents: '200000000',
    availableOwnFundsEurCents: '32000000',
    annualTurnoverEurCents: '900000000',
    prudential: prudentialFr,
    certificate: null,
    createdAt: nowIso,
    createdBy: 'usr_admin',
  };
  state.casps.push(caspFr);

  // Seed Compliant EUR EMT Stablecoin Reserve for Rhine Digital Markets GmbH
  const dtiEurR = makeDti('4H95J0R2');
  const bankLei1 = makeLei('529900EUROBANK0001');
  const bankLei2 = makeLei('529900EUROBANK0002');
  const bankLei3 = makeLei('529900EUROBANK0003');
  const emtHoldings = [
    { custodianName: 'Deutsche Clearing Bank AG', custodianLei: bankLei1, assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '3500000000', segregated: true }, // EUR 35M (34.6%)
    { custodianName: 'NordLB Custody Vault AG', custodianLei: bankLei2, assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT', amountEurCents: '2600000000', segregated: true }, // EUR 26M (25.7%)
    { custodianName: 'Bundesbank Short-Term Bunds', custodianLei: bankLei3, assetClass: 'HQLA_EU_SOVEREIGN_BOND', amountEurCents: '4000000000', segregated: true }, // EUR 40M (39.6%)
  ];
  const emtEval = evaluateTokenReserve({
    tokenType: 'EMT',
    referenceCurrency: 'EUR',
    circulatingSupplyEurCents: '10000000000', // EUR 100M circulating, EUR 101M reserve (101%)
    holdings: emtHoldings,
    holdersCount: '420000',
    avgDailyTxCount: '85000',
    avgDailyVolumeEurCents: '4200000000',
    offersInterest: false,
  });
  const reserveDe = {
    id: 'res_eurr_001',
    caspId: caspDe.id,
    memberState: 'DE',
    tokenSymbol: 'EURR',
    tokenName: 'Rhine Euro E-Money Token',
    dti: dtiEurR,
    tokenType: 'EMT',
    referenceCurrency: 'EUR',
    circulatingSupplyEurCents: '10000000000',
    holdersCount: '420000',
    avgDailyTxCount: '85000',
    avgDailyVolumeEurCents: '4200000000',
    designatedSignificant: false,
    offersInterest: false,
    holdings: emtHoldings,
    evaluation: emtEval,
    attestationStatus: 'ATTESTED',
    attestedBy: 'usr_mlro',
    attestedAt: nowIso,
    certificate: null,
    createdAt: nowIso,
    createdBy: 'usr_treasury',
  };
  reserveDe.certificate = issueCertificate(state, 'MCAR1', {
    reserveId: reserveDe.id,
    caspId: reserveDe.caspId,
    tokenSymbol: reserveDe.tokenSymbol,
    dti: reserveDe.dti,
    tokenType: reserveDe.tokenType,
    backingRatioBps: emtEval.backingRatioBps,
    cashRatioBps: emtEval.cashRatioBps,
    compliant: emtEval.compliant,
  }).certificate;
  state.reserves.push(reserveDe);

  // Seed Approved ESMA MiCA Whitepaper for EURR
  const wpSectionsDe = makeFullSections('EMT', 'Rhine EURR');
  const wpEvalDe = validateWhitepaper({
    category: 'EMT',
    dti: dtiEurR,
    issuerLei: leiDe,
    sections: wpSectionsDe,
    sustainabilityDisclosure: { consensusMechanism: 'PoS', annualEnergyKwh: 14200, annualGhgKgCo2e: 3100 },
    esmaIxbrlReady: true,
  });
  const wpDe = {
    id: 'wp_eurr_001',
    caspId: caspDe.id,
    memberState: 'DE',
    title: 'Rhine Euro (EURR) Title IV EMT Whitepaper v1.0',
    tokenSymbol: 'EURR',
    category: 'EMT',
    dti: dtiEurR,
    issuerLei: leiDe,
    retailWithdrawalRight14d: false,
    sustainabilityDisclosure: { consensusMechanism: 'PoS', annualEnergyKwh: 14200, annualGhgKgCo2e: 3100 },
    esmaIxbrlReady: true,
    sections: wpSectionsDe,
    validation: wpEvalDe,
    status: 'APPROVED',
    approvedBy: 'usr_mlro',
    approvedAt: nowIso,
    certificate: null,
    createdAt: nowIso,
    createdBy: 'usr_officer',
  };
  wpDe.certificate = issueCertificate(state, 'MCAW1', {
    whitepaperId: wpDe.id,
    caspId: wpDe.caspId,
    dti: wpDe.dti,
    category: wpDe.category,
    completenessPct: wpEvalDe.completenessPct,
    esmaConformant: wpEvalDe.esmaConformant,
  }).certificate;
  state.whitepapers.push(wpDe);

  // Seed Compliant EU TFR IVMS-101 Transfer for Rhine Digital Markets GmbH
  const counterLei = makeLei('549300COUNTERCASP1');
  const tfrEvalDe = evaluateTravelRuleTransfer({
    direction: 'OUTBOUND',
    counterpartyType: 'CASP',
    amountEurCents: '450000', // EUR 4,500
    counterpartyCaspLei: counterLei,
    originator: {
      name: 'Hansa Industrial GmbH',
      dltAddress: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
      lei: leiDe,
    },
    beneficiary: {
      name: 'Nordic Clearing BV',
      dltAddress: '0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF',
    },
    sanctionsHit: false,
  });
  const txDe = {
    id: 'tfr_de_001',
    caspId: caspDe.id,
    memberState: 'DE',
    txHash: '0x9a4f7e2d1b8c603f5e41d9a2b7c3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1',
    assetSymbol: 'EURR',
    dti: dtiEurR,
    direction: 'OUTBOUND',
    counterpartyType: 'CASP',
    counterpartyCaspLei: counterLei,
    amountEurCents: '450000',
    originator: {
      name: 'Hansa Industrial GmbH',
      dltAddress: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
      lei: leiDe,
    },
    beneficiary: {
      name: 'Nordic Clearing BV',
      dltAddress: '0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF',
    },
    selfHostedOwnershipProofMethod: null,
    selfHostedOwnershipProofVerified: false,
    sanctionsHit: false,
    evaluation: tfrEvalDe,
    status: 'RELEASED',
    certificate: null,
    createdAt: nowIso,
    createdBy: 'usr_officer',
  };
  txDe.certificate = issueCertificate(state, 'MCAT1', {
    transferId: txDe.id,
    caspId: txDe.caspId,
    amountEurCents: txDe.amountEurCents,
    counterpartyType: txDe.counterpartyType,
    decision: tfrEvalDe.decision,
    tfrCompliant: tfrEvalDe.tfrCompliant,
  }).certificate;
  state.transfers.push(txDe);

  // Seed initial encrypted vault document (5-year MiCA Art. 68(9) statutory custody statement)
  storeVaultDocument(
    state,
    {
      caspId: caspDe.id,
      memberState: 'DE',
      docType: 'RESERVE_CUSTODY_STATEMENT',
      title: 'Deutsche Clearing Bank Q4 2026 Segregated Reserve Confirmation',
      content: JSON.stringify({
        bank: 'Deutsche Clearing Bank AG',
        lei: bankLei1,
        segregatedBalanceEurCents: '3500000000',
        art70Segregated: true,
        confirmedAt: nowIso,
      }),
    },
    systemActor
  );

  appendAudit(state, 'FACTORY_SEED_INITIALIZED', systemActor, {
    casps: state.casps.length,
    reserves: state.reserves.length,
    whitepapers: state.whitepapers.length,
    transfers: state.transfers.length,
  });

  return state;
}

module.exports = {
  createSeededState,
  makeLei,
  makeDti,
  makeFullSections,
};
