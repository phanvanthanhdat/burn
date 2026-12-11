'use strict';

const crypto = require('node:crypto');
const { appendAudit, actorLabel } = require('./security');

const ENTITY_PROFILES = new Set([
  'ENTREPRENEUR_IP_OWNER',
  'CONTRACT_RD',
  'LIMITED_RISK_DISTRIBUTOR',
  'SHARED_SERVICES',
  'SALES_AGENT',
]);

// FX rates stored as exact integer micro-USD per 1 unit of local currency (1_000_000 = $1.00 USD)
// For VND (zero-decimal currency in practice, stored in minor units = 1 VND -> ~40 micro-USD per 1 VND, i.e. 25,000 VND = $1)
const DEFAULT_FX_TO_USD_MICROS = {
  USD: 1000000,
  EUR: 1080000,
  GBP: 1270000,
  SGD: 745000,
  VND: 4000, // stored in 100-VND cents equivalent (100 minor units = 1 USD @ 25,000 -> 100/25000 = 0.004 USD = 4000 micros)
};

// Statutory WHT treaty defaults in basis points (fromCountry->toCountry->txType)
const DEFAULT_TREATY_WHT_BPS = {
  'US->IE': { IP_ROYALTY: 0, CONTRACT_RD: 0, MANAGEMENT_FEE: 0, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 0 },
  'IE->US': { IP_ROYALTY: 0, CONTRACT_RD: 0, MANAGEMENT_FEE: 0, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 0 },
  'US->VN': { IP_ROYALTY: 1000, CONTRACT_RD: 500, MANAGEMENT_FEE: 500, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 500 },
  'VN->US': { IP_ROYALTY: 1000, CONTRACT_RD: 500, MANAGEMENT_FEE: 500, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 500 },
  'IE->VN': { IP_ROYALTY: 1000, CONTRACT_RD: 500, MANAGEMENT_FEE: 500, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 1000 },
  'VN->IE': { IP_ROYALTY: 1000, CONTRACT_RD: 500, MANAGEMENT_FEE: 500, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 1000 },
  'SG->VN': { IP_ROYALTY: 500, CONTRACT_RD: 500, MANAGEMENT_FEE: 500, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 1000 },
  'VN->SG': { IP_ROYALTY: 500, CONTRACT_RD: 500, MANAGEMENT_FEE: 500, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 1000 },
  'US->DE': { IP_ROYALTY: 0, CONTRACT_RD: 0, MANAGEMENT_FEE: 0, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 0 },
  'DE->US': { IP_ROYALTY: 0, CONTRACT_RD: 0, MANAGEMENT_FEE: 0, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 0 },
  'IE->DE': { IP_ROYALTY: 0, CONTRACT_RD: 0, MANAGEMENT_FEE: 0, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 0 },
  'DE->IE': { IP_ROYALTY: 0, CONTRACT_RD: 0, MANAGEMENT_FEE: 0, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 0 },
  'US->GB': { IP_ROYALTY: 0, CONTRACT_RD: 0, MANAGEMENT_FEE: 0, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 0 },
  'GB->US': { IP_ROYALTY: 0, CONTRACT_RD: 0, MANAGEMENT_FEE: 0, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 0 },
  'US->SG': { IP_ROYALTY: 1000, CONTRACT_RD: 0, MANAGEMENT_FEE: 0, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 1000 },
  'SG->US': { IP_ROYALTY: 1000, CONTRACT_RD: 0, MANAGEMENT_FEE: 0, LRD_DISTRIBUTION: 0, INTERCOMPANY_LOAN: 1000 },
};

// Statutory OECD Local File / Master File / VN Decree 132 documentation thresholds (in USD cents)
const JURISDICTION_STATUTORY_RULES = {
  US: {
    countryName: 'United States',
    defaultCitBps: 2100,
    regime: 'IRS §482 / §6662(e)',
    penaltySubstantialBps: 2000,
    penaltyGrossBps: 4000,
    localFileThresholdUsdCents: 0, // Contemporaneous docs recommended for §6662 penalty protection
    cbcrThresholdUsdCents: 85000000000, // $850M
  },
  IE: {
    countryName: 'Ireland',
    defaultCitBps: 1250,
    regime: 'TCA 1997 Part 35A / OECD 2022',
    penaltySubstantialBps: 2000,
    penaltyGrossBps: 3000,
    localFileThresholdUsdCents: 5400000000, // ~EUR 50M
    cbcrThresholdUsdCents: 81000000000, // EUR 750M
  },
  DE: {
    countryName: 'Germany',
    defaultCitBps: 3000,
    regime: 'AStG §1 / GAufzV',
    penaltySubstantialBps: 1000,
    penaltyGrossBps: 2000,
    localFileThresholdUsdCents: 648000000, // EUR 6M goods / EUR 600k services
    cbcrThresholdUsdCents: 81000000000,
  },
  GB: {
    countryName: 'United Kingdom',
    defaultCitBps: 2500,
    regime: 'TIOPA 2010 Part 4',
    penaltySubstantialBps: 1500,
    penaltyGrossBps: 3000,
    localFileThresholdUsdCents: 81000000000,
    cbcrThresholdUsdCents: 81000000000,
  },
  SG: {
    countryName: 'Singapore',
    defaultCitBps: 1700,
    regime: 'IRAS S34D / S34F',
    penaltySubstantialBps: 500, // 5% surcharge on TP adjustment
    penaltyGrossBps: 500,
    localFileThresholdUsdCents: 745000000, // SGD 10M gross revenue
    cbcrThresholdUsdCents: 83800000000, // SGD 1.125B
  },
  VN: {
    countryName: 'Vietnam',
    defaultCitBps: 2000,
    regime: 'Decree 132/2020/ND-CP (Form 01/GDLK)',
    penaltySubstantialBps: 2000,
    penaltyGrossBps: 3000,
    localFileThresholdUsdCents: 200000000, // VND 50B revenue & VND 30B RPT (~$2M)
    cbcrThresholdUsdCents: 72000000000, // VND 18,000B
  },
};

function roundDivBigInt(num, den) {
  const n = BigInt(num);
  const d = BigInt(den);
  if (d === 0n) throw new Error('Division by zero');
  const sign = (n < 0n) !== (d < 0n) ? -1n : 1n;
  const absN = n < 0n ? -n : n;
  const absD = d < 0n ? -d : d;
  return Number(sign * ((absN + absD / 2n) / absD));
}

function getFxRates(state) {
  if (!state.fxRates || typeof state.fxRates !== 'object') {
    state.fxRates = { ...DEFAULT_FX_TO_USD_MICROS };
  }
  return state.fxRates;
}

function convertToUsdCents(amountCents, currency, state) {
  const cur = String(currency || 'USD').toUpperCase();
  const rates = getFxRates(state);
  const micros = rates[cur];
  if (!Number.isInteger(micros) || micros <= 0) {
    const err = new Error(`Unsupported or invalid FX currency: ${cur}`);
    err.status = 400;
    err.code = 'UNSUPPORTED_CURRENCY';
    throw err;
  }
  const amt = BigInt(Math.trunc(Number(amountCents || 0)));
  return roundDivBigInt(amt * BigInt(micros), 1000000n);
}

function getTreatyWhtBps(fromCountry, toCountry, txType) {
  const key = `${String(fromCountry || '').toUpperCase()}->${String(toCountry || '').toUpperCase()}`;
  const pair = DEFAULT_TREATY_WHT_BPS[key];
  if (pair && Number.isInteger(pair[txType])) {
    return pair[txType];
  }
  return fromCountry === toCountry ? 0 : 1500; // 15% non-treaty statutory default
}

function registerEntity(state, input, actor = 'system') {
  if (!Array.isArray(state.entities)) state.entities = [];
  const name = String(input.name || '').trim();
  const country = String(input.country || '').trim().toUpperCase();
  const functionalProfile = String(input.functionalProfile || 'CONTRACT_RD').trim().toUpperCase();
  const currency = String(input.currency || 'USD').trim().toUpperCase();

  if (!name || !country || country.length !== 2) {
    const err = new Error('Entity name and 2-letter ISO country code are required');
    err.status = 400;
    err.code = 'INVALID_ENTITY_INPUT';
    throw err;
  }
  if (!ENTITY_PROFILES.has(functionalProfile)) {
    const err = new Error(`Invalid functionalProfile: ${functionalProfile}`);
    err.status = 400;
    err.code = 'INVALID_FUNCTIONAL_PROFILE';
    throw err;
  }
  const rates = getFxRates(state);
  if (!rates[currency]) {
    const err = new Error(`Unsupported currency: ${currency}`);
    err.status = 400;
    err.code = 'UNSUPPORTED_CURRENCY';
    throw err;
  }

  const rule = JURISDICTION_STATUTORY_RULES[country] || {
    countryName: country,
    defaultCitBps: 2500,
    regime: 'OECD Transfer Pricing Guidelines 2022',
    penaltySubstantialBps: 2000,
    penaltyGrossBps: 3000,
    localFileThresholdUsdCents: 500000000,
    cbcrThresholdUsdCents: 81000000000,
  };

  const citRateBps = Number.isInteger(input.citRateBps) ? input.citRateBps : rule.defaultCitBps;
  if (citRateBps < 0 || citRateBps > 6000) {
    const err = new Error('citRateBps must be between 0 and 6000');
    err.status = 400;
    err.code = 'INVALID_CIT_RATE';
    throw err;
  }

  const id = input.id || `ent_${country.toLowerCase()}_${crypto.randomBytes(3).toString('hex')}`;
  if (state.entities.some((e) => e.id === id)) {
    const err = new Error(`Entity already exists: ${id}`);
    err.status = 409;
    err.code = 'ENTITY_ALREADY_EXISTS';
    throw err;
  }

  const entity = {
    id,
    name,
    country,
    countryName: rule.countryName,
    taxId: String(input.taxId || `${country}-TIN-${crypto.randomBytes(3).toString('hex').toUpperCase()}`),
    functionalProfile,
    currency,
    citRateBps,
    regime: rule.regime,
    dempeWeightBps: Number.isInteger(input.dempeWeightBps) ? input.dempeWeightBps : 0,
    headcount: Math.max(0, Math.trunc(Number(input.headcount || 0))),
    thirdPartyRevenueUsdCents: Math.trunc(Number(input.thirdPartyRevenueUsdCents || 0)),
    tangibleAssetsUsdCents: Math.trunc(Number(input.tangibleAssetsUsdCents || 0)),
    incomeTaxPaidUsdCents: Math.trunc(Number(input.incomeTaxPaidUsdCents || 0)),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.entities.push(entity);
  appendAudit(state, {
    action: 'entity.registered',
    actor,
    entityId: entity.id,
    targetId: entity.id,
    details: { name: entity.name, country: entity.country, functionalProfile: entity.functionalProfile, citRateBps },
  });
  return entity;
}

function updateFxRate(state, currency, fxToUsdMicros, actor = 'system') {
  const cur = String(currency || '').toUpperCase();
  const micros = Math.trunc(Number(fxToUsdMicros));
  if (!cur || cur.length !== 3 || !Number.isInteger(micros) || micros <= 0) {
    const err = new Error('Valid 3-letter currency and positive integer fxToUsdMicros required');
    err.status = 400;
    err.code = 'INVALID_FX_RATE';
    throw err;
  }
  const rates = getFxRates(state);
  const previous = rates[cur] || null;
  rates[cur] = micros;
  appendAudit(state, {
    action: 'fx.rate_updated',
    actor,
    targetId: cur,
    details: { currency: cur, previousMicros: previous, fxToUsdMicros: micros },
  });
  return { currency: cur, previousMicros: previous, fxToUsdMicros: micros };
}

function computeCbcrSummary(state, period, entityScope = null) {
  const entities = (state.entities || []).filter((e) => !entityScope || entityScope.includes(e.id));
  const txs = (state.transactions || []).filter((t) => (!period || t.period === period));

  const byJurisdiction = new Map();
  for (const ent of entities) {
    if (!byJurisdiction.has(ent.country)) {
      const rule = JURISDICTION_STATUTORY_RULES[ent.country] || {
        countryName: ent.country,
        regime: 'OECD 2022',
        localFileThresholdUsdCents: 500000000,
        cbcrThresholdUsdCents: 81000000000,
      };
      byJurisdiction.set(ent.country, {
        country: ent.country,
        countryName: rule.countryName,
        regime: rule.regime,
        entityIds: [],
        entityNames: [],
        headcount: 0,
        thirdPartyRevenueUsdCents: 0,
        relatedPartyRevenueUsdCents: 0,
        relatedPartyExpenseUsdCents: 0,
        totalRevenueUsdCents: 0,
        tangibleAssetsUsdCents: 0,
        incomeTaxPaidUsdCents: 0,
        localFileRequired: false,
      });
    }
    const row = byJurisdiction.get(ent.country);
    row.entityIds.push(ent.id);
    row.entityNames.push(ent.name);
    row.headcount += ent.headcount;
    row.thirdPartyRevenueUsdCents += ent.thirdPartyRevenueUsdCents;
    row.tangibleAssetsUsdCents += ent.tangibleAssetsUsdCents;
    row.incomeTaxPaidUsdCents += ent.incomeTaxPaidUsdCents;
  }

  const entityMap = new Map((state.entities || []).map((e) => [e.id, e]));
  for (const tx of txs) {
    const prov = entityMap.get(tx.providerEntityId);
    const rec = entityMap.get(tx.recipientEntityId);
    if (prov && byJurisdiction.has(prov.country)) {
      byJurisdiction.get(prov.country).relatedPartyRevenueUsdCents += tx.billedUsdCents;
    }
    if (rec && byJurisdiction.has(rec.country)) {
      byJurisdiction.get(rec.country).relatedPartyExpenseUsdCents += tx.billedUsdCents;
    }
  }

  let groupConsolidatedRevenueUsdCents = 0;
  let groupRelatedPartyVolumeUsdCents = 0;
  const jurisdictions = [];

  for (const row of byJurisdiction.values()) {
    row.totalRevenueUsdCents = row.thirdPartyRevenueUsdCents + row.relatedPartyRevenueUsdCents;
    const rule = JURISDICTION_STATUTORY_RULES[row.country] || { localFileThresholdUsdCents: 500000000 };
    row.localFileRequired =
      row.relatedPartyRevenueUsdCents + row.relatedPartyExpenseUsdCents > 0 &&
      (row.totalRevenueUsdCents >= rule.localFileThresholdUsdCents || row.country === 'US');
    groupConsolidatedRevenueUsdCents += row.thirdPartyRevenueUsdCents;
    groupRelatedPartyVolumeUsdCents += row.relatedPartyRevenueUsdCents;
    jurisdictions.push(row);
  }

  jurisdictions.sort((a, b) => a.country.localeCompare(b.country));

  // OECD BEPS Action 13 global CbCR threshold: EUR 750M (~$810M USD = 81,000,000,000 cents)
  const cbcrMandatoryThresholdUsdCents = 81000000000;
  return {
    period: period || 'ALL',
    jurisdictionCount: jurisdictions.length,
    groupConsolidatedRevenueUsdCents,
    groupRelatedPartyVolumeUsdCents,
    cbcrMandatoryThresholdUsdCents,
    cbcrFilingMandatory: groupConsolidatedRevenueUsdCents >= cbcrMandatoryThresholdUsdCents,
    jurisdictions,
  };
}

module.exports = {
  ENTITY_PROFILES,
  DEFAULT_FX_TO_USD_MICROS,
  JURISDICTION_STATUTORY_RULES,
  roundDivBigInt,
  getFxRates,
  convertToUsdCents,
  getTreatyWhtBps,
  registerEntity,
  updateFxRate,
  computeCbcrSummary,
};
