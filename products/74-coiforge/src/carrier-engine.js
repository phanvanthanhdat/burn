'use strict';

const { appendAudit } = require('./security');

/**
 * Official AM Best Financial Strength Rating (FSR) ordinal scale.
 * Higher score = stronger balance-sheet security.
 */
const AM_BEST_SCALE = Object.freeze({
  'A++': { rank: 16, tier: 'Superior', secure: true },
  'A+': { rank: 15, tier: 'Superior', secure: true },
  A: { rank: 14, tier: 'Excellent', secure: true },
  'A-': { rank: 13, tier: 'Excellent', secure: true },
  'B++': { rank: 12, tier: 'Good', secure: true },
  'B+': { rank: 11, tier: 'Good', secure: true },
  B: { rank: 10, tier: 'Fair', secure: false },
  'B-': { rank: 9, tier: 'Fair', secure: false },
  'C++': { rank: 8, tier: 'Marginal', secure: false },
  'C+': { rank: 7, tier: 'Marginal', secure: false },
  C: { rank: 6, tier: 'Weak', secure: false },
  'C-': { rank: 5, tier: 'Weak', secure: false },
  D: { rank: 4, tier: 'Poor', secure: false },
  E: { rank: 1, tier: 'Under Regulatory Supervision', secure: false },
  F: { rank: 0, tier: 'In Liquidation', secure: false },
  NR: { rank: 0, tier: 'Not Rated', secure: false },
});

const COVERAGE_LINES = Object.freeze({
  CGL: { code: 'CGL', name: 'Commercial General Liability', supportsClaimsMade: false, stackableUnderUmbrella: true },
  CYBER: { code: 'CYBER', name: 'Cyber Liability & Data Breach', supportsClaimsMade: true, stackableUnderUmbrella: false },
  TECH_EO: { code: 'TECH_EO', name: 'Tech Errors & Omissions / Professional Liability', supportsClaimsMade: true, stackableUnderUmbrella: false },
  AUTO: { code: 'AUTO', name: 'Commercial Automobile Liability', supportsClaimsMade: false, stackableUnderUmbrella: true },
  WC: { code: 'WC', name: "Workers' Compensation & Employers' Liability", supportsClaimsMade: false, stackableUnderUmbrella: true },
  UMBRELLA: { code: 'UMBRELLA', name: 'Commercial Umbrella / Excess Liability', supportsClaimsMade: false, stackableUnderUmbrella: false },
  CRIME: { code: 'CRIME', name: 'Commercial Crime / Fidelity Bond', supportsClaimsMade: true, stackableUnderUmbrella: false },
});

const ISO_ENDORSEMENTS = Object.freeze({
  CG_20_10: { code: 'CG_20_10', title: 'Additional Insured — Ongoing Operations (ISO CG 20 10)' },
  CG_20_37: { code: 'CG_20_37', title: 'Additional Insured — Completed Operations (ISO CG 20 37)' },
  CG_20_01: { code: 'CG_20_01', title: 'Primary and Non-Contributory — Other Insurance Condition (ISO CG 20 01)' },
  CG_24_04: { code: 'CG_24_04', title: 'Waiver of Transfer of Rights of Recovery / Subrogation (ISO CG 24 04)' },
  WC_00_03_13: { code: 'WC_00_03_13', title: "Workers' Compensation Waiver of Subrogation (WC 00 03 13)" },
  NOC_30: { code: 'NOC_30', title: '30-Day Advance Notice of Cancellation Endorsement' },
});

const BUILTIN_CARRIERS = [
  { naic: '20281', name: 'Federal Insurance Company (Chubb)', amBestRating: 'A++', financialSize: 'XV', admitted: true, domicile: 'US-IN' },
  { naic: '25658', name: 'Travelers Indemnity Company', amBestRating: 'A++', financialSize: 'XV', admitted: true, domicile: 'US-CT' },
  { naic: '19682', name: 'Hartford Fire Insurance Company', amBestRating: 'A+', financialSize: 'XV', admitted: true, domicile: 'US-CT' },
  { naic: '16535', name: 'Zurich American Insurance Company', amBestRating: 'A+', financialSize: 'XV', admitted: true, domicile: 'US-NY' },
  { naic: '29874', name: 'Swiss Re Corporate Solutions (Coalition Program)', amBestRating: 'A+', financialSize: 'XV', admitted: true, domicile: 'US-MO' },
  { naic: '31003', name: 'Berkshire Hathaway GUARD Insurance', amBestRating: 'A+', financialSize: 'XV', admitted: true, domicile: 'US-PA' },
  { naic: '10200', name: 'Hiscox Insurance Company Inc.', amBestRating: 'A', financialSize: 'XI', admitted: true, domicile: 'US-IL' },
  { naic: '37540', name: 'Beazley Insurance Company, Inc.', amBestRating: 'A', financialSize: 'XIV', admitted: true, domicile: 'US-CT' },
  { naic: '20443', name: 'Continental Casualty Company (CNA)', amBestRating: 'A', financialSize: 'XV', admitted: true, domicile: 'US-IL' },
  { naic: '23035', name: 'Liberty Mutual Fire Insurance Company', amBestRating: 'A', financialSize: 'XV', admitted: true, domicile: 'US-WI' },
  { naic: '21415', name: 'Allianz Global Corporate & Specialty SE', amBestRating: 'A+', financialSize: 'XV', admitted: true, domicile: 'DE' },
  { naic: '99101', name: 'Tri-County Regional Mutual Insurance Co.', amBestRating: 'B-', financialSize: 'V', admitted: true, domicile: 'US-TX' },
  { naic: '99902', name: 'Offshore Captive Indemnity Ltd.', amBestRating: 'NR', financialSize: 'III', admitted: false, domicile: 'KY' },
];

function isValidAmBestRating(rating) {
  return Boolean(rating && Object.prototype.hasOwnProperty.call(AM_BEST_SCALE, String(rating).trim().toUpperCase()));
}

function getAmBestRank(rating) {
  const norm = String(rating || 'NR').trim().toUpperCase();
  const entry = AM_BEST_SCALE[norm];
  return entry ? entry.rank : 0;
}

function meetsAmBestFloor(actualRating, requiredFloor) {
  const actualRank = getAmBestRank(actualRating);
  const floorRank = getAmBestRank(requiredFloor);
  if (actualRank === 0) return false;
  return actualRank >= floorRank;
}

function isValidNaic(naic) {
  return /^\d{5}$/.test(String(naic || '').trim());
}

function listCarriers(state) {
  const custom = Array.isArray(state.customCarriers) ? state.customCarriers : [];
  const map = new Map();
  for (const c of BUILTIN_CARRIERS) {
    map.set(c.naic, { ...c, builtin: true, rank: getAmBestRank(c.amBestRating) });
  }
  for (const c of custom) {
    map.set(c.naic, { ...c, builtin: false, rank: getAmBestRank(c.amBestRating) });
  }
  return Array.from(map.values()).sort((a, b) => b.rank - a.rank || a.name.localeCompare(b.name));
}

function findCarrierByNaic(state, naic) {
  const clean = String(naic || '').trim();
  const custom = (state.customCarriers || []).find((c) => c.naic === clean);
  if (custom) return { ...custom, builtin: false, rank: getAmBestRank(custom.amBestRating) };
  const builtin = BUILTIN_CARRIERS.find((c) => c.naic === clean);
  if (builtin) return { ...builtin, builtin: true, rank: getAmBestRank(builtin.amBestRating) };
  return null;
}

function upsertCustomCarrier(state, input, actor = 'system') {
  const naic = String(input.naic || '').trim();
  if (!isValidNaic(naic)) {
    const err = new Error('NAIC code must be exactly 5 numeric digits');
    err.status = 422;
    err.code = 'INVALID_NAIC_CODE';
    throw err;
  }
  const amBestRating = String(input.amBestRating || '').trim().toUpperCase();
  if (!isValidAmBestRating(amBestRating)) {
    const err = new Error(`Invalid AM Best Financial Strength Rating: ${input.amBestRating}`);
    err.status = 422;
    err.code = 'INVALID_AM_BEST_RATING';
    throw err;
  }
  const name = String(input.name || '').trim();
  if (!name) {
    const err = new Error('Carrier name is required');
    err.status = 400;
    err.code = 'MISSING_CARRIER_NAME';
    throw err;
  }
  if (!Array.isArray(state.customCarriers)) state.customCarriers = [];
  const existingIdx = state.customCarriers.findIndex((c) => c.naic === naic);
  const record = {
    naic,
    name,
    amBestRating,
    financialSize: String(input.financialSize || 'X').trim().toUpperCase(),
    admitted: input.admitted !== false,
    domicile: String(input.domicile || 'US').trim().toUpperCase(),
    updatedAt: new Date().toISOString(),
  };
  if (existingIdx >= 0) {
    state.customCarriers[existingIdx] = record;
  } else {
    state.customCarriers.push(record);
  }
  appendAudit(state, {
    action: 'carrier.upserted',
    actor,
    targetId: naic,
    details: { name: record.name, amBestRating: record.amBestRating, admitted: record.admitted },
  });
  return { ...record, rank: getAmBestRank(record.amBestRating) };
}

module.exports = {
  AM_BEST_SCALE,
  COVERAGE_LINES,
  ISO_ENDORSEMENTS,
  BUILTIN_CARRIERS,
  isValidAmBestRating,
  getAmBestRank,
  meetsAmBestFloor,
  isValidNaic,
  listCarriers,
  findCarrierByNaic,
  upsertCustomCarrier,
};
