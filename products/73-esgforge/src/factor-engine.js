'use strict';

const crypto = require('node:crypto');
const { appendAudit, actorLabel } = require('./security');

const VALID_SCOPES = new Set(['SCOPE_1', 'SCOPE_2', 'SCOPE_3']);
const MARKET_BOUNDARIES = new Set(['US', 'EU', 'UK', 'APAC', 'GLOBAL']);

const BUILTIN_FACTORS = [
  // Scope 1 — Direct Stationary, Mobile, Fugitive
  {
    id: 'ef_s1_natgas_therm_v2025',
    code: 'S1_NATGAS_THERM',
    name: 'Natural Gas — Stationary Combustion (US EPA)',
    scope: 'SCOPE_1',
    category: 'STATIONARY_COMBUSTION',
    unit: 'therm',
    gramsPerUnit: 5306, // 5.306 kg CO2e / therm
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'EPA_GHG_HUB_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s1_diesel_liter_v2025',
    code: 'S1_DIESEL_LITER',
    name: 'Backup Generator Diesel Fuel (DEFRA)',
    scope: 'SCOPE_1',
    category: 'STATIONARY_COMBUSTION',
    unit: 'liter',
    gramsPerUnit: 2688, // 2.688 kg CO2e / liter
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'DEFRA_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s1_gasoline_liter_v2025',
    code: 'S1_FLEET_GASOLINE_LITER',
    name: 'Company Fleet Gasoline (EPA)',
    scope: 'SCOPE_1',
    category: 'MOBILE_COMBUSTION',
    unit: 'liter',
    gramsPerUnit: 2315, // 2.315 kg CO2e / liter
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'EPA_GHG_HUB_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s1_r410a_kg_v2025',
    code: 'S1_REFRIGERANT_R410A_KG',
    name: 'HVAC Refrigerant R-410A Fugitive Leak (IPCC AR6 GWP-100)',
    scope: 'SCOPE_1',
    category: 'FUGITIVE_EMISSIONS',
    unit: 'kg',
    gramsPerUnit: 2088000, // 2,088 kg CO2e / kg leaked
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'IPCC_AR6_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },

  // Scope 2 — Purchased Electricity with Location-Based & Market-Based Residual Mix
  {
    id: 'ef_s2_us_camx_kwh_v2025',
    code: 'S2_GRID_US_CAMX',
    name: 'US eGRID CAMX (California) Electricity',
    scope: 'SCOPE_2',
    category: 'PURCHASED_ELECTRICITY',
    unit: 'kwh',
    gramsPerUnit: 226, // Location-based: 226 gCO2e/kWh
    residualGramsPerUnit: 312, // Green-e US residual mix
    region: 'US-CAMX',
    marketBoundary: 'US',
    source: 'EPA_EGRID_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s2_us_rfcw_kwh_v2025',
    code: 'S2_GRID_US_RFCW',
    name: 'US eGRID RFCW (Mid-Atlantic/Virginia) Electricity',
    scope: 'SCOPE_2',
    category: 'PURCHASED_ELECTRICITY',
    unit: 'kwh',
    gramsPerUnit: 452,
    residualGramsPerUnit: 518,
    region: 'US-RFCW',
    marketBoundary: 'US',
    source: 'EPA_EGRID_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s2_us_erct_kwh_v2025',
    code: 'S2_GRID_US_ERCT',
    name: 'US eGRID ERCT (Texas ERCOT) Electricity',
    scope: 'SCOPE_2',
    category: 'PURCHASED_ELECTRICITY',
    unit: 'kwh',
    gramsPerUnit: 371,
    residualGramsPerUnit: 448,
    region: 'US-ERCT',
    marketBoundary: 'US',
    source: 'EPA_EGRID_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s2_eu_de_kwh_v2025',
    code: 'S2_GRID_EU_DE',
    name: 'EU Germany (AIB Residual Mix) Electricity',
    scope: 'SCOPE_2',
    category: 'PURCHASED_ELECTRICITY',
    unit: 'kwh',
    gramsPerUnit: 349,
    residualGramsPerUnit: 556, // AIB European Residual Mix
    region: 'EU-DE',
    marketBoundary: 'EU',
    source: 'IEA_AIB_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s2_eu_fr_kwh_v2025',
    code: 'S2_GRID_EU_FR',
    name: 'EU France Electricity Grid',
    scope: 'SCOPE_2',
    category: 'PURCHASED_ELECTRICITY',
    unit: 'kwh',
    gramsPerUnit: 56,
    residualGramsPerUnit: 89,
    region: 'EU-FR',
    marketBoundary: 'EU',
    source: 'IEA_AIB_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s2_uk_grid_kwh_v2025',
    code: 'S2_GRID_UK',
    name: 'UK National Grid Electricity (DEFRA)',
    scope: 'SCOPE_2',
    category: 'PURCHASED_ELECTRICITY',
    unit: 'kwh',
    gramsPerUnit: 207,
    residualGramsPerUnit: 368,
    region: 'UK-GRID',
    marketBoundary: 'UK',
    source: 'DEFRA_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s2_ap_sg_kwh_v2025',
    code: 'S2_GRID_AP_SG',
    name: 'Singapore Grid Electricity (EMA / IEA)',
    scope: 'SCOPE_2',
    category: 'PURCHASED_ELECTRICITY',
    unit: 'kwh',
    gramsPerUnit: 405,
    residualGramsPerUnit: 420,
    region: 'AP-SG',
    marketBoundary: 'APAC',
    source: 'IEA_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s2_ap_vn_kwh_v2025',
    code: 'S2_GRID_AP_VN',
    name: 'Vietnam National Grid Electricity (MONRE / IEA)',
    scope: 'SCOPE_2',
    category: 'PURCHASED_ELECTRICITY',
    unit: 'kwh',
    gramsPerUnit: 659,
    residualGramsPerUnit: 676,
    region: 'AP-VN',
    marketBoundary: 'APAC',
    source: 'IEA_MONRE_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },

  // Scope 3 — Value Chain (Cloud, Spend EEIO, Capital Goods, Travel, Commuting, Waste)
  {
    id: 'ef_s3_cloud_aws_us_east_vcpu_v2025',
    code: 'S3_CLOUD_AWS_US_EAST_VCPU_HR',
    name: 'AWS us-east-1 Compute (PUE 1.15, CCF Methodology)',
    scope: 'SCOPE_3',
    category: 'CAT_1_CLOUD_COMPUTE',
    unit: 'vcpu_hour',
    gramsPerUnit: 2, // 2 gCO2e / vCPU-hour (operational + embodied)
    residualGramsPerUnit: null,
    region: 'US-RFCW',
    marketBoundary: 'US',
    source: 'CCF_CLOUD_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s3_cloud_gcp_eu_west_vcpu_v2025',
    code: 'S3_CLOUD_GCP_EU_VCPU_HR',
    name: 'GCP europe-west1 Low-Carbon Compute (PUE 1.10)',
    scope: 'SCOPE_3',
    category: 'CAT_1_CLOUD_COMPUTE',
    unit: 'vcpu_hour',
    gramsPerUnit: 1, // 1 gCO2e / vCPU-hour
    residualGramsPerUnit: null,
    region: 'EU-DE',
    marketBoundary: 'EU',
    source: 'CCF_CLOUD_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s3_cloud_gpu_a100_hr_v2025',
    code: 'S3_CLOUD_AI_GPU_HR',
    name: 'Cloud AI GPU Training/Inference (400W TDP, PUE 1.15)',
    scope: 'SCOPE_3',
    category: 'CAT_1_CLOUD_COMPUTE',
    unit: 'gpu_hour',
    gramsPerUnit: 210, // 210 gCO2e / GPU-hour
    residualGramsPerUnit: null,
    region: 'US-RFCW',
    marketBoundary: 'US',
    source: 'CCF_CLOUD_2025',
    version: '2025.1',
    defaultDqs: 2,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s3_spend_saas_usd_v2025',
    code: 'S3_SPEND_SAAS_USD',
    name: 'Cat 1 Purchased SaaS & Software Services (EPA USEEIO)',
    scope: 'SCOPE_3',
    category: 'CAT_1_PURCHASED_GOODS',
    unit: 'usd',
    gramsPerUnit: 95, // 0.095 kg CO2e / USD
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'EPA_USEEIO_v2',
    version: '2025.1',
    defaultDqs: 4,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s3_spend_consulting_usd_v2025',
    code: 'S3_SPEND_CONSULTING_USD',
    name: 'Cat 1 Legal, Audit & Professional Services (EPA USEEIO)',
    scope: 'SCOPE_3',
    category: 'CAT_1_PURCHASED_GOODS',
    unit: 'usd',
    gramsPerUnit: 118, // 0.118 kg CO2e / USD
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'EPA_USEEIO_v2',
    version: '2025.1',
    defaultDqs: 4,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s3_spend_marketing_usd_v2025',
    code: 'S3_SPEND_MARKETING_USD',
    name: 'Cat 1 Digital Advertising & Events (EPA USEEIO)',
    scope: 'SCOPE_3',
    category: 'CAT_1_PURCHASED_GOODS',
    unit: 'usd',
    gramsPerUnit: 142,
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'EPA_USEEIO_v2',
    version: '2025.1',
    defaultDqs: 4,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s3_cap_laptop_unit_v2025',
    code: 'S3_CAP_LAPTOP_UNIT',
    name: 'Cat 2 Embodied Carbon — Enterprise Laptop (Apple/Dell LCA)',
    scope: 'SCOPE_3',
    category: 'CAT_2_CAPITAL_GOODS',
    unit: 'unit',
    gramsPerUnit: 271000, // 271 kg CO2e / laptop
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'OEM_LCA_2025',
    version: '2025.1',
    defaultDqs: 3,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s3_cap_server_unit_v2025',
    code: 'S3_CAP_SERVER_UNIT',
    name: 'Cat 2 Embodied Carbon — 2U Rack Server',
    scope: 'SCOPE_3',
    category: 'CAT_2_CAPITAL_GOODS',
    unit: 'unit',
    gramsPerUnit: 1250000, // 1,250 kg CO2e / server
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'OEM_LCA_2025',
    version: '2025.1',
    defaultDqs: 3,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s3_waste_landfill_kg_v2025',
    code: 'S3_WASTE_LANDFILL_KG',
    name: 'Cat 5 Office Waste — Mixed Landfill (DEFRA)',
    scope: 'SCOPE_3',
    category: 'CAT_5_WASTE',
    unit: 'kg',
    gramsPerUnit: 467,
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'DEFRA_2025',
    version: '2025.1',
    defaultDqs: 3,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s3_flight_long_econ_pkm_v2025',
    code: 'S3_FLIGHT_LONG_ECON_PKM',
    name: 'Cat 6 Long-Haul Economy Flight incl. Radiative Forcing (DEFRA)',
    scope: 'SCOPE_3',
    category: 'CAT_6_BUSINESS_TRAVEL',
    unit: 'pkm',
    gramsPerUnit: 195, // 195 gCO2e / passenger-km w/ RF
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'DEFRA_2025',
    version: '2025.1',
    defaultDqs: 3,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s3_flight_short_econ_pkm_v2025',
    code: 'S3_FLIGHT_SHORT_ECON_PKM',
    name: 'Cat 6 Short-Haul Economy Flight incl. Radiative Forcing (DEFRA)',
    scope: 'SCOPE_3',
    category: 'CAT_6_BUSINESS_TRAVEL',
    unit: 'pkm',
    gramsPerUnit: 255,
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'DEFRA_2025',
    version: '2025.1',
    defaultDqs: 3,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s3_hotel_night_v2025',
    code: 'S3_HOTEL_NIGHT',
    name: 'Cat 6 Business Travel — Hotel Stay (Global Avg, DEFRA)',
    scope: 'SCOPE_3',
    category: 'CAT_6_BUSINESS_TRAVEL',
    unit: 'night',
    gramsPerUnit: 21500, // 21.5 kg CO2e / night
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'DEFRA_2025',
    version: '2025.1',
    defaultDqs: 3,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
  {
    id: 'ef_s3_remote_work_day_v2025',
    code: 'S3_REMOTE_WORK_DAY',
    name: 'Cat 7 Remote Employee Home-Office Workday (Anthesis/DEFRA)',
    scope: 'SCOPE_3',
    category: 'CAT_7_EMPLOYEE_COMMUTING',
    unit: 'workday',
    gramsPerUnit: 2660, // 2.66 kg CO2e / WFH day
    residualGramsPerUnit: null,
    region: 'GLOBAL',
    marketBoundary: 'GLOBAL',
    source: 'DEFRA_2025',
    version: '2025.1',
    defaultDqs: 4,
    gwpStandard: 'IPCC_AR6',
    published: true,
  },
];

function ensureFactors(state) {
  if (!Array.isArray(state.factors) || state.factors.length === 0) {
    state.factors = BUILTIN_FACTORS.map((f) => ({ ...f }));
  }
  return state.factors;
}

function listFactors(state, filter = {}) {
  const factors = ensureFactors(state);
  return factors.filter((f) => {
    if (filter.scope && f.scope !== String(filter.scope).toUpperCase()) return false;
    if (filter.region && f.region !== String(filter.region).toUpperCase()) return false;
    if (filter.category && f.category !== String(filter.category).toUpperCase()) return false;
    return true;
  });
}

function getFactorByIdOrCode(state, idOrCode) {
  const factors = ensureFactors(state);
  const key = String(idOrCode || '').trim();
  return factors.find((f) => f.id === key || f.code === key) || null;
}

function registerCustomFactor(state, input, actor = 'system') {
  const factors = ensureFactors(state);
  const scope = String(input.scope || '').toUpperCase().trim();
  if (!VALID_SCOPES.has(scope)) {
    const err = new Error(`Invalid scope: ${scope}`);
    err.status = 400;
    err.code = 'INVALID_SCOPE';
    throw err;
  }
  const code = String(input.code || '').toUpperCase().trim();
  const name = String(input.name || '').trim();
  const unit = String(input.unit || '').toLowerCase().trim();
  const gramsPerUnit = Number(input.gramsPerUnit);
  if (!code || !name || !unit || !Number.isInteger(gramsPerUnit) || gramsPerUnit < 0) {
    const err = new Error('code, name, unit, and non-negative integer gramsPerUnit are required');
    err.status = 400;
    err.code = 'INVALID_EMISSION_FACTOR';
    throw err;
  }
  const marketBoundary = String(input.marketBoundary || 'GLOBAL').toUpperCase().trim();
  if (!MARKET_BOUNDARIES.has(marketBoundary)) {
    const err = new Error(`Invalid marketBoundary: ${marketBoundary}`);
    err.status = 400;
    err.code = 'INVALID_MARKET_BOUNDARY';
    throw err;
  }
  const version = String(input.version || '2026.1').trim();
  if (factors.some((f) => f.code === code && f.version === version)) {
    const err = new Error(`Emission factor ${code} version ${version} already exists`);
    err.status = 409;
    err.code = 'FACTOR_VERSION_EXISTS';
    throw err;
  }

  const residualGramsPerUnit =
    input.residualGramsPerUnit !== undefined && input.residualGramsPerUnit !== null
      ? Number(input.residualGramsPerUnit)
      : scope === 'SCOPE_2'
        ? gramsPerUnit
        : null;
  if (residualGramsPerUnit !== null && (!Number.isInteger(residualGramsPerUnit) || residualGramsPerUnit < 0)) {
    const err = new Error('residualGramsPerUnit must be a non-negative integer');
    err.status = 400;
    err.code = 'INVALID_RESIDUAL_FACTOR';
    throw err;
  }

  const defaultDqs = Number(input.defaultDqs || (scope === 'SCOPE_3' ? 3 : 2));
  if (!Number.isInteger(defaultDqs) || defaultDqs < 1 || defaultDqs > 5) {
    const err = new Error('defaultDqs must be an integer between 1 and 5');
    err.status = 400;
    err.code = 'INVALID_DQS';
    throw err;
  }

  const factor = {
    id: input.id || `ef_custom_${crypto.randomBytes(5).toString('hex')}`,
    code,
    name,
    scope,
    category: String(input.category || 'CUSTOM').toUpperCase().trim(),
    unit,
    gramsPerUnit,
    residualGramsPerUnit,
    region: String(input.region || 'GLOBAL').toUpperCase().trim(),
    marketBoundary,
    source: String(input.source || 'SUPPLIER_PRIMARY').trim(),
    version,
    defaultDqs,
    gwpStandard: String(input.gwpStandard || 'IPCC_AR6').trim(),
    published: true,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  factors.push(factor);
  appendAudit(state, {
    action: 'factor.registered',
    actor,
    targetId: factor.id,
    details: { code: factor.code, version: factor.version, scope: factor.scope, gramsPerUnit: factor.gramsPerUnit },
  });
  return factor;
}

/**
 * Exact integer-gram CO2e calculation using BigInt scaled arithmetic (zero IEEE-754 drift).
 * quantity can be integer or up to 3 decimal places (scaled to milli-units).
 * equityShareBps defaults to 10000 (100.00%).
 */
function calculateExactGrams(quantity, gramsPerUnit, equityShareBps = 10000) {
  const numQty = Number(quantity);
  if (!Number.isFinite(numQty) || numQty < 0) {
    const err = new Error('Quantity must be a non-negative finite number');
    err.status = 400;
    err.code = 'INVALID_QUANTITY';
    throw err;
  }
  const factorGrams = Number(gramsPerUnit);
  if (!Number.isInteger(factorGrams) || factorGrams < 0) {
    const err = new Error('gramsPerUnit must be a non-negative integer');
    err.status = 400;
    err.code = 'INVALID_FACTOR_GRAMS';
    throw err;
  }
  const bps = Number(equityShareBps);
  if (!Number.isInteger(bps) || bps < 0 || bps > 10000) {
    const err = new Error('equityShareBps must be an integer between 0 and 10000');
    err.status = 400;
    err.code = 'INVALID_EQUITY_SHARE_BPS';
    throw err;
  }

  // Convert quantity to exact milli-units via decimal string parsing to avoid float drift
  const fixedStr = numQty.toFixed(3);
  const [intPart, fracPart] = fixedStr.split('.');
  const qtyMilli = BigInt(intPart) * 1000n + BigInt(fracPart);
  const denom = 1000n * 10000n;
  const numerator = qtyMilli * BigInt(factorGrams) * BigInt(bps);
  // Half-up rounding in BigInt
  const rounded = (numerator + denom / 2n) / denom;
  return Number(rounded);
}

function formatTonnes(grams) {
  const g = BigInt(Math.round(Number(grams || 0)));
  const neg = g < 0n;
  const abs = neg ? -g : g;
  const tonnes = abs / 1000000n;
  const rem = abs % 1000000n;
  // 3 decimal places (kilogram precision)
  const milliTonnes = (rem + 500n) / 1000n;
  const carry = milliTonnes >= 1000n ? 1n : 0n;
  const finalTonnes = tonnes + carry;
  const finalMilli = (milliTonnes % 1000n).toString().padStart(3, '0');
  return `${neg ? '-' : ''}${finalTonnes.toString()}.${finalMilli}`;
}

module.exports = {
  BUILTIN_FACTORS,
  VALID_SCOPES,
  MARKET_BOUNDARIES,
  ensureFactors,
  listFactors,
  getFactorByIdOrCode,
  registerCustomFactor,
  calculateExactGrams,
  formatTonnes,
};
