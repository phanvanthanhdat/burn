'use strict';

const { toBigIntInt, divRoundHalfUp } = require('./security');

const STATUTORY_REGIMES = {
  SEC_FORM_SD: {
    code: 'SEC_FORM_SD',
    name: 'US Dodd-Frank §1502 / SEC Form SD (17 CFR 240.13p-1)',
    jurisdiction: 'US',
    minerals: ['TIN', 'TANTALUM', 'TUNGSTEN', 'GOLD'],
    filingDeadlineRule: 'May 31 annually for preceding calendar year',
    requiresRcoi: true,
    requiresIpsaForConflictFree: true,
    minCoverageBps: 9000,
    retentionYears: 7,
  },
  EU_2017_821: {
    code: 'EU_2017_821',
    name: 'EU Conflict Minerals Regulation (EU) 2017/821',
    jurisdiction: 'EU',
    minerals: ['TIN', 'TANTALUM', 'TUNGSTEN', 'GOLD'],
    filingDeadlineRule: 'Annual public disclosure & Member State Competent Authority audit',
    annualImportThresholdsKg: {
      TIN: 5000,
      TANTALUM: 100,
      TUNGSTEN: 100,
      GOLD: 100,
    },
    requiresRcoi: true,
    requiresIpsaForConflictFree: true,
    minCoverageBps: 9500,
    retentionYears: 7,
  },
  US_UFLPA: {
    code: 'US_UFLPA',
    name: 'US Uyghur Forced Labor Prevention Act (P.L. 117-78)',
    jurisdiction: 'US',
    highPrioritySectors: ['POLYSILICON', 'BATTERIES', 'ALUMINUM', 'PVC', 'COTTON', 'SILICA'],
    rebuttablePresumptionRegions: ['CN-XJ'],
    zeroToleranceForcedLabor: true,
    retentionYears: 7,
  },
  RMI_EMRT: {
    code: 'RMI_EMRT',
    name: 'RMI Extended Minerals Reporting Template (EMRT 1.3)',
    jurisdiction: 'GLOBAL',
    minerals: ['COBALT', 'MICA', 'LITHIUM', 'COPPER', 'NATURAL_GRAPHITE'],
    minTemplateVersion: '1.0',
    minCoverageBps: 8500,
    retentionYears: 7,
  },
  EU_BATTERY_2023: {
    code: 'EU_BATTERY_2023',
    name: 'EU Battery Regulation (EU) 2023/1542 Art. 48 Due Diligence',
    jurisdiction: 'EU',
    minerals: ['COBALT', 'LITHIUM', 'NICKEL', 'NATURAL_GRAPHITE'],
    requiresThirdPartyVerification: true,
    minCoverageBps: 9500,
    retentionYears: 10,
  },
  OECD_5_STEP: {
    code: 'OECD_5_STEP',
    name: 'OECD Due Diligence Guidance (5-Step Framework)',
    jurisdiction: 'GLOBAL',
    steps: [
      'STEP_1_MANAGEMENT_SYSTEMS',
      'STEP_2_RISK_IDENTIFICATION',
      'STEP_3_RISK_MITIGATION_CAP',
      'STEP_4_INDEPENDENT_THIRD_PARTY_AUDIT',
      'STEP_5_ANNUAL_PUBLIC_REPORTING',
    ],
    retentionYears: 7,
  },
};

const MINERALS_CATALOG = {
  TIN: { code: 'TIN', symbol: 'Sn', group: '3TG', euThresholdKg: 5000 },
  TANTALUM: { code: 'TANTALUM', symbol: 'Ta', group: '3TG', euThresholdKg: 100 },
  TUNGSTEN: { code: 'TUNGSTEN', symbol: 'W', group: '3TG', euThresholdKg: 100 },
  GOLD: { code: 'GOLD', symbol: 'Au', group: '3TG', euThresholdKg: 100 },
  COBALT: { code: 'COBALT', symbol: 'Co', group: 'EXTENDED', euThresholdKg: null },
  MICA: { code: 'MICA', symbol: 'Mica', group: 'EXTENDED', euThresholdKg: null },
  LITHIUM: { code: 'LITHIUM', symbol: 'Li', group: 'EXTENDED', euThresholdKg: null },
  COPPER: { code: 'COPPER', symbol: 'Cu', group: 'EXTENDED', euThresholdKg: null },
  NATURAL_GRAPHITE: { code: 'NATURAL_GRAPHITE', symbol: 'Gr', group: 'EXTENDED', euThresholdKg: null },
  NICKEL: { code: 'NICKEL', symbol: 'Ni', group: 'EXTENDED', euThresholdKg: null },
  POLYSILICON: { code: 'POLYSILICON', symbol: 'Si', group: 'UFLPA_SECTOR', euThresholdKg: null },
};

// Dodd-Frank §1502 Covered Countries: DRC + 9 adjoining countries
const COVERED_COUNTRIES = new Set(['CD', 'AO', 'BI', 'CF', 'CG', 'RW', 'SS', 'TZ', 'UG', 'ZM']);

// EU 2017/821 Indicative CAHRA High-Risk Areas (subset of key jurisdictions)
const CAHRA_COUNTRIES = new Set(['CD', 'CF', 'SS', 'MM', 'CO', 'VE', 'ML', 'BF', 'AF', 'YE', 'SD', 'RU']);

// UFLPA Rebuttable-Presumption High-Risk Sub-Regions
const UFLPA_PRESUMPTION_REGIONS = new Set(['CN-XJ', 'XUAR', 'XINJIANG']);

const VALID_RMAP_STATUSES = new Set([
  'RMAP_CONFORMANT',
  'RMAP_ACTIVE',
  'NON_CONFORMANT',
  'HIGH_RISK_SANCTIONED',
  'UFLPA_ENTITY_LIST',
  'OUTREACH_REQUIRED',
]);

const VALID_UFLPA_SECTORS = new Set([
  'NONE',
  'POLYSILICON',
  'BATTERIES',
  'ALUMINUM',
  'PVC',
  'COTTON',
  'SILICA',
]);

const CID_REGEX = /^CID\d{6}$/;
const ISO2_OR_SUB_REGEX = /^[A-Z]{2}(-[A-Z0-9]{2,3})?$/;

function validateSmelterCid(cid) {
  const s = String(cid || '').trim().toUpperCase();
  if (!CID_REGEX.test(s)) {
    const err = new Error(`Invalid RMI Smelter CID format "${cid}" — expected CID000000`);
    err.status = 422;
    err.code = 'INVALID_SMELTER_CID';
    throw err;
  }
  return s;
}

function parseSemverPair(ver) {
  const m = String(ver || '').trim().match(/^(\d+)\.(\d+)/);
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]) };
}

function isCoveredCountry(countryCode) {
  const c = String(countryCode || '').trim().toUpperCase().slice(0, 2);
  return COVERED_COUNTRIES.has(c);
}

function isCahraCountry(countryCode) {
  const c = String(countryCode || '').trim().toUpperCase().slice(0, 2);
  return CAHRA_COUNTRIES.has(c);
}

function isUflpaPresumptionRegion(regionOrCountry) {
  const r = String(regionOrCountry || '').trim().toUpperCase();
  return UFLPA_PRESUMPTION_REGIONS.has(r);
}

/**
 * Exact BigInt EU Regulation 2017/821 Annex I annual import threshold check.
 * Inputs: { tinKg, tantalumKg, tungstenKg, goldKg } as non-negative integer kilograms.
 */
function evaluateEuImportThresholds(input) {
  const thresholds = STATUTORY_REGIMES.EU_2017_821.annualImportThresholdsKg;
  const weights = {
    TIN: toBigIntInt(input.tinKg ?? 0, 'tinKg'),
    TANTALUM: toBigIntInt(input.tantalumKg ?? 0, 'tantalumKg'),
    TUNGSTEN: toBigIntInt(input.tungstenKg ?? 0, 'tungstenKg'),
    GOLD: toBigIntInt(input.goldKg ?? 0, 'goldKg'),
  };

  const breakdown = {};
  const exceededMinerals = [];
  for (const [metal, thresholdNum] of Object.entries(thresholds)) {
    const importedKg = weights[metal];
    const thresholdKg = BigInt(thresholdNum);
    const exceeds = importedKg >= thresholdKg;
    const utilizationBps = thresholdKg > 0n ? divRoundHalfUp(importedKg * 10000n, thresholdKg) : 0n;
    if (exceeds) exceededMinerals.push(metal);
    breakdown[metal] = {
      importedKg: Number(importedKg),
      thresholdKg: thresholdNum,
      exceedsThreshold: exceeds,
      utilizationBps: Number(utilizationBps),
    };
  }

  return {
    regime: 'EU_2017_821',
    inScopeEuUnionImporter: exceededMinerals.length > 0,
    exceededMinerals,
    breakdown,
  };
}

/**
 * Exact BigInt integer-gram & basis-point (10,000 bps) BOM-to-Smelter mass-balance roll-up.
 * Each line:
 *   { partNumber, supplierId, mineral, componentMassGrams, mineralMassGrams,
 *     declarationCertified, recycledBps, smelterStatuses: [...], coveredCountryExposed, uflpaRisk }
 */
function calculateBomMineralRollup(input) {
  const lines = Array.isArray(input.lines) ? input.lines : [];
  if (lines.length === 0) {
    return {
      totalComponentMassGrams: '0',
      totalMineralMassGrams: '0',
      certifiedMineralMassGrams: '0',
      coverageBps: 0,
      rmapConformantBps: 0,
      recycledScrapBps: 0,
      totalSmelterLinks: 0,
      conformantSmelterLinks: 0,
      nonConformantSmelterLinks: 0,
      sanctionedSmelterLinks: 0,
      uflpaSmelterLinks: 0,
      coveredCountryExposed: false,
      uflpaRiskDetected: false,
      secDetermination: 'NOT_IN_SCOPE',
      byMineral: {},
    };
  }

  let totalComponentMass = 0n;
  let totalMineralMass = 0n;
  let certifiedMineralMass = 0n;
  let weightedRecycledNumerator = 0n;
  let totalSmelterLinks = 0n;
  let conformantLinks = 0n;
  let nonConformantLinks = 0n;
  let sanctionedLinks = 0n;
  let uflpaLinks = 0n;
  let coveredCountryExposed = false;
  let uflpaRiskDetected = false;
  const byMineral = {};

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const mineral = String(line.mineral || 'TIN').trim().toUpperCase();
    const compGrams = toBigIntInt(line.componentMassGrams ?? 0, `lines[${i}].componentMassGrams`);
    const minGrams = toBigIntInt(line.mineralMassGrams ?? 0, `lines[${i}].mineralMassGrams`);
    const recycledBps = toBigIntInt(line.recycledBps ?? 0, `lines[${i}].recycledBps`);

    if (recycledBps > 10000n) {
      const err = new Error(`lines[${i}].recycledBps cannot exceed 10000 bps (100%)`);
      err.status = 400;
      err.code = 'INVALID_RECYCLED_BPS';
      throw err;
    }
    if (compGrams > 0n && minGrams > compGrams) {
      const err = new Error(`lines[${i}].mineralMassGrams (${minGrams}) cannot exceed componentMassGrams (${compGrams})`);
      err.status = 400;
      err.code = 'MINERAL_EXCEEDS_COMPONENT_MASS';
      throw err;
    }

    totalComponentMass += compGrams;
    totalMineralMass += minGrams;
    if (line.declarationCertified) {
      certifiedMineralMass += minGrams;
    }
    weightedRecycledNumerator += minGrams * recycledBps;

    if (!byMineral[mineral]) {
      byMineral[mineral] = {
        mineral,
        mineralMassGrams: 0n,
        certifiedMassGrams: 0n,
        conformantLinks: 0n,
        totalLinks: 0n,
      };
    }
    byMineral[mineral].mineralMassGrams += minGrams;
    if (line.declarationCertified) {
      byMineral[mineral].certifiedMassGrams += minGrams;
    }

    if (line.coveredCountryExposed) coveredCountryExposed = true;
    if (line.uflpaRisk) uflpaRiskDetected = true;

    const statuses = Array.isArray(line.smelterStatuses) ? line.smelterStatuses : [];
    for (const rawSt of statuses) {
      const st = String(rawSt || '').toUpperCase();
      totalSmelterLinks += 1n;
      byMineral[mineral].totalLinks += 1n;
      if (st === 'RMAP_CONFORMANT') {
        conformantLinks += 1n;
        byMineral[mineral].conformantLinks += 1n;
      } else if (st === 'UFLPA_ENTITY_LIST') {
        uflpaLinks += 1n;
        uflpaRiskDetected = true;
      } else if (st === 'HIGH_RISK_SANCTIONED') {
        sanctionedLinks += 1n;
      } else if (st === 'NON_CONFORMANT' || st === 'OUTREACH_REQUIRED') {
        nonConformantLinks += 1n;
      }
    }
  }

  const coverageBps = totalMineralMass > 0n ? Number(divRoundHalfUp(certifiedMineralMass * 10000n, totalMineralMass)) : 0;
  const rmapConformantBps = totalSmelterLinks > 0n ? Number(divRoundHalfUp(conformantLinks * 10000n, totalSmelterLinks)) : 0;
  const recycledScrapBps = totalMineralMass > 0n ? Number(divRoundHalfUp(weightedRecycledNumerator, totalMineralMass)) : 0;

  let secDetermination = 'DRC_CONFLICT_UNDETERMINABLE';
  if (totalMineralMass === 0n) {
    secDetermination = 'NOT_IN_SCOPE';
  } else if (uflpaRiskDetected || uflpaLinks > 0n) {
    secDetermination = 'UFLPA_DETENTION_RISK';
  } else if (sanctionedLinks > 0n) {
    secDetermination = 'NOT_FOUND_DRC_CONFLICT_FREE';
  } else if (coverageBps === 10000 && nonConformantLinks === 0n && totalSmelterLinks > 0n && rmapConformantBps === 10000) {
    secDetermination = 'DRC_CONFLICT_FREE';
  } else if (coverageBps >= 9000 && nonConformantLinks === 0n && !coveredCountryExposed && rmapConformantBps === 10000) {
    secDetermination = 'DRC_CONFLICT_FREE';
  }

  const formattedByMineral = {};
  for (const [m, d] of Object.entries(byMineral)) {
    formattedByMineral[m] = {
      mineral: m,
      mineralMassGrams: d.mineralMassGrams.toString(),
      certifiedMassGrams: d.certifiedMassGrams.toString(),
      coverageBps: d.mineralMassGrams > 0n ? Number(divRoundHalfUp(d.certifiedMassGrams * 10000n, d.mineralMassGrams)) : 0,
      rmapConformantBps: d.totalLinks > 0n ? Number(divRoundHalfUp(d.conformantLinks * 10000n, d.totalLinks)) : 0,
    };
  }

  return {
    totalComponentMassGrams: totalComponentMass.toString(),
    totalMineralMassGrams: totalMineralMass.toString(),
    certifiedMineralMassGrams: certifiedMineralMass.toString(),
    coverageBps,
    rmapConformantBps,
    recycledScrapBps,
    totalSmelterLinks: Number(totalSmelterLinks),
    conformantSmelterLinks: Number(conformantLinks),
    nonConformantSmelterLinks: Number(nonConformantLinks),
    sanctionedSmelterLinks: Number(sanctionedLinks),
    uflpaSmelterLinks: Number(uflpaLinks),
    coveredCountryExposed,
    uflpaRiskDetected,
    secDetermination,
    byMineral: formattedByMineral,
  };
}

/**
 * Zero-Eval Static CMRT 6.4 / EMRT 1.3 Declaration Compliance Linter.
 */
function lintDeclaration(declaration, smelterRegistry = [], activeCaps = []) {
  const issues = [];
  const templateType = String(declaration.templateType || 'CMRT').toUpperCase();
  const templateVersion = String(declaration.templateVersion || '').trim();
  const ver = parseSemverPair(templateVersion);

  if (templateType !== 'CMRT' && templateType !== 'EMRT') {
    issues.push({
      severity: 'ERROR',
      code: 'INVALID_TEMPLATE_TYPE',
      message: `Template type must be CMRT or EMRT (got ${templateType})`,
    });
  }
  if (!ver) {
    issues.push({
      severity: 'ERROR',
      code: 'INVALID_TEMPLATE_VERSION',
      message: 'Template version must be semantic major.minor (e.g., 6.4 or 1.3)',
    });
  } else if (templateType === 'CMRT' && ver.major < 6) {
    issues.push({
      severity: 'ERROR',
      code: 'OUTDATED_CMRT_VERSION',
      message: `CMRT version ${templateVersion} is obsolete — RMI CMRT >= 6.0 is required`,
    });
  } else if (templateType === 'EMRT' && ver.major < 1) {
    issues.push({
      severity: 'ERROR',
      code: 'OUTDATED_EMRT_VERSION',
      message: `EMRT version ${templateVersion} is obsolete — RMI EMRT >= 1.0 is required`,
    });
  }

  if (!declaration.signatoryName || !String(declaration.signatoryName).trim()) {
    issues.push({
      severity: 'ERROR',
      code: 'MISSING_DECLARATION_SIGNATORY',
      message: 'Authorized corporate compliance signatory is required on CMRT/EMRT declarations',
    });
  }

  const recycledBps = Number(declaration.recycledBps ?? 0);
  if (!Number.isInteger(recycledBps) || recycledBps < 0 || recycledBps > 10000) {
    issues.push({
      severity: 'ERROR',
      code: 'INVALID_RECYCLED_BPS',
      message: 'recycledBps must be an integer between 0 and 10000',
    });
  }

  if (recycledBps === 10000 && declaration.drcCoveredCountrySourcing === true && !declaration.recycledChainOfCustodyRef) {
    issues.push({
      severity: 'ERROR',
      code: 'RECYCLED_DRC_CONTRADICTION',
      message: '100% recycled/scrap claim contradicts DRC/Covered-Country mined sourcing without verified chain-of-custody ref',
    });
  }

  const originCountries = Array.isArray(declaration.originCountries) ? declaration.originCountries : [];
  for (const oc of originCountries) {
    const code = String(oc || '').trim().toUpperCase();
    if (!ISO2_OR_SUB_REGEX.test(code)) {
      issues.push({
        severity: 'ERROR',
        code: 'INVALID_ORIGIN_COUNTRY_CODE',
        message: `Malformed ISO country/region code: ${oc}`,
      });
    }
    if (isUflpaPresumptionRegion(code)) {
      issues.push({
        severity: 'CRITICAL',
        code: 'UFLPA_FORCED_LABOR_HIT',
        message: `Origin region ${code} triggers US UFLPA rebuttable presumption of forced labor (CBP WRO detention risk)`,
      });
    }
  }

  const regByCid = new Map((smelterRegistry || []).map((s) => [String(s.cid).toUpperCase(), s]));
  const smelterCids = Array.isArray(declaration.smelterCids) ? declaration.smelterCids : [];
  if (declaration.containsInScopeMinerals !== false && smelterCids.length === 0) {
    issues.push({
      severity: 'ERROR',
      code: 'MISSING_SMELTER_LIST',
      message: 'In-scope CMRT/EMRT declaration must disclose at least one RMI smelter CID',
    });
  }

  for (const rawCid of smelterCids) {
    const cid = String(rawCid || '').trim().toUpperCase();
    if (!CID_REGEX.test(cid)) {
      issues.push({
        severity: 'ERROR',
        code: 'INVALID_SMELTER_CID',
        message: `Invalid RMI Smelter CID format: ${rawCid}`,
      });
      continue;
    }
    const sm = regByCid.get(cid);
    if (!sm) {
      issues.push({
        severity: 'WARN',
        code: 'UNREGISTERED_SMELTER_CID',
        message: `Smelter ${cid} is not yet in the verified RMI Smelter Registry (requires RCOI outreach)`,
      });
      continue;
    }
    if (sm.rmapStatus === 'UFLPA_ENTITY_LIST' || isUflpaPresumptionRegion(sm.countryCode)) {
      issues.push({
        severity: 'CRITICAL',
        code: 'UFLPA_FORCED_LABOR_HIT',
        message: `Smelter ${cid} (${sm.name}) is flagged on the UFLPA Entity List / Xinjiang presumption zone`,
      });
    } else if (sm.rmapStatus === 'HIGH_RISK_SANCTIONED') {
      issues.push({
        severity: 'CRITICAL',
        code: 'SANCTIONED_SMELTER_HIT',
        message: `Smelter ${cid} (${sm.name}) is OFAC/EU high-risk sanctioned`,
      });
    } else if (sm.rmapStatus === 'NON_CONFORMANT') {
      const hasCap = (activeCaps || []).some(
        (c) =>
          c.smelterCid === cid &&
          (!declaration.supplierId || c.supplierId === declaration.supplierId) &&
          (c.status === 'OPEN' || c.status === 'IN_PROGRESS')
      );
      if (!hasCap) {
        issues.push({
          severity: 'WARN',
          code: 'UNMITIGATED_NON_CONFORMANT_SMELTER',
          message: `Smelter ${cid} (${sm.name}) is NON_CONFORMANT without an active 90-day transition CAP`,
        });
      }
    }
  }

  const criticalCount = issues.filter((i) => i.severity === 'CRITICAL').length;
  const errorCount = issues.filter((i) => i.severity === 'ERROR').length;
  const warnCount = issues.filter((i) => i.severity === 'WARN').length;

  return {
    passed: criticalCount === 0 && errorCount === 0,
    criticalCount,
    errorCount,
    warnCount,
    issues,
  };
}

module.exports = {
  STATUTORY_REGIMES,
  MINERALS_CATALOG,
  COVERED_COUNTRIES,
  CAHRA_COUNTRIES,
  UFLPA_PRESUMPTION_REGIONS,
  VALID_RMAP_STATUSES,
  VALID_UFLPA_SECTORS,
  validateSmelterCid,
  isCoveredCountry,
  isCahraCountry,
  isUflpaPresumptionRegion,
  evaluateEuImportThresholds,
  calculateBomMineralRollup,
  lintDeclaration,
};
