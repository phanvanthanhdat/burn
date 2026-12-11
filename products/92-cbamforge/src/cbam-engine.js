'use strict';

const { toBigIntInt, divRoundHalfUp } = require('./security');

const EU_MEMBER_STATES = new Set([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR',
  'DE', 'GR', 'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL',
  'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE',
]);

// Official EU Regulation 2023/956 Art. 31 Free-Allocation Phase-Out Schedule (CBAM Factor in bps, 10000 = 100%)
const FREE_ALLOCATION_FACTOR_BPS = {
  2025: 10000n,
  2026: 9750n,
  2027: 9500n,
  2028: 9000n,
  2029: 7750n,
  2030: 5150n,
  2031: 3900n,
  2032: 2650n,
  2033: 1400n,
  2034: 0n,
};

// EU Commission Definitive Regime Default-Value Punitive Markup (bps: 11000 = +10%, 12000 = +20%, 13000 = +30%)
function getDefaultMarkupBps(year) {
  const y = Number(year);
  if (y <= 2025) return 10000n;
  if (y === 2026) return 11000n;
  if (y === 2027) return 12000n;
  return 13000n;
}

function getFreeAllocationFactorBps(year) {
  const y = Number(year);
  if (y <= 2025) return 10000n;
  if (y >= 2034) return 0n;
  return FREE_ALLOCATION_FACTOR_BPS[y] ?? 0n;
}

// Official EU 2023/956 Annex I Goods & Annex II Scope (all SEE values in gCO2e per unit; 1,000,000 gCO2e = 1.000000 tCO2e)
const CN_CATALOG = {
  '72081000': {
    cnCode: '72081000',
    sector: 'IRON_STEEL',
    name: 'Hot-rolled flat products of iron or non-alloy steel, in coils',
    unit: 'TONNE',
    complexGood: true,
    indirectIncludedInCertificates: false, // Annex II: direct only for CBAM certificate surrender
    benchmarkGco2ePerUnit: 1370000n, // 1.370 tCO2e/t EU ETS BF-BOF/HRC benchmark
    defaultDirectGco2ePerUnit: 2210000n, // 2.210 tCO2e/t default direct
    defaultIndirectGco2ePerUnit: 190000n, // 0.190 tCO2e/t default indirect
    excludedFromDeMinimis: false,
  },
  '72071114': {
    cnCode: '72071114',
    sector: 'IRON_STEEL',
    name: 'Semi-finished products of iron or non-alloy steel (slabs/billets)',
    unit: 'TONNE',
    complexGood: true,
    indirectIncludedInCertificates: false,
    benchmarkGco2ePerUnit: 1328000n,
    defaultDirectGco2ePerUnit: 2050000n,
    defaultIndirectGco2ePerUnit: 140000n,
    excludedFromDeMinimis: false,
  },
  '73041100': {
    cnCode: '73041100',
    sector: 'IRON_STEEL',
    name: 'Seamless line pipe of stainless steel',
    unit: 'TONNE',
    complexGood: true,
    indirectIncludedInCertificates: false,
    benchmarkGco2ePerUnit: 1420000n,
    defaultDirectGco2ePerUnit: 2450000n,
    defaultIndirectGco2ePerUnit: 310000n,
    excludedFromDeMinimis: false,
  },
  '76011000': {
    cnCode: '76011000',
    sector: 'ALUMINUM',
    name: 'Unwrought aluminium, not alloyed (primary ingots)',
    unit: 'TONNE',
    complexGood: false,
    indirectIncludedInCertificates: false, // Annex II: direct only
    benchmarkGco2ePerUnit: 1464000n, // 1.464 tCO2e/t EU ETS primary aluminum benchmark
    defaultDirectGco2ePerUnit: 2260000n,
    defaultIndirectGco2ePerUnit: 6850000n,
    excludedFromDeMinimis: false,
  },
  '76041010': {
    cnCode: '76041010',
    sector: 'ALUMINUM',
    name: 'Aluminium bars and rods, not alloyed',
    unit: 'TONNE',
    complexGood: true,
    indirectIncludedInCertificates: false,
    benchmarkGco2ePerUnit: 1510000n,
    defaultDirectGco2ePerUnit: 2510000n,
    defaultIndirectGco2ePerUnit: 7100000n,
    excludedFromDeMinimis: false,
  },
  '25232900': {
    cnCode: '25232900',
    sector: 'CEMENT',
    name: 'Portland cement (grey)',
    unit: 'TONNE',
    complexGood: true,
    indirectIncludedInCertificates: true, // Annex I/II: Direct + Indirect both covered!
    benchmarkGco2ePerUnit: 693000n, // 0.693 tCO2e/t grey cement benchmark
    defaultDirectGco2ePerUnit: 840000n,
    defaultIndirectGco2ePerUnit: 65000n,
    excludedFromDeMinimis: false,
  },
  '25231000': {
    cnCode: '25231000',
    sector: 'CEMENT',
    name: 'Cement clinkers',
    unit: 'TONNE',
    complexGood: false,
    indirectIncludedInCertificates: true,
    benchmarkGco2ePerUnit: 766000n,
    defaultDirectGco2ePerUnit: 910000n,
    defaultIndirectGco2ePerUnit: 55000n,
    excludedFromDeMinimis: false,
  },
  '31021010': {
    cnCode: '31021010',
    sector: 'FERTILIZERS',
    name: 'Urea, whether or not in aqueous solution (>45% N)',
    unit: 'TONNE',
    complexGood: true,
    indirectIncludedInCertificates: true, // Direct + Indirect both covered!
    benchmarkGco2ePerUnit: 1570000n,
    defaultDirectGco2ePerUnit: 2180000n,
    defaultIndirectGco2ePerUnit: 120000n,
    excludedFromDeMinimis: false,
  },
  '28141000': {
    cnCode: '28141000',
    sector: 'FERTILIZERS',
    name: 'Anhydrous ammonia',
    unit: 'TONNE',
    complexGood: false,
    indirectIncludedInCertificates: true,
    benchmarkGco2ePerUnit: 1619000n,
    defaultDirectGco2ePerUnit: 2420000n,
    defaultIndirectGco2ePerUnit: 135000n,
    excludedFromDeMinimis: false,
  },
  '28041000': {
    cnCode: '28041000',
    sector: 'HYDROGEN',
    name: 'Hydrogen (grey/blue/green)',
    unit: 'TONNE',
    complexGood: false,
    indirectIncludedInCertificates: false, // Annex II: direct only
    benchmarkGco2ePerUnit: 6840000n, // 6.840 tCO2e/t EU ETS hydrogen benchmark
    defaultDirectGco2ePerUnit: 10400000n,
    defaultIndirectGco2ePerUnit: 800000n,
    excludedFromDeMinimis: true, // Excluded from 50-tonne mass de minimis!
  },
  '27160000': {
    cnCode: '27160000',
    sector: 'ELECTRICITY',
    name: 'Electrical energy (imported cross-border)',
    unit: 'MWH',
    complexGood: false,
    indirectIncludedInCertificates: false,
    benchmarkGco2ePerUnit: 0n, // Electricity receives ZERO free allocation under EU ETS
    defaultDirectGco2ePerUnit: 450000n, // 0.450 tCO2e/MWh default grid factor
    defaultIndirectGco2ePerUnit: 0n,
    excludedFromDeMinimis: true, // Excluded from 50-tonne mass de minimis!
  },
};

const DE_MINIMIS_THRESHOLD_KG = 50000n; // 50.000 tonnes cumulative mass threshold (2025 CBAM Omnibus)
const DE_MINIMIS_WARNING_KG = 40000n;   // 80% early-warning radar threshold
const DEFAULT_ETS_PRICE_EUR_CENTS = 7500n; // €75.00 / tCO2e weekly EU ETS clearing price
const DEFAULT_PENALTY_EUR_CENTS = 10000n;  // €100.00 / tCO2e Art. 26 statutory penalty

function validateEori(rawEori) {
  if (typeof rawEori !== 'string') {
    return { valid: false, code: 'INVALID_EORI', reason: 'EORI must be a string' };
  }
  const normalized = rawEori.trim().toUpperCase();
  const match = normalized.match(/^([A-Z]{2})([A-Z0-9]{1,15})$/);
  if (!match) {
    return {
      valid: false,
      code: 'INVALID_EORI',
      reason: 'EORI must be EU ISO-2 Member State prefix followed by 1–15 alphanumeric characters',
    };
  }
  const memberState = match[1];
  if (!EU_MEMBER_STATES.has(memberState)) {
    return {
      valid: false,
      code: 'NON_EU_EORI',
      reason: `Prefix ${memberState} is not a valid EU-27 Member State EORI jurisdiction`,
    };
  }
  return { valid: true, eori: normalized, memberState };
}

function lookupCnCode(rawCnCode) {
  const cn = String(rawCnCode || '').replace(/\s+/g, '').trim();
  if (!/^\d{8}$/.test(cn)) {
    const err = new Error(`Invalid EU 8-digit CN code format: ${rawCnCode}`);
    err.status = 400;
    err.code = 'INVALID_CN_CODE_FORMAT';
    throw err;
  }
  const entry = CN_CATALOG[cn];
  if (!entry) {
    const err = new Error(`CN code ${cn} is not in EU 2023/956 Annex I CBAM scope`);
    err.status = 422;
    err.code = 'NON_CBAM_CN_CODE';
    throw err;
  }
  return entry;
}

function formatMicroTonnes(gco2e) {
  const v = BigInt(gco2e);
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const whole = abs / 1000000n;
  const frac = (abs % 1000000n).toString().padStart(6, '0');
  return `${neg ? '-' : ''}${whole}.${frac}`;
}

function formatEurCents(cents) {
  const v = BigInt(cents);
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const whole = abs / 100n;
  const frac = (abs % 100n).toString().padStart(2, '0');
  return `${neg ? '-' : ''}${whole}.${frac}`;
}

/**
 * Exact BigInt EU CBAM Embedded Emissions, Free-Allocation Phase-Out,
 * Art. 9 Carbon Price Deduction & Balanced GL Accrual Calculator.
 */
function calculateEmbeddedEmissions(input) {
  const cn = lookupCnCode(input.cnCode);
  const reportingYear = Number(input.reportingYear || 2026);
  if (!Number.isInteger(reportingYear) || reportingYear < 2023 || reportingYear > 2050) {
    const err = new Error('reportingYear must be an integer between 2023 and 2050');
    err.status = 400;
    err.code = 'INVALID_REPORTING_YEAR';
    throw err;
  }

  const methodology = String(input.methodology || 'ACTUAL_VERIFIED').toUpperCase();
  if (!['ACTUAL_VERIFIED', 'ACTUAL_UNVERIFIED', 'DEFAULT_FALLBACK'].includes(methodology)) {
    const err = new Error(`Invalid emission methodology: ${methodology}`);
    err.status = 400;
    err.code = 'INVALID_METHODOLOGY';
    throw err;
  }

  let quantityMicroUnits;
  let netMassKg = 0n;
  let quantityMwhMilli = 0n;
  if (cn.unit === 'MWH') {
    quantityMwhMilli = toBigIntInt(input.quantityMwhMilli ?? input.netMassKg ?? 0, 'quantityMwhMilli');
    if (quantityMwhMilli <= 0n) {
      const err = new Error('quantityMwhMilli must be greater than zero for electricity imports');
      err.status = 400;
      err.code = 'INVALID_QUANTITY';
      throw err;
    }
    quantityMicroUnits = quantityMwhMilli * 1000n; // 1000 mWh = 1,000,000 micro-MWh = 1 MWh
  } else {
    netMassKg = toBigIntInt(input.netMassKg ?? 0, 'netMassKg');
    if (netMassKg <= 0n) {
      const err = new Error('netMassKg must be greater than zero');
      err.status = 400;
      err.code = 'INVALID_QUANTITY';
      throw err;
    }
    quantityMicroUnits = netMassKg * 1000n; // 1000 kg = 1,000,000 micro-tonnes = 1 tonne
  }

  const etsPriceEurCentsPerTonne = toBigIntInt(
    input.etsPriceEurCentsPerTonne ?? DEFAULT_ETS_PRICE_EUR_CENTS,
    'etsPriceEurCentsPerTonne'
  );
  const cscfBps = toBigIntInt(input.cscfBps ?? 10000n, 'cscfBps');
  const penaltyEurCentsPerTonne = toBigIntInt(
    input.penaltyEurCentsPerTonne ?? DEFAULT_PENALTY_EUR_CENTS,
    'penaltyEurCentsPerTonne'
  );

  const defaultMarkupBps = methodology === 'DEFAULT_FALLBACK' ? getDefaultMarkupBps(reportingYear) : 10000n;

  let baseDirectSee = 0n;
  let baseIndirectSee = 0n;
  let precursorDirectSee = 0n;
  let precursorIndirectSee = 0n;
  const precursorBreakdown = [];

  if (methodology === 'DEFAULT_FALLBACK') {
    baseDirectSee = divRoundHalfUp(cn.defaultDirectGco2ePerUnit * defaultMarkupBps, 10000n);
    baseIndirectSee = divRoundHalfUp(cn.defaultIndirectGco2ePerUnit * defaultMarkupBps, 10000n);
  } else {
    baseDirectSee = toBigIntInt(input.directSeeGco2ePerUnit ?? 0, 'directSeeGco2ePerUnit');
    baseIndirectSee = toBigIntInt(input.indirectSeeGco2ePerUnit ?? 0, 'indirectSeeGco2ePerUnit');
    const precursors = Array.isArray(input.precursors) ? input.precursors : [];
    for (const p of precursors) {
      const consumptionBps = toBigIntInt(p.consumptionBps ?? 10000, 'precursor.consumptionBps');
      if (consumptionBps <= 0n || consumptionBps > 50000n) {
        const err = new Error('precursor.consumptionBps must be between 1 and 50000 (0.01% to 500%)');
        err.status = 400;
        err.code = 'INVALID_PRECURSOR_CONSUMPTION';
        throw err;
      }
      const pDir = toBigIntInt(p.directSeeGco2ePerUnit ?? 0, 'precursor.directSeeGco2ePerUnit');
      const pInd = toBigIntInt(p.indirectSeeGco2ePerUnit ?? 0, 'precursor.indirectSeeGco2ePerUnit');
      const attrDir = divRoundHalfUp(pDir * consumptionBps, 10000n);
      const attrInd = divRoundHalfUp(pInd * consumptionBps, 10000n);
      precursorDirectSee += attrDir;
      precursorIndirectSee += attrInd;
      precursorBreakdown.push({
        cnCode: String(p.cnCode || 'PRECURSOR'),
        name: String(p.name || 'Precursor Material'),
        consumptionBps: consumptionBps.toString(),
        attributedDirectSeeGco2ePerUnit: attrDir.toString(),
        attributedIndirectSeeGco2ePerUnit: attrInd.toString(),
      });
    }
  }

  const totalDirectSeeGco2ePerUnit = baseDirectSee + precursorDirectSee;
  const totalIndirectSeeGco2ePerUnit = baseIndirectSee + precursorIndirectSee;

  const directEmissionsGco2e = divRoundHalfUp(totalDirectSeeGco2ePerUnit * quantityMicroUnits, 1000000n);
  const indirectEmissionsGco2e = divRoundHalfUp(totalIndirectSeeGco2ePerUnit * quantityMicroUnits, 1000000n);
  const totalReportedEmissionsGco2e = directEmissionsGco2e + indirectEmissionsGco2e;

  // Annex II Scope: CEMENT & FERTILIZERS include both direct + indirect; IRON_STEEL, ALUMINUM, HYDROGEN, ELECTRICITY charge direct only
  const coveredEmissionsGco2e = cn.indirectIncludedInCertificates
    ? directEmissionsGco2e + indirectEmissionsGco2e
    : directEmissionsGco2e;

  // Art. 31 EU ETS Free-Allocation Phase-Out (Electricity always 0 free allocation)
  const freeAllocationFactorBps = cn.sector === 'ELECTRICITY' ? 0n : getFreeAllocationFactorBps(reportingYear);
  const freeAllocationDeductionGco2e =
    cn.sector === 'ELECTRICITY'
      ? 0n
      : divRoundHalfUp(
          cn.benchmarkGco2ePerUnit * freeAllocationFactorBps * cscfBps * quantityMicroUnits,
          10000n * 10000n * 1000000n
        );

  const grossChargeableEmissionsGco2e =
    coveredEmissionsGco2e > freeAllocationDeductionGco2e
      ? coveredEmissionsGco2e - freeAllocationDeductionGco2e
      : 0n;

  // Art. 9 Origin Carbon Price Effectively Paid Deduction
  const warnings = [];
  let originEurCents = 0n;
  let carbonPriceDeductionGco2e = 0n;
  let originScheme = null;

  if (input.originCarbonPricePaid && typeof input.originCarbonPricePaid === 'object') {
    const ocp = input.originCarbonPricePaid;
    const amountLocalCents = toBigIntInt(ocp.amountLocalCents ?? 0, 'originCarbonPricePaid.amountLocalCents');
    const rebateLocalCents = toBigIntInt(ocp.rebateLocalCents ?? 0, 'originCarbonPricePaid.rebateLocalCents');
    const fxMicroEurPerUnit = toBigIntInt(ocp.fxMicroEurPerUnit ?? 1000000, 'originCarbonPricePaid.fxMicroEurPerUnit');
    originScheme = ocp.schemeName ? String(ocp.schemeName) : null;

    if (amountLocalCents > 0n) {
      if (ocp.verified !== true) {
        if (input.strictOriginVerification) {
          const err = new Error('Art. 9(2) requires independent verification of carbon price effectively paid in origin country');
          err.status = 422;
          err.code = 'CARBON_PRICE_UNVERIFIED';
          throw err;
        }
        warnings.push('UNVERIFIED_CARBON_PRICE_IGNORED');
      } else {
        const netLocalCents = amountLocalCents > rebateLocalCents ? amountLocalCents - rebateLocalCents : 0n;
        originEurCents = divRoundHalfUp(netLocalCents * fxMicroEurPerUnit, 1000000n);
        const equivGco2e =
          etsPriceEurCentsPerTonne > 0n
            ? divRoundHalfUp(originEurCents * 1000000n, etsPriceEurCentsPerTonne)
            : 0n;
        carbonPriceDeductionGco2e =
          equivGco2e > grossChargeableEmissionsGco2e ? grossChargeableEmissionsGco2e : equivGco2e;
      }
    }
  }

  if (methodology === 'ACTUAL_UNVERIFIED') {
    warnings.push('ACTUAL_EMISSIONS_UNVERIFIED');
  }
  if (methodology === 'DEFAULT_FALLBACK' && defaultMarkupBps > 10000n) {
    warnings.push(`DEFAULT_VALUE_MARKUP_${Number(defaultMarkupBps - 10000n) / 100}PCT`);
  }

  const netChargeableEmissionsGco2e = grossChargeableEmissionsGco2e - carbonPriceDeductionGco2e;
  // Transitional period (<= 2025) requires 0 certificate surrender; Definitive regime (>= 2026) requires surrender
  const certificatesRequired =
    reportingYear <= 2025 ? 0n : divRoundHalfUp(netChargeableEmissionsGco2e, 1000000n);
  const estimatedLiabilityEurCents = certificatesRequired * etsPriceEurCentsPerTonne;
  const exactEconomicCostEurCents =
    reportingYear <= 2025 ? 0n : divRoundHalfUp(netChargeableEmissionsGco2e * etsPriceEurCentsPerTonne, 1000000n);
  const potentialPenaltyEurCents = certificatesRequired * penaltyEurCentsPerTonne;

  const balancedJournalEntries = [
    {
      accountCode: '5210',
      accountName: 'CBAM Carbon Cost of Goods Sold (EU 2023/956)',
      side: 'DEBIT',
      amountEurCents: estimatedLiabilityEurCents.toString(),
    },
    {
      accountCode: '2190',
      accountName: 'Accrued CBAM Certificate Surrender Liability',
      side: 'CREDIT',
      amountEurCents: estimatedLiabilityEurCents.toString(),
    },
  ];

  return {
    cnCode: cn.cnCode,
    sector: cn.sector,
    goodsName: cn.name,
    unit: cn.unit,
    reportingYear,
    methodology,
    indirectIncludedInCertificates: cn.indirectIncludedInCertificates,
    excludedFromDeMinimis: cn.excludedFromDeMinimis,
    netMassKg: netMassKg.toString(),
    quantityMwhMilli: quantityMwhMilli.toString(),
    quantityMicroUnits: quantityMicroUnits.toString(),
    defaultMarkupBps: defaultMarkupBps.toString(),
    baseDirectSeeGco2ePerUnit: baseDirectSee.toString(),
    baseIndirectSeeGco2ePerUnit: baseIndirectSee.toString(),
    precursorDirectSeeGco2ePerUnit: precursorDirectSee.toString(),
    precursorIndirectSeeGco2ePerUnit: precursorIndirectSee.toString(),
    precursorBreakdown,
    totalDirectSeeGco2ePerUnit: totalDirectSeeGco2ePerUnit.toString(),
    totalIndirectSeeGco2ePerUnit: totalIndirectSeeGco2ePerUnit.toString(),
    directEmissionsGco2e: directEmissionsGco2e.toString(),
    indirectEmissionsGco2e: indirectEmissionsGco2e.toString(),
    totalReportedEmissionsGco2e: totalReportedEmissionsGco2e.toString(),
    coveredEmissionsGco2e: coveredEmissionsGco2e.toString(),
    benchmarkGco2ePerUnit: cn.benchmarkGco2ePerUnit.toString(),
    freeAllocationFactorBps: freeAllocationFactorBps.toString(),
    cbamPhaseInBps: (10000n - freeAllocationFactorBps).toString(),
    freeAllocationDeductionGco2e: freeAllocationDeductionGco2e.toString(),
    grossChargeableEmissionsGco2e: grossChargeableEmissionsGco2e.toString(),
    originCarbonPriceScheme: originScheme,
    originCarbonPriceEurCents: originEurCents.toString(),
    carbonPriceDeductionGco2e: carbonPriceDeductionGco2e.toString(),
    netChargeableEmissionsGco2e: netChargeableEmissionsGco2e.toString(),
    netChargeableTco2e: formatMicroTonnes(netChargeableEmissionsGco2e),
    etsPriceEurCentsPerTonne: etsPriceEurCentsPerTonne.toString(),
    certificatesRequired: certificatesRequired.toString(),
    estimatedLiabilityEurCents: estimatedLiabilityEurCents.toString(),
    estimatedLiabilityEur: formatEurCents(estimatedLiabilityEurCents),
    exactEconomicCostEurCents: exactEconomicCostEurCents.toString(),
    potentialPenaltyEurCents: potentialPenaltyEurCents.toString(),
    balancedJournalEntries,
    totalDebitsEurCents: estimatedLiabilityEurCents.toString(),
    totalCreditsEurCents: estimatedLiabilityEurCents.toString(),
    warnings,
  };
}

function evaluateDeMinimis(importsList, importerId, reportingYear, prospective = null) {
  const year = Number(reportingYear);
  const matching = (importsList || []).filter(
    (imp) => imp.importerId === importerId && Number(imp.reportingYear) === year
  );
  let cumulativeMassKg = 0n;
  let hasExcludedSectorImport = false;
  for (const imp of matching) {
    if (imp.excludedFromDeMinimis) {
      hasExcludedSectorImport = true;
    } else {
      cumulativeMassKg += BigInt(imp.netMassKg || '0');
    }
  }
  if (prospective) {
    const cn = lookupCnCode(prospective.cnCode);
    if (cn.excludedFromDeMinimis) {
      hasExcludedSectorImport = true;
    } else if (prospective.netMassKg !== undefined) {
      cumulativeMassKg += toBigIntInt(prospective.netMassKg, 'prospective.netMassKg');
    }
  }
  const utilizationBps = divRoundHalfUp(cumulativeMassKg * 10000n, DE_MINIMIS_THRESHOLD_KG);
  const exceededMass = cumulativeMassKg > DE_MINIMIS_THRESHOLD_KG;
  const obligated = exceededMass || hasExcludedSectorImport;
  let status = 'EXEMPT_DE_MINIMIS';
  if (obligated) {
    status = 'OBLIGATED_DECLARANT';
  } else if (cumulativeMassKg >= DE_MINIMIS_WARNING_KG) {
    status = 'APPROACHING_THRESHOLD';
  }
  return {
    importerId,
    reportingYear: year,
    cumulativeMassKg: cumulativeMassKg.toString(),
    thresholdMassKg: DE_MINIMIS_THRESHOLD_KG.toString(),
    remainingExemptKg: cumulativeMassKg >= DE_MINIMIS_THRESHOLD_KG
      ? '0'
      : (DE_MINIMIS_THRESHOLD_KG - cumulativeMassKg).toString(),
    utilizationBps: utilizationBps.toString(),
    hasExcludedSectorImport,
    obligated,
    status,
  };
}

function evaluateCertificateAccount(
  transactions,
  importsList,
  importerId,
  reportingYear,
  holdingThresholdBps = 5000n,
  penaltyEurCentsPerTonne = DEFAULT_PENALTY_EUR_CENTS
) {
  const year = Number(reportingYear);
  const thresholdBps = BigInt(holdingThresholdBps);
  const penRate = BigInt(penaltyEurCentsPerTonne);

  const txns = (transactions || []).filter(
    (t) => t.importerId === importerId && Number(t.reportingYear) === year
  );
  let purchased = 0n;
  let surrendered = 0n;
  let repurchased = 0n;
  let totalSpentEurCents = 0n;
  let totalRepurchaseProceedsEurCents = 0n;

  for (const t of txns) {
    const qty = BigInt(t.quantityCertificates || '0');
    const amt = BigInt(t.totalEurCents || '0');
    if (t.type === 'PURCHASE') {
      purchased += qty;
      totalSpentEurCents += amt;
    } else if (t.type === 'SURRENDER' && t.status === 'CERTIFIED') {
      surrendered += qty;
    } else if (t.type === 'REPURCHASE') {
      repurchased += qty;
      totalRepurchaseProceedsEurCents += amt;
    }
  }

  const heldBalance = purchased - surrendered - repurchased;
  const matchingImports = (importsList || []).filter(
    (imp) => imp.importerId === importerId && Number(imp.reportingYear) === year
  );
  let ytdNetChargeableGco2e = 0n;
  let ytdCertificatesRequired = 0n;
  let ytdEstimatedLiabilityEurCents = 0n;

  for (const imp of matchingImports) {
    ytdNetChargeableGco2e += BigInt(imp.netChargeableEmissionsGco2e || '0');
    ytdCertificatesRequired += BigInt(imp.certificatesRequired || '0');
    ytdEstimatedLiabilityEurCents += BigInt(imp.estimatedLiabilityEurCents || '0');
  }

  // Art. 22(2): Hold at least 50% (Omnibus) or 80% (Strict) of YTD required certificates at end of each quarter
  const requiredQuarterHolding = divRoundHalfUp(ytdCertificatesRequired * thresholdBps, 10000n);
  const effectiveHoldingCoverage = heldBalance + surrendered;
  const holdingShortfall =
    effectiveHoldingCoverage >= requiredQuarterHolding
      ? 0n
      : requiredQuarterHolding - effectiveHoldingCoverage;

  // Art. 23: Repurchase limited to 1/3 (integer floor) of total purchased certificates
  const repurchaseCapCount = purchased / 3n;
  const remainingRepurchaseQuota =
    repurchased >= repurchaseCapCount ? 0n : repurchaseCapCount - repurchased;

  const annualSurrenderShortfall =
    surrendered >= ytdCertificatesRequired ? 0n : ytdCertificatesRequired - surrendered;
  const nonCompliancePenaltyEurCents = annualSurrenderShortfall * penRate;

  return {
    importerId,
    reportingYear: year,
    purchasedCertificates: purchased.toString(),
    surrenderedCertificates: surrendered.toString(),
    repurchasedCertificates: repurchased.toString(),
    heldBalanceCertificates: heldBalance.toString(),
    ytdNetChargeableEmissionsGco2e: ytdNetChargeableGco2e.toString(),
    ytdNetChargeableTco2e: formatMicroTonnes(ytdNetChargeableGco2e),
    ytdCertificatesRequired: ytdCertificatesRequired.toString(),
    ytdEstimatedLiabilityEurCents: ytdEstimatedLiabilityEurCents.toString(),
    holdingThresholdBps: thresholdBps.toString(),
    requiredQuarterHoldingCertificates: requiredQuarterHolding.toString(),
    holdingShortfallCertificates: holdingShortfall.toString(),
    quarterlyHoldingCompliant: holdingShortfall === 0n,
    repurchaseCapCertificates: repurchaseCapCount.toString(),
    remainingRepurchaseQuotaCertificates: remainingRepurchaseQuota.toString(),
    annualSurrenderShortfallCertificates: annualSurrenderShortfall.toString(),
    nonCompliancePenaltyEurCents: nonCompliancePenaltyEurCents.toString(),
    nonCompliancePenaltyEur: formatEurCents(nonCompliancePenaltyEurCents),
    totalSpentEurCents: totalSpentEurCents.toString(),
    totalRepurchaseProceedsEurCents: totalRepurchaseProceedsEurCents.toString(),
  };
}

module.exports = {
  EU_MEMBER_STATES,
  FREE_ALLOCATION_FACTOR_BPS,
  CN_CATALOG,
  DE_MINIMIS_THRESHOLD_KG,
  DE_MINIMIS_WARNING_KG,
  DEFAULT_ETS_PRICE_EUR_CENTS,
  DEFAULT_PENALTY_EUR_CENTS,
  getFreeAllocationFactorBps,
  getDefaultMarkupBps,
  validateEori,
  lookupCnCode,
  formatMicroTonnes,
  formatEurCents,
  calculateEmbeddedEmissions,
  evaluateDeMinimis,
  evaluateCertificateAccount,
};
