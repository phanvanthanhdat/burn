'use strict';

// Exact BigInt EU Regulation (EU) 2023/956 & UK CBAM Domain Math Engine
// Mass units: integer kilograms (massKg)
// Emissions intensity (SEE): integer grams CO2e per kg (gCo2ePerKg; 1000 g/kg = 1.000 tCO2e/tonne)
// Total emissions: integer grams CO2e (1,000,000 gCO2e = 1 tCO2e = 1 CBAM Certificate)
// Currency: integer EUR cents per tCO2e (or GBP pence normalized to EUR cents)

const CBAM_REGIMES = {
  EU_CBAM: {
    code: 'EU_CBAM',
    name: 'EU CBAM (Regulation (EU) 2023/956 — Definitive Period 2026+)',
    currency: 'EUR',
    deMinimisAnnualKg: 50000, // 50 tonnes Omnibus 2025 annual threshold across mass sectors
    quarterlyHoldingRatioBps: 8000, // 80.00% Art. 22(2) quarterly certificate holding rule
    repurchaseCapNumerator: 1,
    repurchaseCapDenominator: 3, // Art. 23: max 1/3 of prior-year purchased certificates
    basePenaltyEurCentsPerCert: 10000, // EUR 100.00/tCO2e Art. 26 base penalty
    indirectExcludedSectors: ['IRON_STEEL', 'ALUMINIUM', 'HYDROGEN'], // Annex II EU CBAM
    freeAllocationCurveBps: {
      2026: 9750, // 97.50% free alloc -> 2.50% payable
      2027: 9500, // 95.00% free alloc -> 5.00% payable
      2028: 9000, // 90.00% free alloc -> 10.00% payable
      2029: 7750, // 77.50% free alloc -> 22.50% payable
      2030: 5150, // 51.50% free alloc -> 48.50% payable
      2031: 3900, // 39.00% free alloc -> 61.00% payable
      2032: 2650, // 26.50% free alloc -> 73.50% payable
      2033: 1400, // 14.00% free alloc -> 86.00% payable
      2034: 0,    // 0.00% free alloc -> 100.00% payable
    },
    defaultMarkupBpsByYear: {
      2026: 1000, // +10% markup on EU default values in 2026
      2027: 2000, // +20% markup in 2027
      2028: 3000, // +30% markup in 2028+
    },
  },
  UK_CBAM: {
    code: 'UK_CBAM',
    name: 'UK CBAM (HM Treasury — Effective 1 Jan 2027)',
    currency: 'EUR', // Normalized EUR cents for unified multi-regime consolidation
    deMinimisAnnualKg: 50000,
    quarterlyHoldingRatioBps: 8000,
    repurchaseCapNumerator: 1,
    repurchaseCapDenominator: 3,
    basePenaltyEurCentsPerCert: 11500,
    indirectExcludedSectors: [], // UK CBAM includes indirect emissions across all covered sectors
    freeAllocationCurveBps: {
      2026: 10000,
      2027: 9000,
      2028: 8000,
      2029: 6500,
      2030: 5000,
      2031: 3500,
      2032: 2000,
      2033: 1000,
      2034: 0,
    },
    defaultMarkupBpsByYear: {
      2026: 1000,
      2027: 1500,
      2028: 2500,
    },
  },
};

const COVERED_CN_CATALOG = {
  '72081000': {
    cnCode: '72081000',
    sector: 'IRON_STEEL',
    description: 'Flat-rolled products of iron or non-alloy steel, hot-rolled coils',
    euEtsBenchmarkGPerKg: 1328, // 1.328 tCO2e/t hot metal benchmark proxy
    defaultDirectSeeGPerKg: 2150, // 2.150 tCO2e/t
    defaultIndirectSeeGPerKg: 280,
    deMinimisEligible: true,
  },
  '73181595': {
    cnCode: '73181595',
    sector: 'IRON_STEEL',
    description: 'Threaded steel screws, bolts & industrial fasteners',
    euEtsBenchmarkGPerKg: 1370,
    defaultDirectSeeGPerKg: 2320,
    defaultIndirectSeeGPerKg: 310,
    deMinimisEligible: true,
  },
  '72071114': {
    cnCode: '72071114',
    sector: 'IRON_STEEL',
    description: 'Semi-finished products of iron or non-alloy steel (billets)',
    euEtsBenchmarkGPerKg: 1280,
    defaultDirectSeeGPerKg: 1980,
    defaultIndirectSeeGPerKg: 250,
    deMinimisEligible: true,
  },
  '76011000': {
    cnCode: '76011000',
    sector: 'ALUMINIUM',
    description: 'Unwrought aluminium, not alloyed',
    euEtsBenchmarkGPerKg: 1464,
    defaultDirectSeeGPerKg: 2210,
    defaultIndirectSeeGPerKg: 4900,
    deMinimisEligible: true,
  },
  '76042100': {
    cnCode: '76042100',
    sector: 'ALUMINIUM',
    description: 'Aluminium alloy hollow profiles & extrusions',
    euEtsBenchmarkGPerKg: 1510,
    defaultDirectSeeGPerKg: 2450,
    defaultIndirectSeeGPerKg: 5100,
    deMinimisEligible: true,
  },
  '25231000': {
    cnCode: '25231000',
    sector: 'CEMENT',
    description: 'Grey cement clinker',
    euEtsBenchmarkGPerKg: 693,
    defaultDirectSeeGPerKg: 890,
    defaultIndirectSeeGPerKg: 110,
    deMinimisEligible: true,
  },
  '25232900': {
    cnCode: '25232900',
    sector: 'CEMENT',
    description: 'Portland cement (other than white)',
    euEtsBenchmarkGPerKg: 620,
    defaultDirectSeeGPerKg: 810,
    defaultIndirectSeeGPerKg: 120,
    deMinimisEligible: true,
  },
  '31021010': {
    cnCode: '31021010',
    sector: 'FERTILIZERS',
    description: 'Urea (>45% nitrogen by weight)',
    euEtsBenchmarkGPerKg: 1570,
    defaultDirectSeeGPerKg: 2050,
    defaultIndirectSeeGPerKg: 240,
    deMinimisEligible: true,
  },
  '28141000': {
    cnCode: '28141000',
    sector: 'FERTILIZERS',
    description: 'Anhydrous ammonia',
    euEtsBenchmarkGPerKg: 1570,
    defaultDirectSeeGPerKg: 2480,
    defaultIndirectSeeGPerKg: 190,
    deMinimisEligible: true,
  },
  '28041000': {
    cnCode: '28041000',
    sector: 'HYDROGEN',
    description: 'Hydrogen (excluded from 50t de minimis)',
    euEtsBenchmarkGPerKg: 6840,
    defaultDirectSeeGPerKg: 10400,
    defaultIndirectSeeGPerKg: 900,
    deMinimisEligible: false,
  },
  '27160000': {
    cnCode: '27160000',
    sector: 'ELECTRICITY',
    description: 'Electrical energy (excluded from 50t de minimis)',
    euEtsBenchmarkGPerKg: 0,
    defaultDirectSeeGPerKg: 450,
    defaultIndirectSeeGPerKg: 0,
    deMinimisEligible: false,
  },
};

const ORIGIN_CARBON_PRICING = {
  CH: { country: 'CH', name: 'Switzerland (EU-Linked ETS — Annex III Exempt)', cbamExempt: true, defaultPriceEurCents: 0 },
  NO: { country: 'NO', name: 'Norway (EEA EFTA — Annex III Exempt)', cbamExempt: true, defaultPriceEurCents: 0 },
  IS: { country: 'IS', name: 'Iceland (EEA EFTA — Annex III Exempt)', cbamExempt: true, defaultPriceEurCents: 0 },
  LI: { country: 'LI', name: 'Liechtenstein (EEA EFTA — Annex III Exempt)', cbamExempt: true, defaultPriceEurCents: 0 },
  GB: { country: 'GB', name: 'United Kingdom (UK ETS)', cbamExempt: false, defaultPriceEurCents: 4600 },
  CN: { country: 'CN', name: 'China (National ETS)', cbamExempt: false, defaultPriceEurCents: 1200 },
  KR: { country: 'KR', name: 'South Korea (K-ETS)', cbamExempt: false, defaultPriceEurCents: 950 },
  CA: { country: 'CA', name: 'Canada (Federal OBPS)', cbamExempt: false, defaultPriceEurCents: 5400 },
  VN: { country: 'VN', name: 'Vietnam (Pilot ETS Pending — No Effective Carbon Price Yet)', cbamExempt: false, defaultPriceEurCents: 0 },
  IN: { country: 'IN', name: 'India (CCTS Pending — No Effective Carbon Price Yet)', cbamExempt: false, defaultPriceEurCents: 0 },
  TR: { country: 'TR', name: 'Turkey (TR-ETS Pilot — No Effective Carbon Price Yet)', cbamExempt: false, defaultPriceEurCents: 0 },
  US: { country: 'US', name: 'United States (Federal — No Uniform Carbon Price)', cbamExempt: false, defaultPriceEurCents: 0 },
};

function parseStrictNonNegativeInt(val, fieldName) {
  if (typeof val === 'bigint') {
    if (val < 0n) {
      const err = new Error(`${fieldName} must be a non-negative integer`);
      err.code = 'INVALID_NUMERIC_INPUT';
      err.statusCode = 400;
      throw err;
    }
    return val;
  }
  if (typeof val !== 'number' || !Number.isInteger(val) || val < 0) {
    const err = new Error(`${fieldName} must be a non-negative integer`);
    err.code = 'INVALID_NUMERIC_INPUT';
    err.statusCode = 400;
    throw err;
  }
  return BigInt(val);
}

function parseStrictPositiveInt(val, fieldName) {
  const bi = parseStrictNonNegativeInt(val, fieldName);
  if (bi <= 0n) {
    const err = new Error(`${fieldName} must be a positive integer`);
    err.code = 'INVALID_NUMERIC_INPUT';
    err.statusCode = 400;
    throw err;
  }
  return bi;
}

function validateCnCode(cnCode) {
  const code = String(cnCode || '').trim();
  if (!/^\d{8}$/.test(code)) {
    const err = new Error(`Invalid CN code "${code}". Must be an exact 8-digit Combined Nomenclature code.`);
    err.code = 'INVALID_CN_CODE';
    err.statusCode = 422;
    throw err;
  }
  const entry = COVERED_CN_CATALOG[code];
  if (!entry) {
    const err = new Error(`CN code "${code}" is not in the covered Annex I CBAM catalog`);
    err.code = 'UNSUPPORTED_CN_CODE';
    err.statusCode = 422;
    throw err;
  }
  return entry;
}

function getFreeAllocationFactorBps(regimeCode, reportingYear) {
  const regime = CBAM_REGIMES[regimeCode] || CBAM_REGIMES.EU_CBAM;
  const year = Number(reportingYear);
  if (!Number.isInteger(year) || year < 2026 || year > 2050) {
    const err = new Error(`Invalid CBAM reporting year "${reportingYear}". Definitive period starts 2026.`);
    err.code = 'INVALID_REPORTING_YEAR';
    err.statusCode = 400;
    throw err;
  }
  if (year >= 2034) return 0n;
  const val = regime.freeAllocationCurveBps[year];
  return BigInt(val !== undefined ? val : 0);
}

function getDefaultMarkupBps(regimeCode, reportingYear) {
  const regime = CBAM_REGIMES[regimeCode] || CBAM_REGIMES.EU_CBAM;
  const year = Number(reportingYear);
  if (year <= 2026) return BigInt(regime.defaultMarkupBpsByYear[2026]);
  if (year === 2027) return BigInt(regime.defaultMarkupBpsByYear[2027]);
  return BigInt(regime.defaultMarkupBpsByYear[2028]);
}

function ceilDiv(num, den) {
  if (num <= 0n) return 0n;
  return (num + den - 1n) / den;
}

function calculateCarbonPriceDeduction(input) {
  const chargeableEmissionsGrams = parseStrictNonNegativeInt(input.chargeableEmissionsGrams ?? 0, 'chargeableEmissionsGrams');
  const foreignCarbonPriceEurCentsPerTonne = parseStrictNonNegativeInt(
    input.foreignCarbonPriceEurCentsPerTonne ?? 0,
    'foreignCarbonPriceEurCentsPerTonne'
  );
  const exportRebateEurCentsPerTonne = parseStrictNonNegativeInt(
    input.exportRebateEurCentsPerTonne ?? 0,
    'exportRebateEurCentsPerTonne'
  );
  const euEtsPriceEurCentsPerTonne = parseStrictPositiveInt(
    input.euEtsPriceEurCentsPerTonne ?? 7500,
    'euEtsPriceEurCentsPerTonne'
  );
  const proofOfPaymentVerified = Boolean(input.proofOfPaymentVerified);

  const netEffectiveForeignPriceEurCents =
    foreignCarbonPriceEurCentsPerTonne > exportRebateEurCentsPerTonne
      ? foreignCarbonPriceEurCentsPerTonne - exportRebateEurCentsPerTonne
      : 0n;

  const grossCertificatesMicro = chargeableEmissionsGrams; // 1,000,000 micro-certs = 1 whole cert (1 tCO2e)
  if (!proofOfPaymentVerified || netEffectiveForeignPriceEurCents === 0n || grossCertificatesMicro === 0n) {
    const grossWhole = ceilDiv(grossCertificatesMicro, 1000000n);
    return {
      proofOfPaymentVerified,
      foreignCarbonPriceEurCentsPerTonne: Number(foreignCarbonPriceEurCentsPerTonne),
      exportRebateEurCentsPerTonne: Number(exportRebateEurCentsPerTonne),
      netEffectiveForeignPriceEurCents: Number(netEffectiveForeignPriceEurCents),
      euEtsPriceEurCentsPerTonne: Number(euEtsPriceEurCentsPerTonne),
      deductibleMicroCertificates: 0,
      netChargeableMicroCertificates: Number(grossCertificatesMicro),
      grossWholeCertificates: Number(grossWhole),
      netWholeCertificatesRequired: Number(grossWhole),
      estimatedLiabilityEurCents: Number((grossWhole * euEtsPriceEurCentsPerTonne)),
      warning: !proofOfPaymentVerified && netEffectiveForeignPriceEurCents > 0n
        ? 'ART9_UNVERIFIED_PAYMENT_PROOF_DISALLOWED'
        : null,
    };
  }

  // Exact BigInt Art. 9 credit: microCertsDeducted = floor(chargeableGrams * netForeignPrice / euEtsPrice)
  let deductibleMicro = (grossCertificatesMicro * netEffectiveForeignPriceEurCents) / euEtsPriceEurCentsPerTonne;
  if (deductibleMicro > grossCertificatesMicro) {
    deductibleMicro = grossCertificatesMicro;
  }
  const netMicro = grossCertificatesMicro - deductibleMicro;
  const grossWhole = ceilDiv(grossCertificatesMicro, 1000000n);
  const netWhole = ceilDiv(netMicro, 1000000n);

  return {
    proofOfPaymentVerified: true,
    foreignCarbonPriceEurCentsPerTonne: Number(foreignCarbonPriceEurCentsPerTonne),
    exportRebateEurCentsPerTonne: Number(exportRebateEurCentsPerTonne),
    netEffectiveForeignPriceEurCents: Number(netEffectiveForeignPriceEurCents),
    euEtsPriceEurCentsPerTonne: Number(euEtsPriceEurCentsPerTonne),
    deductibleMicroCertificates: Number(deductibleMicro),
    netChargeableMicroCertificates: Number(netMicro),
    grossWholeCertificates: Number(grossWhole),
    netWholeCertificatesRequired: Number(netWhole),
    estimatedLiabilityEurCents: Number(netWhole * euEtsPriceEurCentsPerTonne),
    warning: null,
  };
}

function calculateEmbeddedEmissions(input) {
  const regimeCode = String(input.regime || 'EU_CBAM').toUpperCase();
  const regime = CBAM_REGIMES[regimeCode];
  if (!regime) {
    const err = new Error(`Unsupported CBAM regime "${regimeCode}"`);
    err.code = 'INVALID_REGIME';
    err.statusCode = 400;
    throw err;
  }
  const cn = validateCnCode(input.cnCode);
  const reportingYear = Number(input.reportingYear || 2026);
  const freeAllocFactorBps = getFreeAllocationFactorBps(regimeCode, reportingYear);
  const massKg = parseStrictPositiveInt(input.massKg, 'massKg');
  const originCountry = String(input.originCountry || 'VN').toUpperCase();
  const originMeta = ORIGIN_CARBON_PRICING[originCountry] || { country: originCountry, cbamExempt: false };
  const reportingMethod = String(input.reportingMethod || 'ACTUAL_VERIFIED').toUpperCase();
  if (!['ACTUAL_VERIFIED', 'ACTUAL_UNVERIFIED', 'DEFAULT_VALUE'].includes(reportingMethod)) {
    const err = new Error(`Invalid reportingMethod "${reportingMethod}"`);
    err.code = 'INVALID_REPORTING_METHOD';
    err.statusCode = 400;
    throw err;
  }
  const euEtsPriceEurCentsPerTonne = parseStrictPositiveInt(
    input.euEtsPriceEurCentsPerTonne ?? 7500,
    'euEtsPriceEurCentsPerTonne'
  );

  // Annex III linked ETS countries (CH, NO, IS, LI) are fully exempt under EU CBAM
  if (regimeCode === 'EU_CBAM' && originMeta.cbamExempt) {
    return {
      regime: regimeCode,
      cnCode: cn.cnCode,
      sector: cn.sector,
      reportingYear,
      originCountry,
      cbamExempt: true,
      exemptionReason: 'ANNEX_III_LINKED_ETS_EXEMPT',
      reportingMethod,
      massKg: Number(massKg),
      directSeeGPerKg: 0,
      indirectSeeGPerKg: 0,
      indirectIncluded: false,
      precursorSeeGPerKg: 0,
      defaultMarkupAppliedBps: 0,
      grossSeeGPerKg: 0,
      euEtsBenchmarkGPerKg: cn.euEtsBenchmarkGPerKg,
      freeAllocFactorBps: Number(freeAllocFactorBps),
      freeAllocDeductionGPerKg: 0,
      chargeableSeeGPerKg: 0,
      grossEmissionsGrams: 0,
      chargeableEmissionsGrams: 0,
      carbonDeduction: {
        proofOfPaymentVerified: false,
        deductibleMicroCertificates: 0,
        netChargeableMicroCertificates: 0,
        grossWholeCertificates: 0,
        netWholeCertificatesRequired: 0,
        estimatedLiabilityEurCents: 0,
        warning: null,
      },
      netCertificatesRequired: 0,
      estimatedLiabilityEurCents: 0,
    };
  }

  const indirectIncluded = !regime.indirectExcludedSectors.includes(cn.sector);
  let directSeeGPerKg;
  let indirectSeeGPerKg = 0n;
  let precursorSeeGPerKg = 0n;
  let defaultMarkupAppliedBps = 0n;

  if (reportingMethod === 'DEFAULT_VALUE') {
    defaultMarkupAppliedBps = getDefaultMarkupBps(regimeCode, reportingYear);
    const baseDirect = BigInt(cn.defaultDirectSeeGPerKg);
    const baseIndirect = indirectIncluded ? BigInt(cn.defaultIndirectSeeGPerKg) : 0n;
    directSeeGPerKg = (baseDirect * (10000n + defaultMarkupAppliedBps)) / 10000n;
    indirectSeeGPerKg = (baseIndirect * (10000n + defaultMarkupAppliedBps)) / 10000n;
  } else {
    directSeeGPerKg = parseStrictNonNegativeInt(input.directSeeGPerKg ?? 0, 'directSeeGPerKg');
    const rawIndirect = parseStrictNonNegativeInt(input.indirectSeeGPerKg ?? 0, 'indirectSeeGPerKg');
    indirectSeeGPerKg = indirectIncluded ? rawIndirect : 0n;

    const precursors = Array.isArray(input.precursors) ? input.precursors : [];
    let totalPrecursorGrams = 0n;
    for (let i = 0; i < precursors.length; i += 1) {
      const p = precursors[i];
      const pMassKg = parseStrictNonNegativeInt(p.massKg ?? 0, `precursors[${i}].massKg`);
      const pSee = parseStrictNonNegativeInt(p.seeGPerKg ?? 0, `precursors[${i}].seeGPerKg`);
      totalPrecursorGrams += pMassKg * pSee;
    }
    precursorSeeGPerKg = totalPrecursorGrams / massKg;
  }

  const grossSeeGPerKg = directSeeGPerKg + indirectSeeGPerKg + precursorSeeGPerKg;
  const benchmark = BigInt(cn.euEtsBenchmarkGPerKg);
  const freeAllocDeductionGPerKg = (benchmark * freeAllocFactorBps) / 10000n;
  const chargeableSeeGPerKg = grossSeeGPerKg > freeAllocDeductionGPerKg ? grossSeeGPerKg - freeAllocDeductionGPerKg : 0n;

  const grossEmissionsGrams = massKg * grossSeeGPerKg;
  const chargeableEmissionsGrams = massKg * chargeableSeeGPerKg;

  const carbonDeduction = calculateCarbonPriceDeduction({
    chargeableEmissionsGrams,
    foreignCarbonPriceEurCentsPerTonne: input.foreignCarbonPriceEurCentsPerTonne ?? 0,
    exportRebateEurCentsPerTonne: input.exportRebateEurCentsPerTonne ?? 0,
    euEtsPriceEurCentsPerTonne,
    proofOfPaymentVerified: Boolean(input.proofOfPaymentVerified),
  });

  return {
    regime: regimeCode,
    cnCode: cn.cnCode,
    sector: cn.sector,
    reportingYear,
    originCountry,
    cbamExempt: false,
    exemptionReason: null,
    reportingMethod,
    massKg: Number(massKg),
    directSeeGPerKg: Number(directSeeGPerKg),
    indirectSeeGPerKg: Number(indirectSeeGPerKg),
    indirectIncluded,
    precursorSeeGPerKg: Number(precursorSeeGPerKg),
    defaultMarkupAppliedBps: Number(defaultMarkupAppliedBps),
    grossSeeGPerKg: Number(grossSeeGPerKg),
    euEtsBenchmarkGPerKg: cn.euEtsBenchmarkGPerKg,
    freeAllocFactorBps: Number(freeAllocFactorBps),
    freeAllocDeductionGPerKg: Number(freeAllocDeductionGPerKg),
    chargeableSeeGPerKg: Number(chargeableSeeGPerKg),
    grossEmissionsGrams: Number(grossEmissionsGrams),
    chargeableEmissionsGrams: Number(chargeableEmissionsGrams),
    carbonDeduction,
    netCertificatesRequired: carbonDeduction.netWholeCertificatesRequired,
    estimatedLiabilityEurCents: carbonDeduction.estimatedLiabilityEurCents,
  };
}

function evaluateDeMinimis(shipments, regimeCode = 'EU_CBAM') {
  const regime = CBAM_REGIMES[regimeCode] || CBAM_REGIMES.EU_CBAM;
  let cumulativeMassSectorKg = 0n;
  let hasExcludedSector = false;
  for (const s of shipments || []) {
    if (s.cbamExempt) continue;
    const cn = COVERED_CN_CATALOG[s.cnCode];
    if (cn && !cn.deMinimisEligible) {
      hasExcludedSector = true;
    } else {
      cumulativeMassSectorKg += BigInt(s.massKg || 0);
    }
  }
  const thresholdKg = BigInt(regime.deMinimisAnnualKg);
  const exempt = !hasExcludedSector && cumulativeMassSectorKg <= thresholdKg;
  return {
    regime: regimeCode,
    thresholdKg: Number(thresholdKg),
    cumulativeMassSectorKg: Number(cumulativeMassSectorKg),
    hasNonDeMinimisSector: hasExcludedSector,
    status: exempt ? 'EXEMPT_DE_MINIMIS' : 'TAXABLE_FROM_KG_1',
    exempt,
    remainingAllowanceKg: exempt ? Number(thresholdKg - cumulativeMassSectorKg) : 0,
  };
}

function evaluateCertificateHolding(input) {
  const regimeCode = String(input.regime || 'EU_CBAM').toUpperCase();
  const regime = CBAM_REGIMES[regimeCode] || CBAM_REGIMES.EU_CBAM;
  const ytdRequiredCertificates = parseStrictNonNegativeInt(input.ytdRequiredCertificates ?? 0, 'ytdRequiredCertificates');
  const certificatesHeld = parseStrictNonNegativeInt(input.certificatesHeld ?? 0, 'certificatesHeld');
  const certificatesPurchasedInYear = parseStrictNonNegativeInt(
    input.certificatesPurchasedInYear ?? certificatesHeld,
    'certificatesPurchasedInYear'
  );
  const euEtsPriceEurCentsPerTonne = parseStrictPositiveInt(
    input.euEtsPriceEurCentsPerTonne ?? 7500,
    'euEtsPriceEurCentsPerTonne'
  );
  const priorNonComplianceCount = parseStrictNonNegativeInt(input.priorNonComplianceCount ?? 0, 'priorNonComplianceCount');

  // Art. 22(2): Must hold >= 80% of YTD chargeable embedded emissions at end of each quarter
  const required80PctCertificates = ceilDiv(ytdRequiredCertificates * BigInt(regime.quarterlyHoldingRatioBps), 10000n);
  const quarterlyShortfallCertificates =
    required80PctCertificates > certificatesHeld ? required80PctCertificates - certificatesHeld : 0n;
  const annualSurrenderShortfallCertificates =
    ytdRequiredCertificates > certificatesHeld ? ytdRequiredCertificates - certificatesHeld : 0n;
  const remainingAfterSurrender =
    certificatesHeld > ytdRequiredCertificates ? certificatesHeld - ytdRequiredCertificates : 0n;

  // Art. 23: Max repurchase = floor(purchasedInYear / 3); rest cancelled on July 1 with ZERO compensation!
  const maxRepurchaseableCertificates =
    (certificatesPurchasedInYear * BigInt(regime.repurchaseCapNumerator)) / BigInt(regime.repurchaseCapDenominator);
  const july1AtRiskCancellationCertificates =
    remainingAfterSurrender > maxRepurchaseableCertificates ? remainingAfterSurrender - maxRepurchaseableCertificates : 0n;
  const july1CancellationRiskEurCents = july1AtRiskCancellationCertificates * euEtsPriceEurCentsPerTonne;

  // Art. 26: Penalty EUR 100/cert (escalated 3x for repeat non-surrender) + still must buy/surrender missing certs
  const multiplier = priorNonComplianceCount > 0n ? 3n : 1n;
  const penaltyPerCert = BigInt(regime.basePenaltyEurCentsPerCert) * multiplier;
  const statutoryPenaltyEurCents = annualSurrenderShortfallCertificates * penaltyPerCert;
  const replacementCostEurCents = annualSurrenderShortfallCertificates * euEtsPriceEurCentsPerTonne;

  return {
    regime: regimeCode,
    ytdRequiredCertificates: Number(ytdRequiredCertificates),
    certificatesHeld: Number(certificatesHeld),
    certificatesPurchasedInYear: Number(certificatesPurchasedInYear),
    required80PctCertificates: Number(required80PctCertificates),
    quarterly80PctCompliant: quarterlyShortfallCertificates === 0n,
    quarterlyShortfallCertificates: Number(quarterlyShortfallCertificates),
    annualSurrenderCompliant: annualSurrenderShortfallCertificates === 0n,
    annualSurrenderShortfallCertificates: Number(annualSurrenderShortfallCertificates),
    remainingAfterSurrender: Number(remainingAfterSurrender),
    maxRepurchaseableCertificates: Number(maxRepurchaseableCertificates),
    july1AtRiskCancellationCertificates: Number(july1AtRiskCancellationCertificates),
    july1CancellationRiskEurCents: Number(july1CancellationRiskEurCents),
    statutoryPenaltyEurCents: Number(statutoryPenaltyEurCents),
    totalNonComplianceExposureEurCents: Number(statutoryPenaltyEurCents + replacementCostEurCents),
  };
}

function lintCbamSubmission(input) {
  const findings = [];
  const cnCode = String(input.cnCode || '').trim();
  if (!/^\d{8}$/.test(cnCode)) {
    findings.push({
      code: 'INVALID_CN_CODE_FORMAT',
      severity: 'BLOCKER',
      message: 'CN code must be an exact 8-digit Combined Nomenclature code.',
    });
  } else if (!COVERED_CN_CATALOG[cnCode]) {
    findings.push({
      code: 'UNSUPPORTED_CN_CODE',
      severity: 'BLOCKER',
      message: `CN code ${cnCode} is not listed in Annex I CBAM catalog.`,
    });
  }

  if (input.authorizedDeclarantStatus && input.authorizedDeclarantStatus !== 'ACTIVE' && !input.deMinimisExempt) {
    findings.push({
      code: 'UNAUTHORIZED_CBAM_DECLARANT',
      severity: 'BLOCKER',
      message: 'Importer exceeds 50t de minimis without ACTIVE Authorized CBAM Declarant status (Art. 4).',
    });
  }

  if (input.reportingMethod === 'ACTUAL_UNVERIFIED' || (input.reportingMethod === 'ACTUAL_VERIFIED' && input.installationVerified === false)) {
    findings.push({
      code: 'UNVERIFIED_ACTUAL_EMISSIONS',
      severity: 'BLOCKER',
      message: 'Actual embedded emissions require Accredited Verifier attestation (Art. 8 / CBIN1) in definitive period.',
    });
  }

  const foreignPrice = Number(input.foreignCarbonPriceEurCentsPerTonne || 0);
  const rebate = Number(input.exportRebateEurCentsPerTonne || 0);
  if (foreignPrice > 0 && !input.proofOfPaymentVerified) {
    findings.push({
      code: 'UNVERIFIED_FOREIGN_CARBON_DEDUCTION',
      severity: 'HIGH',
      message: 'Art. 9 foreign carbon price deduction requires verified third-party payment proof.',
    });
  }
  if (rebate > 0 && rebate >= foreignPrice) {
    findings.push({
      code: 'FOREIGN_CARBON_FULLY_REBATED',
      severity: 'MEDIUM',
      message: 'Export rebate equals or exceeds origin carbon price; net Art. 9 deduction is zero.',
    });
  }

  if (Array.isArray(input.precursors) && input.precursors.length > 0 && Number(input.massKg || 0) > 0) {
    const totalPrecursorKg = input.precursors.reduce((acc, p) => acc + Number(p.massKg || 0), 0);
    if (totalPrecursorKg > Number(input.massKg) * 2) {
      findings.push({
        code: 'PRECURSOR_MASS_IMBALANCE',
        severity: 'HIGH',
        message: 'Precursor mass exceeds 200% of finished output mass; check yield ratio.',
      });
    }
    if (input.precursors.some((p) => Number(p.seeGPerKg || 0) <= 0)) {
      findings.push({
        code: 'PRECURSOR_MISSING_SEE',
        severity: 'BLOCKER',
        message: 'Every precursor material must carry a positive Specific Embedded Emissions value.',
      });
    }
  }

  if (input.reportingMethod === 'DEFAULT_VALUE') {
    findings.push({
      code: 'DEFAULT_VALUE_MARKUP_PENALTY',
      severity: 'MEDIUM',
      message: 'Using EU default values incurs statutory +10% to +30% punitive mark-up; collect actual supplier SEE.',
    });
  }

  const hasBlockers = findings.some((f) => f.severity === 'BLOCKER');
  return {
    passed: !hasBlockers,
    blockerCount: findings.filter((f) => f.severity === 'BLOCKER').length,
    warningCount: findings.filter((f) => f.severity !== 'BLOCKER').length,
    findings,
  };
}

module.exports = {
  CBAM_REGIMES,
  COVERED_CN_CATALOG,
  ORIGIN_CARBON_PRICING,
  validateCnCode,
  getFreeAllocationFactorBps,
  getDefaultMarkupBps,
  calculateCarbonPriceDeduction,
  calculateEmbeddedEmissions,
  evaluateDeMinimis,
  evaluateCertificateHolding,
  lintCbamSubmission,
};
