'use strict';

const { toBigIntInt, divRoundHalfUp } = require('./security');

// Official Global EPR Statutory Regimes (EU PPWR, DE VerpackG, FR AGEC, UK pEPR, US CA SB 54, US OR RMA, EU Battery/WEEE)
const STATUTORY_REGIMES = {
  DE: {
    code: 'DE',
    name: 'Germany VerpackG / ZSVR LUCID',
    citation: 'VerpackG §7–§9 & EU PPWR (2025/40)',
    proAuthority: 'ZSVR LUCID + Dual System (Der Grüne Punkt / Interseroh)',
    currency: 'EUR',
    uinPattern: '^DE\\d{13}$',
    uinExample: 'DE5489201134782',
    deMinimisRevenueCents: 0, // Zero de minimis: obligated from 1st gram placed on DE market
    deMinimisGrams: 0,
    deMinimisMode: 'NONE',
    feeFactorBps: 10500, // 1.05x baseline
    requiresTrimanLabel: false,
    prohibitedMaterials: [],
    completenessAuditGrams: {
      GLASS_CLEAR: 80000000, // 80 metric tonnes
      PAPER_CORRUGATED: 50000000, // 50 metric tonnes
      PLASTIC_LVP: 30000000, // 30 metric tonnes
    },
    filingCadence: 'QUARTERLY',
    filingDueDaysAfterPeriod: 15,
    maxDailyFineUsd: 100000,
    summary: 'Strict zero-exemption regime; marketplace delisting enforced automatically without valid LUCID UIN.',
  },
  FR: {
    code: 'FR',
    name: 'France AGEC Law / CITEO & ADEME SYDEREP',
    citation: 'Code de l’environnement Art. L541-10 & Loi AGEC',
    proAuthority: 'CITEO / ADEME SYDEREP',
    currency: 'EUR',
    uinPattern: '^FR\\d{6}_\\d{2}[A-Z0-9]{4}$',
    uinExample: 'FR294810_01KXYZ',
    deMinimisRevenueCents: 0,
    deMinimisGrams: 0,
    deMinimisMode: 'NONE',
    feeFactorBps: 11200, // 1.12x baseline with strict AGEC malus
    requiresTrimanLabel: true,
    prohibitedMaterials: [],
    filingCadence: 'QUARTERLY',
    filingDueDaysAfterPeriod: 30,
    maxDailyFineUsd: 30000,
    summary: 'Requires ADEME UIN, mandatory Triman/Info-Tri sorting label, and enforces steep 50%-100% AGEC disruptor malus.',
  },
  UK: {
    code: 'UK',
    name: 'UK Extended Producer Responsibility (pEPR / PackUK)',
    citation: 'Producer Responsibility Obligations (Packaging and Packaging Waste) Regs 2024',
    proAuthority: 'PackUK / Defra RPD',
    currency: 'GBP',
    uinPattern: '^UK-EPR-\\d{6}$',
    uinExample: 'UK-EPR-992104',
    deMinimisRevenueCents: 100000000, // £1,000,000 turnover threshold
    deMinimisGrams: 25000000, // 25 metric tonnes
    deMinimisMode: 'AND_BELOW_EXEMPT', // Exempt if revenue < £1M OR weight < 25t
    largeProducerRevenueCents: 200000000, // £2,000,000
    largeProducerGrams: 50000000, // 50 metric tonnes
    feeFactorBps: 10000,
    requiresTrimanLabel: false,
    prohibitedMaterials: [],
    filingCadence: 'SEMI_ANNUAL',
    filingDueDaysAfterPeriod: 30,
    maxDailyFineUsd: 50000,
    summary: 'RAM Red/Amber/Green recyclability eco-modulation; exempt below £1M turnover or <25t packaging.',
  },
  US_CA: {
    code: 'US_CA',
    name: 'California SB 54 Plastic Pollution Prevention Act',
    citation: 'Cal. Pub. Res. Code §42040–§42084 (SB 54)',
    proAuthority: 'Circular Action Alliance (CAA)',
    currency: 'USD',
    uinPattern: '^US-CA-CAA-\\d{4,8}$',
    uinExample: 'US-CA-CAA-7712',
    deMinimisRevenueCents: 100000000, // $1,000,000 global gross revenue
    deMinimisGrams: 0,
    deMinimisMode: 'REVENUE_BELOW_EXEMPT',
    feeFactorBps: 11500,
    requiresTrimanLabel: false,
    prohibitedMaterials: ['EPS_FOAM'], // Statutory EPS foodservice/packaging ban threshold
    filingCadence: 'QUARTERLY',
    filingDueDaysAfterPeriod: 30,
    maxDailyFineUsd: 50000, // Statutory $50,000/day administrative penalty!
    summary: 'Mandatory CAA PRO reporting, $50k/day penalty exposure, and EPS foam prohibition unless 25%+ statewide recycling rate.',
  },
  US_OR: {
    code: 'US_OR',
    name: 'Oregon Recycling Modernization Act (RMA)',
    citation: 'ORS 459A.860–459A.975 (SB 582)',
    proAuthority: 'Circular Action Alliance (CAA)',
    currency: 'USD',
    uinPattern: '^US-OR-CAA-\\d{4,8}$',
    uinExample: 'US-OR-CAA-4410',
    deMinimisRevenueCents: 500000000, // $5,000,000 global gross revenue
    deMinimisGrams: 1000000, // 1 metric tonne
    deMinimisMode: 'OR_BELOW_EXEMPT', // Exempt if revenue < $5M OR weight < 1t
    feeFactorBps: 9800,
    requiresTrimanLabel: false,
    prohibitedMaterials: [],
    filingCadence: 'QUARTERLY',
    filingDueDaysAfterPeriod: 30,
    maxDailyFineUsd: 25000,
    summary: 'First active US state packaging EPR program (July 2025); exempt if global revenue <$5M or Oregon tonnage <1t.',
  },
  EU_BATT: {
    code: 'EU_BATT',
    name: 'EU Batteries Reg 2023/1542 & WEEE 2012/19/EU',
    citation: 'Regulation (EU) 2023/1542 & Directive 2012/19/EU',
    proAuthority: 'Stiftung EAR / EU National Battery & WEEE Registers',
    currency: 'EUR',
    uinPattern: '^EU-WEEE-\\d{6,10}$',
    uinExample: 'EU-WEEE-881204',
    deMinimisRevenueCents: 0,
    deMinimisGrams: 0,
    deMinimisMode: 'NONE',
    feeFactorBps: 12000,
    requiresTrimanLabel: false,
    prohibitedMaterials: [],
    filingCadence: 'QUARTERLY',
    filingDueDaysAfterPeriod: 15,
    maxDailyFineUsd: 100000,
    summary: 'Mandatory WEEE & battery producer registration with zero de minimis, crossed-out wheeled-bin marking & take-back fees.',
  },
};

// Official Material Streams with exact integer cents per metric tonne (1,000,000 grams)
const MATERIAL_STREAMS = {
  PAPER_CORRUGATED: {
    code: 'PAPER_CORRUGATED',
    name: 'Corrugated Cardboard & Kraft Paper',
    category: 'PAPER',
    baseRatePerTonneCents: 14000, // $140.00 / tonne
    ramGrade: 'GREEN',
    pcrBonusEligible: true,
    inherentMalusBps: 0,
  },
  GLASS_CLEAR: {
    code: 'GLASS_CLEAR',
    name: 'Clear / Amber Recyclable Glass',
    category: 'GLASS',
    baseRatePerTonneCents: 11000,
    ramGrade: 'GREEN',
    pcrBonusEligible: true,
    inherentMalusBps: 0,
  },
  ALUMINUM_CAN: {
    code: 'ALUMINUM_CAN',
    name: 'Aluminum Rigid Packaging',
    category: 'METAL',
    baseRatePerTonneCents: 18000,
    ramGrade: 'GREEN',
    pcrBonusEligible: true,
    inherentMalusBps: 0,
  },
  STEEL_TINPLATE: {
    code: 'STEEL_TINPLATE',
    name: 'Ferrous Steel / Tinplate',
    category: 'METAL',
    baseRatePerTonneCents: 16000,
    ramGrade: 'GREEN',
    pcrBonusEligible: true,
    inherentMalusBps: 0,
  },
  PET_RIGID_CLEAR: {
    code: 'PET_RIGID_CLEAR',
    name: 'Clear Rigid PET (#1)',
    category: 'PLASTIC',
    baseRatePerTonneCents: 42000,
    ramGrade: 'GREEN',
    pcrBonusEligible: true,
    inherentMalusBps: 0,
  },
  HDPE_RIGID: {
    code: 'HDPE_RIGID',
    name: 'Rigid HDPE (#2)',
    category: 'PLASTIC',
    baseRatePerTonneCents: 46000,
    ramGrade: 'GREEN',
    pcrBonusEligible: true,
    inherentMalusBps: 0,
  },
  LDPE_FLEXIBLE_FILM: {
    code: 'LDPE_FLEXIBLE_FILM',
    name: 'LDPE Flexible Film / Polybag (#4)',
    category: 'PLASTIC',
    baseRatePerTonneCents: 78000,
    ramGrade: 'AMBER',
    pcrBonusEligible: true,
    inherentMalusBps: 1000, // +10% amber film sorting surcharge
  },
  MULTILAYER_COMPOSITE: {
    code: 'MULTILAYER_COMPOSITE',
    name: 'Multi-Layer Foil/Plastic Laminate Pouch',
    category: 'COMPOSITE',
    baseRatePerTonneCents: 125000,
    ramGrade: 'RED',
    pcrBonusEligible: false,
    inherentMalusBps: 4000, // +40% non-separable composite malus
  },
  PVC_PACKAGING: {
    code: 'PVC_PACKAGING',
    name: 'PVC Clamshell / Shrink Sleeve (#3)',
    category: 'PLASTIC',
    baseRatePerTonneCents: 185000,
    ramGrade: 'RED',
    pcrBonusEligible: false,
    inherentMalusBps: 5000, // +50% AGEC/PPWR recycling stream disruptor malus
  },
  EPS_FOAM: {
    code: 'EPS_FOAM',
    name: 'Expanded Polystyrene Foam (#6 EPS)',
    category: 'PLASTIC',
    baseRatePerTonneCents: 210000,
    ramGrade: 'RED',
    pcrBonusEligible: false,
    inherentMalusBps: 6000, // +60% malus (and prohibited in US_CA)
  },
  WEEE_SMALL_IT: {
    code: 'WEEE_SMALL_IT',
    name: 'WEEE Cat. 6 Small IT & Telecom Equipment',
    category: 'WEEE',
    baseRatePerTonneCents: 95000,
    ramGrade: 'AMBER',
    pcrBonusEligible: false,
    inherentMalusBps: 0,
  },
  BATTERY_LI_ION: {
    code: 'BATTERY_LI_ION',
    name: 'Portable Lithium-Ion Battery (EU 2023/1542)',
    category: 'BATTERY',
    baseRatePerTonneCents: 240000,
    ramGrade: 'RED',
    pcrBonusEligible: true,
    inherentMalusBps: 1500,
  },
};

const VALID_LAYERS = new Set(['PRIMARY', 'SECONDARY', 'TERTIARY', 'WEEE', 'BATTERY']);

function listStatutoryRegimes() {
  return Object.values(STATUTORY_REGIMES);
}

function listMaterialStreams() {
  return Object.values(MATERIAL_STREAMS);
}

function getRegimeOrThrow(jurisdictionCode) {
  const code = String(jurisdictionCode || '').trim().toUpperCase();
  const regime = STATUTORY_REGIMES[code];
  if (!regime) {
    const err = new Error(`Unsupported EPR jurisdiction: ${jurisdictionCode}`);
    err.status = 400;
    err.code = 'INVALID_JURISDICTION';
    throw err;
  }
  return regime;
}

function getMaterialOrThrow(materialCode) {
  const code = String(materialCode || '').trim().toUpperCase();
  const mat = MATERIAL_STREAMS[code];
  if (!mat) {
    const err = new Error(`Unsupported EPR material stream: ${materialCode}`);
    err.status = 400;
    err.code = 'INVALID_MATERIAL_STREAM';
    throw err;
  }
  return mat;
}

function validateProUinFormat(jurisdictionCode, uin) {
  const regime = getRegimeOrThrow(jurisdictionCode);
  const clean = String(uin || '').trim();
  const regex = new RegExp(regime.uinPattern);
  const valid = regex.test(clean);
  return {
    valid,
    jurisdictionCode: regime.code,
    uin: clean,
    expectedExample: regime.uinExample,
    pattern: regime.uinPattern,
  };
}

// Exact BigInt integer-gram & integer-cent Eco-Modulated Fee Engine
function calculateEcoModulatedFee({
  jurisdictionCode,
  materialCode,
  weightGrams,
  pcrPercent = 0,
  hasCarbonBlack = false,
  hasPvcSleeve = false,
  isRecyclableDesign = true,
}) {
  const regime = getRegimeOrThrow(jurisdictionCode);
  const mat = getMaterialOrThrow(materialCode);
  const grams = toBigIntInt(weightGrams, 'weightGrams');
  const pcr = toBigIntInt(pcrPercent, 'pcrPercent');

  if (grams <= 0n) {
    const err = new Error('weightGrams must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_WEIGHT_GRAMS';
    throw err;
  }
  if (pcr > 100n) {
    const err = new Error('pcrPercent must be an integer between 0 and 100');
    err.status = 400;
    err.code = 'INVALID_PCR_PERCENT';
    throw err;
  }

  // Exact base fee: (grams * baseRatePerTonneCents * regimeFactorBps) / (1,000,000 * 10,000)
  const baseFeeCents = divRoundHalfUp(
    grams * BigInt(mat.baseRatePerTonneCents) * BigInt(regime.feeFactorBps),
    1000000n * 10000n
  );

  // Eco-Modulation Bonus (in bps, capped at 3000 bps = -30%)
  let bonusBps = 0;
  const bonusReasons = [];
  if (mat.pcrBonusEligible && pcr >= 50n) {
    bonusBps += 2000;
    bonusReasons.push(`PCR_${pcr}PCT_HIGH_BONUS_20PCT`);
  } else if (mat.pcrBonusEligible && pcr >= 30n) {
    bonusBps += 1000;
    bonusReasons.push(`PCR_${pcr}PCT_BONUS_10PCT`);
  }
  if (isRecyclableDesign && mat.ramGrade === 'GREEN' && !hasCarbonBlack && !hasPvcSleeve) {
    bonusBps += 500;
    bonusReasons.push('MONO_MATERIAL_GREEN_BONUS_5PCT');
  }
  if (bonusBps > 3000) bonusBps = 3000;

  // Eco-Modulation Malus (in bps)
  let malusBps = mat.inherentMalusBps;
  const malusReasons = [];
  if (mat.inherentMalusBps > 0) {
    malusReasons.push(`INHERENT_${mat.code}_MALUS_${mat.inherentMalusBps / 100}PCT`);
  }
  if (hasCarbonBlack) {
    malusBps += 5000;
    malusReasons.push('CARBON_BLACK_NIR_DISRUPTOR_MALUS_50PCT');
  }
  if (hasPvcSleeve && mat.code !== 'PVC_PACKAGING') {
    malusBps += 5000;
    malusReasons.push('PVC_SHRINK_SLEEVE_DISRUPTOR_MALUS_50PCT');
  }
  if (!isRecyclableDesign) {
    malusBps += 2500;
    malusReasons.push('NON_RECYCLABLE_DESIGN_MALUS_25PCT');
  }

  const bonusCents = divRoundHalfUp(baseFeeCents * BigInt(bonusBps), 10000n);
  const malusCents = divRoundHalfUp(baseFeeCents * BigInt(malusBps), 10000n);
  let netFeeCents = baseFeeCents - bonusCents + malusCents;
  const minFloorCents = divRoundHalfUp(baseFeeCents * 7000n, 10000n);
  if (netFeeCents < minFloorCents) netFeeCents = minFloorCents;

  const effectiveRamGrade =
    regime.prohibitedMaterials.includes(mat.code)
      ? 'PROHIBITED'
      : hasCarbonBlack || hasPvcSleeve || !isRecyclableDesign || mat.ramGrade === 'RED'
        ? 'RED'
        : mat.ramGrade;

  return {
    jurisdictionCode: regime.code,
    currency: regime.currency,
    materialCode: mat.code,
    category: mat.category,
    weightGrams: Number(grams),
    weightKg: Number((Number(grams) / 1000).toFixed(3)),
    pcrPercent: Number(pcr),
    baseRatePerTonneCents: mat.baseRatePerTonneCents,
    regimeFactorBps: regime.feeFactorBps,
    baseFeeCents: Number(baseFeeCents),
    bonusBps,
    bonusCents: Number(bonusCents),
    bonusReasons,
    malusBps,
    malusCents: Number(malusCents),
    malusReasons,
    netFeeCents: Number(netFeeCents),
    effectiveRamGrade,
    prohibitedInJurisdiction: regime.prohibitedMaterials.includes(mat.code),
  };
}

function evaluateDeMinimis({ jurisdictionCode, annualRevenueCents, annualPlacedGrams }) {
  const regime = getRegimeOrThrow(jurisdictionCode);
  const rev = toBigIntInt(annualRevenueCents ?? 0, 'annualRevenueCents');
  const grams = toBigIntInt(annualPlacedGrams ?? 0, 'annualPlacedGrams');

  if (regime.deMinimisMode === 'NONE') {
    return {
      jurisdictionCode: regime.code,
      status: 'FULL_PRODUCER_OBLIGATED',
      exempt: false,
      reason: `${regime.name} has zero small-producer exemption; registration & reporting required from first unit.`,
      annualRevenueCents: Number(rev),
      annualPlacedGrams: Number(grams),
    };
  }

  if (regime.deMinimisMode === 'REVENUE_BELOW_EXEMPT') {
    const exempt = rev < BigInt(regime.deMinimisRevenueCents);
    return {
      jurisdictionCode: regime.code,
      status: exempt ? 'EXEMPT_SMALL_PRODUCER' : 'FULL_PRODUCER_OBLIGATED',
      exempt,
      reason: exempt
        ? `Global revenue below ${regime.deMinimisRevenueCents / 100} threshold under ${regime.citation}`
        : `Global revenue meets or exceeds ${regime.deMinimisRevenueCents / 100} threshold; full PRO fees apply`,
      annualRevenueCents: Number(rev),
      annualPlacedGrams: Number(grams),
    };
  }

  if (regime.deMinimisMode === 'OR_BELOW_EXEMPT') {
    const exempt = rev < BigInt(regime.deMinimisRevenueCents) || grams < BigInt(regime.deMinimisGrams);
    return {
      jurisdictionCode: regime.code,
      status: exempt ? 'EXEMPT_SMALL_PRODUCER' : 'FULL_PRODUCER_OBLIGATED',
      exempt,
      reason: exempt
        ? `Meets Oregon RMA small-producer exemption (<$5M global revenue OR <1 tonne Oregon packaging)`
        : `Exceeds both $5M revenue and 1 metric tonne Oregon packaging threshold`,
      annualRevenueCents: Number(rev),
      annualPlacedGrams: Number(grams),
    };
  }

  // UK pEPR 3-tier logic: Exempt (<£1M OR <25t), Small Producer (£1M-£2M / 25t-50t), Large Producer (>=£2M AND >=50t)
  if (rev < BigInt(regime.deMinimisRevenueCents) || grams < BigInt(regime.deMinimisGrams)) {
    return {
      jurisdictionCode: regime.code,
      status: 'EXEMPT_SMALL_PRODUCER',
      exempt: true,
      reason: 'Below UK pEPR £1M turnover or 25 metric tonne minimum obligation threshold.',
      annualRevenueCents: Number(rev),
      annualPlacedGrams: Number(grams),
    };
  }
  if (rev >= BigInt(regime.largeProducerRevenueCents) && grams >= BigInt(regime.largeProducerGrams)) {
    return {
      jurisdictionCode: regime.code,
      status: 'LARGE_PRODUCER_OBLIGATED',
      exempt: false,
      reason: 'UK pEPR Large Producer (>= £2M turnover AND >= 50t packaging): bi-annual reporting & full RAM eco-fees required.',
      annualRevenueCents: Number(rev),
      annualPlacedGrams: Number(grams),
    };
  }
  return {
    jurisdictionCode: regime.code,
    status: 'SMALL_PRODUCER_REPORTING_ONLY',
    exempt: false,
    reason: 'UK pEPR Small Producer (£1M–£2M or 25t–50t): annual data reporting required, exempt from municipal waste fees.',
    annualRevenueCents: Number(rev),
    annualPlacedGrams: Number(grams),
  };
}

function lintPackagingBom({
  skuCode,
  targetJurisdictions = ['DE'],
  components = [],
  hasTrimanLabel = true,
  hasWheeledBinMark = true,
}) {
  const issues = [];
  if (!skuCode || typeof skuCode !== 'string' || !skuCode.trim()) {
    issues.push({ severity: 'CRITICAL', code: 'MISSING_SKU_CODE', message: 'SKU code is required' });
  }
  if (!Array.isArray(components) || components.length === 0) {
    issues.push({ severity: 'CRITICAL', code: 'EMPTY_PACKAGING_BOM', message: 'At least one packaging/WEEE/battery component is required' });
  }

  const jurisdictions = Array.isArray(targetJurisdictions) ? targetJurisdictions.map((j) => String(j).toUpperCase()) : [];
  if (jurisdictions.includes('FR') && !hasTrimanLabel) {
    issues.push({
      severity: 'CRITICAL',
      code: 'FR_MISSING_TRIMAN_INFOTRI',
      message: 'France AGEC Law mandates Triman & Info-Tri sorting markings on consumer packaging',
    });
  }

  let hasWeeeOrBatt = false;
  for (let i = 0; i < (components || []).length; i++) {
    const c = components[i];
    const layer = String(c.layer || '').toUpperCase();
    if (!VALID_LAYERS.has(layer)) {
      issues.push({ severity: 'CRITICAL', code: 'INVALID_PACKAGING_LAYER', message: `Component #${i + 1} has invalid layer: ${c.layer}` });
    }
    const matCode = String(c.materialCode || '').toUpperCase();
    const mat = MATERIAL_STREAMS[matCode];
    if (!mat) {
      issues.push({ severity: 'CRITICAL', code: 'UNKNOWN_MATERIAL_STREAM', message: `Component #${i + 1} unknown material: ${c.materialCode}` });
      continue;
    }
    if (mat.category === 'WEEE' || mat.category === 'BATTERY') hasWeeeOrBatt = true;

    let grams = 0;
    try {
      grams = Number(toBigIntInt(c.weightGrams, 'weightGrams'));
    } catch {
      grams = -1;
    }
    if (grams <= 0) {
      issues.push({ severity: 'CRITICAL', code: 'NON_POSITIVE_COMPONENT_WEIGHT', message: `Component #${i + 1} (${matCode}) weightGrams must be > 0` });
    }

    const pcr = Number(c.pcrPercent || 0);
    if (pcr >= 30 && !String(c.pcrCertRef || '').trim()) {
      issues.push({
        severity: 'CRITICAL',
        code: 'UNVERIFIED_PCR_CLAIM',
        message: `Component #${i + 1} (${matCode}) claims ${pcr}% PCR recycled content without an audited lab/GRS certificate ref`,
      });
    }

    for (const jCode of jurisdictions) {
      const reg = STATUTORY_REGIMES[jCode];
      if (reg && reg.prohibitedMaterials.includes(matCode)) {
        issues.push({
          severity: 'CRITICAL',
          code: 'PROHIBITED_MATERIAL_IN_JURISDICTION',
          message: `${matCode} is statutorily prohibited in ${jCode} (${reg.citation})`,
        });
      }
    }

    if (c.hasCarbonBlack) {
      issues.push({
        severity: 'WARNING',
        code: 'CARBON_BLACK_MALUS_RISK',
        message: `Component #${i + 1} (${matCode}) uses carbon-black pigment (undetectable by NIR sorters -> +50% eco-modulation malus)`,
      });
    }
    if (matCode === 'PVC_PACKAGING' || c.hasPvcSleeve) {
      issues.push({
        severity: 'WARNING',
        code: 'PVC_DISRUPTOR_MALUS_RISK',
        message: `Component #${i + 1} (${matCode}) contains PVC recycling disruptor -> +50% AGEC/PPWR malus`,
      });
    }
  }

  if (hasWeeeOrBatt && !hasWheeledBinMark) {
    issues.push({
      severity: 'CRITICAL',
      code: 'MISSING_WHEELED_BIN_MARK',
      message: 'EU Battery Reg 2023/1542 & WEEE 2012/19/EU require the crossed-out wheeled bin symbol',
    });
  }

  const criticalCount = issues.filter((i) => i.severity === 'CRITICAL').length;
  const warningCount = issues.filter((i) => i.severity === 'WARNING').length;
  return {
    passed: criticalCount === 0,
    criticalCount,
    warningCount,
    issues,
  };
}

module.exports = {
  STATUTORY_REGIMES,
  MATERIAL_STREAMS,
  VALID_LAYERS,
  listStatutoryRegimes,
  listMaterialStreams,
  getRegimeOrThrow,
  getMaterialOrThrow,
  validateProUinFormat,
  calculateEcoModulatedFee,
  evaluateDeMinimis,
  lintPackagingBom,
};
