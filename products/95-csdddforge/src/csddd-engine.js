'use strict';

const EU_MEMBER_STATES = new Set([
  'AT', 'BE', 'BG', 'CY', 'CZ', 'DE', 'DK', 'EE', 'ES', 'FI', 'FR', 'GR', 'HR',
  'HU', 'IE', 'IT', 'LT', 'LU', 'LV', 'MT', 'NL', 'PL', 'PT', 'RO', 'SE', 'SI', 'SK',
]);

const ADVERSE_IMPACT_RIGHTS = {
  HR_FORCED_LABOR: {
    code: 'HR_FORCED_LABOR',
    annexPart: 'PART_I_HUMAN_RIGHTS',
    title: 'Forced or Compulsory Labor (ILO C29 / C105)',
    zeroTolerance: true,
    defaultIrremediability: 5,
  },
  HR_CHILD_LABOR: {
    code: 'HR_CHILD_LABOR',
    annexPart: 'PART_I_HUMAN_RIGHTS',
    title: 'Worst Forms & Under-Age Child Labor (ILO C138 / C182)',
    zeroTolerance: true,
    defaultIrremediability: 5,
  },
  HR_FREEDOM_ASSOC: {
    code: 'HR_FREEDOM_ASSOC',
    annexPart: 'PART_I_HUMAN_RIGHTS',
    title: 'Freedom of Association & Collective Bargaining (ILO C87 / C98)',
    zeroTolerance: false,
    defaultIrremediability: 3,
  },
  HR_LIVING_WAGE: {
    code: 'HR_LIVING_WAGE',
    annexPart: 'PART_I_HUMAN_RIGHTS',
    title: 'Adequate Living Wage & Working Hours (ICESCR Art. 7)',
    zeroTolerance: false,
    defaultIrremediability: 3,
  },
  HR_OHS_SAFETY: {
    code: 'HR_OHS_SAFETY',
    annexPart: 'PART_I_HUMAN_RIGHTS',
    title: 'Occupational Health, Fire & Structural Safety (LkSG §2(2)5)',
    zeroTolerance: false,
    defaultIrremediability: 4,
  },
  HR_INDIGENOUS_FPIC: {
    code: 'HR_INDIGENOUS_FPIC',
    annexPart: 'PART_I_HUMAN_RIGHTS',
    title: 'Unlawful Land Eviction & Indigenous FPIC Violation',
    zeroTolerance: false,
    defaultIrremediability: 5,
  },
  ENV_MERCURY_MINAMATA: {
    code: 'ENV_MERCURY_MINAMATA',
    annexPart: 'PART_II_ENVIRONMENT',
    title: 'Prohibited Mercury Use & Emissions (Minamata Convention)',
    zeroTolerance: true,
    defaultIrremediability: 5,
  },
  ENV_POPS_STOCKHOLM: {
    code: 'ENV_POPS_STOCKHOLM',
    annexPart: 'PART_II_ENVIRONMENT',
    title: 'Persistent Organic Pollutants Handling (Stockholm Convention)',
    zeroTolerance: false,
    defaultIrremediability: 4,
  },
  ENV_HAZARDOUS_WASTE_BASEL: {
    code: 'ENV_HAZARDOUS_WASTE_BASEL',
    annexPart: 'PART_II_ENVIRONMENT',
    title: 'Unlawful Transboundary Hazardous Waste (Basel Convention)',
    zeroTolerance: false,
    defaultIrremediability: 4,
  },
  ENV_BIODIVERSITY_CBD: {
    code: 'ENV_BIODIVERSITY_CBD',
    annexPart: 'PART_II_ENVIRONMENT',
    title: 'Biological Diversity & Ecosystem Degradation (CBD)',
    zeroTolerance: false,
    defaultIrremediability: 4,
  },
  ENV_WATER_POLLUTION: {
    code: 'ENV_WATER_POLLUTION',
    annexPart: 'PART_II_ENVIRONMENT',
    title: 'Severe Water & Soil Contamination Affecting Communities',
    zeroTolerance: false,
    defaultIrremediability: 4,
  },
  ENV_DEFORESTATION_LAND: {
    code: 'ENV_DEFORESTATION_LAND',
    annexPart: 'PART_II_ENVIRONMENT',
    title: 'Illegal Deforestation & Protected Habitat Conversion',
    zeroTolerance: false,
    defaultIrremediability: 5,
  },
};

const STAKEHOLDER_TYPES = ['AFFECTED_WORKER', 'TRADE_UNION', 'CIVIL_SOCIETY_NGO', 'LOCAL_COMMUNITY'];
const SUPPLIER_TIERS = ['TIER_1_DIRECT', 'TIER_2_INDIRECT', 'UPSTREAM_RAW_MATERIAL', 'DOWNSTREAM_LOGISTICS'];

const MANDATORY_CONTRACT_CLAUSES = [
  'codeOfConductCascade',
  'independentThirdPartyVerification',
  'capCooperationClause',
  'grievanceAccessNotice',
  'nonRetaliationGuarantee',
  'fairSmeCostSharing',
];

const NON_WAIVABLE_CODES = new Set([
  'HR_FORCED_LABOR',
  'HR_CHILD_LABOR',
  'ENV_MERCURY_MINAMATA',
  'SME_COST_SHIFTING_PROHIBITED',
  'ART22_1_5C_PLAN_MANDATORY',
  'ANTI_RETALIATION_BREACH',
]);

function toBigIntStrict(value, fieldName = 'value') {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || !Number.isInteger(value)) {
      const err = new Error(`${fieldName} must be an exact integer`);
      err.status = 422;
      err.code = 'INVALID_INTEGER_AMOUNT';
      throw err;
    }
    return BigInt(value);
  }
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) {
    return BigInt(value.trim());
  }
  const err = new Error(`${fieldName} must be an exact integer or integer string`);
  err.status = 422;
  err.code = 'INVALID_INTEGER_AMOUNT';
  throw err;
}

function validateLei(rawLei) {
  const lei = String(rawLei || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{18}\d{2}$/.test(lei)) {
    return {
      valid: false,
      lei,
      error: 'LEI must be 20 alphanumeric characters ending with 2 numeric ISO 7064 check digits',
    };
  }
  let expanded = '';
  for (let i = 0; i < lei.length; i += 1) {
    const ch = lei.charCodeAt(i);
    if (ch >= 48 && ch <= 57) {
      expanded += lei[i];
    } else {
      expanded += String(ch - 55);
    }
  }
  let remainder = 0;
  for (let i = 0; i < expanded.length; i += 1) {
    remainder = (remainder * 10 + Number(expanded[i])) % 97;
  }
  if (remainder !== 1) {
    return {
      valid: false,
      lei,
      remainder,
      error: `Invalid ISO 17442 Mod-97-10 check digits (remainder=${remainder}, expected 1)`,
    };
  }
  return { valid: true, lei, remainder: 1 };
}

function makeValidLei(prefix18) {
  const base = String(prefix18 || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 18).padEnd(18, '0');
  let expanded = '';
  for (let i = 0; i < base.length; i += 1) {
    const ch = base.charCodeAt(i);
    expanded += ch >= 48 && ch <= 57 ? base[i] : String(ch - 55);
  }
  expanded += '00';
  let remainder = 0;
  for (let i = 0; i < expanded.length; i += 1) {
    remainder = (remainder * 10 + Number(expanded[i])) % 97;
  }
  const check = String(98 - remainder).padStart(2, '0');
  return `${base}${check}`;
}

function evaluateCompanyScope(input) {
  const isEuEntity = input.isEuEntity !== false;
  const memberState = String(input.memberState || 'DE').trim().toUpperCase();
  const employeeCount = Number(input.employeeCount || 0);
  const germanyEmployees = Number(input.germanyEmployees !== undefined ? input.germanyEmployees : (memberState === 'DE' ? employeeCount : 0));
  const globalTurnoverEurCents = toBigIntStrict(input.globalTurnoverEurCents || '0', 'globalTurnoverEurCents');
  const euTurnoverEurCents = toBigIntStrict(
    input.euTurnoverEurCents !== undefined ? input.euTurnoverEurCents : (isEuEntity ? globalTurnoverEurCents : '0'),
    'euTurnoverEurCents'
  );
  const euRoyaltiesEurCents = toBigIntStrict(input.euRoyaltiesEurCents || '0', 'euRoyaltiesEurCents');

  const EUR_1_5B = 150000000000n;
  const EUR_900M = 90000000000n;
  const EUR_450M = 45000000000n;
  const EUR_80M = 8000000000n;
  const EUR_22_5M = 2250000000n;

  let csdddWave = 'OUT_OF_SCOPE';
  let mandatoryEffectiveDate = null;
  let csdddInScope = false;

  if (isEuEntity) {
    if (employeeCount >= 5000 && globalTurnoverEurCents >= EUR_1_5B) {
      csdddWave = 'WAVE_1_2027';
      mandatoryEffectiveDate = '2027-07-26';
      csdddInScope = true;
    } else if (employeeCount >= 3000 && globalTurnoverEurCents >= EUR_900M) {
      csdddWave = 'WAVE_2_2028';
      mandatoryEffectiveDate = '2028-07-26';
      csdddInScope = true;
    } else if (employeeCount >= 1000 && globalTurnoverEurCents >= EUR_450M) {
      csdddWave = 'WAVE_3_2029';
      mandatoryEffectiveDate = '2029-07-26';
      csdddInScope = true;
    } else if (euRoyaltiesEurCents >= EUR_22_5M && globalTurnoverEurCents >= EUR_80M) {
      csdddWave = 'WAVE_3_FRANCHISOR_2029';
      mandatoryEffectiveDate = '2029-07-26';
      csdddInScope = true;
    }
  } else {
    if (euTurnoverEurCents >= EUR_1_5B) {
      csdddWave = 'NON_EU_WAVE_1_2027';
      mandatoryEffectiveDate = '2027-07-26';
      csdddInScope = true;
    } else if (euTurnoverEurCents >= EUR_900M) {
      csdddWave = 'NON_EU_WAVE_2_2028';
      mandatoryEffectiveDate = '2028-07-26';
      csdddInScope = true;
    } else if (euTurnoverEurCents >= EUR_450M) {
      csdddWave = 'NON_EU_WAVE_3_2029';
      mandatoryEffectiveDate = '2029-07-26';
      csdddInScope = true;
    } else if (euRoyaltiesEurCents >= EUR_22_5M && euTurnoverEurCents >= EUR_80M) {
      csdddWave = 'NON_EU_FRANCHISOR_2029';
      mandatoryEffectiveDate = '2029-07-26';
      csdddInScope = true;
    }
  }

  const lksgInScope = germanyEmployees >= 1000;
  // CSDDD Art. 27(4): Max pecuniary penalty not less than 5% (500 bps) of net worldwide turnover
  const maxPenaltyEurCents = (globalTurnoverEurCents * 500n) / 10000n;

  return {
    isEuEntity,
    memberState,
    employeeCount,
    germanyEmployees,
    globalTurnoverEurCents: globalTurnoverEurCents.toString(),
    euTurnoverEurCents: euTurnoverEurCents.toString(),
    csdddInScope,
    csdddWave,
    mandatoryEffectiveDate,
    lksgInScope,
    supervisoryRegimes: [
      ...(csdddInScope ? ['EU_CSDDD_2024_1760'] : []),
      ...(lksgInScope ? ['DE_LKSG_BAFA'] : []),
    ],
    art27MaxPenaltyEurCents: maxPenaltyEurCents.toString(),
  };
}

function lintSupplierContract(input) {
  const isSme = Boolean(input.isSme);
  const clauses = input.clauses || {};
  const smeAuditCostBorneByBuyer = input.smeAuditCostBorneByBuyer !== undefined
    ? Boolean(input.smeAuditCostBorneByBuyer)
    : Boolean(clauses.fairSmeCostSharing);

  const missingClauses = [];
  const findings = [];

  for (const key of MANDATORY_CONTRACT_CLAUSES) {
    if (key === 'fairSmeCostSharing' && !isSme) continue;
    if (!clauses[key]) {
      missingClauses.push(key);
      findings.push({
        severity: 'ERROR',
        code: `MISSING_CLAUSE_${key.toUpperCase()}`,
        message: `Mandatory CSDDD Art. 10 contractual assurance "${key}" is missing`,
      });
    }
  }

  if (isSme && !smeAuditCostBorneByBuyer) {
    findings.push({
      severity: 'CRITICAL',
      code: 'SME_COST_SHIFTING_PROHIBITED',
      message: 'CSDDD Art. 10(5) prohibits shifting third-party verification costs onto SME business partners',
    });
  }

  if (input.lei) {
    const leiCheck = validateLei(input.lei);
    if (!leiCheck.valid) {
      findings.push({
        severity: 'ERROR',
        code: 'INVALID_SUPPLIER_LEI',
        message: leiCheck.error,
      });
    }
  }

  const compliant = findings.length === 0;
  return {
    compliant,
    isSme,
    smeAuditCostBorneByBuyer,
    missingClauses,
    findings,
  };
}

function scoreAdverseImpact(input) {
  const rightCode = String(input.rightCode || '').trim().toUpperCase();
  const rightMeta = ADVERSE_IMPACT_RIGHTS[rightCode];
  if (!rightMeta) {
    const err = new Error(`Unknown CSDDD Annex / LkSG rightCode "${rightCode}"`);
    err.status = 422;
    err.code = 'UNKNOWN_RIGHT_CODE';
    throw err;
  }

  const clamp15 = (v, fallback) => {
    const n = Number(v !== undefined && v !== null ? v : fallback);
    if (!Number.isInteger(n) || n < 1 || n > 5) {
      const err = new Error('Scale, scope, irremediability, and likelihood must be integers 1..5');
      err.status = 422;
      err.code = 'INVALID_RISK_DIMENSION';
      throw err;
    }
    return n;
  };

  const scale = clamp15(input.scale, 3);
  const scope = clamp15(input.scope, 3);
  const irremediability = clamp15(input.irremediability, rightMeta.defaultIrremediability);
  const isActual = Boolean(input.isActual);
  const rawLikelihood = clamp15(input.likelihood, isActual ? 5 : 3);
  const effectiveLikelihood = isActual ? 5 : rawLikelihood;

  // Exact BigInt Art. 9(2) prioritization math (10000 bps = 100.00%)
  // Severity weights: Scale 30%, Scope 30%, Irremediability 40%
  const severityBps = (BigInt(scale) * 30n + BigInt(scope) * 30n + BigInt(irremediability) * 40n) * 20n;
  const likelihoodBps = BigInt(effectiveLikelihood) * 2000n;
  let priorityScoreBps = (severityBps * 65n + likelihoodBps * 35n) / 100n;

  let zeroToleranceOverride = false;
  if (rightMeta.zeroTolerance || irremediability === 5) {
    if (priorityScoreBps < 8500n) {
      priorityScoreBps = 8500n;
    }
    if (rightMeta.zeroTolerance) zeroToleranceOverride = true;
  }

  let priorityTier = 'LOW_STANDARD';
  let capSlaDays = 365;
  if (priorityScoreBps >= 8000n) {
    priorityTier = 'CRITICAL_IMMEDIATE';
    capSlaDays = 30;
  } else if (priorityScoreBps >= 6000n) {
    priorityTier = 'HIGH_PRIORITY';
    capSlaDays = 90;
  } else if (priorityScoreBps >= 4000n) {
    priorityTier = 'MEDIUM_MONITOR';
    capSlaDays = 180;
  }

  return {
    rightCode,
    annexPart: rightMeta.annexPart,
    rightTitle: rightMeta.title,
    zeroTolerance: rightMeta.zeroTolerance,
    zeroToleranceOverride,
    isActual,
    scale,
    scope,
    irremediability,
    likelihood: rawLikelihood,
    effectiveLikelihood,
    severityBps: Number(severityBps),
    likelihoodBps: Number(likelihoodBps),
    priorityScoreBps: Number(priorityScoreBps),
    priorityTier,
    capSlaDays,
  };
}

function evaluateClimateTransitionPlan(input) {
  const baseYear = Number(input.baseYear || 2024);
  const baseScope1Tonnes = toBigIntStrict(input.baseScope1Tonnes || '0', 'baseScope1Tonnes');
  const baseScope2Tonnes = toBigIntStrict(input.baseScope2Tonnes || '0', 'baseScope2Tonnes');
  const baseScope3Tonnes = toBigIntStrict(input.baseScope3Tonnes || '0', 'baseScope3Tonnes');
  const baseTotalTonnes = baseScope1Tonnes + baseScope2Tonnes + baseScope3Tonnes;
  const currentTotalTonnes = toBigIntStrict(
    input.currentTotalTonnes !== undefined ? input.currentTotalTonnes : baseTotalTonnes,
    'currentTotalTonnes'
  );
  const decarbCapexEurCents = toBigIntStrict(input.decarbCapexEurCents || '0', 'decarbCapexEurCents');

  const t2030 = Number(input.target2030Bps || 0);
  const t2035 = Number(input.target2035Bps || 0);
  const t2040 = Number(input.target2040Bps || 0);
  const t2045 = Number(input.target2045Bps || 0);
  const t2050 = Number(input.target2050Bps || 0);

  const reliesOnOffsetsForTarget = Boolean(input.reliesOnOffsetsForTarget);
  const includesScope3 = Boolean(input.includesScope3 !== undefined ? input.includesScope3 : baseScope3Tonnes > 0n);
  const fossilFuelPhaseOutDisclosed = Boolean(input.fossilFuelPhaseOutDisclosed);
  const boardOversightAssigned = Boolean(input.boardOversightAssigned);

  const findings = [];
  if (baseTotalTonnes <= 0n) {
    findings.push({ code: 'INVALID_BASE_EMISSIONS', message: 'Base-year Scope 1+2+3 emissions must be > 0 tCO2e' });
  }
  if (!includesScope3) {
    findings.push({ code: 'SCOPE3_REQUIRED_ART22', message: 'CSDDD Art. 22(1)(a) requires Scope 1, 2, and material Scope 3 targets' });
  }
  if (t2030 < 4200) {
    findings.push({
      code: 'INSUFFICIENT_2030_TARGET',
      message: `2030 gross reduction target (${t2030} bps) is below Paris 1.5C minimum (4200 bps / 42%)`,
    });
  }
  if (t2050 < 9000) {
    findings.push({
      code: 'INSUFFICIENT_2050_NET_ZERO_TARGET',
      message: `2050 gross abatement target (${t2050} bps) is below 9000 bps (90%) net-zero threshold`,
    });
  }
  if (!(t2030 <= t2035 && t2035 <= t2040 && t2040 <= t2045 && t2045 <= t2050 && t2050 <= 10000)) {
    findings.push({
      code: 'NON_MONOTONIC_5YR_TRAJECTORY',
      message: '5-year interim targets (2030 -> 2035 -> 2040 -> 2045 -> 2050) must be monotonically non-decreasing <= 10000 bps',
    });
  }
  if (reliesOnOffsetsForTarget) {
    findings.push({
      code: 'OFFSETS_CANNOT_REPLACE_ABATEMENT',
      message: 'Carbon credits/offsets cannot be counted toward CSDDD Art. 22 gross emission reduction targets',
    });
  }
  if (decarbCapexEurCents <= 0n) {
    findings.push({
      code: 'MISSING_DECARB_CAPEX_PLAN',
      message: 'CSDDD Art. 22(1)(c) requires quantified decarbonization investments and funding',
    });
  }
  if (!fossilFuelPhaseOutDisclosed) {
    findings.push({
      code: 'MISSING_FOSSIL_PHASEOUT_DISCLOSURE',
      message: 'Coal, oil, and gas exposure / transition disclosure is required under Art. 22',
    });
  }
  if (!boardOversightAssigned) {
    findings.push({
      code: 'MISSING_GOVERNANCE_OVERSIGHT',
      message: 'Administrative, management, or supervisory body oversight must be assigned (Art. 22(1)(d))',
    });
  }

  let achievedReductionBps = 0;
  if (baseTotalTonnes > 0n && currentTotalTonnes <= baseTotalTonnes) {
    achievedReductionBps = Number(((baseTotalTonnes - currentTotalTonnes) * 10000n) / baseTotalTonnes);
  }
  const target2030ResidualTonnes = baseTotalTonnes - (baseTotalTonnes * BigInt(Math.max(0, Math.min(10000, t2030)))) / 10000n;
  const target2050ResidualTonnes = baseTotalTonnes - (baseTotalTonnes * BigInt(Math.max(0, Math.min(10000, t2050)))) / 10000n;

  return {
    parisAligned15C: findings.length === 0,
    baseYear,
    baseScope1Tonnes: baseScope1Tonnes.toString(),
    baseScope2Tonnes: baseScope2Tonnes.toString(),
    baseScope3Tonnes: baseScope3Tonnes.toString(),
    baseTotalTonnes: baseTotalTonnes.toString(),
    currentTotalTonnes: currentTotalTonnes.toString(),
    achievedReductionBps,
    targetsBps: {
      '2030': t2030,
      '2035': t2035,
      '2040': t2040,
      '2045': t2045,
      '2050': t2050,
    },
    target2030ResidualTonnes: target2030ResidualTonnes.toString(),
    target2050ResidualTonnes: target2050ResidualTonnes.toString(),
    decarbCapexEurCents: decarbCapexEurCents.toString(),
    reliesOnOffsetsForTarget,
    includesScope3,
    fossilFuelPhaseOutDisclosed,
    boardOversightAssigned,
    findings,
  };
}

function computeGrievanceDeadlines(submittedAtIso) {
  const baseMs = Date.parse(submittedAtIso || new Date().toISOString());
  const addDays = (d) => new Date(baseMs + d * 24 * 60 * 60 * 1000).toISOString();
  return {
    ackDeadlineAt: addDays(7),
    triageDeadlineAt: addDays(30),
    followUpDeadlineAt: addDays(90),
  };
}

function computeBalancedCsdddReserveEntries(remediationProvisionEurCents, decarbCapexReserveEurCents, refId) {
  const rem = toBigIntStrict(remediationProvisionEurCents || '0', 'remediationProvisionEurCents');
  const dec = toBigIntStrict(decarbCapexReserveEurCents || '0', 'decarbCapexReserveEurCents');
  if (rem < 0n || dec < 0n) {
    const err = new Error('Reserve amounts must be non-negative');
    err.status = 422;
    err.code = 'INVALID_RESERVE_AMOUNT';
    throw err;
  }
  const lines = [];
  if (rem > 0n) {
    lines.push({
      account: '6410',
      name: 'CSDDD Remediation & Victim Compensation Expense',
      debitCents: rem.toString(),
      creditCents: '0',
      refId,
    });
    lines.push({
      account: '2310',
      name: 'Accrued CSDDD / LkSG Remediation Provision',
      debitCents: '0',
      creditCents: rem.toString(),
      refId,
    });
  }
  if (dec > 0n) {
    lines.push({
      account: '6420',
      name: 'Art. 22 Paris 1.5C Transition Reserve Expense',
      debitCents: dec.toString(),
      creditCents: '0',
      refId,
    });
    lines.push({
      account: '2320',
      name: 'Committed Art. 22 Decarbonization CapEx Reserve',
      debitCents: '0',
      creditCents: dec.toString(),
      refId,
    });
  }
  const totalDebit = lines.reduce((acc, l) => acc + BigInt(l.debitCents), 0n);
  const totalCredit = lines.reduce((acc, l) => acc + BigInt(l.creditCents), 0n);
  return {
    balanced: totalDebit === totalCredit,
    totalDebitCents: totalDebit.toString(),
    totalCreditCents: totalCredit.toString(),
    lines,
  };
}

module.exports = {
  EU_MEMBER_STATES,
  ADVERSE_IMPACT_RIGHTS,
  STAKEHOLDER_TYPES,
  SUPPLIER_TIERS,
  MANDATORY_CONTRACT_CLAUSES,
  NON_WAIVABLE_CODES,
  toBigIntStrict,
  validateLei,
  makeValidLei,
  evaluateCompanyScope,
  lintSupplierContract,
  scoreAdverseImpact,
  evaluateClimateTransitionPlan,
  computeGrievanceDeadlines,
  computeBalancedCsdddReserveEntries,
};
