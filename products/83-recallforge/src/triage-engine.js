'use strict';

const {
  randomId,
  actorIdentity,
  actorLabel,
  signCertificate,
  appendAudit,
  toBigIntInt,
} = require('./security');

const REGULATORY_AUTHORITIES = {
  FDA_21CFR7: {
    code: 'FDA_21CFR7',
    name: 'US FDA — 21 CFR Part 7 (Food, Drug, Biologic & General Recalls)',
    region: 'US',
    statute: '21 CFR §§ 7.40–7.59',
    clocksHours: { CLASS_I: 24, CLASS_II: 72, CLASS_III: 240 },
    statutoryMaxPenaltyCents: '100000000', // $1,000,000 enforcement / seizure exposure benchmark
  },
  FDA_21CFR806: {
    code: 'FDA_21CFR806',
    name: 'US FDA CDRH — 21 CFR Part 806 (Medical Device Corrections & Removals / FSCA)',
    region: 'US',
    statute: '21 CFR § 806.10 (10-Working-Day / 24h Life-Threatening)',
    clocksHours: { CLASS_I: 24, CLASS_II: 72, CLASS_III: 240 },
    statutoryMaxPenaltyCents: '150000000',
  },
  CPSC_15B: {
    code: 'CPSC_15B',
    name: 'US CPSC — Consumer Product Safety Act §15(b) Substantial Product Hazard',
    region: 'US',
    statute: '15 U.S.C. § 2064(b) & 16 CFR Part 1115 (24-Hour Immediate Reporting)',
    clocksHours: { CLASS_I: 24, CLASS_II: 24, CLASS_III: 120 },
    statutoryMaxPenaltyCents: '1715000000', // $17.15M statutory max civil penalty series under CPSA §20
  },
  EU_SAFETY_GATE: {
    code: 'EU_SAFETY_GATE',
    name: 'EU Safety Gate (RAPEX) / GPSR 2023/988 & EU MDR Art. 87 FSCA',
    region: 'EU',
    statute: 'Regulation (EU) 2023/988 Art. 20 & Regulation (EU) 2017/745 Art. 87',
    clocksHours: { CLASS_I: 24, CLASS_II: 72, CLASS_III: 240 },
    statutoryMaxPenaltyCents: '500000000',
  },
  UK_OPSS: {
    code: 'UK_OPSS',
    name: 'UK Office for Product Safety & Standards (OPSS) / MHRA FSCA',
    region: 'UK',
    statute: 'General Product Safety Regulations 2005 & UK MDR 2002',
    clocksHours: { CLASS_I: 24, CLASS_II: 72, CLASS_III: 240 },
    statutoryMaxPenaltyCents: '250000000',
  },
};

const EFFECTIVENESS_LEVELS = {
  LEVEL_A: { code: 'LEVEL_A', minResponseBps: 10000, label: 'Level A — 100% of consignees verified' },
  LEVEL_B: { code: 'LEVEL_B', minResponseBps: 7500, label: 'Level B — >10% to <100% (RecallForge floor: 75%)' },
  LEVEL_C: { code: 'LEVEL_C', minResponseBps: 5000, label: 'Level C — 10% sampling (RecallForge floor: 50%)' },
  LEVEL_D: { code: 'LEVEL_D', minResponseBps: 2000, label: 'Level D — 2% audit sampling' },
  LEVEL_E: { code: 'LEVEL_E', minResponseBps: 0, label: 'Level E — No effectiveness checks' },
};

const MASS_BALANCE_FLOORS_BPS = {
  CLASS_I: 9500, // 95.00%
  CLASS_II: 8500, // 85.00%
  CLASS_III: 7500, // 75.00%
};

const VALID_SEVERITIES = new Set(['FATAL_OR_PERMANENT', 'SERIOUS_REVERSIBLE', 'MINOR_OR_QUALITY']);
const VALID_PROBABILITIES = new Set(['HIGH', 'MODERATE', 'LOW', 'REMOTE']);
const VALID_DEPTHS = new Set(['CONSUMER', 'USER_FACILITY', 'RETAIL', 'WHOLESALE']);

function evaluateHealthHazard(input = {}) {
  const authorityCode = String(input.authority || 'FDA_21CFR7').trim().toUpperCase();
  const authority = REGULATORY_AUTHORITIES[authorityCode];
  if (!authority) {
    const err = new Error(`Unsupported regulatory authority: ${authorityCode}`);
    err.status = 400;
    err.code = 'INVALID_REGULATORY_AUTHORITY';
    throw err;
  }

  const severity = String(input.severity || 'MINOR_OR_QUALITY').trim().toUpperCase();
  const probability = String(input.probability || 'LOW').trim().toUpperCase();
  if (!VALID_SEVERITIES.has(severity)) {
    const err = new Error(`Invalid HHE severity: ${severity}`);
    err.status = 400;
    err.code = 'INVALID_HHE_SEVERITY';
    throw err;
  }
  if (!VALID_PROBABILITIES.has(probability)) {
    const err = new Error(`Invalid HHE probability: ${probability}`);
    err.status = 400;
    err.code = 'INVALID_HHE_PROBABILITY';
    throw err;
  }

  const deathsReported = Number(toBigIntInt(input.deathsReported ?? 0, 'deathsReported'));
  const injuriesReported = Number(toBigIntInt(input.injuriesReported ?? 0, 'injuriesReported'));
  const vulnerablePopulation = Boolean(input.vulnerablePopulation);

  let recallClass = 'CLASS_III';
  const rationale = [];

  if (deathsReported > 0) {
    recallClass = 'CLASS_I';
    rationale.push(`DEATH_REPORTED_OVERRIDE (${deathsReported} fatality/fatalities reported)`);
  } else if (severity === 'FATAL_OR_PERMANENT' && probability !== 'REMOTE') {
    recallClass = 'CLASS_I';
    rationale.push(`FATAL_OR_PERMANENT severity with ${probability} probability triggers Class I`);
  } else if (severity === 'FATAL_OR_PERMANENT' && probability === 'REMOTE' && vulnerablePopulation) {
    recallClass = 'CLASS_II';
    rationale.push('Remote fatal hazard affecting vulnerable population escalated to Class II');
  } else if (severity === 'SERIOUS_REVERSIBLE' || injuriesReported > 0) {
    recallClass = 'CLASS_II';
    rationale.push(
      injuriesReported > 0
        ? `Confirmed injuries (${injuriesReported}) require Class II correction/removal`
        : 'Serious but medically reversible health consequence triggers Class II'
    );
  } else {
    recallClass = 'CLASS_III';
    rationale.push('Unlikely to cause adverse health consequences (quality/labeling violation -> Class III)');
  }

  const requiredEffectivenessLevel =
    recallClass === 'CLASS_I' ? 'LEVEL_A' : recallClass === 'CLASS_II' ? 'LEVEL_B' : 'LEVEL_C';
  const recommendedDepth =
    recallClass === 'CLASS_I'
      ? authorityCode === 'FDA_21CFR806'
        ? 'USER_FACILITY'
        : 'CONSUMER'
      : recallClass === 'CLASS_II'
        ? 'RETAIL'
        : 'WHOLESALE';
  const statutoryClockHours = authority.clocksHours[recallClass];
  const publicPressReleaseRequired = recallClass === 'CLASS_I';

  const scorePoints =
    (severity === 'FATAL_OR_PERMANENT' ? 60 : severity === 'SERIOUS_REVERSIBLE' ? 35 : 10) +
    (probability === 'HIGH' ? 30 : probability === 'MODERATE' ? 20 : probability === 'LOW' ? 10 : 5) +
    (vulnerablePopulation ? 10 : 0) +
    Math.min(20, deathsReported * 20 + injuriesReported * 5);

  return {
    authority: authority.code,
    region: authority.region,
    statute: authority.statute,
    severity,
    probability,
    vulnerablePopulation,
    deathsReported,
    injuriesReported,
    hheRiskScore: Math.min(100, scorePoints),
    recallClass,
    requiredEffectivenessLevel,
    minEffectivenessBps: EFFECTIVENESS_LEVELS[requiredEffectivenessLevel].minResponseBps,
    minMassBalanceBps: MASS_BALANCE_FLOORS_BPS[recallClass],
    recommendedDepth,
    statutoryClockHours,
    publicPressReleaseRequired,
    rationale,
  };
}

function lintRecallStrategy(plan = {}) {
  const issues = [];
  const recallClass = String(plan.recallClass || 'CLASS_III').toUpperCase();
  const level = String(plan.effectivenessLevel || 'LEVEL_C').toUpperCase();
  const depth = String(plan.recallDepth || 'WHOLESALE').toUpperCase();
  const clockHours = Number(plan.agencyReportSlaHours ?? 240);
  const publicPressRelease = Boolean(plan.publicPressRelease);
  const subRecallInstructions = plan.subRecallInstructions !== false;

  if (!EFFECTIVENESS_LEVELS[level]) {
    issues.push({
      code: 'INVALID_EFFECTIVENESS_LEVEL',
      severity: 'BLOCKER',
      message: `Unknown effectiveness check level: ${level}`,
    });
  }
  if (!VALID_DEPTHS.has(depth)) {
    issues.push({
      code: 'INVALID_RECALL_DEPTH',
      severity: 'BLOCKER',
      message: `Unknown recall depth: ${depth}`,
    });
  }

  if (recallClass === 'CLASS_I') {
    if (level !== 'LEVEL_A') {
      issues.push({
        code: 'CLASS_I_LEVEL_DOWNGRADE',
        severity: 'BLOCKER',
        message: `Class I recall requires LEVEL_A (100% effectiveness verification); ${level} is illegal under FDA 21 CFR 7.42 / EU MDR.`,
      });
    }
    if (!publicPressRelease) {
      issues.push({
        code: 'CLASS_I_MISSING_PUBLIC_ALERT',
        severity: 'BLOCKER',
        message: 'Class I life-threatening recall cannot suppress mandatory public press release / consumer warning.',
      });
    }
    if (depth !== 'CONSUMER' && depth !== 'USER_FACILITY') {
      issues.push({
        code: 'CLASS_I_DEPTH_TOO_SHALLOW',
        severity: 'BLOCKER',
        message: `Class I recall depth must be CONSUMER or USER_FACILITY (got ${depth}).`,
      });
    }
    if (!Number.isFinite(clockHours) || clockHours > 24) {
      issues.push({
        code: 'CLASS_I_CLOCK_EXCEEDED',
        severity: 'BLOCKER',
        message: `Class I initial regulatory notification SLA cannot exceed 24 hours (got ${clockHours}h).`,
      });
    }
  } else if (recallClass === 'CLASS_II') {
    if (level === 'LEVEL_D' || level === 'LEVEL_E') {
      issues.push({
        code: 'CLASS_II_WEAK_EFFECTIVENESS',
        severity: 'BLOCKER',
        message: `Class II recall requires at least LEVEL_B/LEVEL_C effectiveness checks (got ${level}).`,
      });
    }
  }

  if ((depth === 'WHOLESALE' || depth === 'RETAIL') && !subRecallInstructions) {
    issues.push({
      code: 'SUB_RECALL_OMITTED',
      severity: 'BLOCKER',
      message: 'Wholesale/Retail recall strategy must include mandatory distributor sub-recall cascade instructions.',
    });
  }

  return {
    passed: issues.length === 0,
    issueCount: issues.length,
    issues,
  };
}

function createRecall(state, actor, input = {}) {
  if (!Array.isArray(state.recalls)) state.recalls = [];
  const recallCode = String(input.recallCode || '').trim().toUpperCase();
  if (!recallCode) {
    const err = new Error('recallCode is required');
    err.status = 400;
    err.code = 'RECALL_CODE_REQUIRED';
    throw err;
  }
  if (state.recalls.some((r) => r.recallCode === recallCode)) {
    const err = new Error(`Recall code already exists: ${recallCode}`);
    err.status = 409;
    err.code = 'DUPLICATE_RECALL_CODE';
    throw err;
  }

  const sku = String(input.sku || '').trim().toUpperCase();
  const productName = String(input.productName || '').trim();
  const defectSummary = String(input.defectSummary || '').trim();
  if (!sku || !productName || !defectSummary) {
    const err = new Error('sku, productName, and defectSummary are required');
    err.status = 400;
    err.code = 'MISSING_RECALL_FIELDS';
    throw err;
  }

  const hhe = evaluateHealthHazard({
    authority: input.authority || 'FDA_21CFR7',
    severity: input.severity || 'SERIOUS_REVERSIBLE',
    probability: input.probability || 'MODERATE',
    vulnerablePopulation: Boolean(input.vulnerablePopulation),
    deathsReported: input.deathsReported ?? 0,
    injuriesReported: input.injuriesReported ?? 0,
  });

  const effectivenessLevel = String(input.effectivenessLevel || hhe.requiredEffectivenessLevel).toUpperCase();
  const recallDepth = String(input.recallDepth || hhe.recommendedDepth).toUpperCase();
  const publicPressRelease =
    input.publicPressRelease !== undefined ? Boolean(input.publicPressRelease) : hhe.publicPressReleaseRequired;
  const agencyReportSlaHours =
    input.agencyReportSlaHours !== undefined ? Number(input.agencyReportSlaHours) : hhe.statutoryClockHours;
  const subRecallInstructions = input.subRecallInstructions !== false;

  const lint = lintRecallStrategy({
    recallClass: hhe.recallClass,
    effectivenessLevel,
    recallDepth,
    publicPressRelease,
    agencyReportSlaHours,
    subRecallInstructions,
  });

  if (!lint.passed) {
    const err = new Error(`Recall strategy failed regulatory lint: ${lint.issues.map((i) => i.code).join(', ')}`);
    err.status = 409;
    err.code = 'STRATEGY_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }

  const region = String(input.region || hhe.region).trim().toUpperCase();
  const nowIso = new Date().toISOString();
  const recall = {
    id: input.id || randomId('rcl'),
    recallCode,
    sku,
    productName,
    defectSummary,
    region,
    authority: hhe.authority,
    statute: hhe.statute,
    recallClass: hhe.recallClass,
    hhe,
    effectivenessLevel,
    minEffectivenessBps: EFFECTIVENESS_LEVELS[effectivenessLevel].minResponseBps,
    minMassBalanceBps: hhe.minMassBalanceBps,
    recallDepth,
    publicPressRelease,
    agencyReportSlaHours,
    subRecallInstructions,
    status: 'DRAFT_HHE_PENDING_APPROVAL',
    createdBy: actorLabel(actor),
    createdByIdentity: actorIdentity(actor),
    createdAt: nowIso,
    launchedAt: null,
    launchedBy: null,
    launchCertificate: null,
    closedAt: null,
    closedBy: null,
    closureCertificate: null,
  };

  state.recalls.push(recall);
  appendAudit(state, {
    action: 'recall.draft_created',
    actor,
    region: recall.region,
    targetId: recall.id,
    details: {
      recallCode: recall.recallCode,
      sku: recall.sku,
      recallClass: recall.recallClass,
      authority: recall.authority,
      effectivenessLevel: recall.effectivenessLevel,
    },
  });
  return recall;
}

function approveAndLaunchRecall(state, actor, recallId, input = {}) {
  const recall = (state.recalls || []).find((r) => r.id === recallId);
  if (!recall) {
    const err = new Error('Recall not found');
    err.status = 404;
    err.code = 'RECALL_NOT_FOUND';
    throw err;
  }
  if (recall.status === 'TERMINATED_CLOSED') {
    const err = new Error('Recall is already terminated and locked');
    err.status = 423;
    err.code = 'RECALL_CLOSED';
    throw err;
  }
  if (recall.status === 'ACTIVE_RECALL') {
    const err = new Error('Recall is already active and launched');
    err.status = 409;
    err.code = 'RECALL_ALREADY_ACTIVE';
    throw err;
  }

  const approverId = actorIdentity(actor);
  if (approverId === recall.createdByIdentity) {
    const err = new Error('Dual-Control SoD violation: HHE author cannot self-approve recall launch');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const nowIso = input.launchedAt || new Date().toISOString();
  const launchDeadlineIso = new Date(Date.parse(nowIso) + recall.agencyReportSlaHours * 3600 * 1000).toISOString();
  const cert = signCertificate(state, 'RFLC1', {
    recallId: recall.id,
    recallCode: recall.recallCode,
    sku: recall.sku,
    region: recall.region,
    authority: recall.authority,
    recallClass: recall.recallClass,
    hheRiskScore: recall.hhe.hheRiskScore,
    effectivenessLevel: recall.effectivenessLevel,
    recallDepth: recall.recallDepth,
    statutoryDeadlineAt: launchDeadlineIso,
    authoredBy: recall.createdBy,
    approvedBy: actorLabel(actor),
    notes: String(input.notes || 'Independent QA/Regulatory HHE approval & recall launch'),
  });

  recall.status = 'ACTIVE_RECALL';
  recall.launchedAt = nowIso;
  recall.statutoryDeadlineAt = launchDeadlineIso;
  recall.launchedBy = actorLabel(actor);
  recall.launchedByIdentity = approverId;
  recall.launchCertificate = cert;

  appendAudit(state, {
    action: 'recall.launched_certified',
    actor,
    region: recall.region,
    targetId: recall.id,
    details: {
      recallCode: recall.recallCode,
      recallClass: recall.recallClass,
      statutoryDeadlineAt: launchDeadlineIso,
      kid: cert.kid,
    },
  });
  return recall;
}

module.exports = {
  REGULATORY_AUTHORITIES,
  EFFECTIVENESS_LEVELS,
  MASS_BALANCE_FLOORS_BPS,
  evaluateHealthHazard,
  lintRecallStrategy,
  createRecall,
  approveAndLaunchRecall,
};
