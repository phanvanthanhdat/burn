'use strict';

const crypto = require('node:crypto');
const { appendAudit, actorLabel } = require('./security');

const VALID_COSO_COMPONENTS = new Set([
  'CONTROL_ENVIRONMENT',
  'RISK_ASSESSMENT',
  'CONTROL_ACTIVITIES',
  'INFORMATION_COMMUNICATION',
  'MONITORING',
]);

const VALID_PROCESSES = new Set([
  'O2C_REVENUE',
  'P2P_PROCUREMENT',
  'R2R_CLOSE',
  'PAYROLL_EQUITY',
  'TREASURY_CASH',
  'ITGC_ACCESS_CHANGE',
  'ENTITY_LEVEL_ELC',
]);

const VALID_ASSERTIONS = new Set([
  'EXISTENCE_OCCURRENCE',
  'COMPLETENESS',
  'VALUATION_ALLOCATION',
  'RIGHTS_OBLIGATIONS',
  'PRESENTATION_DISCLOSURE',
]);

const VALID_CONTROL_TYPES = new Set(['MANUAL', 'IT_DEPENDENT_MANUAL', 'AUTOMATED', 'ITGC']);
const VALID_FREQUENCIES = new Set(['ANNUAL', 'QUARTERLY', 'MONTHLY', 'WEEKLY', 'DAILY', 'MULTIPLE_DAILY', 'AUTOMATED']);
const VALID_RISK_RATINGS = new Set(['LOW', 'MODERATE', 'HIGH']);
const VALID_BENCHMARKS = new Set(['PRETAX_INCOME', 'REVENUE', 'TOTAL_ASSETS']);

function mulBpsExact(amountCents, bps) {
  const bigAmt = BigInt(Math.trunc(Number(amountCents || 0)));
  const bigBps = BigInt(Math.trunc(Number(bps || 0)));
  const half = bigAmt >= 0n ? 5000n : -5000n;
  return Number((bigAmt * bigBps + half) / 10000n);
}

function computeMateriality(input = {}) {
  const benchmark = String(input.benchmark || 'REVENUE').toUpperCase();
  if (!VALID_BENCHMARKS.has(benchmark)) {
    const err = new Error(`Unsupported materiality benchmark: ${benchmark}`);
    err.status = 400;
    err.code = 'INVALID_MATERIALITY_BENCHMARK';
    throw err;
  }
  const baseCents = Math.trunc(Number(input.baseCents || 0));
  if (!Number.isFinite(baseCents) || baseCents <= 0) {
    const err = new Error('Materiality baseCents must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_MATERIALITY_BASE';
    throw err;
  }
  const defaultOmBps = benchmark === 'PRETAX_INCOME' ? 500 : 100; // 5.00% pretax income, 1.00% revenue/assets
  const overallBps = Math.trunc(Number(input.overallBps || defaultOmBps));
  const performanceRatioBps = Math.trunc(Number(input.performanceRatioBps || 7500)); // 75% of OM
  const sadRatioBps = Math.trunc(Number(input.sadRatioBps || 500)); // 5% of OM

  if (overallBps <= 0 || overallBps > 2000) {
    const err = new Error('overallBps must be between 1 and 2000 (0.01% - 20.00%)');
    err.status = 400;
    err.code = 'INVALID_OVERALL_BPS';
    throw err;
  }
  if (performanceRatioBps < 5000 || performanceRatioBps > 9000) {
    const err = new Error('performanceRatioBps must be between 5000 (50%) and 9000 (90%) of Overall Materiality');
    err.status = 400;
    err.code = 'INVALID_PERFORMANCE_RATIO_BPS';
    throw err;
  }
  if (sadRatioBps < 100 || sadRatioBps > 1000) {
    const err = new Error('sadRatioBps must be between 100 (1%) and 1000 (10%) of Overall Materiality');
    err.status = 400;
    err.code = 'INVALID_SAD_RATIO_BPS';
    throw err;
  }

  const overallMaterialityCents = mulBpsExact(baseCents, overallBps);
  const performanceMaterialityCents = mulBpsExact(overallMaterialityCents, performanceRatioBps);
  const sadThresholdCents = mulBpsExact(overallMaterialityCents, sadRatioBps);

  return {
    period: String(input.period || '2026-FY').trim(),
    benchmark,
    baseCents,
    overallBps,
    performanceRatioBps,
    sadRatioBps,
    overallMaterialityCents,
    performanceMaterialityCents,
    sadThresholdCents,
    updatedAt: new Date().toISOString(),
  };
}

function getPeriodMateriality(state, period = '2026-FY') {
  const matMap = state.materiality || {};
  if (matMap[period]) return matMap[period];
  const keys = Object.keys(matMap);
  if (keys.length > 0) return matMap[keys[0]];
  // Fallback computed from aggregate entities
  const totalRev = (state.entities || []).reduce((acc, e) => acc + Math.trunc(Number(e.revenueCents || 0)), 0) || 10000000000;
  return computeMateriality({ period, benchmark: 'REVENUE', baseCents: totalRev, overallBps: 100 });
}

function setPeriodMateriality(state, input, actor = 'system') {
  if (!state.materiality) state.materiality = {};
  const computed = computeMateriality(input);
  computed.updatedBy = actorLabel(actor);
  state.materiality[computed.period] = computed;

  // Re-evaluate FSLA scoping against updated PM
  for (const acc of state.accounts || []) {
    if (!acc.period || acc.period === computed.period) {
      acc.inScope = evaluateAccountInScope(acc, computed.performanceMaterialityCents);
    }
  }

  appendAudit(state, {
    action: 'materiality.updated',
    actor,
    targetId: computed.period,
    details: {
      benchmark: computed.benchmark,
      overallMaterialityCents: computed.overallMaterialityCents,
      performanceMaterialityCents: computed.performanceMaterialityCents,
      sadThresholdCents: computed.sadThresholdCents,
    },
  });
  return computed;
}

function evaluateAccountInScope(account, performanceMaterialityCents) {
  const absBalance = Math.abs(Math.trunc(Number(account.balanceCents || 0)));
  const quantitative = absBalance >= performanceMaterialityCents;
  const qualitative = Boolean(account.fraudRisk || account.complexAccounting || account.relatedPartyFlag);
  return quantitative || qualitative;
}

function createEntity(state, input, actor = 'system') {
  const name = String(input.name || '').trim();
  const country = String(input.country || 'US').trim().toUpperCase();
  if (!name) {
    const err = new Error('Entity name is required');
    err.status = 400;
    err.code = 'MISSING_ENTITY_NAME';
    throw err;
  }
  const entity = {
    id: input.id || `ent_${crypto.randomBytes(4).toString('hex')}`,
    name,
    country,
    erpSystem: String(input.erpSystem || 'NetSuite').trim(),
    revenueCents: Math.trunc(Number(input.revenueCents || 0)),
    pretaxIncomeCents: Math.trunc(Number(input.pretaxIncomeCents || 0)),
    totalAssetsCents: Math.trunc(Number(input.totalAssetsCents || 0)),
    inScopeTier: String(input.inScopeTier || 'FULL_SCOPE').toUpperCase(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.entities)) state.entities = [];
  state.entities.push(entity);
  appendAudit(state, {
    action: 'entity.created',
    actor,
    entityId: entity.id,
    targetId: entity.id,
    details: { name: entity.name, country: entity.country, inScopeTier: entity.inScopeTier },
  });
  return entity;
}

function createAccount(state, input, actor = 'system') {
  const code = String(input.code || '').trim();
  const name = String(input.name || '').trim();
  const entityId = String(input.entityId || '').trim();
  if (!code || !name || !entityId) {
    const err = new Error('Account code, name, and entityId are required');
    err.status = 400;
    err.code = 'INVALID_ACCOUNT_INPUT';
    throw err;
  }
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) {
    const err = new Error(`Entity not found: ${entityId}`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  const period = String(input.period || '2026-FY').trim();
  const mat = getPeriodMateriality(state, period);
  const assertions = Array.isArray(input.assertions)
    ? input.assertions.map((a) => String(a).toUpperCase()).filter((a) => VALID_ASSERTIONS.has(a))
    : ['EXISTENCE_OCCURRENCE', 'COMPLETENESS'];
  const account = {
    id: input.id || `fsla_${crypto.randomBytes(4).toString('hex')}`,
    code,
    name,
    entityId,
    period,
    balanceCents: Math.trunc(Number(input.balanceCents || 0)),
    fraudRisk: Boolean(input.fraudRisk),
    complexAccounting: Boolean(input.complexAccounting),
    relatedPartyFlag: Boolean(input.relatedPartyFlag),
    assertions: assertions.length > 0 ? assertions : ['EXISTENCE_OCCURRENCE'],
    inScope: false,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  account.inScope = evaluateAccountInScope(account, mat.performanceMaterialityCents);
  if (!Array.isArray(state.accounts)) state.accounts = [];
  state.accounts.push(account);
  appendAudit(state, {
    action: 'account.created',
    actor,
    entityId: account.entityId,
    targetId: account.id,
    details: { code: account.code, balanceCents: account.balanceCents, inScope: account.inScope },
  });
  return account;
}

/**
 * Zero-eval static Risk & Control Matrix (RCM) linter aligned with PCAOB AS 2201 & COSO 2013.
 */
function lintControl(state, candidate) {
  const issues = [];
  const warnings = [];

  const title = String(candidate.title || '').trim();
  const controlType = String(candidate.controlType || 'MANUAL').toUpperCase();
  const frequency = String(candidate.frequency || 'MONTHLY').toUpperCase();
  const riskRating = String(candidate.riskRating || 'MODERATE').toUpperCase();
  const cosoComponent = String(candidate.cosoComponent || 'CONTROL_ACTIVITIES').toUpperCase();
  const processArea = String(candidate.processArea || 'R2R_CLOSE').toUpperCase();
  const isKey = candidate.isKey !== false;
  const ownerEmail = String(candidate.ownerEmail || '').trim().toLowerCase();
  const reviewerEmail = String(candidate.reviewerEmail || '').trim().toLowerCase();
  const assertions = Array.isArray(candidate.assertions) ? candidate.assertions.map((a) => String(a).toUpperCase()) : [];
  const itgcDeps = Array.isArray(candidate.itgcDependencyIds) ? candidate.itgcDependencyIds : [];

  if (!title || title.length < 6) {
    issues.push({ code: 'RCM_TITLE_TOO_SHORT', severity: 'ERROR', message: 'Control title must be at least 6 characters' });
  }
  if (!VALID_CONTROL_TYPES.has(controlType)) {
    issues.push({ code: 'RCM_INVALID_TYPE', severity: 'ERROR', message: `Invalid controlType: ${controlType}` });
  }
  if (!VALID_FREQUENCIES.has(frequency)) {
    issues.push({ code: 'RCM_INVALID_FREQUENCY', severity: 'ERROR', message: `Invalid frequency: ${frequency}` });
  }
  if (!VALID_RISK_RATINGS.has(riskRating)) {
    issues.push({ code: 'RCM_INVALID_RISK', severity: 'ERROR', message: `Invalid riskRating: ${riskRating}` });
  }
  if (!VALID_COSO_COMPONENTS.has(cosoComponent)) {
    issues.push({ code: 'RCM_INVALID_COSO', severity: 'ERROR', message: `Invalid COSO component: ${cosoComponent}` });
  }
  if (!VALID_PROCESSES.has(processArea)) {
    issues.push({ code: 'RCM_INVALID_PROCESS', severity: 'ERROR', message: `Invalid processArea: ${processArea}` });
  }
  if (!ownerEmail || !reviewerEmail) {
    issues.push({ code: 'RCM_MISSING_OWNERSHIP', severity: 'ERROR', message: 'Both ownerEmail and independent reviewerEmail are required' });
  } else if (ownerEmail === reviewerEmail) {
    issues.push({
      code: 'RCM_SOD_SELF_REVIEW',
      severity: 'ERROR',
      message: 'Segregation of Duties violation: control ownerEmail cannot equal reviewerEmail',
    });
  }

  if (controlType !== 'ITGC' && isKey) {
    if (assertions.length === 0 || assertions.some((a) => !VALID_ASSERTIONS.has(a))) {
      issues.push({
        code: 'RCM_ASSERTIONS_REQUIRED',
        severity: 'ERROR',
        message: 'Key financial controls must map to at least one valid PCAOB assertion',
      });
    }
    if (!candidate.accountId) {
      issues.push({
        code: 'RCM_ACCOUNT_LINK_REQUIRED',
        severity: 'ERROR',
        message: 'Key financial controls must link to a Financial Statement Line Account (accountId)',
      });
    }
  }

  if (controlType === 'AUTOMATED' || controlType === 'IT_DEPENDENT_MANUAL') {
    if (!candidate.ipeSourceReport || String(candidate.ipeSourceReport).trim().length < 3) {
      issues.push({
        code: 'RCM_IPE_SOURCE_REQUIRED',
        severity: 'ERROR',
        message: 'Automated and IT-Dependent Manual controls must specify ipeSourceReport for PCAOB IPE completeness/accuracy verification',
      });
    }
    if (itgcDeps.length === 0) {
      issues.push({
        code: 'RCM_ITGC_DEPENDENCY_REQUIRED',
        severity: 'ERROR',
        message: 'Automated and IT-Dependent Manual controls must declare at least one ITGC dependency (itgcDependencyIds)',
      });
    } else if (state && Array.isArray(state.controls)) {
      for (const depId of itgcDeps) {
        const dep = state.controls.find((c) => c.id === depId);
        if (!dep || dep.controlType !== 'ITGC') {
          issues.push({
            code: 'RCM_INVALID_ITGC_REF',
            severity: 'ERROR',
            message: `Referenced ITGC dependency does not exist or is not an ITGC control: ${depId}`,
          });
        }
      }
    }
  }

  if (controlType === 'AUTOMATED' && frequency !== 'AUTOMATED') {
    warnings.push({
      code: 'RCM_AUTOMATED_FREQUENCY_HINT',
      severity: 'WARN',
      message: 'Automated controls typically use frequency AUTOMATED to qualify for PCAOB Test of One when ITGCs are effective',
    });
  }

  // Management Review Control (MRC) precision check vs Performance Materiality
  const mat = state ? getPeriodMateriality(state, candidate.period || '2026-FY') : null;
  if (candidate.isManagementReviewControl && mat) {
    const precision = Math.trunc(Number(candidate.precisionCents || 0));
    if (precision <= 0) {
      issues.push({
        code: 'RCM_MRC_PRECISION_REQUIRED',
        severity: 'ERROR',
        message: 'PCAOB AS 2201 Management Review Controls (MRC) require an explicit investigation threshold (precisionCents > 0)',
      });
    } else if (precision > mat.performanceMaterialityCents) {
      issues.push({
        code: 'RCM_MRC_PRECISION_EXCEEDS_PM',
        severity: 'ERROR',
        message: `MRC precisionCents (${precision}) exceeds Performance Materiality (${mat.performanceMaterialityCents}) and cannot prevent/detect a material misstatement`,
      });
    }
  }

  return {
    valid: issues.length === 0,
    issueCount: issues.length,
    warningCount: warnings.length,
    issues,
    warnings,
  };
}

function createControl(state, input, actor = 'system') {
  const entityId = String(input.entityId || '').trim();
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) {
    const err = new Error(`Entity not found: ${entityId}`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }

  const lint = lintControl(state, input);
  if (!lint.valid) {
    const err = new Error(`RCM control failed static lint: ${lint.issues.map((i) => i.code).join(', ')}`);
    err.status = 409;
    err.code = 'RCM_LINT_FAILED';
    err.details = lint;
    throw err;
  }

  const control = {
    id: input.id || `CTL-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
    code: String(input.code || input.id || `CTL-${crypto.randomBytes(3).toString('hex').toUpperCase()}`).trim(),
    title: String(input.title).trim(),
    description: String(input.description || '').trim(),
    entityId,
    accountId: input.accountId || null,
    period: String(input.period || '2026-FY').trim(),
    processArea: String(input.processArea || 'R2R_CLOSE').toUpperCase(),
    cosoComponent: String(input.cosoComponent || 'CONTROL_ACTIVITIES').toUpperCase(),
    controlType: String(input.controlType || 'MANUAL').toUpperCase(),
    frequency: String(input.frequency || 'MONTHLY').toUpperCase(),
    riskRating: String(input.riskRating || 'MODERATE').toUpperCase(),
    nature: String(input.nature || 'DETECTIVE').toUpperCase(), // PREVENTIVE | DETECTIVE
    isKey: input.isKey !== false,
    isManagementReviewControl: Boolean(input.isManagementReviewControl),
    precisionCents: Math.trunc(Number(input.precisionCents || 0)),
    assertions: Array.isArray(input.assertions) ? input.assertions.map((a) => String(a).toUpperCase()) : [],
    ipeSourceReport: input.ipeSourceReport ? String(input.ipeSourceReport).trim() : null,
    itgcDependencyIds: Array.isArray(input.itgcDependencyIds) ? [...input.itgcDependencyIds] : [],
    ownerEmail: String(input.ownerEmail).trim().toLowerCase(),
    reviewerEmail: String(input.reviewerEmail).trim().toLowerCase(),
    status: 'ACTIVE',
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.controls)) state.controls = [];
  state.controls.push(control);
  appendAudit(state, {
    action: 'control.created',
    actor,
    entityId: control.entityId,
    targetId: control.id,
    details: {
      code: control.code,
      controlType: control.controlType,
      frequency: control.frequency,
      riskRating: control.riskRating,
      isKey: control.isKey,
    },
  });
  return { control, lint };
}

module.exports = {
  VALID_COSO_COMPONENTS,
  VALID_PROCESSES,
  VALID_ASSERTIONS,
  VALID_CONTROL_TYPES,
  VALID_FREQUENCIES,
  VALID_RISK_RATINGS,
  mulBpsExact,
  computeMateriality,
  getPeriodMateriality,
  setPeriodMateriality,
  evaluateAccountInScope,
  createEntity,
  createAccount,
  lintControl,
  createControl,
};
