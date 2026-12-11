'use strict';

const { randomId, divRoundHalfUp, appendAudit, actorLabel } = require('./security');

const US_STATE_CODES = new Set([
  'AL', 'AK', 'AZ', 'AR', 'CA', 'CO', 'CT', 'DE', 'DC', 'FL',
  'GA', 'HI', 'ID', 'IL', 'IN', 'IA', 'KS', 'KY', 'LA', 'ME',
  'MD', 'MA', 'MI', 'MN', 'MS', 'MO', 'MT', 'NE', 'NV', 'NH',
  'NJ', 'NM', 'NY', 'NC', 'ND', 'OH', 'OK', 'OR', 'PA', 'RI',
  'SC', 'SD', 'TN', 'TX', 'UT', 'VT', 'VA', 'WA', 'WV', 'WI', 'WY',
]);

const VALID_NAUPA_CODES = new Set([
  'CK01', // Payroll / Wages
  'CK15', // Vendor / Accounts Payable Checks
  'MS08', // Accounts Payable / Customer Credit Balances
  'MS09', // Customer Overpayments / Unclaimed Refunds
  'SD01', // Stored-Value / Gift Cards
  'SC01', // Dividends / Equity Distributions
  'AC01', // Checking / Stored Wallet Balances
]);

// Authentic US State Unclaimed Property Rules (RUUPA / State Statutes)
const STATE_STATUTORY_RULES = {
  DE: {
    stateCode: 'DE',
    stateName: 'Delaware',
    statuteCitation: '12 Del. C. §1130 et seq. (Delaware Escheats Law)',
    filingCycle: 'SPRING',
    filingMonthDay: '03-01', // March 1 for general corporate holders
    dormancyYears: { CK01: 1, CK15: 5, MS08: 5, MS09: 5, SD01: 5, SC01: 5, AC01: 5 },
    ddThresholdCents: 5000, // $50
    ddCertifiedThresholdCents: null,
    ddMinDaysBeforeFiling: 60,
    ddMaxDaysBeforeFiling: 120,
    aggregateLimitCents: 5000, // <$50
    giftCardExempt: false, // DE requires reporting unredeemed gift cards (at cost/net margin rule)
    b2bExempt: false, // DE has NO B2B exemption!
    negativeReportRequired: true,
    annualInterestBps: 600, // 0.5%/mo (~6%/yr) statutory interest
    latePenaltyBps: 2500, // Up to 25% penalty (5%/mo cap 25%)
  },
  CA: {
    stateCode: 'CA',
    stateName: 'California',
    statuteCitation: 'Cal. Civ. Proc. Code §1500 et seq. (California UPL)',
    filingCycle: 'FALL',
    filingMonthDay: '11-01', // Notice Report Oct 31 / Nov 1
    dormancyYears: { CK01: 1, CK15: 3, MS08: 3, MS09: 3, SD01: 0, SC01: 3, AC01: 3 },
    ddThresholdCents: 5000, // $50
    ddCertifiedThresholdCents: null,
    ddMinDaysBeforeFiling: 180, // CA requires notice 6–12 months before Notice Report!
    ddMaxDaysBeforeFiling: 365,
    aggregateLimitCents: 2500, // <$25
    giftCardExempt: true, // Cal. Civ. Code §1749.5 exempts gift cards without expiration
    b2bExempt: false,
    negativeReportRequired: true,
    annualInterestBps: 1200, // 12% per annum statutory interest
    latePenaltyBps: 2500,
  },
  NY: {
    stateCode: 'NY',
    stateName: 'New York',
    statuteCitation: 'N.Y. Aband. Prop. Law §101 et seq. (NY APL)',
    filingCycle: 'SPRING',
    filingMonthDay: '03-10', // March 10 for general corporations
    dormancyYears: { CK01: 3, CK15: 3, MS08: 3, MS09: 3, SD01: 5, SC01: 3, AC01: 3 },
    ddThresholdCents: 2000, // $20 first-class mail
    ddCertifiedThresholdCents: 100000, // >= $1,000 requires Certified Mail w/ Return Receipt!
    ddMinDaysBeforeFiling: 60,
    ddMaxDaysBeforeFiling: 90,
    aggregateLimitCents: 2000, // <$20
    giftCardExempt: false,
    b2bExempt: false,
    negativeReportRequired: true,
    annualInterestBps: 1000, // 10% statutory interest
    latePenaltyBps: 2500,
  },
  TX: {
    stateCode: 'TX',
    stateName: 'Texas',
    statuteCitation: 'Tex. Prop. Code Ch. 72–74',
    filingCycle: 'SUMMER',
    filingMonthDay: '07-01', // July 1
    dormancyYears: { CK01: 1, CK15: 3, MS08: 3, MS09: 3, SD01: 0, SC01: 3, AC01: 3 },
    ddThresholdCents: 25000, // $250 statutory due-diligence threshold
    ddCertifiedThresholdCents: null,
    ddMinDaysBeforeFiling: 60,
    ddMaxDaysBeforeFiling: 120,
    aggregateLimitCents: 2500, // <$25
    giftCardExempt: true,
    b2bExempt: false,
    negativeReportRequired: true,
    annualInterestBps: 1000, // 10% statutory interest
    latePenaltyBps: 1000, // 5% + 5% = 10% penalty
  },
  IL: {
    stateCode: 'IL',
    stateName: 'Illinois',
    statuteCitation: '765 ILCS 1026 (Illinois RUUPA)',
    filingCycle: 'FALL',
    filingMonthDay: '11-01',
    dormancyYears: { CK01: 1, CK15: 3, MS08: 3, MS09: 3, SD01: 0, SC01: 3, AC01: 3 },
    ddThresholdCents: 5000, // $50
    ddCertifiedThresholdCents: 100000, // >=$1,000 securities/certified notice rule
    ddMinDaysBeforeFiling: 60,
    ddMaxDaysBeforeFiling: 365,
    aggregateLimitCents: 500, // <$5 (Illinois has very low $5 aggregate cap!)
    giftCardExempt: true,
    b2bExempt: false, // IL repealed B2B exemption under RUUPA
    negativeReportRequired: true,
    annualInterestBps: 1200, // 1%/month
    latePenaltyBps: 2500,
  },
  OH: {
    stateCode: 'OH',
    stateName: 'Ohio',
    statuteCitation: 'Ohio Rev. Code Ch. 169',
    filingCycle: 'FALL',
    filingMonthDay: '11-01',
    dormancyYears: { CK01: 1, CK15: 5, MS08: 5, MS09: 5, SD01: 0, SC01: 5, AC01: 5 },
    ddThresholdCents: 5000,
    ddCertifiedThresholdCents: 100000, // >=$1,000 certified mail
    ddMinDaysBeforeFiling: 30,
    ddMaxDaysBeforeFiling: 120,
    aggregateLimitCents: 5000,
    giftCardExempt: true,
    b2bExempt: true, // Ohio statutory B2B exemption (ORC §169.01(B)(2))!
    negativeReportRequired: true,
    annualInterestBps: 1200,
    latePenaltyBps: 2500,
  },
  FL: {
    stateCode: 'FL',
    stateName: 'Florida',
    statuteCitation: 'Fla. Stat. Ch. 717',
    filingCycle: 'SPRING',
    filingMonthDay: '04-30',
    dormancyYears: { CK01: 1, CK15: 5, MS08: 5, MS09: 5, SD01: 0, SC01: 5, AC01: 5 },
    ddThresholdCents: 5000,
    ddCertifiedThresholdCents: null,
    ddMinDaysBeforeFiling: 60,
    ddMaxDaysBeforeFiling: 120,
    aggregateLimitCents: 1000, // <$10
    giftCardExempt: true,
    b2bExempt: false,
    negativeReportRequired: true,
    annualInterestBps: 1200,
    latePenaltyBps: 2500,
  },
  WA: {
    stateCode: 'WA',
    stateName: 'Washington',
    statuteCitation: 'RCW 63.30 (Washington RUUPA)',
    filingCycle: 'FALL',
    filingMonthDay: '11-01',
    dormancyYears: { CK01: 1, CK15: 3, MS08: 3, MS09: 3, SD01: 0, SC01: 3, AC01: 3 },
    ddThresholdCents: 7500, // $75
    ddCertifiedThresholdCents: null,
    ddMinDaysBeforeFiling: 60,
    ddMaxDaysBeforeFiling: 180,
    aggregateLimitCents: 5000,
    giftCardExempt: true,
    b2bExempt: false,
    negativeReportRequired: false,
    annualInterestBps: 1200,
    latePenaltyBps: 2500,
  },
};

function getStateRule(state, stateCode) {
  const code = String(stateCode || 'DE').trim().toUpperCase();
  const custom = (state?.customRules || []).find((r) => r.stateCode === code && r.status === 'PUBLISHED');
  if (custom) return custom;
  if (STATE_STATUTORY_RULES[code]) return STATE_STATUTORY_RULES[code];
  // Default RUUPA baseline for any other US state
  return {
    stateCode: US_STATE_CODES.has(code) ? code : 'DE',
    stateName: US_STATE_CODES.has(code) ? `US-${code} (RUUPA Default)` : 'Delaware (Domicile Fallback)',
    statuteCitation: '2016 Revised Uniform Unclaimed Property Act (RUUPA Baseline)',
    filingCycle: 'FALL',
    filingMonthDay: '11-01',
    dormancyYears: { CK01: 1, CK15: 3, MS08: 3, MS09: 3, SD01: 0, SC01: 3, AC01: 3 },
    ddThresholdCents: 5000,
    ddCertifiedThresholdCents: null,
    ddMinDaysBeforeFiling: 60,
    ddMaxDaysBeforeFiling: 180,
    aggregateLimitCents: 5000,
    giftCardExempt: true,
    b2bExempt: false,
    negativeReportRequired: false,
    annualInterestBps: 1200,
    latePenaltyBps: 2500,
  };
}

function addYearsIso(isoDate, years) {
  const d = new Date(isoDate);
  const target = new Date(Date.UTC(d.getUTCFullYear() + Number(years), d.getUTCMonth(), d.getUTCDate()));
  return target.toISOString();
}

function addDaysIso(isoDate, days) {
  return new Date(Date.parse(isoDate) + Number(days) * 24 * 60 * 60 * 1000).toISOString();
}

function daysBetween(isoA, isoB) {
  return Math.floor((Date.parse(isoB) - Date.parse(isoA)) / (24 * 60 * 60 * 1000));
}

function deriveCycleKey(filingDeadlineIso, filingCycle) {
  const yr = new Date(filingDeadlineIso).getUTCFullYear();
  return `${yr}-${String(filingCycle || 'FALL').toUpperCase()}`;
}

function resolveFilingDeadline(dormancyIso, rule) {
  const d = new Date(dormancyIso);
  const [mm, dd] = String(rule.filingMonthDay || '11-01').split('-').map(Number);
  let year = d.getUTCFullYear();
  let candidate = new Date(Date.UTC(year, mm - 1, dd, 23, 59, 59));
  // If dormancy occurs after the state's cutoff/filing date for that year, roll to next year's cycle
  if (candidate.getTime() < d.getTime()) {
    year += 1;
    candidate = new Date(Date.UTC(year, mm - 1, dd, 23, 59, 59));
  }
  return {
    filingDeadlineAt: candidate.toISOString(),
    cycleKey: `${year}-${rule.filingCycle}`,
  };
}

// Deterministic Texas v. New Jersey (379 U.S. 674) Priority Resolver
function resolveJurisdiction(state, input) {
  const holderDomicile = String(
    input.holderDomicileState || state?.holder?.domicileState || 'DE'
  ).trim().toUpperCase();
  const ownerCountry = String(input.ownerCountry || 'US').trim().toUpperCase();
  const rawOwnerState = input.ownerState ? String(input.ownerState).trim().toUpperCase() : '';
  const transactionState = input.transactionState ? String(input.transactionState).trim().toUpperCase() : '';
  const propertyType = String(input.propertyType || 'CK15').trim().toUpperCase();

  let reportingState = holderDomicile;
  let priorityRule = 'TEXAS_V_NJ_SECOND_PRIORITY_DOMICILE';
  let legalBasis = `Owner last-known address unknown or non-US (${ownerCountry}); reporting falls back to holder state of incorporation (${holderDomicile}) per Texas v. New Jersey, 379 U.S. 674 (1965).`;

  if (ownerCountry === 'US' && US_STATE_CODES.has(rawOwnerState)) {
    reportingState = rawOwnerState;
    priorityRule = 'TEXAS_V_NJ_FIRST_PRIORITY_ADDRESS';
    legalBasis = `Owner's last-known US address is in ${rawOwnerState}; ${rawOwnerState} has exclusive 1st-priority escheatment jurisdiction per Texas v. New Jersey, 379 U.S. 674 (1965).`;
  } else if (!US_STATE_CODES.has(holderDomicile) && US_STATE_CODES.has(transactionState)) {
    reportingState = transactionState;
    priorityRule = 'TEXAS_V_NJ_THIRD_PRIORITY_TRANSACTION';
    legalBasis = `Neither owner address nor holder domicile is a US state; reporting defaults to transaction state (${transactionState}).`;
  }

  const rule = getStateRule(state, reportingState);
  const dormancyYears = Number(rule.dormancyYears?.[propertyType] ?? 3);

  // Statutory Exemptions
  let exempt = false;
  let exemptionCode = null;
  let exemptionReason = null;

  if (propertyType === 'SD01' && rule.giftCardExempt && !input.hasExpirationOrFees) {
    exempt = true;
    exemptionCode = 'EXEMPT_GIFT_CARD';
    exemptionReason = `${rule.stateName} (${rule.statuteCitation}) exempts non-expiring stored-value / gift cards from escheatment.`;
  } else if (
    rule.b2bExempt &&
    Boolean(input.isB2bEntity) &&
    Boolean(input.hasActiveBusinessRelationship) &&
    (propertyType === 'MS08' || propertyType === 'MS09' || propertyType === 'CK15')
  ) {
    exempt = true;
    exemptionCode = 'EXEMPT_B2B';
    exemptionReason = `${rule.stateName} (${rule.statuteCitation}) provides a statutory B2B exemption for ongoing business-to-business balances.`;
  }

  return {
    reportingState,
    stateName: rule.stateName,
    statuteCitation: rule.statuteCitation,
    priorityRule,
    legalBasis,
    propertyType,
    dormancyYears,
    filingCycle: rule.filingCycle,
    filingMonthDay: rule.filingMonthDay,
    ddThresholdCents: rule.ddThresholdCents,
    ddCertifiedThresholdCents: rule.ddCertifiedThresholdCents,
    ddMinDaysBeforeFiling: rule.ddMinDaysBeforeFiling,
    ddMaxDaysBeforeFiling: rule.ddMaxDaysBeforeFiling,
    aggregateLimitCents: rule.aggregateLimitCents,
    negativeReportRequired: rule.negativeReportRequired,
    exempt,
    exemptionCode,
    exemptionReason,
  };
}

function lintHolderRule(ruleInput) {
  const errors = [];
  const warnings = [];
  const stateCode = String(ruleInput.stateCode || '').trim().toUpperCase();
  if (!US_STATE_CODES.has(stateCode)) {
    errors.push({ code: 'INVALID_US_STATE_CODE', detail: `State code '${stateCode}' is not a valid US jurisdiction` });
  }

  const statutory = STATE_STATUTORY_RULES[stateCode];
  if (statutory && ruleInput.dormancyYears) {
    for (const [ptype, yrs] of Object.entries(ruleInput.dormancyYears)) {
      if (!VALID_NAUPA_CODES.has(ptype)) {
        errors.push({ code: 'INVALID_NAUPA_CODE', detail: `Unknown NAUPA property code: ${ptype}` });
        continue;
      }
      const statYrs = Number(statutory.dormancyYears[ptype] ?? 0);
      if (statYrs > 0 && Number(yrs) < statYrs) {
        errors.push({
          code: 'PREMATURE_DORMANCY_VIOLATION',
          detail: `${stateCode} ${ptype} dormancy (${yrs}y) is shorter than statutory minimum (${statYrs}y) — risks illegal premature escheatment liability`,
        });
      }
    }
  }

  if (statutory && ruleInput.ddMinDaysBeforeFiling !== undefined) {
    if (Number(ruleInput.ddMinDaysBeforeFiling) < statutory.ddMinDaysBeforeFiling) {
      errors.push({
        code: 'STATUTORY_DD_WINDOW_VIOLATION',
        detail: `${stateCode} requires due-diligence notice at least ${statutory.ddMinDaysBeforeFiling} days before filing (got ${ruleInput.ddMinDaysBeforeFiling}d)`,
      });
    }
  }

  if (statutory && statutory.negativeReportRequired && ruleInput.negativeReportRequired === false) {
    errors.push({
      code: 'NEGATIVE_REPORT_MANDATE_VIOLATION',
      detail: `${stateCode} (${statutory.statuteCitation}) mandates negative ("zero") reports even when $0 is due`,
    });
  }

  if (ruleInput.ddThresholdCents !== undefined && statutory && Number(ruleInput.ddThresholdCents) > statutory.ddThresholdCents) {
    errors.push({
      code: 'DD_THRESHOLD_TOO_HIGH',
      detail: `${stateCode} statutory due-diligence threshold is ${statutory.ddThresholdCents} cents; custom threshold ${ruleInput.ddThresholdCents} cents skips legally required owner outreach`,
    });
  }

  if (ruleInput.aggregateLimitCents !== undefined && statutory && Number(ruleInput.aggregateLimitCents) > statutory.aggregateLimitCents) {
    warnings.push({
      code: 'AGGREGATE_LIMIT_EXCEEDS_STATUTE',
      detail: `${stateCode} aggregate reporting cap is ${statutory.aggregateLimitCents} cents`,
    });
  }

  return {
    passed: errors.length === 0,
    errorCount: errors.length,
    warningCount: warnings.length,
    errors,
    warnings,
  };
}

function createCustomRule(state, actor, input) {
  if (!Array.isArray(state.customRules)) state.customRules = [];
  const lint = lintHolderRule(input);
  const stateCode = String(input.stateCode || '').trim().toUpperCase();
  const base = STATE_STATUTORY_RULES[stateCode] || getStateRule(state, stateCode);

  const rec = {
    id: input.id || randomId('rule'),
    stateCode,
    stateName: String(input.stateName || base.stateName).trim(),
    statuteCitation: String(input.statuteCitation || base.statuteCitation).trim(),
    filingCycle: String(input.filingCycle || base.filingCycle).toUpperCase(),
    filingMonthDay: String(input.filingMonthDay || base.filingMonthDay),
    dormancyYears: { ...base.dormancyYears, ...(input.dormancyYears || {}) },
    ddThresholdCents: Number(input.ddThresholdCents ?? base.ddThresholdCents),
    ddCertifiedThresholdCents: input.ddCertifiedThresholdCents !== undefined ? input.ddCertifiedThresholdCents : base.ddCertifiedThresholdCents,
    ddMinDaysBeforeFiling: Number(input.ddMinDaysBeforeFiling ?? base.ddMinDaysBeforeFiling),
    ddMaxDaysBeforeFiling: Number(input.ddMaxDaysBeforeFiling ?? base.ddMaxDaysBeforeFiling),
    aggregateLimitCents: Number(input.aggregateLimitCents ?? base.aggregateLimitCents),
    giftCardExempt: input.giftCardExempt !== undefined ? Boolean(input.giftCardExempt) : base.giftCardExempt,
    b2bExempt: input.b2bExempt !== undefined ? Boolean(input.b2bExempt) : base.b2bExempt,
    negativeReportRequired: input.negativeReportRequired !== undefined ? Boolean(input.negativeReportRequired) : base.negativeReportRequired,
    annualInterestBps: Number(input.annualInterestBps ?? base.annualInterestBps),
    latePenaltyBps: Number(input.latePenaltyBps ?? base.latePenaltyBps),
    status: 'DRAFT',
    lint,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  if (input.publishImmediately) {
    if (!lint.passed) {
      const err = new Error(`Rule lint blocked publish: ${lint.errors.map((e) => e.code).join(', ')}`);
      err.status = 409;
      err.code = 'RULE_LINT_BLOCKED';
      err.lint = lint;
      throw err;
    }
    rec.status = 'PUBLISHED';
    rec.publishedAt = rec.createdAt;
  }

  state.customRules.push(rec);
  appendAudit(state, {
    action: 'rule.created',
    actor,
    stateCode,
    targetId: rec.id,
    details: { status: rec.status, lintPassed: lint.passed },
  });
  return rec;
}

function publishCustomRule(state, actor, ruleId) {
  const rec = (state.customRules || []).find((r) => r.id === ruleId);
  if (!rec) {
    const err = new Error('Rule not found');
    err.status = 404;
    err.code = 'RULE_NOT_FOUND';
    throw err;
  }
  const lint = lintHolderRule(rec);
  rec.lint = lint;
  if (!lint.passed) {
    const err = new Error(`Rule lint blocked publish: ${lint.errors.map((e) => e.code).join(', ')}`);
    err.status = 409;
    err.code = 'RULE_LINT_BLOCKED';
    err.lint = lint;
    throw err;
  }
  rec.status = 'PUBLISHED';
  rec.publishedAt = new Date().toISOString();
  rec.publishedBy = actorLabel(actor);
  appendAudit(state, {
    action: 'rule.published',
    actor,
    stateCode: rec.stateCode,
    targetId: rec.id,
    details: { stateCode: rec.stateCode },
  });
  return rec;
}

function evaluateItemDormancy(state, item, asOfIso = null) {
  const asOf = asOfIso || state.governance?.asOfDate || '2026-09-15T00:00:00.000Z';
  const resolution = resolveJurisdiction(state, item);
  const rule = getStateRule(state, resolution.reportingState);

  if (item.status === 'REMITTED') {
    return {
      ...resolution,
      computedStatus: 'REMITTED',
      isDormant: true,
      isOverdue: false,
      ddRequired: false,
      ddCertifiedRequired: false,
      aggregateEligible: Number(item.amountCents) < rule.aggregateLimitCents,
      penaltyExposureCents: 0,
      interestExposureCents: 0,
      dormancyDate: item.dormancyDate || null,
      filingDeadlineAt: item.filingDeadlineAt || null,
      cycleKey: item.cycleKey || null,
    };
  }

  if (item.status === 'OWNER_CLAIMED') {
    return {
      ...resolution,
      computedStatus: 'OWNER_CLAIMED',
      isDormant: false,
      isOverdue: false,
      ddRequired: false,
      ddCertifiedRequired: false,
      aggregateEligible: false,
      penaltyExposureCents: 0,
      interestExposureCents: 0,
      dormancyDate: null,
      filingDeadlineAt: null,
      cycleKey: null,
    };
  }

  if (resolution.exempt) {
    return {
      ...resolution,
      computedStatus: resolution.exemptionCode,
      isDormant: false,
      isOverdue: false,
      ddRequired: false,
      ddCertifiedRequired: false,
      aggregateEligible: false,
      penaltyExposureCents: 0,
      interestExposureCents: 0,
      dormancyDate: null,
      filingDeadlineAt: null,
      cycleKey: null,
    };
  }

  const lastActivity = item.lastActivityDate || item.originationDate;
  const dormancyDate = addYearsIso(lastActivity, resolution.dormancyYears);
  const daysUntilDormant = daysBetween(asOf, dormancyDate);
  const isDormant = daysUntilDormant <= 0;

  const { filingDeadlineAt, cycleKey } = resolveFilingDeadline(dormancyDate, rule);
  const daysUntilFiling = daysBetween(asOf, filingDeadlineAt);
  const isOverdue = daysUntilFiling < 0;

  const ddOpenDate = addDaysIso(filingDeadlineAt, -rule.ddMaxDaysBeforeFiling);
  const ddCloseDate = addDaysIso(filingDeadlineAt, -rule.ddMinDaysBeforeFiling);
  const amountBig = BigInt(item.amountCents || 0);
  const ddRequiredByStatute = amountBig >= BigInt(rule.ddThresholdCents);
  const ddCertifiedRequired =
    rule.ddCertifiedThresholdCents !== null && amountBig >= BigInt(rule.ddCertifiedThresholdCents);

  const ddSent = Boolean(item.dueDiligence && item.dueDiligence.status === 'SENT');
  const ddInWindow = Date.parse(asOf) >= Date.parse(ddOpenDate) && Date.parse(asOf) <= Date.parse(ddCloseDate);
  const ddPastWindow = Date.parse(asOf) > Date.parse(ddCloseDate);

  let computedStatus = 'ACTIVE';
  if (item.status === 'OWNER_REACTIVATED' && !isDormant) {
    computedStatus = 'OWNER_REACTIVATED';
  } else if (isOverdue) {
    computedStatus = 'OVERDUE_UNREMITTED';
  } else if (ddSent && isDormant) {
    computedStatus = 'READY_TO_ESCHEAT';
  } else if (ddSent) {
    computedStatus = 'DUE_DILIGENCE_SENT';
  } else if (ddRequiredByStatute && (ddInWindow || (isDormant && !ddSent) || ddPastWindow)) {
    computedStatus = 'DUE_DILIGENCE_REQUIRED';
  } else if (isDormant && !ddRequiredByStatute) {
    computedStatus = 'READY_TO_ESCHEAT';
  } else if (daysUntilDormant <= 180) {
    computedStatus = 'APPROACHING_DD';
  }

  // Exact BigInt Statutory Interest + Penalty Exposure for Overdue Unremitted Items
  let interestExposureCents = 0n;
  let penaltyExposureCents = 0n;
  if (isOverdue) {
    const overdueDays = BigInt(Math.max(1, -daysUntilFiling));
    // Pro-rata annual statutory interest: amount * annualInterestBps * overdueDays / (10000 * 365)
    interestExposureCents = divRoundHalfUp(amountBig * BigInt(rule.annualInterestBps) * overdueDays, 10000n * 365n);
    penaltyExposureCents = divRoundHalfUp(amountBig * BigInt(rule.latePenaltyBps), 10000n);
  }

  return {
    ...resolution,
    computedStatus,
    isDormant,
    isOverdue,
    daysUntilDormant,
    daysUntilFiling,
    dormancyDate,
    filingDeadlineAt,
    cycleKey,
    ddOpenDate,
    ddCloseDate,
    ddRequired: ddRequiredByStatute,
    ddCertifiedRequired,
    ddSent,
    ddInWindow,
    aggregateEligible: amountBig < BigInt(rule.aggregateLimitCents),
    interestExposureCents: Number(interestExposureCents),
    penaltyExposureCents: Number(penaltyExposureCents),
    totalAuditExposureCents: Number(amountBig + interestExposureCents + penaltyExposureCents),
  };
}

module.exports = {
  US_STATE_CODES,
  VALID_NAUPA_CODES,
  STATE_STATUTORY_RULES,
  getStateRule,
  resolveJurisdiction,
  lintHolderRule,
  createCustomRule,
  publishCustomRule,
  evaluateItemDormancy,
  addYearsIso,
  addDaysIso,
  daysBetween,
  deriveCycleKey,
};
