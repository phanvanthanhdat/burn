// ScopeGuard — Core Financial, Margin Protection, Schedule Cascade & Scope Creep Triage Engine

export const RUSH_MULTIPLIERS = {
  standard: { label: 'Standard (1.0x)', factor: 1.0 },
  priority: { label: 'Priority Rush (1.25x)', factor: 1.25 },
  emergency: { label: 'Emergency / Weekend (1.5x)', factor: 1.5 }
};

export const SUPPORTED_CURRENCIES = {
  USD: { symbol: '$', decimals: 2, locale: 'en-US' },
  EUR: { symbol: '€', decimals: 2, locale: 'en-IE' },
  GBP: { symbol: '£', decimals: 2, locale: 'en-GB' },
  AUD: { symbol: 'A$', decimals: 2, locale: 'en-AU' },
  CAD: { symbol: 'C$', decimals: 2, locale: 'en-CA' },
  SGD: { symbol: 'S$', decimals: 2, locale: 'en-SG' },
  VND: { symbol: '₫', decimals: 0, locale: 'vi-VN' }
};

export function roundMoney(value, currency = 'USD') {
  const meta = SUPPORTED_CURRENCIES[currency] || SUPPORTED_CURRENCIES.USD;
  const factor = 10 ** meta.decimals;
  return Math.round((Number(value || 0) + Number.EPSILON) * factor) / factor;
}

export function formatMoney(value, currency = 'USD') {
  const meta = SUPPORTED_CURRENCIES[currency] || SUPPORTED_CURRENCIES.USD;
  const rounded = roundMoney(value, currency);
  const formatted = rounded.toLocaleString(meta.locale, {
    minimumFractionDigits: meta.decimals,
    maximumFractionDigits: meta.decimals
  });
  return currency === 'VND' ? `${formatted} ${meta.symbol}` : `${meta.symbol}${formatted}`;
}

/**
 * Adds business days (Mon-Fri) to an ISO YYYY-MM-DD date string in UTC.
 */
export function addBusinessDays(isoDate, businessDays) {
  const days = Math.max(0, Math.round(Number(businessDays || 0)));
  if (!isoDate || !/^\d{4}-\d{2}-\d{2}$/.test(isoDate)) {
    return null;
  }
  const [y, m, d] = isoDate.split('-').map(Number);
  const date = new Date(Date.UTC(y, m - 1, d));
  if (days === 0) return isoDate;

  let added = 0;
  while (added < days) {
    date.setUTCDate(date.getUTCDate() + 1);
    const dow = date.getUTCDay();
    if (dow !== 0 && dow !== 6) {
      added += 1;
    }
  }
  return date.toISOString().slice(0, 10);
}

/**
 * Calculates itemized financials, hours, and rush/discount/tax adjustments for a Change Order.
 */
export function calculateChangeOrderFinancials({
  items = [],
  currency = 'USD',
  defaultHourlyRate = 150,
  rushLevel = 'standard',
  discountPct = 0,
  taxPct = 0
} = {}) {
  const rushMeta = RUSH_MULTIPLIERS[rushLevel] || RUSH_MULTIPLIERS.standard;
  const rushFactor = rushMeta.factor;
  const safeDiscount = Math.min(100, Math.max(0, Number(discountPct || 0)));
  const safeTax = Math.min(100, Math.max(0, Number(taxPct || 0)));

  let totalHours = 0;
  let baseSubtotal = 0;

  const computedItems = items.map((item, idx) => {
    const billingType = ['hourly', 'fixed', 'milestone'].includes(item.billingType)
      ? item.billingType
      : 'hourly';
    const quantity = Math.max(0, Number(item.quantity ?? item.hours ?? 1));
    const unitRate = Math.max(
      0,
      Number(item.unitRate ?? (billingType === 'hourly' ? defaultHourlyRate : 0))
    );
    const estimatedHours =
      billingType === 'hourly'
        ? quantity
        : Math.max(0, Number(item.estimatedHours ?? 0));

    const lineBase = roundMoney(quantity * unitRate, currency);
    const lineTotal = roundMoney(lineBase * rushFactor, currency);

    totalHours += estimatedHours;
    baseSubtotal += lineBase;

    return {
      id: item.id || `item_${idx + 1}`,
      title: String(item.title || 'Additional Scope Item').trim(),
      description: String(item.description || '').trim(),
      billingType,
      quantity,
      unitRate: roundMoney(unitRate, currency),
      estimatedHours: Math.round(estimatedHours * 100) / 100,
      lineBase,
      lineTotal
    };
  });

  baseSubtotal = roundMoney(baseSubtotal, currency);
  const rushSurcharge = roundMoney(baseSubtotal * (rushFactor - 1), currency);
  const preDiscountTotal = roundMoney(baseSubtotal + rushSurcharge, currency);
  const discountAmount = roundMoney(preDiscountTotal * (safeDiscount / 100), currency);
  const taxableAmount = roundMoney(preDiscountTotal - discountAmount, currency);
  const taxAmount = roundMoney(taxableAmount * (safeTax / 100), currency);
  const grandTotal = roundMoney(taxableAmount + taxAmount, currency);

  return {
    currency,
    rushLevel: RUSH_MULTIPLIERS[rushLevel] ? rushLevel : 'standard',
    rushFactor,
    totalHours: Math.round(totalHours * 100) / 100,
    baseSubtotal,
    rushSurcharge,
    discountPct: safeDiscount,
    discountAmount,
    taxPct: safeTax,
    taxAmount,
    grandTotal,
    items: computedItems
  };
}

/**
 * Computes real-time budget, schedule cascade, margin protection vs erosion, and creep risk score.
 */
export function analyzeProjectScopeHealth(project, changeOrders = [], scopeRequests = []) {
  const currency = project.currency || 'USD';
  const baselineValue = roundMoney(project.contractValue || 0, currency);
  const baselineHours = Math.max(0, Number(project.estimatedHours || 0));
  const hourlyRate = Math.max(0, Number(project.hourlyRate || 150));
  const costRate = Math.max(0, Number(project.blendedCostRate ?? Math.round(hourlyRate * 0.45)));

  const projectCos = changeOrders.filter((co) => co.projectId === project.id);
  const projectReqs = scopeRequests.filter((req) => req.projectId === project.id);

  const approvedCos = projectCos.filter((co) => co.status === 'APPROVED');
  const pendingCos = projectCos.filter((co) =>
    ['DRAFT', 'SENT', 'REVISION_REQUESTED'].includes(co.status)
  );
  const declinedCos = projectCos.filter((co) => co.status === 'DECLINED');

  const approvedValue = roundMoney(
    approvedCos.reduce((sum, co) => sum + Number(co.financials?.grandTotal || 0), 0),
    currency
  );
  const approvedHours = Math.round(
    approvedCos.reduce((sum, co) => sum + Number(co.financials?.totalHours || 0), 0) * 100
  ) / 100;
  const approvedImpactDays = approvedCos.reduce(
    (sum, co) => sum + Math.max(0, Number(co.scheduleImpactDays || 0)),
    0
  );

  const pendingValue = roundMoney(
    pendingCos.reduce((sum, co) => sum + Number(co.financials?.grandTotal || 0), 0),
    currency
  );
  const pendingHours = Math.round(
    pendingCos.reduce((sum, co) => sum + Number(co.financials?.totalHours || 0), 0) * 100
  ) / 100;
  const pendingImpactDays = pendingCos.reduce(
    (sum, co) => sum + Math.max(0, Number(co.scheduleImpactDays || 0)),
    0
  );

  const openRequests = projectReqs.filter(
    (r) => r.status === 'NEW' || r.status === 'TRIAGED'
  );
  const unbilledCreepHours = Math.round(
    openRequests
      .filter((r) => r.triage?.classification !== 'IN_SCOPE')
      .reduce((sum, r) => sum + Math.max(0, Number(r.estimatedHours || 0)), 0) * 100
  ) / 100;
  const unbilledCreepValue = roundMoney(unbilledCreepHours * hourlyRate, currency);

  const revisedContractValue = roundMoney(baselineValue + approvedValue, currency);
  const revisedEstimatedHours = Math.round((baselineHours + approvedHours) * 100) / 100;
  const revisedEndDate = addBusinessDays(project.baselineEndDate, approvedImpactDays);
  const projectedEndDateWithPending = addBusinessDays(
    project.baselineEndDate,
    approvedImpactDays + pendingImpactDays
  );

  // Gross margin analysis: compare protecting margin via approved COs vs absorbing scope for free
  const baselineInternalCost = roundMoney(baselineHours * costRate, currency);
  const approvedInternalCost = roundMoney(approvedHours * costRate, currency);
  const unbilledInternalCost = roundMoney((pendingHours + unbilledCreepHours) * costRate, currency);

  const baselineMarginPct =
    baselineValue > 0
      ? Math.round(((baselineValue - baselineInternalCost) / baselineValue) * 1000) / 10
      : 0;

  const totalCostWithApproved = baselineInternalCost + approvedInternalCost;
  const protectedMarginPct =
    revisedContractValue > 0
      ? Math.round(((revisedContractValue - totalCostWithApproved) / revisedContractValue) * 1000) /
        10
      : 0;

  // What margin would drop to if agency had absorbed approved + pending + unbilled creep for free
  const totalCostIfAbsorbed = totalCostWithApproved + unbilledInternalCost;
  const erodedMarginIfAbsorbedPct =
    baselineValue > 0
      ? Math.round(((baselineValue - totalCostIfAbsorbed) / baselineValue) * 1000) / 10
      : 0;

  const scopeExpansionPct =
    baselineValue > 0
      ? Math.round(((approvedValue + pendingValue + unbilledCreepValue) / baselineValue) * 1000) /
        10
      : 0;

  const unapprovedExposurePct =
    baselineValue > 0
      ? Math.round(((pendingValue + unbilledCreepValue) / baselineValue) * 1000) / 10
      : 0;

  const thresholdPct = Number(project.scopeCreepThresholdPct || 10);

  // Deterministic Creep Risk Score (0-100)
  let riskScore = 0;
  riskScore += Math.min(45, Math.round(unapprovedExposurePct * 2.2));
  riskScore += Math.min(25, openRequests.filter((r) => r.triage?.classification !== 'IN_SCOPE').length * 9);
  riskScore += Math.min(20, pendingCos.filter((c) => c.status === 'REVISION_REQUESTED').length * 10);
  if (unapprovedExposurePct > thresholdPct) {
    riskScore += 15;
  }
  riskScore = Math.min(100, Math.max(0, riskScore));

  let healthStatus = 'HEALTHY';
  if (riskScore >= 65) healthStatus = 'CRITICAL';
  else if (riskScore >= 40) healthStatus = 'AT_RISK';
  else if (riskScore >= 20) healthStatus = 'WATCH';

  return {
    currency,
    baselineValue,
    baselineHours,
    baselineEndDate: project.baselineEndDate,
    approvedChangeOrderCount: approvedCos.length,
    pendingChangeOrderCount: pendingCos.length,
    declinedChangeOrderCount: declinedCos.length,
    openScopeRequestCount: openRequests.length,
    approvedValue,
    approvedHours,
    approvedImpactDays,
    pendingValue,
    pendingHours,
    pendingImpactDays,
    unbilledCreepHours,
    unbilledCreepValue,
    revisedContractValue,
    revisedEstimatedHours,
    revisedEndDate,
    projectedEndDateWithPending,
    baselineMarginPct,
    protectedMarginPct,
    erodedMarginIfAbsorbedPct,
    marginPointsSaved: Math.round((protectedMarginPct - erodedMarginIfAbsorbedPct) * 10) / 10,
    scopeExpansionPct,
    unapprovedExposurePct,
    riskScore,
    healthStatus
  };
}

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'with', 'that', 'this', 'from', 'into', 'your', 'our', 'can',
  'will', 'need', 'want', 'make', 'add', 'new', 'also', 'please', 'could', 'would',
  'have', 'has', 'are', 'was', 'were', 'been', 'being', 'about', 'just', 'like', 'some'
]);

function tokenize(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, ' ')
    .split(/\s+/)
    .filter((w) => w.length >= 3 && !STOP_WORDS.has(w));
}

const EXPANSION_SIGNALS = [
  'integration', 'sso', 'saml', 'oauth', 'mobile', 'ios', 'android', 'localization',
  'multi-language', 'multilingual', 'migration', 'custom', 'dashboard', 'analytics',
  'report', 'export', 'webhook', 'api', 'redesign', 'additional', 'extra', 'phase 2',
  'ai', 'chatbot', 'stripe', 'salesforce', 'hubspot', 'erp', 'sap', 'role', 'rbac',
  'audit', 'compliance', 'soc2', 'gdpr', 'urgent', 'rush', 'asap', 'weekend'
];

/**
 * Deterministic Scope Creep Triage Engine:
 * Evaluates a client's raw request against the project's SOW Deliverables & Explicit Exclusions.
 */
export function triageScopeRequest(project, requestInput = {}) {
  const title = String(requestInput.title || '').trim();
  const description = String(requestInput.description || '').trim();
  const estimatedHours = Math.max(0, Number(requestInput.estimatedHours || 0));
  const combinedText = `${title} ${description}`.toLowerCase();
  const reqTokens = new Set(tokenize(combinedText));

  const exclusions = Array.isArray(project.exclusions) ? project.exclusions : [];
  const deliverables = Array.isArray(project.includedDeliverables)
    ? project.includedDeliverables
    : [];

  const matchedExclusions = [];
  for (const ex of exclusions) {
    const exTokens = tokenize(ex);
    if (exTokens.length === 0) continue;
    const overlap = exTokens.filter((t) => reqTokens.has(t));
    const ratio = overlap.length / exTokens.length;
    if (overlap.length >= 2 || ratio >= 0.45 || combinedText.includes(String(ex).toLowerCase())) {
      matchedExclusions.push({ exclusion: ex, matchedKeywords: overlap });
    }
  }

  const matchedDeliverables = [];
  for (const deliv of deliverables) {
    const dTokens = tokenize(deliv);
    if (dTokens.length === 0) continue;
    const overlap = dTokens.filter((t) => reqTokens.has(t));
    const ratio = overlap.length / dTokens.length;
    if (overlap.length >= 2 || ratio >= 0.5) {
      matchedDeliverables.push({ deliverable: deliv, matchedKeywords: overlap, ratio });
    }
  }

  const expansionHits = EXPANSION_SIGNALS.filter((sig) => combinedText.includes(sig));
  const hourlyRate = Number(project.hourlyRate || 150);
  const estimatedCost = roundMoney(estimatedHours * hourlyRate, project.currency || 'USD');
  const autoThreshold = Number(project.autoRequireApprovalAbove ?? 500);

  let classification = 'BOUNDARY_REVIEW';
  let confidence = 0.65;
  let recommendedAction = 'CLARIFY_WITH_CLIENT';
  const reasons = [];

  if (matchedExclusions.length > 0) {
    classification = 'OUT_OF_SCOPE_EXPLICIT_EXCLUSION';
    confidence = 0.96;
    recommendedAction = 'CONVERT_TO_CHANGE_ORDER';
    reasons.push(
      `Matches explicit SOW exclusion: "${matchedExclusions[0].exclusion}".`
    );
  } else if (estimatedCost >= autoThreshold && matchedDeliverables.length === 0) {
    classification = 'LIKELY_OUT_OF_SCOPE';
    confidence = 0.88;
    recommendedAction = 'CONVERT_TO_CHANGE_ORDER';
    reasons.push(
      `Estimated value (${formatMoney(estimatedCost, project.currency)}) exceeds SOW approval threshold (${formatMoney(autoThreshold, project.currency)}) with no matching baseline deliverable.`
    );
  } else if (expansionHits.length > 0 && matchedDeliverables.length === 0) {
    classification = 'LIKELY_OUT_OF_SCOPE';
    confidence = 0.84;
    recommendedAction = 'CONVERT_TO_CHANGE_ORDER';
    reasons.push(
      `Detected scope-expansion keywords (${expansionHits.slice(0, 4).join(', ')}) outside listed deliverables.`
    );
  } else if (matchedDeliverables.length > 0 && estimatedHours <= 2 && expansionHits.length === 0) {
    classification = 'IN_SCOPE';
    confidence = 0.82;
    recommendedAction = 'ABSORB_WITH_LOG';
    reasons.push(
      `Closely aligns with baseline deliverable "${matchedDeliverables[0].deliverable}" and low effort (${estimatedHours}h).`
    );
  } else {
    classification = 'BOUNDARY_REVIEW';
    confidence = 0.7;
    recommendedAction =
      estimatedCost >= autoThreshold ? 'CONVERT_TO_CHANGE_ORDER' : 'CLARIFY_WITH_CLIENT';
    if (matchedDeliverables.length > 0) {
      reasons.push(
        `Partially overlaps deliverable "${matchedDeliverables[0].deliverable}", but effort (${estimatedHours}h) or expansion signals warrant PM review.`
      );
    } else {
      reasons.push(
        'Does not cleanly match a listed SOW deliverable or exclusion; recommend confirming scope boundary before starting work.'
      );
    }
  }

  if (estimatedHours > 0) {
    reasons.push(
      `Estimated effort: ${estimatedHours}h (~${formatMoney(estimatedCost, project.currency)} at ${formatMoney(hourlyRate, project.currency)}/hr).`
    );
  }

  return {
    classification,
    confidence,
    recommendedAction,
    estimatedCost,
    matchedExclusions: matchedExclusions.map((m) => m.exclusion),
    matchedDeliverables: matchedDeliverables.map((m) => m.deliverable),
    expansionSignals: expansionHits,
    reasons
  };
}
