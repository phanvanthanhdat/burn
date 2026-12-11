'use strict';

const {
  randomId,
  slugify,
  hashPin,
  verifyPin,
  signCertificate,
  minutesToHours
} = require('./security');

const VALID_ROLLOVER_MODES = new Set(['none', 'capped', 'unlimited']);
const VALID_OVERAGE_POLICIES = new Set(['hard_stop', 'require_preapproval', 'auto_bill']);
const VALID_CURRENCIES = new Set(['USD', 'EUR', 'GBP']);

function computeNextMonthRange(startIso) {
  const start = new Date(startIso);
  const year = start.getUTCFullYear();
  const month = start.getUTCMonth();
  const day = start.getUTCDate();
  const nextStart = new Date(Date.UTC(year, month + 1, Math.min(day, 28), 0, 0, 0, 0));
  const end = new Date(nextStart.getTime() - 1000);
  return {
    startDate: start.toISOString(),
    endDate: end.toISOString(),
    nextStartDate: nextStart.toISOString()
  };
}

function formatPeriodLabel(isoDate) {
  const d = new Date(isoDate);
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, '0');
  return `${y}-${m}`;
}

function normalizeWatermarks(input) {
  const arr = Array.isArray(input) ? input : [75, 90, 100];
  const clean = arr
    .map((n) => Math.round(Number(n)))
    .filter((n) => Number.isFinite(n) && n >= 10 && n <= 200);
  const uniq = Array.from(new Set(clean)).sort((a, b) => a - b);
  return uniq.length > 0 ? uniq : [75, 90, 100];
}

function createRoleRate(state, input) {
  const name = String(input.name || '').trim();
  if (!name) {
    throw Object.assign(new Error('Role name is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  const billableRateCentsPerHour = Math.round(Number(input.billableRateCentsPerHour ?? 15000));
  const internalCostCentsPerHour = Math.round(Number(input.internalCostCentsPerHour ?? 7000));
  if (!Number.isFinite(billableRateCentsPerHour) || billableRateCentsPerHour < 0) {
    throw Object.assign(new Error('Invalid billableRateCentsPerHour'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  if (!Number.isFinite(internalCostCentsPerHour) || internalCostCentsPerHour < 0) {
    throw Object.assign(new Error('Invalid internalCostCentsPerHour'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  const role = {
    id: input.id || randomId('role'),
    name,
    billableRateCentsPerHour,
    internalCostCentsPerHour,
    active: input.active !== false,
    createdAt: new Date().toISOString()
  };
  state.roleRates.push(role);
  return role;
}

function createRetainer(state, input, options = {}) {
  const clientName = String(input.clientName || '').trim();
  const name = String(input.name || '').trim();
  if (!clientName || !name) {
    throw Object.assign(new Error('clientName and name are required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  const monthlyMinutes = Math.round(Number(input.monthlyMinutes ?? (Number(input.monthlyHours || 0) * 60)));
  if (!Number.isFinite(monthlyMinutes) || monthlyMinutes < 60) {
    throw Object.assign(new Error('monthlyMinutes must be at least 60 minutes (1 hour)'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  const monthlyFeeCents = Math.round(Number(input.monthlyFeeCents ?? 0));
  if (!Number.isFinite(monthlyFeeCents) || monthlyFeeCents < 0) {
    throw Object.assign(new Error('monthlyFeeCents must be >= 0'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  const defaultOverageRate = Math.round((monthlyFeeCents / (monthlyMinutes / 60)) * 1.15);
  const overageRateCentsPerHour = Math.round(Number(input.overageRateCentsPerHour ?? defaultOverageRate));
  if (!Number.isFinite(overageRateCentsPerHour) || overageRateCentsPerHour < 0) {
    throw Object.assign(new Error('Invalid overageRateCentsPerHour'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  const rolloverMode = VALID_ROLLOVER_MODES.has(input.rolloverMode) ? input.rolloverMode : 'capped';
  const rolloverCapMinutes = rolloverMode === 'none'
    ? 0
    : Math.max(0, Math.round(Number(input.rolloverCapMinutes ?? Math.round(monthlyMinutes * 0.25))));
  const rolloverExpiryPeriods = Math.max(1, Math.min(12, Math.round(Number(input.rolloverExpiryPeriods ?? 1))));

  const overagePolicy = VALID_OVERAGE_POLICIES.has(input.overagePolicy) ? input.overagePolicy : 'require_preapproval';
  const currency = VALID_CURRENCIES.has(String(input.currency || 'USD').toUpperCase())
    ? String(input.currency || 'USD').toUpperCase()
    : 'USD';

  const baseSlug = slugify(input.slug || `${clientName}-${name}`);
  let slug = baseSlug;
  let suffix = 2;
  while (state.retainers.some((r) => r.slug === slug)) {
    slug = `${baseSlug}-${suffix}`;
    suffix += 1;
  }

  const nowIso = options.nowIso || new Date().toISOString();
  const billingDayOfMonth = Math.max(1, Math.min(28, Math.round(Number(input.billingDayOfMonth ?? 1))));
  const periodStart = input.periodStartDate || new Date(Date.UTC(
    new Date(nowIso).getUTCFullYear(),
    new Date(nowIso).getUTCMonth(),
    billingDayOfMonth,
    0, 0, 0, 0
  )).toISOString();

  const retainer = {
    id: input.id || randomId('ret'),
    slug,
    clientName,
    clientEmail: String(input.clientEmail || '').trim(),
    name,
    currency,
    monthlyMinutes,
    monthlyFeeCents,
    overageRateCentsPerHour,
    rolloverMode,
    rolloverCapMinutes,
    rolloverExpiryPeriods,
    overagePolicy,
    hardStopGraceMinutes: Math.max(0, Math.round(Number(input.hardStopGraceMinutes ?? 0))),
    watermarks: normalizeWatermarks(input.watermarks),
    billingDayOfMonth,
    timezone: String(input.timezone || 'UTC'),
    portalEnabled: input.portalEnabled !== false,
    pinProtected: Boolean(input.portalPin),
    pinHash: input.portalPin ? hashPin(String(input.portalPin)) : null,
    status: input.status === 'paused' || input.status === 'archived' ? input.status : 'active',
    internalAccountNotes: String(input.internalAccountNotes || ''),
    createdAt: nowIso,
    updatedAt: nowIso
  };

  state.retainers.push(retainer);

  const initialBuckets = Array.isArray(input.initialRolloverBuckets)
    ? input.initialRolloverBuckets.map((b) => ({
        id: b.id || randomId('rbk'),
        sourcePeriodLabel: String(b.sourcePeriodLabel || 'Opening'),
        minutes: Math.max(0, Math.round(Number(b.minutes || 0))),
        remainingPeriods: Math.max(1, Math.round(Number(b.remainingPeriods || rolloverExpiryPeriods)))
      })).filter((b) => b.minutes > 0)
    : [];

  const period = openRetainerPeriod(state, retainer, {
    startDate: periodStart,
    endDate: input.periodEndDate || null,
    rolloverBuckets: initialBuckets,
    nowIso
  });

  return { retainer, period };
}

function openRetainerPeriod(state, retainer, options = {}) {
  const nowIso = options.nowIso || new Date().toISOString();
  const range = computeNextMonthRange(options.startDate || nowIso);
  const startDate = options.startDate || range.startDate;
  const endDate = options.endDate || range.endDate;
  const rolloverBuckets = (options.rolloverBuckets || [])
    .map((b) => ({
      id: b.id || randomId('rbk'),
      sourcePeriodLabel: String(b.sourcePeriodLabel || 'Prior'),
      minutes: Math.max(0, Math.round(Number(b.minutes || 0))),
      remainingPeriods: Math.max(1, Math.round(Number(b.remainingPeriods || 1)))
    }))
    .filter((b) => b.minutes > 0)
    .sort((a, b) => a.remainingPeriods - b.remainingPeriods);

  const rolloverInMinutes = rolloverBuckets.reduce((sum, b) => sum + b.minutes, 0);

  const period = {
    id: options.id || randomId('per'),
    retainerId: retainer.id,
    label: options.label || formatPeriodLabel(startDate),
    startDate,
    endDate,
    status: 'open',
    baseMinutes: retainer.monthlyMinutes,
    rolloverInMinutes,
    rolloverBuckets,
    approvedOverageMinutes: Math.max(0, Math.round(Number(options.approvedOverageMinutes || 0))),
    triggeredWatermarks: [],
    closedAt: null,
    closeSummary: null,
    statementCertificate: null,
    createdAt: nowIso
  };
  state.periods.push(period);
  return period;
}

function getActivePeriod(state, retainerId) {
  const open = (state.periods || []).filter((p) => p.retainerId === retainerId && p.status === 'open');
  if (open.length > 0) return open[open.length - 1];
  const all = (state.periods || []).filter((p) => p.retainerId === retainerId);
  return all.length > 0 ? all[all.length - 1] : null;
}

function updateRetainer(state, retainerId, patch) {
  const retainer = state.retainers.find((r) => r.id === retainerId);
  if (!retainer) {
    throw Object.assign(new Error('Retainer not found'), { statusCode: 404, code: 'RETAINER_NOT_FOUND' });
  }
  if (patch.name !== undefined) retainer.name = String(patch.name).trim() || retainer.name;
  if (patch.clientName !== undefined) retainer.clientName = String(patch.clientName).trim() || retainer.clientName;
  if (patch.clientEmail !== undefined) retainer.clientEmail = String(patch.clientEmail).trim();
  if (patch.monthlyMinutes !== undefined) {
    const mins = Math.round(Number(patch.monthlyMinutes));
    if (!Number.isFinite(mins) || mins < 60) {
      throw Object.assign(new Error('monthlyMinutes must be >= 60'), { statusCode: 400, code: 'VALIDATION_ERROR' });
    }
    retainer.monthlyMinutes = mins;
  }
  if (patch.monthlyFeeCents !== undefined) {
    const fee = Math.round(Number(patch.monthlyFeeCents));
    if (!Number.isFinite(fee) || fee < 0) {
      throw Object.assign(new Error('monthlyFeeCents must be >= 0'), { statusCode: 400, code: 'VALIDATION_ERROR' });
    }
    retainer.monthlyFeeCents = fee;
  }
  if (patch.overageRateCentsPerHour !== undefined) {
    const rate = Math.round(Number(patch.overageRateCentsPerHour));
    if (!Number.isFinite(rate) || rate < 0) {
      throw Object.assign(new Error('Invalid overageRateCentsPerHour'), { statusCode: 400, code: 'VALIDATION_ERROR' });
    }
    retainer.overageRateCentsPerHour = rate;
  }
  if (patch.rolloverMode !== undefined && VALID_ROLLOVER_MODES.has(patch.rolloverMode)) {
    retainer.rolloverMode = patch.rolloverMode;
  }
  if (patch.rolloverCapMinutes !== undefined) {
    retainer.rolloverCapMinutes = Math.max(0, Math.round(Number(patch.rolloverCapMinutes)));
  }
  if (patch.rolloverExpiryPeriods !== undefined) {
    retainer.rolloverExpiryPeriods = Math.max(1, Math.min(12, Math.round(Number(patch.rolloverExpiryPeriods))));
  }
  if (patch.overagePolicy !== undefined && VALID_OVERAGE_POLICIES.has(patch.overagePolicy)) {
    retainer.overagePolicy = patch.overagePolicy;
  }
  if (patch.hardStopGraceMinutes !== undefined) {
    retainer.hardStopGraceMinutes = Math.max(0, Math.round(Number(patch.hardStopGraceMinutes)));
  }
  if (patch.watermarks !== undefined) {
    retainer.watermarks = normalizeWatermarks(patch.watermarks);
  }
  if (patch.status !== undefined && ['active', 'paused', 'archived'].includes(patch.status)) {
    retainer.status = patch.status;
  }
  if (patch.portalEnabled !== undefined) {
    retainer.portalEnabled = Boolean(patch.portalEnabled);
  }
  if (patch.internalAccountNotes !== undefined) {
    retainer.internalAccountNotes = String(patch.internalAccountNotes);
  }
  if (patch.portalPin !== undefined) {
    if (!patch.portalPin) {
      retainer.pinProtected = false;
      retainer.pinHash = null;
    } else {
      retainer.pinProtected = true;
      retainer.pinHash = hashPin(String(patch.portalPin));
    }
  }
  retainer.updatedAt = new Date().toISOString();
  return retainer;
}

function verifyRetainerPin(retainer, pin) {
  if (!retainer.pinProtected || !retainer.pinHash) return true;
  return verifyPin(pin, retainer.pinHash);
}

/**
 * Computes exact FEFO (First-Expiring, First-Out) burn breakdown for a retainer period.
 * Order of consumption for billable minutes:
 *   1. Expiring rollover buckets (shortest remainingPeriods first)
 *   2. Monthly base retainer minutes
 *   3. Approved/unapproved overage minutes
 */
function computePeriodBurn(state, retainer, period) {
  const entries = (state.timeEntries || []).filter(
    (e) => e.periodId === period.id && e.status !== 'voided'
  );

  let billableMinutes = 0;
  let nonBillableMinutes = 0;
  let internalCostCents = 0;
  let billableInternalCostCents = 0;
  let standardBillableValueCents = 0;
  const byCategory = {};
  const byRole = {};
  const byMember = {};

  for (const e of entries) {
    const mins = Math.round(Number(e.durationMinutes || 0));
    const intCost = Math.round(Number(e.internalCostCents || 0));
    const stdVal = Math.round(Number(e.standardValueCents || 0));
    internalCostCents += intCost;

    if (e.billable) {
      billableMinutes += mins;
      billableInternalCostCents += intCost;
      standardBillableValueCents += stdVal;
    } else {
      nonBillableMinutes += mins;
    }

    const cat = e.taskCategory || 'general';
    byCategory[cat] = (byCategory[cat] || 0) + mins;

    const rName = e.roleName || 'Unassigned';
    if (!byRole[rName]) {
      byRole[rName] = { roleId: e.roleId || null, roleName: rName, billableMinutes: 0, nonBillableMinutes: 0, internalCostCents: 0 };
    }
    if (e.billable) byRole[rName].billableMinutes += mins;
    else byRole[rName].nonBillableMinutes += mins;
    byRole[rName].internalCostCents += intCost;

    const mName = e.memberName || 'Unassigned';
    if (!byMember[mName]) {
      byMember[mName] = { memberId: e.memberId || null, memberName: mName, billableMinutes: 0, nonBillableMinutes: 0, internalCostCents: 0 };
    }
    if (e.billable) byMember[mName].billableMinutes += mins;
    else byMember[mName].nonBillableMinutes += mins;
    byMember[mName].internalCostCents += intCost;
  }

  // FEFO consumption of rollover buckets
  const sortedBuckets = (period.rolloverBuckets || [])
    .map((b) => ({ ...b }))
    .sort((a, b) => a.remainingPeriods - b.remainingPeriods);

  let remainingToAllocate = billableMinutes;
  let rolloverConsumedMinutes = 0;
  const bucketStatus = [];

  for (const bucket of sortedBuckets) {
    const used = Math.min(bucket.minutes, remainingToAllocate);
    rolloverConsumedMinutes += used;
    remainingToAllocate -= used;
    bucketStatus.push({
      id: bucket.id,
      sourcePeriodLabel: bucket.sourcePeriodLabel,
      originalMinutes: bucket.minutes,
      consumedMinutes: used,
      unusedMinutes: bucket.minutes - used,
      remainingPeriods: bucket.remainingPeriods
    });
  }

  const baseConsumedMinutes = Math.min(period.baseMinutes, remainingToAllocate);
  remainingToAllocate -= baseConsumedMinutes;

  const overageConsumedMinutes = Math.max(0, remainingToAllocate);
  const rolloverInMinutes = period.rolloverInMinutes || sortedBuckets.reduce((s, b) => s + b.minutes, 0);
  const includedCapacityMinutes = period.baseMinutes + rolloverInMinutes;
  const approvedOverageMinutes = Math.max(0, Math.round(Number(period.approvedOverageMinutes || 0)));
  const totalAuthorizedMinutes = includedCapacityMinutes + approvedOverageMinutes;

  const remainingIncludedMinutes = Math.max(0, includedCapacityMinutes - billableMinutes);
  const remainingAuthorizedMinutes = Math.max(0, totalAuthorizedMinutes - billableMinutes);
  const unapprovedOverageMinutes = Math.max(0, overageConsumedMinutes - approvedOverageMinutes);

  const burnPctOfIncluded = includedCapacityMinutes > 0
    ? Math.round((billableMinutes / includedCapacityMinutes) * 1000) / 10
    : 0;
  const burnPctOfAuthorized = totalAuthorizedMinutes > 0
    ? Math.round((billableMinutes / totalAuthorizedMinutes) * 1000) / 10
    : 0;

  const overageRevenueCents = Math.round((overageConsumedMinutes * retainer.overageRateCentsPerHour) / 60);
  const totalRevenueCents = retainer.monthlyFeeCents + overageRevenueCents;
  const totalLoggedMinutes = billableMinutes + nonBillableMinutes;
  const effectiveHourlyRateCents = totalLoggedMinutes > 0
    ? Math.round((totalRevenueCents * 60) / totalLoggedMinutes)
    : 0;
  const billableEffectiveHourlyRateCents = billableMinutes > 0
    ? Math.round((totalRevenueCents * 60) / billableMinutes)
    : 0;
  const grossProfitCents = totalRevenueCents - internalCostCents;
  const grossMarginPct = totalRevenueCents > 0
    ? Math.round((grossProfitCents / totalRevenueCents) * 1000) / 10
    : 0;

  return {
    periodId: period.id,
    retainerId: retainer.id,
    label: period.label,
    status: period.status,
    entryCount: entries.length,
    baseMinutes: period.baseMinutes,
    rolloverInMinutes,
    includedCapacityMinutes,
    approvedOverageMinutes,
    totalAuthorizedMinutes,
    billableMinutes,
    nonBillableMinutes,
    totalLoggedMinutes,
    rolloverConsumedMinutes,
    baseConsumedMinutes,
    overageConsumedMinutes,
    unapprovedOverageMinutes,
    remainingIncludedMinutes,
    remainingAuthorizedMinutes,
    burnPctOfIncluded,
    burnPctOfAuthorized,
    bucketStatus,
    monthlyFeeCents: retainer.monthlyFeeCents,
    overageRevenueCents,
    totalRevenueCents,
    internalCostCents,
    billableInternalCostCents,
    standardBillableValueCents,
    effectiveHourlyRateCents,
    billableEffectiveHourlyRateCents,
    grossProfitCents,
    grossMarginPct,
    byCategory,
    byRole: Object.values(byRole),
    byMember: Object.values(byMember)
  };
}

/**
 * Closes a retainer period, calculates FEFO rollover expiration & cap,
 * seals an Ed25519 RFMSC1 Period Statement Certificate, and optionally opens the next period.
 */
function closePeriodAndRollover(state, retainerId, options = {}) {
  const retainer = state.retainers.find((r) => r.id === retainerId);
  if (!retainer) {
    throw Object.assign(new Error('Retainer not found'), { statusCode: 404, code: 'RETAINER_NOT_FOUND' });
  }
  const period = options.periodId
    ? state.periods.find((p) => p.id === options.periodId && p.retainerId === retainerId)
    : getActivePeriod(state, retainerId);

  if (!period) {
    throw Object.assign(new Error('Active period not found'), { statusCode: 404, code: 'PERIOD_NOT_FOUND' });
  }
  if (period.status === 'closed') {
    throw Object.assign(new Error('Period is already closed'), { statusCode: 409, code: 'PERIOD_ALREADY_CLOSED' });
  }

  const burn = computePeriodBurn(state, retainer, period);
  const nowIso = options.nowIso || new Date().toISOString();

  // 1. Evaluate surviving rollover buckets from prior periods
  let expiredPriorRolloverMinutes = 0;
  const survivingBuckets = [];
  for (const b of burn.bucketStatus) {
    if (b.unusedMinutes <= 0) continue;
    if (b.remainingPeriods <= 1) {
      expiredPriorRolloverMinutes += b.unusedMinutes;
    } else {
      survivingBuckets.push({
        id: randomId('rbk'),
        sourcePeriodLabel: b.sourcePeriodLabel,
        minutes: b.unusedMinutes,
        remainingPeriods: b.remainingPeriods - 1
      });
    }
  }

  // 2. Unused base minutes from this period
  const unusedBaseMinutes = Math.max(0, period.baseMinutes - burn.baseConsumedMinutes);
  let carriedFromBaseMinutes = 0;
  let forfeitedBaseMinutes = 0;

  if (retainer.rolloverMode === 'none') {
    forfeitedBaseMinutes = unusedBaseMinutes;
  } else if (retainer.rolloverMode === 'unlimited') {
    carriedFromBaseMinutes = unusedBaseMinutes;
  } else {
    // capped mode
    carriedFromBaseMinutes = Math.min(unusedBaseMinutes, retainer.rolloverCapMinutes);
    forfeitedBaseMinutes = unusedBaseMinutes - carriedFromBaseMinutes;
  }

  const nextBucketsRaw = [...survivingBuckets];
  if (carriedFromBaseMinutes > 0) {
    nextBucketsRaw.push({
      id: randomId('rbk'),
      sourcePeriodLabel: period.label,
      minutes: carriedFromBaseMinutes,
      remainingPeriods: retainer.rolloverExpiryPeriods
    });
  }

  // Enforce global rollover cap across combined carried buckets if in capped mode
  let cappedOutRolloverMinutes = 0;
  const nextBuckets = [];
  if (retainer.rolloverMode === 'none') {
    for (const b of nextBucketsRaw) cappedOutRolloverMinutes += b.minutes;
  } else if (retainer.rolloverMode === 'capped') {
    // Keep newest/longest-lived buckets up to cap, trim earliest-expiring excess
    let budget = retainer.rolloverCapMinutes;
    const newestFirst = [...nextBucketsRaw].reverse();
    const keptReversed = [];
    for (const b of newestFirst) {
      if (budget <= 0) {
        cappedOutRolloverMinutes += b.minutes;
        continue;
      }
      const take = Math.min(budget, b.minutes);
      if (take < b.minutes) cappedOutRolloverMinutes += (b.minutes - take);
      keptReversed.push({ ...b, minutes: take });
      budget -= take;
    }
    nextBuckets.push(...keptReversed.reverse());
  } else {
    nextBuckets.push(...nextBucketsRaw);
  }

  const rolloverOutMinutes = nextBuckets.reduce((sum, b) => sum + b.minutes, 0);
  const totalExpiredMinutes = expiredPriorRolloverMinutes + forfeitedBaseMinutes + cappedOutRolloverMinutes;

  const closeSummary = {
    closedAt: nowIso,
    closedBy: options.actor || 'admin',
    baseMinutes: period.baseMinutes,
    rolloverInMinutes: period.rolloverInMinutes,
    approvedOverageMinutes: period.approvedOverageMinutes,
    billableMinutes: burn.billableMinutes,
    nonBillableMinutes: burn.nonBillableMinutes,
    rolloverConsumedMinutes: burn.rolloverConsumedMinutes,
    baseConsumedMinutes: burn.baseConsumedMinutes,
    overageConsumedMinutes: burn.overageConsumedMinutes,
    unusedBaseMinutes,
    rolloverOutMinutes,
    expiredPriorRolloverMinutes,
    forfeitedBaseMinutes,
    cappedOutRolloverMinutes,
    totalExpiredMinutes,
    monthlyFeeCents: retainer.monthlyFeeCents,
    overageBilledCents: burn.overageRevenueCents,
    totalInvoiceCents: burn.totalRevenueCents,
    currency: retainer.currency
  };

  // Lock entries belonging to this period as invoiced/approved
  for (const e of state.timeEntries) {
    if (e.periodId === period.id && e.status === 'logged') {
      e.status = 'approved';
    }
  }

  // Seal with native Ed25519 RFMSC1 Statement Certificate (strictly zero internal costs!)
  const activeKey = (state.signingKeys || []).find((k) => k.status === 'active');
  let statementCertificate = null;
  if (activeKey) {
    statementCertificate = signCertificate(
      {
        certificateId: randomId('stmt'),
        workspaceId: state.workspace.id,
        workspaceName: state.workspace.name,
        retainerId: retainer.id,
        retainerSlug: retainer.slug,
        clientName: retainer.clientName,
        retainerName: retainer.name,
        periodId: period.id,
        periodLabel: period.label,
        startDate: period.startDate,
        endDate: period.endDate,
        baseMinutes: closeSummary.baseMinutes,
        rolloverInMinutes: closeSummary.rolloverInMinutes,
        billableMinutes: closeSummary.billableMinutes,
        billableHours: minutesToHours(closeSummary.billableMinutes),
        overageConsumedMinutes: closeSummary.overageConsumedMinutes,
        rolloverOutMinutes: closeSummary.rolloverOutMinutes,
        totalExpiredMinutes: closeSummary.totalExpiredMinutes,
        monthlyFeeCents: closeSummary.monthlyFeeCents,
        overageBilledCents: closeSummary.overageBilledCents,
        totalInvoiceCents: closeSummary.totalInvoiceCents,
        currency: retainer.currency,
        sealedAt: nowIso
      },
      activeKey,
      'RFMSC1'
    );
  }

  period.status = 'closed';
  period.closedAt = nowIso;
  period.closeSummary = closeSummary;
  period.statementCertificate = statementCertificate;

  let nextPeriod = null;
  if (options.openNextPeriod !== false) {
    const nextRange = computeNextMonthRange(period.startDate);
    nextPeriod = openRetainerPeriod(state, retainer, {
      startDate: options.nextStartDate || nextRange.nextStartDate,
      rolloverBuckets: nextBuckets,
      nowIso
    });
  }

  return {
    retainer,
    closedPeriod: period,
    closeSummary,
    statementCertificate,
    nextPeriod
  };
}

module.exports = {
  VALID_ROLLOVER_MODES,
  VALID_OVERAGE_POLICIES,
  VALID_CURRENCIES,
  computeNextMonthRange,
  formatPeriodLabel,
  createRoleRate,
  createRetainer,
  openRetainerPeriod,
  getActivePeriod,
  updateRetainer,
  verifyRetainerPin,
  computePeriodBurn,
  closePeriodAndRollover
};
