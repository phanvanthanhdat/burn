'use strict';

const { randomId } = require('./security');
const { getActivePeriod, computePeriodBurn } = require('./retainer-engine');

const VALID_CATEGORIES = new Set(['engineering', 'design', 'strategy', 'qa', 'support', 'meetings', 'devops', 'general']);
const VALID_ROUNDING = new Set(['none', '6m', '15m', '30m']);

function roundDurationMinutes(rawMinutes, rounding = 'none') {
  const mins = Math.max(1, Math.ceil(Number(rawMinutes || 0)));
  if (rounding === '6m') return Math.ceil(mins / 6) * 6;
  if (rounding === '15m') return Math.ceil(mins / 15) * 15;
  if (rounding === '30m') return Math.ceil(mins / 30) * 30;
  return mins;
}

function resolveRoleAndMember(state, input) {
  let role = null;
  if (input.roleId) {
    role = (state.roleRates || []).find((r) => r.id === input.roleId);
  }
  let member = null;
  if (input.memberId) {
    member = (state.teamMembers || []).find((m) => m.id === input.memberId);
    if (!role && member && member.defaultRoleId) {
      role = (state.roleRates || []).find((r) => r.id === member.defaultRoleId);
    }
  }
  if (!role && state.roleRates && state.roleRates.length > 0) {
    role = state.roleRates[0];
  }
  return { role, member };
}

function logTimeEntry(state, input, options = {}) {
  const retainer = (state.retainers || []).find((r) => r.id === input.retainerId);
  if (!retainer) {
    throw Object.assign(new Error('Retainer not found'), { statusCode: 404, code: 'RETAINER_NOT_FOUND' });
  }
  if (retainer.status === 'archived') {
    throw Object.assign(new Error('Cannot log time on an archived retainer'), { statusCode: 409, code: 'RETAINER_ARCHIVED' });
  }

  // Idempotency deduplication
  if (input.idempotencyKey) {
    const existing = (state.timeEntries || []).find(
      (e) => e.retainerId === retainer.id && e.idempotencyKey === String(input.idempotencyKey)
    );
    if (existing) {
      const period = (state.periods || []).find((p) => p.id === existing.periodId);
      const burn = period ? computePeriodBurn(state, retainer, period) : null;
      return { entry: existing, burn, deduplicated: true, newlyTriggeredWatermarks: [] };
    }
  }

  const period = input.periodId
    ? (state.periods || []).find((p) => p.id === input.periodId && p.retainerId === retainer.id)
    : getActivePeriod(state, retainer.id);

  if (!period) {
    throw Object.assign(new Error('No open retainer period found'), { statusCode: 404, code: 'PERIOD_NOT_FOUND' });
  }
  if (period.status === 'closed') {
    throw Object.assign(
      new Error(`Period ${period.label} is closed and locked against new time entries`),
      { statusCode: 409, code: 'PERIOD_LOCKED' }
    );
  }

  const durationMinutes = Math.round(Number(input.durationMinutes ?? (Number(input.hours || 0) * 60)));
  if (!Number.isFinite(durationMinutes) || durationMinutes <= 0 || durationMinutes > 1440) {
    throw Object.assign(
      new Error('durationMinutes must be an integer between 1 and 1440'),
      { statusCode: 400, code: 'VALIDATION_ERROR' }
    );
  }

  const description = String(input.description || '').trim();
  if (!description) {
    throw Object.assign(new Error('Work description is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  const billable = input.billable !== false;
  const preBurn = computePeriodBurn(state, retainer, period);

  // Enforce overage guardrails on billable time
  if (billable && (retainer.overagePolicy === 'hard_stop' || retainer.overagePolicy === 'require_preapproval')) {
    const allowedMax = preBurn.totalAuthorizedMinutes + (retainer.hardStopGraceMinutes || 0);
    const projectedBillable = preBurn.billableMinutes + durationMinutes;
    const canOverride = Boolean(input.adminOverride && options.actorRole === 'admin');
    if (projectedBillable > allowedMax && !canOverride) {
      const shortageMinutes = projectedBillable - allowedMax;
      const estimatedOverageCents = Math.round((shortageMinutes * retainer.overageRateCentsPerHour) / 60);
      const err = Object.assign(
        new Error(
          `Retainer overage guardrail triggered (${retainer.overagePolicy}): logging ${durationMinutes}m exceeds authorized capacity by ${shortageMinutes}m. Client overage pre-approval is required.`
        ),
        {
          statusCode: 409,
          code: 'OVERAGE_APPROVAL_REQUIRED',
          details: {
            retainerId: retainer.id,
            periodId: period.id,
            overagePolicy: retainer.overagePolicy,
            usedBillableMinutes: preBurn.billableMinutes,
            authorizedMinutes: preBurn.totalAuthorizedMinutes,
            requestedMinutes: durationMinutes,
            shortageMinutes,
            estimatedOverageCents,
            currency: retainer.currency
          }
        }
      );
      throw err;
    }
  }

  const { role, member } = resolveRoleAndMember(state, input);
  const billableRateCentsPerHour = role ? role.billableRateCentsPerHour : retainer.overageRateCentsPerHour;
  const internalCostCentsPerHour = role ? role.internalCostCentsPerHour : 7500;
  const internalCostCents = Math.round((durationMinutes * internalCostCentsPerHour) / 60);
  const standardValueCents = billable ? Math.round((durationMinutes * billableRateCentsPerHour) / 60) : 0;

  const taskCategory = VALID_CATEGORIES.has(input.taskCategory) ? input.taskCategory : 'engineering';
  const nowIso = options.nowIso || new Date().toISOString();

  const entry = {
    id: input.id || randomId('ent'),
    retainerId: retainer.id,
    periodId: period.id,
    idempotencyKey: input.idempotencyKey ? String(input.idempotencyKey) : null,
    workDate: input.workDate || nowIso.slice(0, 10),
    durationMinutes,
    billable,
    taskCategory,
    roleId: role ? role.id : null,
    roleName: role ? role.name : 'General',
    memberId: member ? member.id : (input.memberId || null),
    memberName: member ? member.name : String(input.memberName || options.actor || 'Team Member'),
    billableRateCentsPerHour,
    internalCostCentsPerHour,
    internalCostCents,
    standardValueCents,
    description,
    internalNote: String(input.internalNote || ''),
    tags: Array.isArray(input.tags) ? input.tags.map((t) => String(t).trim()).filter(Boolean).slice(0, 10) : [],
    status: input.status === 'approved' ? 'approved' : 'logged',
    adminOverride: Boolean(input.adminOverride && options.actorRole === 'admin'),
    loggedBy: options.actor || 'system',
    createdAt: nowIso
  };

  state.timeEntries.push(entry);

  const postBurn = computePeriodBurn(state, retainer, period);
  const newlyTriggeredWatermarks = [];
  if (billable) {
    if (!Array.isArray(period.triggeredWatermarks)) period.triggeredWatermarks = [];
    for (const wm of retainer.watermarks || [75, 90, 100]) {
      if (postBurn.burnPctOfIncluded >= wm && !period.triggeredWatermarks.includes(wm)) {
        period.triggeredWatermarks.push(wm);
        newlyTriggeredWatermarks.push(wm);
      }
    }
  }

  return {
    entry,
    burn: postBurn,
    deduplicated: false,
    newlyTriggeredWatermarks
  };
}

function approveTimeEntry(state, entryId, actor = 'admin') {
  const entry = (state.timeEntries || []).find((e) => e.id === entryId);
  if (!entry) {
    throw Object.assign(new Error('Time entry not found'), { statusCode: 404, code: 'ENTRY_NOT_FOUND' });
  }
  if (entry.status === 'voided') {
    throw Object.assign(new Error('Cannot approve a voided entry'), { statusCode: 409, code: 'ENTRY_VOIDED' });
  }
  entry.status = 'approved';
  entry.approvedAt = new Date().toISOString();
  entry.approvedBy = actor;
  return entry;
}

function voidTimeEntry(state, entryId, reason = '', actor = 'admin') {
  const entry = (state.timeEntries || []).find((e) => e.id === entryId);
  if (!entry) {
    throw Object.assign(new Error('Time entry not found'), { statusCode: 404, code: 'ENTRY_NOT_FOUND' });
  }
  const period = (state.periods || []).find((p) => p.id === entry.periodId);
  if (period && period.status === 'closed') {
    throw Object.assign(new Error('Cannot void time entry in a closed period'), { statusCode: 409, code: 'PERIOD_LOCKED' });
  }
  if (entry.status === 'voided') {
    return entry;
  }
  entry.status = 'voided';
  entry.voidedAt = new Date().toISOString();
  entry.voidedBy = actor;
  entry.voidReason = String(reason || 'Voided by administrator');
  return entry;
}

function startTimer(state, input, options = {}) {
  const retainer = (state.retainers || []).find((r) => r.id === input.retainerId);
  if (!retainer) {
    throw Object.assign(new Error('Retainer not found'), { statusCode: 404, code: 'RETAINER_NOT_FOUND' });
  }
  const period = getActivePeriod(state, retainer.id);
  if (!period || period.status === 'closed') {
    throw Object.assign(new Error('No open period for retainer'), { statusCode: 409, code: 'PERIOD_LOCKED' });
  }
  const { role, member } = resolveRoleAndMember(state, input);
  const rounding = VALID_ROUNDING.has(input.rounding) ? input.rounding : '15m';
  const nowIso = options.nowIso || new Date().toISOString();

  const timer = {
    id: randomId('tmr'),
    retainerId: retainer.id,
    periodId: period.id,
    roleId: role ? role.id : null,
    memberId: member ? member.id : (input.memberId || null),
    memberName: member ? member.name : String(input.memberName || options.actor || 'Team Member'),
    taskCategory: VALID_CATEGORIES.has(input.taskCategory) ? input.taskCategory : 'engineering',
    billable: input.billable !== false,
    rounding,
    description: String(input.description || 'Active retainer task').trim(),
    internalNote: String(input.internalNote || ''),
    startedAt: input.startedAt || nowIso,
    status: 'running'
  };
  if (!Array.isArray(state.activeTimers)) state.activeTimers = [];
  state.activeTimers.push(timer);
  return timer;
}

function stopTimer(state, timerId, input = {}, options = {}) {
  const idx = (state.activeTimers || []).findIndex((t) => t.id === timerId);
  if (idx === -1) {
    throw Object.assign(new Error('Active timer not found'), { statusCode: 404, code: 'TIMER_NOT_FOUND' });
  }
  const timer = state.activeTimers[idx];
  const stopIso = input.stoppedAt || options.nowIso || new Date().toISOString();
  const elapsedMs = Math.max(60000, Date.parse(stopIso) - Date.parse(timer.startedAt));
  const rawMinutes = input.overrideMinutes !== undefined
    ? Math.max(1, Number(input.overrideMinutes))
    : Math.max(1, elapsedMs / 60000);
  const rounding = VALID_ROUNDING.has(input.rounding) ? input.rounding : timer.rounding;
  const durationMinutes = roundDurationMinutes(rawMinutes, rounding);

  const result = logTimeEntry(
    state,
    {
      retainerId: timer.retainerId,
      periodId: timer.periodId,
      roleId: timer.roleId,
      memberId: timer.memberId,
      memberName: timer.memberName,
      taskCategory: timer.taskCategory,
      billable: timer.billable,
      durationMinutes,
      description: input.description || timer.description,
      internalNote: input.internalNote !== undefined ? input.internalNote : timer.internalNote,
      adminOverride: Boolean(input.adminOverride)
    },
    options
  );

  // Only remove active timer after entry successfully passes overage guardrails
  state.activeTimers.splice(idx, 1);

  return {
    timer: { ...timer, status: 'stopped', stoppedAt: stopIso, rawMinutes: Math.round(rawMinutes * 10) / 10, roundedMinutes: durationMinutes },
    ...result
  };
}

module.exports = {
  VALID_CATEGORIES,
  VALID_ROUNDING,
  roundDurationMinutes,
  logTimeEntry,
  approveTimeEntry,
  voidTimeEntry,
  startTimer,
  stopTimer
};
