'use strict';

const { randomId } = require('./security');

const VALID_CASE_STATUSES = new Set(['open', 'in_progress', 'resolved', 'saved', 'churned']);

function shouldTriggerFollowUp(response) {
  if (!response) return { trigger: false };
  if (response.surveyType === 'churn_exit') {
    return {
      trigger: true,
      priority: response.saveOffer?.accepted ? 'high' : 'critical',
      reason: response.saveOffer?.accepted ? 'Churn-exit retention offer accepted — confirm save' : 'Churn-exit cancellation response'
    };
  }
  if (response.scoreBucket === 'detractor') {
    const highArr = Number(response.account?.arrCents || 0) >= 5000000;
    return {
      trigger: true,
      priority: (highArr || response.primaryScore <= 3) ? 'critical' : 'high',
      reason: `NPS Detractor (${response.primaryScore}/10)`
    };
  }
  if (response.scoreBucket === 'unsatisfied') {
    return {
      trigger: true,
      priority: response.primaryScore === 1 ? 'critical' : 'high',
      reason: `Low CSAT (${response.primaryScore}/5)`
    };
  }
  if (response.scoreBucket === 'high_effort') {
    return {
      trigger: true,
      priority: 'normal',
      reason: `High CES Effort (${response.primaryScore}/7)`
    };
  }
  if (response.churnRisk && response.churnRisk.score >= 60) {
    return {
      trigger: true,
      priority: response.churnRisk.score >= 75 ? 'critical' : 'high',
      reason: `High churn risk (${response.churnRisk.score}/100)`
    };
  }
  return { trigger: false };
}

function slaHoursForPriority(priority, workspace = {}) {
  const map = workspace.slaHoursByPriority || { critical: 4, high: 12, normal: 48 };
  return Number(map[priority] || 24);
}

function maybeCreateFollowUpCase(state, response, options = {}) {
  const check = shouldTriggerFollowUp(response);
  if (!check.trigger) return null;

  const nowMs = options.nowMs ? Number(options.nowMs) : Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const slaHours = slaHoursForPriority(check.priority, state.workspace);
  const slaDueAt = new Date(nowMs + slaHours * 3600000).toISOString();

  const owner = options.owner || state.workspace?.defaultCsmOwner || 'csm-oncall@surveyforge.local';
  const followUp = {
    id: randomId('case'),
    responseId: response.id,
    surveyId: response.surveyId,
    surveySlug: response.surveySlug,
    surveyType: response.surveyType,
    accountId: response.account?.id || null,
    accountName: response.account?.name || 'Unnamed Account',
    arrCents: Number(response.account?.arrCents || 0),
    respondentName: response.respondent?.name || null,
    respondentEmail: response.respondent?.email || null,
    primaryScore: response.primaryScore,
    scoreBucket: response.scoreBucket,
    churnRiskScore: response.churnRisk?.score ?? 0,
    themes: response.sentiment?.themes || [],
    priority: check.priority,
    triggerReason: check.reason,
    status: response.saveOffer?.accepted ? 'in_progress' : 'open',
    owner,
    slaHours,
    slaDueAt,
    slaBreached: false,
    slaBreachedAt: null,
    lastNudgedAt: null,
    savedArrCents: response.saveOffer?.accepted ? Number(response.account?.arrCents || 0) : 0,
    resolutionSummary: null,
    internalNotes: [
      {
        id: randomId('note'),
        author: 'system',
        visibility: 'internal',
        text: `Auto-triaged: ${check.reason}. Comment: "${String(response.comment || '').slice(0, 240)}"`,
        createdAt: nowIso
      }
    ],
    createdAt: nowIso,
    updatedAt: nowIso,
    resolvedAt: null
  };

  if (!Array.isArray(state.followUps)) state.followUps = [];
  state.followUps.push(followUp);
  return followUp;
}

function updateFollowUpCase(state, caseId, patch = {}, actor = 'cs_pm') {
  const item = (state.followUps || []).find((f) => f.id === caseId);
  if (!item) {
    const err = new Error('Follow-up case not found');
    err.statusCode = 404;
    err.code = 'CASE_NOT_FOUND';
    throw err;
  }
  const nowIso = new Date().toISOString();
  if (patch.owner !== undefined) item.owner = String(patch.owner).trim().slice(0, 120);
  if (patch.priority !== undefined && ['critical', 'high', 'normal'].includes(patch.priority)) {
    item.priority = patch.priority;
  }
  if (patch.status !== undefined) {
    if (!VALID_CASE_STATUSES.has(patch.status)) {
      const err = new Error(`Invalid case status '${patch.status}'`);
      err.statusCode = 400;
      err.code = 'INVALID_STATUS';
      throw err;
    }
    item.status = patch.status;
    if (['resolved', 'saved', 'churned'].includes(patch.status) && !item.resolvedAt) {
      item.resolvedAt = nowIso;
    }
  }
  if (patch.savedArrCents !== undefined) {
    item.savedArrCents = Math.max(0, Math.round(Number(patch.savedArrCents)));
  } else if (patch.status === 'saved' && item.savedArrCents === 0) {
    item.savedArrCents = item.arrCents;
  }
  if (patch.resolutionSummary !== undefined) {
    item.resolutionSummary = String(patch.resolutionSummary).trim().slice(0, 1000);
  }
  if (patch.internalNote && String(patch.internalNote).trim()) {
    item.internalNotes.push({
      id: randomId('note'),
      author: actor,
      visibility: 'internal',
      text: String(patch.internalNote).trim().slice(0, 2000),
      createdAt: nowIso
    });
  }
  item.updatedAt = nowIso;
  return item;
}

function acceptResponseSaveOffer(state, responseId, nowIso = null) {
  const resp = (state.responses || []).find((r) => r.id === responseId);
  if (!resp) {
    const err = new Error('Response not found');
    err.statusCode = 404;
    err.code = 'RESPONSE_NOT_FOUND';
    throw err;
  }
  if (!resp.saveOffer) {
    const err = new Error('No retention save offer is attached to this response');
    err.statusCode = 409;
    err.code = 'NO_SAVE_OFFER';
    throw err;
  }
  const ts = nowIso || new Date().toISOString();
  resp.saveOffer.accepted = true;
  resp.saveOffer.acceptedAt = ts;
  // Re-adjust churn risk down and update linked case if any
  resp.churnRisk = {
    score: Math.max(15, (resp.churnRisk?.score ?? 80) - 35),
    band: 'moderate'
  };
  const linkedCase = (state.followUps || []).find((f) => f.responseId === resp.id);
  if (linkedCase) {
    linkedCase.status = 'saved';
    linkedCase.savedArrCents = linkedCase.arrCents;
    linkedCase.resolvedAt = ts;
    linkedCase.updatedAt = ts;
    linkedCase.resolutionSummary = `Retention save offer accepted: ${resp.saveOffer.headline}`;
  }
  return { response: resp, followUp: linkedCase || null };
}

function runFollowUpSlaSweep(state, options = {}) {
  const nowMs = options.nowMs ? Number(options.nowMs) : Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const nudgeCooldownMs = Math.max(60000, Number(options.nudgeCooldownMinutes ?? 240) * 60000);

  const newlyBreached = [];
  const nudged = [];
  const openCases = (state.followUps || []).filter((f) => f.status === 'open' || f.status === 'in_progress');

  for (const item of openCases) {
    const dueMs = Date.parse(item.slaDueAt);
    if (!Number.isNaN(dueMs) && nowMs > dueMs) {
      if (!item.slaBreached) {
        item.slaBreached = true;
        item.slaBreachedAt = nowIso;
        item.updatedAt = nowIso;
        newlyBreached.push(item);
      }
      const lastNudgeMs = item.lastNudgedAt ? Date.parse(item.lastNudgedAt) : 0;
      if (!lastNudgeMs || (nowMs - lastNudgeMs) >= nudgeCooldownMs) {
        item.lastNudgedAt = nowIso;
        nudged.push(item);
      }
    }
  }

  return {
    checkedAt: nowIso,
    totalOpenCases: openCases.length,
    newlyBreachedCount: newlyBreached.length,
    nudgedCount: nudged.length,
    newlyBreached: newlyBreached.map((c) => ({ id: c.id, accountName: c.accountName, priority: c.priority, arrCents: c.arrCents })),
    nudged: nudged.map((c) => ({ id: c.id, accountName: c.accountName, owner: c.owner, slaDueAt: c.slaDueAt }))
  };
}

module.exports = {
  VALID_CASE_STATUSES,
  shouldTriggerFollowUp,
  maybeCreateFollowUpCase,
  updateFollowUpCase,
  acceptResponseSaveOffer,
  runFollowUpSlaSweep
};
