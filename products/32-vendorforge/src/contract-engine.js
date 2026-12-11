'use strict';

const { randomId, signToken, appendAudit } = require('./security');
const { recalculateVendorRisk } = require('./risk-engine');

const DAY_MS = 86400 * 1000;

function parseYmdUtcMs(ymd) {
  if (!ymd || typeof ymd !== 'string') return NaN;
  const match = ymd.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (!match) return Date.parse(ymd);
  return Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
}

function formatUtcYmd(ms) {
  const d = new Date(ms);
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, '0');
  const day = String(d.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function evaluateContractRadar(contract, nowMs = Date.now()) {
  const todayStartUtc = Date.UTC(
    new Date(nowMs).getUTCFullYear(),
    new Date(nowMs).getUTCMonth(),
    new Date(nowMs).getUTCDate()
  );

  const renewalMs = parseYmdUtcMs(contract.renewalDate);
  const noticeDays = Math.max(0, Math.round(Number(contract.noticeWindowDays) || 0));
  const cancelByMs = Number.isFinite(renewalMs) ? renewalMs - noticeDays * DAY_MS : NaN;

  const daysUntilRenewal = Number.isFinite(renewalMs) ? Math.round((renewalMs - todayStartUtc) / DAY_MS) : null;
  const daysUntilCancelDeadline = Number.isFinite(cancelByMs) ? Math.round((cancelByMs - todayStartUtc) / DAY_MS) : null;
  const cancelByDate = Number.isFinite(cancelByMs) ? formatUtcYmd(cancelByMs) : null;

  const annualSpendCents = Math.max(0, Math.round(Number(contract.annualSpendCents) || 0));
  const seatCount = Math.max(0, Math.round(Number(contract.seatCount) || 0));
  const monthlySpendCents = Math.round(annualSpendCents / 12);
  const costPerSeatAnnualCents = seatCount > 0 ? Math.round(annualSpendCents / seatCount) : 0;

  let urgency = 'safe';
  if (contract.status === 'terminated' || contract.status === 'termination_notice_sent') {
    urgency = 'resolved';
  } else if (daysUntilCancelDeadline !== null) {
    if (contract.autoRenew && daysUntilCancelDeadline < 0 && daysUntilRenewal !== null && daysUntilRenewal >= 0) {
      urgency = 'missed_window';
    } else if (daysUntilCancelDeadline <= 14) {
      urgency = 'critical_14d';
    } else if (daysUntilCancelDeadline <= 30) {
      urgency = 'urgent_30d';
    } else if (daysUntilCancelDeadline <= 60) {
      urgency = 'warning_60d';
    } else if (daysUntilCancelDeadline <= 90) {
      urgency = 'upcoming_90d';
    }
  }

  const autoRenewAtRisk = Boolean(
    contract.autoRenew &&
    contract.status !== 'terminated' &&
    contract.status !== 'termination_notice_sent' &&
    contract.status !== 'approved_renew' &&
    daysUntilCancelDeadline !== null &&
    daysUntilCancelDeadline <= 60
  );

  return {
    ...contract,
    annualSpendCents,
    monthlySpendCents,
    seatCount,
    costPerSeatAnnualCents,
    noticeWindowDays: noticeDays,
    cancelByDate,
    daysUntilRenewal,
    daysUntilCancelDeadline,
    urgency,
    autoRenewAtRisk
  };
}

function createOrUpdateContract(state, input, actor = 'admin') {
  const vendor = (state.vendors || []).find((v) => v.id === input.vendorId);
  if (!vendor) {
    const err = new Error('Vendor not found');
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }

  const renewalMs = parseYmdUtcMs(input.renewalDate);
  if (!Number.isFinite(renewalMs)) {
    const err = new Error('Valid renewalDate (YYYY-MM-DD) is required');
    err.status = 400;
    err.code = 'INVALID_RENEWAL_DATE';
    throw err;
  }

  const annualSpendCents = Math.max(0, Math.round(Number(input.annualSpendCents) || 0));
  const seatCount = Math.max(0, Math.round(Number(input.seatCount) || 0));
  const noticeWindowDays = Math.max(0, Math.min(365, Math.round(Number(input.noticeWindowDays ?? 60))));
  const nowIso = new Date().toISOString();

  if (input.id) {
    const existing = (state.contracts || []).find((c) => c.id === input.id);
    if (!existing) {
      const err = new Error('Contract not found');
      err.status = 404;
      err.code = 'CONTRACT_NOT_FOUND';
      throw err;
    }
    existing.contractTitle = String(input.contractTitle || existing.contractTitle);
    existing.annualSpendCents = annualSpendCents;
    existing.currency = String(input.currency || existing.currency || 'USD').toUpperCase();
    existing.billingCycle = String(input.billingCycle || existing.billingCycle || 'annual');
    existing.seatCount = seatCount;
    existing.startDate = input.startDate || existing.startDate;
    existing.renewalDate = formatUtcYmd(renewalMs);
    existing.noticeWindowDays = noticeWindowDays;
    existing.autoRenew = input.autoRenew !== undefined ? Boolean(input.autoRenew) : existing.autoRenew;
    existing.ownerEmail = String(input.ownerEmail || existing.ownerEmail || vendor.ownerEmail || '');
    existing.department = String(input.department || existing.department || vendor.department || 'Engineering');
    existing.internalNotes = input.internalNotes !== undefined ? String(input.internalNotes) : existing.internalNotes;
    existing.updatedAt = nowIso;
    appendAudit(state, 'contract.updated', actor, 'contract', existing.id, {
      vendorId: vendor.id,
      annualSpendCents,
      renewalDate: existing.renewalDate,
      noticeWindowDays
    });
    return evaluateContractRadar(existing);
  }

  const contract = {
    id: randomId('ctr'),
    vendorId: vendor.id,
    contractTitle: String(input.contractTitle || `${vendor.name} Subscription Agreement`),
    annualSpendCents,
    currency: String(input.currency || 'USD').toUpperCase(),
    billingCycle: String(input.billingCycle || 'annual'),
    seatCount,
    startDate: input.startDate || formatUtcYmd(Date.now()),
    renewalDate: formatUtcYmd(renewalMs),
    noticeWindowDays,
    autoRenew: input.autoRenew !== false,
    status: 'active',
    ownerEmail: String(input.ownerEmail || vendor.ownerEmail || 'finance@company.com'),
    department: String(input.department || vendor.department || 'Engineering'),
    internalNotes: String(input.internalNotes || ''),
    decisionHistory: [],
    createdAt: nowIso,
    updatedAt: nowIso
  };
  state.contracts.push(contract);
  appendAudit(state, 'contract.created', actor, 'contract', contract.id, {
    vendorId: vendor.id,
    annualSpendCents,
    renewalDate: contract.renewalDate,
    noticeWindowDays,
    autoRenew: contract.autoRenew
  });
  return evaluateContractRadar(contract);
}

function issueRenewalKillSwitchToken(state, contractId, actor = 'admin', ttlSeconds = 86400 * 14) {
  const contract = (state.contracts || []).find((c) => c.id === contractId);
  if (!contract) {
    const err = new Error('Contract not found');
    err.status = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }
  const signed = signToken(
    {
      contractId: contract.id,
      vendorId: contract.vendorId,
      scope: 'renewal_kill_switch'
    },
    state.secrets.tokenSecret,
    ttlSeconds,
    'VFRK1'
  );
  appendAudit(state, 'contract.killswitch_link_issued', actor, 'contract', contract.id, {
    jti: signed.payload.jti,
    exp: signed.payload.exp
  });
  return {
    token: signed.token,
    jti: signed.payload.jti,
    expiresAt: new Date(signed.payload.exp * 1000).toISOString()
  };
}

function recordRenewalDecision(state, contractId, decisionInput, actor = 'admin') {
  const contract = (state.contracts || []).find((c) => c.id === contractId);
  if (!contract) {
    const err = new Error('Contract not found');
    err.status = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }
  const action = String(decisionInput.decision || '').toLowerCase();
  const statusMap = {
    renew: 'approved_renew',
    renegotiate: 'renegotiating',
    terminate: 'termination_notice_sent',
    finalize_termination: 'terminated'
  };
  const nextStatus = statusMap[action];
  if (!nextStatus) {
    const err = new Error('Decision must be one of: renew, renegotiate, terminate, finalize_termination');
    err.status = 400;
    err.code = 'INVALID_DECISION';
    throw err;
  }

  const nowIso = new Date().toISOString();
  const prevStatus = contract.status;
  contract.status = nextStatus;
  if (action === 'terminate' || action === 'finalize_termination') {
    contract.autoRenew = false;
    contract.terminationNoticeSentAt = contract.terminationNoticeSentAt || nowIso;
  }
  if (action === 'renew' && decisionInput.nextRenewalDate) {
    const parsed = parseYmdUtcMs(decisionInput.nextRenewalDate);
    if (Number.isFinite(parsed)) {
      contract.renewalDate = formatUtcYmd(parsed);
    }
  }
  if (decisionInput.targetSavingsCents !== undefined) {
    contract.targetSavingsCents = Math.max(0, Math.round(Number(decisionInput.targetSavingsCents) || 0));
  }
  contract.updatedAt = nowIso;

  const entry = {
    id: randomId('dec'),
    decision: action,
    previousStatus: prevStatus,
    newStatus: nextStatus,
    decidedBy: String(decisionInput.decidedBy || actor),
    rationale: String(decisionInput.rationale || ''),
    decidedAt: nowIso
  };
  if (!Array.isArray(contract.decisionHistory)) contract.decisionHistory = [];
  contract.decisionHistory.push(entry);

  if (action === 'finalize_termination') {
    const vendor = (state.vendors || []).find((v) => v.id === contract.vendorId);
    if (vendor) {
      vendor.status = 'offboarded';
      vendor.offboardedAt = nowIso;
    }
  }

  appendAudit(state, `contract.decision_${action}`, entry.decidedBy, 'contract', contract.id, {
    vendorId: contract.vendorId,
    previousStatus: prevStatus,
    newStatus: nextStatus,
    rationale: entry.rationale
  });

  return {
    contract: evaluateContractRadar(contract),
    decision: entry
  };
}

function computeSpendAndOverlapAnalytics(state, nowMs = Date.now()) {
  const vendorById = new Map((state.vendors || []).map((v) => [v.id, v]));
  const evaluated = (state.contracts || []).map((c) => {
    const item = evaluateContractRadar(c, nowMs);
    const vendor = vendorById.get(c.vendorId);
    return {
      ...item,
      vendorName: vendor ? vendor.name : 'Unknown Vendor',
      vendorCategory: vendor ? vendor.category : 'Other',
      vendorTier: vendor ? vendor.inherentTier : 'medium'
    };
  });

  const activeContracts = evaluated.filter((c) => c.status !== 'terminated');
  let totalAnnualSpendCents = 0;
  let upcoming90dExposureCents = 0;
  let autoRenewAtRiskCents = 0;
  let missedWindowCount = 0;
  let critical14dCount = 0;
  let urgent30dCount = 0;
  let warning60dCount = 0;
  let terminatedSavingsCents = 0;

  const byDepartment = {};
  const byCategory = {};
  const categoryVendors = new Map();

  for (const c of evaluated) {
    if (c.status === 'terminated' || c.status === 'termination_notice_sent') {
      terminatedSavingsCents += c.annualSpendCents;
    }
    if (c.status === 'terminated') continue;

    totalAnnualSpendCents += c.annualSpendCents;
    byDepartment[c.department] = (byDepartment[c.department] || 0) + c.annualSpendCents;
    byCategory[c.vendorCategory] = (byCategory[c.vendorCategory] || 0) + c.annualSpendCents;

    if (!categoryVendors.has(c.vendorCategory)) {
      categoryVendors.set(c.vendorCategory, []);
    }
    categoryVendors.get(c.vendorCategory).push({
      vendorId: c.vendorId,
      vendorName: c.vendorName,
      contractId: c.id,
      annualSpendCents: c.annualSpendCents
    });

    if (c.daysUntilCancelDeadline !== null && c.daysUntilCancelDeadline <= 90) {
      upcoming90dExposureCents += c.annualSpendCents;
    }
    if (c.autoRenewAtRisk) {
      autoRenewAtRiskCents += c.annualSpendCents;
    }
    if (c.urgency === 'missed_window') missedWindowCount += 1;
    else if (c.urgency === 'critical_14d') critical14dCount += 1;
    else if (c.urgency === 'urgent_30d') urgent30dCount += 1;
    else if (c.urgency === 'warning_60d') warning60dCount += 1;
  }

  // Detect duplicate SaaS category overlaps (>= 2 active paid contracts in the same category)
  const overlaps = [];
  for (const [category, items] of categoryVendors.entries()) {
    const distinctVendors = new Map();
    for (const item of items) {
      const existing = distinctVendors.get(item.vendorId);
      if (existing) {
        existing.annualSpendCents += item.annualSpendCents;
      } else {
        distinctVendors.set(item.vendorId, { ...item });
      }
    }
    const list = Array.from(distinctVendors.values()).sort((a, b) => b.annualSpendCents - a.annualSpendCents);
    if (list.length >= 2) {
      const totalCatSpend = list.reduce((acc, x) => acc + x.annualSpendCents, 0);
      // Conservative consolidation savings estimate: 65% of non-primary overlapping vendors
      const potentialSavingsCents = Math.round(list.slice(1).reduce((acc, x) => acc + x.annualSpendCents, 0) * 0.65);
      overlaps.push({
        category,
        vendorCount: list.length,
        totalAnnualSpendCents: totalCatSpend,
        potentialSavingsCents,
        vendors: list
      });
    }
  }
  overlaps.sort((a, b) => b.potentialSavingsCents - a.potentialSavingsCents);

  const radarSorted = activeContracts.sort((a, b) => {
    const da = a.daysUntilCancelDeadline ?? 99999;
    const db = b.daysUntilCancelDeadline ?? 99999;
    return da - db;
  });

  return {
    totalAnnualSpendCents,
    totalMonthlySpendCents: Math.round(totalAnnualSpendCents / 12),
    activeContractCount: activeContracts.length,
    upcoming90dExposureCents,
    autoRenewAtRiskCents,
    terminatedSavingsCents,
    urgencyCounts: {
      missed_window: missedWindowCount,
      critical_14d: critical14dCount,
      urgent_30d: urgent30dCount,
      warning_60d: warning60dCount
    },
    byDepartment,
    byCategory,
    overlaps,
    potentialConsolidationSavingsCents: overlaps.reduce((acc, o) => acc + o.potentialSavingsCents, 0),
    radar: radarSorted
  };
}

function runRadarAndComplianceSweep(state, nowMs = Date.now(), actor = 'radar_sweep') {
  if (!state.alertDedupe) state.alertDedupe = {};
  const alerts = [];
  const cooldownMs = 24 * 3600 * 1000;
  const vendorById = new Map((state.vendors || []).map((v) => [v.id, v]));

  const emitOnce = (alertKey, eventName, payload) => {
    const lastSent = state.alertDedupe[alertKey];
    if (lastSent && nowMs - lastSent < cooldownMs) {
      return false;
    }
    state.alertDedupe[alertKey] = nowMs;
    alerts.push({ alertKey, eventName, payload });
    return true;
  };

  // 1. SaaS Auto-Renewal Kill-Switch Radar
  for (const contract of state.contracts || []) {
    if (contract.status === 'terminated' || contract.status === 'termination_notice_sent' || contract.status === 'approved_renew') {
      continue;
    }
    const ev = evaluateContractRadar(contract, nowMs);
    const vendor = vendorById.get(contract.vendorId);
    const vendorName = vendor ? vendor.name : contract.vendorId;

    if (ev.urgency === 'missed_window') {
      emitOnce(`renewal:${contract.id}:missed_window`, 'renewal.window_missed', {
        contractId: contract.id,
        vendorId: contract.vendorId,
        vendorName,
        renewalDate: ev.renewalDate,
        cancelByDate: ev.cancelByDate,
        annualSpendCents: ev.annualSpendCents
      });
    } else if (ev.urgency === 'critical_14d' || ev.urgency === 'urgent_30d' || ev.urgency === 'warning_60d' || ev.urgency === 'upcoming_90d') {
      emitOnce(`renewal:${contract.id}:${ev.urgency}`, 'renewal.deadline_approaching', {
        contractId: contract.id,
        vendorId: contract.vendorId,
        vendorName,
        urgency: ev.urgency,
        cancelByDate: ev.cancelByDate,
        daysUntilCancelDeadline: ev.daysUntilCancelDeadline,
        renewalDate: ev.renewalDate,
        annualSpendCents: ev.annualSpendCents
      });
    }
  }

  // 2. Vendor Annual Re-Review Due / Overdue Sweep
  for (const vendor of state.vendors || []) {
    if (vendor.status === 'offboarded' || vendor.status === 'terminated') continue;
    recalculateVendorRisk(state, vendor, nowMs);
    if (vendor.nextReviewAt) {
      const dueMs = parseYmdUtcMs(vendor.nextReviewAt);
      const daysLeft = Math.round((dueMs - nowMs) / DAY_MS);
      if (daysLeft < 0) {
        emitOnce(`rereview:${vendor.id}:overdue`, 'vendor.rereview_overdue', {
          vendorId: vendor.id,
          vendorName: vendor.name,
          inherentTier: vendor.inherentTier,
          nextReviewAt: vendor.nextReviewAt,
          daysOverdue: Math.abs(daysLeft)
        });
      } else if (daysLeft <= 30) {
        emitOnce(`rereview:${vendor.id}:due_30d`, 'vendor.rereview_due', {
          vendorId: vendor.id,
          vendorName: vendor.name,
          inherentTier: vendor.inherentTier,
          nextReviewAt: vendor.nextReviewAt,
          daysUntilDue: daysLeft
        });
      }
    }
  }

  // 3. Compliance Evidence Expiry Sweep (SOC2 / ISO / DPA / PenTest)
  for (const ev of state.evidence || []) {
    if (ev.archived || !ev.expiresAt) continue;
    const expMs = parseYmdUtcMs(ev.expiresAt);
    if (!Number.isFinite(expMs)) continue;
    const daysLeft = Math.round((expMs - nowMs) / DAY_MS);
    const vendor = vendorById.get(ev.vendorId);
    const vendorName = vendor ? vendor.name : ev.vendorId;
    if (daysLeft < 0) {
      emitOnce(`evidence:${ev.id}:expired`, 'evidence.expired', {
        evidenceId: ev.id,
        vendorId: ev.vendorId,
        vendorName,
        evidenceType: ev.evidenceType,
        expiresAt: ev.expiresAt
      });
    } else if (daysLeft <= 30) {
      emitOnce(`evidence:${ev.id}:expiring_30d`, 'evidence.expiring_soon', {
        evidenceId: ev.id,
        vendorId: ev.vendorId,
        vendorName,
        evidenceType: ev.evidenceType,
        expiresAt: ev.expiresAt,
        daysUntilExpiry: daysLeft
      });
    }
  }

  // 4. Risk Finding Remediation SLA Breach Sweep
  for (const f of state.findings || []) {
    if (f.status !== 'open' && f.status !== 'in_remediation') continue;
    if (!f.dueDate) continue;
    const dueMs = parseYmdUtcMs(f.dueDate);
    if (Number.isFinite(dueMs) && dueMs < nowMs) {
      const vendor = vendorById.get(f.vendorId);
      emitOnce(`finding:${f.id}:sla_breached`, 'finding.sla_breached', {
        findingId: f.id,
        vendorId: f.vendorId,
        vendorName: vendor ? vendor.name : f.vendorId,
        severity: f.severity,
        title: f.title,
        dueDate: f.dueDate
      });
    }
  }

  appendAudit(state, 'radar.sweep_executed', actor, 'workspace', state.workspace.slug, {
    alertsTriggered: alerts.length,
    at: new Date(nowMs).toISOString()
  });

  return {
    sweptAt: new Date(nowMs).toISOString(),
    alertsTriggered: alerts.length,
    alerts
  };
}

module.exports = {
  parseYmdUtcMs,
  formatUtcYmd,
  evaluateContractRadar,
  createOrUpdateContract,
  issueRenewalKillSwitchToken,
  recordRenewalDecision,
  computeSpendAndOverlapAnalytics,
  runRadarAndComplianceSweep
};
