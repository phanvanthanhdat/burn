'use strict';

const {
  randomId,
  sanitizeObject,
  addDaysUtc,
  diffDaysUtc,
  formatUtcDate,
  formatCentsUsd,
  signEd25519Certificate,
  sha256Hex
} = require('./security');
const { storeVaultDocument } = require('./vault-engine');

function getTodayUtc(asOfDate = null) {
  if (asOfDate) {
    const d = String(asOfDate).slice(0, 10);
    if (/^\d{4}-\d{2}-\d{2}$/.test(d)) return d;
  }
  return formatUtcDate(Date.now());
}

/**
 * Computes exact UTC opt-out deadline, renewal urgency bucket, and projected CPI escalator uplift.
 */
function computeContractRenewalState(contract, asOfDate = null) {
  const today = getTodayUtc(asOfDate);
  const fin = contract.financials || {};
  const endDate = contract.endDate || null;
  const noticePeriodDays = Math.max(0, Math.trunc(Number(fin.noticePeriodDays) || 0));
  const autoRenew = Boolean(fin.autoRenew);
  const acvCents = Math.max(0, Math.trunc(Number(fin.acvCents) || 0));
  const cpiCapBps = Math.max(0, Math.trunc(Number(fin.cpiCapBps) || 0));
  const projectedUpliftCents = Math.round((acvCents * cpiCapBps) / 10_000);
  const projectedRenewalAcvCents = acvCents + projectedUpliftCents;

  const optOutDeadline = endDate && autoRenew ? addDaysUtc(endDate, -noticePeriodDays) : endDate;
  const daysToEnd = endDate ? diffDaysUtc(today, endDate) : null;
  const daysToOptOut = optOutDeadline ? diffDaysUtc(today, optOutDeadline) : null;

  let urgency = 'NOT_APPLICABLE';
  if (['OPTED_OUT', 'TERMINATED', 'EXPIRED'].includes(contract.status)) {
    urgency = contract.status;
  } else if (contract.status === 'RENEWAL_NOTICE_SENT') {
    urgency = 'NOTICE_SENT';
  } else if (endDate && daysToOptOut !== null) {
    if (daysToOptOut < 0) {
      urgency = autoRenew ? 'MISSED_WINDOW' : 'EXPIRED';
    } else if (daysToOptOut <= 14) {
      urgency = 'CRITICAL_14D';
    } else if (daysToOptOut <= 30) {
      urgency = 'URGENT_30D';
    } else if (daysToOptOut <= 60) {
      urgency = 'ACTION_60D';
    } else if (daysToOptOut <= 90) {
      urgency = 'WATCH_90D';
    } else {
      urgency = 'SAFE';
    }
  }

  const escalatorExceedsStandard = Boolean(fin.uncappedEscalator) || cpiCapBps > 500;
  const lockedAutoRenewRiskCents =
    autoRenew && !['OPTED_OUT', 'TERMINATED', 'RENEWAL_NOTICE_SENT'].includes(contract.status) && ['MISSED_WINDOW', 'CRITICAL_14D', 'URGENT_30D', 'ACTION_60D'].includes(urgency)
      ? projectedRenewalAcvCents
      : 0;

  return {
    contractId: contract.id,
    title: contract.title,
    counterparty: contract.counterparty,
    direction: contract.direction,
    contractType: contract.contractType,
    status: contract.status,
    endDate,
    autoRenew,
    noticePeriodDays,
    optOutDeadline,
    daysToEnd,
    daysToOptOut,
    urgency,
    acvCents,
    cpiCapBps,
    uncappedEscalator: Boolean(fin.uncappedEscalator),
    projectedUpliftCents,
    projectedRenewalAcvCents,
    escalatorExceedsStandard,
    lockedAutoRenewRiskCents
  };
}

function getRenewalRadar(store, { asOfDate = null, direction = null } = {}) {
  const today = getTodayUtc(asOfDate);
  const items = store.state.contracts
    .filter((c) => !direction || c.direction === direction)
    .map((c) => computeContractRenewalState(c, today))
    .sort((a, b) => {
      const da = a.daysToOptOut ?? 99999;
      const db = b.daysToOptOut ?? 99999;
      return da - db;
    });

  const summary = {
    asOfDate: today,
    totalTracked: items.length,
    missedWindowCount: items.filter((i) => i.urgency === 'MISSED_WINDOW').length,
    critical14dCount: items.filter((i) => i.urgency === 'CRITICAL_14D').length,
    urgent30dCount: items.filter((i) => i.urgency === 'URGENT_30D').length,
    action60dCount: items.filter((i) => i.urgency === 'ACTION_60D').length,
    watch90dCount: items.filter((i) => i.urgency === 'WATCH_90D').length,
    optedOutCount: items.filter((i) => i.urgency === 'OPTED_OUT').length,
    buySideLockedExposureCents: items
      .filter((i) => i.direction === 'BUY_SIDE')
      .reduce((acc, i) => acc + i.lockedAutoRenewRiskCents, 0),
    sellSideRenewalAtRiskCents: items
      .filter((i) => i.direction === 'SELL_SIDE')
      .reduce((acc, i) => acc + i.lockedAutoRenewRiskCents, 0),
    totalProjectedUpliftCents: items
      .filter((i) => !['OPTED_OUT', 'TERMINATED', 'EXPIRED'].includes(i.status))
      .reduce((acc, i) => acc + i.projectedUpliftCents, 0)
  };

  return { summary, items };
}

/**
 * Triggers the Auto-Renewal & Price-Escalator Kill-Switch:
 * Generates a formal non-renewal / renegotiation notice, seals it in the AES-256-GCM vault,
 * issues a native Ed25519 CTRN1 certificate, and neutralizes auto-renewal spend exposure.
 */
function triggerRenewalKillSwitch(store, contractId, input = {}, { actorEmail = 'finance@company.com', asOfDate = null } = {}) {
  const clean = sanitizeObject(input || {});
  const contract = store.state.contracts.find((c) => c.id === contractId);
  if (!contract) {
    const err = new Error('Contract not found');
    err.status = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }
  if (['TERMINATED', 'OPTED_OUT'].includes(contract.status)) {
    const err = new Error(`Contract is already ${contract.status}`);
    err.status = 409;
    err.code = 'KILL_SWITCH_ALREADY_TRIGGERED';
    throw err;
  }

  const today = getTodayUtc(asOfDate);
  const renewalState = computeContractRenewalState(contract, today);
  const actionType = String(clean.actionType || 'NON_RENEWAL_OPT_OUT').toUpperCase(); // NON_RENEWAL_OPT_OUT | PRICE_CAP_RENEGOTIATE
  const reason = String(clean.reason || 'Preventing silent auto-renewal / price escalator lock-in').trim();
  const recipientEmail = String(clean.recipientEmail || contract.counterpartyEmail || 'legal@counterparty.com');
  const timely = renewalState.daysToOptOut === null ? true : renewalState.daysToOptOut >= 0;

  const noticeText = [
    `FORMAL NOTICE OF ${actionType === 'NON_RENEWAL_OPT_OUT' ? 'NON-RENEWAL (OPT-OUT)' : 'PRICE-CAP RENEGOTIATION'}`,
    `Date (UTC): ${today}`,
    `To: ${contract.counterparty} <${recipientEmail}>`,
    `From: ${store.state.workspace.name} <${actorEmail}>`,
    `Agreement: ${contract.title} (ID: ${contract.id})`,
    `Current Term End Date: ${contract.endDate || 'N/A'}`,
    `Contractual Opt-Out Deadline: ${renewalState.optOutDeadline || 'N/A'} (${timely ? 'TIMELY DISPATCH' : 'POST-DEADLINE ESCALATION'})`,
    `Current ACV: ${formatCentsUsd(renewalState.acvCents, contract.financials?.currency)} | Projected Renewal ACV: ${formatCentsUsd(renewalState.projectedRenewalAcvCents, contract.financials?.currency)}`,
    ``,
    `Pursuant to the notice provisions of the above-referenced Agreement, ${store.state.workspace.name} hereby provides formal written notice that it elects ${
      actionType === 'NON_RENEWAL_OPT_OUT'
        ? 'NOT to auto-renew the Agreement upon expiration of the current term.'
        : 'to block automatic price escalation and require written renegotiation prior to any renewal term.'
    }`,
    `Business Justification: ${reason}`
  ].join('\n');

  const noticeSha256 = sha256Hex(noticeText);
  const vaultDoc = storeVaultDocument(store, {
    contractId: contract.id,
    title: `Kill-Switch Notice — ${contract.title} (${today})`,
    docType: 'opt_out_notice',
    counterparty: contract.counterparty,
    classification: 'LEGAL_NOTICE',
    content: noticeText
  }, actorEmail);

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate('CTRN1', {
    workspaceId: store.state.workspace.id,
    contractId: contract.id,
    contractTitle: contract.title,
    counterparty: contract.counterparty,
    actionType,
    dispatchedBy: actorEmail,
    recipientEmail,
    dispatchDateUtc: today,
    optOutDeadlineUtc: renewalState.optOutDeadline,
    timelyBeforeDeadline: timely,
    avoidedExposureCents: renewalState.projectedRenewalAcvCents,
    noticeSha256,
    vaultDocId: vaultDoc.id
  }, signingKey);

  store.state.certificates.push(cert);
  contract.status = actionType === 'NON_RENEWAL_OPT_OUT' ? 'OPTED_OUT' : 'RENEWAL_NOTICE_SENT';
  contract.killSwitchRecord = {
    actionType,
    reason,
    recipientEmail,
    dispatchedBy: actorEmail,
    dispatchedAt: new Date().toISOString(),
    dispatchDateUtc: today,
    timelyBeforeDeadline: timely,
    avoidedExposureCents: renewalState.projectedRenewalAcvCents,
    noticeSha256,
    vaultDocId: vaultDoc.id,
    certId: cert.certId,
    certToken: cert.token
  };
  contract.updatedAt = new Date().toISOString();

  store.appendAudit({
    action: 'contract.renewal.kill_switch_triggered',
    actor: actorEmail,
    resourceType: 'contract',
    resourceId: contract.id,
    details: {
      actionType,
      timelyBeforeDeadline: timely,
      avoidedExposureCents: renewalState.projectedRenewalAcvCents,
      certId: cert.certId,
      vaultDocId: vaultDoc.id
    }
  });
  store.save();

  return {
    contract,
    noticeText,
    vaultDoc,
    certificate: cert
  };
}

function createObligation(store, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  if (!clean.contractId || !clean.title || !clean.dueDate) {
    const err = new Error('Obligation requires contractId, title, and dueDate');
    err.status = 400;
    err.code = 'OBLIGATION_INVALID';
    throw err;
  }
  const contract = store.state.contracts.find((c) => c.id === clean.contractId);
  if (!contract) {
    const err = new Error('Contract not found for obligation');
    err.status = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }

  const ob = {
    id: randomId('obl'),
    contractId: contract.id,
    contractTitle: contract.title,
    counterparty: contract.counterparty,
    category: String(clean.category || 'SOC2_REPORT_DELIVERY').toUpperCase(),
    title: String(clean.title),
    description: String(clean.description || ''),
    ownerEmail: String(clean.ownerEmail || contract.ownerEmail || actorEmail),
    dueDate: String(clean.dueDate).slice(0, 10),
    severity: String(clean.severity || 'HIGH').toUpperCase(), // CRITICAL | HIGH | MEDIUM | LOW
    financialPenaltyCents: Math.max(0, Math.trunc(Number(clean.financialPenaltyCents) || 0)),
    recurringIntervalDays: Math.max(0, Math.trunc(Number(clean.recurringIntervalDays) || 0)),
    status: 'OPEN', // OPEN | FULFILLED | WAIVED
    evidenceNote: null,
    fulfilledBy: null,
    fulfilledAt: null,
    certId: null,
    certToken: null,
    createdBy: actorEmail,
    createdAt: new Date().toISOString()
  };

  store.state.obligations.push(ob);
  store.appendAudit({
    action: 'obligation.created',
    actor: actorEmail,
    resourceType: 'obligation',
    resourceId: ob.id,
    details: { contractId: contract.id, category: ob.category, dueDate: ob.dueDate, severity: ob.severity }
  });
  store.save();
  return ob;
}

function fulfillObligation(store, obligationId, { evidenceNote = '', actorEmail = 'legal@company.com' } = {}) {
  const ob = store.state.obligations.find((o) => o.id === obligationId);
  if (!ob) {
    const err = new Error('Obligation not found');
    err.status = 404;
    err.code = 'OBLIGATION_NOT_FOUND';
    throw err;
  }
  const cleanNote = String(evidenceNote || '').trim();
  if (cleanNote.length < 4) {
    const err = new Error('Fulfilling an obligation requires an evidence note (>= 4 chars)');
    err.status = 400;
    err.code = 'OBLIGATION_EVIDENCE_REQUIRED';
    throw err;
  }

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate('CTOB1', {
    workspaceId: store.state.workspace.id,
    obligationId: ob.id,
    contractId: ob.contractId,
    counterparty: ob.counterparty,
    category: ob.category,
    title: ob.title,
    dueDate: ob.dueDate,
    fulfilledBy: actorEmail,
    evidenceSha256: sha256Hex(cleanNote),
    fulfilledAt: new Date().toISOString()
  }, signingKey);

  store.state.certificates.push(cert);
  ob.status = 'FULFILLED';
  ob.evidenceNote = cleanNote;
  ob.fulfilledBy = actorEmail;
  ob.fulfilledAt = cert.payload.fulfilledAt;
  ob.certId = cert.certId;
  ob.certToken = cert.token;

  // Auto-schedule next recurrence if recurringIntervalDays > 0
  let nextRecurrence = null;
  if (ob.recurringIntervalDays > 0) {
    nextRecurrence = createObligation(store, {
      contractId: ob.contractId,
      category: ob.category,
      title: ob.title,
      description: ob.description,
      ownerEmail: ob.ownerEmail,
      dueDate: addDaysUtc(ob.dueDate, ob.recurringIntervalDays),
      severity: ob.severity,
      financialPenaltyCents: ob.financialPenaltyCents,
      recurringIntervalDays: ob.recurringIntervalDays
    }, actorEmail);
  }

  store.appendAudit({
    action: 'obligation.fulfilled',
    actor: actorEmail,
    resourceType: 'obligation',
    resourceId: ob.id,
    details: { contractId: ob.contractId, certId: cert.certId, nextRecurrenceId: nextRecurrence ? nextRecurrence.id : null }
  });
  store.save();

  return { obligation: ob, certificate: cert, nextRecurrence };
}

function getObligationRadar(store, { asOfDate = null, contractId = null } = {}) {
  const today = getTodayUtc(asOfDate);
  const items = store.state.obligations
    .filter((o) => !contractId || o.contractId === contractId)
    .map((o) => {
      const daysUntilDue = diffDaysUtc(today, o.dueDate);
      let state = o.status;
      if (o.status === 'OPEN') {
        if (daysUntilDue < 0) state = 'OVERDUE';
        else if (daysUntilDue <= 14) state = 'DUE_SOON';
        else state = 'UPCOMING';
      }
      return { ...o, daysUntilDue, radarState: state };
    })
    .sort((a, b) => (a.daysUntilDue ?? 99999) - (b.daysUntilDue ?? 99999));

  return {
    asOfDate: today,
    total: items.length,
    overdueCount: items.filter((i) => i.radarState === 'OVERDUE').length,
    dueSoonCount: items.filter((i) => i.radarState === 'DUE_SOON').length,
    fulfilledCount: items.filter((i) => i.status === 'FULFILLED').length,
    overduePenaltyExposureCents: items
      .filter((i) => i.radarState === 'OVERDUE')
      .reduce((acc, i) => acc + (i.financialPenaltyCents || 0), 0),
    items
  };
}

/**
 * Idempotent 24h-Cooldown Governance & Renewal Radar Sweep.
 */
async function runRadarSweep(store, { asOfDate = null, force = false, actorEmail = 'system', dispatchEvent = null } = {}) {
  const today = getTodayUtc(asOfDate);
  const nowMs = Date.now();
  const cooldownMs = 24 * 60 * 60 * 1000;
  if (!store.state.sweepState) {
    store.state.sweepState = { lastSweepAt: null, cooldowns: {} };
  }
  const cooldowns = store.state.sweepState.cooldowns;

  const renewalRadar = getRenewalRadar(store, { asOfDate: today });
  const obligationRadar = getObligationRadar(store, { asOfDate: today });

  const alerts = [];
  const suppressedByCooldown = [];

  const maybeAlert = async (key, eventType, payload) => {
    const lastFired = cooldowns[key] || 0;
    if (!force && nowMs - lastFired < cooldownMs) {
      suppressedByCooldown.push({ key, eventType });
      return;
    }
    cooldowns[key] = nowMs;
    alerts.push({ key, eventType, payload });
    if (typeof dispatchEvent === 'function') {
      await dispatchEvent(eventType, payload);
    }
  };

  for (const r of renewalRadar.items) {
    if (r.urgency === 'MISSED_WINDOW') {
      await maybeAlert(`renewal:missed:${r.contractId}`, 'renewal.window.missed', r);
    } else if (r.urgency === 'CRITICAL_14D' || r.urgency === 'URGENT_30D') {
      await maybeAlert(`renewal:urgent:${r.contractId}`, 'renewal.window.urgent', r);
    }
    if (r.escalatorExceedsStandard && !['OPTED_OUT', 'TERMINATED', 'EXPIRED'].includes(r.status)) {
      await maybeAlert(`escalator:breach:${r.contractId}`, 'escalator.cap.breach', r);
    }
  }

  for (const ob of obligationRadar.items) {
    if (ob.radarState === 'OVERDUE') {
      await maybeAlert(`obligation:overdue:${ob.id}`, 'obligation.overdue', ob);
    }
  }

  store.state.sweepState.lastSweepAt = new Date().toISOString();
  store.appendAudit({
    action: 'radar.sweep.executed',
    actor: actorEmail,
    resourceType: 'radar',
    resourceId: today,
    details: {
      asOfDate: today,
      force,
      alertsFired: alerts.length,
      suppressedCount: suppressedByCooldown.length
    }
  });
  store.save();

  return {
    asOfDate: today,
    alertsFired: alerts.length,
    suppressedCount: suppressedByCooldown.length,
    alerts,
    suppressedByCooldown,
    renewalSummary: renewalRadar.summary,
    overdueObligations: obligationRadar.overdueCount
  };
}

/**
 * Deterministic Deal / Vendor Provisioning Gate (for CRM/CI/CD & Express HTTP 451 middleware).
 */
function evaluateDealGate(store, { contractId, requireExecuted = false, maxRiskScore = 60, asOfDate = null } = {}) {
  const contract = store.state.contracts.find((c) => c.id === contractId);
  if (!contract) {
    return {
      decision: 'BLOCK',
      code: 'CONTRACT_NOT_FOUND',
      reasons: [`Contract ${contractId} does not exist in ContractForge`],
      contractId
    };
  }

  const today = getTodayUtc(asOfDate);
  const reasons = [];
  const warnings = [];

  const risk = contract.riskAssessment || { riskScore: 0, blockerCount: 0, requiredApproverTracks: [] };
  const openRedlines = store.state.redlineProposals.filter((p) => p.contractId === contract.id && p.status === 'OPEN');
  const overdueObligations = getObligationRadar(store, { asOfDate: today, contractId: contract.id }).items.filter((i) => i.radarState === 'OVERDUE');
  const renewal = computeContractRenewalState(contract, today);

  if (requireExecuted && contract.status !== 'EXECUTED') {
    reasons.push(`Contract status is ${contract.status}; EXECUTED required before provisioning/close.`);
  }
  if (['TERMINATED', 'EXPIRED'].includes(contract.status)) {
    reasons.push(`Contract is ${contract.status} and cannot authorize active provisioning.`);
  }
  if (risk.blockerCount > 0 && contract.status !== 'EXECUTED') {
    reasons.push(`${risk.blockerCount} unresolved REDLINE_BLOCKER clause(s) require Legal/Finance deviation sign-off.`);
  }
  if (risk.riskScore > maxRiskScore && contract.status !== 'EXECUTED') {
    reasons.push(`Contract risk score ${risk.riskScore} exceeds policy max threshold ${maxRiskScore}.`);
  }
  if (openRedlines.length > 0) {
    warnings.push(`${openRedlines.length} open counterparty redline proposal(s) awaiting resolution.`);
  }
  if (overdueObligations.length > 0) {
    const hasCritical = overdueObligations.some((o) => o.severity === 'CRITICAL');
    if (hasCritical) {
      reasons.push(`${overdueObligations.length} overdue contractual obligation(s) including CRITICAL SLA/DPA commitment.`);
    } else {
      warnings.push(`${overdueObligations.length} overdue contractual obligation(s) pending fulfillment.`);
    }
  }
  if (renewal.urgency === 'MISSED_WINDOW') {
    warnings.push(`Auto-renewal opt-out deadline (${renewal.optOutDeadline}) has passed.`);
  }

  let decision = 'ALLOW';
  if (reasons.length > 0) {
    decision = 'BLOCK';
  } else if (warnings.length > 0) {
    decision = 'WARN';
  }

  return {
    decision,
    contractId: contract.id,
    title: contract.title,
    counterparty: contract.counterparty,
    status: contract.status,
    riskScore: risk.riskScore,
    riskBand: risk.riskBand || 'LOW',
    openRedlines: openRedlines.length,
    overdueObligations: overdueObligations.length,
    renewalUrgency: renewal.urgency,
    reasons,
    warnings,
    evaluatedAt: new Date().toISOString()
  };
}

module.exports = {
  getTodayUtc,
  computeContractRenewalState,
  getRenewalRadar,
  triggerRenewalKillSwitch,
  createObligation,
  fulfillObligation,
  getObligationRadar,
  runRadarSweep,
  evaluateDealGate
};
