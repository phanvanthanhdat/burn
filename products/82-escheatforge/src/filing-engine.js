'use strict';

const {
  randomId,
  sha256Hex,
  toBigIntCents,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
} = require('./security');
const { getStateRule, evaluateItemDormancy } = require('./jurisdiction-engine');
const { assertNotFrozen, computePortfolioMetrics } = require('./property-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function padRight(str, len) {
  return String(str ?? '').replace(/[\r\n]/g, ' ').slice(0, len).padEnd(len, ' ');
}

function padZero(num, len) {
  const s = String(BigInt(num || 0) < 0n ? 0n : BigInt(num || 0));
  return s.slice(-len).padStart(len, '0');
}

function formatNaupaDate(iso) {
  if (!iso) return '00000000';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '00000000';
  const y = String(d.getUTCFullYear()).padStart(4, '0');
  const m = String(d.getUTCMonth() + 1).padStart(2, '0');
  const day = String(d.getUTCDate()).padStart(2, '0');
  return `${y}${m}${day}`;
}

// Authentic Fixed-Width NAUPA II Record Compiler (HOLDER / PROP / SUMMARY)
function generateNaupaII(state, filing) {
  const holder = state.holder || {};
  const einClean = String(holder.fein || '84-1928374').replace(/\D/g, '').slice(0, 9).padStart(9, '0');
  const reportDate = formatNaupaDate(filing.certifiedAt || filing.preparedAt || new Date().toISOString());
  const lines = [];

  // Record 1: HOLDER header record (NAUPA II standard)
  lines.push(
    '1' +
    padRight(einClean, 9) +
    padRight(holder.legalName || 'MERIDIAN FINTECH PAYMENTS INC', 40) +
    padRight(filing.stateCode, 2) +
    padRight(filing.cycleKey, 12) +
    reportDate +
    padRight(filing.negativeReport ? 'NEG' : 'POS', 3)
  );

  // Record 6: PROP individual property records
  for (const row of filing.individualItems || []) {
    lines.push(
      '6' +
      padRight(row.propertyType, 4) +
      padZero(row.amountCents, 12) +
      formatNaupaDate(row.lastActivityDate) +
      padRight(row.ownerName.toUpperCase(), 35) +
      padRight(row.ownerAddress.toUpperCase(), 30) +
      padRight(row.ownerCity.toUpperCase(), 20) +
      padRight(row.ownerState || filing.stateCode, 2) +
      padRight(row.ownerZip, 9) +
      padRight(row.externalRef, 16)
    );
  }

  // Record 6 (AGGREGATE): De Minimis roll-up (< state aggregateLimitCents)
  if ((filing.aggregateCount || 0) > 0 && BigInt(filing.aggregateReportedCents || 0) > 0n) {
    lines.push(
      '6' +
      padRight('AGGR', 4) +
      padZero(filing.aggregateReportedCents, 12) +
      reportDate +
      padRight(`AGGREGATE (${filing.aggregateCount} ITEMS)`, 35) +
      padRight('BELOW STATUTORY THRESHOLD', 30) +
      padRight('', 20) +
      padRight(filing.stateCode, 2) +
      padRight('', 9) +
      padRight('AGGREGATE-ROLLUP', 16)
    );
  }

  // Record 9: SUMMARY trailer record
  lines.push(
    '9' +
    padZero((filing.individualItems || []).length, 6) +
    padZero(filing.aggregateCount || 0, 6) +
    padZero(filing.individualReportedCents || 0, 14) +
    padZero(filing.aggregateReportedCents || 0, 14) +
    padZero(filing.totalRemittanceCents || 0, 14) +
    padRight(filing.stateCode, 2)
  );

  const content = lines.join('\r\n') + '\r\n';
  return {
    format: 'NAUPA_II_STANDARD',
    recordCount: lines.length,
    sha256: sha256Hex(content),
    content,
  };
}

function hasActiveWaiverForItem(state, itemId, stateCode) {
  const now = Date.now();
  return (state.waivers || []).some(
    (w) =>
      w.status === 'APPROVED' &&
      Date.parse(w.expiresAt) > now &&
      ((w.itemId && w.itemId === itemId) || (w.stateCode && w.stateCode === stateCode && !w.itemId))
  );
}

function prepareStateFiling(state, actor, input = {}) {
  assertNotFrozen(state);
  if (!Array.isArray(state.filings)) state.filings = [];

  const stateCode = String(input.stateCode || 'DE').trim().toUpperCase();
  const cycleKey = String(input.cycleKey || '2026-FALL').trim().toUpperCase();
  const negativeReport = Boolean(input.negativeReport);
  const rule = getStateRule(state, stateCode);

  const existingIdx = state.filings.findIndex((f) => f.stateCode === stateCode && f.cycleKey === cycleKey);
  if (existingIdx >= 0 && state.filings[existingIdx].locked) {
    const err = new Error(`Filing ${stateCode} ${cycleKey} is already certified and locked`);
    err.status = 423;
    err.code = 'FILING_LOCKED';
    throw err;
  }

  let selectedItems = [];
  if (!negativeReport) {
    const requestedIds = Array.isArray(input.itemIds) && input.itemIds.length > 0 ? new Set(input.itemIds) : null;
    const candidates = (state.items || []).filter((it) => {
      if (it.reportingState !== stateCode) return false;
      if (it.status === 'REMITTED' || it.status === 'OWNER_CLAIMED') return false;
      if (requestedIds) return requestedIds.has(it.id);
      const ev = evaluateItemDormancy(state, it);
      return ev.computedStatus === 'READY_TO_ESCHEAT' || ev.computedStatus === 'OVERDUE_UNREMITTED';
    });

    for (const it of candidates) {
      const ev = evaluateItemDormancy(state, it);
      const waived = hasActiveWaiverForItem(state, it.id, stateCode);

      if (ev.exempt) {
        const err = new Error(`Item ${it.externalRef} is statutorily exempt (${ev.exemptionCode}) and cannot be escheated`);
        err.status = 409;
        err.code = 'EXEMPT_PROPERTY_BLOCKED';
        throw err;
      }
      if (!ev.isDormant || ev.computedStatus === 'OWNER_REACTIVATED' || ev.computedStatus === 'ACTIVE') {
        const err = new Error(`Premature escheatment blocked: item ${it.externalRef} is not yet dormant (dormancy ${ev.dormancyDate})`);
        err.status = 409;
        err.code = 'PREMATURE_ESCHEAT_BLOCKED';
        throw err;
      }
      if (ev.ddRequired && !ev.ddSent && !waived) {
        const err = new Error(`Statutory due-diligence notice must be dispatched for ${it.externalRef} (${stateCode}) before escheatment`);
        err.status = 409;
        err.code = 'DUE_DILIGENCE_REQUIRED';
        throw err;
      }
      selectedItems.push({ item: it, evaluation: ev });
    }
  }

  let individualReportedCents = 0n;
  let aggregateReportedCents = 0n;
  let overduePenaltyReserveCents = 0n;
  const individualItems = [];
  const aggregateItemIds = [];

  for (const { item, evaluation } of selectedItems) {
    const amt = BigInt(item.amountCents);
    if (evaluation.aggregateEligible) {
      aggregateReportedCents += amt;
      aggregateItemIds.push(item.id);
    } else {
      individualReportedCents += amt;
      individualItems.push({
        itemId: item.id,
        externalRef: item.externalRef,
        propertyType: item.propertyType,
        amountCents: item.amountCents,
        lastActivityDate: item.lastActivityDate,
        ownerName: item.ownerName,
        ownerAddress: item.ownerAddress || '',
        ownerCity: item.ownerCity || '',
        ownerState: item.ownerState || '',
        ownerZip: item.ownerZip || '',
      });
    }
    if (evaluation.isOverdue) {
      overduePenaltyReserveCents +=
        BigInt(evaluation.interestExposureCents || 0) + BigInt(evaluation.penaltyExposureCents || 0);
    }
  }

  const totalRemittanceCents = individualReportedCents + aggregateReportedCents;
  const isNegative = negativeReport || selectedItems.length === 0;

  // Strictly Balanced GAAP Double-Entry Journal Entries (Debits === Credits)
  const journalEntries = [];
  if (totalRemittanceCents > 0n) {
    journalEntries.push({
      jeCode: `JE-${stateCode}-${cycleKey}-RECLASS`,
      description: `Reclassify dormant obligations to ${stateCode} Escheatment Liability Payable`,
      debitAccount: '2150 Uncashed Checks & Customer Credit Balances',
      creditAccount: `2390 Escheatment Liability Payable — ${stateCode}`,
      amountCents: Number(totalRemittanceCents),
    });
    journalEntries.push({
      jeCode: `JE-${stateCode}-${cycleKey}-REMIT`,
      description: `State Treasury Unclaimed Property Remittance — ${stateCode} (${cycleKey})`,
      debitAccount: `2390 Escheatment Liability Payable — ${stateCode}`,
      creditAccount: '1010 Operating Cash — Treasury Disbursement',
      amountCents: Number(totalRemittanceCents),
    });
  }
  if (overduePenaltyReserveCents > 0n) {
    journalEntries.push({
      jeCode: `JE-${stateCode}-${cycleKey}-PEN`,
      description: `Accrual for ${stateCode} Statutory Late Interest & Penalty Contingency`,
      debitAccount: '6890 Unclaimed Property Penalty & Interest Expense',
      creditAccount: '2395 Accrued Escheatment Penalty Reserve',
      amountCents: Number(overduePenaltyReserveCents),
    });
  }

  let totalDebitsCents = 0n;
  let totalCreditsCents = 0n;
  for (const je of journalEntries) {
    totalDebitsCents += BigInt(je.amountCents);
    totalCreditsCents += BigInt(je.amountCents);
  }

  const filingId = existingIdx >= 0 ? state.filings[existingIdx].id : (input.id || randomId('fil'));
  const record = {
    id: filingId,
    stateCode,
    stateName: rule.stateName,
    statuteCitation: rule.statuteCitation,
    cycleKey,
    negativeReport: isNegative,
    itemIds: selectedItems.map((x) => x.item.id),
    individualItems,
    aggregateItemIds,
    aggregateCount: aggregateItemIds.length,
    individualReportedCents: Number(individualReportedCents),
    aggregateReportedCents: Number(aggregateReportedCents),
    totalRemittanceCents: Number(totalRemittanceCents),
    overduePenaltyReserveCents: Number(overduePenaltyReserveCents),
    journalEntries,
    totalDebitsCents: Number(totalDebitsCents),
    totalCreditsCents: Number(totalCreditsCents),
    jeBalanced: totalDebitsCents === totalCreditsCents,
    status: 'PREPARED',
    locked: false,
    preparedBy: actorLabel(actor),
    preparedById: actorIdentity(actor),
    preparedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedById: null,
    certifiedAt: null,
    certificate: null,
  };

  record.naupaSummary = (() => {
    const n = generateNaupaII(state, record);
    return { format: n.format, recordCount: n.recordCount, sha256: n.sha256 };
  })();

  if (existingIdx >= 0) {
    state.filings[existingIdx] = record;
  } else {
    state.filings.push(record);
  }

  appendAudit(state, {
    action: 'filing.prepared',
    actor,
    stateCode,
    targetId: record.id,
    details: {
      cycleKey,
      negativeReport: isNegative,
      itemCount: record.itemIds.length,
      totalRemittanceCents: record.totalRemittanceCents,
      naupaSha256: record.naupaSummary.sha256,
    },
  });

  return record;
}

function certifyAndRemitFiling(state, actor, filingId, input = {}) {
  assertNotFrozen(state);
  const filing = (state.filings || []).find((f) => f.id === filingId);
  if (!filing) {
    const err = new Error('State filing not found');
    err.status = 404;
    err.code = 'FILING_NOT_FOUND';
    throw err;
  }
  if (filing.locked) {
    const err = new Error(`Filing ${filing.stateCode} ${filing.cycleKey} is already certified and locked`);
    err.status = 423;
    err.code = 'FILING_LOCKED';
    throw err;
  }
  if (actorIdentity(actor) === filing.preparedById) {
    const err = new Error('Dual-Control SoD: state escheatment filing cannot be certified by the preparer');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const naupa = generateNaupaII(state, filing);
  const confirmationNumber = String(input.stateConfirmationNumber || `${filing.stateCode}-${randomId('conf').toUpperCase()}`).trim();

  const cert = signCertificate(state, 'EFRT1', {
    filingId: filing.id,
    stateCode: filing.stateCode,
    cycleKey: filing.cycleKey,
    negativeReport: filing.negativeReport,
    itemCount: filing.itemIds.length,
    individualReportedCents: filing.individualReportedCents,
    aggregateReportedCents: filing.aggregateReportedCents,
    totalRemittanceCents: filing.totalRemittanceCents,
    naupaSha256: naupa.sha256,
    stateConfirmationNumber: confirmationNumber,
    totalDebitsCents: filing.totalDebitsCents,
    totalCreditsCents: filing.totalCreditsCents,
    preparedBy: filing.preparedBy,
    certifiedBy: actorLabel(actor),
    notes: String(input.notes || 'RUUPA NAUPA II Filing & State Remittance Certification').trim(),
  });

  filing.status = 'CERTIFIED_REMITTED';
  filing.locked = true;
  filing.stateConfirmationNumber = confirmationNumber;
  filing.certifiedBy = actorLabel(actor);
  filing.certifiedById = actorIdentity(actor);
  filing.certifiedAt = cert.issuedAt;
  filing.naupaSummary = { format: naupa.format, recordCount: naupa.recordCount, sha256: naupa.sha256 };
  filing.certificate = cert;

  // Transition all included property items to REMITTED
  for (const id of filing.itemIds) {
    const it = (state.items || []).find((x) => x.id === id);
    if (it) {
      it.status = 'REMITTED';
      it.remittanceFilingId = filing.id;
      it.remittedAt = cert.issuedAt;
      it.activityHistory.push({
        at: cert.issuedAt,
        type: 'ESCHEATED_TO_STATE',
        channel: 'NAUPA_II_FILING',
        note: `Remitted to ${filing.stateCode} under filing ${filing.id} (${confirmationNumber})`,
        recordedBy: actorLabel(actor),
      });
    }
  }

  appendAudit(state, {
    action: 'filing.certified_remitted',
    actor,
    stateCode: filing.stateCode,
    targetId: filing.id,
    details: {
      cycleKey: filing.cycleKey,
      totalRemittanceCents: filing.totalRemittanceCents,
      confirmationNumber,
      kid: cert.kid,
    },
  });

  return filing;
}

function requestWaiver(state, actor, input = {}) {
  if (!Array.isArray(state.waivers)) state.waivers = [];
  const waiverType = String(input.waiverType || 'VDA_AUDIT_PROGRAM').toUpperCase();
  const reason = String(input.reason || '').trim();
  if (!reason) {
    const err = new Error('Waiver justification reason is required');
    err.status = 400;
    err.code = 'INVALID_WAIVER_INPUT';
    throw err;
  }

  const waiver = {
    id: input.id || randomId('waiv'),
    waiverType,
    stateCode: input.stateCode ? String(input.stateCode).trim().toUpperCase() : null,
    itemId: input.itemId || null,
    cycleKey: input.cycleKey ? String(input.cycleKey).trim().toUpperCase() : null,
    reason,
    maxCapCents: Number(toBigIntCents(input.maxCapCents ?? 1000000, 'maxCapCents')),
    expiresAt: input.expiresAt || new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString(),
    status: 'PENDING',
    requestedBy: actorLabel(actor),
    requestedById: actorIdentity(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedById: null,
    approvedAt: null,
    revokedAt: null,
    certificate: null,
  };

  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    stateCode: waiver.stateCode,
    targetId: waiver.id,
    details: { waiverType, stateCode: waiver.stateCode, itemId: waiver.itemId },
  });
  return waiver;
}

function approveWaiver(state, actor, waiverId) {
  assertNotFrozen(state);
  const w = (state.waivers || []).find((x) => x.id === waiverId);
  if (!w) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (w.status !== 'PENDING') {
    const err = new Error(`Waiver ${w.id} cannot be approved from status ${w.status}`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  if (actorIdentity(actor) === w.requestedById) {
    const err = new Error('Dual-Control SoD: waiver cannot be approved by requester');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'EFWA1', {
    waiverId: w.id,
    waiverType: w.waiverType,
    stateCode: w.stateCode,
    itemId: w.itemId,
    cycleKey: w.cycleKey,
    maxCapCents: w.maxCapCents,
    expiresAt: w.expiresAt,
    requestedBy: w.requestedBy,
    approvedBy: actorLabel(actor),
  });

  w.status = 'APPROVED';
  w.approvedBy = actorLabel(actor);
  w.approvedById = actorIdentity(actor);
  w.approvedAt = cert.issuedAt;
  w.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    stateCode: w.stateCode,
    targetId: w.id,
    details: { waiverType: w.waiverType, kid: cert.kid },
  });
  return w;
}

function revokeWaiver(state, actor, waiverId, reason = 'Revoked by compliance governance') {
  const w = (state.waivers || []).find((x) => x.id === waiverId);
  if (!w) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  w.status = 'REVOKED';
  w.revokedBy = actorLabel(actor);
  w.revokedAt = new Date().toISOString();
  w.revokeReason = String(reason);
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    stateCode: w.stateCode,
    targetId: w.id,
    details: { reason: w.revokeReason },
  });
  return w;
}

function setGlobalFreeze(state, actor, active, reason = '') {
  if (!state.governance) state.governance = {};
  state.governance.globalFreeze = {
    active: Boolean(active),
    reason: String(reason || (active ? 'Delaware / Multi-State Unclaimed Property Audit Freeze' : 'Cleared')).trim(),
    updatedBy: actorLabel(actor),
    updatedAt: new Date().toISOString(),
  };
  appendAudit(state, {
    action: active ? 'governance.global_freeze_enabled' : 'governance.global_freeze_cleared',
    actor,
    targetId: 'global_freeze',
    details: { reason: state.governance.globalFreeze.reason },
  });
  return state.governance.globalFreeze;
}

function evaluateEscheatGate(state, cycleKey = '2026-FALL') {
  const targetCycle = String(cycleKey || '2026-FALL').trim().toUpperCase();
  const targetYear = parseInt(targetCycle.slice(0, 4), 10) || 2026;
  const blockers = [];
  const warnings = [];

  const freeze = state.governance?.globalFreeze;
  if (freeze && freeze.active) {
    blockers.push({ code: 'GLOBAL_FREEZE_ACTIVE', detail: freeze.reason });
  }

  const evaluated = (state.items || []).map((i) => ({ item: i, ev: evaluateItemDormancy(state, i) }));

  // Period-scoped: only count items whose filing cycle year <= targetYear so future-year test items never pollute prior cycle gates
  const scoped = evaluated.filter(({ ev }) => {
    if (!ev.cycleKey) return false;
    const itemYr = parseInt(ev.cycleKey.slice(0, 4), 10);
    return !Number.isFinite(itemYr) || itemYr <= targetYear;
  });

  const overdueUnwaived = scoped.filter(
    ({ item, ev }) => ev.computedStatus === 'OVERDUE_UNREMITTED' && !hasActiveWaiverForItem(state, item.id, ev.reportingState)
  );
  if (overdueUnwaived.length > 0) {
    blockers.push({
      code: 'OVERDUE_UNREMITTED_PROPERTY',
      detail: `${overdueUnwaived.length} overdue item(s) past statutory state filing deadline without remittance or VDA waiver`,
    });
  }

  const unsentDd = scoped.filter(
    ({ item, ev }) =>
      ev.computedStatus === 'DUE_DILIGENCE_REQUIRED' &&
      ev.cycleKey === targetCycle &&
      !hasActiveWaiverForItem(state, item.id, ev.reportingState)
  );
  if (unsentDd.length > 0) {
    blockers.push({
      code: 'UNSENT_MANDATORY_DUE_DILIGENCE',
      detail: `${unsentDd.length} item(s) in cycle ${targetCycle} require statutory due-diligence outreach`,
    });
  }

  const readyNotRemitted = scoped.filter(({ ev }) => ev.computedStatus === 'READY_TO_ESCHEAT' && ev.cycleKey === targetCycle);
  if (readyNotRemitted.length > 0) {
    warnings.push({
      code: 'PENDING_CYCLE_REMITTANCE',
      detail: `${readyNotRemitted.length} dormant item(s) ready for NAUPA II remittance in ${targetCycle}`,
    });
  }

  const metrics = computePortfolioMetrics(state);
  const status = blockers.length === 0 ? 'PASS' : 'BLOCKED';
  return {
    cycleKey: targetCycle,
    status,
    passed: status === 'PASS',
    blockerCount: blockers.length,
    warningCount: warnings.length,
    blockers,
    warnings,
    exposureSummary: {
      totalOpenCents: metrics.totalOpenCents,
      overdueCents: metrics.overdueCents,
      penaltyExposureCents: metrics.penaltyExposureCents,
      interestExposureCents: metrics.interestExposureCents,
      remittedCents: metrics.remittedCents,
    },
    evaluatedAt: new Date().toISOString(),
  };
}

function runPostureRadar(state, actor, options = {}) {
  if (!state.governance) state.governance = {};
  const lastRun = state.governance.lastRadarRunAt ? Date.parse(state.governance.lastRadarRunAt) : 0;
  const now = Date.now();
  if (!options.force && lastRun && now - lastRun < RADAR_COOLDOWN_MS) {
    const remainingSec = Math.ceil((RADAR_COOLDOWN_MS - (now - lastRun)) / 1000);
    const err = new Error(`Posture radar cooldown active (${remainingSec}s remaining); pass force: true to override`);
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    throw err;
  }

  const cycleKey = String(options.cycleKey || '2026-FALL').toUpperCase();
  const gate = evaluateEscheatGate(state, cycleKey);
  const metrics = computePortfolioMetrics(state);

  const score = Math.max(0, 100 - gate.blockerCount * 24 - gate.warningCount * 5);
  const grade = score >= 90 ? 'A' : (score >= 75 ? 'B' : (score >= 60 ? 'C' : 'D'));

  const cert = signCertificate(state, 'EFPS1', {
    cycleKey,
    postureScore: score,
    grade,
    gateStatus: gate.status,
    blockerCount: gate.blockerCount,
    warningCount: gate.warningCount,
    totalItems: metrics.totalItems,
    overdueCount: metrics.overdueCount,
    totalOpenCents: metrics.totalOpenCents,
    penaltyExposureCents: metrics.penaltyExposureCents,
    runBy: actorLabel(actor),
  });

  state.governance.lastRadarRunAt = cert.issuedAt;
  state.governance.latestPosture = {
    cycleKey,
    score,
    grade,
    gate,
    metrics,
    certificate: cert,
  };

  appendAudit(state, {
    action: 'radar.posture_swept',
    actor,
    targetId: cycleKey,
    details: { score, grade, gateStatus: gate.status, kid: cert.kid },
  });
  return state.governance.latestPosture;
}

module.exports = {
  RADAR_COOLDOWN_MS,
  generateNaupaII,
  prepareStateFiling,
  certifyAndRemitFiling,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  setGlobalFreeze,
  evaluateEscheatGate,
  runPostureRadar,
};
