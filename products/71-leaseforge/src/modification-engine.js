'use strict';

const crypto = require('node:crypto');
const { computePresentValueCents } = require('./classification-engine');
const { generateAmortizationSchedule, ensureEntity } = require('./schedule-engine');
const { signCertificate, sha256Hex, appendAudit, actorLabel } = require('./security');

const VALID_MOD_TYPES = new Set([
  'TERM_EXTENSION',
  'TERM_REDUCTION',
  'RENT_CONCESSION',
  'PARTIAL_TERMINATION',
  'FULL_TERMINATION',
  'IMPAIRMENT',
]);

function isPeriodLocked(state, entityId, periodYm) {
  const closes = Array.isArray(state.periodCloses) ? state.periodCloses : [];
  return closes.some((c) => c.entityId === entityId && c.status === 'LOCKED' && c.periodYm >= periodYm);
}

function hasActiveWaiverForPeriod(state, entityId, periodYm) {
  const waivers = Array.isArray(state.waivers) ? state.waivers : [];
  const now = Date.now();
  return waivers.some(
    (w) =>
      w.entityId === entityId &&
      w.status === 'APPROVED' &&
      w.waiverType === 'LOCKED_PERIOD_REOPEN' &&
      (!w.periodYm || w.periodYm === periodYm) &&
      (!w.expiresAt || Date.parse(w.expiresAt) > now)
  );
}

function previewModification(lease, input) {
  const modType = String(input.modificationType || '').toUpperCase();
  if (!VALID_MOD_TYPES.has(modType)) {
    const err = new Error(`Invalid modificationType: ${modType}`);
    err.status = 400;
    err.code = 'INVALID_MODIFICATION_TYPE';
    throw err;
  }
  if (!lease.onBalanceSheet) {
    const err = new Error('Cannot remeasure off-balance-sheet exempt lease');
    err.status = 409;
    err.code = 'EXEMPT_LEASE_MODIFICATION_UNSUPPORTED';
    throw err;
  }
  if (lease.status === 'TERMINATED') {
    const err = new Error('Lease is already terminated');
    err.status = 409;
    err.code = 'LEASE_ALREADY_TERMINATED';
    throw err;
  }

  const effectivePeriod = Number(input.effectivePeriod);
  if (!Number.isInteger(effectivePeriod) || effectivePeriod < 2 || effectivePeriod > lease.schedule.length) {
    const err = new Error(`effectivePeriod must be between 2 and ${lease.schedule.length}`);
    err.status = 400;
    err.code = 'INVALID_EFFECTIVE_PERIOD';
    throw err;
  }

  const priorRows = lease.schedule.slice(0, effectivePeriod - 1);
  const lastPrior = priorRows[priorRows.length - 1];
  const effectiveRow = lease.schedule[effectivePeriod - 1];
  const carryingLiabilityCents = lastPrior.endingLiabilityCents;
  const carryingRouAssetCents = lastPrior.endingRouAssetCents;
  const newIbrBps = input.newIbrBps !== undefined ? Number(input.newIbrBps) : lease.ibrBps;
  if (!Number.isInteger(newIbrBps) || newIbrBps < 0 || newIbrBps > 5000) {
    const err = new Error('newIbrBps must be an integer between 0 and 5000');
    err.status = 400;
    err.code = 'INVALID_IBR_BPS';
    throw err;
  }

  const originalRemainingRows = lease.schedule.slice(effectivePeriod - 1);
  let newRemainingCashFlows = [];
  let remeasuredLiabilityCents = 0;
  let adjustedRouAssetCents = 0;
  let liabilityAdjustmentCents = 0;
  let rouAdjustmentCents = 0;
  let gainLossCents = 0; // positive = P&L Gain (Credit), negative = P&L Loss (Debit)
  let impairmentLossCents = 0;
  let terminationPenaltyCents = Number(input.terminationPenaltyCents || 0);
  let impairedStraightLineRou = false;
  let resultingStatus = 'ACTIVE';

  if (modType === 'FULL_TERMINATION') {
    if (!Number.isInteger(terminationPenaltyCents) || terminationPenaltyCents < 0) {
      const err = new Error('terminationPenaltyCents must be a non-negative integer');
      err.status = 400;
      err.code = 'INVALID_TERMINATION_PENALTY';
      throw err;
    }
    remeasuredLiabilityCents = 0;
    adjustedRouAssetCents = 0;
    liabilityAdjustmentCents = -carryingLiabilityCents;
    rouAdjustmentCents = -carryingRouAssetCents;
    // Gain = Derecognized Liability - Derecognized ROU - Penalty Paid
    gainLossCents = carryingLiabilityCents - carryingRouAssetCents - terminationPenaltyCents;
    resultingStatus = 'TERMINATED';
    newRemainingCashFlows = [];
  } else if (modType === 'IMPAIRMENT') {
    const writeDownCents = Number(input.impairmentWriteDownCents);
    if (!Number.isInteger(writeDownCents) || writeDownCents <= 0 || writeDownCents > carryingRouAssetCents) {
      const err = new Error(`impairmentWriteDownCents must be between 1 and ${carryingRouAssetCents}`);
      err.status = 400;
      err.code = 'INVALID_IMPAIRMENT_AMOUNT';
      throw err;
    }
    remeasuredLiabilityCents = carryingLiabilityCents;
    adjustedRouAssetCents = carryingRouAssetCents - writeDownCents;
    liabilityAdjustmentCents = 0;
    rouAdjustmentCents = -writeDownCents;
    impairmentLossCents = writeDownCents;
    gainLossCents = -writeDownCents;
    impairedStraightLineRou = true;
    newRemainingCashFlows = originalRemainingRows.map((r) => r.cashPaymentCents);
  } else if (modType === 'PARTIAL_TERMINATION') {
    // ASC 842-10-25-13 / IFRS 16.46(a): reduce ROU & Liability proportionately by scopeReductionBps,
    // recognize immediate gain/loss on derecognized portion, then remeasure remaining liability at new IBR
    const scopeReductionBps = Number(input.scopeReductionBps);
    if (!Number.isInteger(scopeReductionBps) || scopeReductionBps <= 0 || scopeReductionBps >= 10000) {
      const err = new Error('scopeReductionBps must be between 1 and 9999 (e.g. 5000 = 50% space reduction)');
      err.status = 400;
      err.code = 'INVALID_SCOPE_REDUCTION';
      throw err;
    }
    const remainingTerm = input.newRemainingTermMonths !== undefined ? Number(input.newRemainingTermMonths) : originalRemainingRows.length;
    if (!Number.isInteger(remainingTerm) || remainingTerm < 1 || remainingTerm > 600) {
      const err = new Error('newRemainingTermMonths must be between 1 and 600');
      err.status = 400;
      err.code = 'INVALID_LEASE_TERM';
      throw err;
    }
    const retainFactor = (10000 - scopeReductionBps) / 10000;
    const derecognizedLiab = Math.round(carryingLiabilityCents * (scopeReductionBps / 10000));
    const derecognizedRou = Math.round(carryingRouAssetCents * (scopeReductionBps / 10000));
    const partialGainLoss = derecognizedLiab - derecognizedRou;

    const retainedLiab = carryingLiabilityCents - derecognizedLiab;
    const retainedRou = carryingRouAssetCents - derecognizedRou;

    const newPayment =
      input.newMonthlyPaymentCents !== undefined
        ? Number(input.newMonthlyPaymentCents)
        : Math.round(originalRemainingRows[0].cashPaymentCents * retainFactor);
    if (!Number.isInteger(newPayment) || newPayment < 0) {
      const err = new Error('newMonthlyPaymentCents must be a non-negative integer');
      err.status = 400;
      err.code = 'INVALID_PAYMENT_AMOUNT';
      throw err;
    }
    newRemainingCashFlows = Array.from({ length: remainingTerm }, () => newPayment);
    remeasuredLiabilityCents = computePresentValueCents(newRemainingCashFlows, newIbrBps, lease.paymentTiming);

    const remeasureDelta = remeasuredLiabilityCents - retainedLiab;
    const rawNewRou = retainedRou + remeasureDelta;
    let floorGain = 0;
    if (rawNewRou < 0) {
      adjustedRouAssetCents = 0;
      floorGain = -rawNewRou;
    } else {
      adjustedRouAssetCents = rawNewRou;
    }
    liabilityAdjustmentCents = remeasuredLiabilityCents - carryingLiabilityCents;
    rouAdjustmentCents = adjustedRouAssetCents - carryingRouAssetCents;
    gainLossCents = partialGainLoss + floorGain;
  } else {
    // TERM_EXTENSION, TERM_REDUCTION, RENT_CONCESSION
    const remainingTerm =
      input.newRemainingTermMonths !== undefined
        ? Number(input.newRemainingTermMonths)
        : originalRemainingRows.length;
    if (!Number.isInteger(remainingTerm) || remainingTerm < 1 || remainingTerm > 600) {
      const err = new Error('newRemainingTermMonths must be between 1 and 600');
      err.status = 400;
      err.code = 'INVALID_LEASE_TERM';
      throw err;
    }
    if (modType === 'TERM_EXTENSION' && remainingTerm <= originalRemainingRows.length) {
      const err = new Error('TERM_EXTENSION requires newRemainingTermMonths > current remaining term');
      err.status = 400;
      err.code = 'INVALID_TERM_EXTENSION';
      throw err;
    }
    if (modType === 'TERM_REDUCTION' && remainingTerm >= originalRemainingRows.length) {
      const err = new Error('TERM_REDUCTION requires newRemainingTermMonths < current remaining term');
      err.status = 400;
      err.code = 'INVALID_TERM_REDUCTION';
      throw err;
    }
    const newPayment =
      input.newMonthlyPaymentCents !== undefined
        ? Number(input.newMonthlyPaymentCents)
        : originalRemainingRows[0].cashPaymentCents;
    if (!Number.isInteger(newPayment) || newPayment < 0) {
      const err = new Error('newMonthlyPaymentCents must be a non-negative integer');
      err.status = 400;
      err.code = 'INVALID_PAYMENT_AMOUNT';
      throw err;
    }
    const concessionFreeMonths = Number(input.concessionFreeMonths || 0);
    if (!Number.isInteger(concessionFreeMonths) || concessionFreeMonths < 0 || concessionFreeMonths >= remainingTerm) {
      const err = new Error('concessionFreeMonths must be >= 0 and < remainingTerm');
      err.status = 400;
      err.code = 'INVALID_RENT_FREE_MONTHS';
      throw err;
    }
    newRemainingCashFlows = Array.from({ length: remainingTerm }, (_, idx) =>
      idx < concessionFreeMonths ? 0 : newPayment
    );
    remeasuredLiabilityCents = computePresentValueCents(newRemainingCashFlows, newIbrBps, lease.paymentTiming);
    liabilityAdjustmentCents = remeasuredLiabilityCents - carryingLiabilityCents;

    const rawRou = carryingRouAssetCents + liabilityAdjustmentCents;
    if (rawRou < 0) {
      adjustedRouAssetCents = 0;
      rouAdjustmentCents = -carryingRouAssetCents;
      gainLossCents = -rawRou; // Excess liability reduction beyond ROU goes to P&L Gain
    } else {
      adjustedRouAssetCents = rawRou;
      rouAdjustmentCents = liabilityAdjustmentCents;
      gainLossCents = 0;
    }
  }

  let postRows = [];
  if (newRemainingCashFlows.length > 0) {
    const regenerated = generateAmortizationSchedule({
      commencementDate: lease.commencementDate,
      cashFlows: newRemainingCashFlows,
      ibrBps: newIbrBps,
      paymentTiming: lease.paymentTiming,
      classification: lease.classification,
      onBalanceSheet: true,
      overrideInitialLiabilityCents: remeasuredLiabilityCents,
      overrideInitialRouCents: adjustedRouAssetCents,
      startPeriodNumber: effectivePeriod,
      startDateOffset: effectivePeriod - 1,
      impairedStraightLineRou,
    });
    postRows = regenerated.rows;
  }

  const combinedRows = [...priorRows, ...postRows];
  // Recompute short-term / long-term split across the full combined schedule for postRows
  for (let i = effectivePeriod - 1; i < combinedRows.length; i++) {
    const endLiab = combinedRows[i].endingLiabilityCents;
    let next12 = 0;
    const endIdx = Math.min(combinedRows.length - 1, i + 12);
    for (let j = i + 1; j <= endIdx; j++) {
      next12 += combinedRows[j].liabilityReductionCents;
    }
    const shortTerm = Math.min(endLiab, Math.max(0, next12));
    combinedRows[i].shortTermLiabilityCents = shortTerm;
    combinedRows[i].longTermLiabilityCents = endLiab - shortTerm;
  }

  return {
    modificationType: modType,
    effectivePeriod,
    effectivePeriodYm: effectiveRow.periodYm,
    priorVersion: lease.version,
    nextVersion: lease.version + 1,
    carryingLiabilityCents,
    carryingRouAssetCents,
    newIbrBps,
    remeasuredLiabilityCents,
    adjustedRouAssetCents,
    liabilityAdjustmentCents,
    rouAdjustmentCents,
    gainLossCents,
    impairmentLossCents,
    terminationPenaltyCents,
    resultingStatus,
    materialImpactCents: Math.max(
      Math.abs(liabilityAdjustmentCents),
      Math.abs(rouAdjustmentCents),
      Math.abs(gainLossCents)
    ),
    combinedRows,
  };
}

function proposeModification(state, leaseId, input, actor = 'system') {
  const lease = (state.leases || []).find((l) => l.id === leaseId);
  if (!lease) {
    const err = new Error(`Lease not found: ${leaseId}`);
    err.status = 404;
    err.code = 'LEASE_NOT_FOUND';
    throw err;
  }
  const entity = ensureEntity(state, lease.entityId);
  const preview = previewModification(lease, input);

  // Guard against modifying a locked closed period unless CFO waiver exists
  if (
    isPeriodLocked(state, lease.entityId, preview.effectivePeriodYm) &&
    !hasActiveWaiverForPeriod(state, lease.entityId, preview.effectivePeriodYm)
  ) {
    const err = new Error(`Period ${preview.effectivePeriodYm} is closed and locked; Dual-Control CFO waiver required`);
    err.status = 423;
    err.code = 'PERIOD_CLOSED_LOCKED';
    throw err;
  }

  const requiresDualApproval = preview.materialImpactCents >= Number(entity.materialModificationThresholdCents || 2500000);
  const modId = `mod_${crypto.randomBytes(5).toString('hex')}`;
  const modRecord = {
    id: modId,
    leaseId: lease.id,
    entityId: lease.entityId,
    modificationType: preview.modificationType,
    effectivePeriod: preview.effectivePeriod,
    effectivePeriodYm: preview.effectivePeriodYm,
    reason: String(input.reason || 'Contract amendment').trim(),
    inputSnapshot: { ...input },
    priorVersion: preview.priorVersion,
    nextVersion: preview.nextVersion,
    carryingLiabilityCents: preview.carryingLiabilityCents,
    carryingRouAssetCents: preview.carryingRouAssetCents,
    newIbrBps: preview.newIbrBps,
    remeasuredLiabilityCents: preview.remeasuredLiabilityCents,
    adjustedRouAssetCents: preview.adjustedRouAssetCents,
    liabilityAdjustmentCents: preview.liabilityAdjustmentCents,
    rouAdjustmentCents: preview.rouAdjustmentCents,
    gainLossCents: preview.gainLossCents,
    impairmentLossCents: preview.impairmentLossCents,
    terminationPenaltyCents: preview.terminationPenaltyCents,
    resultingStatus: preview.resultingStatus,
    materialImpactCents: preview.materialImpactCents,
    requiresDualApproval,
    status: requiresDualApproval && !input.autoApplyIfImmaterialOnly ? 'PENDING_APPROVAL' : 'APPLIED',
    proposedBy: actorLabel(actor),
    proposedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
  };

  if (!requiresDualApproval) {
    modRecord.status = 'APPLIED';
    modRecord.approvedBy = actorLabel(actor);
    modRecord.approvedAt = new Date().toISOString();
    applyModificationToLease(state, lease, modRecord, preview.combinedRows, actor);
  } else {
    modRecord.status = 'PENDING_APPROVAL';
    lease.modifications.push(modRecord);
    appendAudit(state, {
      action: 'lease.modification_proposed',
      actor,
      entityId: lease.entityId,
      targetId: modRecord.id,
      details: {
        leaseId: lease.id,
        modificationType: modRecord.modificationType,
        effectivePeriodYm: modRecord.effectivePeriodYm,
        materialImpactCents: modRecord.materialImpactCents,
      },
    });
  }

  return { modification: modRecord, lease };
}

function approveModification(state, leaseId, modId, actor = 'system') {
  const lease = (state.leases || []).find((l) => l.id === leaseId);
  if (!lease) {
    const err = new Error(`Lease not found: ${leaseId}`);
    err.status = 404;
    err.code = 'LEASE_NOT_FOUND';
    throw err;
  }
  const mod = (lease.modifications || []).find((m) => m.id === modId);
  if (!mod) {
    const err = new Error(`Modification not found: ${modId}`);
    err.status = 404;
    err.code = 'MODIFICATION_NOT_FOUND';
    throw err;
  }
  if (mod.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Modification is already ${mod.status}`);
    err.status = 409;
    err.code = 'MODIFICATION_NOT_PENDING';
    throw err;
  }
  const approver = actorLabel(actor);
  if (approver === mod.proposedBy) {
    const err = new Error('Strict Separation of Duties: proposer cannot self-approve a material lease modification');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (
    isPeriodLocked(state, lease.entityId, mod.effectivePeriodYm) &&
    !hasActiveWaiverForPeriod(state, lease.entityId, mod.effectivePeriodYm)
  ) {
    const err = new Error(`Period ${mod.effectivePeriodYm} is closed and locked`);
    err.status = 423;
    err.code = 'PERIOD_CLOSED_LOCKED';
    throw err;
  }

  const recomputed = previewModification(lease, mod.inputSnapshot);
  mod.status = 'APPLIED';
  mod.approvedBy = approver;
  mod.approvedAt = new Date().toISOString();
  applyModificationToLease(state, lease, mod, recomputed.combinedRows, actor, true);
  return { modification: mod, lease };
}

function applyModificationToLease(state, lease, modRecord, combinedRows, actor, alreadyPushed = false) {
  lease.version = modRecord.nextVersion;
  lease.ibrBps = modRecord.newIbrBps;
  lease.status = modRecord.resultingStatus;
  lease.schedule = combinedRows;
  lease.termMonths = combinedRows.length;
  lease.endYm = combinedRows.length > 0 ? combinedRows[combinedRows.length - 1].periodYm : modRecord.effectivePeriodYm;
  lease.totalCashPaymentsCents = combinedRows.reduce((s, r) => s + r.cashPaymentCents, 0);
  lease.totalInterestExpenseCents = combinedRows.reduce((s, r) => s + r.interestExpenseCents, 0);
  lease.totalRouAmortizationCents = combinedRows.reduce((s, r) => s + r.rouAmortizationCents, 0);
  lease.totalLeaseExpenseCents = combinedRows.reduce((s, r) => s + r.totalLeaseExpenseCents, 0);
  lease.updatedAt = new Date().toISOString();

  const scheduleSha256 = sha256Hex({
    leaseId: lease.id,
    version: lease.version,
    standard: lease.standard,
    classification: lease.classification,
    rows: lease.schedule,
  });
  lease.scheduleSha256 = scheduleSha256;

  // Issue Ed25519 LFMD1 Modification Certificate
  const modCert = signCertificate(state, 'LFMD1', {
    modificationId: modRecord.id,
    leaseId: lease.id,
    entityId: lease.entityId,
    modificationType: modRecord.modificationType,
    effectivePeriod: modRecord.effectivePeriod,
    effectivePeriodYm: modRecord.effectivePeriodYm,
    priorVersion: modRecord.priorVersion,
    nextVersion: modRecord.nextVersion,
    liabilityAdjustmentCents: modRecord.liabilityAdjustmentCents,
    rouAdjustmentCents: modRecord.rouAdjustmentCents,
    gainLossCents: modRecord.gainLossCents,
    proposedBy: modRecord.proposedBy,
    approvedBy: modRecord.approvedBy,
    scheduleSha256,
  });
  modRecord.certificate = modCert;

  // Refresh LFSC1 schedule certificate for new version
  lease.scheduleCertificate = signCertificate(state, 'LFSC1', {
    leaseId: lease.id,
    entityId: lease.entityId,
    contractCode: lease.contractCode,
    version: lease.version,
    standard: lease.standard,
    classification: lease.classification,
    initialLiabilityCents: lease.initialLiabilityCents,
    initialRouAssetCents: lease.initialRouAssetCents,
    termMonths: lease.termMonths,
    ibrBps: lease.ibrBps,
    scheduleSha256,
  });

  if (!alreadyPushed) {
    lease.modifications.push(modRecord);
  }

  appendAudit(state, {
    action: 'lease.modification_applied',
    actor,
    entityId: lease.entityId,
    targetId: modRecord.id,
    details: {
      leaseId: lease.id,
      version: lease.version,
      modificationType: modRecord.modificationType,
      liabilityAdjustmentCents: modRecord.liabilityAdjustmentCents,
      rouAdjustmentCents: modRecord.rouAdjustmentCents,
      gainLossCents: modRecord.gainLossCents,
    },
  });
}

module.exports = {
  VALID_MOD_TYPES,
  isPeriodLocked,
  hasActiveWaiverForPeriod,
  previewModification,
  proposeModification,
  approveModification,
};
