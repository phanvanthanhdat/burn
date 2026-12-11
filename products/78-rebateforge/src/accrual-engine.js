'use strict';

const crypto = require('node:crypto');
const { appendAudit, signCertificate, actorLabel, actorIdentity } = require('./security');
const { calculateAgreementRebate } = require('./agreement-engine');

function isPeriodLocked(state, partnerId, period) {
  return (state.accrualLocks || []).some(
    (lock) => lock.period === period && (lock.partnerId === partnerId || lock.partnerId === '*') && lock.status === 'LOCKED'
  );
}

function ingestTransaction(state, input, actor = 'system') {
  if (!Array.isArray(state.transactions)) state.transactions = [];
  if (state.governance && state.governance.auditFreeze && state.governance.auditFreeze.active) {
    const err = new Error('Global finance audit freeze is active; transaction ingestion blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }

  const partner = (state.partners || []).find((p) => p.id === input.partnerId);
  if (!partner) {
    const err = new Error(`Partner not found: ${input.partnerId}`);
    err.status = 404;
    err.code = 'PARTNER_NOT_FOUND';
    throw err;
  }

  const period = String(input.period || '2026-Q4').trim();
  if (isPeriodLocked(state, partner.id, period)) {
    const err = new Error(`Accounting period ${period} is locked for partner ${partner.id}; post adjustment in open period`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }

  const idempotencyKey = input.idempotencyKey ? String(input.idempotencyKey).trim() : null;
  if (idempotencyKey) {
    const existing = state.transactions.find((t) => t.idempotencyKey === idempotencyKey);
    if (existing) {
      return { transaction: existing, duplicate: true };
    }
  }

  const txType = String(input.txType || 'INVOICE').trim().toUpperCase();
  if (!['INVOICE', 'CREDIT_MEMO', 'POS_SELL_THROUGH'].includes(txType)) {
    const err = new Error(`Unsupported txType: ${txType}`);
    err.status = 400;
    err.code = 'INVALID_TX_TYPE';
    throw err;
  }

  const rawAmount = Math.round(Number(input.amountCents));
  if (!Number.isInteger(rawAmount) || rawAmount === 0) {
    const err = new Error('amountCents must be a non-zero integer');
    err.status = 400;
    err.code = 'INVALID_AMOUNT_CENTS';
    throw err;
  }
  const normalizedAmount = txType === 'CREDIT_MEMO' ? -Math.abs(rawAmount) : Math.abs(rawAmount);
  const rawUnits = Math.round(Number(input.units || 1));
  const normalizedUnits = txType === 'CREDIT_MEMO' ? -Math.abs(rawUnits) : Math.abs(rawUnits);

  const tx = {
    id: input.id || `txn_${crypto.randomBytes(5).toString('hex')}`,
    partnerId: partner.id,
    period,
    invoiceNumber: String(input.invoiceNumber || `INV-${crypto.randomBytes(3).toString('hex').toUpperCase()}`).trim(),
    sku: String(input.sku || 'GEN-SKU').trim().toUpperCase(),
    txType,
    txDate: String(input.txDate || new Date().toISOString().slice(0, 10)).trim(),
    amountCents: normalizedAmount,
    units: normalizedUnits,
    currency: String(input.currency || partner.currency || 'USD').trim().toUpperCase(),
    isSpaClaimed: Boolean(input.isSpaClaimed),
    endCustomer: String(input.endCustomer || '').trim() || null,
    idempotencyKey,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.transactions.push(tx);
  appendAudit(state, {
    action: 'transaction.ingested',
    actor,
    partnerId: partner.id,
    targetId: tx.id,
    details: {
      period: tx.period,
      invoiceNumber: tx.invoiceNumber,
      sku: tx.sku,
      txType: tx.txType,
      amountCents: tx.amountCents,
      units: tx.units,
    },
  });
  return { transaction: tx, duplicate: false };
}

function computePartnerPeriodAccrual(state, partnerId, period) {
  const partner = (state.partners || []).find((p) => p.id === partnerId);
  if (!partner) {
    const err = new Error(`Partner not found: ${partnerId}`);
    err.status = 404;
    err.code = 'PARTNER_NOT_FOUND';
    throw err;
  }

  const agreements = (state.agreements || []).filter(
    (a) => a.partnerId === partnerId && a.period === period && a.status === 'ACTIVE' && a.rebateType !== 'SPA_BILLBACK'
  );
  const txns = (state.transactions || []).filter((t) => t.partnerId === partnerId && t.period === period);

  let totalEligibleVolumeCents = 0;
  let totalGrossRebateCents = 0;
  let totalAsc606AccrualCents = 0;
  let totalAsc606HaircutCents = 0;
  const programCalculations = [];

  for (const agr of agreements) {
    const calc = calculateAgreementRebate(agr, txns);
    programCalculations.push({
      agreementId: agr.id,
      agreementName: agr.name,
      ...calc,
    });
    totalEligibleVolumeCents += calc.netEligibleVolumeCents;
    totalGrossRebateCents += calc.netRebateCents;
    totalAsc606AccrualCents += calc.asc606AccrualCents;
    totalAsc606HaircutCents += calc.asc606HaircutCents;
  }

  const approvedMdfCents = (state.mdfClaims || [])
    .filter((c) => c.partnerId === partnerId && c.period === period && c.status === 'APPROVED')
    .reduce((sum, c) => sum + Number(c.approvedCents || 0), 0);

  const approvedSpaCents = (state.spaClaims || [])
    .filter((c) => c.partnerId === partnerId && c.period === period && c.status === 'APPROVED')
    .reduce((sum, c) => sum + Number(c.billbackCents || 0), 0);

  const totalCombinedAccrualCents = totalAsc606AccrualCents + approvedMdfCents + approvedSpaCents;

  const priorJournals = (state.journalEntries || []).filter(
    (je) => je.partnerId === partnerId && je.period === period && je.entryType === 'ASC606_ACCRUAL'
  );
  const priorAccruedCents = priorJournals.reduce((sum, je) => sum + Number(je.netAccrualDeltaCents || 0), 0);
  const trueUpDeltaCents = totalCombinedAccrualCents - priorAccruedCents;

  const locked = isPeriodLocked(state, partnerId, period);

  return {
    partnerId,
    partnerName: partner.name,
    currency: partner.currency,
    period,
    locked,
    activeAgreementCount: agreements.length,
    transactionCount: txns.length,
    totalEligibleVolumeCents,
    totalGrossRebateCents,
    totalAsc606HaircutCents,
    totalAsc606AccrualCents,
    approvedMdfCents,
    approvedSpaCents,
    totalCombinedAccrualCents,
    priorAccruedCents,
    trueUpDeltaCents,
    programCalculations,
  };
}

function buildBalancedAccrualJournal(partnerId, period, currency, deltaCents, memo, actor) {
  const absDelta = Math.abs(deltaCents);
  const lines = [];
  if (deltaCents > 0) {
    lines.push({
      accountCode: '4910',
      accountName: 'Revenue Contra — B2B Channel Rebates & MDF (ASC 606)',
      debitCents: absDelta,
      creditCents: 0,
    });
    lines.push({
      accountCode: '2150',
      accountName: 'Accrued Channel Rebate & Billback Liability',
      debitCents: 0,
      creditCents: absDelta,
    });
  } else if (deltaCents < 0) {
    lines.push({
      accountCode: '2150',
      accountName: 'Accrued Channel Rebate & Billback Liability (True-Up Reversal)',
      debitCents: absDelta,
      creditCents: 0,
    });
    lines.push({
      accountCode: '4910',
      accountName: 'Revenue Contra — B2B Channel Rebates & MDF (True-Up Release)',
      debitCents: 0,
      creditCents: absDelta,
    });
  }
  const totalDebitsCents = lines.reduce((s, l) => s + l.debitCents, 0);
  const totalCreditsCents = lines.reduce((s, l) => s + l.creditCents, 0);
  if (totalDebitsCents !== totalCreditsCents) {
    const err = new Error('Journal entry out of balance');
    err.status = 500;
    err.code = 'JE_IMBALANCE';
    throw err;
  }
  return {
    id: `je_${crypto.randomBytes(5).toString('hex')}`,
    partnerId,
    period,
    currency,
    entryType: 'ASC606_ACCRUAL',
    netAccrualDeltaCents: deltaCents,
    totalDebitsCents,
    totalCreditsCents,
    balanced: totalDebitsCents === totalCreditsCents,
    memo: String(memo || `ASC 606 variable-consideration accrual true-up for ${period}`),
    lines,
    postedBy: actorLabel(actor),
    postedByIdentity: actorIdentity(actor),
    postedAt: new Date().toISOString(),
  };
}

function postAccrualJournal(state, input, actor = 'system') {
  if (!Array.isArray(state.journalEntries)) state.journalEntries = [];
  if (state.governance && state.governance.auditFreeze && state.governance.auditFreeze.active) {
    const err = new Error('Global finance audit freeze is active; accrual posting blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const partnerId = String(input.partnerId || '').trim();
  const period = String(input.period || '2026-Q4').trim();
  if (isPeriodLocked(state, partnerId, period)) {
    const err = new Error(`Period ${period} is already locked for partner ${partnerId}`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }

  const summary = computePartnerPeriodAccrual(state, partnerId, period);
  if (summary.trueUpDeltaCents === 0) {
    return { summary, journalEntry: null, noOp: true };
  }

  const je = buildBalancedAccrualJournal(
    partnerId,
    period,
    summary.currency,
    summary.trueUpDeltaCents,
    input.memo,
    actor
  );
  state.journalEntries.push(je);

  appendAudit(state, {
    action: 'accrual.journal_posted',
    actor,
    partnerId,
    targetId: je.id,
    details: {
      period,
      deltaCents: je.netAccrualDeltaCents,
      totalDebitsCents: je.totalDebitsCents,
      totalCreditsCents: je.totalCreditsCents,
    },
  });
  return { summary: computePartnerPeriodAccrual(state, partnerId, period), journalEntry: je, noOp: false };
}

function lockPeriodAccrual(state, input, actor = 'system') {
  if (!Array.isArray(state.accrualLocks)) state.accrualLocks = [];
  if (state.governance && state.governance.auditFreeze && state.governance.auditFreeze.active) {
    const err = new Error('Global finance audit freeze is active; period lock blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }

  const partnerId = String(input.partnerId || '').trim();
  const period = String(input.period || '2026-Q4').trim();
  if (isPeriodLocked(state, partnerId, period)) {
    const err = new Error(`Period ${period} is already locked for partner ${partnerId}`);
    err.status = 409;
    err.code = 'PERIOD_ALREADY_LOCKED';
    throw err;
  }

  const summary = computePartnerPeriodAccrual(state, partnerId, period);
  if (summary.trueUpDeltaCents !== 0) {
    const err = new Error(
      `Cannot lock period ${period} with unposted accrual delta of ${summary.trueUpDeltaCents} cents; post accrual JE first`
    );
    err.status = 409;
    err.code = 'UNPOSTED_ACCRUAL_DELTA';
    throw err;
  }

  const lastJe = [...(state.journalEntries || [])]
    .reverse()
    .find((j) => j.partnerId === partnerId && j.period === period && j.entryType === 'ASC606_ACCRUAL');

  const lockerId = actorIdentity(actor);
  if (lastJe && lastJe.postedByIdentity && lastJe.postedByIdentity === lockerId) {
    const err = new Error('Segregation of Duties violation: JE preparer cannot self-certify/lock the accounting period');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'RFAC1', {
    partnerId,
    period,
    currency: summary.currency,
    totalEligibleVolumeCents: summary.totalEligibleVolumeCents,
    totalCombinedAccrualCents: summary.totalCombinedAccrualCents,
    totalAsc606AccrualCents: summary.totalAsc606AccrualCents,
    approvedMdfCents: summary.approvedMdfCents,
    approvedSpaCents: summary.approvedSpaCents,
    certifiedBy: actorLabel(actor),
    lastJournalEntryId: lastJe ? lastJe.id : null,
  });

  const lockRecord = {
    id: `lck_${crypto.randomBytes(5).toString('hex')}`,
    partnerId,
    period,
    status: 'LOCKED',
    totalAccruedCents: summary.totalCombinedAccrualCents,
    currency: summary.currency,
    lockedBy: actorLabel(actor),
    lockedByIdentity: lockerId,
    lockedAt: new Date().toISOString(),
    certificate: cert,
  };
  state.accrualLocks.push(lockRecord);

  appendAudit(state, {
    action: 'accrual.period_locked',
    actor,
    partnerId,
    targetId: lockRecord.id,
    details: { period, totalAccruedCents: lockRecord.totalAccruedCents, certKid: cert.kid },
  });
  return { lock: lockRecord, certificate: cert };
}

module.exports = {
  isPeriodLocked,
  ingestTransaction,
  computePartnerPeriodAccrual,
  postAccrualJournal,
  lockPeriodAccrual,
};
