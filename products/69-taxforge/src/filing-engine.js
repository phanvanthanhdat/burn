'use strict';

const { randomId, sha256Hex, stableStringify, actorLabel, signCertificate, appendAudit } = require('./security');

function computeReturnEffectiveStatus(ret, nowMs = Date.now()) {
  if (ret.status === 'REMITTED' || ret.status === 'LOCKED_FILED') return ret.status;
  if (ret.dueDate && Date.parse(ret.dueDate) < nowMs) {
    return 'OVERDUE';
  }
  return ret.status;
}

function prepareFilingReturn(state, { id, jurisdictionCode, periodKey, dueDate, notes = '' }, actor) {
  if (!jurisdictionCode || !periodKey) {
    const err = new Error('prepareFilingReturn requires jurisdictionCode and periodKey.');
    err.status = 400;
    err.code = 'INVALID_RETURN_INPUT';
    throw err;
  }
  const code = String(jurisdictionCode).toUpperCase();
  const period = String(periodKey).trim();

  const existing = state.returns.find(
    (r) => r.jurisdictionCode === code && r.periodKey === period
  );
  if (existing && (existing.status === 'LOCKED_FILED' || existing.status === 'REMITTED')) {
    const err = new Error(`Return for ${code} ${period} is already ${existing.status}.`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }

  const txs = state.transactions.filter(
    (t) => t.jurisdictionCode === code && t.periodKey === period
  );

  let grossSalesCents = 0;
  let taxableSalesCents = 0;
  let exemptSalesCents = 0;
  let reverseChargeSalesCents = 0;
  let taxCollectedCents = 0;
  let expectedTaxCents = 0;

  for (const t of txs) {
    grossSalesCents += t.amountCents;
    taxableSalesCents += t.taxableBaseCents;
    if (t.treatment === 'EXEMPT_CERTIFICATE') exemptSalesCents += t.amountCents;
    if (t.reverseCharge) reverseChargeSalesCents += t.amountCents;
    taxCollectedCents += t.taxCollectedCents;
    expectedTaxCents += t.expectedTaxCents;
  }

  const varianceCents = taxCollectedCents - expectedTaxCents;
  const ledgerSha256 = sha256Hex(
    stableStringify(
      txs.map((t) => ({
        id: t.id,
        amountCents: t.amountCents,
        taxCollectedCents: t.taxCollectedCents,
        expectedTaxCents: t.expectedTaxCents,
      }))
    )
  );

  const nowIso = new Date().toISOString();
  const defaultDue = new Date(Date.now() + 20 * 86400 * 1000).toISOString();

  if (existing) {
    existing.transactionCount = txs.length;
    existing.grossSalesCents = grossSalesCents;
    existing.taxableSalesCents = taxableSalesCents;
    existing.exemptSalesCents = exemptSalesCents;
    existing.reverseChargeSalesCents = reverseChargeSalesCents;
    existing.taxCollectedCents = taxCollectedCents;
    existing.expectedTaxCents = expectedTaxCents;
    existing.varianceCents = varianceCents;
    existing.ledgerSha256 = ledgerSha256;
    existing.dueDate = dueDate || existing.dueDate;
    existing.notes = String(notes || existing.notes || '');
    existing.preparedBy = actorLabel(actor);
    existing.updatedAt = nowIso;
    existing.status = 'PENDING_APPROVAL';

    appendAudit(state, {
      actor,
      action: 'TAX_RETURN_RECALCULATED',
      resourceType: 'tax_return',
      resourceId: existing.id,
      details: { jurisdictionCode: code, periodKey: period, taxCollectedCents, expectedTaxCents, varianceCents },
    });
    return { ...existing, effectiveStatus: computeReturnEffectiveStatus(existing) };
  }

  const ret = {
    id: id || randomId('ret', 6),
    jurisdictionCode: code,
    periodKey: period,
    dueDate: dueDate || defaultDue,
    status: 'PENDING_APPROVAL',
    transactionCount: txs.length,
    grossSalesCents,
    taxableSalesCents,
    exemptSalesCents,
    reverseChargeSalesCents,
    taxCollectedCents,
    expectedTaxCents,
    varianceCents,
    ledgerSha256,
    notes: String(notes || ''),
    preparedBy: actorLabel(actor),
    approvedBy: null,
    approvedAt: null,
    filingCertId: null,
    remittanceRef: null,
    remittedAt: null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  state.returns.push(ret);
  appendAudit(state, {
    actor,
    action: 'TAX_RETURN_PREPARED',
    resourceType: 'tax_return',
    resourceId: ret.id,
    details: { jurisdictionCode: code, periodKey: period, transactionCount: txs.length, taxCollectedCents, varianceCents },
  });

  return { ...ret, effectiveStatus: computeReturnEffectiveStatus(ret) };
}

function hasActiveWaiverFor(state, scopeType, targetId) {
  const nowMs = Date.now();
  return state.waivers.some(
    (w) =>
      w.status === 'APPROVED' &&
      w.scopeType === scopeType &&
      (w.targetId === targetId || w.targetId === '*') &&
      (!w.expiresAt || Date.parse(w.expiresAt) > nowMs)
  );
}

function approveAndLockFiling(state, returnId, { notes = '' } = {}, actor) {
  const ret = state.returns.find((r) => r.id === returnId);
  if (!ret) {
    const err = new Error(`Tax return not found: ${returnId}`);
    err.status = 404;
    err.code = 'RETURN_NOT_FOUND';
    throw err;
  }
  if (ret.status === 'LOCKED_FILED' || ret.status === 'REMITTED') {
    const err = new Error(`Tax return ${returnId} is already ${ret.status}.`);
    err.status = 409;
    err.code = 'RETURN_ALREADY_LOCKED';
    throw err;
  }

  const approverId = actorLabel(actor);
  if (approverId === ret.preparedBy) {
    const err = new Error('Dual-Control Separation of Duties: return preparer cannot self-approve and lock filing.');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  // Variance reconciliation guard: require exact match or approved Dual-Control variance waiver
  if (ret.varianceCents !== 0 && !hasActiveWaiverFor(state, 'FILING_VARIANCE', ret.id)) {
    const err = new Error(
      `Tax return ${ret.id} has unreconciled tax variance (${ret.varianceCents} cents). Reconcile or obtain an approved FILING_VARIANCE waiver.`
    );
    err.status = 409;
    err.code = 'TAX_VARIANCE_UNRECONCILED';
    throw err;
  }

  const nowIso = new Date().toISOString();
  ret.status = 'LOCKED_FILED';
  ret.approvedBy = approverId;
  ret.approvedAt = nowIso;
  ret.approvalNotes = String(notes || '');
  ret.updatedAt = nowIso;

  const cert = signCertificate(state, 'TXFL1', {
    returnId: ret.id,
    jurisdictionCode: ret.jurisdictionCode,
    periodKey: ret.periodKey,
    transactionCount: ret.transactionCount,
    grossSalesCents: ret.grossSalesCents,
    taxableSalesCents: ret.taxableSalesCents,
    taxCollectedCents: ret.taxCollectedCents,
    expectedTaxCents: ret.expectedTaxCents,
    varianceCents: ret.varianceCents,
    ledgerSha256: ret.ledgerSha256,
    preparedBy: ret.preparedBy,
    approvedBy: ret.approvedBy,
  });
  ret.filingCertId = cert.certId;

  appendAudit(state, {
    actor,
    action: 'TAX_RETURN_LOCKED_FILED',
    resourceType: 'tax_return',
    resourceId: ret.id,
    details: { certId: cert.certId, jurisdictionCode: ret.jurisdictionCode, periodKey: ret.periodKey, approvedBy: approverId },
  });

  return {
    taxReturn: { ...ret, effectiveStatus: 'LOCKED_FILED' },
    certificate: cert,
  };
}

function markReturnRemitted(state, returnId, { remittanceRef, paidAmountCents } = {}, actor) {
  const ret = state.returns.find((r) => r.id === returnId);
  if (!ret) {
    const err = new Error(`Tax return not found: ${returnId}`);
    err.status = 404;
    err.code = 'RETURN_NOT_FOUND';
    throw err;
  }
  if (ret.status !== 'LOCKED_FILED') {
    const err = new Error('Only a LOCKED_FILED return can be marked REMITTED.');
    err.status = 409;
    err.code = 'RETURN_NOT_LOCKED';
    throw err;
  }
  if (!remittanceRef || String(remittanceRef).trim().length < 3) {
    const err = new Error('remittanceRef confirmation number is required.');
    err.status = 400;
    err.code = 'REMITTANCE_REF_REQUIRED';
    throw err;
  }

  ret.status = 'REMITTED';
  ret.remittanceRef = String(remittanceRef).trim();
  ret.paidAmountCents = paidAmountCents !== undefined ? Math.round(Number(paidAmountCents)) : ret.taxCollectedCents;
  ret.remittedAt = new Date().toISOString();
  ret.remittedBy = actorLabel(actor);
  ret.updatedAt = ret.remittedAt;

  appendAudit(state, {
    actor,
    action: 'TAX_RETURN_REMITTED',
    resourceType: 'tax_return',
    resourceId: ret.id,
    details: { remittanceRef: ret.remittanceRef, paidAmountCents: ret.paidAmountCents },
  });

  return { ...ret, effectiveStatus: 'REMITTED' };
}

function listReturns(state, nowMs = Date.now()) {
  return state.returns.map((r) => ({
    ...r,
    effectiveStatus: computeReturnEffectiveStatus(r, nowMs),
  }));
}

module.exports = {
  computeReturnEffectiveStatus,
  prepareFilingReturn,
  approveAndLockFiling,
  markReturnRemitted,
  listReturns,
  hasActiveWaiverFor,
};
