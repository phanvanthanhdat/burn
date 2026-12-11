'use strict';

const { randomId, sha256Hex, sanitizeObject } = require('./security');

function canonicalLedgerPayload(entry) {
  return JSON.stringify({
    seq: entry.seq,
    id: entry.id,
    ts: entry.ts,
    programId: entry.programId,
    partnerId: entry.partnerId,
    currency: entry.currency,
    type: entry.type,
    referenceId: entry.referenceId,
    memo: entry.memo,
    lines: entry.lines,
    totalDebitCents: entry.totalDebitCents,
    totalCreditCents: entry.totalCreditCents,
    prevHash: entry.prevHash
  });
}

function postJournalEntry(state, { programId, partnerId, currency = 'USD', type, referenceId = null, memo = '', lines = [], ts = null }) {
  if (!Array.isArray(state.ledgerEntries)) state.ledgerEntries = [];
  if (!Array.isArray(lines) || lines.length < 2) {
    throw Object.assign(new Error('Double-entry journal requires at least 2 lines'), { statusCode: 400, code: 'INVALID_JOURNAL_LINES' });
  }
  let totalDebitCents = 0;
  let totalCreditCents = 0;
  const cleanLines = lines.map((line) => {
    const debitCents = Number(line.debitCents || 0);
    const creditCents = Number(line.creditCents || 0);
    if (!Number.isInteger(debitCents) || !Number.isInteger(creditCents) || debitCents < 0 || creditCents < 0) {
      throw Object.assign(new Error('Ledger amounts must be non-negative integer cents'), { statusCode: 400, code: 'INVALID_INTEGER_CENTS' });
    }
    if (debitCents > 0 && creditCents > 0) {
      throw Object.assign(new Error('A ledger line cannot have both debit and credit > 0'), { statusCode: 400, code: 'INVALID_JOURNAL_LINE' });
    }
    totalDebitCents += debitCents;
    totalCreditCents += creditCents;
    return {
      account: String(line.account),
      debitCents,
      creditCents
    };
  });

  if (totalDebitCents !== totalCreditCents || totalDebitCents <= 0) {
    throw Object.assign(
      new Error(`Unbalanced double-entry journal: debit=${totalDebitCents}, credit=${totalCreditCents}`),
      { statusCode: 500, code: 'UNBALANCED_LEDGER_ENTRY' }
    );
  }

  const prev = state.ledgerEntries.length > 0 ? state.ledgerEntries[state.ledgerEntries.length - 1] : null;
  const entry = {
    seq: prev ? prev.seq + 1 : 1,
    id: randomId('led'),
    ts: ts || new Date().toISOString(),
    programId: programId || null,
    partnerId: partnerId || null,
    currency: String(currency || 'USD').toUpperCase(),
    type: String(type),
    referenceId: referenceId || null,
    memo: String(memo || ''),
    lines: cleanLines,
    totalDebitCents,
    totalCreditCents,
    prevHash: prev ? prev.hash : 'GENESIS'
  };
  entry.hash = sha256Hex(canonicalLedgerPayload(entry));
  state.ledgerEntries.push(entry);
  return entry;
}

function verifyLedgerChain(ledgerEntries = []) {
  let prevHash = 'GENESIS';
  let globalDebitsCents = 0;
  let globalCreditsCents = 0;
  const accountTotals = {};

  for (let i = 0; i < ledgerEntries.length; i += 1) {
    const entry = ledgerEntries[i];
    if (entry.seq !== i + 1) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'SEQUENCE_GAP_OR_REORDER' };
    }
    if (entry.prevHash !== prevHash) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'PREV_HASH_MISMATCH' };
    }
    const expected = sha256Hex(canonicalLedgerPayload(entry));
    if (entry.hash !== expected) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'ENTRY_HASH_TAMPERED' };
    }

    let lineDebits = 0;
    let lineCredits = 0;
    for (const line of entry.lines || []) {
      lineDebits += Number(line.debitCents || 0);
      lineCredits += Number(line.creditCents || 0);
      if (!accountTotals[line.account]) {
        accountTotals[line.account] = { debitCents: 0, creditCents: 0, netCreditCents: 0 };
      }
      accountTotals[line.account].debitCents += Number(line.debitCents || 0);
      accountTotals[line.account].creditCents += Number(line.creditCents || 0);
      accountTotals[line.account].netCreditCents =
        accountTotals[line.account].creditCents - accountTotals[line.account].debitCents;
    }

    if (lineDebits !== lineCredits || lineDebits !== entry.totalDebitCents || lineCredits !== entry.totalCreditCents) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'UNBALANCED_DOUBLE_ENTRY' };
    }

    globalDebitsCents += lineDebits;
    globalCreditsCents += lineCredits;
    prevHash = entry.hash;
  }

  return {
    valid: true,
    checked: ledgerEntries.length,
    headHash: prevHash,
    trialBalance: {
      totalDebitsCents: globalDebitsCents,
      totalCreditsCents: globalCreditsCents,
      driftCents: globalDebitsCents - globalCreditsCents,
      balanced: globalDebitsCents === globalCreditsCents
    },
    accountTotals
  };
}

function getPartnerBalance(state, partnerId, currency = 'USD') {
  const cur = String(currency || 'USD').toUpperCase();
  const payableAccount = `partner_payable:${partnerId}`;

  let pendingCents = 0;
  let quarantinedCents = 0;
  let lockedInProcessingCents = 0;

  for (const c of state.commissions || []) {
    if (c.partnerId !== partnerId || String(c.currency || 'USD').toUpperCase() !== cur) continue;
    if (c.status === 'pending') pendingCents += Number(c.amountCents || 0);
    if (c.status === 'quarantined') quarantinedCents += Number(c.amountCents || 0);
    if (c.status === 'approved' && c.payoutBatchId) {
      const batch = (state.payoutBatches || []).find((b) => b.id === c.payoutBatchId);
      if (batch && batch.status === 'processing') {
        lockedInProcessingCents += Number(c.amountCents || 0);
      }
    }
  }

  let accruedCents = 0;
  let paidCents = 0;
  let clawedBackCents = 0;
  let adjustmentsNetCents = 0;
  let netPayableCents = 0;

  for (const entry of state.ledgerEntries || []) {
    if (entry.partnerId !== partnerId || String(entry.currency || 'USD').toUpperCase() !== cur) continue;
    for (const line of entry.lines || []) {
      if (line.account !== payableAccount) continue;
      netPayableCents += Number(line.creditCents || 0) - Number(line.debitCents || 0);
      if (entry.type === 'commission_accrual' || entry.type === 'tier2_override') {
        accruedCents += Number(line.creditCents || 0);
      } else if (entry.type === 'payout_disbursement') {
        paidCents += Number(line.debitCents || 0);
      } else if (entry.type === 'payout_reversal') {
        paidCents -= Number(line.creditCents || 0);
      } else if (entry.type === 'refund_clawback') {
        clawedBackCents += Number(line.debitCents || 0);
      } else if (entry.type === 'manual_adjustment') {
        adjustmentsNetCents += Number(line.creditCents || 0) - Number(line.debitCents || 0);
      }
    }
  }

  const availableRaw = netPayableCents - lockedInProcessingCents;
  return {
    partnerId,
    currency: cur,
    pendingCents,
    quarantinedCents,
    accruedCents,
    paidCents,
    clawedBackCents,
    adjustmentsNetCents,
    lockedInProcessingCents,
    netPayableCents,
    availableForPayoutCents: Math.max(0, availableRaw),
    carryForwardDeficitCents: netPayableCents < 0 ? Math.abs(netPayableCents) : 0
  };
}

function previewPayoutBatch(state, { programId, currency = 'USD', partnerIds = null }) {
  const program = state.programs.find((p) => p.id === programId);
  if (!program) {
    throw Object.assign(new Error('Program not found'), { statusCode: 404, code: 'PROGRAM_NOT_FOUND' });
  }
  const cur = String(currency || program.currency || 'USD').toUpperCase();
  const minPayoutCents = Number(program.minPayoutCents ?? 5000);
  const filterSet = Array.isArray(partnerIds) && partnerIds.length > 0 ? new Set(partnerIds) : null;

  const eligible = [];
  const ineligible = [];

  for (const partner of state.partners || []) {
    if (partner.programId !== program.id) continue;
    if (filterSet && !filterSet.has(partner.id)) continue;

    const bal = getPartnerBalance(state, partner.id, cur);
    const hasOpenBatch = (state.payoutBatches || []).some(
      (b) => b.status === 'processing' && b.items.some((it) => it.partnerId === partner.id)
    );

    if (partner.status !== 'active') {
      ineligible.push({ partnerId: partner.id, name: partner.name, reason: `Partner status is ${partner.status}`, availableCents: bal.availableForPayoutCents });
      continue;
    }
    if (hasOpenBatch) {
      ineligible.push({ partnerId: partner.id, name: partner.name, reason: 'Already locked in processing payout batch', availableCents: bal.availableForPayoutCents });
      continue;
    }
    if (!partner.payoutMethod || !partner.payoutDestination) {
      ineligible.push({ partnerId: partner.id, name: partner.name, reason: 'Missing payout method/destination', availableCents: bal.availableForPayoutCents });
      continue;
    }
    if (bal.availableForPayoutCents < minPayoutCents) {
      ineligible.push({
        partnerId: partner.id,
        name: partner.name,
        reason: bal.carryForwardDeficitCents > 0
          ? `Negative clawback carry-forward deficit (${bal.carryForwardDeficitCents}c)`
          : `Below minimum payout threshold (${minPayoutCents}c)`,
        availableCents: bal.availableForPayoutCents,
        deficitCents: bal.carryForwardDeficitCents
      });
      continue;
    }

    const commissionIds = (state.commissions || [])
      .filter((c) => c.partnerId === partner.id && c.status === 'approved' && !c.payoutBatchId && String(c.currency || 'USD').toUpperCase() === cur)
      .map((c) => c.id);

    eligible.push({
      partnerId: partner.id,
      partnerName: partner.name,
      partnerEmail: partner.email,
      partnerCode: partner.code,
      payoutMethod: partner.payoutMethod,
      payoutDestination: partner.payoutDestination,
      amountCents: bal.availableForPayoutCents,
      currency: cur,
      commissionIds
    });
  }

  return {
    programId: program.id,
    currency: cur,
    minPayoutCents,
    totalPayoutCents: eligible.reduce((s, it) => s + it.amountCents, 0),
    eligibleCount: eligible.length,
    eligible,
    ineligible
  };
}

function createPayoutBatch(state, { programId, currency = 'USD', partnerIds = null, note = '', actor = 'admin' }) {
  const preview = previewPayoutBatch(state, { programId, currency, partnerIds });
  if (preview.eligible.length === 0) {
    throw Object.assign(new Error('No eligible partners meet the minimum payout threshold'), {
      statusCode: 400,
      code: 'NO_ELIGIBLE_PAYOUTS',
      details: preview.ineligible
    });
  }

  const now = new Date().toISOString();
  const batchId = randomId('pay');
  const items = preview.eligible.map((item) => ({
    id: randomId('pit'),
    partnerId: item.partnerId,
    partnerName: item.partnerName,
    partnerEmail: item.partnerEmail,
    partnerCode: item.partnerCode,
    payoutMethod: item.payoutMethod,
    payoutDestination: item.payoutDestination,
    amountCents: item.amountCents,
    currency: item.currency,
    commissionIds: item.commissionIds,
    status: 'processing',
    externalTransferId: null
  }));

  // Lock approved commissions into this batch
  for (const item of items) {
    for (const cid of item.commissionIds) {
      const comm = state.commissions.find((c) => c.id === cid);
      if (comm) comm.payoutBatchId = batchId;
    }
  }

  const batch = {
    id: batchId,
    programId: preview.programId,
    currency: preview.currency,
    status: 'processing', // processing | paid | voided
    totalAmountCents: preview.totalPayoutCents,
    partnerCount: items.length,
    note: String(note || ''),
    externalReference: null,
    createdBy: actor,
    createdAt: now,
    paidAt: null,
    voidedAt: null,
    items
  };
  state.payoutBatches.push(batch);
  return batch;
}

function settlePayoutBatch(state, batchId, { externalReference = null, actor = 'admin', nowIso = null }) {
  const batch = (state.payoutBatches || []).find((b) => b.id === batchId);
  if (!batch) {
    throw Object.assign(new Error('Payout batch not found'), { statusCode: 404, code: 'PAYOUT_BATCH_NOT_FOUND' });
  }
  if (batch.status !== 'processing') {
    throw Object.assign(new Error(`Cannot settle payout batch in status '${batch.status}'`), {
      statusCode: 409,
      code: 'INVALID_BATCH_STATE'
    });
  }

  const ts = nowIso || new Date().toISOString();
  const extRef = externalReference || `tx_${batch.id.slice(-8)}`;
  const ledgerEntries = [];

  for (const item of batch.items) {
    item.status = 'paid';
    item.externalTransferId = `${extRef}_${item.partnerCode}`;
    const entry = postJournalEntry(state, {
      programId: batch.programId,
      partnerId: item.partnerId,
      currency: item.currency,
      type: 'payout_disbursement',
      referenceId: batch.id,
      memo: `Payout disbursement via ${item.payoutMethod} (${extRef})`,
      lines: [
        { account: `partner_payable:${item.partnerId}`, debitCents: item.amountCents, creditCents: 0 },
        { account: 'cash_clearing', debitCents: 0, creditCents: item.amountCents }
      ],
      ts
    });
    ledgerEntries.push(entry);

    for (const cid of item.commissionIds) {
      const comm = state.commissions.find((c) => c.id === cid);
      if (comm && comm.status === 'approved') {
        comm.status = 'paid';
        comm.paidAt = ts;
      }
    }
  }

  batch.status = 'paid';
  batch.externalReference = extRef;
  batch.paidBy = actor;
  batch.paidAt = ts;

  return { batch, ledgerEntries };
}

function voidPayoutBatch(state, batchId, { reason = '', actor = 'admin' }) {
  const batch = (state.payoutBatches || []).find((b) => b.id === batchId);
  if (!batch) {
    throw Object.assign(new Error('Payout batch not found'), { statusCode: 404, code: 'PAYOUT_BATCH_NOT_FOUND' });
  }
  if (batch.status !== 'processing') {
    throw Object.assign(new Error(`Only processing batches can be voided (current: ${batch.status})`), {
      statusCode: 409,
      code: 'INVALID_BATCH_STATE'
    });
  }
  for (const item of batch.items) {
    item.status = 'voided';
    for (const cid of item.commissionIds) {
      const comm = state.commissions.find((c) => c.id === cid);
      if (comm && comm.payoutBatchId === batch.id) {
        comm.payoutBatchId = null;
      }
    }
  }
  batch.status = 'voided';
  batch.voidReason = String(reason || 'Cancelled before disbursement');
  batch.voidedBy = actor;
  batch.voidedAt = new Date().toISOString();
  return batch;
}

function postManualAdjustment(state, { programId, partnerId, currency = 'USD', amountCents, memo = 'Manual adjustment', ts = null }) {
  const amt = Number(amountCents);
  if (!Number.isInteger(amt) || amt === 0) {
    throw Object.assign(new Error('amountCents must be a non-zero integer'), { statusCode: 400, code: 'INVALID_AMOUNT' });
  }
  const absAmt = Math.abs(amt);
  const lines =
    amt > 0
      ? [
          { account: 'program_expense', debitCents: absAmt, creditCents: 0 },
          { account: `partner_payable:${partnerId}`, debitCents: 0, creditCents: absAmt }
        ]
      : [
          { account: `partner_payable:${partnerId}`, debitCents: absAmt, creditCents: 0 },
          { account: 'program_expense', debitCents: 0, creditCents: absAmt }
        ];
  return postJournalEntry(state, {
    programId,
    partnerId,
    currency,
    type: 'manual_adjustment',
    referenceId: randomId('adj'),
    memo: sanitizeObject(memo),
    lines,
    ts
  });
}

module.exports = {
  postJournalEntry,
  verifyLedgerChain,
  getPartnerBalance,
  previewPayoutBatch,
  createPayoutBatch,
  settlePayoutBatch,
  voidPayoutBatch,
  postManualAdjustment
};
