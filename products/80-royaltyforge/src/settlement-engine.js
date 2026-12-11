'use strict';

const {
  randomId,
  toBigIntCents,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
} = require('./security');
const { getLicensorWhtProfile } = require('./agreement-engine');
const { calculatePeriodRoyalty } = require('./royalty-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

/**
 * Builds zero-drift balanced ASC 606 / Royalty Accrual double-entry Journal Entries.
 * Strictly guarantees totalDebitsCents === totalCreditsCents via BigInt verification.
 */
function buildRoyaltyJournalEntries(calc, statementId) {
  const lines = [];
  const grossRoyalty = BigInt(calc.grossRoyaltyCents || 0);
  const mgShortfall = BigInt(calc.mgShortfallCents || 0);
  const reserveHeld = BigInt(calc.reserveHeldCents || 0);
  const reserveReleased = BigInt(calc.reserveReleasedCents || 0);
  const totalRecouped = BigInt(calc.totalRecoupedCents || 0);
  const wht = BigInt(calc.whtWithheldCents || 0);
  const netPayable = BigInt(calc.netPayableCents || 0);

  const totalRoyaltyExpense = grossRoyalty + mgShortfall;
  if (totalRoyaltyExpense > 0n) {
    lines.push({
      accountCode: '5120-ROYALTY-EXP',
      accountName: 'IP Royalty & Licensing Expense (COGS)',
      side: 'DEBIT',
      amountCents: Number(totalRoyaltyExpense),
      memo: `Royalty accrual (${calc.period}) + MG shortfall for ${calc.agreementId}`,
    });
  }
  if (reserveReleased > 0n) {
    lines.push({
      accountCode: '2145-RESERVE-RETURNS',
      accountName: 'Royalty Reserve for Returns Liability (Release)',
      side: 'DEBIT',
      amountCents: Number(reserveReleased),
      memo: `Matured return reserve release for ${calc.period}`,
    });
  }
  if (reserveHeld > 0n) {
    lines.push({
      accountCode: '2145-RESERVE-RETURNS',
      accountName: 'Royalty Reserve for Returns Liability (Holdback)',
      side: 'CREDIT',
      amountCents: Number(reserveHeld),
      memo: `Return reserve holdback (${calc.period})`,
    });
  }
  if (totalRecouped > 0n) {
    lines.push({
      accountCode: '1340-PREPAID-ADVANCE',
      accountName: 'Prepaid Royalty Advance Asset (Recoupment)',
      side: 'CREDIT',
      amountCents: Number(totalRecouped),
      memo: `Advance recoupment (own + cross-collateral) for ${calc.period}`,
    });
  }
  if (wht > 0n) {
    lines.push({
      accountCode: '2180-WHT-PAYABLE',
      accountName: 'Royalty Withholding Tax Payable (IRS §1441/Treaty)',
      side: 'CREDIT',
      amountCents: Number(wht),
      memo: `WHT ${calc.whtRateBps} bps (${calc.whtProfile.reason})`,
    });
  }
  if (netPayable > 0n) {
    lines.push({
      accountCode: '2140-ROYALTIES-PAYABLE',
      accountName: 'Accrued Royalties Payable — Licensor',
      side: 'CREDIT',
      amountCents: Number(netPayable),
      memo: `Net cash royalty payable for statement ${statementId}`,
    });
  }

  const totalDebitsBig = lines.filter((l) => l.side === 'DEBIT').reduce((acc, l) => acc + BigInt(l.amountCents), 0n);
  const totalCreditsBig = lines.filter((l) => l.side === 'CREDIT').reduce((acc, l) => acc + BigInt(l.amountCents), 0n);

  // If reserve holdback exceeded earned royalty and there was no cash payout, balance residual to suspense/recovery
  if (totalDebitsBig !== totalCreditsBig) {
    const diff = totalDebitsBig > totalCreditsBig ? totalDebitsBig - totalCreditsBig : totalCreditsBig - totalDebitsBig;
    lines.push({
      accountCode: '2149-ROYALTY-CARRYFWD',
      accountName: 'Royalty Carryforward / Contra-Payable',
      side: totalDebitsBig > totalCreditsBig ? 'CREDIT' : 'DEBIT',
      amountCents: Number(diff),
      memo: 'Exact zero-drift carryforward balancing entry',
    });
  }

  const finalDebits = lines.filter((l) => l.side === 'DEBIT').reduce((acc, l) => acc + BigInt(l.amountCents), 0n);
  const finalCredits = lines.filter((l) => l.side === 'CREDIT').reduce((acc, l) => acc + BigInt(l.amountCents), 0n);

  return {
    statementId,
    agreementId: calc.agreementId,
    period: calc.period,
    currency: calc.currency,
    balanced: finalDebits === finalCredits,
    totalDebitsCents: Number(finalDebits),
    totalCreditsCents: Number(finalCredits),
    lines,
  };
}

function prepareRoyaltyStatement(state, actor, input) {
  if (state.governance && state.governance.auditFreezeActive) {
    const err = new Error('Global Royalty Audit Freeze is active; statement preparation blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const agreement = (state.agreements || []).find((a) => a.id === input.agreementId);
  if (!agreement) {
    const err = new Error(`Agreement not found: ${input.agreementId}`);
    err.status = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }
  if (agreement.status !== 'ACTIVE') {
    const err = new Error(`Agreement ${agreement.id} must be CERTIFIED/ACTIVE before preparing statements`);
    err.status = 409;
    err.code = 'AGREEMENT_NOT_ACTIVE';
    throw err;
  }
  const period = String(input.period || '').trim();
  if (!/^\d{4}-(Q[1-4]|M(0[1-9]|1[0-2]))$/.test(period)) {
    const err = new Error('period must match YYYY-Q[1-4] or YYYY-M[01-12]');
    err.status = 400;
    err.code = 'INVALID_PERIOD_FORMAT';
    throw err;
  }
  const existingCertified = (state.statements || []).find(
    (s) => s.agreementId === agreement.id && s.period === period && s.status === 'CERTIFIED'
  );
  if (existingCertified) {
    const err = new Error(`Statement for ${agreement.id} in ${period} is already CERTIFIED and LOCKED`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }

  const calc = calculatePeriodRoyalty(state, agreement.id, period, {
    isAnnualTrueUp: Boolean(input.isAnnualTrueUp),
  });
  const statementId = input.id || randomId('stmt');
  const journalEntry = buildRoyaltyJournalEntries(calc, statementId);

  const statement = {
    id: statementId,
    ...calc,
    journalEntry,
    status: 'DRAFT',
    reserveReleased: false,
    preparedBy: actorLabel(actor),
    preparedByIdentity: actorIdentity(actor),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.statements)) state.statements = [];
  // Replace existing DRAFT for same agreement+period if regenerating
  const draftIdx = state.statements.findIndex(
    (s) => s.agreementId === agreement.id && s.period === period && s.status === 'DRAFT'
  );
  if (draftIdx >= 0) {
    state.statements[draftIdx] = statement;
  } else {
    state.statements.push(statement);
  }

  appendAudit(state, {
    action: 'statement.prepared',
    actor,
    licensorId: agreement.licensorId,
    targetId: statement.id,
    details: {
      agreementId: agreement.id,
      period,
      grossRoyaltyCents: statement.grossRoyaltyCents,
      totalRecoupedCents: statement.totalRecoupedCents,
      netPayableCents: statement.netPayableCents,
      jeBalanced: journalEntry.balanced,
    },
  });
  return statement;
}

function certifyRoyaltyStatement(state, actor, statementId) {
  if (state.governance && state.governance.auditFreezeActive) {
    const err = new Error('Global Royalty Audit Freeze is active; statement certification blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const stmt = (state.statements || []).find((s) => s.id === statementId);
  if (!stmt) {
    const err = new Error(`Statement not found: ${statementId}`);
    err.status = 404;
    err.code = 'STATEMENT_NOT_FOUND';
    throw err;
  }
  if (stmt.status === 'CERTIFIED') {
    const err = new Error('Statement is already CERTIFIED and LOCKED');
    err.status = 409;
    err.code = 'STATEMENT_ALREADY_CERTIFIED';
    throw err;
  }
  const certifierId = actorIdentity(actor);
  if (stmt.preparedByIdentity && certifierId === stmt.preparedByIdentity) {
    const err = new Error('Dual-Control Segregation of Duties violation: statement preparer cannot certify');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (!stmt.journalEntry || !stmt.journalEntry.balanced) {
    const err = new Error('Journal entry must be strictly balanced before certification');
    err.status = 409;
    err.code = 'UNBALANCED_JOURNAL_ENTRY';
    throw err;
  }

  // Atomically update agreement unrecouped advance balances (own + cross-collateral siblings)
  const agreement = (state.agreements || []).find((a) => a.id === stmt.agreementId);
  if (agreement) {
    agreement.unrecoupedAdvanceCents = stmt.closingUnrecoupedAdvanceCents;
  }
  for (const alloc of stmt.crossRecoupmentAllocations || []) {
    const sib = (state.agreements || []).find((a) => a.id === alloc.siblingAgreementId);
    if (sib) {
      sib.unrecoupedAdvanceCents = Math.max(0, Number(sib.unrecoupedAdvanceCents || 0) - Number(alloc.recoupedCents || 0));
    }
  }
  for (const relId of stmt.releasedFromStatementIds || []) {
    const prior = (state.statements || []).find((s) => s.id === relId);
    if (prior) prior.reserveReleased = true;
  }

  stmt.status = 'CERTIFIED';
  stmt.certifiedBy = actorLabel(actor);
  stmt.certifiedAt = new Date().toISOString();
  const cert = signCertificate(state, 'RFST1', {
    statementId: stmt.id,
    agreementId: stmt.agreementId,
    licensorId: stmt.licensorId,
    period: stmt.period,
    currency: stmt.currency,
    grossSalesCents: stmt.grossSalesCents,
    netReceiptsCents: stmt.netReceiptsCents,
    grossRoyaltyCents: stmt.grossRoyaltyCents,
    totalRecoupedCents: stmt.totalRecoupedCents,
    mgShortfallCents: stmt.mgShortfallCents,
    whtWithheldCents: stmt.whtWithheldCents,
    netPayableCents: stmt.netPayableCents,
    jeDebitsCents: stmt.journalEntry.totalDebitsCents,
    jeCreditsCents: stmt.journalEntry.totalCreditsCents,
    preparedBy: stmt.preparedBy,
    certifiedBy: stmt.certifiedBy,
  });
  stmt.certificate = cert;

  appendAudit(state, {
    action: 'statement.certified',
    actor,
    licensorId: stmt.licensorId,
    targetId: stmt.id,
    details: {
      agreementId: stmt.agreementId,
      period: stmt.period,
      netPayableCents: stmt.netPayableCents,
      certKid: cert.kid,
    },
  });
  return stmt;
}

function openRoyaltyDispute(state, actor, input) {
  const agreement = (state.agreements || []).find((a) => a.id === input.agreementId);
  if (!agreement) {
    const err = new Error(`Agreement not found: ${input.agreementId}`);
    err.status = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }
  const stmt = input.statementId
    ? (state.statements || []).find((s) => s.id === input.statementId && s.agreementId === agreement.id)
    : null;
  const claimedUnderpaymentCents = Number(toBigIntCents(input.claimedUnderpaymentCents ?? 0, 'claimedUnderpaymentCents'));
  if (claimedUnderpaymentCents <= 0) {
    const err = new Error('claimedUnderpaymentCents must be > 0');
    err.status = 400;
    err.code = 'INVALID_DISPUTE_AMOUNT';
    throw err;
  }
  const dispute = {
    id: input.id || randomId('dsp'),
    agreementId: agreement.id,
    licensorId: agreement.licensorId,
    statementId: stmt ? stmt.id : null,
    category: String(input.category || 'UNREPORTED_SALES').toUpperCase(),
    severity: String(input.severity || 'HIGH').toUpperCase(),
    description: String(input.description || 'Licensor royalty audit variance inquiry').trim(),
    claimedUnderpaymentCents,
    reportedBaselineCents: stmt ? Number(stmt.grossRoyaltyCents || 0) : Number(input.reportedBaselineCents || 0),
    approvedAdjustmentCents: 0,
    varianceBps: 0,
    auditFeeShifted: false,
    auditFeeReimbursementCents: 0,
    status: 'OPEN',
    openedBy: actorLabel(actor),
    openedByIdentity: actorIdentity(actor),
    resolvedBy: null,
    resolvedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.disputes)) state.disputes = [];
  state.disputes.push(dispute);
  appendAudit(state, {
    action: 'dispute.opened',
    actor,
    licensorId: agreement.licensorId,
    targetId: dispute.id,
    details: { agreementId: agreement.id, category: dispute.category, claimedUnderpaymentCents },
  });
  return dispute;
}

function resolveRoyaltyDispute(state, actor, disputeId, input) {
  if (state.governance && state.governance.auditFreezeActive) {
    const err = new Error('Global Royalty Audit Freeze is active; dispute resolution blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const dispute = (state.disputes || []).find((d) => d.id === disputeId);
  if (!dispute) {
    const err = new Error(`Dispute not found: ${disputeId}`);
    err.status = 404;
    err.code = 'DISPUTE_NOT_FOUND';
    throw err;
  }
  if (dispute.status === 'RESOLVED') {
    const err = new Error('Dispute is already resolved');
    err.status = 409;
    err.code = 'DISPUTE_ALREADY_RESOLVED';
    throw err;
  }
  const resolverId = actorIdentity(actor);
  if (dispute.openedByIdentity && resolverId === dispute.openedByIdentity) {
    const err = new Error('Dual-Control Segregation of Duties violation: dispute opener cannot certify true-up resolution');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const agreement = (state.agreements || []).find((a) => a.id === dispute.agreementId);
  const approvedAdjustmentCents = Number(toBigIntCents(input.approvedAdjustmentCents ?? 0, 'approvedAdjustmentCents'));
  if (approvedAdjustmentCents < 0) {
    const err = new Error('approvedAdjustmentCents must be >= 0');
    err.status = 400;
    err.code = 'INVALID_ADJUSTMENT_AMOUNT';
    throw err;
  }

  const baseline = BigInt(dispute.reportedBaselineCents || 0);
  const adjBig = BigInt(approvedAdjustmentCents);
  const varianceBps = baseline > 0n
    ? Number((adjBig * 10000n) / baseline)
    : (adjBig > 0n ? 10000 : 0);

  const thresholdBps = agreement ? Number(agreement.underpaymentPenaltyThresholdBps || 500) : 500;
  const auditFeeShifted = varianceBps >= thresholdBps && approvedAdjustmentCents > 0;
  const auditFeeReimbursementCents = auditFeeShifted
    ? Number(toBigIntCents(input.auditFeeReimbursementCents ?? 500000, 'auditFeeReimbursementCents'))
    : 0;

  dispute.approvedAdjustmentCents = approvedAdjustmentCents;
  dispute.varianceBps = varianceBps;
  dispute.auditFeeShifted = auditFeeShifted;
  dispute.auditFeeReimbursementCents = auditFeeReimbursementCents;
  dispute.resolutionNotes = String(input.resolutionNotes || 'True-up adjustment certified').trim();
  dispute.status = 'RESOLVED';
  dispute.resolvedBy = actorLabel(actor);
  dispute.resolvedAt = new Date().toISOString();

  const cert = signCertificate(state, 'RFRT1', {
    disputeId: dispute.id,
    agreementId: dispute.agreementId,
    licensorId: dispute.licensorId,
    statementId: dispute.statementId,
    approvedAdjustmentCents,
    varianceBps,
    thresholdBps,
    auditFeeShifted,
    auditFeeReimbursementCents,
    resolvedBy: dispute.resolvedBy,
  });
  dispute.certificate = cert;

  appendAudit(state, {
    action: 'dispute.resolved',
    actor,
    licensorId: dispute.licensorId,
    targetId: dispute.id,
    details: { approvedAdjustmentCents, varianceBps, auditFeeShifted, certKid: cert.kid },
  });
  return dispute;
}

function createComplianceWaiver(state, actor, input) {
  const agreementId = String(input.agreementId || '').trim();
  const reasonCode = String(input.reasonCode || 'UNAUTHORIZED_TERRITORY').toUpperCase();
  const justification = String(input.justification || '').trim();
  if (!agreementId || !justification) {
    const err = new Error('agreementId and justification are required');
    err.status = 400;
    err.code = 'INVALID_WAIVER_INPUT';
    throw err;
  }
  const agreement = (state.agreements || []).find((a) => a.id === agreementId);
  if (!agreement) {
    const err = new Error(`Agreement not found: ${agreementId}`);
    err.status = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }
  const waiver = {
    id: input.id || randomId('waiv'),
    agreementId: agreement.id,
    licensorId: agreement.licensorId,
    reasonCode,
    justification,
    expiresAt: input.expiresAt || new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString(),
    status: 'PENDING',
    requestedBy: actorLabel(actor),
    requestedByIdentity: actorIdentity(actor),
    approvedBy: null,
    approvedAt: null,
    revokedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    licensorId: agreement.licensorId,
    targetId: waiver.id,
    details: { agreementId: agreement.id, reasonCode },
  });
  return waiver;
}

function approveComplianceWaiver(state, actor, waiverId) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING') {
    const err = new Error(`Waiver is in status ${waiver.status}, cannot approve`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  if (actorIdentity(actor) === waiver.requestedByIdentity) {
    const err = new Error('Dual-Control Segregation of Duties violation: requester cannot approve own waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  waiver.status = 'APPROVED';
  waiver.approvedBy = actorLabel(actor);
  waiver.approvedAt = new Date().toISOString();
  const cert = signCertificate(state, 'RFWA1', {
    waiverId: waiver.id,
    agreementId: waiver.agreementId,
    licensorId: waiver.licensorId,
    reasonCode: waiver.reasonCode,
    expiresAt: waiver.expiresAt,
    requestedBy: waiver.requestedBy,
    approvedBy: waiver.approvedBy,
  });
  waiver.certificate = cert;
  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    licensorId: waiver.licensorId,
    targetId: waiver.id,
    details: { agreementId: waiver.agreementId, reasonCode: waiver.reasonCode, certKid: cert.kid },
  });
  return waiver;
}

function revokeComplianceWaiver(state, actor, waiverId) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  waiver.status = 'REVOKED';
  waiver.revokedAt = new Date().toISOString();
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    licensorId: waiver.licensorId,
    targetId: waiver.id,
    details: { agreementId: waiver.agreementId, reasonCode: waiver.reasonCode },
  });
  return waiver;
}

function hasActiveWaiver(state, agreementId, reasonCode, nowMs = Date.now()) {
  return (state.waivers || []).some(
    (w) =>
      w.agreementId === agreementId &&
      w.status === 'APPROVED' &&
      (w.reasonCode === reasonCode || w.reasonCode === 'ALL') &&
      Date.parse(w.expiresAt) > nowMs
  );
}

/**
 * Evaluates Royalty Payout / ERP Close Compliance Gate for an agreement or entire portfolio.
 */
function evaluateRoyaltyGate(state, agreementId = null, nowIso = new Date().toISOString()) {
  const nowMs = Date.parse(nowIso);
  const blockers = [];
  const warnings = [];

  if (state.governance && state.governance.auditFreezeActive) {
    blockers.push({
      code: 'AUDIT_FREEZE_ACTIVE',
      message: state.governance.auditFreezeReason || 'Global Royalty Audit Freeze is active',
    });
  }

  const targetAgreements = agreementId
    ? (state.agreements || []).filter((a) => a.id === agreementId)
    : (state.agreements || []);

  if (agreementId && targetAgreements.length === 0) {
    const err = new Error(`Agreement not found: ${agreementId}`);
    err.status = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }

  for (const agr of targetAgreements) {
    const lic = (state.licensors || []).find((l) => l.id === agr.licensorId);
    const agrSales = (state.salesEvents || []).filter((s) => s.agreementId === agr.id);

    if (agr.status !== 'ACTIVE' && agrSales.length > 0 && !hasActiveWaiver(state, agr.id, 'UNCERTIFIED_AGREEMENT', nowMs)) {
      blockers.push({
        code: 'UNCERTIFIED_AGREEMENT_WITH_SALES',
        agreementId: agr.id,
        message: `Agreement ${agr.id} (${agr.title}) has sales but is not CERTIFIED`,
      });
    }

    for (const flag of ['UNAUTHORIZED_TERRITORY', 'UNAUTHORIZED_CHANNEL', 'OUT_OF_TERM_SALE']) {
      const flaggedCount = agrSales.filter((s) => (s.complianceFlags || []).includes(flag)).length;
      if (flaggedCount > 0 && !hasActiveWaiver(state, agr.id, flag, nowMs)) {
        blockers.push({
          code: flag,
          agreementId: agr.id,
          count: flaggedCount,
          message: `Agreement ${agr.id} has ${flaggedCount} sale(s) flagged ${flag} without an active RFWA1 waiver`,
        });
      }
    }

    const openHighDisputes = (state.disputes || []).filter(
      (d) => d.agreementId === agr.id && d.status === 'OPEN' && d.severity === 'HIGH'
    );
    if (openHighDisputes.length > 0 && !hasActiveWaiver(state, agr.id, 'OPEN_HIGH_DISPUTE', nowMs)) {
      blockers.push({
        code: 'OPEN_HIGH_DISPUTE',
        agreementId: agr.id,
        count: openHighDisputes.length,
        message: `Agreement ${agr.id} has ${openHighDisputes.length} open HIGH-severity royalty dispute(s)`,
      });
    }

    if (lic) {
      const wht = getLicensorWhtProfile(lic, nowIso);
      if (wht.statutoryFallback) {
        warnings.push({
          code: wht.reason,
          agreementId: agr.id,
          licensorId: lic.id,
          whtRateBps: wht.whtRateBps,
          message: `${lic.legalName} subject to ${wht.whtRateBps / 100}% statutory fallback withholding`,
        });
      }
    }
  }

  return {
    cleared: blockers.length === 0,
    decision: blockers.length === 0 ? 'ALLOW' : 'BLOCK',
    scope: agreementId || 'PORTFOLIO',
    evaluatedAt: nowIso,
    blockerCount: blockers.length,
    warningCount: warnings.length,
    blockers,
    warnings,
  };
}

function runRoyaltyPostureRadar(state, actor, options = {}) {
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  if (!state.governance) state.governance = { auditFreezeActive: false, lastRadarSweepAt: null };

  const lastAt = state.governance.lastRadarSweepAt ? Date.parse(state.governance.lastRadarSweepAt) : 0;
  const force = Boolean(options.force);
  if (!force && lastAt > 0 && nowMs - lastAt < RADAR_COOLDOWN_MS) {
    const retryAfterSec = Math.ceil((RADAR_COOLDOWN_MS - (nowMs - lastAt)) / 1000);
    const err = new Error(`Royalty Posture Radar 24-hour cooldown active (${retryAfterSec}s remaining)`);
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    err.retryAfterSec = retryAfterSec;
    throw err;
  }

  const alerts = [];
  const sixtyDaysMs = 60 * 24 * 60 * 60 * 1000;
  for (const agr of state.agreements || []) {
    const expMs = Date.parse(agr.effectiveTo || '');
    if (Number.isFinite(expMs) && expMs - nowMs <= sixtyDaysMs) {
      alerts.push({
        type: 'AGREEMENT_EXPIRING_SOON',
        severity: expMs < nowMs ? 'CRITICAL' : 'WARNING',
        agreementId: agr.id,
        title: agr.title,
        effectiveTo: agr.effectiveTo,
      });
    }
    if (Number(agr.unrecoupedAdvanceCents || 0) > 0) {
      alerts.push({
        type: 'UNRECOUPED_ADVANCE_EXPOSURE',
        severity: 'INFO',
        agreementId: agr.id,
        unrecoupedAdvanceCents: agr.unrecoupedAdvanceCents,
      });
    }
  }

  for (const lic of state.licensors || []) {
    const wht = getLicensorWhtProfile(lic, nowIso);
    if (wht.statutoryFallback) {
      alerts.push({
        type: 'TAX_FORM_MISSING_OR_EXPIRED',
        severity: 'HIGH',
        licensorId: lic.id,
        legalName: lic.legalName,
        reason: wht.reason,
      });
    }
  }

  const gate = evaluateRoyaltyGate(state, null, nowIso);
  state.governance.lastRadarSweepAt = nowIso;

  const cert = signCertificate(state, 'RFPS1', {
    sweptAt: nowIso,
    sweptBy: actorLabel(actor),
    licensorCount: (state.licensors || []).length,
    agreementCount: (state.agreements || []).length,
    statementCount: (state.statements || []).length,
    gateCleared: gate.cleared,
    blockerCount: gate.blockerCount,
    alertCount: alerts.length,
  });

  const sweepRecord = {
    id: randomId('rad'),
    sweptAt: nowIso,
    sweptBy: actorLabel(actor),
    gate,
    alerts,
    certificate: cert,
  };
  if (!Array.isArray(state.radarSweeps)) state.radarSweeps = [];
  state.radarSweeps.unshift(sweepRecord);
  if (state.radarSweeps.length > 50) state.radarSweeps = state.radarSweeps.slice(0, 50);

  appendAudit(state, {
    action: 'radar.sweep_completed',
    actor,
    targetId: sweepRecord.id,
    details: { gateCleared: gate.cleared, blockerCount: gate.blockerCount, alertCount: alerts.length, certKid: cert.kid },
  });
  return sweepRecord;
}

module.exports = {
  RADAR_COOLDOWN_MS,
  buildRoyaltyJournalEntries,
  prepareRoyaltyStatement,
  certifyRoyaltyStatement,
  openRoyaltyDispute,
  resolveRoyaltyDispute,
  createComplianceWaiver,
  approveComplianceWaiver,
  revokeComplianceWaiver,
  evaluateRoyaltyGate,
  runRoyaltyPostureRadar,
};
