'use strict';

const {
  randomId,
  toBigIntCents,
  convertToUsdCents,
  FX_MICRO_USD_RATES,
  signCertificate,
  appendAudit,
} = require('./security');
const { getContractorTaxStatus, calculateWithholding, compute1099Summary } = require('./tax-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function getActiveWaiver(state, contractorId, scope) {
  const now = Date.now();
  return (state.waivers || []).find(
    (w) =>
      w.status === 'ACTIVE' &&
      w.contractorId === contractorId &&
      (w.scope === scope || w.scope === 'ALL_PAYOUT_GATES') &&
      Date.parse(w.expiresAt) > now
  ) || null;
}

function ingestContractorInvoice(state, actor, input = {}) {
  if (state.globalAuditFreeze && state.globalAuditFreeze.active) {
    const err = new Error(`Global Tax/Labor Audit Freeze active: ${state.globalAuditFreeze.reason}`);
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }

  const contractor = (state.contractors || []).find((c) => c.id === input.contractorId);
  if (!contractor) {
    const err = new Error('Contractor not found');
    err.status = 404;
    err.code = 'CONTRACTOR_NOT_FOUND';
    throw err;
  }

  const idempotencyKey = input.idempotencyKey ? String(input.idempotencyKey).trim() : null;
  if (idempotencyKey) {
    const dup = (state.invoices || []).find((i) => i.idempotencyKey === idempotencyKey);
    if (dup) {
      return { invoice: dup, deduplicated: true };
    }
  }

  const currency = String(input.currency || contractor.defaultCurrency || 'USD').toUpperCase();
  const amountMinor = Number(toBigIntCents(input.amountMinor, 'amountMinor'));
  if (amountMinor <= 0) {
    const err = new Error('Invoice amountMinor must be positive integer cents/minor units');
    err.status = 400;
    err.code = 'INVALID_AMOUNT';
    throw err;
  }

  const fxMicroUsdRate = input.fxMicroUsdRate !== undefined && input.fxMicroUsdRate !== null
    ? Number(toBigIntCents(input.fxMicroUsdRate, 'fxMicroUsdRate'))
    : Number(FX_MICRO_USD_RATES[currency] || 0n);

  const grossUsdCents = convertToUsdCents(amountMinor, currency, fxMicroUsdRate);
  const period = String(input.period || new Date().toISOString().slice(0, 7)); // YYYY-MM
  const wh = calculateWithholding(contractor, grossUsdCents);

  const invoice = {
    id: input.id || randomId('inv'),
    idempotencyKey,
    contractorId: contractor.id,
    contractorName: contractor.legalName,
    country: contractor.country,
    period,
    milestoneTitle: String(input.milestoneTitle || 'Milestone Deliverable').trim(),
    invoiceNumber: String(input.invoiceNumber || `INV-${Date.now().toString().slice(-6)}`).trim(),
    currency,
    amountMinor,
    fxMicroUsdRate,
    grossUsdCents: wh.grossUsdCents,
    withholdingRateBps: wh.withholdingRateBps,
    withheldUsdCents: wh.withheldUsdCents,
    netUsdCents: wh.netUsdCents,
    withholdingReason: wh.taxStatus.withholdingReason,
    taxStatusAtIngest: wh.taxStatus.status,
    status: input.status || 'APPROVED',
    batchId: null,
    paidAt: input.paidAt || null,
    submittedBy: typeof actor === 'object' ? actor.id : String(actor || 'system'),
    createdAt: input.createdAt || new Date().toISOString(),
  };

  if (!Array.isArray(state.invoices)) state.invoices = [];
  state.invoices.unshift(invoice);
  appendAudit(state, actor, 'invoice.ingested', invoice.id, {
    contractorId: contractor.id,
    period,
    currency,
    amountMinor,
    grossUsdCents: invoice.grossUsdCents,
    withheldUsdCents: invoice.withheldUsdCents,
    netUsdCents: invoice.netUsdCents,
  });

  return { invoice, deduplicated: false };
}

function evaluateContractorPayoutGate(state, contractorId, period = null) {
  const contractor = (state.contractors || []).find((c) => c.id === contractorId);
  if (!contractor) {
    const err = new Error('Contractor not found');
    err.status = 404;
    err.code = 'CONTRACTOR_NOT_FOUND';
    throw err;
  }

  const reasons = [];
  if (state.globalAuditFreeze && state.globalAuditFreeze.active) {
    reasons.push({ code: 'AUDIT_FREEZE_ACTIVE', message: `Global Audit Freeze: ${state.globalAuditFreeze.reason}` });
  }

  const taxStatus = getContractorTaxStatus(contractor);
  const taxWaiver = getActiveWaiver(state, contractor.id, 'TAX_FORM_GATE');
  const misclassWaiver = getActiveWaiver(state, contractor.id, 'MISCLASS_GATE');

  // Expired W-8 or missing W-8 blocks unless waived; missing W-9 is ALLOWED ONLY with mandatory 24% backup withholding applied
  if (taxStatus.status === 'EXPIRED_W8' || taxStatus.status === 'MISSING_W8') {
    if (!taxWaiver) {
      reasons.push({ code: taxStatus.status, message: taxStatus.withholdingReason });
    }
  }

  // CRITICAL misclassification (INSIDE_IR35 / MISCLASS_CRITICAL) blocks payout release unless active EOR transition waiver exists
  if (contractor.misclassRiskTier === 'CRITICAL' && !misclassWaiver) {
    reasons.push({
      code: 'CRITICAL_MISCLASSIFICATION_BLOCK',
      message: `Contractor flagged ${contractor.misclassDetermination} (score ${contractor.misclassScore}/100) — EOR conversion or Legal Waiver required.`,
    });
  }

  // Open payment dispute blocks payout release
  const openDisputes = (state.disputes || []).filter(
    (d) => d.contractorId === contractor.id && d.status === 'OPEN'
  );
  if (openDisputes.length > 0) {
    reasons.push({
      code: 'OPEN_PAYMENT_DISPUTE',
      message: `${openDisputes.length} open contractor payment dispute(s) must be resolved before release.`,
    });
  }

  // If period specified, check if certified batch exists for this contractor+period
  let certifiedBatch = null;
  if (period) {
    certifiedBatch = (state.payoutBatches || []).find(
      (b) => b.period === period && b.status === 'CERTIFIED' && b.contractorIds.includes(contractor.id)
    );
    if (!certifiedBatch) {
      reasons.push({
        code: 'NO_CERTIFIED_PAYOUT_BATCH',
        message: `No Dual-Control certified payout batch (PFPY1) exists for ${contractor.id} in period ${period}.`,
      });
    }
  }

  const decision = reasons.length === 0 ? 'ALLOW' : 'BLOCK';
  return {
    decision,
    cleared: decision === 'ALLOW',
    contractorId: contractor.id,
    contractorName: contractor.legalName,
    country: contractor.country,
    period,
    taxStatus,
    misclassRiskTier: contractor.misclassRiskTier,
    misclassDetermination: contractor.misclassDetermination,
    backupWithholdingRateBps: taxStatus.withholdingRateBps,
    activeWaivers: [taxWaiver, misclassWaiver].filter(Boolean).map((w) => ({ id: w.id, scope: w.scope, expiresAt: w.expiresAt })),
    certifiedBatchId: certifiedBatch ? certifiedBatch.id : null,
    reasons,
    evaluatedAt: new Date().toISOString(),
  };
}

function buildBalancedPayoutJournalEntry(batch) {
  const gross = BigInt(batch.totalGrossUsdCents);
  const withheld = BigInt(batch.totalWithheldUsdCents);
  const net = BigInt(batch.totalNetUsdCents);

  const lines = [
    {
      accountCode: '6210',
      accountName: 'Contractor & Consulting Expense',
      debitCents: Number(gross),
      creditCents: 0,
    },
  ];
  if (withheld > 0n) {
    lines.push({
      accountCode: '2140',
      accountName: 'IRS §3406 / Ch.3 Tax Withholding Payable',
      debitCents: 0,
      creditCents: Number(withheld),
    });
  }
  lines.push({
    accountCode: '2110',
    accountName: 'Contractor Payouts Payable',
    debitCents: 0,
    creditCents: Number(net),
  });

  const totalDebitsCents = lines.reduce((s, l) => s + BigInt(l.debitCents), 0n);
  const totalCreditsCents = lines.reduce((s, l) => s + BigInt(l.creditCents), 0n);
  if (totalDebitsCents !== totalCreditsCents) {
    throw new Error('ACCOUNTING_INVARIANT_VIOLATION: Payout JE not balanced');
  }

  return {
    id: randomId('je'),
    batchId: batch.id,
    period: batch.period,
    postedAt: new Date().toISOString(),
    lines,
    totalDebitsCents: Number(totalDebitsCents),
    totalCreditsCents: Number(totalCreditsCents),
    balanced: true,
  };
}

function createPayoutBatch(state, actor, input = {}) {
  if (state.globalAuditFreeze && state.globalAuditFreeze.active) {
    const err = new Error(`Global Audit Freeze active: ${state.globalAuditFreeze.reason}`);
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }

  const period = String(input.period || new Date().toISOString().slice(0, 7));
  const requestedIds = Array.isArray(input.invoiceIds) && input.invoiceIds.length > 0 ? new Set(input.invoiceIds) : null;
  const eligible = (state.invoices || []).filter((inv) => {
    if (inv.status !== 'APPROVED' || inv.batchId) return false;
    if (requestedIds) return requestedIds.has(inv.id);
    return inv.period === period;
  });

  if (eligible.length === 0) {
    const err = new Error('No eligible APPROVED unbatched invoices found for payout batch');
    err.status = 400;
    err.code = 'NO_ELIGIBLE_INVOICES';
    throw err;
  }

  // Re-evaluate withholding & pre-flight gate per contractor in batch
  let totalGross = 0n;
  let totalWithheld = 0n;
  let totalNet = 0n;
  const contractorIdsSet = new Set();
  const blockedItems = [];

  for (const inv of eligible) {
    contractorIdsSet.add(inv.contractorId);
    const gate = evaluateContractorPayoutGate(state, inv.contractorId, null);
    if (!gate.cleared) {
      blockedItems.push({ invoiceId: inv.id, contractorId: inv.contractorId, reasons: gate.reasons });
    }
    const contractor = state.contractors.find((c) => c.id === inv.contractorId);
    const wh = calculateWithholding(contractor, inv.grossUsdCents);
    inv.withholdingRateBps = wh.withholdingRateBps;
    inv.withheldUsdCents = wh.withheldUsdCents;
    inv.netUsdCents = wh.netUsdCents;
    inv.withholdingReason = wh.taxStatus.withholdingReason;

    totalGross += BigInt(inv.grossUsdCents);
    totalWithheld += BigInt(inv.withheldUsdCents);
    totalNet += BigInt(inv.netUsdCents);
  }

  if (blockedItems.length > 0) {
    const err = new Error(`Payout batch blocked by contractor compliance gate (${blockedItems.length} contractor(s))`);
    err.status = 409;
    err.code = 'PAYOUT_COMPLIANCE_GATE_BLOCKED';
    err.details = blockedItems;
    throw err;
  }

  const batch = {
    id: input.id || randomId('pbat'),
    period,
    title: String(input.title || `Global Contractor Payout ${period}`).trim(),
    invoiceIds: eligible.map((i) => i.id),
    contractorIds: Array.from(contractorIdsSet),
    invoiceCount: eligible.length,
    totalGrossUsdCents: Number(totalGross),
    totalWithheldUsdCents: Number(totalWithheld),
    totalNetUsdCents: Number(totalNet),
    status: 'DRAFT',
    preparedBy: typeof actor === 'object' ? actor.id : String(actor || 'system'),
    preparedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    journalEntry: null,
    certificate: null,
  };

  for (const inv of eligible) {
    inv.batchId = batch.id;
  }

  if (!Array.isArray(state.payoutBatches)) state.payoutBatches = [];
  state.payoutBatches.unshift(batch);

  appendAudit(state, actor, 'payout.batch_drafted', batch.id, {
    period,
    invoiceCount: batch.invoiceCount,
    totalGrossUsdCents: batch.totalGrossUsdCents,
    totalWithheldUsdCents: batch.totalWithheldUsdCents,
    totalNetUsdCents: batch.totalNetUsdCents,
  });

  return batch;
}

function certifyPayoutBatch(state, actor, batchId) {
  if (state.globalAuditFreeze && state.globalAuditFreeze.active) {
    const err = new Error(`Global Audit Freeze active: ${state.globalAuditFreeze.reason}`);
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }

  const batch = (state.payoutBatches || []).find((b) => b.id === batchId);
  if (!batch) {
    const err = new Error('Payout batch not found');
    err.status = 404;
    err.code = 'BATCH_NOT_FOUND';
    throw err;
  }
  const actorId = typeof actor === 'object' ? actor.id : String(actor || 'system');
  if (batch.preparedBy === actorId) {
    const err = new Error('Strict Dual-Control SoD: batch preparer cannot self-certify payout release');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (batch.status === 'CERTIFIED') {
    const err = new Error('Payout batch already certified');
    err.status = 409;
    err.code = 'BATCH_ALREADY_CERTIFIED';
    throw err;
  }

  // Re-verify gates at certification moment
  for (const cid of batch.contractorIds) {
    const gate = evaluateContractorPayoutGate(state, cid, null);
    if (!gate.cleared) {
      const err = new Error(`Compliance gate failed for ${cid} at certification time`);
      err.status = 409;
      err.code = 'PAYOUT_COMPLIANCE_GATE_BLOCKED';
      err.details = gate.reasons;
      throw err;
    }
  }

  const je = buildBalancedPayoutJournalEntry(batch);
  const cert = signCertificate(state, 'PFPY1', {
    batchId: batch.id,
    period: batch.period,
    invoiceCount: batch.invoiceCount,
    contractorIds: batch.contractorIds,
    totalGrossUsdCents: batch.totalGrossUsdCents,
    totalWithheldUsdCents: batch.totalWithheldUsdCents,
    totalNetUsdCents: batch.totalNetUsdCents,
    journalEntryId: je.id,
    preparedBy: batch.preparedBy,
    certifiedBy: actorId,
  });

  batch.status = 'CERTIFIED';
  batch.certifiedBy = actorId;
  batch.certifiedAt = cert.issuedAt;
  batch.journalEntry = je;
  batch.certificate = cert;

  if (!Array.isArray(state.journalEntries)) state.journalEntries = [];
  state.journalEntries.unshift(je);

  for (const invId of batch.invoiceIds) {
    const inv = (state.invoices || []).find((i) => i.id === invId);
    if (inv) {
      inv.status = 'PAID';
      inv.paidAt = cert.issuedAt;
    }
  }

  appendAudit(state, actor, 'payout.batch_certified', batch.id, {
    certId: cert.certId,
    journalEntryId: je.id,
    totalGrossUsdCents: batch.totalGrossUsdCents,
    totalWithheldUsdCents: batch.totalWithheldUsdCents,
    totalNetUsdCents: batch.totalNetUsdCents,
  });

  return batch;
}

function createComplianceWaiver(state, actor, input = {}) {
  const contractor = (state.contractors || []).find((c) => c.id === input.contractorId);
  if (!contractor) {
    const err = new Error('Contractor not found');
    err.status = 404;
    err.code = 'CONTRACTOR_NOT_FOUND';
    throw err;
  }
  const scope = String(input.scope || 'MISCLASS_GATE').toUpperCase();
  const reason = String(input.reason || '').trim();
  if (reason.length < 10) {
    const err = new Error('Written justification (>=10 chars) is required for compliance waiver');
    err.status = 400;
    err.code = 'WAIVER_REASON_REQUIRED';
    throw err;
  }
  const ttlDays = Math.max(1, Math.min(90, Number(input.ttlDays || 30)));
  const waiver = {
    id: randomId('waiv'),
    contractorId: contractor.id,
    contractorName: contractor.legalName,
    scope,
    reason,
    ttlDays,
    status: 'PENDING_APPROVAL',
    requestedBy: typeof actor === 'object' ? actor.id : String(actor || 'system'),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    expiresAt: null,
    revokedAt: null,
    certificate: null,
  };
  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.unshift(waiver);
  appendAudit(state, actor, 'waiver.requested', waiver.id, { contractorId: contractor.id, scope, ttlDays });
  return waiver;
}

function approveComplianceWaiver(state, actor, waiverId) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  const actorId = typeof actor === 'object' ? actor.id : String(actor || 'system');
  if (waiver.requestedBy === actorId) {
    const err = new Error('Strict Dual-Control SoD: waiver requester cannot self-approve');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (waiver.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Waiver is in state ${waiver.status}`);
    err.status = 409;
    err.code = 'INVALID_WAIVER_STATE';
    throw err;
  }
  const expiresAt = new Date(Date.now() + waiver.ttlDays * 24 * 60 * 60 * 1000).toISOString();
  const cert = signCertificate(state, 'PFWA1', {
    waiverId: waiver.id,
    contractorId: waiver.contractorId,
    scope: waiver.scope,
    reason: waiver.reason,
    requestedBy: waiver.requestedBy,
    approvedBy: actorId,
    expiresAt,
  });
  waiver.status = 'ACTIVE';
  waiver.approvedBy = actorId;
  waiver.approvedAt = cert.issuedAt;
  waiver.expiresAt = expiresAt;
  waiver.certificate = cert;
  appendAudit(state, actor, 'waiver.approved', waiver.id, { certId: cert.certId, contractorId: waiver.contractorId, expiresAt });
  return waiver;
}

function revokeComplianceWaiver(state, actor, waiverId, reason = 'Revoked by governance') {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  waiver.status = 'REVOKED';
  waiver.revokedAt = new Date().toISOString();
  waiver.revokeReason = reason;
  appendAudit(state, actor, 'waiver.revoked', waiver.id, { contractorId: waiver.contractorId, reason });
  return waiver;
}

function openContractorDispute(state, actor, input = {}) {
  const contractor = (state.contractors || []).find((c) => c.id === input.contractorId);
  if (!contractor) {
    const err = new Error('Contractor not found');
    err.status = 404;
    err.code = 'CONTRACTOR_NOT_FOUND';
    throw err;
  }
  const dispute = {
    id: randomId('dsp'),
    contractorId: contractor.id,
    contractorName: contractor.legalName,
    invoiceId: input.invoiceId || null,
    category: String(input.category || 'WITHHOLDING_OR_FX').toUpperCase(),
    description: String(input.description || 'Payment discrepancy reported').trim(),
    disputedAmountUsdCents: Number(toBigIntCents(input.disputedAmountUsdCents ?? 0, 'disputedAmountUsdCents')),
    status: 'OPEN',
    openedBy: typeof actor === 'object' ? actor.id : String(actor || 'contractor_portal'),
    openedAt: new Date().toISOString(),
    resolvedBy: null,
    resolvedAt: null,
    resolutionNote: null,
  };
  if (!Array.isArray(state.disputes)) state.disputes = [];
  state.disputes.unshift(dispute);
  appendAudit(state, actor, 'dispute.opened', dispute.id, { contractorId: contractor.id, category: dispute.category });
  return dispute;
}

function resolveContractorDispute(state, actor, disputeId, resolutionNote = 'Resolved by Finance Controller') {
  const dispute = (state.disputes || []).find((d) => d.id === disputeId);
  if (!dispute) {
    const err = new Error('Dispute not found');
    err.status = 404;
    err.code = 'DISPUTE_NOT_FOUND';
    throw err;
  }
  dispute.status = 'RESOLVED';
  dispute.resolvedBy = typeof actor === 'object' ? actor.id : String(actor || 'system');
  dispute.resolvedAt = new Date().toISOString();
  dispute.resolutionNote = String(resolutionNote || '').trim();
  appendAudit(state, actor, 'dispute.resolved', dispute.id, { contractorId: dispute.contractorId, resolutionNote: dispute.resolutionNote });
  return dispute;
}

function runComplianceRadarSweep(state, actor, options = {}) {
  const nowMs = Date.now();
  const force = Boolean(options.force);
  const lastSweep = state.lastRadarSweepAt ? Date.parse(state.lastRadarSweepAt) : 0;
  if (!force && lastSweep && (nowMs - lastSweep) < RADAR_COOLDOWN_MS) {
    const err = new Error('Compliance Posture Radar cooldown active (24h window); pass force=true as ADMIN to override');
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    throw err;
  }

  const alerts = [];
  let compliantCount = 0;
  let totalPenaltyExposureCents = 0n;

  for (const c of state.contractors || []) {
    const taxStatus = getContractorTaxStatus(c);
    const assessment = (state.assessments || []).find((a) => a.id === c.latestAssessmentId);
    if (assessment) {
      totalPenaltyExposureCents += BigInt(assessment.estimatedPenaltyExposureCents || 0);
    }
    let hasBlocker = false;
    if (taxStatus.status === 'EXPIRED_W8' || taxStatus.status === 'MISSING_W8') {
      hasBlocker = true;
      alerts.push({ severity: 'HIGH', code: taxStatus.status, contractorId: c.id, contractorName: c.legalName, message: taxStatus.withholdingReason });
    } else if (taxStatus.status === 'EXPIRING_SOON') {
      alerts.push({ severity: 'MEDIUM', code: 'W8_EXPIRING_SOON', contractorId: c.id, contractorName: c.legalName, message: `W-8BEN expires on ${taxStatus.expiresOn} (${taxStatus.daysToExpiry}d remaining).` });
    } else if (taxStatus.backupWithholdingRequired) {
      alerts.push({ severity: 'HIGH', code: 'IRS_24PCT_BACKUP_WITHHOLDING', contractorId: c.id, contractorName: c.legalName, message: taxStatus.withholdingReason });
    }
    if (c.misclassRiskTier === 'CRITICAL') {
      hasBlocker = true;
      alerts.push({ severity: 'CRITICAL', code: 'MISCLASS_EOR_REQUIRED', contractorId: c.id, contractorName: c.legalName, message: `${c.misclassDetermination} (${c.misclassScore}/100) — EOR conversion recommended.` });
    }
    if (!hasBlocker) compliantCount += 1;
  }

  const taxSummary = compute1099Summary(state, options.taxYear || 2026);
  const totalContractors = (state.contractors || []).length;
  const postureScore = totalContractors === 0 ? 100 : Math.round((compliantCount / totalContractors) * 100);

  const cert = signCertificate(state, 'PFPS1', {
    totalContractors,
    compliantCount,
    postureScore,
    alertCount: alerts.length,
    totalPenaltyExposureCents: Number(totalPenaltyExposureCents),
    reportable1099Count: taxSummary.total1099ReportableCount,
    total1099Box4WithheldCents: taxSummary.total1099Box4WithheldCents,
    sweptBy: typeof actor === 'object' ? actor.id : String(actor || 'system'),
  });

  const sweep = {
    id: cert.certId,
    sweptAt: cert.issuedAt,
    totalContractors,
    compliantCount,
    postureScore,
    totalPenaltyExposureCents: Number(totalPenaltyExposureCents),
    reportable1099Count: taxSummary.total1099ReportableCount,
    alerts,
    certificate: cert,
  };

  state.lastRadarSweepAt = cert.issuedAt;
  state.lastRadarSweep = sweep;
  appendAudit(state, actor, 'radar.sweep_completed', cert.certId, {
    postureScore,
    alertCount: alerts.length,
    totalPenaltyExposureCents: sweep.totalPenaltyExposureCents,
  });

  return sweep;
}

module.exports = {
  getActiveWaiver,
  ingestContractorInvoice,
  evaluateContractorPayoutGate,
  buildBalancedPayoutJournalEntry,
  createPayoutBatch,
  certifyPayoutBatch,
  createComplianceWaiver,
  approveComplianceWaiver,
  revokeComplianceWaiver,
  openContractorDispute,
  resolveContractorDispute,
  runComplianceRadarSweep,
};
