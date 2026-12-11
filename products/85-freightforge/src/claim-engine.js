'use strict';

const {
  randomId,
  toBigIntInt,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
  sha256Hex,
} = require('./security');
const { STATUTORY_FRAMEWORKS, parseIsoDateUtc, addDaysIso, diffDaysUtc } = require('./tariff-engine');

const CLAIM_TYPE_MAP = {
  CARMACK_LOSS_DAMAGE: {
    framework: STATUTORY_FRAMEWORKS.CARMACK_49_USC_14706,
    windowDays: 274,
    ackDays: 30,
    dispositionDays: 120,
  },
  OVERCHARGE_SHORT_PAY: {
    framework: STATUTORY_FRAMEWORKS.OVERCHARGE_49_USC_13710,
    windowDays: 180,
    ackDays: 30,
    dispositionDays: 60,
  },
  PARCEL_GSR_LATE: {
    framework: STATUTORY_FRAMEWORKS.PARCEL_GSR_SERVICE_GUARANTEE,
    windowDays: 15,
    ackDays: 7,
    dispositionDays: 14,
  },
  OSRA_DD_DISPUTE: {
    framework: STATUTORY_FRAMEWORKS.FMC_OSRA_46_CFR_541,
    windowDays: 30,
    ackDays: 15,
    dispositionDays: 30,
  },
};

function createCarrierClaim(state, actor, input) {
  if (!Array.isArray(state.claims)) state.claims = [];
  const claimType = String(input.claimType || 'OVERCHARGE_SHORT_PAY').trim().toUpperCase();
  const cfg = CLAIM_TYPE_MAP[claimType];
  if (!cfg) {
    const err = new Error(`Unsupported freight claim type: ${claimType}`);
    err.status = 400;
    err.code = 'INVALID_CLAIM_TYPE';
    throw err;
  }

  const shipment = (state.shipments || []).find((s) => s.id === input.shipmentId) || null;
  const invoice = input.invoiceId ? (state.invoices || []).find((i) => i.id === input.invoiceId) || null : null;
  if (!shipment && !invoice) {
    const err = new Error('Either shipmentId or invoiceId must reference an existing record');
    err.status = 404;
    err.code = 'CLAIM_TARGET_NOT_FOUND';
    throw err;
  }

  const carrierId = invoice?.carrierId || shipment?.carrierId;
  const scac = invoice?.scac || shipment?.scac;
  const carrierName = invoice?.carrierName || shipment?.carrierName;
  const regionCode = String(input.regionCode || invoice?.regionCode || shipment?.regionCode || 'US_WEST').toUpperCase();

  const triggerDate = parseIsoDateUtc(
    input.triggerDate || shipment?.actualDeliveryDate || invoice?.invoiceIssuedDate || '2026-11-15',
    'triggerDate'
  ).iso;
  const asOfDate = parseIsoDateUtc(input.asOfDate || '2026-12-06', 'asOfDate').iso;
  const filingDeadlineDate = addDaysIso(triggerDate, cfg.windowDays);
  const daysRemaining = diffDaysUtc(asOfDate, filingDeadlineDate);

  const rawClaimedCents = toBigIntInt(
    input.claimedAmountCents ?? invoice?.overchargeCents ?? 0,
    'claimedAmountCents'
  );
  if (rawClaimedCents <= 0n) {
    const err = new Error('claimedAmountCents must be greater than zero');
    err.status = 400;
    err.code = 'INVALID_CLAIM_AMOUNT';
    throw err;
  }

  // Carmack released-value carrier liability cap check
  let carrierLiabilityCapCents = null;
  let recoverableCapCents = rawClaimedCents;
  if (claimType === 'CARMACK_LOSS_DAMAGE' && shipment && shipment.releasedValuePerLbCents > 0) {
    carrierLiabilityCapCents = BigInt(shipment.actualWeightLbs) * BigInt(shipment.releasedValuePerLbCents);
    if (carrierLiabilityCapCents < recoverableCapCents) {
      recoverableCapCents = carrierLiabilityCapCents;
    }
  }

  let slaStatus = 'ON_TRACK';
  if (daysRemaining < 0) slaStatus = 'EXPIRED_TIME_BARRED';
  else if (daysRemaining <= 7) slaStatus = 'CRITICAL_SLA';
  else if (daysRemaining <= 30) slaStatus = 'WARNING_SLA';

  const claim = {
    id: input.id || randomId('clm'),
    claimNumber: String(input.claimNumber || `CLM-${scac}-${Math.floor(1000 + Math.random() * 9000)}`).toUpperCase(),
    claimType,
    citation: cfg.framework.citation,
    carrierId,
    scac,
    carrierName,
    regionCode,
    shipmentId: shipment?.id || invoice?.shipmentId || null,
    invoiceId: invoice?.id || null,
    proNumber: invoice?.proNumber || shipment?.proNumber || null,
    bolNumber: invoice?.bolNumber || shipment?.bolNumber || null,
    trackingNumber: invoice?.trackingNumber || shipment?.trackingNumber || null,
    triggerDate,
    filingDeadlineDate,
    carrierAckDeadlineDate: addDaysIso(asOfDate, cfg.ackDays),
    carrierDispositionDeadlineDate: addDaysIso(asOfDate, cfg.dispositionDays),
    daysRemaining,
    slaStatus,
    claimedAmountCents: Number(rawClaimedCents),
    carrierLiabilityCapCents: carrierLiabilityCapCents !== null ? Number(carrierLiabilityCapCents) : null,
    recoverableCapCents: Number(recoverableCapCents),
    recoveredAmountCents: 0,
    reason: String(input.reason || 'Freight overcharge / statutory recovery claim').trim(),
    evidenceVaultDocIds: Array.isArray(input.evidenceVaultDocIds) ? input.evidenceVaultDocIds : [],
    status: daysRemaining < 0 ? 'TIME_BARRED' : 'DRAFT',
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    submittedBy: null,
    submittedAt: null,
    claimCertificate: null,
    resolvedBy: null,
    resolvedAt: null,
    carrierCreditMemoRef: null,
    carrierComments: [],
  };

  state.claims.push(claim);
  appendAudit(state, {
    action: 'claim.created',
    actor,
    regionCode,
    targetId: claim.id,
    details: {
      claimNumber: claim.claimNumber,
      claimType,
      claimedAmountCents: claim.claimedAmountCents,
      filingDeadlineDate,
      slaStatus,
    },
  });
  return claim;
}

function submitCarrierClaim(state, actor, claimId, { asOfDate = '2026-12-06' } = {}) {
  if (state.governance?.globalAuditFreeze) {
    const err = new Error('Global Freight Audit Freeze is active');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const claim = (state.claims || []).find((c) => c.id === claimId);
  if (!claim) {
    const err = new Error('Freight claim not found');
    err.status = 404;
    err.code = 'CLAIM_NOT_FOUND';
    throw err;
  }

  const daysLeft = diffDaysUtc(asOfDate, claim.filingDeadlineDate);
  if (daysLeft < 0 || claim.status === 'TIME_BARRED') {
    const err = new Error(`Statutory filing window expired on ${claim.filingDeadlineDate} (${claim.citation})`);
    err.status = 409;
    err.code = 'CLAIM_WINDOW_EXPIRED';
    throw err;
  }

  const evidenceDigest = sha256Hex(
    `${claim.id}|${claim.claimNumber}|${claim.claimedAmountCents}|${claim.evidenceVaultDocIds.join(',')}`
  );
  const cert = signCertificate(state, 'FFCL1', {
    claimId: claim.id,
    claimNumber: claim.claimNumber,
    claimType: claim.claimType,
    citation: claim.citation,
    scac: claim.scac,
    regionCode: claim.regionCode,
    claimedAmountCents: claim.claimedAmountCents,
    recoverableCapCents: claim.recoverableCapCents,
    filingDeadlineDate: claim.filingDeadlineDate,
    evidenceDigest,
    submittedBy: actorLabel(actor),
  });

  claim.status = 'SUBMITTED';
  claim.submittedBy = actorLabel(actor);
  claim.submittedById = actorIdentity(actor);
  claim.submittedAt = cert.issuedAt;
  claim.claimCertificate = cert.token;

  appendAudit(state, {
    action: 'claim.submitted',
    actor,
    regionCode: claim.regionCode,
    targetId: claim.id,
    details: { claimNumber: claim.claimNumber, certKid: cert.kid, evidenceDigest },
  });
  return { claim, certificate: cert };
}

function resolveCarrierClaim(state, actor, claimId, input) {
  if (state.governance?.globalAuditFreeze) {
    const err = new Error('Global Freight Audit Freeze is active');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const claim = (state.claims || []).find((c) => c.id === claimId);
  if (!claim) {
    const err = new Error('Freight claim not found');
    err.status = 404;
    err.code = 'CLAIM_NOT_FOUND';
    throw err;
  }
  const outcome = String(input.outcome || 'SETTLED').trim().toUpperCase();
  if (!['SETTLED', 'DENIED', 'WRITTEN_OFF'].includes(outcome)) {
    const err = new Error('outcome must be SETTLED, DENIED, or WRITTEN_OFF');
    err.status = 400;
    err.code = 'INVALID_CLAIM_OUTCOME';
    throw err;
  }
  const recoveredCents = toBigIntInt(input.recoveredAmountCents ?? 0, 'recoveredAmountCents');
  if (outcome === 'SETTLED' && recoveredCents <= 0n) {
    const err = new Error('recoveredAmountCents must be positive for SETTLED outcome');
    err.status = 400;
    err.code = 'INVALID_RECOVERY_AMOUNT';
    throw err;
  }
  if (recoveredCents > BigInt(claim.claimedAmountCents)) {
    const err = new Error('recoveredAmountCents cannot exceed claimedAmountCents');
    err.status = 400;
    err.code = 'RECOVERY_EXCEEDS_CLAIM';
    throw err;
  }

  // Strict SoD for high-value settlements / write-offs (>= $500 = 50,000 cents)
  if (
    claim.claimedAmountCents >= 50000 &&
    (claim.createdById === actorIdentity(actor) || claim.submittedById === actorIdentity(actor))
  ) {
    const err = new Error('Strict Segregation of Duties: claim creator/submitter cannot self-settle or write off >= $500 claim');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  claim.status = outcome;
  claim.recoveredAmountCents = Number(recoveredCents);
  claim.carrierCreditMemoRef = input.carrierCreditMemoRef ? String(input.carrierCreditMemoRef).trim() : null;
  claim.resolutionNotes = String(input.notes || '').trim();
  claim.resolvedBy = actorLabel(actor);
  claim.resolvedAt = new Date().toISOString();

  let journalEntry = null;
  if (outcome === 'SETTLED' && recoveredCents > 0n) {
    if (!Array.isArray(state.journalEntries)) state.journalEntries = [];
    const jeLines = [
      {
        account: '1010-Cash-or-Carrier-AP-Credit',
        costCenter: 'CC-TREASURY',
        debitCents: Number(recoveredCents),
        creditCents: 0,
        memo: `Carrier recovery credit memo ${claim.carrierCreditMemoRef || claim.claimNumber} (${claim.scac})`,
      },
      {
        account: '1250-Carrier-Dispute-Receivable',
        costCenter: 'CC-TREASURY',
        debitCents: 0,
        creditCents: Number(recoveredCents),
        memo: `Clear carrier claim receivable ${claim.claimNumber}`,
      },
    ];
    journalEntry = {
      id: randomId('je'),
      refType: 'CARRIER_CLAIM_RECOVERY',
      refId: claim.id,
      carrierId: claim.carrierId,
      regionCode: claim.regionCode,
      periodKey: new Date().toISOString().slice(0, 7),
      totalDebitsCents: Number(recoveredCents),
      totalCreditsCents: Number(recoveredCents),
      balanced: true,
      lines: jeLines,
      createdBy: actorLabel(actor),
      createdAt: new Date().toISOString(),
    };
    state.journalEntries.push(journalEntry);
  }

  appendAudit(state, {
    action: 'claim.resolved',
    actor,
    regionCode: claim.regionCode,
    targetId: claim.id,
    details: {
      claimNumber: claim.claimNumber,
      outcome,
      recoveredAmountCents: claim.recoveredAmountCents,
      carrierCreditMemoRef: claim.carrierCreditMemoRef,
    },
  });

  return { claim, journalEntry };
}

function getActiveWaiver(state, invoiceId, waiverType) {
  return (state.exceptions || []).find(
    (w) =>
      w.invoiceId === invoiceId &&
      w.waiverType === waiverType &&
      w.status === 'APPROVED' &&
      !w.revoked
  );
}

function evaluateApReleaseGate(state, { invoiceId, invoiceNumber } = {}) {
  const invoice = (state.invoices || []).find(
    (i) => (invoiceId && i.id === invoiceId) || (invoiceNumber && i.invoiceNumber === String(invoiceNumber).toUpperCase())
  );
  if (!invoice) {
    return {
      found: false,
      decision: 'BLOCKED',
      blockers: [{ code: 'INVOICE_NOT_FOUND', message: 'Freight invoice not found in FreightForge ledger.' }],
    };
  }

  const blockers = [];
  if (state.governance?.globalAuditFreeze) {
    blockers.push({ code: 'AUDIT_FREEZE_ACTIVE', message: 'Global Freight Audit Freeze is active.' });
  }
  if (invoice.status === 'BLOCKED_OSRA_INVALID') {
    blockers.push({
      code: 'OSRA_INVOICE_UNCOLLECTIBLE',
      message: 'Ocean D&D invoice violates FMC 46 CFR §541.7 (30-day rule or missing statutory fields) — payment forbidden.',
    });
  }
  if (!invoice.podSigned && !getActiveWaiver(state, invoice.id, 'MISSING_POD_PAYMENT_RELEASE')) {
    blockers.push({
      code: 'MISSING_SIGNED_POD',
      message: 'Signed POD missing and no approved MISSING_POD_PAYMENT_RELEASE waiver exists.',
    });
  }
  if (invoice.requiresDualControl && !invoice.certified && !getActiveWaiver(state, invoice.id, 'HIGH_VALUE_FAST_TRACK')) {
    blockers.push({
      code: 'DUAL_CONTROL_CERTIFICATION_REQUIRED',
      message: 'Invoice requires independent FFAU1 dual-control audit certification prior to AP release.',
    });
  }

  return {
    found: true,
    invoiceId: invoice.id,
    invoiceNumber: invoice.invoiceNumber,
    scac: invoice.scac,
    mode: invoice.mode,
    regionCode: invoice.regionCode,
    status: invoice.status,
    billedTotalCents: invoice.billedTotalCents,
    auditedPayableCents: invoice.auditedPayableCents,
    overchargeCents: invoice.overchargeCents,
    shortPayApplied: invoice.shortPayApplied,
    certified: invoice.certified,
    decision: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    blockerCount: blockers.length,
    blockers,
  };
}

function prepareSettlementBatch(state, actor, input) {
  if (state.governance?.globalAuditFreeze) {
    const err = new Error('Global Freight Audit Freeze is active');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  if (!Array.isArray(state.settlements)) state.settlements = [];

  const invoiceIds = Array.isArray(input.invoiceIds) ? input.invoiceIds : [];
  if (invoiceIds.length === 0) {
    const err = new Error('At least one invoiceId is required to prepare an AP settlement batch');
    err.status = 400;
    err.code = 'EMPTY_SETTLEMENT_BATCH';
    throw err;
  }

  const included = [];
  let totalBilledCents = 0n;
  let totalPayableCents = 0n;
  let totalShortPaySavedCents = 0n;
  const blockedDetails = [];

  for (const id of invoiceIds) {
    const gate = evaluateApReleaseGate(state, { invoiceId: id });
    if (gate.decision !== 'PASS') {
      blockedDetails.push({ invoiceId: id, blockers: gate.blockers });
    } else {
      included.push(gate);
      totalBilledCents += BigInt(gate.billedTotalCents);
      totalPayableCents += BigInt(gate.auditedPayableCents);
      totalShortPaySavedCents += BigInt(gate.overchargeCents);
    }
  }

  if (blockedDetails.length > 0) {
    const err = new Error('One or more freight invoices failed AP Release Gate checks');
    err.status = 409;
    err.code = 'SETTLEMENT_GATE_BLOCKED';
    err.details = { blockedDetails };
    throw err;
  }

  const batch = {
    id: input.id || randomId('stl'),
    batchCode: String(input.batchCode || `AP-FRT-${new Date().toISOString().slice(0, 10)}`).toUpperCase(),
    regionCode: String(input.regionCode || included[0].regionCode || 'US_WEST').toUpperCase(),
    invoiceIds: included.map((i) => i.invoiceId),
    invoiceCount: included.length,
    totalBilledCents: Number(totalBilledCents),
    totalPayableCents: Number(totalPayableCents),
    totalShortPaySavedCents: Number(totalShortPaySavedCents),
    status: 'PREPARED',
    preparedBy: actorLabel(actor),
    preparedById: actorIdentity(actor),
    preparedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    settlementCertificate: null,
  };

  state.settlements.push(batch);
  appendAudit(state, {
    action: 'settlement.prepared',
    actor,
    regionCode: batch.regionCode,
    targetId: batch.id,
    details: {
      batchCode: batch.batchCode,
      invoiceCount: batch.invoiceCount,
      totalPayableCents: batch.totalPayableCents,
      totalShortPaySavedCents: batch.totalShortPaySavedCents,
    },
  });
  return batch;
}

function certifySettlementBatch(state, actor, settlementId) {
  if (state.governance?.globalAuditFreeze) {
    const err = new Error('Global Freight Audit Freeze is active');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const batch = (state.settlements || []).find((s) => s.id === settlementId);
  if (!batch) {
    const err = new Error('Settlement batch not found');
    err.status = 404;
    err.code = 'SETTLEMENT_NOT_FOUND';
    throw err;
  }
  if (batch.preparedById === actorIdentity(actor)) {
    const err = new Error('Strict Segregation of Duties: settlement batch preparer cannot self-certify AP disbursement');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  // Re-verify all included invoices at certification time
  for (const id of batch.invoiceIds) {
    const gate = evaluateApReleaseGate(state, { invoiceId: id });
    if (gate.decision !== 'PASS') {
      const err = new Error(`Invoice ${id} no longer passes AP Release Gate`);
      err.status = 409;
      err.code = 'SETTLEMENT_GATE_BLOCKED';
      err.details = gate.blockers;
      throw err;
    }
  }

  const cert = signCertificate(state, 'FFST1', {
    settlementId: batch.id,
    batchCode: batch.batchCode,
    regionCode: batch.regionCode,
    invoiceIds: batch.invoiceIds,
    invoiceCount: batch.invoiceCount,
    totalBilledCents: batch.totalBilledCents,
    totalPayableCents: batch.totalPayableCents,
    totalShortPaySavedCents: batch.totalShortPaySavedCents,
    certifiedBy: actorLabel(actor),
  });

  batch.status = 'CERTIFIED_RELEASED';
  batch.certifiedBy = actorLabel(actor);
  batch.certifiedAt = cert.issuedAt;
  batch.settlementCertificate = cert.token;

  for (const id of batch.invoiceIds) {
    const inv = (state.invoices || []).find((i) => i.id === id);
    if (inv) inv.settlementBatchId = batch.id;
  }

  appendAudit(state, {
    action: 'settlement.certified',
    actor,
    regionCode: batch.regionCode,
    targetId: batch.id,
    details: { batchCode: batch.batchCode, certKid: cert.kid, totalPayableCents: batch.totalPayableCents },
  });
  return { settlement: batch, certificate: cert };
}

function createExceptionWaiver(state, actor, input) {
  if (!Array.isArray(state.exceptions)) state.exceptions = [];
  const invoice = (state.invoices || []).find((i) => i.id === input.invoiceId);
  if (!invoice) {
    const err = new Error('Referenced invoice not found');
    err.status = 404;
    err.code = 'INVOICE_NOT_FOUND';
    throw err;
  }
  const waiverType = String(input.waiverType || 'MISSING_POD_PAYMENT_RELEASE').trim().toUpperCase();
  const allowedTypes = new Set([
    'MISSING_POD_PAYMENT_RELEASE',
    'OVERCHARGE_TOLERANCE_OVERRIDE',
    'HIGH_VALUE_FAST_TRACK',
    'LATE_GSR_WRITE_OFF',
  ]);
  if (!allowedTypes.has(waiverType)) {
    const err = new Error(`Unsupported exception waiverType: ${waiverType}`);
    err.status = 400;
    err.code = 'INVALID_WAIVER_TYPE';
    throw err;
  }
  const waiver = {
    id: input.id || randomId('wvr'),
    invoiceId: invoice.id,
    invoiceNumber: invoice.invoiceNumber,
    regionCode: invoice.regionCode,
    waiverType,
    justification: String(input.justification || 'Executive freight operations override').trim(),
    status: 'PENDING_APPROVAL',
    revoked: false,
    requestedBy: actorLabel(actor),
    requestedById: actorIdentity(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    waiverCertificate: null,
  };
  state.exceptions.push(waiver);
  appendAudit(state, {
    action: 'exception.requested',
    actor,
    regionCode: waiver.regionCode,
    targetId: waiver.id,
    details: { invoiceId: invoice.id, waiverType },
  });
  return waiver;
}

function approveExceptionWaiver(state, actor, waiverId) {
  const waiver = (state.exceptions || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Exception waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.requestedById === actorIdentity(actor)) {
    const err = new Error('Strict Segregation of Duties: waiver requester cannot self-approve exception');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const cert = signCertificate(state, 'FFWA1', {
    waiverId: waiver.id,
    invoiceId: waiver.invoiceId,
    invoiceNumber: waiver.invoiceNumber,
    regionCode: waiver.regionCode,
    waiverType: waiver.waiverType,
    approvedBy: actorLabel(actor),
  });
  waiver.status = 'APPROVED';
  waiver.approvedBy = actorLabel(actor);
  waiver.approvedAt = cert.issuedAt;
  waiver.waiverCertificate = cert.token;

  appendAudit(state, {
    action: 'exception.approved',
    actor,
    regionCode: waiver.regionCode,
    targetId: waiver.id,
    details: { invoiceId: waiver.invoiceId, waiverType: waiver.waiverType, certKid: cert.kid },
  });
  return { waiver, certificate: cert };
}

function revokeExceptionWaiver(state, actor, waiverId, reason) {
  const waiver = (state.exceptions || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Exception waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  waiver.revoked = true;
  waiver.status = 'REVOKED';
  waiver.revokedBy = actorLabel(actor);
  waiver.revokedAt = new Date().toISOString();
  waiver.revokeReason = String(reason || 'Policy compliance review').trim();
  appendAudit(state, {
    action: 'exception.revoked',
    actor,
    regionCode: waiver.regionCode,
    targetId: waiver.id,
    details: { reason: waiver.revokeReason },
  });
  return waiver;
}

function setGlobalAuditFreeze(state, actor, active, reason) {
  if (!state.governance) state.governance = {};
  state.governance.globalAuditFreeze = Boolean(active);
  state.governance.freezeReason = active ? String(reason || 'Year-end Freight Accrual & Audit Lock').trim() : null;
  state.governance.freezeUpdatedBy = actorLabel(actor);
  state.governance.freezeUpdatedAt = new Date().toISOString();
  appendAudit(state, {
    action: active ? 'governance.audit_freeze_enabled' : 'governance.audit_freeze_released',
    actor,
    details: { active: state.governance.globalAuditFreeze, reason: state.governance.freezeReason },
  });
  return state.governance;
}

function runRecoveryRadar(state, actor, { asOfDate = '2026-12-06' } = {}) {
  const invoices = state.invoices || [];
  const claims = state.claims || [];

  let totalBilledCents = 0n;
  let totalAuditedPayableCents = 0n;
  let totalOverchargeDetectedCents = 0n;
  let cleanInvoiceCount = 0;
  let osraBlockedCount = 0;

  for (const inv of invoices) {
    totalBilledCents += BigInt(inv.billedTotalCents || 0);
    totalAuditedPayableCents += BigInt(inv.auditedPayableCents || 0);
    totalOverchargeDetectedCents += BigInt(inv.overchargeCents || 0);
    if (inv.overchargeCents === 0 && inv.status !== 'BLOCKED_OSRA_INVALID') cleanInvoiceCount += 1;
    if (inv.status === 'BLOCKED_OSRA_INVALID') osraBlockedCount += 1;
  }

  let totalClaimedCents = 0n;
  let totalRecoveredCents = 0n;
  const urgentClaims = [];
  for (const c of claims) {
    totalClaimedCents += BigInt(c.claimedAmountCents || 0);
    totalRecoveredCents += BigInt(c.recoveredAmountCents || 0);
    const daysLeft = diffDaysUtc(asOfDate, c.filingDeadlineDate);
    if (['DRAFT', 'SUBMITTED'].includes(c.status) && daysLeft <= 30) {
      urgentClaims.push({
        claimId: c.id,
        claimNumber: c.claimNumber,
        claimType: c.claimType,
        scac: c.scac,
        filingDeadlineDate: c.filingDeadlineDate,
        daysRemaining: daysLeft,
        claimedAmountCents: c.claimedAmountCents,
      });
    }
  }

  const carrierBillingAccuracyBps =
    invoices.length > 0 ? Math.round((cleanInvoiceCount * 10000) / invoices.length) : 10000;

  const posture = {
    asOfDate,
    status: osraBlockedCount > 0 || urgentClaims.some((u) => u.daysRemaining <= 7) ? 'ACTION_REQUIRED' : 'HEALTHY',
    auditedInvoices: invoices.length,
    cleanInvoiceCount,
    osraBlockedCount,
    carrierBillingAccuracyBps,
    totalBilledCents: Number(totalBilledCents),
    totalAuditedPayableCents: Number(totalAuditedPayableCents),
    totalOverchargeDetectedCents: Number(totalOverchargeDetectedCents),
    totalClaimedCents: Number(totalClaimedCents),
    totalRecoveredCents: Number(totalRecoveredCents),
    certifiedSettlements: (state.settlements || []).filter((s) => s.status === 'CERTIFIED_RELEASED').length,
    urgentClaimCount: urgentClaims.length,
    urgentClaims,
  };

  const { urgentClaims: _omittedUrgent, ...postureSummary } = posture;
  const cert = signCertificate(state, 'FFPS1', {
    ...postureSummary,
    evaluatedBy: actorLabel(actor),
  });

  if (!state.radar) state.radar = {};
  state.radar.lastRun = {
    ...posture,
    certificate: cert.token,
    evaluatedAt: cert.issuedAt,
  };

  appendAudit(state, {
    action: 'radar.posture_evaluated',
    actor,
    details: {
      status: posture.status,
      totalOverchargeDetectedCents: posture.totalOverchargeDetectedCents,
      totalRecoveredCents: posture.totalRecoveredCents,
      certKid: cert.kid,
    },
  });

  return { posture, certificate: cert };
}

module.exports = {
  CLAIM_TYPE_MAP,
  createCarrierClaim,
  submitCarrierClaim,
  resolveCarrierClaim,
  evaluateApReleaseGate,
  prepareSettlementBatch,
  certifySettlementBatch,
  createExceptionWaiver,
  approveExceptionWaiver,
  revokeExceptionWaiver,
  setGlobalAuditFreeze,
  runRecoveryRadar,
};
