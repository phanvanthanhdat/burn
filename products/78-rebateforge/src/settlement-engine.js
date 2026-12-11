'use strict';

const crypto = require('node:crypto');
const { appendAudit, signCertificate, actorLabel, actorIdentity } = require('./security');
const { computePartnerPeriodAccrual } = require('./accrual-engine');
const { getMdfBudgetUtilization } = require('./mdf-billback-engine');

function ensureGovernanceState(state) {
  if (!state.governance) {
    state.governance = {
      auditFreeze: { active: false, reason: null, updatedBy: null, updatedAt: null },
      waivers: [],
      radarSweeps: [],
    };
  }
  if (!Array.isArray(state.settlements)) state.settlements = [];
  if (!Array.isArray(state.disputes)) state.disputes = [];
  return state.governance;
}

function generateSettlement(state, input, actor = 'system') {
  ensureGovernanceState(state);
  const partnerId = String(input.partnerId || '').trim();
  const period = String(input.period || '2026-Q4').trim();
  const accrual = computePartnerPeriodAccrual(state, partnerId, period);

  const openDisputes = state.disputes.filter(
    (d) => d.partnerId === partnerId && d.period === period && d.status === 'OPEN'
  );
  const priorAdvanceCents = Math.max(0, Math.round(Number(input.priorAdvanceCents || 0)));
  const netPayableCents = Math.max(0, accrual.totalGrossRebateCents + accrual.approvedMdfCents + accrual.approvedSpaCents - priorAdvanceCents);

  const settlement = {
    id: input.id || `stl_${crypto.randomBytes(5).toString('hex')}`,
    partnerId,
    partnerName: accrual.partnerName,
    period,
    currency: accrual.currency,
    volumeRebateCents: accrual.totalGrossRebateCents,
    asc606AccruedCents: accrual.totalAsc606AccrualCents,
    mdfReimbursementCents: accrual.approvedMdfCents,
    spaBillbackCents: accrual.approvedSpaCents,
    priorAdvanceCents,
    netPayableCents,
    settlementMethod: String(input.settlementMethod || 'CREDIT_MEMO').trim().toUpperCase(), // CREDIT_MEMO | ACH_WIRE
    openDisputeCount: openDisputes.length,
    status: 'DRAFT',
    preparedBy: actorLabel(actor),
    preparedByIdentity: actorIdentity(actor),
    preparedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
    clearanceJournalId: null,
  };

  state.settlements.push(settlement);
  appendAudit(state, {
    action: 'settlement.generated',
    actor,
    partnerId,
    targetId: settlement.id,
    details: {
      period,
      volumeRebateCents: settlement.volumeRebateCents,
      mdfReimbursementCents: settlement.mdfReimbursementCents,
      spaBillbackCents: settlement.spaBillbackCents,
      netPayableCents: settlement.netPayableCents,
    },
  });
  return settlement;
}

function fileDispute(state, input, actor = 'system') {
  ensureGovernanceState(state);
  const partner = (state.partners || []).find((p) => p.id === input.partnerId);
  if (!partner) {
    const err = new Error(`Partner not found: ${input.partnerId}`);
    err.status = 404;
    err.code = 'PARTNER_NOT_FOUND';
    throw err;
  }
  const period = String(input.period || '2026-Q4').trim();
  const reason = String(input.reason || '').trim();
  if (!reason) {
    const err = new Error('Dispute reason is required');
    err.status = 400;
    err.code = 'MISSING_DISPUTE_REASON';
    throw err;
  }

  const dispute = {
    id: input.id || `dsp_${crypto.randomBytes(5).toString('hex')}`,
    partnerId: partner.id,
    period,
    settlementId: input.settlementId || null,
    category: String(input.category || 'MISSING_INVOICE').trim().toUpperCase(),
    disputedAmountCents: Math.max(0, Math.round(Number(input.disputedAmountCents || 0))),
    reason,
    status: 'OPEN',
    filedBy: actorLabel(actor),
    filedAt: new Date().toISOString(),
    resolvedBy: null,
    resolvedAt: null,
    resolutionNotes: null,
  };
  state.disputes.push(dispute);

  appendAudit(state, {
    action: 'dispute.filed',
    actor,
    partnerId: partner.id,
    targetId: dispute.id,
    details: { period, category: dispute.category, disputedAmountCents: dispute.disputedAmountCents },
  });
  return dispute;
}

function resolveDispute(state, disputeId, resolution, actor = 'system') {
  ensureGovernanceState(state);
  const dispute = state.disputes.find((d) => d.id === disputeId);
  if (!dispute) {
    const err = new Error(`Dispute not found: ${disputeId}`);
    err.status = 404;
    err.code = 'DISPUTE_NOT_FOUND';
    throw err;
  }
  if (dispute.status !== 'OPEN') {
    const err = new Error(`Dispute ${disputeId} is already ${dispute.status}`);
    err.status = 409;
    err.code = 'DISPUTE_ALREADY_RESOLVED';
    throw err;
  }
  dispute.status = 'RESOLVED';
  dispute.resolvedBy = actorLabel(actor);
  dispute.resolvedAt = new Date().toISOString();
  dispute.resolutionNotes = String(resolution.notes || 'Reconciled and closed').trim();

  appendAudit(state, {
    action: 'dispute.resolved',
    actor,
    partnerId: dispute.partnerId,
    targetId: dispute.id,
    details: { resolutionNotes: dispute.resolutionNotes },
  });
  return dispute;
}

function evaluatePayoutGate(state, partnerId, period) {
  ensureGovernanceState(state);
  const partner = (state.partners || []).find((p) => p.id === partnerId);
  if (!partner) {
    const err = new Error(`Partner not found: ${partnerId}`);
    err.status = 404;
    err.code = 'PARTNER_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  if (state.governance.auditFreeze && state.governance.auditFreeze.active) {
    blockers.push({
      code: 'AUDIT_FREEZE_ACTIVE',
      severity: 'CRITICAL',
      message: `Global finance audit freeze active: ${state.governance.auditFreeze.reason || 'Audit in progress'}`,
    });
  }

  const partnerAgreements = (state.agreements || []).filter((a) => a.partnerId === partnerId && a.period === period);
  const signedAgreements = partnerAgreements.filter((a) => a.status === 'ACTIVE' && a.certificate);
  const draftAgreements = partnerAgreements.filter((a) => a.status !== 'ACTIVE');
  if (signedAgreements.length === 0) {
    blockers.push({
      code: 'NO_SIGNED_AGREEMENT',
      severity: 'HIGH',
      message: `No signed RFAG1 rebate agreement found for ${partnerId} in ${period}`,
    });
  }
  if (draftAgreements.length > 0) {
    blockers.push({
      code: 'UNSIGNED_DRAFT_AGREEMENT',
      severity: 'MEDIUM',
      message: `${draftAgreements.length} unsigned draft agreement(s) pending Dual-Control approval`,
    });
  }

  const openDisputes = state.disputes.filter(
    (d) => d.partnerId === partnerId && d.period === period && d.status === 'OPEN'
  );
  if (openDisputes.length > 0) {
    blockers.push({
      code: 'OPEN_DISPUTE_BLOCK',
      severity: 'HIGH',
      message: `${openDisputes.length} unresolved partner dispute(s) blocking payout`,
    });
  }

  const pendingMdf = (state.mdfClaims || []).filter(
    (c) => c.partnerId === partnerId && c.period === period && c.status === 'PENDING_APPROVAL'
  );
  if (pendingMdf.length > 0) {
    blockers.push({
      code: 'PENDING_MDF_CLAIMS',
      severity: 'MEDIUM',
      message: `${pendingMdf.length} MDF claim(s) awaiting Dual-Control review`,
    });
  }

  const periodLock = (state.accrualLocks || []).find(
    (l) => l.partnerId === partnerId && l.period === period && l.status === 'LOCKED'
  );
  if (!periodLock) {
    blockers.push({
      code: 'PERIOD_ACCRUAL_UNLOCKED',
      severity: 'HIGH',
      message: `ASC 606 accrual period ${period} has not been certified/locked (RFAC1 required)`,
    });
  }

  // Check if an active waiver covers all non-freeze blockers
  const activeWaivers = (state.governance.waivers || []).filter(
    (w) =>
      w.status === 'ACTIVE' &&
      (w.partnerId === partnerId || w.partnerId === '*') &&
      w.period === period &&
      Date.parse(w.expiresAt) > Date.now()
  );

  const nonFreezeBlockers = blockers.filter((b) => b.code !== 'AUDIT_FREEZE_ACTIVE');
  const freezeBlocker = blockers.find((b) => b.code === 'AUDIT_FREEZE_ACTIVE');

  let allowed = blockers.length === 0;
  let waivedBy = null;
  if (!allowed && !freezeBlocker && nonFreezeBlockers.length > 0 && activeWaivers.length > 0) {
    const covered = nonFreezeBlockers.every((b) =>
      activeWaivers.some((w) => w.waivedCodes.includes('*') || w.waivedCodes.includes(b.code))
    );
    if (covered) {
      allowed = true;
      waivedBy = activeWaivers[0].id;
    }
  }

  const certifiedSettlement = state.settlements.find(
    (s) => s.partnerId === partnerId && s.period === period && s.status === 'CERTIFIED'
  );

  return {
    partnerId,
    partnerName: partner.name,
    period,
    allowed,
    decision: allowed ? 'CLEARED' : 'BLOCKED',
    httpStatus: allowed ? 200 : freezeBlocker ? 423 : 451,
    waivedBy,
    certifiedSettlementId: certifiedSettlement ? certifiedSettlement.id : null,
    periodLocked: Boolean(periodLock),
    signedAgreementCount: signedAgreements.length,
    openDisputeCount: openDisputes.length,
    blockers,
  };
}

function certifySettlement(state, settlementId, actor = 'system', notes = '') {
  ensureGovernanceState(state);
  if (state.governance.auditFreeze && state.governance.auditFreeze.active) {
    const err = new Error('Global finance audit freeze is active; settlement certification blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }

  const settlement = state.settlements.find((s) => s.id === settlementId);
  if (!settlement) {
    const err = new Error(`Settlement not found: ${settlementId}`);
    err.status = 404;
    err.code = 'SETTLEMENT_NOT_FOUND';
    throw err;
  }
  if (settlement.status === 'CERTIFIED') {
    const err = new Error(`Settlement ${settlementId} is already certified`);
    err.status = 409;
    err.code = 'SETTLEMENT_ALREADY_CERTIFIED';
    throw err;
  }

  const certifierId = actorIdentity(actor);
  if (settlement.preparedByIdentity && settlement.preparedByIdentity === certifierId) {
    const err = new Error('Segregation of Duties violation: settlement preparer cannot self-certify payout');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const gate = evaluatePayoutGate(state, settlement.partnerId, settlement.period);
  if (!gate.allowed) {
    const err = new Error(
      `Settlement certification blocked by payout gate: ${gate.blockers.map((b) => b.code).join(', ')}`
    );
    err.status = 409;
    err.code = gate.blockers[0] ? gate.blockers[0].code : 'PAYOUT_GATE_BLOCKED';
    err.details = gate;
    throw err;
  }

  // Record balanced Settlement Clearance JE
  if (!Array.isArray(state.journalEntries)) state.journalEntries = [];
  const clearanceJe = {
    id: `je_${crypto.randomBytes(5).toString('hex')}`,
    partnerId: settlement.partnerId,
    period: settlement.period,
    currency: settlement.currency,
    entryType: 'SETTLEMENT_CLEARANCE',
    netAccrualDeltaCents: -settlement.netPayableCents,
    totalDebitsCents: settlement.netPayableCents,
    totalCreditsCents: settlement.netPayableCents,
    balanced: true,
    memo: `Rebate settlement clearance (${settlement.settlementMethod}) for ${settlement.id}`,
    lines: [
      {
        accountCode: '2150',
        accountName: 'Accrued Channel Rebate & Billback Liability',
        debitCents: settlement.netPayableCents,
        creditCents: 0,
      },
      {
        accountCode: settlement.settlementMethod === 'CREDIT_MEMO' ? '1210' : '2010',
        accountName:
          settlement.settlementMethod === 'CREDIT_MEMO'
            ? 'Accounts Receivable — Partner Credit Memo Issued'
            : 'Accounts Payable — Partner Rebate Wire/ACH Payable',
        debitCents: 0,
        creditCents: settlement.netPayableCents,
      },
    ],
    postedBy: actorLabel(actor),
    postedByIdentity: certifierId,
    postedAt: new Date().toISOString(),
  };
  state.journalEntries.push(clearanceJe);

  const cert = signCertificate(state, 'RFST1', {
    settlementId: settlement.id,
    partnerId: settlement.partnerId,
    period: settlement.period,
    currency: settlement.currency,
    volumeRebateCents: settlement.volumeRebateCents,
    mdfReimbursementCents: settlement.mdfReimbursementCents,
    spaBillbackCents: settlement.spaBillbackCents,
    netPayableCents: settlement.netPayableCents,
    settlementMethod: settlement.settlementMethod,
    clearanceJournalId: clearanceJe.id,
    preparedBy: settlement.preparedBy,
    certifiedBy: actorLabel(actor),
  });

  settlement.status = 'CERTIFIED';
  settlement.certifiedBy = actorLabel(actor);
  settlement.certifiedByIdentity = certifierId;
  settlement.certifiedAt = new Date().toISOString();
  settlement.certNotes = String(notes || '').trim();
  settlement.clearanceJournalId = clearanceJe.id;
  settlement.certificate = cert;

  appendAudit(state, {
    action: 'settlement.certified',
    actor,
    partnerId: settlement.partnerId,
    targetId: settlement.id,
    details: {
      period: settlement.period,
      netPayableCents: settlement.netPayableCents,
      clearanceJournalId: clearanceJe.id,
      certKid: cert.kid,
    },
  });
  return { settlement, certificate: cert, clearanceJournal: clearanceJe };
}

function createWaiver(state, input, actor = 'system') {
  const gov = ensureGovernanceState(state);
  const partnerId = String(input.partnerId || '*').trim();
  const period = String(input.period || '2026-Q4').trim();
  const reason = String(input.reason || '').trim();
  if (!reason) {
    const err = new Error('Waiver business justification reason is required');
    err.status = 400;
    err.code = 'MISSING_WAIVER_REASON';
    throw err;
  }
  const waivedCodes =
    Array.isArray(input.waivedCodes) && input.waivedCodes.length > 0
      ? input.waivedCodes.map((c) => String(c).trim().toUpperCase())
      : ['PERIOD_ACCRUAL_UNLOCKED'];

  const ttlDays = Math.max(1, Math.min(90, Number(input.ttlDays || 14)));
  const waiver = {
    id: input.id || `wvr_${crypto.randomBytes(5).toString('hex')}`,
    partnerId,
    period,
    waivedCodes,
    reason,
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedByIdentity: actorIdentity(actor),
    requestedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + ttlDays * 86400 * 1000).toISOString(),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
  };
  gov.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    partnerId: partnerId === '*' ? null : partnerId,
    targetId: waiver.id,
    details: { period, waivedCodes, reason },
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor = 'system') {
  const gov = ensureGovernanceState(state);
  const waiver = gov.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Waiver ${waiverId} is already ${waiver.status}`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  const approverId = actorIdentity(actor);
  if (waiver.requestedByIdentity && waiver.requestedByIdentity === approverId) {
    const err = new Error('Segregation of Duties violation: waiver requester cannot self-approve');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const cert = signCertificate(state, 'RFWA1', {
    waiverId: waiver.id,
    partnerId: waiver.partnerId,
    period: waiver.period,
    waivedCodes: waiver.waivedCodes,
    reason: waiver.reason,
    expiresAt: waiver.expiresAt,
    requestedBy: waiver.requestedBy,
    approvedBy: actorLabel(actor),
  });
  waiver.status = 'ACTIVE';
  waiver.approvedBy = actorLabel(actor);
  waiver.approvedByIdentity = approverId;
  waiver.approvedAt = new Date().toISOString();
  waiver.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    partnerId: waiver.partnerId === '*' ? null : waiver.partnerId,
    targetId: waiver.id,
    details: { period: waiver.period, waivedCodes: waiver.waivedCodes, certKid: cert.kid },
  });
  return { waiver, certificate: cert };
}

function revokeWaiver(state, waiverId, actor = 'system', reason = '') {
  const gov = ensureGovernanceState(state);
  const waiver = gov.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  waiver.status = 'REVOKED';
  waiver.revokedBy = actorLabel(actor);
  waiver.revokedAt = new Date().toISOString();
  waiver.revokeReason = String(reason || 'Manual revocation').trim();
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    partnerId: waiver.partnerId === '*' ? null : waiver.partnerId,
    targetId: waiver.id,
    details: { reason: waiver.revokeReason },
  });
  return waiver;
}

function setAuditFreeze(state, active, reason, actor = 'system') {
  const gov = ensureGovernanceState(state);
  gov.auditFreeze = {
    active: Boolean(active),
    reason: active ? String(reason || 'Year-end external financial audit freeze').trim() : null,
    updatedBy: actorLabel(actor),
    updatedAt: new Date().toISOString(),
  };
  appendAudit(state, {
    action: active ? 'governance.audit_freeze_enabled' : 'governance.audit_freeze_lifted',
    actor,
    targetId: 'audit_freeze',
    details: { active: gov.auditFreeze.active, reason: gov.auditFreeze.reason },
  });
  return gov.auditFreeze;
}

function computePortfolioSummary(state, period = '2026-Q4', allowedPartnerIds = null) {
  ensureGovernanceState(state);
  const partners = (state.partners || []).filter(
    (p) => !Array.isArray(allowedPartnerIds) || allowedPartnerIds.includes(p.id)
  );
  let totalVolumeCents = 0;
  let totalAccruedCents = 0;
  let totalGrossRebateCents = 0;
  let totalMdfApprovedCents = 0;
  let totalSpaApprovedCents = 0;
  let totalCertifiedPayoutCents = 0;
  let cliffAlerts = [];
  let blockedPartners = 0;
  let clearedPartners = 0;

  const partnerSummaries = [];
  for (const p of partners) {
    const acc = computePartnerPeriodAccrual(state, p.id, period);
    const gate = evaluatePayoutGate(state, p.id, period);
    if (gate.allowed) clearedPartners += 1;
    else blockedPartners += 1;

    totalVolumeCents += acc.totalEligibleVolumeCents;
    totalAccruedCents += acc.totalCombinedAccrualCents;
    totalGrossRebateCents += acc.totalGrossRebateCents;
    totalMdfApprovedCents += acc.approvedMdfCents;
    totalSpaApprovedCents += acc.approvedSpaCents;

    for (const pc of acc.programCalculations) {
      if (pc.rebateType === 'RETROACTIVE_TIER' && pc.nextTier && pc.amountToNextTierCents !== null) {
        const threshold = Math.max(1, pc.nextTier.minCents);
        const pctAway = Math.round((pc.amountToNextTierCents * 10000) / threshold);
        if (pctAway <= 2500) {
          cliffAlerts.push({
            partnerId: p.id,
            partnerName: p.name,
            agreementId: pc.agreementId,
            nextTierLabel: pc.nextTier.label,
            amountToNextTierCents: pc.amountToNextTierCents,
            cliffJumpPreviewCents: pc.cliffJumpPreviewCents,
          });
        }
      }
    }

    const certified = (state.settlements || [])
      .filter((s) => s.partnerId === p.id && s.period === period && s.status === 'CERTIFIED')
      .reduce((sum, s) => sum + Number(s.netPayableCents || 0), 0);
    totalCertifiedPayoutCents += certified;

    partnerSummaries.push({
      partnerId: p.id,
      partnerName: p.name,
      region: p.region,
      tier: p.tier,
      currency: p.currency,
      eligibleVolumeCents: acc.totalEligibleVolumeCents,
      totalCombinedAccrualCents: acc.totalCombinedAccrualCents,
      trueUpDeltaCents: acc.trueUpDeltaCents,
      locked: acc.locked,
      gateDecision: gate.decision,
      blockerCount: gate.blockers.length,
    });
  }

  const mdfUtilization = (state.mdfBudgets || [])
    .filter((b) => b.period === period && (!Array.isArray(allowedPartnerIds) || allowedPartnerIds.includes(b.partnerId)))
    .map((b) => getMdfBudgetUtilization(state, b.id));

  const openDisputesCount = (state.disputes || []).filter(
    (d) => d.period === period && d.status === 'OPEN' && (!Array.isArray(allowedPartnerIds) || allowedPartnerIds.includes(d.partnerId))
  ).length;

  return {
    period,
    partnerCount: partners.length,
    clearedPartners,
    blockedPartners,
    openDisputesCount,
    auditFreezeActive: Boolean(state.governance.auditFreeze && state.governance.auditFreeze.active),
    totalVolumeCents,
    totalGrossRebateCents,
    totalMdfApprovedCents,
    totalSpaApprovedCents,
    totalAccruedCents,
    totalCertifiedPayoutCents,
    cliffAlerts,
    mdfUtilization,
    partnerSummaries,
  };
}

function runRadarSweep(state, period = '2026-Q4', actor = 'system', force = false) {
  const gov = ensureGovernanceState(state);
  const lastSweep = gov.radarSweeps.length > 0 ? gov.radarSweeps[gov.radarSweeps.length - 1] : null;
  if (!force && lastSweep) {
    const elapsedMs = Date.now() - Date.parse(lastSweep.createdAt);
    if (elapsedMs < 24 * 3600 * 1000) {
      const err = new Error('Posture radar sweep is subject to 24-hour idempotency cooldown');
      err.status = 429;
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      err.details = { lastSweepId: lastSweep.id, lastSweepAt: lastSweep.createdAt };
      throw err;
    }
  }

  const summary = computePortfolioSummary(state, period);
  const findings = [];
  for (const alert of summary.cliffAlerts) {
    findings.push({
      severity: 'HIGH',
      code: 'APPROACHING_RETROACTIVE_CLIFF',
      partnerId: alert.partnerId,
      message: `${alert.partnerName} is within $${(alert.amountToNextTierCents / 100).toFixed(2)} of ${alert.nextTierLabel} (+$${(alert.cliffJumpPreviewCents / 100).toFixed(2)} cliff jump)`,
    });
  }
  for (const ps of summary.partnerSummaries) {
    if (ps.trueUpDeltaCents !== 0) {
      findings.push({
        severity: 'MEDIUM',
        code: 'UNPOSTED_ASC606_TRUEUP',
        partnerId: ps.partnerId,
        message: `${ps.partnerName} has unposted ASC 606 accrual delta of $${(ps.trueUpDeltaCents / 100).toFixed(2)}`,
      });
    }
  }
  if (summary.openDisputesCount > 0) {
    findings.push({
      severity: 'HIGH',
      code: 'OPEN_PARTNER_DISPUTES',
      partnerId: null,
      message: `${summary.openDisputesCount} open partner dispute(s) blocking period settlements`,
    });
  }

  const cert = signCertificate(state, 'RFPS1', {
    period,
    partnerCount: summary.partnerCount,
    clearedPartners: summary.clearedPartners,
    blockedPartners: summary.blockedPartners,
    totalAccruedCents: summary.totalAccruedCents,
    findingCount: findings.length,
    sweptBy: actorLabel(actor),
  });

  const sweep = {
    id: `swp_${crypto.randomBytes(5).toString('hex')}`,
    period,
    findingCount: findings.length,
    findings,
    summary: {
      partnerCount: summary.partnerCount,
      clearedPartners: summary.clearedPartners,
      blockedPartners: summary.blockedPartners,
      totalAccruedCents: summary.totalAccruedCents,
    },
    sweptBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
    certificate: cert,
  };
  gov.radarSweeps.push(sweep);
  appendAudit(state, {
    action: 'radar.sweep_completed',
    actor,
    targetId: sweep.id,
    details: { period, findingCount: findings.length, certKid: cert.kid },
  });
  return { sweep, certificate: cert };
}

module.exports = {
  ensureGovernanceState,
  generateSettlement,
  fileDispute,
  resolveDispute,
  evaluatePayoutGate,
  certifySettlement,
  createWaiver,
  approveWaiver,
  revokeWaiver,
  setAuditFreeze,
  computePortfolioSummary,
  runRadarSweep,
};
