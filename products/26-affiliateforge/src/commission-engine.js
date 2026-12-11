'use strict';

const { randomId, normalizeEmail } = require('./security');
const { evaluateFraudRisk, createFraudAlert } = require('./fraud-engine');
const { attributeLead } = require('./attribution-engine');
const { postJournalEntry } = require('./ledger-engine');

/**
 * Resolve partner's active commission tier based on converted customer count & lifetime referred revenue.
 * Tiers are sorted from highest threshold down so partner automatically unlocks higher tiers.
 */
function resolvePartnerTier(program, partner, state) {
  const tiers = Array.isArray(program.tiers) && program.tiers.length > 0 ? program.tiers : null;
  if (!tiers) {
    return {
      tierName: partner.tierName || 'Standard',
      commissionType: program.commissionType || 'percentage',
      commissionBps: Number(program.defaultCommissionBps ?? 2500),
      flatCents: Number(program.defaultFlatCents ?? 0),
      nextTier: null,
      stats: { activeCustomers: 0, lifetimeRevenueCents: 0 }
    };
  }

  // Count distinct active converted referrals (excluding customers whose conversions were fully refunded/voided)
  const activeReferralIds = new Set();
  let lifetimeRevenueCents = 0;
  for (const conv of state.conversions || []) {
    if (conv.partnerId === partner.id && conv.programId === program.id && conv.status !== 'voided') {
      const net = Math.max(0, Number(conv.amountCents || 0) - Number(conv.refundedCents || 0));
      if (net > 0) {
        lifetimeRevenueCents += net;
        if (conv.referralId) activeReferralIds.add(conv.referralId);
      }
    }
  }
  const activeCustomers = activeReferralIds.size;

  const sortedAsc = [...tiers].sort(
    (a, b) => Number(a.minCustomers || 0) - Number(b.minCustomers || 0) || Number(a.minRevenueCents || 0) - Number(b.minRevenueCents || 0)
  );

  let matched = sortedAsc[0];
  let nextTier = null;
  for (let i = 0; i < sortedAsc.length; i += 1) {
    const t = sortedAsc[i];
    const meetsCust = activeCustomers >= Number(t.minCustomers || 0);
    const meetsRev = lifetimeRevenueCents >= Number(t.minRevenueCents || 0);
    if (meetsCust && meetsRev) {
      matched = t;
      nextTier = sortedAsc[i + 1] || null;
    } else if (!nextTier) {
      nextTier = t;
    }
  }

  // Respect manual pinned tier override if set on partner
  if (partner.pinnedTierName) {
    const pinned = sortedAsc.find((t) => t.name === partner.pinnedTierName);
    if (pinned) matched = pinned;
  }

  return {
    tierName: matched.name,
    commissionType: matched.commissionType || program.commissionType || 'percentage',
    commissionBps: Number(matched.commissionBps ?? program.defaultCommissionBps ?? 2500),
    flatCents: Number(matched.flatCents ?? program.defaultFlatCents ?? 0),
    nextTier: nextTier
      ? {
          name: nextTier.name,
          minCustomers: Number(nextTier.minCustomers || 0),
          minRevenueCents: Number(nextTier.minRevenueCents || 0),
          commissionBps: Number(nextTier.commissionBps || 0),
          flatCents: Number(nextTier.flatCents || 0)
        }
      : null,
    stats: { activeCustomers, lifetimeRevenueCents }
  };
}

function computeCommissionCents({ amountCents, commissionType, commissionBps, flatCents }) {
  const net = Number(amountCents || 0);
  if (!Number.isInteger(net) || net <= 0) return 0;
  if (commissionType === 'flat') {
    return Math.max(0, Math.round(Number(flatCents || 0)));
  }
  return Math.max(0, Math.round((net * Number(commissionBps || 0)) / 10000));
}

function recordConversion(state, input, signingSecret) {
  const {
    programId = null,
    externalOrderId,
    customerExternalId = null,
    customerEmail = null,
    customerName = null,
    amountCents,
    currency = null,
    referralToken = null,
    partnerCode = null,
    couponCode = null,
    clickId = null,
    ip = null,
    fingerprint = null,
    billingCycle = null,
    source = 'api',
    nowIso = null
  } = input || {};

  if (!externalOrderId || typeof externalOrderId !== 'string') {
    throw Object.assign(new Error('externalOrderId is required for idempotent conversion ingestion'), {
      statusCode: 400,
      code: 'ORDER_ID_REQUIRED'
    });
  }
  const intAmount = Number(amountCents);
  if (!Number.isInteger(intAmount) || intAmount <= 0) {
    throw Object.assign(new Error('amountCents must be a positive integer'), {
      statusCode: 400,
      code: 'INVALID_AMOUNT_CENTS'
    });
  }

  // Idempotency check
  const existingConv = (state.conversions || []).find(
    (c) => c.externalOrderId === externalOrderId && (!programId || c.programId === programId)
  );
  if (existingConv) {
    const existingComms = (state.commissions || []).filter((cm) => cm.conversionId === existingConv.id);
    const existingAlerts = (state.fraudAlerts || []).filter((fa) => fa.conversionId === existingConv.id);
    return {
      conversion: existingConv,
      commissions: existingComms,
      fraudAlerts: existingAlerts,
      idempotentReplay: true
    };
  }

  // Resolve existing locked referral first (crucial for recurring SaaS renewals where no cookie is sent on month 2+)
  const normEmail = customerEmail ? normalizeEmail(customerEmail) : null;
  let referral = (state.referrals || []).find(
    (r) =>
      (!programId || r.programId === programId) &&
      ((customerExternalId && r.customerExternalId === customerExternalId) ||
        (normEmail && r.customerEmailNormalized && r.customerEmailNormalized === normEmail))
  );

  let partner = referral ? state.partners.find((p) => p.id === referral.partnerId) : null;
  let program = referral ? state.programs.find((pr) => pr.id === referral.programId) : null;

  // If no existing referral, attribute lead on the fly via token / coupon / partnerCode / clickId
  if (!referral) {
    const attr = attributeLead(
      state,
      {
        programId,
        referralToken,
        partnerCode,
        couponCode,
        clickId,
        customerExternalId,
        customerEmail,
        customerName,
        ip,
        fingerprint,
        nowIso
      },
      signingSecret
    );
    referral = attr.referral;
    partner = attr.partner;
    program = attr.program;
  }

  if (!partner || !program) {
    throw Object.assign(new Error('No partner/program attribution found for conversion'), {
      statusCode: 404,
      code: 'ATTRIBUTION_NOT_FOUND'
    });
  }

  const ts = nowIso || new Date().toISOString();
  const click = referral.clickId ? state.clicks.find((c) => c.id === referral.clickId) : null;

  // Determine billing cycle sequence for this referred customer
  const priorConversionsCount = (state.conversions || []).filter(
    (c) => c.referralId === referral.id && c.status !== 'voided'
  ).length;
  const cycleNum = billingCycle !== null && billingCycle !== undefined ? Number(billingCycle) : priorConversionsCount + 1;
  const maxCycles = Number(program.recurringMonths ?? 12); // 0 = unlimited lifetime, 1 = first payment only
  const recurringCapReached = maxCycles > 0 && cycleNum > maxCycles;

  // Evaluate fraud signals
  const fraud = evaluateFraudRisk({
    state,
    program,
    partner,
    customerEmail: customerEmail || referral.customerEmail,
    ip,
    fingerprint: fingerprint || referral.fingerprint,
    click,
    nowIso: ts
  });

  // Mark referral converted
  referral.status = 'converted';
  referral.conversionCount = Number(referral.conversionCount || 0) + 1;
  if (customerExternalId && !referral.customerExternalId) referral.customerExternalId = customerExternalId;
  if (customerEmail && !referral.customerEmail) {
    referral.customerEmail = customerEmail;
    referral.customerEmailNormalized = normEmail;
  }
  referral.updatedAt = ts;

  const cur = String(currency || program.currency || 'USD').toUpperCase();
  const conversion = {
    id: randomId('cnv'),
    programId: program.id,
    partnerId: partner.id,
    referralId: referral.id,
    externalOrderId,
    customerExternalId: referral.customerExternalId,
    customerEmail: referral.customerEmail,
    amountCents: intAmount,
    refundedCents: 0,
    currency: cur,
    billingCycle: cycleNum,
    recurringCapReached,
    source,
    fraudScore: fraud.riskScore,
    fraudDecision: fraud.decision,
    status: 'recorded', // recorded | partially_refunded | refunded | voided
    createdAt: ts
  };
  state.conversions.push(conversion);

  const createdCommissions = [];
  const createdAlerts = [];

  if (!recurringCapReached) {
    const tier = resolvePartnerTier(program, partner, state);
    partner.tierName = tier.tierName;

    const primaryCents = computeCommissionCents({
      amountCents: intAmount,
      commissionType: tier.commissionType,
      commissionBps: tier.commissionBps,
      flatCents: tier.flatCents
    });

    const holdbackDays = Math.max(0, Number(program.holdbackDays ?? 30));
    const availableAt = new Date(new Date(ts).getTime() + holdbackDays * 86400 * 1000).toISOString();

    const initialStatus = fraud.decision === 'quarantine' ? 'quarantined' : 'pending';

    const primaryComm = {
      id: randomId('com'),
      programId: program.id,
      partnerId: partner.id,
      referralId: referral.id,
      conversionId: conversion.id,
      externalOrderId,
      kind: 'primary', // primary | tier2_override
      tierName: tier.tierName,
      rateBps: tier.commissionType === 'percentage' ? tier.commissionBps : 0,
      flatCents: tier.commissionType === 'flat' ? tier.flatCents : 0,
      grossRevenueCents: intAmount,
      originalAmountCents: primaryCents,
      amountCents: primaryCents,
      clawedBackCents: 0,
      currency: cur,
      status: initialStatus, // pending | quarantined | approved | paid | voided
      availableAt,
      approvedAt: null,
      paidAt: null,
      payoutBatchId: null,
      fraudScore: fraud.riskScore,
      fraudDecision: fraud.decision,
      createdAt: ts
    };
    state.commissions.push(primaryComm);
    createdCommissions.push(primaryComm);

    if (fraud.decision === 'quarantine' || fraud.decision === 'review') {
      const alert = createFraudAlert(state, {
        programId: program.id,
        partnerId: partner.id,
        referralId: referral.id,
        conversionId: conversion.id,
        commissionId: primaryComm.id,
        riskScore: fraud.riskScore,
        decision: fraud.decision,
        signals: fraud.signals,
        amountCents: primaryCents,
        currency: cur
      });
      createdAlerts.push(alert);
    }

    // Two-Tier / Sub-Affiliate Override (if partner was recruited by a parent partner and conversion is not quarantined)
    const tier2Bps = Number(program.tier2OverrideBps || 0);
    if (partner.parentPartnerId && tier2Bps > 0 && initialStatus !== 'quarantined') {
      const parentPartner = state.partners.find((p) => p.id === partner.parentPartnerId && p.status === 'active');
      if (parentPartner && parentPartner.id !== partner.id) {
        const overrideCents = computeCommissionCents({
          amountCents: intAmount,
          commissionType: 'percentage',
          commissionBps: tier2Bps,
          flatCents: 0
        });
        if (overrideCents > 0) {
          const overrideComm = {
            id: randomId('com'),
            programId: program.id,
            partnerId: parentPartner.id,
            subAffiliatePartnerId: partner.id,
            referralId: referral.id,
            conversionId: conversion.id,
            externalOrderId,
            kind: 'tier2_override',
            tierName: 'Sub-Affiliate Override',
            rateBps: tier2Bps,
            flatCents: 0,
            grossRevenueCents: intAmount,
            originalAmountCents: overrideCents,
            amountCents: overrideCents,
            clawedBackCents: 0,
            currency: cur,
            status: 'pending',
            availableAt,
            approvedAt: null,
            paidAt: null,
            payoutBatchId: null,
            fraudScore: 0,
            fraudDecision: 'allow',
            createdAt: ts
          };
          state.commissions.push(overrideComm);
          createdCommissions.push(overrideComm);
        }
      }
    }

    // Re-evaluate tier promotion after counting this conversion
    const updatedTier = resolvePartnerTier(program, partner, state);
    partner.tierName = updatedTier.tierName;
  }

  return {
    conversion,
    commissions: createdCommissions,
    fraudAlerts: createdAlerts,
    idempotentReplay: false
  };
}

function matureCommissions(state, { nowIso = null, programId = null } = {}) {
  const nowMs = new Date(nowIso || Date.now()).getTime();
  const ts = nowIso || new Date().toISOString();
  const matured = [];
  const ledgerEntries = [];

  for (const comm of state.commissions || []) {
    if (programId && comm.programId !== programId) continue;
    if (comm.status !== 'pending') continue;
    if (comm.amountCents <= 0) continue;
    const availMs = new Date(comm.availableAt).getTime();
    if (availMs > nowMs) continue;

    comm.status = 'approved';
    comm.approvedAt = ts;

    const entry = postJournalEntry(state, {
      programId: comm.programId,
      partnerId: comm.partnerId,
      currency: comm.currency,
      type: comm.kind === 'tier2_override' ? 'tier2_override' : 'commission_accrual',
      referenceId: comm.id,
      memo: `Matured ${comm.kind} commission for order ${comm.externalOrderId}`,
      lines: [
        { account: 'program_expense', debitCents: comm.amountCents, creditCents: 0 },
        { account: `partner_payable:${comm.partnerId}`, debitCents: 0, creditCents: comm.amountCents }
      ],
      ts
    });
    matured.push(comm);
    ledgerEntries.push(entry);
  }

  return {
    maturedCount: matured.length,
    totalMaturedCents: matured.reduce((s, c) => s + c.amountCents, 0),
    matured,
    ledgerEntries
  };
}

function recordRefund(state, { programId = null, externalOrderId = null, conversionId = null, refundAmountCents = null, reason = 'Customer refund', nowIso = null }) {
  const conversion = (state.conversions || []).find(
    (c) =>
      (!programId || c.programId === programId) &&
      ((conversionId && c.id === conversionId) || (externalOrderId && c.externalOrderId === externalOrderId))
  );
  if (!conversion) {
    throw Object.assign(new Error('Conversion not found for refund'), { statusCode: 404, code: 'CONVERSION_NOT_FOUND' });
  }

  const remainingRefundable = Number(conversion.amountCents) - Number(conversion.refundedCents || 0);
  if (remainingRefundable <= 0) {
    throw Object.assign(new Error('Conversion is already fully refunded'), { statusCode: 409, code: 'ALREADY_REFUNDED' });
  }

  const refundAmt = refundAmountCents !== null && refundAmountCents !== undefined ? Number(refundAmountCents) : remainingRefundable;
  if (!Number.isInteger(refundAmt) || refundAmt <= 0 || refundAmt > remainingRefundable) {
    throw Object.assign(
      new Error(`Invalid refundAmountCents (${refundAmt}); max refundable is ${remainingRefundable}`),
      { statusCode: 400, code: 'INVALID_REFUND_AMOUNT' }
    );
  }

  const ts = nowIso || new Date().toISOString();
  conversion.refundedCents = Number(conversion.refundedCents || 0) + refundAmt;
  conversion.status = conversion.refundedCents >= conversion.amountCents ? 'refunded' : 'partially_refunded';

  const linkedComms = (state.commissions || []).filter((cm) => cm.conversionId === conversion.id && cm.status !== 'voided');
  const clawbacks = [];
  const ledgerEntries = [];

  for (const comm of linkedComms) {
    const remainingComm = Math.max(0, Number(comm.originalAmountCents || comm.amountCents) - Number(comm.clawedBackCents || 0));
    if (remainingComm <= 0) continue;

    // Exact proportional integer-cent clawback (capped at remaining commission)
    let clawbackCents =
      conversion.refundedCents >= conversion.amountCents
        ? remainingComm
        : Math.min(remainingComm, Math.round((Number(comm.originalAmountCents) * refundAmt) / Number(conversion.amountCents)));

    if (clawbackCents <= 0) continue;

    comm.clawedBackCents = Number(comm.clawedBackCents || 0) + clawbackCents;

    if (comm.status === 'pending' || comm.status === 'quarantined') {
      comm.amountCents = Math.max(0, Number(comm.amountCents) - clawbackCents);
      if (comm.amountCents === 0) {
        comm.status = 'voided';
      }
      clawbacks.push({
        commissionId: comm.id,
        partnerId: comm.partnerId,
        clawbackCents,
        mode: 'pending_reduction',
        newStatus: comm.status
      });
    } else if (comm.status === 'approved' || comm.status === 'paid') {
      // Already accrued to double-entry ledger: post clawback debit against partner_payable
      const entry = postJournalEntry(state, {
        programId: comm.programId,
        partnerId: comm.partnerId,
        currency: comm.currency,
        type: 'refund_clawback',
        referenceId: comm.id,
        memo: `Refund clawback (${reason}) on order ${conversion.externalOrderId}`,
        lines: [
          { account: `partner_payable:${comm.partnerId}`, debitCents: clawbackCents, creditCents: 0 },
          { account: 'program_expense', debitCents: 0, creditCents: clawbackCents }
        ],
        ts
      });
      ledgerEntries.push(entry);
      if (comm.status === 'approved' && comm.clawedBackCents >= comm.originalAmountCents) {
        comm.status = 'voided';
      }
      clawbacks.push({
        commissionId: comm.id,
        partnerId: comm.partnerId,
        clawbackCents,
        mode: comm.status === 'paid' ? 'negative_carry_forward_ledger_debit' : 'approved_ledger_debit',
        ledgerEntryId: entry.id,
        newStatus: comm.status
      });
    }
  }

  return {
    conversion,
    refundAmountCents: refundAmt,
    clawbacks,
    ledgerEntries
  };
}

function resolveFraudAlert(state, alertId, { action, note = '', actor = 'admin', nowIso = null }) {
  const alert = (state.fraudAlerts || []).find((a) => a.id === alertId);
  if (!alert) {
    throw Object.assign(new Error('Fraud alert not found'), { statusCode: 404, code: 'FRAUD_ALERT_NOT_FOUND' });
  }
  if (alert.status !== 'open') {
    throw Object.assign(new Error(`Fraud alert already resolved (${alert.status})`), { statusCode: 409, code: 'ALERT_ALREADY_RESOLVED' });
  }
  if (action !== 'approve_override' && action !== 'confirm_fraud') {
    throw Object.assign(new Error("action must be 'approve_override' or 'confirm_fraud'"), { statusCode: 400, code: 'INVALID_ACTION' });
  }

  const ts = nowIso || new Date().toISOString();
  const comm = alert.commissionId ? state.commissions.find((c) => c.id === alert.commissionId) : null;
  let ledgerEntry = null;

  if (action === 'approve_override') {
    alert.status = 'approved_override';
    if (comm && comm.status === 'quarantined') {
      const availMs = new Date(comm.availableAt).getTime();
      if (availMs <= new Date(ts).getTime()) {
        comm.status = 'approved';
        comm.approvedAt = ts;
        ledgerEntry = postJournalEntry(state, {
          programId: comm.programId,
          partnerId: comm.partnerId,
          currency: comm.currency,
          type: 'commission_accrual',
          referenceId: comm.id,
          memo: `Manual fraud override accrual for order ${comm.externalOrderId}`,
          lines: [
            { account: 'program_expense', debitCents: comm.amountCents, creditCents: 0 },
            { account: `partner_payable:${comm.partnerId}`, debitCents: 0, creditCents: comm.amountCents }
          ],
          ts
        });
      } else {
        comm.status = 'pending';
      }
    }
  } else {
    alert.status = 'confirmed_fraud';
    if (comm) {
      if (comm.status === 'quarantined' || comm.status === 'pending') {
        comm.status = 'voided';
        comm.amountCents = 0;
      } else if (comm.status === 'approved' || comm.status === 'paid') {
        const claw = Math.max(0, Number(comm.originalAmountCents || comm.amountCents) - Number(comm.clawedBackCents || 0));
        if (claw > 0) {
          comm.clawedBackCents = Number(comm.clawedBackCents || 0) + claw;
          ledgerEntry = postJournalEntry(state, {
            programId: comm.programId,
            partnerId: comm.partnerId,
            currency: comm.currency,
            type: 'refund_clawback',
            referenceId: comm.id,
            memo: `Confirmed fraud clawback on order ${comm.externalOrderId}`,
            lines: [
              { account: `partner_payable:${comm.partnerId}`, debitCents: claw, creditCents: 0 },
              { account: 'program_expense', debitCents: 0, creditCents: claw }
            ],
            ts
          });
        }
        if (comm.status === 'approved') comm.status = 'voided';
      }
    }
  }

  alert.resolutionNote = String(note || '');
  alert.resolvedBy = actor;
  alert.resolvedAt = ts;

  return { alert, commission: comm, ledgerEntry };
}

module.exports = {
  resolvePartnerTier,
  computeCommissionCents,
  recordConversion,
  matureCommissions,
  recordRefund,
  resolveFraudAlert
};
