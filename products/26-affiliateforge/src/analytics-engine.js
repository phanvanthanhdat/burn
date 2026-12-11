'use strict';

const { getPartnerBalance, verifyLedgerChain } = require('./ledger-engine');
const { resolvePartnerTier } = require('./commission-engine');

function computeAnalytics(state, { programId = null } = {}) {
  const programs = programId ? state.programs.filter((p) => p.id === programId) : state.programs;
  const programIds = new Set(programs.map((p) => p.id));

  const partners = state.partners.filter((p) => programIds.has(p.programId));
  const clicks = state.clicks.filter((c) => programIds.has(c.programId));
  const referrals = state.referrals.filter((r) => programIds.has(r.programId));
  const conversions = state.conversions.filter((c) => programIds.has(c.programId));
  const commissions = state.commissions.filter((c) => programIds.has(c.programId));
  const fraudAlerts = state.fraudAlerts.filter((f) => programIds.has(f.programId));

  const humanClicks = clicks.filter((c) => !c.isBot).length;
  const botClicksFiltered = clicks.length - humanClicks;
  const totalLeads = referrals.length;
  const convertedCustomers = referrals.filter((r) => r.status === 'converted').length;

  let grossRevenueCents = 0;
  let refundedRevenueCents = 0;
  for (const conv of conversions) {
    if (conv.status === 'voided') continue;
    grossRevenueCents += Number(conv.amountCents || 0);
    refundedRevenueCents += Number(conv.refundedCents || 0);
  }
  const netRevenueCents = Math.max(0, grossRevenueCents - refundedRevenueCents);

  let pendingLiabilityCents = 0;
  let quarantinedCents = 0;
  let approvedPayableCents = 0;
  let paidOutCents = 0;
  let clawedBackCents = 0;
  let carryForwardDeficitCents = 0;

  for (const p of partners) {
    const prog = state.programs.find((pr) => pr.id === p.programId);
    const bal = getPartnerBalance(state, p.id, (prog && prog.currency) || 'USD');
    pendingLiabilityCents += bal.pendingCents;
    quarantinedCents += bal.quarantinedCents;
    approvedPayableCents += bal.availableForPayoutCents + bal.lockedInProcessingCents;
    paidOutCents += bal.paidCents;
    clawedBackCents += bal.clawedBackCents;
    carryForwardDeficitCents += bal.carryForwardDeficitCents;
  }

  const totalEarnedCommissionsCents = pendingLiabilityCents + approvedPayableCents + paidOutCents;
  const epcCents = humanClicks > 0 ? Math.round(totalEarnedCommissionsCents / humanClicks) : 0;
  const clickToLeadRatePct = humanClicks > 0 ? Number(((totalLeads / humanClicks) * 100).toFixed(2)) : 0;
  const leadToPaidRatePct = totalLeads > 0 ? Number(((convertedCustomers / totalLeads) * 100).toFixed(2)) : 0;
  const effectiveCommissionRatePct = netRevenueCents > 0 ? Number(((totalEarnedCommissionsCents / netRevenueCents) * 100).toFixed(2)) : 0;

  let fraudSavingsCents = 0;
  let openFraudAlerts = 0;
  for (const alert of fraudAlerts) {
    if (alert.status === 'open') openFraudAlerts += 1;
    if (alert.status === 'confirmed_fraud' || (alert.status === 'open' && alert.decision === 'quarantine')) {
      fraudSavingsCents += Number(alert.protectedCommissionCents || 0);
    }
  }

  // Partner Leaderboard
  const leaderboard = partners
    .map((p) => {
      const prog = state.programs.find((pr) => pr.id === p.programId);
      const pClicks = clicks.filter((c) => c.partnerId === p.id && !c.isBot).length;
      const pLeads = referrals.filter((r) => r.partnerId === p.id).length;
      const pConvs = conversions.filter((c) => c.partnerId === p.id && c.status !== 'voided');
      const pNetRev = pConvs.reduce((s, c) => s + Math.max(0, c.amountCents - (c.refundedCents || 0)), 0);
      const bal = getPartnerBalance(state, p.id, (prog && prog.currency) || 'USD');
      const tier = prog ? resolvePartnerTier(prog, p, state) : { tierName: p.tierName || 'Standard', commissionBps: 0 };
      const totalEarned = bal.pendingCents + bal.accruedCents - bal.clawedBackCents;
      return {
        partnerId: p.id,
        name: p.name,
        code: p.code,
        programId: p.programId,
        programName: prog ? prog.name : '',
        status: p.status,
        tierName: tier.tierName,
        humanClicks: pClicks,
        leads: pLeads,
        conversions: pConvs.length,
        netRevenueCents: pNetRev,
        totalEarnedCents: Math.max(0, totalEarned),
        pendingCents: bal.pendingCents,
        availableForPayoutCents: bal.availableForPayoutCents,
        paidCents: bal.paidCents,
        clawedBackCents: bal.clawedBackCents,
        carryForwardDeficitCents: bal.carryForwardDeficitCents,
        epcCents: pClicks > 0 ? Math.round(Math.max(0, totalEarned) / pClicks) : 0
      };
    })
    .sort((a, b) => b.netRevenueCents - a.netRevenueCents);

  // Sub-ID campaign attribution breakdown
  const subIdMap = new Map();
  for (const c of clicks) {
    if (c.isBot || !c.subId) continue;
    const key = `${c.partnerId}:${c.subId}`;
    if (!subIdMap.has(key)) {
      subIdMap.set(key, { partnerId: c.partnerId, partnerCode: c.partnerCode, subId: c.subId, clicks: 0, leads: 0, conversions: 0, revenueCents: 0 });
    }
    subIdMap.get(key).clicks += 1;
  }
  for (const r of referrals) {
    if (!r.subId) continue;
    const key = `${r.partnerId}:${r.subId}`;
    if (!subIdMap.has(key)) {
      subIdMap.set(key, { partnerId: r.partnerId, partnerCode: r.partnerCode, subId: r.subId, clicks: 0, leads: 0, conversions: 0, revenueCents: 0 });
    }
    const row = subIdMap.get(key);
    row.leads += 1;
    const rConvs = conversions.filter((c) => c.referralId === r.id && c.status !== 'voided');
    row.conversions += rConvs.length;
    row.revenueCents += rConvs.reduce((s, c) => s + Math.max(0, c.amountCents - (c.refundedCents || 0)), 0);
  }
  const subIdCampaigns = Array.from(subIdMap.values()).sort((a, b) => b.revenueCents - a.revenueCents || b.clicks - a.clicks);

  const ledgerVerification = verifyLedgerChain(state.ledgerEntries || []);

  return {
    scope: programId || 'all_programs',
    summary: {
      programsCount: programs.length,
      partnersTotal: partners.length,
      activePartners: partners.filter((p) => p.status === 'active').length,
      pendingPartnerApplications: partners.filter((p) => p.status === 'pending').length,
      humanClicks,
      botClicksFiltered,
      totalLeads,
      convertedCustomers,
      conversionsCount: conversions.length,
      grossRevenueCents,
      refundedRevenueCents,
      netRevenueCents,
      pendingLiabilityCents,
      quarantinedCents,
      approvedPayableCents,
      paidOutCents,
      clawedBackCents,
      carryForwardDeficitCents,
      epcCents,
      clickToLeadRatePct,
      leadToPaidRatePct,
      effectiveCommissionRatePct,
      openFraudAlerts,
      fraudSavingsCents,
      ledgerBalanced: ledgerVerification.valid && ledgerVerification.trialBalance.balanced,
      ledgerDriftCents: ledgerVerification.valid ? ledgerVerification.trialBalance.driftCents : null
    },
    leaderboard,
    subIdCampaigns,
    commissionsByStatus: {
      pending: commissions.filter((c) => c.status === 'pending').length,
      quarantined: commissions.filter((c) => c.status === 'quarantined').length,
      approved: commissions.filter((c) => c.status === 'approved').length,
      paid: commissions.filter((c) => c.status === 'paid').length,
      voided: commissions.filter((c) => c.status === 'voided').length
    }
  };
}

module.exports = { computeAnalytics };
