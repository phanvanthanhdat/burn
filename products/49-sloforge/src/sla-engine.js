'use strict';

const { randomId, signEd25519Certificate } = require('./security');
const { evaluateSloFull, roundTo } = require('./slo-engine');

const DEFAULT_CREDIT_TIERS = [
  { belowPercent: 99.95, creditPercent: 10, label: 'Tier 1 (< 99.95%)' },
  { belowPercent: 99.5, creditPercent: 25, label: 'Tier 2 (< 99.50%)' },
  { belowPercent: 99.0, creditPercent: 50, label: 'Tier 3 (< 99.00%)' },
  { belowPercent: 95.0, creditPercent: 100, label: 'Tier 4 (< 95.00%)' }
];

function normalizeCreditTiers(tiers, guaranteedSlaPercent) {
  const source =
    Array.isArray(tiers) && tiers.length > 0
      ? tiers
      : [
          { belowPercent: guaranteedSlaPercent, creditPercent: 10, label: `Tier 1 (< ${guaranteedSlaPercent}%)` },
          { belowPercent: Math.max(90, roundTo(guaranteedSlaPercent - 0.45, 2)), creditPercent: 25, label: 'Tier 2' },
          { belowPercent: Math.max(85, roundTo(guaranteedSlaPercent - 0.95, 2)), creditPercent: 50, label: 'Tier 3' },
          { belowPercent: 95.0, creditPercent: 100, label: 'Tier 4 (< 95%)' }
        ];
  return source
    .map((t, idx) => ({
      belowPercent: roundTo(Number(t.belowPercent), 4),
      creditPercent: Math.max(0, Math.min(100, roundTo(Number(t.creditPercent), 2))),
      label: String(t.label || `Tier ${idx + 1}`).slice(0, 64)
    }))
    .filter((t) => Number.isFinite(t.belowPercent) && Number.isFinite(t.creditPercent))
    .sort((a, b) => a.belowPercent - b.belowPercent);
}

function createSlaContract(
  store,
  {
    customerName,
    customerTier = 'enterprise',
    monthlyContractValueCents,
    guaranteedSlaPercent = 99.95,
    sloIds = [],
    aggregationMode = 'weakest_link',
    creditTiers = null,
    renewalDate = null,
    actor = 'system'
  }
) {
  const cleanName = String(customerName || '').trim();
  if (!cleanName) {
    const err = new Error('customerName is required');
    err.statusCode = 400;
    err.code = 'CUSTOMER_NAME_REQUIRED';
    throw err;
  }
  const mcvCents = Number(monthlyContractValueCents);
  if (!Number.isInteger(mcvCents) || mcvCents <= 0) {
    const err = new Error('monthlyContractValueCents must be a positive integer (exact cents)');
    err.statusCode = 400;
    err.code = 'INVALID_CONTRACT_VALUE_CENTS';
    throw err;
  }
  const slaPct = Number(guaranteedSlaPercent);
  if (!Number.isFinite(slaPct) || slaPct <= 0 || slaPct >= 100) {
    const err = new Error('guaranteedSlaPercent must be strictly between 0 and 100');
    err.statusCode = 400;
    err.code = 'INVALID_SLA_PERCENT';
    throw err;
  }
  const validSloIds = (Array.isArray(sloIds) ? sloIds : [])
    .map(String)
    .filter((id) => store.state.slos.some((s) => s.id === id));
  if (validSloIds.length === 0) {
    const err = new Error('At least one valid covered sloId is required');
    err.statusCode = 400;
    err.code = 'CONTRACT_SLOS_REQUIRED';
    throw err;
  }

  const contract = {
    id: randomId('sla'),
    customerName: cleanName.slice(0, 120),
    customerTier: ['enterprise', 'strategic', 'growth'].includes(customerTier) ? customerTier : 'enterprise',
    monthlyContractValueCents: mcvCents,
    guaranteedSlaPercent: roundTo(slaPct, 4),
    sloIds: validSloIds,
    aggregationMode: aggregationMode === 'weighted_events' ? 'weighted_events' : 'weakest_link',
    creditTiers: normalizeCreditTiers(creditTiers, roundTo(slaPct, 4)),
    renewalDate: renewalDate || null,
    createdBy: actor,
    createdAt: new Date().toISOString()
  };

  store.state.slaContracts.push(contract);
  store.appendAudit({
    action: 'sla_contract.created',
    actor,
    resourceType: 'sla_contract',
    resourceId: contract.id,
    details: {
      customerName: contract.customerName,
      monthlyContractValueCents: contract.monthlyContractValueCents,
      guaranteedSlaPercent: contract.guaranteedSlaPercent,
      sloIds: contract.sloIds
    }
  });
  store.save();
  return contract;
}

function evaluateSlaContract(store, contract, nowMs = Date.now()) {
  const slos = contract.sloIds
    .map((id) => store.state.slos.find((s) => s.id === id))
    .filter(Boolean);

  const evaluations = slos.map((s) => evaluateSloFull(store, s, nowMs));
  const withData = evaluations.filter((e) => e.budget.hasData);

  let compositeAttainmentPercent = 100;
  let totalGoodEvents = 0;
  let totalBadEvents = 0;
  let totalEvents = 0;
  let excludedMaintenanceEvents = 0;

  for (const e of evaluations) {
    totalGoodEvents += e.budget.goodEvents;
    totalBadEvents += e.budget.badEvents;
    totalEvents += e.budget.totalEvents;
    excludedMaintenanceEvents += e.budget.excludedMaintenanceEvents;
  }

  if (withData.length > 0) {
    if (contract.aggregationMode === 'weighted_events' && totalEvents > 0) {
      compositeAttainmentPercent = roundTo((totalGoodEvents / totalEvents) * 100, 4);
    } else {
      // Weakest-link composite SLA (industry standard for mission-critical enterprise contracts)
      compositeAttainmentPercent = roundTo(
        Math.min(...withData.map((e) => e.budget.currentSliPercent)),
        4
      );
    }
  }

  // Monthly 30-day (43,200 min) SLA headroom math
  const monthMinutes = 30 * 1440;
  const allowedErrorRate = (100 - contract.guaranteedSlaPercent) / 100;
  const actualErrorRate = Math.max(0, (100 - compositeAttainmentPercent) / 100);
  const allowedDowntimeMinutes = roundTo(monthMinutes * allowedErrorRate, 2);
  const actualDowntimeMinutes = roundTo(monthMinutes * actualErrorRate, 2);
  const headroomMinutes = roundTo(Math.max(0, allowedDowntimeMinutes - actualDowntimeMinutes), 2);
  const headroomPercent =
    allowedDowntimeMinutes > 0 ? roundTo((headroomMinutes / allowedDowntimeMinutes) * 100, 2) : 0;

  // Credit tier matching: creditTiers sorted ascending by belowPercent (strictest breach first)
  let matchedTier = null;
  for (const tier of contract.creditTiers) {
    if (compositeAttainmentPercent < tier.belowPercent) {
      matchedTier = tier;
      break;
    }
  }

  const breached = Boolean(matchedTier) || compositeAttainmentPercent < contract.guaranteedSlaPercent;
  const creditPercent = matchedTier ? matchedTier.creditPercent : 0;
  // Exact integer-cent calculation
  const creditCents = Math.round((contract.monthlyContractValueCents * creditPercent) / 100);

  const nearThreshold = store.state.workspace.slaNearBreachHeadroomPercent || 25;
  let status = 'COMPLIANT';
  if (breached) {
    status = 'BREACHED';
  } else if (withData.length > 0 && headroomPercent <= nearThreshold) {
    status = 'NEAR_BREACH';
  }

  return {
    contractId: contract.id,
    customerName: contract.customerName,
    customerTier: contract.customerTier,
    monthlyContractValueCents: contract.monthlyContractValueCents,
    guaranteedSlaPercent: contract.guaranteedSlaPercent,
    aggregationMode: contract.aggregationMode,
    compositeAttainmentPercent,
    status,
    breached,
    matchedTier,
    creditPercent,
    creditCents,
    allowedDowntimeMinutes,
    actualDowntimeMinutes,
    headroomMinutes,
    headroomPercent,
    totalGoodEvents,
    totalBadEvents,
    totalEvents,
    excludedMaintenanceEvents,
    coveredSlos: evaluations.map((e) => ({
      sloId: e.sloId,
      serviceSlug: e.serviceSlug,
      name: e.name,
      targetPercent: e.targetPercent,
      currentSliPercent: e.budget.currentSliPercent,
      budgetRemainingPercent: e.budget.budgetRemainingPercent,
      status: e.budget.status
    })),
    evaluatedAt: new Date(nowMs).toISOString()
  };
}

function issueSlaAttestationCertificate(store, contractId, { periodLabel = null, actor = 'system', nowMs = Date.now() } = {}) {
  const contract = store.state.slaContracts.find((c) => c.id === contractId);
  if (!contract) {
    const err = new Error(`SLA contract "${contractId}" not found`);
    err.statusCode = 404;
    err.code = 'SLA_CONTRACT_NOT_FOUND';
    throw err;
  }
  const ev = evaluateSlaContract(store, contract, nowMs);
  const period = periodLabel || new Date(nowMs).toISOString().slice(0, 7);

  const cert = signEd25519Certificate(
    'SLOC1',
    {
      workspaceId: store.state.workspace.id,
      workspaceName: store.state.workspace.name,
      contractId: contract.id,
      customerName: contract.customerName,
      periodLabel: period,
      guaranteedSlaPercent: contract.guaranteedSlaPercent,
      compositeAttainmentPercent: ev.compositeAttainmentPercent,
      status: ev.status,
      breached: ev.breached,
      creditPercent: ev.creditPercent,
      creditCents: ev.creditCents,
      totalGoodEvents: ev.totalGoodEvents,
      totalBadEvents: ev.totalBadEvents,
      totalEvents: ev.totalEvents,
      excludedMaintenanceEvents: ev.excludedMaintenanceEvents,
      coveredSlos: ev.coveredSlos.map((s) => ({
        sloId: s.sloId,
        serviceSlug: s.serviceSlug,
        name: s.name,
        currentSliPercent: s.currentSliPercent
      })),
      issuedBy: actor
    },
    store.getActiveSigningKey()
  );

  store.recordCertificate(cert, { contractId: contract.id, customerName: contract.customerName, periodLabel: period });
  store.appendAudit({
    action: 'sla_certificate.issued',
    actor,
    resourceType: 'sla_contract',
    resourceId: contract.id,
    details: {
      certId: cert.certId,
      periodLabel: period,
      compositeAttainmentPercent: ev.compositeAttainmentPercent,
      creditCents: ev.creditCents
    }
  });
  store.save();

  return { evaluation: ev, certificate: cert };
}

function issueWorkspacePostureCertificate(store, { actor = 'system', nowMs = Date.now() } = {}) {
  const sloEvals = store.state.slos.map((s) => evaluateSloFull(store, s, nowMs));
  const slaEvals = store.state.slaContracts.map((c) => evaluateSlaContract(store, c, nowMs));

  const healthyCount = sloEvals.filter((e) => e.budget.status === 'HEALTHY').length;
  const warningCount = sloEvals.filter((e) => e.budget.status === 'WARNING').length;
  const burningCount = sloEvals.filter((e) => e.budget.status === 'BURNING').length;
  const exhaustedCount = sloEvals.filter((e) => e.budget.status === 'EXHAUSTED').length;
  const totalCreditExposureCents = slaEvals.reduce((sum, s) => sum + s.creditCents, 0);
  const breachedContracts = slaEvals.filter((s) => s.breached).length;

  const cert = signEd25519Certificate(
    'SLPS1',
    {
      workspaceId: store.state.workspace.id,
      workspaceName: store.state.workspace.name,
      totalServices: store.state.services.length,
      totalSlos: sloEvals.length,
      healthySlos: healthyCount,
      warningSlos: warningCount,
      burningSlos: burningCount,
      exhaustedSlos: exhaustedCount,
      activeBurnAlerts: store.state.burnAlerts.filter((a) => a.status !== 'RESOLVED').length,
      totalSlaContracts: slaEvals.length,
      breachedSlaContracts: breachedContracts,
      totalCreditExposureCents,
      auditChainValid: store.verifyAuditChain().valid,
      issuedBy: actor
    },
    store.getActiveSigningKey()
  );

  store.recordCertificate(cert, { scope: 'workspace' });
  store.appendAudit({
    action: 'posture_certificate.issued',
    actor,
    resourceType: 'workspace',
    resourceId: store.state.workspace.id,
    details: { certId: cert.certId, totalSlos: sloEvals.length, totalCreditExposureCents }
  });
  store.save();
  return cert;
}

module.exports = {
  DEFAULT_CREDIT_TIERS,
  createSlaContract,
  evaluateSlaContract,
  issueSlaAttestationCertificate,
  issueWorkspacePostureCertificate
};
