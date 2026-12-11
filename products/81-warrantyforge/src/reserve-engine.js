'use strict';

const {
  randomId,
  toBigIntCents,
  divRoundHalfUp,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
} = require('./security');
const { computeLotHealth } = require('./policy-engine');
const { assertNotFrozen, computeRmaMetrics } = require('./rma-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function computeReserveRollForward(state, periodKey, options = {}) {
  const period = String(periodKey || '2026-Q3').trim();
  const existing = (state.reservePeriods || []).find((p) => p.periodKey === period);
  if (existing && existing.locked && !options.recomputeLocked) {
    return { ...existing };
  }

  // Determine opening reserve from explicit override, existing record, or prior closed period
  let openingReserveCents = 0n;
  if (options.openingReserveCents !== undefined) {
    openingReserveCents = toBigIntCents(options.openingReserveCents, 'openingReserveCents');
  } else if (existing && existing.openingReserveCents !== undefined) {
    openingReserveCents = BigInt(existing.openingReserveCents);
  } else {
    const prior = (state.reservePeriods || [])
      .filter((p) => p.periodKey < period)
      .sort((a, b) => b.periodKey.localeCompare(a.periodKey))[0];
    openingReserveCents = prior ? BigInt(prior.endingReserveCents || 0) : BigInt(state.governance?.defaultOpeningReserveCents || 2500000);
  }

  // 1. ASC 460-10 Current Period Provision from STANDARD_ASSURANCE units shipped in period
  let shippedAssuranceUnits = 0;
  let currentPeriodProvisionCents = 0n;
  let extendedDeferredSoldCents = 0n;
  let extendedPeriodAmortizationCents = 0n;
  const skuBreakdown = new Map();

  for (const unit of state.serials || []) {
    const pol = (state.policies || []).find((p) => p.id === unit.policyId);
    if (!pol) continue;

    // Extended service warranty (ASC 606) is tracked separately — NEVER commingled with ASC 460 assurance liability
    if (unit.extendedPolicyId && Number(unit.extendedPriceCents || 0) > 0) {
      const extPol = (state.policies || []).find((p) => p.id === unit.extendedPolicyId);
      const extMonths = extPol ? Math.max(1, Number(extPol.durationMonths || 24)) : 24;
      const extPrice = BigInt(unit.extendedPriceCents);
      if (unit.periodKey === period) {
        extendedDeferredSoldCents += extPrice;
      }
      // 1 quarter = 3 months straight-line amortization for active extended contracts
      extendedPeriodAmortizationCents += divRoundHalfUp(extPrice * 3n, BigInt(extMonths));
    }

    if (unit.periodKey !== period) continue;
    if (pol.accountingType !== 'STANDARD_ASSURANCE') continue;

    shippedAssuranceUnits++;
    const unitProvision = divRoundHalfUp(
      BigInt(pol.expectedFailureRateBps || 0) * BigInt(pol.expectedClaimCostCents || 0),
      10000n
    );
    currentPeriodProvisionCents += unitProvision;

    if (!skuBreakdown.has(unit.sku)) {
      skuBreakdown.set(unit.sku, {
        sku: unit.sku,
        policyId: pol.id,
        shippedUnits: 0,
        expectedFailureRateBps: pol.expectedFailureRateBps,
        expectedClaimCostCents: pol.expectedClaimCostCents,
        provisionCents: 0n,
      });
    }
    const row = skuBreakdown.get(unit.sku);
    row.shippedUnits++;
    row.provisionCents += unitProvision;
  }

  // 2. Settlements (ASC 460 certified assurance-type claims in period)
  let settlementsCents = 0n;
  let extendedServiceCostCents = 0n;
  let certifiedClaimCount = 0;
  for (const claim of state.claims || []) {
    if (claim.periodKey !== period || claim.status !== 'CERTIFIED') continue;
    certifiedClaimCount++;
    const payout = BigInt(claim.netPayoutCents || 0);
    if (claim.accountingType === 'EXTENDED_SERVICE') {
      extendedServiceCostCents += payout;
    } else {
      settlementsCents += payout;
    }
  }

  // 3. Supplier Vendor Recovery Receivables (Gross Presentation per GAAP ASC 210-20 / ASC 460-10 — NOT netted into gross liability)
  let vendorRecoveryReceivableCents = 0n;
  for (const memo of state.vendorRecoveries || []) {
    if (memo.periodKey !== period) continue;
    if (memo.status === 'ISSUED' || memo.status === 'SETTLED') {
      vendorRecoveryReceivableCents += BigInt(memo.totalRecoveryCents || 0);
    }
  }

  // 4. Epidemic Lot Reserve Surcharge / Prior-Period Change in Estimate (period-scoped per ASC 460 / ASC 855)
  const lotHealth = computeLotHealth(state, { maxPeriodKey: period });
  const epidemicLots = lotHealth.filter((l) => l.epidemicAlert);
  let epidemicSurchargeCents = 0n;
  for (const lot of epidemicLots) {
    // Remaining unfailed units in epidemic lot * excess failure rate over threshold * average cost
    const unfailed = Math.max(0, lot.shippedUnits - lot.failedUnits);
    const excessBps = BigInt(Math.max(100, lot.failureRateBps - lot.epidemicThresholdBps + 200));
    const sampleUnit = (state.serials || []).find((s) => s.lotCode === lot.lotCode);
    const pol = sampleUnit ? (state.policies || []).find((p) => p.id === sampleUnit.policyId) : null;
    const avgCost = BigInt(pol ? pol.expectedClaimCostCents : 25000);
    epidemicSurchargeCents += divRoundHalfUp(BigInt(unfailed) * excessBps * avgCost, 10000n);
  }

  const manualEstimateAdjustmentCents = options.changeInEstimateCents !== undefined
    ? toBigIntCents(options.changeInEstimateCents, 'changeInEstimateCents')
    : (existing && existing.manualEstimateAdjustmentCents !== undefined ? BigInt(existing.manualEstimateAdjustmentCents) : 0n);

  const changeInEstimateCents = epidemicSurchargeCents + manualEstimateAdjustmentCents;

  // Exact ASC 460-10-50-4 Tabular Roll-Forward Invariant:
  // Opening + Current Provision - Settlements + Change in Estimate === Ending Gross Reserve
  const endingReserveCents =
    openingReserveCents + currentPeriodProvisionCents - settlementsCents + changeInEstimateCents;

  const netEconomicExposureCents = endingReserveCents > vendorRecoveryReceivableCents
    ? endingReserveCents - vendorRecoveryReceivableCents
    : 0n;

  // Minimum actuarial floor: at least 50% of current provision + epidemic surcharge (or 0 if no units/claims)
  const requiredMinimumReserveCents = divRoundHalfUp(currentPeriodProvisionCents, 2n) + epidemicSurchargeCents;
  const underfunded = endingReserveCents < requiredMinimumReserveCents;

  // 5. Balanced Double-Entry Journal Entries (Guaranteed totalDebitsCents === totalCreditsCents)
  const journalEntries = [];
  if (currentPeriodProvisionCents > 0n) {
    journalEntries.push({
      jeCode: `JE-${period}-PROV`,
      description: `ASC 460-10 Current Period Warranty Provision (${shippedAssuranceUnits} assurance units)`,
      debitAccount: '6410 Warranty Expense (ASC 460)',
      creditAccount: '2310 Accrued Product Warranty Liability',
      amountCents: Number(currentPeriodProvisionCents),
    });
  }
  if (settlementsCents > 0n) {
    journalEntries.push({
      jeCode: `JE-${period}-SETT`,
      description: `ASC 460-10 Certified RMA Warranty Settlements (${certifiedClaimCount} claims)`,
      debitAccount: '2310 Accrued Product Warranty Liability',
      creditAccount: '1210 RMA Parts Inventory & Cash Payable',
      amountCents: Number(settlementsCents),
    });
  }
  if (changeInEstimateCents > 0n) {
    journalEntries.push({
      jeCode: `JE-${period}-EST`,
      description: 'ASC 460-10 Actuarial Estimate True-Up & Epidemic Lot Surcharge',
      debitAccount: '6412 Warranty Estimate Adjustment Expense',
      creditAccount: '2310 Accrued Product Warranty Liability',
      amountCents: Number(changeInEstimateCents),
    });
  } else if (changeInEstimateCents < 0n) {
    journalEntries.push({
      jeCode: `JE-${period}-EST`,
      description: 'ASC 460-10 Favorable Warranty Reserve Estimate Release',
      debitAccount: '2310 Accrued Product Warranty Liability',
      creditAccount: '6412 Warranty Estimate Adjustment Expense',
      amountCents: Number(-changeInEstimateCents),
    });
  }
  if (vendorRecoveryReceivableCents > 0n) {
    journalEntries.push({
      jeCode: `JE-${period}-VREC`,
      description: 'GAAP Gross Presentation: Certified Supplier Warranty Recovery Debit Memos (WFVR1)',
      debitAccount: '1180 Supplier Warranty Recovery Receivable',
      creditAccount: '6415 Supplier Warranty Recovery Contra-Expense',
      amountCents: Number(vendorRecoveryReceivableCents),
    });
  }
  if (extendedDeferredSoldCents > 0n) {
    journalEntries.push({
      jeCode: `JE-${period}-EXT-DEF`,
      description: 'ASC 606 Service-Type Extended Warranty Deferred Revenue Recognition',
      debitAccount: '1010 Cash / Accounts Receivable',
      creditAccount: '2410 Deferred Extended Warranty Revenue (ASC 606)',
      amountCents: Number(extendedDeferredSoldCents),
    });
  }
  if (extendedPeriodAmortizationCents > 0n) {
    journalEntries.push({
      jeCode: `JE-${period}-EXT-REV`,
      description: 'ASC 606 Extended Warranty Straight-Line Quarterly Amortization',
      debitAccount: '2410 Deferred Extended Warranty Revenue (ASC 606)',
      creditAccount: '4120 Extended Service Warranty Revenue',
      amountCents: Number(extendedPeriodAmortizationCents),
    });
  }

  let totalDebitsCents = 0n;
  let totalCreditsCents = 0n;
  for (const je of journalEntries) {
    totalDebitsCents += BigInt(je.amountCents);
    totalCreditsCents += BigInt(je.amountCents);
  }

  return {
    periodKey: period,
    standard: 'FASB ASC 460-10 / IAS 37 + ASC 606 Separation',
    openingReserveCents: Number(openingReserveCents),
    currentPeriodProvisionCents: Number(currentPeriodProvisionCents),
    settlementsCents: Number(settlementsCents),
    epidemicSurchargeCents: Number(epidemicSurchargeCents),
    manualEstimateAdjustmentCents: Number(manualEstimateAdjustmentCents),
    changeInEstimateCents: Number(changeInEstimateCents),
    endingReserveCents: Number(endingReserveCents),
    vendorRecoveryReceivableCents: Number(vendorRecoveryReceivableCents),
    netEconomicExposureCents: Number(netEconomicExposureCents),
    requiredMinimumReserveCents: Number(requiredMinimumReserveCents),
    underfunded,
    rollForwardBalanced:
      openingReserveCents + currentPeriodProvisionCents - settlementsCents + changeInEstimateCents === endingReserveCents,
    asc606Extended: {
      deferredSoldCents: Number(extendedDeferredSoldCents),
      quarterlyAmortizationCents: Number(extendedPeriodAmortizationCents),
      serviceCostCents: Number(extendedServiceCostCents),
    },
    shippedAssuranceUnits,
    certifiedClaimCount,
    epidemicLots: epidemicLots.map((l) => ({
      lotCode: l.lotCode,
      failureRateBps: l.failureRateBps,
      shippedUnits: l.shippedUnits,
      failedUnits: l.failedUnits,
    })),
    skuBreakdown: Array.from(skuBreakdown.values()).map((r) => ({
      ...r,
      provisionCents: Number(r.provisionCents),
    })),
    journalEntries,
    totalDebitsCents: Number(totalDebitsCents),
    totalCreditsCents: Number(totalCreditsCents),
    jeBalanced: totalDebitsCents === totalCreditsCents,
    locked: Boolean(existing && existing.locked),
    status: existing ? existing.status : 'DRAFT',
    preparedBy: existing ? existing.preparedBy : null,
    certifiedBy: existing ? existing.certifiedBy : null,
    certificate: existing ? existing.certificate : null,
  };
}

function prepareReservePeriod(state, actor, periodKey, input = {}) {
  assertNotFrozen(state);
  if (!Array.isArray(state.reservePeriods)) state.reservePeriods = [];
  const period = String(periodKey || '2026-Q3').trim();
  const existingIdx = state.reservePeriods.findIndex((p) => p.periodKey === period);
  if (existingIdx >= 0 && state.reservePeriods[existingIdx].locked) {
    const err = new Error(`Reserve period ${period} is already locked`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }

  const snapshot = computeReserveRollForward(state, period, {
    openingReserveCents: input.openingReserveCents,
    changeInEstimateCents: input.changeInEstimateCents,
  });

  const record = {
    ...snapshot,
    status: 'PREPARED',
    locked: false,
    preparedBy: actorLabel(actor),
    preparedById: actorIdentity(actor),
    preparedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedById: null,
    certifiedAt: null,
    certificate: null,
  };

  if (existingIdx >= 0) {
    state.reservePeriods[existingIdx] = record;
  } else {
    state.reservePeriods.push(record);
  }

  appendAudit(state, {
    action: 'reserve.period_prepared',
    actor,
    targetId: period,
    details: {
      endingReserveCents: record.endingReserveCents,
      currentPeriodProvisionCents: record.currentPeriodProvisionCents,
      settlementsCents: record.settlementsCents,
      jeBalanced: record.jeBalanced,
    },
  });
  return record;
}

function certifyAndLockReservePeriod(state, actor, periodKey, input = {}) {
  assertNotFrozen(state);
  const period = String(periodKey || '2026-Q3').trim();
  const rec = (state.reservePeriods || []).find((p) => p.periodKey === period);
  if (!rec) {
    const err = new Error(`Reserve period ${period} must be prepared before certification`);
    err.status = 404;
    err.code = 'RESERVE_PERIOD_NOT_FOUND';
    throw err;
  }
  if (rec.locked) {
    const err = new Error(`Reserve period ${period} is already certified and locked`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }
  if (actorIdentity(actor) === rec.preparedById) {
    const err = new Error('Dual-Control SoD: ASC 460 reserve period close cannot be certified by the preparer');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  // Recompute live roll-forward immediately before sealing so no late claims are missed
  const fresh = computeReserveRollForward(state, period, {
    openingReserveCents: rec.openingReserveCents,
    changeInEstimateCents: rec.manualEstimateAdjustmentCents,
  });

  const openFraudHolds = (state.claims || []).filter((c) => c.periodKey === period && c.status === 'FRAUD_HOLD');
  if (openFraudHolds.length > 0 && !input.acknowledgeFraudHolds) {
    const err = new Error(`Cannot close period ${period} while ${openFraudHolds.length} FRAUD_HOLD claim(s) remain unresolved`);
    err.status = 409;
    err.code = 'UNRESOLVED_FRAUD_HOLDS';
    throw err;
  }
  if (fresh.underfunded) {
    const err = new Error(`Cannot certify underfunded warranty reserve for ${period} (ending ${fresh.endingReserveCents} < min ${fresh.requiredMinimumReserveCents})`);
    err.status = 409;
    err.code = 'RESERVE_UNDERFUNDED';
    throw err;
  }

  const cert = signCertificate(state, 'WFRS1', {
    periodKey: period,
    standard: fresh.standard,
    openingReserveCents: fresh.openingReserveCents,
    currentPeriodProvisionCents: fresh.currentPeriodProvisionCents,
    settlementsCents: fresh.settlementsCents,
    changeInEstimateCents: fresh.changeInEstimateCents,
    endingReserveCents: fresh.endingReserveCents,
    vendorRecoveryReceivableCents: fresh.vendorRecoveryReceivableCents,
    asc606DeferredSoldCents: fresh.asc606Extended.deferredSoldCents,
    totalDebitsCents: fresh.totalDebitsCents,
    totalCreditsCents: fresh.totalCreditsCents,
    preparedBy: rec.preparedBy,
    certifiedBy: actorLabel(actor),
    notes: String(input.notes || 'ASC 460-10 / IAS 37 Period Close Attestation').trim(),
  });

  Object.assign(rec, fresh, {
    status: 'CERTIFIED_LOCKED',
    locked: true,
    certifiedBy: actorLabel(actor),
    certifiedById: actorIdentity(actor),
    certifiedAt: cert.issuedAt,
    certificate: cert,
  });

  appendAudit(state, {
    action: 'reserve.period_certified_locked',
    actor,
    targetId: period,
    details: { endingReserveCents: rec.endingReserveCents, kid: cert.kid },
  });
  return rec;
}

function requestWaiver(state, actor, input) {
  if (!Array.isArray(state.waivers)) state.waivers = [];
  const waiverType = String(input.waiverType || 'GOODWILL_OUT_OF_WARRANTY').toUpperCase();
  const reason = String(input.reason || '').trim();
  if (!reason) {
    const err = new Error('Waiver justification reason is required');
    err.status = 400;
    err.code = 'INVALID_WAIVER_INPUT';
    throw err;
  }

  const waiver = {
    id: input.id || randomId('waiv'),
    waiverType,
    serialNumber: input.serialNumber ? String(input.serialNumber).trim().toUpperCase() : null,
    claimId: input.claimId || null,
    policyId: input.policyId || null,
    lotCode: input.lotCode ? String(input.lotCode).trim().toUpperCase() : null,
    reason,
    maxCapCents: Number(toBigIntCents(input.maxCapCents ?? 250000, 'maxCapCents')),
    expiresAt: input.expiresAt || new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(),
    status: 'PENDING',
    requestedBy: actorLabel(actor),
    requestedById: actorIdentity(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedById: null,
    approvedAt: null,
    revokedAt: null,
    certificate: null,
  };

  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    targetId: waiver.id,
    details: { waiverType, serialNumber: waiver.serialNumber, claimId: waiver.claimId, lotCode: waiver.lotCode },
  });
  return waiver;
}

function approveWaiver(state, actor, waiverId) {
  assertNotFrozen(state);
  const w = (state.waivers || []).find((x) => x.id === waiverId);
  if (!w) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (w.status !== 'PENDING') {
    const err = new Error(`Waiver ${w.id} cannot be approved from status ${w.status}`);
    err.status = 409;
    err.code = 'WAIVER_NOT_PENDING';
    throw err;
  }
  if (actorIdentity(actor) === w.requestedById) {
    const err = new Error('Dual-Control SoD: waiver cannot be approved by the requester');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'WFWA1', {
    waiverId: w.id,
    waiverType: w.waiverType,
    serialNumber: w.serialNumber,
    claimId: w.claimId,
    policyId: w.policyId,
    lotCode: w.lotCode,
    maxCapCents: w.maxCapCents,
    expiresAt: w.expiresAt,
    requestedBy: w.requestedBy,
    approvedBy: actorLabel(actor),
  });

  w.status = 'APPROVED';
  w.approvedBy = actorLabel(actor);
  w.approvedById = actorIdentity(actor);
  w.approvedAt = cert.issuedAt;
  w.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    targetId: w.id,
    details: { waiverType: w.waiverType, kid: cert.kid },
  });
  return w;
}

function revokeWaiver(state, actor, waiverId, reason = 'Revoked by governance') {
  const w = (state.waivers || []).find((x) => x.id === waiverId);
  if (!w) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  w.status = 'REVOKED';
  w.revokedBy = actorLabel(actor);
  w.revokedAt = new Date().toISOString();
  w.revokeReason = String(reason);
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    targetId: w.id,
    details: { reason: w.revokeReason },
  });
  return w;
}

function setGlobalFreeze(state, actor, active, reason = '') {
  if (!state.governance) state.governance = {};
  state.governance.globalFreeze = {
    active: Boolean(active),
    reason: String(reason || (active ? 'Product Recall / CPA Warranty Audit Freeze' : 'Cleared')).trim(),
    updatedBy: actorLabel(actor),
    updatedAt: new Date().toISOString(),
  };
  appendAudit(state, {
    action: active ? 'governance.global_freeze_enabled' : 'governance.global_freeze_cleared',
    actor,
    targetId: 'global_freeze',
    details: { reason: state.governance.globalFreeze.reason },
  });
  return state.governance.globalFreeze;
}

function evaluateWarrantyGate(state, periodKey = '2026-Q3') {
  const blockers = [];
  const warnings = [];
  const freeze = state.governance?.globalFreeze;
  if (freeze && freeze.active) {
    blockers.push({ code: 'GLOBAL_FREEZE_ACTIVE', detail: freeze.reason });
  }

  const rollForward = computeReserveRollForward(state, periodKey);
  if (rollForward.underfunded) {
    blockers.push({
      code: 'RESERVE_UNDERFUNDED',
      detail: `Period ${periodKey} ending reserve (${rollForward.endingReserveCents}) below minimum floor (${rollForward.requiredMinimumReserveCents})`,
    });
  }
  if (!rollForward.locked) {
    warnings.push({ code: 'RESERVE_PERIOD_UNCERTIFIED', detail: `Period ${periodKey} ASC 460 reserve is not yet certified & locked` });
  }

  const periodFraudHolds = (state.claims || []).filter((c) => c.periodKey === periodKey && c.status === 'FRAUD_HOLD');
  if (periodFraudHolds.length > 0) {
    blockers.push({
      code: 'UNRESOLVED_FRAUD_HOLDS',
      detail: `${periodFraudHolds.length} claim(s) quarantined in FRAUD_HOLD for period ${periodKey}`,
    });
  }

  const lotHealth = computeLotHealth(state, { maxPeriodKey: periodKey });
  const unwaivedEpidemicLots = lotHealth.filter((lot) => {
    if (!lot.epidemicAlert) return false;
    const waived = (state.waivers || []).some(
      (w) => w.status === 'APPROVED' && w.waiverType === 'EPIDEMIC_LOT_REMEDIATION' && w.lotCode === lot.lotCode
    );
    return !waived;
  });
  if (unwaivedEpidemicLots.length > 0) {
    blockers.push({
      code: 'UNREMEDIATED_EPIDEMIC_LOT',
      detail: `${unwaivedEpidemicLots.length} lot(s) exceed epidemic defect threshold: ${unwaivedEpidemicLots.map((l) => l.lotCode).join(', ')}`,
    });
  }

  const rmaMetrics = computeRmaMetrics(state);
  if (rmaMetrics.staleOpenCount > 0) {
    warnings.push({ code: 'STALE_OPEN_RMAS', detail: `${rmaMetrics.staleOpenCount} RMA claim(s) open > 14 days` });
  }

  const status = blockers.length === 0 ? 'PASS' : 'BLOCKED';
  return {
    periodKey,
    status,
    passed: status === 'PASS',
    blockerCount: blockers.length,
    warningCount: warnings.length,
    blockers,
    warnings,
    reserveSummary: {
      endingReserveCents: rollForward.endingReserveCents,
      vendorRecoveryReceivableCents: rollForward.vendorRecoveryReceivableCents,
      netEconomicExposureCents: rollForward.netEconomicExposureCents,
      locked: rollForward.locked,
    },
    evaluatedAt: new Date().toISOString(),
  };
}

function runPostureRadar(state, actor, options = {}) {
  if (!state.governance) state.governance = {};
  const lastRun = state.governance.lastRadarRunAt ? Date.parse(state.governance.lastRadarRunAt) : 0;
  const now = Date.now();
  if (!options.force && lastRun && now - lastRun < RADAR_COOLDOWN_MS) {
    const remainingSec = Math.ceil((RADAR_COOLDOWN_MS - (now - lastRun)) / 1000);
    const err = new Error(`Posture radar cooldown active (${remainingSec}s remaining); pass force: true to override`);
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    throw err;
  }

  const periodKey = String(options.periodKey || '2026-Q3');
  const gate = evaluateWarrantyGate(state, periodKey);
  const rmaMetrics = computeRmaMetrics(state);
  const lots = computeLotHealth(state, { maxPeriodKey: periodKey });

  const score = Math.max(
    0,
    100 - gate.blockerCount * 22 - gate.warningCount * 6 - (rmaMetrics.ntfRateBps > 2000 ? 8 : 0)
  );
  const grade = score >= 90 ? 'A' : (score >= 75 ? 'B' : (score >= 60 ? 'C' : 'D'));

  const cert = signCertificate(state, 'WFPS1', {
    periodKey,
    postureScore: score,
    grade,
    gateStatus: gate.status,
    blockerCount: gate.blockerCount,
    warningCount: gate.warningCount,
    totalSerials: (state.serials || []).length,
    totalClaims: rmaMetrics.totalClaims,
    ntfRateBps: rmaMetrics.ntfRateBps,
    epidemicLotCount: lots.filter((l) => l.epidemicAlert).length,
    endingReserveCents: gate.reserveSummary.endingReserveCents,
    runBy: actorLabel(actor),
  });

  state.governance.lastRadarRunAt = cert.issuedAt;
  state.governance.latestPosture = {
    periodKey,
    score,
    grade,
    gate,
    rmaMetrics,
    epidemicLots: lots.filter((l) => l.epidemicAlert),
    certificate: cert,
  };

  appendAudit(state, {
    action: 'radar.posture_swept',
    actor,
    targetId: periodKey,
    details: { score, grade, gateStatus: gate.status, kid: cert.kid },
  });
  return state.governance.latestPosture;
}

module.exports = {
  RADAR_COOLDOWN_MS,
  computeReserveRollForward,
  prepareReservePeriod,
  certifyAndLockReservePeriod,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  setGlobalFreeze,
  evaluateWarrantyGate,
  runPostureRadar,
};
