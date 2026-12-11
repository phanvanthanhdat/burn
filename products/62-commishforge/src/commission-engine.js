'use strict';

const {
  genId,
  nowIso,
  sha256Hex,
  canonicalJson,
  signCertificate,
  appendAudit
} = require('./security');

const VALID_MODELS = new Set(['marginal_tiered', 'cliff_retroactive', 'flat_rate']);
const VALID_DRAW_TYPES = new Set(['none', 'recoverable', 'non_recoverable']);
const VALID_PERIOD_CADENCES = new Set(['monthly', 'quarterly', 'annual']);

function assertNotFrozen(state, period) {
  if (state.workspace.globalFreeze) {
    throw Object.assign(
      new Error(`Workspace payroll freeze active: ${state.workspace.globalFreezeReason || 'Frozen by admin'}`),
      { statusCode: 423, code: 'WORKSPACE_FROZEN' }
    );
  }
  if (period && state.workspace.frozenPeriods && state.workspace.frozenPeriods[period]) {
    throw Object.assign(
      new Error(`Commission period ${period} is frozen: ${state.workspace.frozenPeriods[period].reason}`),
      { statusCode: 423, code: 'PERIOD_FROZEN' }
    );
  }
  const lockedRun = (state.payrollRuns || []).find((r) => r.period === period && r.status === 'locked');
  if (lockedRun) {
    throw Object.assign(
      new Error(`Payroll period ${period} is locked under run ${lockedRun.id}`),
      { statusCode: 423, code: 'PERIOD_LOCKED' }
    );
  }
}

function lintCompPlan(plan) {
  const errors = [];
  const warnings = [];
  if (!plan || typeof plan !== 'object') {
    return { valid: false, errors: ['Plan payload must be an object'], warnings };
  }
  if (!plan.name || String(plan.name).trim().length < 2) {
    errors.push('Plan name must be at least 2 characters');
  }
  if (!VALID_MODELS.has(plan.model)) {
    errors.push(`Unsupported plan model "${plan.model}". Allowed: marginal_tiered, cliff_retroactive, flat_rate`);
  }
  const cadence = plan.quotaCadence || 'quarterly';
  if (!VALID_PERIOD_CADENCES.has(cadence)) {
    errors.push(`Invalid quotaCadence "${cadence}"`);
  }
  const clawbackDays = plan.clawbackWindowDays === undefined ? 90 : Number(plan.clawbackWindowDays);
  if (!Number.isInteger(clawbackDays) || clawbackDays < 0 || clawbackDays > 730) {
    errors.push('clawbackWindowDays must be an integer between 0 and 730');
  }
  const amortMonths = plan.amortizationMonths === undefined ? 36 : Number(plan.amortizationMonths);
  if (!Number.isInteger(amortMonths) || amortMonths < 1 || amortMonths > 120) {
    errors.push('amortizationMonths must be an integer between 1 and 120');
  }
  const drawType = plan.drawType || 'none';
  if (!VALID_DRAW_TYPES.has(drawType)) {
    errors.push(`Invalid drawType "${drawType}"`);
  }
  const drawMonthlyCents = Number(plan.drawMonthlyCents || 0);
  if (!Number.isInteger(drawMonthlyCents) || drawMonthlyCents < 0) {
    errors.push('drawMonthlyCents must be a non-negative integer');
  }
  const drawMonths = Number(plan.drawMonths || 0);
  if (!Number.isInteger(drawMonths) || drawMonths < 0 || drawMonths > 24) {
    errors.push('drawMonths must be an integer between 0 and 24');
  }

  const tiers = Array.isArray(plan.tiers) ? plan.tiers : [];
  if (plan.model === 'flat_rate') {
    const rateBps = Number(plan.baseRateBps);
    if (!Number.isInteger(rateBps) || rateBps <= 0 || rateBps > 5000) {
      errors.push('flat_rate baseRateBps must be an integer between 1 and 5000 (0.01% - 50.00%)');
    }
  } else {
    if (tiers.length === 0) {
      errors.push(`${plan.model} plan requires at least 1 attainment tier`);
    } else {
      let prevMax = -1;
      for (let i = 0; i < tiers.length; i++) {
        const t = tiers[i];
        const minBps = Number(t.minAttainmentBps);
        const maxBps = t.maxAttainmentBps === null || t.maxAttainmentBps === undefined ? null : Number(t.maxAttainmentBps);
        const rateBps = Number(t.rateBps);
        if (!Number.isInteger(minBps) || minBps < 0) {
          errors.push(`Tier ${i + 1}: minAttainmentBps must be a non-negative integer`);
        }
        if (i === 0 && minBps !== 0) {
          errors.push('First attainment tier must start at minAttainmentBps = 0');
        }
        if (i > 0 && minBps !== prevMax) {
          errors.push(`Tier ${i + 1}: minAttainmentBps (${minBps}) must equal previous tier maxAttainmentBps (${prevMax}) for contiguous brackets`);
        }
        if (maxBps !== null) {
          if (!Number.isInteger(maxBps) || maxBps <= minBps) {
            errors.push(`Tier ${i + 1}: maxAttainmentBps (${maxBps}) must be greater than minAttainmentBps (${minBps})`);
          }
          prevMax = maxBps;
        } else {
          if (i !== tiers.length - 1) {
            errors.push(`Tier ${i + 1}: unbounded tier (maxAttainmentBps = null) must be the final tier`);
          }
          prevMax = Number.POSITIVE_INFINITY;
        }
        if (!Number.isInteger(rateBps) || rateBps < 0 || rateBps > 5000) {
          errors.push(`Tier ${i + 1}: rateBps must be an integer between 0 and 5000 (50%)`);
        } else if (rateBps > 3000) {
          warnings.push(`Tier ${i + 1}: rateBps (${rateBps} bps = ${(rateBps / 100).toFixed(2)}%) exceeds 30% CFO threshold`);
        }
      }
      if (tiers[tiers.length - 1].maxAttainmentBps !== null && tiers[tiers.length - 1].maxAttainmentBps !== undefined) {
        warnings.push('Final tier has a hard upper attainment cap; bookings above maxAttainmentBps earn 0%');
      }
    }
  }

  const kickerBps = Number(plan.multiYearKickerBps || 0);
  if (!Number.isInteger(kickerBps) || kickerBps < 0 || kickerBps > 1500) {
    errors.push('multiYearKickerBps must be an integer between 0 and 1500');
  }
  const spiffBonusCents = Number(plan.spiffNewLogoCents || 0);
  if (!Number.isInteger(spiffBonusCents) || spiffBonusCents < 0) {
    errors.push('spiffNewLogoCents must be a non-negative integer');
  }

  // Reject unsafe formula strings if supplied
  const serialized = JSON.stringify(plan);
  if (/\beval\s*\(|\bFunction\s*\(|__proto__|constructor\.prototype/i.test(serialized)) {
    errors.push('Unsafe dynamic code/eval expression detected in plan definition');
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings
  };
}

function createCompPlan(state, input, actor) {
  const lint = lintCompPlan(input);
  if (!lint.valid) {
    throw Object.assign(new Error(`Compensation plan lint failed: ${lint.errors.join('; ')}`), {
      statusCode: 409,
      code: 'PLAN_LINT_BLOCKED',
      details: lint
    });
  }
  const canonicalSpec = {
    name: String(input.name).trim(),
    code: String(input.code || genId('PLAN')).trim().toUpperCase(),
    model: input.model,
    quotaCadence: input.quotaCadence || 'quarterly',
    baseRateBps: input.model === 'flat_rate' ? Number(input.baseRateBps) : null,
    tiers: input.model === 'flat_rate'
      ? []
      : input.tiers.map((t) => ({
          label: String(t.label || `${t.minAttainmentBps / 100}%+`),
          minAttainmentBps: Number(t.minAttainmentBps),
          maxAttainmentBps: t.maxAttainmentBps === null || t.maxAttainmentBps === undefined ? null : Number(t.maxAttainmentBps),
          rateBps: Number(t.rateBps)
        })),
    multiYearMinMonths: Number(input.multiYearMinMonths || 24),
    multiYearKickerBps: Number(input.multiYearKickerBps || 0),
    spiffNewLogoCents: Number(input.spiffNewLogoCents || 0),
    clawbackWindowDays: input.clawbackWindowDays === undefined ? 90 : Number(input.clawbackWindowDays),
    amortizationMonths: input.amortizationMonths === undefined ? 36 : Number(input.amortizationMonths),
    drawType: input.drawType || 'none',
    drawMonthlyCents: Number(input.drawMonthlyCents || 0),
    drawMonths: Number(input.drawMonths || 0),
    managerOverrideBps: Number(input.managerOverrideBps || 0)
  };
  const plan = Object.assign({
    id: genId('plan'),
    version: Number(input.version || 1),
    status: 'active',
    planVersionSha256: sha256Hex(canonicalJson(canonicalSpec)),
    lintWarnings: lint.warnings,
    createdBy: actor && actor.email ? actor.email : 'system',
    createdAt: nowIso()
  }, canonicalSpec);

  state.plans.push(plan);
  appendAudit(state, {
    action: 'plan.created',
    actor,
    resourceType: 'comp_plan',
    resourceId: plan.id,
    details: { code: plan.code, model: plan.model, planVersionSha256: plan.planVersionSha256 }
  });
  return plan;
}

function createRep(state, input, actor) {
  const email = String(input.email || '').trim().toLowerCase();
  const fullName = String(input.fullName || '').trim();
  if (!fullName || !email || !email.includes('@')) {
    throw Object.assign(new Error('Valid fullName and email are required'), { statusCode: 400, code: 'INVALID_REP' });
  }
  if (state.reps.some((r) => r.email === email)) {
    throw Object.assign(new Error(`Rep with email ${email} already exists`), { statusCode: 409, code: 'REP_DUPLICATE' });
  }
  const plan = state.plans.find((p) => p.id === input.planId);
  if (!plan) {
    throw Object.assign(new Error('Assigned compensation plan not found'), { statusCode: 404, code: 'PLAN_NOT_FOUND' });
  }
  const quotaCents = Number(input.periodQuotaCents);
  if (!Number.isInteger(quotaCents) || quotaCents <= 0) {
    throw Object.assign(new Error('periodQuotaCents must be a positive integer'), { statusCode: 400, code: 'INVALID_QUOTA' });
  }
  const rep = {
    id: genId('rep'),
    fullName: fullName.slice(0, 100),
    email,
    roleTitle: String(input.roleTitle || 'Account Executive').slice(0, 60),
    territory: String(input.territory || 'North America').slice(0, 60),
    planId: plan.id,
    planVersionSha256: plan.planVersionSha256,
    managerRepId: input.managerRepId || null,
    baseSalaryCents: Number.isInteger(Number(input.baseSalaryCents)) ? Number(input.baseSalaryCents) : 10000000,
    variableOteCents: Number.isInteger(Number(input.variableOteCents)) ? Number(input.variableOteCents) : 10000000,
    periodQuotaCents: quotaCents,
    startDate: String(input.startDate || nowIso().slice(0, 10)),
    rampMonthIndex: Number.isInteger(Number(input.rampMonthIndex)) ? Number(input.rampMonthIndex) : 0,
    recoverableDrawBalanceCents: Number.isInteger(Number(input.recoverableDrawBalanceCents)) ? Number(input.recoverableDrawBalanceCents) : 0,
    clawbackCarryForwardCents: Number.isInteger(Number(input.clawbackCarryForwardCents)) ? Number(input.clawbackCarryForwardCents) : 0,
    status: 'active',
    createdAt: nowIso()
  };
  state.reps.push(rep);
  appendAudit(state, {
    action: 'rep.created',
    actor,
    resourceType: 'rep',
    resourceId: rep.id,
    details: { email: rep.email, planId: rep.planId, periodQuotaCents: rep.periodQuotaCents }
  });
  return rep;
}

function acknowledgePlan(state, { repId, planId, signerIp = '127.0.0.1' }, actor) {
  const rep = state.reps.find((r) => r.id === repId);
  if (!rep) throw Object.assign(new Error('Rep not found'), { statusCode: 404, code: 'REP_NOT_FOUND' });
  const plan = state.plans.find((p) => p.id === (planId || rep.planId));
  if (!plan) throw Object.assign(new Error('Plan not found'), { statusCode: 404, code: 'PLAN_NOT_FOUND' });

  const existing = state.planAcknowledgments.find(
    (a) => a.repId === rep.id && a.planId === plan.id && a.planVersionSha256 === plan.planVersionSha256
  );
  if (existing) return existing;

  const cert = signCertificate(state, 'CMPA1', {
    repId: rep.id,
    repEmail: rep.email,
    planId: plan.id,
    planCode: plan.code,
    planVersionSha256: plan.planVersionSha256,
    acknowledgedAt: nowIso(),
    signerIp
  });

  const ack = {
    id: genId('ack'),
    repId: rep.id,
    planId: plan.id,
    planVersionSha256: plan.planVersionSha256,
    certId: cert.certId,
    certificateToken: cert.token,
    acknowledgedAt: cert.issuedAt,
    acknowledgedBy: actor && actor.email ? actor.email : rep.email
  };
  state.planAcknowledgments.push(ack);
  state.certificates.push({
    certId: cert.certId,
    prefix: 'CMPA1',
    resourceId: ack.id,
    kid: cert.kid,
    issuedAt: cert.issuedAt,
    token: cert.token
  });
  appendAudit(state, {
    action: 'plan.acknowledged',
    actor: actor || { email: rep.email, role: 'rep' },
    resourceType: 'plan_acknowledgment',
    resourceId: ack.id,
    details: { repId: rep.id, planId: plan.id, certId: cert.certId }
  });
  return ack;
}

function getPriorPeriodCreditedCents(state, repId, period, excludeDealId = null) {
  let total = 0;
  for (const deal of state.deals) {
    if (deal.period !== period || deal.status === 'voided') continue;
    if (excludeDealId && deal.id === excludeDealId) continue;
    for (const alloc of deal.allocations || []) {
      if (alloc.repId === repId && !alloc.isManagerOverride) {
        total += alloc.creditedAcvCents;
      }
    }
  }
  return total;
}

function computePlanCommission({ plan, quotaCents, priorCreditedCents, creditedAcvCents, termMonths = 12, isNewLogo = false }) {
  const safeQuota = Math.max(1, quotaCents);
  const startCents = priorCreditedCents;
  const endCents = priorCreditedCents + creditedAcvCents;
  const priorAttainmentBps = Math.round((startCents * 10000) / safeQuota);
  const newAttainmentBps = Math.round((endCents * 10000) / safeQuota);

  let baseCommissionCents = 0;
  const bracketTrace = [];

  if (plan.model === 'flat_rate') {
    baseCommissionCents = Math.round((creditedAcvCents * plan.baseRateBps) / 10000);
    bracketTrace.push({
      label: 'Flat Rate',
      sliceAcvCents: creditedAcvCents,
      rateBps: plan.baseRateBps,
      commissionCents: baseCommissionCents
    });
  } else if (plan.model === 'marginal_tiered') {
    let remaining = creditedAcvCents;
    let cursor = startCents;
    for (const tier of plan.tiers) {
      if (remaining <= 0) break;
      const tierStartCents = Math.round((safeQuota * tier.minAttainmentBps) / 10000);
      const tierEndCents = tier.maxAttainmentBps === null ? Number.POSITIVE_INFINITY : Math.round((safeQuota * tier.maxAttainmentBps) / 10000);
      if (cursor >= tierEndCents) continue;
      const effectiveStart = Math.max(cursor, tierStartCents);
      const availableInTier = tierEndCents === Number.POSITIVE_INFINITY ? remaining : Math.max(0, tierEndCents - effectiveStart);
      const slice = Math.min(remaining, availableInTier);
      if (slice > 0) {
        const sliceComm = Math.round((slice * tier.rateBps) / 10000);
        baseCommissionCents += sliceComm;
        bracketTrace.push({
          label: tier.label,
          minAttainmentBps: tier.minAttainmentBps,
          maxAttainmentBps: tier.maxAttainmentBps,
          sliceAcvCents: slice,
          rateBps: tier.rateBps,
          commissionCents: sliceComm
        });
        cursor = effectiveStart + slice;
        remaining -= slice;
      }
    }
  } else if (plan.model === 'cliff_retroactive') {
    // Rate corresponding to the new total attainment applies retroactively to the entire credited deal ACV
    let matchedTier = plan.tiers[0];
    for (const tier of plan.tiers) {
      if (newAttainmentBps >= tier.minAttainmentBps) {
        if (tier.maxAttainmentBps === null || newAttainmentBps < tier.maxAttainmentBps) {
          matchedTier = tier;
        } else {
          matchedTier = tier;
        }
      }
    }
    baseCommissionCents = Math.round((creditedAcvCents * matchedTier.rateBps) / 10000);
    bracketTrace.push({
      label: `${matchedTier.label} (Cliff Retroactive)`,
      minAttainmentBps: matchedTier.minAttainmentBps,
      maxAttainmentBps: matchedTier.maxAttainmentBps,
      sliceAcvCents: creditedAcvCents,
      rateBps: matchedTier.rateBps,
      commissionCents: baseCommissionCents
    });
  }

  let multiYearKickerCents = 0;
  if (plan.multiYearKickerBps > 0 && termMonths >= (plan.multiYearMinMonths || 24)) {
    multiYearKickerCents = Math.round((creditedAcvCents * plan.multiYearKickerBps) / 10000);
  }
  const spiffCents = isNewLogo && plan.spiffNewLogoCents > 0 ? plan.spiffNewLogoCents : 0;
  const totalCommissionCents = baseCommissionCents + multiYearKickerCents + spiffCents;

  return {
    priorCreditedCents: startCents,
    newCreditedCents: endCents,
    priorAttainmentBps,
    newAttainmentBps,
    baseCommissionCents,
    multiYearKickerCents,
    spiffCents,
    totalCommissionCents,
    bracketTrace
  };
}

function allocateSplitAcv(acvCents, primarySplits) {
  const totalBps = primarySplits.reduce((acc, s) => acc + s.splitBps, 0);
  if (totalBps > 10000) {
    throw Object.assign(
      new Error(`Primary credit splits sum to ${totalBps} bps (> 10,000 bps / 100%)`),
      { statusCode: 400, code: 'SPLIT_EXCEEDS_100_PERCENT' }
    );
  }
  // Exact integer allocation with largest-remainder cent reconciliation when splits sum to 10,000 bps
  const raw = primarySplits.map((s) => {
    const exact = (acvCents * s.splitBps) / 10000;
    const floored = Math.floor(exact);
    return { split: s, floored, frac: exact - floored };
  });
  if (totalBps === 10000) {
    let remainder = acvCents - raw.reduce((acc, r) => acc + r.floored, 0);
    const ordered = raw.slice().sort((a, b) => b.frac - a.frac);
    for (let i = 0; i < remainder; i++) {
      ordered[i % ordered.length].floored += 1;
    }
  }
  return raw.map((r) => ({ split: r.split, creditedAcvCents: r.floored }));
}

function ingestDeal(state, input, actor) {
  const idempKey = input.idempotencyKey ? String(input.idempotencyKey).trim() : null;
  if (idempKey && state.idempotencyKeys[idempKey]) {
    const existing = state.deals.find((d) => d.id === state.idempotencyKeys[idempKey]);
    if (existing) return { deal: existing, deduplicated: true };
  }

  const period = String(input.period || '').trim();
  if (!/^\d{4}-\d{2}$/.test(period)) {
    throw Object.assign(new Error('period must be formatted as YYYY-MM'), { statusCode: 400, code: 'INVALID_PERIOD' });
  }
  assertNotFrozen(state, period);

  const acvCents = Number(input.acvCents);
  if (!Number.isInteger(acvCents) || acvCents <= 0) {
    throw Object.assign(new Error('acvCents must be a positive integer'), { statusCode: 400, code: 'INVALID_ACV' });
  }
  const termMonths = Number.isInteger(Number(input.termMonths)) && Number(input.termMonths) > 0 ? Number(input.termMonths) : 12;
  const closeDate = String(input.closeDate || `${period}-15`);
  const customerName = String(input.customerName || 'Enterprise Customer').trim().slice(0, 120);
  const customerId = String(input.customerId || genId('cust')).trim();
  const isNewLogo = Boolean(input.isNewLogo);

  const rawSplits = Array.isArray(input.splits) && input.splits.length > 0
    ? input.splits
    : (input.repId ? [{ repId: input.repId, splitBps: 10000, role: 'primary' }] : []);

  if (rawSplits.length === 0) {
    throw Object.assign(new Error('At least one rep split is required'), { statusCode: 400, code: 'SPLITS_REQUIRED' });
  }

  const primarySplits = [];
  const overlaySplits = [];
  for (const s of rawSplits) {
    const rep = state.reps.find((r) => r.id === s.repId);
    if (!rep) throw Object.assign(new Error(`Rep ${s.repId} not found`), { statusCode: 404, code: 'REP_NOT_FOUND' });
    const bps = Number(s.splitBps);
    if (!Number.isInteger(bps) || bps <= 0 || bps > 10000) {
      throw Object.assign(new Error('Each splitBps must be an integer between 1 and 10000'), { statusCode: 400, code: 'INVALID_SPLIT_BPS' });
    }
    const item = { repId: rep.id, splitBps: bps, role: s.role === 'overlay' ? 'overlay' : 'primary' };
    if (item.role === 'overlay') overlaySplits.push(item);
    else primarySplits.push(item);
  }

  const primaryAllocated = allocateSplitAcv(acvCents, primarySplits);
  const overlayAllocated = overlaySplits.map((s) => ({
    split: s,
    creditedAcvCents: Math.round((acvCents * s.splitBps) / 10000)
  }));

  const dealId = genId('deal');
  const allocations = [];
  const processedManagers = new Set();

  for (const item of [...primaryAllocated, ...overlayAllocated]) {
    const rep = state.reps.find((r) => r.id === item.split.repId);
    const plan = state.plans.find((p) => p.id === rep.planId);
    const priorCredited = getPriorPeriodCreditedCents(state, rep.id, period);
    const calc = computePlanCommission({
      plan,
      quotaCents: rep.periodQuotaCents,
      priorCreditedCents: priorCredited,
      creditedAcvCents: item.creditedAcvCents,
      termMonths,
      isNewLogo: isNewLogo && item.split.role === 'primary'
    });
    allocations.push({
      repId: rep.id,
      repName: rep.fullName,
      planId: plan.id,
      planCode: plan.code,
      role: item.split.role,
      isManagerOverride: false,
      splitBps: item.split.splitBps,
      creditedAcvCents: item.creditedAcvCents,
      priorAttainmentBps: calc.priorAttainmentBps,
      newAttainmentBps: calc.newAttainmentBps,
      baseCommissionCents: calc.baseCommissionCents,
      multiYearKickerCents: calc.multiYearKickerCents,
      spiffCents: calc.spiffCents,
      totalCommissionCents: calc.totalCommissionCents,
      amortizationMonths: plan.amortizationMonths,
      clawbackWindowDays: plan.clawbackWindowDays,
      bracketTrace: calc.bracketTrace
    });

    // Manager override roll-up credit if rep has an active manager whose plan specifies managerOverrideBps
    if (item.split.role === 'primary' && rep.managerRepId && !processedManagers.has(rep.managerRepId)) {
      const mgr = state.reps.find((r) => r.id === rep.managerRepId);
      const mgrPlan = mgr ? state.plans.find((p) => p.id === mgr.planId) : null;
      if (mgr && mgrPlan && mgrPlan.managerOverrideBps > 0) {
        processedManagers.add(mgr.id);
        const overrideComm = Math.round((acvCents * mgrPlan.managerOverrideBps) / 10000);
        allocations.push({
          repId: mgr.id,
          repName: mgr.fullName,
          planId: mgrPlan.id,
          planCode: mgrPlan.code,
          role: 'manager_override',
          isManagerOverride: true,
          splitBps: mgrPlan.managerOverrideBps,
          creditedAcvCents: acvCents,
          priorAttainmentBps: 0,
          newAttainmentBps: 0,
          baseCommissionCents: overrideComm,
          multiYearKickerCents: 0,
          spiffCents: 0,
          totalCommissionCents: overrideComm,
          amortizationMonths: mgrPlan.amortizationMonths,
          clawbackWindowDays: mgrPlan.clawbackWindowDays,
          bracketTrace: [{ label: 'Manager Override', sliceAcvCents: acvCents, rateBps: mgrPlan.managerOverrideBps, commissionCents: overrideComm }]
        });
      }
    }
  }

  const totalCommissionCents = allocations.reduce((acc, a) => acc + a.totalCommissionCents, 0);
  const deal = {
    id: dealId,
    externalDealId: String(input.externalDealId || dealId),
    customerId,
    customerName,
    period,
    closeDate,
    acvCents,
    termMonths,
    isNewLogo,
    status: 'booked',
    allocations,
    totalCommissionCents,
    createdBy: actor && actor.email ? actor.email : 'system',
    createdAt: nowIso()
  };

  state.deals.push(deal);
  if (idempKey) state.idempotencyKeys[idempKey] = deal.id;

  appendAudit(state, {
    action: 'deal.ingested',
    actor,
    resourceType: 'deal',
    resourceId: deal.id,
    details: { period, customerName, acvCents, totalCommissionCents, splitsCount: allocations.length }
  });
  return { deal, deduplicated: false };
}

function simulateDeal(state, input) {
  const rep = state.reps.find((r) => r.id === input.repId);
  if (!rep) throw Object.assign(new Error('Rep not found'), { statusCode: 404, code: 'REP_NOT_FOUND' });
  const plan = state.plans.find((p) => p.id === rep.planId);
  const period = String(input.period || nowIso().slice(0, 7));
  const acvCents = Number(input.acvCents);
  if (!Number.isInteger(acvCents) || acvCents <= 0) {
    throw Object.assign(new Error('acvCents must be a positive integer'), { statusCode: 400, code: 'INVALID_ACV' });
  }
  const splitBps = Number.isInteger(Number(input.splitBps)) ? Number(input.splitBps) : 10000;
  const creditedAcvCents = Math.round((acvCents * splitBps) / 10000);
  const priorCredited = getPriorPeriodCreditedCents(state, rep.id, period);
  const calc = computePlanCommission({
    plan,
    quotaCents: rep.periodQuotaCents,
    priorCreditedCents: priorCredited,
    creditedAcvCents,
    termMonths: Number(input.termMonths || 12),
    isNewLogo: Boolean(input.isNewLogo)
  });
  return {
    repId: rep.id,
    repName: rep.fullName,
    planCode: plan.code,
    period,
    quotaCents: rep.periodQuotaCents,
    dealAcvCents: acvCents,
    splitBps,
    creditedAcvCents,
    calculation: calc
  };
}

function recordClawback(state, input, actor) {
  const deal = state.deals.find((d) => d.id === input.dealId);
  if (!deal) throw Object.assign(new Error('Deal not found'), { statusCode: 404, code: 'DEAL_NOT_FOUND' });
  const clawbackPeriod = String(input.period || deal.period);
  assertNotFrozen(state, clawbackPeriod);

  const churnDate = String(input.churnDate || nowIso().slice(0, 10));
  const refundRatioBps = Number.isInteger(Number(input.refundRatioBps)) ? Number(input.refundRatioBps) : 10000;
  if (refundRatioBps <= 0 || refundRatioBps > 10000) {
    throw Object.assign(new Error('refundRatioBps must be between 1 and 10000'), { statusCode: 400, code: 'INVALID_REFUND_RATIO' });
  }

  const closeMs = Date.parse(`${deal.closeDate}T00:00:00Z`);
  const churnMs = Date.parse(`${churnDate}T00:00:00Z`);
  const daysElapsed = Math.max(0, Math.floor((churnMs - closeMs) / (24 * 3600 * 1000)));

  const repDeductions = [];
  let totalClawbackCents = 0;

  for (const alloc of deal.allocations) {
    const windowDays = Number.isInteger(alloc.clawbackWindowDays) ? alloc.clawbackWindowDays : state.workspace.defaultClawbackDays;
    const withinWindow = daysElapsed <= windowDays || Boolean(input.overrideWindow);
    const deductionCents = withinWindow ? Math.round((alloc.totalCommissionCents * refundRatioBps) / 10000) : 0;
    repDeductions.push({
      repId: alloc.repId,
      repName: alloc.repName,
      originalCommissionCents: alloc.totalCommissionCents,
      clawbackWindowDays: windowDays,
      daysElapsed,
      withinWindow,
      deductionCents
    });
    totalClawbackCents += deductionCents;
  }

  const clawback = {
    id: genId('clw'),
    dealId: deal.id,
    customerName: deal.customerName,
    period: clawbackPeriod,
    churnDate,
    daysElapsed,
    refundRatioBps,
    reason: String(input.reason || 'Customer churn / invoice refund within clawback window').slice(0, 200),
    repDeductions,
    totalClawbackCents,
    waived: false,
    createdBy: actor && actor.email ? actor.email : 'system',
    createdAt: nowIso()
  };
  state.clawbacks.push(clawback);
  if (totalClawbackCents > 0) {
    deal.status = refundRatioBps === 10000 ? 'clawed_back' : 'partially_clawed_back';
  }
  appendAudit(state, {
    action: 'clawback.recorded',
    actor,
    resourceType: 'clawback',
    resourceId: clawback.id,
    details: { dealId: deal.id, period: clawbackPeriod, daysElapsed, totalClawbackCents }
  });
  return clawback;
}

function getRepAttainmentSummary(state, repId, period) {
  const rep = state.reps.find((r) => r.id === repId);
  if (!rep) return null;
  const plan = state.plans.find((p) => p.id === rep.planId);
  const creditedAcvCents = getPriorPeriodCreditedCents(state, rep.id, period);
  const attainmentBps = Math.round((creditedAcvCents * 10000) / Math.max(1, rep.periodQuotaCents));
  let earnedCommissionCents = 0;
  let dealCount = 0;
  for (const d of state.deals) {
    if (d.period !== period || d.status === 'voided') continue;
    for (const a of d.allocations) {
      if (a.repId === rep.id) {
        earnedCommissionCents += a.totalCommissionCents;
        if (!a.isManagerOverride) dealCount += 1;
      }
    }
  }
  let clawbackCents = 0;
  for (const c of state.clawbacks) {
    if (c.period !== period || c.waived) continue;
    for (const d of c.repDeductions) {
      if (d.repId === rep.id) clawbackCents += d.deductionCents;
    }
  }
  const acknowledged = state.planAcknowledgments.some(
    (a) => a.repId === rep.id && a.planId === rep.planId && a.planVersionSha256 === plan.planVersionSha256
  );
  return {
    repId: rep.id,
    fullName: rep.fullName,
    email: rep.email,
    roleTitle: rep.roleTitle,
    territory: rep.territory,
    planId: plan ? plan.id : null,
    planCode: plan ? plan.code : null,
    planAcknowledged: acknowledged,
    period,
    quotaCents: rep.periodQuotaCents,
    creditedAcvCents,
    attainmentBps,
    dealCount,
    earnedCommissionCents,
    clawbackCents,
    recoverableDrawBalanceCents: rep.recoverableDrawBalanceCents,
    clawbackCarryForwardCents: rep.clawbackCarryForwardCents
  };
}

module.exports = {
  assertNotFrozen,
  lintCompPlan,
  createCompPlan,
  createRep,
  acknowledgePlan,
  getPriorPeriodCreditedCents,
  computePlanCommission,
  allocateSplitAcv,
  ingestDeal,
  simulateDeal,
  recordClawback,
  getRepAttainmentSummary
};
