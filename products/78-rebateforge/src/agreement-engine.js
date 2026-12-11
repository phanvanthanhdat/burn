'use strict';

const crypto = require('node:crypto');
const { appendAudit, signCertificate, actorLabel, actorIdentity } = require('./security');

const VALID_REBATE_TYPES = new Set([
  'RETROACTIVE_TIER',
  'MARGINAL_TIER',
  'YOY_GROWTH',
  'PER_UNIT_FIXED',
  'SPA_BILLBACK',
]);

const VALID_CURRENCIES = new Set(['USD', 'EUR', 'GBP', 'SGD', 'VND', 'JPY', 'CAD', 'AUD']);

function mulBpsRound(centsNum, bpsNum) {
  const amount = BigInt(Math.round(Number(centsNum || 0)));
  const bps = BigInt(Math.round(Number(bpsNum || 0)));
  if (amount === 0n || bps === 0n) return 0;
  const prod = amount * bps;
  const sign = prod < 0n ? -1n : 1n;
  const absProd = prod < 0n ? -prod : prod;
  const rounded = (absProd + 5000n) / 10000n;
  return Number(sign * rounded);
}

function ratioBps(num, den) {
  const n = BigInt(Math.round(Number(num || 0)));
  const d = BigInt(Math.round(Number(den || 0)));
  if (d <= 0n) return 0;
  const sign = n < 0n ? -1n : 1n;
  const absN = n < 0n ? -n : n;
  return Number(sign * ((absN * 10000n + d / 2n) / d));
}

function registerPartner(state, input, actor = 'system') {
  if (!Array.isArray(state.partners)) state.partners = [];
  const name = String(input.name || '').trim();
  if (!name) {
    const err = new Error('Partner name is required');
    err.status = 400;
    err.code = 'MISSING_PARTNER_NAME';
    throw err;
  }
  const region = String(input.region || 'NA').trim().toUpperCase();
  const tier = String(input.tier || 'GOLD').trim().toUpperCase();
  const currency = String(input.currency || 'USD').trim().toUpperCase();
  if (!VALID_CURRENCIES.has(currency)) {
    const err = new Error(`Unsupported currency: ${currency}`);
    err.status = 400;
    err.code = 'INVALID_CURRENCY';
    throw err;
  }

  const partner = {
    id: input.id || `prt_${crypto.randomBytes(5).toString('hex')}`,
    code: String(input.code || `PRT-${crypto.randomBytes(3).toString('hex').toUpperCase()}`).trim(),
    name,
    type: String(input.type || 'DISTRIBUTOR').trim().toUpperCase(),
    region,
    country: String(input.country || 'US').trim().toUpperCase(),
    tier,
    currency,
    taxId: String(input.taxId || '').trim(),
    contactEmail: String(input.contactEmail || '').trim(),
    paymentTermsDays: Number.isFinite(Number(input.paymentTermsDays)) ? Number(input.paymentTermsDays) : 30,
    priorYearBaselineCents: Math.max(0, Math.round(Number(input.priorYearBaselineCents || 0))),
    status: 'ACTIVE',
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  if (state.partners.some((p) => p.id === partner.id)) {
    const err = new Error(`Partner already exists: ${partner.id}`);
    err.status = 409;
    err.code = 'PARTNER_EXISTS';
    throw err;
  }

  state.partners.push(partner);
  appendAudit(state, {
    action: 'partner.registered',
    actor,
    partnerId: partner.id,
    targetId: partner.id,
    details: { name: partner.name, region: partner.region, tier: partner.tier, currency: partner.currency },
  });
  return partner;
}

function lintAgreement(input) {
  const errors = [];
  const warnings = [];
  const rebateType = String(input.rebateType || '').trim().toUpperCase();

  if (!VALID_REBATE_TYPES.has(rebateType)) {
    errors.push({ code: 'INVALID_REBATE_TYPE', message: `Unsupported rebateType: ${rebateType || 'missing'}` });
  }
  const currency = String(input.currency || 'USD').trim().toUpperCase();
  if (!VALID_CURRENCIES.has(currency)) {
    errors.push({ code: 'INVALID_CURRENCY', message: `Unsupported currency: ${currency}` });
  }
  const startDate = String(input.effectiveFrom || '').trim();
  const endDate = String(input.effectiveTo || '').trim();
  if (!startDate || !endDate || Number.isNaN(Date.parse(startDate)) || Number.isNaN(Date.parse(endDate))) {
    errors.push({ code: 'INVALID_DATE_RANGE', message: 'Valid ISO effectiveFrom and effectiveTo dates are required' });
  } else if (Date.parse(startDate) >= Date.parse(endDate)) {
    errors.push({ code: 'INVERTED_DATE_RANGE', message: 'effectiveFrom must be strictly earlier than effectiveTo' });
  }

  if (input.maxPayoutCents !== null && input.maxPayoutCents !== undefined) {
    const cap = Number(input.maxPayoutCents);
    if (!Number.isInteger(cap) || cap <= 0) {
      errors.push({ code: 'INVALID_MAX_PAYOUT_CAP', message: 'maxPayoutCents must be a positive integer if specified' });
    }
  }

  const constraintBps = Number(input.asc606ConstraintBps || 0);
  if (!Number.isInteger(constraintBps) || constraintBps < 0 || constraintBps > 5000) {
    errors.push({ code: 'INVALID_ASC606_CONSTRAINT', message: 'asc606ConstraintBps must be an integer between 0 and 5000' });
  }

  if (rebateType === 'RETROACTIVE_TIER' || rebateType === 'MARGINAL_TIER') {
    const tiers = Array.isArray(input.tiers) ? input.tiers : [];
    if (tiers.length === 0) {
      errors.push({ code: 'EMPTY_TIERS', message: `${rebateType} requires at least one tier slab` });
    } else {
      let prevMin = -1;
      let prevRate = -1;
      for (let i = 0; i < tiers.length; i++) {
        const t = tiers[i];
        const minCents = Number(t.minCents);
        const maxCents = t.maxCents === null || t.maxCents === undefined ? null : Number(t.maxCents);
        const rateBps = Number(t.rateBps);
        if (!Number.isInteger(minCents) || minCents < 0) {
          errors.push({ code: 'INVALID_TIER_MIN', message: `Tier #${i + 1} minCents must be a non-negative integer` });
        }
        if (maxCents !== null && (!Number.isInteger(maxCents) || maxCents <= minCents)) {
          errors.push({ code: 'INVERTED_TIER_BOUNDS', message: `Tier #${i + 1} maxCents must exceed minCents` });
        }
        if (prevMin >= 0 && minCents <= prevMin) {
          errors.push({
            code: 'OVERLAPPING_OR_UNSORTED_TIERS',
            message: `Tier #${i + 1} minCents (${minCents}) must strictly increase above prior tier (${prevMin})`,
          });
        }
        if (i > 0 && tiers[i - 1].maxCents !== null && tiers[i - 1].maxCents !== undefined) {
          const prevMax = Number(tiers[i - 1].maxCents);
          if (minCents < prevMax) {
            errors.push({
              code: 'OVERLAPPING_TIER_RANGE',
              message: `Tier #${i + 1} minCents (${minCents}) overlaps prior tier maxCents (${prevMax})`,
            });
          } else if (minCents > prevMax) {
            warnings.push({
              code: 'TIER_GAP_WARNING',
              message: `Gap detected between tier #${i} maxCents (${prevMax}) and tier #${i + 1} minCents (${minCents})`,
            });
          }
        }
        if (!Number.isInteger(rateBps) || rateBps < 0 || rateBps > 5000) {
          errors.push({
            code: 'RATE_BPS_OUT_OF_RANGE',
            message: `Tier #${i + 1} rateBps (${rateBps}) must be an integer between 0 and 5000 (0%–50%)`,
          });
        } else if (rateBps < prevRate) {
          warnings.push({
            code: 'REGRESSIVE_TIER_RATE',
            message: `Tier #${i + 1} rateBps (${rateBps}) is lower than prior tier (${prevRate})`,
          });
        }
        if (rebateType === 'RETROACTIVE_TIER' && rateBps >= 1500) {
          warnings.push({
            code: 'HIGH_RETROACTIVE_CLIFF_RISK',
            message: `Retroactive tier #${i + 1} at ${rateBps} bps carries steep cliff margin liability`,
          });
        }
        prevMin = minCents;
        prevRate = rateBps;
      }
    }
  } else if (rebateType === 'YOY_GROWTH') {
    const baselineCents = Number(input.baselineCents);
    const targetGrowthBps = Number(input.targetGrowthBps);
    const kickerRateBps = Number(input.kickerRateBps);
    if (!Number.isInteger(baselineCents) || baselineCents <= 0) {
      errors.push({ code: 'INVALID_YOY_BASELINE', message: 'YOY_GROWTH requires positive integer baselineCents' });
    }
    if (!Number.isInteger(targetGrowthBps) || targetGrowthBps <= 0 || targetGrowthBps > 20000) {
      errors.push({ code: 'INVALID_GROWTH_TARGET', message: 'targetGrowthBps must be between 1 and 20000' });
    }
    if (!Number.isInteger(kickerRateBps) || kickerRateBps <= 0 || kickerRateBps > 5000) {
      errors.push({ code: 'INVALID_KICKER_RATE', message: 'kickerRateBps must be between 1 and 5000' });
    }
  } else if (rebateType === 'PER_UNIT_FIXED') {
    const perUnitCents = Number(input.perUnitCents);
    if (!Number.isInteger(perUnitCents) || perUnitCents <= 0) {
      errors.push({ code: 'INVALID_PER_UNIT_CENTS', message: 'PER_UNIT_FIXED requires positive integer perUnitCents' });
    }
  } else if (rebateType === 'SPA_BILLBACK') {
    const spaItems = Array.isArray(input.spaItems) ? input.spaItems : [];
    if (spaItems.length === 0) {
      errors.push({ code: 'EMPTY_SPA_ITEMS', message: 'SPA_BILLBACK requires at least one authorized SKU item' });
    }
    for (let i = 0; i < spaItems.length; i++) {
      const item = spaItems[i];
      if (!String(item.sku || '').trim()) {
        errors.push({ code: 'MISSING_SPA_SKU', message: `SPA item #${i + 1} missing sku` });
      }
      const std = Number(item.standardWholesaleCents);
      const auth = Number(item.spaAuthorizedCents);
      const maxUnits = Number(item.maxUnits);
      if (!Number.isInteger(std) || !Number.isInteger(auth) || auth < 0 || auth >= std) {
        errors.push({
          code: 'INVALID_SPA_PRICING',
          message: `SPA item #${i + 1} requires spaAuthorizedCents < standardWholesaleCents`,
        });
      }
      if (!Number.isInteger(maxUnits) || maxUnits <= 0) {
        errors.push({ code: 'INVALID_SPA_MAX_UNITS', message: `SPA item #${i + 1} requires positive integer maxUnits` });
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

function createAgreement(state, input, actor = 'system') {
  if (!Array.isArray(state.agreements)) state.agreements = [];
  if (state.governance && state.governance.auditFreeze && state.governance.auditFreeze.active) {
    const err = new Error('Global finance audit freeze is active; new agreements are blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const partner = (state.partners || []).find((p) => p.id === input.partnerId);
  if (!partner) {
    const err = new Error(`Partner not found: ${input.partnerId}`);
    err.status = 404;
    err.code = 'PARTNER_NOT_FOUND';
    throw err;
  }

  const lint = lintAgreement(input);
  if (!lint.valid) {
    const err = new Error(`Agreement failed static linter: ${lint.errors.map((e) => e.code).join(', ')}`);
    err.status = 409;
    err.code = 'AGREEMENT_LINT_FAILED';
    err.details = lint;
    throw err;
  }

  const agreement = {
    id: input.id || `agr_${crypto.randomBytes(5).toString('hex')}`,
    partnerId: partner.id,
    name: String(input.name || `${partner.name} ${input.rebateType} Program`).trim(),
    period: String(input.period || '2026-Q4').trim(),
    rebateType: String(input.rebateType).trim().toUpperCase(),
    currency: String(input.currency || partner.currency || 'USD').trim().toUpperCase(),
    effectiveFrom: String(input.effectiveFrom).trim(),
    effectiveTo: String(input.effectiveTo).trim(),
    tiers: Array.isArray(input.tiers)
      ? input.tiers.map((t) => ({
          label: String(t.label || '').trim() || `Tier ${t.minCents}`,
          minCents: Number(t.minCents),
          maxCents: t.maxCents === null || t.maxCents === undefined ? null : Number(t.maxCents),
          rateBps: Number(t.rateBps),
        }))
      : [],
    baselineCents: Number(input.baselineCents || partner.priorYearBaselineCents || 0),
    targetGrowthBps: Number(input.targetGrowthBps || 0),
    kickerRateBps: Number(input.kickerRateBps || 0),
    kickerAppliesTo: String(input.kickerAppliesTo || 'INCREMENTAL').trim().toUpperCase(), // INCREMENTAL | ALL_VOLUME
    perUnitCents: Number(input.perUnitCents || 0),
    spaItems: Array.isArray(input.spaItems)
      ? input.spaItems.map((it) => ({
          sku: String(it.sku).trim().toUpperCase(),
          authorizedEndCustomer: String(it.authorizedEndCustomer || '*').trim(),
          standardWholesaleCents: Number(it.standardWholesaleCents),
          spaAuthorizedCents: Number(it.spaAuthorizedCents),
          maxUnits: Number(it.maxUnits),
        }))
      : [],
    eligibleSkus: Array.isArray(input.eligibleSkus)
      ? input.eligibleSkus.map((s) => String(s).trim().toUpperCase())
      : ['*'],
    excludedSkus: Array.isArray(input.excludedSkus)
      ? input.excludedSkus.map((s) => String(s).trim().toUpperCase())
      : [],
    excludeSpaFromVolume: input.excludeSpaFromVolume !== false,
    maxPayoutCents:
      input.maxPayoutCents !== null && input.maxPayoutCents !== undefined ? Number(input.maxPayoutCents) : null,
    asc606ConstraintBps: Number(input.asc606ConstraintBps || 0),
    status: 'DRAFT',
    lintWarnings: lint.warnings,
    createdBy: actorLabel(actor),
    createdByIdentity: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    signedBy: null,
    signedAt: null,
    certificate: null,
  };

  state.agreements.push(agreement);
  appendAudit(state, {
    action: 'agreement.created',
    actor,
    partnerId: partner.id,
    targetId: agreement.id,
    details: {
      name: agreement.name,
      rebateType: agreement.rebateType,
      period: agreement.period,
      warnings: lint.warnings.length,
    },
  });
  return agreement;
}

function signAgreement(state, agreementId, actor = 'system', notes = '') {
  if (state.governance && state.governance.auditFreeze && state.governance.auditFreeze.active) {
    const err = new Error('Global finance audit freeze is active; agreement signing is blocked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const agreement = (state.agreements || []).find((a) => a.id === agreementId);
  if (!agreement) {
    const err = new Error(`Agreement not found: ${agreementId}`);
    err.status = 404;
    err.code = 'AGREEMENT_NOT_FOUND';
    throw err;
  }
  if (agreement.status === 'ACTIVE') {
    const err = new Error(`Agreement ${agreementId} is already signed and active`);
    err.status = 409;
    err.code = 'AGREEMENT_ALREADY_ACTIVE';
    throw err;
  }
  const signerId = actorIdentity(actor);
  if (agreement.createdByIdentity && agreement.createdByIdentity === signerId) {
    const err = new Error('Segregation of Duties violation: agreement creator cannot self-approve/sign');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  agreement.status = 'ACTIVE';
  agreement.signedBy = actorLabel(actor);
  agreement.signedByIdentity = signerId;
  agreement.signedAt = new Date().toISOString();
  agreement.signNotes = String(notes || '').trim();

  const cert = signCertificate(state, 'RFAG1', {
    agreementId: agreement.id,
    partnerId: agreement.partnerId,
    period: agreement.period,
    rebateType: agreement.rebateType,
    currency: agreement.currency,
    effectiveFrom: agreement.effectiveFrom,
    effectiveTo: agreement.effectiveTo,
    excludeSpaFromVolume: agreement.excludeSpaFromVolume,
    maxPayoutCents: agreement.maxPayoutCents,
    createdBy: agreement.createdBy,
    signedBy: agreement.signedBy,
  });
  agreement.certificate = cert;

  appendAudit(state, {
    action: 'agreement.signed',
    actor,
    partnerId: agreement.partnerId,
    targetId: agreement.id,
    details: { certKid: cert.kid, payloadSha256: cert.payloadSha256 },
  });
  return { agreement, certificate: cert };
}

function isSkuEligible(agreement, sku) {
  const normSku = String(sku || '').trim().toUpperCase();
  if (agreement.excludedSkus && agreement.excludedSkus.includes(normSku)) return false;
  if (!agreement.eligibleSkus || agreement.eligibleSkus.length === 0 || agreement.eligibleSkus.includes('*')) {
    return true;
  }
  return agreement.eligibleSkus.includes(normSku);
}

function calculateAgreementRebate(agreement, transactions = []) {
  const eligibleTxns = [];
  const excludedTxns = [];
  let grossVolumeCents = 0;
  let returnClawbackVolumeCents = 0;
  let spaExcludedVolumeCents = 0;
  let eligibleUnits = 0;

  const fromMs = Date.parse(agreement.effectiveFrom);
  const toMs = Date.parse(agreement.effectiveTo);

  for (const tx of transactions) {
    if (tx.partnerId && tx.partnerId !== agreement.partnerId) continue;
    const txMs = Date.parse(tx.txDate || tx.createdAt);
    if (!Number.isNaN(fromMs) && !Number.isNaN(toMs) && !Number.isNaN(txMs)) {
      if (txMs < fromMs || txMs > toMs) {
        excludedTxns.push({ id: tx.id, reason: 'OUTSIDE_EFFECTIVE_DATES' });
        continue;
      }
    }
    if (!isSkuEligible(agreement, tx.sku)) {
      excludedTxns.push({ id: tx.id, reason: 'SKU_EXCLUDED' });
      continue;
    }
    if (agreement.excludeSpaFromVolume && tx.isSpaClaimed) {
      spaExcludedVolumeCents += Math.round(Number(tx.amountCents || 0));
      excludedTxns.push({ id: tx.id, reason: 'SPA_ANTI_STACKING_EXCLUDED' });
      continue;
    }
    const amt = Math.round(Number(tx.amountCents || 0));
    const qty = Math.round(Number(tx.units || 0));
    if (amt < 0 || String(tx.txType || '').toUpperCase() === 'CREDIT_MEMO') {
      returnClawbackVolumeCents += Math.abs(amt);
      grossVolumeCents -= Math.abs(amt);
      eligibleUnits -= Math.abs(qty);
    } else {
      grossVolumeCents += amt;
      eligibleUnits += qty;
    }
    eligibleTxns.push(tx);
  }

  const netEligibleVolumeCents = Math.max(0, grossVolumeCents);
  const netEligibleUnits = Math.max(0, eligibleUnits);
  let uncappedRebateCents = 0;
  let effectiveRateBps = 0;
  let activeTier = null;
  let nextTier = null;
  let amountToNextTierCents = null;
  let cliffJumpPreviewCents = 0;
  const breakdown = [];

  if (agreement.rebateType === 'RETROACTIVE_TIER') {
    const sorted = [...(agreement.tiers || [])].sort((a, b) => a.minCents - b.minCents);
    for (const tier of sorted) {
      const upperOk = tier.maxCents === null || tier.maxCents === undefined || netEligibleVolumeCents < tier.maxCents;
      if (netEligibleVolumeCents >= tier.minCents && upperOk) {
        activeTier = tier;
      } else if (netEligibleVolumeCents >= tier.minCents && (tier.maxCents === null || tier.maxCents === undefined)) {
        activeTier = tier;
      }
    }
    if (!activeTier && sorted.length > 0 && netEligibleVolumeCents >= sorted[sorted.length - 1].minCents) {
      activeTier = sorted[sorted.length - 1];
    }
    if (activeTier) {
      uncappedRebateCents = mulBpsRound(netEligibleVolumeCents, activeTier.rateBps);
      effectiveRateBps = activeTier.rateBps;
      breakdown.push({
        label: activeTier.label,
        mode: 'RETROACTIVE_ALL_UNITS',
        applicableVolumeCents: netEligibleVolumeCents,
        rateBps: activeTier.rateBps,
        rebateCents: uncappedRebateCents,
      });
    }
    nextTier = sorted.find((t) => t.minCents > netEligibleVolumeCents) || null;
    if (nextTier) {
      amountToNextTierCents = nextTier.minCents - netEligibleVolumeCents;
      const rebateAtCliff = mulBpsRound(nextTier.minCents, nextTier.rateBps);
      cliffJumpPreviewCents = Math.max(0, rebateAtCliff - uncappedRebateCents);
    }
  } else if (agreement.rebateType === 'MARGINAL_TIER') {
    const sorted = [...(agreement.tiers || [])].sort((a, b) => a.minCents - b.minCents);
    for (let i = 0; i < sorted.length; i++) {
      const tier = sorted[i];
      if (netEligibleVolumeCents <= tier.minCents) {
        if (!nextTier) nextTier = tier;
        continue;
      }
      const nextMin =
        tier.maxCents !== null && tier.maxCents !== undefined
          ? tier.maxCents
          : i + 1 < sorted.length
            ? sorted[i + 1].minCents
            : netEligibleVolumeCents;
      const slabUpper = Math.min(netEligibleVolumeCents, nextMin);
      const slabVolume = Math.max(0, slabUpper - tier.minCents);
      if (slabVolume > 0) {
        const slabRebate = mulBpsRound(slabVolume, tier.rateBps);
        uncappedRebateCents += slabRebate;
        activeTier = tier;
        breakdown.push({
          label: tier.label,
          mode: 'MARGINAL_SLAB',
          slabMinCents: tier.minCents,
          slabMaxCents: slabUpper,
          applicableVolumeCents: slabVolume,
          rateBps: tier.rateBps,
          rebateCents: slabRebate,
        });
      }
    }
    if (!nextTier) {
      nextTier = sorted.find((t) => t.minCents > netEligibleVolumeCents) || null;
    }
    if (nextTier) {
      amountToNextTierCents = nextTier.minCents - netEligibleVolumeCents;
    }
    effectiveRateBps = netEligibleVolumeCents > 0 ? ratioBps(uncappedRebateCents, netEligibleVolumeCents) : 0;
  } else if (agreement.rebateType === 'YOY_GROWTH') {
    const baseline = Math.max(1, Number(agreement.baselineCents || 0));
    const growthCents = netEligibleVolumeCents - baseline;
    const growthBps = ratioBps(growthCents, baseline);
    const targetVolumeCents = baseline + mulBpsRound(baseline, agreement.targetGrowthBps);
    if (growthBps >= agreement.targetGrowthBps && growthCents > 0) {
      const baseForKicker = agreement.kickerAppliesTo === 'ALL_VOLUME' ? netEligibleVolumeCents : growthCents;
      uncappedRebateCents = mulBpsRound(baseForKicker, agreement.kickerRateBps);
      effectiveRateBps = ratioBps(uncappedRebateCents, netEligibleVolumeCents);
      breakdown.push({
        label: `YoY Growth Kicker (${(growthBps / 100).toFixed(2)}% vs ${(agreement.targetGrowthBps / 100).toFixed(2)}% target)`,
        mode: `YOY_${agreement.kickerAppliesTo}`,
        baselineCents: baseline,
        growthCents,
        growthBps,
        applicableVolumeCents: baseForKicker,
        rateBps: agreement.kickerRateBps,
        rebateCents: uncappedRebateCents,
      });
    } else {
      amountToNextTierCents = Math.max(0, targetVolumeCents - netEligibleVolumeCents);
      nextTier = {
        label: `YoY Target (+${(agreement.targetGrowthBps / 100).toFixed(2)}%)`,
        minCents: targetVolumeCents,
        rateBps: agreement.kickerRateBps,
      };
    }
  } else if (agreement.rebateType === 'PER_UNIT_FIXED') {
    uncappedRebateCents = Number(BigInt(netEligibleUnits) * BigInt(Math.round(agreement.perUnitCents || 0)));
    effectiveRateBps = netEligibleVolumeCents > 0 ? ratioBps(uncappedRebateCents, netEligibleVolumeCents) : 0;
    breakdown.push({
      label: `Per-Unit Fixed ($${(agreement.perUnitCents / 100).toFixed(2)}/unit)`,
      mode: 'PER_UNIT_FIXED',
      eligibleUnits: netEligibleUnits,
      perUnitCents: agreement.perUnitCents,
      rebateCents: uncappedRebateCents,
    });
  }

  let capApplied = false;
  let netRebateCents = uncappedRebateCents;
  if (agreement.maxPayoutCents !== null && agreement.maxPayoutCents !== undefined && netRebateCents > agreement.maxPayoutCents) {
    netRebateCents = agreement.maxPayoutCents;
    capApplied = true;
    effectiveRateBps = netEligibleVolumeCents > 0 ? ratioBps(netRebateCents, netEligibleVolumeCents) : 0;
  }

  const asc606HaircutCents = mulBpsRound(netRebateCents, agreement.asc606ConstraintBps || 0);
  const asc606AccrualCents = Math.max(0, netRebateCents - asc606HaircutCents);

  return {
    agreementId: agreement.id,
    partnerId: agreement.partnerId,
    rebateType: agreement.rebateType,
    currency: agreement.currency,
    eligibleTransactionCount: eligibleTxns.length,
    excludedTransactionCount: excludedTxns.length,
    netEligibleVolumeCents,
    returnClawbackVolumeCents,
    spaExcludedVolumeCents,
    netEligibleUnits,
    uncappedRebateCents,
    netRebateCents,
    capApplied,
    maxPayoutCents: agreement.maxPayoutCents,
    effectiveRateBps,
    asc606ConstraintBps: agreement.asc606ConstraintBps || 0,
    asc606HaircutCents,
    asc606AccrualCents,
    activeTier,
    nextTier,
    amountToNextTierCents,
    cliffJumpPreviewCents,
    breakdown,
  };
}

function simulateTierScenario(input) {
  const lint = lintAgreement({
    rebateType: input.rebateType || 'RETROACTIVE_TIER',
    currency: input.currency || 'USD',
    effectiveFrom: input.effectiveFrom || '2026-01-01',
    effectiveTo: input.effectiveTo || '2026-12-31',
    tiers: input.tiers,
    baselineCents: input.baselineCents,
    targetGrowthBps: input.targetGrowthBps,
    kickerRateBps: input.kickerRateBps,
    perUnitCents: input.perUnitCents,
    maxPayoutCents: input.maxPayoutCents,
    asc606ConstraintBps: input.asc606ConstraintBps || 0,
  });
  if (!lint.valid) {
    const err = new Error(`Invalid tier simulation config: ${lint.errors.map((e) => e.code).join(', ')}`);
    err.status = 400;
    err.code = 'INVALID_SIMULATION_CONFIG';
    err.details = lint;
    throw err;
  }
  const fakeAgreement = {
    id: 'sim_preview',
    partnerId: 'sim_partner',
    rebateType: String(input.rebateType || 'RETROACTIVE_TIER').toUpperCase(),
    currency: String(input.currency || 'USD').toUpperCase(),
    effectiveFrom: '2026-01-01',
    effectiveTo: '2026-12-31',
    tiers: input.tiers || [],
    baselineCents: Number(input.baselineCents || 0),
    targetGrowthBps: Number(input.targetGrowthBps || 0),
    kickerRateBps: Number(input.kickerRateBps || 0),
    kickerAppliesTo: String(input.kickerAppliesTo || 'INCREMENTAL').toUpperCase(),
    perUnitCents: Number(input.perUnitCents || 0),
    eligibleSkus: ['*'],
    excludedSkus: [],
    excludeSpaFromVolume: false,
    maxPayoutCents: input.maxPayoutCents ?? null,
    asc606ConstraintBps: Number(input.asc606ConstraintBps || 0),
  };
  const simulatedTx = [
    {
      id: 'sim_tx',
      partnerId: 'sim_partner',
      sku: 'SIM-SKU',
      txDate: '2026-06-15',
      txType: 'INVOICE',
      amountCents: Math.max(0, Math.round(Number(input.volumeCents || 0))),
      units: Math.max(0, Math.round(Number(input.units || 0))),
    },
  ];
  return calculateAgreementRebate(fakeAgreement, simulatedTx);
}

module.exports = {
  VALID_REBATE_TYPES,
  VALID_CURRENCIES,
  mulBpsRound,
  ratioBps,
  registerPartner,
  lintAgreement,
  createAgreement,
  signAgreement,
  calculateAgreementRebate,
  simulateTierScenario,
};
