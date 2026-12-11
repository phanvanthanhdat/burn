// Pure integer-cent pricing, proration, coupon, and tax math (zero floating-point penny drift)

export const CURRENCY_META = Object.freeze({
  USD: { code: 'USD', symbol: '$', decimals: 2 },
  EUR: { code: 'EUR', symbol: '€', decimals: 2 },
  GBP: { code: 'GBP', symbol: '£', decimals: 2 },
  SGD: { code: 'SGD', symbol: 'S$', decimals: 2 },
  VND: { code: 'VND', symbol: '₫', decimals: 0 },
  JPY: { code: 'JPY', symbol: '¥', decimals: 0 },
  KRW: { code: 'KRW', symbol: '₩', decimals: 0 }
});

export const BILLING_INTERVALS = Object.freeze({
  MONTHLY: 'monthly',
  QUARTERLY: 'quarterly',
  ANNUAL: 'annual'
});

export const PRICING_MODELS = Object.freeze({
  FLAT: 'flat',
  PER_SEAT: 'per_seat',
  GRADUATED: 'graduated',
  VOLUME: 'volume',
  HYBRID: 'hybrid'
});

export function normalizeCurrency(code = 'USD') {
  const upper = String(code || 'USD').trim().toUpperCase();
  return CURRENCY_META[upper] ? upper : 'USD';
}

export function formatMinorUnits(amountMinor, currency = 'USD') {
  const code = normalizeCurrency(currency);
  const meta = CURRENCY_META[code];
  const n = Math.trunc(Number(amountMinor || 0));
  const negative = n < 0;
  const abs = Math.abs(n);
  if (meta.decimals === 0) {
    const formatted = abs.toLocaleString('en-US');
    return `${negative ? '-' : ''}${formatted}${meta.symbol}`;
  }
  const factor = 10 ** meta.decimals;
  const whole = Math.floor(abs / factor).toLocaleString('en-US');
  const frac = String(abs % factor).padStart(meta.decimals, '0');
  return `${negative ? '-' : ''}${meta.symbol}${whole}.${frac}`;
}

// Exact integer division with half-away-from-zero rounding using BigInt
export function roundDivBigInt(numerator, denominator) {
  const num = BigInt(numerator);
  const den = BigInt(denominator);
  if (den === 0n) throw new Error('Division by zero in integer money math');
  const sign = (num < 0n) !== (den < 0n) ? -1n : 1n;
  const absNum = num < 0n ? -num : num;
  const absDen = den < 0n ? -den : den;
  const quotient = (absNum * 2n + absDen) / (absDen * 2n);
  return Number(sign * quotient);
}

// Apply basis points (10000 = 100.00%) using exact BigInt arithmetic
export function applyBps(amountCents, bps) {
  const amt = BigInt(Math.trunc(Number(amountCents || 0)));
  const rate = BigInt(Math.trunc(Number(bps || 0)));
  return roundDivBigInt(amt * rate, 10000n);
}

export function intervalMonths(interval) {
  if (interval === BILLING_INTERVALS.ANNUAL) return 12;
  if (interval === BILLING_INTERVALS.QUARTERLY) return 3;
  return 1;
}

export function addBillingInterval(startIsoOrMs, interval = BILLING_INTERVALS.MONTHLY) {
  const startDate = new Date(typeof startIsoOrMs === 'number' ? startIsoOrMs : Date.parse(startIsoOrMs));
  const months = intervalMonths(interval);
  const year = startDate.getUTCFullYear();
  const month = startDate.getUTCMonth();
  const day = startDate.getUTCDate();
  const targetMonthIndex = month + months;
  const targetYear = year + Math.floor(targetMonthIndex / 12);
  const targetMonth = ((targetMonthIndex % 12) + 12) % 12;
  const lastDayOfTargetMonth = new Date(Date.UTC(targetYear, targetMonth + 1, 0)).getUTCDate();
  const clampedDay = Math.min(day, lastDayOfTargetMonth);
  const endDate = new Date(Date.UTC(
    targetYear,
    targetMonth,
    clampedDay,
    startDate.getUTCHours(),
    startDate.getUTCMinutes(),
    startDate.getUTCSeconds(),
    startDate.getUTCMilliseconds()
  ));
  return endDate.toISOString();
}

export function calculateRecurringAmountCents(plan, quantity = 1) {
  const qty = Math.max(1, Math.trunc(Number(quantity || 1)));
  const model = plan.billingModel || PRICING_MODELS.FLAT;
  const unitCents = Math.trunc(Number(plan.unitAmountCents || 0));
  const baseCents = Math.trunc(Number(plan.baseAmountCents || 0));

  if (model === PRICING_MODELS.FLAT) {
    return unitCents;
  }
  if (model === PRICING_MODELS.PER_SEAT) {
    return unitCents * qty;
  }
  if (model === PRICING_MODELS.HYBRID) {
    return baseCents + unitCents * qty;
  }
  if (model === PRICING_MODELS.GRADUATED) {
    const tiers = Array.isArray(plan.tiers) ? [...plan.tiers] : [];
    if (tiers.length === 0) return unitCents * qty;
    tiers.sort((a, b) => (a.upTo ?? Infinity) - (b.upTo ?? Infinity));
    let remaining = qty;
    let prevCap = 0;
    let total = 0;
    for (const tier of tiers) {
      if (remaining <= 0) break;
      const cap = tier.upTo === null || tier.upTo === undefined ? Infinity : Math.trunc(Number(tier.upTo));
      const bandWidth = cap === Infinity ? remaining : Math.max(0, cap - prevCap);
      const inBand = Math.min(remaining, bandWidth);
      if (inBand > 0) {
        total += Math.trunc(Number(tier.flatAmountCents || 0));
        total += inBand * Math.trunc(Number(tier.unitAmountCents || 0));
        remaining -= inBand;
      }
      if (cap !== Infinity) prevCap = cap;
    }
    return total;
  }
  if (model === PRICING_MODELS.VOLUME) {
    const tiers = Array.isArray(plan.tiers) ? [...plan.tiers] : [];
    if (tiers.length === 0) return unitCents * qty;
    tiers.sort((a, b) => (a.upTo ?? Infinity) - (b.upTo ?? Infinity));
    const matched = tiers.find((t) => t.upTo === null || t.upTo === undefined || qty <= Math.trunc(Number(t.upTo))) || tiers[tiers.length - 1];
    return Math.trunc(Number(matched.flatAmountCents || 0)) + qty * Math.trunc(Number(matched.unitAmountCents || 0));
  }
  return unitCents * qty;
}

export function normalizeToMrrCents(recurringAmountCents, interval = BILLING_INTERVALS.MONTHLY) {
  const months = BigInt(intervalMonths(interval));
  return roundDivBigInt(BigInt(Math.trunc(Number(recurringAmountCents || 0))), months);
}

export function calculateMeteredComponentCents(component, usageQuantity) {
  const qty = Math.max(0, Math.trunc(Number(usageQuantity || 0)));
  const included = Math.max(0, Math.trunc(Number(component.includedUnits || 0)));
  const billable = Math.max(0, qty - included);
  if (billable === 0) return 0;
  if (Array.isArray(component.tiers) && component.tiers.length > 0) {
    return calculateRecurringAmountCents(
      { billingModel: PRICING_MODELS.GRADUATED, tiers: component.tiers, unitAmountCents: component.unitAmountCents || 0 },
      billable
    );
  }
  const blockSize = Math.max(1, Math.trunc(Number(component.blockSize || 1)));
  const blocks = Math.ceil(billable / blockSize);
  return blocks * Math.trunc(Number(component.unitAmountCents || 0));
}

// =========================================================================
// Exact Integer-Cent Mid-Cycle Proration Engine (BigInt Rational Ratio)
// =========================================================================
export function calculateProration({
  periodStartMs,
  periodEndMs,
  effectiveMs,
  oldPlanName,
  newPlanName,
  oldQuantity,
  newQuantity,
  oldRecurringCents,
  newRecurringCents,
  currency = 'USD',
  behavior = 'create_prorations'
}) {
  const totalMs = Math.max(1, Math.trunc(periodEndMs - periodStartMs));
  const clampedEff = Math.min(Math.max(Math.trunc(effectiveMs), Math.trunc(periodStartMs)), Math.trunc(periodEndMs));
  const remainingMs = Math.max(0, Math.trunc(periodEndMs - clampedEff));
  const elapsedMs = totalMs - remainingMs;

  if (behavior === 'none' || remainingMs === 0) {
    return {
      currency: normalizeCurrency(currency),
      behavior,
      totalPeriodMs: totalMs,
      elapsedMs,
      remainingMs,
      remainingRatioPct: Number(((remainingMs / totalMs) * 100).toFixed(4)),
      unusedCreditCents: 0,
      remainingChargeCents: 0,
      netProrationCents: 0,
      lineItems: []
    };
  }

  const unusedCreditCents = -roundDivBigInt(BigInt(Math.trunc(oldRecurringCents)) * BigInt(remainingMs), BigInt(totalMs));
  const remainingChargeCents = roundDivBigInt(BigInt(Math.trunc(newRecurringCents)) * BigInt(remainingMs), BigInt(totalMs));
  const netProrationCents = unusedCreditCents + remainingChargeCents;

  const lineItems = [];
  if (unusedCreditCents !== 0) {
    lineItems.push({
      type: 'proration_credit',
      description: `Unused time on ${oldPlanName} (${oldQuantity} seat${oldQuantity === 1 ? '' : 's'})`,
      quantity: oldQuantity,
      amountCents: unusedCreditCents,
      periodStart: new Date(clampedEff).toISOString(),
      periodEnd: new Date(periodEndMs).toISOString(),
      proration: true
    });
  }
  if (remainingChargeCents !== 0) {
    lineItems.push({
      type: 'proration_charge',
      description: `Remaining time on ${newPlanName} (${newQuantity} seat${newQuantity === 1 ? '' : 's'})`,
      quantity: newQuantity,
      amountCents: remainingChargeCents,
      periodStart: new Date(clampedEff).toISOString(),
      periodEnd: new Date(periodEndMs).toISOString(),
      proration: true
    });
  }

  return {
    currency: normalizeCurrency(currency),
    behavior,
    totalPeriodMs: totalMs,
    elapsedMs,
    remainingMs,
    remainingRatioPct: Number(((remainingMs / totalMs) * 100).toFixed(4)),
    unusedCreditCents,
    remainingChargeCents,
    netProrationCents,
    lineItems
  };
}

// =========================================================================
// Coupon Discount & Tax / VAT Engine
// =========================================================================
export function calculateDiscountCents(subtotalCents, coupon, currency = 'USD', planId = null) {
  const sub = Math.trunc(Number(subtotalCents || 0));
  if (!coupon || sub <= 0) return 0;
  if (Array.isArray(coupon.applicablePlanIds) && coupon.applicablePlanIds.length > 0 && planId) {
    if (!coupon.applicablePlanIds.includes(planId)) return 0;
  }
  if (coupon.type === 'percent') {
    const bps = Math.min(10000, Math.max(0, Math.trunc(Number(coupon.percentOffBps || 0))));
    return Math.min(sub, applyBps(sub, bps));
  }
  if (coupon.type === 'amount') {
    if (coupon.currency && normalizeCurrency(coupon.currency) !== normalizeCurrency(currency)) return 0;
    const amt = Math.max(0, Math.trunc(Number(coupon.amountOffCents || 0)));
    return Math.min(sub, amt);
  }
  return 0;
}

export function calculateTaxCents(taxableCents, { taxRateBps = 0, taxInclusive = false, taxExempt = false, reverseCharge = false } = {}) {
  const base = Math.trunc(Number(taxableCents || 0));
  const rate = Math.max(0, Math.trunc(Number(taxRateBps || 0)));
  if (base <= 0 || rate === 0 || taxExempt || reverseCharge) {
    return {
      taxCents: 0,
      netBeforeTaxCents: base,
      grossWithTaxCents: base,
      effectiveRateBps: 0,
      reverseChargeApplied: Boolean(reverseCharge && !taxExempt && rate > 0)
    };
  }
  if (taxInclusive) {
    // base includes tax: net = round(base * 10000 / (10000 + rate))
    const net = roundDivBigInt(BigInt(base) * 10000n, BigInt(10000 + rate));
    const taxCents = base - net;
    return {
      taxCents,
      netBeforeTaxCents: net,
      grossWithTaxCents: base,
      effectiveRateBps: rate,
      reverseChargeApplied: false
    };
  }
  const taxCents = applyBps(base, rate);
  return {
    taxCents,
    netBeforeTaxCents: base,
    grossWithTaxCents: base + taxCents,
    effectiveRateBps: rate,
    reverseChargeApplied: false
  };
}
