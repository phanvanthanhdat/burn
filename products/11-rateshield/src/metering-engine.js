import crypto from 'node:crypto';
import { MICRO_SCALE, fromMicro, toMicro } from './wallet-ledger.js';

/**
 * RateShield Usage Metering & Pricing Rating Engine
 *
 * Supports:
 *   - Unit pricing (e.g., 1 credit per API call, 0.0015 credits per LLM output token)
 *   - Graduated tiered pricing (e.g., first 100k tokens @ 0.001, next 900k @ 0.0008, remainder @ 0.0005)
 *   - Idempotent single & batch metering
 *   - Hourly & Monthly rollups per tenant and per metric
 *   - Watermark quota threshold alerts (50%, 80%, 95%, 100%) firing once per billing period
 */

export const DEFAULT_PRICING_RULES = [
  {
    metric: 'api_requests',
    displayName: 'API Requests',
    unit: 'request',
    pricingModel: 'unit',
    creditsPerUnit: 0.1,
    tiers: []
  },
  {
    metric: 'llm_input_tokens',
    displayName: 'LLM Input Tokens',
    unit: 'token',
    pricingModel: 'graduated',
    creditsPerUnit: 0.001,
    tiers: [
      { upTo: 100_000, creditsPerUnit: 0.001 },
      { upTo: 1_000_000, creditsPerUnit: 0.0008 },
      { upTo: null, creditsPerUnit: 0.0005 }
    ]
  },
  {
    metric: 'llm_output_tokens',
    displayName: 'LLM Output Tokens',
    unit: 'token',
    pricingModel: 'unit',
    creditsPerUnit: 0.003,
    tiers: []
  },
  {
    metric: 'image_generations',
    displayName: 'Image Generations',
    unit: 'image',
    pricingModel: 'unit',
    creditsPerUnit: 12,
    tiers: []
  }
];

export function rateUsageQuantity(rule, quantity, priorPeriodQuantity = 0) {
  const qty = Math.max(0, Number(quantity) || 0);
  if (qty === 0) return { creditsMicro: 0, credits: 0, breakdown: [] };

  if (!rule || rule.pricingModel !== 'graduated' || !Array.isArray(rule.tiers) || rule.tiers.length === 0) {
    const unitRate = rule ? Number(rule.creditsPerUnit) || 0 : 1;
    const creditsMicro = Math.round(qty * unitRate * MICRO_SCALE);
    return {
      creditsMicro,
      credits: fromMicro(creditsMicro),
      breakdown: [{ tier: 1, quantity: qty, creditsPerUnit: unitRate, credits: fromMicro(creditsMicro) }]
    };
  }

  let remaining = qty;
  let cursor = Math.max(0, Number(priorPeriodQuantity) || 0);
  let totalMicro = 0;
  const breakdown = [];
  let prevCap = 0;

  for (let i = 0; i < rule.tiers.length && remaining > 0; i++) {
    const tier = rule.tiers[i];
    const cap = tier.upTo === null || tier.upTo === undefined ? Infinity : Number(tier.upTo);
    const rate = Number(tier.creditsPerUnit) || 0;

    if (cursor < cap) {
      const roomInTier = cap === Infinity ? remaining : Math.max(0, cap - Math.max(cursor, prevCap));
      const billable = Math.min(remaining, roomInTier);
      if (billable > 0) {
        const tierMicro = Math.round(billable * rate * MICRO_SCALE);
        totalMicro += tierMicro;
        breakdown.push({
          tier: i + 1,
          upTo: tier.upTo,
          quantity: billable,
          creditsPerUnit: rate,
          credits: fromMicro(tierMicro)
        });
        cursor += billable;
        remaining -= billable;
      }
    }
    if (cap !== Infinity) prevCap = cap;
  }

  return {
    creditsMicro: totalMicro,
    credits: fromMicro(totalMicro),
    breakdown
  };
}

export function getMonthBucket(isoOrMs = Date.now()) {
  const d = new Date(isoOrMs);
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, '0');
  return `${y}-${m}`;
}

export function getHourBucket(isoOrMs = Date.now()) {
  const d = new Date(isoOrMs);
  return d.toISOString().slice(0, 13) + ':00:00Z';
}

export class MeteringEngine {
  constructor(initialState = {}) {
    this.pricingRules = new Map();
    const rules = Array.isArray(initialState.pricingRules) && initialState.pricingRules.length > 0
      ? initialState.pricingRules
      : DEFAULT_PRICING_RULES;
    for (const r of rules) {
      this.pricingRules.set(r.metric, { ...r });
    }
    this.events = Array.isArray(initialState.events) ? initialState.events.map((e) => ({ ...e })) : [];
    this.idempotencyIndex = new Map(Object.entries(initialState.idempotencyIndex || {}));
    this.firedThresholds = new Set(Array.isArray(initialState.firedThresholds) ? initialState.firedThresholds : []);
  }

  exportState() {
    return {
      pricingRules: [...this.pricingRules.values()],
      events: this.events.slice(-5000),
      idempotencyIndex: Object.fromEntries(this.idempotencyIndex),
      firedThresholds: [...this.firedThresholds]
    };
  }

  listPricingRules() {
    return [...this.pricingRules.values()];
  }

  upsertPricingRule(input) {
    const metric = String(input.metric || '').trim().toLowerCase().replace(/[^a-z0-9_.-]/g, '_');
    if (!metric) throw new Error('Metric key is required');
    const rule = {
      metric,
      displayName: String(input.displayName || metric).slice(0, 100),
      unit: String(input.unit || 'unit').slice(0, 40),
      pricingModel: input.pricingModel === 'graduated' ? 'graduated' : 'unit',
      creditsPerUnit: Math.max(0, Number(input.creditsPerUnit) || 0),
      tiers: Array.isArray(input.tiers)
        ? input.tiers.map((t) => ({
            upTo: t.upTo === null || t.upTo === '' || t.upTo === undefined ? null : Number(t.upTo),
            creditsPerUnit: Math.max(0, Number(t.creditsPerUnit) || 0)
          }))
        : [],
      updatedAt: new Date().toISOString()
    };
    this.pricingRules.set(metric, rule);
    return rule;
  }

  getMonthlyMetricQuantity(tenantId, metric, monthBucket = getMonthBucket()) {
    let sum = 0;
    for (const ev of this.events) {
      if (ev.tenantId === tenantId && ev.metric === metric && ev.monthBucket === monthBucket) {
        sum += ev.quantity;
      }
    }
    return sum;
  }

  getMonthlyTotalCredits(tenantId, monthBucket = getMonthBucket()) {
    let sumMicro = 0;
    for (const ev of this.events) {
      if (ev.tenantId === tenantId && ev.monthBucket === monthBucket) {
        sumMicro += ev.creditsMicro;
      }
    }
    return fromMicro(sumMicro);
  }

  /**
   * Meter a usage event, calculate graduated/unit credit cost, optionally debit wallet,
   * and check plan monthly quota thresholds (50%, 80%, 95%, 100%).
   */
  recordUsage({
    tenantId,
    metric,
    quantity,
    idempotencyKey = null,
    timestamp = null,
    metadata = {},
    walletEngine = null,
    debitWallet = true,
    monthlyQuotaCredits = null
  }) {
    const qty = Number(quantity);
    if (!tenantId) throw new Error('tenantId is required');
    if (!metric) throw new Error('metric is required');
    if (!Number.isFinite(qty) || qty <= 0) throw new Error('quantity must be a positive number');

    if (idempotencyKey) {
      const existingId = this.idempotencyIndex.get(`${tenantId}::${idempotencyKey}`);
      if (existingId) {
        const existingEvent = this.events.find((e) => e.id === existingId);
        if (existingEvent) {
          return {
            allowed: true,
            idempotentReplay: true,
            event: existingEvent,
            alerts: []
          };
        }
      }
    }

    const tsMs = timestamp ? new Date(timestamp).getTime() : Date.now();
    const isoTs = new Date(Number.isFinite(tsMs) ? tsMs : Date.now()).toISOString();
    const monthBucket = getMonthBucket(isoTs);
    const hourBucket = getHourBucket(isoTs);

    const rule = this.pricingRules.get(metric) || {
      metric,
      displayName: metric,
      unit: 'unit',
      pricingModel: 'unit',
      creditsPerUnit: 1,
      tiers: []
    };

    const priorQty = this.getMonthlyMetricQuantity(tenantId, metric, monthBucket);
    const rated = rateUsageQuantity(rule, qty, priorQty);

    let walletResult = null;
    const alerts = [];

    if (debitWallet && walletEngine && rated.creditsMicro > 0) {
      walletResult = walletEngine.debitCredits({
        tenantId,
        credits: rated.credits,
        idempotencyKey: idempotencyKey ? `meter:${idempotencyKey}` : null,
        reference: `${metric}:${qty}`,
        description: `Metered ${qty} ${rule.unit}(s) of ${metric}`,
        metadata: { metric, quantity: qty, ...metadata },
        nowMs: tsMs
      });
      if (walletResult.alerts?.length) {
        alerts.push(...walletResult.alerts);
      }
      if (!walletResult.allowed) {
        return {
          allowed: false,
          code: 'INSUFFICIENT_CREDITS',
          reason: walletResult.reason,
          rated,
          wallet: walletResult.wallet,
          alerts
        };
      }
    }

    const event = {
      id: `evt_${crypto.randomBytes(8).toString('hex')}`,
      tenantId,
      metric,
      quantity: qty,
      creditsMicro: rated.creditsMicro,
      credits: rated.credits,
      ratingBreakdown: rated.breakdown,
      idempotencyKey: idempotencyKey || null,
      ledgerEntryId: walletResult?.entry?.id || null,
      monthBucket,
      hourBucket,
      timestamp: isoTs,
      metadata
    };

    this.events.push(event);
    if (idempotencyKey) {
      this.idempotencyIndex.set(`${tenantId}::${idempotencyKey}`, event.id);
    }

    // Check watermark monthly quota thresholds
    if (monthlyQuotaCredits && monthlyQuotaCredits > 0) {
      const monthUsed = this.getMonthlyTotalCredits(tenantId, monthBucket);
      const pct = (monthUsed / monthlyQuotaCredits) * 100;
      for (const threshold of [50, 80, 95, 100]) {
        const key = `${tenantId}::${monthBucket}::${threshold}`;
        if (pct >= threshold && !this.firedThresholds.has(key)) {
          this.firedThresholds.add(key);
          alerts.push({
            event: 'quota.threshold_crossed',
            tenantId,
            monthBucket,
            thresholdPercent: threshold,
            usedCredits: monthUsed,
            quotaCredits: monthlyQuotaCredits,
            utilizationPercent: Number(pct.toFixed(2))
          });
        }
      }
    }

    return {
      allowed: true,
      idempotentReplay: false,
      event,
      wallet: walletResult?.wallet || null,
      alerts
    };
  }

  aggregateUsage({ tenantId = null, monthBucket = null, metric = null } = {}) {
    const filtered = this.events.filter((e) => {
      if (tenantId && e.tenantId !== tenantId) return false;
      if (monthBucket && e.monthBucket !== monthBucket) return false;
      if (metric && e.metric !== metric) return false;
      return true;
    });

    const byMetric = new Map();
    const byHour = new Map();
    const byTenant = new Map();
    let totalCreditsMicro = 0;
    let totalQuantity = 0;

    for (const e of filtered) {
      totalCreditsMicro += e.creditsMicro;
      totalQuantity += e.quantity;

      const m = byMetric.get(e.metric) || { metric: e.metric, quantity: 0, creditsMicro: 0, eventCount: 0 };
      m.quantity += e.quantity;
      m.creditsMicro += e.creditsMicro;
      m.eventCount += 1;
      byMetric.set(e.metric, m);

      const h = byHour.get(e.hourBucket) || { hour: e.hourBucket, quantity: 0, creditsMicro: 0, eventCount: 0 };
      h.quantity += e.quantity;
      h.creditsMicro += e.creditsMicro;
      h.eventCount += 1;
      byHour.set(e.hourBucket, h);

      const t = byTenant.get(e.tenantId) || { tenantId: e.tenantId, quantity: 0, creditsMicro: 0, eventCount: 0 };
      t.quantity += e.quantity;
      t.creditsMicro += e.creditsMicro;
      t.eventCount += 1;
      byTenant.set(e.tenantId, t);
    }

    return {
      eventCount: filtered.length,
      totalQuantity,
      totalCredits: fromMicro(totalCreditsMicro),
      byMetric: [...byMetric.values()].map((x) => ({
        metric: x.metric,
        quantity: x.quantity,
        credits: fromMicro(x.creditsMicro),
        eventCount: x.eventCount
      })),
      byHour: [...byHour.values()]
        .sort((a, b) => a.hour.localeCompare(b.hour))
        .map((x) => ({
          hour: x.hour,
          quantity: x.quantity,
          credits: fromMicro(x.creditsMicro),
          eventCount: x.eventCount
        })),
      byTenant: [...byTenant.values()]
        .sort((a, b) => b.creditsMicro - a.creditsMicro)
        .map((x) => ({
          tenantId: x.tenantId,
          quantity: x.quantity,
          credits: fromMicro(x.creditsMicro),
          eventCount: x.eventCount
        })),
      recentEvents: filtered.slice(-50).reverse()
    };
  }
}
