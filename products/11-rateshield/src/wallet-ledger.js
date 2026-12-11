import crypto from 'node:crypto';

/**
 * RateShield Double-Entry Prepaid Credit Wallet & Tamper-Evident Ledger
 *
 * Financial Precision:
 *   All balances and postings are stored in integer MICRO-CREDITS
 *   (1 credit = 1,000,000 micro-credits) to eliminate IEEE-754 floating-point drift.
 *
 * Double-Entry Accounts:
 *   - treasury:paid         (Source of paid top-up credits)
 *   - treasury:promo        (Source of promotional / monthly included grants)
 *   - wallet:<tid>:avail    (Tenant spendable prepaid balance)
 *   - wallet:<tid>:reserved (Tenant held credits for in-flight AI streaming)
 *   - revenue:consumed      (Recognized usage consumption)
 *   - breakage:expired      (Expired promotional / unused credit lots)
 *
 * Credit Lot Consumption Order (FEFO — First-Expiring First-Out):
 *   1. Expiring lots sorted by earliest `expiresAt` first
 *   2. Non-expiring paid lots sorted by oldest `createdAt` first
 */

export const MICRO_SCALE = 1_000_000;
export const GENESIS_HASH = '0'.repeat(64);

export function toMicro(credits) {
  const num = Number(credits);
  if (!Number.isFinite(num)) throw new Error(`Invalid credit amount: ${credits}`);
  return Math.round(num * MICRO_SCALE);
}

export function fromMicro(micro) {
  return Number((Number(micro || 0) / MICRO_SCALE).toFixed(6));
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function computeLedgerEntryHash(entry, prevHash) {
  const payload = {
    seq: entry.seq,
    id: entry.id,
    tenantId: entry.tenantId,
    type: entry.type,
    amountMicro: entry.amountMicro,
    postings: entry.postings,
    idempotencyKey: entry.idempotencyKey || null,
    reference: entry.reference || null,
    createdAt: entry.createdAt,
    prevHash
  };
  return crypto.createHash('sha256').update(canonicalJson(payload)).digest('hex');
}

export class WalletLedgerEngine {
  constructor(initialState = {}) {
    this.wallets = new Map(Object.entries(initialState.wallets || {}));
    this.lots = Array.isArray(initialState.lots) ? initialState.lots.map((l) => ({ ...l })) : [];
    this.reservations = new Map(Object.entries(initialState.reservations || {}));
    this.entries = Array.isArray(initialState.entries) ? initialState.entries.map((e) => ({ ...e })) : [];
    this.idempotencyIndex = new Map(Object.entries(initialState.idempotencyIndex || {}));
  }

  exportState() {
    return {
      wallets: Object.fromEntries(this.wallets),
      lots: this.lots,
      reservations: Object.fromEntries(this.reservations),
      entries: this.entries,
      idempotencyIndex: Object.fromEntries(this.idempotencyIndex)
    };
  }

  ensureWallet(tenantId, options = {}) {
    const tid = String(tenantId);
    let w = this.wallets.get(tid);
    if (!w) {
      w = {
        tenantId: tid,
        availableMicro: 0,
        reservedMicro: 0,
        lifetimeGrantedMicro: 0,
        lifetimeConsumedMicro: 0,
        lifetimeExpiredMicro: 0,
        overagePolicy: options.overagePolicy || 'hard_block', // 'hard_block' | 'soft_overage'
        overageCapMicro: toMicro(options.overageCapCredits ?? 0),
        lowBalanceThresholdMicro: toMicro(options.lowBalanceThresholdCredits ?? 100),
        lowBalanceNotified: false,
        overageNotified: false,
        updatedAt: new Date().toISOString()
      };
      this.wallets.set(tid, w);
    } else if (options.updateConfig) {
      if (options.overagePolicy) w.overagePolicy = options.overagePolicy;
      if (options.overageCapCredits !== undefined) w.overageCapMicro = toMicro(options.overageCapCredits);
      if (options.lowBalanceThresholdCredits !== undefined) {
        w.lowBalanceThresholdMicro = toMicro(options.lowBalanceThresholdCredits);
      }
      w.updatedAt = new Date().toISOString();
    }
    return w;
  }

  _appendEntry({ tenantId, type, amountMicro, postings, idempotencyKey = null, reference = null, description = '', metadata = {} }) {
    // Double-entry invariant check: sum(debit) MUST equal sum(credit)
    let totalDebit = 0;
    let totalCredit = 0;
    for (const p of postings) {
      if (p.side === 'debit') totalDebit += p.amountMicro;
      else if (p.side === 'credit') totalCredit += p.amountMicro;
      else throw new Error(`Invalid posting side: ${p.side}`);
    }
    if (totalDebit !== totalCredit || totalDebit !== amountMicro) {
      throw new Error(`Double-entry imbalance: debit=${totalDebit}, credit=${totalCredit}, amount=${amountMicro}`);
    }

    const seq = this.entries.length + 1;
    const prevHash = this.entries.length > 0 ? this.entries[this.entries.length - 1].hash : GENESIS_HASH;
    const entry = {
      seq,
      id: `led_${crypto.randomBytes(8).toString('hex')}`,
      tenantId,
      type,
      amountMicro,
      amountCredits: fromMicro(amountMicro),
      postings,
      idempotencyKey: idempotencyKey || null,
      reference: reference || null,
      description: String(description || '').slice(0, 240),
      metadata,
      createdAt: new Date().toISOString(),
      prevHash
    };
    entry.hash = computeLedgerEntryHash(entry, prevHash);
    this.entries.push(entry);

    if (idempotencyKey) {
      this.idempotencyIndex.set(`${tenantId}::${idempotencyKey}`, entry.id);
    }
    return entry;
  }

  _findIdempotent(tenantId, idempotencyKey) {
    if (!idempotencyKey) return null;
    const entryId = this.idempotencyIndex.get(`${tenantId}::${idempotencyKey}`);
    if (!entryId) return null;
    return this.entries.find((e) => e.id === entryId) || null;
  }

  _activeLotsForTenant(tenantId, nowMs) {
    return this.lots
      .filter((l) => l.tenantId === tenantId && l.remainingMicro > 0 && (!l.expiresAt || new Date(l.expiresAt).getTime() > nowMs))
      .sort((a, b) => {
        const aHasExp = Boolean(a.expiresAt);
        const bHasExp = Boolean(b.expiresAt);
        if (aHasExp && !bHasExp) return -1;
        if (!aHasExp && bHasExp) return 1;
        if (aHasExp && bHasExp) {
          return new Date(a.expiresAt).getTime() - new Date(b.expiresAt).getTime();
        }
        return new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
      });
  }

  _consumeFromLotsFEFO(tenantId, amountMicro, nowMs) {
    const sorted = this._activeLotsForTenant(tenantId, nowMs);
    let left = amountMicro;
    const breakdown = [];
    for (const lot of sorted) {
      if (left <= 0) break;
      const take = Math.min(lot.remainingMicro, left);
      lot.remainingMicro -= take;
      left -= take;
      breakdown.push({ lotId: lot.id, source: lot.source, takenMicro: take });
    }
    return { breakdown, unbackedMicro: left };
  }

  _restoreToLots(tenantId, amountMicro, preferredBreakdown = []) {
    let left = amountMicro;
    for (const item of preferredBreakdown) {
      if (left <= 0) break;
      const lot = this.lots.find((l) => l.id === item.lotId && l.tenantId === tenantId);
      if (lot) {
        const giveBack = Math.min(left, item.takenMicro);
        lot.remainingMicro += giveBack;
        left -= giveBack;
      }
    }
    if (left > 0) {
      this.lots.push({
        id: `lot_${crypto.randomBytes(6).toString('hex')}`,
        tenantId,
        source: 'refund',
        initialMicro: left,
        remainingMicro: left,
        expiresAt: null,
        createdAt: new Date().toISOString()
      });
    }
  }

  grantCredits({
    tenantId,
    credits,
    source = 'paid', // 'paid' | 'promo' | 'monthly_grant'
    expiresAt = null,
    idempotencyKey = null,
    reference = null,
    description = 'Credit wallet grant',
    metadata = {}
  }) {
    const amountMicro = toMicro(credits);
    if (amountMicro <= 0) throw new Error('Grant amount must be positive');
    const wallet = this.ensureWallet(tenantId);

    const dup = this._findIdempotent(tenantId, idempotencyKey);
    if (dup) {
      return { idempotentReplay: true, entry: dup, wallet: this.getWalletSummary(tenantId) };
    }

    const lot = {
      id: `lot_${crypto.randomBytes(6).toString('hex')}`,
      tenantId,
      source,
      initialMicro: amountMicro,
      remainingMicro: amountMicro,
      expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
      createdAt: new Date().toISOString()
    };
    this.lots.push(lot);

    wallet.availableMicro += amountMicro;
    wallet.lifetimeGrantedMicro += amountMicro;
    if (wallet.availableMicro > wallet.lowBalanceThresholdMicro) {
      wallet.lowBalanceNotified = false;
    }
    if (wallet.availableMicro >= 0) {
      wallet.overageNotified = false;
    }
    wallet.updatedAt = new Date().toISOString();

    const sourceAcct = source === 'paid' ? 'treasury:paid' : 'treasury:promo';
    const entry = this._appendEntry({
      tenantId,
      type: 'credit_grant',
      amountMicro,
      postings: [
        { account: sourceAcct, side: 'debit', amountMicro },
        { account: `wallet:${tenantId}:avail`, side: 'credit', amountMicro }
      ],
      idempotencyKey,
      reference,
      description,
      metadata: { ...metadata, lotId: lot.id, source, expiresAt: lot.expiresAt }
    });

    return {
      idempotentReplay: false,
      lot,
      entry,
      wallet: this.getWalletSummary(tenantId),
      alerts: []
    };
  }

  debitCredits({
    tenantId,
    credits,
    idempotencyKey = null,
    reference = null,
    description = 'Usage credit debit',
    metadata = {},
    nowMs = Date.now()
  }) {
    const amountMicro = toMicro(credits);
    if (amountMicro <= 0) throw new Error('Debit amount must be positive');
    const wallet = this.ensureWallet(tenantId);

    const dup = this._findIdempotent(tenantId, idempotencyKey);
    if (dup) {
      return { allowed: true, idempotentReplay: true, entry: dup, wallet: this.getWalletSummary(tenantId), alerts: [] };
    }

    // Expire stale lots first so balance reflects true spendable credits
    this.sweepExpiredLots(nowMs, tenantId);

    const minAllowedBalance = wallet.overagePolicy === 'soft_overage' ? -Math.abs(wallet.overageCapMicro) : 0;
    const projectedBalance = wallet.availableMicro - amountMicro;

    if (projectedBalance < minAllowedBalance) {
      return {
        allowed: false,
        code: 'INSUFFICIENT_CREDITS',
        reason: `Insufficient credits: need ${fromMicro(amountMicro)}, available ${fromMicro(wallet.availableMicro)} (policy=${wallet.overagePolicy})`,
        wallet: this.getWalletSummary(tenantId),
        alerts: [{ event: 'wallet.depleted', tenantId, availableCredits: fromMicro(wallet.availableMicro) }]
      };
    }

    const { breakdown } = this._consumeFromLotsFEFO(tenantId, amountMicro, nowMs);
    wallet.availableMicro = projectedBalance;
    wallet.lifetimeConsumedMicro += amountMicro;
    wallet.updatedAt = new Date().toISOString();

    const entry = this._appendEntry({
      tenantId,
      type: 'usage_debit',
      amountMicro,
      postings: [
        { account: `wallet:${tenantId}:avail`, side: 'debit', amountMicro },
        { account: 'revenue:consumed', side: 'credit', amountMicro }
      ],
      idempotencyKey,
      reference,
      description,
      metadata: { ...metadata, lotBreakdown: breakdown }
    });

    const alerts = this._evaluateWalletAlerts(wallet);
    return {
      allowed: true,
      idempotentReplay: false,
      entry,
      wallet: this.getWalletSummary(tenantId),
      alerts
    };
  }

  /**
   * Phase 1 of Two-Phase AI Credit Hold: Reserve estimated max credits before LLM stream starts.
   */
  reserveCredits({
    tenantId,
    estimatedCredits,
    ttlSec = 300,
    idempotencyKey = null,
    reference = null,
    metadata = {},
    nowMs = Date.now()
  }) {
    const amountMicro = toMicro(estimatedCredits);
    if (amountMicro <= 0) throw new Error('Reservation amount must be positive');
    const wallet = this.ensureWallet(tenantId);

    if (idempotencyKey) {
      for (const r of this.reservations.values()) {
        if (r.tenantId === tenantId && r.idempotencyKey === idempotencyKey) {
          return { allowed: true, idempotentReplay: true, reservation: this._formatReservation(r), wallet: this.getWalletSummary(tenantId) };
        }
      }
    }

    this.sweepExpiredLots(nowMs, tenantId);
    const minAllowedBalance = wallet.overagePolicy === 'soft_overage' ? -Math.abs(wallet.overageCapMicro) : 0;
    if (wallet.availableMicro - amountMicro < minAllowedBalance) {
      return {
        allowed: false,
        code: 'INSUFFICIENT_CREDITS',
        reason: `Cannot reserve ${fromMicro(amountMicro)} credits; available ${fromMicro(wallet.availableMicro)}`,
        wallet: this.getWalletSummary(tenantId)
      };
    }

    const { breakdown } = this._consumeFromLotsFEFO(tenantId, amountMicro, nowMs);
    wallet.availableMicro -= amountMicro;
    wallet.reservedMicro += amountMicro;
    wallet.updatedAt = new Date().toISOString();

    const resId = `res_${crypto.randomBytes(8).toString('hex')}`;
    const reservation = {
      id: resId,
      tenantId,
      status: 'active', // 'active' | 'settled' | 'released' | 'expired'
      reservedMicro: amountMicro,
      settledMicro: 0,
      refundedMicro: 0,
      lotBreakdown: breakdown,
      idempotencyKey: idempotencyKey || null,
      reference: reference || null,
      metadata,
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + Math.max(10, Number(ttlSec) || 300) * 1000).toISOString(),
      closedAt: null
    };
    this.reservations.set(resId, reservation);

    const entry = this._appendEntry({
      tenantId,
      type: 'credit_reserve',
      amountMicro,
      postings: [
        { account: `wallet:${tenantId}:avail`, side: 'debit', amountMicro },
        { account: `wallet:${tenantId}:reserved`, side: 'credit', amountMicro }
      ],
      idempotencyKey: idempotencyKey ? `res_hold:${idempotencyKey}` : null,
      reference: resId,
      description: 'Two-phase credit reservation hold',
      metadata: { ...metadata, reservationId: resId }
    });

    return {
      allowed: true,
      idempotentReplay: false,
      reservation: this._formatReservation(reservation),
      entry,
      wallet: this.getWalletSummary(tenantId)
    };
  }

  /**
   * Phase 2A: Settle actual usage against an active reservation, refunding unused hold or charging excess.
   */
  settleReservation({ reservationId, actualCredits, description = 'Two-phase reservation settlement', nowMs = Date.now() }) {
    const res = this.reservations.get(reservationId);
    if (!res) throw new Error(`Reservation not found: ${reservationId}`);
    if (res.status !== 'active') {
      return { alreadyClosed: true, reservation: this._formatReservation(res), wallet: this.getWalletSummary(res.tenantId), alerts: [] };
    }

    const actualMicro = toMicro(actualCredits);
    if (actualMicro < 0) throw new Error('actualCredits must be >= 0');

    const wallet = this.ensureWallet(res.tenantId);
    const heldMicro = res.reservedMicro;
    const entries = [];

    if (actualMicro === 0) {
      return this.releaseReservation({ reservationId, reason: 'Settled with zero usage', nowMs });
    }

    if (actualMicro <= heldMicro) {
      const refundMicro = heldMicro - actualMicro;
      wallet.reservedMicro -= heldMicro;
      wallet.lifetimeConsumedMicro += actualMicro;

      entries.push(this._appendEntry({
        tenantId: res.tenantId,
        type: 'reservation_settle',
        amountMicro: actualMicro,
        postings: [
          { account: `wallet:${res.tenantId}:reserved`, side: 'debit', amountMicro: actualMicro },
          { account: 'revenue:consumed', side: 'credit', amountMicro: actualMicro }
        ],
        reference: reservationId,
        description
      }));

      if (refundMicro > 0) {
        wallet.availableMicro += refundMicro;
        this._restoreToLots(res.tenantId, refundMicro, res.lotBreakdown);
        entries.push(this._appendEntry({
          tenantId: res.tenantId,
          type: 'reservation_refund',
          amountMicro: refundMicro,
          postings: [
            { account: `wallet:${res.tenantId}:reserved`, side: 'debit', amountMicro: refundMicro },
            { account: `wallet:${res.tenantId}:avail`, side: 'credit', amountMicro: refundMicro }
          ],
          reference: reservationId,
          description: 'Unused reservation credit returned to wallet'
        }));
      }

      res.settledMicro = actualMicro;
      res.refundedMicro = refundMicro;
    } else {
      // Actual exceeded estimate: settle full hold + charge excess from available
      const excessMicro = actualMicro - heldMicro;
      wallet.reservedMicro -= heldMicro;
      wallet.availableMicro -= excessMicro;
      wallet.lifetimeConsumedMicro += actualMicro;
      this._consumeFromLotsFEFO(res.tenantId, excessMicro, nowMs);

      entries.push(this._appendEntry({
        tenantId: res.tenantId,
        type: 'reservation_settle',
        amountMicro: heldMicro,
        postings: [
          { account: `wallet:${res.tenantId}:reserved`, side: 'debit', amountMicro: heldMicro },
          { account: 'revenue:consumed', side: 'credit', amountMicro: heldMicro }
        ],
        reference: reservationId,
        description
      }));

      entries.push(this._appendEntry({
        tenantId: res.tenantId,
        type: 'reservation_excess_debit',
        amountMicro: excessMicro,
        postings: [
          { account: `wallet:${res.tenantId}:avail`, side: 'debit', amountMicro: excessMicro },
          { account: 'revenue:consumed', side: 'credit', amountMicro: excessMicro }
        ],
        reference: reservationId,
        description: 'Reservation over-estimate settlement debit'
      }));

      res.settledMicro = actualMicro;
      res.refundedMicro = 0;
    }

    res.status = 'settled';
    res.closedAt = new Date(nowMs).toISOString();
    wallet.updatedAt = res.closedAt;
    const alerts = this._evaluateWalletAlerts(wallet);

    return {
      alreadyClosed: false,
      reservation: this._formatReservation(res),
      entries,
      wallet: this.getWalletSummary(res.tenantId),
      alerts
    };
  }

  /**
   * Phase 2B: Release an entire reservation back to the wallet (e.g., upstream AI provider failed).
   */
  releaseReservation({ reservationId, reason = 'Reservation released', expired = false, nowMs = Date.now() }) {
    const res = this.reservations.get(reservationId);
    if (!res) throw new Error(`Reservation not found: ${reservationId}`);
    if (res.status !== 'active') {
      return { alreadyClosed: true, reservation: this._formatReservation(res), wallet: this.getWalletSummary(res.tenantId), alerts: [] };
    }

    const wallet = this.ensureWallet(res.tenantId);
    const heldMicro = res.reservedMicro;
    wallet.reservedMicro -= heldMicro;
    wallet.availableMicro += heldMicro;
    this._restoreToLots(res.tenantId, heldMicro, res.lotBreakdown);

    res.status = expired ? 'expired' : 'released';
    res.refundedMicro = heldMicro;
    res.closedAt = new Date(nowMs).toISOString();
    wallet.updatedAt = res.closedAt;

    const entry = this._appendEntry({
      tenantId: res.tenantId,
      type: expired ? 'reservation_expired_release' : 'reservation_release',
      amountMicro: heldMicro,
      postings: [
        { account: `wallet:${res.tenantId}:reserved`, side: 'debit', amountMicro: heldMicro },
        { account: `wallet:${res.tenantId}:avail`, side: 'credit', amountMicro: heldMicro }
      ],
      reference: reservationId,
      description: reason
    });

    const alerts = expired ? [{ event: 'reservation.expired', tenantId: res.tenantId, reservationId, releasedCredits: fromMicro(heldMicro) }] : [];

    return {
      alreadyClosed: false,
      reservation: this._formatReservation(res),
      entry,
      wallet: this.getWalletSummary(res.tenantId),
      alerts
    };
  }

  /**
   * Sweep expired promotional/grant credit lots and expired active reservations.
   */
  sweepExpiredLots(nowMs = Date.now(), filterTenantId = null) {
    const expiredLots = [];
    for (const lot of this.lots) {
      if (filterTenantId && lot.tenantId !== filterTenantId) continue;
      if (lot.remainingMicro > 0 && lot.expiresAt && new Date(lot.expiresAt).getTime() <= nowMs) {
        const expMicro = lot.remainingMicro;
        lot.remainingMicro = 0;
        const wallet = this.ensureWallet(lot.tenantId);
        wallet.availableMicro -= expMicro;
        wallet.lifetimeExpiredMicro += expMicro;
        wallet.updatedAt = new Date(nowMs).toISOString();

        const entry = this._appendEntry({
          tenantId: lot.tenantId,
          type: 'lot_expiration',
          amountMicro: expMicro,
          postings: [
            { account: `wallet:${lot.tenantId}:avail`, side: 'debit', amountMicro: expMicro },
            { account: 'breakage:expired', side: 'credit', amountMicro: expMicro }
          ],
          reference: lot.id,
          description: `Expired ${lot.source} credit lot`
        });
        expiredLots.push({ lotId: lot.id, tenantId: lot.tenantId, expiredCredits: fromMicro(expMicro), entryId: entry.id });
      }
    }

    const expiredReservations = [];
    for (const res of this.reservations.values()) {
      if (filterTenantId && res.tenantId !== filterTenantId) continue;
      if (res.status === 'active' && new Date(res.expiresAt).getTime() <= nowMs) {
        const rel = this.releaseReservation({
          reservationId: res.id,
          reason: 'Reservation TTL expired — auto-released to wallet',
          expired: true,
          nowMs
        });
        expiredReservations.push({ reservationId: res.id, tenantId: res.tenantId, releasedCredits: fromMicro(res.reservedMicro), alerts: rel.alerts });
      }
    }

    return { expiredLots, expiredReservations };
  }

  _evaluateWalletAlerts(wallet) {
    const alerts = [];
    if (wallet.availableMicro <= 0 && !wallet.overageNotified && wallet.availableMicro < 0) {
      wallet.overageNotified = true;
      alerts.push({
        event: 'wallet.overage_started',
        tenantId: wallet.tenantId,
        availableCredits: fromMicro(wallet.availableMicro),
        overageCapCredits: fromMicro(wallet.overageCapMicro)
      });
    } else if (wallet.availableMicro <= wallet.lowBalanceThresholdMicro && !wallet.lowBalanceNotified) {
      wallet.lowBalanceNotified = true;
      alerts.push({
        event: 'wallet.low_balance',
        tenantId: wallet.tenantId,
        availableCredits: fromMicro(wallet.availableMicro),
        thresholdCredits: fromMicro(wallet.lowBalanceThresholdMicro)
      });
    }
    return alerts;
  }

  _formatReservation(r) {
    return {
      id: r.id,
      tenantId: r.tenantId,
      status: r.status,
      reservedCredits: fromMicro(r.reservedMicro),
      settledCredits: fromMicro(r.settledMicro),
      refundedCredits: fromMicro(r.refundedMicro),
      reference: r.reference,
      metadata: r.metadata,
      createdAt: r.createdAt,
      expiresAt: r.expiresAt,
      closedAt: r.closedAt
    };
  }

  getWalletSummary(tenantId, nowMs = Date.now()) {
    const w = this.ensureWallet(tenantId);
    const activeLots = this._activeLotsForTenant(tenantId, nowMs).map((l) => ({
      id: l.id,
      source: l.source,
      initialCredits: fromMicro(l.initialMicro),
      remainingCredits: fromMicro(l.remainingMicro),
      expiresAt: l.expiresAt,
      createdAt: l.createdAt
    }));
    const activeReservations = [...this.reservations.values()]
      .filter((r) => r.tenantId === tenantId && r.status === 'active')
      .map((r) => this._formatReservation(r));

    return {
      tenantId: w.tenantId,
      availableCredits: fromMicro(w.availableMicro),
      reservedCredits: fromMicro(w.reservedMicro),
      totalCredits: fromMicro(w.availableMicro + w.reservedMicro),
      lifetimeGrantedCredits: fromMicro(w.lifetimeGrantedMicro),
      lifetimeConsumedCredits: fromMicro(w.lifetimeConsumedMicro),
      lifetimeExpiredCredits: fromMicro(w.lifetimeExpiredMicro),
      overagePolicy: w.overagePolicy,
      overageCapCredits: fromMicro(w.overageCapMicro),
      lowBalanceThresholdCredits: fromMicro(w.lowBalanceThresholdMicro),
      activeLots,
      activeReservations,
      updatedAt: w.updatedAt
    };
  }

  listEntries({ tenantId = null, type = null, limit = 100 } = {}) {
    let items = this.entries;
    if (tenantId) items = items.filter((e) => e.tenantId === tenantId);
    if (type) items = items.filter((e) => e.type === type);
    const max = Math.max(1, Math.min(1000, Number(limit) || 100));
    return items.slice(-max).reverse();
  }

  /**
   * Verify cryptographic hash chain, double-entry posting balance, AND trial-balance reconciliation
   * across every wallet in the entire ledger!
   */
  verifyIntegrity() {
    let prevHash = GENESIS_HASH;
    const accountBalances = new Map();
    const errors = [];

    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i];
      if (e.seq !== i + 1) {
        errors.push(`Sequence mismatch at index ${i}: expected ${i + 1}, got ${e.seq}`);
      }
      if (e.prevHash !== prevHash) {
        errors.push(`Chain break at seq ${e.seq}: prevHash mismatch`);
      }
      const expectedHash = computeLedgerEntryHash(e, prevHash);
      if (e.hash !== expectedHash) {
        errors.push(`Tampered entry detected at seq ${e.seq} (${e.id})`);
      }

      let debits = 0;
      let credits = 0;
      for (const p of e.postings || []) {
        if (p.side === 'debit') {
          debits += p.amountMicro;
          accountBalances.set(p.account, (accountBalances.get(p.account) || 0) - p.amountMicro);
        } else if (p.side === 'credit') {
          credits += p.amountMicro;
          accountBalances.set(p.account, (accountBalances.get(p.account) || 0) + p.amountMicro);
        }
      }
      if (debits !== credits || debits !== e.amountMicro) {
        errors.push(`Double-entry imbalance at seq ${e.seq}: debits=${debits}, credits=${credits}`);
      }
      prevHash = e.hash;
    }

    // Reconcile computed ledger accounts against stored wallet states
    for (const [tid, wallet] of this.wallets.entries()) {
      const ledgerAvail = accountBalances.get(`wallet:${tid}:avail`) || 0;
      const ledgerRes = accountBalances.get(`wallet:${tid}:reserved`) || 0;
      if (ledgerAvail !== wallet.availableMicro) {
        errors.push(`Wallet "${tid}" available drift: wallet=${wallet.availableMicro}, ledger=${ledgerAvail}`);
      }
      if (ledgerRes !== wallet.reservedMicro) {
        errors.push(`Wallet "${tid}" reserved drift: wallet=${wallet.reservedMicro}, ledger=${ledgerRes}`);
      }
    }

    // Global trial balance MUST sum to exactly 0
    let trialBalanceNetMicro = 0;
    const trialBalance = {};
    for (const [acct, bal] of accountBalances.entries()) {
      trialBalanceNetMicro += bal;
      trialBalance[acct] = fromMicro(bal);
    }
    if (trialBalanceNetMicro !== 0) {
      errors.push(`Global trial balance non-zero: ${trialBalanceNetMicro}`);
    }

    return {
      valid: errors.length === 0,
      entryCount: this.entries.length,
      headHash: prevHash,
      trialBalanceNetMicro,
      trialBalance,
      errors
    };
  }
}
