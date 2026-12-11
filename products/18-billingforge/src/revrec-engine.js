import { generateId, appendAudit } from './security.js';
import { normalizeToMrrCents, roundDivBigInt } from './pricing-engine.js';

// =========================================================================
// ASC 606 / IFRS 15 Revenue Recognition & Double-Entry General Ledger
// =========================================================================

export const GL_ACCOUNTS = Object.freeze({
  CASH: '1010_CASH',
  ACCOUNTS_RECEIVABLE: '1100_ACCOUNTS_RECEIVABLE',
  CUSTOMER_CREDIT_LIABILITY: '2150_CUSTOMER_CREDIT_BALANCE',
  DEFERRED_REVENUE: '2200_DEFERRED_REVENUE',
  TAX_PAYABLE: '2300_TAX_PAYABLE',
  SUBSCRIPTION_REVENUE: '4010_SUBSCRIPTION_REVENUE',
  METERED_REVENUE: '4020_METERED_REVENUE',
  CONTRA_REVENUE_CREDITS: '4900_CONTRA_REVENUE_CREDITS'
});

function toUtcDateKey(isoOrMs) {
  const d = new Date(typeof isoOrMs === 'number' ? isoOrMs : Date.parse(isoOrMs));
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, '0');
  const day = String(d.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function toMonthKey(dateKey) {
  return String(dateKey).slice(0, 7);
}

function enumerateUtcDays(startIso, endIso) {
  const startDate = new Date(Date.parse(startIso));
  const endDate = new Date(Date.parse(endIso));
  const startMidnight = Date.UTC(startDate.getUTCFullYear(), startDate.getUTCMonth(), startDate.getUTCDate());
  const endMidnight = Date.UTC(endDate.getUTCFullYear(), endDate.getUTCMonth(), endDate.getUTCDate());
  const days = [];
  const DAY_MS = 86400000;
  let cur = startMidnight;
  // Treat [start, end) service interval; minimum 1 service day
  if (endMidnight <= startMidnight) {
    return [toUtcDateKey(startMidnight)];
  }
  while (cur < endMidnight && days.length < 1826) {
    days.push(toUtcDateKey(cur));
    cur += DAY_MS;
  }
  return days.length ? days : [toUtcDateKey(startMidnight)];
}

// Allocate exact integer cents across N buckets with ZERO penny loss
export function allocateExactBuckets(totalCents, count) {
  const n = Math.max(1, Math.trunc(count));
  const total = Math.trunc(Number(totalCents || 0));
  const sign = total < 0 ? -1 : 1;
  const absTotal = Math.abs(total);
  const base = Math.floor(absTotal / n);
  const remainder = absTotal % n;
  const result = new Array(n);
  for (let i = 0; i < n; i++) {
    result[i] = sign * (base + (i < remainder ? 1 : 0));
  }
  return result;
}

export function postJournalEntry(state, { date, referenceType, referenceId, currency = 'USD', memo, lines }) {
  if (!Array.isArray(state.journalEntries)) state.journalEntries = [];
  let totalDebit = 0;
  let totalCredit = 0;
  const normalizedLines = lines
    .filter((l) => Math.trunc(Number(l.debitCents || 0)) !== 0 || Math.trunc(Number(l.creditCents || 0)) !== 0)
    .map((l) => {
      const debitCents = Math.max(0, Math.trunc(Number(l.debitCents || 0)));
      const creditCents = Math.max(0, Math.trunc(Number(l.creditCents || 0)));
      totalDebit += debitCents;
      totalCredit += creditCents;
      return {
        account: l.account,
        debitCents,
        creditCents
      };
    });

  if (normalizedLines.length === 0) return null;
  if (totalDebit !== totalCredit) {
    throw new Error(`Unbalanced ASC 606 journal entry: debits=${totalDebit} !== credits=${totalCredit}`);
  }

  const entry = {
    id: generateId('je'),
    seq: state.journalEntries.length + 1,
    date: date || new Date().toISOString().slice(0, 10),
    currency,
    referenceType,
    referenceId,
    memo: String(memo || ''),
    totalDebitCents: totalDebit,
    totalCreditCents: totalCredit,
    lines: normalizedLines,
    createdAt: new Date().toISOString()
  };
  state.journalEntries.push(entry);
  return entry;
}

export function computeTrialBalance(state, currency = null) {
  const entries = (state.journalEntries || []).filter((e) => !currency || e.currency === currency);
  const byAccount = {};
  let grandDebitCents = 0;
  let grandCreditCents = 0;

  for (const entry of entries) {
    for (const line of entry.lines) {
      if (!byAccount[line.account]) {
        byAccount[line.account] = { account: line.account, debitCents: 0, creditCents: 0, netCents: 0 };
      }
      byAccount[line.account].debitCents += line.debitCents;
      byAccount[line.account].creditCents += line.creditCents;
      byAccount[line.account].netCents = byAccount[line.account].debitCents - byAccount[line.account].creditCents;
      grandDebitCents += line.debitCents;
      grandCreditCents += line.creditCents;
    }
  }

  return {
    currency: currency || 'ALL',
    entryCount: entries.length,
    balanced: grandDebitCents === grandCreditCents,
    varianceCents: grandDebitCents - grandCreditCents,
    grandDebitCents,
    grandCreditCents,
    accounts: Object.values(byAccount).sort((a, b) => a.account.localeCompare(b.account))
  };
}

// Create ASC 606 straight-line daily/monthly revenue recognition schedule when an invoice is finalized
export function createRevRecScheduleForInvoice(state, invoice, actor = 'system') {
  if (!Array.isArray(state.revRecSchedules)) state.revRecSchedules = [];
  const existing = state.revRecSchedules.find((s) => s.invoiceId === invoice.id);
  if (existing) return existing;

  const recognizableCents = Math.max(0, Math.trunc(invoice.subtotalCents - invoice.discountCents));
  const taxCents = Math.max(0, Math.trunc(invoice.taxCents || 0));
  const creditAppliedCents = Math.max(0, Math.trunc(invoice.creditAppliedCents || 0));
  const arCents = Math.max(0, recognizableCents + taxCents - creditAppliedCents);

  const invoiceDate = (invoice.finalizedAt || invoice.createdAt || new Date().toISOString()).slice(0, 10);

  // Post initial billing recognition journal entry:
  // DR Accounts Receivable (+ DR Customer Credit Liability if credit applied)
  // CR Deferred Revenue (recognizableCents) + CR Tax Payable (taxCents)
  if (recognizableCents > 0 || taxCents > 0) {
    const jeLines = [];
    if (arCents > 0) jeLines.push({ account: GL_ACCOUNTS.ACCOUNTS_RECEIVABLE, debitCents: arCents, creditCents: 0 });
    if (creditAppliedCents > 0) jeLines.push({ account: GL_ACCOUNTS.CUSTOMER_CREDIT_LIABILITY, debitCents: creditAppliedCents, creditCents: 0 });
    if (recognizableCents > 0) jeLines.push({ account: GL_ACCOUNTS.DEFERRED_REVENUE, debitCents: 0, creditCents: recognizableCents });
    if (taxCents > 0) jeLines.push({ account: GL_ACCOUNTS.TAX_PAYABLE, debitCents: 0, creditCents: taxCents });

    postJournalEntry(state, {
      date: invoiceDate,
      referenceType: 'invoice_finalized',
      referenceId: invoice.id,
      currency: invoice.currency,
      memo: `Invoice ${invoice.number} finalized — deferred revenue booked`,
      lines: jeLines
    });
  }

  // Group daily allocations into monthly recognition buckets for clean ASC 606 waterfall
  const serviceStart = invoice.periodStart || invoice.createdAt || new Date().toISOString();
  const serviceEnd = invoice.periodEnd || serviceStart;
  const days = enumerateUtcDays(serviceStart, serviceEnd);
  const dailyAllocations = allocateExactBuckets(recognizableCents, days.length);

  const monthMap = new Map();
  for (let i = 0; i < days.length; i++) {
    const dayKey = days[i];
    const mKey = toMonthKey(dayKey);
    if (!monthMap.has(mKey)) {
      monthMap.set(mKey, {
        month: mKey,
        startDate: dayKey,
        endDate: dayKey,
        serviceDays: 0,
        amountCents: 0,
        status: 'deferred',
        recognizedAt: null,
        journalEntryId: null
      });
    }
    const bucket = monthMap.get(mKey);
    bucket.endDate = dayKey;
    bucket.serviceDays += 1;
    bucket.amountCents += dailyAllocations[i];
  }

  const buckets = Array.from(monthMap.values());
  const schedule = {
    id: generateId('rrs'),
    invoiceId: invoice.id,
    invoiceNumber: invoice.number,
    customerId: invoice.customerId,
    subscriptionId: invoice.subscriptionId || null,
    currency: invoice.currency,
    serviceStart: serviceStart.slice(0, 10),
    serviceEnd: serviceEnd.slice(0, 10),
    totalDays: days.length,
    totalRecognizableCents: recognizableCents,
    recognizedCents: 0,
    deferredCents: recognizableCents,
    contraAdjustedCents: 0,
    buckets,
    createdAt: new Date().toISOString()
  };

  state.revRecSchedules.push(schedule);
  appendAudit(state, {
    actor,
    action: 'revrec.schedule_created',
    resourceType: 'revrec_schedule',
    resourceId: schedule.id,
    details: { invoiceId: invoice.id, totalRecognizableCents: recognizableCents, bucketCount: buckets.length }
  });
  return schedule;
}

export function postPaymentJournalEntry(state, invoice, payment) {
  postJournalEntry(state, {
    date: (payment.paidAt || new Date().toISOString()).slice(0, 10),
    referenceType: 'payment_received',
    referenceId: payment.id,
    currency: invoice.currency,
    memo: `Payment received for Invoice ${invoice.number} (${payment.method})`,
    lines: [
      { account: GL_ACCOUNTS.CASH, debitCents: payment.amountCents, creditCents: 0 },
      { account: GL_ACCOUNTS.ACCOUNTS_RECEIVABLE, debitCents: 0, creditCents: payment.amountCents }
    ]
  });
}

export function postCreditNoteAccounting(state, invoice, creditNote) {
  const date = (creditNote.createdAt || new Date().toISOString()).slice(0, 10);
  const schedule = (state.revRecSchedules || []).find((s) => s.invoiceId === invoice.id);

  // Reduce remaining deferred revenue first, then post contra-revenue for already-recognized portion
  let reduceDeferred = 0;
  let contraRevenue = creditNote.amountCents;

  if (schedule && schedule.deferredCents > 0) {
    reduceDeferred = Math.min(schedule.deferredCents, creditNote.amountCents);
    contraRevenue = creditNote.amountCents - reduceDeferred;

    let rem = reduceDeferred;
    for (let i = schedule.buckets.length - 1; i >= 0 && rem > 0; i--) {
      const b = schedule.buckets[i];
      if (b.status === 'deferred' && b.amountCents > 0) {
        const take = Math.min(b.amountCents, rem);
        b.amountCents -= take;
        rem -= take;
      }
    }
    schedule.deferredCents -= reduceDeferred;
    schedule.contraAdjustedCents += creditNote.amountCents;
  }

  const lines = [];
  if (reduceDeferred > 0) {
    lines.push({ account: GL_ACCOUNTS.DEFERRED_REVENUE, debitCents: reduceDeferred, creditCents: 0 });
  }
  if (contraRevenue > 0) {
    lines.push({ account: GL_ACCOUNTS.CONTRA_REVENUE_CREDITS, debitCents: contraRevenue, creditCents: 0 });
  }
  const creditAccount = creditNote.settlement === 'customer_balance'
    ? GL_ACCOUNTS.CUSTOMER_CREDIT_LIABILITY
    : GL_ACCOUNTS.CASH;
  lines.push({ account: creditAccount, debitCents: 0, creditCents: creditNote.amountCents });

  postJournalEntry(state, {
    date,
    referenceType: 'credit_note',
    referenceId: creditNote.id,
    currency: creditNote.currency,
    memo: `Credit Note ${creditNote.number} against Invoice ${invoice.number} (${creditNote.reason})`,
    lines
  });
}

// Recognize all deferred revenue buckets whose service period endDate <= asOfDate
export function recognizeRevenueUpTo(state, asOfDateStr = new Date().toISOString().slice(0, 10), actor = 'system') {
  const cutoff = String(asOfDateStr).slice(0, 10);
  const recognizedBuckets = [];
  let totalNewlyRecognizedCents = 0;

  for (const schedule of (state.revRecSchedules || [])) {
    for (const bucket of schedule.buckets) {
      if (bucket.status !== 'deferred') continue;
      if (bucket.endDate <= cutoff) {
        if (bucket.amountCents > 0) {
          const je = postJournalEntry(state, {
            date: bucket.endDate,
            referenceType: 'revrec_recognition',
            referenceId: schedule.id,
            currency: schedule.currency,
            memo: `ASC 606 revenue recognition ${bucket.month} for Invoice ${schedule.invoiceNumber}`,
            lines: [
              { account: GL_ACCOUNTS.DEFERRED_REVENUE, debitCents: bucket.amountCents, creditCents: 0 },
              { account: GL_ACCOUNTS.SUBSCRIPTION_REVENUE, debitCents: 0, creditCents: bucket.amountCents }
            ]
          });
          bucket.journalEntryId = je ? je.id : null;
          schedule.recognizedCents += bucket.amountCents;
          schedule.deferredCents = Math.max(0, schedule.deferredCents - bucket.amountCents);
          totalNewlyRecognizedCents += bucket.amountCents;
        }
        bucket.status = 'recognized';
        bucket.recognizedAt = new Date().toISOString();
        recognizedBuckets.push({
          scheduleId: schedule.id,
          invoiceNumber: schedule.invoiceNumber,
          month: bucket.month,
          amountCents: bucket.amountCents,
          currency: schedule.currency
        });
      }
    }
  }

  if (recognizedBuckets.length > 0) {
    appendAudit(state, {
      actor,
      action: 'revrec.recognized',
      resourceType: 'revrec',
      resourceId: cutoff,
      details: { asOfDate: cutoff, bucketsRecognized: recognizedBuckets.length, totalNewlyRecognizedCents }
    });
  }

  return {
    asOfDate: cutoff,
    bucketsRecognized: recognizedBuckets.length,
    totalNewlyRecognizedCents,
    recognizedBuckets
  };
}

export function recordMrrMovement(state, { type, subscriptionId, customerId, deltaMrrCents, currency = 'USD', reason = '' }) {
  if (!Array.isArray(state.mrrMovements)) state.mrrMovements = [];
  if (!deltaMrrCents) return null;
  const movement = {
    id: generateId('mrr'),
    type, // 'new' | 'expansion' | 'contraction' | 'churn' | 'reactivation'
    subscriptionId,
    customerId,
    deltaMrrCents: Math.trunc(deltaMrrCents),
    currency,
    reason,
    ts: new Date().toISOString()
  };
  state.mrrMovements.push(movement);
  return movement;
}

export function computeSaasAnalytics(state, nowMs = Date.now()) {
  const subs = state.subscriptions || [];
  const invoices = state.invoices || [];
  const schedules = state.revRecSchedules || [];
  const dunning = state.dunningCampaigns || [];
  const movements = state.mrrMovements || [];

  let activeMrrCents = 0;
  let activeCount = 0;
  let trialingCount = 0;
  let pastDueCount = 0;
  let pausedCount = 0;
  let canceledCount = 0;

  for (const s of subs) {
    if (s.status === 'active') {
      activeCount += 1;
      activeMrrCents += s.mrrCents || normalizeToMrrCents(s.recurringAmountCents, s.interval);
    } else if (s.status === 'past_due') {
      pastDueCount += 1;
      activeMrrCents += s.mrrCents || normalizeToMrrCents(s.recurringAmountCents, s.interval);
    } else if (s.status === 'trialing') {
      trialingCount += 1;
    } else if (s.status === 'paused') {
      pausedCount += 1;
    } else if (s.status === 'canceled' || s.status === 'unpaid') {
      canceledCount += 1;
    }
  }

  const arrCents = activeMrrCents * 12;
  const payingCount = activeCount + pastDueCount;
  const arpuCents = payingCount > 0 ? roundDivBigInt(BigInt(activeMrrCents), BigInt(payingCount)) : 0;

  const waterfall = {
    newMrrCents: 0,
    expansionMrrCents: 0,
    contractionMrrCents: 0,
    churnMrrCents: 0,
    reactivationMrrCents: 0,
    netNewMrrCents: 0
  };
  for (const m of movements) {
    if (m.type === 'new') waterfall.newMrrCents += m.deltaMrrCents;
    else if (m.type === 'expansion') waterfall.expansionMrrCents += m.deltaMrrCents;
    else if (m.type === 'contraction') waterfall.contractionMrrCents += Math.abs(m.deltaMrrCents);
    else if (m.type === 'churn') waterfall.churnMrrCents += Math.abs(m.deltaMrrCents);
    else if (m.type === 'reactivation') waterfall.reactivationMrrCents += m.deltaMrrCents;
    waterfall.netNewMrrCents += m.deltaMrrCents;
  }

  // NRR / GRR based on starting MRR cohort (new + reactivation + prior base)
  const baseCohortMrr = Math.max(1, waterfall.newMrrCents + waterfall.reactivationMrrCents);
  const retainedGross = Math.max(0, baseCohortMrr - waterfall.contractionMrrCents - waterfall.churnMrrCents);
  const retainedNet = Math.max(0, retainedGross + waterfall.expansionMrrCents);
  const grrPct = Number(((retainedGross / baseCohortMrr) * 100).toFixed(2));
  const nrrPct = Number(((retainedNet / baseCohortMrr) * 100).toFixed(2));

  // ASC 606 Totals + Monthly Forecast
  let totalDeferredCents = 0;
  let totalRecognizedCents = 0;
  const monthlyForecast = {};
  for (const sc of schedules) {
    totalDeferredCents += sc.deferredCents;
    totalRecognizedCents += sc.recognizedCents;
    for (const b of sc.buckets) {
      if (!monthlyForecast[b.month]) {
        monthlyForecast[b.month] = { month: b.month, recognizedCents: 0, deferredCents: 0, totalCents: 0 };
      }
      if (b.status === 'recognized') monthlyForecast[b.month].recognizedCents += b.amountCents;
      else monthlyForecast[b.month].deferredCents += b.amountCents;
      monthlyForecast[b.month].totalCents += b.amountCents;
    }
  }

  // Accounts Receivable Aging
  const aging = { currentCents: 0, days1to30Cents: 0, days31to60Cents: 0, days61to90Cents: 0, over90Cents: 0, totalOpenCents: 0 };
  let totalCollectedCents = 0;
  for (const inv of invoices) {
    totalCollectedCents += inv.amountPaidCents || 0;
    if (inv.status === 'open' && inv.amountDueCents > 0) {
      aging.totalOpenCents += inv.amountDueCents;
      const dueMs = Date.parse(inv.dueDate || inv.createdAt);
      const daysPastDue = Math.floor((nowMs - dueMs) / 86400000);
      if (daysPastDue <= 0) aging.currentCents += inv.amountDueCents;
      else if (daysPastDue <= 30) aging.days1to30Cents += inv.amountDueCents;
      else if (daysPastDue <= 60) aging.days31to60Cents += inv.amountDueCents;
      else if (daysPastDue <= 90) aging.days61to90Cents += inv.amountDueCents;
      else aging.over90Cents += inv.amountDueCents;
    }
  }

  // Dunning Recovery KPIs
  let dunningActiveCount = 0;
  let dunningAtRiskCents = 0;
  let dunningRecoveredCount = 0;
  let dunningRecoveredCents = 0;
  let dunningExhaustedCount = 0;
  for (const c of dunning) {
    if (c.status === 'active') {
      dunningActiveCount += 1;
      dunningAtRiskCents += c.amountAtRiskCents || 0;
    } else if (c.status === 'recovered') {
      dunningRecoveredCount += 1;
      dunningRecoveredCents += c.recoveredCents || 0;
    } else if (c.status === 'exhausted') {
      dunningExhaustedCount += 1;
    }
  }
  const resolvedDunning = dunningRecoveredCount + dunningExhaustedCount;
  const dunningRecoveryRatePct = resolvedDunning > 0
    ? Number(((dunningRecoveredCount / resolvedDunning) * 100).toFixed(2))
    : 0;

  return {
    mrrCents: activeMrrCents,
    arrCents,
    arpuCents,
    subscriptions: {
      total: subs.length,
      active: activeCount,
      trialing: trialingCount,
      pastDue: pastDueCount,
      paused: pausedCount,
      canceled: canceledCount
    },
    waterfall,
    nrrPct,
    grrPct,
    revrec: {
      totalDeferredCents,
      totalRecognizedCents,
      scheduleCount: schedules.length,
      monthlyForecast: Object.values(monthlyForecast).sort((a, b) => a.month.localeCompare(b.month))
    },
    receivables: {
      totalCollectedCents,
      aging
    },
    dunning: {
      activeCount: dunningActiveCount,
      atRiskCents: dunningAtRiskCents,
      recoveredCount: dunningRecoveredCount,
      recoveredCents: dunningRecoveredCents,
      exhaustedCount: dunningExhaustedCount,
      recoveryRatePct: dunningRecoveryRatePct
    },
    trialBalance: computeTrialBalance(state)
  };
}
