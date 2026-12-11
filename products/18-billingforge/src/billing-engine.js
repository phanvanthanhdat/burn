import {
  generateId,
  canonicalJson,
  sha256Hex,
  signPayloadEd25519,
  verifyPayloadEd25519,
  appendAudit
} from './security.js';
import {
  BILLING_INTERVALS,
  PRICING_MODELS,
  normalizeCurrency,
  addBillingInterval,
  calculateRecurringAmountCents,
  normalizeToMrrCents,
  calculateMeteredComponentCents,
  calculateProration,
  calculateDiscountCents,
  calculateTaxCents
} from './pricing-engine.js';
import {
  createRevRecScheduleForInvoice,
  postPaymentJournalEntry,
  postCreditNoteAccounting,
  recordMrrMovement
} from './revrec-engine.js';
import { markDunningRecovered } from './dunning-engine.js';

function httpErr(message, statusCode = 400, code = 'BAD_REQUEST') {
  return Object.assign(new Error(message), { statusCode, code });
}

function nextInvoiceNumber(state, prefix = 'INV') {
  const year = new Date().getUTCFullYear();
  if (!state.counters) state.counters = { invoice: 0, creditNote: 0 };
  if (prefix === 'CN') {
    state.counters.creditNote = (state.counters.creditNote || 0) + 1;
    return `CN-${year}-${String(state.counters.creditNote).padStart(6, '0')}`;
  }
  state.counters.invoice = (state.counters.invoice || 0) + 1;
  return `INV-${year}-${String(state.counters.invoice).padStart(6, '0')}`;
}

export function getActiveEd25519Key(state) {
  const keys = state.signingKeys || [];
  return keys.find((k) => k.status === 'active') || keys[0] || null;
}

export function signInvoiceReceipt(state, invoice, masterSecret) {
  const key = getActiveEd25519Key(state);
  if (!key) return null;
  const payload = {
    v: 1,
    issuer: 'BillingForge',
    invoiceId: invoice.id,
    invoiceNumber: invoice.number,
    customerId: invoice.customerId,
    currency: invoice.currency,
    status: invoice.status,
    subtotalCents: invoice.subtotalCents,
    discountCents: invoice.discountCents,
    taxCents: invoice.taxCents,
    creditAppliedCents: invoice.creditAppliedCents,
    totalCents: invoice.totalCents,
    amountPaidCents: invoice.amountPaidCents,
    amountDueCents: invoice.amountDueCents,
    lineItemHash: sha256Hex(canonicalJson(invoice.lineItems || [])),
    issuedAt: invoice.finalizedAt || invoice.createdAt
  };
  const canonical = canonicalJson(payload);
  const signature = signPayloadEd25519(canonical, key, masterSecret);
  return {
    keyId: key.keyId,
    alg: 'Ed25519',
    fingerprint: key.fingerprint,
    payload,
    payloadHash: sha256Hex(canonical),
    signature
  };
}

export function verifyInvoiceReceipt(receipt, signingKeys = []) {
  if (!receipt || !receipt.payload || !receipt.signature || !receipt.keyId) {
    return { valid: false, reason: 'Missing receipt fields' };
  }
  const key = signingKeys.find((k) => k.keyId === receipt.keyId);
  if (!key) return { valid: false, reason: `Unknown keyId: ${receipt.keyId}` };
  const canonical = canonicalJson(receipt.payload);
  const valid = verifyPayloadEd25519(canonical, receipt.signature, key.publicKeyPem);
  return {
    valid,
    keyId: key.keyId,
    keyStatus: key.status,
    fingerprint: key.fingerprint,
    payloadHash: sha256Hex(canonical),
    reason: valid ? null : 'Ed25519 signature verification failed'
  };
}

// =========================================================================
// Plans & Coupons
// =========================================================================
export function createPlan(state, input, actor = 'system') {
  if (!input.name || !String(input.name).trim()) throw httpErr('Plan name is required', 400, 'VALIDATION_ERROR');
  const validModels = Object.values(PRICING_MODELS);
  const billingModel = validModels.includes(input.billingModel) ? input.billingModel : PRICING_MODELS.FLAT;
  const validIntervals = Object.values(BILLING_INTERVALS);
  const interval = validIntervals.includes(input.interval) ? input.interval : BILLING_INTERVALS.MONTHLY;

  const plan = {
    id: input.id || generateId('pln'),
    code: String(input.code || input.name).trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '-'),
    name: String(input.name).trim(),
    description: String(input.description || ''),
    currency: normalizeCurrency(input.currency || 'USD'),
    interval,
    billingModel,
    baseAmountCents: Math.max(0, Math.trunc(Number(input.baseAmountCents || 0))),
    unitAmountCents: Math.max(0, Math.trunc(Number(input.unitAmountCents || 0))),
    tiers: Array.isArray(input.tiers) ? input.tiers : [],
    meteredComponents: Array.isArray(input.meteredComponents) ? input.meteredComponents : [],
    trialDays: Math.max(0, Math.trunc(Number(input.trialDays || 0))),
    entitlements: Array.isArray(input.entitlements) ? input.entitlements : [],
    active: input.active !== undefined ? Boolean(input.active) : true,
    createdAt: new Date().toISOString()
  };

  state.plans.push(plan);
  appendAudit(state, {
    actor,
    action: 'plan.created',
    resourceType: 'plan',
    resourceId: plan.id,
    details: { code: plan.code, billingModel: plan.billingModel, interval: plan.interval, unitAmountCents: plan.unitAmountCents }
  });
  return plan;
}

export function createCoupon(state, input, actor = 'system') {
  const code = String(input.code || '').trim().toUpperCase();
  if (!code) throw httpErr('Coupon code is required', 400, 'VALIDATION_ERROR');
  if (state.coupons.some((c) => c.code === code)) {
    throw httpErr(`Coupon code ${code} already exists`, 409, 'DUPLICATE_COUPON');
  }
  const type = input.type === 'amount' ? 'amount' : 'percent';
  const coupon = {
    id: input.id || generateId('cpn'),
    code,
    name: String(input.name || code),
    type,
    percentOffBps: type === 'percent' ? Math.min(10000, Math.max(1, Math.trunc(Number(input.percentOffBps || 1000)))) : 0,
    amountOffCents: type === 'amount' ? Math.max(1, Math.trunc(Number(input.amountOffCents || 0))) : 0,
    currency: type === 'amount' ? normalizeCurrency(input.currency || 'USD') : null,
    duration: ['once', 'repeating', 'forever'].includes(input.duration) ? input.duration : 'once',
    durationMonths: input.duration === 'repeating' ? Math.max(1, Math.trunc(Number(input.durationMonths || 3))) : null,
    maxRedemptions: input.maxRedemptions ? Math.max(1, Math.trunc(Number(input.maxRedemptions))) : null,
    redemptionCount: 0,
    applicablePlanIds: Array.isArray(input.applicablePlanIds) ? input.applicablePlanIds.filter(Boolean) : [],
    expiresAt: input.expiresAt || null,
    active: input.active !== undefined ? Boolean(input.active) : true,
    createdAt: new Date().toISOString()
  };

  state.coupons.push(coupon);
  appendAudit(state, {
    actor,
    action: 'coupon.created',
    resourceType: 'coupon',
    resourceId: coupon.id,
    details: { code: coupon.code, type: coupon.type, percentOffBps: coupon.percentOffBps, amountOffCents: coupon.amountOffCents }
  });
  return coupon;
}

export function resolveValidCoupon(state, couponCode, planId, currency, nowMs = Date.now()) {
  if (!couponCode) return null;
  const code = String(couponCode).trim().toUpperCase();
  const coupon = state.coupons.find((c) => c.code === code);
  if (!coupon || !coupon.active) throw httpErr(`Coupon ${code} is invalid or inactive`, 400, 'INVALID_COUPON');
  if (coupon.expiresAt && Date.parse(coupon.expiresAt) < nowMs) {
    throw httpErr(`Coupon ${code} has expired`, 400, 'COUPON_EXPIRED');
  }
  if (coupon.maxRedemptions !== null && coupon.redemptionCount >= coupon.maxRedemptions) {
    throw httpErr(`Coupon ${code} has reached max redemptions`, 400, 'COUPON_EXHAUSTED');
  }
  if (coupon.type === 'amount' && coupon.currency && coupon.currency !== normalizeCurrency(currency)) {
    throw httpErr(`Coupon ${code} currency mismatch (${coupon.currency} != ${currency})`, 400, 'COUPON_CURRENCY_MISMATCH');
  }
  if (coupon.applicablePlanIds.length > 0 && planId && !coupon.applicablePlanIds.includes(planId)) {
    throw httpErr(`Coupon ${code} is not valid for this plan`, 400, 'COUPON_PLAN_MISMATCH');
  }
  return coupon;
}

// =========================================================================
// Customers
// =========================================================================
export function createCustomer(state, input, actor = 'system') {
  if (!input.name || !String(input.name).trim()) throw httpErr('Customer name is required', 400, 'VALIDATION_ERROR');
  if (!input.email || !String(input.email).includes('@')) throw httpErr('Valid customer email is required', 400, 'VALIDATION_ERROR');
  const customer = {
    id: input.id || generateId('cus'),
    externalRef: input.externalRef ? String(input.externalRef) : null,
    name: String(input.name).trim(),
    email: String(input.email).trim().toLowerCase(),
    company: String(input.company || input.name).trim(),
    currency: normalizeCurrency(input.currency || 'USD'),
    country: String(input.country || 'US').trim().toUpperCase(),
    taxId: input.taxId ? String(input.taxId).trim() : null,
    taxExempt: Boolean(input.taxExempt),
    reverseCharge: Boolean(input.reverseCharge),
    taxRateBps: Math.max(0, Math.trunc(Number(input.taxRateBps ?? 0))),
    creditBalanceCents: Math.trunc(Number(input.creditBalanceCents || 0)),
    paymentMethod: input.paymentMethod || {
      type: 'card',
      brand: 'visa',
      last4: '4242',
      expMonth: 12,
      expYear: 2028
    },
    // Internal-only admin fields — MUST NEVER leak to customer portal
    internalRiskNotes: String(input.internalRiskNotes || ''),
    internalCostCenter: String(input.internalCostCenter || 'direct-sales'),
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };

  state.customers.push(customer);
  appendAudit(state, {
    actor,
    action: 'customer.created',
    resourceType: 'customer',
    resourceId: customer.id,
    details: { company: customer.company, currency: customer.currency, country: customer.country }
  });
  return customer;
}

export function sanitizeCustomerForPortal(customer) {
  if (!customer) return null;
  return {
    id: customer.id,
    name: customer.name,
    email: customer.email,
    company: customer.company,
    currency: customer.currency,
    country: customer.country,
    taxId: customer.taxId,
    taxExempt: customer.taxExempt,
    reverseCharge: customer.reverseCharge,
    creditBalanceCents: customer.creditBalanceCents,
    paymentMethod: customer.paymentMethod ? {
      type: customer.paymentMethod.type,
      brand: customer.paymentMethod.brand,
      last4: customer.paymentMethod.last4,
      expMonth: customer.paymentMethod.expMonth,
      expYear: customer.paymentMethod.expYear
    } : null,
    createdAt: customer.createdAt
  };
}

// =========================================================================
// Invoices, Payments & Credit Notes
// =========================================================================
export function buildAndFinalizeInvoice(state, {
  customer,
  subscription = null,
  lineItems = [],
  coupon = null,
  periodStart,
  periodEnd,
  dueDays = 14,
  nowMs = Date.now(),
  autoApplyCreditBalance = true,
  markPaidImmediately = false,
  paymentMethod = 'card',
  masterSecret,
  actor = 'system'
}) {
  const currency = normalizeCurrency(subscription?.currency || customer.currency || 'USD');
  const subtotalCents = lineItems.reduce((sum, li) => sum + Math.trunc(Number(li.amountCents || 0)), 0);
  const discountCents = subtotalCents > 0
    ? calculateDiscountCents(subtotalCents, coupon, currency, subscription?.planId || null)
    : 0;
  const taxableCents = Math.max(0, subtotalCents - discountCents);
  const taxCalc = calculateTaxCents(taxableCents, {
    taxRateBps: customer.taxRateBps || 0,
    taxInclusive: false,
    taxExempt: Boolean(customer.taxExempt),
    reverseCharge: Boolean(customer.reverseCharge && customer.taxId)
  });

  const grossTotalCents = subtotalCents - discountCents + taxCalc.taxCents;
  let creditAppliedCents = 0;

  if (grossTotalCents < 0) {
    // Negative net proration invoice credits customer balance immediately
    const creditAddition = Math.abs(grossTotalCents);
    customer.creditBalanceCents = (customer.creditBalanceCents || 0) + creditAddition;
    customer.updatedAt = new Date(nowMs).toISOString();
  } else if (autoApplyCreditBalance && grossTotalCents > 0 && (customer.creditBalanceCents || 0) > 0) {
    creditAppliedCents = Math.min(customer.creditBalanceCents, grossTotalCents);
    customer.creditBalanceCents -= creditAppliedCents;
    customer.updatedAt = new Date(nowMs).toISOString();
  }

  const amountDueCents = Math.max(0, grossTotalCents - creditAppliedCents);
  const nowIso = new Date(nowMs).toISOString();
  const dueIso = new Date(nowMs + dueDays * 86400000).toISOString();

  const invoice = {
    id: generateId('inv'),
    number: nextInvoiceNumber(state, 'INV'),
    customerId: customer.id,
    subscriptionId: subscription ? subscription.id : null,
    currency,
    status: amountDueCents === 0 ? 'paid' : 'open',
    periodStart: periodStart || nowIso,
    periodEnd: periodEnd || nowIso,
    dueDate: dueIso,
    lineItems: lineItems.map((li) => ({
      id: generateId('li'),
      type: li.type || 'subscription',
      description: String(li.description || ''),
      quantity: Math.trunc(Number(li.quantity ?? 1)),
      unitAmountCents: li.unitAmountCents !== undefined ? Math.trunc(Number(li.unitAmountCents)) : null,
      amountCents: Math.trunc(Number(li.amountCents || 0)),
      proration: Boolean(li.proration),
      periodStart: li.periodStart || periodStart || nowIso,
      periodEnd: li.periodEnd || periodEnd || nowIso
    })),
    couponCode: coupon ? coupon.code : null,
    subtotalCents,
    discountCents,
    taxRateBps: taxCalc.effectiveRateBps,
    reverseChargeApplied: taxCalc.reverseChargeApplied,
    taxCents: taxCalc.taxCents,
    creditAppliedCents,
    totalCents: grossTotalCents,
    amountPaidCents: 0,
    amountDueCents,
    payments: [],
    creditNoteIds: [],
    finalizedAt: nowIso,
    paidAt: amountDueCents === 0 ? nowIso : null,
    createdAt: nowIso,
    updatedAt: nowIso,
    receipt: null
  };

  invoice.receipt = signInvoiceReceipt(state, invoice, masterSecret);
  state.invoices.push(invoice);

  // Post ASC 606 Deferred Revenue Schedule for positive billings
  if (subtotalCents - discountCents > 0) {
    createRevRecScheduleForInvoice(state, invoice, actor);
  }

  if (markPaidImmediately && invoice.amountDueCents > 0) {
    recordInvoicePayment(state, invoice.id, {
      amountCents: invoice.amountDueCents,
      method: paymentMethod,
      nowMs,
      masterSecret,
      actor
    });
  }

  appendAudit(state, {
    actor,
    action: 'invoice.finalized',
    resourceType: 'invoice',
    resourceId: invoice.id,
    details: {
      number: invoice.number,
      customerId: customer.id,
      totalCents: invoice.totalCents,
      amountDueCents: invoice.amountDueCents,
      status: invoice.status
    }
  });

  return invoice;
}

export function recordInvoicePayment(state, invoiceId, {
  amountCents,
  method = 'card',
  reference = null,
  idempotencyKey = null,
  nowMs = Date.now(),
  masterSecret,
  actor = 'system'
} = {}) {
  const invoice = state.invoices.find((i) => i.id === invoiceId);
  if (!invoice) throw httpErr('Invoice not found', 404, 'INVOICE_NOT_FOUND');

  if (idempotencyKey) {
    const existing = invoice.payments.find((p) => p.idempotencyKey === idempotencyKey);
    if (existing) return { invoice, payment: existing, idempotentHit: true, dunningRecovered: null };
  }

  if (invoice.status !== 'open') {
    throw httpErr(`Invoice ${invoice.number} is ${invoice.status} and cannot accept payment`, 409, 'INVALID_INVOICE_STATE');
  }

  const payCents = Math.trunc(Number(amountCents ?? invoice.amountDueCents));
  if (payCents <= 0) throw httpErr('Payment amount must be positive integer cents', 400, 'VALIDATION_ERROR');
  if (payCents > invoice.amountDueCents) {
    throw httpErr(`Payment ${payCents} exceeds amount due ${invoice.amountDueCents}`, 400, 'OVERPAYMENT_REJECTED');
  }

  const nowIso = new Date(nowMs).toISOString();
  const payment = {
    id: generateId('pay'),
    invoiceId: invoice.id,
    amountCents: payCents,
    currency: invoice.currency,
    method: String(method || 'card'),
    reference: reference ? String(reference) : generateId('ref'),
    idempotencyKey: idempotencyKey ? String(idempotencyKey) : null,
    paidAt: nowIso
  };

  invoice.payments.push(payment);
  invoice.amountPaidCents += payCents;
  invoice.amountDueCents -= payCents;
  invoice.updatedAt = nowIso;

  let dunningRecovered = null;
  if (invoice.amountDueCents === 0) {
    invoice.status = 'paid';
    invoice.paidAt = nowIso;
    // Re-sign receipt reflecting PAID status
    invoice.receipt = signInvoiceReceipt(state, invoice, masterSecret);

    // Recover dunning & reactivate past_due subscription if applicable
    dunningRecovered = markDunningRecovered(state, invoice.id, invoice.amountPaidCents, nowMs, actor);
    if (invoice.subscriptionId) {
      const sub = state.subscriptions.find((s) => s.id === invoice.subscriptionId);
      if (sub && sub.status === 'past_due') {
        sub.status = 'active';
        sub.updatedAt = nowIso;
      }
    }
  }

  postPaymentJournalEntry(state, invoice, payment);

  appendAudit(state, {
    actor,
    action: 'invoice.payment_recorded',
    resourceType: 'invoice',
    resourceId: invoice.id,
    details: { paymentId: payment.id, amountCents: payCents, remainingDueCents: invoice.amountDueCents, status: invoice.status }
  });

  return { invoice, payment, idempotentHit: false, dunningRecovered };
}

export function issueCreditNote(state, invoiceId, {
  amountCents,
  reason = 'billing_adjustment',
  settlement = 'customer_balance', // 'customer_balance' | 'external_refund'
  nowMs = Date.now(),
  actor = 'system'
} = {}) {
  const invoice = state.invoices.find((i) => i.id === invoiceId);
  if (!invoice) throw httpErr('Invoice not found', 404, 'INVOICE_NOT_FOUND');
  if (invoice.status === 'void') throw httpErr('Cannot issue credit note on void invoice', 409, 'INVALID_INVOICE_STATE');

  const priorCredited = (state.creditNotes || [])
    .filter((cn) => cn.invoiceId === invoice.id)
    .reduce((sum, cn) => sum + cn.amountCents, 0);
  const maxCreditable = Math.max(0, invoice.totalCents - priorCredited);
  const creditAmt = Math.trunc(Number(amountCents ?? maxCreditable));
  if (creditAmt <= 0 || creditAmt > maxCreditable) {
    throw httpErr(`Credit note amount (${creditAmt}) must be between 1 and ${maxCreditable}`, 400, 'INVALID_CREDIT_AMOUNT');
  }

  const nowIso = new Date(nowMs).toISOString();
  const creditNote = {
    id: generateId('cn'),
    number: nextInvoiceNumber(state, 'CN'),
    invoiceId: invoice.id,
    invoiceNumber: invoice.number,
    customerId: invoice.customerId,
    currency: invoice.currency,
    amountCents: creditAmt,
    reason: String(reason || 'billing_adjustment'),
    settlement: settlement === 'external_refund' ? 'external_refund' : 'customer_balance',
    createdAt: nowIso
  };

  state.creditNotes.push(creditNote);
  invoice.creditNoteIds.push(creditNote.id);
  invoice.updatedAt = nowIso;

  if (creditNote.settlement === 'customer_balance') {
    const customer = state.customers.find((c) => c.id === invoice.customerId);
    if (customer) {
      customer.creditBalanceCents = (customer.creditBalanceCents || 0) + creditAmt;
      customer.updatedAt = nowIso;
    }
  }

  postCreditNoteAccounting(state, invoice, creditNote);

  appendAudit(state, {
    actor,
    action: 'credit_note.issued',
    resourceType: 'credit_note',
    resourceId: creditNote.id,
    details: { invoiceId: invoice.id, number: creditNote.number, amountCents: creditAmt, settlement: creditNote.settlement }
  });

  return creditNote;
}

// =========================================================================
// Subscriptions & Mid-Cycle Proration
// =========================================================================
export function createSubscription(state, input, { nowMs = Date.now(), masterSecret, actor = 'system' } = {}) {
  if (input.idempotencyKey) {
    const hit = state.subscriptions.find((s) => s.idempotencyKey === input.idempotencyKey);
    if (hit) {
      const inv = hit.latestInvoiceId ? state.invoices.find((i) => i.id === hit.latestInvoiceId) : null;
      return { subscription: hit, invoice: inv, idempotentHit: true };
    }
  }

  const customer = state.customers.find((c) => c.id === input.customerId);
  if (!customer) throw httpErr('Customer not found', 404, 'CUSTOMER_NOT_FOUND');
  const plan = state.plans.find((p) => p.id === input.planId);
  if (!plan || !plan.active) throw httpErr('Active plan not found', 404, 'PLAN_NOT_FOUND');

  const quantity = Math.max(1, Math.trunc(Number(input.quantity || 1)));
  const startMs = input.startDate ? Date.parse(input.startDate) : nowMs;
  const trialDays = input.trialDays !== undefined ? Math.max(0, Math.trunc(Number(input.trialDays))) : (plan.trialDays || 0);
  const coupon = input.couponCode ? resolveValidCoupon(state, input.couponCode, plan.id, plan.currency, startMs) : null;

  const recurringAmountCents = calculateRecurringAmountCents(plan, quantity);
  const mrrCents = normalizeToMrrCents(recurringAmountCents, plan.interval);
  const isTrial = trialDays > 0;
  const periodStartIso = new Date(startMs).toISOString();
  const periodEndIso = isTrial
    ? new Date(startMs + trialDays * 86400000).toISOString()
    : addBillingInterval(startMs, plan.interval);

  const sub = {
    id: input.id || generateId('sub'),
    customerId: customer.id,
    planId: plan.id,
    planCode: plan.code,
    planName: plan.name,
    currency: plan.currency,
    interval: plan.interval,
    billingModel: plan.billingModel,
    quantity,
    recurringAmountCents,
    mrrCents,
    status: isTrial ? 'trialing' : 'active',
    trialEnd: isTrial ? periodEndIso : null,
    currentPeriodStart: periodStartIso,
    currentPeriodEnd: periodEndIso,
    cancelAtPeriodEnd: false,
    canceledAt: null,
    pausedAt: null,
    couponCode: coupon ? coupon.code : null,
    couponRemainingCycles: coupon ? (coupon.duration === 'once' ? 1 : (coupon.duration === 'repeating' ? coupon.durationMonths : null)) : 0,
    latestInvoiceId: null,
    idempotencyKey: input.idempotencyKey ? String(input.idempotencyKey) : null,
    createdAt: periodStartIso,
    updatedAt: periodStartIso
  };

  if (coupon) {
    coupon.redemptionCount += 1;
  }

  state.subscriptions.push(sub);

  let invoice = null;
  if (!isTrial) {
    invoice = buildAndFinalizeInvoice(state, {
      customer,
      subscription: sub,
      lineItems: [
        {
          type: 'subscription',
          description: `${plan.name} (${plan.interval}, ${quantity} ${plan.billingModel === 'flat' ? 'plan' : 'seat(s)'})`,
          quantity,
          unitAmountCents: plan.unitAmountCents,
          amountCents: recurringAmountCents,
          periodStart: periodStartIso,
          periodEnd: periodEndIso
        }
      ],
      coupon,
      periodStart: periodStartIso,
      periodEnd: periodEndIso,
      nowMs: startMs,
      markPaidImmediately: Boolean(input.markPaidImmediately),
      masterSecret,
      actor
    });
    sub.latestInvoiceId = invoice.id;
    if (coupon && coupon.duration === 'once') {
      sub.couponRemainingCycles = 0;
    } else if (coupon && coupon.duration === 'repeating') {
      sub.couponRemainingCycles = Math.max(0, (sub.couponRemainingCycles || 1) - 1);
    }

    recordMrrMovement(state, {
      type: 'new',
      subscriptionId: sub.id,
      customerId: customer.id,
      deltaMrrCents: sub.mrrCents,
      currency: sub.currency,
      reason: `New subscription to ${plan.name}`
    });
  }

  appendAudit(state, {
    actor,
    action: 'subscription.created',
    resourceType: 'subscription',
    resourceId: sub.id,
    details: { customerId: customer.id, planId: plan.id, quantity, status: sub.status, mrrCents: sub.mrrCents }
  });

  return { subscription: sub, invoice, idempotentHit: false };
}

export function previewSubscriptionChange(state, subscriptionId, {
  newPlanId,
  newQuantity,
  effectiveAt = null,
  prorationBehavior = 'create_prorations',
  nowMs = Date.now()
} = {}) {
  const sub = state.subscriptions.find((s) => s.id === subscriptionId);
  if (!sub) throw httpErr('Subscription not found', 404, 'SUBSCRIPTION_NOT_FOUND');
  const customer = state.customers.find((c) => c.id === sub.customerId);
  const oldPlan = state.plans.find((p) => p.id === sub.planId);
  const targetPlan = newPlanId ? state.plans.find((p) => p.id === newPlanId) : oldPlan;
  if (!targetPlan) throw httpErr('Target plan not found', 404, 'PLAN_NOT_FOUND');
  if (targetPlan.currency !== sub.currency) {
    throw httpErr(`Cross-currency plan change not allowed (${sub.currency} -> ${targetPlan.currency})`, 400, 'CURRENCY_MISMATCH');
  }

  const qty = newQuantity !== undefined ? Math.max(1, Math.trunc(Number(newQuantity))) : sub.quantity;
  const effMs = effectiveAt ? Date.parse(effectiveAt) : nowMs;
  const oldRecurringCents = sub.recurringAmountCents;
  const newRecurringCents = calculateRecurringAmountCents(targetPlan, qty);
  const oldMrrCents = sub.mrrCents;
  const newMrrCents = normalizeToMrrCents(newRecurringCents, targetPlan.interval);

  const proration = calculateProration({
    periodStartMs: Date.parse(sub.currentPeriodStart),
    periodEndMs: Date.parse(sub.currentPeriodEnd),
    effectiveMs: effMs,
    oldPlanName: oldPlan ? oldPlan.name : sub.planName,
    newPlanName: targetPlan.name,
    oldQuantity: sub.quantity,
    newQuantity: qty,
    oldRecurringCents,
    newRecurringCents,
    currency: sub.currency,
    behavior: sub.status === 'trialing' ? 'none' : prorationBehavior
  });

  const taxPreview = proration.netProrationCents > 0
    ? calculateTaxCents(proration.netProrationCents, {
      taxRateBps: customer?.taxRateBps || 0,
      taxExempt: Boolean(customer?.taxExempt),
      reverseCharge: Boolean(customer?.reverseCharge && customer?.taxId)
    })
    : { taxCents: 0, grossWithTaxCents: proration.netProrationCents };

  return {
    subscriptionId: sub.id,
    oldPlanId: sub.planId,
    newPlanId: targetPlan.id,
    oldQuantity: sub.quantity,
    newQuantity: qty,
    oldRecurringCents,
    newRecurringCents,
    oldMrrCents,
    newMrrCents,
    deltaMrrCents: newMrrCents - oldMrrCents,
    proration,
    estimatedTaxCents: taxPreview.taxCents,
    estimatedImmediateChargeCents: taxPreview.grossWithTaxCents
  };
}

export function applySubscriptionChange(state, subscriptionId, {
  newPlanId,
  newQuantity,
  effectiveAt = null,
  prorationBehavior = 'create_prorations',
  markPaidImmediately = false,
  nowMs = Date.now(),
  masterSecret,
  actor = 'system'
} = {}) {
  const preview = previewSubscriptionChange(state, subscriptionId, {
    newPlanId,
    newQuantity,
    effectiveAt,
    prorationBehavior,
    nowMs
  });
  const sub = state.subscriptions.find((s) => s.id === subscriptionId);
  if (sub.status === 'canceled') throw httpErr('Cannot modify a canceled subscription', 409, 'SUBSCRIPTION_CANCELED');
  const customer = state.customers.find((c) => c.id === sub.customerId);
  const targetPlan = state.plans.find((p) => p.id === preview.newPlanId);
  const effMs = effectiveAt ? Date.parse(effectiveAt) : nowMs;
  const effIso = new Date(effMs).toISOString();

  sub.planId = targetPlan.id;
  sub.planCode = targetPlan.code;
  sub.planName = targetPlan.name;
  sub.interval = targetPlan.interval;
  sub.billingModel = targetPlan.billingModel;
  sub.quantity = preview.newQuantity;
  sub.recurringAmountCents = preview.newRecurringCents;
  sub.mrrCents = preview.newMrrCents;
  sub.updatedAt = effIso;

  let prorationInvoice = null;
  if (preview.proration.lineItems.length > 0 && preview.proration.netProrationCents !== 0) {
    prorationInvoice = buildAndFinalizeInvoice(state, {
      customer,
      subscription: sub,
      lineItems: preview.proration.lineItems,
      periodStart: effIso,
      periodEnd: sub.currentPeriodEnd,
      nowMs: effMs,
      markPaidImmediately,
      masterSecret,
      actor
    });
    sub.latestInvoiceId = prorationInvoice.id;
  }

  if (sub.status === 'active' || sub.status === 'past_due') {
    const delta = preview.deltaMrrCents;
    if (delta > 0) {
      recordMrrMovement(state, {
        type: 'expansion',
        subscriptionId: sub.id,
        customerId: customer.id,
        deltaMrrCents: delta,
        currency: sub.currency,
        reason: `Upgraded to ${targetPlan.name} (${sub.quantity} seats)`
      });
    } else if (delta < 0) {
      recordMrrMovement(state, {
        type: 'contraction',
        subscriptionId: sub.id,
        customerId: customer.id,
        deltaMrrCents: delta,
        currency: sub.currency,
        reason: `Downgraded to ${targetPlan.name} (${sub.quantity} seats)`
      });
    }
  }

  appendAudit(state, {
    actor,
    action: 'subscription.changed',
    resourceType: 'subscription',
    resourceId: sub.id,
    details: {
      oldPlanId: preview.oldPlanId,
      newPlanId: preview.newPlanId,
      oldQuantity: preview.oldQuantity,
      newQuantity: preview.newQuantity,
      netProrationCents: preview.proration.netProrationCents,
      prorationInvoiceId: prorationInvoice ? prorationInvoice.id : null
    }
  });

  return { subscription: sub, preview, prorationInvoice };
}

export function cancelSubscription(state, subscriptionId, { atPeriodEnd = true, nowMs = Date.now(), actor = 'system' } = {}) {
  const sub = state.subscriptions.find((s) => s.id === subscriptionId);
  if (!sub) throw httpErr('Subscription not found', 404, 'SUBSCRIPTION_NOT_FOUND');
  if (sub.status === 'canceled') return sub;

  const nowIso = new Date(nowMs).toISOString();
  if (atPeriodEnd) {
    sub.cancelAtPeriodEnd = true;
    sub.updatedAt = nowIso;
  } else {
    const wasPaying = sub.status === 'active' || sub.status === 'past_due';
    sub.status = 'canceled';
    sub.canceledAt = nowIso;
    sub.cancelAtPeriodEnd = false;
    sub.updatedAt = nowIso;
    if (wasPaying && sub.mrrCents > 0) {
      recordMrrMovement(state, {
        type: 'churn',
        subscriptionId: sub.id,
        customerId: sub.customerId,
        deltaMrrCents: -sub.mrrCents,
        currency: sub.currency,
        reason: 'Immediate subscription cancellation'
      });
    }
  }

  appendAudit(state, {
    actor,
    action: atPeriodEnd ? 'subscription.cancel_scheduled' : 'subscription.canceled',
    resourceType: 'subscription',
    resourceId: sub.id,
    details: { atPeriodEnd }
  });
  return sub;
}

export function pauseOrResumeSubscription(state, subscriptionId, action, { nowMs = Date.now(), actor = 'system' } = {}) {
  const sub = state.subscriptions.find((s) => s.id === subscriptionId);
  if (!sub) throw httpErr('Subscription not found', 404, 'SUBSCRIPTION_NOT_FOUND');
  const nowIso = new Date(nowMs).toISOString();

  if (action === 'pause') {
    if (sub.status !== 'active') throw httpErr(`Cannot pause subscription in status ${sub.status}`, 409, 'INVALID_STATE');
    sub.status = 'paused';
    sub.pausedAt = nowIso;
    sub.updatedAt = nowIso;
    recordMrrMovement(state, {
      type: 'churn',
      subscriptionId: sub.id,
      customerId: sub.customerId,
      deltaMrrCents: -sub.mrrCents,
      currency: sub.currency,
      reason: 'Subscription paused'
    });
  } else {
    if (sub.status !== 'paused' && sub.status !== 'unpaid') {
      throw httpErr(`Cannot resume subscription in status ${sub.status}`, 409, 'INVALID_STATE');
    }
    sub.status = 'active';
    sub.pausedAt = null;
    sub.updatedAt = nowIso;
    recordMrrMovement(state, {
      type: 'reactivation',
      subscriptionId: sub.id,
      customerId: sub.customerId,
      deltaMrrCents: sub.mrrCents,
      currency: sub.currency,
      reason: 'Subscription resumed'
    });
  }

  appendAudit(state, {
    actor,
    action: `subscription.${action}d`,
    resourceType: 'subscription',
    resourceId: sub.id,
    details: { status: sub.status }
  });
  return sub;
}

// =========================================================================
// Metered Usage Events & Renewal Billing Tick
// =========================================================================
export function recordUsageEvent(state, input, actor = 'system') {
  const sub = state.subscriptions.find((s) => s.id === input.subscriptionId);
  if (!sub) throw httpErr('Subscription not found', 404, 'SUBSCRIPTION_NOT_FOUND');
  if (!input.metricKey || !String(input.metricKey).trim()) throw httpErr('metricKey is required', 400, 'VALIDATION_ERROR');
  const qty = Math.trunc(Number(input.quantity || 0));
  if (qty <= 0) throw httpErr('Usage quantity must be a positive integer', 400, 'VALIDATION_ERROR');

  if (input.idempotencyKey) {
    const existing = state.usageEvents.find((u) => u.idempotencyKey === input.idempotencyKey);
    if (existing) return { event: existing, idempotentHit: true };
  }

  const event = {
    id: generateId('usg'),
    subscriptionId: sub.id,
    customerId: sub.customerId,
    metricKey: String(input.metricKey).trim(),
    quantity: qty,
    ts: input.ts || new Date().toISOString(),
    idempotencyKey: input.idempotencyKey ? String(input.idempotencyKey) : null,
    billedInvoiceId: null
  };
  state.usageEvents.push(event);
  appendAudit(state, {
    actor,
    action: 'usage.recorded',
    resourceType: 'usage_event',
    resourceId: event.id,
    details: { subscriptionId: sub.id, metricKey: event.metricKey, quantity: qty }
  });
  return { event, idempotentHit: false };
}

export function processBillingCycleTick(state, { nowMs = Date.now(), masterSecret, actor = 'system' } = {}) {
  const renewed = [];
  const canceled = [];
  const invoicesGenerated = [];

  for (const sub of state.subscriptions) {
    if (sub.status !== 'active' && sub.status !== 'trialing') continue;
    const endMs = Date.parse(sub.currentPeriodEnd);
    if (endMs > nowMs) continue;

    if (sub.cancelAtPeriodEnd) {
      sub.status = 'canceled';
      sub.canceledAt = new Date(endMs).toISOString();
      sub.cancelAtPeriodEnd = false;
      sub.updatedAt = new Date(nowMs).toISOString();
      if (sub.mrrCents > 0) {
        recordMrrMovement(state, {
          type: 'churn',
          subscriptionId: sub.id,
          customerId: sub.customerId,
          deltaMrrCents: -sub.mrrCents,
          currency: sub.currency,
          reason: 'Scheduled end-of-period cancellation'
        });
      }
      canceled.push(sub.id);
      continue;
    }

    const customer = state.customers.find((c) => c.id === sub.customerId);
    const plan = state.plans.find((p) => p.id === sub.planId);
    if (!customer || !plan) continue;

    const wasTrial = sub.status === 'trialing';
    const nextStartIso = sub.currentPeriodEnd;
    const nextEndIso = addBillingInterval(nextStartIso, sub.interval);

    const lineItems = [
      {
        type: 'subscription',
        description: `${plan.name} Renewal (${plan.interval}, ${sub.quantity} ${plan.billingModel === 'flat' ? 'plan' : 'seat(s)'})`,
        quantity: sub.quantity,
        unitAmountCents: plan.unitAmountCents,
        amountCents: sub.recurringAmountCents,
        periodStart: nextStartIso,
        periodEnd: nextEndIso
      }
    ];

    // Roll up unbilled metered usage events for this subscription
    const unbilledUsage = state.usageEvents.filter((u) => u.subscriptionId === sub.id && !u.billedInvoiceId);
    const meteredComponents = Array.isArray(plan.meteredComponents) ? plan.meteredComponents : [];
    for (const comp of meteredComponents) {
      const matching = unbilledUsage.filter((u) => u.metricKey === comp.metricKey);
      if (matching.length === 0) continue;
      let aggQty = 0;
      if (comp.aggregation === 'max') {
        aggQty = Math.max(...matching.map((m) => m.quantity));
      } else if (comp.aggregation === 'last') {
        aggQty = matching[matching.length - 1].quantity;
      } else {
        aggQty = matching.reduce((s, m) => s + m.quantity, 0);
      }
      const meteredCents = calculateMeteredComponentCents(comp, aggQty);
      if (meteredCents > 0) {
        lineItems.push({
          type: 'metered_usage',
          description: `${comp.name || comp.metricKey}: ${aggQty.toLocaleString('en-US')} units (${comp.includedUnits || 0} included)`,
          quantity: aggQty,
          unitAmountCents: comp.unitAmountCents || 0,
          amountCents: meteredCents,
          periodStart: sub.currentPeriodStart,
          periodEnd: sub.currentPeriodEnd
        });
      }
    }

    // Apply recurring/forever coupon if cycles remain
    let activeCoupon = null;
    if (sub.couponCode) {
      const cpn = state.coupons.find((c) => c.code === sub.couponCode);
      if (cpn && (cpn.duration === 'forever' || (sub.couponRemainingCycles && sub.couponRemainingCycles > 0))) {
        activeCoupon = cpn;
        if (cpn.duration === 'repeating') {
          sub.couponRemainingCycles = Math.max(0, sub.couponRemainingCycles - 1);
        } else if (cpn.duration === 'once') {
          sub.couponRemainingCycles = 0;
        }
      }
    }

    const invoice = buildAndFinalizeInvoice(state, {
      customer,
      subscription: sub,
      lineItems,
      coupon: activeCoupon,
      periodStart: nextStartIso,
      periodEnd: nextEndIso,
      nowMs,
      masterSecret,
      actor
    });

    for (const u of unbilledUsage) {
      u.billedInvoiceId = invoice.id;
    }

    sub.status = 'active';
    sub.trialEnd = null;
    sub.currentPeriodStart = nextStartIso;
    sub.currentPeriodEnd = nextEndIso;
    sub.latestInvoiceId = invoice.id;
    sub.updatedAt = new Date(nowMs).toISOString();

    if (wasTrial) {
      recordMrrMovement(state, {
        type: 'new',
        subscriptionId: sub.id,
        customerId: customer.id,
        deltaMrrCents: sub.mrrCents,
        currency: sub.currency,
        reason: `Trial converted to paid ${plan.name}`
      });
    }

    renewed.push(sub.id);
    invoicesGenerated.push(invoice.id);
  }

  return { renewed, canceled, invoicesGenerated };
}
