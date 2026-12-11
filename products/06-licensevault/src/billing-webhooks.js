import crypto from 'node:crypto';
import { timingSafeEqualStr } from './security.js';

/**
 * Generates a real Stripe-compatible Stripe-Signature header (`t=<ts>,v1=<hmac_hex>`).
 */
export function signStripeWebhook(rawBody, secret, timestampSec = Math.floor(Date.now() / 1000)) {
  const payload = `${timestampSec}.${rawBody}`;
  const sig = crypto.createHmac('sha256', String(secret)).update(payload, 'utf8').digest('hex');
  return `t=${timestampSec},v1=${sig}`;
}

/**
 * Verifies Stripe-Signature header with timing-safe comparison and replay protection.
 */
export function verifyStripeWebhook(rawBody, signatureHeader, secret, { toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'Missing Stripe-Signature header' };
  }
  const parts = signatureHeader.split(',').map((p) => p.trim());
  let timestamp = null;
  const v1Sigs = [];
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key === 't') timestamp = Number(val);
    if (key === 'v1') v1Sigs.push(val);
  }
  if (!Number.isFinite(timestamp) || v1Sigs.length === 0) {
    return { valid: false, reason: 'Malformed Stripe-Signature header (missing t or v1)' };
  }
  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { valid: false, reason: `Stripe webhook timestamp outside ±${toleranceSec}s replay window` };
  }
  const expected = crypto.createHmac('sha256', String(secret)).update(`${timestamp}.${rawBody}`, 'utf8').digest('hex');
  const matched = v1Sigs.some((sig) => timingSafeEqualStr(sig, expected));
  if (!matched) {
    return { valid: false, reason: 'Stripe webhook HMAC-SHA256 signature mismatch' };
  }
  return { valid: true, timestamp, reason: null };
}

/**
 * Signs a Paddle / LemonSqueezy / Generic HMAC-SHA256 webhook payload.
 */
export function signGenericBillingWebhook(rawBody, secret) {
  return crypto.createHmac('sha256', String(secret)).update(String(rawBody), 'utf8').digest('hex');
}

/**
 * Verifies Paddle / LemonSqueezy / Generic HMAC-SHA256 webhook header (`X-Signature` or `Paddle-Signature`).
 */
export function verifyGenericBillingWebhook(rawBody, signatureHeader, secret) {
  if (!signatureHeader || typeof signatureHeader !== 'string') {
    return { valid: false, reason: 'Missing billing signature header' };
  }
  let candidate = signatureHeader.trim();
  // Support Paddle `ts=...;h1=...` as well as direct hex or `sha256=...`
  if (candidate.includes('h1=')) {
    const map = {};
    for (const part of candidate.split(';')) {
      const [k, v] = part.split('=').map((x) => x.trim());
      if (k && v) map[k] = v;
    }
    if (map.ts && map.h1) {
      const expectedPaddle = crypto.createHmac('sha256', String(secret)).update(`${map.ts}:${rawBody}`, 'utf8').digest('hex');
      if (timingSafeEqualStr(map.h1, expectedPaddle)) {
        return { valid: true, reason: null };
      }
      return { valid: false, reason: 'Paddle webhook HMAC-SHA256 signature mismatch' };
    }
  }
  if (candidate.startsWith('sha256=')) {
    candidate = candidate.slice(7);
  }
  const expected = signGenericBillingWebhook(rawBody, secret);
  if (!timingSafeEqualStr(candidate, expected)) {
    return { valid: false, reason: 'Billing webhook HMAC-SHA256 signature mismatch' };
  }
  return { valid: true, reason: null };
}

/**
 * Normalizes Stripe, Paddle, LemonSqueezy, and Generic webhook payloads into a unified provisioning action.
 */
export function normalizeBillingEvent(provider, body = {}) {
  const prov = String(provider || 'generic').toLowerCase();
  const eventType = String(body.type || body.event_type || body.event || '');
  const eventId = String(body.id || body.event_id || body.eventId || `evt_${crypto.randomBytes(6).toString('hex')}`);

  if (prov === 'stripe') {
    const obj = body?.data?.object || {};
    const meta = obj.metadata || {};
    const email = obj.customer_email || obj.customer_details?.email || meta.customerEmail || '';
    const name = obj.customer_details?.name || meta.customerName || email.split('@')[0] || 'Stripe Customer';
    const externalSubId = String(obj.subscription || obj.id || meta.billingExternalId || '');
    const amountCents = Number(obj.amount_total ?? obj.amount_paid ?? obj.amount ?? 0);

    if (eventType === 'checkout.session.completed' || eventType === 'customer.subscription.created') {
      return {
        eventId,
        provider: prov,
        eventType,
        action: 'PROVISION',
        customerEmail: email,
        customerName: name,
        productSlug: meta.productSlug || meta.product || '',
        policySlug: meta.policySlug || meta.plan || '',
        billingExternalId: externalSubId,
        amountCents,
        currency: String(obj.currency || 'usd').toUpperCase(),
        extendDays: Number(meta.extendDays || 30)
      };
    }
    if (eventType === 'invoice.paid' || eventType === 'invoice.payment_succeeded') {
      return {
        eventId,
        provider: prov,
        eventType,
        action: 'RENEW',
        customerEmail: email,
        customerName: name,
        productSlug: meta.productSlug || '',
        policySlug: meta.policySlug || '',
        billingExternalId: String(obj.subscription || meta.billingExternalId || obj.id || ''),
        amountCents,
        currency: String(obj.currency || 'usd').toUpperCase(),
        extendDays: Number(meta.extendDays || 30)
      };
    }
    if (eventType === 'customer.subscription.deleted' || eventType === 'charge.refunded' || eventType === 'charge.dispute.created') {
      return {
        eventId,
        provider: prov,
        eventType,
        action: 'REVOKE',
        customerEmail: email,
        customerName: name,
        productSlug: meta.productSlug || '',
        policySlug: meta.policySlug || '',
        billingExternalId: String(obj.subscription || obj.payment_intent || meta.billingExternalId || obj.id || ''),
        reason: `Automated billing event: ${eventType}`
      };
    }
    if (eventType === 'customer.subscription.updated') {
      return {
        eventId,
        provider: prov,
        eventType,
        action: obj.status === 'past_due' || obj.status === 'unpaid' ? 'SUSPEND' : 'UPGRADE',
        customerEmail: email,
        customerName: name,
        productSlug: meta.productSlug || '',
        policySlug: meta.policySlug || '',
        billingExternalId: String(obj.id || meta.billingExternalId || ''),
        reason: `Stripe subscription status: ${obj.status || 'updated'}`
      };
    }
  }

  // Paddle / LemonSqueezy / Generic unified schema
  const data = body.data || body;
  const custom = data.custom_data || data.metadata || {};
  const actionMap = {
    'transaction.completed': 'PROVISION',
    'order.created': 'PROVISION',
    'license.provision': 'PROVISION',
    'subscription.renewed': 'RENEW',
    'license.renew': 'RENEW',
    'subscription.canceled': 'REVOKE',
    'order.refunded': 'REVOKE',
    'license.revoke': 'REVOKE',
    'subscription.paused': 'SUSPEND',
    'subscription.updated': 'UPGRADE'
  };

  return {
    eventId,
    provider: prov,
    eventType: eventType || 'generic.event',
    action: actionMap[eventType] || String(data.action || 'IGNORED').toUpperCase(),
    customerEmail: data.customerEmail || data.customer_email || custom.customerEmail || '',
    customerName: data.customerName || data.customer_name || custom.customerName || 'Customer',
    productSlug: data.productSlug || custom.productSlug || '',
    policySlug: data.policySlug || custom.policySlug || '',
    billingExternalId: String(data.billingExternalId || data.subscription_id || data.id || ''),
    amountCents: Number(data.amountCents ?? data.amount ?? 0),
    currency: String(data.currency || 'USD').toUpperCase(),
    extendDays: Number(data.extendDays || custom.extendDays || 30),
    reason: data.reason || `Billing event ${eventType}`
  };
}
