import { generateId, appendAudit } from './security.js';

export const HARD_DECLINE_CODES = Object.freeze([
  'stolen_card',
  'lost_card',
  'fraudulent',
  'card_not_supported',
  'invalid_account',
  'account_closed',
  'do_not_try_again'
]);

export const DEFAULT_DUNNING_POLICY = Object.freeze({
  enabled: true,
  retryScheduleDays: [1, 3, 7, 14], // Days after initial failure
  gracePeriodDays: 14,
  exhaustionAction: 'mark_unpaid', // 'mark_unpaid' | 'pause_subscription' | 'cancel_subscription'
  hardDeclineImmediateEscalation: true,
  sendCustomerNotices: true
});

export function isHardDecline(code) {
  return HARD_DECLINE_CODES.includes(String(code || '').trim().toLowerCase());
}

export function getDunningPolicy(state) {
  return {
    ...DEFAULT_DUNNING_POLICY,
    ...(state.dunningPolicy || {})
  };
}

export function updateDunningPolicy(state, patch, actor = 'system') {
  const current = getDunningPolicy(state);
  const retryDays = Array.isArray(patch.retryScheduleDays)
    ? patch.retryScheduleDays.map((d) => Math.max(1, Math.trunc(Number(d)))).sort((a, b) => a - b)
    : current.retryScheduleDays;
  const validActions = new Set(['mark_unpaid', 'pause_subscription', 'cancel_subscription']);
  const exhaustionAction = validActions.has(patch.exhaustionAction) ? patch.exhaustionAction : current.exhaustionAction;

  state.dunningPolicy = {
    enabled: patch.enabled !== undefined ? Boolean(patch.enabled) : current.enabled,
    retryScheduleDays: retryDays.length ? retryDays : [1, 3, 7],
    gracePeriodDays: patch.gracePeriodDays !== undefined ? Math.max(1, Math.trunc(Number(patch.gracePeriodDays))) : current.gracePeriodDays,
    exhaustionAction,
    hardDeclineImmediateEscalation: patch.hardDeclineImmediateEscalation !== undefined
      ? Boolean(patch.hardDeclineImmediateEscalation)
      : current.hardDeclineImmediateEscalation,
    sendCustomerNotices: patch.sendCustomerNotices !== undefined ? Boolean(patch.sendCustomerNotices) : current.sendCustomerNotices
  };

  appendAudit(state, {
    actor,
    action: 'dunning.policy_updated',
    resourceType: 'dunning_policy',
    resourceId: 'default',
    details: state.dunningPolicy
  });
  return state.dunningPolicy;
}

export function triggerPaymentFailure(state, invoiceId, {
  failureCode = 'insufficient_funds',
  failureMessage = 'Payment method declined',
  nowMs = Date.now(),
  actor = 'system'
} = {}) {
  const invoice = (state.invoices || []).find((i) => i.id === invoiceId);
  if (!invoice) throw Object.assign(new Error('Invoice not found'), { statusCode: 404, code: 'INVOICE_NOT_FOUND' });
  if (invoice.status !== 'open') {
    throw Object.assign(new Error(`Cannot record payment failure on ${invoice.status} invoice`), { statusCode: 409, code: 'INVALID_INVOICE_STATE' });
  }

  const policy = getDunningPolicy(state);
  if (!Array.isArray(state.dunningCampaigns)) state.dunningCampaigns = [];

  const sub = invoice.subscriptionId
    ? (state.subscriptions || []).find((s) => s.id === invoice.subscriptionId)
    : null;
  if (sub && sub.status === 'active') {
    sub.status = 'past_due';
    sub.updatedAt = new Date(nowMs).toISOString();
  }

  let campaign = state.dunningCampaigns.find((c) => c.invoiceId === invoice.id && c.status === 'active');
  const hardDecline = isHardDecline(failureCode);
  const nowIso = new Date(nowMs).toISOString();

  if (!campaign) {
    const firstDelayDays = policy.retryScheduleDays[0] || 1;
    const graceMs = nowMs + policy.gracePeriodDays * 86400000;
    campaign = {
      id: generateId('dun'),
      invoiceId: invoice.id,
      invoiceNumber: invoice.number,
      customerId: invoice.customerId,
      subscriptionId: invoice.subscriptionId || null,
      currency: invoice.currency,
      amountAtRiskCents: invoice.amountDueCents,
      recoveredCents: 0,
      status: 'active',
      declineType: hardDecline ? 'hard' : 'soft',
      lastFailureCode: failureCode,
      attemptCount: 1,
      maxAttempts: policy.retryScheduleDays.length + 1,
      startedAt: nowIso,
      graceEndsAt: new Date(graceMs).toISOString(),
      nextRetryAt: (hardDecline && policy.hardDeclineImmediateEscalation)
        ? null
        : new Date(nowMs + firstDelayDays * 86400000).toISOString(),
      recoveredAt: null,
      exhaustedAt: null,
      exhaustionActionApplied: null,
      history: [
        {
          attempt: 1,
          ts: nowIso,
          result: 'failed',
          failureCode,
          failureMessage,
          declineType: hardDecline ? 'hard' : 'soft',
          noticeSent: policy.sendCustomerNotices ? (hardDecline ? 'urgent_card_replacement' : 'payment_failed_notice') : null
        }
      ]
    };
    state.dunningCampaigns.push(campaign);
  } else {
    campaign.attemptCount += 1;
    campaign.lastFailureCode = failureCode;
    campaign.declineType = hardDecline ? 'hard' : 'soft';
    campaign.amountAtRiskCents = invoice.amountDueCents;
    const nextIdx = campaign.attemptCount - 1;
    if (hardDecline && policy.hardDeclineImmediateEscalation) {
      campaign.nextRetryAt = null;
    } else if (nextIdx < policy.retryScheduleDays.length) {
      const startMs = Date.parse(campaign.startedAt);
      campaign.nextRetryAt = new Date(startMs + policy.retryScheduleDays[nextIdx] * 86400000).toISOString();
    } else {
      campaign.nextRetryAt = null;
    }
    campaign.history.push({
      attempt: campaign.attemptCount,
      ts: nowIso,
      result: 'failed',
      failureCode,
      failureMessage,
      declineType: hardDecline ? 'hard' : 'soft',
      noticeSent: policy.sendCustomerNotices ? `retry_${campaign.attemptCount}_notice` : null
    });
  }

  let exhausted = false;
  if ((hardDecline && policy.hardDeclineImmediateEscalation) || !campaign.nextRetryAt) {
    exhausted = true;
    applyDunningExhaustion(state, campaign, invoice, sub, policy, nowIso, actor);
  }

  appendAudit(state, {
    actor,
    action: exhausted ? 'dunning.exhausted' : 'dunning.payment_failed',
    resourceType: 'dunning_campaign',
    resourceId: campaign.id,
    details: { invoiceId: invoice.id, failureCode, declineType: campaign.declineType, attemptCount: campaign.attemptCount, exhausted }
  });

  return { campaign, exhausted, invoice, subscription: sub };
}

function applyDunningExhaustion(state, campaign, invoice, sub, policy, nowIso, actor) {
  campaign.status = 'exhausted';
  campaign.exhaustedAt = nowIso;
  campaign.nextRetryAt = null;
  campaign.exhaustionActionApplied = policy.exhaustionAction;

  if (invoice && invoice.status === 'open') {
    invoice.status = 'uncollectible';
    invoice.updatedAt = nowIso;
  }
  if (sub && sub.status !== 'canceled') {
    if (policy.exhaustionAction === 'pause_subscription') {
      sub.status = 'paused';
      sub.pausedAt = nowIso;
    } else if (policy.exhaustionAction === 'cancel_subscription') {
      sub.status = 'canceled';
      sub.canceledAt = nowIso;
    } else {
      sub.status = 'unpaid';
    }
    sub.updatedAt = nowIso;
  }
  appendAudit(state, {
    actor,
    action: 'dunning.exhaustion_action_applied',
    resourceType: 'subscription',
    resourceId: sub ? sub.id : invoice.id,
    details: { action: policy.exhaustionAction, campaignId: campaign.id }
  });
}

export function markDunningRecovered(state, invoiceId, recoveredCents, nowMs = Date.now(), actor = 'system') {
  const campaign = (state.dunningCampaigns || []).find((c) => c.invoiceId === invoiceId && c.status === 'active');
  if (!campaign) return null;
  const nowIso = new Date(nowMs).toISOString();
  campaign.status = 'recovered';
  campaign.recoveredAt = nowIso;
  campaign.recoveredCents = Math.trunc(Number(recoveredCents || campaign.amountAtRiskCents));
  campaign.nextRetryAt = null;
  campaign.history.push({
    attempt: campaign.attemptCount + 1,
    ts: nowIso,
    result: 'recovered',
    recoveredCents: campaign.recoveredCents,
    noticeSent: 'payment_recovered_receipt'
  });

  appendAudit(state, {
    actor,
    action: 'dunning.recovered',
    resourceType: 'dunning_campaign',
    resourceId: campaign.id,
    details: { invoiceId, recoveredCents: campaign.recoveredCents }
  });
  return campaign;
}

export function processDunningTick(state, { nowMs = Date.now(), simulateOutcome = 'fail', failureCode = 'insufficient_funds', actor = 'system' } = {}) {
  const policy = getDunningPolicy(state);
  if (!policy.enabled) {
    return { processed: 0, retried: [], exhausted: [], recovered: [] };
  }
  const retried = [];
  const exhausted = [];
  const recovered = [];

  for (const campaign of (state.dunningCampaigns || [])) {
    if (campaign.status !== 'active') continue;
    const dueMs = campaign.nextRetryAt ? Date.parse(campaign.nextRetryAt) : Infinity;
    if (dueMs > nowMs) continue;

    if (simulateOutcome === 'recover') {
      recovered.push({ campaignId: campaign.id, invoiceId: campaign.invoiceId, amountCents: campaign.amountAtRiskCents });
      continue;
    }

    const res = triggerPaymentFailure(state, campaign.invoiceId, {
      failureCode,
      failureMessage: `Scheduled dunning retry #${campaign.attemptCount + 1} failed (${failureCode})`,
      nowMs,
      actor
    });
    retried.push({ campaignId: campaign.id, invoiceId: campaign.invoiceId, attemptCount: res.campaign.attemptCount, exhausted: res.exhausted });
    if (res.exhausted) {
      exhausted.push({ campaignId: campaign.id, invoiceId: campaign.invoiceId, action: res.campaign.exhaustionActionApplied });
    }
  }

  return {
    processed: retried.length + recovered.length,
    retried,
    exhausted,
    recovered
  };
}
