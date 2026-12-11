import { appendAudit, generateId } from './security.js';
import { renderChannelContent } from './template-engine.js';
import { evaluateSubscriberPreference, buildRfc8058Headers } from './preference-engine.js';
import {
  buildDigestContext,
  cancelDigestsByKey,
  enqueueDigestEvent,
  findDueDigests
} from './digest-engine.js';
import { attemptChannelDelivery, checkThrottle } from './delivery-engine.js';

function ensureStateCollections(state) {
  if (!Array.isArray(state.topics)) state.topics = [];
  if (!Array.isArray(state.templates)) state.templates = [];
  if (!Array.isArray(state.workflows)) state.workflows = [];
  if (!Array.isArray(state.subscribers)) state.subscribers = [];
  if (!Array.isArray(state.providers)) state.providers = [];
  if (!Array.isArray(state.triggers)) state.triggers = [];
  if (!Array.isArray(state.deliveries)) state.deliveries = [];
  if (!Array.isArray(state.digests)) state.digests = [];
  if (!Array.isArray(state.scheduledNotifications)) state.scheduledNotifications = [];
  if (!Array.isArray(state.inbox)) state.inbox = [];
  if (!Array.isArray(state.sandboxSink)) state.sandboxSink = [];
  if (!Array.isArray(state.tokens)) state.tokens = [];
  if (!Array.isArray(state.auditLogs)) state.auditLogs = [];
}

function buildRenderContext(subscriber, payload, extra = {}) {
  return {
    ...(payload || {}),
    subscriber: {
      id: subscriber.subscriberId,
      subscriberId: subscriber.subscriberId,
      name: subscriber.name || subscriber.subscriberId,
      email: subscriber.email || '',
      phone: subscriber.phone || '',
      locale: subscriber.locale || 'en',
      timezone: subscriber.timezone || 'UTC',
      ...(subscriber.attributes || {})
    },
    ...extra
  };
}

function createDeliveryRecord({
  triggerId,
  workflow,
  subscriber,
  channel,
  templateKey,
  templateVersion = null,
  locale = 'en',
  rendered = null,
  digestId = null,
  cancellationKey = null,
  maxRetries = 3,
  nowMs = Date.now()
}) {
  return {
    id: generateId('dlv'),
    triggerId,
    workflowKey: workflow.key,
    topicKey: workflow.topicKey || workflow.key,
    templateKey,
    templateVersion,
    locale,
    subscriberId: subscriber.subscriberId,
    tenantId: subscriber.tenantId || workflow.tenantId || 'default',
    channel,
    digestId,
    cancellationKey: cancellationKey || null,
    status: 'pending',
    suppressedReason: null,
    providerId: null,
    providerName: null,
    failoverUsed: false,
    inboxMessageId: null,
    rendered,
    rfcHeaders: null,
    latencyMs: null,
    retryCount: 0,
    maxRetries,
    nextRetryAtMs: null,
    nextRetryAt: null,
    deferUntilMs: null,
    deferUntil: null,
    lastError: null,
    attempts: [],
    createdAt: new Date(nowMs).toISOString(),
    deliveredAt: null,
    dlqAt: null
  };
}

async function dispatchToChannelsForSubscriber(state, {
  triggerId,
  workflow,
  subscriber,
  templateRecord,
  channels,
  context,
  digestId = null,
  cancellationKey = null,
  sseHub = null,
  runtimeOptions = {},
  nowMs = Date.now()
}) {
  const createdDeliveries = [];
  const topicRecord = state.topics.find((t) => t.key === (workflow.topicKey || workflow.key));
  const isCritical = Boolean(workflow.critical || (topicRecord && topicRecord.critical));

  for (const channel of channels) {
    const pref = evaluateSubscriberPreference({
      subscriber,
      topicKey: workflow.topicKey || workflow.key,
      channel,
      critical: isCritical,
      nowMs
    });

    const unsubMeta = channel === 'email'
      ? buildRfc8058Headers({
          baseUrl: runtimeOptions.baseUrl || 'http://localhost:4016',
          subscriber,
          topicKey: workflow.topicKey || workflow.key,
          signingSecret: runtimeOptions.signingSecret || 'notifyforge-signing-secret'
        })
      : null;

    const fullContext = unsubMeta
      ? { ...context, unsubscribeUrl: unsubMeta.unsubscribeUrl }
      : context;

    const renderRes = renderChannelContent(
      templateRecord,
      channel,
      fullContext,
      subscriber.locale || 'en',
      false
    );

    const delivery = createDeliveryRecord({
      triggerId,
      workflow,
      subscriber,
      channel,
      templateKey: templateRecord.key,
      templateVersion: renderRes.version,
      locale: renderRes.locale,
      rendered: renderRes.rendered,
      digestId,
      cancellationKey,
      maxRetries: Number(workflow.maxRetries ?? 3),
      nowMs
    });

    if (!renderRes.rendered) {
      delivery.status = 'suppressed';
      delivery.suppressedReason = `TEMPLATE_MISSING_CHANNEL:${channel}`;
      state.deliveries.unshift(delivery);
      createdDeliveries.push(delivery);
      continue;
    }

    if (pref.action === 'suppressed') {
      delivery.status = 'suppressed';
      delivery.suppressedReason = pref.reason;
      state.deliveries.unshift(delivery);
      createdDeliveries.push(delivery);
      if (sseHub) {
        sseHub.emitStudio('delivery', {
          deliveryId: delivery.id,
          channel,
          status: 'suppressed',
          reason: pref.reason,
          subscriberId: subscriber.subscriberId
        });
      }
      continue;
    }

    if (pref.action === 'defer') {
      delivery.status = 'deferred';
      delivery.suppressedReason = pref.reason;
      delivery.deferUntilMs = pref.deferUntilMs;
      delivery.deferUntil = new Date(pref.deferUntilMs).toISOString();
      state.deliveries.unshift(delivery);
      createdDeliveries.push(delivery);
      if (sseHub) {
        sseHub.emitStudio('delivery', {
          deliveryId: delivery.id,
          channel,
          status: 'deferred',
          deferUntil: delivery.deferUntil,
          subscriberId: subscriber.subscriberId
        });
      }
      continue;
    }

    // Throttle guard (bypassed for critical security/transactional alerts)
    if (!isCritical && workflow.throttle && workflow.throttle.limit > 0) {
      const th = checkThrottle(state, {
        subscriberId: subscriber.subscriberId,
        workflowKey: workflow.key,
        channel,
        limit: workflow.throttle.limit,
        windowSec: workflow.throttle.windowSec || 60,
        nowMs
      });
      if (th.throttled) {
        delivery.status = 'throttled';
        delivery.suppressedReason = `THROTTLED:${th.count}/${th.limit}_PER_${th.windowSec}S`;
        state.deliveries.unshift(delivery);
        createdDeliveries.push(delivery);
        continue;
      }
    }

    state.deliveries.unshift(delivery);
    await attemptChannelDelivery({
      state,
      delivery,
      subscriber,
      rendered: renderRes.rendered,
      sseHub,
      runtimeOptions,
      nowMs
    });
    createdDeliveries.push(delivery);
  }

  if (state.deliveries.length > 5000) {
    state.deliveries.length = 5000;
  }
  return createdDeliveries;
}

export async function flushDigestBatch(state, batch, { sseHub = null, runtimeOptions = {}, actor = 'scheduler', nowMs = Date.now() } = {}) {
  ensureStateCollections(state);
  if (!batch || batch.status !== 'pending') {
    return { flushed: false, reason: 'BATCH_NOT_PENDING', deliveries: [] };
  }
  const workflow = state.workflows.find((w) => w.key === batch.workflowKey);
  const subscriber = state.subscribers.find((s) => s.subscriberId === batch.subscriberId);
  const templateRecord = state.templates.find((t) => t.key === batch.templateKey)
    || (workflow ? state.templates.find((t) => t.key === workflow.templateKey) : null);

  if (!workflow || !subscriber || !templateRecord) {
    batch.status = 'cancelled';
    batch.cancelReason = 'MISSING_WORKFLOW_SUBSCRIBER_OR_TEMPLATE';
    batch.updatedAt = new Date(nowMs).toISOString();
    return { flushed: false, reason: batch.cancelReason, deliveries: [] };
  }

  const digestContext = buildDigestContext(batch, subscriber);
  const triggerId = generateId('trg');
  const deliveries = await dispatchToChannelsForSubscriber(state, {
    triggerId,
    workflow,
    subscriber,
    templateRecord,
    channels: batch.channels || workflow.channels || ['email', 'in_app'],
    context: digestContext,
    digestId: batch.id,
    cancellationKey: null,
    sseHub,
    runtimeOptions,
    nowMs
  });

  batch.status = 'flushed';
  batch.flushedAt = new Date(nowMs).toISOString();
  batch.updatedAt = batch.flushedAt;
  batch.deliveryIds = deliveries.map((d) => d.id);

  appendAudit(state, {
    actor,
    action: 'digest.flushed',
    resourceType: 'digest',
    resourceId: batch.id,
    tenantId: batch.tenantId || 'default',
    details: {
      workflowKey: batch.workflowKey,
      subscriberId: batch.subscriberId,
      eventCount: batch.events.length,
      deliveryCount: deliveries.length
    }
  });

  if (sseHub) {
    sseHub.emitStudio('digest', {
      digestId: batch.id,
      status: 'flushed',
      eventCount: batch.events.length,
      deliveryCount: deliveries.length
    });
  }

  return { flushed: true, batch, deliveries };
}

export async function triggerNotification(state, input, {
  sseHub = null,
  runtimeOptions = {},
  actor = 'api',
  nowMs = Date.now()
} = {}) {
  ensureStateCollections(state);
  const {
    workflowKey,
    subscriberId,
    subscriberIds,
    subscriber: inlineSubscriber,
    payload = {},
    idempotencyKey = null,
    cancellationKey = null,
    channelsOverride = null,
    tenantId = 'default'
  } = input || {};

  if (!workflowKey) {
    const err = new Error('workflowKey is required');
    err.statusCode = 400;
    err.code = 'MISSING_WORKFLOW_KEY';
    throw err;
  }

  if (idempotencyKey) {
    const existing = state.triggers.find((t) => t.idempotencyKey === idempotencyKey);
    if (existing) {
      return {
        deduplicated: true,
        trigger: existing,
        deliveries: state.deliveries.filter((d) => d.triggerId === existing.id),
        digests: state.digests.filter((dg) => dg.events.some((e) => e.triggerId === existing.id)),
        scheduled: state.scheduledNotifications.filter((s) => s.triggerId === existing.id)
      };
    }
  }

  const workflow = state.workflows.find((w) => w.key === workflowKey);
  if (!workflow) {
    const err = new Error(`Workflow '${workflowKey}' not found`);
    err.statusCode = 404;
    err.code = 'WORKFLOW_NOT_FOUND';
    throw err;
  }
  if (workflow.enabled === false) {
    const err = new Error(`Workflow '${workflowKey}' is disabled`);
    err.statusCode = 409;
    err.code = 'WORKFLOW_DISABLED';
    throw err;
  }

  const templateRecord = state.templates.find((t) => t.key === workflow.templateKey);
  if (!templateRecord) {
    const err = new Error(`Template '${workflow.templateKey}' for workflow '${workflowKey}' not found`);
    err.statusCode = 404;
    err.code = 'TEMPLATE_NOT_FOUND';
    throw err;
  }

  // Upsert inline subscriber if provided
  const targetIds = new Set();
  if (inlineSubscriber && inlineSubscriber.subscriberId) {
    let sub = state.subscribers.find((s) => s.subscriberId === inlineSubscriber.subscriberId);
    if (!sub) {
      sub = {
        subscriberId: inlineSubscriber.subscriberId,
        tenantId: inlineSubscriber.tenantId || tenantId,
        name: inlineSubscriber.name || inlineSubscriber.subscriberId,
        email: inlineSubscriber.email || '',
        phone: inlineSubscriber.phone || '',
        slackWebhookUrl: inlineSubscriber.slackWebhookUrl || '',
        discordWebhookUrl: inlineSubscriber.discordWebhookUrl || '',
        webhookUrl: inlineSubscriber.webhookUrl || '',
        locale: inlineSubscriber.locale || 'en',
        timezone: inlineSubscriber.timezone || 'UTC',
        tokenVersion: 1,
        attributes: inlineSubscriber.attributes || {},
        preferences: inlineSubscriber.preferences || {
          globalMute: false,
          channels: { in_app: true, email: true, slack: true, discord: true, webhook: true, sms: true },
          topics: {},
          quietHours: { enabled: false, start: '22:00', end: '07:00', mode: 'defer', days: [0, 1, 2, 3, 4, 5, 6] }
        },
        createdAt: new Date(nowMs).toISOString(),
        updatedAt: new Date(nowMs).toISOString()
      };
      state.subscribers.push(sub);
    }
    targetIds.add(sub.subscriberId);
  }
  if (subscriberId) targetIds.add(subscriberId);
  if (Array.isArray(subscriberIds)) {
    for (const id of subscriberIds) {
      if (id) targetIds.add(id);
    }
  }

  if (targetIds.size === 0) {
    const err = new Error('At least one subscriberId, subscriberIds[], or inline subscriber is required');
    err.statusCode = 400;
    err.code = 'MISSING_SUBSCRIBER';
    throw err;
  }

  const resolvedSubscribers = [];
  for (const id of targetIds) {
    const sub = state.subscribers.find((s) => s.subscriberId === id);
    if (!sub) {
      const err = new Error(`Subscriber '${id}' not found`);
      err.statusCode = 404;
      err.code = 'SUBSCRIBER_NOT_FOUND';
      throw err;
    }
    resolvedSubscribers.push(sub);
  }

  const triggerId = generateId('trg');
  const channels = Array.isArray(channelsOverride) && channelsOverride.length > 0
    ? channelsOverride
    : (workflow.channels || ['in_app', 'email']);

  const createdDeliveries = [];
  const touchedDigests = [];
  const createdScheduled = [];

  for (const subscriber of resolvedSubscribers) {
    // 1. Delayed workflow step
    if (workflow.delay && Number(workflow.delay.delaySec) > 0) {
      const deliverAtMs = nowMs + Number(workflow.delay.delaySec) * 1000;
      const sched = {
        id: generateId('sch'),
        triggerId,
        workflowKey: workflow.key,
        topicKey: workflow.topicKey || workflow.key,
        templateKey: workflow.templateKey,
        subscriberId: subscriber.subscriberId,
        tenantId: subscriber.tenantId || workflow.tenantId || tenantId,
        channels,
        payload,
        cancellationKey: cancellationKey || null,
        status: 'scheduled',
        createdAt: new Date(nowMs).toISOString(),
        deliverAtMs,
        deliverAt: new Date(deliverAtMs).toISOString(),
        executedAt: null,
        deliveryIds: []
      };
      state.scheduledNotifications.unshift(sched);
      createdScheduled.push(sched);
      continue;
    }

    // 2. Digest batching workflow step
    if (workflow.digest && workflow.digest.enabled) {
      const { batch, readyToFlushNow } = enqueueDigestEvent(state, {
        workflow,
        subscriber,
        payload,
        stepConfig: { ...workflow.digest, channels },
        triggerId,
        cancellationKey,
        nowMs
      });
      touchedDigests.push(batch);
      if (readyToFlushNow) {
        const flushed = await flushDigestBatch(state, batch, { sseHub, runtimeOptions, actor, nowMs });
        createdDeliveries.push(...flushed.deliveries);
      }
      continue;
    }

    // 3. Immediate multi-channel fan-out
    const context = buildRenderContext(subscriber, payload);
    const dlvs = await dispatchToChannelsForSubscriber(state, {
      triggerId,
      workflow,
      subscriber,
      templateRecord,
      channels,
      context,
      cancellationKey,
      sseHub,
      runtimeOptions,
      nowMs
    });
    createdDeliveries.push(...dlvs);
  }

  const triggerRecord = {
    id: triggerId,
    workflowKey: workflow.key,
    topicKey: workflow.topicKey || workflow.key,
    subscriberIds: resolvedSubscribers.map((s) => s.subscriberId),
    tenantId: workflow.tenantId || tenantId,
    idempotencyKey: idempotencyKey || null,
    cancellationKey: cancellationKey || null,
    mode: workflow.delay && workflow.delay.delaySec > 0
      ? 'delayed'
      : (workflow.digest && workflow.digest.enabled ? 'digest' : 'immediate'),
    deliveryCount: createdDeliveries.length,
    digestCount: touchedDigests.length,
    scheduledCount: createdScheduled.length,
    createdAt: new Date(nowMs).toISOString()
  };
  state.triggers.unshift(triggerRecord);
  if (state.triggers.length > 3000) state.triggers.length = 3000;

  appendAudit(state, {
    actor,
    action: 'workflow.triggered',
    resourceType: 'trigger',
    resourceId: triggerId,
    tenantId: triggerRecord.tenantId,
    details: {
      workflowKey: workflow.key,
      mode: triggerRecord.mode,
      subscribers: triggerRecord.subscriberIds.length,
      deliveries: createdDeliveries.length,
      digests: touchedDigests.length,
      scheduled: createdScheduled.length
    }
  });

  if (sseHub) {
    sseHub.emitStudio('trigger', triggerRecord);
  }

  return {
    deduplicated: false,
    trigger: triggerRecord,
    deliveries: createdDeliveries,
    digests: touchedDigests,
    scheduled: createdScheduled
  };
}

export function cancelByKey(state, cancellationKey, { actor = 'api', nowMs = Date.now() } = {}) {
  ensureStateCollections(state);
  if (!cancellationKey) {
    const err = new Error('cancellationKey is required');
    err.statusCode = 400;
    throw err;
  }

  const cancelledDigests = cancelDigestsByKey(state, cancellationKey, nowMs);
  const cancelledScheduled = [];
  for (const sched of state.scheduledNotifications) {
    if (sched.status === 'scheduled' && (sched.cancellationKey === cancellationKey || sched.id === cancellationKey)) {
      sched.status = 'cancelled';
      sched.cancelledAt = new Date(nowMs).toISOString();
      cancelledScheduled.push(sched);
    }
  }

  const cancelledDeferred = [];
  for (const dlv of state.deliveries) {
    if (dlv.status === 'deferred' && (dlv.cancellationKey === cancellationKey || dlv.id === cancellationKey)) {
      dlv.status = 'cancelled';
      dlv.suppressedReason = `CANCELLED_BY_KEY:${cancellationKey}`;
      cancelledDeferred.push(dlv);
    }
  }

  appendAudit(state, {
    actor,
    action: 'notifications.cancelled',
    resourceType: 'cancellation',
    resourceId: cancellationKey,
    details: {
      digests: cancelledDigests.length,
      scheduled: cancelledScheduled.length,
      deferred: cancelledDeferred.length
    }
  });

  return {
    cancellationKey,
    cancelledDigests: cancelledDigests.length,
    cancelledScheduled: cancelledScheduled.length,
    cancelledDeferred: cancelledDeferred.length,
    totalCancelled: cancelledDigests.length + cancelledScheduled.length + cancelledDeferred.length
  };
}

export async function replayDelivery(state, deliveryId, { sseHub = null, runtimeOptions = {}, actor = 'admin', nowMs = Date.now() } = {}) {
  ensureStateCollections(state);
  const delivery = state.deliveries.find((d) => d.id === deliveryId);
  if (!delivery) {
    const err = new Error(`Delivery '${deliveryId}' not found`);
    err.statusCode = 404;
    throw err;
  }
  const subscriber = state.subscribers.find((s) => s.subscriberId === delivery.subscriberId);
  if (!subscriber) {
    const err = new Error(`Subscriber '${delivery.subscriberId}' not found`);
    err.statusCode = 404;
    throw err;
  }

  delivery.retryCount = 0;
  delivery.status = 'pending';
  delivery.lastError = null;
  delivery.dlqAt = null;
  delivery.replayedAt = new Date(nowMs).toISOString();

  const res = await attemptChannelDelivery({
    state,
    delivery,
    subscriber,
    rendered: delivery.rendered || {},
    sseHub,
    runtimeOptions,
    nowMs
  });

  appendAudit(state, {
    actor,
    action: 'delivery.replayed',
    resourceType: 'delivery',
    resourceId: delivery.id,
    tenantId: delivery.tenantId || 'default',
    details: { channel: delivery.channel, finalStatus: delivery.status, ok: res.ok }
  });

  return res;
}

export async function bulkReplayDlq(state, { channel = null, workflowKey = null, dryRun = false } = {}, {
  sseHub = null,
  runtimeOptions = {},
  actor = 'admin',
  nowMs = Date.now()
} = {}) {
  ensureStateCollections(state);
  const targets = state.deliveries.filter((d) => {
    if (d.status !== 'dlq') return false;
    if (channel && d.channel !== channel) return false;
    if (workflowKey && d.workflowKey !== workflowKey) return false;
    return true;
  });

  if (dryRun) {
    return {
      dryRun: true,
      matchedCount: targets.length,
      deliveryIds: targets.map((d) => d.id)
    };
  }

  let succeeded = 0;
  let failed = 0;
  for (const dlv of targets) {
    const res = await replayDelivery(state, dlv.id, { sseHub, runtimeOptions, actor, nowMs });
    if (res.ok) succeeded += 1;
    else failed += 1;
  }
  return {
    dryRun: false,
    matchedCount: targets.length,
    succeeded,
    failed
  };
}

export async function tickScheduler(state, { sseHub = null, runtimeOptions = {}, nowMs = Date.now() } = {}) {
  ensureStateCollections(state);
  let flushedDigests = 0;
  let executedScheduled = 0;
  let releasedDeferred = 0;
  let retriedDeliveries = 0;

  // 1. Flush due digest batches
  const dueDigests = findDueDigests(state, nowMs);
  for (const batch of dueDigests) {
    const res = await flushDigestBatch(state, batch, { sseHub, runtimeOptions, actor: 'scheduler', nowMs });
    if (res.flushed) flushedDigests += 1;
  }

  // 2. Execute due delayed notifications
  const dueScheduled = state.scheduledNotifications.filter((s) => s.status === 'scheduled' && s.deliverAtMs <= nowMs);
  for (const sched of dueScheduled) {
    const workflow = state.workflows.find((w) => w.key === sched.workflowKey);
    const subscriber = state.subscribers.find((s) => s.subscriberId === sched.subscriberId);
    const templateRecord = state.templates.find((t) => t.key === sched.templateKey);
    if (!workflow || !subscriber || !templateRecord) {
      sched.status = 'cancelled';
      continue;
    }
    const context = buildRenderContext(subscriber, sched.payload);
    const dlvs = await dispatchToChannelsForSubscriber(state, {
      triggerId: sched.triggerId,
      workflow,
      subscriber,
      templateRecord,
      channels: sched.channels || workflow.channels || ['in_app', 'email'],
      context,
      cancellationKey: sched.cancellationKey,
      sseHub,
      runtimeOptions,
      nowMs
    });
    sched.status = 'executed';
    sched.executedAt = new Date(nowMs).toISOString();
    sched.deliveryIds = dlvs.map((d) => d.id);
    executedScheduled += 1;
  }

  // 3. Release due quiet-hours deferred deliveries
  const dueDeferred = state.deliveries.filter((d) => d.status === 'deferred' && d.deferUntilMs && d.deferUntilMs <= nowMs);
  for (const dlv of dueDeferred) {
    const subscriber = state.subscribers.find((s) => s.subscriberId === dlv.subscriberId);
    if (!subscriber) {
      dlv.status = 'cancelled';
      continue;
    }
    dlv.deferUntilMs = null;
    dlv.deferUntil = null;
    dlv.suppressedReason = null;
    await attemptChannelDelivery({
      state,
      delivery: dlv,
      subscriber,
      rendered: dlv.rendered || {},
      sseHub,
      runtimeOptions,
      nowMs
    });
    releasedDeferred += 1;
  }

  // 4. Retry due retrying deliveries
  const dueRetries = state.deliveries.filter((d) => d.status === 'retrying' && d.nextRetryAtMs && d.nextRetryAtMs <= nowMs);
  for (const dlv of dueRetries) {
    const subscriber = state.subscribers.find((s) => s.subscriberId === dlv.subscriberId);
    if (!subscriber) continue;
    await attemptChannelDelivery({
      state,
      delivery: dlv,
      subscriber,
      rendered: dlv.rendered || {},
      sseHub,
      runtimeOptions,
      nowMs
    });
    retriedDeliveries += 1;
  }

  return { flushedDigests, executedScheduled, releasedDeferred, retriedDeliveries };
}

export function computeAnalytics(state) {
  ensureStateCollections(state);
  const statusCounts = {
    delivered: 0,
    suppressed: 0,
    deferred: 0,
    throttled: 0,
    retrying: 0,
    dlq: 0,
    cancelled: 0,
    pending: 0
  };
  const byChannel = {};
  let failoverCount = 0;
  let totalLatency = 0;
  let latencySamples = 0;

  for (const d of state.deliveries) {
    statusCounts[d.status] = (statusCounts[d.status] || 0) + 1;
    if (d.failoverUsed) failoverCount += 1;
    if (typeof d.latencyMs === 'number') {
      totalLatency += d.latencyMs;
      latencySamples += 1;
    }
    if (!byChannel[d.channel]) {
      byChannel[d.channel] = { delivered: 0, dlq: 0, retrying: 0, suppressed: 0, deferred: 0, total: 0, latencySum: 0, latencyCount: 0 };
    }
    const c = byChannel[d.channel];
    c.total += 1;
    if (c[d.status] !== undefined) c[d.status] += 1;
    if (typeof d.latencyMs === 'number') {
      c.latencySum += d.latencyMs;
      c.latencyCount += 1;
    }
  }

  const channelBreakdown = Object.entries(byChannel).map(([channel, stats]) => ({
    channel,
    total: stats.total,
    delivered: stats.delivered,
    dlq: stats.dlq,
    retrying: stats.retrying,
    suppressed: stats.suppressed,
    deferred: stats.deferred,
    avgLatencyMs: stats.latencyCount > 0 ? Math.round(stats.latencySum / stats.latencyCount) : 0
  }));

  const attempted = statusCounts.delivered + statusCounts.dlq + statusCounts.retrying;
  const deliverySuccessRatePct = attempted > 0 ? Number(((statusCounts.delivered / attempted) * 100).toFixed(2)) : 100;

  const flushedDigests = state.digests.filter((d) => d.status === 'flushed');
  const pendingDigests = state.digests.filter((d) => d.status === 'pending');
  const digestEventsCompressed = flushedDigests.reduce((acc, b) => acc + (b.events ? b.events.length : 0), 0);
  const digestCompressionPct = digestEventsCompressed > 0
    ? Number((((digestEventsCompressed - flushedDigests.length) / digestEventsCompressed) * 100).toFixed(1))
    : 0;

  const inboxTotal = state.inbox.length;
  const inboxRead = state.inbox.filter((m) => m.read).length;
  const inboxUnread = inboxTotal - inboxRead;
  const inboxReadRatePct = inboxTotal > 0 ? Number(((inboxRead / inboxTotal) * 100).toFixed(1)) : 0;

  const providersHealth = state.providers.map((p) => ({
    id: p.id,
    name: p.name,
    channel: p.channel,
    priority: p.priority,
    mode: p.mode || p.type,
    enabled: p.enabled !== false,
    circuitState: p.circuitBreaker ? p.circuitBreaker.state : 'closed',
    consecutiveFailures: p.circuitBreaker ? p.circuitBreaker.consecutiveFailures : 0,
    stats: p.stats || { sent: 0, failed: 0, failovers: 0 }
  }));

  return {
    summary: {
      totalTriggers: state.triggers.length,
      totalDeliveries: state.deliveries.length,
      delivered: statusCounts.delivered,
      suppressed: statusCounts.suppressed,
      deferred: statusCounts.deferred,
      throttled: statusCounts.throttled,
      retrying: statusCounts.retrying,
      dlq: statusCounts.dlq,
      cancelled: statusCounts.cancelled,
      deliverySuccessRatePct,
      failoverCount,
      avgLatencyMs: latencySamples > 0 ? Math.round(totalLatency / latencySamples) : 0,
      workflowsCount: state.workflows.length,
      templatesCount: state.templates.length,
      subscribersCount: state.subscribers.length,
      pendingDigests: pendingDigests.length,
      flushedDigests: flushedDigests.length,
      digestEventsCompressed,
      digestCompressionPct,
      scheduledPending: state.scheduledNotifications.filter((s) => s.status === 'scheduled').length,
      inboxTotal,
      inboxUnread,
      inboxReadRatePct
    },
    statusCounts,
    channelBreakdown,
    providersHealth
  };
}
