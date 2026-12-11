import { generateId } from './security.js';
import { resolvePath } from './template-engine.js';

export function enqueueDigestEvent(state, {
  workflow,
  subscriber,
  payload,
  stepConfig,
  triggerId,
  cancellationKey = null,
  nowMs = Date.now()
}) {
  if (!Array.isArray(state.digests)) state.digests = [];

  const windowSec = Math.max(1, Number(stepConfig.windowSec) || 300);
  const maxBatchSize = Math.max(1, Number(stepConfig.maxBatchSize) || 50);
  const windowType = stepConfig.windowType === 'sliding' ? 'sliding' : 'fixed';
  const groupField = stepConfig.groupByKey || null;
  const groupValue = groupField ? String(resolvePath(payload, groupField) ?? 'default') : 'default';
  const bucketKey = `${subscriber.subscriberId}::${workflow.key}::${groupValue}`;

  let batch = state.digests.find((d) => d.status === 'pending' && d.bucketKey === bucketKey);
  const eventItem = {
    id: generateId('de'),
    triggerId,
    receivedAt: new Date(nowMs).toISOString(),
    payload,
    cancellationKey: cancellationKey || null
  };

  if (!batch) {
    batch = {
      id: generateId('dig'),
      bucketKey,
      workflowKey: workflow.key,
      topicKey: workflow.topicKey || workflow.key,
      templateKey: stepConfig.digestTemplateKey || workflow.templateKey,
      subscriberId: subscriber.subscriberId,
      tenantId: subscriber.tenantId || workflow.tenantId || 'default',
      groupKey: groupField,
      groupValue,
      windowType,
      windowSec,
      maxBatchSize,
      channels: Array.isArray(stepConfig.channels) && stepConfig.channels.length > 0
        ? stepConfig.channels
        : (workflow.channels || ['email', 'in_app']),
      cancellationKeys: cancellationKey ? [cancellationKey] : [],
      status: 'pending',
      createdAt: new Date(nowMs).toISOString(),
      updatedAt: new Date(nowMs).toISOString(),
      flushAtMs: nowMs + windowSec * 1000,
      flushAt: new Date(nowMs + windowSec * 1000).toISOString(),
      flushedAt: null,
      events: [eventItem]
    };
    state.digests.push(batch);
  } else {
    batch.events.push(eventItem);
    batch.updatedAt = new Date(nowMs).toISOString();
    if (cancellationKey && !batch.cancellationKeys.includes(cancellationKey)) {
      batch.cancellationKeys.push(cancellationKey);
    }
    if (windowType === 'sliding') {
      batch.flushAtMs = nowMs + windowSec * 1000;
      batch.flushAt = new Date(batch.flushAtMs).toISOString();
    }
  }

  const readyToFlushNow = batch.events.length >= maxBatchSize;
  return { batch, readyToFlushNow };
}

export function buildDigestContext(batch, subscriber) {
  const items = batch.events.map((ev, idx) => ({
    index: idx + 1,
    triggerId: ev.triggerId,
    receivedAt: ev.receivedAt,
    ...ev.payload
  }));
  return {
    subscriber: {
      id: subscriber.subscriberId,
      name: subscriber.name || subscriber.subscriberId,
      email: subscriber.email || '',
      locale: subscriber.locale || 'en'
    },
    digest: {
      id: batch.id,
      workflowKey: batch.workflowKey,
      groupValue: batch.groupValue,
      itemCount: items.length,
      windowStart: batch.createdAt,
      windowEnd: new Date().toISOString()
    },
    itemCount: items.length,
    items,
    firstItem: items[0] || {},
    lastItem: items[items.length - 1] || {}
  };
}

export function findDueDigests(state, nowMs = Date.now()) {
  if (!Array.isArray(state.digests)) return [];
  return state.digests.filter((d) => d.status === 'pending' && d.flushAtMs <= nowMs);
}

export function cancelDigestsByKey(state, cancellationKey, nowMs = Date.now()) {
  if (!cancellationKey || !Array.isArray(state.digests)) return [];
  const cancelled = [];
  for (const batch of state.digests) {
    if (batch.status !== 'pending') continue;
    const matchBatch = batch.cancellationKeys.includes(cancellationKey) || batch.id === cancellationKey;
    if (matchBatch) {
      batch.status = 'cancelled';
      batch.updatedAt = new Date(nowMs).toISOString();
      batch.cancelledAt = batch.updatedAt;
      batch.cancelReason = `CANCELLED_BY_KEY:${cancellationKey}`;
      cancelled.push(batch);
    }
  }
  return cancelled;
}
