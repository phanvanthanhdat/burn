'use strict';

const {
  randomId,
  signCertificate,
  actorLabel,
} = require('./security');
const { runExport } = require('./export-engine');

const VALID_CADENCES = new Set(['hourly', 'daily', 'weekly', 'monthly', 'cron']);

function computeNextRunAt(cadence, fromDate = new Date()) {
  const base = fromDate.getTime();
  switch (cadence) {
    case 'hourly':
      return new Date(base + 3600 * 1000).toISOString();
    case 'daily':
      return new Date(base + 24 * 3600 * 1000).toISOString();
    case 'weekly':
      return new Date(base + 7 * 24 * 3600 * 1000).toISOString();
    case 'monthly':
      return new Date(base + 30 * 24 * 3600 * 1000).toISOString();
    default:
      return new Date(base + 24 * 3600 * 1000).toISOString();
  }
}

function validateCronExpr(expr) {
  const parts = String(expr || '').trim().split(/\s+/);
  if (parts.length !== 5) return false;
  return parts.every((p) => /^[\d*\/,-]+$/.test(p));
}

function createSchedule(store, {
  name,
  blueprintId,
  tenantId,
  format = 'csv',
  cadence = 'weekly',
  cronExpr = '0 9 * * 1',
  timezone = 'UTC',
  recipients = [],
  ttlHours = 48,
  maxDownloads = 10,
  nextRunAt = null,
  actor = 'system',
}) {
  const bp = store.state.blueprints.find((b) => b.id === blueprintId);
  if (!bp) {
    const err = new Error('Blueprint not found');
    err.statusCode = 404;
    err.code = 'BLUEPRINT_NOT_FOUND';
    throw err;
  }
  const cleanTenant = String(tenantId || '').trim();
  if (!cleanTenant) {
    const err = new Error('tenantId is required');
    err.statusCode = 400;
    err.code = 'MISSING_TENANT_ID';
    throw err;
  }
  const cleanCadence = String(cadence || 'weekly').toLowerCase();
  if (!VALID_CADENCES.has(cleanCadence)) {
    const err = new Error(`Invalid cadence: ${cadence}`);
    err.statusCode = 400;
    err.code = 'INVALID_CADENCE';
    throw err;
  }
  if (cleanCadence === 'cron' && !validateCronExpr(cronExpr)) {
    const err = new Error('cronExpr must be a valid 5-field POSIX cron expression');
    err.statusCode = 400;
    err.code = 'INVALID_CRON_EXPR';
    throw err;
  }
  const fmt = String(format || 'csv').toLowerCase();
  if (!bp.allowedFormats.includes(fmt)) {
    const err = new Error(`Format "${fmt}" is not allowed by blueprint "${bp.id}"`);
    err.statusCode = 400;
    err.code = 'FORMAT_NOT_ALLOWED';
    throw err;
  }

  const now = new Date();
  const schedule = {
    id: randomId('sch', 6),
    name: String(name || `${bp.name} (${cleanCadence})`).trim(),
    blueprintId: bp.id,
    tenantId: cleanTenant,
    format: fmt,
    cadence: cleanCadence,
    cronExpr: cleanCadence === 'cron' ? String(cronExpr).trim() : null,
    timezone: String(timezone || 'UTC'),
    recipients: Array.isArray(recipients) ? recipients.map((r) => String(r).trim()).filter(Boolean) : [],
    ttlHours: Number(ttlHours) > 0 ? Number(ttlHours) : bp.defaultTtlHours,
    maxDownloads: Number(maxDownloads) > 0 ? Number(maxDownloads) : bp.defaultMaxDownloads,
    paused: false,
    runCount: 0,
    lastRunAt: null,
    lastRunId: null,
    lastStatus: 'pending',
    lastError: null,
    lastDeliveryCert: null,
    nextRunAt: nextRunAt ? new Date(nextRunAt).toISOString() : computeNextRunAt(cleanCadence, now),
    createdAt: now.toISOString(),
    createdBy: actorLabel(actor),
  };

  store.state.schedules.push(schedule);
  store.appendAudit({
    action: 'schedule.created',
    actor,
    resourceType: 'schedule',
    resourceId: schedule.id,
    details: { blueprintId: bp.id, tenantId: cleanTenant, cadence: cleanCadence, nextRunAt: schedule.nextRunAt },
  });
  store.save();
  return schedule;
}

function toggleSchedulePause(store, scheduleId, { paused, actor = 'system' }) {
  const sch = store.state.schedules.find((s) => s.id === scheduleId);
  if (!sch) {
    const err = new Error('Schedule not found');
    err.statusCode = 404;
    err.code = 'SCHEDULE_NOT_FOUND';
    throw err;
  }
  sch.paused = Boolean(paused);
  store.appendAudit({
    action: sch.paused ? 'schedule.paused' : 'schedule.resumed',
    actor,
    resourceType: 'schedule',
    resourceId: sch.id,
    details: { paused: sch.paused },
  });
  store.save();
  return sch;
}

function tickSchedules(store, { nowIso = null, forceScheduleId = null, actor = 'scheduler' } = {}) {
  const now = nowIso ? new Date(nowIso) : new Date();
  const nowMs = now.getTime();
  const executed = [];
  const skipped = [];
  const failed = [];

  for (const sch of store.state.schedules) {
    if (forceScheduleId && sch.id !== forceScheduleId) continue;
    if (sch.paused) {
      skipped.push({ scheduleId: sch.id, reason: 'PAUSED' });
      continue;
    }
    const dueMs = new Date(sch.nextRunAt).getTime();
    if (!forceScheduleId && dueMs > nowMs) {
      skipped.push({ scheduleId: sch.id, reason: 'NOT_DUE_YET', nextRunAt: sch.nextRunAt });
      continue;
    }

    const windowKey = `sched:${sch.id}:${sch.nextRunAt}`;
    try {
      const result = runExport(store, {
        blueprintId: sch.blueprintId,
        tenantId: sch.tenantId,
        format: sch.format,
        unmaskedPii: false,
        idempotencyKey: windowKey,
        issueLink: true,
        ttlHours: sch.ttlHours,
        maxDownloads: sch.maxDownloads,
        recipientEmail: sch.recipients[0] || '',
        scheduleId: sch.id,
        actor,
      });

      const deliveryCert = signCertificate(
        'EXSC1',
        {
          scheduleId: sch.id,
          scheduleName: sch.name,
          runId: result.run.id,
          exportNumber: result.run.exportNumber,
          blueprintId: sch.blueprintId,
          tenantId: sch.tenantId,
          recipients: sch.recipients,
          downloadLinkId: result.downloadLink ? result.downloadLink.id : null,
          payloadSha256: result.run.payloadSha256,
          deliveredAt: now.toISOString(),
        },
        store.state.signingKeys.active
      );

      sch.runCount += 1;
      sch.lastRunAt = now.toISOString();
      sch.lastRunId = result.run.id;
      sch.lastStatus = 'delivered';
      sch.lastError = null;
      sch.lastDeliveryCert = deliveryCert;
      sch.nextRunAt = computeNextRunAt(sch.cadence, now);

      store.appendAudit({
        action: 'schedule.delivered',
        actor,
        resourceType: 'schedule',
        resourceId: sch.id,
        details: { runId: result.run.id, certId: deliveryCert.certId, nextRunAt: sch.nextRunAt },
      });

      executed.push({
        scheduleId: sch.id,
        runId: result.run.id,
        exportNumber: result.run.exportNumber,
        downloadLinkId: result.downloadLink ? result.downloadLink.id : null,
        deliveryCert,
      });
    } catch (err) {
      sch.lastStatus = 'failed';
      sch.lastError = err.message;
      failed.push({ scheduleId: sch.id, code: err.code || 'SCHEDULE_RUN_FAILED', error: err.message });
    }
  }

  store.save();
  return {
    tickedAt: now.toISOString(),
    executedCount: executed.length,
    skippedCount: skipped.length,
    failedCount: failed.length,
    executed,
    skipped,
    failed,
  };
}

module.exports = {
  createSchedule,
  toggleSchedulePause,
  tickSchedules,
};
