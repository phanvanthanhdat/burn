import crypto from 'node:crypto';
import { validateWebhookUrl, timingSafeEqualStr } from './security.js';

const SEVERITY_RANK = { info: 1, low: 2, medium: 3, high: 4, critical: 5 };
const CEF_SEVERITY = { info: 2, low: 4, medium: 6, high: 8, critical: 10 };

export function buildSiemSignatureHeader(rawBody, secret, { previousSecret = null, timestampSec = Math.floor(Date.now() / 1000) } = {}) {
  const signedPayload = `${timestampSec}.${rawBody}`;
  const sig1 = crypto.createHmac('sha256', String(secret)).update(signedPayload).digest('hex');
  const parts = [`t=${timestampSec}`, `v1=${sig1}`];
  if (previousSecret) {
    const sigPrev = crypto.createHmac('sha256', String(previousSecret)).update(signedPayload).digest('hex');
    parts.push(`v1=${sigPrev}`);
  }
  return parts.join(',');
}

export function verifySiemWebhookSignature(rawBody, headerValue, secret, { toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  const raw = String(headerValue || '').trim();
  if (!raw || !secret) return { valid: false, reason: 'Missing signature header or secret' };

  const tokens = raw.split(',').map((s) => s.trim());
  let ts = null;
  const sigs = [];
  for (const tok of tokens) {
    if (tok.startsWith('t=')) ts = Number(tok.slice(2));
    else if (tok.startsWith('v1=')) sigs.push(tok.slice(3));
  }

  if (!Number.isFinite(ts) || sigs.length === 0) {
    return { valid: false, reason: 'Malformed X-AuditLedger-Signature header' };
  }
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: `Signature timestamp outside ${toleranceSec}s replay window` };
  }

  const expected = crypto.createHmac('sha256', String(secret)).update(`${ts}.${rawBody}`).digest('hex');
  const matched = sigs.some((s) => timingSafeEqualStr(s, expected));
  return matched
    ? { valid: true, timestampSec: ts }
    : { valid: false, reason: 'HMAC-SHA256 signature verification failed' };
}

function escapeCefHeader(str) {
  return String(str ?? '').replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}

function escapeCefExt(str) {
  return String(str ?? '').replace(/\\/g, '\\\\').replace(/=/g, '\\=').replace(/[\r\n]+/g, ' ');
}

export function formatCefLine(eventRecord) {
  const sev = CEF_SEVERITY[eventRecord.severity] ?? 3;
  const header = [
    'CEF:0',
    'AuditLedger',
    'EnterpriseAudit',
    '1.0',
    escapeCefHeader(eventRecord.action),
    escapeCefHeader(`${eventRecord.category}:${eventRecord.action}`),
    String(sev)
  ].join('|');

  const ext = [
    `externalId=${escapeCefExt(eventRecord.id)}`,
    `cs1Label=TenantId cs1=${escapeCefExt(eventRecord.tenantId)}`,
    `suser=${escapeCefExt(eventRecord.actor?.email || eventRecord.actor?.name || eventRecord.actor?.id || 'unknown')}`,
    `src=${escapeCefExt(eventRecord.context?.ip || '')}`,
    `outcome=${escapeCefExt(eventRecord.outcome || 'success')}`,
    `cs2Label=Target cs2=${escapeCefExt(`${eventRecord.target?.type || ''}:${eventRecord.target?.id || ''}`)}`,
    `cs3Label=EntryHash cs3=${escapeCefExt(eventRecord.entryHash || '')}`,
    `rt=${new Date(eventRecord.occurredAt || Date.now()).getTime()}`
  ].join(' ');

  return `${header}|${ext}`;
}

export function formatSiemPayload(stream, eventType, eventRecord) {
  const fmt = stream.format || 'json';
  if (fmt === 'cef') {
    const line = eventRecord ? formatCefLine(eventRecord) : `CEF:0|AuditLedger|EnterpriseAudit|1.0|${escapeCefHeader(eventType)}|Connectivity Test|1|msg=AuditLedger SIEM test`;
    return {
      contentType: 'text/plain; charset=utf-8',
      body: line
    };
  }

  if (fmt === 'datadog') {
    const payload = {
      ddsource: 'auditledger',
      ddtags: `tenant:${eventRecord?.tenantId || 'system'},category:${eventRecord?.category || 'system'},severity:${eventRecord?.severity || 'info'}`,
      hostname: eventRecord?.context?.ip || 'auditledger-server',
      service: 'auditledger',
      status: eventRecord?.severity === 'critical' || eventRecord?.severity === 'high' ? 'error' : (eventRecord?.severity === 'medium' ? 'warn' : 'info'),
      message: eventRecord
        ? `[${eventRecord.tenantId}] ${eventRecord.actor?.email || eventRecord.actor?.id || 'actor'} performed ${eventRecord.action} on ${eventRecord.target?.type || 'resource'}:${eventRecord.target?.id || '-'}`
        : `AuditLedger SIEM test event (${eventType})`,
      auditEvent: eventRecord || { eventType }
    };
    return {
      contentType: 'application/json; charset=utf-8',
      body: JSON.stringify(payload)
    };
  }

  if (fmt === 'slack') {
    const color = eventRecord?.severity === 'critical' ? '#ef4444' : (eventRecord?.severity === 'high' ? '#f97316' : '#06b6d4');
    const payload = {
      text: eventRecord
        ? `*AuditLedger [${String(eventRecord.severity || 'info').toUpperCase()}]* \`${eventRecord.action}\` in tenant \`${eventRecord.tenantId}\``
        : `*AuditLedger SIEM Test*: \`${eventType}\``,
      attachments: eventRecord
        ? [
            {
              color,
              fields: [
                { title: 'Actor', value: eventRecord.actor?.email || eventRecord.actor?.id || 'unknown', short: true },
                { title: 'Target', value: `${eventRecord.target?.type || '-'}:${eventRecord.target?.id || '-'}`, short: true },
                { title: 'Outcome', value: eventRecord.outcome || 'success', short: true },
                { title: 'Entry Hash', value: `\`${String(eventRecord.entryHash || '').slice(0, 18)}...\``, short: true }
              ],
              footer: 'AuditLedger Tamper-Evident Audit Stream',
              ts: Math.floor(new Date(eventRecord.occurredAt || Date.now()).getTime() / 1000)
            }
          ]
        : []
    };
    return {
      contentType: 'application/json; charset=utf-8',
      body: JSON.stringify(payload)
    };
  }

  return {
    contentType: 'application/json; charset=utf-8',
    body: JSON.stringify({
      specVersion: '1.0',
      eventType,
      sentAt: new Date().toISOString(),
      event: eventRecord || null
    })
  };
}

export function streamMatchesEvent(stream, eventRecord) {
  if (!stream.enabled) return false;
  if (stream.tenantId && stream.tenantId !== '*' && eventRecord.tenantId !== stream.tenantId) {
    return false;
  }
  const minRank = SEVERITY_RANK[stream.minSeverity || 'info'] || 1;
  const evRank = SEVERITY_RANK[eventRecord.severity || 'info'] || 1;
  if (evRank < minRank) return false;

  if (Array.isArray(stream.actionPrefixes) && stream.actionPrefixes.length > 0) {
    const matched = stream.actionPrefixes.some((prefix) => {
      const p = String(prefix || '').trim();
      if (!p || p === '*') return true;
      return String(eventRecord.action || '').startsWith(p);
    });
    if (!matched) return false;
  }

  return true;
}

export async function dispatchSiemStreams(store, eventType, eventRecord, { allowPrivate = false, streamIds = null, timeoutMs = 4500 } = {}) {
  const streams = store.listSiemStreams().filter((s) => {
    if (Array.isArray(streamIds) && streamIds.length > 0) {
      return streamIds.includes(s.id);
    }
    if (!eventRecord) return s.enabled;
    return streamMatchesEvent(s, eventRecord);
  });

  const deliveries = [];
  for (const stream of streams) {
    const t0 = Date.now();
    const urlCheck = validateWebhookUrl(stream.url, { allowPrivate });
    if (!urlCheck.ok) {
      const rec = store.recordSiemDelivery({
        streamId: stream.id,
        streamName: stream.name,
        format: stream.format,
        eventType,
        eventId: eventRecord?.id || null,
        tenantId: eventRecord?.tenantId || '*',
        status: 'blocked_ssrf',
        httpStatus: 0,
        durationMs: Date.now() - t0,
        error: `SSRF Guard blocked delivery: ${urlCheck.reason}`
      });
      deliveries.push(rec);
      continue;
    }

    const formatted = formatSiemPayload(stream, eventType, eventRecord);
    const prevActive = stream.previousSecret && stream.previousSecretExpiresAt && new Date(stream.previousSecretExpiresAt).getTime() > Date.now()
      ? stream.previousSecret
      : null;
    const sigHeader = buildSiemSignatureHeader(formatted.body, stream.secret, { previousSecret: prevActive });

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const res = await fetch(urlCheck.url, {
        method: 'POST',
        headers: {
          'content-type': formatted.contentType,
          'user-agent': 'AuditLedger-SIEM-Streamer/1.0',
          'x-auditledger-event': eventType,
          'x-auditledger-format': stream.format || 'json',
          'x-auditledger-signature': sigHeader
        },
        body: formatted.body,
        signal: controller.signal
      });
      const respText = await res.text().catch(() => '');
      const rec = store.recordSiemDelivery({
        streamId: stream.id,
        streamName: stream.name,
        format: stream.format,
        eventType,
        eventId: eventRecord?.id || null,
        tenantId: eventRecord?.tenantId || '*',
        status: res.ok ? 'delivered' : 'failed',
        httpStatus: res.status,
        durationMs: Date.now() - t0,
        responsePreview: respText.slice(0, 200),
        error: res.ok ? null : `HTTP ${res.status}`
      });
      deliveries.push(rec);
    } catch (err) {
      const rec = store.recordSiemDelivery({
        streamId: stream.id,
        streamName: stream.name,
        format: stream.format,
        eventType,
        eventId: eventRecord?.id || null,
        tenantId: eventRecord?.tenantId || '*',
        status: 'failed',
        httpStatus: 0,
        durationMs: Date.now() - t0,
        error: err?.name === 'AbortError' ? `Timeout after ${timeoutMs}ms` : String(err?.message || err)
      });
      deliveries.push(rec);
    } finally {
      clearTimeout(timer);
    }
  }

  return deliveries;
}
