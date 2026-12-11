import tls from 'node:tls';
import { sanitizeCustomHeaders, validateTargetUrl } from './security.js';

function getDotPath(obj, dotPath) {
  if (!obj || typeof obj !== 'object' || !dotPath) return undefined;
  const parts = String(dotPath).split('.');
  let cur = obj;
  for (const part of parts) {
    if (part === '__proto__' || part === 'constructor' || part === 'prototype') return undefined;
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    cur = cur[part];
  }
  return cur;
}

/**
 * Inspects live TLS certificate for an HTTPS host/port using built-in node:tls.
 */
export function inspectTlsCertificate(hostname, port = 443, { timeoutMs = 5000, rejectUnauthorized = false } = {}) {
  return new Promise((resolve) => {
    const started = Date.now();
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve({ ...result, latencyMs: Date.now() - started });
    };

    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        rejectUnauthorized
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          if (!cert || !cert.valid_to) {
            socket.end();
            return finish({ ok: false, error: 'No peer TLS certificate returned' });
          }
          const validFrom = new Date(cert.valid_from).toISOString();
          const validTo = new Date(cert.valid_to).toISOString();
          const daysRemaining = Math.floor((Date.parse(validTo) - Date.now()) / (24 * 60 * 60 * 1000));
          const authorized = socket.authorized;
          socket.end();
          return finish({
            ok: daysRemaining > 0,
            authorized,
            subject: cert.subject?.CN || hostname,
            issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown Issuer',
            validFrom,
            validTo,
            daysRemaining,
            error: daysRemaining <= 0 ? `SSL certificate expired (${daysRemaining}d)` : null
          });
        } catch (err) {
          socket.destroy();
          return finish({ ok: false, error: err.message });
        }
      }
    );

    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      finish({ ok: false, error: `TLS handshake timed out after ${timeoutMs}ms` });
    });

    socket.on('error', (err) => {
      socket.destroy();
      finish({ ok: false, error: err.message });
    });
  });
}

/**
 * Runs an HTTP/API probe with optional keyword or JSON-path assertion and optional TLS inspection.
 */
export async function executeHttpProbe(monitor, {
  allowPrivateTargets = false,
  fetchImpl = globalThis.fetch,
  tlsInspector = inspectTlsCertificate
} = {}) {
  const checkedAt = new Date().toISOString();
  let safeUrl;
  try {
    safeUrl = validateTargetUrl(monitor.url, { allowPrivateTargets });
  } catch (err) {
    return {
      monitorId: monitor.id,
      checkedAt,
      status: 'DOWN',
      statusCode: 0,
      latencyMs: 0,
      ssl: null,
      error: err.message
    };
  }

  const timeoutMs = Math.max(500, Math.min(30000, Number(monitor.timeoutMs) || 8000));
  const expectedCodes = Array.isArray(monitor.expectedStatusCodes) && monitor.expectedStatusCodes.length > 0
    ? monitor.expectedStatusCodes.map(Number)
    : [200];
  const headers = {
    'User-Agent': 'SLAPulse-Monitor/1.0',
    ...sanitizeCustomHeaders(monitor.headers)
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const started = Date.now();

  try {
    const res = await fetchImpl(safeUrl, {
      method: (monitor.method || 'GET').toUpperCase(),
      headers,
      redirect: 'follow',
      signal: controller.signal
    });
    const latencyMs = Date.now() - started;
    const textBody = monitor.expectedKeyword || monitor.jsonAssertion ? await res.text() : '';

    let status = 'UP';
    let error = null;

    if (!expectedCodes.includes(res.status)) {
      status = 'DOWN';
      error = `Unexpected HTTP ${res.status} (expected ${expectedCodes.join('/')})`;
    } else if (monitor.expectedKeyword && !textBody.includes(monitor.expectedKeyword)) {
      status = 'DOWN';
      error = `Response missing expected keyword "${monitor.expectedKeyword}"`;
    } else if (monitor.jsonAssertion && monitor.jsonAssertion.path) {
      try {
        const parsed = JSON.parse(textBody);
        const actual = getDotPath(parsed, monitor.jsonAssertion.path);
        if (String(actual) !== String(monitor.jsonAssertion.equals)) {
          status = 'DOWN';
          error = `JSON assertion failed at "${monitor.jsonAssertion.path}": got "${actual}", expected "${monitor.jsonAssertion.equals}"`;
        }
      } catch {
        status = 'DOWN';
        error = 'Response body is not valid JSON for jsonAssertion';
      }
    }

    // Optional SSL inspection for HTTPS monitors when type === 'SSL' or checkSsl === true
    let ssl = null;
    const parsedUrl = new URL(safeUrl);
    if (parsedUrl.protocol === 'https:' && (monitor.type === 'SSL' || monitor.checkSsl)) {
      const port = parsedUrl.port ? Number(parsedUrl.port) : 443;
      ssl = await tlsInspector(parsedUrl.hostname, port, { timeoutMs: Math.min(timeoutMs, 5000) });
      const warnDays = Number(monitor.sslWarnDays) || 14;
      if (!ssl.ok) {
        status = 'DOWN';
        error = ssl.error || 'SSL certificate invalid or expired';
      } else if (status === 'UP' && ssl.daysRemaining <= warnDays) {
        status = 'DEGRADED';
        error = `SSL certificate expires in ${ssl.daysRemaining} days`;
      }
    }

    if (status === 'UP' && monitor.degradedThresholdMs && latencyMs > Number(monitor.degradedThresholdMs)) {
      status = 'DEGRADED';
      error = `High latency ${latencyMs}ms > ${monitor.degradedThresholdMs}ms threshold`;
    }

    return {
      monitorId: monitor.id,
      checkedAt,
      status,
      statusCode: res.status,
      latencyMs,
      ssl,
      error
    };
  } catch (err) {
    return {
      monitorId: monitor.id,
      checkedAt,
      status: 'DOWN',
      statusCode: 0,
      latencyMs: Date.now() - started,
      ssl: null,
      error: err.name === 'AbortError' ? `Probe timed out after ${timeoutMs}ms` : err.message
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Evaluates a HEARTBEAT (dead-man's-switch cron) monitor without outbound HTTP traffic.
 */
export function evaluateHeartbeatMonitor(monitor, nowMs = Date.now()) {
  const checkedAt = new Date(nowMs).toISOString();
  const intervalSec = Math.max(10, Number(monitor.expectedIntervalSec) || 300);
  const graceSec = Math.max(0, Number(monitor.graceSec) || 60);
  const deadlineMs = (intervalSec + graceSec) * 1000;

  if (!monitor.lastHeartbeatAt) {
    // Wait until initial window elapses from creation before flagging missed
    const createdMs = Date.parse(monitor.createdAt || checkedAt);
    const elapsed = nowMs - createdMs;
    if (elapsed > deadlineMs) {
      return {
        monitorId: monitor.id,
        checkedAt,
        status: 'DOWN',
        statusCode: 0,
        latencyMs: 0,
        ssl: null,
        error: `No heartbeat received within ${intervalSec + graceSec}s of creation`
      };
    }
    return {
      monitorId: monitor.id,
      checkedAt,
      status: 'UP',
      statusCode: 200,
      latencyMs: 0,
      ssl: null,
      error: null
    };
  }

  const sinceLastMs = nowMs - Date.parse(monitor.lastHeartbeatAt);
  if (sinceLastMs > deadlineMs) {
    return {
      monitorId: monitor.id,
      checkedAt,
      status: 'DOWN',
      statusCode: 0,
      latencyMs: 0,
      ssl: null,
      error: `Heartbeat overdue by ${Math.round((sinceLastMs - deadlineMs) / 1000)}s`
    };
  }

  return {
    monitorId: monitor.id,
    checkedAt,
    status: 'UP',
    statusCode: 200,
    latencyMs: 0,
    ssl: null,
    error: null
  };
}
