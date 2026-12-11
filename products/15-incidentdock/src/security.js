import crypto from 'node:crypto';
import net from 'node:net';

export const TOKEN_PREFIXES = {
  admin: 'id_adm_',
  ingest: 'id_ing_',
  responder: 'id_rsp_',
  readonly: 'id_obs_'
};

export function generateId(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export function generateApiToken(role = 'admin') {
  const prefix = TOKEN_PREFIXES[role] || TOKEN_PREFIXES.readonly;
  const raw = `${prefix}${crypto.randomBytes(24).toString('hex')}`;
  return {
    token: raw,
    prefix: raw.slice(0, 14),
    hash: sha256Hex(raw)
  };
}

export function verifyApiToken(rawToken, apiTokens, masterAdminKey) {
  if (!rawToken || typeof rawToken !== 'string') return null;
  const trimmed = rawToken.trim();
  if (masterAdminKey && timingSafeEqualStr(trimmed, masterAdminKey)) {
    return {
      id: 'tok_master',
      name: 'Master Admin Key',
      role: 'admin',
      scopes: ['*'],
      teamIds: ['*'],
      serviceIds: ['*'],
      revoked: false
    };
  }
  const hash = sha256Hex(trimmed);
  for (const rec of apiTokens || []) {
    if (rec.revoked) continue;
    if (rec.expiresAt && new Date(rec.expiresAt).getTime() <= Date.now()) continue;
    if (timingSafeEqualStr(rec.hash, hash)) {
      return rec;
    }
  }
  return null;
}

export function hasRole(auth, allowedRoles) {
  if (!auth) return false;
  if (auth.role === 'admin') return true;
  return allowedRoles.includes(auth.role);
}

export function canAccessService(auth, serviceId) {
  if (!auth) return false;
  if (auth.role === 'admin') return true;
  if (!auth.serviceIds || auth.serviceIds.includes('*')) return true;
  if (!serviceId) return true;
  return auth.serviceIds.includes(serviceId);
}

export function signWebhookPayload(payloadString, secret, timestampSec = Math.floor(Date.now() / 1000)) {
  const signedContent = `${timestampSec}.${payloadString}`;
  const sig = crypto.createHmac('sha256', String(secret)).update(signedContent).digest('hex');
  return {
    timestamp: String(timestampSec),
    signature: `v1=${sig}`,
    headerValue: `t=${timestampSec},v1=${sig}`
  };
}

export function signWebhookDual(payloadString, primarySecret, previousSecret = null, timestampSec = Math.floor(Date.now() / 1000)) {
  const primary = signWebhookPayload(payloadString, primarySecret, timestampSec);
  const sigs = [primary.signature];
  if (previousSecret) {
    const prev = signWebhookPayload(payloadString, previousSecret, timestampSec);
    sigs.push(prev.signature);
  }
  return {
    timestamp: primary.timestamp,
    signature: sigs.join(' '),
    headerValue: `t=${primary.timestamp},${sigs.join(',')}`
  };
}

export function verifyWebhookSignature(payloadString, signatureHeader, timestampHeader, secrets, toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000)) {
  const secretList = (Array.isArray(secrets) ? secrets : [secrets]).filter(Boolean);
  if (!secretList.length || !signatureHeader) {
    return { valid: false, reason: 'MISSING_SIGNATURE_OR_SECRET' };
  }
  let ts = timestampHeader ? Number(timestampHeader) : NaN;
  const candidateSigs = [];
  const rawHeader = String(signatureHeader);
  for (const part of rawHeader.split(/[\s,]+/)) {
    if (part.startsWith('t=') && Number.isNaN(ts)) {
      ts = Number(part.slice(2));
    } else if (part.startsWith('v1=')) {
      candidateSigs.push(part.slice(3));
    }
  }
  if (!Number.isFinite(ts) || !candidateSigs.length) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const signedContent = `${ts}.${payloadString}`;
  for (const secret of secretList) {
    const expected = crypto.createHmac('sha256', String(secret)).update(signedContent).digest('hex');
    for (const candidate of candidateSigs) {
      if (timingSafeEqualStr(candidate, expected)) {
        return { valid: true, timestamp: ts };
      }
    }
  }
  return { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

export function createSignedPortalToken(payload, signingSecret, ttlSeconds = 86400) {
  const nowSec = Math.floor(Date.now() / 1000);
  const body = {
    ...payload,
    iat: nowSec,
    exp: nowSec + Math.max(60, Number(ttlSeconds) || 86400),
    jti: generateId('ptok')
  };
  const encoded = Buffer.from(canonicalJson(body), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', String(signingSecret)).update(`id_portal_v1.${encoded}`).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifySignedPortalToken(token, signingSecret, nowMs = Date.now()) {
  if (!token || typeof token !== 'string' || !token.includes('.')) {
    return { valid: false, reason: 'MALFORMED_TOKEN' };
  }
  const parts = token.split('.');
  if (parts.length !== 2) {
    return { valid: false, reason: 'MALFORMED_TOKEN' };
  }
  const [encoded, sig] = parts;
  const expected = crypto.createHmac('sha256', String(signingSecret)).update(`id_portal_v1.${encoded}`).digest('base64url');
  if (!timingSafeEqualStr(sig, expected)) {
    return { valid: false, reason: 'INVALID_SIGNATURE' };
  }
  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!payload.exp || Math.floor(nowMs / 1000) > Number(payload.exp)) {
      return { valid: false, reason: 'TOKEN_EXPIRED' };
    }
    return { valid: true, payload };
  } catch {
    return { valid: false, reason: 'CORRUPT_PAYLOAD' };
  }
}

function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIpv6(ip) {
  const norm = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (norm === '::1' || norm === '::' || norm === '0:0:0:0:0:0:0:1') return true;
  if (norm.startsWith('fc') || norm.startsWith('fd')) return true;
  if (norm.startsWith('fe8') || norm.startsWith('fe9') || norm.startsWith('fea') || norm.startsWith('feb')) return true;
  if (norm.startsWith('::ffff:')) {
    const mapped = norm.slice(7);
    if (net.isIPv4(mapped)) return isPrivateIpv4(mapped);
    return true;
  }
  return false;
}

export function assertSafeWebhookUrl(rawUrl, options = {}) {
  const { allowPrivate = false } = options;
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    const err = new Error('Invalid webhook URL');
    err.code = 'INVALID_URL';
    err.statusCode = 400;
    throw err;
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    const err = new Error('Webhook URL must use http or https protocol');
    err.code = 'SSRF_BLOCKED';
    err.statusCode = 400;
    throw err;
  }
  if (parsed.username || parsed.password) {
    const err = new Error('Webhook URL must not embed credentials');
    err.code = 'SSRF_BLOCKED';
    err.statusCode = 400;
    throw err;
  }
  if (allowPrivate) {
    return parsed.toString();
  }
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname === 'metadata.google.internal' ||
    hostname === '169.254.169.254'
  ) {
    const err = new Error(`Blocked internal/metadata host: ${hostname}`);
    err.code = 'SSRF_BLOCKED';
    err.statusCode = 400;
    throw err;
  }
  // Reject integer/octal/hex IP obfuscations like http://2130706433 or http://0x7f000001
  if (/^(0x[0-9a-f]+|\d+)$/i.test(hostname)) {
    const err = new Error('Blocked obfuscated numeric IP host');
    err.code = 'SSRF_BLOCKED';
    err.statusCode = 400;
    throw err;
  }
  const ipType = net.isIP(hostname);
  if (ipType === 4 && isPrivateIpv4(hostname)) {
    const err = new Error(`Blocked private/reserved IPv4 address: ${hostname}`);
    err.code = 'SSRF_BLOCKED';
    err.statusCode = 400;
    throw err;
  }
  if (ipType === 6 && isPrivateIpv6(hostname)) {
    const err = new Error(`Blocked private/reserved IPv6 address: ${hostname}`);
    err.code = 'SSRF_BLOCKED';
    err.statusCode = 400;
    throw err;
  }
  return parsed.toString();
}

export function appendAuditEvent(state, { action, actor = 'system', resourceType = 'system', resourceId = null, details = {}, timestamp = null }) {
  if (!Array.isArray(state.auditLog)) state.auditLog = [];
  const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1] : null;
  const prevHash = prev ? prev.hash : '0'.repeat(64);
  const seq = prev ? prev.seq + 1 : 1;
  const entryCore = {
    seq,
    id: generateId('aud'),
    timestamp: timestamp || new Date().toISOString(),
    action,
    actor,
    resourceType,
    resourceId,
    details,
    prevHash
  };
  const hash = sha256Hex(canonicalJson(entryCore));
  const entry = { ...entryCore, hash };
  state.auditLog.push(entry);
  return entry;
}

export function verifyAuditChain(auditLog = []) {
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < auditLog.length; i += 1) {
    const entry = auditLog[i];
    if (entry.seq !== i + 1) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq ?? i + 1, reason: 'SEQUENCE_MISMATCH' };
    }
    if (entry.prevHash !== expectedPrev) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'PREV_HASH_MISMATCH' };
    }
    const { hash, ...core } = entry;
    const computed = sha256Hex(canonicalJson(core));
    if (!timingSafeEqualStr(hash, computed)) {
      return { valid: false, checked: i + 1, brokenAtSeq: entry.seq, reason: 'CONTENT_HASH_TAMPERED' };
    }
    expectedPrev = hash;
  }
  return {
    valid: true,
    checked: auditLog.length,
    headHash: auditLog.length ? auditLog[auditLog.length - 1].hash : expectedPrev
  };
}

export function escapeHtml(input) {
  return String(input ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function csvSafeCell(value) {
  const str = String(value ?? '');
  const trimmedStart = str.replace(/^[\u0000-\u001F\s]+/, '');
  const needsFormulaNeutralization = /^[=+\-@\t\r]/.test(str) || /^[=+\-@]/.test(trimmedStart);
  const safe = needsFormulaNeutralization ? `'${str}` : str;
  return `"${safe.replace(/"/g, '""')}"`;
}
