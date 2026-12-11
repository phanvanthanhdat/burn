import { randomId, sha256Hex } from './crypto-engine.js';

const GENESIS_HASH = '0'.repeat(64);

function canonicalizeAuditPayload(entry) {
  return JSON.stringify({
    id: entry.id,
    seq: entry.seq,
    timestamp: entry.timestamp,
    actor: entry.actor,
    action: entry.action,
    resourceType: entry.resourceType,
    resourceId: entry.resourceId,
    projectId: entry.projectId || null,
    env: entry.env || null,
    ip: entry.ip || null,
    details: entry.details || {},
    prevHash: entry.prevHash
  });
}

export function appendAuditEntry(auditLog, {
  actor = 'system',
  action,
  resourceType,
  resourceId,
  projectId = null,
  env = null,
  ip = null,
  details = {}
}) {
  const prev = auditLog.length > 0 ? auditLog[auditLog.length - 1] : null;
  const entry = {
    id: randomId('aud'),
    seq: prev ? prev.seq + 1 : 1,
    timestamp: new Date().toISOString(),
    actor: String(actor),
    action: String(action),
    resourceType: String(resourceType),
    resourceId: String(resourceId),
    projectId,
    env,
    ip,
    details: sanitizeAuditDetails(details),
    prevHash: prev ? prev.hash : GENESIS_HASH
  };
  entry.hash = sha256Hex(canonicalizeAuditPayload(entry));
  auditLog.push(entry);
  return entry;
}

/**
 * Ensures plaintext secret values are never accidentally written to the audit chain.
 */
function sanitizeAuditDetails(details) {
  if (!details || typeof details !== 'object') return {};
  const blocked = new Set(['value', 'plaintext', 'secret', 'rawValue', 'passphrase', 'token', 'password', 'masterKey']);
  const clean = {};
  for (const [k, v] of Object.entries(details)) {
    if (blocked.has(k)) {
      clean[k] = '[REDACTED]';
    } else if (v && typeof v === 'object' && !Array.isArray(v)) {
      clean[k] = sanitizeAuditDetails(v);
    } else {
      clean[k] = v;
    }
  }
  return clean;
}

export function verifyAuditChain(auditLog) {
  if (!Array.isArray(auditLog)) {
    return { valid: false, checked: 0, error: 'Audit log is not an array', brokenAtSeq: null };
  }
  let expectedPrev = GENESIS_HASH;
  for (let idx = 0; idx < auditLog.length; idx += 1) {
    const entry = auditLog[idx];
    if (entry.seq !== idx + 1) {
      return {
        valid: false,
        checked: idx + 1,
        brokenAtSeq: entry.seq,
        error: `Sequence mismatch at index ${idx}: expected ${idx + 1}, got ${entry.seq}`
      };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        checked: idx + 1,
        brokenAtSeq: entry.seq,
        error: `Broken prevHash link at seq ${entry.seq}`
      };
    }
    const recomputed = sha256Hex(canonicalizeAuditPayload(entry));
    if (recomputed !== entry.hash) {
      return {
        valid: false,
        checked: idx + 1,
        brokenAtSeq: entry.seq,
        error: `Hash mismatch (tampering detected) at seq ${entry.seq}`
      };
    }
    expectedPrev = entry.hash;
  }

  return {
    valid: true,
    checked: auditLog.length,
    headHash: auditLog.length ? auditLog[auditLog.length - 1].hash : GENESIS_HASH,
    brokenAtSeq: null
  };
}
