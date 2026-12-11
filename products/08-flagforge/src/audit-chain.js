import crypto from 'node:crypto';
import { sha256Hex } from './security.js';

const GENESIS_HASH = '0'.repeat(64);

function canonicalize(obj) {
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(canonicalize).join(',')}]`;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`).join(',')}}`;
}

export function computeAuditHash(entry) {
  const payload = canonicalize({
    seq: entry.seq,
    id: entry.id,
    timestamp: entry.timestamp,
    actor: entry.actor,
    action: entry.action,
    resourceType: entry.resourceType,
    resourceId: entry.resourceId,
    environment: entry.environment ?? null,
    details: entry.details ?? {},
    prevHash: entry.prevHash
  });
  return sha256Hex(payload);
}

export function appendAuditEntry(chain, { actor = 'system', action, resourceType, resourceId, environment = null, details = {} }) {
  const prev = chain.length > 0 ? chain[chain.length - 1] : null;
  const entry = {
    seq: chain.length + 1,
    id: `aud_${crypto.randomBytes(8).toString('hex')}`,
    timestamp: new Date().toISOString(),
    actor,
    action,
    resourceType,
    resourceId: String(resourceId ?? ''),
    environment,
    details,
    prevHash: prev ? prev.hash : GENESIS_HASH
  };
  entry.hash = computeAuditHash(entry);
  chain.push(entry);
  return entry;
}

export function verifyAuditChain(chain) {
  if (!Array.isArray(chain)) {
    return { valid: false, totalEntries: 0, brokenAtSeq: 0, reason: 'Audit chain is not an array' };
  }
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < chain.length; i++) {
    const entry = chain[i];
    if (entry.seq !== i + 1) {
      return { valid: false, totalEntries: chain.length, brokenAtSeq: i + 1, reason: `Sequence mismatch at index ${i}` };
    }
    if (entry.prevHash !== expectedPrev) {
      return { valid: false, totalEntries: chain.length, brokenAtSeq: entry.seq, reason: `Broken prevHash link at seq ${entry.seq}` };
    }
    const recomputed = computeAuditHash(entry);
    if (entry.hash !== recomputed) {
      return { valid: false, totalEntries: chain.length, brokenAtSeq: entry.seq, reason: `Hash tamper detected at seq ${entry.seq}` };
    }
    expectedPrev = entry.hash;
  }
  return {
    valid: true,
    totalEntries: chain.length,
    headHash: chain.length > 0 ? chain[chain.length - 1].hash : GENESIS_HASH,
    verifiedAt: new Date().toISOString()
  };
}
