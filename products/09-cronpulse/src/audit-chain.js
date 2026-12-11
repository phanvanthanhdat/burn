import crypto from 'node:crypto';
import { sha256Hex } from './security.js';

export const GENESIS_HASH = '0'.repeat(64);

export function computeAuditEntryHash(entry) {
  const canonical = JSON.stringify({
    id: entry.id,
    seq: entry.seq,
    timestamp: entry.timestamp,
    actor: entry.actor,
    action: entry.action,
    resourceType: entry.resourceType,
    resourceId: entry.resourceId,
    summary: entry.summary,
    metadata: entry.metadata || {},
    prevHash: entry.prevHash
  });
  return sha256Hex(canonical);
}

export function createAuditEntry(prevEntry, { actor, action, resourceType, resourceId, summary, metadata = {} }) {
  const seq = prevEntry ? prevEntry.seq + 1 : 1;
  const prevHash = prevEntry ? prevEntry.entryHash : GENESIS_HASH;
  const entry = {
    id: `aud_${crypto.randomBytes(8).toString('hex')}`,
    seq,
    timestamp: new Date().toISOString(),
    actor: String(actor || 'system'),
    action: String(action),
    resourceType: String(resourceType || 'system'),
    resourceId: String(resourceId || '*'),
    summary: String(summary || action),
    metadata,
    prevHash
  };
  entry.entryHash = computeAuditEntryHash(entry);
  return entry;
}

export function verifyAuditChain(entries = []) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { valid: true, checked: 0, headHash: GENESIS_HASH, brokenAt: null };
  }

  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        checked: i + 1,
        headHash: entries[entries.length - 1].entryHash,
        brokenAt: { index: i, seq: entry.seq, id: entry.id, reason: 'prevHash mismatch (chain link broken)' }
      };
    }
    const recomputed = computeAuditEntryHash(entry);
    if (recomputed !== entry.entryHash) {
      return {
        valid: false,
        checked: i + 1,
        headHash: entries[entries.length - 1].entryHash,
        brokenAt: { index: i, seq: entry.seq, id: entry.id, reason: 'entryHash mismatch (record tampered)' }
      };
    }
    expectedPrev = entry.entryHash;
  }

  return {
    valid: true,
    checked: entries.length,
    headHash: entries[entries.length - 1].entryHash,
    brokenAt: null
  };
}
