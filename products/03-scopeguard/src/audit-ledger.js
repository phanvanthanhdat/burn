// ScopeGuard — SHA-256 Hash-Chained Tamper-Evident Audit Ledger

import crypto from 'node:crypto';
import { sha256Hex } from './crypto-portal.js';

export const GENESIS_HASH = '0'.repeat(64);

export function createAuditEntry(prevHash, {
  eventType,
  actorType = 'AGENCY',
  actorName = 'System',
  entityType,
  entityId,
  projectId = null,
  summary = '',
  metadata = {},
  timestamp = new Date().toISOString()
}) {
  const id = `aud_${crypto.randomBytes(6).toString('hex')}`;
  const safePrev = prevHash || GENESIS_HASH;

  const core = {
    id,
    timestamp,
    prevHash: safePrev,
    eventType,
    actorType,
    actorName,
    entityType,
    entityId,
    projectId,
    summary,
    metadata
  };

  const entryHash = sha256Hex(core);

  return {
    ...core,
    entryHash
  };
}

/**
 * Verifies the entire SHA-256 hash chain from genesis to head.
 */
export function verifyAuditChain(entries = []) {
  if (!Array.isArray(entries)) {
    return { valid: false, checked: 0, error: 'Audit entries must be an array.' };
  }

  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        checked: i + 1,
        brokenAtIndex: i,
        brokenEntryId: entry.id,
        error: `Chain link mismatch at index ${i} (${entry.id}).`
      };
    }

    const { entryHash, ...core } = entry;
    const recomputed = sha256Hex(core);
    if (recomputed !== entryHash) {
      return {
        valid: false,
        checked: i + 1,
        brokenAtIndex: i,
        brokenEntryId: entry.id,
        error: `Payload hash tampered at index ${i} (${entry.id}).`
      };
    }

    expectedPrev = entryHash;
  }

  return {
    valid: true,
    checked: entries.length,
    headHash: entries.length > 0 ? entries[entries.length - 1].entryHash : GENESIS_HASH
  };
}
