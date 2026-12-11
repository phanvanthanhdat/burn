import crypto from 'node:crypto';

const GENESIS_HASH = '0'.repeat(64);

/**
 * Computes a deterministic SHA-256 hash for an audit entry linked to its predecessor.
 */
export function computeEntryHash(entry) {
  const canonical = JSON.stringify({
    index: entry.index,
    timestamp: entry.timestamp,
    event_type: entry.event_type,
    actor: entry.actor,
    target_id: entry.target_id,
    details: entry.details,
    prev_hash: entry.prev_hash
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

/**
 * Appends a new tamper-evident entry to an audit chain array.
 */
export function createAuditEntry(chain, { event_type, actor, target_id = null, details = {} }) {
  const index = chain.length;
  const prev_hash = index === 0 ? GENESIS_HASH : chain[index - 1].hash;
  const entry = {
    id: `aud_${crypto.randomBytes(6).toString('hex')}`,
    index,
    timestamp: new Date().toISOString(),
    event_type,
    actor: actor || 'system',
    target_id,
    details,
    prev_hash,
    hash: ''
  };
  entry.hash = computeEntryHash(entry);
  return entry;
}

/**
 * Verifies the cryptographic integrity of the entire audit chain.
 */
export function verifyAuditChain(chain) {
  if (!Array.isArray(chain)) {
    return { valid: false, total_entries: 0, error: 'Audit chain is not an array', broken_at_index: 0 };
  }
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < chain.length; i++) {
    const entry = chain[i];
    if (entry.index !== i) {
      return {
        valid: false,
        total_entries: chain.length,
        broken_at_index: i,
        error: `Index mismatch at position ${i}: found ${entry.index}`
      };
    }
    if (entry.prev_hash !== expectedPrev) {
      return {
        valid: false,
        total_entries: chain.length,
        broken_at_index: i,
        error: `Previous hash link broken at index ${i}`
      };
    }
    const recomputed = computeEntryHash(entry);
    if (entry.hash !== recomputed) {
      return {
        valid: false,
        total_entries: chain.length,
        broken_at_index: i,
        error: `Payload hash mismatch (tampering detected) at index ${i}`
      };
    }
    expectedPrev = entry.hash;
  }
  return {
    valid: true,
    total_entries: chain.length,
    head_hash: chain.length > 0 ? chain[chain.length - 1].hash : GENESIS_HASH,
    verified_at: new Date().toISOString()
  };
}
