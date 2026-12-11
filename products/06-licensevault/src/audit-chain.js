import crypto from 'node:crypto';

export const GENESIS_HASH = '0'.repeat(64);

export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalStringify(item)).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return (
    '{' +
    keys
      .filter((k) => value[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`)
      .join(',') +
    '}'
  );
}

export function computeAuditHash(entry) {
  const material = canonicalStringify({
    seq: entry.seq,
    timestamp: entry.timestamp,
    action: entry.action,
    actor: entry.actor,
    resourceType: entry.resourceType,
    resourceId: entry.resourceId,
    details: entry.details,
    prevHash: entry.prevHash
  });
  return crypto.createHash('sha256').update(material, 'utf8').digest('hex');
}

export function appendAuditEntry(chain, { action, actor = 'system', resourceType = 'system', resourceId = '', details = {}, timestamp }) {
  const prev = chain.length > 0 ? chain[chain.length - 1] : null;
  const entry = {
    seq: prev ? prev.seq + 1 : 1,
    timestamp: timestamp || new Date().toISOString(),
    action: String(action),
    actor: String(actor),
    resourceType: String(resourceType),
    resourceId: String(resourceId),
    details: details && typeof details === 'object' ? details : {},
    prevHash: prev ? prev.hash : GENESIS_HASH
  };
  entry.hash = computeAuditHash(entry);
  chain.push(entry);
  return entry;
}

export function verifyAuditChain(chain = []) {
  if (!Array.isArray(chain)) {
    return { valid: false, total: 0, brokenAt: 0, reason: 'Audit chain is not an array' };
  }
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < chain.length; i++) {
    const entry = chain[i];
    if (entry.seq !== i + 1) {
      return { valid: false, total: chain.length, brokenAt: i, reason: `Sequence mismatch at index ${i}: expected ${i + 1}, got ${entry.seq}` };
    }
    if (entry.prevHash !== expectedPrev) {
      return { valid: false, total: chain.length, brokenAt: i, reason: `Previous hash mismatch at seq ${entry.seq}` };
    }
    const recomputed = computeAuditHash(entry);
    if (entry.hash !== recomputed) {
      return { valid: false, total: chain.length, brokenAt: i, reason: `Hash tamper detected at seq ${entry.seq}` };
    }
    expectedPrev = entry.hash;
  }
  return {
    valid: true,
    total: chain.length,
    headHash: chain.length > 0 ? chain[chain.length - 1].hash : GENESIS_HASH,
    brokenAt: null,
    reason: null
  };
}
