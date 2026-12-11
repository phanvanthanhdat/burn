import crypto from 'node:crypto';

export const GENESIS_HASH = '0'.repeat(64);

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

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(typeof input === 'string' ? input : canonicalJson(input)).digest('hex');
}

export function computeAuditHash(entry) {
  const material = canonicalJson({
    seq: entry.seq,
    timestamp: entry.timestamp,
    actor: entry.actor,
    action: entry.action,
    resourceType: entry.resourceType,
    resourceId: entry.resourceId,
    details: entry.details ?? {},
    prevHash: entry.prevHash
  });
  return sha256Hex(material);
}

export function appendAuditEntry(chain, { actor = 'system', action, resourceType, resourceId, details = {}, timestamp }) {
  const prev = chain.length > 0 ? chain[chain.length - 1] : null;
  const entry = {
    seq: prev ? prev.seq + 1 : 1,
    timestamp: timestamp || new Date().toISOString(),
    actor,
    action,
    resourceType,
    resourceId,
    details,
    prevHash: prev ? prev.hash : GENESIS_HASH
  };
  entry.hash = computeAuditHash(entry);
  chain.push(entry);
  return entry;
}

export function verifyAuditChain(chain) {
  if (!Array.isArray(chain)) {
    return { valid: false, count: 0, brokenAtSeq: 0, reason: 'Audit chain is not an array' };
  }
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < chain.length; i += 1) {
    const entry = chain[i];
    if (entry.seq !== i + 1) {
      return { valid: false, count: chain.length, brokenAtSeq: entry.seq ?? i + 1, reason: 'Sequence mismatch' };
    }
    if (entry.prevHash !== expectedPrev) {
      return { valid: false, count: chain.length, brokenAtSeq: entry.seq, reason: 'Previous hash link broken' };
    }
    const recomputed = computeAuditHash(entry);
    if (entry.hash !== recomputed) {
      return { valid: false, count: chain.length, brokenAtSeq: entry.seq, reason: 'Entry hash mismatch (tampered)' };
    }
    expectedPrev = entry.hash;
  }
  return {
    valid: true,
    count: chain.length,
    headHash: chain.length > 0 ? chain[chain.length - 1].hash : GENESIS_HASH
  };
}

export function computeSlaCertificateHash(reportData) {
  return sha256Hex({
    certificateVersion: 'slapulse-sla-v1',
    clientId: reportData.clientId,
    clientSlug: reportData.clientSlug,
    periodStart: reportData.periodStart,
    periodEnd: reportData.periodEnd,
    slaTargetPct: reportData.slaTargetPct,
    achievedUptimePct: reportData.achievedUptimePct,
    effectiveDowntimeMinutes: reportData.effectiveDowntimeMinutes,
    excludedMaintenanceMinutes: reportData.excludedMaintenanceMinutes,
    retainerMonthlyUsd: reportData.retainerMonthlyUsd,
    creditPct: reportData.creditPct,
    creditAmountUsd: reportData.creditAmountUsd,
    incidentCount: reportData.incidentCount
  });
}
