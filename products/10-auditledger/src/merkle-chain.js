import crypto from 'node:crypto';

export const GENESIS_HASH = '0'.repeat(64);

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function computeEventHash(eventRecord, prevHash = GENESIS_HASH) {
  const payload = {
    id: eventRecord.id,
    tenantId: eventRecord.tenantId,
    seq: eventRecord.seq,
    occurredAt: eventRecord.occurredAt,
    receivedAt: eventRecord.receivedAt,
    action: eventRecord.action,
    category: eventRecord.category,
    severity: eventRecord.severity,
    outcome: eventRecord.outcome,
    actor: eventRecord.actor,
    target: eventRecord.target,
    context: eventRecord.context,
    changes: eventRecord.changes,
    metadata: eventRecord.metadata,
    redactedFields: eventRecord.redactedFields,
    idempotencyKey: eventRecord.idempotencyKey || null,
    prevHash
  };
  return sha256Hex(canonicalJson(payload));
}

export function verifyTenantChain(events, expectedInitialPrevHash = null) {
  if (!Array.isArray(events) || events.length === 0) {
    return {
      valid: true,
      checked: 0,
      headHash: expectedInitialPrevHash || GENESIS_HASH,
      firstSeq: null,
      lastSeq: null,
      brokenAt: null
    };
  }

  const ordered = [...events].sort((a, b) => a.seq - b.seq);
  let prevHash = expectedInitialPrevHash ?? (ordered[0].prevHash || GENESIS_HASH);

  for (let i = 0; i < ordered.length; i++) {
    const ev = ordered[i];
    if (i === 0 && expectedInitialPrevHash === null && ev.seq === 1 && ev.prevHash !== GENESIS_HASH) {
      return {
        valid: false,
        checked: i + 1,
        headHash: ev.entryHash || null,
        firstSeq: ordered[0].seq,
        lastSeq: ordered[ordered.length - 1].seq,
        brokenAt: {
          seq: ev.seq,
          eventId: ev.id,
          reason: 'Genesis event prevHash mismatch'
        }
      };
    }

    if (i > 0 && ev.prevHash !== prevHash) {
      return {
        valid: false,
        checked: i + 1,
        headHash: prevHash,
        firstSeq: ordered[0].seq,
        lastSeq: ordered[ordered.length - 1].seq,
        brokenAt: {
          seq: ev.seq,
          eventId: ev.id,
          reason: `prevHash link broken (expected ${prevHash.slice(0, 12)}..., got ${String(ev.prevHash || '').slice(0, 12)}...)`
        }
      };
    }

    const expectedHash = computeEventHash(ev, ev.prevHash);
    if (ev.entryHash !== expectedHash) {
      return {
        valid: false,
        checked: i + 1,
        headHash: prevHash,
        firstSeq: ordered[0].seq,
        lastSeq: ordered[ordered.length - 1].seq,
        brokenAt: {
          seq: ev.seq,
          eventId: ev.id,
          reason: 'Event payload hash mismatch (tampering detected)'
        }
      };
    }

    prevHash = ev.entryHash;
  }

  return {
    valid: true,
    checked: ordered.length,
    headHash: prevHash,
    firstSeq: ordered[0].seq,
    lastSeq: ordered[ordered.length - 1].seq,
    brokenAt: null
  };
}

// Domain-separated RFC 6962 style leaf/node hashing to prevent second-preimage attacks
export function hashMerkleLeaf(leafHex) {
  return sha256Hex(`00:${String(leafHex)}`);
}

export function hashMerkleNode(leftHex, rightHex) {
  return sha256Hex(`01:${String(leftHex)}:${String(rightHex)}`);
}

export function buildMerkleTree(entryHashes) {
  if (!Array.isArray(entryHashes) || entryHashes.length === 0) {
    return {
      root: GENESIS_HASH,
      leafCount: 0,
      levels: []
    };
  }

  const levels = [];
  let current = entryHashes.map((h) => hashMerkleLeaf(h));
  levels.push(current);

  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      next.push(hashMerkleNode(left, right));
    }
    levels.push(next);
    current = next;
  }

  return {
    root: current[0],
    leafCount: entryHashes.length,
    levels
  };
}

export function generateInclusionProof(entryHashes, targetIndex) {
  if (!Array.isArray(entryHashes) || targetIndex < 0 || targetIndex >= entryHashes.length) {
    throw new Error('Target index out of range for Merkle inclusion proof');
  }

  const tree = buildMerkleTree(entryHashes);
  const siblings = [];
  let idx = targetIndex;

  for (let lvl = 0; lvl < tree.levels.length - 1; lvl++) {
    const nodes = tree.levels[lvl];
    const isRightNode = idx % 2 === 1;
    const siblingIdx = isRightNode ? idx - 1 : (idx + 1 < nodes.length ? idx + 1 : idx);
    siblings.push({
      position: isRightNode ? 'left' : 'right',
      hash: nodes[siblingIdx]
    });
    idx = Math.floor(idx / 2);
  }

  return {
    algorithm: 'SHA-256-MERKLE-V1',
    leafIndex: targetIndex,
    leafCount: entryHashes.length,
    entryHash: entryHashes[targetIndex],
    leafHash: tree.levels[0][targetIndex],
    merkleRoot: tree.root,
    proof: siblings
  };
}

export function verifyInclusionProof(proofBundle) {
  if (!proofBundle || !proofBundle.entryHash || !proofBundle.merkleRoot || !Array.isArray(proofBundle.proof)) {
    return { valid: false, reason: 'Malformed Merkle inclusion proof bundle' };
  }

  let computed = hashMerkleLeaf(proofBundle.entryHash);
  if (proofBundle.leafHash && computed !== proofBundle.leafHash) {
    return { valid: false, reason: 'Leaf hash does not match entryHash' };
  }

  for (const step of proofBundle.proof) {
    if (!step || !step.hash || (step.position !== 'left' && step.position !== 'right')) {
      return { valid: false, reason: 'Invalid proof sibling step' };
    }
    computed = step.position === 'left'
      ? hashMerkleNode(step.hash, computed)
      : hashMerkleNode(computed, step.hash);
  }

  const valid = computed === proofBundle.merkleRoot;
  return {
    valid,
    computedRoot: computed,
    expectedRoot: proofBundle.merkleRoot,
    reason: valid ? null : 'Computed Merkle root does not match checkpoint root'
  };
}
