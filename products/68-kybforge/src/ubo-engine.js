'use strict';

const { randomId, actorLabel, appendAudit } = require('./security');

function upsertUboNode(state, input, actor) {
  const name = String(input.name || '').trim();
  if (!name) {
    const err = new Error('UBO node requires name.');
    err.status = 400;
    err.code = 'UBO_NODE_INVALID';
    throw err;
  }
  const nodeType = String(input.nodeType || 'legal_entity').trim().toLowerCase();
  if (nodeType !== 'legal_entity' && nodeType !== 'natural_person') {
    const err = new Error('nodeType must be legal_entity or natural_person.');
    err.status = 400;
    err.code = 'UBO_NODE_TYPE_INVALID';
    throw err;
  }

  const existing = input.id ? state.uboNodes.find((n) => n.id === input.id) : null;
  const node = {
    id: existing ? existing.id : (input.id || randomId(nodeType === 'natural_person' ? 'per' : 'ent', 5)),
    name,
    nodeType,
    country: String(input.country || 'US').trim().toUpperCase(),
    applicationId: input.applicationId ? String(input.applicationId).trim() : null,
    role: String(input.role || (nodeType === 'natural_person' ? 'shareholder' : 'holding_company')).trim().toLowerCase(),
    isControlPerson: Boolean(input.isControlPerson),
    pep: Boolean(input.pep),
    sanctioned: Boolean(input.sanctioned),
    adverseMedia: Boolean(input.adverseMedia),
    idVerified: Boolean(input.idVerified),
    updatedAt: new Date().toISOString(),
    updatedBy: actorLabel(actor),
  };

  if (existing) {
    Object.assign(existing, node);
  } else {
    state.uboNodes.push(node);
  }

  appendAudit(state, {
    actor,
    action: existing ? 'UBO_NODE_UPDATED' : 'UBO_NODE_CREATED',
    resourceType: 'ubo_node',
    resourceId: node.id,
    details: {
      name: node.name,
      nodeType: node.nodeType,
      country: node.country,
      isControlPerson: node.isControlPerson,
      pep: node.pep,
      sanctioned: node.sanctioned,
    },
  });
  return node;
}

function wouldCreateCycle(edges, ownerId, ownedId) {
  if (ownerId === ownedId) return true;
  const adj = new Map();
  for (const e of edges) {
    if (!adj.has(e.ownerNodeId)) adj.set(e.ownerNodeId, []);
    adj.get(e.ownerNodeId).push(e.ownedNodeId);
  }
  if (!adj.has(ownerId)) adj.set(ownerId, []);
  adj.get(ownerId).push(ownedId);

  const visited = new Set();
  const stack = [ownedId];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (cur === ownerId) return true;
    if (visited.has(cur)) continue;
    visited.add(cur);
    for (const n of adj.get(cur) || []) {
      stack.push(n);
    }
  }
  return false;
}

function addUboEdge(state, input, actor) {
  const ownerNodeId = String(input.ownerNodeId || '').trim();
  const ownedNodeId = String(input.ownedNodeId || '').trim();
  const ownershipBps = Number(input.ownershipBps);

  if (!ownerNodeId || !ownedNodeId || !Number.isInteger(ownershipBps) || ownershipBps < 1 || ownershipBps > 10000) {
    const err = new Error('UBO edge requires ownerNodeId, ownedNodeId, and integer ownershipBps (1..10000).');
    err.status = 400;
    err.code = 'UBO_EDGE_INVALID';
    throw err;
  }

  const owner = state.uboNodes.find((n) => n.id === ownerNodeId);
  const owned = state.uboNodes.find((n) => n.id === ownedNodeId);
  if (!owner || !owned) {
    const err = new Error('Both ownerNodeId and ownedNodeId must exist in uboNodes.');
    err.status = 404;
    err.code = 'UBO_NODE_NOT_FOUND';
    throw err;
  }

  if (owned.nodeType === 'natural_person') {
    const err = new Error('A natural person cannot be owned by another entity.');
    err.status = 400;
    err.code = 'CANNOT_OWN_NATURAL_PERSON';
    throw err;
  }

  if (wouldCreateCycle(state.uboEdges, ownerNodeId, ownedNodeId)) {
    const err = new Error(`Ownership cycle detected between ${ownerNodeId} and ${ownedNodeId}.`);
    err.status = 409;
    err.code = 'UBO_CYCLE_DETECTED';
    throw err;
  }

  const existingEdge = state.uboEdges.find(
    (e) => e.ownerNodeId === ownerNodeId && e.ownedNodeId === ownedNodeId
  );
  const otherTotalBps = state.uboEdges
    .filter((e) => e.ownedNodeId === ownedNodeId && e !== existingEdge)
    .reduce((sum, e) => sum + e.ownershipBps, 0);

  if (otherTotalBps + ownershipBps > 10000) {
    const err = new Error(
      `Direct ownership of ${ownedNodeId} would exceed 10000 bps (existing ${otherTotalBps} + ${ownershipBps}).`
    );
    err.status = 409;
    err.code = 'UBO_OWNERSHIP_EXCEEDS_100_PERCENT';
    throw err;
  }

  const edge = existingEdge || {
    id: randomId('ueg', 5),
    ownerNodeId,
    ownedNodeId,
  };
  edge.ownershipBps = ownershipBps;
  edge.votingRightsBps = Number.isInteger(Number(input.votingRightsBps))
    ? Number(input.votingRightsBps)
    : ownershipBps;
  edge.evidenceRef = input.evidenceRef ? String(input.evidenceRef).trim() : null;
  edge.updatedAt = new Date().toISOString();
  edge.updatedBy = actorLabel(actor);

  if (!existingEdge) {
    state.uboEdges.push(edge);
  }

  appendAudit(state, {
    actor,
    action: 'UBO_EDGE_RECORDED',
    resourceType: 'ubo_edge',
    resourceId: edge.id,
    details: { ownerNodeId, ownedNodeId, ownershipBps, votingRightsBps: edge.votingRightsBps },
  });
  return edge;
}

function gcdBigInt(a, b) {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

function addRational(r1, r2) {
  const num = r1.num * r2.den + r2.num * r1.den;
  const den = r1.den * r2.den;
  const g = gcdBigInt(num, den);
  return { num: num / g, den: den / g };
}

function mulRational(r1, r2) {
  const num = r1.num * r2.num;
  const den = r1.den * r2.den;
  const g = gcdBigInt(num, den);
  return { num: num / g, den: den / g };
}

function rationalToBps(r) {
  // Exact rounding to nearest integer basis point (10000 = 100.00%)
  return Number((r.num * 10000n + r.den / 2n) / r.den);
}

/**
 * Evaluates FinCEN CDD Rule (31 CFR 1010.230) & EU AMLD6 Beneficial Ownership Discovery Graph.
 * - Traverses unlimited holding layers using exact BigInt rational math (zero floating-point drift).
 * - Aggregates direct + indirect equity stakes across multiple paths to each natural person.
 * - Flags Ownership-Prong UBOs (>= thresholdBps, default 2500 bps = 25.00%, or 1000 bps = 10.00% for EDD).
 * - Enforces Control Prong (at least one verified Senior Managing Official / Control Person).
 * - Detects Opaque Holding Layers (intermediate legal entities with unmapped owners >= thresholdBps).
 */
function evaluateUboGraph(state, targetEntityId, options = {}) {
  const thresholdBps = Number.isInteger(Number(options.thresholdBps)) && Number(options.thresholdBps) > 0
    ? Number(options.thresholdBps)
    : 2500;

  const nodeMap = new Map(state.uboNodes.map((n) => [n.id, n]));
  const target = nodeMap.get(targetEntityId);
  if (!target) {
    const err = new Error(`UBO entity not found: ${targetEntityId}`);
    err.status = 404;
    err.code = 'UBO_NODE_NOT_FOUND';
    throw err;
  }

  const incoming = new Map();
  for (const e of state.uboEdges) {
    if (!incoming.has(e.ownedNodeId)) incoming.set(e.ownedNodeId, []);
    incoming.get(e.ownedNodeId).push(e);
  }

  const naturalOwnership = new Map();
  const opaqueLayers = [];
  const allVisitedEntities = new Set();

  function traverse(nodeId, stakeRational, chainNames, visited) {
    allVisitedEntities.add(nodeId);
    const parentEdges = incoming.get(nodeId) || [];
    let mappedDirectBps = 0;

    for (const edge of parentEdges) {
      if (visited.has(edge.ownerNodeId)) continue;
      mappedDirectBps += edge.ownershipBps;
      const ownerNode = nodeMap.get(edge.ownerNodeId);
      if (!ownerNode) continue;

      const edgeRatio = { num: BigInt(edge.ownershipBps), den: 10000n };
      const nextStake = mulRational(stakeRational, edgeRatio);
      const nextChain = [ownerNode.name, ...chainNames];

      if (ownerNode.nodeType === 'natural_person') {
        const cur = naturalOwnership.get(ownerNode.id) || {
          node: ownerNode,
          totalRational: { num: 0n, den: 1n },
          paths: [],
        };
        cur.totalRational = addRational(cur.totalRational, nextStake);
        cur.paths.push({
          path: nextChain,
          contributionBps: rationalToBps(nextStake),
        });
        naturalOwnership.set(ownerNode.id, cur);
      } else {
        const nextVisited = new Set(visited);
        nextVisited.add(nodeId);
        traverse(ownerNode.id, nextStake, nextChain, nextVisited);
      }
    }

    const unmappedHereBps = Math.max(0, 10000 - mappedDirectBps);
    if (unmappedHereBps > 0) {
      const unmappedEffective = mulRational(stakeRational, { num: BigInt(unmappedHereBps), den: 10000n });
      const unmappedEffBps = rationalToBps(unmappedEffective);
      if (unmappedEffBps >= thresholdBps) {
        const ent = nodeMap.get(nodeId);
        opaqueLayers.push({
          entityId: nodeId,
          entityName: ent ? ent.name : nodeId,
          country: ent ? ent.country : 'UNKNOWN',
          unmappedDirectBps: unmappedHereBps,
          effectiveUnmappedBps: unmappedEffBps,
        });
      }
    }
  }

  traverse(targetEntityId, { num: 1n, den: 1n }, [target.name], new Set());

  const shareholders = [];
  let totalMappedNaturalBps = 0;
  for (const rec of naturalOwnership.values()) {
    const effectiveBps = rationalToBps(rec.totalRational);
    totalMappedNaturalBps += effectiveBps;
    const meetsThreshold = effectiveBps >= thresholdBps;
    shareholders.push({
      nodeId: rec.node.id,
      name: rec.node.name,
      country: rec.node.country,
      role: rec.node.role,
      effectiveBps,
      effectivePct: Number((effectiveBps / 100).toFixed(2)),
      meetsUboThreshold: meetsThreshold,
      isControlPerson: rec.node.isControlPerson,
      pep: rec.node.pep,
      sanctioned: rec.node.sanctioned,
      adverseMedia: rec.node.adverseMedia,
      idVerified: rec.node.idVerified,
      paths: rec.paths,
    });
  }
  shareholders.sort((a, b) => b.effectiveBps - a.effectiveBps);

  const ubos = shareholders.filter((s) => s.meetsUboThreshold);

  // Control persons can be shareholders OR non-equity executives linked to the applicationId
  const controlPersonMap = new Map();
  for (const sh of shareholders) {
    if (sh.isControlPerson) controlPersonMap.set(sh.nodeId, sh);
  }
  for (const n of state.uboNodes) {
    if (
      n.nodeType === 'natural_person' &&
      n.isControlPerson &&
      (n.applicationId === target.applicationId || n.applicationId === target.id)
    ) {
      if (!controlPersonMap.has(n.id)) {
        controlPersonMap.set(n.id, {
          nodeId: n.id,
          name: n.name,
          country: n.country,
          role: n.role,
          effectiveBps: 0,
          effectivePct: 0,
          meetsUboThreshold: false,
          isControlPerson: true,
          pep: n.pep,
          sanctioned: n.sanctioned,
          adverseMedia: n.adverseMedia,
          idVerified: n.idVerified,
          paths: [],
        });
      }
    }
  }
  const controlPersons = Array.from(controlPersonMap.values());

  // Also check if any intermediate legal entity in the ownership chain is directly sanctioned
  const sanctionedEntities = [];
  for (const entId of allVisitedEntities) {
    const n = nodeMap.get(entId);
    if (n && n.sanctioned) {
      sanctionedEntities.push({ nodeId: n.id, name: n.name, nodeType: n.nodeType, country: n.country });
    }
  }

  const allRelevantPersons = new Map();
  for (const u of ubos) allRelevantPersons.set(u.nodeId, u);
  for (const c of controlPersons) allRelevantPersons.set(c.nodeId, c);
  const relevantList = Array.from(allRelevantPersons.values());

  const hasPepUbo = relevantList.some((p) => p.pep) || shareholders.some((s) => s.pep);
  const hasSanctionedUbo =
    relevantList.some((p) => p.sanctioned) ||
    shareholders.some((s) => s.sanctioned) ||
    sanctionedEntities.length > 0;
  const hasAdverseMediaUbo = relevantList.some((p) => p.adverseMedia) || shareholders.some((s) => s.adverseMedia);
  const unverifiedUbos = relevantList.filter((p) => !p.idVerified);

  const gaps = [];
  if (controlPersons.length === 0) {
    gaps.push({
      code: 'CONTROL_PRONG_MISSING',
      severity: 'HIGH',
      message: 'FinCEN CDD Rule requires at least one designated Senior Managing Official / Control Person.',
    });
  }
  if (opaqueLayers.length > 0) {
    gaps.push({
      code: 'OPAQUE_HOLDING_LAYER',
      severity: 'HIGH',
      message: `${opaqueLayers.length} holding layer(s) have >= ${(thresholdBps / 100).toFixed(0)}% unmapped ownership.`,
    });
  }
  if (unverifiedUbos.length > 0) {
    gaps.push({
      code: 'UBO_ID_UNVERIFIED',
      severity: 'MEDIUM',
      message: `${unverifiedUbos.length} beneficial owner(s) or control person(s) lack verified government ID.`,
    });
  }
  if (hasSanctionedUbo) {
    gaps.push({
      code: 'SANCTIONED_UBO_OR_ENTITY',
      severity: 'CRITICAL',
      message: 'Sanctioned natural person or holding entity detected in ownership/control structure.',
    });
  }
  if (hasPepUbo) {
    gaps.push({
      code: 'PEP_UBO_DETECTED',
      severity: 'HIGH',
      message: 'Politically Exposed Person (PEP) identified; Enhanced Due Diligence (EDD) mandatory.',
    });
  }

  const cddCompliant =
    controlPersons.length > 0 &&
    opaqueLayers.length === 0 &&
    unverifiedUbos.length === 0 &&
    !hasSanctionedUbo;

  return {
    targetEntityId,
    targetEntityName: target.name,
    thresholdBps,
    thresholdPct: Number((thresholdBps / 100).toFixed(2)),
    totalMappedNaturalBps: Math.min(10000, totalMappedNaturalBps),
    unmappedEquityBps: Math.max(0, 10000 - totalMappedNaturalBps),
    ubos,
    controlPersons,
    shareholders,
    opaqueLayers,
    sanctionedEntities,
    hasPepUbo,
    hasSanctionedUbo,
    hasAdverseMediaUbo,
    cddCompliant,
    gaps,
  };
}

module.exports = {
  upsertUboNode,
  addUboEdge,
  evaluateUboGraph,
};
