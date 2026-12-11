'use strict';

const { randomId, actorLabel, appendAudit } = require('./security');

function upsertCorporateEntity(state, input, actor) {
  const name = String(input.name || '').trim();
  if (!name) {
    const err = new Error('Corporate entity requires name.');
    err.status = 400;
    err.code = 'ENTITY_INVALID_INPUT';
    throw err;
  }
  const existing = input.id ? state.uboEntities.find((e) => e.id === input.id) : null;
  const entity = {
    id: existing ? existing.id : (input.id || randomId('ent', 5)),
    name,
    entityType: String(input.entityType || 'organization').trim().toLowerCase(),
    country: String(input.country || 'US').trim().toUpperCase(),
    directlySanctioned: Boolean(input.directlySanctioned),
    watchlistEntryId: input.watchlistEntryId ? String(input.watchlistEntryId).trim() : null,
    accountId: input.accountId ? String(input.accountId).trim() : null,
    updatedAt: new Date().toISOString(),
    updatedBy: actorLabel(actor),
  };
  if (existing) {
    Object.assign(existing, entity);
  } else {
    state.uboEntities.push(entity);
  }
  appendAudit(state, {
    actor,
    action: existing ? 'UBO_ENTITY_UPDATED' : 'UBO_ENTITY_CREATED',
    resourceType: 'ubo_entity',
    resourceId: entity.id,
    details: { name: entity.name, country: entity.country, directlySanctioned: entity.directlySanctioned },
  });
  return entity;
}

function wouldCreateCycle(edges, ownerId, ownedId) {
  if (ownerId === ownedId) return true;
  // Walk upward or downward from ownedId to see if ownerId is reachable
  const adj = new Map();
  for (const e of edges) {
    if (!adj.has(e.ownerEntityId)) adj.set(e.ownerEntityId, []);
    adj.get(e.ownerEntityId).push(e.ownedEntityId);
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
    const nexts = adj.get(cur) || [];
    for (const n of nexts) stack.push(n);
  }
  return false;
}

function addOwnershipEdge(state, input, actor) {
  const ownerEntityId = String(input.ownerEntityId || '').trim();
  const ownedEntityId = String(input.ownedEntityId || '').trim();
  const ownershipBps = Number(input.ownershipBps);

  if (!ownerEntityId || !ownedEntityId || !Number.isInteger(ownershipBps) || ownershipBps < 1 || ownershipBps > 10000) {
    const err = new Error('Ownership edge requires ownerEntityId, ownedEntityId, and integer ownershipBps (1..10000).');
    err.status = 400;
    err.code = 'OWNERSHIP_INVALID_INPUT';
    throw err;
  }

  const owner = state.uboEntities.find((e) => e.id === ownerEntityId);
  const owned = state.uboEntities.find((e) => e.id === ownedEntityId);
  if (!owner || !owned) {
    const err = new Error('Both ownerEntityId and ownedEntityId must exist in uboEntities.');
    err.status = 404;
    err.code = 'UBO_ENTITY_NOT_FOUND';
    throw err;
  }

  if (wouldCreateCycle(state.uboEdges, ownerEntityId, ownedEntityId)) {
    const err = new Error(`Ownership cycle detected between ${ownerEntityId} and ${ownedEntityId}.`);
    err.status = 409;
    err.code = 'OWNERSHIP_CYCLE_DETECTED';
    throw err;
  }

  const existingEdge = state.uboEdges.find(
    (e) => e.ownerEntityId === ownerEntityId && e.ownedEntityId === ownedEntityId
  );
  const otherTotalBps = state.uboEdges
    .filter((e) => e.ownedEntityId === ownedEntityId && e !== existingEdge)
    .reduce((sum, e) => sum + e.ownershipBps, 0);

  if (otherTotalBps + ownershipBps > 10000) {
    const err = new Error(
      `Total direct ownership of ${ownedEntityId} would exceed 10000 bps (existing ${otherTotalBps} + ${ownershipBps}).`
    );
    err.status = 409;
    err.code = 'OWNERSHIP_EXCEEDS_100_PERCENT';
    throw err;
  }

  const edge = existingEdge || {
    id: randomId('edg', 5),
    ownerEntityId,
    ownedEntityId,
  };
  edge.ownershipBps = ownershipBps;
  edge.evidenceRef = input.evidenceRef ? String(input.evidenceRef).trim() : null;
  edge.updatedAt = new Date().toISOString();
  edge.updatedBy = actorLabel(actor);

  if (!existingEdge) {
    state.uboEdges.push(edge);
  }

  appendAudit(state, {
    actor,
    action: 'UBO_OWNERSHIP_EDGE_RECORDED',
    resourceType: 'ubo_edge',
    resourceId: edge.id,
    details: { ownerEntityId, ownedEntityId, ownershipBps },
  });
  return edge;
}

/**
 * Evaluates OFAC 50% Rule (31 CFR + OFAC Revised Guidance on Entities Owned by Persons Whose Property Is Blocked).
 * Two legal rules implemented deterministically in exact integer basis points (10000 bps = 100.00%):
 *  1. Direct + Chained Blocked-Entity Propagation: If Entity X is directly sanctioned OR already blocked by 50% rule,
 *     then X's entire direct stake in Subsidiary Y counts toward Y's blocked ownership percentage!
 *  2. Aggregate Ownership Rule: Multiple blocked owners' stakes in Y are summed together. If aggregate >= 5000 bps (50.00%),
 *     Y is legally BLOCKED_BY_50_PERCENT_RULE.
 *  3. Transitive Minor Stakes: Even if intermediate holding company H is <50% blocked (e.g. 40% SDN), we also compute
 *     exact diluted transitive blocked bps (floor(ownerBlockedBps * edgeBps / 10000)) so multi-layer hidden control
 *     (e.g., 40% * 80% + 20% direct = 52%) is never missed!
 */
function evaluateEntityFiftyPercentRule(state, targetEntityId) {
  const entityMap = new Map(state.uboEntities.map((e) => [e.id, e]));
  const target = entityMap.get(targetEntityId);
  if (!target) {
    const err = new Error(`UBO entity not found: ${targetEntityId}`);
    err.status = 404;
    err.code = 'UBO_ENTITY_NOT_FOUND';
    throw err;
  }

  const incoming = new Map();
  for (const e of state.uboEdges) {
    if (!incoming.has(e.ownedEntityId)) incoming.set(e.ownedEntityId, []);
    incoming.get(e.ownedEntityId).push(e);
  }

  const memo = new Map();

  function resolve(entityId, stackSet) {
    if (memo.has(entityId)) return memo.get(entityId);
    const ent = entityMap.get(entityId);
    if (!ent) {
      return {
        entityId,
        directlySanctioned: false,
        effectiveBlockedBps: 0,
        ofacChainedBlockedBps: 0,
        dilutedTransitiveBps: 0,
        isBlockedBy50PercentRule: false,
        highRiskWarning: false,
        blockedPaths: [],
      };
    }

    if (ent.directlySanctioned) {
      const directRes = {
        entityId,
        name: ent.name,
        directlySanctioned: true,
        effectiveBlockedBps: 10000,
        ofacChainedBlockedBps: 10000,
        dilutedTransitiveBps: 10000,
        isBlockedBy50PercentRule: false,
        isBlocked: true,
        highRiskWarning: false,
        blockedPaths: [{ path: [ent.name], contributionBps: 10000, rule: 'DIRECT_SDN' }],
      };
      memo.set(entityId, directRes);
      return directRes;
    }

    const parentEdges = incoming.get(entityId) || [];
    let ofacChainedBps = 0;
    let dilutedBps = 0;
    const blockedPaths = [];

    for (const edge of parentEdges) {
      if (stackSet.has(edge.ownerEntityId)) continue;
      const nextStack = new Set(stackSet);
      nextStack.add(entityId);
      const ownerEval = resolve(edge.ownerEntityId, nextStack);
      const ownerEnt = entityMap.get(edge.ownerEntityId);
      const ownerName = ownerEnt ? ownerEnt.name : edge.ownerEntityId;

      // Rule 1 & 2 (OFAC Chained 50% Rule): If parent is blocked (direct SDN or >=50% blocked),
      // its full ownershipBps counts toward child's blocked ownership.
      if (ownerEval.isBlocked) {
        ofacChainedBps += edge.ownershipBps;
        blockedPaths.push({
          path: [ownerName, ent.name],
          ownerEntityId: edge.ownerEntityId,
          edgeBps: edge.ownershipBps,
          contributionBps: edge.ownershipBps,
          rule: ownerEval.directlySanctioned ? 'DIRECT_BLOCKED_OWNER' : 'CHAINED_50_PERCENT_OWNER',
        });
      } else if (ownerEval.effectiveBlockedBps > 0) {
        // Rule 3: Diluted transitive minority stake aggregation
        const diluted = Math.floor((ownerEval.effectiveBlockedBps * edge.ownershipBps) / 10000);
        if (diluted > 0) {
          dilutedBps += diluted;
          blockedPaths.push({
            path: [ownerName, ent.name],
            ownerEntityId: edge.ownerEntityId,
            edgeBps: edge.ownershipBps,
            contributionBps: diluted,
            rule: 'DILUTED_TRANSITIVE_OWNERSHIP',
          });
        }
      }
    }

    const combinedBps = Math.min(10000, ofacChainedBps + dilutedBps);
    const isBlockedBy50PercentRule = combinedBps >= 5000;
    const highRiskWarning = !isBlockedBy50PercentRule && combinedBps >= 2500;

    const result = {
      entityId,
      name: ent.name,
      country: ent.country,
      accountId: ent.accountId,
      directlySanctioned: false,
      ofacChainedBlockedBps: Math.min(10000, ofacChainedBps),
      dilutedTransitiveBps: Math.min(10000, dilutedBps),
      effectiveBlockedBps: combinedBps,
      effectiveBlockedPct: Number((combinedBps / 100).toFixed(2)),
      isBlockedBy50PercentRule,
      isBlocked: isBlockedBy50PercentRule,
      highRiskWarning,
      status: isBlockedBy50PercentRule
        ? 'BLOCKED_BY_50_PERCENT_RULE'
        : highRiskWarning
          ? 'HIGH_RISK_UBO_WARNING'
          : 'CLEAR',
      blockedPaths,
    };
    memo.set(entityId, result);
    return result;
  }

  return resolve(targetEntityId, new Set());
}

function evaluateAllEntitiesFiftyPercentRule(state) {
  return state.uboEntities.map((e) => evaluateEntityFiftyPercentRule(state, e.id));
}

module.exports = {
  upsertCorporateEntity,
  addOwnershipEdge,
  evaluateEntityFiftyPercentRule,
  evaluateAllEntitiesFiftyPercentRule,
};
