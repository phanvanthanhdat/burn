'use strict';

const { randomId, sanitizeObject, isValidKey } = require('./security');

const VALID_DOWNSTREAM_TYPES = new Set([
  'dataset',
  'dashboard',
  'ml_model',
  'reverse_etl',
  'customer_api',
]);

const VALID_CRITICALITIES = new Set(['critical', 'high', 'medium', 'low']);

function wouldCreateCycle(edges, upstreamKey, downstreamKey) {
  if (upstreamKey === downstreamKey) return true;
  const visited = new Set();
  const queue = [downstreamKey];
  while (queue.length > 0) {
    const curr = queue.shift();
    if (curr === upstreamKey) return true;
    if (visited.has(curr)) continue;
    visited.add(curr);
    for (const e of edges) {
      if (e.upstreamDatasetKey === curr && e.downstreamType === 'dataset') {
        queue.push(e.downstreamDatasetKey);
      }
    }
  }
  return false;
}

function addLineageEdge(store, input, actor = 'admin') {
  const clean = sanitizeObject(input || {});
  const upstreamDatasetKey = String(clean.upstreamDatasetKey || '').trim().toLowerCase();
  const downstreamDatasetKey = String(clean.downstreamDatasetKey || '').trim().toLowerCase();
  const downstreamType = String(clean.downstreamType || 'dataset').toLowerCase();
  const criticality = String(clean.criticality || 'high').toLowerCase();

  if (!isValidKey(upstreamDatasetKey) || !isValidKey(downstreamDatasetKey)) {
    const err = new Error('Both upstreamDatasetKey and downstreamDatasetKey must be valid keys');
    err.statusCode = 400;
    err.code = 'INVALID_LINEAGE_KEY';
    throw err;
  }
  if (!VALID_DOWNSTREAM_TYPES.has(downstreamType)) {
    const err = new Error(`Invalid downstreamType "${downstreamType}"`);
    err.statusCode = 400;
    err.code = 'INVALID_DOWNSTREAM_TYPE';
    throw err;
  }
  if (!VALID_CRITICALITIES.has(criticality)) {
    const err = new Error(`Invalid criticality "${criticality}"`);
    err.statusCode = 400;
    err.code = 'INVALID_CRITICALITY';
    throw err;
  }
  if (!store.state.contracts.some((c) => c.datasetKey === upstreamDatasetKey)) {
    const err = new Error(`Upstream dataset contract "${upstreamDatasetKey}" not found`);
    err.statusCode = 404;
    err.code = 'UPSTREAM_CONTRACT_NOT_FOUND';
    throw err;
  }
  if (downstreamType === 'dataset' && !store.state.contracts.some((c) => c.datasetKey === downstreamDatasetKey)) {
    const err = new Error(`Downstream dataset contract "${downstreamDatasetKey}" not found`);
    err.statusCode = 404;
    err.code = 'DOWNSTREAM_CONTRACT_NOT_FOUND';
    throw err;
  }

  if (downstreamType === 'dataset' && wouldCreateCycle(store.state.lineageEdges, upstreamDatasetKey, downstreamDatasetKey)) {
    const err = new Error(`Lineage edge ${upstreamDatasetKey} -> ${downstreamDatasetKey} would create a cyclic dependency`);
    err.statusCode = 409;
    err.code = 'LINEAGE_CYCLE_DETECTED';
    throw err;
  }

  const duplicate = store.state.lineageEdges.find(
    (e) =>
      e.upstreamDatasetKey === upstreamDatasetKey &&
      e.downstreamDatasetKey === downstreamDatasetKey &&
      e.downstreamType === downstreamType
  );
  if (duplicate) {
    const err = new Error('Lineage edge already exists');
    err.statusCode = 409;
    err.code = 'LINEAGE_EDGE_EXISTS';
    throw err;
  }

  const columnMappings = Array.isArray(clean.columnMappings)
    ? clean.columnMappings
        .filter((m) => m && m.from && m.to)
        .map((m) => ({
          from: String(m.from).trim(),
          to: String(m.to).trim(),
          transform: String(m.transform || 'direct').trim(),
        }))
    : [];

  const arrCents = Number.isFinite(Number(clean.customerImpactArrCents))
    ? Math.max(0, Math.round(Number(clean.customerImpactArrCents)))
    : 0;

  const edge = {
    id: randomId('lin', 8),
    upstreamDatasetKey,
    downstreamDatasetKey,
    downstreamType,
    downstreamName: String(clean.downstreamName || downstreamDatasetKey).trim(),
    criticality,
    customerImpactArrCents: arrCents,
    columnMappings,
    createdAt: new Date().toISOString(),
  };

  store.state.lineageEdges.push(edge);
  store.appendAudit({
    action: 'lineage.edge_added',
    actor,
    resourceType: 'lineage',
    resourceId: edge.id,
    details: {
      upstreamDatasetKey,
      downstreamDatasetKey,
      downstreamType,
      customerImpactArrCents: arrCents,
      columnMappingCount: columnMappings.length,
    },
  });
  store.save();
  return edge;
}

function deleteLineageEdge(store, edgeId, actor = 'admin') {
  const idx = store.state.lineageEdges.findIndex((e) => e.id === edgeId);
  if (idx === -1) {
    const err = new Error('Lineage edge not found');
    err.statusCode = 404;
    err.code = 'LINEAGE_EDGE_NOT_FOUND';
    throw err;
  }
  const [removed] = store.state.lineageEdges.splice(idx, 1);
  store.appendAudit({
    action: 'lineage.edge_deleted',
    actor,
    resourceType: 'lineage',
    resourceId: removed.id,
    details: { upstreamDatasetKey: removed.upstreamDatasetKey, downstreamDatasetKey: removed.downstreamDatasetKey },
  });
  store.save();
  return removed;
}

function computeBlastRadius(store, datasetKey, opts = {}) {
  const rootKey = String(datasetKey || '').trim().toLowerCase();
  const columnFilter = opts.column ? String(opts.column).trim().toLowerCase() : null;
  const edges = store.state.lineageEdges || [];
  const contractsByKey = new Map((store.state.contracts || []).map((c) => [c.datasetKey, c]));

  // Downstream BFS
  const affectedMap = new Map();
  const queue = [{ key: rootKey, hop: 0, path: [rootKey], trackedCol: columnFilter }];
  const visitedKeys = new Set([`${rootKey}:${columnFilter || '*'}`]);

  while (queue.length > 0) {
    const curr = queue.shift();
    const outgoing = edges.filter((e) => e.upstreamDatasetKey === curr.key);
    for (const edge of outgoing) {
      let nextCol = null;
      let matchedColumns = [];
      if (curr.trackedCol) {
        const matches = (edge.columnMappings || []).filter(
          (m) => m.from.toLowerCase() === curr.trackedCol
        );
        if (matches.length === 0) continue;
        matchedColumns = matches.map((m) => m.to);
        nextCol = matches[0].to.toLowerCase();
      } else {
        matchedColumns = (edge.columnMappings || []).map((m) => `${m.from}->${m.to}`);
      }

      const nodeId = `${edge.downstreamType}:${edge.downstreamDatasetKey}`;
      const nextHop = curr.hop + 1;
      const nextPath = [...curr.path, edge.downstreamDatasetKey];
      const existing = affectedMap.get(nodeId);
      const targetContract = edge.downstreamType === 'dataset' ? contractsByKey.get(edge.downstreamDatasetKey) : null;

      if (!existing || nextHop < existing.hopDepth) {
        affectedMap.set(nodeId, {
          nodeId,
          datasetKey: edge.downstreamDatasetKey,
          name: targetContract ? targetContract.name : edge.downstreamName,
          downstreamType: edge.downstreamType,
          tier: targetContract ? targetContract.tier : (edge.criticality === 'critical' ? 'tier0' : 'tier1'),
          criticality: edge.criticality,
          hopDepth: nextHop,
          path: nextPath,
          customerImpactArrCents: edge.customerImpactArrCents,
          affectedColumns: matchedColumns,
        });
      }

      if (edge.downstreamType === 'dataset') {
        const visitToken = `${edge.downstreamDatasetKey}:${nextCol || '*'}`;
        if (!visitedKeys.has(visitToken)) {
          visitedKeys.add(visitToken);
          queue.push({
            key: edge.downstreamDatasetKey,
            hop: nextHop,
            path: nextPath,
            trackedCol: nextCol,
          });
        }
      }
    }
  }

  // Upstream BFS (root cause dependencies)
  const upstreamMap = new Map();
  const upQueue = [{ key: rootKey, hop: 0 }];
  const upVisited = new Set([rootKey]);
  while (upQueue.length > 0) {
    const curr = upQueue.shift();
    const incoming = edges.filter(
      (e) => e.downstreamType === 'dataset' && e.downstreamDatasetKey === curr.key
    );
    for (const edge of incoming) {
      if (upVisited.has(edge.upstreamDatasetKey)) continue;
      upVisited.add(edge.upstreamDatasetKey);
      const upContract = contractsByKey.get(edge.upstreamDatasetKey);
      upstreamMap.set(edge.upstreamDatasetKey, {
        datasetKey: edge.upstreamDatasetKey,
        name: upContract ? upContract.name : edge.upstreamDatasetKey,
        tier: upContract ? upContract.tier : 'tier1',
        status: upContract?.latestHealth?.status || 'UNKNOWN',
        hopDepth: curr.hop + 1,
      });
      upQueue.push({ key: edge.upstreamDatasetKey, hop: curr.hop + 1 });
    }
  }

  const affectedNodes = Array.from(affectedMap.values()).sort(
    (a, b) => a.hopDepth - b.hopDepth || b.customerImpactArrCents - a.customerImpactArrCents
  );
  const upstreamNodes = Array.from(upstreamMap.values()).sort((a, b) => a.hopDepth - b.hopDepth);
  const totalCustomerImpactArrCents = affectedNodes.reduce((sum, n) => sum + (n.customerImpactArrCents || 0), 0);
  const tier0AffectedCount = affectedNodes.filter((n) => n.tier === 'tier0' || n.criticality === 'critical').length;
  const mlModelsAffected = affectedNodes.filter((n) => n.downstreamType === 'ml_model').length;
  const dashboardsAffected = affectedNodes.filter((n) => n.downstreamType === 'dashboard').length;
  const customerApisAffected = affectedNodes.filter((n) => n.downstreamType === 'customer_api').length;

  const blastRadiusScore = Math.min(
    100,
    affectedNodes.length * 10 +
      tier0AffectedCount * 15 +
      customerApisAffected * 20 +
      mlModelsAffected * 12 +
      Math.min(25, Math.floor(totalCustomerImpactArrCents / 10000000))
  );

  return {
    rootDatasetKey: rootKey,
    columnFilter,
    affectedCount: affectedNodes.length,
    affectedNodes,
    upstreamCount: upstreamNodes.length,
    upstreamNodes,
    totalCustomerImpactArrCents,
    tier0AffectedCount,
    mlModelsAffected,
    dashboardsAffected,
    customerApisAffected,
    blastRadiusScore,
  };
}

module.exports = {
  VALID_DOWNSTREAM_TYPES,
  VALID_CRITICALITIES,
  addLineageEdge,
  deleteLineageEdge,
  computeBlastRadius,
};
