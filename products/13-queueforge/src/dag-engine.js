export const VALID_JOIN_POLICIES = new Set(['all_succeeded', 'any_succeeded', 'always']);
export const VALID_FAILURE_POLICIES = new Set(['fail_fast', 'continue_on_error']);

function dagError(code, message, details = undefined) {
  const err = new Error(message);
  err.statusCode = 400;
  err.code = code;
  if (details !== undefined) err.details = details;
  return err;
}

export function validateDagDefinition(rawNodes) {
  if (!Array.isArray(rawNodes) || rawNodes.length === 0) {
    throw dagError('DAG_INVALID', 'Workflow must contain at least one node');
  }
  if (rawNodes.length > 200) {
    throw dagError('DAG_INVALID', 'Workflow exceeds maximum of 200 nodes');
  }

  const nodeMap = new Map();
  for (const raw of rawNodes) {
    const id = String(raw?.id || '').trim();
    if (!id || !/^[a-zA-Z0-9_.-]{1,64}$/.test(id)) {
      throw dagError('DAG_INVALID', `Invalid node id "${id}". Use alphanumeric, _, -, or . (max 64 chars)`);
    }
    if (nodeMap.has(id)) {
      throw dagError('DAG_INVALID', `Duplicate node id "${id}" in workflow`);
    }
    const queue = String(raw?.queue || '').trim();
    if (!queue) {
      throw dagError('DAG_INVALID', `Node "${id}" must specify a target queue`);
    }
    const joinPolicy = raw.joinPolicy || 'all_succeeded';
    if (!VALID_JOIN_POLICIES.has(joinPolicy)) {
      throw dagError('DAG_INVALID', `Node "${id}" has invalid joinPolicy "${joinPolicy}"`);
    }
    const dependsOn = Array.isArray(raw.dependsOn)
      ? [...new Set(raw.dependsOn.map((d) => String(d).trim()).filter(Boolean))]
      : [];
    if (dependsOn.includes(id)) {
      throw dagError('DAG_CYCLE_DETECTED', `Node "${id}" cannot depend on itself`, { cycleNodes: [id] });
    }
    nodeMap.set(id, {
      id,
      name: String(raw.name || id).slice(0, 120),
      queue,
      payload: raw.payload ?? {},
      dependsOn,
      joinPolicy,
      priority: Number.isInteger(raw.priority) ? Math.min(4, Math.max(1, raw.priority)) : 3,
      maxAttempts: Number.isInteger(raw.maxAttempts) ? Math.min(20, Math.max(1, raw.maxAttempts)) : 3,
      backoff: raw.backoff || { strategy: 'exponential', baseDelayMs: 1000, maxDelayMs: 60000, jitter: true },
      delayMs: Math.max(0, Number(raw.delayMs) || 0),
      tags: Array.isArray(raw.tags) ? raw.tags.map((t) => String(t).slice(0, 64)) : []
    });
  }

  // Validate all dependency references exist
  const inDegree = new Map();
  const dependents = new Map();
  const edges = [];

  for (const id of nodeMap.keys()) {
    inDegree.set(id, 0);
    dependents.set(id, []);
  }

  for (const node of nodeMap.values()) {
    for (const dep of node.dependsOn) {
      if (!nodeMap.has(dep)) {
        throw dagError('DAG_MISSING_DEPENDENCY', `Node "${node.id}" depends on unknown node "${dep}"`, {
          nodeId: node.id,
          missingDependency: dep
        });
      }
      dependents.get(dep).push(node.id);
      inDegree.set(node.id, inDegree.get(node.id) + 1);
      edges.push({ from: dep, to: node.id });
    }
  }

  // Kahn's topological sort with level tracking
  const order = [];
  const layers = [];
  const nodeDepth = new Map();
  let currentLevel = [];

  for (const [id, deg] of inDegree.entries()) {
    if (deg === 0) currentLevel.push(id);
  }

  let depth = 0;
  while (currentLevel.length > 0) {
    currentLevel.sort();
    layers.push([...currentLevel]);
    const nextLevel = [];
    for (const id of currentLevel) {
      order.push(id);
      nodeDepth.set(id, depth);
      for (const childId of dependents.get(id)) {
        const remaining = inDegree.get(childId) - 1;
        inDegree.set(childId, remaining);
        if (remaining === 0) nextLevel.push(childId);
      }
    }
    currentLevel = nextLevel;
    depth += 1;
  }

  if (order.length !== nodeMap.size) {
    const cycleNodes = [...inDegree.entries()]
      .filter(([, deg]) => deg > 0)
      .map(([id]) => id);
    throw dagError(
      'DAG_CYCLE_DETECTED',
      `Workflow contains a dependency cycle involving: ${cycleNodes.join(', ')}`,
      { cycleNodes }
    );
  }

  const normalizedNodes = order.map((id) => ({
    ...nodeMap.get(id),
    layer: nodeDepth.get(id)
  }));

  return {
    nodes: normalizedNodes,
    order,
    layers,
    edges,
    depth: layers.length
  };
}

function resolvePath(obj, pathStr) {
  const segments = pathStr.split('.').filter(Boolean);
  let cur = obj;
  for (const seg of segments) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, seg)) return undefined;
    cur = cur[seg];
  }
  return cur;
}

export function interpolateTemplate(value, context) {
  if (typeof value === 'string') {
    const exactMatch = value.match(/^\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}$/);
    if (exactMatch) {
      const resolved = resolvePath(context, exactMatch[1]);
      return resolved !== undefined ? resolved : value;
    }
    return value.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (full, expr) => {
      const resolved = resolvePath(context, expr);
      if (resolved === undefined || resolved === null) return full;
      return typeof resolved === 'object' ? JSON.stringify(resolved) : String(resolved);
    });
  }
  if (Array.isArray(value)) {
    return value.map((item) => interpolateTemplate(item, context));
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = interpolateTemplate(v, context);
    }
    return out;
  }
  return value;
}

const TERMINAL_STATUSES = new Set(['completed', 'dead', 'failed', 'skipped', 'cancelled']);

export function evaluateDagTransitions(workflow) {
  const byId = new Map(workflow.nodes.map((n) => [n.id, n]));
  const toEnqueue = [];
  const toSkip = [];
  const toCancel = [];

  if (workflow.status === 'cancelled' || workflow.status === 'paused') {
    return { toEnqueue, toSkip, toCancel, nextWorkflowStatus: workflow.status };
  }

  const hasHardFailure = workflow.nodes.some((n) => n.status === 'dead' || n.status === 'failed');

  for (const node of workflow.nodes) {
    if (node.status !== 'pending') continue;

    // Under fail_fast, cancel pending nodes unless joinPolicy === 'always'
    if (workflow.failurePolicy === 'fail_fast' && hasHardFailure && node.joinPolicy !== 'always') {
      toCancel.push(node.id);
      continue;
    }

    const deps = node.dependsOn.map((depId) => byId.get(depId)).filter(Boolean);
    if (deps.length === 0) {
      toEnqueue.push(node.id);
      continue;
    }

    const allTerminal = deps.every((d) => TERMINAL_STATUSES.has(d.status));
    const allCompleted = deps.every((d) => d.status === 'completed');
    const anyCompleted = deps.some((d) => d.status === 'completed');
    const anyFailedOrCancelled = deps.some((d) => d.status === 'dead' || d.status === 'failed' || d.status === 'skipped' || d.status === 'cancelled');

    if (node.joinPolicy === 'all_succeeded') {
      if (allCompleted) {
        toEnqueue.push(node.id);
      } else if (anyFailedOrCancelled) {
        toSkip.push(node.id);
      }
    } else if (node.joinPolicy === 'any_succeeded') {
      if (allTerminal) {
        if (anyCompleted) toEnqueue.push(node.id);
        else toSkip.push(node.id);
      }
    } else if (node.joinPolicy === 'always') {
      if (allTerminal) {
        toEnqueue.push(node.id);
      }
    }
  }

  // Project final statuses to compute overall workflow state
  const projected = workflow.nodes.map((n) => {
    if (toEnqueue.includes(n.id)) return 'queued';
    if (toSkip.includes(n.id)) return 'skipped';
    if (toCancel.includes(n.id)) return 'cancelled';
    return n.status;
  });

  const allDone = projected.every((s) => TERMINAL_STATUSES.has(s));
  let nextWorkflowStatus = 'running';
  if (allDone) {
    const anyDead = projected.some((s) => s === 'dead' || s === 'failed');
    const anyCompletedNode = projected.some((s) => s === 'completed');
    if (!anyDead) {
      nextWorkflowStatus = 'completed';
    } else if (anyCompletedNode && workflow.failurePolicy === 'continue_on_error') {
      nextWorkflowStatus = 'partial_failed';
    } else {
      nextWorkflowStatus = 'failed';
    }
  }

  return { toEnqueue, toSkip, toCancel, nextWorkflowStatus };
}
