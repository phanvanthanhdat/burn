'use strict';

function parseIsoDate(dateStr) {
  const s = String(dateStr || '').slice(0, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    throw Object.assign(new Error(`Invalid YYYY-MM-DD date: ${dateStr}`), {
      statusCode: 400,
      code: 'INVALID_DATE'
    });
  }
  const [y, m, d] = s.split('-').map(Number);
  return new Date(Date.UTC(y, m - 1, d));
}

function formatIsoDate(dateObj) {
  const y = dateObj.getUTCFullYear();
  const m = String(dateObj.getUTCMonth() + 1).padStart(2, '0');
  const d = String(dateObj.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function isBusinessDay(dateObj, businessDays = [1, 2, 3, 4, 5], holidaySet = new Set()) {
  const dow = dateObj.getUTCDay(); // 0=Sun..6=Sat
  const iso = formatIsoDate(dateObj);
  return businessDays.includes(dow) && !holidaySet.has(iso);
}

function normalizeToBusinessDay(dateStr, businessDays = [1, 2, 3, 4, 5], holidays = [], direction = 1) {
  const holidaySet = new Set((holidays || []).map((h) => String(h).slice(0, 10)));
  const activeDays = Array.isArray(businessDays) && businessDays.length > 0 ? businessDays : [1, 2, 3, 4, 5];
  const cur = parseIsoDate(dateStr);
  const step = direction < 0 ? -1 : 1;
  let guard = 0;
  while (!isBusinessDay(cur, activeDays, holidaySet) && guard < 400) {
    cur.setUTCDate(cur.getUTCDate() + step);
    guard += 1;
  }
  return formatIsoDate(cur);
}

function addBusinessDays(startDateStr, offsetDays = 0, businessDays = [1, 2, 3, 4, 5], holidays = []) {
  const holidaySet = new Set((holidays || []).map((h) => String(h).slice(0, 10)));
  const activeDays = Array.isArray(businessDays) && businessDays.length > 0 ? businessDays : [1, 2, 3, 4, 5];
  const cur = parseIsoDate(startDateStr);
  const offset = Math.trunc(Number(offsetDays || 0));

  if (offset === 0) {
    return normalizeToBusinessDay(formatIsoDate(cur), activeDays, holidays, 1);
  }

  const step = offset > 0 ? 1 : -1;
  let remaining = Math.abs(offset);
  let guard = 0;
  while (remaining > 0 && guard < 5000) {
    cur.setUTCDate(cur.getUTCDate() + step);
    if (isBusinessDay(cur, activeDays, holidaySet)) {
      remaining -= 1;
    }
    guard += 1;
  }
  return formatIsoDate(cur);
}

function businessDaysBetween(startDateStr, endDateStr, businessDays = [1, 2, 3, 4, 5], holidays = []) {
  const holidaySet = new Set((holidays || []).map((h) => String(h).slice(0, 10)));
  const activeDays = Array.isArray(businessDays) && businessDays.length > 0 ? businessDays : [1, 2, 3, 4, 5];
  const start = parseIsoDate(startDateStr);
  const end = parseIsoDate(endDateStr);
  if (start.getTime() === end.getTime()) return 0;

  const sign = end > start ? 1 : -1;
  const cur = new Date(start.getTime());
  let count = 0;
  let guard = 0;
  while (cur.getTime() !== end.getTime() && guard < 5000) {
    cur.setUTCDate(cur.getUTCDate() + sign);
    if (isBusinessDay(cur, activeDays, holidaySet)) {
      count += sign;
    }
    guard += 1;
  }
  return count;
}

function calendarDaysBetween(startDateStr, endDateStr) {
  const start = parseIsoDate(startDateStr);
  const end = parseIsoDate(endDateStr);
  return Math.round((end.getTime() - start.getTime()) / 86400000);
}

function validateTaskDag(tasks, idField = 'id') {
  const list = Array.isArray(tasks) ? tasks : [];
  const nodeMap = new Map();
  for (const t of list) {
    const key = t[idField];
    if (!key) continue;
    nodeMap.set(key, t);
  }

  const inDegree = new Map();
  const dependents = new Map();
  for (const key of nodeMap.keys()) {
    inDegree.set(key, 0);
    dependents.set(key, []);
  }

  for (const [key, task] of nodeMap.entries()) {
    const deps = Array.isArray(task.dependsOn) ? task.dependsOn : [];
    for (const dep of deps) {
      if (dep === key) {
        throw Object.assign(new Error(`Task '${key}' cannot depend on itself`), {
          statusCode: 400,
          code: 'CYCLIC_DEPENDENCY',
          cycleNodes: [key]
        });
      }
      if (!nodeMap.has(dep)) {
        throw Object.assign(new Error(`Unknown dependency '${dep}' referenced by '${key}'`), {
          statusCode: 400,
          code: 'UNKNOWN_DEPENDENCY',
          taskId: key,
          dependencyId: dep
        });
      }
      inDegree.set(key, (inDegree.get(key) || 0) + 1);
      dependents.get(dep).push(key);
    }
  }

  const queue = [];
  for (const [key, deg] of inDegree.entries()) {
    if (deg === 0) queue.push(key);
  }

  const order = [];
  while (queue.length > 0) {
    const current = queue.shift();
    order.push(current);
    for (const next of dependents.get(current) || []) {
      const nextDeg = inDegree.get(next) - 1;
      inDegree.set(next, nextDeg);
      if (nextDeg === 0) queue.push(next);
    }
  }

  if (order.length !== nodeMap.size) {
    const cycleNodes = [...inDegree.entries()].filter(([, deg]) => deg > 0).map(([k]) => k);
    throw Object.assign(new Error(`Circular task dependency detected: ${cycleNodes.join(' -> ')}`), {
      statusCode: 400,
      code: 'CYCLIC_DEPENDENCY',
      cycleNodes
    });
  }

  return { valid: true, order, dependents };
}

function computeCriticalPath(plan, workspace = {}) {
  const tasks = Array.isArray(plan.tasks) ? plan.tasks : [];
  if (tasks.length === 0) {
    return {
      totalDurationDays: 0,
      criticalTaskIds: [],
      projectedGoLiveDate: plan.targetGoLiveDate || plan.kickoffDate,
      slipDays: 0,
      nodes: {}
    };
  }

  const { order, dependents } = validateTaskDag(tasks, 'id');
  const taskMap = new Map(tasks.map((t) => [t.id, t]));
  const businessDays = workspace.businessDays || [1, 2, 3, 4, 5];
  const holidays = workspace.holidays || [];

  const es = new Map();
  const ef = new Map();

  for (const id of order) {
    const t = taskMap.get(id);
    const dur = Math.max(1, Math.trunc(Number(t.durationBusinessDays || 1)));
    const deps = Array.isArray(t.dependsOn) ? t.dependsOn : [];
    let start = 0;
    for (const dep of deps) {
      const depFinish = ef.get(dep) || 0;
      const lag = Math.max(0, Math.trunc(Number(t.lagBusinessDays || 0)));
      start = Math.max(start, depFinish + lag);
    }
    if (deps.length === 0 && typeof t.offsetBusinessDays === 'number' && t.offsetBusinessDays > 0) {
      start = Math.max(start, Math.trunc(t.offsetBusinessDays) - dur);
      if (start < 0) start = 0;
    }
    es.set(id, start);
    ef.set(id, start + dur);
  }

  let projectDuration = 0;
  for (const val of ef.values()) {
    if (val > projectDuration) projectDuration = val;
  }

  const ls = new Map();
  const lf = new Map();
  for (let i = order.length - 1; i >= 0; i -= 1) {
    const id = order[i];
    const t = taskMap.get(id);
    const dur = Math.max(1, Math.trunc(Number(t.durationBusinessDays || 1)));
    const children = dependents.get(id) || [];
    let finish = projectDuration;
    if (children.length > 0) {
      finish = Infinity;
      for (const childId of children) {
        const child = taskMap.get(childId);
        const lag = Math.max(0, Math.trunc(Number(child.lagBusinessDays || 0)));
        finish = Math.min(finish, (ls.get(childId) || 0) - lag);
      }
    }
    lf.set(id, finish);
    ls.set(id, finish - dur);
  }

  const nodes = {};
  const criticalTaskIds = [];
  let maxDueDate = plan.kickoffDate;

  for (const id of order) {
    const t = taskMap.get(id);
    const slack = (ls.get(id) || 0) - (es.get(id) || 0);
    const isCritical = slack === 0;
    if (isCritical) criticalTaskIds.push(id);
    if (t.dueDate && t.dueDate > maxDueDate) {
      maxDueDate = t.dueDate;
    }
    nodes[id] = {
      earliestStart: es.get(id),
      earliestFinish: ef.get(id),
      latestStart: ls.get(id),
      latestFinish: lf.get(id),
      slackBusinessDays: slack,
      isCritical
    };
  }

  const cpmProjectedDate = addBusinessDays(plan.kickoffDate, projectDuration, businessDays, holidays);
  const projectedGoLiveDate = maxDueDate > cpmProjectedDate ? maxDueDate : cpmProjectedDate;
  const slipDays = plan.targetGoLiveDate
    ? Math.max(0, businessDaysBetween(plan.targetGoLiveDate, projectedGoLiveDate, businessDays, holidays))
    : 0;

  return {
    totalDurationDays: projectDuration,
    criticalTaskIds,
    projectedGoLiveDate,
    slipDays,
    nodes
  };
}

function cascadeDueDates(plan, anchorTaskId, newDueDate, options = {}) {
  const workspace = options.workspace || {};
  const businessDays = workspace.businessDays || [1, 2, 3, 4, 5];
  const holidays = workspace.holidays || [];
  const mode = options.cascadeMode === 'shift_all' ? 'shift_all' : 'push_only';

  const tasks = Array.isArray(plan.tasks) ? plan.tasks : [];
  const { order, dependents } = validateTaskDag(tasks, 'id');
  const taskMap = new Map(tasks.map((t) => [t.id, t]));
  const anchor = taskMap.get(anchorTaskId);
  if (!anchor) {
    throw Object.assign(new Error(`Task '${anchorTaskId}' not found`), {
      statusCode: 404,
      code: 'TASK_NOT_FOUND'
    });
  }

  const normalizedNewDue = normalizeToBusinessDay(newDueDate, businessDays, holidays, 1);
  const oldAnchorDue = anchor.dueDate || plan.kickoffDate;
  const deltaBusinessDays = businessDaysBetween(oldAnchorDue, normalizedNewDue, businessDays, holidays);

  anchor.dueDate = normalizedNewDue;
  const changes = [
    {
      taskId: anchor.id,
      title: anchor.title,
      previousDueDate: oldAnchorDue,
      newDueDate: normalizedNewDue,
      deltaBusinessDays,
      reason: 'anchor'
    }
  ];

  // BFS to identify reachable downstream tasks from anchor
  const reachable = new Set();
  const queue = [...(dependents.get(anchorTaskId) || [])];
  while (queue.length > 0) {
    const cur = queue.shift();
    if (reachable.has(cur)) continue;
    reachable.add(cur);
    for (const nxt of dependents.get(cur) || []) {
      queue.push(nxt);
    }
  }

  for (const id of order) {
    if (!reachable.has(id)) continue;
    const task = taskMap.get(id);
    if (task.status === 'completed' || task.status === 'skipped') continue;

    const prevDue = task.dueDate || plan.kickoffDate;
    const dur = Math.max(1, Math.trunc(Number(task.durationBusinessDays || 1)));
    const lag = Math.max(0, Math.trunc(Number(task.lagBusinessDays || 0)));

    let requiredDue = null;
    for (const depId of task.dependsOn || []) {
      const dep = taskMap.get(depId);
      if (!dep || !dep.dueDate) continue;
      const candidate = addBusinessDays(dep.dueDate, lag + dur, businessDays, holidays);
      if (!requiredDue || candidate > requiredDue) {
        requiredDue = candidate;
      }
    }

    let nextDue = prevDue;
    if (mode === 'shift_all' && deltaBusinessDays !== 0) {
      const shifted = addBusinessDays(prevDue, deltaBusinessDays, businessDays, holidays);
      nextDue = requiredDue && requiredDue > shifted ? requiredDue : shifted;
    } else if (requiredDue && requiredDue > prevDue) {
      nextDue = requiredDue;
    }

    if (nextDue !== prevDue) {
      task.dueDate = nextDue;
      changes.push({
        taskId: task.id,
        title: task.title,
        previousDueDate: prevDue,
        newDueDate: nextDue,
        deltaBusinessDays: businessDaysBetween(prevDue, nextDue, businessDays, holidays),
        reason: 'cascaded_dependency'
      });
    }
  }

  // Update milestone target dates based on their member tasks
  if (Array.isArray(plan.milestones)) {
    for (const ms of plan.milestones) {
      const msTasks = tasks.filter((t) => t.milestoneId === ms.id);
      if (msTasks.length === 0) continue;
      const maxTaskDue = msTasks.reduce((max, t) => (t.dueDate && t.dueDate > max ? t.dueDate : max), ms.targetDate || plan.kickoffDate);
      if (mode === 'shift_all') {
        ms.targetDate = msTasks.reduce((max, t) => (t.dueDate && t.dueDate > max ? t.dueDate : max), plan.kickoffDate);
      } else if (maxTaskDue > (ms.targetDate || '')) {
        ms.targetDate = maxTaskDue;
      }
    }
  }

  const cpm = computeCriticalPath(plan, workspace);
  plan.projectedGoLiveDate = cpm.projectedGoLiveDate;
  plan.slipDays = cpm.slipDays;

  return {
    anchorTaskId,
    mode,
    deltaBusinessDays,
    changedCount: changes.length,
    changes,
    projectedGoLiveDate: cpm.projectedGoLiveDate,
    slipDays: cpm.slipDays,
    criticalTaskIds: cpm.criticalTaskIds
  };
}

module.exports = {
  parseIsoDate,
  formatIsoDate,
  isBusinessDay,
  normalizeToBusinessDay,
  addBusinessDays,
  businessDaysBetween,
  calendarDaysBetween,
  validateTaskDag,
  computeCriticalPath,
  cascadeDueDates
};
