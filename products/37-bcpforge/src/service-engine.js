'use strict';

const { randomId } = require('./security');

const TIER_DEFAULTS = {
  TIER_0_MISSION_CRITICAL: {
    label: 'Tier 0 — Mission Critical',
    targetRtoMinutes: 15,
    targetRpoMinutes: 5,
    drillCadenceDays: 90,
    restoreCadenceDays: 30,
    weight: 4
  },
  TIER_1_BUSINESS_CRITICAL: {
    label: 'Tier 1 — Business Critical',
    targetRtoMinutes: 60,
    targetRpoMinutes: 15,
    drillCadenceDays: 180,
    restoreCadenceDays: 30,
    weight: 3
  },
  TIER_2_OPERATIONAL: {
    label: 'Tier 2 — Operational',
    targetRtoMinutes: 240,
    targetRpoMinutes: 60,
    drillCadenceDays: 365,
    restoreCadenceDays: 90,
    weight: 2
  },
  TIER_3_NON_CRITICAL: {
    label: 'Tier 3 — Non-Critical',
    targetRtoMinutes: 1440,
    targetRpoMinutes: 1440,
    drillCadenceDays: 365,
    restoreCadenceDays: 180,
    weight: 1
  }
};

const VALID_TIERS = new Set(Object.keys(TIER_DEFAULTS));

const VALID_SCENARIOS = new Set([
  'SCENARIO_REGION_OUTAGE',
  'SCENARIO_RANSOMWARE',
  'SCENARIO_DB_CORRUPTION',
  'SCENARIO_CLOUD_IAM_LOCKOUT',
  'SCENARIO_THIRD_PARTY_OUTAGE',
  'SCENARIO_KEY_PERSON_LOSS'
]);

function normalizePositiveInt(value, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return fallback;
  return Math.round(n);
}

function detectDependencyCycle(services, candidateId, upstreamIds) {
  const graph = new Map();
  for (const svc of services) {
    graph.set(svc.id, Array.isArray(svc.upstreamDependencies) ? [...svc.upstreamDependencies] : []);
  }
  graph.set(candidateId, [...upstreamIds]);

  const visiting = new Set();
  const visited = new Set();

  function dfs(node) {
    if (visiting.has(node)) return true;
    if (visited.has(node)) return false;
    visiting.add(node);
    const deps = graph.get(node) || [];
    for (const dep of deps) {
      if (dfs(dep)) return true;
    }
    visiting.delete(node);
    visited.add(node);
    return false;
  }

  return dfs(candidateId);
}

function evaluateServiceDependencies(service, allServices) {
  const byId = new Map((allServices || []).map((s) => [s.id, s]));
  const warnings = [];
  const upstreamIds = Array.isArray(service.upstreamDependencies) ? service.upstreamDependencies : [];
  let maxUpstreamRto = service.targetRtoMinutes;
  let maxUpstreamRpo = service.targetRpoMinutes;

  for (const depId of upstreamIds) {
    const dep = byId.get(depId);
    if (!dep) continue;
    if (dep.targetRtoMinutes > service.targetRtoMinutes) {
      maxUpstreamRto = Math.max(maxUpstreamRto, dep.targetRtoMinutes);
      warnings.push({
        code: 'DEPENDENCY_RTO_MISMATCH',
        dependencyId: dep.id,
        dependencyName: dep.name,
        serviceTargetRtoMinutes: service.targetRtoMinutes,
        dependencyTargetRtoMinutes: dep.targetRtoMinutes,
        message: `${service.name} requires RTO <= ${service.targetRtoMinutes}m but depends on ${dep.name} (RTO ${dep.targetRtoMinutes}m)`
      });
    }
    if (dep.targetRpoMinutes > service.targetRpoMinutes) {
      maxUpstreamRpo = Math.max(maxUpstreamRpo, dep.targetRpoMinutes);
      warnings.push({
        code: 'DEPENDENCY_RPO_MISMATCH',
        dependencyId: dep.id,
        dependencyName: dep.name,
        serviceTargetRpoMinutes: service.targetRpoMinutes,
        dependencyTargetRpoMinutes: dep.targetRpoMinutes,
        message: `${service.name} requires RPO <= ${service.targetRpoMinutes}m but depends on ${dep.name} (RPO ${dep.targetRpoMinutes}m)`
      });
    }
  }

  return {
    effectiveRtoMinutes: maxUpstreamRto,
    effectiveRpoMinutes: maxUpstreamRpo,
    hasMismatch: warnings.length > 0,
    warnings
  };
}

function computeDowntimeImpactCents(downtimeCostPerHourCents, durationSeconds) {
  const hourly = Math.max(0, Math.round(Number(downtimeCostPerHourCents) || 0));
  const secs = Math.max(0, Number(durationSeconds) || 0);
  if (hourly === 0 || secs === 0) return 0;
  return Math.round((hourly * secs) / 3600);
}

function createService(state, input) {
  const name = String(input.name || '').trim();
  if (!name) {
    const err = new Error('Service name is required');
    err.statusCode = 400;
    err.code = 'INVALID_SERVICE_NAME';
    throw err;
  }
  const tier = VALID_TIERS.has(input.tier) ? input.tier : 'TIER_1_BUSINESS_CRITICAL';
  const defaults = TIER_DEFAULTS[tier];

  const id = input.id ? String(input.id).trim() : randomId('svc');
  if ((state.services || []).some((s) => s.id === id)) {
    const err = new Error(`Service ID already exists: ${id}`);
    err.statusCode = 409;
    err.code = 'SERVICE_EXISTS';
    throw err;
  }

  const upstreamDependencies = Array.isArray(input.upstreamDependencies)
    ? [...new Set(input.upstreamDependencies.map((d) => String(d).trim()).filter(Boolean))]
    : [];

  for (const depId of upstreamDependencies) {
    if (depId === id) {
      const err = new Error('A service cannot depend on itself');
      err.statusCode = 400;
      err.code = 'DEPENDENCY_CYCLE_DETECTED';
      throw err;
    }
    if (!(state.services || []).some((s) => s.id === depId)) {
      const err = new Error(`Unknown upstream dependency service: ${depId}`);
      err.statusCode = 400;
      err.code = 'UNKNOWN_DEPENDENCY';
      throw err;
    }
  }

  if (detectDependencyCycle(state.services || [], id, upstreamDependencies)) {
    const err = new Error('Circular dependency detected in service graph');
    err.statusCode = 400;
    err.code = 'DEPENDENCY_CYCLE_DETECTED';
    throw err;
  }

  const now = new Date().toISOString();
  const service = {
    id,
    name,
    code: String(input.code || name.toUpperCase().replace(/[^A-Z0-9]+/g, '-').slice(0, 18)).trim(),
    description: String(input.description || '').trim(),
    tier,
    ownerName: String(input.ownerName || 'SRE Lead').trim(),
    ownerEmail: String(input.ownerEmail || 'sre@company.io').trim().toLowerCase(),
    backupOwnerEmail: String(input.backupOwnerEmail || 'oncall@company.io').trim().toLowerCase(),
    primaryRegion: String(input.primaryRegion || 'us-east-1').trim(),
    failoverRegion: String(input.failoverRegion || 'us-west-2').trim(),
    targetRtoMinutes: normalizePositiveInt(input.targetRtoMinutes, defaults.targetRtoMinutes),
    targetRpoMinutes: normalizePositiveInt(input.targetRpoMinutes, defaults.targetRpoMinutes),
    drillCadenceDays: Math.max(1, normalizePositiveInt(input.drillCadenceDays, defaults.drillCadenceDays)),
    restoreCadenceDays: Math.max(1, normalizePositiveInt(input.restoreCadenceDays, defaults.restoreCadenceDays)),
    downtimeCostPerHourCents: normalizePositiveInt(input.downtimeCostPerHourCents, 0),
    backupStrategy: String(input.backupStrategy || 'Continuous WAL + Daily Cross-Region Immutable Snapshot').trim(),
    upstreamDependencies,
    active: input.active !== false,
    createdAt: now,
    updatedAt: now
  };

  if (!Array.isArray(state.services)) state.services = [];
  state.services.push(service);
  return service;
}

function updateService(state, serviceId, patch) {
  const service = (state.services || []).find((s) => s.id === serviceId);
  if (!service) {
    const err = new Error(`Service not found: ${serviceId}`);
    err.statusCode = 404;
    err.code = 'SERVICE_NOT_FOUND';
    throw err;
  }

  if (patch.upstreamDependencies !== undefined) {
    const upstreamDependencies = Array.isArray(patch.upstreamDependencies)
      ? [...new Set(patch.upstreamDependencies.map((d) => String(d).trim()).filter(Boolean))]
      : [];
    for (const depId of upstreamDependencies) {
      if (depId === serviceId) {
        const err = new Error('A service cannot depend on itself');
        err.statusCode = 400;
        err.code = 'DEPENDENCY_CYCLE_DETECTED';
        throw err;
      }
      if (!(state.services || []).some((s) => s.id === depId)) {
        const err = new Error(`Unknown upstream dependency service: ${depId}`);
        err.statusCode = 400;
        err.code = 'UNKNOWN_DEPENDENCY';
        throw err;
      }
    }
    if (detectDependencyCycle(state.services, serviceId, upstreamDependencies)) {
      const err = new Error('Circular dependency detected in service graph');
      err.statusCode = 400;
      err.code = 'DEPENDENCY_CYCLE_DETECTED';
      throw err;
    }
    service.upstreamDependencies = upstreamDependencies;
  }

  if (patch.name !== undefined && String(patch.name).trim()) service.name = String(patch.name).trim();
  if (patch.description !== undefined) service.description = String(patch.description).trim();
  if (patch.tier !== undefined && VALID_TIERS.has(patch.tier)) service.tier = patch.tier;
  if (patch.ownerName !== undefined) service.ownerName = String(patch.ownerName).trim();
  if (patch.ownerEmail !== undefined) service.ownerEmail = String(patch.ownerEmail).trim().toLowerCase();
  if (patch.backupOwnerEmail !== undefined) service.backupOwnerEmail = String(patch.backupOwnerEmail).trim().toLowerCase();
  if (patch.primaryRegion !== undefined) service.primaryRegion = String(patch.primaryRegion).trim();
  if (patch.failoverRegion !== undefined) service.failoverRegion = String(patch.failoverRegion).trim();
  if (patch.targetRtoMinutes !== undefined) service.targetRtoMinutes = normalizePositiveInt(patch.targetRtoMinutes, service.targetRtoMinutes);
  if (patch.targetRpoMinutes !== undefined) service.targetRpoMinutes = normalizePositiveInt(patch.targetRpoMinutes, service.targetRpoMinutes);
  if (patch.drillCadenceDays !== undefined) service.drillCadenceDays = Math.max(1, normalizePositiveInt(patch.drillCadenceDays, service.drillCadenceDays));
  if (patch.restoreCadenceDays !== undefined) service.restoreCadenceDays = Math.max(1, normalizePositiveInt(patch.restoreCadenceDays, service.restoreCadenceDays));
  if (patch.downtimeCostPerHourCents !== undefined) service.downtimeCostPerHourCents = normalizePositiveInt(patch.downtimeCostPerHourCents, service.downtimeCostPerHourCents);
  if (patch.backupStrategy !== undefined) service.backupStrategy = String(patch.backupStrategy).trim();
  if (patch.active !== undefined) service.active = Boolean(patch.active);
  service.updatedAt = new Date().toISOString();
  return service;
}

function createRunbook(state, input) {
  const service = (state.services || []).find((s) => s.id === input.serviceId);
  if (!service) {
    const err = new Error(`Service not found: ${input.serviceId}`);
    err.statusCode = 404;
    err.code = 'SERVICE_NOT_FOUND';
    throw err;
  }
  const title = String(input.title || '').trim();
  if (!title) {
    const err = new Error('Runbook title is required');
    err.statusCode = 400;
    err.code = 'INVALID_RUNBOOK_TITLE';
    throw err;
  }
  const scenario = VALID_SCENARIOS.has(input.scenario) ? input.scenario : 'SCENARIO_REGION_OUTAGE';
  const rawSteps = Array.isArray(input.steps) ? input.steps : [];
  if (rawSteps.length === 0) {
    const err = new Error('Runbook requires at least one recovery step');
    err.statusCode = 400;
    err.code = 'EMPTY_RUNBOOK_STEPS';
    throw err;
  }

  const steps = rawSteps.map((st, idx) => ({
    stepId: st.stepId || randomId('stp'),
    order: idx + 1,
    title: String(st.title || `Step ${idx + 1}`).trim(),
    role: String(st.role || 'SRE On-Call').trim(),
    expectedMinutes: Math.max(1, normalizePositiveInt(st.expectedMinutes, 5)),
    verificationCheck: String(st.verificationCheck || 'Verify health check returns 200 OK').trim(),
    commandHint: String(st.commandHint || '').trim()
  }));

  if (!Array.isArray(state.runbooks)) state.runbooks = [];
  const existingForScenario = state.runbooks.filter(
    (rb) => rb.serviceId === service.id && rb.scenario === scenario
  );
  const nextVersion = existingForScenario.length > 0
    ? Math.max(...existingForScenario.map((rb) => Number(rb.version) || 1)) + 1
    : 1;

  const now = new Date().toISOString();
  const runbook = {
    id: input.id ? String(input.id).trim() : randomId('rbk'),
    serviceId: service.id,
    title,
    scenario,
    version: nextVersion,
    summary: String(input.summary || '').trim(),
    prerequisites: Array.isArray(input.prerequisites) ? input.prerequisites.map((p) => String(p).trim()).filter(Boolean) : [],
    steps,
    estimatedTotalMinutes: steps.reduce((sum, s) => sum + s.expectedMinutes, 0),
    authorEmail: String(input.authorEmail || service.ownerEmail).trim().toLowerCase(),
    lastReviewedAt: input.lastReviewedAt || now,
    createdAt: now,
    updatedAt: now
  };
  state.runbooks.push(runbook);
  return runbook;
}

module.exports = {
  TIER_DEFAULTS,
  VALID_TIERS,
  VALID_SCENARIOS,
  detectDependencyCycle,
  evaluateServiceDependencies,
  computeDowntimeImpactCents,
  createService,
  updateService,
  createRunbook
};
