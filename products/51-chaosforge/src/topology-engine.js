'use strict';

const {
  randomId,
  normalizeSlug,
  isValidSlug,
  parseIsoTimestampMs,
} = require('./security');

const VALID_TIERS = new Set(['tier-0', 'tier-1', 'tier-2']);
const VALID_SERVICE_ENVS = new Set(['production', 'staging']);
const VALID_FREEZE_ENVS = new Set(['production', 'staging', 'all']);

function makeError(status, code, message, extra = {}) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  err.error = message;
  Object.assign(err, extra);
  return err;
}

function actorEmail(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return String(actor.email || actor.name || actor.id || 'system');
}

function registerService(store, input = {}, actor = 'system') {
  const name = String(input.name || '').trim();
  if (!name) {
    throw makeError(400, 'INVALID_SERVICE_NAME', 'Service name is required');
  }

  const slug = normalizeSlug(input.slug || name);
  if (!isValidSlug(slug)) {
    throw makeError(400, 'INVALID_SERVICE_SLUG', `Invalid service slug: "${slug}"`);
  }

  if (store.state.services.some((s) => s.slug === slug)) {
    throw makeError(409, 'SERVICE_EXISTS', `Service with slug "${slug}" already exists`);
  }

  const tier = String(input.tier || 'tier-1').toLowerCase();
  if (!VALID_TIERS.has(tier)) {
    throw makeError(400, 'INVALID_SERVICE_TIER', `Tier must be tier-0, tier-1, or tier-2`);
  }

  const environment = String(input.environment || 'production').toLowerCase();
  if (!VALID_SERVICE_ENVS.has(environment)) {
    throw makeError(
      400,
      'INVALID_ENVIRONMENT',
      `Environment must be production or staging`
    );
  }

  const dependsOn = Array.isArray(input.dependsOn)
    ? Array.from(new Set(input.dependsOn.map(normalizeSlug).filter((d) => isValidSlug(d) && d !== slug)))
    : [];

  const criticalCustomersCount = Math.max(
    0,
    Math.floor(Number(input.criticalCustomersCount ?? 0) || 0)
  );
  const rtoTargetMinutes = Math.max(1, Math.floor(Number(input.rtoTargetMinutes ?? 15) || 15));
  const rpoTargetMinutes = Math.max(0, Math.floor(Number(input.rpoTargetMinutes ?? 5) || 0));

  const creator = actorEmail(actor);
  const service = {
    id: randomId('svc', 8),
    name,
    slug,
    tier,
    environment,
    ownerTeam: String(input.ownerTeam || 'Core Platform SRE').trim(),
    ownerEmail: String(input.ownerEmail || creator).trim(),
    dependsOn,
    criticalCustomersCount,
    rtoTargetMinutes,
    rpoTargetMinutes,
    description: String(input.description || '').trim(),
    lastVerifiedGameDayAt: null,
    lastGameDayId: null,
    lastGameDayCertId: null,
    createdBy: creator,
    createdAt: new Date().toISOString(),
  };

  store.state.services.push(service);
  store.appendAudit('SERVICE_REGISTERED', creator, {
    serviceId: service.id,
    slug: service.slug,
    tier: service.tier,
    environment: service.environment,
    dependsOn: service.dependsOn,
  });
  store.save();

  return service;
}

function listServices(store, filters = {}) {
  let result = [...store.state.services];
  if (filters.tier) {
    result = result.filter((s) => s.tier === String(filters.tier).toLowerCase());
  }
  if (filters.environment) {
    result = result.filter((s) => s.environment === String(filters.environment).toLowerCase());
  }
  if (filters.ownerTeam) {
    const q = String(filters.ownerTeam).toLowerCase();
    result = result.filter((s) => s.ownerTeam.toLowerCase().includes(q));
  }
  if (filters.search) {
    const q = String(filters.search).toLowerCase();
    result = result.filter(
      (s) => s.name.toLowerCase().includes(q) || s.slug.toLowerCase().includes(q)
    );
  }
  return result;
}

function computeBlastRadius(store, targetServiceSlug, injectedPct = 100) {
  const normalizedTarget = normalizeSlug(targetServiceSlug);
  const target = store.state.services.find((s) => s.slug === normalizedTarget);
  if (!target) {
    throw makeError(404, 'SERVICE_NOT_FOUND', `Service "${targetServiceSlug}" not found`);
  }

  // Build reverse dependency adjacency map: if service B dependsOn A, faulting A impacts B
  const reverseAdj = new Map();
  const serviceBySlug = new Map();
  for (const svc of store.state.services) {
    serviceBySlug.set(svc.slug, svc);
    if (!reverseAdj.has(svc.slug)) {
      reverseAdj.set(svc.slug, []);
    }
  }
  for (const svc of store.state.services) {
    for (const dep of svc.dependsOn || []) {
      if (!reverseAdj.has(dep)) {
        reverseAdj.set(dep, []);
      }
      reverseAdj.get(dep).push(svc.slug);
    }
  }

  // Cycle-safe BFS starting from targetServiceSlug
  const visited = new Set([target.slug]);
  const queue = [{ slug: target.slug, depth: 0 }];
  const directlyImpacted = [];
  const transitivelyImpacted = [];

  while (queue.length > 0) {
    const current = queue.shift();
    const dependents = reverseAdj.get(current.slug) || [];
    for (const depSlug of dependents) {
      if (!visited.has(depSlug)) {
        visited.add(depSlug);
        if (current.depth === 0) {
          directlyImpacted.push(depSlug);
        } else {
          transitivelyImpacted.push(depSlug);
        }
        queue.push({ slug: depSlug, depth: current.depth + 1 });
      }
    }
  }

  const impactedSlugs = Array.from(visited);
  const totalServicesCount = store.state.services.length;
  const clampedInjectedPct = Math.min(100, Math.max(1, Number(injectedPct) || 100));
  const effectiveBlastRadiusPct = Math.min(
    100,
    Math.round(
      (impactedSlugs.length / Math.max(1, totalServicesCount)) * 100 * (clampedInjectedPct / 100)
    )
  );

  let tier0ImpactedCount = 0;
  for (const slug of impactedSlugs) {
    const svc = serviceBySlug.get(slug);
    if (svc && svc.tier === 'tier-0') {
      tier0ImpactedCount += 1;
    }
  }

  const workspace = store.state.workspace;
  let riskLevel = 'LOW';
  if (
    target.environment === 'production' &&
    (tier0ImpactedCount >= 2 || effectiveBlastRadiusPct >= 50)
  ) {
    riskLevel = 'CRITICAL';
  } else if (
    target.environment === 'production' &&
    (tier0ImpactedCount >= 1 || effectiveBlastRadiusPct > workspace.maxUnwaivedBlastRadiusPct)
  ) {
    riskLevel = 'HIGH';
  } else if (effectiveBlastRadiusPct >= 15) {
    riskLevel = 'MEDIUM';
  }

  return {
    targetServiceSlug: target.slug,
    targetTier: target.tier,
    targetEnvironment: target.environment,
    injectedPct: clampedInjectedPct,
    directlyImpacted,
    transitivelyImpacted,
    impactedSlugs,
    totalServicesCount,
    tier0ImpactedCount,
    effectiveBlastRadiusPct,
    riskLevel,
    cycleSafeVisited: impactedSlugs.length,
  };
}

function createFreezeWindow(store, input = {}, actor = 'system') {
  const name = String(input.name || '').trim();
  if (!name) {
    throw makeError(400, 'INVALID_FREEZE_WINDOW', 'Freeze window name is required');
  }

  const environment = String(input.environment || 'production').toLowerCase();
  if (!VALID_FREEZE_ENVS.has(environment)) {
    throw makeError(
      400,
      'INVALID_FREEZE_ENVIRONMENT',
      'Freeze window environment must be production, staging, or all'
    );
  }

  const startMs = parseIsoTimestampMs(input.startsAt);
  const endMs = parseIsoTimestampMs(input.endsAt);
  if (startMs === null || endMs === null || startMs >= endMs) {
    throw makeError(
      400,
      'INVALID_FREEZE_WINDOW',
      'startsAt and endsAt must be valid ISO timestamps with startsAt < endsAt'
    );
  }

  const creator = actorEmail(actor);
  const freezeWindow = {
    id: randomId('frz', 8),
    name,
    environment,
    startsAt: new Date(startMs).toISOString(),
    endsAt: new Date(endMs).toISOString(),
    reason: String(input.reason || 'Scheduled operational change freeze').trim(),
    active: input.active !== false,
    createdBy: creator,
    createdAt: new Date().toISOString(),
  };

  store.state.freezeWindows.push(freezeWindow);
  store.appendAudit('FREEZE_WINDOW_CREATED', creator, {
    freezeWindowId: freezeWindow.id,
    name: freezeWindow.name,
    environment: freezeWindow.environment,
    startsAt: freezeWindow.startsAt,
    endsAt: freezeWindow.endsAt,
  });
  store.save();

  return freezeWindow;
}

function checkActiveFreezeWindow(store, environment, atMs = Date.now()) {
  const targetEnv = String(environment || 'production').toLowerCase();
  const checkMs = Number(atMs) || Date.now();

  for (const w of store.state.freezeWindows) {
    if (!w || w.active === false) {
      continue;
    }
    if (w.environment !== 'all' && w.environment !== targetEnv) {
      continue;
    }
    const startMs = parseIsoTimestampMs(w.startsAt);
    const endMs = parseIsoTimestampMs(w.endsAt);
    if (startMs !== null && endMs !== null && checkMs >= startMs && checkMs <= endMs) {
      return w;
    }
  }
  return null;
}

module.exports = {
  registerService,
  listServices,
  computeBlastRadius,
  createFreezeWindow,
  checkActiveFreezeWindow,
};
