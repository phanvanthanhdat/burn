'use strict';

const { evaluateCertPolicy } = require('./x509-engine');

const TIER_WEIGHT = {
  TIER_0_CRITICAL: 3,
  TIER_1_HIGH: 2,
  TIER_2_STANDARD: 1
};

const EXPIRY_URGENCY_MULTIPLIER = {
  EXPIRED: 1.5,
  CRITICAL_7D: 1.35,
  URGENT_14D: 1.15,
  WARNING_30D: 0.9,
  UPCOMING_60D: 0.65,
  HEALTHY: 0.3
};

function computeBlastRadius(state, certId) {
  const cert = (state.certificates || []).find((c) => c.id === certId);
  if (!cert) return null;

  const services = state.services || [];
  const serviceMap = new Map(services.map((s) => [s.id, s]));

  // Direct services bound to this certificate
  const directIds = new Set(cert.serviceIds || []);
  for (const svc of services) {
    if (Array.isArray(svc.certificateIds) && svc.certificateIds.includes(certId)) {
      directIds.add(svc.id);
    }
  }

  // Build reverse dependency map: upstream -> downstream consumers that depend on upstream
  const dependentsMap = new Map();
  for (const svc of services) {
    for (const depId of (svc.dependsOnServiceIds || [])) {
      if (!dependentsMap.has(depId)) dependentsMap.set(depId, []);
      dependentsMap.get(depId).push(svc.id);
    }
  }

  // BFS transitive propagation (cycle-safe)
  const visited = new Set();
  const queue = [];
  const directServices = [];
  const transitiveServices = [];

  for (const id of directIds) {
    if (serviceMap.has(id) && !visited.has(id)) {
      visited.add(id);
      const svc = serviceMap.get(id);
      directServices.push(svc);
      queue.push({ id, depth: 0 });
    }
  }

  let maxDepth = 0;
  while (queue.length > 0) {
    const current = queue.shift();
    const downstreamIds = dependentsMap.get(current.id) || [];
    for (const downId of downstreamIds) {
      if (!visited.has(downId) && serviceMap.has(downId)) {
        visited.add(downId);
        const downSvc = serviceMap.get(downId);
        const nextDepth = current.depth + 1;
        maxDepth = Math.max(maxDepth, nextDepth);
        transitiveServices.push({ ...downSvc, hopDistance: nextDepth });
        queue.push({ id: downId, depth: nextDepth });
      }
    }
  }

  const allAffected = [...directServices, ...transitiveServices];
  let totalHourlyImpactUsd = 0;
  let affectedCustomers = 0;
  let maxTier = 'TIER_2_STANDARD';
  let maxTierWeight = 0;
  let singlePointOfFailure = false;

  for (const svc of allAffected) {
    totalHourlyImpactUsd += Number(svc.hourlyImpactUsd) || 0;
    affectedCustomers += Number(svc.activeCustomers) || 0;
    const w = TIER_WEIGHT[svc.tier] || 1;
    if (w > maxTierWeight) {
      maxTierWeight = w;
      maxTier = svc.tier || 'TIER_2_STANDARD';
    }
    if (svc.tier === 'TIER_0_CRITICAL' && !svc.hasFallbackCert) {
      singlePointOfFailure = true;
    }
  }

  // Deterministic 0-100 blast radius score
  const tierScore = maxTierWeight === 3 ? 40 : (maxTierWeight === 2 ? 25 : (allAffected.length > 0 ? 12 : 0));
  const spreadScore = Math.min(25, allAffected.length * 6);
  const dollarScore = Math.min(25, Math.round((totalHourlyImpactUsd / 20000) * 25));
  const spofBonus = singlePointOfFailure ? 10 : 0;
  const blastRadiusScore = Math.min(100, tierScore + spreadScore + dollarScore + spofBonus);

  let impactLevel = 'LOW';
  if (blastRadiusScore >= 75) impactLevel = 'CATASTROPHIC';
  else if (blastRadiusScore >= 50) impactLevel = 'HIGH';
  else if (blastRadiusScore >= 25) impactLevel = 'MEDIUM';

  return {
    certId: cert.id,
    commonName: cert.commonName,
    category: cert.category,
    directCount: directServices.length,
    transitiveCount: transitiveServices.length,
    totalAffectedServices: allAffected.length,
    maxPropagationDepth: maxDepth,
    maxTier: allAffected.length > 0 ? maxTier : 'UNBOUND',
    totalHourlyImpactUsd,
    affectedCustomers,
    singlePointOfFailure,
    blastRadiusScore,
    impactLevel,
    directServices: directServices.map((s) => ({
      id: s.id,
      name: s.name,
      tier: s.tier,
      ownerTeam: s.ownerTeam,
      hourlyImpactUsd: s.hourlyImpactUsd
    })),
    transitiveServices: transitiveServices.map((s) => ({
      id: s.id,
      name: s.name,
      tier: s.tier,
      ownerTeam: s.ownerTeam,
      hopDistance: s.hopDistance,
      hourlyImpactUsd: s.hourlyImpactUsd
    }))
  };
}

function computePriorityQueue(state, nowMs = Date.now()) {
  const rows = [];
  for (const cert of (state.certificates || [])) {
    if (cert.status === 'RETIRED') continue;
    const evaluation = evaluateCertPolicy(cert, cert, state.policy || {}, nowMs);
    const blast = computeBlastRadius(state, cert.id);
    const mult = EXPIRY_URGENCY_MULTIPLIER[evaluation.expiryTier] || 0.3;
    const baseUrgency = Math.max(evaluation.riskScore, blast.blastRadiusScore * 0.65);
    const priorityScore = Math.min(100, Math.round(baseUrgency * mult + (blast.singlePointOfFailure && evaluation.daysRemaining <= 14 ? 15 : 0)));

    rows.push({
      certId: cert.id,
      commonName: cert.commonName,
      category: cert.category,
      environment: cert.environment,
      ownerEmail: cert.ownerEmail,
      daysRemaining: evaluation.daysRemaining,
      expiryTier: evaluation.expiryTier,
      riskScore: evaluation.riskScore,
      grade: evaluation.grade,
      hasCriticalCrypto: evaluation.hasCriticalCrypto,
      findingsCount: evaluation.findings.length,
      blastRadiusScore: blast.blastRadiusScore,
      impactLevel: blast.impactLevel,
      totalHourlyImpactUsd: blast.totalHourlyImpactUsd,
      totalAffectedServices: blast.totalAffectedServices,
      singlePointOfFailure: blast.singlePointOfFailure,
      priorityScore
    });
  }

  rows.sort((a, b) => {
    if (b.priorityScore !== a.priorityScore) return b.priorityScore - a.priorityScore;
    return a.daysRemaining - b.daysRemaining;
  });

  return rows;
}

module.exports = {
  computeBlastRadius,
  computePriorityQueue
};
