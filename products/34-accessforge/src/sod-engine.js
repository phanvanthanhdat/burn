'use strict';

const CRITICALITY_WEIGHT = {
  tier1_critical: 35,
  tier2_important: 20,
  tier3_standard: 10
};

const PRIVILEGE_WEIGHT = {
  super_admin: 40,
  admin: 32,
  deploy_prod: 30,
  billing_approve: 28,
  write: 16,
  read: 5
};

const PRIVILEGED_LEVELS = new Set(['super_admin', 'admin', 'deploy_prod', 'billing_approve']);

function daysBetween(olderIso, nowMs) {
  if (!olderIso) return null;
  const parsed = Date.parse(olderIso);
  if (Number.isNaN(parsed)) return null;
  return Math.max(0, Math.floor((nowMs - parsed) / 86400000));
}

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function findIdentity(state, identityIdOrEmail) {
  const target = String(identityIdOrEmail || '').trim();
  const targetEmail = normalizeEmail(target);
  return (state.identities || []).find(
    (u) => u.id === target || normalizeEmail(u.email) === targetEmail
  ) || null;
}

function findApplication(state, appIdOrKey) {
  const target = String(appIdOrKey || '').trim().toLowerCase();
  return (state.applications || []).find(
    (a) => a.id.toLowerCase() === target || String(a.slug || '').toLowerCase() === target || a.name.toLowerCase() === target
  ) || null;
}

function isIdentityOrphaned(identity) {
  if (!identity) return true;
  return identity.status === 'terminated' || identity.status === 'contractor_expired' || identity.status === 'departed';
}

function scoreEntitlement(entitlement, state, nowIso = null) {
  const nowMs = nowIso ? Date.parse(nowIso) : Date.now();
  const dormantThresholdDays = Number(state.workspace?.dormantDaysThreshold) || 60;
  const standingAgeThresholdDays = Number(state.workspace?.standingAdminMaxDays) || 90;

  const identity = findIdentity(state, entitlement.identityId || entitlement.userEmail);
  const app = findApplication(state, entitlement.appId);

  const criticality = app ? app.criticality : 'tier3_standard';
  const privLevel = entitlement.privilegeLevel || 'read';
  const orphaned = isIdentityOrphaned(identity);
  const daysSinceUse = daysBetween(entitlement.lastUsedAt, nowMs);
  const standingAgeDays = daysBetween(entitlement.grantedAt, nowMs);
  const dormant = daysSinceUse !== null && daysSinceUse >= dormantThresholdDays;
  const isPrivileged = PRIVILEGED_LEVELS.has(privLevel);
  const staleStandingAdmin = isPrivileged && !entitlement.isJit && standingAgeDays !== null && standingAgeDays >= standingAgeThresholdDays;
  const mfaGap = entitlement.mfaEnabled === false && (isPrivileged || criticality === 'tier1_critical');

  let score = (CRITICALITY_WEIGHT[criticality] || 10) + (PRIVILEGE_WEIGHT[privLevel] || 8);
  const flags = [];

  if (orphaned) {
    score += 45;
    flags.push(identity ? `ORPHANED_${String(identity.status || 'TERMINATED').toUpperCase()}` : 'ORPHANED_UNMATCHED_HR');
  }
  if (dormant) {
    score += 18;
    flags.push(`DORMANT_${daysSinceUse}D`);
  }
  if (staleStandingAdmin) {
    score += 15;
    flags.push(`STANDING_PRIVILEGE_${standingAgeDays}D`);
  }
  if (mfaGap) {
    score += 20;
    flags.push('MFA_MISSING');
  }
  if (entitlement.isJit) {
    score = Math.max(5, score - 15);
    flags.push('JIT_TIMEBOXED');
  }

  score = Math.min(100, Math.max(0, Math.round(score)));
  let riskTier = 'low';
  if (score >= 80 || orphaned) riskTier = 'critical';
  else if (score >= 60) riskTier = 'high';
  else if (score >= 35) riskTier = 'medium';

  return {
    score,
    riskTier,
    orphaned,
    dormant,
    isPrivileged,
    staleStandingAdmin,
    mfaGap,
    daysSinceUse,
    standingAgeDays,
    identityStatus: identity ? identity.status : 'unmatched_hr',
    appCriticality: criticality,
    flags
  };
}

function matchesCondition(entitlement, cond, state) {
  if (!cond) return false;
  if (entitlement.status && entitlement.status !== 'active') return false;
  const app = findApplication(state, entitlement.appId);
  if (cond.appId && entitlement.appId !== cond.appId && (!app || app.slug !== cond.appId)) {
    return false;
  }
  if (cond.role && String(entitlement.role || '').toLowerCase() !== String(cond.role).toLowerCase()) {
    return false;
  }
  if (cond.privilegeLevel && entitlement.privilegeLevel !== cond.privilegeLevel) {
    return false;
  }
  return true;
}

function evaluateSodForIdentity(identityId, entitlements, sodRules, state) {
  const activeEnts = (entitlements || []).filter((e) => e.identityId === identityId && e.status === 'active');
  const violations = [];

  for (const rule of (sodRules || [])) {
    if (rule.enabled === false) continue;
    const matchedA = activeEnts.filter((e) => matchesCondition(e, rule.sideA, state));
    const matchedB = activeEnts.filter((e) => matchesCondition(e, rule.sideB, state));

    if (matchedA.length > 0 && matchedB.length > 0) {
      // Ensure it is not strictly the exact same single entitlement unless rule allows same-entitlement match
      const distinctPair = matchedA.some((a) => matchedB.some((b) => a.id !== b.id));
      if (distinctPair || rule.allowSameEntitlement) {
        violations.push({
          ruleId: rule.id,
          code: rule.code,
          name: rule.name,
          severity: rule.severity || 'critical',
          enforcement: rule.enforcement || 'hard_block',
          frameworkRef: rule.frameworkRef || 'SOC2 CC6.1 / CC6.2',
          identityId,
          entitlementA: {
            id: matchedA[0].id,
            appId: matchedA[0].appId,
            role: matchedA[0].role,
            privilegeLevel: matchedA[0].privilegeLevel
          },
          entitlementB: {
            id: matchedB[0].id,
            appId: matchedB[0].appId,
            role: matchedB[0].role,
            privilegeLevel: matchedB[0].privilegeLevel
          },
          rationale: rule.rationale || ''
        });
      }
    }
  }
  return violations;
}

function scanAllSodViolations(state) {
  const identityIds = new Set();
  for (const ent of (state.entitlements || [])) {
    if (ent.status === 'active' && ent.identityId) {
      identityIds.add(ent.identityId);
    }
  }
  const all = [];
  for (const id of identityIds) {
    const user = findIdentity(state, id);
    const vList = evaluateSodForIdentity(id, state.entitlements, state.sodRules, state);
    for (const v of vList) {
      all.push({
        ...v,
        userName: user ? user.name : 'Unknown Identity',
        userEmail: user ? user.email : id,
        department: user ? user.department : 'Unknown'
      });
    }
  }
  return all;
}

function checkSodForCandidateGrant(state, identityId, candidateAppId, candidateRole, candidatePrivilegeLevel) {
  const syntheticEnt = {
    id: '__candidate_jit__',
    identityId,
    appId: candidateAppId,
    role: candidateRole,
    privilegeLevel: candidatePrivilegeLevel || 'admin',
    status: 'active',
    isJit: true
  };
  const combined = [...(state.entitlements || []), syntheticEnt];
  const violations = evaluateSodForIdentity(identityId, combined, state.sodRules, state);
  const candidateViolations = violations.filter(
    (v) => v.entitlementA.id === '__candidate_jit__' || v.entitlementB.id === '__candidate_jit__'
  );
  const hardBlocks = candidateViolations.filter((v) => v.enforcement === 'hard_block');
  return {
    hasConflicts: candidateViolations.length > 0,
    blocked: hardBlocks.length > 0,
    hardBlocks,
    violations: candidateViolations
  };
}

function detectOrphansAndDormant(state, nowIso = null) {
  const orphaned = [];
  const dormant = [];
  const mfaGaps = [];
  const standingAdmins = [];

  for (const ent of (state.entitlements || [])) {
    if (ent.status !== 'active') continue;
    const analysis = scoreEntitlement(ent, state, nowIso);
    const identity = findIdentity(state, ent.identityId);
    const app = findApplication(state, ent.appId);
    const enriched = {
      ...ent,
      userName: identity ? identity.name : ent.userEmail || 'Unknown',
      userEmail: identity ? identity.email : ent.userEmail || '',
      appName: app ? app.name : ent.appId,
      analysis
    };
    if (analysis.orphaned) orphaned.push(enriched);
    if (analysis.dormant) dormant.push(enriched);
    if (analysis.mfaGap) mfaGaps.push(enriched);
    if (analysis.staleStandingAdmin) standingAdmins.push(enriched);
  }
  return { orphaned, dormant, mfaGaps, standingAdmins };
}

module.exports = {
  CRITICALITY_WEIGHT,
  PRIVILEGE_WEIGHT,
  PRIVILEGED_LEVELS,
  findIdentity,
  findApplication,
  isIdentityOrphaned,
  scoreEntitlement,
  evaluateSodForIdentity,
  scanAllSodViolations,
  checkSodForCandidateGrant,
  detectOrphansAndDormant
};
