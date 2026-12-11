'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  normalizeSlug,
  actorLabel,
} = require('./security');

const VALID_APPROVER_ROLES = new Set(['approver', 'procurement', 'cfo', 'admin']);
const UNSAFE_EXPR_RE = /(?:\b(?:eval|Function|require)\s*\(|\b(?:process\.env|child_process|globalThis)\b)/;
const REDOS_NESTED_RE = /\((?:[^()]*[+*][^()]*)\)[+*]/;

function lintDoaPolicy(rawPolicy) {
  const policy = sanitizeObject(rawPolicy || {});
  const errors = [];
  const warnings = [];

  const policyKey = normalizeSlug(policy.policyKey || policy.name || '');
  if (!policyKey) {
    errors.push({ code: 'MISSING_POLICY_KEY', message: 'policyKey is required' });
  }

  const serialized = JSON.stringify(policy);
  if (UNSAFE_EXPR_RE.test(serialized)) {
    errors.push({ code: 'UNSAFE_DYNAMIC_EXPRESSION', message: 'Dynamic code expressions (eval/Function/require/process.env) are forbidden' });
  }

  if (policy.vendorPattern) {
    const pat = String(policy.vendorPattern);
    if (REDOS_NESTED_RE.test(pat) || pat.length > 200) {
      errors.push({ code: 'UNSAFE_REDOS_REGEX', message: 'vendorPattern triggers ReDoS nested-quantifier guard' });
    } else {
      try {
        // eslint-disable-next-line no-new
        new RegExp(pat);
      } catch {
        errors.push({ code: 'INVALID_REGEX', message: 'vendorPattern is not valid regex syntax' });
      }
    }
  }

  if (!Array.isArray(policy.tiers) || policy.tiers.length === 0) {
    errors.push({ code: 'MISSING_TIERS', message: 'Policy must define at least one Delegation-of-Authority tier' });
  } else {
    let prevMin = -1;
    for (let i = 0; i < policy.tiers.length; i += 1) {
      const tier = policy.tiers[i] || {};
      const minCents = Number(tier.minAmountCents);
      if (!Number.isInteger(minCents) || minCents < 0) {
        errors.push({ code: 'INVALID_TIER_MIN', message: `Tier #${i + 1} minAmountCents must be a non-negative integer` });
      } else if (minCents < prevMin) {
        errors.push({ code: 'UNORDERED_TIERS', message: `Tier #${i + 1} minAmountCents (${minCents}) must be >= previous tier (${prevMin})` });
      } else {
        prevMin = minCents;
      }

      if (!tier.role || !VALID_APPROVER_ROLES.has(String(tier.role))) {
        errors.push({ code: 'INVALID_APPROVER_ROLE', message: `Tier #${i + 1} has unsupported approver role "${tier.role}"` });
      }

      const quorum = tier.quorum === undefined ? 1 : Number(tier.quorum);
      if (!Number.isInteger(quorum) || quorum < 1 || quorum > 5) {
        errors.push({ code: 'INVALID_QUORUM', message: `Tier #${i + 1} quorum must be integer 1..5` });
      }

      if (!tier.tierName || !String(tier.tierName).trim()) {
        warnings.push({ code: 'MISSING_TIER_NAME', message: `Tier #${i + 1} has no tierName label` });
      }
    }
  }

  const tolPct = policy.priceTolerancePct === undefined ? 2.0 : Number(policy.priceTolerancePct);
  if (!Number.isFinite(tolPct) || tolPct < 0 || tolPct > 25) {
    errors.push({ code: 'INVALID_PRICE_TOLERANCE', message: 'priceTolerancePct must be between 0 and 25' });
  }
  const tolCents = policy.amountToleranceCents === undefined ? 2500 : Number(policy.amountToleranceCents);
  if (!Number.isInteger(tolCents) || tolCents < 0) {
    errors.push({ code: 'INVALID_AMOUNT_TOLERANCE', message: 'amountToleranceCents must be a non-negative integer' });
  }

  return {
    ok: errors.length === 0,
    policyKey,
    errors,
    warnings,
  };
}

function normalizeDoaPolicyInput(rawInput) {
  const input = sanitizeObject(rawInput || {});
  const policyKey = normalizeSlug(input.policyKey || input.name || '');
  const departments = Array.isArray(input.departments) && input.departments.length > 0
    ? input.departments.map((d) => String(d).trim().toLowerCase())
    : ['*'];
  const categories = Array.isArray(input.categories) && input.categories.length > 0
    ? input.categories.map((c) => String(c).trim().toLowerCase())
    : ['*'];

  const tiers = (input.tiers || []).map((t, idx) => ({
    stepOrder: idx + 1,
    tierName: String(t.tierName || `Tier ${idx + 1}`).trim(),
    minAmountCents: Number(t.minAmountCents),
    role: String(t.role),
    quorum: t.quorum === undefined ? 1 : Number(t.quorum),
    approverEmail: t.approverEmail ? String(t.approverEmail).trim().toLowerCase() : null,
    slaHours: Number(t.slaHours) > 0 ? Number(t.slaHours) : 24,
  }));

  return {
    policyKey,
    name: String(input.name || policyKey).trim(),
    description: String(input.description || '').trim(),
    departments,
    categories,
    highRiskVendorExtraTier: input.highRiskVendorExtraTier !== false,
    requireGoodsReceipt: input.requireGoodsReceipt !== false,
    priceTolerancePct: input.priceTolerancePct === undefined ? 2.0 : Number(input.priceTolerancePct),
    amountToleranceCents: input.amountToleranceCents === undefined ? 2500 : Number(input.amountToleranceCents),
    vendorPattern: input.vendorPattern ? String(input.vendorPattern) : null,
    tiers,
  };
}

function computePolicySha(policyCore) {
  return sha256Hex(canonicalJson({
    policyKey: policyCore.policyKey,
    departments: policyCore.departments,
    categories: policyCore.categories,
    highRiskVendorExtraTier: policyCore.highRiskVendorExtraTier,
    requireGoodsReceipt: policyCore.requireGoodsReceipt,
    priceTolerancePct: policyCore.priceTolerancePct,
    amountToleranceCents: policyCore.amountToleranceCents,
    tiers: policyCore.tiers,
  }));
}

function createDoaPolicy(store, rawInput, actor = 'system') {
  const lint = lintDoaPolicy(rawInput);
  if (!lint.ok) {
    return { ok: false, status: 409, code: 'POLICY_LINT_BLOCKED', error: 'DoA policy failed static linter', lint };
  }
  const core = normalizeDoaPolicyInput(rawInput);
  if (store.state.doaPolicies.some((p) => p.policyKey === core.policyKey)) {
    return { ok: false, status: 409, code: 'POLICY_EXISTS', error: `DoA policy "${core.policyKey}" already exists` };
  }
  const now = new Date().toISOString();
  const policy = {
    id: randomId('pol', 6),
    ...core,
    version: 1,
    policyVersionSha256: computePolicySha(core),
    revisions: [],
    createdAt: now,
    updatedAt: now,
    createdBy: actorLabel(actor),
  };
  store.state.doaPolicies.push(policy);
  store.appendAudit({
    action: 'doa_policy.created',
    actor,
    resourceType: 'doa_policy',
    resourceId: policy.policyKey,
    details: { version: policy.version, policyVersionSha256: policy.policyVersionSha256, tierCount: policy.tiers.length },
  });
  return { ok: true, policy, lint };
}

function updateDoaPolicy(store, policyKey, rawPatch, actor = 'system') {
  const existing = store.state.doaPolicies.find((p) => p.policyKey === policyKey);
  if (!existing) {
    return { ok: false, status: 404, code: 'POLICY_NOT_FOUND', error: `DoA policy "${policyKey}" not found` };
  }
  const merged = {
    ...existing,
    ...sanitizeObject(rawPatch || {}),
    policyKey: existing.policyKey,
  };
  const lint = lintDoaPolicy(merged);
  if (!lint.ok) {
    return { ok: false, status: 409, code: 'POLICY_LINT_BLOCKED', error: 'Updated DoA policy failed static linter', lint };
  }
  const core = normalizeDoaPolicyInput(merged);
  existing.revisions.push({
    version: existing.version,
    policyVersionSha256: existing.policyVersionSha256,
    archivedAt: new Date().toISOString(),
    tiers: existing.tiers,
  });
  Object.assign(existing, core, {
    version: existing.version + 1,
    policyVersionSha256: computePolicySha(core),
    updatedAt: new Date().toISOString(),
  });
  store.appendAudit({
    action: 'doa_policy.updated',
    actor,
    resourceType: 'doa_policy',
    resourceId: existing.policyKey,
    details: { version: existing.version, policyVersionSha256: existing.policyVersionSha256 },
  });
  return { ok: true, policy: existing, lint };
}

function createDelegation(store, rawInput, actor = 'system') {
  const input = sanitizeObject(rawInput || {});
  const delegatorEmail = String(input.delegatorEmail || '').trim().toLowerCase();
  const delegateEmail = String(input.delegateEmail || '').trim().toLowerCase();
  if (!delegatorEmail || !delegateEmail) {
    return { ok: false, status: 400, code: 'MISSING_DELEGATION_EMAILS', error: 'delegatorEmail and delegateEmail are required' };
  }
  if (delegatorEmail === delegateEmail) {
    return { ok: false, status: 400, code: 'SELF_DELEGATION_FORBIDDEN', error: 'Cannot delegate authority to self' };
  }
  const startsAt = input.startsAt ? new Date(input.startsAt).toISOString() : new Date().toISOString();
  const endsAt = input.endsAt ? new Date(input.endsAt).toISOString() : new Date(Date.now() + 7 * 86400000).toISOString();
  if (new Date(endsAt).getTime() <= new Date(startsAt).getTime()) {
    return { ok: false, status: 400, code: 'INVALID_DELEGATION_WINDOW', error: 'endsAt must be after startsAt' };
  }
  const maxAmountCents = input.maxAmountCents === undefined || input.maxAmountCents === null
    ? null
    : Number(input.maxAmountCents);
  if (maxAmountCents !== null && (!Number.isInteger(maxAmountCents) || maxAmountCents < 0)) {
    return { ok: false, status: 400, code: 'INVALID_MAX_AMOUNT', error: 'maxAmountCents must be a non-negative integer' };
  }

  const delegation = {
    id: randomId('del', 6),
    delegatorEmail,
    delegateEmail,
    department: input.department ? String(input.department).trim().toLowerCase() : '*',
    maxAmountCents,
    reason: String(input.reason || 'Out of Office').trim(),
    startsAt,
    endsAt,
    revoked: false,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };
  store.state.delegations.push(delegation);
  store.appendAudit({
    action: 'delegation.created',
    actor,
    resourceType: 'delegation',
    resourceId: delegation.id,
    details: { delegatorEmail, delegateEmail, maxAmountCents, endsAt },
  });
  return { ok: true, delegation };
}

function findActiveDelegate(store, approverEmail, department, amountCents, nowMs = Date.now()) {
  if (!approverEmail) return null;
  const target = String(approverEmail).toLowerCase();
  const dept = String(department || '').toLowerCase();
  return (store.state.delegations || []).find((d) => {
    if (d.revoked) return false;
    if (d.delegatorEmail !== target) return false;
    if (d.department !== '*' && d.department !== dept) return false;
    if (d.maxAmountCents !== null && amountCents > d.maxAmountCents) return false;
    const s = new Date(d.startsAt).getTime();
    const e = new Date(d.endsAt).getTime();
    return nowMs >= s && nowMs <= e;
  }) || null;
}

function selectPolicyForRequisition(store, { policyKey = null, department = '', category = '' }) {
  const policies = store.state.doaPolicies || [];
  if (policyKey) {
    return policies.find((p) => p.policyKey === policyKey) || null;
  }
  const dept = String(department || '').trim().toLowerCase();
  const cat = String(category || '').trim().toLowerCase();

  let best = null;
  let bestScore = -1;
  for (const pol of policies) {
    const deptExact = pol.departments.includes(dept);
    const deptWild = pol.departments.includes('*');
    if (!deptExact && !deptWild) continue;
    const catExact = pol.categories.includes(cat);
    const catWild = pol.categories.includes('*');
    if (!catExact && !catWild) continue;
    const score = (deptExact ? 2 : 0) + (catExact ? 2 : 0) + 1;
    if (score > bestScore) {
      best = pol;
      bestScore = score;
    }
  }
  return best;
}

function resolveApprovalChain(store, policy, { amountCents, department, vendorRiskTier = 'low' }) {
  const matchingTiers = policy.tiers.filter((t) => amountCents >= t.minAmountCents);
  const effectiveTiers = matchingTiers.length > 0 ? matchingTiers : [policy.tiers[0]];

  const steps = effectiveTiers.map((t, idx) => {
    const activeDel = findActiveDelegate(store, t.approverEmail, department, amountCents);
    return {
      stepOrder: idx + 1,
      tierName: t.tierName,
      requiredRole: t.role,
      quorum: t.quorum || 1,
      assignedApproverEmail: t.approverEmail || null,
      activeDelegateEmail: activeDel ? activeDel.delegateEmail : null,
      delegationId: activeDel ? activeDel.id : null,
      slaHours: t.slaHours || 24,
      status: idx === 0 ? 'pending' : 'waiting',
      approvals: [],
      decidedAt: null,
    };
  });

  if (policy.highRiskVendorExtraTier && String(vendorRiskTier).toLowerCase() === 'high') {
    const alreadyHasCfo = steps.some((s) => s.requiredRole === 'cfo');
    if (!alreadyHasCfo) {
      steps.push({
        stepOrder: steps.length + 1,
        tierName: 'High-Risk Vendor CFO Sign-Off',
        requiredRole: 'cfo',
        quorum: 1,
        assignedApproverEmail: null,
        activeDelegateEmail: null,
        delegationId: null,
        slaHours: 24,
        status: steps.length === 0 ? 'pending' : 'waiting',
        approvals: [],
        decidedAt: null,
      });
    }
  }

  return steps;
}

module.exports = {
  lintDoaPolicy,
  createDoaPolicy,
  updateDoaPolicy,
  createDelegation,
  findActiveDelegate,
  selectPolicyForRequisition,
  resolveApprovalChain,
};
