import { ipMatchesCidr } from './security.js';

export const DEFAULT_ROLE_DEFINITIONS = [
  {
    name: 'owner',
    inherits: ['admin'],
    permissions: ['*:*', 'billing:delete_org', 'api_keys:rotate', 'sso:configure', 'impersonation:approve'],
    description: 'Full tenant ownership including destructive billing and SSO controls'
  },
  {
    name: 'admin',
    inherits: ['editor'],
    permissions: ['users:*', 'groups:*', 'projects:*', 'invoices:*', 'audit:read', 'sso:read', 'impersonation:approve'],
    description: 'Tenant administrator managing users, roles, and resources'
  },
  {
    name: 'billing_manager',
    inherits: ['viewer'],
    permissions: ['invoices:*', 'billing:read', 'billing:update'],
    description: 'Manages invoices, subscriptions, and payment methods'
  },
  {
    name: 'editor',
    inherits: ['viewer'],
    permissions: ['projects:create', 'projects:update', 'docs:create', 'docs:update'],
    description: 'Creates and edits workspace resources'
  },
  {
    name: 'member',
    inherits: ['viewer'],
    permissions: ['projects:read', 'docs:read', 'docs:comment'],
    description: 'Standard authenticated tenant member'
  },
  {
    name: 'viewer',
    inherits: [],
    permissions: ['projects:read', 'docs:read', 'invoices:read'],
    description: 'Read-only access to tenant resources'
  }
];

export const DEFAULT_DESTRUCTIVE_PERMISSIONS = [
  'billing:delete_org',
  'api_keys:rotate',
  'sso:configure',
  'users:delete',
  'audit:purge'
];

export function permissionMatches(granted, requested) {
  if (!granted || !requested) return false;
  if (granted === '*' || granted === '*:*') return true;
  if (granted === requested) return true;
  const [gRes, gAct] = String(granted).split(':');
  const [rRes, rAct] = String(requested).split(':');
  const resOk = gRes === '*' || gRes === rRes;
  const actOk = gAct === '*' || gAct === rAct;
  return resOk && actOk;
}

export function expandRolePermissions(roleName, roleCatalog, visited = new Set()) {
  if (visited.has(roleName)) return [];
  visited.add(roleName);
  const def = roleCatalog.find((r) => r.name === roleName);
  if (!def) return [];
  const perms = new Set(def.permissions || []);
  for (const parent of def.inherits || []) {
    for (const p of expandRolePermissions(parent, roleCatalog, visited)) {
      perms.add(p);
    }
  }
  return Array.from(perms);
}

function relationImpliesAction(relation, action) {
  const act = String(action || '').includes(':') ? String(action).split(':')[1] : String(action);
  const map = {
    owner: ['read', 'view', 'comment', 'update', 'write', 'create', 'delete', 'manage', 'share', '*'],
    admin: ['read', 'view', 'comment', 'update', 'write', 'create', 'delete', 'manage', 'share'],
    editor: ['read', 'view', 'comment', 'update', 'write', 'create'],
    commenter: ['read', 'view', 'comment'],
    viewer: ['read', 'view']
  };
  if (relation === act) return true;
  const allowed = map[relation];
  return Boolean(allowed && (allowed.includes(act) || allowed.includes('*')));
}

/**
 * Zanzibar-Lite ReBAC BFS Tuple Evaluator
 * Supports:
 *  - Direct user->relation->object tuples
 *  - Group membership indirection (user -> member -> group -> relation -> object)
 *  - Object parent hierarchy inheritance (parent -> parent -> child)
 *  - Cycle-safe max depth guard
 */
export function evaluateRebacGraph(tuples, tenantId, subjectKey, action, objectKey, userGroupIds = [], maxDepth = 6) {
  const tenantTuples = tuples.filter((t) => t.tenantId === tenantId);
  if (!objectKey || tenantTuples.length === 0) {
    return { allowed: false, path: [] };
  }

  // Candidate subjects: user itself + all SCIM/directory groups the user belongs to
  const subjectSeeds = new Map();
  subjectSeeds.set(subjectKey, [subjectKey]);
  for (const gid of userGroupIds) {
    subjectSeeds.set(`group:${gid}`, [subjectKey, `member -> group:${gid}`]);
  }
  // Also discover group membership tuples directly in the graph
  for (const t of tenantTuples) {
    if (t.subject === subjectKey && t.relation === 'member' && t.object.startsWith('group:')) {
      if (!subjectSeeds.has(t.object)) {
        subjectSeeds.set(t.object, [subjectKey, `member -> ${t.object}`]);
      }
    }
  }

  // Walk upward from target object through `parent` tuples using BFS
  const queue = [{ obj: objectKey, chain: [objectKey], depth: 0 }];
  const visitedObjects = new Set([objectKey]);

  while (queue.length > 0) {
    const current = queue.shift();

    for (const t of tenantTuples) {
      if (t.object === current.obj && subjectSeeds.has(t.subject) && relationImpliesAction(t.relation, action)) {
        const subjectPath = subjectSeeds.get(t.subject);
        return {
          allowed: true,
          matchedTupleId: t.id,
          relation: t.relation,
          path: [...subjectPath, `${t.relation} -> ${t.object}`, ...current.chain.slice(1).map((c) => `parent-of -> ${c}`)]
        };
      }
    }

    if (current.depth < maxDepth) {
      for (const t of tenantTuples) {
        // Tuple: subject="folder:f1", relation="parent", object="doc:d9"  OR  subject="doc:d9", relation="parent_of"
        if (t.relation === 'parent' && t.object === current.obj && !visitedObjects.has(t.subject)) {
          visitedObjects.add(t.subject);
          queue.push({
            obj: t.subject,
            chain: [t.subject, ...current.chain],
            depth: current.depth + 1
          });
        }
      }
    }
  }

  return { allowed: false, path: [] };
}

/**
 * Evaluates ABAC contextual security policies (Zero-Eval).
 */
export function evaluateAbacGuards(tenant, permission, context = {}) {
  // 1. Impersonation Safety Guard: block destructive or write actions during support impersonation
  if (context.impersonation) {
    if (context.impersonation.readOnly) {
      const act = String(permission).includes(':') ? String(permission).split(':')[1] : String(permission);
      if (!['read', 'view', 'list'].includes(act)) {
        return {
          blocked: true,
          reason: `IMPERSONATION_READ_ONLY_DENIED: Action '${permission}' is blocked during read-only support impersonation`
        };
      }
    }
    const blockedList = tenant.impersonationBlockedPermissions || DEFAULT_DESTRUCTIVE_PERMISSIONS;
    if (blockedList.some((p) => permissionMatches(p, permission))) {
      return {
        blocked: true,
        reason: `IMPERSONATION_DESTRUCTIVE_DENIED: Sensitive permission '${permission}' cannot be invoked during support impersonation`
      };
    }
  }

  // 2. Tenant IP Allowlist Guard
  if (Array.isArray(tenant.ipAllowlist) && tenant.ipAllowlist.length > 0 && context.ip) {
    const matched = tenant.ipAllowlist.some((cidr) => ipMatchesCidr(context.ip, cidr));
    if (!matched) {
      return {
        blocked: true,
        reason: `IP_ALLOWLIST_DENIED: Client IP ${context.ip} is outside tenant CIDR allowlist`
      };
    }
  }

  // 3. Enforce SSO Policy Guard
  if (tenant.enforceSso && context.authMethod && context.authMethod === 'password') {
    return {
      blocked: true,
      reason: 'SSO_ENFORCEMENT_DENIED: Tenant requires Enterprise SSO authentication (password sessions blocked)'
    };
  }

  // 4. Custom Tenant Policy Rules (Zero-Eval)
  for (const rule of tenant.policyRules || []) {
    if (rule.enabled === false) continue;
    if (!permissionMatches(rule.permission, permission)) continue;
    if (rule.effect === 'deny') {
      if (rule.condition === 'always') {
        return { blocked: true, reason: `POLICY_RULE_DENY (${rule.name}): ${rule.description || 'Explicitly denied'}` };
      }
      if (rule.condition === 'require_mfa' && !context.mfaVerified) {
        return { blocked: true, reason: `MFA_REQUIRED (${rule.name}): Permission '${permission}' requires MFA verification` };
      }
      if (rule.condition === 'require_sso' && context.authMethod !== 'sso') {
        return { blocked: true, reason: `SSO_REQUIRED (${rule.name}): Permission '${permission}' requires SSO session` };
      }
    }
  }

  return { blocked: false, reason: null };
}

/**
 * Unified Hybrid Authorization Check (ABAC Guards -> ReBAC Tuple Graph -> RBAC Role Matrix)
 */
export function evaluateAccess(state, { tenantId, userId, permission, resource = null, context = {} }) {
  const startNs = process.hrtime.bigint();
  const tenant = state.tenants.find((t) => t.id === tenantId);
  if (!tenant) {
    return {
      allowed: false,
      decision: 'DENY',
      matchedBy: 'TENANT_NOT_FOUND',
      reason: `Tenant ${tenantId} not found`,
      path: [],
      latencyMs: Number(process.hrtime.bigint() - startNs) / 1e6
    };
  }

  const user = state.users.find((u) => u.tenantId === tenantId && (u.id === userId || u.email.toLowerCase() === String(userId).toLowerCase()));
  if (!user) {
    return {
      allowed: false,
      decision: 'DENY',
      matchedBy: 'USER_NOT_FOUND',
      reason: `User ${userId} does not belong to tenant ${tenant.slug}`,
      path: [],
      latencyMs: Number(process.hrtime.bigint() - startNs) / 1e6
    };
  }

  if (user.active === false) {
    return {
      allowed: false,
      decision: 'DENY',
      matchedBy: 'USER_DEPROVISIONED',
      reason: `User ${user.email} is deactivated/deprovisioned`,
      path: [],
      latencyMs: Number(process.hrtime.bigint() - startNs) / 1e6
    };
  }

  // Step 1: ABAC Explicit Deny Guards (always take precedence)
  const abac = evaluateAbacGuards(tenant, permission, context);
  if (abac.blocked) {
    return {
      allowed: false,
      decision: 'DENY',
      matchedBy: 'ABAC_GUARD',
      reason: abac.reason,
      path: [`abac_deny -> ${permission}`],
      userId: user.id,
      tenantId: tenant.id,
      latencyMs: Number(process.hrtime.bigint() - startNs) / 1e6
    };
  }

  // Step 2: ReBAC Relationship Graph Check (when resource is supplied)
  if (resource) {
    const rebac = evaluateRebacGraph(
      state.relationTuples,
      tenant.id,
      `user:${user.id}`,
      permission,
      resource,
      user.groupIds || []
    );
    if (rebac.allowed) {
      return {
        allowed: true,
        decision: 'ALLOW',
        matchedBy: 'REBAC_TUPLE_GRAPH',
        reason: `Allowed via ReBAC relation '${rebac.relation}' on ${resource}`,
        path: rebac.path,
        matchedTupleId: rebac.matchedTupleId,
        userId: user.id,
        tenantId: tenant.id,
        latencyMs: Number(process.hrtime.bigint() - startNs) / 1e6
      };
    }
  }

  // Step 3: RBAC Role Matrix (with inheritance)
  const roleCatalog = [
    ...DEFAULT_ROLE_DEFINITIONS,
    ...(tenant.customRoles || [])
  ];
  for (const role of user.roles || []) {
    const perms = expandRolePermissions(role, roleCatalog);
    const matchedPerm = perms.find((p) => permissionMatches(p, permission));
    if (matchedPerm) {
      return {
        allowed: true,
        decision: 'ALLOW',
        matchedBy: 'RBAC_ROLE',
        reason: `Allowed via role '${role}' matching permission '${matchedPerm}'`,
        path: [`user:${user.id}`, `role:${role}`, `perm:${matchedPerm}`],
        userId: user.id,
        tenantId: tenant.id,
        latencyMs: Number(process.hrtime.bigint() - startNs) / 1e6
      };
    }
  }

  return {
    allowed: false,
    decision: 'DENY',
    matchedBy: 'DEFAULT_DENY',
    reason: `No RBAC role or ReBAC relationship grants '${permission}'${resource ? ` on ${resource}` : ''}`,
    path: [`user:${user.id}`, `roles:[${(user.roles || []).join(',')}]`, 'default_deny'],
    userId: user.id,
    tenantId: tenant.id,
    latencyMs: Number(process.hrtime.bigint() - startNs) / 1e6
  };
}
