import { randomId } from './security.js';
import { resolveRolesFromGroups } from './sso-engine.js';

export const SCIM_SCHEMAS = {
  USER: 'urn:ietf:params:scim:schemas:core:2.0:User',
  GROUP: 'urn:ietf:params:scim:schemas:core:2.0:Group',
  LIST: 'urn:ietf:params:scim:api:messages:2.0:ListResponse',
  PATCH: 'urn:ietf:params:scim:api:messages:2.0:PatchOp',
  ERROR: 'urn:ietf:params:scim:api:messages:2.0:Error',
  SP_CONFIG: 'urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'
};

export function scimError(status, detail, scimType = undefined) {
  return {
    status,
    body: {
      schemas: [SCIM_SCHEMAS.ERROR],
      status: String(status),
      ...(scimType ? { scimType } : {}),
      detail
    }
  };
}

export function toScimUser(user, baseUrl = '') {
  return {
    schemas: [SCIM_SCHEMAS.USER],
    id: user.id,
    externalId: user.externalId || undefined,
    userName: user.userName || user.email,
    name: {
      formatted: `${user.firstName || ''} ${user.lastName || ''}`.trim() || user.email,
      givenName: user.firstName || '',
      familyName: user.lastName || ''
    },
    displayName: `${user.firstName || ''} ${user.lastName || ''}`.trim() || user.email,
    emails: [
      {
        value: user.email,
        type: 'work',
        primary: true
      }
    ],
    active: user.active !== false,
    groups: (user.groupIds || []).map((gid) => ({ value: gid })),
    roles: (user.roles || []).map((r) => ({ value: r, primary: true })),
    meta: {
      resourceType: 'User',
      created: user.createdAt,
      lastModified: user.updatedAt || user.createdAt,
      location: baseUrl ? `${baseUrl}/scim/v2/Users/${user.id}` : `/scim/v2/Users/${user.id}`
    }
  };
}

export function toScimGroup(group, usersById = new Map(), baseUrl = '') {
  return {
    schemas: [SCIM_SCHEMAS.GROUP],
    id: group.id,
    externalId: group.externalId || undefined,
    displayName: group.displayName,
    members: (group.memberIds || []).map((uid) => {
      const u = usersById.get(uid);
      return {
        value: uid,
        display: u ? u.email : uid,
        $ref: baseUrl ? `${baseUrl}/scim/v2/Users/${uid}` : `/scim/v2/Users/${uid}`
      };
    }),
    meta: {
      resourceType: 'Group',
      created: group.createdAt,
      lastModified: group.updatedAt || group.createdAt,
      location: baseUrl ? `${baseUrl}/scim/v2/Groups/${group.id}` : `/scim/v2/Groups/${group.id}`
    }
  };
}

export function getServiceProviderConfig(baseUrl = '') {
  return {
    schemas: [SCIM_SCHEMAS.SP_CONFIG],
    documentationUri: `${baseUrl}/portal`,
    patch: { supported: true },
    bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
    filter: { supported: true, maxResults: 200 },
    changePassword: { supported: false },
    sort: { supported: false },
    etag: { supported: false },
    authenticationSchemes: [
      {
        type: 'oauthbearertoken',
        name: 'OAuth Bearer Token',
        description: 'Tenant-pinned SCIM 2.0 Bearer Token',
        primary: true
      }
    ]
  };
}

// --- Zero-Eval RFC 7644 Filter Evaluator ---

function getAttrValue(resource, path) {
  const lower = String(path || '').toLowerCase();
  if (lower === 'username') return resource.userName || resource.email;
  if (lower === 'emails.value' || lower === 'emails[type eq "work"].value') return resource.email;
  if (lower === 'externalid') return resource.externalId;
  if (lower === 'displayname') return resource.displayName || `${resource.firstName || ''} ${resource.lastName || ''}`.trim();
  if (lower === 'name.givenname') return resource.firstName;
  if (lower === 'name.familyname') return resource.lastName;
  if (lower === 'active') return resource.active !== false;
  if (lower === 'id') return resource.id;
  return resource[path];
}

function evalSimpleFilter(resource, expr) {
  const trimmed = expr.trim().replace(/^\((.*)\)$/, '$1').trim();
  const prMatch = /^([a-zA-Z0-9_.\[\]"= ]+?)\s+pr$/i.exec(trimmed);
  if (prMatch) {
    const val = getAttrValue(resource, prMatch[1].trim());
    return val !== undefined && val !== null && val !== '';
  }
  const opMatch = /^([a-zA-Z0-9_.\[\]"= ]+?)\s+(eq|ne|co|sw|ew)\s+(?:"([^"]*)"|(true|false|\d+))$/i.exec(trimmed);
  if (!opMatch) return true;
  const field = opMatch[1].trim();
  const op = opMatch[2].toLowerCase();
  const rawExpected = opMatch[3] !== undefined ? opMatch[3] : opMatch[4];
  const actual = getAttrValue(resource, field);

  if (typeof actual === 'boolean') {
    const expectedBool = String(rawExpected).toLowerCase() === 'true';
    return op === 'ne' ? actual !== expectedBool : actual === expectedBool;
  }
  const actualStr = String(actual ?? '').toLowerCase();
  const expectedStr = String(rawExpected ?? '').toLowerCase();
  if (op === 'eq') return actualStr === expectedStr;
  if (op === 'ne') return actualStr !== expectedStr;
  if (op === 'co') return actualStr.includes(expectedStr);
  if (op === 'sw') return actualStr.startsWith(expectedStr);
  if (op === 'ew') return actualStr.endsWith(expectedStr);
  return false;
}

export function matchesScimFilter(resource, filterStr) {
  if (!filterStr || !String(filterStr).trim()) return true;
  const orParts = String(filterStr).split(/\s+or\s+/i);
  return orParts.some((orClause) => {
    const andParts = orClause.split(/\s+and\s+/i);
    return andParts.every((atom) => evalSimpleFilter(resource, atom));
  });
}

// --- Reconciliation & Deprovisioning Kill-Switch ---

export function reconcileUserRolesFromGroups(state, tenant, user) {
  const memberGroups = state.groups.filter(
    (g) => g.tenantId === tenant.id && (g.memberIds || []).includes(user.id)
  );
  user.groupIds = memberGroups.map((g) => g.id);
  user.groups = memberGroups.map((g) => g.displayName);
  const mappedRoles = resolveRolesFromGroups(tenant, user.groups, user.defaultRole || 'member');
  user.roles = mappedRoles;
  user.updatedAt = new Date().toISOString();
  return user;
}

export function revokeAllUserSessions(state, tenantId, userId, reason = 'SCIM_DEPROVISIONED', nowMs = Date.now()) {
  const ts = new Date(nowMs).toISOString();
  let revokedSessions = 0;
  let revokedImpersonations = 0;

  for (const sess of state.sessions) {
    if (sess.tenantId === tenantId && sess.userId === userId && !sess.revokedAt) {
      sess.revokedAt = ts;
      sess.revokedReason = reason;
      revokedSessions += 1;
    }
  }
  for (const imp of state.impersonations) {
    if (imp.tenantId === tenantId && imp.targetUserId === userId && (imp.status === 'active' || imp.status === 'pending')) {
      imp.status = 'revoked';
      imp.revokedAt = ts;
      imp.revokedBy = 'system:scim';
      imp.revokedReason = reason;
      revokedImpersonations += 1;
    }
  }
  return { revokedSessions, revokedImpersonations };
}

// --- SCIM Users Operations ---

export function listScimUsers(state, tenantId, query = {}, baseUrl = '') {
  const filter = query.filter || '';
  const startIndex = Math.max(1, Number.parseInt(query.startIndex || '1', 10) || 1);
  const count = Math.min(200, Math.max(1, Number.parseInt(query.count || '100', 10) || 100));

  const tenantUsers = state.users.filter((u) => u.tenantId === tenantId && matchesScimFilter(u, filter));
  const slice = tenantUsers.slice(startIndex - 1, startIndex - 1 + count);

  return {
    schemas: [SCIM_SCHEMAS.LIST],
    totalResults: tenantUsers.length,
    startIndex,
    itemsPerPage: slice.length,
    Resources: slice.map((u) => toScimUser(u, baseUrl))
  };
}

export function createScimUser(state, tenant, body, baseUrl = '', nowMs = Date.now()) {
  const rawEmail =
    body.emails?.find((e) => e.primary)?.value ||
    body.emails?.[0]?.value ||
    body.userName ||
    '';
  const email = String(rawEmail).trim().toLowerCase();
  if (!email || !email.includes('@')) {
    return { ok: false, error: scimError(400, 'SCIM User requires a valid email or userName', 'invalidValue') };
  }

  const existing = state.users.find(
    (u) => u.tenantId === tenant.id && (u.email.toLowerCase() === email || (body.externalId && u.externalId === body.externalId))
  );
  if (existing) {
    return { ok: false, error: scimError(409, `User ${email} already exists in tenant`, 'uniqueness') };
  }

  const ts = new Date(nowMs).toISOString();
  const user = {
    id: randomId('usr'),
    tenantId: tenant.id,
    externalId: body.externalId || null,
    userName: body.userName || email,
    email,
    firstName: body.name?.givenName || '',
    lastName: body.name?.familyName || '',
    department: body.department || '',
    active: body.active !== false,
    source: 'scim',
    roles: [tenant.defaultRole || 'member'],
    groups: [],
    groupIds: [],
    createdAt: ts,
    updatedAt: ts
  };
  state.users.push(user);
  return { ok: true, user, scim: toScimUser(user, baseUrl) };
}

export function patchScimUser(state, tenant, userId, body, baseUrl = '', nowMs = Date.now()) {
  const user = state.users.find((u) => u.tenantId === tenant.id && u.id === userId);
  if (!user) {
    return { ok: false, error: scimError(404, `User ${userId} not found`) };
  }

  const ops = Array.isArray(body.Operations) ? body.Operations : [];
  const wasActive = user.active !== false;

  for (const op of ops) {
    const verb = String(op.op || 'replace').toLowerCase();
    const path = String(op.path || '').toLowerCase();
    const val = op.value;

    if (!path && val && typeof val === 'object') {
      if (typeof val.active === 'boolean') user.active = val.active;
      if (val.userName) user.userName = String(val.userName);
      if (val.externalId !== undefined) user.externalId = val.externalId;
      if (val.name?.givenName !== undefined) user.firstName = String(val.name.givenName);
      if (val.name?.familyName !== undefined) user.lastName = String(val.name.familyName);
      continue;
    }

    if (path === 'active') {
      user.active = verb === 'remove' ? false : Boolean(val === true || String(val).toLowerCase() === 'true');
    } else if (path === 'name.givenname') {
      user.firstName = verb === 'remove' ? '' : String(val ?? '');
    } else if (path === 'name.familyname') {
      user.lastName = verb === 'remove' ? '' : String(val ?? '');
    } else if (path === 'username') {
      if (verb !== 'remove' && val) user.userName = String(val);
    } else if (path === 'emails[type eq "work"].value' || path === 'emails.value') {
      if (verb !== 'remove' && val) user.email = String(val).trim().toLowerCase();
    } else if (path === 'externalid') {
      user.externalId = verb === 'remove' ? null : String(val ?? '');
    }
  }

  user.updatedAt = new Date(nowMs).toISOString();
  let revocation = { revokedSessions: 0, revokedImpersonations: 0 };
  const deprovisioned = wasActive && user.active === false;
  if (deprovisioned) {
    revocation = revokeAllUserSessions(state, tenant.id, user.id, 'SCIM_USER_DEACTIVATED', nowMs);
  }

  return {
    ok: true,
    user,
    deprovisioned,
    revocation,
    scim: toScimUser(user, baseUrl)
  };
}

export function deleteScimUser(state, tenant, userId, nowMs = Date.now()) {
  const idx = state.users.findIndex((u) => u.tenantId === tenant.id && u.id === userId);
  if (idx === -1) {
    return { ok: false, error: scimError(404, `User ${userId} not found`) };
  }
  const [removed] = state.users.splice(idx, 1);
  for (const g of state.groups) {
    if (g.tenantId === tenant.id && Array.isArray(g.memberIds)) {
      g.memberIds = g.memberIds.filter((id) => id !== userId);
    }
  }
  const revocation = revokeAllUserSessions(state, tenant.id, userId, 'SCIM_USER_DELETED', nowMs);
  return { ok: true, user: removed, revocation };
}

// --- SCIM Groups Operations ---

export function listScimGroups(state, tenantId, query = {}, baseUrl = '') {
  const filter = query.filter || '';
  const startIndex = Math.max(1, Number.parseInt(query.startIndex || '1', 10) || 1);
  const count = Math.min(200, Math.max(1, Number.parseInt(query.count || '100', 10) || 100));

  const usersById = new Map(state.users.filter((u) => u.tenantId === tenantId).map((u) => [u.id, u]));
  const tenantGroups = state.groups.filter((g) => g.tenantId === tenantId && matchesScimFilter(g, filter));
  const slice = tenantGroups.slice(startIndex - 1, startIndex - 1 + count);

  return {
    schemas: [SCIM_SCHEMAS.LIST],
    totalResults: tenantGroups.length,
    startIndex,
    itemsPerPage: slice.length,
    Resources: slice.map((g) => toScimGroup(g, usersById, baseUrl))
  };
}

export function createScimGroup(state, tenant, body, baseUrl = '', nowMs = Date.now()) {
  const displayName = String(body.displayName || '').trim();
  if (!displayName) {
    return { ok: false, error: scimError(400, 'SCIM Group requires displayName', 'invalidValue') };
  }
  const dup = state.groups.find(
    (g) => g.tenantId === tenant.id && g.displayName.toLowerCase() === displayName.toLowerCase()
  );
  if (dup) {
    return { ok: false, error: scimError(409, `Group ${displayName} already exists`, 'uniqueness') };
  }

  const validMemberIds = [];
  for (const m of body.members || []) {
    const uid = typeof m === 'string' ? m : m?.value;
    if (uid && state.users.some((u) => u.tenantId === tenant.id && u.id === uid)) {
      validMemberIds.push(uid);
    }
  }

  const ts = new Date(nowMs).toISOString();
  const group = {
    id: randomId('grp'),
    tenantId: tenant.id,
    externalId: body.externalId || null,
    displayName,
    memberIds: Array.from(new Set(validMemberIds)),
    createdAt: ts,
    updatedAt: ts
  };
  state.groups.push(group);

  for (const uid of group.memberIds) {
    const u = state.users.find((x) => x.tenantId === tenant.id && x.id === uid);
    if (u) reconcileUserRolesFromGroups(state, tenant, u);
  }

  const usersById = new Map(state.users.filter((u) => u.tenantId === tenant.id).map((u) => [u.id, u]));
  return { ok: true, group, scim: toScimGroup(group, usersById, baseUrl) };
}

export function patchScimGroup(state, tenant, groupId, body, baseUrl = '', nowMs = Date.now()) {
  const group = state.groups.find((g) => g.tenantId === tenant.id && g.id === groupId);
  if (!group) {
    return { ok: false, error: scimError(404, `Group ${groupId} not found`) };
  }

  const ops = Array.isArray(body.Operations) ? body.Operations : [];
  const affectedUserIds = new Set(group.memberIds || []);
  const membersSet = new Set(group.memberIds || []);

  for (const op of ops) {
    const verb = String(op.op || 'replace').toLowerCase();
    const path = String(op.path || '');
    const lowerPath = path.toLowerCase();
    const val = op.value;

    if (lowerPath === 'displayname' && val) {
      group.displayName = String(val).trim();
      continue;
    }

    // Handle members[value eq "usr_xxx"]
    const memberFilterMatch = /members\[value\s+eq\s+"([^"]+)"\]/i.exec(path);
    if (memberFilterMatch) {
      const uid = memberFilterMatch[1];
      if (verb === 'remove') {
        membersSet.delete(uid);
        affectedUserIds.add(uid);
      }
      continue;
    }

    if (lowerPath === 'members' || (!lowerPath && val?.members)) {
      const list = Array.isArray(val) ? val : Array.isArray(val?.members) ? val.members : [];
      const ids = list.map((m) => (typeof m === 'string' ? m : m?.value)).filter(Boolean);
      if (verb === 'replace') {
        membersSet.clear();
        for (const id of ids) {
          if (state.users.some((u) => u.tenantId === tenant.id && u.id === id)) {
            membersSet.add(id);
            affectedUserIds.add(id);
          }
        }
      } else if (verb === 'add') {
        for (const id of ids) {
          if (state.users.some((u) => u.tenantId === tenant.id && u.id === id)) {
            membersSet.add(id);
            affectedUserIds.add(id);
          }
        }
      } else if (verb === 'remove') {
        for (const id of ids) {
          membersSet.delete(id);
          affectedUserIds.add(id);
        }
      }
    }
  }

  group.memberIds = Array.from(membersSet);
  group.updatedAt = new Date(nowMs).toISOString();

  for (const uid of affectedUserIds) {
    const u = state.users.find((x) => x.tenantId === tenant.id && x.id === uid);
    if (u) reconcileUserRolesFromGroups(state, tenant, u);
  }

  const usersById = new Map(state.users.filter((u) => u.tenantId === tenant.id).map((u) => [u.id, u]));
  return { ok: true, group, scim: toScimGroup(group, usersById, baseUrl) };
}
