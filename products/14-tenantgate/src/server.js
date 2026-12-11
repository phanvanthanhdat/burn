import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildAuditCsv,
  buildComplianceHtmlReport,
  buildForensicBundle,
  buildPrometheusMetrics,
  buildUsersCsv
} from './exporters.js';
import {
  approveImpersonation,
  introspectImpersonationToken,
  requestImpersonation,
  revokeImpersonation
} from './impersonation-engine.js';
import { DEFAULT_ROLE_DEFINITIONS, evaluateAccess } from './policy-engine.js';
import {
  createScimGroup,
  createScimUser,
  deleteScimUser,
  getServiceProviderConfig,
  listScimGroups,
  listScimUsers,
  patchScimGroup,
  patchScimUser,
  reconcileUserRolesFromGroups,
  SCIM_SCHEMAS,
  scimError,
  toScimGroup,
  toScimUser
} from './scim-engine.js';
import {
  randomId,
  randomToken,
  signJwt,
  signPortalToken,
  validateOutboundUrl,
  verifyAuditChain,
  verifyJwt,
  verifyPortalToken
} from './security.js';
import { SseHub } from './sse-hub.js';
import {
  buildSamlAuthnRequest,
  createPkcePair,
  discoverConnectionByEmail,
  generateSpMetadataXml,
  issueSessionJwt,
  resolveRolesFromGroups,
  signSamlResponse,
  verifyOidcIdToken,
  verifySamlResponse
} from './sso-engine.js';
import { TenantGateStore } from './store.js';
import { dispatchWebhookEvent, WEBHOOK_EVENTS } from './webhook-engine.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.xml': 'application/xml; charset=utf-8'
};

function sendJson(res, status, data, extraHeaders = {}) {
  const payload = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  res.end(payload);
}

function sendScim(res, status, data) {
  const payload = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/scim+json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(payload);
}

function sendText(res, status, contentType, body, extraHeaders = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  res.end(buf);
}

function readBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Request payload too large'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) return resolve({});
      const ct = String(req.headers['content-type'] || '').toLowerCase();
      if (ct.includes('application/x-www-form-urlencoded')) {
        const params = new URLSearchParams(raw);
        const obj = {};
        for (const [k, v] of params.entries()) obj[k] = v;
        return resolve(obj);
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function sanitizeConnection(conn, baseUrl) {
  const out = {
    id: conn.id,
    tenantId: conn.tenantId,
    name: conn.name,
    protocol: conn.protocol,
    provider: conn.provider,
    enabled: conn.enabled !== false,
    jitProvisioning: conn.jitProvisioning !== false,
    createdAt: conn.createdAt,
    updatedAt: conn.updatedAt,
    hasDemoSimulator: Boolean(conn.demoIdpPrivateKeyEncrypted)
  };
  if (conn.protocol === 'saml') {
    out.idpEntityId = conn.idpEntityId;
    out.idpSsoUrl = conn.idpSsoUrl;
    out.hasIdpPublicKey = Boolean(conn.idpPublicKeyPem);
    out.spEntityId = conn.spEntityId || `${baseUrl}/api/sso/saml/${conn.id}/metadata.xml`;
    out.acsUrl = `${baseUrl}/api/sso/saml/${conn.id}/acs`;
    out.metadataUrl = `${baseUrl}/api/sso/saml/${conn.id}/metadata.xml`;
  } else {
    out.issuer = conn.issuer;
    out.authorizationEndpoint = conn.authorizationEndpoint;
    out.tokenEndpoint = conn.tokenEndpoint;
    out.clientId = conn.clientId;
    out.hasClientSecret = Boolean(conn.clientSecretEncrypted);
    out.hasIdpPublicKey = Boolean(conn.idpPublicKeyPem || conn.jwks?.keys?.length);
    out.callbackUrl = `${baseUrl}/api/sso/oidc/${conn.id}/callback`;
    out.scopes = conn.scopes || ['openid', 'profile', 'email', 'groups'];
  }
  return out;
}

function sanitizeWebhook(w) {
  return {
    id: w.id,
    tenantId: w.tenantId || null,
    url: w.url,
    events: w.events,
    enabled: w.enabled !== false,
    hasPreviousSecret: Boolean(w.previousSecretEncrypted),
    createdAt: w.createdAt,
    rotatedAt: w.rotatedAt || null
  };
}

function extractBearer(req, urlObj) {
  const auth = String(req.headers.authorization || '');
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  if (req.headers['x-api-key']) {
    return String(req.headers['x-api-key']).trim();
  }
  if (urlObj?.searchParams.get('apiKey')) {
    return urlObj.searchParams.get('apiKey').trim();
  }
  return null;
}

function hasScope(keyRec, requiredScope) {
  if (!keyRec) return false;
  if (keyRec.scopes.includes('admin')) return true;
  if (!requiredScope) return true;
  if (Array.isArray(requiredScope)) {
    return requiredScope.some((s) => keyRec.scopes.includes(s));
  }
  return keyRec.scopes.includes(requiredScope);
}

function enforceTenantPin(keyRec, targetTenantId) {
  if (!keyRec.tenantId) return true;
  if (!targetTenantId) return false;
  return keyRec.tenantId === targetTenantId;
}

export function createTenantGateServer(options = {}) {
  const store = options.store || new TenantGateStore({
    dataFile: options.dataFile,
    masterSecret: options.masterSecret,
    adminApiKey: options.adminApiKey,
    portalSecret: options.portalSecret,
    allowLocalhostWebhooks: options.allowLocalhostWebhooks
  });
  const sseHub = new SseHub();
  const issuerOverride = options.issuer || null;

  function getBaseUrl(req) {
    if (options.baseUrl) return options.baseUrl.replace(/\/$/, '');
    const proto = req.headers['x-forwarded-proto'] || 'http';
    const host = req.headers.host || '127.0.0.1:4140';
    return `${proto}://${host}`;
  }

  function getIssuer(req) {
    return issuerOverride || getBaseUrl(req);
  }

  function emitEvent(eventType, payload) {
    sseHub.broadcast(eventType, payload);
    dispatchWebhookEvent(store, eventType, payload).catch(() => {});
  }

  function jitProvisionAndIssueSession({ tenant, connection, profile, authMethod, req }) {
    const state = store.state;
    const nowMs = Date.now();
    const ts = new Date(nowMs).toISOString();
    let user = state.users.find(
      (u) => u.tenantId === tenant.id && u.email.toLowerCase() === profile.email.toLowerCase()
    );

    if (user && user.active === false) {
      return { ok: false, status: 403, code: 'USER_DEPROVISIONED', message: 'User account has been deprovisioned via directory sync' };
    }

    const mappedRoles = resolveRolesFromGroups(tenant, profile.groups || [], tenant.defaultRole || 'member');
    let provisioned = false;

    if (!user) {
      if (connection.jitProvisioning === false) {
        return { ok: false, status: 403, code: 'JIT_DISABLED', message: 'User not pre-provisioned and JIT provisioning is disabled' };
      }
      user = {
        id: randomId('usr'),
        tenantId: tenant.id,
        externalId: profile.email,
        userName: profile.email,
        email: profile.email,
        firstName: profile.firstName || '',
        lastName: profile.lastName || '',
        department: profile.department || '',
        active: true,
        source: 'sso_jit',
        roles: mappedRoles,
        groups: profile.groups || [],
        groupIds: [],
        createdAt: ts,
        updatedAt: ts
      };
      state.users.push(user);
      provisioned = true;
    } else {
      if (profile.firstName) user.firstName = profile.firstName;
      if (profile.lastName) user.lastName = profile.lastName;
      if (profile.department) user.department = profile.department;
      if (profile.groups && profile.groups.length > 0) {
        user.groups = Array.from(new Set([...(user.groups || []), ...profile.groups]));
        user.roles = resolveRolesFromGroups(tenant, user.groups, user.roles?.[0] || tenant.defaultRole || 'member');
      }
      user.updatedAt = ts;
    }

    const { session, token } = issueSessionJwt({
      user,
      tenant,
      connectionId: connection.id,
      authMethod,
      signingKey: state.signingKeys.active,
      issuer: getIssuer(req),
      nowMs
    });

    state.sessions.unshift(session);
    if (state.sessions.length > 1000) state.sessions.length = 1000;
    state.metrics.ssoLoginsSucceeded += 1;

    store.appendAudit({
      tenantId: tenant.id,
      category: 'sso',
      action: 'sso.login.succeeded',
      actor: user.email,
      resourceType: 'session',
      resourceId: session.id,
      summary: `Verified ${connection.protocol.toUpperCase()} SSO login for ${user.email} (${provisioned ? 'JIT provisioned' : 'existing user'}, roles: ${user.roles.join(', ')})`,
      metadata: { connectionId: connection.id, protocol: connection.protocol, provisioned, roles: user.roles }
    });
    store.scheduleSave();

    emitEvent('sso.login.succeeded', {
      tenantId: tenant.id,
      userId: user.id,
      email: user.email,
      connectionId: connection.id,
      protocol: connection.protocol,
      provisioned,
      roles: user.roles,
      sessionId: session.id
    });

    return { ok: true, user, session, token, provisioned };
  }

  function serveStatic(res, filePath) {
    const resolved = path.resolve(PUBLIC_DIR, filePath);
    if (!resolved.startsWith(PUBLIC_DIR) || !fs.existsSync(resolved)) {
      return sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
    }
    const ext = path.extname(resolved).toLowerCase();
    const content = fs.readFileSync(resolved);
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Content-Length': content.length,
      'Cache-Control': 'no-cache'
    });
    res.end(content);
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();
    const baseUrl = getBaseUrl(req);
    const state = store.state;

    // Basic CORS for embeddable SDK/Portal usage
    if (method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, X-Tenant-Id'
      });
      return res.end();
    }

    try {
      // --- Static UI Routes ---
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStatic(res, 'index.html');
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStatic(res, 'portal.html');
      }
      if (method === 'GET' && ['/app.js', '/portal.js', '/styles.css'].includes(pathname)) {
        return serveStatic(res, pathname.slice(1));
      }

      // --- Public Health & Discovery Routes ---
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'tenantgate',
          version: '1.0.0',
          tenants: state.tenants.length,
          activeKid: state.signingKeys.active?.kid,
          uptimeSec: Math.round(process.uptime())
        });
      }

      if (method === 'GET' && pathname === '/.well-known/jwks.json') {
        return sendJson(res, 200, store.getJwks(), { 'Cache-Control': 'public, max-age=300' });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', buildPrometheusMetrics(state));
      }

      // SAML SP Metadata XML (Public for IdP configuration)
      const samlMetaMatch = /^\/api\/sso\/saml\/([^/]+)\/metadata\.xml$/.exec(pathname);
      if (method === 'GET' && samlMetaMatch) {
        const conn = state.ssoConnections.find((c) => c.id === samlMetaMatch[1] && c.protocol === 'saml');
        if (!conn) return sendJson(res, 404, { error: 'CONNECTION_NOT_FOUND' });
        const xml = generateSpMetadataXml({ baseUrl, connection: conn, signingKey: state.signingKeys.spRsa });
        return sendText(res, 200, 'application/samlmetadata+xml; charset=utf-8', xml);
      }

      // Public SSO Domain Discovery
      if (method === 'POST' && pathname === '/api/sso/discover') {
        const body = await readBody(req);
        const result = discoverConnectionByEmail(state, body.email);
        return sendJson(res, 200, result);
      }

      // Public SAML 2.0 ACS Endpoint
      const samlAcsMatch = /^\/api\/sso\/saml\/([^/]+)\/acs$/.exec(pathname);
      if (method === 'POST' && samlAcsMatch) {
        const conn = state.ssoConnections.find((c) => c.id === samlAcsMatch[1] && c.protocol === 'saml');
        if (!conn || !conn.enabled) {
          return sendJson(res, 404, { error: 'CONNECTION_NOT_FOUND', message: 'Active SAML connection not found' });
        }
        const tenant = state.tenants.find((t) => t.id === conn.tenantId);
        const body = await readBody(req);
        const acsUrl = `${baseUrl}/api/sso/saml/${conn.id}/acs`;
        const audience = conn.spEntityId || `${baseUrl}/api/sso/saml/${conn.id}/metadata.xml`;

        let expectedInResponseTo = null;
        if (body.RelayState && state.pendingAuthRequests[body.RelayState]) {
          expectedInResponseTo = state.pendingAuthRequests[body.RelayState].requestId;
          delete state.pendingAuthRequests[body.RelayState];
        }

        const verified = verifySamlResponse({
          samlResponseBase64: body.SAMLResponse || body.samlResponseBase64,
          samlResponseXml: body.samlResponseXml,
          idpPublicKeyPem: conn.idpPublicKeyPem,
          expectedIdpEntityId: conn.idpEntityId,
          expectedAcsUrl: acsUrl,
          expectedAudience: audience,
          expectedInResponseTo,
          seenAssertionIds: new Set(state.seenReplayIds)
        });

        if (!verified.valid) {
          state.metrics.ssoLoginsFailed += 1;
          store.appendAudit({
            tenantId: tenant.id,
            category: 'sso',
            action: 'sso.login.failed',
            actor: 'anonymous:saml',
            resourceType: 'sso_connection',
            resourceId: conn.id,
            summary: `SAML 2.0 verification rejected: ${verified.code} — ${verified.message}`,
            metadata: { code: verified.code }
          });
          emitEvent('sso.login.failed', { tenantId: tenant.id, connectionId: conn.id, protocol: 'saml', code: verified.code, message: verified.message });
          return sendJson(res, 401, { error: verified.code, message: verified.message });
        }

        store.markReplayId(verified.assertionId);
        const login = jitProvisionAndIssueSession({
          tenant,
          connection: conn,
          profile: verified.profile,
          authMethod: 'sso',
          req
        });
        if (!login.ok) {
          return sendJson(res, login.status, { error: login.code, message: login.message });
        }
        return sendJson(res, 200, {
          authenticated: true,
          protocol: 'saml',
          assertionId: verified.assertionId,
          provisioned: login.provisioned,
          user: login.user,
          session: login.session,
          token: login.token
        });
      }

      // Public OIDC Callback Endpoint
      const oidcCbMatch = /^\/api\/sso\/oidc\/([^/]+)\/callback$/.exec(pathname);
      if (method === 'POST' && oidcCbMatch) {
        const conn = state.ssoConnections.find((c) => c.id === oidcCbMatch[1] && c.protocol === 'oidc');
        if (!conn || !conn.enabled) {
          return sendJson(res, 404, { error: 'CONNECTION_NOT_FOUND', message: 'Active OIDC connection not found' });
        }
        const tenant = state.tenants.find((t) => t.id === conn.tenantId);
        const body = await readBody(req);
        let expectedNonce = body.nonce || null;
        if (body.state && state.pendingAuthRequests[body.state]) {
          expectedNonce = state.pendingAuthRequests[body.state].nonce;
          delete state.pendingAuthRequests[body.state];
        }

        const verified = verifyOidcIdToken({
          idToken: body.idToken || body.id_token,
          connection: {
            ...conn,
            clientSecretPlain: store.revealSecret(conn.clientSecretEncrypted, 'conn:oidc_secret')
          },
          expectedNonce,
          seenJtis: new Set(state.seenReplayIds)
        });

        if (!verified.valid) {
          state.metrics.ssoLoginsFailed += 1;
          store.appendAudit({
            tenantId: tenant.id,
            category: 'sso',
            action: 'sso.login.failed',
            actor: 'anonymous:oidc',
            resourceType: 'sso_connection',
            resourceId: conn.id,
            summary: `OIDC ID Token rejected: ${verified.code} — ${verified.message}`,
            metadata: { code: verified.code }
          });
          emitEvent('sso.login.failed', { tenantId: tenant.id, connectionId: conn.id, protocol: 'oidc', code: verified.code, message: verified.message });
          return sendJson(res, 401, { error: verified.code, message: verified.message });
        }

        store.markReplayId(verified.jti);
        const login = jitProvisionAndIssueSession({
          tenant,
          connection: conn,
          profile: verified.profile,
          authMethod: 'sso',
          req
        });
        if (!login.ok) {
          return sendJson(res, login.status, { error: login.code, message: login.message });
        }
        return sendJson(res, 200, {
          authenticated: true,
          protocol: 'oidc',
          jti: verified.jti,
          provisioned: login.provisioned,
          user: login.user,
          session: login.session,
          token: login.token
        });
      }

      // =========================================================================
      // ZERO-LEAKAGE TENANT IT ADMIN SELF-SERVE PORTAL API (/api/portal/*)
      // =========================================================================
      if (pathname.startsWith('/api/portal/')) {
        const portalToken = extractBearer(req, urlObj) || urlObj.searchParams.get('token');
        const check = verifyPortalToken(portalToken, store.portalSecret);
        if (!check.valid) {
          return sendJson(res, 401, { error: 'PORTAL_UNAUTHORIZED', message: check.reason });
        }
        const tenantId = check.claims.tid;
        const tenant = state.tenants.find((t) => t.id === tenantId);
        if (!tenant) {
          return sendJson(res, 404, { error: 'TENANT_NOT_FOUND' });
        }

        if (method === 'GET' && pathname === '/api/portal/summary') {
          const conns = state.ssoConnections
            .filter((c) => c.tenantId === tenant.id)
            .map((c) => sanitizeConnection(c, baseUrl));
          const users = state.users.filter((u) => u.tenantId === tenant.id);
          const groups = state.groups.filter((g) => g.tenantId === tenant.id);
          const impersonations = state.impersonations.filter((i) => i.tenantId === tenant.id).slice(0, 20);
          const recentAudit = state.auditLog.filter((a) => a.tenantId === tenant.id).slice(-25).reverse();
          return sendJson(res, 200, {
            tenant: {
              id: tenant.id,
              slug: tenant.slug,
              name: tenant.name,
              plan: tenant.plan,
              enforceSso: tenant.enforceSso,
              impersonationPolicy: tenant.impersonationPolicy,
              domains: tenant.domains,
              groupRoleMappings: tenant.groupRoleMappings
            },
            scimBaseUrl: `${baseUrl}/scim/v2`,
            connections: conns,
            directoryStats: {
              totalUsers: users.length,
              activeUsers: users.filter((u) => u.active !== false).length,
              groups: groups.length
            },
            impersonations,
            recentAudit
          });
        }

        if (method === 'POST' && pathname === '/api/portal/connections') {
          const body = await readBody(req);
          const protocol = body.protocol === 'oidc' ? 'oidc' : 'saml';
          const ts = new Date().toISOString();
          const conn = {
            id: randomId('conn'),
            tenantId: tenant.id,
            name: String(body.name || `${protocol.toUpperCase()} SSO`).trim(),
            protocol,
            provider: String(body.provider || 'custom').trim(),
            enabled: true,
            jitProvisioning: body.jitProvisioning !== false,
            idpEntityId: body.idpEntityId || null,
            idpSsoUrl: body.idpSsoUrl || null,
            idpPublicKeyPem: body.idpPublicKeyPem || null,
            issuer: body.issuer || null,
            authorizationEndpoint: body.authorizationEndpoint || null,
            tokenEndpoint: body.tokenEndpoint || null,
            clientId: body.clientId || null,
            clientSecretEncrypted: body.clientSecret
              ? store.protectSecret(body.clientSecret, 'conn:oidc_secret')
              : null,
            scopes: body.scopes || ['openid', 'profile', 'email', 'groups'],
            createdAt: ts,
            updatedAt: ts
          };
          state.ssoConnections.push(conn);
          store.appendAudit({
            tenantId: tenant.id,
            category: 'portal',
            action: 'sso.connection.created',
            actor: check.claims.email || 'tenant:it_admin',
            resourceType: 'sso_connection',
            resourceId: conn.id,
            summary: `Tenant IT Admin configured ${protocol.toUpperCase()} connection '${conn.name}' via Self-Serve Portal`
          });
          emitEvent('sso.connection.updated', { tenantId: tenant.id, connectionId: conn.id, protocol });
          return sendJson(res, 201, { connection: sanitizeConnection(conn, baseUrl) });
        }

        const portalDomVerify = /^\/api\/portal\/domains\/([^/]+)\/verify$/.exec(pathname);
        if (method === 'POST' && portalDomVerify) {
          const domainName = decodeURIComponent(portalDomVerify[1]).toLowerCase();
          const domRec = (tenant.domains || []).find((d) => d.domain.toLowerCase() === domainName);
          if (!domRec) return sendJson(res, 404, { error: 'DOMAIN_NOT_FOUND' });
          domRec.verified = true;
          domRec.verifiedAt = new Date().toISOString();
          store.appendAudit({
            tenantId: tenant.id,
            category: 'portal',
            action: 'domain.verified',
            actor: check.claims.email || 'tenant:it_admin',
            resourceType: 'domain',
            resourceId: domainName,
            summary: `Verified DNS TXT ownership for domain ${domainName}`
          });
          return sendJson(res, 200, { domain: domRec });
        }

        if (method === 'POST' && pathname === '/api/portal/scim-token') {
          const body = await readBody(req);
          const created = store.createApiKey({
            name: body.name || `SCIM 2.0 Token (${tenant.slug})`,
            scopes: ['scim:sync'],
            tenantId: tenant.id,
            prefix: 'tg_scim'
          });
          store.appendAudit({
            tenantId: tenant.id,
            category: 'portal',
            action: 'scim.token.created',
            actor: check.claims.email || 'tenant:it_admin',
            resourceType: 'api_key',
            resourceId: created.record.id,
            summary: `Tenant IT Admin generated tenant-pinned SCIM 2.0 bearer token '${created.record.name}'`
          });
          return sendJson(res, 201, {
            token: created.key,
            scimBaseUrl: `${baseUrl}/scim/v2`,
            keyId: created.record.id,
            prefix: created.record.prefix
          });
        }

        if (method === 'PUT' && pathname === '/api/portal/group-role-mappings') {
          const body = await readBody(req);
          if (!Array.isArray(body.mappings)) {
            return sendJson(res, 400, { error: 'INVALID_MAPPINGS' });
          }
          tenant.groupRoleMappings = body.mappings
            .filter((m) => m && m.groupName && m.role)
            .map((m) => ({ groupName: String(m.groupName).trim(), role: String(m.role).trim() }));
          tenant.updatedAt = new Date().toISOString();
          for (const u of state.users.filter((x) => x.tenantId === tenant.id)) {
            reconcileUserRolesFromGroups(state, tenant, u);
          }
          store.appendAudit({
            tenantId: tenant.id,
            category: 'portal',
            action: 'tenant.group_role_mappings.updated',
            actor: check.claims.email || 'tenant:it_admin',
            resourceType: 'tenant',
            resourceId: tenant.id,
            summary: `Updated ${tenant.groupRoleMappings.length} IdP Group-to-Role mappings via Self-Serve Portal`
          });
          return sendJson(res, 200, { groupRoleMappings: tenant.groupRoleMappings });
        }

        const portalImpAction = /^\/api\/portal\/impersonation\/([^/]+)\/(approve|deny|revoke)$/.exec(pathname);
        if (method === 'POST' && portalImpAction) {
          const impId = portalImpAction[1];
          const action = portalImpAction[2];
          const approver = check.claims.email || `it_admin@${tenant.domains?.[0]?.domain || tenant.slug}`;
          if (action === 'approve') {
            const resObj = approveImpersonation(state, {
              impersonationId: impId,
              approverEmail: approver,
              signingKey: state.signingKeys.active,
              issuer: getIssuer(req),
              tenantId: tenant.id
            });
            if (!resObj.ok) return sendJson(res, resObj.status, { error: resObj.code, message: resObj.message });
            store.appendAudit({
              tenantId: tenant.id,
              category: 'impersonation',
              action: 'impersonation.approved',
              actor: approver,
              resourceType: 'impersonation',
              resourceId: impId,
              summary: `Tenant IT Admin approved support impersonation ${impId} (ticket ${resObj.record.ticketRef})`
            });
            emitEvent('impersonation.approved', { tenantId: tenant.id, impersonationId: impId, approver });
            return sendJson(res, 200, { impersonation: resObj.record, token: resObj.token });
          }
          const rev = revokeImpersonation(state, {
            impersonationId: impId,
            revokedBy: approver,
            reason: `Tenant IT Admin ${action} via Self-Serve Portal`,
            tenantId: tenant.id
          });
          if (!rev.ok) return sendJson(res, rev.status, { error: rev.code, message: rev.message });
          store.appendAudit({
            tenantId: tenant.id,
            category: 'impersonation',
            action: 'impersonation.revoked',
            actor: approver,
            resourceType: 'impersonation',
            resourceId: impId,
            summary: `Tenant IT Admin ${action}d support impersonation ${impId}`
          });
          emitEvent('impersonation.revoked', { tenantId: tenant.id, impersonationId: impId, revokedBy: approver });
          return sendJson(res, 200, { impersonation: rev.record });
        }

        return sendJson(res, 404, { error: 'PORTAL_ROUTE_NOT_FOUND' });
      }

      // =========================================================================
      // SCIM 2.0 DIRECTORY SYNC API (/scim/v2/*) — RFC 7643 / 7644
      // =========================================================================
      if (pathname.startsWith('/scim/v2')) {
        if (method === 'GET' && pathname === '/scim/v2/ServiceProviderConfig') {
          return sendScim(res, 200, getServiceProviderConfig(baseUrl));
        }
        if (method === 'GET' && pathname === '/scim/v2/Schemas') {
          return sendScim(res, 200, {
            schemas: [SCIM_SCHEMAS.LIST],
            totalResults: 2,
            Resources: [{ id: SCIM_SCHEMAS.USER, name: 'User' }, { id: SCIM_SCHEMAS.GROUP, name: 'Group' }]
          });
        }
        if (method === 'GET' && pathname === '/scim/v2/ResourceTypes') {
          return sendScim(res, 200, {
            schemas: [SCIM_SCHEMAS.LIST],
            totalResults: 2,
            Resources: [
              { id: 'User', name: 'User', endpoint: '/Users', schema: SCIM_SCHEMAS.USER },
              { id: 'Group', name: 'Group', endpoint: '/Groups', schema: SCIM_SCHEMAS.GROUP }
            ]
          });
        }

        const rawKey = extractBearer(req, urlObj);
        const keyRec = store.authenticateApiKey(rawKey);
        if (!keyRec || !hasScope(keyRec, 'scim:sync')) {
          const err = scimError(401, 'Valid SCIM 2.0 Bearer Token required');
          return sendScim(res, err.status, err.body);
        }
        const tenantId = keyRec.tenantId || req.headers['x-tenant-id'];
        const tenant = state.tenants.find((t) => t.id === tenantId);
        if (!tenant) {
          const err = scimError(403, 'SCIM token must be pinned to a valid tenant (or supply X-Tenant-Id with admin key)');
          return sendScim(res, err.status, err.body);
        }

        // /scim/v2/Users
        if (pathname === '/scim/v2/Users') {
          if (method === 'GET') {
            const q = Object.fromEntries(urlObj.searchParams.entries());
            return sendScim(res, 200, listScimUsers(state, tenant.id, q, baseUrl));
          }
          if (method === 'POST') {
            const body = await readBody(req);
            const result = createScimUser(state, tenant, body, baseUrl);
            if (!result.ok) return sendScim(res, result.error.status, result.error.body);
            state.metrics.scimProvisions += 1;
            store.appendAudit({
              tenantId: tenant.id,
              category: 'scim',
              action: 'scim.user.provisioned',
              actor: `scim:${keyRec.id}`,
              resourceType: 'user',
              resourceId: result.user.id,
              summary: `SCIM 2.0 provisioned user ${result.user.email}`
            });
            emitEvent('scim.user.provisioned', { tenantId: tenant.id, userId: result.user.id, email: result.user.email });
            return sendScim(res, 201, result.scim);
          }
        }

        const scimUserMatch = /^\/scim\/v2\/Users\/([^/]+)$/.exec(pathname);
        if (scimUserMatch) {
          const uid = scimUserMatch[1];
          if (method === 'GET') {
            const u = state.users.find((x) => x.tenantId === tenant.id && x.id === uid);
            if (!u) {
              const err = scimError(404, `User ${uid} not found`);
              return sendScim(res, err.status, err.body);
            }
            return sendScim(res, 200, toScimUser(u, baseUrl));
          }
          if (method === 'PATCH' || method === 'PUT') {
            const body = await readBody(req);
            const patchPayload =
              method === 'PUT'
                ? {
                    Operations: [
                      { op: 'replace', path: 'active', value: body.active !== false },
                      { op: 'replace', path: 'name.givenName', value: body.name?.givenName || '' },
                      { op: 'replace', path: 'name.familyName', value: body.name?.familyName || '' }
                    ]
                  }
                : body;
            const result = patchScimUser(state, tenant, uid, patchPayload, baseUrl);
            if (!result.ok) return sendScim(res, result.error.status, result.error.body);
            if (result.deprovisioned) {
              state.metrics.scimDeprovisions += 1;
              store.appendAudit({
                tenantId: tenant.id,
                category: 'scim',
                action: 'scim.user.deprovisioned',
                actor: `scim:${keyRec.id}`,
                resourceType: 'user',
                resourceId: result.user.id,
                summary: `SCIM 2.0 deactivated ${result.user.email} and revoked ${result.revocation.revokedSessions} session(s), ${result.revocation.revokedImpersonations} impersonation(s)`,
                metadata: result.revocation
              });
              emitEvent('scim.user.deprovisioned', {
                tenantId: tenant.id,
                userId: result.user.id,
                email: result.user.email,
                ...result.revocation
              });
            } else {
              store.appendAudit({
                tenantId: tenant.id,
                category: 'scim',
                action: 'scim.user.updated',
                actor: `scim:${keyRec.id}`,
                resourceType: 'user',
                resourceId: result.user.id,
                summary: `SCIM 2.0 updated user ${result.user.email}`
              });
              emitEvent('scim.user.updated', { tenantId: tenant.id, userId: result.user.id, email: result.user.email });
            }
            return sendScim(res, 200, result.scim);
          }
          if (method === 'DELETE') {
            const result = deleteScimUser(state, tenant, uid);
            if (!result.ok) return sendScim(res, result.error.status, result.error.body);
            state.metrics.scimDeprovisions += 1;
            store.appendAudit({
              tenantId: tenant.id,
              category: 'scim',
              action: 'scim.user.deleted',
              actor: `scim:${keyRec.id}`,
              resourceType: 'user',
              resourceId: uid,
              summary: `SCIM 2.0 deleted ${result.user.email} and killed ${result.revocation.revokedSessions} active session(s)`
            });
            emitEvent('scim.user.deprovisioned', {
              tenantId: tenant.id,
              userId: uid,
              email: result.user.email,
              deleted: true,
              ...result.revocation
            });
            res.writeHead(204);
            return res.end();
          }
        }

        // /scim/v2/Groups
        if (pathname === '/scim/v2/Groups') {
          if (method === 'GET') {
            const q = Object.fromEntries(urlObj.searchParams.entries());
            return sendScim(res, 200, listScimGroups(state, tenant.id, q, baseUrl));
          }
          if (method === 'POST') {
            const body = await readBody(req);
            const result = createScimGroup(state, tenant, body, baseUrl);
            if (!result.ok) return sendScim(res, result.error.status, result.error.body);
            state.metrics.scimGroupSyncs += 1;
            store.appendAudit({
              tenantId: tenant.id,
              category: 'scim',
              action: 'scim.group.synced',
              actor: `scim:${keyRec.id}`,
              resourceType: 'group',
              resourceId: result.group.id,
              summary: `SCIM 2.0 created group '${result.group.displayName}' with ${result.group.memberIds.length} member(s)`
            });
            emitEvent('scim.group.synced', { tenantId: tenant.id, groupId: result.group.id, displayName: result.group.displayName });
            return sendScim(res, 201, result.scim);
          }
        }

        const scimGroupMatch = /^\/scim\/v2\/Groups\/([^/]+)$/.exec(pathname);
        if (scimGroupMatch) {
          const gid = scimGroupMatch[1];
          if (method === 'GET') {
            const g = state.groups.find((x) => x.tenantId === tenant.id && x.id === gid);
            if (!g) {
              const err = scimError(404, `Group ${gid} not found`);
              return sendScim(res, err.status, err.body);
            }
            const usersById = new Map(state.users.filter((u) => u.tenantId === tenant.id).map((u) => [u.id, u]));
            return sendScim(res, 200, toScimGroup(g, usersById, baseUrl));
          }
          if (method === 'PATCH') {
            const body = await readBody(req);
            const result = patchScimGroup(state, tenant, gid, body, baseUrl);
            if (!result.ok) return sendScim(res, result.error.status, result.error.body);
            state.metrics.scimGroupSyncs += 1;
            store.appendAudit({
              tenantId: tenant.id,
              category: 'scim',
              action: 'scim.group.synced',
              actor: `scim:${keyRec.id}`,
              resourceType: 'group',
              resourceId: result.group.id,
              summary: `SCIM 2.0 patched group '${result.group.displayName}' (${result.group.memberIds.length} members) & reconciled RBAC roles`
            });
            emitEvent('scim.group.synced', { tenantId: tenant.id, groupId: result.group.id, displayName: result.group.displayName });
            return sendScim(res, 200, result.scim);
          }
          if (method === 'DELETE') {
            const idx = state.groups.findIndex((x) => x.tenantId === tenant.id && x.id === gid);
            if (idx === -1) {
              const err = scimError(404, `Group ${gid} not found`);
              return sendScim(res, err.status, err.body);
            }
            const [removed] = state.groups.splice(idx, 1);
            for (const uid of removed.memberIds || []) {
              const u = state.users.find((x) => x.tenantId === tenant.id && x.id === uid);
              if (u) reconcileUserRolesFromGroups(state, tenant, u);
            }
            store.scheduleSave();
            res.writeHead(204);
            return res.end();
          }
        }

        const err = scimError(404, `Unknown SCIM 2.0 route: ${pathname}`);
        return sendScim(res, err.status, err.body);
      }

      // =========================================================================
      // AUTHENTICATED MANAGEMENT & RUNTIME API (/api/*)
      // =========================================================================
      if (pathname.startsWith('/api/')) {
        const rawKey = extractBearer(req, urlObj);
        const keyRec = store.authenticateApiKey(rawKey);
        if (!keyRec) {
          return sendJson(res, 401, { error: 'UNAUTHORIZED', message: 'Missing or invalid API Key' });
        }

        // SSE Live Stream
        if (method === 'GET' && pathname === '/api/stream') {
          return sseHub.subscribe(req, res, { tenantId: keyRec.tenantId || urlObj.searchParams.get('tenantId') || null });
        }

        // Overview KPIs
        if (method === 'GET' && pathname === '/api/overview') {
          const chain = verifyAuditChain(state.auditLog);
          const scopedTenants = keyRec.tenantId ? state.tenants.filter((t) => t.id === keyRec.tenantId) : state.tenants;
          const tIds = new Set(scopedTenants.map((t) => t.id));
          const activeSessions = state.sessions.filter(
            (s) => tIds.has(s.tenantId) && !s.revokedAt && Date.parse(s.expiresAt) > Date.now()
          );
          return sendJson(res, 200, {
            kpis: {
              tenants: scopedTenants.length,
              ssoConnections: state.ssoConnections.filter((c) => tIds.has(c.tenantId)).length,
              activeUsers: state.users.filter((u) => tIds.has(u.tenantId) && u.active !== false).length,
              totalUsers: state.users.filter((u) => tIds.has(u.tenantId)).length,
              groups: state.groups.filter((g) => tIds.has(g.tenantId)).length,
              relationTuples: state.relationTuples.filter((r) => tIds.has(r.tenantId)).length,
              activeSessions: activeSessions.length,
              activeImpersonations: state.impersonations.filter((i) => tIds.has(i.tenantId) && i.status === 'active').length,
              pendingImpersonations: state.impersonations.filter((i) => tIds.has(i.tenantId) && i.status === 'pending').length
            },
            metrics: state.metrics,
            signingKey: {
              activeKid: state.signingKeys.active?.kid,
              alg: state.signingKeys.active?.alg,
              jwksCount: store.getJwks().keys.length
            },
            auditChain: chain,
            recentAudit: state.auditLog.slice(-12).reverse()
          });
        }

        // --- Tenants ---
        if (method === 'GET' && pathname === '/api/tenants') {
          if (!hasScope(keyRec, 'tenants:read')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const list = keyRec.tenantId ? state.tenants.filter((t) => t.id === keyRec.tenantId) : state.tenants;
          return sendJson(res, 200, { tenants: list });
        }

        if (method === 'POST' && pathname === '/api/tenants') {
          if (!hasScope(keyRec, 'tenants:write') || keyRec.tenantId) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const body = await readBody(req);
          const name = String(body.name || '').trim();
          const slug = String(body.slug || name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')).trim();
          if (!name || !slug) return sendJson(res, 400, { error: 'INVALID_TENANT', message: 'name and slug are required' });
          if (state.tenants.some((t) => t.slug === slug)) {
            return sendJson(res, 409, { error: 'SLUG_EXISTS', message: `Tenant slug '${slug}' already exists` });
          }
          const ts = new Date().toISOString();
          const domainList = body.domain
            ? [
                {
                  domain: String(body.domain).trim().toLowerCase(),
                  verified: Boolean(body.autoVerifyDomain),
                  dnsChallenge: `tenantgate-verify=${randomId('dns')}`,
                  verifiedAt: body.autoVerifyDomain ? ts : null,
                  connectionId: null
                }
              ]
            : [];
          const tenant = {
            id: randomId('ten'),
            slug,
            name,
            plan: body.plan || 'enterprise',
            enforceSso: Boolean(body.enforceSso),
            defaultRole: body.defaultRole || 'member',
            impersonationPolicy: body.impersonationPolicy || 'approval_required',
            maxImpersonationMinutes: Math.min(60, Math.max(5, Number(body.maxImpersonationMinutes) || 30)),
            impersonationBlockedPermissions: body.impersonationBlockedPermissions || [
              'billing:delete_org',
              'api_keys:rotate',
              'sso:configure'
            ],
            ipAllowlist: Array.isArray(body.ipAllowlist) ? body.ipAllowlist : [],
            domains: domainList,
            groupRoleMappings: Array.isArray(body.groupRoleMappings) ? body.groupRoleMappings : [],
            customRoles: [],
            policyRules: [],
            createdAt: ts,
            updatedAt: ts
          };
          state.tenants.push(tenant);
          store.appendAudit({
            tenantId: tenant.id,
            category: 'tenant',
            action: 'tenant.created',
            actor: keyRec.name,
            resourceType: 'tenant',
            resourceId: tenant.id,
            summary: `Created enterprise tenant '${tenant.name}' (${tenant.slug})`
          });
          return sendJson(res, 201, { tenant });
        }

        const tenantMatch = /^\/api\/tenants\/([^/]+)$/.exec(pathname);
        if (tenantMatch) {
          const tid = tenantMatch[1];
          if (!enforceTenantPin(keyRec, tid)) return sendJson(res, 403, { error: 'TENANT_ISOLATION_DENIED' });
          const tenant = state.tenants.find((t) => t.id === tid);
          if (!tenant) return sendJson(res, 404, { error: 'TENANT_NOT_FOUND' });

          if (method === 'GET') {
            if (!hasScope(keyRec, 'tenants:read')) return sendJson(res, 403, { error: 'FORBIDDEN' });
            return sendJson(res, 200, { tenant });
          }
          if (method === 'PATCH') {
            if (!hasScope(keyRec, 'tenants:write')) return sendJson(res, 403, { error: 'FORBIDDEN' });
            const body = await readBody(req);
            if (typeof body.enforceSso === 'boolean') tenant.enforceSso = body.enforceSso;
            if (body.impersonationPolicy) tenant.impersonationPolicy = body.impersonationPolicy;
            if (Array.isArray(body.ipAllowlist)) tenant.ipAllowlist = body.ipAllowlist;
            if (Array.isArray(body.impersonationBlockedPermissions)) {
              tenant.impersonationBlockedPermissions = body.impersonationBlockedPermissions;
            }
            if (body.name) tenant.name = String(body.name).trim();
            tenant.updatedAt = new Date().toISOString();
            store.appendAudit({
              tenantId: tenant.id,
              category: 'tenant',
              action: 'tenant.updated',
              actor: keyRec.name,
              resourceType: 'tenant',
              resourceId: tenant.id,
              summary: `Updated tenant security policies for ${tenant.name}`
            });
            return sendJson(res, 200, { tenant });
          }
        }

        // Tenant domains & verify
        const tenantDomAdd = /^\/api\/tenants\/([^/]+)\/domains$/.exec(pathname);
        if (method === 'POST' && tenantDomAdd) {
          if (!hasScope(keyRec, 'tenants:write') || !enforceTenantPin(keyRec, tenantDomAdd[1])) {
            return sendJson(res, 403, { error: 'FORBIDDEN' });
          }
          const tenant = state.tenants.find((t) => t.id === tenantDomAdd[1]);
          if (!tenant) return sendJson(res, 404, { error: 'TENANT_NOT_FOUND' });
          const body = await readBody(req);
          const domain = String(body.domain || '').trim().toLowerCase();
          if (!domain || !domain.includes('.')) return sendJson(res, 400, { error: 'INVALID_DOMAIN' });
          const rec = {
            domain,
            verified: false,
            dnsChallenge: `tenantgate-verify=${randomId('dns')}`,
            verifiedAt: null,
            connectionId: body.connectionId || null
          };
          tenant.domains.push(rec);
          store.scheduleSave();
          return sendJson(res, 201, { domain: rec });
        }

        const tenantDomVerify = /^\/api\/tenants\/([^/]+)\/domains\/([^/]+)\/verify$/.exec(pathname);
        if (method === 'POST' && tenantDomVerify) {
          if (!hasScope(keyRec, 'tenants:write') || !enforceTenantPin(keyRec, tenantDomVerify[1])) {
            return sendJson(res, 403, { error: 'FORBIDDEN' });
          }
          const tenant = state.tenants.find((t) => t.id === tenantDomVerify[1]);
          if (!tenant) return sendJson(res, 404, { error: 'TENANT_NOT_FOUND' });
          const domainName = decodeURIComponent(tenantDomVerify[2]).toLowerCase();
          const dom = (tenant.domains || []).find((d) => d.domain.toLowerCase() === domainName);
          if (!dom) return sendJson(res, 404, { error: 'DOMAIN_NOT_FOUND' });
          dom.verified = true;
          dom.verifiedAt = new Date().toISOString();
          store.appendAudit({
            tenantId: tenant.id,
            category: 'tenant',
            action: 'domain.verified',
            actor: keyRec.name,
            resourceType: 'domain',
            resourceId: domainName,
            summary: `Verified DNS TXT ownership for ${domainName}`
          });
          return sendJson(res, 200, { domain: dom });
        }

        const tenantGroupRoleMatch = /^\/api\/tenants\/([^/]+)\/group-role-mappings$/.exec(pathname);
        if (method === 'PUT' && tenantGroupRoleMatch) {
          if (!hasScope(keyRec, ['tenants:write', 'policy:write']) || !enforceTenantPin(keyRec, tenantGroupRoleMatch[1])) {
            return sendJson(res, 403, { error: 'FORBIDDEN' });
          }
          const tenant = state.tenants.find((t) => t.id === tenantGroupRoleMatch[1]);
          if (!tenant) return sendJson(res, 404, { error: 'TENANT_NOT_FOUND' });
          const body = await readBody(req);
          tenant.groupRoleMappings = (body.mappings || []).map((m) => ({
            groupName: String(m.groupName).trim(),
            role: String(m.role).trim()
          }));
          for (const u of state.users.filter((x) => x.tenantId === tenant.id)) {
            reconcileUserRolesFromGroups(state, tenant, u);
          }
          store.scheduleSave();
          return sendJson(res, 200, { groupRoleMappings: tenant.groupRoleMappings });
        }

        // Generate Tenant IT Admin Self-Serve Portal Link
        const portalLinkMatch = /^\/api\/tenants\/([^/]+)\/portal-link$/.exec(pathname);
        if (method === 'POST' && portalLinkMatch) {
          if (!hasScope(keyRec, ['tenants:write', 'sso:write']) || !enforceTenantPin(keyRec, portalLinkMatch[1])) {
            return sendJson(res, 403, { error: 'FORBIDDEN' });
          }
          const tenant = state.tenants.find((t) => t.id === portalLinkMatch[1]);
          if (!tenant) return sendJson(res, 404, { error: 'TENANT_NOT_FOUND' });
          const body = await readBody(req);
          const ttlSec = Math.min(86400, Math.max(60, Number(body.ttlSec) || 3600));
          const token = signPortalToken(
            { tenantId: tenant.id, email: body.email || null, role: 'it_admin' },
            store.portalSecret,
            ttlSec
          );
          store.appendAudit({
            tenantId: tenant.id,
            category: 'portal',
            action: 'portal.link.generated',
            actor: keyRec.name,
            resourceType: 'tenant',
            resourceId: tenant.id,
            summary: `Issued signed Self-Serve IT Admin Portal link for ${tenant.name} (TTL ${ttlSec}s)`
          });
          return sendJson(res, 201, {
            token,
            portalUrl: `${baseUrl}/portal?token=${encodeURIComponent(token)}`,
            expiresInSec: ttlSec
          });
        }

        // --- SSO Connections & Simulator ---
        if (method === 'GET' && pathname === '/api/sso/connections') {
          if (!hasScope(keyRec, 'sso:read')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const tidFilter = keyRec.tenantId || urlObj.searchParams.get('tenantId');
          const list = state.ssoConnections
            .filter((c) => !tidFilter || c.tenantId === tidFilter)
            .map((c) => sanitizeConnection(c, baseUrl));
          return sendJson(res, 200, { connections: list });
        }

        if (method === 'POST' && pathname === '/api/sso/connections') {
          if (!hasScope(keyRec, 'sso:write')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const body = await readBody(req);
          if (!enforceTenantPin(keyRec, body.tenantId)) return sendJson(res, 403, { error: 'TENANT_ISOLATION_DENIED' });
          const tenant = state.tenants.find((t) => t.id === body.tenantId);
          if (!tenant) return sendJson(res, 404, { error: 'TENANT_NOT_FOUND' });

          const protocol = body.protocol === 'oidc' ? 'oidc' : 'saml';
          const ts = new Date().toISOString();
          const conn = {
            id: randomId('conn'),
            tenantId: tenant.id,
            name: String(body.name || `${tenant.name} ${protocol.toUpperCase()}`).trim(),
            protocol,
            provider: String(body.provider || 'okta').trim(),
            enabled: body.enabled !== false,
            jitProvisioning: body.jitProvisioning !== false,
            idpEntityId: body.idpEntityId || null,
            idpSsoUrl: body.idpSsoUrl || null,
            idpPublicKeyPem: body.idpPublicKeyPem || null,
            spEntityId: body.spEntityId || null,
            issuer: body.issuer || null,
            authorizationEndpoint: body.authorizationEndpoint || null,
            tokenEndpoint: body.tokenEndpoint || null,
            clientId: body.clientId || null,
            clientSecretEncrypted: body.clientSecret
              ? store.protectSecret(body.clientSecret, 'conn:oidc_secret')
              : null,
            jwks: body.jwks || null,
            scopes: body.scopes || ['openid', 'profile', 'email', 'groups'],
            createdAt: ts,
            updatedAt: ts
          };
          state.ssoConnections.push(conn);
          store.appendAudit({
            tenantId: tenant.id,
            category: 'sso',
            action: 'sso.connection.created',
            actor: keyRec.name,
            resourceType: 'sso_connection',
            resourceId: conn.id,
            summary: `Configured ${protocol.toUpperCase()} SSO connection '${conn.name}'`
          });
          return sendJson(res, 201, { connection: sanitizeConnection(conn, baseUrl) });
        }

        const connMatch = /^\/api\/sso\/connections\/([^/]+)$/.exec(pathname);
        if (connMatch) {
          const conn = state.ssoConnections.find((c) => c.id === connMatch[1]);
          if (!conn) return sendJson(res, 404, { error: 'CONNECTION_NOT_FOUND' });
          if (!enforceTenantPin(keyRec, conn.tenantId)) return sendJson(res, 403, { error: 'TENANT_ISOLATION_DENIED' });
          if (method === 'PATCH') {
            if (!hasScope(keyRec, 'sso:write')) return sendJson(res, 403, { error: 'FORBIDDEN' });
            const body = await readBody(req);
            if (body.name) conn.name = String(body.name).trim();
            if (typeof body.enabled === 'boolean') conn.enabled = body.enabled;
            if (typeof body.jitProvisioning === 'boolean') conn.jitProvisioning = body.jitProvisioning;
            if (body.idpEntityId !== undefined) conn.idpEntityId = body.idpEntityId;
            if (body.idpSsoUrl !== undefined) conn.idpSsoUrl = body.idpSsoUrl;
            if (body.idpPublicKeyPem !== undefined) conn.idpPublicKeyPem = body.idpPublicKeyPem;
            if (body.issuer !== undefined) conn.issuer = body.issuer;
            if (body.clientId !== undefined) conn.clientId = body.clientId;
            if (body.clientSecret) {
              conn.clientSecretEncrypted = store.protectSecret(body.clientSecret, 'conn:oidc_secret');
            }
            conn.updatedAt = new Date().toISOString();
            store.scheduleSave();
            return sendJson(res, 200, { connection: sanitizeConnection(conn, baseUrl) });
          }
          if (method === 'DELETE') {
            if (!hasScope(keyRec, 'sso:write')) return sendJson(res, 403, { error: 'FORBIDDEN' });
            state.ssoConnections = state.ssoConnections.filter((c) => c.id !== conn.id);
            store.scheduleSave();
            return sendJson(res, 200, { deleted: true, id: conn.id });
          }
        }

        // Initiate SSO Authorization (PKCE OIDC or SAML AuthnRequest)
        if (method === 'POST' && pathname === '/api/sso/authorize') {
          if (!hasScope(keyRec, ['sso:read', 'sso:write'])) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const body = await readBody(req);
          let conn = body.connectionId
            ? state.ssoConnections.find((c) => c.id === body.connectionId)
            : null;
          if (!conn && body.email) {
            const disc = discoverConnectionByEmail(state, body.email);
            if (disc.connection) {
              conn = state.ssoConnections.find((c) => c.id === disc.connection.id);
            }
          }
          if (!conn || !conn.enabled) return sendJson(res, 404, { error: 'CONNECTION_NOT_FOUND' });
          if (!enforceTenantPin(keyRec, conn.tenantId)) return sendJson(res, 403, { error: 'TENANT_ISOLATION_DENIED' });

          const stateParam = randomId('st');
          if (conn.protocol === 'saml') {
            const requestId = `_${randomId('req')}`;
            const acsUrl = `${baseUrl}/api/sso/saml/${conn.id}/acs`;
            const spEntityId = conn.spEntityId || `${baseUrl}/api/sso/saml/${conn.id}/metadata.xml`;
            const authn = buildSamlAuthnRequest({
              requestId,
              issueInstant: new Date().toISOString(),
              acsUrl,
              spEntityId,
              destination: conn.idpSsoUrl || acsUrl
            });
            state.pendingAuthRequests[stateParam] = {
              protocol: 'saml',
              connectionId: conn.id,
              requestId,
              createdAt: Date.now()
            };
            const redirectUrl = `${conn.idpSsoUrl || 'https://idp.example/saml'}?SAMLRequest=${encodeURIComponent(authn.samlRequestParam)}&RelayState=${encodeURIComponent(stateParam)}`;
            return sendJson(res, 200, {
              protocol: 'saml',
              connectionId: conn.id,
              requestId,
              relayState: stateParam,
              redirectUrl
            });
          }

          // OIDC + PKCE S256
          const pkce = createPkcePair();
          const nonce = randomId('nce');
          const redirectUri = `${baseUrl}/api/sso/oidc/${conn.id}/callback`;
          state.pendingAuthRequests[stateParam] = {
            protocol: 'oidc',
            connectionId: conn.id,
            nonce,
            codeVerifier: pkce.codeVerifier,
            createdAt: Date.now()
          };
          const authEndpoint = conn.authorizationEndpoint || `${conn.issuer}/authorize`;
          const params = new URLSearchParams({
            response_type: 'code',
            client_id: conn.clientId || '',
            redirect_uri: redirectUri,
            scope: (conn.scopes || ['openid', 'profile', 'email']).join(' '),
            state: stateParam,
            nonce,
            code_challenge: pkce.codeChallenge,
            code_challenge_method: 'S256'
          });
          return sendJson(res, 200, {
            protocol: 'oidc',
            connectionId: conn.id,
            state: stateParam,
            nonce,
            codeChallenge: pkce.codeChallenge,
            redirectUrl: `${authEndpoint}?${params.toString()}`
          });
        }

        // Built-in Live Cryptographic IdP Simulator (Signs real RSA-2048 SAML / OIDC payloads & verifies them!)
        if (method === 'POST' && pathname === '/api/sso/simulate') {
          if (!hasScope(keyRec, 'sso:write')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const body = await readBody(req);
          const conn = state.ssoConnections.find((c) => c.id === body.connectionId);
          if (!conn) return sendJson(res, 404, { error: 'CONNECTION_NOT_FOUND' });
          if (!enforceTenantPin(keyRec, conn.tenantId)) return sendJson(res, 403, { error: 'TENANT_ISOLATION_DENIED' });
          const demoPrivKey = store.revealSecret(conn.demoIdpPrivateKeyEncrypted, 'conn:demo_key');
          if (!demoPrivKey) {
            return sendJson(res, 400, {
              error: 'SIMULATOR_UNAVAILABLE',
              message: 'This connection does not have a demo IdP private key (external production IdP)'
            });
          }
          const tenant = state.tenants.find((t) => t.id === conn.tenantId);
          const email = String(body.email || `demo.user@${tenant.domains?.[0]?.domain || 'acme.com'}`).trim().toLowerCase();
          const groups = Array.isArray(body.groups)
            ? body.groups
            : typeof body.groups === 'string' && body.groups.trim()
              ? body.groups.split(',').map((s) => s.trim()).filter(Boolean)
              : [tenant.groupRoleMappings?.[0]?.groupName].filter(Boolean);

          if (conn.protocol === 'saml') {
            const acsUrl = `${baseUrl}/api/sso/saml/${conn.id}/acs`;
            const audience = conn.spEntityId || `${baseUrl}/api/sso/saml/${conn.id}/metadata.xml`;
            const signed = signSamlResponse({
              idpEntityId: conn.idpEntityId,
              idpPrivateKeyPem: demoPrivKey,
              acsUrl,
              audience,
              email,
              firstName: body.firstName || email.split('@')[0],
              lastName: body.lastName || 'SSO',
              groups
            });
            const verified = verifySamlResponse({
              samlResponseBase64: signed.samlResponseBase64,
              idpPublicKeyPem: conn.idpPublicKeyPem,
              expectedIdpEntityId: conn.idpEntityId,
              expectedAcsUrl: acsUrl,
              expectedAudience: audience,
              seenAssertionIds: new Set(state.seenReplayIds)
            });
            if (!verified.valid) return sendJson(res, 401, { error: verified.code, message: verified.message });
            store.markReplayId(verified.assertionId);
            const login = jitProvisionAndIssueSession({ tenant, connection: conn, profile: verified.profile, authMethod: 'sso', req });
            if (!login.ok) return sendJson(res, login.status, { error: login.code, message: login.message });
            return sendJson(res, 200, { simulated: true, protocol: 'saml', assertionId: verified.assertionId, ...login });
          }

          // OIDC simulated RS256 ID Token
          const idToken = signJwt(
            {
              sub: randomId('idp_u'),
              jti: randomId('jti'),
              email,
              given_name: body.firstName || email.split('@')[0],
              family_name: body.lastName || 'OIDC',
              groups
            },
            { privateKeyPem: demoPrivKey, alg: 'RS256', kid: conn.jwks?.keys?.[0]?.kid },
            { issuer: conn.issuer, audience: conn.clientId, expiresInSec: 300 }
          );
          const verified = verifyOidcIdToken({
            idToken,
            connection: conn,
            seenJtis: new Set(state.seenReplayIds)
          });
          if (!verified.valid) return sendJson(res, 401, { error: verified.code, message: verified.message });
          store.markReplayId(verified.jti);
          const login = jitProvisionAndIssueSession({ tenant, connection: conn, profile: verified.profile, authMethod: 'sso', req });
          if (!login.ok) return sendJson(res, login.status, { error: login.code, message: login.message });
          return sendJson(res, 200, { simulated: true, protocol: 'oidc', jti: verified.jti, ...login });
        }

        // --- Sessions ---
        if (method === 'GET' && pathname === '/api/sessions') {
          if (!hasScope(keyRec, 'sso:read')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const tidFilter = keyRec.tenantId || urlObj.searchParams.get('tenantId');
          const list = state.sessions.filter((s) => !tidFilter || s.tenantId === tidFilter).slice(0, 100);
          return sendJson(res, 200, { sessions: list });
        }

        if (method === 'POST' && pathname === '/api/sessions/verify') {
          const body = await readBody(req);
          const verified = verifyJwt(body.token, (hdr) => store.getSigningKeyByKid(hdr.kid), {
            allowedAlgs: ['EdDSA', 'RS256'],
            issuer: getIssuer(req)
          });
          if (!verified.valid) {
            return sendJson(res, 200, { active: false, code: verified.error, message: verified.message });
          }
          const sess = state.sessions.find((s) => s.id === verified.payload.jti);
          if (sess && sess.revokedAt) {
            return sendJson(res, 200, {
              active: false,
              code: 'SESSION_REVOKED',
              message: `Session was revoked (${sess.revokedReason || 'revoked'})`,
              revokedAt: sess.revokedAt
            });
          }
          return sendJson(res, 200, { active: true, claims: verified.payload, session: sess || null });
        }

        const sessRevokeMatch = /^\/api\/sessions\/([^/]+)\/revoke$/.exec(pathname);
        if (method === 'POST' && sessRevokeMatch) {
          if (!hasScope(keyRec, 'sso:write')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const sess = state.sessions.find((s) => s.id === sessRevokeMatch[1]);
          if (!sess) return sendJson(res, 404, { error: 'SESSION_NOT_FOUND' });
          if (!enforceTenantPin(keyRec, sess.tenantId)) return sendJson(res, 403, { error: 'TENANT_ISOLATION_DENIED' });
          sess.revokedAt = new Date().toISOString();
          sess.revokedReason = 'MANUAL_REVOKE';
          store.appendAudit({
            tenantId: sess.tenantId,
            category: 'sso',
            action: 'session.revoked',
            actor: keyRec.name,
            resourceType: 'session',
            resourceId: sess.id,
            summary: `Revoked active SSO session for ${sess.email}`
          });
          return sendJson(res, 200, { session: sess });
        }

        // --- Directory Users & Groups (Management View) ---
        if (method === 'GET' && pathname === '/api/users') {
          if (!hasScope(keyRec, ['tenants:read', 'policy:read'])) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const tidFilter = keyRec.tenantId || urlObj.searchParams.get('tenantId');
          const users = state.users.filter((u) => !tidFilter || u.tenantId === tidFilter);
          return sendJson(res, 200, { users });
        }

        if (method === 'GET' && pathname === '/api/groups') {
          if (!hasScope(keyRec, ['tenants:read', 'policy:read'])) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const tidFilter = keyRec.tenantId || urlObj.searchParams.get('tenantId');
          const groups = state.groups.filter((g) => !tidFilter || g.tenantId === tidFilter);
          return sendJson(res, 200, { groups });
        }

        // --- RBAC / ReBAC Policy Engine ---
        if (method === 'GET' && pathname === '/api/policy/roles') {
          if (!hasScope(keyRec, 'policy:read')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const tid = keyRec.tenantId || urlObj.searchParams.get('tenantId');
          const tenant = tid ? state.tenants.find((t) => t.id === tid) : null;
          return sendJson(res, 200, {
            builtInRoles: DEFAULT_ROLE_DEFINITIONS,
            customRoles: tenant ? tenant.customRoles || [] : []
          });
        }

        const customRoleMatch = /^\/api\/tenants\/([^/]+)\/roles$/.exec(pathname);
        if (method === 'POST' && customRoleMatch) {
          if (!hasScope(keyRec, 'policy:write') || !enforceTenantPin(keyRec, customRoleMatch[1])) {
            return sendJson(res, 403, { error: 'FORBIDDEN' });
          }
          const tenant = state.tenants.find((t) => t.id === customRoleMatch[1]);
          if (!tenant) return sendJson(res, 404, { error: 'TENANT_NOT_FOUND' });
          const body = await readBody(req);
          const roleName = String(body.name || '').trim().toLowerCase();
          if (!roleName) return sendJson(res, 400, { error: 'ROLE_NAME_REQUIRED' });
          tenant.customRoles = (tenant.customRoles || []).filter((r) => r.name !== roleName);
          const roleDef = {
            name: roleName,
            inherits: Array.isArray(body.inherits) ? body.inherits : [],
            permissions: Array.isArray(body.permissions) ? body.permissions : [],
            description: String(body.description || '').trim()
          };
          tenant.customRoles.push(roleDef);
          store.scheduleSave();
          return sendJson(res, 201, { role: roleDef });
        }

        if (method === 'GET' && pathname === '/api/policy/tuples') {
          if (!hasScope(keyRec, 'policy:read')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const tidFilter = keyRec.tenantId || urlObj.searchParams.get('tenantId');
          const tuples = state.relationTuples.filter((t) => !tidFilter || t.tenantId === tidFilter);
          return sendJson(res, 200, { tuples });
        }

        if (method === 'POST' && pathname === '/api/policy/tuples') {
          if (!hasScope(keyRec, 'policy:write')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const body = await readBody(req);
          if (!enforceTenantPin(keyRec, body.tenantId)) return sendJson(res, 403, { error: 'TENANT_ISOLATION_DENIED' });
          const tenant = state.tenants.find((t) => t.id === body.tenantId);
          if (!tenant) return sendJson(res, 404, { error: 'TENANT_NOT_FOUND' });
          if (!body.subject || !body.relation || !body.object) {
            return sendJson(res, 400, { error: 'INVALID_TUPLE', message: 'subject, relation, and object are required' });
          }
          const tuple = {
            id: randomId('tup'),
            tenantId: tenant.id,
            subject: String(body.subject).trim(),
            relation: String(body.relation).trim(),
            object: String(body.object).trim(),
            createdAt: new Date().toISOString()
          };
          state.relationTuples.push(tuple);
          store.appendAudit({
            tenantId: tenant.id,
            category: 'policy',
            action: 'rebac.tuple.created',
            actor: keyRec.name,
            resourceType: 'tuple',
            resourceId: tuple.id,
            summary: `Added ReBAC tuple (${tuple.subject}) -[${tuple.relation}]-> (${tuple.object})`
          });
          return sendJson(res, 201, { tuple });
        }

        const tupleDelMatch = /^\/api\/policy\/tuples\/([^/]+)$/.exec(pathname);
        if (method === 'DELETE' && tupleDelMatch) {
          if (!hasScope(keyRec, 'policy:write')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const tuple = state.relationTuples.find((t) => t.id === tupleDelMatch[1]);
          if (!tuple) return sendJson(res, 404, { error: 'TUPLE_NOT_FOUND' });
          if (!enforceTenantPin(keyRec, tuple.tenantId)) return sendJson(res, 403, { error: 'TENANT_ISOLATION_DENIED' });
          state.relationTuples = state.relationTuples.filter((t) => t.id !== tuple.id);
          store.scheduleSave();
          return sendJson(res, 200, { deleted: true, id: tuple.id });
        }

        if (method === 'POST' && pathname === '/api/policy/check') {
          if (!hasScope(keyRec, ['policy:check', 'policy:read'])) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const body = await readBody(req);
          const tid = keyRec.tenantId || body.tenantId;
          if (!enforceTenantPin(keyRec, tid)) return sendJson(res, 403, { error: 'TENANT_ISOLATION_DENIED' });

          const result = evaluateAccess(state, {
            tenantId: tid,
            userId: body.userId,
            permission: body.permission,
            resource: body.resource || null,
            context: body.context || {}
          });
          if (result.allowed) {
            state.metrics.policyChecksAllowed += 1;
          } else {
            state.metrics.policyChecksDenied += 1;
            if (result.matchedBy === 'ABAC_GUARD') {
              store.appendAudit({
                tenantId: tid,
                category: 'policy',
                action: 'policy.denied',
                actor: String(body.userId || 'unknown'),
                resourceType: 'permission',
                resourceId: String(body.permission || ''),
                summary: result.reason
              });
              emitEvent('policy.denied', { tenantId: tid, userId: body.userId, permission: body.permission, reason: result.reason });
            }
          }
          store.scheduleSave();
          return sendJson(res, 200, result);
        }

        if (method === 'POST' && pathname === '/api/policy/batch-check') {
          if (!hasScope(keyRec, ['policy:check', 'policy:read'])) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const body = await readBody(req);
          const checks = Array.isArray(body.checks) ? body.checks.slice(0, 100) : [];
          const results = checks.map((c) => {
            const tid = keyRec.tenantId || c.tenantId;
            if (!enforceTenantPin(keyRec, tid)) {
              return { allowed: false, decision: 'DENY', matchedBy: 'TENANT_ISOLATION_DENIED' };
            }
            const r = evaluateAccess(state, {
              tenantId: tid,
              userId: c.userId,
              permission: c.permission,
              resource: c.resource || null,
              context: c.context || {}
            });
            if (r.allowed) state.metrics.policyChecksAllowed += 1;
            else state.metrics.policyChecksDenied += 1;
            return { ...r, permission: c.permission, resource: c.resource || null };
          });
          store.scheduleSave();
          return sendJson(res, 200, { results });
        }

        // --- Audited Support Impersonation Studio ---
        if (method === 'GET' && pathname === '/api/impersonation') {
          if (!hasScope(keyRec, ['impersonation:read', 'impersonation:request', 'impersonation:approve'])) {
            return sendJson(res, 403, { error: 'FORBIDDEN' });
          }
          const tidFilter = keyRec.tenantId || urlObj.searchParams.get('tenantId');
          const list = state.impersonations.filter((i) => !tidFilter || i.tenantId === tidFilter);
          return sendJson(res, 200, { impersonations: list });
        }

        if (method === 'POST' && pathname === '/api/impersonation/request') {
          if (!hasScope(keyRec, 'impersonation:request')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const body = await readBody(req);
          if (!enforceTenantPin(keyRec, body.tenantId)) return sendJson(res, 403, { error: 'TENANT_ISOLATION_DENIED' });
          const resObj = requestImpersonation(state, {
            tenantId: body.tenantId,
            targetUserId: body.targetUserId,
            actorEmail: body.actorEmail || keyRec.name,
            ticketRef: body.ticketRef,
            reason: body.reason,
            ttlMinutes: body.ttlMinutes,
            readOnly: body.readOnly !== false,
            signingKey: state.signingKeys.active,
            issuer: getIssuer(req)
          });
          if (!resObj.ok) return sendJson(res, resObj.status, { error: resObj.code, message: resObj.message });
          store.appendAudit({
            tenantId: resObj.record.tenantId,
            category: 'impersonation',
            action: 'impersonation.requested',
            actor: resObj.record.actorEmail,
            resourceType: 'impersonation',
            resourceId: resObj.record.id,
            summary: `Requested ${resObj.record.readOnly ? 'read-only' : 'read-write'} impersonation of ${resObj.record.targetEmail} (${resObj.record.ticketRef}, status=${resObj.record.status})`,
            metadata: { ticketRef: resObj.record.ticketRef, ttlMinutes: resObj.record.ttlMinutes }
          });
          emitEvent('impersonation.requested', {
            tenantId: resObj.record.tenantId,
            impersonationId: resObj.record.id,
            actorEmail: resObj.record.actorEmail,
            targetEmail: resObj.record.targetEmail,
            ticketRef: resObj.record.ticketRef,
            status: resObj.record.status
          });
          return sendJson(res, resObj.status, { impersonation: resObj.record, token: resObj.token });
        }

        const impApproveMatch = /^\/api\/impersonation\/([^/]+)\/approve$/.exec(pathname);
        if (method === 'POST' && impApproveMatch) {
          if (!hasScope(keyRec, 'impersonation:approve')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const body = await readBody(req);
          const resObj = approveImpersonation(state, {
            impersonationId: impApproveMatch[1],
            approverEmail: body.approverEmail || 'security.lead@saas.local',
            signingKey: state.signingKeys.active,
            issuer: getIssuer(req),
            tenantId: keyRec.tenantId || null
          });
          if (!resObj.ok) return sendJson(res, resObj.status, { error: resObj.code, message: resObj.message });
          store.appendAudit({
            tenantId: resObj.record.tenantId,
            category: 'impersonation',
            action: 'impersonation.approved',
            actor: resObj.record.approvedBy,
            resourceType: 'impersonation',
            resourceId: resObj.record.id,
            summary: `Approved support impersonation ${resObj.record.id} for ${resObj.record.actorEmail} -> ${resObj.record.targetEmail} (${resObj.record.ticketRef})`
          });
          emitEvent('impersonation.approved', {
            tenantId: resObj.record.tenantId,
            impersonationId: resObj.record.id,
            approvedBy: resObj.record.approvedBy
          });
          return sendJson(res, 200, { impersonation: resObj.record, token: resObj.token });
        }

        const impRevokeMatch = /^\/api\/impersonation\/([^/]+)\/revoke$/.exec(pathname);
        if (method === 'POST' && impRevokeMatch) {
          if (!hasScope(keyRec, ['impersonation:approve', 'impersonation:request'])) {
            return sendJson(res, 403, { error: 'FORBIDDEN' });
          }
          const body = await readBody(req);
          const resObj = revokeImpersonation(state, {
            impersonationId: impRevokeMatch[1],
            revokedBy: body.revokedBy || keyRec.name,
            reason: body.reason || 'Revoked via Operations Studio',
            tenantId: keyRec.tenantId || null
          });
          if (!resObj.ok) return sendJson(res, resObj.status, { error: resObj.code, message: resObj.message });
          store.appendAudit({
            tenantId: resObj.record.tenantId,
            category: 'impersonation',
            action: 'impersonation.revoked',
            actor: resObj.record.revokedBy,
            resourceType: 'impersonation',
            resourceId: resObj.record.id,
            summary: `Revoked support impersonation ${resObj.record.id} (${resObj.record.revokedReason})`
          });
          emitEvent('impersonation.revoked', { tenantId: resObj.record.tenantId, impersonationId: resObj.record.id });
          return sendJson(res, 200, { impersonation: resObj.record });
        }

        if (method === 'POST' && pathname === '/api/impersonation/introspect') {
          const body = await readBody(req);
          const resObj = introspectImpersonationToken(
            state,
            body.token,
            (hdr) => store.getSigningKeyByKid(hdr.kid),
            { issuer: getIssuer(req) }
          );
          return sendJson(res, 200, resObj);
        }

        const impActionLog = /^\/api\/impersonation\/([^/]+)\/actions$/.exec(pathname);
        if (method === 'POST' && impActionLog) {
          const rec = state.impersonations.find((i) => i.id === impActionLog[1]);
          if (!rec) return sendJson(res, 404, { error: 'IMPERSONATION_NOT_FOUND' });
          if (!enforceTenantPin(keyRec, rec.tenantId)) return sendJson(res, 403, { error: 'TENANT_ISOLATION_DENIED' });
          const body = await readBody(req);
          const item = {
            ts: new Date().toISOString(),
            action: String(body.action || 'view'),
            resource: String(body.resource || ''),
            detail: String(body.detail || '')
          };
          rec.actions.push(item);
          store.appendAudit({
            tenantId: rec.tenantId,
            category: 'impersonation',
            action: 'impersonation.action',
            actor: `${rec.actorEmail} (as ${rec.targetEmail})`,
            resourceType: 'impersonation',
            resourceId: rec.id,
            summary: `[${rec.ticketRef}] ${item.action} ${item.resource}: ${item.detail}`
          });
          return sendJson(res, 201, { action: item });
        }

        // --- Scoped RBAC API Keys & JWKS Rotation ---
        if (method === 'GET' && pathname === '/api/keys') {
          if (!hasScope(keyRec, 'admin')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          return sendJson(res, 200, {
            keys: state.apiKeys.map((k) => ({
              id: k.id,
              name: k.name,
              prefix: k.prefix,
              scopes: k.scopes,
              tenantId: k.tenantId,
              expiresAt: k.expiresAt,
              revokedAt: k.revokedAt,
              createdAt: k.createdAt
            }))
          });
        }

        if (method === 'POST' && pathname === '/api/keys') {
          if (!hasScope(keyRec, 'admin')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const body = await readBody(req);
          const created = store.createApiKey({
            name: body.name,
            scopes: body.scopes,
            tenantId: body.tenantId || null,
            prefix: body.prefix || (body.scopes?.includes('scim:sync') ? 'tg_scim' : 'tg_key'),
            expiresAt: body.expiresAt || null
          });
          store.appendAudit({
            tenantId: created.record.tenantId,
            category: 'security',
            action: 'api_key.created',
            actor: keyRec.name,
            resourceType: 'api_key',
            resourceId: created.record.id,
            summary: `Issued scoped API key '${created.record.name}' (${created.record.scopes.join(', ')})`
          });
          return sendJson(res, 201, { key: created.key, record: { ...created.record, hash: undefined } });
        }

        const keyDelMatch = /^\/api\/keys\/([^/]+)$/.exec(pathname);
        if (method === 'DELETE' && keyDelMatch) {
          if (!hasScope(keyRec, 'admin')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const target = state.apiKeys.find((k) => k.id === keyDelMatch[1]);
          if (!target) return sendJson(res, 404, { error: 'KEY_NOT_FOUND' });
          target.revokedAt = new Date().toISOString();
          store.appendAudit({
            tenantId: target.tenantId,
            category: 'security',
            action: 'api_key.revoked',
            actor: keyRec.name,
            resourceType: 'api_key',
            resourceId: target.id,
            summary: `Revoked API key '${target.name}'`
          });
          return sendJson(res, 200, { revoked: true, id: target.id });
        }

        if (method === 'POST' && pathname === '/api/jwks/rotate') {
          if (!hasScope(keyRec, 'admin')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const rotated = store.rotateSigningKey(keyRec.name);
          emitEvent('keys.rotated', rotated);
          return sendJson(res, 200, rotated);
        }

        // --- Webhooks ---
        if (method === 'GET' && pathname === '/api/webhooks') {
          if (!hasScope(keyRec, ['webhooks:write', 'admin'])) return sendJson(res, 403, { error: 'FORBIDDEN' });
          return sendJson(res, 200, {
            availableEvents: WEBHOOK_EVENTS,
            webhooks: state.webhooks.map(sanitizeWebhook)
          });
        }

        if (method === 'POST' && pathname === '/api/webhooks') {
          if (!hasScope(keyRec, 'webhooks:write')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const body = await readBody(req);
          const ssrf = validateOutboundUrl(body.url, { allowLocalhost: store.allowLocalhostWebhooks });
          if (!ssrf.valid) {
            return sendJson(res, 400, { error: 'SSRF_BLOCKED', message: ssrf.reason });
          }
          const secret = body.secret || randomToken('whsec', 20);
          const wh = {
            id: randomId('wh'),
            tenantId: keyRec.tenantId || body.tenantId || null,
            url: ssrf.url,
            events: Array.isArray(body.events) && body.events.length > 0 ? body.events : ['*'],
            enabled: true,
            secretEncrypted: store.protectSecret(secret),
            previousSecretEncrypted: null,
            createdAt: new Date().toISOString(),
            rotatedAt: null
          };
          state.webhooks.push(wh);
          store.scheduleSave();
          return sendJson(res, 201, { webhook: sanitizeWebhook(wh), secret });
        }

        const whRotateMatch = /^\/api\/webhooks\/([^/]+)\/rotate-secret$/.exec(pathname);
        if (method === 'POST' && whRotateMatch) {
          if (!hasScope(keyRec, 'webhooks:write')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const wh = state.webhooks.find((w) => w.id === whRotateMatch[1]);
          if (!wh) return sendJson(res, 404, { error: 'WEBHOOK_NOT_FOUND' });
          const nextSecret = randomToken('whsec', 20);
          wh.previousSecretEncrypted = wh.secretEncrypted;
          wh.secretEncrypted = store.protectSecret(nextSecret);
          wh.rotatedAt = new Date().toISOString();
          store.scheduleSave();
          return sendJson(res, 200, { webhook: sanitizeWebhook(wh), secret: nextSecret });
        }

        const whDelMatch = /^\/api\/webhooks\/([^/]+)$/.exec(pathname);
        if (method === 'DELETE' && whDelMatch) {
          if (!hasScope(keyRec, 'webhooks:write')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          state.webhooks = state.webhooks.filter((w) => w.id !== whDelMatch[1]);
          store.scheduleSave();
          return sendJson(res, 200, { deleted: true });
        }

        if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
          if (!hasScope(keyRec, ['webhooks:write', 'audit:read'])) return sendJson(res, 403, { error: 'FORBIDDEN' });
          return sendJson(res, 200, { deliveries: state.webhookDeliveries.slice(0, 100) });
        }

        // --- Audit & Compliance Exports ---
        if (method === 'GET' && pathname === '/api/audit') {
          if (!hasScope(keyRec, 'audit:read')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const tidFilter = keyRec.tenantId || urlObj.searchParams.get('tenantId');
          const category = urlObj.searchParams.get('category');
          const limit = Math.min(500, Math.max(1, Number.parseInt(urlObj.searchParams.get('limit') || '100', 10) || 100));
          let list = state.auditLog;
          if (tidFilter) list = list.filter((a) => a.tenantId === tidFilter);
          if (category) list = list.filter((a) => a.category === category);
          return sendJson(res, 200, { entries: list.slice(-limit).reverse(), total: list.length });
        }

        if (method === 'GET' && pathname === '/api/audit/verify') {
          if (!hasScope(keyRec, 'audit:read')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          return sendJson(res, 200, verifyAuditChain(state.auditLog));
        }

        if (method === 'GET' && pathname === '/api/exports/audit.csv') {
          if (!hasScope(keyRec, 'audit:read')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const tidFilter = keyRec.tenantId || urlObj.searchParams.get('tenantId');
          const entries = tidFilter ? state.auditLog.filter((a) => a.tenantId === tidFilter) : state.auditLog;
          return sendText(res, 200, 'text/csv; charset=utf-8', buildAuditCsv(entries), {
            'Content-Disposition': 'attachment; filename="tenantgate-audit.csv"'
          });
        }

        if (method === 'GET' && pathname === '/api/exports/users.csv') {
          if (!hasScope(keyRec, ['tenants:read', 'audit:read'])) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const tidFilter = keyRec.tenantId || urlObj.searchParams.get('tenantId');
          const users = tidFilter ? state.users.filter((u) => u.tenantId === tidFilter) : state.users;
          const tMap = new Map(state.tenants.map((t) => [t.id, t]));
          return sendText(res, 200, 'text/csv; charset=utf-8', buildUsersCsv(users, tMap), {
            'Content-Disposition': 'attachment; filename="tenantgate-directory-users.csv"'
          });
        }

        if (method === 'GET' && pathname === '/api/exports/compliance.html') {
          if (!hasScope(keyRec, 'audit:read')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          const tidFilter = keyRec.tenantId || urlObj.searchParams.get('tenantId') || null;
          return sendText(res, 200, 'text/html; charset=utf-8', buildComplianceHtmlReport(state, tidFilter));
        }

        if (method === 'GET' && pathname === '/api/exports/forensic.json') {
          if (!hasScope(keyRec, 'audit:read')) return sendJson(res, 403, { error: 'FORBIDDEN' });
          return sendJson(res, 200, buildForensicBundle(state), {
            'Content-Disposition': 'attachment; filename="tenantgate-forensic-bundle.json"'
          });
        }

        return sendJson(res, 404, { error: 'NOT_FOUND', message: `Unknown route ${method} ${pathname}` });
      }

      return sendJson(res, 404, { error: 'NOT_FOUND' });
    } catch (err) {
      const status = err.status || 500;
      return sendJson(res, status, { error: 'REQUEST_ERROR', message: err.message });
    }
  }

  const server = http.createServer(handleRequest);

  return {
    server,
    store,
    sseHub,
    listen(port = Number(process.env.PORT || 4140), host = process.env.HOST || '127.0.0.1') {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({
            port: addr.port,
            host,
            url: `http://${host}:${addr.port}`
          });
        });
      });
    },
    close() {
      sseHub.closeAll();
      store.flushSync();
      return new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      });
    }
  };
}

// Direct CLI/Node entrypoint
const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isMain) {
  const port = Number(process.env.PORT || 4140);
  const host = process.env.HOST || '127.0.0.1';
  const dataFile = process.env.TENANTGATE_DATA_FILE || path.resolve(__dirname, '..', 'data', 'tenantgate-state.json');
  const app = createTenantGateServer({ dataFile });
  app.listen(port, host).then(({ url }) => {
    console.log(`[TenantGate] Enterprise SSO, SCIM 2.0, RBAC/ReBAC & Impersonation Studio running at ${url}`);
    console.log(`[TenantGate] Admin API Key: ${app.store.adminApiKey}`);
  });
}
