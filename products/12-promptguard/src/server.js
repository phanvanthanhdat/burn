import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

import {
  assertSafeUrl,
  compileSafeRegex,
  createApiTokenRecord,
  randomId,
  safeEqual,
  sha256Hex,
  signPortalToken,
  verifyAuditChain,
  verifyPortalToken
} from './security.js';
import { generateCanaryToken, scanPrompt } from './injection-engine.js';
import {
  createEncryptedVaultSession,
  rehydrateWithVaultSession,
  scrubMessages,
  scrubText
} from './pii-vault.js';
import { validateModelOutput } from './schema-enforcer.js';
import { estimateCostUsd, estimateTokens, executeWithFailover } from './proxy-router.js';
import { dispatchSecurityWebhooks, deliverSingleWebhook, WEBHOOK_EVENTS } from './webhook-engine.js';
import {
  exportComplianceReportHtml,
  exportForensicBundle,
  exportInspectionsCsv,
  exportPrometheusMetrics
} from './exporters.js';
import { SseHub } from './sse-hub.js';
import { PromptGuardStore } from './store.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function sendJson(res, statusCode, body, extraHeaders = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...extraHeaders
  });
  res.end(payload);
}

function sendError(res, statusCode, code, message, details = undefined) {
  const body = { error: { code, message } };
  if (details !== undefined) body.error.details = details;
  sendJson(res, statusCode, body);
}

async function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        const err = new Error('Request payload exceeds 1MB limit');
        err.statusCode = 413;
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        const err = new Error('Invalid JSON request body');
        err.statusCode = 400;
        err.code = 'INVALID_JSON';
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sanitizeRoute(r) {
  const { apiKey, ...rest } = r;
  return { ...rest, hasApiKey: Boolean(apiKey) };
}

function sanitizeToken(t) {
  const { tokenHash, ...rest } = t;
  return rest;
}

function sanitizeWebhook(w) {
  return {
    ...w,
    secretPreview: w.secret ? `${w.secret.slice(0, 10)}...` : null,
    secret: undefined,
    previousSecret: undefined,
    hasPreviousSecret: Boolean(w.previousSecret)
  };
}

function sanitizeVaultSession(s) {
  const { envelope, ...meta } = s;
  const expired = new Date(s.expiresAt).getTime() <= Date.now();
  return {
    ...meta,
    status: s.burnedAt ? 'BURNED' : (expired ? 'EXPIRED' : 'ACTIVE'),
    encryptedAlg: envelope?.alg || 'aes-256-gcm'
  };
}

export function createPromptGuardServer({
  port = Number(process.env.PORT) || 4120,
  host = process.env.HOST || '127.0.0.1',
  adminKey = process.env.PROMPTGUARD_ADMIN_KEY || 'pg-admin-dev-key',
  vaultKey = process.env.PROMPTGUARD_VAULT_KEY || 'pg-default-dev-vault-key',
  dataFile = process.env.PROMPTGUARD_DATA_FILE || path.resolve(__dirname, '..', 'data', 'promptguard-state.json'),
  seed = true,
  allowPrivateUpstreams = process.env.PROMPTGUARD_ALLOW_PRIVATE_UPSTREAMS === 'true',
  allowPrivateWebhooks = process.env.PROMPTGUARD_ALLOW_PRIVATE_WEBHOOKS === 'true'
} = {}) {
  const store = new PromptGuardStore({ dataFile, vaultKey, seed });
  const sseHub = new SseHub();

  // Periodic background vault TTL sweep
  const sweepInterval = setInterval(() => {
    store.sweepExpiredVaults();
  }, 60000);
  sweepInterval.unref?.();

  function extractAuthCredential(req, urlObj) {
    const authHeader = req.headers.authorization || '';
    if (authHeader.toLowerCase().startsWith('bearer ')) {
      return authHeader.slice(7).trim();
    }
    if (req.headers['x-api-key']) {
      return String(req.headers['x-api-key']).trim();
    }
    if (urlObj.searchParams.get('apiKey')) {
      return String(urlObj.searchParams.get('apiKey')).trim();
    }
    return '';
  }

  function authenticate(req, urlObj, allowedScopes = ['admin']) {
    const cred = extractAuthCredential(req, urlObj);
    if (!cred) {
      return { ok: false, status: 401, code: 'UNAUTHORIZED', message: 'Missing API key or Bearer token' };
    }
    // Check master admin key
    if (safeEqual(cred, adminKey)) {
      return { ok: true, actor: 'admin-key', scope: 'admin', tenantId: null };
    }
    // Check scoped RBAC tokens
    const hash = sha256Hex(cred);
    const token = store.state.tokens.find((t) => safeEqual(t.tokenHash, hash));
    if (!token) {
      return { ok: false, status: 401, code: 'INVALID_API_KEY', message: 'Invalid API key or token' };
    }
    if (token.revokedAt) {
      return { ok: false, status: 401, code: 'TOKEN_REVOKED', message: 'API token has been revoked' };
    }
    if (token.expiresAt && new Date(token.expiresAt).getTime() <= Date.now()) {
      return { ok: false, status: 401, code: 'TOKEN_EXPIRED', message: 'API token has expired' };
    }
    if (!allowedScopes.includes(token.scope) && token.scope !== 'admin') {
      return {
        ok: false,
        status: 403,
        code: 'INSUFFICIENT_SCOPE',
        message: `Token scope "${token.scope}" is not permitted for this endpoint`
      };
    }
    token.lastUsedAt = new Date().toISOString();
    return {
      ok: true,
      actor: `token:${token.id}`,
      scope: token.scope,
      tenantId: token.tenantId || null
    };
  }

  function enforceTenantScope(auth, requestedTenantId) {
    if (auth.tenantId && requestedTenantId && auth.tenantId !== requestedTenantId) {
      return {
        ok: false,
        status: 403,
        code: 'FORBIDDEN_TENANT_SCOPE',
        message: `Token is pinned to tenant "${auth.tenantId}" and cannot access "${requestedTenantId}"`
      };
    }
    return {
      ok: true,
      tenantId: auth.tenantId || requestedTenantId || store.state.tenants[0]?.id || 'ten_default'
    };
  }

  function serveStatic(res, fileName) {
    const safeName = path.basename(fileName);
    const fullPath = path.join(PUBLIC_DIR, safeName);
    if (!fs.existsSync(fullPath)) {
      return sendError(res, 404, 'NOT_FOUND', 'Static asset not found');
    }
    const ext = path.extname(fullPath);
    res.writeHead(200, {
      'content-type': MIME_TYPES[ext] || 'application/octet-stream',
      'cache-control': 'no-cache'
    });
    fs.createReadStream(fullPath).pipe(res);
  }

  async function handleRequest(req, res) {
    const method = req.method || 'GET';
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;

    // Basic CORS for SDK / browser studio
    res.setHeader('access-control-allow-origin', '*');
    res.setHeader('access-control-allow-headers', 'content-type, authorization, x-api-key, x-portal-token, x-promptguard-tenant, x-promptguard-policy, x-promptguard-schema, x-promptguard-route');
    res.setHeader('access-control-allow-methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      // =====================================================================
      // 1. Static Studio UI & Customer Portal Routes
      // =====================================================================
      if (method === 'GET' && pathname === '/') return serveStatic(res, 'index.html');
      if (method === 'GET' && pathname === '/app.js') return serveStatic(res, 'app.js');
      if (method === 'GET' && pathname === '/styles.css') return serveStatic(res, 'styles.css');
      if (method === 'GET' && pathname === '/portal') return serveStatic(res, 'portal.html');
      if (method === 'GET' && pathname === '/portal.js') return serveStatic(res, 'portal.js');

      // =====================================================================
      // 2. Public Health & Prometheus Metrics
      // =====================================================================
      if (method === 'GET' && pathname === '/health') {
        const audit = verifyAuditChain(store.state.auditLog);
        return sendJson(res, 200, {
          status: 'ok',
          service: 'PromptGuard',
          version: '1.0.0',
          uptimeSec: Math.floor(process.uptime()),
          tenants: store.state.tenants.length,
          policies: store.state.policies.length,
          routes: store.state.routes.length,
          auditChainValid: audit.valid
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const body = exportPrometheusMetrics(store);
        res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4; charset=utf-8' });
        res.end(body);
        return;
      }

      // =====================================================================
      // 3. Zero-Leakage Signed Embeddable Customer Portal APIs
      // =====================================================================
      if (pathname.startsWith('/api/portal/')) {
        const rawPortalToken = req.headers['x-portal-token'] || urlObj.searchParams.get('token') || '';
        const verified = verifyPortalToken(rawPortalToken, store.state.portalSigningSecret);
        if (!verified.valid) {
          return sendError(res, 401, verified.reason || 'INVALID_PORTAL_TOKEN', 'Invalid or expired customer portal token');
        }
        const tenantId = verified.payload.tenantId;
        const tenant = store.getTenant(tenantId);
        if (!tenant) {
          return sendError(res, 404, 'TENANT_NOT_FOUND', 'Tenant no longer exists');
        }
        store.resetDailyUsageIfNeeded(tenant);
        const policy = store.getPolicyForTenant(tenantId);
        const tenantInspections = store.state.inspections.filter((i) => i.tenantId === tenantId);

        if (method === 'GET' && pathname === '/api/portal/summary') {
          const total = tenantInspections.length;
          const blocked = tenantInspections.filter((i) => i.decision === 'BLOCK').length;
          const warned = tenantInspections.filter((i) => i.decision === 'WARN').length;
          const piiProtected = tenantInspections.reduce((s, i) => s + (i.piiCount || 0), 0);
          const canaryCaught = tenantInspections.filter((i) => i.canaryLeaked).length;
          const auditVerify = verifyAuditChain(store.state.auditLog);

          // Strict zero-leakage projection: never expose other tenants, API keys, vault ciphertexts, or upstream secrets
          return sendJson(res, 200, {
            tenant: {
              id: tenant.id,
              name: tenant.name,
              plan: tenant.plan,
              dailyTokenLimit: tenant.dailyTokenLimit,
              dailyBudgetUsd: tenant.dailyBudgetUsd,
              tokensUsedToday: tenant.tokensUsedToday,
              spendUsdToday: tenant.spendUsdToday
            },
            policy: {
              id: policy.id,
              name: policy.name,
              mode: policy.mode,
              piiEnabled: policy.piiEnabled,
              rehydrateResponses: policy.rehydrateResponses,
              outboundDlp: policy.outboundDlp
            },
            metrics: {
              totalInspections: total,
              blockedCount: blocked,
              warnedCount: warned,
              piiProtectedCount: piiProtected,
              canaryCaughtCount: canaryCaught,
              blockRatePct: total ? Number(((blocked / total) * 100).toFixed(1)) : 0
            },
            auditIntegrity: {
              valid: auditVerify.valid,
              totalEntries: auditVerify.total
            }
          });
        }

        if (method === 'GET' && pathname === '/api/portal/inspections') {
          const limit = Math.min(200, Math.max(1, Number(urlObj.searchParams.get('limit')) || 50));
          return sendJson(res, 200, {
            tenantId,
            inspections: tenantInspections.slice(0, limit).map((i) => ({
              id: i.id,
              ts: i.ts,
              type: i.type,
              decision: i.decision,
              riskScore: i.riskScore,
              categories: i.categories,
              piiCount: i.piiCount,
              canaryLeaked: i.canaryLeaked,
              schemaValid: i.schemaValid,
              model: i.model,
              totalTokens: i.totalTokens,
              latencyMs: i.latencyMs,
              summary: i.summary
            }))
          });
        }

        if (method === 'GET' && pathname === '/api/portal/export.csv') {
          const csvBuf = exportInspectionsCsv(tenantInspections);
          res.writeHead(200, {
            'content-type': 'text/csv; charset=utf-8',
            'content-disposition': `attachment; filename="promptguard-${tenantId}-report.csv"`
          });
          res.end(csvBuf);
          return;
        }

        return sendError(res, 404, 'NOT_FOUND', 'Portal endpoint not found');
      }

      // =====================================================================
      // 4. Real-Time SSE Telemetry Stream
      // =====================================================================
      if (method === 'GET' && pathname === '/api/stream') {
        const auth = authenticate(req, urlObj, ['admin', 'proxy', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        sseHub.subscribe(req, res, { tenantId: auth.tenantId });
        return;
      }

      // =====================================================================
      // 5. Command Center Overview
      // =====================================================================
      if (method === 'GET' && pathname === '/api/overview') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);

        const inspections = auth.tenantId
          ? store.state.inspections.filter((i) => i.tenantId === auth.tenantId)
          : store.state.inspections;

        const categoryCounts = {};
        for (const ins of inspections) {
          for (const cat of (ins.categories || [])) {
            categoryCounts[cat] = (categoryCounts[cat] || 0) + 1;
          }
        }

        const activeVaults = store.state.vaultSessions.filter(
          (v) => (!auth.tenantId || v.tenantId === auth.tenantId) && !v.burnedAt && new Date(v.expiresAt).getTime() > Date.now()
        ).length;
        const auditVerify = verifyAuditChain(store.state.auditLog);

        return sendJson(res, 200, {
          kpis: {
            totalInspections: inspections.length,
            blockedCount: inspections.filter((i) => i.decision === 'BLOCK').length,
            warnedCount: inspections.filter((i) => i.decision === 'WARN').length,
            allowedCount: inspections.filter((i) => i.decision === 'ALLOW').length,
            piiEntitiesScrubbed: inspections.reduce((s, i) => s + (i.piiCount || 0), 0),
            canaryLeaksIntercepted: inspections.filter((i) => i.canaryLeaked).length,
            schemaFailures: inspections.filter((i) => i.schemaValid === false).length,
            routeFailovers: inspections.filter((i) => i.failoverOccurred).length,
            activeVaultSessions: activeVaults,
            totalTokensGoverned: inspections.reduce((s, i) => s + (i.totalTokens || 0), 0),
            openCircuits: store.state.routes.filter((r) => r.circuit?.state === 'OPEN').length
          },
          categoryBreakdown: categoryCounts,
          auditIntegrity: auditVerify,
          recentInspections: inspections.slice(0, 15)
        });
      }

      // =====================================================================
      // 6. Standalone Guardrails APIs (Scan, Scrub, Rehydrate, Validate Output, Canary)
      // =====================================================================
      if (method === 'POST' && pathname === '/api/guard/scan') {
        const auth = authenticate(req, urlObj, ['admin', 'proxy']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const body = await readJsonBody(req);
        const scoped = enforceTenantScope(auth, body.tenantId);
        if (!scoped.ok) return sendError(res, scoped.status, scoped.code, scoped.message);

        const policy = store.getPolicyForTenant(scoped.tenantId, body.policyId);
        const scan = scanPrompt({
          prompt: body.prompt,
          messages: body.messages,
          policy,
          customRules: body.customRules
        });

        const inspection = store.recordInspection({
          tenantId: scoped.tenantId,
          policyId: policy.id,
          type: 'scan',
          decision: scan.decision,
          riskScore: scan.riskScore,
          categories: scan.categories,
          piiCount: 0,
          canaryLeaked: false,
          schemaValid: null,
          failoverOccurred: false,
          routeName: null,
          model: null,
          totalTokens: 0,
          estCostUsd: 0,
          latencyMs: scan.latencyMs,
          summary: scan.findings.length
            ? `${scan.decision}: ${scan.findings.map((f) => f.ruleId).join(', ')} (risk=${scan.riskScore})`
            : 'Clean prompt scan (risk=0)'
        });

        if (scan.blocked) {
          store.appendAudit({
            tenantId: scoped.tenantId,
            action: 'guard.scan_blocked',
            actor: auth.actor,
            decision: 'BLOCK',
            summary: inspection.summary,
            metadata: { inspectionId: inspection.id, riskScore: scan.riskScore, categories: scan.categories }
          });
          await dispatchSecurityWebhooks({
            store,
            eventType: 'injection.blocked',
            tenantId: scoped.tenantId,
            payload: { inspectionId: inspection.id, riskScore: scan.riskScore, categories: scan.categories },
            allowPrivate: allowPrivateWebhooks
          });
        }

        sseHub.publish('inspection', inspection);
        return sendJson(res, 200, { inspectionId: inspection.id, tenantId: scoped.tenantId, policyId: policy.id, ...scan });
      }

      if (method === 'POST' && pathname === '/api/guard/scrub') {
        const auth = authenticate(req, urlObj, ['admin', 'proxy']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const body = await readJsonBody(req);
        const scoped = enforceTenantScope(auth, body.tenantId);
        if (!scoped.ok) return sendError(res, scoped.status, scoped.code, scoped.message);

        const policy = store.getPolicyForTenant(scoped.tenantId, body.policyId);
        const entityActions = { ...(policy.entityActions || {}), ...(body.entityActions || {}) };

        let result;
        if (Array.isArray(body.messages)) {
          result = scrubMessages(body.messages, {
            entityActions,
            enabledEntities: body.enabledEntities || null,
            scrubSystemMessages: body.scrubSystemMessages === true
          });
        } else {
          result = scrubText(body.text ?? body.prompt ?? '', {
            entityActions,
            enabledEntities: body.enabledEntities || null
          });
        }

        let vaultSessionId = null;
        if (Object.keys(result.mapping).length > 0 && !result.blocked) {
          const session = createEncryptedVaultSession({
            tenantId: scoped.tenantId,
            mapping: result.mapping,
            masterKey: store.masterKey,
            ttlSeconds: body.ttlSeconds || policy.vaultTtlSeconds || 900,
            ephemeral: body.ephemeral ?? policy.ephemeralVault ?? false
          });
          store.addVaultSession(session);
          vaultSessionId = session.id;
        }

        const inspection = store.recordInspection({
          tenantId: scoped.tenantId,
          policyId: policy.id,
          type: 'scrub',
          decision: result.blocked ? 'BLOCK' : 'ALLOW',
          riskScore: result.blocked ? 90 : 0,
          categories: result.blocked ? ['PROHIBITED_SECRET_EXPOSURE'] : [],
          piiCount: result.detections.length,
          canaryLeaked: false,
          schemaValid: null,
          failoverOccurred: false,
          routeName: null,
          model: null,
          totalTokens: 0,
          estCostUsd: 0,
          latencyMs: 1.0,
          summary: result.blocked
            ? `Blocked prohibited secret(s): ${result.blockedEntities.map((e) => e.type).join(', ')}`
            : `Scrubbed ${result.detections.length} PII/secret entities${vaultSessionId ? ` into AES-256-GCM vault ${vaultSessionId}` : ''}`
        });

        if (result.blocked) {
          store.appendAudit({
            tenantId: scoped.tenantId,
            action: 'pii.secret_blocked',
            actor: auth.actor,
            decision: 'BLOCK',
            summary: inspection.summary,
            metadata: { inspectionId: inspection.id, blockedTypes: result.blockedEntities.map((e) => e.type) }
          });
          await dispatchSecurityWebhooks({
            store,
            eventType: 'pii.secret_blocked',
            tenantId: scoped.tenantId,
            payload: { inspectionId: inspection.id, blockedEntities: result.blockedEntities },
            allowPrivate: allowPrivateWebhooks
          });
        }

        sseHub.publish('inspection', inspection);
        return sendJson(res, result.blocked ? 422 : 200, {
          inspectionId: inspection.id,
          tenantId: scoped.tenantId,
          blocked: result.blocked,
          blockedEntities: result.blockedEntities,
          scrubbedText: result.scrubbedText,
          scrubbedMessages: result.scrubbedMessages,
          detections: result.detections,
          vaultSessionId,
          tokenCount: Object.keys(result.mapping).length
        });
      }

      if (method === 'POST' && pathname === '/api/guard/rehydrate') {
        const auth = authenticate(req, urlObj, ['admin', 'proxy']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const body = await readJsonBody(req);
        if (!body.vaultSessionId) {
          return sendError(res, 400, 'MISSING_VAULT_SESSION_ID', 'vaultSessionId is required');
        }
        const session = store.getVaultSession(body.vaultSessionId);
        if (!session) {
          return sendError(res, 404, 'VAULT_SESSION_NOT_FOUND', 'Vault session not found');
        }
        const scoped = enforceTenantScope(auth, session.tenantId);
        if (!scoped.ok) return sendError(res, scoped.status, scoped.code, scoped.message);

        const out = rehydrateWithVaultSession(body.text ?? '', session, store.masterKey);
        session.rehydrateCount = (session.rehydrateCount || 0) + 1;
        if (session.ephemeral || body.burnAfterRead === true) {
          store.burnVaultSession(session.id);
        } else {
          store.persist();
        }
        return sendJson(res, 200, {
          vaultSessionId: session.id,
          burned: Boolean(session.burnedAt),
          ...out
        });
      }

      if (method === 'POST' && pathname === '/api/guard/validate-output') {
        const auth = authenticate(req, urlObj, ['admin', 'proxy']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const body = await readJsonBody(req);
        const scoped = enforceTenantScope(auth, body.tenantId);
        if (!scoped.ok) return sendError(res, scoped.status, scoped.code, scoped.message);

        const policy = store.getPolicyForTenant(scoped.tenantId, body.policyId);
        let schemaObj = body.schema || null;
        if (!schemaObj && body.schemaId) {
          const found = store.state.schemas.find((s) => s.id === body.schemaId);
          if (!found) return sendError(res, 404, 'SCHEMA_NOT_FOUND', `Schema "${body.schemaId}" not found`);
          schemaObj = found.schema;
        }
        const canaryTokens = [
          ...(policy.canaryTokens || []),
          ...(Array.isArray(body.canaryTokens) ? body.canaryTokens : [])
        ];
        const result = validateModelOutput(body.output ?? '', {
          schema: schemaObj,
          extractJson: body.extractJson !== false,
          canaryTokens,
          blockMarkdownExfil: policy.blockMarkdownExfil !== false,
          outboundDlp: policy.outboundDlp !== false,
          forbiddenPhrases: body.forbiddenPhrases || []
        });

        if (result.canaryLeaked) {
          store.appendAudit({
            tenantId: scoped.tenantId,
            action: 'canary.leaked',
            actor: auth.actor,
            decision: 'BLOCK',
            summary: `Canary leak intercepted in output validation (${result.leakedCanaries.join(', ')})`,
            metadata: { leakedCanaries: result.leakedCanaries }
          });
          await dispatchSecurityWebhooks({
            store,
            eventType: 'canary.leaked',
            tenantId: scoped.tenantId,
            payload: { leakedCanaries: result.leakedCanaries },
            allowPrivate: allowPrivateWebhooks
          });
        }

        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/guard/canary') {
        const auth = authenticate(req, urlObj, ['admin', 'proxy']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const body = await readJsonBody(req);
        const generated = generateCanaryToken(body.prefix || 'PG_CANARY');
        if (body.attachToPolicyId) {
          const pol = store.state.policies.find((p) => p.id === body.attachToPolicyId);
          if (pol) {
            pol.canaryTokens ||= [];
            pol.canaryTokens.push(generated.token);
            store.persist();
          }
        }
        return sendJson(res, 201, generated);
      }

      // =====================================================================
      // 7. Drop-In OpenAI-Compatible Governance Proxy: POST /v1/chat/completions
      // =====================================================================
      if (method === 'POST' && pathname === '/v1/chat/completions') {
        const auth = authenticate(req, urlObj, ['admin', 'proxy']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);

        const startedAt = Date.now();
        const body = await readJsonBody(req);
        if (!Array.isArray(body.messages) || body.messages.length === 0) {
          return sendError(res, 400, 'INVALID_MESSAGES', 'messages must be a non-empty array');
        }

        const pgOpts = body.promptguard || {};
        const reqTenantId = req.headers['x-promptguard-tenant'] || pgOpts.tenantId || null;
        const scoped = enforceTenantScope(auth, reqTenantId);
        if (!scoped.ok) return sendError(res, scoped.status, scoped.code, scoped.message);
        const tenantId = scoped.tenantId;
        const tenant = store.getTenant(tenantId);
        if (tenant) store.resetDailyUsageIfNeeded(tenant);

        const policyId = req.headers['x-promptguard-policy'] || pgOpts.policyId || null;
        const policy = store.getPolicyForTenant(tenantId, policyId);
        const schemaId = req.headers['x-promptguard-schema'] || pgOpts.schemaId || null;
        const schemaEntry = schemaId ? store.state.schemas.find((s) => s.id === schemaId) : null;
        const inlineSchema = pgOpts.schema || null;
        const activeSchema = inlineSchema || schemaEntry?.schema || null;
        const preferredRouteId = req.headers['x-promptguard-route'] || pgOpts.routeId || null;
        const model = body.model || 'pg-sandbox-llm-v1';

        // Stage 1: Model Allowlist Enforcement
        if (Array.isArray(policy.allowedModels) && policy.allowedModels.length > 0 && !policy.allowedModels.includes(model)) {
          const ins = store.recordInspection({
            tenantId,
            policyId: policy.id,
            type: 'proxy',
            decision: 'BLOCK',
            riskScore: 70,
            categories: ['DISALLOWED_MODEL'],
            piiCount: 0,
            canaryLeaked: false,
            schemaValid: null,
            failoverOccurred: false,
            routeName: null,
            model,
            totalTokens: 0,
            estCostUsd: 0,
            latencyMs: Math.max(1, Date.now() - startedAt),
            summary: `Blocked disallowed model "${model}" under policy "${policy.name}"`
          });
          sseHub.publish('inspection', ins);
          return sendError(res, 403, 'MODEL_NOT_ALLOWED', `Model "${model}" is not in policy allowlist`, {
            allowedModels: policy.allowedModels,
            inspectionId: ins.id
          });
        }

        // Stage 2: Daily Token & Spend Budget Check
        const tokenEst = estimateTokens(body.messages, body.max_tokens);
        if (tenant) {
          if (tenant.dailyTokenLimit > 0 && (tenant.tokensUsedToday + tokenEst.promptTokens) > tenant.dailyTokenLimit) {
            await dispatchSecurityWebhooks({
              store,
              eventType: 'budget.exceeded',
              tenantId,
              payload: { reason: 'DAILY_TOKEN_LIMIT', used: tenant.tokensUsedToday, limit: tenant.dailyTokenLimit },
              allowPrivate: allowPrivateWebhooks
            });
            return sendError(res, 429, 'DAILY_TOKEN_BUDGET_EXCEEDED', 'Tenant daily token quota exceeded', {
              tokensUsedToday: tenant.tokensUsedToday,
              dailyTokenLimit: tenant.dailyTokenLimit
            });
          }
          if (tenant.dailyBudgetUsd > 0 && tenant.spendUsdToday >= tenant.dailyBudgetUsd) {
            await dispatchSecurityWebhooks({
              store,
              eventType: 'budget.exceeded',
              tenantId,
              payload: { reason: 'DAILY_USD_BUDGET', used: tenant.spendUsdToday, limit: tenant.dailyBudgetUsd },
              allowPrivate: allowPrivateWebhooks
            });
            return sendError(res, 429, 'DAILY_USD_BUDGET_EXCEEDED', 'Tenant daily USD spend limit exceeded', {
              spendUsdToday: tenant.spendUsdToday,
              dailyBudgetUsd: tenant.dailyBudgetUsd
            });
          }
        }

        // Stage 3: Inbound Prompt Injection Firewall Scan
        const scan = scanPrompt({ messages: body.messages, policy });
        if (scan.blocked) {
          const ins = store.recordInspection({
            tenantId,
            policyId: policy.id,
            type: 'proxy',
            decision: 'BLOCK',
            riskScore: scan.riskScore,
            categories: scan.categories,
            piiCount: 0,
            canaryLeaked: false,
            schemaValid: null,
            failoverOccurred: false,
            routeName: null,
            model,
            totalTokens: 0,
            estCostUsd: 0,
            latencyMs: Math.max(1, Date.now() - startedAt),
            summary: `Firewall blocked prompt injection (risk=${scan.riskScore}, rules=${scan.findings.map((f) => f.ruleId).join(',')})`
          });
          store.appendAudit({
            tenantId,
            action: 'proxy.injection_blocked',
            actor: auth.actor,
            decision: 'BLOCK',
            summary: ins.summary,
            metadata: { inspectionId: ins.id, riskScore: scan.riskScore, categories: scan.categories }
          });
          await dispatchSecurityWebhooks({
            store,
            eventType: 'injection.blocked',
            tenantId,
            payload: { inspectionId: ins.id, riskScore: scan.riskScore, categories: scan.categories, findings: scan.findings },
            allowPrivate: allowPrivateWebhooks
          });
          sseHub.publish('inspection', ins);
          return sendJson(res, 403, {
            error: {
              code: 'PROMPT_INJECTION_BLOCKED',
              message: 'Request blocked by PromptGuard Injection Firewall',
              inspectionId: ins.id,
              riskScore: scan.riskScore,
              categories: scan.categories,
              findings: scan.findings
            }
          }, {
            'x-promptguard-decision': 'BLOCK',
            'x-promptguard-risk-score': String(scan.riskScore),
            'x-promptguard-inspection-id': ins.id
          });
        }

        // Stage 4: Inbound Reversible AES-256-GCM PII / Secret Scrubbing
        let outboundMessages = body.messages;
        let vaultSession = null;
        let piiDetections = [];
        if (policy.piiEnabled !== false && pgOpts.skipPii !== true) {
          const scrub = scrubMessages(body.messages, {
            entityActions: policy.entityActions || {},
            scrubSystemMessages: false
          });
          piiDetections = scrub.detections;
          if (scrub.blocked) {
            const ins = store.recordInspection({
              tenantId,
              policyId: policy.id,
              type: 'proxy',
              decision: 'BLOCK',
              riskScore: 95,
              categories: ['PROHIBITED_SECRET_EXPOSURE'],
              piiCount: scrub.detections.length,
              canaryLeaked: false,
              schemaValid: null,
              failoverOccurred: false,
              routeName: null,
              model,
              totalTokens: 0,
              estCostUsd: 0,
              latencyMs: Math.max(1, Date.now() - startedAt),
              summary: `Blocked prohibited secret leak to LLM (${scrub.blockedEntities.map((e) => e.type).join(', ')})`
            });
            store.appendAudit({
              tenantId,
              action: 'proxy.secret_blocked',
              actor: auth.actor,
              decision: 'BLOCK',
              summary: ins.summary,
              metadata: { inspectionId: ins.id, blockedTypes: scrub.blockedEntities.map((e) => e.type) }
            });
            await dispatchSecurityWebhooks({
              store,
              eventType: 'pii.secret_blocked',
              tenantId,
              payload: { inspectionId: ins.id, blockedEntities: scrub.blockedEntities },
              allowPrivate: allowPrivateWebhooks
            });
            sseHub.publish('inspection', ins);
            return sendJson(res, 422, {
              error: {
                code: 'PROHIBITED_SECRET_BLOCKED',
                message: 'Request contained prohibited API secret or private key and was blocked before leaving your perimeter',
                inspectionId: ins.id,
                blockedEntities: scrub.blockedEntities
              }
            }, {
              'x-promptguard-decision': 'BLOCK',
              'x-promptguard-inspection-id': ins.id
            });
          }
          outboundMessages = scrub.scrubbedMessages;
          if (Object.keys(scrub.mapping).length > 0) {
            vaultSession = createEncryptedVaultSession({
              tenantId,
              mapping: scrub.mapping,
              masterKey: store.masterKey,
              ttlSeconds: policy.vaultTtlSeconds || 900,
              ephemeral: Boolean(policy.ephemeralVault)
            });
            store.addVaultSession(vaultSession);
          }
        }

        // Stage 5: Execute Upstream Call with Multi-Provider Failover & Circuit Breakers
        const upstreamPayload = { ...body, model, messages: outboundMessages };
        let proxyRes = await executeWithFailover({
          routes: store.state.routes,
          payload: upstreamPayload,
          preferredRouteId,
          allowPrivateUpstreams,
          schemaObj: activeSchema ? { schema: activeSchema } : null
        });
        store.persist();

        if (!proxyRes.ok) {
          return sendError(res, proxyRes.status || 502, 'UPSTREAM_ROUTE_FAILED', proxyRes.error, {
            attempts: proxyRes.attempts
          });
        }

        if (proxyRes.failoverOccurred) {
          await dispatchSecurityWebhooks({
            store,
            eventType: 'route.failover',
            tenantId,
            payload: { selectedRoute: proxyRes.route.name, attempts: proxyRes.attempts },
            allowPrivate: allowPrivateWebhooks
          });
        }

        // Stage 6: Outbound Guard (Canary Leak, Markdown Exfil, Outbound DLP, JSON Schema + Optional 1-Shot Repair)
        const getAssistantText = (data) => data?.choices?.[0]?.message?.content ?? '';
        const canaryTokens = [
          ...(policy.canaryTokens || []),
          ...(Array.isArray(pgOpts.canaryTokens) ? pgOpts.canaryTokens : [])
        ];

        let rawAssistantText = getAssistantText(proxyRes.data);
        let outGuard = validateModelOutput(rawAssistantText, {
          schema: activeSchema,
          extractJson: true,
          canaryTokens,
          blockMarkdownExfil: policy.blockMarkdownExfil !== false,
          outboundDlp: policy.outboundDlp !== false
        });

        let schemaRepairAttempted = false;
        if (activeSchema && outGuard.schemaErrors.length > 0 && policy.autoRepairSchema !== false && pgOpts.autoRepairSchema !== false) {
          schemaRepairAttempted = true;
          const repairPayload = {
            ...upstreamPayload,
            messages: [
              ...outboundMessages,
              { role: 'assistant', content: rawAssistantText },
              { role: 'user', content: outGuard.repairHint }
            ]
          };
          const retryRes = await executeWithFailover({
            routes: store.state.routes,
            payload: repairPayload,
            preferredRouteId: proxyRes.route.id,
            allowPrivateUpstreams,
            schemaObj: { schema: activeSchema }
          });
          if (retryRes.ok) {
            proxyRes = retryRes;
            rawAssistantText = getAssistantText(proxyRes.data);
            outGuard = validateModelOutput(rawAssistantText, {
              schema: activeSchema,
              extractJson: true,
              canaryTokens,
              blockMarkdownExfil: policy.blockMarkdownExfil !== false,
              outboundDlp: policy.outboundDlp !== false
            });
          }
        }

        // Compute usage & cost regardless of outbound block
        const promptTok = proxyRes.data?.usage?.prompt_tokens ?? tokenEst.promptTokens;
        const compTok = proxyRes.data?.usage?.completion_tokens ?? Math.ceil(rawAssistantText.length / 4);
        const totalTok = proxyRes.data?.usage?.total_tokens ?? (promptTok + compTok);
        const estCost = estimateCostUsd(promptTok, compTok, proxyRes.route);
        if (tenant) store.recordTenantUsage(tenantId, totalTok, estCost);

        // Hard block on Canary Leak or Outbound Secret Leak or Markdown Exfil
        const securityViolations = outGuard.violations.filter((v) => v.type !== 'SCHEMA_VALIDATION_FAILED');
        if (securityViolations.length > 0) {
          const ins = store.recordInspection({
            tenantId,
            policyId: policy.id,
            type: 'proxy',
            decision: 'BLOCK',
            riskScore: 100,
            categories: securityViolations.map((v) => v.type),
            piiCount: piiDetections.length,
            canaryLeaked: outGuard.canaryLeaked,
            schemaValid: activeSchema ? outGuard.schemaErrors.length === 0 : null,
            failoverOccurred: proxyRes.failoverOccurred,
            routeName: proxyRes.route.name,
            model: proxyRes.data?.model || model,
            totalTokens: totalTok,
            estCostUsd: estCost,
            latencyMs: Math.max(1, Date.now() - startedAt),
            summary: `Blocked unsafe LLM output: ${securityViolations.map((v) => v.type).join(', ')}`
          });
          store.appendAudit({
            tenantId,
            action: outGuard.canaryLeaked ? 'canary.leaked' : 'proxy.output_blocked',
            actor: auth.actor,
            decision: 'BLOCK',
            summary: ins.summary,
            metadata: { inspectionId: ins.id, violations: securityViolations }
          });
          if (outGuard.canaryLeaked) {
            await dispatchSecurityWebhooks({
              store,
              eventType: 'canary.leaked',
              tenantId,
              payload: { inspectionId: ins.id, leakedCanaries: outGuard.leakedCanaries },
              allowPrivate: allowPrivateWebhooks
            });
          }
          sseHub.publish('inspection', ins);
          return sendJson(res, 422, {
            error: {
              code: outGuard.canaryLeaked ? 'CANARY_LEAK_BLOCKED' : 'UNSAFE_OUTPUT_BLOCKED',
              message: 'Upstream LLM response was intercepted by PromptGuard Outbound Guard',
              inspectionId: ins.id,
              violations: securityViolations
            }
          }, {
            'x-promptguard-decision': 'BLOCK',
            'x-promptguard-inspection-id': ins.id
          });
        }

        // Reject if JSON Schema failed after repair
        if (activeSchema && outGuard.schemaErrors.length > 0) {
          const ins = store.recordInspection({
            tenantId,
            policyId: policy.id,
            type: 'proxy',
            decision: 'BLOCK',
            riskScore: 50,
            categories: ['SCHEMA_VALIDATION_FAILED'],
            piiCount: piiDetections.length,
            canaryLeaked: false,
            schemaValid: false,
            failoverOccurred: proxyRes.failoverOccurred,
            routeName: proxyRes.route.name,
            model: proxyRes.data?.model || model,
            totalTokens: totalTok,
            estCostUsd: estCost,
            latencyMs: Math.max(1, Date.now() - startedAt),
            summary: `Output failed JSON Schema validation (${outGuard.schemaErrors.length} error(s))`
          });
          await dispatchSecurityWebhooks({
            store,
            eventType: 'schema.failed',
            tenantId,
            payload: { inspectionId: ins.id, schemaErrors: outGuard.schemaErrors },
            allowPrivate: allowPrivateWebhooks
          });
          sseHub.publish('inspection', ins);
          return sendJson(res, 422, {
            error: {
              code: 'OUTPUT_SCHEMA_VALIDATION_FAILED',
              message: 'LLM response failed strict JSON Schema enforcement',
              inspectionId: ins.id,
              schemaRepairAttempted,
              schemaErrors: outGuard.schemaErrors
            }
          }, {
            'x-promptguard-decision': 'BLOCK',
            'x-promptguard-inspection-id': ins.id
          });
        }

        // Stage 7: Re-Hydrate Allowed Vaulted PII Tokens in Response
        let finalResponse = structuredClone(proxyRes.data);
        let rehydratedCount = 0;
        const shouldRehydrate = policy.rehydrateResponses !== false && pgOpts.rehydrate !== false;
        if (vaultSession && shouldRehydrate && finalResponse?.choices?.[0]?.message?.content) {
          const rehyd = rehydrateWithVaultSession(
            finalResponse.choices[0].message.content,
            vaultSession,
            store.masterKey
          );
          finalResponse.choices[0].message.content = rehyd.rehydratedText;
          rehydratedCount = rehyd.replacedCount;
          vaultSession.rehydrateCount += 1;
          if (vaultSession.ephemeral) {
            store.burnVaultSession(vaultSession.id);
          } else {
            store.persist();
          }
        }

        const totalLatencyMs = Math.max(1, Date.now() - startedAt);
        const finalDecision = scan.decision === 'WARN' ? 'WARN' : 'ALLOW';
        const ins = store.recordInspection({
          tenantId,
          policyId: policy.id,
          type: 'proxy',
          decision: finalDecision,
          riskScore: scan.riskScore,
          categories: scan.categories,
          piiCount: piiDetections.length,
          canaryLeaked: false,
          schemaValid: activeSchema ? true : null,
          failoverOccurred: proxyRes.failoverOccurred,
          routeName: proxyRes.route.name,
          model: finalResponse.model || model,
          totalTokens: totalTok,
          estCostUsd: estCost,
          latencyMs: totalLatencyMs,
          summary: piiDetections.length > 0
            ? `Proxied via ${proxyRes.route.name}; scrubbed ${piiDetections.length} PII & re-hydrated ${rehydratedCount} token(s)`
            : `Proxied cleanly via ${proxyRes.route.name}${proxyRes.failoverOccurred ? ' (failover)' : ''}`
        });

        store.appendAudit({
          tenantId,
          action: 'proxy.completed',
          actor: auth.actor,
          decision: finalDecision,
          summary: ins.summary,
          metadata: {
            inspectionId: ins.id,
            routeId: proxyRes.route.id,
            piiCount: piiDetections.length,
            rehydratedCount,
            failoverOccurred: proxyRes.failoverOccurred,
            totalTokens: totalTok
          }
        });

        sseHub.publish('inspection', ins);

        // Attach transparent governance metadata alongside OpenAI-compatible payload
        finalResponse.promptguard = {
          inspectionId: ins.id,
          decision: finalDecision,
          riskScore: scan.riskScore,
          categories: scan.categories,
          piiScrubbedCount: piiDetections.length,
          piiRehydratedCount: rehydratedCount,
          vaultSessionId: vaultSession ? vaultSession.id : null,
          vaultBurned: vaultSession ? Boolean(vaultSession.burnedAt) : false,
          routeId: proxyRes.route.id,
          routeName: proxyRes.route.name,
          failoverOccurred: proxyRes.failoverOccurred,
          attempts: proxyRes.attempts,
          schemaValidated: Boolean(activeSchema),
          schemaRepairAttempted,
          parsedJson: outGuard.parsedJson,
          estCostUsd: estCost,
          latencyMs: totalLatencyMs,
          scrubbedPromptPreview: outboundMessages
            .filter((m) => m.role === 'user')
            .map((m) => m.content)
            .join('\n')
            .slice(0, 400),
          rawUpstreamOutputPreview: rawAssistantText.slice(0, 400)
        };

        return sendJson(res, 200, finalResponse, {
          'x-promptguard-decision': finalDecision,
          'x-promptguard-risk-score': String(scan.riskScore),
          'x-promptguard-inspection-id': ins.id,
          'x-promptguard-route': proxyRes.route.id,
          'x-promptguard-pii-count': String(piiDetections.length),
          'x-promptguard-vault-session': vaultSession ? vaultSession.id : '',
          'x-promptguard-latency-ms': String(totalLatencyMs)
        });
      }

      // =====================================================================
      // 8. Tenants & Signed Customer Portal Links
      // =====================================================================
      if (method === 'GET' && pathname === '/api/tenants') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const list = auth.tenantId
          ? store.state.tenants.filter((t) => t.id === auth.tenantId)
          : store.state.tenants;
        list.forEach((t) => store.resetDailyUsageIfNeeded(t));
        return sendJson(res, 200, { tenants: list });
      }

      if (method === 'POST' && pathname === '/api/tenants') {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const body = await readJsonBody(req);
        if (!body.name) return sendError(res, 400, 'MISSING_NAME', 'Tenant name is required');
        const tenant = {
          id: body.id || randomId('ten'),
          name: String(body.name).trim(),
          plan: String(body.plan || 'Pro'),
          activePolicyId: body.activePolicyId || store.state.policies[0]?.id || null,
          dailyTokenLimit: Number(body.dailyTokenLimit ?? 250000),
          dailyBudgetUsd: Number(body.dailyBudgetUsd ?? 25),
          tokensUsedToday: 0,
          spendUsdToday: 0,
          usageDate: new Date().toISOString().slice(0, 10),
          createdAt: new Date().toISOString()
        };
        store.state.tenants.push(tenant);
        store.appendAudit({
          tenantId: tenant.id,
          action: 'tenant.created',
          actor: auth.actor,
          decision: 'ALLOW',
          summary: `Created tenant "${tenant.name}" (${tenant.plan})`,
          metadata: { tenantId: tenant.id }
        });
        return sendJson(res, 201, { tenant });
      }

      const tenantPortalMatch = /^\/api\/tenants\/([^/]+)\/portal-link$/.exec(pathname);
      if (method === 'POST' && tenantPortalMatch) {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const tenant = store.getTenant(decodeURIComponent(tenantPortalMatch[1]));
        if (!tenant) return sendError(res, 404, 'TENANT_NOT_FOUND', 'Tenant not found');
        const body = await readJsonBody(req);
        const ttlSec = Math.max(60, Math.min(86400 * 30, Number(body.ttlSeconds) || 86400));
        const exp = Date.now() + ttlSec * 1000;
        const token = signPortalToken({ tenantId: tenant.id, exp }, store.state.portalSigningSecret);
        return sendJson(res, 201, {
          tenantId: tenant.id,
          token,
          expiresAt: new Date(exp).toISOString(),
          portalPath: `/portal?token=${encodeURIComponent(token)}`
        });
      }

      const tenantIdMatch = /^\/api\/tenants\/([^/]+)$/.exec(pathname);
      if (tenantIdMatch) {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const tid = decodeURIComponent(tenantIdMatch[1]);
        const idx = store.state.tenants.findIndex((t) => t.id === tid);
        if (idx === -1) return sendError(res, 404, 'TENANT_NOT_FOUND', 'Tenant not found');
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          const t = store.state.tenants[idx];
          if (body.name !== undefined) t.name = String(body.name).trim();
          if (body.plan !== undefined) t.plan = String(body.plan);
          if (body.activePolicyId !== undefined) t.activePolicyId = body.activePolicyId;
          if (body.dailyTokenLimit !== undefined) t.dailyTokenLimit = Number(body.dailyTokenLimit);
          if (body.dailyBudgetUsd !== undefined) t.dailyBudgetUsd = Number(body.dailyBudgetUsd);
          store.persist();
          return sendJson(res, 200, { tenant: t });
        }
        if (method === 'DELETE') {
          const [removed] = store.state.tenants.splice(idx, 1);
          store.persist();
          return sendJson(res, 200, { deleted: removed.id });
        }
      }

      // =====================================================================
      // 9. Governance Policies CRUD
      // =====================================================================
      if (method === 'GET' && pathname === '/api/policies') {
        const auth = authenticate(req, urlObj, ['admin', 'audit', 'proxy']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        return sendJson(res, 200, { policies: store.state.policies });
      }

      if (method === 'POST' && pathname === '/api/policies') {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const body = await readJsonBody(req);
        if (!body.name) return sendError(res, 400, 'MISSING_NAME', 'Policy name is required');
        // Validate any custom regex patterns against ReDoS before saving
        const customRules = Array.isArray(body.customRules) ? body.customRules : [];
        for (const r of customRules) {
          if (r.isRegex) compileSafeRegex(r.pattern, 'gi');
        }
        const policy = {
          id: body.id || randomId('pol'),
          name: String(body.name).trim(),
          description: String(body.description || ''),
          mode: ['enforce', 'monitor', 'strict'].includes(body.mode) ? body.mode : 'enforce',
          warnThreshold: Number(body.warnThreshold ?? 35),
          blockThreshold: Number(body.blockThreshold ?? 60),
          piiEnabled: body.piiEnabled !== false,
          rehydrateResponses: body.rehydrateResponses !== false,
          ephemeralVault: Boolean(body.ephemeralVault),
          vaultTtlSeconds: Number(body.vaultTtlSeconds ?? 900),
          entityActions: body.entityActions || {
            PRIVATE_KEY: 'BLOCK',
            API_SECRET: 'BLOCK',
            CREDIT_CARD: 'VAULT_TOKENIZE',
            IBAN: 'VAULT_TOKENIZE',
            SSN: 'VAULT_TOKENIZE',
            EMAIL: 'VAULT_TOKENIZE',
            PHONE: 'VAULT_TOKENIZE',
            VN_CCCD: 'VAULT_TOKENIZE',
            IP_ADDRESS: 'MASK'
          },
          allowedModels: Array.isArray(body.allowedModels) ? body.allowedModels : [],
          blockMarkdownExfil: body.blockMarkdownExfil !== false,
          outboundDlp: body.outboundDlp !== false,
          autoRepairSchema: body.autoRepairSchema !== false,
          canaryTokens: Array.isArray(body.canaryTokens) ? body.canaryTokens : [],
          customRules,
          createdAt: new Date().toISOString()
        };
        store.state.policies.push(policy);
        store.appendAudit({
          action: 'policy.created',
          actor: auth.actor,
          decision: 'ALLOW',
          summary: `Created governance policy "${policy.name}" (${policy.mode})`,
          metadata: { policyId: policy.id }
        });
        return sendJson(res, 201, { policy });
      }

      const policyIdMatch = /^\/api\/policies\/([^/]+)$/.exec(pathname);
      if (policyIdMatch) {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const pid = decodeURIComponent(policyIdMatch[1]);
        const idx = store.state.policies.findIndex((p) => p.id === pid);
        if (idx === -1) return sendError(res, 404, 'POLICY_NOT_FOUND', 'Policy not found');
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          if (Array.isArray(body.customRules)) {
            for (const r of body.customRules) {
              if (r.isRegex) compileSafeRegex(r.pattern, 'gi');
            }
          }
          const updated = { ...store.state.policies[idx], ...body, id: pid };
          store.state.policies[idx] = updated;
          store.appendAudit({
            action: 'policy.updated',
            actor: auth.actor,
            decision: 'ALLOW',
            summary: `Updated governance policy "${updated.name}"`,
            metadata: { policyId: pid }
          });
          return sendJson(res, 200, { policy: updated });
        }
        if (method === 'DELETE') {
          const [removed] = store.state.policies.splice(idx, 1);
          store.persist();
          return sendJson(res, 200, { deleted: removed.id });
        }
      }

      // =====================================================================
      // 10. Upstream LLM Routes & Circuit Breakers
      // =====================================================================
      if (method === 'GET' && pathname === '/api/routes') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        return sendJson(res, 200, { routes: store.state.routes.map(sanitizeRoute) });
      }

      if (method === 'POST' && pathname === '/api/routes') {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const body = await readJsonBody(req);
        if (!body.name) return sendError(res, 400, 'MISSING_NAME', 'Route name is required');
        const provider = body.provider === 'sandbox' ? 'sandbox' : 'openai-compatible';
        let baseUrl = 'sandbox://local';
        if (provider !== 'sandbox') {
          baseUrl = assertSafeUrl(body.baseUrl, {
            allowPrivate: allowPrivateUpstreams || body.allowPrivate === true,
            label: 'Upstream baseUrl'
          });
        }
        const route = {
          id: body.id || randomId('rte'),
          name: String(body.name).trim(),
          provider,
          baseUrl,
          apiKey: String(body.apiKey || ''),
          defaultModel: String(body.defaultModel || 'gpt-4o-mini'),
          modelOverride: String(body.modelOverride || ''),
          priority: Number(body.priority ?? 100),
          enabled: body.enabled !== false,
          allowPrivate: Boolean(body.allowPrivate),
          timeoutMs: Number(body.timeoutMs ?? 12000),
          failureThreshold: Math.max(1, Number(body.failureThreshold ?? 3)),
          circuitCooldownMs: Number(body.circuitCooldownMs ?? 30000),
          inputCostPer1kUsd: Number(body.inputCostPer1kUsd ?? 0.0015),
          outputCostPer1kUsd: Number(body.outputCostPer1kUsd ?? 0.006),
          circuit: { state: 'CLOSED', failures: 0, openedAt: null, lastError: null },
          stats: { requests: 0, successes: 0, failures: 0 },
          createdAt: new Date().toISOString()
        };
        store.state.routes.push(route);
        store.persist();
        return sendJson(res, 201, { route: sanitizeRoute(route) });
      }

      const routeResetMatch = /^\/api\/routes\/([^/]+)\/reset-circuit$/.exec(pathname);
      if (method === 'POST' && routeResetMatch) {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const rid = decodeURIComponent(routeResetMatch[1]);
        const route = store.state.routes.find((r) => r.id === rid);
        if (!route) return sendError(res, 404, 'ROUTE_NOT_FOUND', 'Route not found');
        route.circuit = { state: 'CLOSED', failures: 0, openedAt: null, lastError: null };
        store.persist();
        return sendJson(res, 200, { route: sanitizeRoute(route) });
      }

      const routeIdMatch = /^\/api\/routes\/([^/]+)$/.exec(pathname);
      if (routeIdMatch) {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const rid = decodeURIComponent(routeIdMatch[1]);
        const idx = store.state.routes.findIndex((r) => r.id === rid);
        if (idx === -1) return sendError(res, 404, 'ROUTE_NOT_FOUND', 'Route not found');
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          const cur = store.state.routes[idx];
          if (body.baseUrl && cur.provider !== 'sandbox' && body.provider !== 'sandbox') {
            body.baseUrl = assertSafeUrl(body.baseUrl, {
              allowPrivate: allowPrivateUpstreams || body.allowPrivate === true || cur.allowPrivate === true,
              label: 'Upstream baseUrl'
            });
          }
          store.state.routes[idx] = { ...cur, ...body, id: rid };
          store.persist();
          return sendJson(res, 200, { route: sanitizeRoute(store.state.routes[idx]) });
        }
        if (method === 'DELETE') {
          const [removed] = store.state.routes.splice(idx, 1);
          store.persist();
          return sendJson(res, 200, { deleted: removed.id });
        }
      }

      // =====================================================================
      // 11. Output JSON Schemas Registry
      // =====================================================================
      if (method === 'GET' && pathname === '/api/schemas') {
        const auth = authenticate(req, urlObj, ['admin', 'audit', 'proxy']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        return sendJson(res, 200, { schemas: store.state.schemas });
      }

      if (method === 'POST' && pathname === '/api/schemas') {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const body = await readJsonBody(req);
        if (!body.name || !body.schema || typeof body.schema !== 'object') {
          return sendError(res, 400, 'INVALID_SCHEMA', 'name and schema object are required');
        }
        const entry = {
          id: body.id || randomId('sch'),
          name: String(body.name).trim(),
          description: String(body.description || ''),
          schema: body.schema,
          createdAt: new Date().toISOString()
        };
        store.state.schemas.push(entry);
        store.persist();
        return sendJson(res, 201, { schema: entry });
      }

      const schemaIdMatch = /^\/api\/schemas\/([^/]+)$/.exec(pathname);
      if (schemaIdMatch) {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const sid = decodeURIComponent(schemaIdMatch[1]);
        const idx = store.state.schemas.findIndex((s) => s.id === sid);
        if (idx === -1) return sendError(res, 404, 'SCHEMA_NOT_FOUND', 'Schema not found');
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          store.state.schemas[idx] = { ...store.state.schemas[idx], ...body, id: sid };
          store.persist();
          return sendJson(res, 200, { schema: store.state.schemas[idx] });
        }
        if (method === 'DELETE') {
          const [removed] = store.state.schemas.splice(idx, 1);
          store.persist();
          return sendJson(res, 200, { deleted: removed.id });
        }
      }

      // =====================================================================
      // 12. PII Vault Sessions Management
      // =====================================================================
      if (method === 'GET' && pathname === '/api/vault/sessions') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const sessions = store.state.vaultSessions
          .filter((s) => !auth.tenantId || s.tenantId === auth.tenantId)
          .map(sanitizeVaultSession);
        return sendJson(res, 200, { sessions });
      }

      if (method === 'POST' && pathname === '/api/vault/sweep') {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const resSweep = store.sweepExpiredVaults();
        return sendJson(res, 200, resSweep);
      }

      const vaultBurnMatch = /^\/api\/vault\/sessions\/([^/]+)\/burn$/.exec(pathname);
      if (method === 'POST' && vaultBurnMatch) {
        const auth = authenticate(req, urlObj, ['admin', 'proxy']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const vid = decodeURIComponent(vaultBurnMatch[1]);
        const session = store.getVaultSession(vid);
        if (!session) return sendError(res, 404, 'VAULT_SESSION_NOT_FOUND', 'Vault session not found');
        const scoped = enforceTenantScope(auth, session.tenantId);
        if (!scoped.ok) return sendError(res, scoped.status, scoped.code, scoped.message);
        const burned = store.burnVaultSession(vid);
        store.appendAudit({
          tenantId: session.tenantId,
          action: 'vault.burned',
          actor: auth.actor,
          decision: 'ALLOW',
          summary: `Cryptographically erased AES-256-GCM vault session ${vid}`,
          metadata: { vaultSessionId: vid }
        });
        return sendJson(res, 200, { session: sanitizeVaultSession(burned) });
      }

      // =====================================================================
      // 13. Inspections Log & Tamper-Evident Audit Chain
      // =====================================================================
      if (method === 'GET' && pathname === '/api/inspections') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const tenantFilter = auth.tenantId || urlObj.searchParams.get('tenantId') || null;
        const decisionFilter = urlObj.searchParams.get('decision') || null;
        const limit = Math.min(500, Math.max(1, Number(urlObj.searchParams.get('limit')) || 100));
        let items = store.state.inspections;
        if (tenantFilter) items = items.filter((i) => i.tenantId === tenantFilter);
        if (decisionFilter) items = items.filter((i) => i.decision === decisionFilter);
        return sendJson(res, 200, { inspections: items.slice(0, limit), total: items.length });
      }

      if (method === 'GET' && pathname === '/api/audit') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        let items = store.state.auditLog;
        if (auth.tenantId) items = items.filter((a) => a.tenantId === auth.tenantId);
        return sendJson(res, 200, { auditLog: [...items].reverse().slice(0, 200), total: items.length });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        return sendJson(res, 200, verifyAuditChain(store.state.auditLog));
      }

      // =====================================================================
      // 14. Scoped RBAC API Tokens
      // =====================================================================
      if (method === 'GET' && pathname === '/api/tokens') {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        return sendJson(res, 200, { tokens: store.state.tokens.map(sanitizeToken) });
      }

      if (method === 'POST' && pathname === '/api/tokens') {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const body = await readJsonBody(req);
        const created = createApiTokenRecord({
          name: body.name,
          scope: body.scope || 'proxy',
          tenantId: body.tenantId || null,
          expiresAt: body.expiresAt || null
        });
        store.state.tokens.unshift(created.record);
        store.appendAudit({
          tenantId: created.record.tenantId,
          action: 'token.created',
          actor: auth.actor,
          decision: 'ALLOW',
          summary: `Issued ${created.record.scope} token "${created.record.name}" (${created.record.prefix}...)`,
          metadata: { tokenId: created.record.id, scope: created.record.scope }
        });
        return sendJson(res, 201, {
          token: created.rawToken,
          record: sanitizeToken(created.record)
        });
      }

      const tokenRevokeMatch = /^\/api\/tokens\/([^/]+)\/revoke$/.exec(pathname);
      if (method === 'POST' && tokenRevokeMatch) {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const tokId = decodeURIComponent(tokenRevokeMatch[1]);
        const tok = store.state.tokens.find((t) => t.id === tokId);
        if (!tok) return sendError(res, 404, 'TOKEN_NOT_FOUND', 'Token not found');
        tok.revokedAt = new Date().toISOString();
        store.appendAudit({
          tenantId: tok.tenantId,
          action: 'token.revoked',
          actor: auth.actor,
          decision: 'ALLOW',
          summary: `Revoked API token ${tok.id} (${tok.prefix}...)`,
          metadata: { tokenId: tok.id }
        });
        return sendJson(res, 200, { record: sanitizeToken(tok) });
      }

      // =====================================================================
      // 15. SSRF-Guarded Signed Webhooks & Dual-Secret Rotation
      // =====================================================================
      if (method === 'GET' && pathname === '/api/webhooks') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        return sendJson(res, 200, {
          availableEvents: WEBHOOK_EVENTS,
          webhooks: store.state.webhooks.map(sanitizeWebhook)
        });
      }

      if (method === 'GET' && pathname === '/api/webhooks/deliveries') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        return sendJson(res, 200, { deliveries: store.state.webhookDeliveries.slice(0, 100) });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const body = await readJsonBody(req);
        if (!body.name || !body.url) return sendError(res, 400, 'MISSING_FIELDS', 'name and url are required');
        const safeUrl = assertSafeUrl(body.url, {
          allowPrivate: allowPrivateWebhooks || body.allowPrivate === true,
          label: 'Webhook URL'
        });
        const hook = {
          id: randomId('whk'),
          name: String(body.name).trim(),
          url: safeUrl,
          tenantId: body.tenantId || null,
          events: Array.isArray(body.events) && body.events.length ? body.events : ['*'],
          secret: body.secret || `whsec_${crypto.randomBytes(16).toString('hex')}`,
          previousSecret: null,
          allowPrivate: Boolean(body.allowPrivate),
          enabled: body.enabled !== false,
          createdAt: new Date().toISOString()
        };
        store.state.webhooks.unshift(hook);
        store.persist();
        return sendJson(res, 201, { webhook: sanitizeWebhook(hook), secret: hook.secret });
      }

      const whRotateMatch = /^\/api\/webhooks\/([^/]+)\/rotate-secret$/.exec(pathname);
      if (method === 'POST' && whRotateMatch) {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const wid = decodeURIComponent(whRotateMatch[1]);
        const hook = store.state.webhooks.find((w) => w.id === wid);
        if (!hook) return sendError(res, 404, 'WEBHOOK_NOT_FOUND', 'Webhook not found');
        hook.previousSecret = hook.secret;
        hook.secret = `whsec_${crypto.randomBytes(16).toString('hex')}`;
        store.persist();
        return sendJson(res, 200, {
          webhook: sanitizeWebhook(hook),
          secret: hook.secret,
          previousSecretRetained: true
        });
      }

      const whTestMatch = /^\/api\/webhooks\/([^/]+)\/test$/.exec(pathname);
      if (method === 'POST' && whTestMatch) {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const wid = decodeURIComponent(whTestMatch[1]);
        const hook = store.state.webhooks.find((w) => w.id === wid);
        if (!hook) return sendError(res, 404, 'WEBHOOK_NOT_FOUND', 'Webhook not found');
        const delivery = await deliverSingleWebhook({
          hook,
          eventType: 'webhook.test',
          tenantId: hook.tenantId,
          payload: { message: 'PromptGuard signed webhook connectivity check' },
          allowPrivate: allowPrivateWebhooks || hook.allowPrivate === true
        });
        store.recordWebhookDelivery(delivery);
        return sendJson(res, 200, { delivery });
      }

      const whIdMatch = /^\/api\/webhooks\/([^/]+)$/.exec(pathname);
      if (whIdMatch) {
        const auth = authenticate(req, urlObj, ['admin']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const wid = decodeURIComponent(whIdMatch[1]);
        const idx = store.state.webhooks.findIndex((w) => w.id === wid);
        if (idx === -1) return sendError(res, 404, 'WEBHOOK_NOT_FOUND', 'Webhook not found');
        if (method === 'PATCH') {
          const body = await readJsonBody(req);
          const cur = store.state.webhooks[idx];
          if (body.url) {
            body.url = assertSafeUrl(body.url, {
              allowPrivate: allowPrivateWebhooks || body.allowPrivate === true || cur.allowPrivate === true,
              label: 'Webhook URL'
            });
          }
          store.state.webhooks[idx] = { ...cur, ...body, id: wid };
          store.persist();
          return sendJson(res, 200, { webhook: sanitizeWebhook(store.state.webhooks[idx]) });
        }
        if (method === 'DELETE') {
          const [removed] = store.state.webhooks.splice(idx, 1);
          store.persist();
          return sendJson(res, 200, { deleted: removed.id });
        }
      }

      // =====================================================================
      // 16. Enterprise Compliance Exports (BOM CSV, A4 HTML, Forensic JSON)
      // =====================================================================
      if (method === 'GET' && pathname === '/api/export/csv') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const tenantFilter = auth.tenantId || urlObj.searchParams.get('tenantId') || null;
        const rows = tenantFilter
          ? store.state.inspections.filter((i) => i.tenantId === tenantFilter)
          : store.state.inspections;
        const buf = exportInspectionsCsv(rows);
        res.writeHead(200, {
          'content-type': 'text/csv; charset=utf-8',
          'content-disposition': 'attachment; filename="promptguard-inspections.csv"'
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/api/export/report.html') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        const tenantFilter = auth.tenantId || urlObj.searchParams.get('tenantId') || null;
        const html = exportComplianceReportHtml(store, { tenantId: tenantFilter });
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }

      if (method === 'GET' && pathname === '/api/export/forensic.json') {
        const auth = authenticate(req, urlObj, ['admin', 'audit']);
        if (!auth.ok) return sendError(res, auth.status, auth.code, auth.message);
        return sendJson(res, 200, exportForensicBundle(store), {
          'content-disposition': 'attachment; filename="promptguard-forensic-bundle.json"'
        });
      }

      return sendError(res, 404, 'NOT_FOUND', `Route not found: ${method} ${pathname}`);
    } catch (err) {
      const status = err.statusCode || 500;
      const code = err.code || 'INTERNAL_ERROR';
      return sendError(res, status, code, err.message || 'Internal server error');
    }
  }

  const httpServer = http.createServer((req, res) => {
    handleRequest(req, res);
  });

  return {
    server: httpServer,
    store,
    sseHub,
    listen(customPort = port, customHost = host) {
      return new Promise((resolve, reject) => {
        httpServer.once('error', reject);
        httpServer.listen(customPort, customHost, () => {
          const addr = httpServer.address();
          resolve({
            host: customHost,
            port: addr.port,
            baseUrl: `http://${customHost}:${addr.port}`
          });
        });
      });
    },
    close() {
      clearInterval(sweepInterval);
      sseHub.closeAll();
      return new Promise((resolve) => {
        httpServer.close(() => resolve());
        httpServer.closeAllConnections?.();
      });
    }
  };
}

// Direct CLI/container entrypoint
const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isDirectRun) {
  const app = createPromptGuardServer();
  app.listen().then(({ baseUrl }) => {
    console.log(`[PromptGuard] AI Governance Proxy & Operations Studio listening on ${baseUrl}`);
    console.log(`[PromptGuard] Default dev admin key: ${process.env.PROMPTGUARD_ADMIN_KEY || 'pg-admin-dev-key'}`);
  });
}
