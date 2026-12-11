import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { RateShieldStore } from './store.js';
import {
  authenticateRequest,
  authorizeAccess,
  signPortalToken,
  verifyPortalToken,
  validateWebhookUrl
} from './security.js';
import { WebhookEngine } from './webhook-engine.js';
import { SseHub } from './sse-hub.js';
import {
  exportLedgerCsv,
  exportUsageCsv,
  exportStatementHtml,
  exportPrometheusMetrics,
  exportForensicBundle
} from './exporters.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '../public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function sendJson(res, status, data, extraHeaders = {}) {
  const payload = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  res.end(payload);
}

function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': contentType,
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders
  });
  res.end(text);
}

async function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Request body exceeds limit'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error('Invalid JSON request body'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function serveStaticFile(res, filePath) {
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    return sendJson(res, 404, { error: 'Static asset not found' });
  }
  const ext = path.extname(filePath).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  res.writeHead(200, {
    'Content-Type': mime,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-cache'
  });
  fs.createReadStream(filePath).pipe(res);
}

export function createRateShieldServer(options = {}) {
  const port = options.port ?? (Number(process.env.PORT) || 4110);
  const host = options.host || process.env.HOST || '127.0.0.1';
  const adminApiKey = options.adminApiKey || process.env.RATESHIELD_API_KEY || 'rs_admin_demo_key_2026';
  const portalSecret = options.portalSecret || process.env.RATESHIELD_PORTAL_SECRET || `${adminApiKey}_portal_hmac`;
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : (process.env.RATESHIELD_DATA_FILE || path.resolve(__dirname, '../data/rateshield-state.json'));
  const allowPrivateWebhooks = options.allowPrivateWebhooks ?? (process.env.RATESHIELD_ALLOW_PRIVATE_WEBHOOKS === 'true');
  const seedDemo = options.seedDemo !== false;

  const store = new RateShieldStore({ dataFile, seedDemo });
  const webhookEngine = new WebhookEngine({ allowPrivateWebhooks });
  const sseHub = new SseHub();

  function requireAuth(req, res, reqUrl, { scope = 'read', tenantId = null } = {}) {
    const auth = authenticateRequest(req, adminApiKey, store, reqUrl);
    if (!auth.authenticated) {
      sendJson(res, 401, { error: auth.error });
      return null;
    }
    const perm = authorizeAccess(auth, { scope, tenantId });
    if (!perm.allowed) {
      sendJson(res, 403, { error: perm.reason });
      return null;
    }
    return auth;
  }

  function extractPortalToken(req, reqUrl) {
    const q = reqUrl.searchParams.get('token');
    if (q) return q.trim();
    const hdr = req.headers['x-portal-token'];
    if (typeof hdr === 'string' && hdr.trim()) return hdr.trim();
    const auth = req.headers.authorization;
    if (typeof auth === 'string' && auth.toLowerCase().startsWith('bearer rs_portal_')) {
      return auth.slice(7).trim();
    }
    return '';
  }

  async function fireAlerts(alerts, fallbackTenantId = null) {
    if (!Array.isArray(alerts) || alerts.length === 0) return [];
    const results = [];
    for (const alert of alerts) {
      const tid = alert.tenantId || fallbackTenantId;
      sseHub.broadcast('alert', alert, tid);
      const deliveries = await webhookEngine.dispatch(store, alert.event, alert, { tenantId: tid });
      results.push(...deliveries);
    }
    return results;
  }

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = reqUrl.pathname;
    const method = (req.method || 'GET').toUpperCase();

    // CORS headers for embeddable SDKs & portals
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-api-key, x-portal-token, Idempotency-Key');
    res.setHeader(
      'Access-Control-Expose-Headers',
      'RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset, RateLimit-Policy, Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset'
    );

    if (method === 'OPTIONS') {
      res.writeHead(204);
      return res.end();
    }

    try {
      // ---- Static UI & Customer Portal ----
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal.html')) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'));
      }
      if (method === 'GET' && ['/styles.css', '/app.js', '/portal.js'].includes(pathname)) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, pathname.slice(1)));
      }

      // ---- Public Health & Prometheus Metrics ----
      if (method === 'GET' && pathname === '/api/health') {
        const ledger = store.walletEngine.verifyIntegrity();
        return sendJson(res, 200, {
          status: 'ok',
          product: 'RateShield',
          version: '1.0.0',
          uptimeSec: Math.floor(process.uptime()),
          ledgerValid: ledger.valid,
          tenants: store.tenants.size,
          policies: store.policies.size
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, exportPrometheusMetrics(store), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // ---- Zero-Leakage Customer Usage Portal API (/api/portal/*) ----
      if (pathname.startsWith('/api/portal/') && pathname !== '/api/portal/tokens') {
        const rawTok = extractPortalToken(req, reqUrl);
        const verified = verifyPortalToken(rawTok, portalSecret);
        if (!verified.valid) {
          return sendJson(res, 401, { error: verified.error });
        }

        const tenant = store.getTenant(verified.tenantId);
        if (!tenant) return sendJson(res, 404, { error: 'Tenant not found' });
        const plan = store.getPlan(tenant.planId);
        const wallet = store.walletEngine.getWalletSummary(tenant.id);
        const usage = store.meteringEngine.aggregateUsage({ tenantId: tenant.id });
        const policies = store.getApplicablePolicies(tenant.id).map((p) => ({
          id: p.id,
          name: p.name,
          algorithm: p.algorithm,
          resourcePattern: p.resourcePattern,
          limit: p.limit,
          burst: p.burst,
          windowSec: p.windowSec
        }));

        if (method === 'GET' && pathname === '/api/portal/summary') {
          const ledgerCheck = store.walletEngine.verifyIntegrity();
          return sendJson(res, 200, {
            branding: {
              name: verified.brandingName || 'RateShield Usage Portal',
              accentColor: verified.accentColor || '#38bdf8'
            },
            permissions: {
              allowExport: verified.allowExport,
              expiresAt: verified.expiresAt
            },
            tenant: {
              id: tenant.id,
              name: tenant.name,
              status: tenant.status
            },
            plan: plan
              ? {
                  id: plan.id,
                  name: plan.name,
                  includedMonthlyCredits: plan.includedMonthlyCredits,
                  monthlyQuotaCredits: plan.monthlyQuotaCredits,
                  overagePolicy: plan.overagePolicy,
                  overageCapCredits: plan.overageCapCredits,
                  defaultRpm: plan.defaultRpm
                }
              : null,
            wallet,
            usage: {
              eventCount: usage.eventCount,
              totalCredits: usage.totalCredits,
              byMetric: usage.byMetric,
              byHour: usage.byHour
            },
            policies,
            ledgerProof: {
              valid: ledgerCheck.valid,
              headHash: ledgerCheck.headHash
            }
          });
        }

        if (method === 'GET' && pathname === '/api/portal/usage') {
          return sendJson(res, 200, {
            tenantId: tenant.id,
            ...usage
          });
        }

        if (method === 'GET' && pathname === '/api/portal/ledger') {
          const limit = Number(reqUrl.searchParams.get('limit')) || 50;
          return sendJson(res, 200, {
            tenantId: tenant.id,
            entries: store.walletEngine.listEntries({ tenantId: tenant.id, limit })
          });
        }

        if (method === 'GET' && pathname === '/api/portal/export/csv') {
          if (!verified.allowExport) return sendJson(res, 403, { error: 'Export disabled for this portal session' });
          const entries = store.walletEngine.listEntries({ tenantId: tenant.id, limit: 1000 });
          return sendText(res, 200, exportLedgerCsv(entries), 'text/csv; charset=utf-8', {
            'Content-Disposition': `attachment; filename="rateshield-${tenant.id}-ledger.csv"`
          });
        }

        if (method === 'GET' && pathname === '/api/portal/statement.html') {
          if (!verified.allowExport) return sendJson(res, 403, { error: 'Statement export disabled for this portal session' });
          const entries = store.walletEngine.listEntries({ tenantId: tenant.id, limit: 100 });
          const verification = store.walletEngine.verifyIntegrity();
          const html = exportStatementHtml({
            tenant,
            plan,
            wallet,
            usage,
            ledgerEntries: entries,
            verification,
            brandingName: verified.brandingName || 'RateShield'
          });
          return sendText(res, 200, html, 'text/html; charset=utf-8');
        }

        return sendJson(res, 404, { error: 'Unknown portal endpoint' });
      }

      // ---- SSE Real-Time Stream ----
      if (method === 'GET' && pathname === '/api/stream') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'read' });
        if (!auth) return;
        return sseHub.subscribe(req, res, { tenantId: auth.tenantId });
      }

      // ---- Overview KPIs ----
      if (method === 'GET' && pathname === '/api/overview') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'read' });
        if (!auth) return;
        return sendJson(res, 200, store.getOverviewStats());
      }

      // ---- Plans CRUD ----
      if (method === 'GET' && pathname === '/api/plans') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'read' });
        if (!auth) return;
        return sendJson(res, 200, { plans: store.listPlans() });
      }

      if (method === 'POST' && pathname === '/api/plans') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
        if (!auth) return;
        const body = await readJsonBody(req);
        if (!body.name && !body.id) return sendJson(res, 400, { error: 'Plan name or id is required' });
        const plan = store.upsertPlan(body, auth.actor);
        store.flushSync();
        return sendJson(res, 201, { plan });
      }

      const planMatch = pathname.match(/^\/api\/plans\/([^/]+)$/);
      if (planMatch) {
        const planId = decodeURIComponent(planMatch[1]);
        if (method === 'GET') {
          const auth = requireAuth(req, res, reqUrl, { scope: 'read' });
          if (!auth) return;
          const plan = store.getPlan(planId);
          return plan ? sendJson(res, 200, { plan }) : sendJson(res, 404, { error: 'Plan not found' });
        }
        if (method === 'PUT' || method === 'PATCH') {
          const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
          if (!auth) return;
          const body = await readJsonBody(req);
          const plan = store.upsertPlan({ ...body, id: planId }, auth.actor);
          store.flushSync();
          return sendJson(res, 200, { plan });
        }
        if (method === 'DELETE') {
          const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
          if (!auth) return;
          const deleted = store.deletePlan(planId, auth.actor);
          store.flushSync();
          return deleted ? sendJson(res, 200, { deleted: true, id: planId }) : sendJson(res, 404, { error: 'Plan not found' });
        }
      }

      // ---- Tenants CRUD ----
      if (method === 'GET' && pathname === '/api/tenants') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'read' });
        if (!auth) return;
        const tenants = store
          .listTenants()
          .filter((t) => auth.tenantId === '*' || auth.tenantId === t.id)
          .map((t) => ({
            ...t,
            plan: store.getPlan(t.planId),
            wallet: store.walletEngine.getWalletSummary(t.id)
          }));
        return sendJson(res, 200, { tenants });
      }

      if (method === 'POST' && pathname === '/api/tenants') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
        if (!auth) return;
        const body = await readJsonBody(req);
        if (!body.name && !body.id) return sendJson(res, 400, { error: 'Tenant name or id is required' });
        const tenant = store.upsertTenant(body, auth.actor);
        if (Number(body.initialCredits) > 0) {
          store.walletEngine.grantCredits({
            tenantId: tenant.id,
            credits: Number(body.initialCredits),
            source: body.initialCreditSource || 'paid',
            description: 'Initial tenant onboarding credit grant'
          });
        }
        store.flushSync();
        return sendJson(res, 201, {
          tenant,
          wallet: store.walletEngine.getWalletSummary(tenant.id)
        });
      }

      const tenantMatch = pathname.match(/^\/api\/tenants\/([^/]+)$/);
      if (tenantMatch) {
        const tenantId = decodeURIComponent(tenantMatch[1]);
        if (method === 'GET') {
          const auth = requireAuth(req, res, reqUrl, { scope: 'read', tenantId });
          if (!auth) return;
          const tenant = store.getTenant(tenantId);
          if (!tenant) return sendJson(res, 404, { error: 'Tenant not found' });
          return sendJson(res, 200, {
            tenant,
            plan: store.getPlan(tenant.planId),
            wallet: store.walletEngine.getWalletSummary(tenantId),
            policies: store.getApplicablePolicies(tenantId)
          });
        }
        if (method === 'PUT' || method === 'PATCH') {
          const auth = requireAuth(req, res, reqUrl, { scope: 'manage', tenantId });
          if (!auth) return;
          const body = await readJsonBody(req);
          const tenant = store.upsertTenant({ ...body, id: tenantId }, auth.actor);
          store.flushSync();
          return sendJson(res, 200, { tenant, wallet: store.walletEngine.getWalletSummary(tenantId) });
        }
        if (method === 'DELETE') {
          const auth = requireAuth(req, res, reqUrl, { scope: 'manage', tenantId });
          if (!auth) return;
          const deleted = store.deleteTenant(tenantId, auth.actor);
          store.flushSync();
          return deleted ? sendJson(res, 200, { deleted: true, id: tenantId }) : sendJson(res, 404, { error: 'Tenant not found' });
        }
      }

      // ---- Rate-Limit Policies CRUD ----
      if (method === 'GET' && pathname === '/api/policies') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'read' });
        if (!auth) return;
        return sendJson(res, 200, { policies: store.listPolicies() });
      }

      if (method === 'POST' && pathname === '/api/policies') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
        if (!auth) return;
        const body = await readJsonBody(req);
        if (!body.name) return sendJson(res, 400, { error: 'Policy name is required' });
        const policy = store.upsertPolicy(body, auth.actor);
        store.flushSync();
        return sendJson(res, 201, { policy });
      }

      const policyMatch = pathname.match(/^\/api\/policies\/([^/]+)$/);
      if (policyMatch) {
        const policyId = decodeURIComponent(policyMatch[1]);
        if (method === 'PUT' || method === 'PATCH') {
          const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
          if (!auth) return;
          const body = await readJsonBody(req);
          const policy = store.upsertPolicy({ ...body, id: policyId }, auth.actor);
          store.flushSync();
          return sendJson(res, 200, { policy });
        }
        if (method === 'DELETE') {
          const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
          if (!auth) return;
          const deleted = store.deletePolicy(policyId, auth.actor);
          store.flushSync();
          return deleted ? sendJson(res, 200, { deleted: true, id: policyId }) : sendJson(res, 404, { error: 'Policy not found' });
        }
      }

      // ---- Hot-Path Rate-Limit Check & Optional Prepaid Credit Gate ----
      if (method === 'POST' && pathname === '/api/check') {
        const body = await readJsonBody(req);
        const tenantId = String(body.tenantId || '').trim();
        if (!tenantId) return sendJson(res, 400, { error: 'tenantId is required' });
        const auth = requireAuth(req, res, reqUrl, { scope: 'check', tenantId });
        if (!auth) return;

        const tenant = store.getTenant(tenantId);
        if (tenant && tenant.status === 'suspended') {
          return sendJson(res, 403, { allowed: false, code: 'TENANT_SUSPENDED', error: `Tenant "${tenantId}" is suspended` });
        }

        const resource = String(body.resource || '/');
        const identifier = body.identifier ? String(body.identifier) : tenantId;
        const cost = Math.max(1, Number(body.cost) || 1);
        const dryRun = Boolean(body.dryRun);
        const requireCredits = Number(body.requireCredits) || 0;
        const deductCredits = Boolean(body.deductCredits);
        const nowMs = body.nowMs ? Number(body.nowMs) : Date.now();

        // Optional credit gate check BEFORE consuming rate-limit tokens
        if (requireCredits > 0) {
          const wallet = store.walletEngine.getWalletSummary(tenantId, nowMs);
          const minAllowed = wallet.overagePolicy === 'soft_overage' ? -Math.abs(wallet.overageCapCredits) : 0;
          if (wallet.availableCredits - requireCredits < minAllowed) {
            const dec = store.recordDecision({
              tenantId,
              identifier,
              resource,
              cost,
              allowed: false,
              walletBlocked: true
            });
            sseHub.broadcast('decision', dec, tenantId);
            await fireAlerts([{ event: 'wallet.depleted', tenantId, requiredCredits: requireCredits, availableCredits: wallet.availableCredits }], tenantId);
            return sendJson(res, 200, {
              allowed: false,
              code: 'INSUFFICIENT_CREDITS',
              httpStatusRecommended: 402,
              wallet,
              headers: { 'X-RateShield-Reason': 'INSUFFICIENT_CREDITS' }
            });
          }
        }

        const applicable = store.getApplicablePolicies(tenantId);
        const result = store.limiterEngine.evaluate({
          policies: applicable,
          tenantId,
          identifier,
          resource,
          cost,
          nowMs,
          dryRun,
          leaseId: body.leaseId || null
        });

        let creditDebit = null;
        if (result.allowed && deductCredits && requireCredits > 0 && !dryRun) {
          creditDebit = store.walletEngine.debitCredits({
            tenantId,
            credits: requireCredits,
            idempotencyKey: body.idempotencyKey || req.headers['idempotency-key'] || null,
            reference: resource,
            description: `Check-and-debit on ${resource}`,
            nowMs
          });
          if (creditDebit.alerts?.length) {
            await fireAlerts(creditDebit.alerts, tenantId);
          }
        }

        if (!dryRun) {
          const dec = store.recordDecision({
            tenantId,
            identifier,
            resource,
            cost,
            allowed: result.allowed,
            limitingPolicy: result.limitingPolicy
          });
          sseHub.broadcast('decision', dec, tenantId);
        }

        if (!result.allowed && !dryRun) {
          await fireAlerts(
            [
              {
                event: 'rate_limit.exceeded',
                tenantId,
                identifier,
                resource,
                cost,
                limitingPolicy: result.limitingPolicy
              }
            ],
            tenantId
          );
        }

        return sendJson(
          res,
          200,
          {
            ...result,
            httpStatusRecommended: result.allowed ? 200 : 429,
            creditDebit: creditDebit ? { entryId: creditDebit.entry?.id, wallet: creditDebit.wallet } : null
          },
          result.headers
        );
      }

      if (method === 'POST' && pathname === '/api/check/batch') {
        const body = await readJsonBody(req);
        const items = Array.isArray(body.items) ? body.items : [];
        if (items.length === 0 || items.length > 100) {
          return sendJson(res, 400, { error: 'items must be a non-empty array (max 100)' });
        }
        const auth = requireAuth(req, res, reqUrl, { scope: 'check' });
        if (!auth) return;

        const results = [];
        for (const item of items) {
          const tid = String(item.tenantId || '');
          const perm = authorizeAccess(auth, { scope: 'check', tenantId: tid });
          if (!perm.allowed) {
            results.push({ tenantId: tid, allowed: false, error: perm.reason });
            continue;
          }
          const applicable = store.getApplicablePolicies(tid);
          const ev = store.limiterEngine.evaluate({
            policies: applicable,
            tenantId: tid,
            identifier: item.identifier || tid,
            resource: item.resource || '/',
            cost: Number(item.cost) || 1,
            dryRun: Boolean(item.dryRun)
          });
          if (!item.dryRun) {
            store.recordDecision({
              tenantId: tid,
              identifier: item.identifier || tid,
              resource: item.resource || '/',
              cost: Number(item.cost) || 1,
              allowed: ev.allowed,
              limitingPolicy: ev.limitingPolicy
            });
          }
          results.push({ tenantId: tid, resource: item.resource || '/', ...ev });
        }
        return sendJson(res, 200, { results });
      }

      if (method === 'POST' && pathname === '/api/concurrency/release') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'check' });
        if (!auth) return;
        const body = await readJsonBody(req);
        const out = store.limiterEngine.releaseConcurrencyLease(body.leaseId);
        store.scheduleSave();
        return sendJson(res, out.released ? 200 : 404, out);
      }

      if (method === 'POST' && pathname === '/api/limiter/reset') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
        if (!auth) return;
        const body = await readJsonBody(req);
        store.limiterEngine.resetKey(body.keyPrefix || null);
        store.appendAudit({ actor: auth.actor, action: 'limiter.reset', resourceType: 'limiter', details: { keyPrefix: body.keyPrefix || '*' } });
        return sendJson(res, 200, { reset: true });
      }

      // ---- Usage Metering & Pricing Rules ----
      if (method === 'GET' && pathname === '/api/pricing') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'read' });
        if (!auth) return;
        return sendJson(res, 200, { pricingRules: store.meteringEngine.listPricingRules() });
      }

      if (method === 'POST' && pathname === '/api/pricing') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
        if (!auth) return;
        const body = await readJsonBody(req);
        if (!body.metric) return sendJson(res, 400, { error: 'metric is required' });
        const rule = store.meteringEngine.upsertPricingRule(body);
        store.appendAudit({ actor: auth.actor, action: 'pricing.upserted', resourceType: 'pricing', resourceId: rule.metric, details: rule });
        store.flushSync();
        return sendJson(res, 201, { rule });
      }

      if (method === 'POST' && pathname === '/api/meter') {
        const body = await readJsonBody(req);
        const tenantId = String(body.tenantId || '').trim();
        if (!tenantId) return sendJson(res, 400, { error: 'tenantId is required' });
        const auth = requireAuth(req, res, reqUrl, { scope: 'meter', tenantId });
        if (!auth) return;

        const tenant = store.getTenant(tenantId);
        const plan = tenant ? store.getPlan(tenant.planId) : null;
        const idempKey = body.idempotencyKey || req.headers['idempotency-key'] || null;

        const result = store.meteringEngine.recordUsage({
          tenantId,
          metric: body.metric,
          quantity: body.quantity,
          idempotencyKey: idempKey,
          timestamp: body.timestamp || null,
          metadata: body.metadata || {},
          walletEngine: store.walletEngine,
          debitWallet: body.debitWallet !== false,
          monthlyQuotaCredits: plan?.monthlyQuotaCredits || null
        });

        store.scheduleSave();
        if (result.alerts?.length) {
          await fireAlerts(result.alerts, tenantId);
        }
        if (result.allowed && result.event) {
          sseHub.broadcast('meter', result.event, tenantId);
        }
        return sendJson(res, result.allowed ? 201 : 402, result);
      }

      if (method === 'POST' && pathname === '/api/meter/batch') {
        const body = await readJsonBody(req);
        const events = Array.isArray(body.events) ? body.events : [];
        if (events.length === 0 || events.length > 200) {
          return sendJson(res, 400, { error: 'events must be a non-empty array (max 200)' });
        }
        const auth = requireAuth(req, res, reqUrl, { scope: 'meter' });
        if (!auth) return;

        const results = [];
        for (const item of events) {
          const tid = String(item.tenantId || '');
          const perm = authorizeAccess(auth, { scope: 'meter', tenantId: tid });
          if (!perm.allowed) {
            results.push({ allowed: false, tenantId: tid, error: perm.reason });
            continue;
          }
          const tenant = store.getTenant(tid);
          const plan = tenant ? store.getPlan(tenant.planId) : null;
          const resItem = store.meteringEngine.recordUsage({
            tenantId: tid,
            metric: item.metric,
            quantity: item.quantity,
            idempotencyKey: item.idempotencyKey || null,
            timestamp: item.timestamp || null,
            metadata: item.metadata || {},
            walletEngine: store.walletEngine,
            debitWallet: item.debitWallet !== false,
            monthlyQuotaCredits: plan?.monthlyQuotaCredits || null
          });
          if (resItem.alerts?.length) {
            await fireAlerts(resItem.alerts, tid);
          }
          results.push(resItem);
        }
        store.flushSync();
        return sendJson(res, 201, { count: results.length, results });
      }

      if (method === 'GET' && pathname === '/api/usage') {
        const requestedTenant = reqUrl.searchParams.get('tenantId') || null;
        const auth = requireAuth(req, res, reqUrl, { scope: 'read', tenantId: requestedTenant });
        if (!auth) return;
        const effectiveTenant = auth.tenantId !== '*' ? auth.tenantId : requestedTenant;
        const summary = store.meteringEngine.aggregateUsage({
          tenantId: effectiveTenant,
          monthBucket: reqUrl.searchParams.get('month') || null,
          metric: reqUrl.searchParams.get('metric') || null
        });
        return sendJson(res, 200, summary);
      }

      // ---- Double-Entry Credit Wallets & Reservations ----
      if (method === 'POST' && pathname === '/api/wallets/expire-sweep') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
        if (!auth) return;
        const body = await readJsonBody(req);
        const nowMs = body.nowMs ? Number(body.nowMs) : Date.now();
        const sweep = store.walletEngine.sweepExpiredLots(nowMs, body.tenantId || null);
        for (const r of sweep.expiredReservations) {
          if (r.alerts?.length) await fireAlerts(r.alerts, r.tenantId);
        }
        store.flushSync();
        return sendJson(res, 200, sweep);
      }

      const walletMatch = pathname.match(/^\/api\/wallets\/([^/]+)$/);
      if (walletMatch && method === 'GET') {
        const tenantId = decodeURIComponent(walletMatch[1]);
        const auth = requireAuth(req, res, reqUrl, { scope: 'read', tenantId });
        if (!auth) return;
        return sendJson(res, 200, { wallet: store.walletEngine.getWalletSummary(tenantId) });
      }

      const walletActionMatch = pathname.match(/^\/api\/wallets\/([^/]+)\/(grant|debit|reserve)$/);
      if (walletActionMatch && method === 'POST') {
        const tenantId = decodeURIComponent(walletActionMatch[1]);
        const action = walletActionMatch[2];
        const auth = requireAuth(req, res, reqUrl, { scope: 'wallet', tenantId });
        if (!auth) return;
        const body = await readJsonBody(req);
        const idempKey = body.idempotencyKey || req.headers['idempotency-key'] || null;

        if (action === 'grant') {
          const out = store.walletEngine.grantCredits({
            tenantId,
            credits: body.credits,
            source: body.source || 'paid',
            expiresAt: body.expiresAt || null,
            idempotencyKey: idempKey,
            reference: body.reference || null,
            description: body.description || 'Prepaid credit grant',
            metadata: body.metadata || {}
          });
          store.appendAudit({ actor: auth.actor, action: 'wallet.granted', resourceType: 'wallet', resourceId: tenantId, details: { credits: body.credits, source: body.source || 'paid' } });
          store.flushSync();
          if (!out.idempotentReplay) {
            sseHub.broadcast('wallet', { action: 'grant', tenantId, wallet: out.wallet, entry: out.entry }, tenantId);
            await fireAlerts([{ event: 'wallet.credited', tenantId, credits: Number(body.credits), source: body.source || 'paid', availableCredits: out.wallet.availableCredits }], tenantId);
          }
          return sendJson(res, 201, out);
        }

        if (action === 'debit') {
          const out = store.walletEngine.debitCredits({
            tenantId,
            credits: body.credits,
            idempotencyKey: idempKey,
            reference: body.reference || null,
            description: body.description || 'Manual credit debit',
            metadata: body.metadata || {}
          });
          store.flushSync();
          if (out.alerts?.length) await fireAlerts(out.alerts, tenantId);
          if (out.allowed && !out.idempotentReplay) {
            sseHub.broadcast('wallet', { action: 'debit', tenantId, wallet: out.wallet, entry: out.entry }, tenantId);
          }
          return sendJson(res, out.allowed ? 201 : 402, out);
        }

        if (action === 'reserve') {
          const out = store.walletEngine.reserveCredits({
            tenantId,
            estimatedCredits: body.estimatedCredits ?? body.credits,
            ttlSec: body.ttlSec || 300,
            idempotencyKey: idempKey,
            reference: body.reference || null,
            metadata: body.metadata || {},
            nowMs: body.nowMs ? Number(body.nowMs) : Date.now()
          });
          store.flushSync();
          if (out.allowed) {
            sseHub.broadcast('wallet', { action: 'reserve', tenantId, reservation: out.reservation, wallet: out.wallet }, tenantId);
          }
          return sendJson(res, out.allowed ? 201 : 402, out);
        }
      }

      const resActionMatch = pathname.match(/^\/api\/wallets\/([^/]+)\/reservations\/([^/]+)\/(settle|release)$/);
      if (resActionMatch && method === 'POST') {
        const tenantId = decodeURIComponent(resActionMatch[1]);
        const reservationId = decodeURIComponent(resActionMatch[2]);
        const action = resActionMatch[3];
        const auth = requireAuth(req, res, reqUrl, { scope: 'wallet', tenantId });
        if (!auth) return;
        const body = await readJsonBody(req);

        const existingRes = store.walletEngine.reservations.get(reservationId);
        if (!existingRes || existingRes.tenantId !== tenantId) {
          return sendJson(res, 404, { error: 'Reservation not found for tenant' });
        }

        const out = action === 'settle'
          ? store.walletEngine.settleReservation({
              reservationId,
              actualCredits: body.actualCredits ?? body.credits ?? 0,
              description: body.description || 'Two-phase reservation settlement'
            })
          : store.walletEngine.releaseReservation({
              reservationId,
              reason: body.reason || 'Reservation released by caller'
            });

        store.flushSync();
        if (out.alerts?.length) await fireAlerts(out.alerts, tenantId);
        sseHub.broadcast('wallet', { action, tenantId, reservation: out.reservation, wallet: out.wallet }, tenantId);
        return sendJson(res, 200, out);
      }

      // ---- Double-Entry Ledger Inspection & Cryptographic Verification ----
      if (method === 'GET' && pathname === '/api/ledger') {
        const requestedTenant = reqUrl.searchParams.get('tenantId') || null;
        const auth = requireAuth(req, res, reqUrl, { scope: 'read', tenantId: requestedTenant });
        if (!auth) return;
        const effectiveTenant = auth.tenantId !== '*' ? auth.tenantId : requestedTenant;
        const limit = Number(reqUrl.searchParams.get('limit')) || 100;
        const type = reqUrl.searchParams.get('type') || null;
        return sendJson(res, 200, {
          entries: store.walletEngine.listEntries({ tenantId: effectiveTenant, type, limit })
        });
      }

      if (method === 'GET' && pathname === '/api/ledger/verify') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'read' });
        if (!auth) return;
        return sendJson(res, 200, store.walletEngine.verifyIntegrity());
      }

      // ---- Embeddable Customer Usage Portal Token Minting ----
      if (method === 'POST' && pathname === '/api/portal/tokens') {
        const body = await readJsonBody(req);
        const tenantId = String(body.tenantId || '').trim();
        if (!tenantId) return sendJson(res, 400, { error: 'tenantId is required' });
        const auth = requireAuth(req, res, reqUrl, { scope: 'manage', tenantId });
        if (!auth) return;

        if (!store.getTenant(tenantId)) return sendJson(res, 404, { error: `Tenant "${tenantId}" not found` });

        const minted = signPortalToken(
          {
            tenantId,
            ttlSec: body.ttlSec || 3600,
            allowExport: body.allowExport !== false,
            brandingName: body.brandingName || '',
            accentColor: body.accentColor || ''
          },
          portalSecret
        );
        store.appendAudit({ actor: auth.actor, action: 'portal.token_minted', resourceType: 'portal', resourceId: tenantId, details: { expiresAt: minted.expiresAt } });
        return sendJson(res, 201, {
          token: minted.token,
          expiresAt: minted.expiresAt,
          portalPath: `/portal?token=${encodeURIComponent(minted.token)}`
        });
      }

      // ---- Webhooks CRUD, Rotation & Test Fire ----
      if (method === 'GET' && pathname === '/api/webhooks') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'read' });
        if (!auth) return;
        return sendJson(res, 200, {
          webhooks: store.listWebhooks({ redactSecrets: !auth.isAdmin }),
          deliveries: store.webhookDeliveries.slice(-50).reverse()
        });
      }

      if (method === 'POST' && pathname === '/api/webhooks') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
        if (!auth) return;
        const body = await readJsonBody(req);
        if (!body.url) return sendJson(res, 400, { error: 'Webhook url is required' });
        const urlCheck = validateWebhookUrl(body.url, { allowPrivate: allowPrivateWebhooks });
        if (!urlCheck.valid) return sendJson(res, 400, { error: urlCheck.reason });
        const webhook = store.createWebhook(body, auth.actor);
        store.flushSync();
        return sendJson(res, 201, { webhook });
      }

      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (whRotateMatch && method === 'POST') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
        if (!auth) return;
        const wh = store.rotateWebhookSecret(decodeURIComponent(whRotateMatch[1]), auth.actor);
        store.flushSync();
        return wh ? sendJson(res, 200, { webhook: wh }) : sendJson(res, 404, { error: 'Webhook not found' });
      }

      const whTestMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/test$/);
      if (whTestMatch && method === 'POST') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
        if (!auth) return;
        const wh = store.getWebhook(decodeURIComponent(whTestMatch[1]));
        if (!wh) return sendJson(res, 404, { error: 'Webhook not found' });
        const delivery = await webhookEngine.deliverSingle(store, wh, 'webhook.test', {
          message: 'RateShield signed webhook connectivity test',
          webhookId: wh.id
        });
        return sendJson(res, 200, { delivery });
      }

      const whDelMatch = pathname.match(/^\/api\/webhooks\/([^/]+)$/);
      if (whDelMatch && method === 'DELETE') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'manage' });
        if (!auth) return;
        const deleted = store.deleteWebhook(decodeURIComponent(whDelMatch[1]), auth.actor);
        store.flushSync();
        return deleted ? sendJson(res, 200, { deleted: true }) : sendJson(res, 404, { error: 'Webhook not found' });
      }

      // ---- Scoped API Tokens ----
      if (method === 'GET' && pathname === '/api/tokens') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'admin' });
        if (!auth) return;
        return sendJson(res, 200, { tokens: store.listTokens() });
      }

      if (method === 'POST' && pathname === '/api/tokens') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'admin' });
        if (!auth) return;
        const body = await readJsonBody(req);
        const created = store.createToken(body, auth.actor);
        store.flushSync();
        return sendJson(res, 201, created);
      }

      const tokRevokeMatch = pathname.match(/^\/api\/tokens\/([^/]+)\/revoke$/);
      if (tokRevokeMatch && method === 'POST') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'admin' });
        if (!auth) return;
        const rec = store.revokeToken(decodeURIComponent(tokRevokeMatch[1]), auth.actor);
        store.flushSync();
        return rec ? sendJson(res, 200, { token: rec }) : sendJson(res, 404, { error: 'Token not found' });
      }

      // ---- Exports (BOM CSV, A4 Statement HTML, Forensic JSON) ----
      if (method === 'GET' && pathname === '/api/export/ledger.csv') {
        const requestedTenant = reqUrl.searchParams.get('tenantId') || null;
        const auth = requireAuth(req, res, reqUrl, { scope: 'export', tenantId: requestedTenant });
        if (!auth) return;
        const tid = auth.tenantId !== '*' ? auth.tenantId : requestedTenant;
        const entries = store.walletEngine.listEntries({ tenantId: tid, limit: 1000 });
        return sendText(res, 200, exportLedgerCsv(entries), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="rateshield-ledger.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/export/usage.csv') {
        const requestedTenant = reqUrl.searchParams.get('tenantId') || null;
        const auth = requireAuth(req, res, reqUrl, { scope: 'export', tenantId: requestedTenant });
        if (!auth) return;
        const tid = auth.tenantId !== '*' ? auth.tenantId : requestedTenant;
        const events = store.meteringEngine.events.filter((e) => !tid || e.tenantId === tid);
        return sendText(res, 200, exportUsageCsv(events), 'text/csv; charset=utf-8', {
          'Content-Disposition': 'attachment; filename="rateshield-usage.csv"'
        });
      }

      const stmtMatch = pathname.match(/^\/api\/export\/statement\/([^/]+)\.html$/);
      if (stmtMatch && method === 'GET') {
        const tenantId = decodeURIComponent(stmtMatch[1]);
        const auth = requireAuth(req, res, reqUrl, { scope: 'export', tenantId });
        if (!auth) return;
        const tenant = store.getTenant(tenantId);
        if (!tenant) return sendJson(res, 404, { error: 'Tenant not found' });
        const html = exportStatementHtml({
          tenant,
          plan: store.getPlan(tenant.planId),
          wallet: store.walletEngine.getWalletSummary(tenantId),
          usage: store.meteringEngine.aggregateUsage({ tenantId }),
          ledgerEntries: store.walletEngine.listEntries({ tenantId, limit: 100 }),
          verification: store.walletEngine.verifyIntegrity()
        });
        return sendText(res, 200, html, 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/export/forensic.json') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'admin' });
        if (!auth) return;
        return sendJson(res, 200, exportForensicBundle(store), {
          'Content-Disposition': 'attachment; filename="rateshield-forensic-bundle.json"'
        });
      }

      // ---- Admin Audit Trail ----
      if (method === 'GET' && pathname === '/api/audit') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'read' });
        if (!auth) return;
        const limit = Math.max(1, Math.min(500, Number(reqUrl.searchParams.get('limit')) || 100));
        return sendJson(res, 200, {
          entries: store.auditLog.slice(-limit).reverse(),
          integrity: store.verifyAuditChain()
        });
      }

      if (method === 'GET' && pathname === '/api/audit/verify') {
        const auth = requireAuth(req, res, reqUrl, { scope: 'read' });
        if (!auth) return;
        return sendJson(res, 200, store.verifyAuditChain());
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const status = err?.statusCode || 500;
      return sendJson(res, status, { error: err?.message || 'Internal server error' });
    }
  });

  return {
    server,
    store,
    sseHub,
    webhookEngine,
    adminApiKey,
    portalSecret,
    start() {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({
            host,
            port: typeof addr === 'object' && addr ? addr.port : port,
            url: `http://${host}:${typeof addr === 'object' && addr ? addr.port : port}`
          });
        });
      });
    },
    close() {
      return new Promise((resolve) => {
        sseHub.closeAll();
        store.flushSync();
        server.close(() => resolve());
        server.closeAllConnections?.();
      });
    }
  };
}

// Direct CLI/server entry point
const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isMain) {
  const instance = createRateShieldServer();
  instance.start().then(({ url }) => {
    console.log(`[RateShield] Listening on ${url}`);
    console.log(`[RateShield] Admin API Key: ${instance.adminApiKey}`);
  });
}
