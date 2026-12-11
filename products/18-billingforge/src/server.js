import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AtomicJsonStore } from './store.js';
import {
  TOKEN_ROLES,
  sha256Hex,
  generateId,
  generateEd25519Keypair,
  createKeyRecord,
  generateApiToken,
  signCustomerPortalToken,
  verifyCustomerPortalToken,
  appendAudit,
  verifyAuditChain
} from './security.js';
import {
  createPlan,
  createCoupon,
  createCustomer,
  sanitizeCustomerForPortal,
  createSubscription,
  previewSubscriptionChange,
  applySubscriptionChange,
  cancelSubscription,
  pauseOrResumeSubscription,
  recordUsageEvent,
  processBillingCycleTick,
  recordInvoicePayment,
  issueCreditNote,
  verifyInvoiceReceipt
} from './billing-engine.js';
import {
  getDunningPolicy,
  updateDunningPolicy,
  triggerPaymentFailure,
  processDunningTick
} from './dunning-engine.js';
import {
  recognizeRevenueUpTo,
  computeSaasAnalytics,
  computeTrialBalance
} from './revrec-engine.js';
import {
  createWebhookEndpoint,
  rotateWebhookSecret,
  sanitizeWebhook,
  dispatchWebhookEvent
} from './webhook-engine.js';
import {
  exportInvoicesCsvBuffer,
  exportGeneralLedgerCsvBuffer,
  renderPrintableInvoiceHtml,
  renderExecutiveAsc606Html,
  renderPrometheusMetrics,
  buildForensicBundle
} from './exporters.js';
import { SseHub } from './sse-hub.js';
import { createSeedState } from './seed.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '../public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

function sendJson(res, statusCode, data) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function sendText(res, statusCode, text, contentType = 'text/plain; charset=utf-8') {
  res.writeHead(statusCode, { 'Content-Type': contentType, 'Cache-Control': 'no-store' });
  res.end(text);
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Payload too large'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' }));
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
        reject(Object.assign(new Error('Invalid JSON body'), { statusCode: 400, code: 'INVALID_JSON' }));
      }
    });
    req.on('error', reject);
  });
}

function extractBearer(req, urlObj) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  const apiKey = req.headers['x-api-key'];
  if (apiKey) return String(apiKey).trim();
  if (urlObj.searchParams.get('token')) return urlObj.searchParams.get('token').trim();
  return '';
}

export function createBillingForgeApp(options = {}) {
  const masterSecret = options.masterSecret || process.env.BILLINGFORGE_MASTER_SECRET || 'bf_master_dev_secret_change_in_prod';
  const adminToken = options.adminToken || process.env.BILLINGFORGE_ADMIN_TOKEN || 'bf_adm_demo_admin_token_2026';
  const portalSecret = options.portalSecret || process.env.BILLINGFORGE_PORTAL_SECRET || `${masterSecret}:portal`;
  const allowPrivateWebhooks = Boolean(options.allowPrivateWebhooks ?? (process.env.BILLINGFORGE_ALLOW_PRIVATE_WEBHOOKS === 'true'));
  const dataFile = options.dataFile !== undefined
    ? options.dataFile
    : (process.env.BILLINGFORGE_DATA_FILE || path.resolve(__dirname, '../data/billingforge-state.json'));

  const store = new AtomicJsonStore(dataFile, () => createSeedState({ masterSecret, adminToken }));
  const state = store.load();
  const sseHub = new SseHub();

  function save() {
    store.save();
  }

  function authenticateApi(req, urlObj) {
    const raw = extractBearer(req, urlObj);
    if (!raw) return null;
    const hash = sha256Hex(raw);
    const tok = (state.apiTokens || []).find((t) => !t.revokedAt && t.tokenHash === hash);
    return tok || null;
  }

  function requireRole(auth, allowedRoles) {
    if (!auth) {
      throw Object.assign(new Error('Authentication required'), { statusCode: 401, code: 'UNAUTHORIZED' });
    }
    if (!allowedRoles.includes(auth.role)) {
      throw Object.assign(new Error(`Role '${auth.role}' is not permitted for this endpoint`), { statusCode: 403, code: 'FORBIDDEN' });
    }
  }

  function enforceCustomerScope(auth, customerId) {
    if (!auth || !Array.isArray(auth.customerAllowlist) || auth.customerAllowlist.length === 0) return;
    if (!auth.customerAllowlist.includes(customerId)) {
      throw Object.assign(new Error(`Token is not scoped for customer ${customerId}`), { statusCode: 403, code: 'CUSTOMER_SCOPE_FORBIDDEN' });
    }
  }

  function filterByCustomerScope(auth, items, customerIdField = 'customerId') {
    if (!auth || !Array.isArray(auth.customerAllowlist) || auth.customerAllowlist.length === 0) return items;
    const allowed = new Set(auth.customerAllowlist);
    return items.filter((item) => allowed.has(item[customerIdField]));
  }

  function authenticatePortal(req, urlObj) {
    const token = req.headers['x-portal-token'] || extractBearer(req, urlObj);
    if (!token) return { valid: false, reason: 'Missing portal token' };
    const verified = verifyCustomerPortalToken(token, portalSecret);
    if (!verified.valid) return verified;
    if ((state.revokedPortalJtis || []).includes(verified.claims.jti)) {
      return { valid: false, reason: 'Portal token has been revoked' };
    }
    const customer = state.customers.find((c) => c.id === verified.claims.customerId);
    if (!customer) return { valid: false, reason: 'Customer not found' };
    return { valid: true, claims: verified.claims, customer };
  }

  async function emitEvent(eventType, data) {
    sseHub.broadcast(eventType, data);
    try {
      await dispatchWebhookEvent(state, eventType, data, { masterSecret, allowPrivate: allowPrivateWebhooks });
      save();
    } catch {
      // Non-fatal webhook dispatch failure
    }
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', 'http://localhost');
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase();

    try {
      // =====================================================================
      // Public Health, JWKS & Static UI / Portal Routes
      // =====================================================================
      if (method === 'GET' && pathname === '/api/health') {
        const audit = verifyAuditChain(state.auditLog || []);
        const tb = computeTrialBalance(state);
        return sendJson(res, 200, {
          status: 'ok',
          service: 'BillingForge',
          version: state.version || '1.0.0',
          trialBalanceBalanced: tb.balanced,
          auditChainValid: audit.valid,
          timestamp: new Date().toISOString()
        });
      }

      if (method === 'GET' && pathname === '/.well-known/billingforge-keys.json') {
        return sendJson(res, 200, {
          issuer: 'BillingForge',
          keys: (state.signingKeys || []).map((k) => ({
            ...k.publicJwk,
            keyId: k.keyId,
            fingerprint: k.fingerprint,
            publicKeyPem: k.publicKeyPem,
            status: k.status,
            createdAt: k.createdAt,
            retiredAt: k.retiredAt
          }))
        });
      }

      if (method === 'GET' && pathname === '/metrics') {
        return sendText(res, 200, renderPrometheusMetrics(state), 'text/plain; version=0.0.4; charset=utf-8');
      }

      // Static frontend serving (Studio + Customer Portal)
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        let rel = pathname === '/' ? 'index.html' : (pathname === '/portal' ? 'portal.html' : pathname.replace(/^\/+/, ''));
        const safePath = path.resolve(PUBLIC_DIR, rel);
        if (safePath.startsWith(PUBLIC_DIR) && fs.existsSync(safePath) && fs.statSync(safePath).isFile()) {
          const ext = path.extname(safePath);
          res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
          fs.createReadStream(safePath).pipe(res);
          return;
        }
      }

      // =====================================================================
      // Zero-Leakage Customer Billing Portal API (`/api/portal/*`)
      // =====================================================================
      if (pathname.startsWith('/api/portal/')) {
        const portalAuth = authenticatePortal(req, urlObj);
        if (!portalAuth.valid) {
          return sendJson(res, 401, { error: portalAuth.reason, code: 'PORTAL_UNAUTHORIZED' });
        }
        const customer = portalAuth.customer;

        if (method === 'GET' && pathname === '/api/portal/overview') {
          const subs = state.subscriptions.filter((s) => s.customerId === customer.id);
          const invoices = state.invoices.filter((i) => i.customerId === customer.id);
          const creditNotes = state.creditNotes.filter((cn) => cn.customerId === customer.id);
          const plans = state.plans.filter((p) => p.active && p.currency === customer.currency);
          return sendJson(res, 200, {
            customer: sanitizeCustomerForPortal(customer),
            subscriptions: subs,
            invoices,
            creditNotes,
            availablePlans: plans
          });
        }

        if (method === 'POST' && pathname === '/api/portal/payment-method') {
          const body = await readJsonBody(req);
          const last4 = String(body.last4 || '').replace(/\D/g, '').slice(-4);
          if (last4.length !== 4) {
            return sendJson(res, 400, { error: 'Valid 4-digit card last4 required', code: 'VALIDATION_ERROR' });
          }
          customer.paymentMethod = {
            type: 'card',
            brand: String(body.brand || 'visa').toLowerCase(),
            last4,
            expMonth: Math.min(12, Math.max(1, Math.trunc(Number(body.expMonth || 12)))),
            expYear: Math.max(2026, Math.trunc(Number(body.expYear || 2029)))
          };
          customer.updatedAt = new Date().toISOString();
          appendAudit(state, {
            actor: `portal:${customer.id}`,
            action: 'customer.payment_method_updated',
            resourceType: 'customer',
            resourceId: customer.id,
            details: { brand: customer.paymentMethod.brand, last4 }
          });
          save();
          await emitEvent('customer.payment_method_updated', { customerId: customer.id, last4 });
          return sendJson(res, 200, { customer: sanitizeCustomerForPortal(customer) });
        }

        if (method === 'POST' && pathname === '/api/portal/proration-preview') {
          const body = await readJsonBody(req);
          const sub = state.subscriptions.find((s) => s.id === body.subscriptionId && s.customerId === customer.id);
          if (!sub) return sendJson(res, 404, { error: 'Subscription not found', code: 'SUBSCRIPTION_NOT_FOUND' });
          const preview = previewSubscriptionChange(state, sub.id, {
            newPlanId: body.newPlanId,
            newQuantity: body.newQuantity,
            prorationBehavior: 'create_prorations'
          });
          return sendJson(res, 200, { preview });
        }

        const portalInvHtmlMatch = pathname.match(/^\/api\/portal\/invoices\/([^/]+)\/html$/);
        if (method === 'GET' && portalInvHtmlMatch) {
          const inv = state.invoices.find((i) => i.id === portalInvHtmlMatch[1] && i.customerId === customer.id);
          if (!inv) return sendJson(res, 404, { error: 'Invoice not found', code: 'INVOICE_NOT_FOUND' });
          return sendText(res, 200, renderPrintableInvoiceHtml(state, inv), 'text/html; charset=utf-8');
        }

        return sendJson(res, 404, { error: 'Unknown portal endpoint', code: 'NOT_FOUND' });
      }

      // =====================================================================
      // Authenticated Admin / Finance / App / Observer REST API
      // =====================================================================
      const auth = authenticateApi(req, urlObj);
      if (!auth) {
        return sendJson(res, 401, { error: 'Valid Bearer API token required', code: 'UNAUTHORIZED' });
      }
      const actor = `${auth.role}:${auth.name}`;

      // Live SSE Stream
      if (method === 'GET' && pathname === '/api/stream') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP, TOKEN_ROLES.OBSERVER]);
        return sseHub.subscribe(req, res);
      }

      // Analytics & Overview
      if (method === 'GET' && pathname === '/api/analytics') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP, TOKEN_ROLES.OBSERVER]);
        return sendJson(res, 200, { analytics: computeSaasAnalytics(state) });
      }

      // Plans
      if (method === 'GET' && pathname === '/api/plans') {
        return sendJson(res, 200, { plans: state.plans });
      }
      if (method === 'POST' && pathname === '/api/plans') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE]);
        const body = await readJsonBody(req);
        const plan = createPlan(state, body, actor);
        save();
        await emitEvent('plan.created', { planId: plan.id, code: plan.code });
        return sendJson(res, 201, { plan });
      }

      // Coupons
      if (method === 'GET' && pathname === '/api/coupons') {
        return sendJson(res, 200, { coupons: state.coupons });
      }
      if (method === 'POST' && pathname === '/api/coupons') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE]);
        const body = await readJsonBody(req);
        const coupon = createCoupon(state, body, actor);
        save();
        return sendJson(res, 201, { coupon });
      }

      // Customers
      if (method === 'GET' && pathname === '/api/customers') {
        const list = filterByCustomerScope(auth, state.customers, 'id');
        return sendJson(res, 200, { customers: list });
      }
      if (method === 'POST' && pathname === '/api/customers') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP]);
        const body = await readJsonBody(req);
        const customer = createCustomer(state, body, actor);
        save();
        await emitEvent('customer.created', { customerId: customer.id, company: customer.company });
        return sendJson(res, 201, { customer });
      }
      const customerPortalLinkMatch = pathname.match(/^\/api\/customers\/([^/]+)\/portal-link$/);
      if (method === 'POST' && customerPortalLinkMatch) {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP]);
        const customerId = customerPortalLinkMatch[1];
        enforceCustomerScope(auth, customerId);
        const customer = state.customers.find((c) => c.id === customerId);
        if (!customer) return sendJson(res, 404, { error: 'Customer not found', code: 'CUSTOMER_NOT_FOUND' });
        const body = await readJsonBody(req);
        const ttlMinutes = Math.min(43200, Math.max(5, Math.trunc(Number(body.ttlMinutes || 1440))));
        const jti = generateId('pjti');
        const exp = Date.now() + ttlMinutes * 60000;
        const token = signCustomerPortalToken({ customerId: customer.id, jti, exp }, portalSecret);
        appendAudit(state, {
          actor,
          action: 'portal.link_issued',
          resourceType: 'customer',
          resourceId: customer.id,
          details: { jti, ttlMinutes }
        });
        save();
        return sendJson(res, 201, {
          customerId: customer.id,
          jti,
          expiresAt: new Date(exp).toISOString(),
          token,
          portalPath: `/portal?token=${encodeURIComponent(token)}`
        });
      }
      if (method === 'POST' && pathname === '/api/portal-tokens/revoke') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE]);
        const body = await readJsonBody(req);
        if (!body.jti) return sendJson(res, 400, { error: 'jti is required', code: 'VALIDATION_ERROR' });
        if (!state.revokedPortalJtis.includes(body.jti)) {
          state.revokedPortalJtis.push(body.jti);
        }
        appendAudit(state, { actor, action: 'portal.token_revoked', resourceType: 'portal_token', resourceId: body.jti });
        save();
        return sendJson(res, 200, { revoked: true, jti: body.jti });
      }

      // Subscriptions
      if (method === 'GET' && pathname === '/api/subscriptions') {
        const list = filterByCustomerScope(auth, state.subscriptions, 'customerId');
        return sendJson(res, 200, { subscriptions: list });
      }
      if (method === 'POST' && pathname === '/api/subscriptions') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP]);
        const body = await readJsonBody(req);
        enforceCustomerScope(auth, body.customerId);
        const result = createSubscription(state, body, { masterSecret, actor });
        save();
        if (!result.idempotentHit) {
          await emitEvent('subscription.created', {
            subscriptionId: result.subscription.id,
            customerId: result.subscription.customerId,
            planId: result.subscription.planId,
            mrrCents: result.subscription.mrrCents
          });
        }
        return sendJson(res, result.idempotentHit ? 200 : 201, result);
      }

      const subPreviewMatch = pathname.match(/^\/api\/subscriptions\/([^/]+)\/proration-preview$/);
      if (method === 'POST' && subPreviewMatch) {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP, TOKEN_ROLES.OBSERVER]);
        const sub = state.subscriptions.find((s) => s.id === subPreviewMatch[1]);
        if (!sub) return sendJson(res, 404, { error: 'Subscription not found', code: 'SUBSCRIPTION_NOT_FOUND' });
        enforceCustomerScope(auth, sub.customerId);
        const body = await readJsonBody(req);
        const preview = previewSubscriptionChange(state, sub.id, body);
        return sendJson(res, 200, { preview });
      }

      const subChangeMatch = pathname.match(/^\/api\/subscriptions\/([^/]+)\/change$/);
      if (method === 'POST' && subChangeMatch) {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP]);
        const sub = state.subscriptions.find((s) => s.id === subChangeMatch[1]);
        if (!sub) return sendJson(res, 404, { error: 'Subscription not found', code: 'SUBSCRIPTION_NOT_FOUND' });
        enforceCustomerScope(auth, sub.customerId);
        const body = await readJsonBody(req);
        const result = applySubscriptionChange(state, sub.id, { ...body, masterSecret, actor });
        save();
        await emitEvent('subscription.changed', {
          subscriptionId: sub.id,
          customerId: sub.customerId,
          newPlanId: sub.planId,
          newQuantity: sub.quantity,
          netProrationCents: result.preview.proration.netProrationCents
        });
        return sendJson(res, 200, result);
      }

      const subCancelMatch = pathname.match(/^\/api\/subscriptions\/([^/]+)\/cancel$/);
      if (method === 'POST' && subCancelMatch) {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP]);
        const sub = state.subscriptions.find((s) => s.id === subCancelMatch[1]);
        if (!sub) return sendJson(res, 404, { error: 'Subscription not found', code: 'SUBSCRIPTION_NOT_FOUND' });
        enforceCustomerScope(auth, sub.customerId);
        const body = await readJsonBody(req);
        const updated = cancelSubscription(state, sub.id, { atPeriodEnd: body.atPeriodEnd !== false, actor });
        save();
        await emitEvent('subscription.canceled', { subscriptionId: updated.id, atPeriodEnd: updated.cancelAtPeriodEnd });
        return sendJson(res, 200, { subscription: updated });
      }

      const subPauseMatch = pathname.match(/^\/api\/subscriptions\/([^/]+)\/(pause|resume)$/);
      if (method === 'POST' && subPauseMatch) {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP]);
        const sub = state.subscriptions.find((s) => s.id === subPauseMatch[1]);
        if (!sub) return sendJson(res, 404, { error: 'Subscription not found', code: 'SUBSCRIPTION_NOT_FOUND' });
        enforceCustomerScope(auth, sub.customerId);
        const updated = pauseOrResumeSubscription(state, sub.id, subPauseMatch[2], { actor });
        save();
        await emitEvent(`subscription.${subPauseMatch[2]}d`, { subscriptionId: updated.id, status: updated.status });
        return sendJson(res, 200, { subscription: updated });
      }

      // Entitlement check endpoint for SDK middleware
      const entitlementMatch = pathname.match(/^\/api\/customers\/([^/]+)\/entitlements$/);
      if (method === 'GET' && entitlementMatch) {
        const customerId = entitlementMatch[1];
        enforceCustomerScope(auth, customerId);
        const customer = state.customers.find((c) => c.id === customerId);
        if (!customer) return sendJson(res, 404, { error: 'Customer not found', code: 'CUSTOMER_NOT_FOUND' });
        const subs = state.subscriptions.filter((s) => s.customerId === customerId);
        const activeSubs = subs.filter((s) => s.status === 'active' || s.status === 'trialing' || s.status === 'past_due');
        const features = new Set();
        const planCodes = [];
        for (const s of activeSubs) {
          planCodes.push(s.planCode);
          const pln = state.plans.find((p) => p.id === s.planId);
          for (const ent of (pln?.entitlements || [])) features.add(ent);
        }
        return sendJson(res, 200, {
          customerId,
          hasActiveAccess: activeSubs.length > 0,
          statuses: subs.map((s) => s.status),
          planCodes,
          entitlements: Array.from(features)
        });
      }

      // Metered Usage & Billing Cycle Renewal Tick
      if (method === 'GET' && pathname === '/api/usage') {
        const list = filterByCustomerScope(auth, state.usageEvents, 'customerId');
        return sendJson(res, 200, { usageEvents: list });
      }
      if (method === 'POST' && pathname === '/api/usage') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP]);
        const body = await readJsonBody(req);
        const sub = state.subscriptions.find((s) => s.id === body.subscriptionId);
        if (sub) enforceCustomerScope(auth, sub.customerId);
        const result = recordUsageEvent(state, body, actor);
        save();
        return sendJson(res, result.idempotentHit ? 200 : 201, result);
      }
      if (method === 'POST' && pathname === '/api/billing/tick') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE]);
        const body = await readJsonBody(req);
        const nowMs = body.nowIso ? Date.parse(body.nowIso) : Date.now();
        const result = processBillingCycleTick(state, { nowMs, masterSecret, actor });
        save();
        if (result.invoicesGenerated.length > 0) {
          await emitEvent('billing.cycle_renewed', result);
        }
        return sendJson(res, 200, result);
      }

      // Invoices, Payments, Credit Notes & Ed25519 Verification
      if (method === 'GET' && pathname === '/api/invoices') {
        const list = filterByCustomerScope(auth, state.invoices, 'customerId');
        return sendJson(res, 200, { invoices: list });
      }
      const invPayMatch = pathname.match(/^\/api\/invoices\/([^/]+)\/pay$/);
      if (method === 'POST' && invPayMatch) {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP]);
        const inv = state.invoices.find((i) => i.id === invPayMatch[1]);
        if (!inv) return sendJson(res, 404, { error: 'Invoice not found', code: 'INVOICE_NOT_FOUND' });
        enforceCustomerScope(auth, inv.customerId);
        const body = await readJsonBody(req);
        const result = recordInvoicePayment(state, inv.id, { ...body, masterSecret, actor });
        save();
        if (!result.idempotentHit) {
          await emitEvent('invoice.paid', {
            invoiceId: inv.id,
            invoiceNumber: inv.number,
            amountPaidCents: result.payment.amountCents,
            status: result.invoice.status,
            dunningRecovered: Boolean(result.dunningRecovered)
          });
        }
        return sendJson(res, 200, result);
      }
      const invFailMatch = pathname.match(/^\/api\/invoices\/([^/]+)\/fail-payment$/);
      if (method === 'POST' && invFailMatch) {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP]);
        const inv = state.invoices.find((i) => i.id === invFailMatch[1]);
        if (!inv) return sendJson(res, 404, { error: 'Invoice not found', code: 'INVOICE_NOT_FOUND' });
        enforceCustomerScope(auth, inv.customerId);
        const body = await readJsonBody(req);
        const nowMs = body.nowIso ? Date.parse(body.nowIso) : Date.now();
        const result = triggerPaymentFailure(state, inv.id, {
          failureCode: body.failureCode || 'insufficient_funds',
          failureMessage: body.failureMessage || 'Payment declined',
          nowMs,
          actor
        });
        save();
        await emitEvent(result.exhausted ? 'dunning.exhausted' : 'invoice.payment_failed', {
          invoiceId: inv.id,
          campaignId: result.campaign.id,
          failureCode: result.campaign.lastFailureCode,
          exhausted: result.exhausted
        });
        return sendJson(res, 200, result);
      }
      const invCreditMatch = pathname.match(/^\/api\/invoices\/([^/]+)\/credit-note$/);
      if (method === 'POST' && invCreditMatch) {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE]);
        const inv = state.invoices.find((i) => i.id === invCreditMatch[1]);
        if (!inv) return sendJson(res, 404, { error: 'Invoice not found', code: 'INVOICE_NOT_FOUND' });
        enforceCustomerScope(auth, inv.customerId);
        const body = await readJsonBody(req);
        const creditNote = issueCreditNote(state, inv.id, { ...body, actor });
        save();
        await emitEvent('credit_note.issued', { creditNoteId: creditNote.id, invoiceId: inv.id, amountCents: creditNote.amountCents });
        return sendJson(res, 201, { creditNote });
      }
      const invVerifyMatch = pathname.match(/^\/api\/invoices\/([^/]+)\/verify$/);
      if (method === 'GET' && invVerifyMatch) {
        const inv = state.invoices.find((i) => i.id === invVerifyMatch[1]);
        if (!inv) return sendJson(res, 404, { error: 'Invoice not found', code: 'INVOICE_NOT_FOUND' });
        enforceCustomerScope(auth, inv.customerId);
        const verification = verifyInvoiceReceipt(inv.receipt, state.signingKeys);
        return sendJson(res, 200, { invoiceId: inv.id, invoiceNumber: inv.number, verification });
      }
      const invHtmlMatch = pathname.match(/^\/api\/invoices\/([^/]+)\/html$/);
      if (method === 'GET' && invHtmlMatch) {
        const inv = state.invoices.find((i) => i.id === invHtmlMatch[1]);
        if (!inv) return sendJson(res, 404, { error: 'Invoice not found', code: 'INVOICE_NOT_FOUND' });
        enforceCustomerScope(auth, inv.customerId);
        return sendText(res, 200, renderPrintableInvoiceHtml(state, inv), 'text/html; charset=utf-8');
      }

      if (method === 'GET' && pathname === '/api/credit-notes') {
        const list = filterByCustomerScope(auth, state.creditNotes, 'customerId');
        return sendJson(res, 200, { creditNotes: list });
      }

      // Dunning Recovery Engine
      if (method === 'GET' && pathname === '/api/dunning') {
        const campaigns = filterByCustomerScope(auth, state.dunningCampaigns, 'customerId');
        return sendJson(res, 200, { policy: getDunningPolicy(state), campaigns });
      }
      if (method === 'PUT' && pathname === '/api/dunning/policy') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE]);
        const body = await readJsonBody(req);
        const policy = updateDunningPolicy(state, body, actor);
        save();
        return sendJson(res, 200, { policy });
      }
      if (method === 'POST' && pathname === '/api/dunning/tick') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE]);
        const body = await readJsonBody(req);
        const nowMs = body.nowIso ? Date.parse(body.nowIso) : Date.now();
        const result = processDunningTick(state, {
          nowMs,
          simulateOutcome: body.simulateOutcome || 'fail',
          failureCode: body.failureCode || 'insufficient_funds',
          actor
        });
        // If simulateOutcome === 'recover', actually record payments so invoices & revrec stay 100% consistent
        if (result.recovered.length > 0) {
          for (const rec of result.recovered) {
            recordInvoicePayment(state, rec.invoiceId, {
              amountCents: rec.amountCents,
              method: 'card_auto_retry',
              nowMs,
              masterSecret,
              actor
            });
          }
        }
        save();
        if (result.processed > 0) {
          await emitEvent('dunning.tick_processed', result);
        }
        return sendJson(res, 200, result);
      }

      // ASC 606 Revenue Recognition & General Ledger
      if (method === 'GET' && pathname === '/api/revrec') {
        const schedules = filterByCustomerScope(auth, state.revRecSchedules, 'customerId');
        const trialBalance = computeTrialBalance(state);
        return sendJson(res, 200, {
          schedules,
          journalEntries: state.journalEntries.slice(-100),
          trialBalance
        });
      }
      if (method === 'POST' && pathname === '/api/revrec/recognize') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE]);
        const body = await readJsonBody(req);
        const asOfDate = body.asOfDate || new Date().toISOString().slice(0, 10);
        const result = recognizeRevenueUpTo(state, asOfDate, actor);
        save();
        if (result.bucketsRecognized > 0) {
          await emitEvent('revrec.recognized', result);
        }
        return sendJson(res, 200, { ...result, trialBalance: computeTrialBalance(state) });
      }

      // Ed25519 Signing Key Rotation
      if (method === 'GET' && pathname === '/api/keys') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.OBSERVER]);
        return sendJson(res, 200, {
          keys: state.signingKeys.map((k) => ({
            keyId: k.keyId,
            alg: k.alg,
            fingerprint: k.fingerprint,
            status: k.status,
            createdAt: k.createdAt,
            retiredAt: k.retiredAt
          }))
        });
      }
      if (method === 'POST' && pathname === '/api/keys/rotate') {
        requireRole(auth, [TOKEN_ROLES.ADMIN]);
        const nowIso = new Date().toISOString();
        for (const k of state.signingKeys) {
          if (k.status === 'active') {
            k.status = 'retired';
            k.retiredAt = nowIso;
          }
        }
        const kp = generateEd25519Keypair();
        const rec = createKeyRecord(kp, masterSecret);
        state.signingKeys.unshift(rec);
        appendAudit(state, {
          actor,
          action: 'keys.ed25519_rotated',
          resourceType: 'signing_key',
          resourceId: rec.keyId,
          details: { fingerprint: rec.fingerprint, totalKeys: state.signingKeys.length }
        });
        save();
        return sendJson(res, 201, {
          activeKey: { keyId: rec.keyId, fingerprint: rec.fingerprint, status: rec.status, createdAt: rec.createdAt }
        });
      }

      // Scoped RBAC API Tokens
      if (method === 'GET' && pathname === '/api/tokens') {
        requireRole(auth, [TOKEN_ROLES.ADMIN]);
        return sendJson(res, 200, {
          tokens: state.apiTokens.map(({ tokenHash, ...rest }) => rest)
        });
      }
      if (method === 'POST' && pathname === '/api/tokens') {
        requireRole(auth, [TOKEN_ROLES.ADMIN]);
        const body = await readJsonBody(req);
        const role = Object.values(TOKEN_ROLES).includes(body.role) ? body.role : TOKEN_ROLES.OBSERVER;
        const created = generateApiToken(role, body.name || `${role}-token`, {
          customerAllowlist: body.customerAllowlist || []
        });
        state.apiTokens.push(created.record);
        appendAudit(state, {
          actor,
          action: 'token.created',
          resourceType: 'api_token',
          resourceId: created.record.id,
          details: { role, customerAllowlist: created.record.customerAllowlist }
        });
        save();
        const { tokenHash, ...safeRecord } = created.record;
        return sendJson(res, 201, { token: created.rawToken, record: safeRecord });
      }
      const revokeTokMatch = pathname.match(/^\/api\/tokens\/([^/]+)\/revoke$/);
      if (method === 'POST' && revokeTokMatch) {
        requireRole(auth, [TOKEN_ROLES.ADMIN]);
        const tok = state.apiTokens.find((t) => t.id === revokeTokMatch[1]);
        if (!tok) return sendJson(res, 404, { error: 'Token not found', code: 'NOT_FOUND' });
        tok.revokedAt = new Date().toISOString();
        appendAudit(state, { actor, action: 'token.revoked', resourceType: 'api_token', resourceId: tok.id });
        save();
        return sendJson(res, 200, { revoked: true, id: tok.id });
      }

      // Webhooks
      if (method === 'GET' && pathname === '/api/webhooks') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.BILLING_APP, TOKEN_ROLES.OBSERVER]);
        return sendJson(res, 200, {
          webhooks: state.webhooks.map(sanitizeWebhook),
          deliveries: (state.webhookDeliveries || []).slice(0, 50)
        });
      }
      if (method === 'POST' && pathname === '/api/webhooks') {
        requireRole(auth, [TOKEN_ROLES.ADMIN]);
        const body = await readJsonBody(req);
        const result = createWebhookEndpoint(state, body, { masterSecret, allowPrivate: allowPrivateWebhooks, actor });
        save();
        return sendJson(res, 201, result);
      }
      const whRotateMatch = pathname.match(/^\/api\/webhooks\/([^/]+)\/rotate$/);
      if (method === 'POST' && whRotateMatch) {
        requireRole(auth, [TOKEN_ROLES.ADMIN]);
        const result = rotateWebhookSecret(state, whRotateMatch[1], { masterSecret, actor });
        save();
        return sendJson(res, 200, result);
      }
      if (method === 'POST' && pathname === '/api/webhooks/test') {
        requireRole(auth, [TOKEN_ROLES.ADMIN]);
        const deliveries = await dispatchWebhookEvent(state, 'webhook.test', { message: 'BillingForge webhook verification ping' }, {
          masterSecret,
          allowPrivate: allowPrivateWebhooks
        });
        save();
        return sendJson(res, 200, { deliveries });
      }

      // Audit Chain & Exports
      if (method === 'GET' && pathname === '/api/audit') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.OBSERVER]);
        return sendJson(res, 200, {
          verification: verifyAuditChain(state.auditLog || []),
          entries: (state.auditLog || []).slice(-100)
        });
      }
      if (method === 'GET' && pathname === '/api/exports/invoices.csv') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.OBSERVER]);
        const buf = exportInvoicesCsvBuffer(state);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="billingforge-invoices.csv"'
        });
        res.end(buf);
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/general-ledger.csv') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.OBSERVER]);
        const buf = exportGeneralLedgerCsvBuffer(state);
        res.writeHead(200, {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': 'attachment; filename="billingforge-asc606-gl.csv"'
        });
        res.end(buf);
        return;
      }
      if (method === 'GET' && pathname === '/api/exports/asc606-report.html') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE, TOKEN_ROLES.OBSERVER]);
        return sendText(res, 200, renderExecutiveAsc606Html(state), 'text/html; charset=utf-8');
      }
      if (method === 'GET' && pathname === '/api/exports/forensic-bundle.json') {
        requireRole(auth, [TOKEN_ROLES.ADMIN, TOKEN_ROLES.FINANCE]);
        return sendJson(res, 200, buildForensicBundle(state));
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}`, code: 'NOT_FOUND' });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        error: err.message || 'Internal Server Error',
        code: err.code || 'INTERNAL_ERROR'
      });
    }
  });

  function close() {
    sseHub.closeAll();
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    return new Promise((resolve) => server.close(() => resolve()));
  }

  return { server, state, store, sseHub, close, adminToken, masterSecret, portalSecret };
}

// Start directly when executed as main entry point
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const port = Number(process.env.PORT || 3018);
  const host = process.env.HOST || '127.0.0.1';
  const app = createBillingForgeApp();
  app.server.listen(port, host, () => {
    console.log(`[BillingForge] Running on http://${host}:${port}`);
    console.log(`[BillingForge] Operations Studio: http://${host}:${port}/`);
    console.log(`[BillingForge] Customer Portal:   http://${host}:${port}/portal`);
    console.log(`[BillingForge] Default Admin Key: ${app.adminToken}`);
  });
}
