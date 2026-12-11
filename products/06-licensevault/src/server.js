import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LicenseVaultStore } from './store.js';
import { extractApiKey, timingSafeEqualStr } from './security.js';
import { verifyOfflineCertificate } from './crypto-engine.js';
import { verifyAuditChain } from './audit-chain.js';
import { signStripeWebhook } from './billing-webhooks.js';
import {
  buildOfflineLicFile,
  exportForensicBundle,
  exportLicensesCsv,
  exportPrometheusMetrics,
  renderLicenseCertificateHtml
} from './exporters.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '../public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function readRawBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Request body too large'), { statusCode: 413, code: 'PAYLOAD_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readJsonBody(req) {
  const raw = await readRawBody(req);
  if (!raw.trim()) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw Object.assign(new Error('Invalid JSON payload'), { statusCode: 400, code: 'INVALID_JSON' });
  }
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendText(res, statusCode, contentType, body, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function serveStaticFile(res, filePath) {
  const resolved = path.resolve(filePath);
  if (!resolved.startsWith(PUBLIC_DIR) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    sendJson(res, 404, { error: 'NOT_FOUND', message: 'Static asset not found' });
    return;
  }
  const ext = path.extname(resolved).toLowerCase();
  const content = fs.readFileSync(resolved);
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Cache-Control': 'no-cache'
  });
  res.end(content);
}

export function createLicenseVaultServer({
  store = null,
  dataFile = path.resolve(__dirname, '../data/licensevault.json'),
  adminApiKey = process.env.LICENSEVAULT_API_KEY || 'lv_admin_dev_key_2026',
  allowPrivateWebhooks = false,
  seedDemo = true
} = {}) {
  const vault = store || new LicenseVaultStore({ dataFile, seedDemo, allowPrivateWebhooks });

  function requireAdmin(req) {
    const provided = extractApiKey(req.headers);
    if (!provided || !timingSafeEqualStr(provided, adminApiKey)) {
      throw Object.assign(new Error('Unauthorized: valid X-API-Key or Bearer token required'), {
        statusCode: 401,
        code: 'UNAUTHORIZED'
      });
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = urlObj.pathname;
      const method = req.method.toUpperCase();

      // Health check
      if (method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          status: 'ok',
          service: 'LicenseVault',
          version: '1.0.0',
          timestamp: new Date().toISOString()
        });
      }

      // ==================== STATIC UI ROUTES ====================
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'index.html'));
      }
      if (method === 'GET' && (pathname === '/portal' || pathname === '/portal/')) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, 'portal.html'));
      }
      if (method === 'GET' && (pathname === '/app.js' || pathname === '/portal.js' || pathname === '/styles.css')) {
        return serveStaticFile(res, path.join(PUBLIC_DIR, pathname.slice(1)));
      }

      // ==================== PUBLIC RUNTIME CLIENT API (NO ADMIN KEY) ====================
      const pubKeyMatch = pathname.match(/^\/api\/v1\/products\/([^/]+)\/public-key$/);
      if (method === 'GET' && pubKeyMatch) {
        const ring = vault.getProductPublicKeyRing(decodeURIComponent(pubKeyMatch[1]));
        return sendJson(res, 200, ring);
      }

      if (method === 'POST' && pathname === '/api/v1/activate') {
        const body = await readJsonBody(req);
        const result = await vault.activateMachine(body);
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/v1/validate') {
        const body = await readJsonBody(req);
        const result = await vault.validateLicense(body);
        return sendJson(res, result.valid ? 200 : 200, result);
      }

      if (method === 'POST' && pathname === '/api/v1/heartbeat') {
        const body = await readJsonBody(req);
        const result = await vault.heartbeatMachine(body);
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/v1/deactivate') {
        const body = await readJsonBody(req);
        const result = await vault.deactivateMachine({
          licenseKey: body.licenseKey,
          fingerprint: body.fingerprint,
          machineId: body.machineId,
          actor: 'client-sdk'
        });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/v1/verify-offline') {
        const body = await readJsonBody(req);
        let keys = body.publicKeysPem || body.publicKeyPem;
        if (!keys && body.productSlug) {
          const ring = vault.getProductPublicKeyRing(body.productSlug);
          keys = ring.publicKeysPem;
        }
        const result = verifyOfflineCertificate(body.certificate || body.token, keys, {
          machineFingerprint: body.machineFingerprint || null,
          lastKnownTimeMs: body.lastKnownTimeMs ?? null,
          requiredFeature: body.requiredFeature || null
        });
        return sendJson(res, 200, result);
      }

      // ==================== PUBLIC CUSTOMER SELF-SERVICE PORTAL API ====================
      if (method === 'POST' && pathname === '/api/portal/lookup') {
        const body = await readJsonBody(req);
        const result = vault.portalLookupLicense(body.licenseKey);
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/portal/deactivate') {
        const body = await readJsonBody(req);
        const result = await vault.deactivateMachine({
          licenseKey: body.licenseKey,
          machineId: body.machineId,
          fingerprint: body.fingerprint,
          actor: 'customer-portal'
        });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/portal/download-lic') {
        const body = await readJsonBody(req);
        const lookup = vault.portalLookupLicense(body.licenseKey);
        if (!lookup.certificate) {
          return sendJson(res, 403, { error: 'LICENSE_NOT_ACTIVE', message: 'Cannot export offline .lic for inactive license' });
        }
        const product = vault.getProductRaw(lookup.license.product.slug);
        const licFile = buildOfflineLicFile(lookup.certificate, product);
        return sendText(res, 200, 'application/json; charset=utf-8', licFile, {
          'Content-Disposition': `attachment; filename="${product.slug}-${lookup.license.id}.lic"`
        });
      }

      if (method === 'POST' && pathname === '/api/portal/certificate-html') {
        const body = await readJsonBody(req);
        const { lic } = vault.findLicenseRawByKey(body.licenseKey);
        if (!lic) return sendJson(res, 404, { error: 'LICENSE_NOT_FOUND', message: 'License key not found' });
        const product = vault.getProductRaw(lic.productId);
        const policy = vault.getPolicyRaw(lic.policyId);
        const activeMachines = vault.state.machines.filter((m) => m.licenseId === lic.id && m.status === 'active');
        const cert = vault.mintCertificate(lic, product, policy);
        const html = renderLicenseCertificateHtml({ license: lic, product, policy, activeMachines, certificate: cert });
        return sendText(res, 200, 'text/html; charset=utf-8', html);
      }

      // ==================== BILLING WEBHOOK INGRESS ====================
      const billingMatch = pathname.match(/^\/api\/webhooks\/billing\/([a-z0-9_-]+)$/i);
      if (method === 'POST' && billingMatch) {
        const rawBody = await readRawBody(req);
        const provider = billingMatch[1].toLowerCase();
        const result = await vault.processBillingWebhook(provider, rawBody, req.headers);
        return sendJson(res, 200, result);
      }

      // ==================== ADMIN API (STRICT API KEY REQUIRED) ====================
      if (pathname.startsWith('/api/admin') || pathname === '/metrics') {
        requireAdmin(req);
      }

      if (method === 'GET' && pathname === '/metrics') {
        const summary = vault.getDashboardSummary();
        return sendText(res, 200, 'text/plain; version=0.0.4; charset=utf-8', exportPrometheusMetrics(summary));
      }

      if (method === 'GET' && pathname === '/api/admin/dashboard') {
        return sendJson(res, 200, {
          summary: vault.getDashboardSummary(),
          recentAudit: vault.state.auditChain.slice(-15).reverse(),
          recentBilling: vault.state.billingHistory.slice(0, 10)
        });
      }

      // Products
      if (method === 'GET' && pathname === '/api/admin/products') {
        return sendJson(res, 200, { products: vault.listProducts() });
      }
      if (method === 'POST' && pathname === '/api/admin/products') {
        const body = await readJsonBody(req);
        const product = vault.createProduct(body, 'admin');
        return sendJson(res, 201, { product });
      }
      const rotateMatch = pathname.match(/^\/api\/admin\/products\/([^/]+)\/rotate-key$/);
      if (method === 'POST' && rotateMatch) {
        const product = vault.rotateProductKey(decodeURIComponent(rotateMatch[1]), 'admin');
        return sendJson(res, 200, { product });
      }

      // Policies
      if (method === 'GET' && pathname === '/api/admin/policies') {
        const productId = urlObj.searchParams.get('productId');
        return sendJson(res, 200, { policies: vault.listPolicies(productId) });
      }
      if (method === 'POST' && pathname === '/api/admin/policies') {
        const body = await readJsonBody(req);
        const policy = vault.createPolicy(body, 'admin');
        return sendJson(res, 201, { policy });
      }

      // Licenses
      if (method === 'GET' && pathname === '/api/admin/licenses') {
        const licenses = vault.listLicenses({
          productId: urlObj.searchParams.get('productId'),
          status: urlObj.searchParams.get('status'),
          search: urlObj.searchParams.get('search')
        });
        return sendJson(res, 200, { licenses });
      }
      if (method === 'POST' && pathname === '/api/admin/licenses') {
        const body = await readJsonBody(req);
        const license = await vault.createLicense(body, 'admin');
        return sendJson(res, 201, { license });
      }

      const licActionMatch = pathname.match(/^\/api\/admin\/licenses\/([^/]+)\/(revoke|suspend|reinstate|renew|offline-cert|certificate\.html)$/);
      if (licActionMatch) {
        const licId = decodeURIComponent(licActionMatch[1]);
        const action = licActionMatch[2];
        if (method === 'POST' && action === 'revoke') {
          const body = await readJsonBody(req);
          const license = await vault.revokeLicense(licId, body.reason, 'admin');
          return sendJson(res, 200, { license });
        }
        if (method === 'POST' && action === 'suspend') {
          const body = await readJsonBody(req);
          const license = await vault.suspendLicense(licId, body.reason, 'admin');
          return sendJson(res, 200, { license });
        }
        if (method === 'POST' && action === 'reinstate') {
          const license = await vault.reinstateLicense(licId, 'admin');
          return sendJson(res, 200, { license });
        }
        if (method === 'POST' && action === 'renew') {
          const body = await readJsonBody(req);
          const license = await vault.renewLicense(licId, body.extendDays, 'admin');
          return sendJson(res, 200, { license });
        }
        if (method === 'POST' && action === 'offline-cert') {
          const body = await readJsonBody(req);
          const { certificate, product } = vault.issueOfflineCertificateByAdmin(licId, {
            fingerprint: body.fingerprint || null,
            ttlSec: body.ttlSec ?? null,
            actor: 'admin'
          });
          const rawProduct = vault.getProductRaw(product.id);
          return sendJson(res, 200, {
            certificate,
            licFileContent: buildOfflineLicFile(certificate, rawProduct)
          });
        }
        if (method === 'GET' && action === 'certificate.html') {
          const lic = vault.getLicenseRawById(licId);
          if (!lic) return sendJson(res, 404, { error: 'LICENSE_NOT_FOUND', message: 'License not found' });
          const product = vault.getProductRaw(lic.productId);
          const policy = vault.getPolicyRaw(lic.policyId);
          const activeMachines = vault.state.machines.filter((m) => m.licenseId === lic.id && m.status === 'active');
          const cert = vault.mintCertificate(lic, product, policy);
          const html = renderLicenseCertificateHtml({ license: lic, product, policy, activeMachines, certificate: cert });
          return sendText(res, 200, 'text/html; charset=utf-8', html);
        }
      }

      // Machines admin operations
      const forceDeactMatch = pathname.match(/^\/api\/admin\/licenses\/([^/]+)\/machines\/([^/]+)$/);
      if (method === 'DELETE' && forceDeactMatch) {
        const result = await vault.deactivateMachine({
          licenseId: decodeURIComponent(forceDeactMatch[1]),
          machineId: decodeURIComponent(forceDeactMatch[2]),
          actor: 'admin'
        });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/admin/leases/reap') {
        const reaped = await vault.reapStaleFloatingLeases(Date.now(), 'admin');
        return sendJson(res, 200, { reapedCount: reaped.length, reaped });
      }

      // Billing config & live signed simulator (admin-only test tool)
      if (method === 'GET' && pathname === '/api/admin/billing') {
        return sendJson(res, 200, {
          providers: [
            { provider: 'stripe', endpoint: '/api/webhooks/billing/stripe', secretPreview: `${vault.state.billingConfig.stripeSecret.slice(0, 10)}****` },
            { provider: 'paddle', endpoint: '/api/webhooks/billing/paddle', secretPreview: `${vault.state.billingConfig.paddleSecret.slice(0, 10)}****` },
            { provider: 'generic', endpoint: '/api/webhooks/billing/generic', secretPreview: `${vault.state.billingConfig.genericSecret.slice(0, 10)}****` }
          ],
          history: vault.state.billingHistory
        });
      }

      if (method === 'POST' && pathname === '/api/admin/billing/simulate-stripe') {
        const body = await readJsonBody(req);
        const eventType = body.eventType || 'checkout.session.completed';
        const payload = {
          id: `evt_sim_${Date.now()}`,
          type: eventType,
          data: {
            object: {
              id: body.billingExternalId || `sub_sim_${Date.now()}`,
              subscription: body.billingExternalId || `sub_sim_${Date.now()}`,
              customer_email: body.customerEmail || 'founder@acmecloud.io',
              customer_details: {
                name: body.customerName || 'Acme Cloud Inc.',
                email: body.customerEmail || 'founder@acmecloud.io'
              },
              amount_total: Number(body.amountCents ?? 19900),
              currency: 'usd',
              metadata: {
                productSlug: body.productSlug || vault.state.products[0]?.slug || '',
                policySlug: body.policySlug || ''
              }
            }
          }
        };
        const rawBody = JSON.stringify(payload);
        const sigHeader = signStripeWebhook(rawBody, vault.state.billingConfig.stripeSecret);
        const result = await vault.processBillingWebhook('stripe', rawBody, { 'stripe-signature': sigHeader });
        return sendJson(res, 200, result);
      }

      // Outbound webhooks
      if (method === 'GET' && pathname === '/api/admin/webhooks') {
        return sendJson(res, 200, {
          webhooks: vault.listWebhooks(),
          deliveries: vault.state.webhookDeliveries.slice(0, 50)
        });
      }
      if (method === 'POST' && pathname === '/api/admin/webhooks') {
        const body = await readJsonBody(req);
        const webhook = vault.createWebhook(body, 'admin');
        return sendJson(res, 201, { webhook });
      }
      const whDelMatch = pathname.match(/^\/api\/admin\/webhooks\/([^/]+)$/);
      if (method === 'DELETE' && whDelMatch) {
        const result = vault.deleteWebhook(decodeURIComponent(whDelMatch[1]), 'admin');
        return sendJson(res, 200, result);
      }

      // Audit chain & Exporters
      if (method === 'GET' && pathname === '/api/admin/audit') {
        return sendJson(res, 200, {
          verification: verifyAuditChain(vault.state.auditChain),
          entries: vault.state.auditChain.slice(-100).reverse()
        });
      }

      if (method === 'GET' && pathname === '/api/admin/export/licenses.csv') {
        const productsMap = new Map(vault.state.products.map((p) => [p.id, p]));
        const policiesMap = new Map(vault.state.policies.map((p) => [p.id, p]));
        const machinesByLicense = new Map();
        for (const m of vault.state.machines) {
          if (!machinesByLicense.has(m.licenseId)) machinesByLicense.set(m.licenseId, []);
          machinesByLicense.get(m.licenseId).push(m);
        }
        const csv = exportLicensesCsv(vault.state.licenses, productsMap, policiesMap, machinesByLicense);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="licensevault-licenses.csv"'
        });
      }

      if (method === 'GET' && pathname === '/api/admin/export/forensic-bundle.json') {
        const bundle = exportForensicBundle(vault.state);
        return sendText(res, 200, 'application/json; charset=utf-8', JSON.stringify(bundle, null, 2), {
          'Content-Disposition': 'attachment; filename="licensevault-forensic-bundle.json"'
        });
      }

      return sendJson(res, 404, { error: 'NOT_FOUND', message: `Route ${method} ${pathname} not found` });
    } catch (err) {
      const status = err.statusCode || 500;
      return sendJson(res, status, {
        error: err.code || 'INTERNAL_ERROR',
        message: err.message || 'Internal server error',
        ...(err.activeSeats !== undefined ? { activeSeats: err.activeSeats, maxSeats: err.maxSeats } : {})
      });
    }
  });

  return { server, store: vault, adminApiKey };
}

// Start directly when invoked via `node src/server.js`
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const port = Number(process.env.PORT || 3060);
  const host = process.env.HOST || '127.0.0.1';
  const { server, adminApiKey } = createLicenseVaultServer();
  server.listen(port, host, () => {
    console.log(`LicenseVault Server listening at http://${host}:${port}`);
    console.log(`Operations Studio: http://${host}:${port}/`);
    console.log(`Customer Seat Portal: http://${host}:${port}/portal`);
    console.log(`Admin API Key configured (length ${adminApiKey.length})`);
  });
}
