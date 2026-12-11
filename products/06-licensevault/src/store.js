import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  generateEd25519KeyPair,
  generateLicenseKey,
  hashLicenseKey,
  maskLicenseKey,
  normalizeMachineFingerprint,
  signOfflineCertificate,
  validateLicenseKeyFormat
} from './crypto-engine.js';
import {
  LICENSE_MODELS,
  computeLicenseMrrCents,
  evaluateLicenseValidity,
  isMachineLeaseExpired,
  mergeEntitlements
} from './policy-engine.js';
import { appendAuditEntry, verifyAuditChain } from './audit-chain.js';
import {
  normalizeBillingEvent,
  verifyGenericBillingWebhook,
  verifyStripeWebhook
} from './billing-webhooks.js';
import { deliverWebhookEvent } from './webhook-dispatcher.js';
import { sanitizePrefix, slugify, validateTargetUrl } from './security.js';
import { buildSeedState } from './seed.js';

function makeId(prefix) {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function httpError(statusCode, code, message, extra = {}) {
  return Object.assign(new Error(message), { statusCode, code, ...extra });
}

export class LicenseVaultStore {
  constructor({ dataFile = null, seedDemo = true, allowPrivateWebhooks = false } = {}) {
    this.dataFile = dataFile;
    this.allowPrivateWebhooks = Boolean(allowPrivateWebhooks);
    this.state = null;

    if (this.dataFile && fs.existsSync(this.dataFile)) {
      const raw = fs.readFileSync(this.dataFile, 'utf8');
      this.state = JSON.parse(raw);
    } else if (seedDemo) {
      this.state = buildSeedState();
      this.persist();
    } else {
      const nowIso = new Date().toISOString();
      this.state = {
        schemaVersion: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        products: [],
        policies: [],
        licenses: [],
        machines: [],
        webhooks: [],
        webhookDeliveries: [],
        billingConfig: {
          stripeSecret: `whsec_${crypto.randomBytes(12).toString('hex')}`,
          paddleSecret: `pdl_${crypto.randomBytes(12).toString('hex')}`,
          genericSecret: `lv_bill_${crypto.randomBytes(12).toString('hex')}`
        },
        processedBillingEvents: [],
        billingHistory: [],
        counters: {
          validationsPassed: 0,
          validationsFailed: 0,
          activationsTotal: 0,
          deactivationsTotal: 0,
          leasesReaped: 0,
          offlineCertsIssued: 0
        },
        auditChain: []
      };
      this.persist();
    }
  }

  persist() {
    if (!this.dataFile) return;
    this.state.updatedAt = new Date().toISOString();
    const dir = path.dirname(this.dataFile);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpFile = `${this.dataFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    const serialized = JSON.stringify(this.state, null, 2);
    fs.writeFileSync(tmpFile, serialized, 'utf8');
    try {
      fs.renameSync(tmpFile, this.dataFile);
    } catch {
      fs.copyFileSync(tmpFile, this.dataFile);
      try {
        fs.unlinkSync(tmpFile);
      } catch {
        // Ignore cleanup failure
      }
    }
  }

  recordAudit(action, { actor = 'admin', resourceType = 'system', resourceId = '', details = {} } = {}) {
    return appendAuditEntry(this.state.auditChain, {
      action,
      actor,
      resourceType,
      resourceId,
      details
    });
  }

  async emitLifecycleEvent(eventType, data) {
    const targets = this.state.webhooks.filter(
      (w) => w.enabled && (w.events.includes('*') || w.events.includes(eventType))
    );
    if (targets.length === 0) return [];
    const results = [];
    for (const wh of targets) {
      const delivery = await deliverWebhookEvent(wh, eventType, data, {
        allowPrivateTargets: this.allowPrivateWebhooks
      });
      this.state.webhookDeliveries.unshift(delivery);
      if (this.state.webhookDeliveries.length > 200) {
        this.state.webhookDeliveries.length = 200;
      }
      results.push(delivery);
    }
    this.persist();
    return results;
  }

  // ==================== PRODUCTS & ED25519 KEYS ====================

  sanitizeProduct(p) {
    return {
      id: p.id,
      slug: p.slug,
      name: p.name,
      description: p.description,
      keyPrefix: p.keyPrefix,
      signingKey: {
        kid: p.signingKey.kid,
        algorithm: p.signingKey.algorithm,
        fingerprint: p.signingKey.fingerprint,
        publicKeyPem: p.signingKey.publicKeyPem,
        createdAt: p.signingKey.createdAt
      },
      previousKeys: (p.previousKeys || []).map((k) => ({
        kid: k.kid,
        algorithm: k.algorithm,
        fingerprint: k.fingerprint,
        publicKeyPem: k.publicKeyPem,
        retiredAt: k.retiredAt
      })),
      createdAt: p.createdAt,
      updatedAt: p.updatedAt
    };
  }

  getProductRaw(idOrSlug) {
    return this.state.products.find((p) => p.id === idOrSlug || p.slug === idOrSlug) || null;
  }

  listProducts() {
    return this.state.products.map((p) => this.sanitizeProduct(p));
  }

  getProductPublicKeyRing(idOrSlug) {
    const p = this.getProductRaw(idOrSlug);
    if (!p) throw httpError(404, 'PRODUCT_NOT_FOUND', `Product "${idOrSlug}" not found`);
    return {
      productId: p.id,
      slug: p.slug,
      name: p.name,
      algorithm: 'Ed25519',
      activeKey: {
        kid: p.signingKey.kid,
        fingerprint: p.signingKey.fingerprint,
        publicKeyPem: p.signingKey.publicKeyPem,
        createdAt: p.signingKey.createdAt
      },
      previousKeys: (p.previousKeys || []).map((k) => ({
        kid: k.kid,
        fingerprint: k.fingerprint,
        publicKeyPem: k.publicKeyPem,
        retiredAt: k.retiredAt
      })),
      publicKeysPem: [p.signingKey.publicKeyPem, ...(p.previousKeys || []).map((k) => k.publicKeyPem)]
    };
  }

  createProduct({ name, slug, description = '', keyPrefix = 'LVLT' }, actor = 'admin') {
    if (!name || !String(name).trim()) {
      throw httpError(400, 'INVALID_PRODUCT', 'Product name is required');
    }
    const finalSlug = slugify(slug || name);
    if (!finalSlug) throw httpError(400, 'INVALID_SLUG', 'Valid product slug is required');
    if (this.state.products.some((p) => p.slug === finalSlug)) {
      throw httpError(409, 'DUPLICATE_SLUG', `Product slug "${finalSlug}" already exists`);
    }
    const nowIso = new Date().toISOString();
    const product = {
      id: makeId('prod'),
      slug: finalSlug,
      name: String(name).trim(),
      description: String(description || '').trim(),
      keyPrefix: sanitizePrefix(keyPrefix, 'LVLT'),
      signingKey: generateEd25519KeyPair(`${name} Initial Key`),
      previousKeys: [],
      createdAt: nowIso,
      updatedAt: nowIso
    };
    this.state.products.push(product);
    this.recordAudit('product.created', {
      actor,
      resourceType: 'product',
      resourceId: product.id,
      details: { slug: product.slug, kid: product.signingKey.kid }
    });
    this.persist();
    return this.sanitizeProduct(product);
  }

  rotateProductKey(idOrSlug, actor = 'admin') {
    const product = this.getProductRaw(idOrSlug);
    if (!product) throw httpError(404, 'PRODUCT_NOT_FOUND', `Product "${idOrSlug}" not found`);
    const nowIso = new Date().toISOString();
    const retired = {
      kid: product.signingKey.kid,
      algorithm: product.signingKey.algorithm,
      fingerprint: product.signingKey.fingerprint,
      publicKeyPem: product.signingKey.publicKeyPem,
      retiredAt: nowIso
    };
    product.previousKeys = [retired, ...(product.previousKeys || [])].slice(0, 5);
    product.signingKey = generateEd25519KeyPair(`${product.name} Rotated Key`);
    product.updatedAt = nowIso;

    this.recordAudit('product.key_rotated', {
      actor,
      resourceType: 'product',
      resourceId: product.id,
      details: { newKid: product.signingKey.kid, retiredKid: retired.kid }
    });
    this.persist();
    return this.sanitizeProduct(product);
  }

  // ==================== POLICIES ====================

  listPolicies(productId = null) {
    if (!productId) return [...this.state.policies];
    const prod = this.getProductRaw(productId);
    const targetId = prod ? prod.id : productId;
    return this.state.policies.filter((pol) => pol.productId === targetId);
  }

  getPolicyRaw(idOrSlug, productId = null) {
    return (
      this.state.policies.find(
        (pol) =>
          (pol.id === idOrSlug || pol.slug === idOrSlug) && (!productId || pol.productId === productId)
      ) || null
    );
  }

  createPolicy(input, actor = 'admin') {
    const product = this.getProductRaw(input.productId || input.productSlug);
    if (!product) throw httpError(404, 'PRODUCT_NOT_FOUND', 'Valid productId or productSlug is required');
    if (!input.name || !String(input.name).trim()) {
      throw httpError(400, 'INVALID_POLICY', 'Policy name is required');
    }
    const model = String(input.model || 'NODE_LOCKED').toUpperCase();
    if (!LICENSE_MODELS.has(model)) {
      throw httpError(400, 'INVALID_MODEL', `Unsupported license model "${model}"`);
    }
    const polSlug = slugify(input.slug || input.name);
    if (this.state.policies.some((p) => p.productId === product.id && p.slug === polSlug)) {
      throw httpError(409, 'DUPLICATE_POLICY', `Policy slug "${polSlug}" already exists for product ${product.slug}`);
    }
    const policy = {
      id: makeId('pol'),
      productId: product.id,
      slug: polSlug,
      name: String(input.name).trim(),
      model,
      maxMachines: Math.max(1, Number(input.maxMachines ?? 3)),
      durationDays: input.durationDays === null ? null : Math.max(0, Number(input.durationDays ?? 365)),
      gracePeriodDays: Math.max(0, Number(input.gracePeriodDays ?? 0)),
      offlineLeaseTtlSec: Math.max(60, Number(input.offlineLeaseTtlSec ?? 14 * 86400)),
      leaseTtlSec: model === 'FLOATING' ? Math.max(30, Number(input.leaseTtlSec ?? 900)) : 0,
      heartbeatIntervalSec: model === 'FLOATING' ? Math.max(10, Number(input.heartbeatIntervalSec ?? 300)) : 0,
      priceCents: Math.max(0, Number(input.priceCents ?? 0)),
      billingInterval: String(input.billingInterval || (model === 'PERPETUAL_WITH_UPDATES' ? 'one_time' : 'monthly')).toLowerCase(),
      entitlements: input.entitlements && typeof input.entitlements === 'object' ? input.entitlements : {},
      createdAt: new Date().toISOString()
    };
    this.state.policies.push(policy);
    this.recordAudit('policy.created', {
      actor,
      resourceType: 'policy',
      resourceId: policy.id,
      details: { productId: product.id, slug: policy.slug, model: policy.model, maxMachines: policy.maxMachines }
    });
    this.persist();
    return policy;
  }

  // ==================== LICENSES ====================

  enrichLicenseAdmin(lic) {
    const product = this.getProductRaw(lic.productId);
    const policy = this.getPolicyRaw(lic.policyId);
    const machines = this.state.machines.filter((m) => m.licenseId === lic.id);
    const activeMachines = machines.filter((m) => m.status === 'active');
    return {
      id: lic.id,
      productId: lic.productId,
      productSlug: product?.slug || null,
      productName: product?.name || null,
      policyId: lic.policyId,
      policySlug: policy?.slug || null,
      policyName: policy?.name || null,
      model: policy?.model || 'NODE_LOCKED',
      maskedKey: lic.maskedKey,
      demoKey: lic.demoKey || null,
      status: lic.status,
      customerName: lic.customerName,
      customerEmail: lic.customerEmail,
      maxMachines: lic.maxMachines,
      activeSeatCount: activeMachines.length,
      priceCents: lic.priceCents,
      billingInterval: lic.billingInterval,
      mrrCents: computeLicenseMrrCents(lic, policy),
      billingExternalId: lic.billingExternalId || null,
      gracePeriodDays: lic.gracePeriodDays,
      expiresAt: lic.expiresAt,
      updatesUntil: lic.updatesUntil || null,
      maxAllowedVersion: lic.maxAllowedVersion || null,
      entitlements: mergeEntitlements(policy?.entitlements, lic.entitlementOverrides),
      entitlementOverrides: lic.entitlementOverrides || {},
      adminNotes: lic.adminNotes || '',
      revokedReason: lic.revokedReason || null,
      suspendedReason: lic.suspendedReason || null,
      createdAt: lic.createdAt,
      updatedAt: lic.updatedAt,
      machines
    };
  }

  // Zero-leakage projection for Customer Portal & Public Runtime APIs (never leaks adminNotes, keyHash, private keys, or other customers)
  projectLicensePublic(lic, product, policy, machines) {
    const activeMachines = machines.filter((m) => m.status === 'active');
    return {
      id: lic.id,
      maskedKey: lic.maskedKey,
      status: lic.status,
      product: {
        slug: product.slug,
        name: product.name,
        kid: product.signingKey.kid
      },
      policy: {
        slug: policy.slug,
        name: policy.name,
        model: policy.model,
        gracePeriodDays: policy.gracePeriodDays,
        leaseTtlSec: policy.leaseTtlSec,
        heartbeatIntervalSec: policy.heartbeatIntervalSec
      },
      customerName: lic.customerName,
      maxMachines: lic.maxMachines,
      activeSeatCount: activeMachines.length,
      expiresAt: lic.expiresAt,
      updatesUntil: lic.updatesUntil || null,
      maxAllowedVersion: lic.maxAllowedVersion || null,
      entitlements: mergeEntitlements(policy.entitlements, lic.entitlementOverrides),
      machines: activeMachines.map((m) => ({
        id: m.id,
        fingerprint: m.fingerprint,
        machineName: m.machineName,
        platform: m.platform,
        appVersion: m.appVersion,
        activatedAt: m.activatedAt,
        lastHeartbeatAt: m.lastHeartbeatAt
      }))
    };
  }

  listLicenses({ productId = null, status = null, search = null } = {}) {
    let items = this.state.licenses;
    if (productId) {
      const prod = this.getProductRaw(productId);
      const pid = prod ? prod.id : productId;
      items = items.filter((l) => l.productId === pid);
    }
    if (status) {
      items = items.filter((l) => l.status === status);
    }
    if (search) {
      const q = String(search).toLowerCase();
      items = items.filter(
        (l) =>
          l.customerName.toLowerCase().includes(q) ||
          l.customerEmail.toLowerCase().includes(q) ||
          l.maskedKey.toLowerCase().includes(q) ||
          l.id.toLowerCase().includes(q)
      );
    }
    return items.map((l) => this.enrichLicenseAdmin(l));
  }

  getLicenseRawById(id) {
    return this.state.licenses.find((l) => l.id === id) || null;
  }

  findLicenseRawByKey(rawKey) {
    const fmt = validateLicenseKeyFormat(rawKey);
    if (!fmt.valid) {
      throw httpError(400, 'INVALID_KEY_FORMAT', fmt.reason);
    }
    const keyHash = hashLicenseKey(fmt.normalized);
    const lic = this.state.licenses.find((l) => l.keyHash === keyHash) || null;
    return { lic, normalizedKey: fmt.normalized };
  }

  async createLicense(input, actor = 'admin') {
    const product = this.getProductRaw(input.productId || input.productSlug);
    if (!product) throw httpError(404, 'PRODUCT_NOT_FOUND', 'Valid productId or productSlug is required');
    const policy =
      this.getPolicyRaw(input.policyId || input.policySlug, product.id) ||
      this.state.policies.find((p) => p.productId === product.id);
    if (!policy) throw httpError(404, 'POLICY_NOT_FOUND', 'No policy found for this product');

    const customerName = String(input.customerName || '').trim();
    const customerEmail = String(input.customerEmail || '').trim().toLowerCase();
    if (!customerName || !customerEmail || !customerEmail.includes('@')) {
      throw httpError(400, 'INVALID_CUSTOMER', 'Valid customerName and customerEmail are required');
    }

    const rawKey = generateLicenseKey(product.keyPrefix);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    let expiresAt = input.expiresAt ?? null;
    let updatesUntil = input.updatesUntil ?? null;
    if (policy.model === 'PERPETUAL_WITH_UPDATES') {
      expiresAt = null;
      if (!updatesUntil && policy.durationDays) {
        updatesUntil = new Date(nowMs + policy.durationDays * 86400 * 1000).toISOString();
      }
    } else if (expiresAt === null && policy.durationDays) {
      expiresAt = new Date(nowMs + policy.durationDays * 86400 * 1000).toISOString();
    }

    const lic = {
      id: makeId('lic'),
      productId: product.id,
      policyId: policy.id,
      keyHash: hashLicenseKey(rawKey),
      maskedKey: maskLicenseKey(rawKey),
      demoKey: null,
      status: 'active',
      customerName,
      customerEmail,
      maxMachines: Math.max(1, Number(input.maxMachines ?? policy.maxMachines)),
      priceCents: Number(input.priceCents ?? policy.priceCents ?? 0),
      billingInterval: String(input.billingInterval || policy.billingInterval || 'monthly').toLowerCase(),
      billingExternalId: input.billingExternalId ? String(input.billingExternalId) : null,
      gracePeriodDays: Math.max(0, Number(input.gracePeriodDays ?? policy.gracePeriodDays ?? 0)),
      expiresAt,
      updatesUntil,
      maxAllowedVersion: input.maxAllowedVersion ? String(input.maxAllowedVersion) : null,
      entitlementOverrides: input.entitlementOverrides && typeof input.entitlementOverrides === 'object' ? input.entitlementOverrides : {},
      adminNotes: String(input.adminNotes || ''),
      revokedReason: null,
      suspendedReason: null,
      createdAt: nowIso,
      updatedAt: nowIso
    };

    this.state.licenses.unshift(lic);
    this.recordAudit('license.created', {
      actor,
      resourceType: 'license',
      resourceId: lic.id,
      details: { productSlug: product.slug, policySlug: policy.slug, customerEmail, maxMachines: lic.maxMachines }
    });
    this.persist();

    await this.emitLifecycleEvent('license.created', {
      licenseId: lic.id,
      maskedKey: lic.maskedKey,
      productSlug: product.slug,
      policySlug: policy.slug,
      customerEmail: lic.customerEmail
    });

    return {
      ...this.enrichLicenseAdmin(lic),
      licenseKey: rawKey
    };
  }

  async revokeLicense(id, reason = 'Revoked by administrator', actor = 'admin') {
    const lic = this.getLicenseRawById(id);
    if (!lic) throw httpError(404, 'LICENSE_NOT_FOUND', `License "${id}" not found`);
    lic.status = 'revoked';
    lic.revokedReason = String(reason || 'Revoked');
    lic.updatedAt = new Date().toISOString();
    this.recordAudit('license.revoked', {
      actor,
      resourceType: 'license',
      resourceId: lic.id,
      details: { reason: lic.revokedReason }
    });
    this.persist();
    await this.emitLifecycleEvent('license.revoked', {
      licenseId: lic.id,
      maskedKey: lic.maskedKey,
      reason: lic.revokedReason
    });
    return this.enrichLicenseAdmin(lic);
  }

  async suspendLicense(id, reason = 'Suspended by administrator', actor = 'admin') {
    const lic = this.getLicenseRawById(id);
    if (!lic) throw httpError(404, 'LICENSE_NOT_FOUND', `License "${id}" not found`);
    lic.status = 'suspended';
    lic.suspendedReason = String(reason || 'Suspended');
    lic.updatedAt = new Date().toISOString();
    this.recordAudit('license.suspended', {
      actor,
      resourceType: 'license',
      resourceId: lic.id,
      details: { reason: lic.suspendedReason }
    });
    this.persist();
    await this.emitLifecycleEvent('license.suspended', {
      licenseId: lic.id,
      maskedKey: lic.maskedKey,
      reason: lic.suspendedReason
    });
    return this.enrichLicenseAdmin(lic);
  }

  async reinstateLicense(id, actor = 'admin') {
    const lic = this.getLicenseRawById(id);
    if (!lic) throw httpError(404, 'LICENSE_NOT_FOUND', `License "${id}" not found`);
    lic.status = 'active';
    lic.revokedReason = null;
    lic.suspendedReason = null;
    lic.updatedAt = new Date().toISOString();
    this.recordAudit('license.reinstated', {
      actor,
      resourceType: 'license',
      resourceId: lic.id,
      details: {}
    });
    this.persist();
    await this.emitLifecycleEvent('license.reinstated', {
      licenseId: lic.id,
      maskedKey: lic.maskedKey
    });
    return this.enrichLicenseAdmin(lic);
  }

  async renewLicense(id, extendDays = 30, actor = 'admin') {
    const lic = this.getLicenseRawById(id);
    if (!lic) throw httpError(404, 'LICENSE_NOT_FOUND', `License "${id}" not found`);
    const policy = this.getPolicyRaw(lic.policyId);
    const days = Math.max(1, Number(extendDays || 30));
    const nowMs = Date.now();

    if (policy?.model === 'PERPETUAL_WITH_UPDATES') {
      const baseMs = lic.updatesUntil && Date.parse(lic.updatesUntil) > nowMs ? Date.parse(lic.updatesUntil) : nowMs;
      lic.updatesUntil = new Date(baseMs + days * 86400 * 1000).toISOString();
    } else {
      const baseMs = lic.expiresAt && Date.parse(lic.expiresAt) > nowMs ? Date.parse(lic.expiresAt) : nowMs;
      lic.expiresAt = new Date(baseMs + days * 86400 * 1000).toISOString();
    }
    if (lic.status === 'suspended') {
      lic.status = 'active';
      lic.suspendedReason = null;
    }
    lic.updatedAt = new Date().toISOString();

    this.recordAudit('license.renewed', {
      actor,
      resourceType: 'license',
      resourceId: lic.id,
      details: { extendDays: days, expiresAt: lic.expiresAt, updatesUntil: lic.updatesUntil }
    });
    this.persist();
    await this.emitLifecycleEvent('license.renewed', {
      licenseId: lic.id,
      maskedKey: lic.maskedKey,
      extendDays: days,
      expiresAt: lic.expiresAt,
      updatesUntil: lic.updatesUntil
    });
    return this.enrichLicenseAdmin(lic);
  }

  // ==================== FLOATING LEASE REAPING ====================

  async reapStaleFloatingLeases(nowMs = Date.now(), actor = 'system') {
    const reaped = [];
    for (const machine of this.state.machines) {
      if (machine.status !== 'active') continue;
      const lic = this.getLicenseRawById(machine.licenseId);
      const policy = lic ? this.getPolicyRaw(lic.policyId) : null;
      if (policy?.model !== 'FLOATING') continue;
      if (isMachineLeaseExpired(machine, policy, nowMs)) {
        machine.status = 'reaped';
        machine.deactivatedAt = new Date(nowMs).toISOString();
        this.state.counters.leasesReaped += 1;
        reaped.push({
          machineId: machine.id,
          licenseId: machine.licenseId,
          fingerprint: machine.fingerprint,
          machineName: machine.machineName
        });
        this.recordAudit('machine.reaped', {
          actor,
          resourceType: 'machine',
          resourceId: machine.id,
          details: { licenseId: machine.licenseId, fingerprint: machine.fingerprint }
        });
      }
    }
    if (reaped.length > 0) {
      this.persist();
      await this.emitLifecycleEvent('machine.reaped', { count: reaped.length, reaped });
    }
    return reaped;
  }

  // ==================== CERTIFICATE SIGNING ====================

  mintCertificate(lic, product, policy, { machineFingerprint = null, ttlSec = null, nowMs = Date.now(), validity = null } = {}) {
    const evalResult = validity || evaluateLicenseValidity(lic, policy, { nowMs });
    const leaseSec =
      ttlSec !== null && Number.isFinite(Number(ttlSec))
        ? Math.max(60, Number(ttlSec))
        : policy.model === 'FLOATING'
          ? Math.max(60, Number(policy.leaseTtlSec || 900))
          : Math.max(300, Number(policy.offlineLeaseTtlSec || 14 * 86400));

    const issuedAt = new Date(nowMs).toISOString();
    const certExpiresAt = new Date(nowMs + leaseSec * 1000).toISOString();

    const cert = signOfflineCertificate(
      {
        licenseId: lic.id,
        maskedKey: lic.maskedKey,
        productSlug: product.slug,
        policySlug: policy.slug,
        model: policy.model,
        status: evalResult.inGracePeriod ? 'grace' : lic.status,
        customerName: lic.customerName,
        machineFingerprint: machineFingerprint || null,
        maxMachines: lic.maxMachines,
        entitlements: mergeEntitlements(policy.entitlements, lic.entitlementOverrides),
        licenseExpiresAt: lic.expiresAt || null,
        graceUntil: evalResult.graceUntil || null,
        updatesUntil: lic.updatesUntil || null,
        maxAllowedVersion: lic.maxAllowedVersion || null,
        issuedAt,
        certExpiresAt
      },
      product.signingKey
    );
    this.state.counters.offlineCertsIssued += 1;
    return cert;
  }

  issueOfflineCertificateByAdmin(licenseId, { fingerprint = null, ttlSec = null, nowMs = Date.now(), actor = 'admin' } = {}) {
    const lic = this.getLicenseRawById(licenseId);
    if (!lic) throw httpError(404, 'LICENSE_NOT_FOUND', `License "${licenseId}" not found`);
    const product = this.getProductRaw(lic.productId);
    const policy = this.getPolicyRaw(lic.policyId);
    const normFp = fingerprint ? normalizeMachineFingerprint(fingerprint) : null;
    const cert = this.mintCertificate(lic, product, policy, { machineFingerprint: normFp, ttlSec, nowMs });
    this.recordAudit('certificate.issued', {
      actor,
      resourceType: 'license',
      resourceId: lic.id,
      details: { kid: cert.kid, certificateHash: cert.certificateHash, machineFingerprint: normFp }
    });
    this.persist();
    return { certificate: cert, product: this.sanitizeProduct(product) };
  }

  // ==================== RUNTIME CLIENT OPERATIONS (NO ADMIN KEY NEEDED) ====================

  async activateMachine({ licenseKey, fingerprint, machineName = 'Unknown Host', platform = 'unknown', appVersion = null, appReleaseDate = null, metadata = {}, nowMs = Date.now() }) {
    const { lic } = this.findLicenseRawByKey(licenseKey);
    if (!lic) {
      this.state.counters.validationsFailed += 1;
      this.persist();
      throw httpError(404, 'LICENSE_NOT_FOUND', 'License key was not found');
    }

    const product = this.getProductRaw(lic.productId);
    const policy = this.getPolicyRaw(lic.policyId);
    if (policy.model === 'FLOATING') {
      await this.reapStaleFloatingLeases(nowMs, 'auto-reaper');
    }

    const validity = evaluateLicenseValidity(lic, policy, { nowMs, appVersion, appReleaseDate });
    if (!validity.valid) {
      this.state.counters.validationsFailed += 1;
      this.persist();
      throw httpError(403, validity.code, validity.reason);
    }

    const normFp = normalizeMachineFingerprint(fingerprint);
    const nowIso = new Date(nowMs).toISOString();
    const activeMachines = this.state.machines.filter((m) => m.licenseId === lic.id && m.status === 'active');

    let machine = activeMachines.find((m) => m.fingerprint === normFp);
    let alreadyActivated = false;

    if (machine) {
      alreadyActivated = true;
      machine.lastHeartbeatAt = nowIso;
      if (machineName) machine.machineName = String(machineName).slice(0, 120);
      if (platform) machine.platform = String(platform).slice(0, 64);
      if (appVersion) machine.appVersion = String(appVersion).slice(0, 32);
    } else {
      if (activeMachines.length >= lic.maxMachines) {
        this.state.counters.validationsFailed += 1;
        this.persist();
        throw httpError(
          409,
          'SEAT_LIMIT_REACHED',
          `Maximum machine seat limit reached (${activeMachines.length}/${lic.maxMachines}). Deactivate an existing machine first.`,
          { activeSeats: activeMachines.length, maxSeats: lic.maxMachines }
        );
      }
      machine = {
        id: makeId('mch'),
        licenseId: lic.id,
        fingerprint: normFp,
        machineName: String(machineName || 'Unknown Host').slice(0, 120),
        platform: String(platform || 'unknown').slice(0, 64),
        appVersion: appVersion ? String(appVersion).slice(0, 32) : null,
        status: 'active',
        activatedAt: nowIso,
        lastHeartbeatAt: nowIso,
        deactivatedAt: null,
        metadata: metadata && typeof metadata === 'object' ? metadata : {}
      };
      this.state.machines.unshift(machine);
      this.state.counters.activationsTotal += 1;
    }

    this.state.counters.validationsPassed += 1;
    const certificate = this.mintCertificate(lic, product, policy, {
      machineFingerprint: normFp,
      nowMs,
      validity
    });

    this.recordAudit(alreadyActivated ? 'machine.reactivated' : 'machine.activated', {
      actor: `machine:${normFp}`,
      resourceType: 'machine',
      resourceId: machine.id,
      details: { licenseId: lic.id, machineName: machine.machineName, platform: machine.platform }
    });
    this.persist();

    if (!alreadyActivated) {
      await this.emitLifecycleEvent('license.activated', {
        licenseId: lic.id,
        maskedKey: lic.maskedKey,
        machineId: machine.id,
        fingerprint: normFp,
        machineName: machine.machineName
      });
    }

    const updatedMachines = this.state.machines.filter((m) => m.licenseId === lic.id);
    return {
      valid: true,
      code: validity.code,
      inGracePeriod: validity.inGracePeriod,
      alreadyActivated,
      machine,
      license: this.projectLicensePublic(lic, product, policy, updatedMachines),
      certificate,
      publicKeyPem: product.signingKey.publicKeyPem
    };
  }

  async validateLicense({ licenseKey, fingerprint = null, appVersion = null, appReleaseDate = null, nowMs = Date.now() }) {
    const { lic } = this.findLicenseRawByKey(licenseKey);
    if (!lic) {
      this.state.counters.validationsFailed += 1;
      this.persist();
      return { valid: false, code: 'LICENSE_NOT_FOUND', reason: 'License key was not found' };
    }

    const product = this.getProductRaw(lic.productId);
    const policy = this.getPolicyRaw(lic.policyId);
    if (policy.model === 'FLOATING') {
      await this.reapStaleFloatingLeases(nowMs, 'auto-reaper');
    }

    const validity = evaluateLicenseValidity(lic, policy, { nowMs, appVersion, appReleaseDate });
    if (!validity.valid) {
      this.state.counters.validationsFailed += 1;
      this.persist();
      return {
        valid: false,
        code: validity.code,
        reason: validity.reason,
        license: this.projectLicensePublic(lic, product, policy, this.state.machines.filter((m) => m.licenseId === lic.id))
      };
    }

    let boundFingerprint = null;
    if (fingerprint) {
      boundFingerprint = normalizeMachineFingerprint(fingerprint);
      const activeMachine = this.state.machines.find(
        (m) => m.licenseId === lic.id && m.status === 'active' && m.fingerprint === boundFingerprint
      );
      if (!activeMachine) {
        this.state.counters.validationsFailed += 1;
        this.persist();
        return {
          valid: false,
          code: 'MACHINE_NOT_ACTIVATED',
          reason: 'This machine fingerprint is not currently activated on this license'
        };
      }
      activeMachine.lastHeartbeatAt = new Date(nowMs).toISOString();
    }

    this.state.counters.validationsPassed += 1;
    const certificate = this.mintCertificate(lic, product, policy, {
      machineFingerprint: boundFingerprint,
      nowMs,
      validity
    });
    this.persist();

    const machines = this.state.machines.filter((m) => m.licenseId === lic.id);
    return {
      valid: true,
      code: validity.code,
      inGracePeriod: validity.inGracePeriod,
      warning: validity.reason,
      license: this.projectLicensePublic(lic, product, policy, machines),
      certificate,
      publicKeyPem: product.signingKey.publicKeyPem
    };
  }

  async heartbeatMachine({ licenseKey, fingerprint, appVersion = null, nowMs = Date.now() }) {
    const { lic } = this.findLicenseRawByKey(licenseKey);
    if (!lic) throw httpError(404, 'LICENSE_NOT_FOUND', 'License key was not found');
    const product = this.getProductRaw(lic.productId);
    const policy = this.getPolicyRaw(lic.policyId);
    if (policy.model === 'FLOATING') {
      await this.reapStaleFloatingLeases(nowMs, 'auto-reaper');
    }
    const validity = evaluateLicenseValidity(lic, policy, { nowMs, appVersion });
    if (!validity.valid) {
      throw httpError(403, validity.code, validity.reason);
    }

    const normFp = normalizeMachineFingerprint(fingerprint);
    const machine = this.state.machines.find(
      (m) => m.licenseId === lic.id && m.status === 'active' && m.fingerprint === normFp
    );
    if (!machine) {
      throw httpError(404, 'LEASE_NOT_FOUND', 'No active machine seat found for this fingerprint (may have expired or been deactivated)');
    }

    const nowIso = new Date(nowMs).toISOString();
    machine.lastHeartbeatAt = nowIso;
    if (appVersion) machine.appVersion = String(appVersion).slice(0, 32);

    const leaseTtlSec = policy.model === 'FLOATING' ? Number(policy.leaseTtlSec || 900) : Number(policy.offlineLeaseTtlSec || 14 * 86400);
    const leaseExpiresAt = new Date(nowMs + leaseTtlSec * 1000).toISOString();
    const certificate = this.mintCertificate(lic, product, policy, {
      machineFingerprint: normFp,
      nowMs,
      validity
    });
    this.persist();

    return {
      ok: true,
      machineId: machine.id,
      fingerprint: normFp,
      lastHeartbeatAt: nowIso,
      leaseExpiresAt,
      certificate
    };
  }

  async deactivateMachine({ licenseKey = null, licenseId = null, fingerprint = null, machineId = null, actor = 'client' }) {
    let lic = null;
    if (licenseKey) {
      ({ lic } = this.findLicenseRawByKey(licenseKey));
    } else if (licenseId) {
      lic = this.getLicenseRawById(licenseId);
    }
    if (!lic) throw httpError(404, 'LICENSE_NOT_FOUND', 'License was not found');

    const normFp = fingerprint ? normalizeMachineFingerprint(fingerprint) : null;
    const machine = this.state.machines.find(
      (m) =>
        m.licenseId === lic.id &&
        m.status === 'active' &&
        ((machineId && m.id === machineId) || (normFp && m.fingerprint === normFp))
    );
    if (!machine) {
      throw httpError(404, 'MACHINE_NOT_FOUND', 'No matching active machine seat found on this license');
    }

    machine.status = 'deactivated';
    machine.deactivatedAt = new Date().toISOString();
    this.state.counters.deactivationsTotal += 1;

    this.recordAudit('machine.deactivated', {
      actor,
      resourceType: 'machine',
      resourceId: machine.id,
      details: { licenseId: lic.id, fingerprint: machine.fingerprint, machineName: machine.machineName }
    });
    this.persist();

    await this.emitLifecycleEvent('license.deactivated', {
      licenseId: lic.id,
      maskedKey: lic.maskedKey,
      machineId: machine.id,
      fingerprint: machine.fingerprint
    });

    const activeRemaining = this.state.machines.filter((m) => m.licenseId === lic.id && m.status === 'active').length;
    return {
      deactivated: true,
      machineId: machine.id,
      fingerprint: machine.fingerprint,
      activeSeats: activeRemaining,
      maxSeats: lic.maxMachines
    };
  }

  // ==================== PORTAL SELF-SERVICE (ZERO ADMIN LEAKAGE) ====================

  portalLookupLicense(rawKey, nowMs = Date.now()) {
    const { lic } = this.findLicenseRawByKey(rawKey);
    if (!lic) throw httpError(404, 'LICENSE_NOT_FOUND', 'License key not found');
    const product = this.getProductRaw(lic.productId);
    const policy = this.getPolicyRaw(lic.policyId);
    const validity = evaluateLicenseValidity(lic, policy, { nowMs });
    const machines = this.state.machines.filter((m) => m.licenseId === lic.id);
    const certificate = validity.valid
      ? this.mintCertificate(lic, product, policy, { nowMs, validity })
      : null;
    this.persist();

    return {
      validity,
      license: this.projectLicensePublic(lic, product, policy, machines),
      certificate,
      publicKeyPem: product.signingKey.publicKeyPem
    };
  }

  // ==================== BILLING WEBHOOK PROVISIONING ====================

  async processBillingWebhook(provider, rawBody, headers = {}, nowSec = Math.floor(Date.now() / 1000)) {
    const prov = String(provider || 'generic').toLowerCase();
    let verification;
    if (prov === 'stripe') {
      verification = verifyStripeWebhook(rawBody, headers['stripe-signature'], this.state.billingConfig.stripeSecret, { nowSec });
    } else if (prov === 'paddle') {
      verification = verifyGenericBillingWebhook(
        rawBody,
        headers['paddle-signature'] || headers['x-signature'],
        this.state.billingConfig.paddleSecret
      );
    } else {
      verification = verifyGenericBillingWebhook(
        rawBody,
        headers['x-signature'] || headers['x-billing-signature'],
        this.state.billingConfig.genericSecret
      );
    }

    if (!verification.valid) {
      throw httpError(401, 'INVALID_BILLING_SIGNATURE', verification.reason);
    }

    let parsed;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      throw httpError(400, 'INVALID_JSON', 'Billing webhook body must be valid JSON');
    }

    const event = normalizeBillingEvent(prov, parsed);
    if (this.state.processedBillingEvents.includes(event.eventId)) {
      return { processed: false, duplicate: true, eventId: event.eventId, action: event.action };
    }

    let result = null;
    if (event.action === 'PROVISION') {
      const product = this.getProductRaw(event.productSlug) || this.state.products[0];
      if (!product) throw httpError(400, 'NO_PRODUCT', 'No product available to provision license');
      const policy =
        this.getPolicyRaw(event.policySlug, product.id) ||
        this.state.policies.find((p) => p.productId === product.id);
      result = await this.createLicense(
        {
          productId: product.id,
          policyId: policy.id,
          customerName: event.customerName || 'Billing Customer',
          customerEmail: event.customerEmail || `buyer+${event.eventId}@customer.local`,
          billingExternalId: event.billingExternalId,
          priceCents: event.amountCents > 0 ? event.amountCents : policy.priceCents
        },
        `billing:${prov}`
      );
    } else if (event.action === 'RENEW') {
      const lic = this.state.licenses.find(
        (l) =>
          (event.billingExternalId && l.billingExternalId === event.billingExternalId) ||
          (event.customerEmail && l.customerEmail === event.customerEmail.toLowerCase())
      );
      if (!lic) throw httpError(404, 'LICENSE_NOT_FOUND', 'No matching license found to renew');
      result = await this.renewLicense(lic.id, event.extendDays || 30, `billing:${prov}`);
    } else if (event.action === 'REVOKE') {
      const lic = this.state.licenses.find(
        (l) =>
          (event.billingExternalId && l.billingExternalId === event.billingExternalId) ||
          (event.customerEmail && l.customerEmail === event.customerEmail.toLowerCase())
      );
      if (!lic) throw httpError(404, 'LICENSE_NOT_FOUND', 'No matching license found to revoke');
      result = await this.revokeLicense(lic.id, event.reason || `Billing ${event.eventType}`, `billing:${prov}`);
    } else if (event.action === 'SUSPEND') {
      const lic = this.state.licenses.find(
        (l) =>
          (event.billingExternalId && l.billingExternalId === event.billingExternalId) ||
          (event.customerEmail && l.customerEmail === event.customerEmail.toLowerCase())
      );
      if (!lic) throw httpError(404, 'LICENSE_NOT_FOUND', 'No matching license found to suspend');
      result = await this.suspendLicense(lic.id, event.reason || `Billing ${event.eventType}`, `billing:${prov}`);
    } else if (event.action === 'UPGRADE') {
      const lic = this.state.licenses.find(
        (l) => event.billingExternalId && l.billingExternalId === event.billingExternalId
      );
      if (lic && event.policySlug) {
        const nextPol = this.getPolicyRaw(event.policySlug, lic.productId);
        if (nextPol) {
          lic.policyId = nextPol.id;
          lic.maxMachines = nextPol.maxMachines;
          lic.priceCents = nextPol.priceCents;
          lic.updatedAt = new Date().toISOString();
          this.recordAudit('license.upgraded', {
            actor: `billing:${prov}`,
            resourceType: 'license',
            resourceId: lic.id,
            details: { newPolicySlug: nextPol.slug }
          });
          result = this.enrichLicenseAdmin(lic);
        }
      }
    }

    this.state.processedBillingEvents.push(event.eventId);
    if (this.state.processedBillingEvents.length > 2000) {
      this.state.processedBillingEvents.shift();
    }

    const historyEntry = {
      id: makeId('bev'),
      eventId: event.eventId,
      provider: prov,
      eventType: event.eventType,
      action: event.action,
      licenseId: result?.id || null,
      customerEmail: event.customerEmail || result?.customerEmail || null,
      timestamp: new Date().toISOString()
    };
    this.state.billingHistory.unshift(historyEntry);
    if (this.state.billingHistory.length > 200) {
      this.state.billingHistory.length = 200;
    }

    this.recordAudit('billing.synced', {
      actor: `billing:${prov}`,
      resourceType: 'billing',
      resourceId: event.eventId,
      details: { eventType: event.eventType, action: event.action, licenseId: result?.id || null }
    });
    this.persist();

    await this.emitLifecycleEvent('billing.synced', historyEntry);
    return { processed: true, duplicate: false, event: historyEntry, license: result };
  }

  // ==================== OUTBOUND WEBHOOKS ====================

  listWebhooks() {
    return this.state.webhooks.map((w) => ({
      id: w.id,
      name: w.name,
      url: w.url,
      events: w.events,
      enabled: w.enabled,
      secretPreview: `${w.secret.slice(0, 8)}****`,
      createdAt: w.createdAt
    }));
  }

  createWebhook({ name, url, events = ['*'], secret = null, headers = {} }, actor = 'admin') {
    const validUrl = validateTargetUrl(url, { allowPrivateTargets: this.allowPrivateWebhooks });
    const wh = {
      id: makeId('whk'),
      name: String(name || 'Lifecycle Webhook').trim(),
      url: validUrl,
      secret: secret && String(secret).trim() ? String(secret).trim() : `lvwh_${crypto.randomBytes(16).toString('hex')}`,
      events: Array.isArray(events) && events.length > 0 ? events.map(String) : ['*'],
      enabled: true,
      headers: headers && typeof headers === 'object' ? headers : {},
      createdAt: new Date().toISOString()
    };
    this.state.webhooks.unshift(wh);
    this.recordAudit('webhook.created', {
      actor,
      resourceType: 'webhook',
      resourceId: wh.id,
      details: { url: wh.url, events: wh.events }
    });
    this.persist();
    return wh;
  }

  deleteWebhook(id, actor = 'admin') {
    const idx = this.state.webhooks.findIndex((w) => w.id === id);
    if (idx === -1) throw httpError(404, 'WEBHOOK_NOT_FOUND', `Webhook "${id}" not found`);
    const [removed] = this.state.webhooks.splice(idx, 1);
    this.recordAudit('webhook.deleted', {
      actor,
      resourceType: 'webhook',
      resourceId: removed.id,
      details: { url: removed.url }
    });
    this.persist();
    return { deleted: true, id: removed.id };
  }

  // ==================== SUMMARY & ANALYTICS ====================

  getDashboardSummary(nowMs = Date.now()) {
    const counts = { total: this.state.licenses.length, active: 0, suspended: 0, revoked: 0, expired: 0 };
    let totalCapacity = 0;
    let mrrCents = 0;
    let oneTimeRevenueCents = 0;

    for (const lic of this.state.licenses) {
      const policy = this.getPolicyRaw(lic.policyId);
      const validity = evaluateLicenseValidity(lic, policy, { nowMs });
      if (lic.status === 'revoked') {
        counts.revoked += 1;
      } else if (lic.status === 'suspended') {
        counts.suspended += 1;
      } else if (!validity.valid && validity.code === 'LICENSE_EXPIRED') {
        counts.expired += 1;
      } else {
        counts.active += 1;
        totalCapacity += Number(lic.maxMachines || 0);
        mrrCents += computeLicenseMrrCents(lic, policy);
      }
      if ((lic.billingInterval || policy?.billingInterval) === 'one_time' && lic.status !== 'revoked') {
        oneTimeRevenueCents += Number(lic.priceCents ?? policy?.priceCents ?? 0);
      }
    }

    const activeMachines = this.state.machines.filter((m) => m.status === 'active').length;
    const staleFloatingCount = this.state.machines.filter((m) => {
      if (m.status !== 'active') return false;
      const lic = this.getLicenseRawById(m.licenseId);
      const pol = lic ? this.getPolicyRaw(lic.policyId) : null;
      return pol?.model === 'FLOATING' && isMachineLeaseExpired(m, pol, nowMs);
    }).length;

    const audit = verifyAuditChain(this.state.auditChain);

    return {
      counts,
      productsCount: this.state.products.length,
      policiesCount: this.state.policies.length,
      seats: {
        activeMachines,
        totalCapacity,
        staleFloatingCount,
        utilizationRatio: totalCapacity > 0 ? activeMachines / totalCapacity : 0
      },
      revenue: {
        mrrCents,
        arrCents: mrrCents * 12,
        oneTimeRevenueCents
      },
      counters: { ...this.state.counters },
      audit
    };
  }
}
