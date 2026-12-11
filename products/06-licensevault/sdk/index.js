import crypto from 'node:crypto';
import os from 'node:os';
import {
  normalizeMachineFingerprint,
  validateLicenseKeyFormat,
  verifyOfflineCertificate
} from '../src/crypto-engine.js';
import { verifyOutboundWebhook } from '../src/webhook-dispatcher.js';

export {
  verifyOfflineCertificate,
  validateLicenseKeyFormat,
  normalizeMachineFingerprint,
  verifyOutboundWebhook
};

/**
 * Generates a deterministic, privacy-preserving machine fingerprint (`fp_<40hex>`).
 */
export function generateMachineFingerprint({ installId = '', salt = 'licensevault-v1', extra = '' } = {}) {
  const cpuModel = os.cpus()?.[0]?.model || 'unknown-cpu';
  const raw = [
    salt,
    os.hostname(),
    os.platform(),
    os.arch(),
    cpuModel,
    String(installId),
    String(extra)
  ].join('|');
  const digest = crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
  return `fp_${digest.slice(0, 40)}`;
}

/**
 * Official Zero-Dependency LicenseVault Runtime & Offline-First SDK.
 */
export class LicenseVaultClient {
  constructor({
    baseUrl = 'http://127.0.0.1:3060',
    productSlug = null,
    publicKeyPem = null,
    publicKeysPem = null,
    machineFingerprint = null,
    machineName = os.hostname(),
    platform = `${os.platform()}-${os.arch()}`,
    appVersion = null,
    appReleaseDate = null,
    timeoutMs = 5000
  } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.productSlug = productSlug;
    this.publicKeysPem = Array.isArray(publicKeysPem)
      ? [...publicKeysPem]
      : publicKeyPem
        ? [publicKeyPem]
        : [];
    this.machineFingerprint = machineFingerprint
      ? normalizeMachineFingerprint(machineFingerprint)
      : generateMachineFingerprint();
    this.machineName = machineName;
    this.platform = platform;
    this.appVersion = appVersion;
    this.appReleaseDate = appReleaseDate;
    this.timeoutMs = timeoutMs;

    this.cachedCertificate = null;
    this.lastVerifiedAtMs = null;
  }

  async _request(method, endpoint, body = null) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(`${this.baseUrl}${endpoint}`, {
        method,
        headers: body ? { 'Content-Type': 'application/json' } : {},
        body: body ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      const text = await res.text();
      let json;
      try {
        json = JSON.parse(text);
      } catch {
        json = { message: text };
      }
      if (!res.ok) {
        const err = new Error(json.message || `HTTP ${res.status}`);
        err.statusCode = res.status;
        err.code = json.error || `HTTP_${res.status}`;
        err.body = json;
        throw err;
      }
      return json;
    } finally {
      clearTimeout(timer);
    }
  }

  _cacheFromResponse(res, nowMs = Date.now()) {
    if (res?.certificate?.token) {
      this.cachedCertificate = res.certificate;
      this.lastVerifiedAtMs = Math.max(this.lastVerifiedAtMs || 0, nowMs);
    }
    if (res?.publicKeyPem && !this.publicKeysPem.includes(res.publicKeyPem)) {
      this.publicKeysPem.unshift(res.publicKeyPem);
    }
  }

  async fetchPublicKeyRing(productSlug = this.productSlug) {
    if (!productSlug) throw new Error('productSlug is required to fetch public key ring');
    const ring = await this._request('GET', `/api/v1/products/${encodeURIComponent(productSlug)}/public-key`);
    if (Array.isArray(ring.publicKeysPem)) {
      this.publicKeysPem = ring.publicKeysPem;
    }
    return ring;
  }

  async activate(licenseKey, overrides = {}) {
    const fmt = validateLicenseKeyFormat(licenseKey);
    if (!fmt.valid) {
      throw Object.assign(new Error(fmt.reason), { code: 'INVALID_KEY_FORMAT' });
    }
    const res = await this._request('POST', '/api/v1/activate', {
      licenseKey: fmt.normalized,
      fingerprint: overrides.fingerprint || this.machineFingerprint,
      machineName: overrides.machineName || this.machineName,
      platform: overrides.platform || this.platform,
      appVersion: overrides.appVersion ?? this.appVersion,
      appReleaseDate: overrides.appReleaseDate ?? this.appReleaseDate,
      metadata: overrides.metadata || {}
    });
    this._cacheFromResponse(res);
    return res;
  }

  async validate(licenseKey, overrides = {}) {
    const fmt = validateLicenseKeyFormat(licenseKey);
    if (!fmt.valid) {
      return { valid: false, code: 'INVALID_KEY_FORMAT', reason: fmt.reason };
    }
    const res = await this._request('POST', '/api/v1/validate', {
      licenseKey: fmt.normalized,
      fingerprint: overrides.fingerprint ?? this.machineFingerprint,
      appVersion: overrides.appVersion ?? this.appVersion,
      appReleaseDate: overrides.appReleaseDate ?? this.appReleaseDate
    });
    if (res.valid) this._cacheFromResponse(res);
    return res;
  }

  async heartbeat(licenseKey, overrides = {}) {
    const res = await this._request('POST', '/api/v1/heartbeat', {
      licenseKey,
      fingerprint: overrides.fingerprint || this.machineFingerprint,
      appVersion: overrides.appVersion ?? this.appVersion
    });
    this._cacheFromResponse(res);
    return res;
  }

  async deactivate(licenseKey, overrides = {}) {
    const res = await this._request('POST', '/api/v1/deactivate', {
      licenseKey,
      fingerprint: overrides.fingerprint || this.machineFingerprint,
      machineId: overrides.machineId || null
    });
    this.cachedCertificate = null;
    return res;
  }

  /**
   * Online-first validation with automatic air-gapped Ed25519 offline certificate fallback.
   */
  async validateWithOfflineFallback(licenseKey, options = {}) {
    const {
      certificate = this.cachedCertificate,
      publicKeysPem = this.publicKeysPem,
      requiredFeature = null,
      nowMs = Date.now(),
      offlineOnly = false
    } = options;

    if (!offlineOnly) {
      try {
        const online = await this.validate(licenseKey, options);
        if (online.valid && requiredFeature && !this.hasFeature(online, requiredFeature)) {
          return {
            valid: false,
            mode: 'online',
            code: 'ENTITLEMENT_MISSING',
            reason: `Missing required entitlement "${requiredFeature}"`,
            license: online.license
          };
        }
        return { ...online, mode: 'online' };
      } catch (err) {
        // Network/availability error -> degrade gracefully to offline Ed25519 certificate verification
        if (err.statusCode && err.statusCode >= 400 && err.statusCode < 500) {
          return { valid: false, mode: 'online', code: err.code || 'VALIDATION_REJECTED', reason: err.message };
        }
      }
    }

    if (!certificate) {
      return {
        valid: false,
        mode: 'offline',
        code: 'NO_OFFLINE_CERT',
        reason: 'Server unreachable and no cached offline Ed25519 certificate available'
      };
    }

    const offline = verifyOfflineCertificate(certificate, publicKeysPem, {
      nowMs,
      machineFingerprint: options.fingerprint || this.machineFingerprint,
      lastKnownTimeMs: options.lastKnownTimeMs ?? this.lastVerifiedAtMs,
      requiredFeature
    });

    if (offline.valid) {
      this.lastVerifiedAtMs = Math.max(this.lastVerifiedAtMs || 0, nowMs);
    }
    return { ...offline, mode: 'offline' };
  }

  hasFeature(resultOrCert, featureKey) {
    const entitlements =
      resultOrCert?.license?.entitlements ||
      resultOrCert?.payload?.entitlements ||
      resultOrCert?.certificate?.payload?.entitlements ||
      {};
    return Boolean(entitlements[featureKey]);
  }

  getEntitlement(resultOrCert, key, fallback = null) {
    const entitlements =
      resultOrCert?.license?.entitlements ||
      resultOrCert?.payload?.entitlements ||
      resultOrCert?.certificate?.payload?.entitlements ||
      {};
    return Object.prototype.hasOwnProperty.call(entitlements, key) ? entitlements[key] : fallback;
  }
}

/**
 * Drop-in HTTP / Express middleware enforcing LicenseVault entitlements (online + offline fallback).
 */
export function expressLicenseGuard({
  client,
  licenseKey,
  requiredFeature = null,
  cacheTtlMs = 60_000,
  onInvalid = null
} = {}) {
  if (!client) throw new Error('expressLicenseGuard requires a LicenseVaultClient instance');
  let lastResult = null;
  let lastCheckedAt = 0;

  return async function licenseGuardMiddleware(req, res, next) {
    const now = Date.now();
    if (!lastResult || now - lastCheckedAt > cacheTtlMs) {
      const resolvedKey = typeof licenseKey === 'function' ? licenseKey(req) : licenseKey;
      lastResult = await client.validateWithOfflineFallback(resolvedKey, { requiredFeature, nowMs: now });
      lastCheckedAt = now;
    }

    if (!lastResult.valid) {
      if (typeof onInvalid === 'function') {
        return onInvalid(lastResult, req, res, next);
      }
      if (typeof res.status === 'function' && typeof res.json === 'function') {
        return res.status(403).json({
          error: lastResult.code || 'LICENSE_INVALID',
          message: lastResult.reason || 'Valid software license required'
        });
      }
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: lastResult.code || 'LICENSE_INVALID', message: lastResult.reason }));
      return;
    }

    req.licenseContext = lastResult;
    return next();
  };
}
