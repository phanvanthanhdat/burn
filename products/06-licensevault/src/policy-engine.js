export const LICENSE_MODELS = new Set([
  'NODE_LOCKED',
  'FLOATING',
  'PERPETUAL_WITH_UPDATES',
  'SUBSCRIPTION',
  'TRIAL'
]);

export function parseSemver(version) {
  if (typeof version !== 'string') return null;
  const clean = version.trim().replace(/^v/i, '');
  const match = clean.match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] || null
  };
}

export function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;
  if (pa.prerelease && !pb.prerelease) return -1;
  if (!pa.prerelease && pb.prerelease) return 1;
  if (pa.prerelease && pb.prerelease) {
    return pa.prerelease.localeCompare(pb.prerelease);
  }
  return 0;
}

export function mergeEntitlements(policyEntitlements = {}, licenseOverrides = {}) {
  return {
    ...(policyEntitlements && typeof policyEntitlements === 'object' ? policyEntitlements : {}),
    ...(licenseOverrides && typeof licenseOverrides === 'object' ? licenseOverrides : {})
  };
}

export function isMachineLeaseExpired(machine, policy, nowMs = Date.now()) {
  if (!machine || machine.status !== 'active') return true;
  if (!policy || policy.model !== 'FLOATING') return false;
  const leaseTtlSec = Math.max(30, Number(policy.leaseTtlSec || 900));
  const lastBeat = Date.parse(machine.lastHeartbeatAt || machine.activatedAt || '');
  if (!Number.isFinite(lastBeat)) return true;
  return nowMs - lastBeat > leaseTtlSec * 1000;
}

/**
 * Evaluates license validity against lifecycle status, expiration, grace period,
 * and perpetual update maintenance windows.
 */
export function evaluateLicenseValidity(license, policy, options = {}) {
  const { nowMs = Date.now(), appVersion = null, appReleaseDate = null } = options;

  if (!license) {
    return { valid: false, code: 'LICENSE_NOT_FOUND', inGracePeriod: false, graceUntil: null, reason: 'License does not exist' };
  }
  if (license.status === 'revoked') {
    return {
      valid: false,
      code: 'LICENSE_REVOKED',
      inGracePeriod: false,
      graceUntil: null,
      reason: license.revokedReason || 'License has been revoked'
    };
  }
  if (license.status === 'suspended') {
    return {
      valid: false,
      code: 'LICENSE_SUSPENDED',
      inGracePeriod: false,
      graceUntil: null,
      reason: license.suspendedReason || 'License is currently suspended'
    };
  }

  const graceDays = Math.max(0, Number(policy?.gracePeriodDays ?? license.gracePeriodDays ?? 0));
  let inGracePeriod = false;
  let graceUntil = null;

  // For non-perpetual licenses, evaluate hard expiration + grace window
  if (policy?.model !== 'PERPETUAL_WITH_UPDATES' && license.expiresAt) {
    const expMs = Date.parse(license.expiresAt);
    if (Number.isFinite(expMs)) {
      const graceEndMs = expMs + graceDays * 86400 * 1000;
      graceUntil = graceDays > 0 ? new Date(graceEndMs).toISOString() : null;
      if (nowMs > graceEndMs) {
        return {
          valid: false,
          code: 'LICENSE_EXPIRED',
          inGracePeriod: false,
          graceUntil,
          reason: `License expired at ${license.expiresAt}${graceDays > 0 ? ` (grace ended ${graceUntil})` : ''}`
        };
      }
      if (nowMs > expMs) {
        inGracePeriod = true;
      }
    }
  }

  // For PERPETUAL_WITH_UPDATES, check update maintenance window if caller supplies appVersion / appReleaseDate
  if (policy?.model === 'PERPETUAL_WITH_UPDATES') {
    if (appVersion && license.maxAllowedVersion && parseSemver(appVersion) && parseSemver(license.maxAllowedVersion)) {
      if (compareSemver(appVersion, license.maxAllowedVersion) > 0) {
        return {
          valid: false,
          code: 'UPDATE_WINDOW_EXPIRED',
          inGracePeriod: false,
          graceUntil: null,
          reason: `Version ${appVersion} exceeds perpetual license maxAllowedVersion ${license.maxAllowedVersion}`
        };
      }
    }
    if (appReleaseDate && license.updatesUntil) {
      const relMs = Date.parse(appReleaseDate);
      const updMs = Date.parse(license.updatesUntil);
      if (Number.isFinite(relMs) && Number.isFinite(updMs) && relMs > updMs) {
        return {
          valid: false,
          code: 'UPDATE_WINDOW_EXPIRED',
          inGracePeriod: false,
          graceUntil: null,
          reason: `Release date ${appReleaseDate} is after maintenance coverage end ${license.updatesUntil}`
        };
      }
    }
  }

  return {
    valid: true,
    code: inGracePeriod ? 'VALID_IN_GRACE' : 'VALID',
    inGracePeriod,
    graceUntil,
    reason: inGracePeriod ? `License in ${graceDays}-day grace period until ${graceUntil}` : null
  };
}

export function computeLicenseMrrCents(license, policy) {
  if (!license || (license.status !== 'active' && license.status !== 'grace')) return 0;
  const priceCents = Number(license.priceCents ?? policy?.priceCents ?? 0);
  if (!Number.isFinite(priceCents) || priceCents <= 0) return 0;
  const interval = String(license.billingInterval || policy?.billingInterval || 'monthly').toLowerCase();
  if (interval === 'monthly') return Math.round(priceCents);
  if (interval === 'annual' || interval === 'yearly') return Math.round(priceCents / 12);
  if (interval === 'one_time' || interval === 'lifetime') return 0;
  return Math.round(priceCents);
}
