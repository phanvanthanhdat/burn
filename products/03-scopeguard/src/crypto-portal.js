// ScopeGuard — HMAC-SHA256 Magic-Link Portal Tokens & Tamper-Evident Approval Certificates

import crypto from 'node:crypto';

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(str) {
  const padded = String(str).replace(/-/g, '+').replace(/_/g, '/') +
    '='.repeat((4 - (String(str).length % 4)) % 4);
  return Buffer.from(padded, 'base64').toString('utf8');
}

function stableStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => stableStringify(v)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(',')}}`;
}

export function sha256Hex(value) {
  const payload = typeof value === 'string' ? value : stableStringify(value);
  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

/**
 * Generates an HMAC-SHA256 signed magic-link token bound to changeOrderId, version, and expiry.
 * Format: sg1.<base64url(payload)>.<base64url(hmac)>
 */
export function generatePortalToken({ changeOrderId, version = 1, expiresInDays = 14 }, secret) {
  if (!secret || typeof secret !== 'string') {
    throw new Error('Portal signing secret is required.');
  }
  const iat = Math.floor(Date.now() / 1000);
  const exp = iat + Math.max(1, Math.round(Number(expiresInDays || 14))) * 86400;
  const nonce = crypto.randomBytes(8).toString('hex');

  const payload = {
    co: changeOrderId,
    v: Number(version || 1),
    iat,
    exp,
    n: nonce
  };

  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`sg1.${encodedPayload}`)
    .digest();

  return {
    token: `sg1.${encodedPayload}.${base64UrlEncode(sig)}`,
    expiresAt: new Date(exp * 1000).toISOString(),
    issuedAt: new Date(iat * 1000).toISOString(),
    version: payload.v
  };
}

/**
 * Verifies an HMAC-SHA256 magic-link token using timing-safe signature comparison.
 */
export function verifyPortalToken(token, secret, nowMs = Date.now()) {
  if (!token || typeof token !== 'string' || !secret) {
    return { valid: false, reason: 'MISSING_TOKEN_OR_SECRET' };
  }
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'sg1') {
    return { valid: false, reason: 'MALFORMED_TOKEN' };
  }

  const [, encodedPayload, encodedSig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(`sg1.${encodedPayload}`)
    .digest();
  const expectedEncoded = base64UrlEncode(expectedSig);

  const a = Buffer.from(encodedSig, 'utf8');
  const b = Buffer.from(expectedEncoded, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: 'INVALID_SIGNATURE' };
  }

  let payload;
  try {
    payload = JSON.parse(base64UrlDecode(encodedPayload));
  } catch {
    return { valid: false, reason: 'CORRUPT_PAYLOAD' };
  }

  const nowSec = Math.floor(nowMs / 1000);
  if (typeof payload.exp !== 'number' || nowSec > payload.exp) {
    return { valid: false, reason: 'TOKEN_EXPIRED', payload };
  }

  return {
    valid: true,
    changeOrderId: payload.co,
    version: payload.v,
    issuedAt: new Date(payload.iat * 1000).toISOString(),
    expiresAt: new Date(payload.exp * 1000).toISOString(),
    payload
  };
}

/**
 * Generates a tamper-evident SHA-256 Approval Certificate binding the exact Change Order terms,
 * totals, schedule impact, and signer identity at the moment of client approval.
 */
export function createApprovalCertificate({
  changeOrder,
  project,
  signerName,
  signerEmail,
  signerTitle = '',
  poNumber = '',
  decision = 'APPROVED',
  comment = '',
  ipAddress = 'unknown',
  userAgent = 'unknown',
  signedAt = new Date().toISOString()
}) {
  const canonicalSnapshot = {
    changeOrderId: changeOrder.id,
    code: changeOrder.code,
    version: changeOrder.version,
    projectId: project.id,
    projectName: project.name,
    clientName: project.clientName,
    title: changeOrder.title,
    currency: changeOrder.financials.currency,
    grandTotal: changeOrder.financials.grandTotal,
    totalHours: changeOrder.financials.totalHours,
    scheduleImpactDays: changeOrder.scheduleImpactDays,
    items: changeOrder.financials.items.map((it) => ({
      title: it.title,
      billingType: it.billingType,
      quantity: it.quantity,
      unitRate: it.unitRate,
      lineTotal: it.lineTotal
    })),
    terms: changeOrder.terms || ''
  };

  const documentSnapshotHash = sha256Hex(canonicalSnapshot);

  const signatureRecord = {
    certificateId: `CERT-${crypto.randomBytes(6).toString('hex').toUpperCase()}`,
    decision,
    signedAt,
    changeOrderId: changeOrder.id,
    changeOrderCode: changeOrder.code,
    changeOrderVersion: changeOrder.version,
    documentSnapshotHash,
    signerName: String(signerName || '').trim(),
    signerEmail: String(signerEmail || '').trim().toLowerCase(),
    signerTitle: String(signerTitle || '').trim(),
    poNumber: String(poNumber || '').trim(),
    comment: String(comment || '').trim(),
    ipAddress,
    userAgent
  };

  const certificateHash = sha256Hex(signatureRecord);

  return {
    ...signatureRecord,
    certificateHash
  };
}

export function verifyApprovalCertificate(certificate) {
  if (!certificate || !certificate.certificateHash) {
    return { valid: false, reason: 'MISSING_CERTIFICATE' };
  }
  const { certificateHash, ...unsigned } = certificate;
  const recomputed = sha256Hex(unsigned);
  return {
    valid: recomputed === certificateHash,
    expectedHash: recomputed,
    recordedHash: certificateHash
  };
}
