import crypto from 'node:crypto';

export const SECRET_PREFIX = 'whsec_';
export const DEFAULT_TOLERANCE_SECONDS = 300;

/**
 * Generate a Standard Webhooks compatible signing secret (`whsec_<base64>`).
 */
export function generateSigningSecret(bytes = 32) {
  return `${SECRET_PREFIX}${crypto.randomBytes(bytes).toString('base64')}`;
}

/**
 * Decode a `whsec_...` secret into raw key bytes. Falls back to UTF-8 for legacy secrets.
 */
export function decodeSecretKey(secret) {
  if (typeof secret !== 'string' || secret.length === 0) {
    throw new Error('Signing secret must be a non-empty string');
  }
  if (secret.startsWith(SECRET_PREFIX)) {
    const raw = secret.slice(SECRET_PREFIX.length);
    const buf = Buffer.from(raw, 'base64');
    if (buf.length > 0) return buf;
  }
  return Buffer.from(secret, 'utf8');
}

/**
 * Compute a single Standard Webhooks v1 HMAC-SHA256 signature (`v1,<base64>`).
 * Signed payload format: `${msgId}.${timestamp}.${bodyString}`
 */
export function computeV1Signature({ msgId, timestamp, payload, secret }) {
  const bodyStr = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const ts = String(timestamp);
  const key = decodeSecretKey(secret);
  const signedContent = `${msgId}.${ts}.${bodyStr}`;
  const digest = crypto.createHmac('sha256', key).update(signedContent, 'utf8').digest('base64');
  return `v1,${digest}`;
}

/**
 * Sign an outgoing webhook payload.
 * Supports dual-secret zero-downtime rotation: when `previousSecret` is still within
 * `previousSecretExpiresAt`, emits space-delimited `v1,<current> v1,<previous>`.
 */
export function signWebhook({
  msgId,
  timestamp = Math.floor(Date.now() / 1000),
  payload,
  secret,
  previousSecret = null,
  previousSecretExpiresAt = null,
  nowMs = Date.now()
}) {
  const ts = String(timestamp);
  const signatures = [computeV1Signature({ msgId, timestamp: ts, payload, secret })];

  if (previousSecret) {
    const expiryMs = previousSecretExpiresAt ? Date.parse(previousSecretExpiresAt) : Infinity;
    if (Number.isNaN(expiryMs) || nowMs <= expiryMs) {
      const prevSig = computeV1Signature({
        msgId,
        timestamp: ts,
        payload,
        secret: previousSecret
      });
      if (!signatures.includes(prevSig)) {
        signatures.push(prevSig);
      }
    }
  }

  return {
    msgId,
    timestamp: ts,
    signatureHeader: signatures.join(' '),
    signatures,
    headers: {
      'webhook-id': msgId,
      'webhook-timestamp': ts,
      'webhook-signature': signatures.join(' ')
    }
  };
}

function getHeaderCaseInsensitive(headers, name) {
  if (!headers || typeof headers !== 'object') return undefined;
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}

/**
 * Timing-safe verification compliant with Standard Webhooks spec.
 * Validates timestamp freshness (anti-replay) and checks any space-delimited `v1,<sig>` token.
 */
export function verifyWebhookSignature({
  payload,
  headers,
  secret,
  toleranceSeconds = DEFAULT_TOLERANCE_SECONDS,
  nowSec = Math.floor(Date.now() / 1000)
}) {
  const msgId = getHeaderCaseInsensitive(headers, 'webhook-id');
  const tsHeader = getHeaderCaseInsensitive(headers, 'webhook-timestamp');
  const sigHeader = getHeaderCaseInsensitive(headers, 'webhook-signature');

  if (!msgId || !tsHeader || !sigHeader) {
    return {
      valid: false,
      reason: 'MISSING_REQUIRED_HEADERS',
      details: 'Required headers: webhook-id, webhook-timestamp, webhook-signature'
    };
  }

  if (!secret || typeof secret !== 'string') {
    return {
      valid: false,
      reason: 'MISSING_SECRET',
      details: 'A valid signing secret is required'
    };
  }

  const parsedTs = Number(tsHeader);
  if (!Number.isFinite(parsedTs) || !Number.isInteger(parsedTs)) {
    return {
      valid: false,
      reason: 'INVALID_TIMESTAMP',
      details: 'webhook-timestamp must be a Unix integer in seconds'
    };
  }

  const ageSeconds = nowSec - parsedTs;
  if (toleranceSeconds > 0 && Math.abs(ageSeconds) > toleranceSeconds) {
    return {
      valid: false,
      reason: 'TIMESTAMP_OUT_OF_TOLERANCE',
      timestamp: parsedTs,
      ageSeconds,
      toleranceSeconds,
      details: `Timestamp drift (${ageSeconds}s) exceeds tolerance (${toleranceSeconds}s)`
    };
  }

  const expected = computeV1Signature({ msgId, timestamp: tsHeader, payload, secret });
  const expectedBuf = Buffer.from(expected, 'utf8');

  const candidateTokens = String(sigHeader)
    .trim()
    .split(/\s+/)
    .filter(Boolean);

  for (let i = 0; i < candidateTokens.length; i += 1) {
    const token = candidateTokens[i];
    if (!token.startsWith('v1,')) continue;
    const tokenBuf = Buffer.from(token, 'utf8');
    if (tokenBuf.length === expectedBuf.length && crypto.timingSafeEqual(tokenBuf, expectedBuf)) {
      return {
        valid: true,
        reason: 'VERIFIED',
        matchedVersion: 'v1',
        matchedTokenIndex: i,
        totalSignaturesChecked: candidateTokens.length,
        msgId,
        timestamp: parsedTs,
        ageSeconds
      };
    }
  }

  return {
    valid: false,
    reason: 'SIGNATURE_MISMATCH',
    msgId,
    timestamp: parsedTs,
    ageSeconds,
    totalSignaturesChecked: candidateTokens.length,
    details: 'No v1 signature token matched the expected HMAC-SHA256 digest'
  };
}

/**
 * Mask a signing secret for safe UI/API display (`whsec_ab12...xy89`).
 */
export function maskSecret(secret) {
  if (!secret || typeof secret !== 'string') return '';
  if (secret.length <= 14) return `${secret.slice(0, 4)}****`;
  return `${secret.slice(0, 10)}...${secret.slice(-4)}`;
}
