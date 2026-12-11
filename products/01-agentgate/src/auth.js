import crypto from 'node:crypto';

/**
 * Performs timing-safe API key verification against workspace keys.
 */
export function verifyApiKey(providedKey, validKeys = []) {
  if (!providedKey || typeof providedKey !== 'string') return null;
  const providedBuf = Buffer.from(providedKey);

  for (const keyRecord of validKeys) {
    if (!keyRecord || !keyRecord.active || !keyRecord.key) continue;
    const targetBuf = Buffer.from(keyRecord.key);
    if (providedBuf.length === targetBuf.length && crypto.timingSafeEqual(providedBuf, targetBuf)) {
      return keyRecord;
    }
  }
  return null;
}

/**
 * Extracts API key from Authorization Bearer header or X-API-Key header.
 */
export function extractApiKey(req) {
  const authHeader = req.headers['authorization'];
  if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  const xApiKey = req.headers['x-api-key'];
  if (typeof xApiKey === 'string' && xApiKey.trim().length > 0) {
    return xApiKey.trim();
  }
  return null;
}
