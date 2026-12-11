import { encryptVaultPayload, decryptVaultPayload, randomId, sha256Hex } from './security.js';

// ============================================================================
// Algorithmic Validators (Luhn Credit Card, IBAN Mod-97, VN CCCD)
// ============================================================================

export function isValidLuhn(digits) {
  const clean = String(digits).replace(/\D/g, '');
  if (clean.length < 13 || clean.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = clean.length - 1; i >= 0; i--) {
    let digit = Number.parseInt(clean[i], 10);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function isValidIban(iban) {
  const clean = String(iban).replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let numeric = '';
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    numeric += code >= 65 && code <= 90 ? String(code - 55) : rearranged[i];
  }
  let remainder = 0;
  for (let i = 0; i < numeric.length; i++) {
    remainder = (remainder * 10 + Number.parseInt(numeric[i], 10)) % 97;
  }
  return remainder === 1;
}

function isValidSsn(ssn) {
  const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(ssn);
  if (!m) return false;
  const area = Number.parseInt(m[1], 10);
  const group = Number.parseInt(m[2], 10);
  const serial = Number.parseInt(m[3], 10);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

function isValidVnCccd(digits) {
  if (!/^\d{12}$/.test(digits)) return false;
  const province = Number.parseInt(digits.slice(0, 3), 10);
  return province >= 1 && province <= 96;
}

function isValidIpv4(ip) {
  const parts = ip.split('.').map((n) => Number.parseInt(n, 10));
  return parts.length === 4 && parts.every((n) => !Number.isNaN(n) && n >= 0 && n <= 255);
}

// ============================================================================
// Entity Detector Catalog (Ordered from highest specificity to lowest)
// ============================================================================

export const PII_ENTITY_DETECTORS = [
  {
    type: 'PRIVATE_KEY',
    defaultAction: 'BLOCK',
    neverRehydrate: true,
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]{10,1600}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g
  },
  {
    type: 'API_SECRET',
    defaultAction: 'BLOCK',
    neverRehydrate: true,
    pattern: /\b(AKIA[0-9A-Z]{16}|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,96}|rk_(?:live|test)_[A-Za-z0-9]{16,64}|ghp_[A-Za-z0-9]{20,64}|github_pat_[A-Za-z0-9_]{24,96}|eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b/g
  },
  {
    type: 'CREDIT_CARD',
    defaultAction: 'VAULT_TOKENIZE',
    neverRehydrate: false,
    pattern: /\b(?:\d[ -]?){13,19}\b/g,
    validate: (match) => {
      const digits = match.replace(/\D/g, '');
      return digits.length >= 13 && digits.length <= 19 && isValidLuhn(digits);
    }
  },
  {
    type: 'IBAN',
    defaultAction: 'VAULT_TOKENIZE',
    neverRehydrate: false,
    pattern: /\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,4})?\b/g,
    validate: (match) => isValidIban(match)
  },
  {
    type: 'SSN',
    defaultAction: 'VAULT_TOKENIZE',
    neverRehydrate: false,
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    validate: (match) => isValidSsn(match)
  },
  {
    type: 'EMAIL',
    defaultAction: 'VAULT_TOKENIZE',
    neverRehydrate: false,
    pattern: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}\.[A-Za-z]{2,12}\b/g
  },
  {
    type: 'VN_CCCD',
    defaultAction: 'VAULT_TOKENIZE',
    neverRehydrate: false,
    pattern: /\b0\d{11}\b/g,
    validate: (match) => isValidVnCccd(match)
  },
  {
    type: 'PHONE',
    defaultAction: 'VAULT_TOKENIZE',
    neverRehydrate: false,
    pattern: /(?<![\d-])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|0\d{2,3}[\s.-]?)\d{3,4}[\s.-]?\d{3,4}(?![\d-])/g,
    validate: (match) => {
      const digits = match.replace(/\D/g, '');
      return digits.length >= 9 && digits.length <= 15;
    }
  },
  {
    type: 'IP_ADDRESS',
    defaultAction: 'MASK',
    neverRehydrate: false,
    pattern: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    validate: (match) => isValidIpv4(match)
  }
];

function maskValue(type, value) {
  const str = String(value);
  if (type === 'EMAIL') {
    const [local, domain] = str.split('@');
    return `${local.slice(0, 1)}***@${domain}`;
  }
  if (type === 'CREDIT_CARD') {
    const digits = str.replace(/\D/g, '');
    return `****-****-****-${digits.slice(-4)}`;
  }
  if (type === 'API_SECRET' || type === 'PRIVATE_KEY') {
    return `[REDACTED_${type}]`;
  }
  if (str.length <= 4) return '****';
  return `${str.slice(0, 2)}***${str.slice(-2)}`;
}

/**
 * Scan & scrub text with Reversible Vault Tokenization, Irreversible Masking, or Hard Block.
 */
export function scrubText(text, {
  entityActions = {},
  enabledEntities = null,
  existingMapping = null,
  counters = null
} = {}) {
  const input = String(text ?? '');
  const valueToToken = new Map();
  const tokenToEntry = existingMapping ? { ...existingMapping } : {};
  const typeCounters = counters ? { ...counters } : {};

  // Pre-populate reverse map for deterministic deduplication across messages in one session
  for (const [placeholder, entry] of Object.entries(tokenToEntry)) {
    valueToToken.set(`${entry.type}:${entry.original}`, placeholder);
  }

  // Collect all non-overlapping matches
  const spans = [];
  for (const detector of PII_ENTITY_DETECTORS) {
    if (Array.isArray(enabledEntities) && !enabledEntities.includes(detector.type)) continue;
    const action = entityActions[detector.type] || detector.defaultAction;
    if (action === 'IGNORE' || action === 'ALLOW') continue;

    detector.pattern.lastIndex = 0;
    let m;
    while ((m = detector.pattern.exec(input)) !== null) {
      const rawMatch = m[0];
      const start = m.index;
      const end = start + rawMatch.length;
      if (detector.validate && !detector.validate(rawMatch)) continue;

      // Skip if overlapping with an earlier higher-priority span
      const overlaps = spans.some((s) => !(end <= s.start || start >= s.end));
      if (overlaps) continue;

      spans.push({
        type: detector.type,
        action,
        neverRehydrate: Boolean(detector.neverRehydrate),
        start,
        end,
        value: rawMatch
      });
    }
  }

  spans.sort((a, b) => a.start - b.start);

  let output = '';
  let cursor = 0;
  const detections = [];
  const blockedEntities = [];

  for (const span of spans) {
    output += input.slice(cursor, span.start);
    cursor = span.end;

    if (span.action === 'BLOCK') {
      const replacement = `[BLOCKED_${span.type}]`;
      output += replacement;
      blockedEntities.push({
        type: span.type,
        action: 'BLOCK',
        masked: maskValue(span.type, span.value),
        digest: sha256Hex(span.value).slice(0, 12)
      });
      detections.push({
        type: span.type,
        action: 'BLOCK',
        placeholder: replacement,
        masked: maskValue(span.type, span.value)
      });
    } else if (span.action === 'MASK') {
      const masked = maskValue(span.type, span.value);
      output += masked;
      detections.push({
        type: span.type,
        action: 'MASK',
        placeholder: masked,
        masked
      });
    } else {
      // VAULT_TOKENIZE
      const dedupKey = `${span.type}:${span.value}`;
      let placeholder = valueToToken.get(dedupKey);
      if (!placeholder) {
        typeCounters[span.type] = (typeCounters[span.type] || 0) + 1;
        placeholder = `[[PII:${span.type}:${typeCounters[span.type]}]]`;
        valueToToken.set(dedupKey, placeholder);
        tokenToEntry[placeholder] = {
          type: span.type,
          original: span.value,
          neverRehydrate: span.neverRehydrate
        };
      }
      output += placeholder;
      detections.push({
        type: span.type,
        action: 'VAULT_TOKENIZE',
        placeholder,
        masked: maskValue(span.type, span.value)
      });
    }
  }
  output += input.slice(cursor);

  return {
    scrubbedText: output,
    blocked: blockedEntities.length > 0,
    blockedEntities,
    detections,
    mapping: tokenToEntry,
    counters: typeCounters
  };
}

/**
 * Scrub an OpenAI-style messages array cohesively using one shared Vault Session mapping.
 */
export function scrubMessages(messages, options = {}) {
  let mapping = {};
  let counters = {};
  const detections = [];
  const blockedEntities = [];

  const scrubbedMessages = (messages || []).map((msg) => {
    if (typeof msg?.content !== 'string') return msg;
    // Skip scrubbing system prompt unless explicitly enabled
    if (msg.role === 'system' && options.scrubSystemMessages !== true) return msg;
    const res = scrubText(msg.content, {
      ...options,
      existingMapping: mapping,
      counters
    });
    mapping = res.mapping;
    counters = res.counters;
    detections.push(...res.detections);
    blockedEntities.push(...res.blockedEntities);
    return { ...msg, content: res.scrubbedText };
  });

  return {
    scrubbedMessages,
    blocked: blockedEntities.length > 0,
    blockedEntities,
    detections,
    mapping
  };
}

/**
 * Encrypts a PII mapping into an AES-256-GCM Vault Session record.
 */
export function createEncryptedVaultSession({
  tenantId,
  mapping,
  masterKey,
  ttlSeconds = 900,
  ephemeral = false
}) {
  const sessionId = randomId('vlt');
  const now = Date.now();
  const expiresAt = new Date(now + Math.max(10, Number(ttlSeconds) || 900) * 1000).toISOString();
  const aad = `${tenantId}:${sessionId}`;
  const envelope = encryptVaultPayload(mapping, masterKey, aad);
  const entityCounts = {};
  for (const entry of Object.values(mapping)) {
    entityCounts[entry.type] = (entityCounts[entry.type] || 0) + 1;
  }
  return {
    id: sessionId,
    tenantId,
    createdAt: new Date(now).toISOString(),
    expiresAt,
    ephemeral: Boolean(ephemeral),
    burnedAt: null,
    rehydrateCount: 0,
    tokenCount: Object.keys(mapping).length,
    entityCounts,
    envelope
  };
}

/**
 * Re-hydrates vaulted placeholders (`[[PII:TYPE:N]]`) in an LLM response using the AES-256-GCM Vault Session.
 */
export function rehydrateWithVaultSession(text, session, masterKey, { allowNeverRehydrate = false } = {}) {
  if (!session) {
    const err = new Error('Vault session not found');
    err.code = 'VAULT_SESSION_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  if (session.burnedAt) {
    const err = new Error('Vault session has already been burned');
    err.code = 'VAULT_SESSION_BURNED';
    err.statusCode = 410;
    throw err;
  }
  if (new Date(session.expiresAt).getTime() <= Date.now()) {
    const err = new Error('Vault session has expired');
    err.code = 'VAULT_SESSION_EXPIRED';
    err.statusCode = 410;
    throw err;
  }

  const aad = `${session.tenantId}:${session.id}`;
  const mapping = decryptVaultPayload(session.envelope, masterKey, aad);

  let replacedCount = 0;
  let skippedRestrictedCount = 0;
  const restoredText = String(text ?? '').replace(/\[\[PII:[A-Z_]+:\d+\]\]/g, (token) => {
    const entry = mapping[token];
    if (!entry) return token;
    if (entry.neverRehydrate && !allowNeverRehydrate) {
      skippedRestrictedCount += 1;
      return token;
    }
    replacedCount += 1;
    return entry.original;
  });

  return {
    rehydratedText: restoredText,
    replacedCount,
    skippedRestrictedCount
  };
}
