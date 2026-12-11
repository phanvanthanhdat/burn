import crypto from 'node:crypto';

const DEFAULT_SENSITIVE_KEY_TOKENS = [
  'password',
  'passwd',
  'pwd',
  'secret',
  'token',
  'apikey',
  'api_key',
  'access_key',
  'private_key',
  'privatekey',
  'authorization',
  'cookie',
  'sessionid',
  'ssn',
  'social_security',
  'creditcard',
  'credit_card',
  'cardnumber',
  'card_number',
  'cvv',
  'cvc',
  'pin',
  'iban',
  'routing_number'
];

// Bounded linear-time regexes (zero nested quantifiers, zero ReDoS risk)
const VALUE_PATTERNS = [
  { name: 'jwt', regex: /\beyJ[A-Za-z0-9_-]{8,120}\.[A-Za-z0-9_-]{8,256}\.[A-Za-z0-9_-]{8,128}\b/g, replacement: '[REDACTED:JWT]' },
  { name: 'aws_key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, replacement: '[REDACTED:AWS_KEY]' },
  { name: 'stripe_key', regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,64}\b/g, replacement: '[REDACTED:STRIPE_KEY]' },
  { name: 'github_pat', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,64}\b/g, replacement: '[REDACTED:GH_TOKEN]' },
  { name: 'bearer', regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{12,256}\b/gi, replacement: 'Bearer [REDACTED:TOKEN]' },
  { name: 'ssn', regex: /\b\d{3}-\d{2}-\d{4}\b/g, replacement: '[REDACTED:SSN]' }
];

function passesLuhn(digits) {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function scrubCreditCards(str) {
  let changed = false;
  const out = str.replace(/\b(?:\d[ -]?){13,19}\b/g, (match) => {
    const digits = match.replace(/[ -]/g, '');
    if (digits.length >= 13 && digits.length <= 19 && passesLuhn(digits)) {
      changed = true;
      return `[REDACTED:CARD_****${digits.slice(-4)}]`;
    }
    return match;
  });
  return { value: out, changed };
}

function hashValue(val) {
  const digest = crypto.createHash('sha256').update(String(val ?? '')).digest('hex').slice(0, 16);
  return `[HASHED:sha256:${digest}]`;
}

function maskScalar(val) {
  const s = String(val ?? '');
  if (!s) return '[REDACTED]';
  if (s.includes('@')) {
    const [local, domain] = s.split('@');
    if (local && domain) {
      return `${local.slice(0, 1)}***@${domain}`;
    }
  }
  if (s.length <= 4) return '[REDACTED]';
  return `[REDACTED:****${s.slice(-4)}]`;
}

function matchKeyToRule(keyName, dotPath, customRules) {
  const lowerKey = String(keyName || '').toLowerCase();
  const lowerPath = String(dotPath || '').toLowerCase();

  for (const rule of customRules) {
    if (!rule || rule.enabled === false) continue;
    const field = String(rule.field || '').trim().toLowerCase();
    if (!field) continue;
    if (
      lowerKey === field ||
      lowerPath === field ||
      lowerPath.endsWith(`.${field}`)
    ) {
      return {
        mode: rule.mode || 'mask',
        ruleName: rule.name || rule.field
      };
    }
  }

  for (const tok of DEFAULT_SENSITIVE_KEY_TOKENS) {
    if (lowerKey === tok || lowerKey.includes(tok)) {
      return { mode: 'mask', ruleName: `builtin:${tok}` };
    }
  }

  return null;
}

function scrubStringValue(str, dotPath, redactedSet) {
  let out = str;
  let touched = false;

  for (const p of VALUE_PATTERNS) {
    p.regex.lastIndex = 0;
    const next = out.replace(p.regex, p.replacement);
    if (next !== out) {
      out = next;
      touched = true;
      redactedSet.add(`${dotPath} (${p.name})`);
    }
  }

  const cardCheck = scrubCreditCards(out);
  if (cardCheck.changed) {
    out = cardCheck.value;
    touched = true;
    redactedSet.add(`${dotPath} (credit_card)`);
  }

  return { value: out, touched };
}

export function redactPii(input, customRules = [], { maxDepth = 10 } = {}) {
  const redactedSet = new Set();
  const rules = Array.isArray(customRules) ? customRules : [];

  function walk(val, dotPath, depth) {
    if (val === null || val === undefined) return val;
    if (depth > maxDepth) return '[TRUNCATED:MAX_DEPTH]';

    if (typeof val === 'string') {
      const { value } = scrubStringValue(val, dotPath || 'value', redactedSet);
      return value;
    }

    if (typeof val !== 'object') {
      return val;
    }

    if (Array.isArray(val)) {
      return val.map((item, idx) => walk(item, `${dotPath}[${idx}]`, depth + 1));
    }

    const out = {};
    for (const [k, v] of Object.entries(val)) {
      const nextPath = dotPath ? `${dotPath}.${k}` : k;
      const matched = matchKeyToRule(k, nextPath, rules);

      if (matched) {
        if (matched.mode === 'drop') {
          redactedSet.add(`${nextPath} (dropped:${matched.ruleName})`);
          continue;
        }
        if (matched.mode === 'hash') {
          out[k] = hashValue(typeof v === 'object' ? JSON.stringify(v) : v);
          redactedSet.add(`${nextPath} (hashed:${matched.ruleName})`);
          continue;
        }
        out[k] = typeof v === 'object' && v !== null ? '[REDACTED:OBJECT]' : maskScalar(v);
        redactedSet.add(`${nextPath} (masked:${matched.ruleName})`);
        continue;
      }

      out[k] = walk(v, nextPath, depth + 1);
    }
    return out;
  }

  const sanitized = walk(input, '', 0);
  return {
    sanitized,
    redactedFields: Array.from(redactedSet).sort()
  };
}
