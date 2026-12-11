const KEY_REGEX = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Production-grade .env parser supporting:
 * - Comments (#) & blank lines
 * - Optional `export ` prefix
 * - Single-quoted literals ('...')
 * - Double-quoted values with escape sequences (\n, \r, \t, \", \\) and multiline strings
 * - Unquoted values with trailing inline comments (`VALUE # comment`)
 * - Duplicate key tracking & syntax warnings
 */
export function parseDotenv(input) {
  const text = String(input ?? '').replace(/\r\n/g, '\n');
  const entries = {};
  const orderedKeys = [];
  const warnings = [];
  const lines = text.split('\n');

  let i = 0;
  while (i < lines.length) {
    const startLine = i + 1;
    let rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      i += 1;
      continue;
    }

    if (trimmed.startsWith('export ') || trimmed.startsWith('export\t')) {
      rawLine = trimmed.replace(/^export\s+/, '');
    } else {
      rawLine = trimmed;
    }

    const eqIdx = rawLine.indexOf('=');
    if (eqIdx === -1) {
      warnings.push({ line: startLine, code: 'MISSING_EQUALS', message: `Line ${startLine} has no '=' separator.` });
      i += 1;
      continue;
    }

    const key = rawLine.slice(0, eqIdx).trim();
    if (!KEY_REGEX.test(key)) {
      warnings.push({ line: startLine, code: 'INVALID_KEY', message: `Invalid key "${key}" at line ${startLine}.` });
      i += 1;
      continue;
    }

    let rest = rawLine.slice(eqIdx + 1);
    const trimmedStart = rest.trimStart();
    let value = '';

    if (trimmedStart.startsWith('"') || trimmedStart.startsWith("'")) {
      const quote = trimmedStart[0];
      let content = trimmedStart.slice(1);
      let closed = false;
      let acc = '';

      while (true) {
        let j = 0;
        while (j < content.length) {
          const ch = content[j];
          if (quote === '"' && ch === '\\' && j + 1 < content.length) {
            const next = content[j + 1];
            if (next === 'n') acc += '\n';
            else if (next === 'r') acc += '\r';
            else if (next === 't') acc += '\t';
            else if (next === '"') acc += '"';
            else if (next === '\\') acc += '\\';
            else acc += ch + next;
            j += 2;
            continue;
          }
          if (ch === quote) {
            closed = true;
            break;
          }
          acc += ch;
          j += 1;
        }
        if (closed) break;
        i += 1;
        if (i >= lines.length) {
          warnings.push({ line: startLine, code: 'UNTERMINATED_QUOTE', message: `Unterminated ${quote} quote for key "${key}" starting at line ${startLine}.` });
          break;
        }
        acc += '\n';
        content = lines[i];
      }
      value = acc;
    } else {
      // Unquoted value: strip inline comment preceded by whitespace
      const commentIdx = rest.search(/\s+#/);
      if (commentIdx !== -1) {
        rest = rest.slice(0, commentIdx);
      }
      value = rest.trim();
    }

    if (Object.prototype.hasOwnProperty.call(entries, key)) {
      warnings.push({ line: startLine, code: 'DUPLICATE_KEY', message: `Duplicate key "${key}" overwritten at line ${startLine}.` });
    } else {
      orderedKeys.push(key);
    }
    entries[key] = value;
    i += 1;
  }

  return { entries, orderedKeys, warnings };
}

/**
 * Resolves ${VAR_NAME} interpolation references with cycle detection.
 */
export function resolveInterpolations(kvMap) {
  const resolved = {};
  const unresolvedRefs = [];
  const cycles = [];

  function resolveKey(key, stack) {
    if (Object.prototype.hasOwnProperty.call(resolved, key)) {
      return resolved[key];
    }
    const raw = String(kvMap[key] ?? '');
    if (!raw.includes('${')) {
      resolved[key] = raw;
      return raw;
    }
    const result = raw.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (match, refKey) => {
      if (stack.has(refKey)) {
        cycles.push({ key, cycleRef: refKey });
        return match;
      }
      if (!Object.prototype.hasOwnProperty.call(kvMap, refKey)) {
        unresolvedRefs.push({ key, missingRef: refKey });
        return match;
      }
      const nextStack = new Set(stack);
      nextStack.add(refKey);
      return resolveKey(refKey, nextStack);
    });
    resolved[key] = result;
    return result;
  }

  for (const key of Object.keys(kvMap)) {
    resolveKey(key, new Set([key]));
  }

  return { resolved, unresolvedRefs, cycles };
}

/**
 * Formats a key-value map into multiple production deployment formats.
 */
export function formatDotenvValue(value) {
  const str = String(value ?? '');
  if (str === '') return '""';
  const needsQuotes = /[\s#"'\\=\n\r\t$]/.test(str);
  if (!needsQuotes) return str;
  const escaped = str
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/\t/g, '\\t');
  return `"${escaped}"`;
}

export function serializeEnv(kvMap, format = 'dotenv', meta = {}) {
  const keys = Object.keys(kvMap).sort();
  const fmt = String(format || 'dotenv').toLowerCase();

  if (fmt === 'json') {
    const obj = {};
    for (const k of keys) obj[k] = kvMap[k];
    return JSON.stringify(obj, null, 2);
  }

  if (fmt === 'shell') {
    const header = `# Generated by EnvGuard (${meta.project || 'project'} / ${meta.env || 'env'})\n`;
    const body = keys.map((k) => {
      const singleEscaped = String(kvMap[k] ?? '').replace(/'/g, `'\\''`);
      return `export ${k}='${singleEscaped}'`;
    }).join('\n');
    return `${header}${body}\n`;
  }

  if (fmt === 'docker') {
    const lines = keys.map((k) => `${k}=${String(kvMap[k] ?? '').replace(/\r?\n/g, '\\n')}`);
    return `${lines.join('\n')}\n`;
  }

  if (fmt === 'k8s' || fmt === 'kubernetes') {
    const safeName = String(`${meta.project || 'app'}-${meta.env || 'env'}-secrets`)
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-')
      .replace(/-+/g, '-')
      .replace(/^-|-$/g, '') || 'envguard-secret';
    const dataLines = keys.map((k) => {
      const b64 = Buffer.from(String(kvMap[k] ?? ''), 'utf8').toString('base64');
      return `  ${k}: ${b64}`;
    });
    return [
      'apiVersion: v1',
      'kind: Secret',
      'metadata:',
      `  name: ${safeName}`,
      '  labels:',
      '    managed-by: envguard',
      'type: Opaque',
      'data:',
      ...(dataLines.length ? dataLines : ['  # empty'])
    ].join('\n') + '\n';
  }

  // Default: dotenv
  const header = `# EnvGuard Export | Project: ${meta.project || 'unknown'} | Env: ${meta.env || 'unknown'}\n`;
  const lines = keys.map((k) => `${k}=${formatDotenvValue(kvMap[k])}`);
  return `${header}${lines.join('\n')}\n`;
}

/**
 * Secret Leak & Hygiene Scanner
 * Detects leaked live credentials, weak defaults, private keys, and formatting hazards.
 */
const LEAK_RULES = [
  { id: 'STRIPE_LIVE_KEY', severity: 'CRITICAL', regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/, message: 'Stripe Live Secret Key detected.' },
  { id: 'AWS_ACCESS_KEY', severity: 'CRITICAL', regex: /\bAKIA[0-9A-Z]{16}\b/, message: 'AWS IAM Access Key ID detected.' },
  { id: 'GITHUB_PAT', severity: 'CRITICAL', regex: /\b(ghp_[0-9a-zA-Z]{30,}|github_pat_[0-9a-zA-Z_]{30,})\b/, message: 'GitHub Personal Access Token detected.' },
  { id: 'SLACK_TOKEN', severity: 'HIGH', regex: /\bxox[baprs]-[0-9a-zA-Z-]{10,}\b/, message: 'Slack API Token detected.' },
  { id: 'PRIVATE_KEY_PEM', severity: 'CRITICAL', regex: /-----BEGIN (RSA |EC |OPENSSH |ED25519 )?PRIVATE KEY-----/, message: 'Raw PEM Private Key block embedded in env value.' },
  { id: 'JWT_HARDCODED', severity: 'MEDIUM', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, message: 'Static JWT token detected — verify expiration/rotation.' },
  { id: 'OPENAI_KEY', severity: 'HIGH', regex: /\bsk-(proj-)?[A-Za-z0-9_-]{24,}\b/, message: 'LLM/OpenAI API Key pattern detected.' }
];

const WEAK_VALUES = new Set([
  'password', 'password123', '123456', '12345678', 'admin', 'admin123',
  'changeme', 'change_me', 'secret', 'mysecret', 'qwerty', 'test', 'dev', 'todo', 'replace_me'
]);

const SENSITIVE_KEY_HINT = /(SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|JWT|SIGNING|MASTER_KEY)/i;

export function scanSecrets(kvMap, options = {}) {
  const envName = String(options.envName || '').toLowerCase();
  const isNonProd = envName === 'development' || envName === 'dev' || envName === 'local' || envName === 'test';
  const findings = [];

  for (const [key, rawVal] of Object.entries(kvMap)) {
    const val = String(rawVal ?? '');

    if (val === '') {
      findings.push({
        key,
        severity: 'LOW',
        ruleId: 'EMPTY_VALUE',
        message: `Key "${key}" has an empty value.`
      });
      continue;
    }

    if (/^\s|\s$/.test(val)) {
      findings.push({
        key,
        severity: 'MEDIUM',
        ruleId: 'TRAILING_WHITESPACE',
        message: `Key "${key}" has leading or trailing whitespace that can break auth clients.`
      });
    }

    const lowerVal = val.trim().toLowerCase();
    if (SENSITIVE_KEY_HINT.test(key) && (WEAK_VALUES.has(lowerVal) || val.length < 8)) {
      findings.push({
        key,
        severity: 'HIGH',
        ruleId: 'WEAK_SECRET',
        message: `Sensitive key "${key}" uses a weak or short secret (< 8 chars or common default).`
      });
    }

    for (const rule of LEAK_RULES) {
      if (rule.regex.test(val)) {
        const elevated = isNonProd && (rule.id === 'STRIPE_LIVE_KEY' || rule.id === 'AWS_ACCESS_KEY');
        findings.push({
          key,
          severity: elevated ? 'CRITICAL' : rule.severity,
          ruleId: elevated ? `${rule.id}_IN_NON_PROD` : rule.id,
          message: elevated
            ? `${rule.message} Production credential appears inside non-production environment "${envName}"!`
            : rule.message
        });
      }
    }
  }

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  }

  const penalty = counts.CRITICAL * 25 + counts.HIGH * 12 + counts.MEDIUM * 5 + counts.LOW * 2;
  const hygieneScore = Math.max(0, 100 - penalty);

  return {
    scannedKeys: Object.keys(kvMap).length,
    hygieneScore,
    counts,
    findings
  };
}

/**
 * Validates environment key-value map against a Project Schema Contract.
 */
export function validateAgainstSchema(kvMap, schemaRules = []) {
  const violations = [];
  const passed = [];

  for (const rule of schemaRules) {
    const key = rule.key;
    const hasKey = Object.prototype.hasOwnProperty.call(kvMap, key);
    const val = hasKey ? String(kvMap[key] ?? '') : '';

    if (rule.required && (!hasKey || val.trim() === '')) {
      violations.push({ key, code: 'REQUIRED_MISSING', message: `Required key "${key}" is missing or empty.` });
      continue;
    }

    if (!hasKey || val === '') {
      passed.push(key);
      continue;
    }

    let ok = true;
    if (rule.type === 'number' && !Number.isFinite(Number(val))) {
      violations.push({ key, code: 'TYPE_NUMBER', message: `"${key}" must be a valid number.` });
      ok = false;
    } else if (rule.type === 'port') {
      const n = Number(val);
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        violations.push({ key, code: 'TYPE_PORT', message: `"${key}" must be a valid TCP port (1-65535).` });
        ok = false;
      }
    } else if (rule.type === 'boolean' && !['true', 'false', '1', '0'].includes(val.toLowerCase())) {
      violations.push({ key, code: 'TYPE_BOOLEAN', message: `"${key}" must be boolean (true/false/1/0).` });
      ok = false;
    } else if (rule.type === 'url') {
      try {
        new URL(val);
      } catch {
        violations.push({ key, code: 'TYPE_URL', message: `"${key}" must be a valid URL.` });
        ok = false;
      }
    } else if (rule.type === 'email' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val)) {
      violations.push({ key, code: 'TYPE_EMAIL', message: `"${key}" must be a valid email address.` });
      ok = false;
    }

    if (rule.minLength && val.length < Number(rule.minLength)) {
      violations.push({ key, code: 'MIN_LENGTH', message: `"${key}" length must be >= ${rule.minLength}.` });
      ok = false;
    }

    if (Array.isArray(rule.allowedValues) && rule.allowedValues.length > 0 && !rule.allowedValues.includes(val)) {
      violations.push({ key, code: 'ENUM_MISMATCH', message: `"${key}" must be one of: ${rule.allowedValues.join(', ')}.` });
      ok = false;
    }

    if (rule.pattern) {
      try {
        const re = new RegExp(rule.pattern);
        if (!re.test(val)) {
          violations.push({ key, code: 'PATTERN_MISMATCH', message: `"${key}" does not match required pattern /${rule.pattern}/.` });
          ok = false;
        }
      } catch {
        violations.push({ key, code: 'INVALID_SCHEMA_REGEX', message: `Schema regex for "${key}" is invalid.` });
        ok = false;
      }
    }

    if (ok) passed.push(key);
  }

  return {
    valid: violations.length === 0,
    checkedRules: schemaRules.length,
    passedCount: passed.length,
    violationCount: violations.length,
    violations
  };
}

/**
 * Cross-Environment Drift Diff Engine
 * Supports Safe Mode (compares HMAC fingerprints with zero plaintext exposure)
 * and Reveal Mode (for authorized admins).
 */
export function computeEnvironmentDiff({
  sourceName,
  targetName,
  sourceEntries, // { key: { fingerprint, value?, isSecret, version, updatedAt } }
  targetEntries,
  revealValues = false
}) {
  const allKeys = Array.from(new Set([...Object.keys(sourceEntries), ...Object.keys(targetEntries)])).sort();
  const rows = [];
  const summary = {
    totalKeys: allKeys.length,
    identical: 0,
    different: 0,
    missingInTarget: 0,
    extraInTarget: 0
  };

  for (const key of allKeys) {
    const src = sourceEntries[key];
    const tgt = targetEntries[key];

    if (src && !tgt) {
      summary.missingInTarget += 1;
      rows.push({
        key,
        status: 'MISSING_IN_TARGET',
        sourceVersion: src.version,
        targetVersion: null,
        sourceFingerprint: src.fingerprint,
        targetFingerprint: null,
        sourcePreview: revealValues ? src.value : (src.isSecret ? '••••••••' : src.value),
        targetPreview: null
      });
    } else if (!src && tgt) {
      summary.extraInTarget += 1;
      rows.push({
        key,
        status: 'EXTRA_IN_TARGET',
        sourceVersion: null,
        targetVersion: tgt.version,
        sourceFingerprint: null,
        targetFingerprint: tgt.fingerprint,
        sourcePreview: null,
        targetPreview: revealValues ? tgt.value : (tgt.isSecret ? '••••••••' : tgt.value)
      });
    } else if (src.fingerprint === tgt.fingerprint) {
      summary.identical += 1;
      rows.push({
        key,
        status: 'IDENTICAL',
        sourceVersion: src.version,
        targetVersion: tgt.version,
        sourceFingerprint: src.fingerprint,
        targetFingerprint: tgt.fingerprint,
        sourcePreview: revealValues ? src.value : (src.isSecret ? '••••••••' : src.value),
        targetPreview: revealValues ? tgt.value : (tgt.isSecret ? '••••••••' : tgt.value)
      });
    } else {
      summary.different += 1;
      rows.push({
        key,
        status: 'VALUE_DIFFERS',
        sourceVersion: src.version,
        targetVersion: tgt.version,
        sourceFingerprint: src.fingerprint,
        targetFingerprint: tgt.fingerprint,
        sourcePreview: revealValues ? src.value : (src.isSecret ? '••••••••' : src.value),
        targetPreview: revealValues ? tgt.value : (tgt.isSecret ? '••••••••' : tgt.value)
      });
    }
  }

  // Parity score measures structural alignment (keys present in both environments)
  const missingPenalty = summary.missingInTarget + summary.extraInTarget;
  const parityScore = summary.totalKeys === 0
    ? 100
    : Math.max(0, Math.round(((summary.totalKeys - missingPenalty) / summary.totalKeys) * 100));

  return {
    sourceEnv: sourceName,
    targetEnv: targetName,
    mode: revealValues ? 'reveal' : 'safe',
    parityScore,
    summary,
    rows
  };
}
