'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  isValidKey,
  csvSafeCell,
} = require('./security');

const ALLOWED_COLUMN_TYPES = new Set([
  'string',
  'email',
  'integer',
  'number',
  'currency_cents',
  'boolean',
  'date_iso',
  'enum',
  'phone_e164',
  'url',
  'uuid',
]);

const ALLOWED_TRANSFORMS = new Set([
  'trim',
  'lowercase',
  'uppercase',
  'collapse_whitespace',
  'strip_currency',
  'normalize_phone',
  'parse_date_iso',
  'boolean_coerce',
  'null_if_empty',
  'strip_formula_prefix',
]);

const UNSAFE_EXPR_PATTERNS = [
  /\beval\s*\(/i,
  /\bnew\s+Function\b/i,
  /\brequire\s*\(/i,
  /\bprocess\.env\b/i,
  /\bchild_process\b/i,
  /__proto__|constructor\.prototype/i,
  /;\s*(?:DROP|DELETE|TRUNCATE)\s+TABLE\b/i,
];

function isPotentiallyReDoS(pattern) {
  if (typeof pattern !== 'string') return false;
  if (pattern.length > 200) return true;
  if (/\([^)]*[+*][^)]*\)[+*]/.test(pattern)) return true;
  if (/\(\?:[^)]*[+*][^)]*\)[+*]/.test(pattern)) return true;
  if (/(\.\*){2,}/.test(pattern)) return true;
  return false;
}

function lintBlueprint(rawBlueprint) {
  const bp = sanitizeObject(rawBlueprint || {});
  const errors = [];
  const warnings = [];

  if (!isValidKey(bp.blueprintKey)) {
    errors.push({ code: 'INVALID_BLUEPRINT_KEY', message: 'blueprintKey must be lowercase alphanumeric/underscore/dash/dot (2-64 chars)' });
  }
  if (!bp.name || typeof bp.name !== 'string' || !bp.name.trim()) {
    errors.push({ code: 'MISSING_NAME', message: 'Blueprint name is required' });
  }
  if (!bp.domain || typeof bp.domain !== 'string' || !bp.domain.trim()) {
    warnings.push({ code: 'DEFAULT_DOMAIN', message: 'domain omitted; defaulting to "general"' });
  }

  const serialized = JSON.stringify(bp);
  for (const re of UNSAFE_EXPR_PATTERNS) {
    if (re.test(serialized)) {
      errors.push({ code: 'UNSAFE_EXPRESSION_BLOCKED', message: `Unsafe dynamic/SQL expression detected: ${re.source}` });
    }
  }

  const columns = Array.isArray(bp.columns) ? bp.columns : [];
  if (columns.length === 0) {
    errors.push({ code: 'EMPTY_COLUMNS', message: 'Blueprint must define at least one column' });
  }

  const seenKeys = new Set();
  for (let i = 0; i < columns.length; i += 1) {
    const col = columns[i];
    if (!col || typeof col !== 'object') {
      errors.push({ code: 'INVALID_COLUMN_DEF', message: `Column #${i + 1} must be an object` });
      continue;
    }
    if (!isValidKey(col.key)) {
      errors.push({ code: 'INVALID_COLUMN_KEY', message: `Invalid column key: ${col.key}` });
    } else if (seenKeys.has(col.key)) {
      errors.push({ code: 'DUPLICATE_COLUMN_KEY', message: `Duplicate column key: ${col.key}` });
    } else {
      seenKeys.add(col.key);
    }

    const colType = String(col.type || 'string').toLowerCase();
    if (!ALLOWED_COLUMN_TYPES.has(colType)) {
      errors.push({ code: 'UNSUPPORTED_COLUMN_TYPE', message: `Column "${col.key}" uses unsupported type "${colType}"` });
    }

    if (colType === 'enum') {
      if (!Array.isArray(col.enumValues) || col.enumValues.length === 0) {
        errors.push({ code: 'MISSING_ENUM_VALUES', message: `Enum column "${col.key}" must specify non-empty enumValues` });
      }
    }

    if (col.pattern !== undefined && col.pattern !== null && col.pattern !== '') {
      if (isPotentiallyReDoS(col.pattern)) {
        errors.push({ code: 'REDOS_PATTERN_BLOCKED', message: `Column "${col.key}" pattern rejected due to ReDoS backtracking risk` });
      } else {
        try {
          new RegExp(col.pattern);
        } catch {
          errors.push({ code: 'INVALID_REGEX_PATTERN', message: `Column "${col.key}" has invalid regex syntax` });
        }
      }
    }

    if (Array.isArray(col.transforms)) {
      for (const tf of col.transforms) {
        if (!ALLOWED_TRANSFORMS.has(String(tf))) {
          errors.push({ code: 'UNSUPPORTED_TRANSFORM', message: `Column "${col.key}" references unsupported transform "${tf}"` });
        }
      }
    }

    if (col.min !== undefined && col.max !== undefined && Number(col.min) > Number(col.max)) {
      errors.push({ code: 'INVALID_RANGE_BOUNDS', message: `Column "${col.key}" min (${col.min}) exceeds max (${col.max})` });
    }

    if (col.pii && col.maskInLogs === false && bp.strictPiiMasking !== false) {
      errors.push({ code: 'UNMASKED_PII_POLICY_VIOLATION', message: `PII column "${col.key}" cannot disable maskInLogs when strictPiiMasking is active` });
    }
  }

  const uniqueKeys = Array.isArray(bp.uniqueKeys) ? bp.uniqueKeys : [];
  for (const uk of uniqueKeys) {
    const cols = Array.isArray(uk) ? uk : [uk];
    for (const c of cols) {
      if (!seenKeys.has(c)) {
        errors.push({ code: 'UNKNOWN_UNIQUE_KEY_COLUMN', message: `uniqueKeys references unknown column "${c}"` });
      }
    }
  }

  const maxErr = bp.maxErrorRatePct !== undefined ? Number(bp.maxErrorRatePct) : 10;
  if (!Number.isFinite(maxErr) || maxErr < 0 || maxErr > 100) {
    errors.push({ code: 'INVALID_MAX_ERROR_RATE', message: 'maxErrorRatePct must be between 0 and 100' });
  }

  return {
    valid: errors.length === 0,
    errorCount: errors.length,
    warningCount: warnings.length,
    errors,
    warnings,
  };
}

function normalizeBlueprintColumns(columns) {
  return (columns || []).map((col) => ({
    key: String(col.key).trim(),
    label: String(col.label || col.key).trim(),
    aliases: Array.isArray(col.aliases) ? col.aliases.map((a) => String(a).trim()).filter(Boolean) : [],
    type: String(col.type || 'string').toLowerCase(),
    required: Boolean(col.required),
    unique: Boolean(col.unique),
    pii: Boolean(col.pii),
    maskInLogs: col.pii ? (col.maskInLogs !== false) : Boolean(col.maskInLogs),
    enumValues: Array.isArray(col.enumValues) ? col.enumValues.map(String) : [],
    min: col.min !== undefined && col.min !== null && col.min !== '' ? Number(col.min) : null,
    max: col.max !== undefined && col.max !== null && col.max !== '' ? Number(col.max) : null,
    minLength: col.minLength !== undefined && col.minLength !== null ? Number(col.minLength) : null,
    maxLength: col.maxLength !== undefined && col.maxLength !== null ? Number(col.maxLength) : null,
    pattern: col.pattern ? String(col.pattern) : null,
    defaultValue: col.defaultValue !== undefined ? col.defaultValue : null,
    transforms: Array.isArray(col.transforms) ? col.transforms.map(String) : ['trim', 'strip_formula_prefix'],
    description: String(col.description || ''),
  }));
}

function computeBlueprintSha256(bp) {
  const core = {
    blueprintKey: bp.blueprintKey,
    version: bp.version,
    domain: bp.domain,
    columns: bp.columns,
    uniqueKeys: bp.uniqueKeys,
    maxErrorRatePct: bp.maxErrorRatePct,
    allowPartialCommit: bp.allowPartialCommit,
    requireGovernanceOverRows: bp.requireGovernanceOverRows,
    strictPiiMasking: bp.strictPiiMasking,
  };
  return sha256Hex(canonicalJson(core));
}

function createBlueprint(store, rawInput, actor = 'system') {
  const input = sanitizeObject(rawInput || {});
  const lint = lintBlueprint(input);
  if (!lint.valid) {
    return { ok: false, status: 409, code: 'BLUEPRINT_LINT_BLOCKED', error: 'Blueprint failed static linter', lint };
  }
  const existing = store.state.blueprints.find((b) => b.blueprintKey === input.blueprintKey);
  if (existing) {
    return { ok: false, status: 409, code: 'BLUEPRINT_ALREADY_EXISTS', error: `Blueprint "${input.blueprintKey}" already exists` };
  }
  const now = new Date().toISOString();
  const bp = {
    id: randomId('bp', 8),
    blueprintKey: input.blueprintKey,
    name: String(input.name).trim(),
    domain: String(input.domain || 'general').trim().toLowerCase(),
    description: String(input.description || '').trim(),
    version: 1,
    columns: normalizeBlueprintColumns(input.columns),
    uniqueKeys: Array.isArray(input.uniqueKeys) ? input.uniqueKeys.map((uk) => (Array.isArray(uk) ? uk.map(String) : [String(uk)])) : [],
    maxErrorRatePct: input.maxErrorRatePct !== undefined ? Number(input.maxErrorRatePct) : store.state.workspace.defaultMaxErrorRatePct,
    allowPartialCommit: input.allowPartialCommit !== false,
    requireGovernanceOverRows: input.requireGovernanceOverRows !== undefined ? Number(input.requireGovernanceOverRows) : store.state.workspace.defaultGovernanceRowThreshold,
    strictPiiMasking: input.strictPiiMasking !== false,
    frozen: false,
    freezeReason: null,
    internalNotes: String(input.internalNotes || ''),
    targetWebhookEndpoint: input.targetWebhookEndpoint ? String(input.targetWebhookEndpoint) : null,
    revisions: [],
    createdAt: now,
    updatedAt: now,
    createdBy: typeof actor === 'string' ? actor : (actor?.label || actor?.id || 'system'),
  };
  bp.blueprintVersionSha256 = computeBlueprintSha256(bp);
  store.state.blueprints.push(bp);
  store.appendAudit({
    action: 'blueprint.created',
    actor,
    resourceType: 'blueprint',
    resourceId: bp.blueprintKey,
    details: { version: bp.version, columnCount: bp.columns.length, blueprintVersionSha256: bp.blueprintVersionSha256 },
  });
  return { ok: true, blueprint: bp, lint };
}

function updateBlueprint(store, blueprintKey, rawPatch, actor = 'system') {
  const bp = store.state.blueprints.find((b) => b.blueprintKey === blueprintKey);
  if (!bp) {
    return { ok: false, status: 404, code: 'BLUEPRINT_NOT_FOUND', error: `Blueprint "${blueprintKey}" not found` };
  }
  const patch = sanitizeObject(rawPatch || {});
  const candidate = {
    ...bp,
    ...patch,
    blueprintKey: bp.blueprintKey,
    columns: patch.columns !== undefined ? patch.columns : bp.columns,
    uniqueKeys: patch.uniqueKeys !== undefined ? patch.uniqueKeys : bp.uniqueKeys,
  };
  const lint = lintBlueprint(candidate);
  if (!lint.valid) {
    return { ok: false, status: 409, code: 'BLUEPRINT_LINT_BLOCKED', error: 'Blueprint update failed static linter', lint };
  }

  bp.revisions.push({
    version: bp.version,
    blueprintVersionSha256: bp.blueprintVersionSha256,
    columns: bp.columns,
    uniqueKeys: bp.uniqueKeys,
    archivedAt: new Date().toISOString(),
  });

  bp.version += 1;
  if (patch.name !== undefined) bp.name = String(patch.name).trim();
  if (patch.domain !== undefined) bp.domain = String(patch.domain).trim().toLowerCase();
  if (patch.description !== undefined) bp.description = String(patch.description).trim();
  if (patch.columns !== undefined) bp.columns = normalizeBlueprintColumns(patch.columns);
  if (patch.uniqueKeys !== undefined) {
    bp.uniqueKeys = patch.uniqueKeys.map((uk) => (Array.isArray(uk) ? uk.map(String) : [String(uk)]));
  }
  if (patch.maxErrorRatePct !== undefined) bp.maxErrorRatePct = Number(patch.maxErrorRatePct);
  if (patch.allowPartialCommit !== undefined) bp.allowPartialCommit = Boolean(patch.allowPartialCommit);
  if (patch.requireGovernanceOverRows !== undefined) bp.requireGovernanceOverRows = Number(patch.requireGovernanceOverRows);
  if (patch.strictPiiMasking !== undefined) bp.strictPiiMasking = Boolean(patch.strictPiiMasking);
  if (patch.internalNotes !== undefined) bp.internalNotes = String(patch.internalNotes);
  if (patch.targetWebhookEndpoint !== undefined) bp.targetWebhookEndpoint = patch.targetWebhookEndpoint ? String(patch.targetWebhookEndpoint) : null;
  bp.updatedAt = new Date().toISOString();
  bp.blueprintVersionSha256 = computeBlueprintSha256(bp);

  store.appendAudit({
    action: 'blueprint.updated',
    actor,
    resourceType: 'blueprint',
    resourceId: bp.blueprintKey,
    details: { version: bp.version, blueprintVersionSha256: bp.blueprintVersionSha256 },
  });
  return { ok: true, blueprint: bp, lint };
}

function exportBlueprintJsonSchema(bp) {
  const properties = {};
  const required = [];
  for (const col of bp.columns) {
    const prop = { title: col.label, description: col.description || undefined };
    if (col.type === 'integer' || col.type === 'currency_cents') prop.type = 'integer';
    else if (col.type === 'number') prop.type = 'number';
    else if (col.type === 'boolean') prop.type = 'boolean';
    else prop.type = 'string';
    if (col.type === 'email') prop.format = 'email';
    if (col.type === 'date_iso') prop.format = 'date';
    if (col.type === 'url') prop.format = 'uri';
    if (col.type === 'uuid') prop.format = 'uuid';
    if (col.enumValues?.length) prop.enum = col.enumValues;
    if (col.min !== null) prop.minimum = col.min;
    if (col.max !== null) prop.maximum = col.max;
    if (col.minLength !== null) prop.minLength = col.minLength;
    if (col.maxLength !== null) prop.maxLength = col.maxLength;
    if (col.pattern) prop.pattern = col.pattern;
    properties[col.key] = prop;
    if (col.required) required.push(col.key);
  }
  return {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: `https://importforge.local/blueprints/${bp.blueprintKey}/v${bp.version}`,
    title: bp.name,
    type: 'object',
    properties,
    required,
    additionalProperties: false,
    'x-importforge-version-sha256': bp.blueprintVersionSha256,
  };
}

function exportBlueprintCsvTemplate(bp) {
  const headers = bp.columns.map((c) => csvSafeCell(c.label || c.key)).join(',');
  const sampleRow = bp.columns.map((c) => {
    if (c.type === 'email') return csvSafeCell('alex@acme.example');
    if (c.type === 'integer') return csvSafeCell('42');
    if (c.type === 'number') return csvSafeCell('19.95');
    if (c.type === 'currency_cents') return csvSafeCell('$149.00');
    if (c.type === 'boolean') return csvSafeCell('true');
    if (c.type === 'date_iso') return csvSafeCell('2026-12-01');
    if (c.type === 'enum') return csvSafeCell(c.enumValues[0] || 'active');
    if (c.type === 'phone_e164') return csvSafeCell('+14155550199');
    if (c.type === 'url') return csvSafeCell('https://acme.example');
    if (c.type === 'uuid') return csvSafeCell('550e8400-e29b-41d4-a716-446655440000');
    return csvSafeCell(`sample_${c.key}`);
  }).join(',');
  return `\uFEFF${headers}\r\n${sampleRow}\r\n`;
}

module.exports = {
  ALLOWED_COLUMN_TYPES,
  ALLOWED_TRANSFORMS,
  lintBlueprint,
  createBlueprint,
  updateBlueprint,
  computeBlueprintSha256,
  exportBlueprintJsonSchema,
  exportBlueprintCsvTemplate,
};
