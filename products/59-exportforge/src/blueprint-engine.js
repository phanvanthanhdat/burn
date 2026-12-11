'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  actorLabel,
} = require('./security');

const VALID_FORMATS = new Set(['csv', 'json', 'ndjson', 'html']);
const VALID_PII_CLASSES = new Set(['none', 'email', 'phone', 'ssn', 'card', 'name', 'address', 'custom']);
const SENSITIVE_PII_CLASSES = new Set(['ssn', 'card']);
const VALID_MASK_STRATEGIES = new Set([
  'none',
  'redact',
  'partial_email',
  'last4',
  'hash_sha256',
  'generalize_bucket',
  'drop',
]);
const VALID_FILTER_OPS = new Set(['eq', 'neq', 'gt', 'gte', 'lt', 'lte', 'in', 'contains']);
const VALID_AGG_OPS = new Set(['count', 'sum', 'avg', 'min', 'max']);

const UNSAFE_CODE_PATTERNS = [
  /\beval\s*\(/i,
  /\bnew\s+Function\s*\(/i,
  /\bFunction\s*\(/i,
  /\brequire\s*\(/i,
  /\bprocess\.(?:env|exit|mainModule|binding)/i,
  /\bchild_process\b/i,
  /(__proto__|constructor\.prototype)/i,
  /\(([^()]*[+*])\)[+*]/, // ReDoS nested quantifier pattern
];

function scanForUnsafeExpressions(node, pathStr = 'blueprint', findings = [], depth = 0) {
  if (depth > 15 || node === null || node === undefined) return findings;
  if (typeof node === 'string') {
    for (const pat of UNSAFE_CODE_PATTERNS) {
      if (pat.test(node)) {
        findings.push({
          severity: 'error',
          code: 'UNSAFE_EXPRESSION_OR_REDOS',
          path: pathStr,
          message: `Disallowed executable or ReDoS pattern detected at ${pathStr}`,
        });
        break;
      }
    }
    return findings;
  }
  if (Array.isArray(node)) {
    node.forEach((item, idx) => scanForUnsafeExpressions(item, `${pathStr}[${idx}]`, findings, depth + 1));
    return findings;
  }
  if (typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) {
      scanForUnsafeExpressions(v, `${pathStr}.${k}`, findings, depth + 1);
    }
  }
  return findings;
}

function lintBlueprint(rawSpec) {
  const spec = sanitizeObject(rawSpec || {});
  const errors = [];
  const warnings = [];

  const unsafeFindings = scanForUnsafeExpressions(spec);
  for (const f of unsafeFindings) errors.push(f);

  if (!spec.name || String(spec.name).trim().length < 2) {
    errors.push({ severity: 'error', code: 'MISSING_NAME', path: 'name', message: 'Blueprint name (>= 2 chars) is required' });
  }
  if (!spec.datasetKey || !/^[a-z0-9][a-z0-9._-]{1,63}$/i.test(String(spec.datasetKey))) {
    errors.push({ severity: 'error', code: 'INVALID_DATASET_KEY', path: 'datasetKey', message: 'Valid datasetKey is required' });
  }

  const formats = Array.isArray(spec.allowedFormats) && spec.allowedFormats.length > 0
    ? spec.allowedFormats
    : ['csv', 'json', 'html'];
  for (const fmt of formats) {
    if (!VALID_FORMATS.has(String(fmt).toLowerCase())) {
      errors.push({ severity: 'error', code: 'INVALID_FORMAT', path: 'allowedFormats', message: `Unsupported export format: ${fmt}` });
    }
  }

  const maxRows = spec.maxRows === undefined ? 10000 : Number(spec.maxRows);
  if (!Number.isInteger(maxRows) || maxRows <= 0 || maxRows > 500000) {
    errors.push({ severity: 'error', code: 'INVALID_MAX_ROWS', path: 'maxRows', message: 'maxRows must be an integer between 1 and 500000' });
  }

  const ttlHours = spec.defaultTtlHours === undefined ? 24 : Number(spec.defaultTtlHours);
  if (!Number.isFinite(ttlHours) || ttlHours <= 0 || ttlHours > 720) {
    errors.push({ severity: 'error', code: 'INVALID_TTL_HOURS', path: 'defaultTtlHours', message: 'defaultTtlHours must be between 1 and 720' });
  }

  const maxDownloads = spec.defaultMaxDownloads === undefined ? 5 : Number(spec.defaultMaxDownloads);
  if (!Number.isInteger(maxDownloads) || maxDownloads <= 0 || maxDownloads > 1000) {
    errors.push({ severity: 'error', code: 'INVALID_MAX_DOWNLOADS', path: 'defaultMaxDownloads', message: 'defaultMaxDownloads must be between 1 and 1000' });
  }

  const columns = Array.isArray(spec.columns) ? spec.columns : [];
  if (columns.length === 0) {
    errors.push({ severity: 'error', code: 'EMPTY_COLUMNS', path: 'columns', message: 'At least one column must be declared' });
  }
  const seenCols = new Set();
  let piiColumnCount = 0;

  columns.forEach((col, idx) => {
    const key = String(col && col.key || '').trim();
    if (!key || !/^[a-zA-Z0-9_.-]{1,64}$/.test(key)) {
      errors.push({ severity: 'error', code: 'INVALID_COLUMN_KEY', path: `columns[${idx}].key`, message: `Invalid column key: ${key}` });
    } else if (seenCols.has(key)) {
      errors.push({ severity: 'error', code: 'DUPLICATE_COLUMN_KEY', path: `columns[${idx}].key`, message: `Duplicate column key: ${key}` });
    } else {
      seenCols.add(key);
    }

    const piiClass = String((col && col.piiClass) || 'none').toLowerCase();
    const maskStrategy = String((col && col.maskStrategy) || 'none').toLowerCase();
    if (!VALID_PII_CLASSES.has(piiClass)) {
      errors.push({ severity: 'error', code: 'INVALID_PII_CLASS', path: `columns[${idx}].piiClass`, message: `Unknown piiClass: ${piiClass}` });
    }
    if (!VALID_MASK_STRATEGIES.has(maskStrategy)) {
      errors.push({ severity: 'error', code: 'INVALID_MASK_STRATEGY', path: `columns[${idx}].maskStrategy`, message: `Unknown maskStrategy: ${maskStrategy}` });
    }
    if (piiClass !== 'none') {
      piiColumnCount += 1;
      if (SENSITIVE_PII_CLASSES.has(piiClass) && maskStrategy === 'none') {
        errors.push({
          severity: 'error',
          code: 'UNMASKED_SENSITIVE_PII',
          path: `columns[${idx}]`,
          message: `Sensitive PII column "${key}" (${piiClass}) cannot default to maskStrategy "none"`,
        });
      } else if (maskStrategy === 'none') {
        warnings.push({
          severity: 'warning',
          code: 'UNMASKED_PII_WARNING',
          path: `columns[${idx}]`,
          message: `PII column "${key}" (${piiClass}) has maskStrategy "none"; consider masking`,
        });
      }
    }
  });

  const filters = Array.isArray(spec.defaultFilters) ? spec.defaultFilters : [];
  filters.forEach((flt, idx) => {
    if (!flt || !flt.field || !VALID_FILTER_OPS.has(String(flt.op || ''))) {
      errors.push({
        severity: 'error',
        code: 'INVALID_FILTER_RULE',
        path: `defaultFilters[${idx}]`,
        message: 'Filter requires valid field and operator (eq|neq|gt|gte|lt|lte|in|contains)',
      });
    }
  });

  const aggregations = Array.isArray(spec.aggregations) ? spec.aggregations : [];
  aggregations.forEach((agg, idx) => {
    if (!agg || !agg.as || !VALID_AGG_OPS.has(String(agg.op || ''))) {
      errors.push({
        severity: 'error',
        code: 'INVALID_AGGREGATION',
        path: `aggregations[${idx}]`,
        message: 'Aggregation requires valid "as" alias and op (count|sum|avg|min|max)',
      });
    }
  });

  if (spec.branding && spec.branding.accentColor && !/^#[0-9a-fA-F]{6}$/.test(String(spec.branding.accentColor))) {
    errors.push({
      severity: 'error',
      code: 'INVALID_BRAND_COLOR',
      path: 'branding.accentColor',
      message: 'branding.accentColor must be a 6-digit hex color like #0284c7',
    });
  }

  return {
    valid: errors.length === 0,
    errorCount: errors.length,
    warningCount: warnings.length,
    piiColumnCount,
    errors,
    warnings,
  };
}

function normalizeBlueprintSpec(rawSpec) {
  const clean = sanitizeObject(rawSpec || {});
  return {
    name: String(clean.name || '').trim(),
    description: String(clean.description || '').trim(),
    datasetKey: String(clean.datasetKey || '').trim(),
    allowedFormats: (Array.isArray(clean.allowedFormats) && clean.allowedFormats.length > 0
      ? clean.allowedFormats
      : ['csv', 'json', 'html']
    ).map((f) => String(f).toLowerCase()),
    maxRows: clean.maxRows === undefined ? 10000 : Number(clean.maxRows),
    defaultTtlHours: clean.defaultTtlHours === undefined ? 24 : Number(clean.defaultTtlHours),
    defaultMaxDownloads: clean.defaultMaxDownloads === undefined ? 5 : Number(clean.defaultMaxDownloads),
    requiresWaiverForRawPii: clean.requiresWaiverForRawPii !== false,
    allowPortalSelfServe: clean.allowPortalSelfServe !== false,
    columns: (Array.isArray(clean.columns) ? clean.columns : []).map((c) => ({
      key: String(c.key).trim(),
      label: String(c.label || c.key).trim(),
      type: String(c.type || 'string').toLowerCase(),
      piiClass: String(c.piiClass || 'none').toLowerCase(),
      maskStrategy: String(c.maskStrategy || 'none').toLowerCase(),
      bucketSize: c.bucketSize !== undefined ? Number(c.bucketSize) : 100,
    })),
    defaultFilters: Array.isArray(clean.defaultFilters) ? clean.defaultFilters : [],
    defaultSort: clean.defaultSort && clean.defaultSort.field
      ? { field: String(clean.defaultSort.field), direction: clean.defaultSort.direction === 'desc' ? 'desc' : 'asc' }
      : null,
    groupBy: Array.isArray(clean.groupBy) ? clean.groupBy.map(String) : [],
    aggregations: Array.isArray(clean.aggregations) ? clean.aggregations : [],
    branding: {
      companyName: String((clean.branding && clean.branding.companyName) || 'ExportForge White-Label'),
      accentColor: String((clean.branding && clean.branding.accentColor) || '#0284c7'),
      logoText: String((clean.branding && clean.branding.logoText) || 'EXPORTFORGE'),
      footerNote: String((clean.branding && clean.branding.footerNote) || 'Confidential Customer Report — Generated by ExportForge'),
      watermarkEnabled: !clean.branding || clean.branding.watermarkEnabled !== false,
    },
  };
}

function computeBlueprintHash(normalized) {
  return sha256Hex(canonicalJson(normalized));
}

function createBlueprint(store, rawSpec, actor = 'system') {
  const lint = lintBlueprint(rawSpec);
  if (!lint.valid) {
    const err = new Error('Blueprint failed static security/masking lint');
    err.statusCode = 409;
    err.code = 'BLUEPRINT_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }
  const normalized = normalizeBlueprintSpec(rawSpec);
  const id = rawSpec.id ? String(rawSpec.id).trim() : randomId('bp', 6);
  if (store.state.blueprints.some((b) => b.id === id)) {
    const err = new Error(`Blueprint ID "${id}" already exists`);
    err.statusCode = 409;
    err.code = 'DUPLICATE_BLUEPRINT_ID';
    throw err;
  }
  const versionSha256 = computeBlueprintHash(normalized);
  const now = new Date().toISOString();
  const bp = {
    id,
    version: 1,
    blueprintVersionSha256: versionSha256,
    status: 'active',
    ...normalized,
    piiColumnCount: lint.piiColumnCount,
    revisions: [],
    createdAt: now,
    updatedAt: now,
    createdBy: actorLabel(actor),
    updatedBy: actorLabel(actor),
  };
  store.state.blueprints.push(bp);
  store.appendAudit({
    action: 'blueprint.created',
    actor,
    resourceType: 'blueprint',
    resourceId: bp.id,
    details: { version: bp.version, datasetKey: bp.datasetKey, blueprintVersionSha256: versionSha256, piiColumnCount: bp.piiColumnCount },
  });
  store.save();
  return bp;
}

function updateBlueprint(store, blueprintId, patch, actor = 'system') {
  const bp = store.state.blueprints.find((b) => b.id === blueprintId);
  if (!bp) {
    const err = new Error('Blueprint not found');
    err.statusCode = 404;
    err.code = 'BLUEPRINT_NOT_FOUND';
    throw err;
  }
  const cleanPatch = sanitizeObject(patch || {});
  const merged = {
    name: cleanPatch.name !== undefined ? cleanPatch.name : bp.name,
    description: cleanPatch.description !== undefined ? cleanPatch.description : bp.description,
    datasetKey: cleanPatch.datasetKey !== undefined ? cleanPatch.datasetKey : bp.datasetKey,
    allowedFormats: cleanPatch.allowedFormats !== undefined ? cleanPatch.allowedFormats : bp.allowedFormats,
    maxRows: cleanPatch.maxRows !== undefined ? cleanPatch.maxRows : bp.maxRows,
    defaultTtlHours: cleanPatch.defaultTtlHours !== undefined ? cleanPatch.defaultTtlHours : bp.defaultTtlHours,
    defaultMaxDownloads: cleanPatch.defaultMaxDownloads !== undefined ? cleanPatch.defaultMaxDownloads : bp.defaultMaxDownloads,
    requiresWaiverForRawPii: cleanPatch.requiresWaiverForRawPii !== undefined ? cleanPatch.requiresWaiverForRawPii : bp.requiresWaiverForRawPii,
    allowPortalSelfServe: cleanPatch.allowPortalSelfServe !== undefined ? cleanPatch.allowPortalSelfServe : bp.allowPortalSelfServe,
    columns: cleanPatch.columns !== undefined ? cleanPatch.columns : bp.columns,
    defaultFilters: cleanPatch.defaultFilters !== undefined ? cleanPatch.defaultFilters : bp.defaultFilters,
    defaultSort: cleanPatch.defaultSort !== undefined ? cleanPatch.defaultSort : bp.defaultSort,
    groupBy: cleanPatch.groupBy !== undefined ? cleanPatch.groupBy : bp.groupBy,
    aggregations: cleanPatch.aggregations !== undefined ? cleanPatch.aggregations : bp.aggregations,
    branding: cleanPatch.branding !== undefined ? { ...bp.branding, ...cleanPatch.branding } : bp.branding,
  };

  const lint = lintBlueprint(merged);
  if (!lint.valid) {
    const err = new Error('Updated blueprint failed static lint');
    err.statusCode = 409;
    err.code = 'BLUEPRINT_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }

  bp.revisions.push({
    version: bp.version,
    blueprintVersionSha256: bp.blueprintVersionSha256,
    archivedAt: new Date().toISOString(),
    archivedBy: actorLabel(actor),
    columns: bp.columns,
    maxRows: bp.maxRows,
  });

  const normalized = normalizeBlueprintSpec(merged);
  const nextSha = computeBlueprintHash(normalized);
  Object.assign(bp, normalized);
  bp.version += 1;
  bp.blueprintVersionSha256 = nextSha;
  bp.piiColumnCount = lint.piiColumnCount;
  if (cleanPatch.status && ['active', 'deprecated'].includes(cleanPatch.status)) {
    bp.status = cleanPatch.status;
  }
  bp.updatedAt = new Date().toISOString();
  bp.updatedBy = actorLabel(actor);

  store.appendAudit({
    action: 'blueprint.updated',
    actor,
    resourceType: 'blueprint',
    resourceId: bp.id,
    details: { version: bp.version, blueprintVersionSha256: nextSha },
  });
  store.save();
  return bp;
}

module.exports = {
  VALID_FORMATS,
  VALID_PII_CLASSES,
  VALID_MASK_STRATEGIES,
  VALID_FILTER_OPS,
  lintBlueprint,
  createBlueprint,
  updateBlueprint,
};
