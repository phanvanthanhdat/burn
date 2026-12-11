'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  isValidKey,
} = require('./security');

const VALID_TIERS = new Set(['tier0', 'tier1', 'tier2']);
const VALID_COLUMN_TYPES = new Set([
  'string',
  'integer',
  'decimal',
  'boolean',
  'timestamp',
  'date',
  'json',
  'uuid',
  'array',
]);
const VALID_PII_TAGS = new Set([
  'none',
  'pii_email',
  'pii_phone',
  'pii_ssn',
  'pii_financial',
  'pii_address',
  'secret',
]);
const VALID_RULE_TYPES = new Set([
  'not_null',
  'unique',
  'accepted_values',
  'range',
  'pattern',
  'referential',
  'freshness',
  'volume_zscore',
  'psi_drift',
  'no_unmasked_pii',
]);

const UNSAFE_EXPRESSION_PATTERNS = [
  /\beval\s*\(/i,
  /\bFunction\s*\(/i,
  /\bprocess\s*\./i,
  /\brequire\s*\(/i,
  /\bglobalThis\b/i,
  /\bchild_process\b/i,
  /\bDROP\s+TABLE\b/i,
  /\bDELETE\s+FROM\b/i,
  /\bTRUNCATE\s+TABLE\b/i,
];

function isPotentiallyReDos(patternStr) {
  if (typeof patternStr !== 'string' || patternStr.length > 200) return true;
  if (/\([^)]*[+*][^)]*\)[+*?]/.test(patternStr)) return true;
  if (/\([^)]*\|[^)]*\)[+*]/.test(patternStr)) return true;
  try {
    // eslint-disable-next-line no-new
    new RegExp(patternStr);
    return false;
  } catch {
    return true;
  }
}

function scanUnsafeStrings(value, pathPrefix = '', findings = []) {
  if (typeof value === 'string') {
    for (const re of UNSAFE_EXPRESSION_PATTERNS) {
      if (re.test(value)) {
        findings.push(`Unsafe expression pattern detected at ${pathPrefix || 'payload'}`);
        break;
      }
    }
    return findings;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => scanUnsafeStrings(v, `${pathPrefix}[${i}]`, findings));
  } else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      scanUnsafeStrings(v, pathPrefix ? `${pathPrefix}.${k}` : k, findings);
    }
  }
  return findings;
}

function lintContract(spec) {
  const clean = sanitizeObject(spec || {});
  const errors = [];
  const warnings = [];

  const unsafeHits = scanUnsafeStrings(clean);
  for (const hit of unsafeHits) {
    errors.push({ code: 'UNSAFE_EXPRESSION', message: hit });
  }

  if (!isValidKey(clean.datasetKey)) {
    errors.push({ code: 'INVALID_DATASET_KEY', message: 'datasetKey must be 1-64 lowercase alphanumeric, _, -, or .' });
  }
  if (!clean.name || typeof clean.name !== 'string' || !clean.name.trim()) {
    errors.push({ code: 'MISSING_NAME', message: 'Contract name is required' });
  }
  if (!clean.domain || !isValidKey(String(clean.domain).toLowerCase())) {
    errors.push({ code: 'INVALID_DOMAIN', message: 'Valid domain key is required (e.g. revenue, product, ml)' });
  }
  const tier = String(clean.tier || 'tier1').toLowerCase();
  if (!VALID_TIERS.has(tier)) {
    errors.push({ code: 'INVALID_TIER', message: 'tier must be tier0, tier1, or tier2' });
  }
  if (!clean.ownerEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(clean.ownerEmail))) {
    errors.push({ code: 'INVALID_OWNER_EMAIL', message: 'Valid ownerEmail is required for contract accountability' });
  }
  const freshnessSla = Number(clean.freshnessSlaMinutes ?? 60);
  if (!Number.isFinite(freshnessSla) || freshnessSla <= 0 || freshnessSla > 43200) {
    errors.push({ code: 'INVALID_FRESHNESS_SLA', message: 'freshnessSlaMinutes must be between 1 and 43200' });
  }

  const volumeBounds = clean.volumeBounds || {};
  if (volumeBounds.minRows !== undefined && volumeBounds.minRows !== null) {
    if (!Number.isFinite(Number(volumeBounds.minRows)) || Number(volumeBounds.minRows) < 0) {
      errors.push({ code: 'INVALID_VOLUME_BOUNDS', message: 'volumeBounds.minRows must be >= 0' });
    }
  }
  if (volumeBounds.maxRows !== undefined && volumeBounds.maxRows !== null) {
    if (!Number.isFinite(Number(volumeBounds.maxRows)) || Number(volumeBounds.maxRows) < 0) {
      errors.push({ code: 'INVALID_VOLUME_BOUNDS', message: 'volumeBounds.maxRows must be >= 0' });
    }
    if (
      volumeBounds.minRows !== undefined &&
      volumeBounds.minRows !== null &&
      Number(volumeBounds.maxRows) < Number(volumeBounds.minRows)
    ) {
      errors.push({ code: 'INVALID_VOLUME_BOUNDS', message: 'volumeBounds.maxRows must be >= minRows' });
    }
  }

  const columns = Array.isArray(clean.columns) ? clean.columns : [];
  if (columns.length === 0) {
    errors.push({ code: 'EMPTY_SCHEMA', message: 'At least one schema column is required' });
  }
  const colNames = new Set();
  for (let i = 0; i < columns.length; i += 1) {
    const col = columns[i] || {};
    const name = String(col.name || '').trim();
    if (!name || !/^[a-zA-Z_][a-zA-Z0-9_]{0,63}$/.test(name)) {
      errors.push({ code: 'INVALID_COLUMN_NAME', message: `Column #${i + 1} has invalid name "${name}"` });
      continue;
    }
    const lower = name.toLowerCase();
    if (colNames.has(lower)) {
      errors.push({ code: 'DUPLICATE_COLUMN', message: `Duplicate column "${name}"` });
    }
    colNames.add(lower);

    const colType = String(col.type || '').toLowerCase();
    if (!VALID_COLUMN_TYPES.has(colType)) {
      errors.push({ code: 'INVALID_COLUMN_TYPE', message: `Column "${name}" has invalid type "${col.type}"` });
    }

    const pii = String(col.pii || 'none').toLowerCase();
    if (!VALID_PII_TAGS.has(pii)) {
      errors.push({ code: 'INVALID_PII_TAG', message: `Column "${name}" has invalid pii classification "${col.pii}"` });
    } else if (pii !== 'none' && col.masked !== true) {
      if (tier === 'tier0') {
        errors.push({
          code: 'TIER0_UNMASKED_PII_COLUMN',
          message: `Tier-0 PII/secret column "${name}" (${pii}) must set masked: true`,
        });
      } else {
        warnings.push({
          code: 'UNMASKED_PII_WARNING',
          message: `PII column "${name}" (${pii}) is not marked masked: true`,
        });
      }
    }
  }

  const rules = Array.isArray(clean.rules) ? clean.rules : [];
  const ruleIds = new Set();
  for (let i = 0; i < rules.length; i += 1) {
    const rule = rules[i] || {};
    const rType = String(rule.type || '').toLowerCase();
    if (!VALID_RULE_TYPES.has(rType)) {
      errors.push({ code: 'INVALID_RULE_TYPE', message: `Rule #${i + 1} has unknown type "${rule.type}"` });
      continue;
    }
    const rId = String(rule.id || `rule_${i + 1}`);
    if (ruleIds.has(rId)) {
      errors.push({ code: 'DUPLICATE_RULE_ID', message: `Duplicate rule id "${rId}"` });
    }
    ruleIds.add(rId);

    if (rule.column && !colNames.has(String(rule.column).toLowerCase())) {
      errors.push({
        code: 'UNKNOWN_RULE_COLUMN',
        message: `Rule "${rId}" references unknown column "${rule.column}"`,
      });
    }
    if (rType === 'pattern') {
      if (!rule.regex || isPotentiallyReDos(rule.regex)) {
        errors.push({
          code: 'UNSAFE_REGEX_PATTERN',
          message: `Rule "${rId}" regex is invalid, >200 chars, or vulnerable to ReDoS`,
        });
      }
    }
    if (rType === 'range' && rule.min !== undefined && rule.max !== undefined && Number(rule.min) > Number(rule.max)) {
      errors.push({ code: 'INVALID_RANGE_RULE', message: `Rule "${rId}" has min > max` });
    }
    if (rType === 'psi_drift' && rule.maxPsi !== undefined && (!Number.isFinite(Number(rule.maxPsi)) || Number(rule.maxPsi) <= 0)) {
      errors.push({ code: 'INVALID_PSI_THRESHOLD', message: `Rule "${rId}" maxPsi must be > 0` });
    }
  }

  if (tier === 'tier0' && rules.length === 0) {
    warnings.push({ code: 'TIER0_NO_RULES', message: 'Tier-0 dataset has no explicit quality rules configured' });
  }

  const score = Math.max(0, 100 - errors.length * 25 - warnings.length * 5);
  return {
    ok: errors.length === 0,
    errors,
    warnings,
    score,
  };
}

function normalizeColumns(columns) {
  return (Array.isArray(columns) ? columns : []).map((col) => ({
    name: String(col.name).trim(),
    type: String(col.type).toLowerCase(),
    nullable: col.nullable !== false,
    primaryKey: Boolean(col.primaryKey),
    pii: String(col.pii || 'none').toLowerCase(),
    masked: Boolean(col.masked),
    description: String(col.description || '').trim(),
  }));
}

function normalizeRules(rules) {
  return (Array.isArray(rules) ? rules : []).map((r, idx) => sanitizeObject({
    id: String(r.id || `rule_${idx + 1}`).trim(),
    type: String(r.type).toLowerCase(),
    column: r.column ? String(r.column).trim() : null,
    severity: ['critical', 'high', 'medium', 'low'].includes(String(r.severity || '').toLowerCase())
      ? String(r.severity).toLowerCase()
      : 'high',
    maxNullRate: r.maxNullRate !== undefined ? Number(r.maxNullRate) : undefined,
    maxDuplicates: r.maxDuplicates !== undefined ? Number(r.maxDuplicates) : undefined,
    acceptedValues: Array.isArray(r.acceptedValues) ? r.acceptedValues : undefined,
    min: r.min !== undefined ? Number(r.min) : undefined,
    max: r.max !== undefined ? Number(r.max) : undefined,
    regex: r.regex ? String(r.regex) : undefined,
    refDataset: r.refDataset ? String(r.refDataset) : undefined,
    refColumn: r.refColumn ? String(r.refColumn) : undefined,
    maxZScore: r.maxZScore !== undefined ? Number(r.maxZScore) : undefined,
    maxPsi: r.maxPsi !== undefined ? Number(r.maxPsi) : undefined,
    description: String(r.description || '').trim(),
  }));
}

function computeContractVersionSha256(contract) {
  return sha256Hex(
    canonicalJson({
      datasetKey: contract.datasetKey,
      domain: contract.domain,
      tier: contract.tier,
      warehouse: contract.warehouse,
      freshnessSlaMinutes: contract.freshnessSlaMinutes,
      volumeBounds: contract.volumeBounds,
      psiThreshold: contract.psiThreshold,
      volumeZThreshold: contract.volumeZThreshold,
      columns: contract.columns,
      rules: contract.rules,
    })
  );
}

function isCompatibleTypeChange(fromType, toType) {
  if (fromType === toType) return 'identical';
  if (fromType === 'integer' && toType === 'decimal') return 'widening';
  if (fromType === 'date' && toType === 'timestamp') return 'widening';
  return 'breaking';
}

function diffSchemas(baselineColumns, observedColumns, opts = {}) {
  const baseList = normalizeColumns(baselineColumns);
  const obsList = normalizeColumns(observedColumns);
  const tier = String(opts.tier || 'tier1').toLowerCase();
  const baseMap = new Map(baseList.map((c) => [c.name.toLowerCase(), c]));
  const obsMap = new Map(obsList.map((c) => [c.name.toLowerCase(), c]));
  const changes = [];

  for (const [key, baseCol] of baseMap.entries()) {
    const obsCol = obsMap.get(key);
    if (!obsCol) {
      changes.push({
        kind: 'COLUMN_DROPPED',
        column: baseCol.name,
        severity: 'critical',
        breaking: true,
        before: baseCol,
        after: null,
        message: `Column "${baseCol.name}" was dropped from observed schema`,
      });
      continue;
    }

    const compat = isCompatibleTypeChange(baseCol.type, obsCol.type);
    if (compat === 'breaking') {
      changes.push({
        kind: 'TYPE_INCOMPATIBLE',
        column: baseCol.name,
        severity: 'critical',
        breaking: true,
        before: baseCol.type,
        after: obsCol.type,
        message: `Column "${baseCol.name}" type changed incompatibly from ${baseCol.type} to ${obsCol.type}`,
      });
    } else if (compat === 'widening') {
      changes.push({
        kind: 'TYPE_WIDENED',
        column: baseCol.name,
        severity: 'low',
        breaking: false,
        before: baseCol.type,
        after: obsCol.type,
        message: `Column "${baseCol.name}" type widened safely from ${baseCol.type} to ${obsCol.type}`,
      });
    }

    if (baseCol.nullable === false && obsCol.nullable === true) {
      changes.push({
        kind: 'NULLABILITY_WIDENED',
        column: baseCol.name,
        severity: 'high',
        breaking: true,
        before: false,
        after: true,
        message: `Non-nullable column "${baseCol.name}" became nullable`,
      });
    }

    if (baseCol.primaryKey === true && obsCol.primaryKey === false) {
      changes.push({
        kind: 'PRIMARY_KEY_REMOVED',
        column: baseCol.name,
        severity: 'critical',
        breaking: true,
        before: true,
        after: false,
        message: `Primary key constraint removed from column "${baseCol.name}"`,
      });
    }

    if (baseCol.pii !== 'none' && baseCol.masked === true && obsCol.masked === false) {
      changes.push({
        kind: 'PII_UNMASKED',
        column: baseCol.name,
        severity: 'critical',
        breaking: true,
        before: { pii: baseCol.pii, masked: true },
        after: { pii: obsCol.pii, masked: false },
        message: `PII column "${baseCol.name}" (${baseCol.pii}) was unmasked in observed schema`,
      });
    }
  }

  for (const [key, obsCol] of obsMap.entries()) {
    if (!baseMap.has(key)) {
      const isUnmaskedPiiAdd = obsCol.pii !== 'none' && obsCol.masked !== true && (tier === 'tier0' || tier === 'tier1');
      if (isUnmaskedPiiAdd) {
        changes.push({
          kind: 'PII_UNMASKED',
          column: obsCol.name,
          severity: 'critical',
          breaking: true,
          before: null,
          after: obsCol,
          message: `New unmasked PII column "${obsCol.name}" (${obsCol.pii}) introduced on ${tier} dataset`,
        });
      } else {
        changes.push({
          kind: 'COLUMN_ADDED',
          column: obsCol.name,
          severity: 'info',
          breaking: false,
          before: null,
          after: obsCol,
          message: `New column "${obsCol.name}" (${obsCol.type}) added`,
        });
      }
    }
  }

  const breakingCount = changes.filter((c) => c.breaking).length;
  const warningCount = changes.filter((c) => !c.breaking && c.severity !== 'info').length;
  const infoCount = changes.filter((c) => c.severity === 'info').length;
  return {
    breaking: breakingCount > 0,
    breakingCount,
    warningCount,
    infoCount,
    totalChanges: changes.length,
    changes,
    observedSchemaSha256: sha256Hex(canonicalJson(obsList)),
    summary:
      breakingCount > 0
        ? `${breakingCount} breaking schema change(s) detected`
        : changes.length > 0
          ? `${changes.length} non-breaking schema change(s)`
          : 'No schema drift detected',
  };
}

function createContract(store, input, actor = 'admin') {
  const clean = sanitizeObject(input || {});
  const lint = lintContract(clean);
  if (!lint.ok) {
    const err = new Error(`Data contract failed static lint: ${lint.errors.map((e) => e.message).join('; ')}`);
    err.statusCode = 409;
    err.code = 'CONTRACT_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }

  const datasetKey = String(clean.datasetKey).trim().toLowerCase();
  if (store.state.contracts.some((c) => c.datasetKey === datasetKey)) {
    const err = new Error(`Data contract "${datasetKey}" already exists`);
    err.statusCode = 409;
    err.code = 'CONTRACT_EXISTS';
    throw err;
  }

  const now = new Date().toISOString();
  const contract = {
    id: randomId('dct', 8),
    datasetKey,
    name: String(clean.name).trim(),
    description: String(clean.description || '').trim(),
    domain: String(clean.domain).trim().toLowerCase(),
    tier: String(clean.tier || 'tier1').toLowerCase(),
    warehouse: String(clean.warehouse || 'snowflake.analytics.prod').trim(),
    ownerName: String(clean.ownerName || 'Data Platform Team').trim(),
    ownerEmail: String(clean.ownerEmail).trim().toLowerCase(),
    internalNotes: String(clean.internalNotes || '').trim(),
    warehouseConnectionHint: String(clean.warehouseConnectionHint || '').trim(),
    freshnessSlaMinutes: Number(clean.freshnessSlaMinutes ?? store.state.workspace.defaultFreshnessSlaMinutes ?? 60),
    psiThreshold: Number(clean.psiThreshold ?? store.state.workspace.defaultPsiThreshold ?? 0.25),
    volumeZThreshold: Number(clean.volumeZThreshold ?? store.state.workspace.defaultVolumeZThreshold ?? 3.0),
    volumeBounds: {
      minRows: clean.volumeBounds?.minRows !== undefined && clean.volumeBounds?.minRows !== null ? Number(clean.volumeBounds.minRows) : null,
      maxRows: clean.volumeBounds?.maxRows !== undefined && clean.volumeBounds?.maxRows !== null ? Number(clean.volumeBounds.maxRows) : null,
    },
    baselineDistribution: clean.baselineDistribution && typeof clean.baselineDistribution === 'object' ? clean.baselineDistribution : null,
    columns: normalizeColumns(clean.columns),
    rules: normalizeRules(clean.rules),
    version: 1,
    contractVersionSha256: '',
    history: [],
    frozen: false,
    freezeReason: null,
    rowCountHistory: [],
    latestHealth: {
      status: 'UNKNOWN',
      healthScore: 100,
      lastRunId: null,
      lastRunAt: null,
      lastLoadedAt: null,
      freshnessLagMinutes: null,
      rowCount: null,
      psiScore: null,
      zScore: null,
      breakingSchemaDrift: false,
      lastCertId: null,
    },
    createdAt: now,
    updatedAt: now,
  };
  contract.contractVersionSha256 = computeContractVersionSha256(contract);

  store.state.contracts.push(contract);
  store.appendAudit({
    action: 'contract.created',
    actor,
    resourceType: 'contract',
    resourceId: contract.datasetKey,
    details: {
      version: contract.version,
      contractVersionSha256: contract.contractVersionSha256,
      tier: contract.tier,
      domain: contract.domain,
      columnCount: contract.columns.length,
      ruleCount: contract.rules.length,
    },
  });
  store.save();
  return { contract, lint };
}

function updateContract(store, datasetKey, patch, actor = 'admin') {
  const contract = store.state.contracts.find((c) => c.datasetKey === datasetKey);
  if (!contract) {
    const err = new Error(`Data contract "${datasetKey}" not found`);
    err.statusCode = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }

  const clean = sanitizeObject(patch || {});
  const candidate = {
    datasetKey: contract.datasetKey,
    name: clean.name !== undefined ? clean.name : contract.name,
    description: clean.description !== undefined ? clean.description : contract.description,
    domain: clean.domain !== undefined ? clean.domain : contract.domain,
    tier: clean.tier !== undefined ? clean.tier : contract.tier,
    warehouse: clean.warehouse !== undefined ? clean.warehouse : contract.warehouse,
    ownerName: clean.ownerName !== undefined ? clean.ownerName : contract.ownerName,
    ownerEmail: clean.ownerEmail !== undefined ? clean.ownerEmail : contract.ownerEmail,
    freshnessSlaMinutes: clean.freshnessSlaMinutes !== undefined ? clean.freshnessSlaMinutes : contract.freshnessSlaMinutes,
    psiThreshold: clean.psiThreshold !== undefined ? clean.psiThreshold : contract.psiThreshold,
    volumeZThreshold: clean.volumeZThreshold !== undefined ? clean.volumeZThreshold : contract.volumeZThreshold,
    volumeBounds: clean.volumeBounds !== undefined ? clean.volumeBounds : contract.volumeBounds,
    baselineDistribution: clean.baselineDistribution !== undefined ? clean.baselineDistribution : contract.baselineDistribution,
    columns: clean.columns !== undefined ? clean.columns : contract.columns,
    rules: clean.rules !== undefined ? clean.rules : contract.rules,
  };

  const lint = lintContract(candidate);
  if (!lint.ok) {
    const err = new Error(`Contract update failed static lint: ${lint.errors.map((e) => e.message).join('; ')}`);
    err.statusCode = 409;
    err.code = 'CONTRACT_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }

  const schemaDiff = diffSchemas(contract.columns, candidate.columns, { tier: candidate.tier });

  contract.history.push({
    version: contract.version,
    contractVersionSha256: contract.contractVersionSha256,
    archivedAt: new Date().toISOString(),
    columns: contract.columns,
    rules: contract.rules,
    freshnessSlaMinutes: contract.freshnessSlaMinutes,
  });

  contract.name = String(candidate.name).trim();
  contract.description = String(candidate.description || '').trim();
  contract.domain = String(candidate.domain).trim().toLowerCase();
  contract.tier = String(candidate.tier).toLowerCase();
  contract.warehouse = String(candidate.warehouse || contract.warehouse).trim();
  contract.ownerName = String(candidate.ownerName || contract.ownerName).trim();
  contract.ownerEmail = String(candidate.ownerEmail).trim().toLowerCase();
  if (clean.internalNotes !== undefined) contract.internalNotes = String(clean.internalNotes || '').trim();
  if (clean.warehouseConnectionHint !== undefined) contract.warehouseConnectionHint = String(clean.warehouseConnectionHint || '').trim();
  contract.freshnessSlaMinutes = Number(candidate.freshnessSlaMinutes);
  contract.psiThreshold = Number(candidate.psiThreshold);
  contract.volumeZThreshold = Number(candidate.volumeZThreshold);
  contract.volumeBounds = {
    minRows: candidate.volumeBounds?.minRows !== undefined && candidate.volumeBounds?.minRows !== null ? Number(candidate.volumeBounds.minRows) : null,
    maxRows: candidate.volumeBounds?.maxRows !== undefined && candidate.volumeBounds?.maxRows !== null ? Number(candidate.volumeBounds.maxRows) : null,
  };
  contract.baselineDistribution = candidate.baselineDistribution || null;
  contract.columns = normalizeColumns(candidate.columns);
  contract.rules = normalizeRules(candidate.rules);
  contract.version += 1;
  contract.updatedAt = new Date().toISOString();
  contract.contractVersionSha256 = computeContractVersionSha256(contract);

  store.appendAudit({
    action: 'contract.updated',
    actor,
    resourceType: 'contract',
    resourceId: contract.datasetKey,
    details: {
      version: contract.version,
      contractVersionSha256: contract.contractVersionSha256,
      breakingSchemaChanges: schemaDiff.breakingCount,
    },
  });
  store.save();
  return { contract, schemaDiff, lint };
}

function exportOdcsYaml(contract) {
  const lines = [
    'apiVersion: v3.0.1',
    'kind: DataContract',
    `id: ${contract.id}`,
    `name: ${JSON.stringify(contract.name)}`,
    `datasetKey: ${contract.datasetKey}`,
    `version: "${contract.version}.0.0"`,
    `contractVersionSha256: "${contract.contractVersionSha256}"`,
    `domain: ${contract.domain}`,
    `tier: ${contract.tier}`,
    `warehouse: ${JSON.stringify(contract.warehouse)}`,
    'owner:',
    `  name: ${JSON.stringify(contract.ownerName)}`,
    `  email: ${JSON.stringify(contract.ownerEmail)}`,
    'sla:',
    `  freshnessMinutes: ${contract.freshnessSlaMinutes}`,
    `  psiThreshold: ${contract.psiThreshold}`,
    `  volumeZThreshold: ${contract.volumeZThreshold}`,
    'schema:',
  ];
  for (const col of contract.columns) {
    lines.push(`  - name: ${col.name}`);
    lines.push(`    type: ${col.type}`);
    lines.push(`    nullable: ${col.nullable}`);
    lines.push(`    primaryKey: ${col.primaryKey}`);
    lines.push(`    pii: ${col.pii}`);
    lines.push(`    masked: ${col.masked}`);
  }
  lines.push('qualityRules:');
  for (const r of contract.rules) {
    lines.push(`  - id: ${r.id}`);
    lines.push(`    type: ${r.type}`);
    lines.push(`    severity: ${r.severity}`);
    if (r.column) lines.push(`    column: ${r.column}`);
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  VALID_TIERS,
  VALID_COLUMN_TYPES,
  VALID_PII_TAGS,
  VALID_RULE_TYPES,
  lintContract,
  computeContractVersionSha256,
  diffSchemas,
  createContract,
  updateContract,
  exportOdcsYaml,
};
