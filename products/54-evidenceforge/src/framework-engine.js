'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  parseIsoTimestampMs,
} = require('./security');
const { normalizeActor } = require('./store');

const FRAMEWORK_CATALOG = Object.freeze({
  SOC2: {
    code: 'SOC2',
    name: 'SOC 2 Type II (AICPA Trust Services Criteria)',
    version: '2017/2022',
    authority: 'AICPA',
    domains: ['CC1', 'CC2', 'CC3', 'CC5', 'CC6', 'CC7', 'CC8', 'CC9', 'A1'],
  },
  ISO27001: {
    code: 'ISO27001',
    name: 'ISO/IEC 27001:2022 Annex A',
    version: '2022',
    authority: 'ISO/IEC',
    domains: ['A.5', 'A.6', 'A.7', 'A.8'],
  },
  HIPAA: {
    code: 'HIPAA',
    name: 'HIPAA Security Rule (45 CFR Part 164)',
    version: '2013 Omnibus',
    authority: 'HHS OCR',
    domains: ['164.308', '164.310', '164.312'],
  },
  PCI_DSS_4: {
    code: 'PCI_DSS_4',
    name: 'PCI-DSS v4.0.1',
    version: '4.0.1',
    authority: 'PCI SSC',
    domains: ['REQ2', 'REQ3', 'REQ7', 'REQ8', 'REQ10', 'REQ11', 'REQ12'],
  },
});

const SUPPORTED_OPERATORS = new Set([
  'eq',
  'neq',
  'gte',
  'lte',
  'gt',
  'lt',
  'in',
  'exists',
  'all_match',
  'none_match',
  'min_ratio',
  'max_count',
  'max_age_hours',
]);

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);
const VALID_EVIDENCE_TYPES = new Set(['automated_test', 'manual_upload', 'dual_evidence']);
const VALID_WINDOW_TYPES = new Set(['type1_point_in_time', 'type2_observation']);

function lintAssertionRules(rules = []) {
  const issues = [];
  if (!Array.isArray(rules)) {
    issues.push({
      severity: 'error',
      code: 'RULES_NOT_ARRAY',
      message: 'assertionRules must be an array of declarative assertion objects',
    });
    return { valid: false, errors: issues, warnings: [] };
  }
  const seenIds = new Set();
  for (let i = 0; i < rules.length; i += 1) {
    const r = rules[i];
    if (!r || typeof r !== 'object') {
      issues.push({ severity: 'error', code: 'INVALID_RULE_OBJECT', message: `Rule[${i}] must be an object` });
      continue;
    }
    const rid = String(r.id || `rule_${i + 1}`).trim();
    if (seenIds.has(rid)) {
      issues.push({ severity: 'error', code: 'DUPLICATE_RULE_ID', message: `Duplicate rule id '${rid}'` });
    }
    seenIds.add(rid);

    if (!r.field || typeof r.field !== 'string' || !/^[a-zA-Z0-9_.-]{1,120}$/.test(r.field)) {
      issues.push({
        severity: 'error',
        code: 'INVALID_RULE_FIELD',
        message: `Rule '${rid}' has an invalid or missing dot-path field`,
      });
    }
    if (!SUPPORTED_OPERATORS.has(r.operator)) {
      issues.push({
        severity: 'error',
        code: 'UNSUPPORTED_OPERATOR',
        message: `Rule '${rid}' uses unsupported operator '${r.operator}'`,
      });
    }
    if (['all_match', 'none_match', 'min_ratio', 'max_count'].includes(r.operator)) {
      if (!r.itemField || typeof r.itemField !== 'string' || !/^[a-zA-Z0-9_.-]{1,120}$/.test(r.itemField)) {
        issues.push({
          severity: 'error',
          code: 'MISSING_ITEM_FIELD',
          message: `Collection operator '${r.operator}' on rule '${rid}' requires a valid itemField`,
        });
      }
      if (r.operator === 'min_ratio') {
        const ratio = Number(r.minRatio);
        if (!Number.isFinite(ratio) || ratio <= 0 || ratio > 1) {
          issues.push({
            severity: 'error',
            code: 'INVALID_MIN_RATIO',
            message: `Rule '${rid}' minRatio must be a number in (0, 1]`,
          });
        }
      }
      if (r.operator === 'max_count') {
        const mc = Number(r.maxCount);
        if (!Number.isFinite(mc) || mc < 0) {
          issues.push({
            severity: 'error',
            code: 'INVALID_MAX_COUNT',
            message: `Rule '${rid}' maxCount must be >= 0`,
          });
        }
      }
    }
    if (r.operator === 'max_age_hours') {
      const hrs = Number(r.value);
      if (!Number.isFinite(hrs) || hrs <= 0) {
        issues.push({
          severity: 'error',
          code: 'INVALID_MAX_AGE_HOURS',
          message: `Rule '${rid}' max_age_hours requires a positive numeric value`,
        });
      }
    }
    if (r.operator === 'in' && (!Array.isArray(r.value) || r.value.length === 0)) {
      issues.push({
        severity: 'error',
        code: 'INVALID_IN_LIST',
        message: `Rule '${rid}' operator 'in' requires a non-empty array value`,
      });
    }
    const rawStr = JSON.stringify(r);
    if (/\b(?:eval|Function|require|process|child_process)\b/.test(rawStr)) {
      issues.push({
        severity: 'error',
        code: 'FORBIDDEN_EVAL_TOKEN',
        message: `Rule '${rid}' contains forbidden executable token (zero-eval policy)`,
      });
    }
  }
  const errors = issues.filter((i) => i.severity === 'error');
  const warnings = issues.filter((i) => i.severity === 'warning');
  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

function normalizeFrameworkMappings(mappings = []) {
  if (!Array.isArray(mappings) || mappings.length === 0) {
    const err = new Error('At least one frameworkMapping ({ framework, criterion }) is required');
    err.statusCode = 400;
    err.code = 'MISSING_FRAMEWORK_MAPPINGS';
    throw err;
  }
  const normalized = [];
  const seen = new Set();
  for (const m of mappings) {
    const fw = String(m.framework || '').trim().toUpperCase();
    const criterion = String(m.criterion || '').trim();
    if (!FRAMEWORK_CATALOG[fw]) {
      const err = new Error(`Unsupported framework '${fw}'`);
      err.statusCode = 400;
      err.code = 'UNSUPPORTED_FRAMEWORK';
      throw err;
    }
    if (!criterion) {
      const err = new Error(`Missing criterion for framework '${fw}'`);
      err.statusCode = 400;
      err.code = 'MISSING_CRITERION';
      throw err;
    }
    const key = `${fw}:${criterion}`;
    if (seen.has(key)) continue;
    seen.add(key);
    normalized.push({
      framework: fw,
      criterion,
      title: String(m.title || `${fw} ${criterion}`).trim(),
    });
  }
  return normalized;
}

function computeRuleVersionSha256(controlSpec) {
  return sha256Hex(
    canonicalJson({
      controlCode: controlSpec.controlCode,
      frameworkMappings: controlSpec.frameworkMappings,
      frequencyDays: controlSpec.frequencyDays,
      evidenceType: controlSpec.evidenceType,
      assertionRules: controlSpec.assertionRules,
    })
  );
}

function createControl(store, input, actor = 'system') {
  const controlCode = String(input.controlCode || '').trim().toUpperCase();
  if (!/^[A-Z0-9][A-Z0-9_-]{1,31}$/.test(controlCode)) {
    const err = new Error('controlCode must match ^[A-Z0-9][A-Z0-9_-]{1,31}$');
    err.statusCode = 400;
    err.code = 'INVALID_CONTROL_CODE';
    throw err;
  }
  if (store.state.controls.some((c) => c.controlCode === controlCode)) {
    const err = new Error(`Control '${controlCode}' already exists`);
    err.statusCode = 409;
    err.code = 'CONTROL_ALREADY_EXISTS';
    throw err;
  }

  const title = String(input.title || '').trim();
  if (!title) {
    const err = new Error('Control title is required');
    err.statusCode = 400;
    err.code = 'MISSING_TITLE';
    throw err;
  }

  const frameworkMappings = normalizeFrameworkMappings(input.frameworkMappings);
  const severity = VALID_SEVERITIES.has(input.severity) ? input.severity : 'high';
  const evidenceType = VALID_EVIDENCE_TYPES.has(input.evidenceType) ? input.evidenceType : 'automated_test';
  const frequencyDays = Math.max(1, Math.min(365, Math.round(Number(input.frequencyDays) || 30)));
  const assertionRules = Array.isArray(input.assertionRules) ? sanitizeObject(input.assertionRules) : [];

  if (evidenceType !== 'manual_upload' && assertionRules.length === 0) {
    const err = new Error('Automated or dual_evidence controls require at least one assertion rule');
    err.statusCode = 400;
    err.code = 'MISSING_ASSERTION_RULES';
    throw err;
  }

  const lint = lintAssertionRules(assertionRules);
  if (!lint.valid) {
    const err = new Error(`Assertion rule lint failed: ${lint.errors.map((e) => e.message).join('; ')}`);
    err.statusCode = 409;
    err.code = 'ASSERTION_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }

  const nowIso = new Date().toISOString();
  const domain = String(input.domain || frameworkMappings[0].criterion.split('.')[0] || 'GENERAL').toUpperCase();
  const control = {
    id: randomId('ctrl_', 8),
    controlCode,
    title,
    description: String(input.description || '').trim(),
    domain,
    severity,
    evidenceType,
    collectorSource: String(input.collectorSource || 'custom_json').trim(),
    frequencyDays,
    ownerEmail: String(input.ownerEmail || 'security-ops@meridian.local').trim().toLowerCase(),
    frameworkMappings,
    assertionRules,
    version: 1,
    ruleVersionSha256: '',
    status: 'untested',
    lastTestedAt: null,
    lastPassedAt: null,
    lastEvidenceAt: null,
    nextDueAt: nowIso,
    consecutiveFailures: 0,
    lastTestRunId: null,
    activeExceptionId: null,
    active: true,
    createdBy: normalizeActor(actor),
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  control.ruleVersionSha256 = computeRuleVersionSha256(control);

  store.state.controls.push(control);
  store.appendAudit('control.created', actor, {
    controlId: control.id,
    controlCode: control.controlCode,
    severity: control.severity,
    frameworks: [...new Set(frameworkMappings.map((m) => m.framework))],
    ruleVersionSha256: control.ruleVersionSha256,
  });
  store.save();
  return control;
}

function updateControlRules(store, controlId, patch = {}, actor = 'system') {
  const control = store.state.controls.find((c) => c.id === controlId || c.controlCode === controlId);
  if (!control) {
    const err = new Error('Control not found');
    err.statusCode = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  const nextRules = patch.assertionRules !== undefined ? sanitizeObject(patch.assertionRules) : control.assertionRules;
  const lint = lintAssertionRules(nextRules);
  if (!lint.valid) {
    const err = new Error(`Assertion rule lint failed: ${lint.errors.map((e) => e.message).join('; ')}`);
    err.statusCode = 409;
    err.code = 'ASSERTION_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }
  if (patch.frameworkMappings !== undefined) {
    control.frameworkMappings = normalizeFrameworkMappings(patch.frameworkMappings);
  }
  if (patch.title) control.title = String(patch.title).trim();
  if (patch.description !== undefined) control.description = String(patch.description).trim();
  if (patch.severity && VALID_SEVERITIES.has(patch.severity)) control.severity = patch.severity;
  if (patch.frequencyDays !== undefined) {
    control.frequencyDays = Math.max(1, Math.min(365, Math.round(Number(patch.frequencyDays) || control.frequencyDays)));
  }
  if (patch.ownerEmail) control.ownerEmail = String(patch.ownerEmail).trim().toLowerCase();
  if (patch.assertionRules !== undefined) control.assertionRules = nextRules;

  control.version += 1;
  control.ruleVersionSha256 = computeRuleVersionSha256(control);
  control.updatedAt = new Date().toISOString();

  store.appendAudit('control.updated', actor, {
    controlId: control.id,
    controlCode: control.controlCode,
    version: control.version,
    ruleVersionSha256: control.ruleVersionSha256,
  });
  store.save();
  return control;
}

function createAuditWindow(store, input, actor = 'system') {
  const name = String(input.name || '').trim();
  const framework = String(input.framework || '').trim().toUpperCase();
  if (!name) {
    const err = new Error('Audit window name is required');
    err.statusCode = 400;
    err.code = 'MISSING_NAME';
    throw err;
  }
  if (!FRAMEWORK_CATALOG[framework]) {
    const err = new Error(`Unsupported framework '${framework}'`);
    err.statusCode = 400;
    err.code = 'UNSUPPORTED_FRAMEWORK';
    throw err;
  }
  const windowType = VALID_WINDOW_TYPES.has(input.windowType) ? input.windowType : 'type2_observation';
  const startMs = parseIsoTimestampMs(input.periodStart);
  const endMs = parseIsoTimestampMs(input.periodEnd);
  if (!startMs || !endMs || endMs <= startMs) {
    const err = new Error('Valid periodStart and periodEnd (periodEnd > periodStart) are required');
    err.statusCode = 400;
    err.code = 'INVALID_AUDIT_PERIOD';
    throw err;
  }
  const nowIso = new Date().toISOString();
  const win = {
    id: randomId('win_', 8),
    name,
    framework,
    windowType,
    auditorFirm: String(input.auditorFirm || 'Independent CPA Audit LLP').trim(),
    leadAuditorEmail: String(input.leadAuditorEmail || 'auditor@cpa-firm.local').trim().toLowerCase(),
    periodStart: new Date(startMs).toISOString(),
    periodEnd: new Date(endMs).toISOString(),
    status: ['planned', 'active', 'fieldwork', 'completed'].includes(input.status) ? input.status : 'active',
    createdBy: normalizeActor(actor),
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  store.state.auditWindows.push(win);
  store.appendAudit('audit_window.created', actor, {
    windowId: win.id,
    name: win.name,
    framework: win.framework,
    windowType: win.windowType,
    periodStart: win.periodStart,
    periodEnd: win.periodEnd,
  });
  store.save();
  return win;
}

function getControlsForFramework(store, frameworkCode) {
  const fw = String(frameworkCode || '').trim().toUpperCase();
  return (store.state.controls || []).filter(
    (c) => c.active !== false && Array.isArray(c.frameworkMappings) && c.frameworkMappings.some((m) => m.framework === fw)
  );
}

function buildFrameworkCrosswalk(store) {
  const frameworks = Object.values(FRAMEWORK_CATALOG).map((fw) => {
    const mappedControls = getControlsForFramework(store, fw.code);
    const criteriaMap = {};
    for (const c of mappedControls) {
      for (const m of c.frameworkMappings) {
        if (m.framework !== fw.code) continue;
        if (!criteriaMap[m.criterion]) {
          criteriaMap[m.criterion] = { criterion: m.criterion, title: m.title, controls: [] };
        }
        criteriaMap[m.criterion].controls.push({
          id: c.id,
          controlCode: c.controlCode,
          title: c.title,
          severity: c.severity,
          status: c.status,
        });
      }
    }
    return {
      ...fw,
      controlCount: mappedControls.length,
      criteriaCount: Object.keys(criteriaMap).length,
      criteria: Object.values(criteriaMap).sort((a, b) => a.criterion.localeCompare(b.criterion)),
    };
  });
  return frameworks;
}

module.exports = {
  FRAMEWORK_CATALOG,
  SUPPORTED_OPERATORS,
  lintAssertionRules,
  computeRuleVersionSha256,
  createControl,
  updateControlRules,
  createAuditWindow,
  getControlsForFramework,
  buildFrameworkCrosswalk,
};
