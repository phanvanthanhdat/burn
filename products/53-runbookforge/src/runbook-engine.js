'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  normalizeSlug,
  extractTemplatePlaceholders,
  signCertificate,
} = require('./security');
const { normalizeActor } = require('./store');

const VALID_CATEGORIES = new Set([
  'incident_response',
  'database_failover',
  'security_containment',
  'disaster_recovery',
  'deployment_rollback',
  'break_glass',
]);

const VALID_STEP_KINDS = new Set([
  'diagnostic',
  'mitigation',
  'communication',
  'verification',
  'break_glass_mutation',
  'rollback',
]);

const VALID_BLAST_RADIUS = new Set(['low', 'medium', 'high', 'critical']);

const VALID_ENVIRONMENTS = new Set(['prod', 'staging', 'dev', 'dr']);

const VALID_SEVERITIES = new Set(['sev1', 'sev2', 'sev3', 'sev4']);

const DANGEROUS_COMMAND_RULES = [
  {
    code: 'DANGEROUS_RM_RF',
    severity: 'error',
    re: /\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+\/(?:\s|$|\*)/i,
    message: 'Unscoped recursive deletion on root filesystem detected (rm -rf /)',
  },
  {
    code: 'DANGEROUS_DROP_DB',
    severity: 'error',
    re: /\b(?:DROP\s+DATABASE|DROP\s+SCHEMA\s+public|TRUNCATE\s+TABLE)\b/i,
    message: 'Irreversible destructive SQL statement detected (DROP DATABASE / TRUNCATE)',
  },
  {
    code: 'DANGEROUS_K8S_NS_DELETE',
    severity: 'error',
    re: /\bkubectl\s+delete\s+(?:ns|namespace)\b/i,
    message: 'Cluster-wide Kubernetes namespace deletion detected',
  },
  {
    code: 'HARDCODED_SECRET_IN_STEP',
    severity: 'error',
    re: /\b(?:sk_live_|rk_live_|AKIA[0-9A-Z]{16}|ghp_[0-9A-Za-z]{20,}|xox[baprs]-[0-9A-Za-z-]{16,})/,
    message: 'Hardcoded production credential/token found in runbook command template',
  },
  {
    code: 'CURL_PIPE_SHELL',
    severity: 'error',
    re: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:bash|sh|zsh)\b/i,
    message: 'Remote script piped directly into shell (curl|sh) is forbidden in runbooks',
  },
];

function computeRunbookVersionHash(spec) {
  const canonicalPayload = {
    title: spec.title,
    serviceId: spec.serviceId,
    category: spec.category,
    severityLevels: [...(spec.severityLevels || [])].sort(),
    environments: [...(spec.environments || [])].sort(),
    parameters: (spec.parameters || []).map((p) => ({
      name: p.name,
      type: p.type,
      required: Boolean(p.required),
      defaultValue: p.defaultValue ?? null,
      enumValues: Array.isArray(p.enumValues) ? [...p.enumValues] : [],
    })),
    steps: (spec.steps || []).map((s) => ({
      id: s.id,
      order: s.order,
      title: s.title,
      kind: s.kind,
      commandTemplate: s.commandTemplate || '',
      expectedOutput: s.expectedOutput || '',
      timeoutSec: s.timeoutSec,
      blastRadius: s.blastRadius,
      requiresDualControl: Boolean(s.requiresDualControl),
      rollbackStepId: s.rollbackStepId || null,
      checklistItems: Array.isArray(s.checklistItems) ? [...s.checklistItems] : [],
    })),
  };
  return sha256Hex(canonicalJson(canonicalPayload));
}

function normalizeParameters(rawParams) {
  if (!Array.isArray(rawParams)) return [];
  const seen = new Set();
  const out = [];
  for (const p of rawParams) {
    if (!p || typeof p !== 'object') continue;
    const name = String(p.name || '').trim();
    if (!name || !/^[a-zA-Z0-9_.-]{1,64}$/.test(name) || seen.has(name)) continue;
    seen.add(name);
    const type = ['string', 'number', 'enum', 'boolean', 'identifier'].includes(p.type) ? p.type : 'string';
    out.push({
      name,
      label: String(p.label || name).trim(),
      type,
      required: Boolean(p.required),
      defaultValue: p.defaultValue !== undefined && p.defaultValue !== null ? String(p.defaultValue) : null,
      enumValues: Array.isArray(p.enumValues) ? p.enumValues.map(String) : [],
    });
  }
  return out;
}

function normalizeSteps(rawSteps, environments = ['prod'], enforceProdDualControl = true) {
  if (!Array.isArray(rawSteps)) return [];
  const hasProd = environments.includes('prod');
  const out = [];
  const usedIds = new Set();
  for (let i = 0; i < rawSteps.length; i += 1) {
    const raw = rawSteps[i];
    if (!raw || typeof raw !== 'object') continue;
    let id = String(raw.id || `step_${i + 1}`).trim();
    if (usedIds.has(id)) id = `step_${i + 1}_${i}`;
    usedIds.add(id);

    const kind = VALID_STEP_KINDS.has(raw.kind) ? raw.kind : 'diagnostic';
    const blastRadius = VALID_BLAST_RADIUS.has(raw.blastRadius) ? raw.blastRadius : 'low';
    const autoDualControl =
      enforceProdDualControl &&
      hasProd &&
      (kind === 'break_glass_mutation' || blastRadius === 'critical');

    out.push({
      id,
      order: i + 1,
      title: String(raw.title || `Step ${i + 1}`).trim(),
      description: String(raw.description || '').trim(),
      kind,
      commandTemplate: String(raw.commandTemplate || '').trim(),
      expectedOutput: String(raw.expectedOutput || '').trim(),
      timeoutSec: Math.max(10, Math.min(7200, Number(raw.timeoutSec) || 300)),
      blastRadius,
      requiresDualControl: Boolean(raw.requiresDualControl) || autoDualControl,
      rollbackStepId: raw.rollbackStepId ? String(raw.rollbackStepId).trim() : null,
      checklistItems: Array.isArray(raw.checklistItems)
        ? raw.checklistItems.map((c) => String(c).trim()).filter(Boolean)
        : [],
    });
  }
  return out;
}

function lintRunbookDefinition(def) {
  const errors = [];
  const warnings = [];
  const steps = Array.isArray(def.steps) ? def.steps : [];
  const params = Array.isArray(def.parameters) ? def.parameters : [];
  const environments = Array.isArray(def.environments) ? def.environments : ['prod'];
  const hasProd = environments.includes('prod');
  const declaredParamNames = new Set(params.map((p) => p.name));
  const stepIds = new Set(steps.map((s) => s.id));
  const usedParamNames = new Set();

  if (steps.length === 0) {
    errors.push({
      code: 'EMPTY_RUNBOOK_STEPS',
      severity: 'error',
      stepId: null,
      message: 'Runbook must define at least one executable or operational step',
    });
  }

  for (const step of steps) {
    const cmd = String(step.commandTemplate || '');
    for (const rule of DANGEROUS_COMMAND_RULES) {
      if (rule.re.test(cmd)) {
        errors.push({
          code: rule.code,
          severity: rule.severity,
          stepId: step.id,
          message: `${rule.message} (step: ${step.id})`,
        });
      }
    }

    const placeholders = extractTemplatePlaceholders(cmd);
    for (const ph of placeholders) {
      usedParamNames.add(ph);
      if (!declaredParamNames.has(ph)) {
        errors.push({
          code: 'UNDECLARED_TEMPLATE_PARAM',
          severity: 'error',
          stepId: step.id,
          message: `Placeholder {{${ph}}} in step '${step.id}' is not declared in runbook parameters`,
        });
      }
    }

    if (step.rollbackStepId && !stepIds.has(step.rollbackStepId)) {
      errors.push({
        code: 'INVALID_ROLLBACK_REFERENCE',
        severity: 'error',
        stepId: step.id,
        message: `Step '${step.id}' references non-existent rollbackStepId '${step.rollbackStepId}'`,
      });
    }

    if (
      hasProd &&
      (step.kind === 'break_glass_mutation' || step.blastRadius === 'critical') &&
      !step.requiresDualControl
    ) {
      errors.push({
        code: 'MISSING_DUAL_CONTROL_GUARD',
        severity: 'error',
        stepId: step.id,
        message: `Production critical/break-glass step '${step.id}' must require dual-control approval`,
      });
    }

    if ((step.blastRadius === 'high' || step.blastRadius === 'critical') && !step.rollbackStepId && step.kind !== 'rollback') {
      warnings.push({
        code: 'MISSING_ROLLBACK_STEP',
        severity: 'warning',
        stepId: step.id,
        message: `High/critical blast-radius step '${step.id}' has no linked rollbackStepId`,
      });
    }

    if (cmd && !step.expectedOutput) {
      warnings.push({
        code: 'MISSING_EXPECTED_OUTPUT',
        severity: 'warning',
        stepId: step.id,
        message: `Step '${step.id}' defines a command without expectedOutput verification criteria`,
      });
    }
  }

  for (const p of params) {
    if (!usedParamNames.has(p.name)) {
      warnings.push({
        code: 'UNUSED_PARAMETER',
        severity: 'warning',
        stepId: null,
        message: `Declared parameter '${p.name}' is not referenced in any step template`,
      });
    }
  }

  const hasVerificationStep = steps.some((s) => s.kind === 'verification');
  if (steps.length > 0 && !hasVerificationStep) {
    warnings.push({
      code: 'NO_VERIFICATION_STEP',
      severity: 'warning',
      stepId: null,
      message: 'Runbook has no post-mitigation verification step (kind: verification)',
    });
  }

  const penalty = errors.length * 25 + warnings.length * 6;
  const safetyScore = Math.max(0, 100 - penalty);

  return {
    passed: errors.length === 0,
    safetyScore,
    errorCount: errors.length,
    warningCount: warnings.length,
    errors,
    warnings,
  };
}

function registerService(store, input, actor = 'system') {
  const name = String(input.name || '').trim();
  const slug = normalizeSlug(input.slug || name);
  if (!name || !slug) {
    const err = new Error('Service name and valid slug are required');
    err.statusCode = 400;
    err.code = 'INVALID_SERVICE';
    throw err;
  }
  if (store.state.services.some((s) => s.slug === slug)) {
    const err = new Error(`Service with slug '${slug}' already exists`);
    err.statusCode = 409;
    err.code = 'SERVICE_ALREADY_EXISTS';
    throw err;
  }
  const tier = ['tier0', 'tier1', 'tier2', 'tier3'].includes(input.tier) ? input.tier : 'tier1';
  const nowIso = new Date().toISOString();
  const service = {
    id: randomId('svc_', 8),
    slug,
    name,
    tier,
    team: String(input.team || 'platform-sre').trim(),
    ownerEmail: String(input.ownerEmail || 'sre-oncall@vanguardpay.io').trim(),
    environments: Array.isArray(input.environments) && input.environments.length > 0
      ? input.environments.map((e) => String(e).toLowerCase()).filter((e) => VALID_ENVIRONMENTS.has(e))
      : ['prod', 'staging'],
    rtoMinutes: Math.max(1, Number(input.rtoMinutes) || (tier === 'tier0' ? 15 : 60)),
    createdBy: normalizeActor(actor),
    createdAt: nowIso,
  };
  store.state.services.push(service);
  store.appendAudit('service.registered', actor, {
    serviceId: service.id,
    slug: service.slug,
    tier: service.tier,
  });
  store.save();
  return service;
}

function createRunbook(store, input, actor = 'system') {
  const title = String(input.title || '').trim();
  if (!title) {
    const err = new Error('Runbook title is required');
    err.statusCode = 400;
    err.code = 'INVALID_RUNBOOK';
    throw err;
  }
  const service = store.state.services.find(
    (s) => s.id === input.serviceId || s.slug === input.serviceId
  );
  if (!service) {
    const err = new Error(`Target service '${input.serviceId || ''}' not found`);
    err.statusCode = 404;
    err.code = 'SERVICE_NOT_FOUND';
    throw err;
  }

  const slug = normalizeSlug(input.slug || title);
  if (store.state.runbooks.some((r) => r.slug === slug)) {
    const err = new Error(`Runbook slug '${slug}' already exists`);
    err.statusCode = 409;
    err.code = 'RUNBOOK_SLUG_EXISTS';
    throw err;
  }

  const category = VALID_CATEGORIES.has(input.category) ? input.category : 'incident_response';
  const environments = Array.isArray(input.environments) && input.environments.length > 0
    ? input.environments.map((e) => String(e).toLowerCase()).filter((e) => VALID_ENVIRONMENTS.has(e))
    : ['prod'];
  const severityLevels = Array.isArray(input.severityLevels) && input.severityLevels.length > 0
    ? input.severityLevels.map((s) => String(s).toLowerCase()).filter((s) => VALID_SEVERITIES.has(s))
    : ['sev1', 'sev2'];

  const parameters = normalizeParameters(input.parameters);
  const steps = normalizeSteps(
    input.steps,
    environments,
    Boolean(store.state.workspace.requireDualControlForProdCritical)
  );

  const lint = lintRunbookDefinition({ title, parameters, steps, environments });
  const nowIso = new Date().toISOString();
  const reviewCadenceDays = Math.max(7, Math.min(365, Number(input.reviewCadenceDays) || store.state.workspace.defaultReviewCadenceDays || 90));
  const versionSha256 = computeRunbookVersionHash({
    title,
    serviceId: service.id,
    category,
    severityLevels,
    environments,
    parameters,
    steps,
  });

  const requestedStatus = input.status === 'published' ? 'published' : 'draft';
  if (requestedStatus === 'published' && !lint.passed) {
    const err = new Error(`Cannot publish runbook with ${lint.errorCount} static safety lint error(s)`);
    err.statusCode = 409;
    err.code = 'RUNBOOK_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }

  const lastVerifiedAt = input.lastVerifiedAt || (requestedStatus === 'published' ? nowIso : null);
  const nextReviewDueAt = lastVerifiedAt
    ? new Date(Date.parse(lastVerifiedAt) + reviewCadenceDays * 86400 * 1000).toISOString()
    : null;

  const versionRecord = {
    version: 1,
    versionSha256,
    title,
    category,
    severityLevels,
    environments,
    parameters,
    steps,
    lint,
    changelog: String(input.changelog || 'Initial runbook definition').trim(),
    createdBy: normalizeActor(actor),
    createdAt: nowIso,
  };

  const runbook = {
    id: randomId('rb_', 8),
    slug,
    title,
    description: String(input.description || '').trim(),
    serviceId: service.id,
    serviceSlug: service.slug,
    serviceName: service.name,
    category,
    severityLevels,
    environments,
    ownerEmail: String(input.ownerEmail || service.ownerEmail).trim(),
    reviewCadenceDays,
    status: requestedStatus,
    currentVersion: 1,
    currentVersionSha256: versionSha256,
    parameters,
    steps,
    lint,
    lastVerifiedAt,
    nextReviewDueAt,
    versions: [versionRecord],
    createdBy: normalizeActor(actor),
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  store.state.runbooks.unshift(runbook);
  store.appendAudit('runbook.created', actor, {
    runbookId: runbook.id,
    slug: runbook.slug,
    serviceId: service.id,
    version: 1,
    versionSha256,
    status: runbook.status,
    safetyScore: lint.safetyScore,
  });
  store.save();
  return runbook;
}

function updateRunbookVersion(store, runbookId, input, actor = 'system') {
  const rb = store.state.runbooks.find((r) => r.id === runbookId || r.slug === runbookId);
  if (!rb) {
    const err = new Error('Runbook not found');
    err.statusCode = 404;
    err.code = 'RUNBOOK_NOT_FOUND';
    throw err;
  }

  const title = input.title ? String(input.title).trim() : rb.title;
  const category = input.category && VALID_CATEGORIES.has(input.category) ? input.category : rb.category;
  const environments = Array.isArray(input.environments) && input.environments.length > 0
    ? input.environments.map((e) => String(e).toLowerCase()).filter((e) => VALID_ENVIRONMENTS.has(e))
    : rb.environments;
  const severityLevels = Array.isArray(input.severityLevels) && input.severityLevels.length > 0
    ? input.severityLevels.map((s) => String(s).toLowerCase()).filter((s) => VALID_SEVERITIES.has(s))
    : rb.severityLevels;
  const parameters = input.parameters !== undefined ? normalizeParameters(input.parameters) : rb.parameters;
  const steps = input.steps !== undefined
    ? normalizeSteps(input.steps, environments, Boolean(store.state.workspace.requireDualControlForProdCritical))
    : rb.steps;

  const lint = lintRunbookDefinition({ title, parameters, steps, environments });
  const targetStatus = input.status === 'published'
    ? 'published'
    : input.status === 'deprecated'
      ? 'deprecated'
      : input.status === 'draft'
        ? 'draft'
        : rb.status;

  if (targetStatus === 'published' && !lint.passed) {
    const err = new Error(`Cannot publish runbook revision with ${lint.errorCount} static safety lint error(s)`);
    err.statusCode = 409;
    err.code = 'RUNBOOK_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }

  const nextVersion = rb.currentVersion + 1;
  const versionSha256 = computeRunbookVersionHash({
    title,
    serviceId: rb.serviceId,
    category,
    severityLevels,
    environments,
    parameters,
    steps,
  });
  const nowIso = new Date().toISOString();

  const versionRecord = {
    version: nextVersion,
    versionSha256,
    title,
    category,
    severityLevels,
    environments,
    parameters,
    steps,
    lint,
    changelog: String(input.changelog || `Revision v${nextVersion}`).trim(),
    createdBy: normalizeActor(actor),
    createdAt: nowIso,
  };

  rb.title = title;
  if (input.description !== undefined) rb.description = String(input.description || '').trim();
  if (input.ownerEmail) rb.ownerEmail = String(input.ownerEmail).trim();
  if (input.reviewCadenceDays) {
    rb.reviewCadenceDays = Math.max(7, Math.min(365, Number(input.reviewCadenceDays)));
  }
  rb.category = category;
  rb.environments = environments;
  rb.severityLevels = severityLevels;
  rb.parameters = parameters;
  rb.steps = steps;
  rb.lint = lint;
  rb.status = targetStatus;
  rb.currentVersion = nextVersion;
  rb.currentVersionSha256 = versionSha256;
  rb.updatedAt = nowIso;
  rb.versions.push(versionRecord);

  store.appendAudit('runbook.version_created', actor, {
    runbookId: rb.id,
    version: nextVersion,
    versionSha256,
    status: rb.status,
    safetyScore: lint.safetyScore,
  });
  store.save();
  return rb;
}

function publishRunbook(store, runbookId, actor = 'system') {
  const rb = store.state.runbooks.find((r) => r.id === runbookId || r.slug === runbookId);
  if (!rb) {
    const err = new Error('Runbook not found');
    err.statusCode = 404;
    err.code = 'RUNBOOK_NOT_FOUND';
    throw err;
  }
  const lint = lintRunbookDefinition(rb);
  rb.lint = lint;
  if (!lint.passed) {
    const err = new Error(`Runbook failed static safety lint (${lint.errorCount} errors)`);
    err.statusCode = 409;
    err.code = 'RUNBOOK_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }
  const nowIso = new Date().toISOString();
  rb.status = 'published';
  if (!rb.lastVerifiedAt) {
    rb.lastVerifiedAt = nowIso;
    rb.nextReviewDueAt = new Date(Date.now() + rb.reviewCadenceDays * 86400 * 1000).toISOString();
  }
  rb.updatedAt = nowIso;
  store.appendAudit('runbook.published', actor, {
    runbookId: rb.id,
    version: rb.currentVersion,
    versionSha256: rb.currentVersionSha256,
  });
  store.save();
  return rb;
}

function verifyRunbookFreshness(store, runbookId, input = {}, actor = 'system') {
  const rb = store.state.runbooks.find((r) => r.id === runbookId || r.slug === runbookId);
  if (!rb) {
    const err = new Error('Runbook not found');
    err.statusCode = 404;
    err.code = 'RUNBOOK_NOT_FOUND';
    throw err;
  }
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const drillMode = ['tabletop_walkthrough', 'staging_dry_run', 'prod_incident_validated', 'peer_review'].includes(input.drillMode)
    ? input.drillMode
    : 'tabletop_walkthrough';
  const notes = String(input.notes || 'Verified command templates, permissions, and rollback procedures').trim();
  const nextReviewDueAt = new Date(nowMs + rb.reviewCadenceDays * 86400 * 1000).toISOString();

  rb.lastVerifiedAt = nowIso;
  rb.nextReviewDueAt = nextReviewDueAt;
  rb.updatedAt = nowIso;

  const signingKey = store.getActiveSigningKey();
  const cert = signCertificate(
    'RFDR1',
    {
      workspaceId: store.state.workspace.id,
      runbookId: rb.id,
      runbookSlug: rb.slug,
      serviceId: rb.serviceId,
      runbookVersion: rb.currentVersion,
      runbookVersionSha256: rb.currentVersionSha256,
      drillMode,
      verifiedBy: normalizeActor(actor),
      verifiedAt: nowIso,
      nextReviewDueAt,
      notes,
    },
    signingKey
  );

  const drillRecord = {
    id: randomId('drl_', 8),
    runbookId: rb.id,
    runbookSlug: rb.slug,
    runbookVersion: rb.currentVersion,
    runbookVersionSha256: rb.currentVersionSha256,
    drillMode,
    notes,
    verifiedBy: normalizeActor(actor),
    verifiedAt: nowIso,
    nextReviewDueAt,
    certificateId: cert.certId,
  };

  store.state.drills.unshift(drillRecord);
  store.state.certificates.unshift(cert);
  store.appendAudit('runbook.freshness_verified', actor, {
    runbookId: rb.id,
    version: rb.currentVersion,
    drillMode,
    nextReviewDueAt,
    certificateId: cert.certId,
  });
  store.save();

  return {
    runbook: rb,
    drill: drillRecord,
    certificate: cert,
  };
}

function diffRunbookVersions(store, runbookId, fromVer, toVer) {
  const rb = store.state.runbooks.find((r) => r.id === runbookId || r.slug === runbookId);
  if (!rb) {
    const err = new Error('Runbook not found');
    err.statusCode = 404;
    err.code = 'RUNBOOK_NOT_FOUND';
    throw err;
  }
  const vFrom = rb.versions.find((v) => v.version === Number(fromVer));
  const vTo = rb.versions.find((v) => v.version === Number(toVer));
  if (!vFrom || !vTo) {
    const err = new Error('Requested runbook versions not found');
    err.statusCode = 404;
    err.code = 'RUNBOOK_VERSION_NOT_FOUND';
    throw err;
  }

  const fromMap = new Map(vFrom.steps.map((s) => [s.id, s]));
  const toMap = new Map(vTo.steps.map((s) => [s.id, s]));

  const addedSteps = [];
  const removedSteps = [];
  const modifiedSteps = [];

  for (const [id, step] of toMap.entries()) {
    if (!fromMap.has(id)) {
      addedSteps.push({ id, title: step.title, kind: step.kind, blastRadius: step.blastRadius });
    } else {
      const prev = fromMap.get(id);
      const changes = [];
      if (prev.commandTemplate !== step.commandTemplate) changes.push('commandTemplate');
      if (prev.requiresDualControl !== step.requiresDualControl) changes.push('requiresDualControl');
      if (prev.blastRadius !== step.blastRadius) changes.push('blastRadius');
      if (prev.expectedOutput !== step.expectedOutput) changes.push('expectedOutput');
      if (prev.title !== step.title) changes.push('title');
      if (changes.length > 0) {
        modifiedSteps.push({ id, title: step.title, changedFields: changes });
      }
    }
  }
  for (const [id, step] of fromMap.entries()) {
    if (!toMap.has(id)) {
      removedSteps.push({ id, title: step.title, kind: step.kind });
    }
  }

  return {
    runbookId: rb.id,
    slug: rb.slug,
    fromVersion: vFrom.version,
    fromSha256: vFrom.versionSha256,
    toVersion: vTo.version,
    toSha256: vTo.versionSha256,
    changed: vFrom.versionSha256 !== vTo.versionSha256,
    addedSteps,
    removedSteps,
    modifiedSteps,
  };
}

module.exports = {
  computeRunbookVersionHash,
  lintRunbookDefinition,
  registerService,
  createRunbook,
  updateRunbookVersion,
  publishRunbook,
  verifyRunbookFreshness,
  diffRunbookVersions,
};
