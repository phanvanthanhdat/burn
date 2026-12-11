'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  scrubSecretsDeep,
  scrubSecretsFromText,
  signCertificate,
  parseIsoTimestampMs,
} = require('./security');
const { normalizeActor } = require('./store');

function resolveDotPath(obj, dotPath) {
  if (!obj || typeof obj !== 'object' || !dotPath) return undefined;
  const parts = String(dotPath).split('.');
  let cur = obj;
  for (const part of parts) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = cur[part];
  }
  return cur;
}

function valueMatchesExpectation(actual, expected) {
  if (expected && typeof expected === 'object' && !Array.isArray(expected)) {
    if (Object.prototype.hasOwnProperty.call(expected, 'gte')) {
      return typeof actual === 'number' && actual >= Number(expected.gte);
    }
    if (Object.prototype.hasOwnProperty.call(expected, 'lte')) {
      return typeof actual === 'number' && actual <= Number(expected.lte);
    }
    if (Object.prototype.hasOwnProperty.call(expected, 'in') && Array.isArray(expected.in)) {
      return expected.in.includes(actual);
    }
    if (Object.prototype.hasOwnProperty.call(expected, 'neq')) {
      return actual !== expected.neq;
    }
  }
  return actual === expected;
}

function evaluateSingleRule(rule, snapshot, nowMs) {
  const actual = resolveDotPath(snapshot, rule.field);
  const id = String(rule.id || rule.field);
  const description = String(rule.description || `${rule.field} ${rule.operator}`);
  const op = rule.operator;

  if (op === 'exists') {
    const passed = actual !== undefined && actual !== null && actual !== '';
    return { id, field: rule.field, operator: op, description, passed, actual: passed ? 'present' : 'missing', failingEntities: [] };
  }
  if (op === 'eq') {
    const passed = actual === rule.value;
    return { id, field: rule.field, operator: op, description, passed, expected: rule.value, actual, failingEntities: [] };
  }
  if (op === 'neq') {
    const passed = actual !== rule.value;
    return { id, field: rule.field, operator: op, description, passed, expected: `!= ${rule.value}`, actual, failingEntities: [] };
  }
  if (op === 'gte' || op === 'lte' || op === 'gt' || op === 'lt') {
    const numActual = Number(actual);
    const numTarget = Number(rule.value);
    let passed = false;
    if (Number.isFinite(numActual) && Number.isFinite(numTarget)) {
      if (op === 'gte') passed = numActual >= numTarget;
      if (op === 'lte') passed = numActual <= numTarget;
      if (op === 'gt') passed = numActual > numTarget;
      if (op === 'lt') passed = numActual < numTarget;
    }
    return { id, field: rule.field, operator: op, description, passed, expected: `${op} ${numTarget}`, actual: numActual, failingEntities: [] };
  }
  if (op === 'in') {
    const list = Array.isArray(rule.value) ? rule.value : [];
    const passed = list.includes(actual);
    return { id, field: rule.field, operator: op, description, passed, expected: list, actual, failingEntities: [] };
  }
  if (op === 'max_age_hours') {
    const tsMs = parseIsoTimestampMs(actual);
    const maxHours = Number(rule.value);
    const ageHours = tsMs ? Math.round(((nowMs - tsMs) / 3600000) * 100) / 100 : null;
    const passed = tsMs !== null && ageHours >= 0 && ageHours <= maxHours;
    return {
      id,
      field: rule.field,
      operator: op,
      description,
      passed,
      expected: `<= ${maxHours}h`,
      actual: ageHours !== null ? `${ageHours}h` : 'invalid_timestamp',
      failingEntities: [],
    };
  }

  if (['all_match', 'none_match', 'min_ratio', 'max_count'].includes(op)) {
    if (!Array.isArray(actual)) {
      return {
        id,
        field: rule.field,
        operator: op,
        description,
        passed: false,
        expected: 'array',
        actual: typeof actual,
        failingEntities: ['<field_not_array>'],
      };
    }
    const entityKey = rule.entityIdField || 'id';
    const matching = [];
    const nonMatching = [];
    for (let idx = 0; idx < actual.length; idx += 1) {
      const item = actual[idx];
      const itemVal = resolveDotPath(item, rule.itemField);
      const label = String(
        resolveDotPath(item, entityKey) ??
          item?.email ??
          item?.name ??
          item?.repo ??
          item?.host ??
          `item[${idx}]`
      );
      const matched = valueMatchesExpectation(itemVal, rule.value);
      if (matched) matching.push(label);
      else nonMatching.push(label);
    }
    if (op === 'all_match') {
      const allowEmpty = rule.allowEmpty === true;
      const passed = (actual.length > 0 || allowEmpty) && nonMatching.length === 0;
      return {
        id,
        field: rule.field,
        operator: op,
        description,
        passed,
        totalItems: actual.length,
        matchedCount: matching.length,
        failingEntities: nonMatching.slice(0, 50),
      };
    }
    if (op === 'none_match') {
      const passed = matching.length === 0;
      return {
        id,
        field: rule.field,
        operator: op,
        description,
        passed,
        totalItems: actual.length,
        matchedCount: matching.length,
        failingEntities: matching.slice(0, 50),
      };
    }
    if (op === 'min_ratio') {
      const ratio = actual.length > 0 ? matching.length / actual.length : 0;
      const minRatio = Number(rule.minRatio);
      const passed = actual.length > 0 && ratio >= minRatio;
      return {
        id,
        field: rule.field,
        operator: op,
        description,
        passed,
        totalItems: actual.length,
        matchedCount: matching.length,
        ratio: Math.round(ratio * 10000) / 10000,
        expectedMinRatio: minRatio,
        failingEntities: nonMatching.slice(0, 50),
      };
    }
    if (op === 'max_count') {
      const maxCount = Number(rule.maxCount);
      const passed = matching.length <= maxCount;
      return {
        id,
        field: rule.field,
        operator: op,
        description,
        passed,
        totalItems: actual.length,
        matchedCount: matching.length,
        expectedMaxCount: maxCount,
        failingEntities: passed ? [] : matching.slice(0, 50),
      };
    }
  }

  return {
    id,
    field: rule.field,
    operator: op,
    description,
    passed: false,
    actual: 'unsupported_operator',
    failingEntities: [],
  };
}

function getActiveExceptionForControl(store, controlId, nowMs = Date.now()) {
  return (
    (store.state.exceptions || []).find(
      (ex) =>
        ex.controlId === controlId &&
        ex.status === 'approved' &&
        parseIsoTimestampMs(ex.expiresAt) > nowMs
    ) || null
  );
}

function executeControlTest(store, controlId, input = {}, actor = 'system') {
  const control = store.state.controls.find((c) => c.id === controlId || c.controlCode === controlId);
  if (!control) {
    const err = new Error('Control not found');
    err.statusCode = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  if (!input.snapshot || typeof input.snapshot !== 'object') {
    const err = new Error('Test execution requires a JSON snapshot object');
    err.statusCode = 400;
    err.code = 'MISSING_SNAPSHOT';
    throw err;
  }

  const evaluatedMs = parseIsoTimestampMs(input.evaluatedAt) || Date.now();
  const evaluatedAt = new Date(evaluatedMs).toISOString();
  const cleanedRaw = sanitizeObject(input.snapshot);
  const scrubbed = scrubSecretsDeep(cleanedRaw);
  const safeSnapshot = scrubbed.value;
  const snapshotSha256 = sha256Hex(canonicalJson(safeSnapshot));

  const assertions = (control.assertionRules || []).map((rule) =>
    evaluateSingleRule(rule, safeSnapshot, evaluatedMs)
  );
  const passedAssertions = assertions.filter((a) => a.passed).length;
  const failedAssertions = assertions.length - passedAssertions;
  const allPassed = assertions.length > 0 && failedAssertions === 0;
  const status = allPassed ? 'pass' : 'fail';

  const failingEntities = Array.from(
    new Set(assertions.flatMap((a) => (Array.isArray(a.failingEntities) ? a.failingEntities : [])))
  );

  const runId = randomId('run_', 8);
  const assertionDigest = sha256Hex(canonicalJson(assertions));
  const nextDueAt = new Date(evaluatedMs + control.frequencyDays * 86400 * 1000).toISOString();

  const cert = signCertificate(
    'EFCT1',
    {
      runId,
      workspaceId: store.state.workspace.id,
      controlId: control.id,
      controlCode: control.controlCode,
      controlVersion: control.version,
      ruleVersionSha256: control.ruleVersionSha256,
      frameworkMappings: control.frameworkMappings.map((m) => `${m.framework}:${m.criterion}`),
      status,
      passedAssertions,
      totalAssertions: assertions.length,
      snapshotSha256,
      assertionDigest,
      collectorSource: String(input.collectorSource || control.collectorSource || 'custom_json'),
      redactedSecretsCount: scrubbed.redactedCount,
      evaluatedAt,
      validUntil: nextDueAt,
      executedBy: normalizeActor(actor),
    },
    store.getActiveSigningKey()
  );

  const runRecord = {
    id: runId,
    controlId: control.id,
    controlCode: control.controlCode,
    controlVersion: control.version,
    ruleVersionSha256: control.ruleVersionSha256,
    collectorSource: String(input.collectorSource || control.collectorSource || 'custom_json'),
    status,
    passedAssertions,
    failedAssertions,
    totalAssertions: assertions.length,
    assertions,
    failingEntities,
    snapshotSha256,
    assertionDigest,
    redactedSecretsCount: scrubbed.redactedCount,
    snapshotSample: safeSnapshot,
    certificateId: cert.certId,
    certificate: cert,
    executedBy: normalizeActor(actor),
    evaluatedAt,
    validUntil: nextDueAt,
  };

  store.state.testRuns.unshift(runRecord);
  store.state.certificates.unshift(cert);

  const activeEx = getActiveExceptionForControl(store, control.id, evaluatedMs);
  control.lastTestedAt = evaluatedAt;
  control.lastEvidenceAt = evaluatedAt;
  control.lastTestRunId = runId;
  control.nextDueAt = nextDueAt;
  if (allPassed) {
    control.status = 'passing';
    control.lastPassedAt = evaluatedAt;
    control.consecutiveFailures = 0;
  } else {
    control.consecutiveFailures = (control.consecutiveFailures || 0) + 1;
    control.status = activeEx ? 'waived' : 'failing';
    control.activeExceptionId = activeEx ? activeEx.id : null;
  }
  control.updatedAt = evaluatedAt;

  store.appendAudit('control_test.executed', actor, {
    runId,
    controlId: control.id,
    controlCode: control.controlCode,
    status,
    passedAssertions,
    totalAssertions: assertions.length,
    failingEntityCount: failingEntities.length,
    redactedSecretsCount: scrubbed.redactedCount,
    certId: cert.certId,
  });
  store.save();

  return { run: runRecord, control, certificate: cert };
}

function submitManualEvidence(store, controlId, input = {}, actor = 'system') {
  const control = store.state.controls.find((c) => c.id === controlId || c.controlCode === controlId);
  if (!control) {
    const err = new Error('Control not found');
    err.statusCode = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  const title = String(input.title || '').trim();
  const content = String(input.content || '').trim();
  if (!title || !content) {
    const err = new Error('Manual evidence requires title and content');
    err.statusCode = 400;
    err.code = 'MISSING_EVIDENCE_FIELDS';
    throw err;
  }

  const scrubbed = scrubSecretsFromText(content);
  const collectedMs = parseIsoTimestampMs(input.collectedAt) || Date.now();
  const collectedAt = new Date(collectedMs).toISOString();
  const validDays = Math.max(1, Math.min(365, Math.round(Number(input.validDays) || control.frequencyDays)));
  const expiresAt = new Date(collectedMs + validDays * 86400 * 1000).toISOString();
  const contentSha256 = sha256Hex(scrubbed.text);

  const item = {
    id: randomId('evd_', 8),
    controlId: control.id,
    controlCode: control.controlCode,
    title,
    evidenceKind: String(input.evidenceKind || 'document_attestation').trim(),
    sourceSystem: String(input.sourceSystem || 'manual_upload').trim(),
    summary: String(input.summary || '').trim(),
    content: scrubbed.text,
    contentSha256,
    redactedSecretsCount: scrubbed.redactedCount,
    vaultArtifactId: input.vaultArtifactId || null,
    collectedBy: normalizeActor(actor),
    collectedAt,
    expiresAt,
  };

  store.state.evidenceItems.unshift(item);

  let cert = null;
  if (control.evidenceType === 'manual_upload') {
    cert = signCertificate(
      'EFCT1',
      {
        evidenceId: item.id,
        workspaceId: store.state.workspace.id,
        controlId: control.id,
        controlCode: control.controlCode,
        controlVersion: control.version,
        ruleVersionSha256: control.ruleVersionSha256,
        frameworkMappings: control.frameworkMappings.map((m) => `${m.framework}:${m.criterion}`),
        status: 'pass',
        evidenceKind: item.evidenceKind,
        contentSha256,
        evaluatedAt: collectedAt,
        validUntil: expiresAt,
        executedBy: normalizeActor(actor),
      },
      store.getActiveSigningKey()
    );
    item.certificateId = cert.certId;
    store.state.certificates.unshift(cert);
    control.status = 'passing';
    control.lastPassedAt = collectedAt;
    control.lastTestedAt = collectedAt;
    control.consecutiveFailures = 0;
  }

  control.lastEvidenceAt = collectedAt;
  if (!control.nextDueAt || parseIsoTimestampMs(expiresAt) > parseIsoTimestampMs(control.nextDueAt)) {
    control.nextDueAt = expiresAt;
  }
  control.updatedAt = collectedAt;

  store.appendAudit('evidence.submitted', actor, {
    evidenceId: item.id,
    controlId: control.id,
    controlCode: control.controlCode,
    contentSha256,
    redactedSecretsCount: scrubbed.redactedCount,
    certId: cert ? cert.certId : null,
  });
  store.save();
  return { evidence: item, control, certificate: cert };
}

module.exports = {
  resolveDotPath,
  evaluateSingleRule,
  getActiveExceptionForControl,
  executeControlTest,
  submitManualEvidence,
};
