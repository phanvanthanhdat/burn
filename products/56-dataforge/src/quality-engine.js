'use strict';

const {
  randomId,
  sanitizeObject,
  parseIsoTimestampMs,
  scrubSecretsDeep,
  detectUnmaskedPiiInText,
  signCertificate,
} = require('./security');
const { diffSchemas } = require('./contract-engine');
const { computeBlastRadius } = require('./lineage-engine');
const { getActiveWaiver } = require('./waiver-engine');

function actorLabel(actor) {
  if (!actor) return 'system';
  if (typeof actor === 'string') return actor;
  return actor.label || actor.id || actor.role || 'system';
}

function computePsi(baselineDist, observedDist) {
  if (!baselineDist || !observedDist || typeof baselineDist !== 'object' || typeof observedDist !== 'object') {
    return null;
  }
  const buckets = new Set([...Object.keys(baselineDist), ...Object.keys(observedDist)]);
  if (buckets.size === 0) return null;

  let baseSum = 0;
  let obsSum = 0;
  for (const k of buckets) {
    baseSum += Math.max(0, Number(baselineDist[k] || 0));
    obsSum += Math.max(0, Number(observedDist[k] || 0));
  }
  if (baseSum <= 0 || obsSum <= 0) return null;

  const eps = 0.0001;
  let psi = 0;
  const breakdown = [];
  for (const k of buckets) {
    const e = Math.max(eps, Math.max(0, Number(baselineDist[k] || 0)) / baseSum);
    const o = Math.max(eps, Math.max(0, Number(observedDist[k] || 0)) / obsSum);
    const contrib = (o - e) * Math.log(o / e);
    psi += contrib;
    breakdown.push({
      bucket: k,
      expectedShare: Number(e.toFixed(4)),
      observedShare: Number(o.toFixed(4)),
      contribution: Number(contrib.toFixed(6)),
    });
  }
  const rounded = Number(psi.toFixed(6));
  const classification = rounded >= 0.25 ? 'SEVERE_DRIFT' : rounded >= 0.1 ? 'MODERATE_DRIFT' : 'STABLE';
  return { psi: rounded, classification, breakdown };
}

function computeVolumeZScore(history, currentRows) {
  if (!Array.isArray(history) || history.length < 3 || !Number.isFinite(currentRows)) {
    return null;
  }
  const vals = history.slice(-30).map((n) => Number(n)).filter((n) => Number.isFinite(n));
  if (vals.length < 3) return null;
  const mean = vals.reduce((a, b) => a + b, 0) / vals.length;
  const variance = vals.reduce((acc, v) => acc + (v - mean) ** 2, 0) / vals.length;
  const stdDev = Math.sqrt(variance);
  if (stdDev === 0) {
    const zScore = currentRows === mean ? 0 : currentRows > mean ? 99 : -99;
    return { mean: Number(mean.toFixed(2)), stdDev: 0, zScore };
  }
  const zScore = Number(((currentRows - mean) / stdDev).toFixed(4));
  return { mean: Number(mean.toFixed(2)), stdDev: Number(stdDev.toFixed(4)), zScore };
}

function openOrUpdateIncident(store, { datasetKey, domain, severity, category, title, details, blastRadius, nowIso }) {
  const existing = (store.state.incidents || []).find(
    (inc) => inc.datasetKey === datasetKey && inc.category === category && inc.status !== 'resolved'
  );
  if (existing) {
    existing.occurrences += 1;
    existing.lastSeenAt = nowIso;
    existing.severity = severity === 'critical' ? 'critical' : existing.severity;
    existing.details = details;
    existing.blastRadiusSnapshot = {
      affectedCount: blastRadius.affectedCount,
      totalCustomerImpactArrCents: blastRadius.totalCustomerImpactArrCents,
      blastRadiusScore: blastRadius.blastRadiusScore,
    };
    return { incident: existing, created: false };
  }

  const incident = {
    id: randomId('inc', 8),
    datasetKey,
    domain,
    severity,
    category,
    title,
    status: 'open',
    occurrences: 1,
    details,
    internalPostmortemNotes: '',
    blastRadiusSnapshot: {
      affectedCount: blastRadius.affectedCount,
      totalCustomerImpactArrCents: blastRadius.totalCustomerImpactArrCents,
      blastRadiusScore: blastRadius.blastRadiusScore,
    },
    openedAt: nowIso,
    lastSeenAt: nowIso,
    acknowledgedBy: null,
    acknowledgedAt: null,
    resolvedBy: null,
    resolvedAt: null,
    resolutionNote: null,
  };
  store.state.incidents.unshift(incident);
  return { incident, created: true };
}

function ingestQualityRun(store, input, actor = 'pipeline_runtime') {
  const raw = sanitizeObject(input || {});
  const datasetKey = String(raw.datasetKey || '').trim().toLowerCase();
  const contract = store.state.contracts.find((c) => c.datasetKey === datasetKey);
  if (!contract) {
    const err = new Error(`Data contract "${datasetKey}" not found`);
    err.statusCode = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }

  const idempotencyKey = raw.idempotencyKey ? String(raw.idempotencyKey).trim() : null;
  if (idempotencyKey) {
    const dup = store.state.qualityRuns.find(
      (r) => r.datasetKey === datasetKey && r.idempotencyKey === idempotencyKey
    );
    if (dup) {
      return { run: dup, deduplicated: true, openedIncidents: [] };
    }
  }

  const evaluatedMs = raw.evaluatedAt ? parseIsoTimestampMs(raw.evaluatedAt) : Date.now();
  const nowMs = evaluatedMs || Date.now();
  const nowIso = new Date(nowMs).toISOString();

  const checkResults = [];
  let redactedSecretCount = 0;

  // 1. Freshness check
  let freshnessLagMinutes = null;
  let lastLoadedAt = raw.lastLoadedAt || null;
  if (raw.freshnessLagMinutes !== undefined && raw.freshnessLagMinutes !== null) {
    freshnessLagMinutes = Math.max(0, Number(raw.freshnessLagMinutes));
    if (!lastLoadedAt) {
      lastLoadedAt = new Date(nowMs - freshnessLagMinutes * 60000).toISOString();
    }
  } else if (lastLoadedAt) {
    const loadedMs = parseIsoTimestampMs(lastLoadedAt);
    if (loadedMs !== null) {
      freshnessLagMinutes = Math.max(0, Number(((nowMs - loadedMs) / 60000).toFixed(2)));
    }
  } else {
    freshnessLagMinutes = 0;
    lastLoadedAt = nowIso;
  }

  const freshnessWaiver = getActiveWaiver(store, datasetKey, 'freshness_sla', contract.contractVersionSha256, nowMs);
  const freshnessFailed = freshnessLagMinutes > contract.freshnessSlaMinutes;
  checkResults.push({
    checkId: 'freshness_sla',
    type: 'freshness',
    severity: contract.tier === 'tier0' ? 'critical' : 'high',
    status: freshnessFailed ? (freshnessWaiver ? 'WAIVED' : 'FAIL') : 'PASS',
    waiverId: freshnessFailed && freshnessWaiver ? freshnessWaiver.id : null,
    observed: freshnessLagMinutes,
    threshold: contract.freshnessSlaMinutes,
    message: freshnessFailed
      ? `Freshness lag ${freshnessLagMinutes}m exceeds SLA ${contract.freshnessSlaMinutes}m`
      : `Freshness lag ${freshnessLagMinutes}m within SLA (${contract.freshnessSlaMinutes}m)`,
  });

  // 2. Volume check (bounds + rolling Z-score)
  const rowCount = raw.rowCount !== undefined && raw.rowCount !== null ? Number(raw.rowCount) : null;
  let zStats = null;
  if (rowCount !== null && Number.isFinite(rowCount)) {
    const bounds = contract.volumeBounds || {};
    const outOfBounds =
      (bounds.minRows !== null && bounds.minRows !== undefined && rowCount < bounds.minRows) ||
      (bounds.maxRows !== null && bounds.maxRows !== undefined && rowCount > bounds.maxRows);

    zStats = computeVolumeZScore(contract.rowCountHistory, rowCount);
    const zThreshold = contract.volumeZThreshold || 3.0;
    const zAnomaly = zStats !== null && Math.abs(zStats.zScore) > zThreshold;
    const qualityWaiver = getActiveWaiver(store, datasetKey, 'quality_threshold', contract.contractVersionSha256, nowMs);
    const volFailed = outOfBounds || zAnomaly;

    checkResults.push({
      checkId: 'volume_anomaly',
      type: 'volume_zscore',
      severity: 'high',
      status: volFailed ? (qualityWaiver ? 'WAIVED' : 'FAIL') : 'PASS',
      waiverId: volFailed && qualityWaiver ? qualityWaiver.id : null,
      observed: { rowCount, zScore: zStats?.zScore ?? null, baselineMean: zStats?.mean ?? null },
      threshold: { minRows: bounds.minRows, maxRows: bounds.maxRows, maxZScore: zThreshold },
      message: outOfBounds
        ? `Row count ${rowCount} outside bounds [${bounds.minRows ?? '-inf'}, ${bounds.maxRows ?? '+inf'}]`
        : zAnomaly
          ? `Row count ${rowCount} triggered Z-score anomaly (${zStats.zScore} vs ±${zThreshold})`
          : `Row count ${rowCount} healthy${zStats ? ` (z=${zStats.zScore})` : ''}`,
    });
  }

  // 3. PSI distribution drift check
  const baselineDist = raw.baselineDistribution || contract.baselineDistribution;
  const observedDist = raw.observedDistribution || null;
  const psiResult = observedDist && baselineDist ? computePsi(baselineDist, observedDist) : null;
  if (psiResult) {
    const psiThreshold = contract.psiThreshold || 0.25;
    const qualityWaiver = getActiveWaiver(store, datasetKey, 'quality_threshold', contract.contractVersionSha256, nowMs);
    const psiFailed = psiResult.psi >= psiThreshold;
    const psiWarn = !psiFailed && psiResult.psi >= 0.1;
    checkResults.push({
      checkId: 'psi_distribution_drift',
      type: 'psi_drift',
      severity: psiFailed ? 'high' : 'medium',
      status: psiFailed ? (qualityWaiver ? 'WAIVED' : 'FAIL') : psiWarn ? 'WARN' : 'PASS',
      waiverId: psiFailed && qualityWaiver ? qualityWaiver.id : null,
      observed: psiResult.psi,
      threshold: psiThreshold,
      classification: psiResult.classification,
      breakdown: psiResult.breakdown,
      message: `PSI=${psiResult.psi} (${psiResult.classification}, threshold=${psiThreshold})`,
    });
  }

  // 4. Column metrics & declarative rules
  const colMetrics = raw.columnMetrics && typeof raw.columnMetrics === 'object' ? raw.columnMetrics : {};
  const qualityWaiver = getActiveWaiver(store, datasetKey, 'quality_threshold', contract.contractVersionSha256, nowMs);
  for (const rule of contract.rules || []) {
    if (rule.type === 'freshness' || rule.type === 'volume_zscore' || rule.type === 'psi_drift') continue;
    const metrics = rule.column ? (colMetrics[rule.column] || {}) : {};
    let failed = false;
    let observed = null;
    let threshold = null;
    let message = `Rule ${rule.id} passed`;

    if (rule.type === 'not_null') {
      const nullRate = Number(metrics.nullRate ?? 0);
      const maxNullRate = Number(rule.maxNullRate ?? 0);
      observed = nullRate;
      threshold = maxNullRate;
      if (nullRate > maxNullRate) {
        failed = true;
        message = `Column "${rule.column}" nullRate ${(nullRate * 100).toFixed(2)}% exceeds max ${(maxNullRate * 100).toFixed(2)}%`;
      }
    } else if (rule.type === 'unique') {
      const dupCount = Number(metrics.duplicateCount ?? 0);
      const maxDup = Number(rule.maxDuplicates ?? 0);
      observed = dupCount;
      threshold = maxDup;
      if (dupCount > maxDup) {
        failed = true;
        message = `Column "${rule.column}" has ${dupCount} duplicates (max ${maxDup})`;
      }
    } else if (rule.type === 'accepted_values') {
      const invalidCount = Number(metrics.invalidValuesCount ?? 0);
      observed = invalidCount;
      threshold = 0;
      if (invalidCount > 0) {
        failed = true;
        message = `Column "${rule.column}" has ${invalidCount} values outside accepted set`;
      }
    } else if (rule.type === 'range') {
      const obsMin = metrics.min !== undefined ? Number(metrics.min) : null;
      const obsMax = metrics.max !== undefined ? Number(metrics.max) : null;
      observed = { min: obsMin, max: obsMax };
      threshold = { min: rule.min ?? null, max: rule.max ?? null };
      if ((rule.min !== undefined && obsMin !== null && obsMin < rule.min) || (rule.max !== undefined && obsMax !== null && obsMax > rule.max)) {
        failed = true;
        message = `Column "${rule.column}" range [${obsMin}, ${obsMax}] violates [${rule.min ?? '-inf'}, ${rule.max ?? '+inf'}]`;
      }
    } else if (rule.type === 'pattern') {
      const mismatchCount = Number(metrics.patternMismatchCount ?? 0);
      observed = mismatchCount;
      threshold = 0;
      if (mismatchCount > 0) {
        failed = true;
        message = `Column "${rule.column}" has ${mismatchCount} regex pattern mismatches`;
      }
    } else if (rule.type === 'referential') {
      const orphanCount = Number(metrics.orphanCount ?? 0);
      observed = orphanCount;
      threshold = 0;
      if (orphanCount > 0) {
        failed = true;
        message = `Column "${rule.column}" has ${orphanCount} orphaned foreign keys referencing ${rule.refDataset}.${rule.refColumn}`;
      }
    } else if (rule.type === 'no_unmasked_pii') {
      let violations = Number(metrics.piiViolationsCount ?? 0);
      const detectedTypes = [];
      if (Array.isArray(metrics.sampleValues)) {
        for (const sv of metrics.sampleValues) {
          const hits = detectUnmaskedPiiInText(String(sv));
          if (hits.length > 0) {
            violations += hits.length;
            detectedTypes.push(...hits);
          }
        }
      }
      observed = { piiViolationsCount: violations, detectedTypes: Array.from(new Set(detectedTypes)) };
      threshold = 0;
      if (violations > 0) {
        failed = true;
        message = `Column "${rule.column}" exposed ${violations} unmasked PII/secret value(s) (${detectedTypes.join(', ') || 'pii'})`;
      }
    }

    checkResults.push({
      checkId: rule.id,
      type: rule.type,
      column: rule.column,
      severity: rule.severity,
      status: failed ? (qualityWaiver && rule.type !== 'no_unmasked_pii' ? 'WAIVED' : 'FAIL') : 'PASS',
      waiverId: failed && qualityWaiver && rule.type !== 'no_unmasked_pii' ? qualityWaiver.id : null,
      observed,
      threshold,
      message,
    });
  }

  // 5. Inline observed schema diff check
  let schemaDiffRecord = null;
  if (Array.isArray(raw.observedSchema) && raw.observedSchema.length > 0) {
    const diff = diffSchemas(contract.columns, raw.observedSchema, { tier: contract.tier });
    const schemaWaiver = getActiveWaiver(store, datasetKey, 'schema_breaking', contract.contractVersionSha256, nowMs);
    schemaDiffRecord = {
      id: randomId('sdf', 8),
      datasetKey,
      contractVersion: contract.version,
      contractVersionSha256: contract.contractVersionSha256,
      detectedAt: nowIso,
      waiverId: diff.breaking && schemaWaiver ? schemaWaiver.id : null,
      ...diff,
    };
    if (diff.totalChanges > 0) {
      store.state.schemaDiffs.unshift(schemaDiffRecord);
      if (store.state.schemaDiffs.length > 200) store.state.schemaDiffs.length = 200;
    }
    checkResults.push({
      checkId: 'schema_contract_diff',
      type: 'schema_diff',
      severity: diff.breaking ? 'critical' : 'low',
      status: diff.breaking ? (schemaWaiver ? 'WAIVED' : 'FAIL') : diff.warningCount > 0 ? 'WARN' : 'PASS',
      waiverId: diff.breaking && schemaWaiver ? schemaWaiver.id : null,
      observed: { breakingCount: diff.breakingCount, changes: diff.changes.map((c) => `${c.kind}:${c.column}`) },
      threshold: 0,
      message: diff.summary,
    });
  }

  // Scrub any raw secrets from operator notes/metadata before storing
  const scrubbedMeta = scrubSecretsDeep(raw.metadata || {});
  redactedSecretCount += scrubbedMeta.redactedCount;
  const scrubbedNotes = scrubSecretsDeep(raw.notes || '');
  redactedSecretCount += scrubbedNotes.redactedCount;

  const failedChecks = checkResults.filter((c) => c.status === 'FAIL');
  const waivedChecks = checkResults.filter((c) => c.status === 'WAIVED');
  const warnChecks = checkResults.filter((c) => c.status === 'WARN');

  let status = 'PASS';
  if (failedChecks.length > 0) status = 'FAIL';
  else if (waivedChecks.length > 0) status = 'WAIVED';
  else if (warnChecks.length > 0) status = 'WARN';

  const penalty =
    failedChecks.reduce((acc, c) => acc + (c.severity === 'critical' ? 40 : c.severity === 'high' ? 25 : 15), 0) +
    warnChecks.length * 8 +
    waivedChecks.length * 5;
  const healthScore = Math.max(0, 100 - penalty);

  const blastRadius = computeBlastRadius(store, datasetKey);
  const openedIncidents = [];
  if (failedChecks.length > 0) {
    for (const fc of failedChecks) {
      const cat = fc.type === 'schema_diff' ? 'schema_breaking' : fc.type;
      const res = openOrUpdateIncident(store, {
        datasetKey,
        domain: contract.domain,
        severity: fc.severity,
        category: cat,
        title: `${datasetKey}: ${fc.message}`,
        details: { checkId: fc.checkId, observed: fc.observed, threshold: fc.threshold },
        blastRadius,
        nowIso,
      });
      if (res.created) openedIncidents.push(res.incident);
    }
  }

  // Only push clean non-anomalous row counts into rolling baseline history so anomalies don't poison baseline
  if (rowCount !== null && Number.isFinite(rowCount)) {
    const volFailed = failedChecks.some((c) => c.checkId === 'volume_anomaly');
    if (!volFailed || contract.rowCountHistory.length < 3) {
      contract.rowCountHistory.push(rowCount);
      if (contract.rowCountHistory.length > 60) {
        contract.rowCountHistory = contract.rowCountHistory.slice(-60);
      }
    }
  }

  const runId = randomId('run', 8);
  const signingKey = store.getActiveSigningKey();
  const cert = signCertificate(
    'DFQT1',
    {
      runId,
      datasetKey,
      domain: contract.domain,
      tier: contract.tier,
      contractVersion: contract.version,
      contractVersionSha256: contract.contractVersionSha256,
      status,
      healthScore,
      rowCount,
      freshnessLagMinutes,
      psiScore: psiResult?.psi ?? null,
      zScore: zStats?.zScore ?? null,
      passedChecks: checkResults.filter((c) => c.status === 'PASS').length,
      failedChecks: failedChecks.length,
      waivedChecks: waivedChecks.length,
      evaluatedAt: nowIso,
    },
    signingKey
  );

  const run = {
    id: runId,
    idempotencyKey,
    datasetKey,
    domain: contract.domain,
    contractVersion: contract.version,
    contractVersionSha256: contract.contractVersionSha256,
    pipelineRunRef: String(raw.pipelineRunRef || '').trim() || null,
    status,
    healthScore,
    rowCount,
    lastLoadedAt,
    freshnessLagMinutes,
    psiScore: psiResult?.psi ?? null,
    psiClassification: psiResult?.classification ?? null,
    zScore: zStats?.zScore ?? null,
    breakingSchemaDrift: Boolean(schemaDiffRecord?.breaking),
    checkResults,
    redactedSecretCount,
    metadata: scrubbedMeta.value,
    notes: scrubbedNotes.value,
    ingestedBy: actorLabel(actor),
    evaluatedAt: nowIso,
    certificate: cert,
  };

  store.state.qualityRuns.unshift(run);
  if (store.state.qualityRuns.length > 500) store.state.qualityRuns.length = 500;
  store.state.certificates.unshift(cert);
  if (store.state.certificates.length > 500) store.state.certificates.length = 500;

  contract.latestHealth = {
    status,
    healthScore,
    lastRunId: run.id,
    lastRunAt: nowIso,
    lastLoadedAt,
    freshnessLagMinutes,
    rowCount,
    psiScore: psiResult?.psi ?? null,
    zScore: zStats?.zScore ?? null,
    breakingSchemaDrift: Boolean(schemaDiffRecord?.breaking),
    lastCertId: cert.certId,
  };

  store.appendAudit({
    action: 'quality.run_ingested',
    actor: actorLabel(actor),
    resourceType: 'quality_run',
    resourceId: run.id,
    details: {
      datasetKey,
      status,
      healthScore,
      failedChecks: failedChecks.length,
      redactedSecretCount,
      certId: cert.certId,
    },
  });
  store.save();
  return { run, deduplicated: false, openedIncidents, schemaDiff: schemaDiffRecord, blastRadius };
}

function evaluateDataGate(store, input = {}) {
  const clean = sanitizeObject(input);
  const datasetKey = String(clean.datasetKey || '').trim().toLowerCase();
  const strictWarn = Boolean(clean.strictWarn);
  const includeUpstream = clean.includeUpstream !== false;
  const nowMs = clean.evaluatedAt ? (parseIsoTimestampMs(clean.evaluatedAt) || Date.now()) : Date.now();

  if (store.state.workspace.frozen) {
    return {
      decision: 'BLOCK',
      httpStatus: 423,
      code: 'WORKSPACE_FROZEN',
      datasetKey,
      reasons: [`Global workspace freeze active: ${store.state.workspace.freezeReason || 'Emergency freeze'}`],
    };
  }

  const contract = store.state.contracts.find((c) => c.datasetKey === datasetKey);
  if (!contract) {
    return {
      decision: 'BLOCK',
      httpStatus: 404,
      code: 'CONTRACT_NOT_FOUND',
      datasetKey,
      reasons: [`Data contract "${datasetKey}" not found`],
    };
  }

  if (contract.frozen) {
    return {
      decision: 'BLOCK',
      httpStatus: 423,
      code: 'DATASET_FROZEN',
      datasetKey,
      reasons: [`Dataset "${datasetKey}" is frozen: ${contract.freezeReason || 'Quarantined'}`],
    };
  }

  const reasons = [];
  const latest = contract.latestHealth || {};

  if (latest.status === 'FAIL') {
    reasons.push(`Latest quality run status is FAIL (healthScore=${latest.healthScore})`);
  } else if (strictWarn && latest.status === 'WARN') {
    reasons.push(`Strict warn gate blocked dataset in WARN status (healthScore=${latest.healthScore})`);
  }

  if (latest.lastLoadedAt) {
    const loadedMs = parseIsoTimestampMs(latest.lastLoadedAt);
    if (loadedMs !== null) {
      const liveLag = Number(((nowMs - loadedMs) / 60000).toFixed(2));
      const freshnessWaiver = getActiveWaiver(store, datasetKey, 'freshness_sla', contract.contractVersionSha256, nowMs);
      if (liveLag > contract.freshnessSlaMinutes && !freshnessWaiver) {
        reasons.push(`Live freshness lag ${liveLag}m exceeds SLA ${contract.freshnessSlaMinutes}m`);
      }
    }
  }

  const openCritical = (store.state.incidents || []).filter(
    (inc) => inc.datasetKey === datasetKey && inc.status !== 'resolved' && (inc.severity === 'critical' || inc.severity === 'high')
  );
  if (openCritical.length > 0) {
    const schemaWaiver = getActiveWaiver(store, datasetKey, 'schema_breaking', contract.contractVersionSha256, nowMs);
    const qualityWaiver = getActiveWaiver(store, datasetKey, 'quality_threshold', contract.contractVersionSha256, nowMs);
    const freshnessWaiver = getActiveWaiver(store, datasetKey, 'freshness_sla', contract.contractVersionSha256, nowMs);
    const unwaived = openCritical.filter((inc) => {
      if (inc.category === 'schema_breaking' && schemaWaiver) return false;
      if (inc.category === 'freshness' && freshnessWaiver) return false;
      if (inc.category !== 'schema_breaking' && inc.category !== 'freshness' && inc.category !== 'no_unmasked_pii' && qualityWaiver) return false;
      return true;
    });
    if (unwaived.length > 0) {
      reasons.push(`${unwaived.length} open high/critical incident(s) on "${datasetKey}"`);
    }
  }

  const blastRadius = computeBlastRadius(store, datasetKey);
  if (includeUpstream) {
    const failedUpstream = blastRadius.upstreamNodes.filter((u) => u.status === 'FAIL');
    if (failedUpstream.length > 0) {
      reasons.push(`Upstream dependency failure: ${failedUpstream.map((u) => u.datasetKey).join(', ')}`);
    }
  }

  const allowed = reasons.length === 0;
  return {
    decision: allowed ? 'ALLOW' : 'BLOCK',
    httpStatus: allowed ? 200 : 409,
    code: allowed ? 'DATA_GATE_ALLOWED' : 'DATA_GATE_BLOCKED',
    datasetKey,
    domain: contract.domain,
    tier: contract.tier,
    contractVersion: contract.version,
    contractVersionSha256: contract.contractVersionSha256,
    healthScore: latest.healthScore ?? 100,
    status: latest.status || 'UNKNOWN',
    reasons,
    blastRadius: {
      affectedCount: blastRadius.affectedCount,
      totalCustomerImpactArrCents: blastRadius.totalCustomerImpactArrCents,
      blastRadiusScore: blastRadius.blastRadiusScore,
    },
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function resolveIncident(store, incidentId, action, actor = 'data_engineer', note = '') {
  const inc = (store.state.incidents || []).find((i) => i.id === incidentId);
  if (!inc) {
    const err = new Error('Incident not found');
    err.statusCode = 404;
    err.code = 'INCIDENT_NOT_FOUND';
    throw err;
  }
  const actorStr = actorLabel(actor);
  const nowIso = new Date().toISOString();
  if (action === 'acknowledge') {
    inc.status = 'acknowledged';
    inc.acknowledgedBy = actorStr;
    inc.acknowledgedAt = nowIso;
    if (note) inc.internalPostmortemNotes = String(note);
  } else if (action === 'resolve') {
    inc.status = 'resolved';
    inc.resolvedBy = actorStr;
    inc.resolvedAt = nowIso;
    inc.resolutionNote = String(note || 'Resolved').trim();
  }
  store.appendAudit({
    action: `incident.${action}d`,
    actor: actorStr,
    resourceType: 'incident',
    resourceId: inc.id,
    details: { datasetKey: inc.datasetKey, status: inc.status },
  });
  store.save();
  return inc;
}

module.exports = {
  computePsi,
  computeVolumeZScore,
  ingestQualityRun,
  evaluateDataGate,
  resolveIncident,
};
