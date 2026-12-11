'use strict';

const crypto = require('crypto');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  signCertificate,
  scrubSecretsDeep,
  actorLabel,
} = require('./security');
const { lintBlueprint } = require('./blueprint-engine');
const { executeBlueprintTransform, renderExportPayload } = require('./masking-engine');
const { findActiveWaiver } = require('./waiver-engine');
const { storeVaultArtifact, decryptVaultArtifact } = require('./vault-engine');

function ingestDatasetRows(store, datasetKey, rows, { mode = 'append', actor = 'system' } = {}) {
  const cleanKey = String(datasetKey || '').trim();
  if (!cleanKey || !/^[a-z0-9][a-z0-9._-]{1,63}$/i.test(cleanKey)) {
    const err = new Error('Invalid datasetKey');
    err.statusCode = 400;
    err.code = 'INVALID_DATASET_KEY';
    throw err;
  }
  if (!Array.isArray(rows) || rows.length === 0) {
    const err = new Error('rows array must contain at least 1 row');
    err.statusCode = 400;
    err.code = 'EMPTY_ROWS';
    throw err;
  }
  const cleanRows = rows.map((r) => {
    const obj = sanitizeObject(r || {});
    if (!obj.tenantId || !String(obj.tenantId).trim()) {
      const err = new Error('Every dataset row must declare a tenantId for strict multi-tenant isolation');
      err.statusCode = 400;
      err.code = 'MISSING_ROW_TENANT_ID';
      throw err;
    }
    return { ...obj, tenantId: String(obj.tenantId).trim() };
  });

  if (!store.state.datasets[cleanKey] || mode === 'replace') {
    store.state.datasets[cleanKey] = [];
  }
  const target = store.state.datasets[cleanKey];
  if (mode === 'upsert') {
    for (const row of cleanRows) {
      if (row.id !== undefined) {
        const idx = target.findIndex((existing) => existing.tenantId === row.tenantId && existing.id === row.id);
        if (idx >= 0) {
          target[idx] = row;
          continue;
        }
      }
      target.push(row);
    }
  } else {
    target.push(...cleanRows);
  }

  store.appendAudit({
    action: 'dataset.rows_ingested',
    actor,
    resourceType: 'dataset',
    resourceId: cleanKey,
    details: { mode, ingestedCount: cleanRows.length, totalCount: target.length },
  });
  store.save();
  return { datasetKey: cleanKey, ingestedCount: cleanRows.length, totalRows: target.length };
}

function checkFreezeGuards(store, tenantId) {
  if (store.state.workspaceFreeze && store.state.workspaceFreeze.frozen) {
    const err = new Error(`Workspace exports are frozen: ${store.state.workspaceFreeze.reason || 'Global freeze active'}`);
    err.statusCode = 423;
    err.code = 'WORKSPACE_FROZEN';
    throw err;
  }
  const tf = store.state.tenantFreezes && store.state.tenantFreezes[tenantId];
  if (tf && tf.frozen) {
    const err = new Error(`Exports for tenant "${tenantId}" are frozen: ${tf.reason || 'Tenant freeze active'}`);
    err.statusCode = 423;
    err.code = 'TENANT_FROZEN';
    throw err;
  }
}

function issueDownloadLink(store, run, {
  ttlHours,
  maxDownloads,
  recipientEmail = '',
  actor = 'system',
} = {}) {
  const token = `efdl_${crypto.randomBytes(18).toString('hex')}`;
  const hours = Number(ttlHours) > 0 ? Math.min(720, Number(ttlHours)) : 24;
  const cap = Number.isInteger(Number(maxDownloads)) && Number(maxDownloads) > 0
    ? Math.min(1000, Number(maxDownloads))
    : 5;
  const now = new Date();
  const expiresAt = new Date(now.getTime() + hours * 3600 * 1000).toISOString();
  const watermarkTag = `WM-${sha256Hex(`${run.id}|${run.tenantId}|${recipientEmail || token}`).slice(0, 12).toUpperCase()}`;

  const link = {
    id: randomId('lnk', 6),
    token,
    runId: run.id,
    exportNumber: run.exportNumber,
    blueprintId: run.blueprintId,
    tenantId: run.tenantId,
    format: run.format,
    artifactId: run.artifactId,
    filename: `${run.exportNumber.toLowerCase()}-${run.tenantId}.${run.extension}`,
    recipientEmail: String(recipientEmail || '').trim(),
    watermarkTag,
    maxDownloads: cap,
    downloadCount: 0,
    status: 'active',
    expiresAt,
    createdAt: now.toISOString(),
    createdBy: actorLabel(actor),
    revokedAt: null,
    revokedBy: null,
    lastDownloadedAt: null,
    downloadHistory: [],
  };

  store.state.downloadLinks.push(link);
  store.appendAudit({
    action: 'download_link.issued',
    actor,
    resourceType: 'download_link',
    resourceId: link.id,
    details: { runId: run.id, tenantId: run.tenantId, maxDownloads: cap, expiresAt, watermarkTag },
  });
  store.save();
  return link;
}

function runExport(store, {
  blueprintId,
  tenantId,
  format = 'csv',
  filters = [],
  sort = null,
  unmaskedPii = false,
  idempotencyKey = null,
  notes = '',
  issueLink = true,
  ttlHours = null,
  maxDownloads = null,
  recipientEmail = '',
  scheduleId = null,
  actor = 'system',
}) {
  const cleanTenant = String(tenantId || '').trim();
  if (!cleanTenant) {
    const err = new Error('tenantId is required');
    err.statusCode = 400;
    err.code = 'MISSING_TENANT_ID';
    throw err;
  }

  checkFreezeGuards(store, cleanTenant);

  if (idempotencyKey) {
    const existing = store.state.exportRuns.find(
      (r) => r.idempotencyKey === String(idempotencyKey) && r.tenantId === cleanTenant
    );
    if (existing) {
      const link = store.state.downloadLinks.find((l) => l.runId === existing.id) || null;
      return { run: existing, downloadLink: link, deduplicated: true };
    }
  }

  const bp = store.state.blueprints.find((b) => b.id === blueprintId);
  if (!bp) {
    const err = new Error('Blueprint not found');
    err.statusCode = 404;
    err.code = 'BLUEPRINT_NOT_FOUND';
    throw err;
  }
  const fmt = String(format || 'csv').toLowerCase();
  if (!bp.allowedFormats.includes(fmt)) {
    const err = new Error(`Format "${fmt}" is not permitted by blueprint "${bp.id}"`);
    err.statusCode = 400;
    err.code = 'FORMAT_NOT_ALLOWED';
    throw err;
  }

  let activePiiWaiver = null;
  if (unmaskedPii && bp.piiColumnCount > 0 && bp.requiresWaiverForRawPii) {
    activePiiWaiver = findActiveWaiver(store, {
      blueprintId: bp.id,
      blueprintVersionSha256: bp.blueprintVersionSha256,
      tenantId: cleanTenant,
      kind: 'unmasked_pii',
    });
    if (!activePiiWaiver) {
      const err = new Error('Unmasked PII export requires an approved, unexpired EXWA1 waiver bound to the current blueprint version');
      err.statusCode = 409;
      err.code = 'RAW_PII_WAIVER_REQUIRED';
      throw err;
    }
  }

  const activeRowWaiver = findActiveWaiver(store, {
    blueprintId: bp.id,
    blueprintVersionSha256: bp.blueprintVersionSha256,
    tenantId: cleanTenant,
    kind: 'row_limit_override',
  });

  const datasetRows = store.state.datasets[bp.datasetKey] || [];
  const transformed = executeBlueprintTransform({
    blueprint: bp,
    allDatasetRows: datasetRows,
    tenantId: cleanTenant,
    runtimeFilters: filters,
    sort,
    unmaskedPii: Boolean(unmaskedPii),
    maskingSalt: store.state.maskingSalt,
    rowLimitOverride: activeRowWaiver ? activeRowWaiver.maxRowsOverride : null,
  });

  const exportNumber = store.nextExportNumber();
  const runId = randomId('exp', 6);
  const watermarkTag = `WM-${sha256Hex(`${runId}|${cleanTenant}|${bp.id}`).slice(0, 12).toUpperCase()}`;

  const rendered = renderExportPayload({
    format: fmt,
    blueprint: bp,
    tenantId: cleanTenant,
    exportNumber,
    watermarkTag,
    transformed,
    unmaskedPii: Boolean(unmaskedPii),
  });

  const payloadSha256 = sha256Hex(rendered.buffer);
  const vaultSummary = storeVaultArtifact(store, {
    title: `${exportNumber} (${bp.name} — ${cleanTenant})`,
    kind: 'export_payload',
    tenantId: cleanTenant,
    blueprintId: bp.id,
    runId,
    contentType: rendered.contentType,
    content: rendered.buffer,
    actor,
  });

  const cleanNotes = scrubSecretsDeep(String(notes || ''));

  const certificate = signCertificate(
    'EXPR1',
    {
      runId,
      exportNumber,
      blueprintId: bp.id,
      blueprintVersion: bp.version,
      blueprintVersionSha256: bp.blueprintVersionSha256,
      tenantId: cleanTenant,
      format: fmt,
      rowCount: transformed.rowCount,
      sizeBytes: rendered.buffer.length,
      payloadSha256,
      unmaskedPii: Boolean(unmaskedPii),
      waiverId: activePiiWaiver ? activePiiWaiver.id : null,
      maskedColumns: transformed.maskedColumns,
      redactedFieldCount: transformed.redactedFieldCount,
      scrubbedSecretCount: transformed.scrubbedSecretCount + cleanNotes.redactedCount,
      watermarkTag: bp.branding.watermarkEnabled ? watermarkTag : null,
      artifactId: vaultSummary.id,
    },
    store.state.signingKeys.active
  );

  const run = {
    id: runId,
    exportNumber,
    blueprintId: bp.id,
    blueprintName: bp.name,
    blueprintVersion: bp.version,
    blueprintVersionSha256: bp.blueprintVersionSha256,
    tenantId: cleanTenant,
    format: fmt,
    extension: rendered.extension,
    contentType: rendered.contentType,
    status: 'completed',
    rowCount: transformed.rowCount,
    sizeBytes: rendered.buffer.length,
    payloadSha256,
    unmaskedPii: Boolean(unmaskedPii),
    waiverId: activePiiWaiver ? activePiiWaiver.id : null,
    maskedColumns: transformed.maskedColumns,
    redactedFieldCount: transformed.redactedFieldCount,
    scrubbedSecretCount: transformed.scrubbedSecretCount + cleanNotes.redactedCount,
    watermarkTag,
    artifactId: vaultSummary.id,
    idempotencyKey: idempotencyKey ? String(idempotencyKey) : null,
    scheduleId: scheduleId || null,
    internalNotes: cleanNotes.sanitized,
    certificate,
    createdAt: new Date().toISOString(),
    createdBy: actorLabel(actor),
  };

  store.state.exportRuns.push(run);
  store.appendAudit({
    action: 'export.completed',
    actor,
    resourceType: 'export_run',
    resourceId: run.id,
    details: {
      exportNumber: run.exportNumber,
      blueprintId: bp.id,
      tenantId: cleanTenant,
      format: fmt,
      rowCount: run.rowCount,
      unmaskedPii: run.unmaskedPii,
      certId: certificate.certId,
    },
  });
  store.save();

  let downloadLink = null;
  if (issueLink) {
    downloadLink = issueDownloadLink(store, run, {
      ttlHours: ttlHours !== null ? ttlHours : bp.defaultTtlHours,
      maxDownloads: maxDownloads !== null ? maxDownloads : bp.defaultMaxDownloads,
      recipientEmail,
      actor,
    });
  }

  return { run, downloadLink, deduplicated: false };
}

function downloadExportByToken(store, token, { remoteIp = '127.0.0.1', actor = 'download_recipient' } = {}) {
  const link = store.state.downloadLinks.find((l) => l.token === token);
  if (!link) {
    const err = new Error('Download link not found');
    err.statusCode = 404;
    err.code = 'DOWNLOAD_LINK_NOT_FOUND';
    throw err;
  }

  checkFreezeGuards(store, link.tenantId);

  if (link.status === 'revoked') {
    const err = new Error('Download link has been revoked');
    err.statusCode = 410;
    err.code = 'LINK_REVOKED';
    throw err;
  }
  if (new Date(link.expiresAt).getTime() <= Date.now()) {
    link.status = 'expired';
    store.save();
    const err = new Error('Download link has expired');
    err.statusCode = 410;
    err.code = 'LINK_EXPIRED';
    throw err;
  }
  if (link.downloadCount >= link.maxDownloads) {
    link.status = 'exhausted';
    store.save();
    const err = new Error('Download link burn limit reached');
    err.statusCode = 410;
    err.code = 'DOWNLOAD_LIMIT_REACHED';
    throw err;
  }

  const run = store.state.exportRuns.find((r) => r.id === link.runId);
  if (!run) {
    const err = new Error('Associated export run not found');
    err.statusCode = 404;
    err.code = 'EXPORT_RUN_NOT_FOUND';
    throw err;
  }

  const decrypted = decryptVaultArtifact(store, link.artifactId, {
    reason: `Authorized expiring download via link ${link.id}`,
    actor,
    asBuffer: true,
  });

  link.downloadCount += 1;
  link.lastDownloadedAt = new Date().toISOString();
  if (link.downloadCount >= link.maxDownloads) {
    link.status = 'exhausted';
  }
  link.downloadHistory.push({
    downloadedAt: link.lastDownloadedAt,
    remoteIp: String(remoteIp),
    actor: actorLabel(actor),
    count: link.downloadCount,
  });

  store.appendAudit({
    action: 'download_link.consumed',
    actor,
    resourceType: 'download_link',
    resourceId: link.id,
    details: {
      runId: run.id,
      tenantId: link.tenantId,
      downloadCount: link.downloadCount,
      maxDownloads: link.maxDownloads,
      watermarkTag: link.watermarkTag,
    },
  });
  store.save();

  return {
    link,
    run,
    buffer: decrypted.contentBuffer,
    contentType: run.contentType,
    filename: link.filename,
  };
}

function revokeDownloadLink(store, linkId, { reason = 'Manually revoked', actor = 'system' } = {}) {
  const link = store.state.downloadLinks.find((l) => l.id === linkId || l.token === linkId);
  if (!link) {
    const err = new Error('Download link not found');
    err.statusCode = 404;
    err.code = 'DOWNLOAD_LINK_NOT_FOUND';
    throw err;
  }
  link.status = 'revoked';
  link.revokedAt = new Date().toISOString();
  link.revokedBy = actorLabel(actor);
  link.revokeReason = String(reason || '');
  store.appendAudit({
    action: 'download_link.revoked',
    actor,
    resourceType: 'download_link',
    resourceId: link.id,
    details: { reason: link.revokeReason, tenantId: link.tenantId },
  });
  store.save();
  return link;
}

function evaluateExportGate(store, {
  blueprintId,
  tenantId,
  unmaskedPii = false,
  strictWarn = false,
} = {}) {
  const blockers = [];
  const warnings = [];

  if (store.state.workspaceFreeze && store.state.workspaceFreeze.frozen) {
    blockers.push({ code: 'WORKSPACE_FROZEN', message: store.state.workspaceFreeze.reason || 'Global export freeze is active' });
  }
  if (tenantId && store.state.tenantFreezes && store.state.tenantFreezes[tenantId] && store.state.tenantFreezes[tenantId].frozen) {
    blockers.push({ code: 'TENANT_FROZEN', message: `Tenant ${tenantId} exports are frozen` });
  }

  const bp = blueprintId ? store.state.blueprints.find((b) => b.id === blueprintId) : null;
  if (blueprintId && !bp) {
    blockers.push({ code: 'BLUEPRINT_NOT_FOUND', message: `Blueprint ${blueprintId} does not exist` });
  }

  if (bp) {
    if (bp.status !== 'active') {
      blockers.push({ code: 'BLUEPRINT_DEPRECATED', message: `Blueprint ${bp.id} is ${bp.status}` });
    }
    const lint = lintBlueprint(bp);
    if (!lint.valid) {
      blockers.push({ code: 'BLUEPRINT_LINT_FAILED', message: `Blueprint has ${lint.errorCount} lint error(s)` });
    }
    if (lint.warningCount > 0) {
      warnings.push({ code: 'BLUEPRINT_LINT_WARNINGS', message: `Blueprint has ${lint.warningCount} masking warning(s)` });
    }
    if (unmaskedPii && bp.piiColumnCount > 0 && bp.requiresWaiverForRawPii) {
      const waiver = tenantId
        ? findActiveWaiver(store, {
            blueprintId: bp.id,
            blueprintVersionSha256: bp.blueprintVersionSha256,
            tenantId,
            kind: 'unmasked_pii',
          })
        : null;
      if (!waiver) {
        blockers.push({
          code: 'RAW_PII_WAIVER_REQUIRED',
          message: `Unmasked PII export on blueprint ${bp.id} requires an active EXWA1 waiver for tenant ${tenantId || '(missing)'}`,
        });
      } else {
        warnings.push({
          code: 'ACTIVE_PII_WAIVER_IN_USE',
          message: `Using approved EXWA1 waiver ${waiver.id} (expires ${waiver.expiresAt})`,
        });
      }
    }
  }

  const failedSchedules = store.state.schedules.filter(
    (s) => (!blueprintId || s.blueprintId === blueprintId) && (!tenantId || s.tenantId === tenantId) && s.lastStatus === 'failed'
  );
  if (failedSchedules.length > 0) {
    warnings.push({
      code: 'FAILED_SCHEDULE_PRESENT',
      message: `${failedSchedules.length} schedule(s) had a failed last run`,
    });
  }

  let decision = 'ALLOW';
  if (blockers.length > 0 || (strictWarn && warnings.length > 0)) {
    decision = 'BLOCK';
  } else if (warnings.length > 0) {
    decision = 'WARN';
  }

  return {
    decision,
    allowed: decision !== 'BLOCK',
    blueprintId: blueprintId || null,
    tenantId: tenantId || null,
    unmaskedPii: Boolean(unmaskedPii),
    blockers,
    warnings,
    evaluatedAt: new Date().toISOString(),
  };
}

module.exports = {
  ingestDatasetRows,
  checkFreezeGuards,
  issueDownloadLink,
  runExport,
  downloadExportByToken,
  revokeDownloadLink,
  evaluateExportGate,
};
