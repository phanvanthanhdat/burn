'use strict';

const crypto = require('crypto');
const {
  buildBomCsv,
  escapeHtml,
  scrubSecretsDeep,
} = require('./security');

function maskValue(value, col, { salt = 'exportforge', unmaskedPii = false } = {}) {
  if (value === null || value === undefined) return '';
  if (unmaskedPii || col.maskStrategy === 'none') {
    return value;
  }
  const str = String(value);
  switch (col.maskStrategy) {
    case 'redact':
      return '[REDACTED]';
    case 'partial_email': {
      const atIdx = str.indexOf('@');
      if (atIdx <= 0) return '***@***';
      const local = str.slice(0, atIdx);
      const domain = str.slice(atIdx + 1);
      const prefix = local.length <= 2 ? local[0] : `${local[0]}***${local[local.length - 1]}`;
      return `${prefix}@${domain}`;
    }
    case 'last4': {
      const digits = str.replace(/\s+/g, '');
      if (digits.length <= 4) return '****';
      return `${'*'.repeat(Math.min(8, digits.length - 4))}${digits.slice(-4)}`;
    }
    case 'hash_sha256': {
      const digest = crypto.createHmac('sha256', String(salt)).update(str).digest('hex').slice(0, 16);
      return `sha256:${digest}`;
    }
    case 'generalize_bucket': {
      const num = Number(value);
      if (Number.isFinite(num)) {
        const size = Number(col.bucketSize) > 0 ? Number(col.bucketSize) : 100;
        const low = Math.floor(num / size) * size;
        const high = low + size - 1;
        return `${low}-${high}`;
      }
      if (/^\d{4}-\d{2}-\d{2}/.test(str)) {
        return str.slice(0, 7);
      }
      return '[GENERALIZED]';
    }
    case 'drop':
      return undefined;
    default:
      return '[REDACTED]';
  }
}

function matchesFilter(row, filter) {
  const actual = row[filter.field];
  const expected = filter.value;
  switch (filter.op) {
    case 'eq':
      return actual === expected || String(actual) === String(expected);
    case 'neq':
      return actual !== expected && String(actual) !== String(expected);
    case 'gt':
      return Number(actual) > Number(expected);
    case 'gte':
      return Number(actual) >= Number(expected);
    case 'lt':
      return Number(actual) < Number(expected);
    case 'lte':
      return Number(actual) <= Number(expected);
    case 'in':
      return Array.isArray(expected) && expected.some((v) => v === actual || String(v) === String(actual));
    case 'contains':
      return String(actual ?? '').toLowerCase().includes(String(expected ?? '').toLowerCase());
    default:
      return true;
  }
}

function applyGroupingAndAggregations(rows, blueprint) {
  const groupBy = Array.isArray(blueprint.groupBy) ? blueprint.groupBy : [];
  const aggregations = Array.isArray(blueprint.aggregations) ? blueprint.aggregations : [];
  if (groupBy.length === 0 || aggregations.length === 0) {
    return null;
  }

  const buckets = new Map();
  for (const row of rows) {
    const keyParts = groupBy.map((k) => String(row[k] ?? ''));
    const bucketKey = keyParts.join('\u001f');
    if (!buckets.has(bucketKey)) {
      const seed = {};
      groupBy.forEach((k, idx) => {
        seed[k] = row[k] ?? keyParts[idx];
      });
      buckets.set(bucketKey, { group: seed, items: [] });
    }
    buckets.get(bucketKey).items.push(row);
  }

  const out = [];
  for (const { group, items } of buckets.values()) {
    const aggRow = { ...group };
    for (const agg of aggregations) {
      const vals = agg.field
        ? items.map((r) => Number(r[agg.field])).filter((n) => Number.isFinite(n))
        : [];
      switch (agg.op) {
        case 'count':
          aggRow[agg.as] = items.length;
          break;
        case 'sum':
          aggRow[agg.as] = Math.round(vals.reduce((a, b) => a + b, 0) * 100) / 100;
          break;
        case 'avg':
          aggRow[agg.as] = vals.length > 0
            ? Math.round((vals.reduce((a, b) => a + b, 0) / vals.length) * 100) / 100
            : 0;
          break;
        case 'min':
          aggRow[agg.as] = vals.length > 0 ? Math.min(...vals) : 0;
          break;
        case 'max':
          aggRow[agg.as] = vals.length > 0 ? Math.max(...vals) : 0;
          break;
        default:
          aggRow[agg.as] = items.length;
      }
    }
    out.push(aggRow);
  }
  return out;
}

function executeBlueprintTransform({
  blueprint,
  allDatasetRows,
  tenantId,
  runtimeFilters = [],
  sort = null,
  unmaskedPii = false,
  maskingSalt = 'exportforge',
  rowLimitOverride = null,
}) {
  // 1. Strict multi-tenant isolation filter — zero cross-tenant leakage
  const tenantRows = (Array.isArray(allDatasetRows) ? allDatasetRows : []).filter(
    (r) => r && String(r.tenantId) === String(tenantId)
  );

  // 2. Apply blueprint default filters + runtime filters (whitelisted columns only)
  const allowedFields = new Set(blueprint.columns.map((c) => c.key));
  const combinedFilters = [
    ...(Array.isArray(blueprint.defaultFilters) ? blueprint.defaultFilters : []),
    ...(Array.isArray(runtimeFilters) ? runtimeFilters.filter((f) => f && allowedFields.has(f.field)) : []),
  ];

  let filtered = tenantRows.filter((row) => combinedFilters.every((flt) => matchesFilter(row, flt)));

  // 3. Enforce maxRows cap unless backed by waiver override
  const effectiveMaxRows = rowLimitOverride && Number(rowLimitOverride) > blueprint.maxRows
    ? Number(rowLimitOverride)
    : blueprint.maxRows;
  if (filtered.length > effectiveMaxRows) {
    const err = new Error(`Row count (${filtered.length}) exceeds blueprint maxRows cap (${effectiveMaxRows})`);
    err.statusCode = 409;
    err.code = 'ROW_LIMIT_EXCEEDED';
    err.details = { rowCount: filtered.length, maxRows: effectiveMaxRows };
    throw err;
  }

  // 4. Optional group-by aggregation before column projection
  const aggregated = applyGroupingAndAggregations(filtered, blueprint);
  const workingRows = aggregated || filtered;

  // 5. Sort deterministically
  const activeSort = sort && sort.field ? sort : blueprint.defaultSort;
  if (activeSort && activeSort.field) {
    const dir = activeSort.direction === 'desc' ? -1 : 1;
    const f = activeSort.field;
    workingRows.sort((a, b) => {
      const av = a[f];
      const bv = b[f];
      if (av === bv) return 0;
      if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir;
      return String(av ?? '').localeCompare(String(bv ?? '')) * dir;
    });
  }

  // 6. Project & Mask columns + scrub accidental secrets in strings
  const activeColumns = blueprint.columns.filter((c) => c.maskStrategy !== 'drop' || unmaskedPii);
  const maskedColumns = [];
  let redactedFieldCount = 0;
  let scrubbedSecretCount = 0;

  for (const c of blueprint.columns) {
    if (!unmaskedPii && c.maskStrategy !== 'none') {
      maskedColumns.push({ key: c.key, piiClass: c.piiClass, strategy: c.maskStrategy });
    }
  }

  const projectedRows = workingRows.map((row) => {
    const out = {};
    for (const col of activeColumns) {
      const rawVal = row[col.key];
      let val = maskValue(rawVal, col, { salt: maskingSalt, unmaskedPii });
      if (!unmaskedPii && col.maskStrategy !== 'none' && rawVal !== undefined && rawVal !== null) {
        redactedFieldCount += 1;
      }
      if (typeof val === 'string') {
        const scrubbed = scrubSecretsDeep(val);
        if (scrubbed.redactedCount > 0) {
          scrubbedSecretCount += scrubbed.redactedCount;
          val = scrubbed.sanitized;
        }
      }
      out[col.key] = val;
    }
    return out;
  });

  // Compute summary metrics for HTML report headers
  const numericTotals = {};
  for (const col of activeColumns) {
    if (col.type === 'number' || col.type === 'currency') {
      let sum = 0;
      let count = 0;
      for (const r of projectedRows) {
        const n = Number(r[col.key]);
        if (Number.isFinite(n)) {
          sum += n;
          count += 1;
        }
      }
      if (count > 0) {
        numericTotals[col.key] = { label: col.label, sum: Math.round(sum * 100) / 100, count };
      }
    }
  }

  return {
    columns: activeColumns,
    rows: projectedRows,
    rowCount: projectedRows.length,
    maskedColumns,
    redactedFieldCount,
    scrubbedSecretCount,
    numericTotals,
  };
}

function renderExportPayload({
  format,
  blueprint,
  tenantId,
  exportNumber,
  watermarkTag,
  transformed,
  unmaskedPii = false,
}) {
  const fmt = String(format || 'csv').toLowerCase();
  const headers = transformed.columns.map((c) => c.label || c.key);
  const keys = transformed.columns.map((c) => c.key);

  if (fmt === 'csv') {
    const matrix = transformed.rows.map((r) => keys.map((k) => r[k]));
    return {
      contentType: 'text/csv; charset=utf-8',
      extension: 'csv',
      buffer: buildBomCsv(headers, matrix),
    };
  }

  if (fmt === 'ndjson') {
    const lines = transformed.rows.map((r) => JSON.stringify(r)).join('\n');
    return {
      contentType: 'application/x-ndjson; charset=utf-8',
      extension: 'ndjson',
      buffer: Buffer.from(`${lines}${lines ? '\n' : ''}`, 'utf8'),
    };
  }

  if (fmt === 'json') {
    const envelope = {
      exportNumber,
      blueprintId: blueprint.id,
      blueprintName: blueprint.name,
      blueprintVersion: blueprint.version,
      tenantId,
      generatedAt: new Date().toISOString(),
      watermark: blueprint.branding.watermarkEnabled ? watermarkTag : null,
      unmaskedPii: Boolean(unmaskedPii),
      maskedColumns: transformed.maskedColumns,
      rowCount: transformed.rowCount,
      rows: transformed.rows,
    };
    return {
      contentType: 'application/json; charset=utf-8',
      extension: 'json',
      buffer: Buffer.from(JSON.stringify(envelope, null, 2), 'utf8'),
    };
  }

  if (fmt === 'html') {
    const brand = blueprint.branding || {};
    const accent = /^#[0-9a-fA-F]{6}$/.test(String(brand.accentColor || '')) ? brand.accentColor : '#0284c7';
    const kpiCards = [
      `<div class="kpi"><div class="kpi-label">Report Number</div><div class="kpi-val">${escapeHtml(exportNumber)}</div></div>`,
      `<div class="kpi"><div class="kpi-label">Tenant</div><div class="kpi-val">${escapeHtml(tenantId)}</div></div>`,
      `<div class="kpi"><div class="kpi-label">Total Rows</div><div class="kpi-val">${escapeHtml(transformed.rowCount)}</div></div>`,
      `<div class="kpi"><div class="kpi-label">PII Protection</div><div class="kpi-val">${unmaskedPii ? 'Waiver Unmasked' : `${transformed.maskedColumns.length} Masked Cols`}</div></div>`,
    ];
    for (const total of Object.values(transformed.numericTotals).slice(0, 2)) {
      kpiCards.push(
        `<div class="kpi"><div class="kpi-label">Total ${escapeHtml(total.label)}</div><div class="kpi-val">${escapeHtml(total.sum.toLocaleString('en-US'))}</div></div>`
      );
    }

    const headCells = headers.map((h) => `<th>${escapeHtml(h)}</th>`).join('');
    const bodyRows = transformed.rows
      .map((r) => `<tr>${keys.map((k) => `<td>${escapeHtml(r[k] ?? '')}</td>`).join('')}</tr>`)
      .join('\n');

    const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${escapeHtml(blueprint.name)} — ${escapeHtml(exportNumber)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 28px; }
  .header { border-bottom: 3px solid ${accent}; padding-bottom: 14px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
  .brand { font-size: 20px; font-weight: 800; color: ${accent}; letter-spacing: 0.5px; }
  .meta { font-size: 12px; color: #475569; text-align: right; }
  .watermark { background: #f1f5f9; border-left: 4px solid ${accent}; padding: 8px 12px; font-size: 12px; color: #334155; margin-bottom: 16px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 18px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; }
  .kpi-label { font-size: 11px; color: #64748b; text-transform: uppercase; }
  .kpi-val { font-size: 16px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th { background: #f8fafc; border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; }
  td { border: 1px solid #e2e8f0; padding: 6px 8px; }
  .footer { margin-top: 22px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 11px; color: #64748b; }
  @media print { body { margin: 12mm; } }
</style>
</head>
<body>
  <div class="header">
    <div>
      <div class="brand">${escapeHtml(brand.logoText || 'EXPORTFORGE')} · ${escapeHtml(brand.companyName || 'White-Label Report')}</div>
      <div style="font-size:15px;font-weight:600;margin-top:4px;">${escapeHtml(blueprint.name)}</div>
    </div>
    <div class="meta">
      <div>${escapeHtml(exportNumber)} · Blueprint v${escapeHtml(blueprint.version)}</div>
      <div>Generated ${escapeHtml(new Date().toISOString())}</div>
    </div>
  </div>
  ${brand.watermarkEnabled ? `<div class="watermark"><strong>Forensic Watermark:</strong> ${escapeHtml(watermarkTag)} · Tenant Scope: ${escapeHtml(tenantId)}</div>` : ''}
  <div class="kpis">${kpiCards.join('')}</div>
  <table>
    <thead><tr>${headCells}</tr></thead>
    <tbody>${bodyRows}</tbody>
  </table>
  <div class="footer">${escapeHtml(brand.footerNote || 'Confidential Customer Report')}</div>
</body>
</html>`;
    return {
      contentType: 'text/html; charset=utf-8',
      extension: 'html',
      buffer: Buffer.from(html, 'utf8'),
    };
  }

  const err = new Error(`Unsupported export format: ${fmt}`);
  err.statusCode = 400;
  err.code = 'UNSUPPORTED_FORMAT';
  throw err;
}

module.exports = {
  maskValue,
  executeBlueprintTransform,
  renderExportPayload,
};
