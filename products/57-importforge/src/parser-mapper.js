'use strict';

const { sanitizeObject } = require('./security');

function detectDelimiter(sampleLine) {
  const line = String(sampleLine || '');
  const candidates = [',', ';', '\t', '|'];
  let best = ',';
  let bestCount = -1;
  for (const delim of candidates) {
    let inQuotes = false;
    let count = 0;
    for (let i = 0; i < line.length; i += 1) {
      const ch = line[i];
      if (ch === '"') inQuotes = !inQuotes;
      else if (!inQuotes && ch === delim) count += 1;
    }
    if (count > bestCount) {
      bestCount = count;
      best = delim;
    }
  }
  return bestCount > 0 ? best : ',';
}

function parseCsvText(rawText, options = {}) {
  let text = String(rawText ?? '');
  if (text.charCodeAt(0) === 0xFEFF) text = text.slice(1);
  if (!text.trim()) {
    return { format: 'csv', delimiter: ',', headers: [], rows: [] };
  }
  const firstNewline = text.search(/\r?\n/);
  const firstLine = firstNewline === -1 ? text : text.slice(0, firstNewline);
  const delimiter = options.delimiter || detectDelimiter(firstLine);

  const records = [];
  let row = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === delimiter) {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (text[i + 1] === '\n') i += 1;
      row.push(field);
      field = '';
      if (row.some((cell) => cell !== '')) records.push(row);
      row = [];
    } else if (ch === '\n') {
      row.push(field);
      field = '';
      if (row.some((cell) => cell !== '')) records.push(row);
      row = [];
    } else {
      field += ch;
    }
  }
  if (field !== '' || row.length > 0) {
    row.push(field);
    if (row.some((cell) => cell !== '')) records.push(row);
  }

  if (records.length === 0) {
    return { format: 'csv', delimiter, headers: [], rows: [] };
  }
  const headers = records[0].map((h, idx) => String(h || '').trim() || `column_${idx + 1}`);
  const rows = [];
  for (let r = 1; r < records.length; r += 1) {
    const cells = records[r];
    const obj = {};
    for (let c = 0; c < headers.length; c += 1) {
      obj[headers[c]] = cells[c] !== undefined ? cells[c] : '';
    }
    rows.push(obj);
  }
  return { format: 'csv', delimiter, headers, rows };
}

function parseImportPayload({ format = 'auto', content, rows }) {
  if (Array.isArray(rows)) {
    const cleanRows = rows.map((r) => sanitizeObject(r || {}));
    const headerSet = new Set();
    for (const r of cleanRows) {
      if (r && typeof r === 'object') {
        for (const k of Object.keys(r)) headerSet.add(k);
      }
    }
    return {
      format: 'json',
      headers: Array.from(headerSet),
      rows: cleanRows,
    };
  }

  const text = String(content ?? '').trim();
  if (!text) {
    return { format: format === 'auto' ? 'csv' : format, headers: [], rows: [] };
  }

  const wantsJson = format === 'json' || (format === 'auto' && (text.startsWith('[') || text.startsWith('{')));
  if (wantsJson) {
    try {
      const parsed = JSON.parse(text);
      const arr = Array.isArray(parsed) ? parsed : (Array.isArray(parsed.rows) ? parsed.rows : [parsed]);
      return parseImportPayload({ rows: arr });
    } catch {
      // Try NDJSON
      const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      const parsedLines = [];
      let allJson = true;
      for (const line of lines) {
        try {
          parsedLines.push(JSON.parse(line));
        } catch {
          allJson = false;
          break;
        }
      }
      if (allJson && parsedLines.length > 0) {
        return parseImportPayload({ rows: parsedLines });
      }
    }
  }

  return parseCsvText(content);
}

function normalizeHeaderToken(input) {
  return String(input ?? '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

function damerauLevenshtein(a, b) {
  const s = String(a || '');
  const t = String(b || '');
  const m = s.length;
  const n = t.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const d = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) d[i][0] = i;
  for (let j = 0; j <= n; j += 1) d[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      d[i][j] = Math.min(
        d[i - 1][j] + 1,
        d[i][j - 1] + 1,
        d[i - 1][j - 1] + cost
      );
      if (i > 1 && j > 1 && s[i - 1] === t[j - 2] && s[i - 2] === t[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
  }
  return d[m][n];
}

function tokenJaccard(aNorm, bNorm) {
  const setA = new Set(aNorm.split(' ').filter(Boolean));
  const setB = new Set(bNorm.split(' ').filter(Boolean));
  if (setA.size === 0 || setB.size === 0) return 0;
  let inter = 0;
  for (const tok of setA) {
    if (setB.has(tok)) inter += 1;
  }
  return inter / (setA.size + setB.size - inter);
}

function inferSampleColumnType(samples) {
  const nonEmpty = (samples || []).map((v) => String(v ?? '').trim()).filter(Boolean).slice(0, 20);
  if (nonEmpty.length === 0) return null;
  const checks = [
    { type: 'email', re: /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/ },
    { type: 'uuid', re: /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i },
    { type: 'url', re: /^https?:\/\/[^\s]+$/i },
    { type: 'currency_cents', re: /^[$€£¥]?\s*-?\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?$/ },
    { type: 'date_iso', re: /^(?:\d{4}-\d{2}-\d{2}|\d{1,2}\/\d{1,2}\/\d{2,4})$/ },
    { type: 'phone_e164', re: /^\+?[\d\s().-]{8,18}$/ },
    { type: 'boolean', re: /^(?:true|false|yes|no|y|n|0|1)$/i },
  ];
  for (const c of checks) {
    const matched = nonEmpty.filter((v) => c.re.test(v)).length;
    if (matched / nonEmpty.length >= 0.75) {
      if (c.type === 'currency_cents' && !nonEmpty.some((v) => /[$€£¥.,]/.test(v))) continue;
      return c.type;
    }
  }
  return null;
}

function scoreHeaderAgainstColumn(sourceHeader, col, inferredType) {
  const rawSrc = String(sourceHeader || '').trim();
  const normSrc = normalizeHeaderToken(rawSrc);
  const compactSrc = normSrc.replace(/\s+/g, '');
  if (!normSrc) return { score: 0, method: 'none' };

  const normKey = normalizeHeaderToken(col.key);
  const normLabel = normalizeHeaderToken(col.label);
  const compactKey = normKey.replace(/\s+/g, '');
  const compactLabel = normLabel.replace(/\s+/g, '');

  if (rawSrc === col.key || normSrc === normKey || compactSrc === compactKey) {
    return { score: 1.0, method: 'exact_key' };
  }
  if (rawSrc.toLowerCase() === String(col.label || '').toLowerCase() || normSrc === normLabel || compactSrc === compactLabel) {
    return { score: 0.97, method: 'exact_label' };
  }

  for (const alias of col.aliases || []) {
    const normAlias = normalizeHeaderToken(alias);
    const compactAlias = normAlias.replace(/\s+/g, '');
    if (normSrc === normAlias || compactSrc === compactAlias) {
      return { score: 0.94, method: 'alias_match' };
    }
  }

  const candidates = [normKey, normLabel, ...(col.aliases || []).map(normalizeHeaderToken)].filter(Boolean);
  let bestSim = 0;
  for (const cand of candidates) {
    const compactCand = cand.replace(/\s+/g, '');
    const jaccard = tokenJaccard(normSrc, cand);
    const dist = damerauLevenshtein(compactSrc, compactCand);
    const maxLen = Math.max(compactSrc.length, compactCand.length, 1);
    const dlSim = Math.max(0, 1 - dist / maxLen);
    const containsBoost = (compactSrc.includes(compactCand) || compactCand.includes(compactSrc)) && Math.min(compactSrc.length, cand.length) >= 4 ? 0.12 : 0;
    const candTokens = cand.split(' ').filter(Boolean);
    const prefixAbbrevScore = compactSrc.length >= 3 && (compactCand.startsWith(compactSrc) || candTokens.some((t) => t === compactSrc || (t.startsWith(compactSrc) && t.length >= 4))) ? 0.78 : 0;
    const blended = Math.min(0.91, Math.max(dlSim * 0.72 + jaccard * 0.28, jaccard * 0.85, prefixAbbrevScore) + containsBoost);
    if (blended > bestSim) bestSim = blended;
  }

  let typeBoost = 0;
  if (inferredType && inferredType === col.type) {
    typeBoost = bestSim >= 0.45 ? 0.08 : 0.18;
  }
  const finalScore = Number(Math.min(0.93, bestSim + typeBoost).toFixed(4));
  if (finalScore >= 0.56) {
    return { score: finalScore, method: typeBoost > 0 ? 'fuzzy_plus_type' : 'fuzzy_dl' };
  }
  return { score: finalScore, method: 'below_threshold' };
}

function autoMapHeaders(blueprint, sourceHeaders, sampleRows = []) {
  const headers = Array.isArray(sourceHeaders) ? sourceHeaders : [];
  const candidates = [];

  for (const srcHeader of headers) {
    const samples = (sampleRows || []).slice(0, 20).map((r) => (r ? r[srcHeader] : ''));
    const inferredType = inferSampleColumnType(samples);
    for (const col of blueprint.columns || []) {
      const { score, method } = scoreHeaderAgainstColumn(srcHeader, col, inferredType);
      if (score >= 0.56) {
        candidates.push({
          sourceHeader: srcHeader,
          targetKey: col.key,
          confidence: score,
          method,
          inferredType,
        });
      }
    }
  }

  candidates.sort((a, b) => b.confidence - a.confidence);
  const usedSources = new Set();
  const usedTargets = new Set();
  const mapping = {};
  const details = [];

  for (const cand of candidates) {
    if (usedSources.has(cand.sourceHeader) || usedTargets.has(cand.targetKey)) continue;
    usedSources.add(cand.sourceHeader);
    usedTargets.add(cand.targetKey);
    mapping[cand.sourceHeader] = cand.targetKey;
    details.push(cand);
  }

  const unmappedHeaders = headers.filter((h) => !usedSources.has(h));
  const missingRequiredColumns = (blueprint.columns || [])
    .filter((c) => c.required && (c.defaultValue === null || c.defaultValue === undefined) && !usedTargets.has(c.key))
    .map((c) => c.key);

  const avgConfidence = details.length > 0
    ? Number((details.reduce((acc, d) => acc + d.confidence, 0) / details.length).toFixed(4))
    : 0;

  let status = 'READY';
  if (missingRequiredColumns.length > 0) status = 'BLOCKED';
  else if (details.some((d) => d.confidence < 0.85) || unmappedHeaders.length > 0) status = 'NEEDS_REVIEW';

  return {
    status,
    mapping,
    details,
    unmappedHeaders,
    missingRequiredColumns,
    averageConfidence: avgConfidence,
  };
}

module.exports = {
  detectDelimiter,
  parseCsvText,
  parseImportPayload,
  damerauLevenshtein,
  autoMapHeaders,
};
