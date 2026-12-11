'use strict';

/**
 * Pure-JS RFC 4180 CSV parser + JSON/NDJSON normalizer
 * + Deterministic Damerau-Levenshtein & Token-Jaccard Fuzzy Column Auto-Mapper
 */

function detectDelimiter(text) {
  const firstLine = String(text || '').split(/\r?\n/).find((l) => l.trim().length > 0) || '';
  const counts = {
    ',': (firstLine.match(/,/g) || []).length,
    ';': (firstLine.match(/;/g) || []).length,
    '\t': (firstLine.match(/\t/g) || []).length,
  };
  if (counts['\t'] > counts[','] && counts['\t'] >= counts[';']) return '\t';
  if (counts[';'] > counts[',']) return ';';
  return ',';
}

function parseCsvText(rawText, { delimiter = null } = {}) {
  let text = String(rawText || '');
  if (text.charCodeAt(0) === 0xfeff) {
    text = text.slice(1);
  }
  if (!text.trim()) {
    return { headers: [], rows: [], delimiter: delimiter || ',' };
  }
  const delim = delimiter || detectDelimiter(text);
  const records = [];
  let row = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const next = text[i + 1];

    if (inQuotes) {
      if (ch === '"') {
        if (next === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"' && field === '') {
      inQuotes = true;
    } else if (ch === delim) {
      row.push(field);
      field = '';
    } else if (ch === '\r' && next === '\n') {
      row.push(field);
      records.push(row);
      row = [];
      field = '';
      i += 1;
    } else if (ch === '\n' || ch === '\r') {
      row.push(field);
      records.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    records.push(row);
  }

  const nonEmpty = records.filter((r) => r.some((cell) => String(cell).trim() !== ''));
  if (nonEmpty.length === 0) {
    return { headers: [], rows: [], delimiter: delim };
  }

  const rawHeaders = nonEmpty[0].map((h, idx) => String(h || '').trim() || `column_${idx + 1}`);
  const rows = [];
  for (let r = 1; r < nonEmpty.length; r += 1) {
    const vals = nonEmpty[r];
    const obj = {};
    for (let c = 0; c < rawHeaders.length; c += 1) {
      obj[rawHeaders[c]] = vals[c] !== undefined ? vals[c] : '';
    }
    rows.push(obj);
  }

  return { headers: rawHeaders, rows, delimiter: delim };
}

function parseJsonRows(rawRows) {
  let list = rawRows;
  if (typeof rawRows === 'string') {
    const trimmed = rawRows.trim();
    if (trimmed.startsWith('[')) {
      list = JSON.parse(trimmed);
    } else {
      list = trimmed
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => JSON.parse(l));
    }
  }
  if (!Array.isArray(list)) {
    const err = new Error('JSON import payload must be an array of row objects or NDJSON');
    err.statusCode = 400;
    err.code = 'INVALID_JSON_ROWS';
    throw err;
  }
  const headerSet = new Set();
  for (const item of list) {
    if (item && typeof item === 'object' && !Array.isArray(item)) {
      for (const k of Object.keys(item)) {
        if (k !== '__proto__' && k !== 'constructor' && k !== 'prototype') {
          headerSet.add(k);
        }
      }
    }
  }
  return { headers: Array.from(headerSet), rows: list };
}

// --- Fuzzy Header Matching (Damerau-Levenshtein + Token Jaccard + Learned Memory) ---
function normalizeHeaderToken(str) {
  return String(str || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function splitTokens(str) {
  return normalizeHeaderToken(str).split('_').filter(Boolean);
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
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && s[i - 1] === t[j - 2] && s[i - 2] === t[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
  }
  return d[m][n];
}

function stringSimilarity(a, b) {
  const normA = normalizeHeaderToken(a).replace(/_/g, '');
  const normB = normalizeHeaderToken(b).replace(/_/g, '');
  if (!normA || !normB) return 0;
  if (normA === normB) return 1;
  const dist = damerauLevenshtein(normA, normB);
  const maxLen = Math.max(normA.length, normB.length);
  return Number(Math.max(0, 1 - dist / maxLen).toFixed(4));
}

function tokenJaccard(a, b) {
  const setA = new Set(splitTokens(a));
  const setB = new Set(splitTokens(b));
  if (setA.size === 0 || setB.size === 0) return 0;
  let inter = 0;
  for (const tok of setA) {
    if (setB.has(tok)) inter += 1;
  }
  const union = setA.size + setB.size - inter;
  return union === 0 ? 0 : inter / union;
}

const COMMON_SYNONYMS = {
  email: ['e_mail', 'email_address', 'mail', 'contact_email', 'work_email', 'cust_email'],
  first_name: ['fname', 'given_name', 'first', 'firstname'],
  last_name: ['lname', 'surname', 'family_name', 'last', 'lastname'],
  full_name: ['name', 'contact_name', 'customer_name', 'employee_name'],
  phone: ['phone_number', 'tel', 'telephone', 'mobile', 'cell', 'contact_phone'],
  company: ['company_name', 'organization', 'org', 'account_name', 'business'],
  amount_cents: ['amount', 'total', 'price', 'invoice_amount', 'amount_usd', 'subtotal'],
  currency: ['curr', 'currency_code', 'ccy'],
  status: ['state', 'stage', 'lifecycle_status'],
  sku: ['product_sku', 'item_code', 'part_number', 'product_code'],
};

function scoreHeaderAgainstField(sourceHeader, field, learnedTargetKey = null) {
  const normSrc = normalizeHeaderToken(sourceHeader);
  if (!normSrc) return { score: 0, reason: 'EMPTY' };

  if (learnedTargetKey && learnedTargetKey === field.key) {
    return { score: 0.99, reason: 'LEARNED_MEMORY' };
  }
  if (normSrc === normalizeHeaderToken(field.key)) {
    return { score: 1.0, reason: 'EXACT_KEY' };
  }
  if (normSrc === normalizeHeaderToken(field.label)) {
    return { score: 0.97, reason: 'EXACT_LABEL' };
  }

  for (const alias of field.aliases || []) {
    if (normSrc === normalizeHeaderToken(alias)) {
      return { score: 0.96, reason: 'EXACT_ALIAS' };
    }
  }

  const syns = COMMON_SYNONYMS[field.key] || [];
  if (syns.includes(normSrc)) {
    return { score: 0.92, reason: 'BUILT_IN_SYNONYM' };
  }

  // Fuzzy score across key, label, aliases, and synonyms
  const candidates = [field.key, field.label, ...(field.aliases || []), ...syns];
  let best = 0;
  const srcTokens = new Set(splitTokens(sourceHeader));
  for (const cand of candidates) {
    const dl = stringSimilarity(sourceHeader, cand);
    const jac = tokenJaccard(sourceHeader, cand);
    const candTokens = new Set(splitTokens(cand));
    let inter = 0;
    for (const tok of srcTokens) {
      if (candTokens.has(tok)) inter += 1;
    }
    const containment = srcTokens.size > 0 && candTokens.size > 0
      ? inter / Math.min(srcTokens.size, candTokens.size)
      : 0;
    const blended = Number((dl * 0.55 + jac * 0.25 + containment * 0.20).toFixed(4));
    const peak = Math.max(dl * 0.92, blended, containment === 1 && inter >= 1 ? 0.78 : 0);
    if (peak > best) best = peak;
  }

  return { score: Number(Math.min(0.91, best).toFixed(4)), reason: 'FUZZY_DAMERAU_JACCARD' };
}

function autoMapHeaders(sourceHeaders, blueprint, { tenantId = 'default', mappingMemory = {}, threshold = 0.62 } = {}) {
  const mappings = {}; // targetFieldKey -> sourceHeader
  const headerDetails = [];
  const usedTargets = new Set();

  // Compute all pairwise scores so greedy highest-confidence assignment avoids collisions
  const pairs = [];
  for (const src of sourceHeaders) {
    const normSrc = normalizeHeaderToken(src);
    const memKey = `${String(tenantId).toLowerCase()}::${blueprint.blueprintKey}::${normSrc}`;
    const learnedTarget = mappingMemory[memKey] || null;

    const ranked = [];
    for (const field of blueprint.fields) {
      const { score, reason } = scoreHeaderAgainstField(src, field, learnedTarget);
      ranked.push({ targetField: field.key, score, reason });
      pairs.push({ sourceHeader: src, targetField: field.key, score, reason });
    }
    ranked.sort((a, b) => b.score - a.score);
    headerDetails.push({
      sourceHeader: src,
      mappedTo: null,
      confidence: 0,
      matchReason: 'UNMAPPED',
      suggestions: ranked.slice(0, 3),
    });
  }

  pairs.sort((a, b) => b.score - a.score);
  const usedSources = new Set();
  for (const p of pairs) {
    if (p.score < threshold) break;
    if (usedSources.has(p.sourceHeader) || usedTargets.has(p.targetField)) continue;
    usedSources.add(p.sourceHeader);
    usedTargets.add(p.targetField);
    mappings[p.targetField] = p.sourceHeader;
    const detail = headerDetails.find((d) => d.sourceHeader === p.sourceHeader);
    if (detail) {
      detail.mappedTo = p.targetField;
      detail.confidence = p.score;
      detail.matchReason = p.reason;
    }
  }

  const unmappedSourceHeaders = sourceHeaders.filter((h) => !usedSources.has(h));
  const missingRequiredFields = blueprint.fields
    .filter((f) => f.required && !mappings[f.key])
    .map((f) => f.key);

  const mappedCount = Object.keys(mappings).length;
  const avgConfidence =
    mappedCount > 0
      ? Number(
          (
            headerDetails
              .filter((d) => d.mappedTo)
              .reduce((acc, d) => acc + d.confidence, 0) / mappedCount
          ).toFixed(4)
        )
      : 0;

  return {
    mappings,
    headerDetails,
    unmappedSourceHeaders,
    missingRequiredFields,
    mappedCount,
    avgConfidence,
  };
}

function recordMappingMemory(store, tenantId, blueprintKey, mappings) {
  if (!store.state.mappingMemory) store.state.mappingMemory = {};
  for (const [targetField, sourceHeader] of Object.entries(mappings || {})) {
    if (!sourceHeader) continue;
    const normSrc = normalizeHeaderToken(sourceHeader);
    if (!normSrc) continue;
    const memKey = `${String(tenantId || 'default').toLowerCase()}::${blueprintKey}::${normSrc}`;
    store.state.mappingMemory[memKey] = targetField;
  }
}

module.exports = {
  detectDelimiter,
  parseCsvText,
  parseJsonRows,
  normalizeHeaderToken,
  damerauLevenshtein,
  autoMapHeaders,
  recordMappingMemory,
};
