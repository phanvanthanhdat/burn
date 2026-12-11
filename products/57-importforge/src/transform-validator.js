'use strict';

const {
  sanitizeObject,
  detectSecretsInCell,
  sha256Hex,
  canonicalJson,
} = require('./security');

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DATE_ISO_RE = /^\d{4}-\d{2}-\d{2}$/;
const PHONE_E164_RE = /^\+[1-9]\d{6,14}$/;

function parseCurrencyToCents(raw) {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return Math.round(raw * 100);
  }
  const str = String(raw ?? '').trim();
  if (!str) return null;
  let negative = false;
  let cleaned = str;
  if (cleaned.startsWith('(') && cleaned.endsWith(')')) {
    negative = true;
    cleaned = cleaned.slice(1, -1);
  }
  cleaned = cleaned.replace(/[$€£¥,\s]/g, '');
  if (cleaned.startsWith('-')) {
    negative = !negative;
    cleaned = cleaned.slice(1);
  } else if (cleaned.startsWith('+')) {
    cleaned = cleaned.slice(1);
  }
  const match = cleaned.match(/^(\d+)(?:\.(\d{1,2}))?$/);
  if (!match) return null;
  const whole = parseInt(match[1], 10);
  const fracStr = (match[2] || '').padEnd(2, '0');
  const frac = parseInt(fracStr || '0', 10);
  const cents = whole * 100 + frac;
  return negative ? -cents : cents;
}

function normalizePhoneE164(raw) {
  const str = String(raw ?? '').trim();
  if (!str) return '';
  if (str.startsWith('+')) {
    const digits = str.replace(/[^\d]/g, '');
    return digits ? `+${digits}` : '';
  }
  const digits = str.replace(/[^\d]/g, '');
  if (digits.length === 10) return `+1${digits}`;
  if (digits.length >= 11 && digits.length <= 15) return `+${digits}`;
  return str;
}

function parseDateIso(raw) {
  const str = String(raw ?? '').trim();
  if (!str) return '';
  if (DATE_ISO_RE.test(str)) {
    const dt = new Date(`${str}T00:00:00Z`);
    if (!Number.isNaN(dt.getTime()) && dt.toISOString().slice(0, 10) === str) {
      return str;
    }
    return str;
  }
  // Support MM/DD/YYYY or YYYY/MM/DD
  const slashYmd = str.match(/^(\d{4})\/(\d{1,2})\/(\d{1,2})$/);
  if (slashYmd) {
    const y = slashYmd[1];
    const m = slashYmd[2].padStart(2, '0');
    const d = slashYmd[3].padStart(2, '0');
    return `${y}-${m}-${d}`;
  }
  const slashMdy = str.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
  if (slashMdy) {
    const m = slashMdy[1].padStart(2, '0');
    const d = slashMdy[2].padStart(2, '0');
    const y = slashMdy[3];
    return `${y}-${m}-${d}`;
  }
  const parsed = Date.parse(str);
  if (Number.isFinite(parsed)) {
    return new Date(parsed).toISOString().slice(0, 10);
  }
  return str;
}

function applySingleTransform(value, transformName) {
  if (value === null || value === undefined) return value;
  const str = typeof value === 'string' ? value : String(value);
  switch (transformName) {
    case 'trim':
      return typeof value === 'string' ? value.trim() : value;
    case 'lowercase':
      return str.toLowerCase();
    case 'uppercase':
      return str.toUpperCase();
    case 'collapse_whitespace':
      return str.replace(/\s+/g, ' ').trim();
    case 'strip_currency':
      return str.replace(/[$€£¥,\s]/g, '');
    case 'normalize_phone':
      return normalizePhoneE164(str);
    case 'parse_date_iso':
      return parseDateIso(str);
    case 'boolean_coerce': {
      const low = str.trim().toLowerCase();
      if (['true', 'yes', 'y', '1', 'on'].includes(low)) return true;
      if (['false', 'no', 'n', '0', 'off'].includes(low)) return false;
      return value;
    }
    case 'null_if_empty':
      return str.trim() === '' ? null : value;
    case 'strip_formula_prefix':
      return typeof value === 'string' && /^[=+\-@\t\r]/.test(value) ? value.replace(/^[=+\-@\t\r]+/, '') : value;
    default:
      return value;
  }
}

function coerceAndValidateCell(rawVal, col) {
  const errors = [];
  let val = rawVal;
  let transformCount = 0;

  // Detect raw secret injection before transforms
  if (typeof val === 'string' && val.trim()) {
    const secretHits = detectSecretsInCell(val);
    if (secretHits.length > 0) {
      errors.push({
        column: col.key,
        code: 'SECRET_DETECTED_IN_CELL',
        message: `Raw credential/secret (${secretHits.join(', ')}) detected in column "${col.key}"`,
        suggestion: 'Remove raw credentials before importing customer records',
      });
    }
  }

  for (const tf of col.transforms || []) {
    const next = applySingleTransform(val, tf);
    if (next !== val) transformCount += 1;
    val = next;
  }

  const isEmpty = val === null || val === undefined || (typeof val === 'string' && val.trim() === '');
  if (isEmpty) {
    if (col.defaultValue !== null && col.defaultValue !== undefined) {
      val = col.defaultValue;
      transformCount += 1;
    } else if (col.required) {
      errors.push({
        column: col.key,
        code: 'REQUIRED_MISSING',
        message: `Required column "${col.key}" is empty`,
        suggestion: `Provide a valid ${col.type} value`,
      });
      return { value: null, errors, transformCount };
    } else {
      return { value: null, errors, transformCount };
    }
  }

  // Type coercion & validation
  switch (col.type) {
    case 'string': {
      val = String(val);
      break;
    }
    case 'email': {
      const candidate = String(val).trim().toLowerCase();
      if (candidate !== val) transformCount += 1;
      val = candidate;
      if (!EMAIL_RE.test(val)) {
        errors.push({
          column: col.key,
          code: 'INVALID_EMAIL',
          message: `Invalid email address "${val}"`,
          suggestion: 'Use standard format name@domain.tld',
        });
      }
      break;
    }
    case 'integer': {
      const num = typeof val === 'number' ? val : Number(String(val).replace(/,/g, '').trim());
      if (!Number.isInteger(num)) {
        errors.push({
          column: col.key,
          code: 'INVALID_INTEGER',
          message: `Expected integer in "${col.key}", got "${val}"`,
          suggestion: 'Remove decimals or non-numeric characters',
        });
      } else {
        val = num;
      }
      break;
    }
    case 'number': {
      const num = typeof val === 'number' ? val : Number(String(val).replace(/,/g, '').trim());
      if (!Number.isFinite(num)) {
        errors.push({
          column: col.key,
          code: 'INVALID_NUMBER',
          message: `Expected numeric value in "${col.key}", got "${val}"`,
          suggestion: 'Provide a finite number',
        });
      } else {
        val = num;
      }
      break;
    }
    case 'currency_cents': {
      const cents = parseCurrencyToCents(val);
      if (cents === null || !Number.isInteger(cents)) {
        errors.push({
          column: col.key,
          code: 'INVALID_CURRENCY',
          message: `Expected currency amount in "${col.key}", got "${val}"`,
          suggestion: 'Format as 149.00 or $1,250.50',
        });
      } else {
        val = cents;
      }
      break;
    }
    case 'boolean': {
      if (typeof val !== 'boolean') {
        const low = String(val).trim().toLowerCase();
        if (['true', 'yes', 'y', '1'].includes(low)) val = true;
        else if (['false', 'no', 'n', '0'].includes(low)) val = false;
        else {
          errors.push({
            column: col.key,
            code: 'INVALID_BOOLEAN',
            message: `Expected boolean in "${col.key}", got "${val}"`,
            suggestion: 'Use true/false or yes/no',
          });
        }
      }
      break;
    }
    case 'date_iso': {
      const iso = parseDateIso(val);
      if (!DATE_ISO_RE.test(iso) || Number.isNaN(Date.parse(`${iso}T00:00:00Z`)) || new Date(`${iso}T00:00:00Z`).toISOString().slice(0, 10) !== iso) {
        errors.push({
          column: col.key,
          code: 'INVALID_DATE',
          message: `Expected valid ISO date (YYYY-MM-DD) in "${col.key}", got "${val}"`,
          suggestion: 'Use YYYY-MM-DD (e.g. 2026-12-01)',
        });
      } else {
        if (iso !== val) transformCount += 1;
        val = iso;
      }
      break;
    }
    case 'enum': {
      const strVal = String(val).trim();
      const exact = (col.enumValues || []).find((ev) => ev === strVal);
      if (exact !== undefined) {
        val = exact;
      } else {
        const ci = (col.enumValues || []).find((ev) => ev.toLowerCase() === strVal.toLowerCase());
        if (ci !== undefined) {
          val = ci;
          transformCount += 1;
        } else {
          errors.push({
            column: col.key,
            code: 'INVALID_ENUM',
            message: `Value "${strVal}" is not in allowed enum [${(col.enumValues || []).join(', ')}]`,
            suggestion: `Allowed values: ${(col.enumValues || []).join(', ')}`,
          });
        }
      }
      break;
    }
    case 'phone_e164': {
      const normalized = normalizePhoneE164(val);
      if (!PHONE_E164_RE.test(normalized)) {
        errors.push({
          column: col.key,
          code: 'INVALID_PHONE',
          message: `Expected E.164 phone number in "${col.key}", got "${val}"`,
          suggestion: 'Include country code, e.g. +14155550199',
        });
      } else {
        if (normalized !== val) transformCount += 1;
        val = normalized;
      }
      break;
    }
    case 'url': {
      const strUrl = String(val).trim();
      try {
        const parsed = new URL(strUrl);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          throw new Error('scheme');
        }
        val = parsed.toString();
      } catch {
        errors.push({
          column: col.key,
          code: 'INVALID_URL',
          message: `Expected http/https URL in "${col.key}", got "${val}"`,
          suggestion: 'Start URL with https://',
        });
      }
      break;
    }
    case 'uuid': {
      const strUuid = String(val).trim().toLowerCase();
      if (!UUID_RE.test(strUuid)) {
        errors.push({
          column: col.key,
          code: 'INVALID_UUID',
          message: `Expected UUID in "${col.key}", got "${val}"`,
          suggestion: 'Provide a valid RFC 4122 UUID',
        });
      } else {
        val = strUuid;
      }
      break;
    }
    default:
      val = String(val);
  }

  // Range & length checks
  if (errors.length === 0) {
    if (typeof val === 'number') {
      if (col.min !== null && val < col.min) {
        errors.push({
          column: col.key,
          code: 'BELOW_MIN',
          message: `Value ${val} is below minimum ${col.min}`,
          suggestion: `Must be >= ${col.min}`,
        });
      }
      if (col.max !== null && val > col.max) {
        errors.push({
          column: col.key,
          code: 'ABOVE_MAX',
          message: `Value ${val} exceeds maximum ${col.max}`,
          suggestion: `Must be <= ${col.max}`,
        });
      }
    }
    if (typeof val === 'string') {
      if (col.minLength !== null && val.length < col.minLength) {
        errors.push({
          column: col.key,
          code: 'TOO_SHORT',
          message: `Length ${val.length} is shorter than minimum ${col.minLength}`,
          suggestion: `Provide at least ${col.minLength} characters`,
        });
      }
      if (col.maxLength !== null && val.length > col.maxLength) {
        errors.push({
          column: col.key,
          code: 'TOO_LONG',
          message: `Length ${val.length} exceeds maximum ${col.maxLength}`,
          suggestion: `Truncate to <= ${col.maxLength} characters`,
        });
      }
      if (col.pattern) {
        const re = new RegExp(col.pattern);
        if (!re.test(val)) {
          errors.push({
            column: col.key,
            code: 'PATTERN_MISMATCH',
            message: `Value "${val}" does not match required pattern`,
            suggestion: `Match pattern ${col.pattern}`,
          });
        }
      }
    }
  }

  return { value: val, errors, transformCount };
}

function processSessionRows(blueprint, rawRows, mapping) {
  const inverseMap = {};
  for (const [srcHeader, targetKey] of Object.entries(mapping || {})) {
    if (targetKey) inverseMap[targetKey] = srcHeader;
  }

  const validRows = [];
  const quarantineRows = [];
  let totalTransformsApplied = 0;
  let secretDetections = 0;

  // Unique tracking maps
  const singleUniqueMaps = new Map();
  for (const col of blueprint.columns || []) {
    if (col.unique) singleUniqueMaps.set(col.key, new Map());
  }
  const compositeUniqueMaps = (blueprint.uniqueKeys || []).map((cols) => ({
    cols,
    seen: new Map(),
  }));

  for (let idx = 0; idx < (rawRows || []).length; idx += 1) {
    const rawRow = sanitizeObject(rawRows[idx] || {});
    const rowNumber = idx + 1;
    const normalized = {};
    const rowErrors = [];

    for (const col of blueprint.columns || []) {
      const srcHeader = inverseMap[col.key];
      const rawVal = srcHeader !== undefined ? rawRow[srcHeader] : (rawRow[col.key] !== undefined ? rawRow[col.key] : undefined);
      const cellRes = coerceAndValidateCell(rawVal, col);
      normalized[col.key] = cellRes.value;
      totalTransformsApplied += cellRes.transformCount;
      for (const err of cellRes.errors) {
        if (err.code === 'SECRET_DETECTED_IN_CELL') secretDetections += 1;
        rowErrors.push(err);
      }
    }

    // Single-column unique check
    for (const [colKey, seenMap] of singleUniqueMaps.entries()) {
      const val = normalized[colKey];
      if (val !== null && val !== undefined && val !== '') {
        const sig = String(val).toLowerCase();
        if (seenMap.has(sig)) {
          rowErrors.push({
            column: colKey,
            code: 'DUPLICATE_VALUE',
            message: `Duplicate value "${val}" for unique column "${colKey}" (first seen at row #${seenMap.get(sig)})`,
            suggestion: 'Deduplicate or update value to be unique',
          });
        } else {
          seenMap.set(sig, rowNumber);
        }
      }
    }

    // Composite unique key check
    for (const comp of compositeUniqueMaps) {
      const vals = comp.cols.map((c) => normalized[c]);
      if (vals.every((v) => v !== null && v !== undefined && v !== '')) {
        const compKey = vals.map((v) => String(v).toLowerCase()).join('|');
        if (comp.seen.has(compKey)) {
          rowErrors.push({
            column: comp.cols.join('+'),
            code: 'DUPLICATE_COMPOSITE_KEY',
            message: `Duplicate composite key (${comp.cols.join(', ')}) first seen at row #${comp.seen.get(compKey)}`,
            suggestion: 'Ensure composite key combination is unique',
          });
        } else {
          comp.seen.set(compKey, rowNumber);
        }
      }
    }

    const rowHash = sha256Hex(canonicalJson(normalized));
    if (rowErrors.length > 0) {
      quarantineRows.push({
        rowNumber,
        rowHash,
        raw: rawRow,
        normalized,
        errors: rowErrors,
      });
    } else {
      validRows.push({
        rowNumber,
        rowHash,
        data: normalized,
      });
    }
  }

  const totalRows = (rawRows || []).length;
  const errorRatePct = totalRows > 0 ? Number(((quarantineRows.length / totalRows) * 100).toFixed(2)) : 0;

  return {
    totalRows,
    validCount: validRows.length,
    quarantineCount: quarantineRows.length,
    errorRatePct,
    totalTransformsApplied,
    secretDetections,
    validRows,
    quarantineRows,
  };
}

module.exports = {
  parseCurrencyToCents,
  normalizePhoneE164,
  parseDateIso,
  applySingleTransform,
  processSessionRows,
};
