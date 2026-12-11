'use strict';

const { detectRawSecrets } = require('./security');

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const E164_RE = /^\+[1-9]\d{6,14}$/;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$/;

function applySingleTransform(value, transformName, field) {
  if (value === null || value === undefined) {
    if (transformName === 'default_if_empty' && field.defaultValue !== null && field.defaultValue !== undefined) {
      return field.defaultValue;
    }
    return value;
  }
  const str = String(value);
  switch (transformName) {
    case 'trim':
      return str.trim();
    case 'lowercase':
      return str.toLowerCase();
    case 'uppercase':
      return str.toUpperCase();
    case 'collapse_whitespace':
      return str.trim().replace(/\s+/g, ' ');
    case 'strip_currency':
      return str.replace(/[$€£¥,\s]/g, '');
    case 'to_cents': {
      const cleaned = str.replace(/[$€£¥,\s]/g, '');
      if (!cleaned || !/^-?\d+(?:\.\d{1,4})?$/.test(cleaned)) return str;
      return Math.round(Number(cleaned) * 100);
    }
    case 'normalize_phone': {
      const digits = str.replace(/[^\d+]/g, '');
      if (!digits) return '';
      if (digits.startsWith('+')) return digits;
      if (digits.length === 10) return `+1${digits}`;
      return `+${digits}`;
    }
    case 'normalize_boolean': {
      const low = str.trim().toLowerCase();
      if (['true', '1', 'yes', 'y', 'on'].includes(low)) return true;
      if (['false', '0', 'no', 'n', 'off'].includes(low)) return false;
      return str;
    }
    case 'normalize_date_iso': {
      const t = str.trim();
      if (!t) return '';
      if (ISO_DATE_RE.test(t)) return t.slice(0, 10);
      // Handle MM/DD/YYYY -> YYYY-MM-DD
      const mdy = t.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
      if (mdy) {
        const mm = mdy[1].padStart(2, '0');
        const dd = mdy[2].padStart(2, '0');
        return `${mdy[3]}-${mm}-${dd}`;
      }
      return t;
    }
    case 'default_if_empty':
      return str.trim() === '' && field.defaultValue !== null && field.defaultValue !== undefined ? field.defaultValue : value;
    default:
      return value;
  }
}

function coerceAndValidateCell(rawVal, field) {
  let val = rawVal;
  let transformed = false;
  for (const tr of field.transforms || []) {
    const next = applySingleTransform(val, tr, field);
    if (next !== val) transformed = true;
    val = next;
  }

  const isEmpty = val === null || val === undefined || (typeof val === 'string' && val.trim() === '');
  if (isEmpty) {
    if (field.required) {
      return {
        ok: false,
        value: '',
        transformed,
        error: {
          field: field.key,
          code: 'REQUIRED_MISSING',
          message: `Required field "${field.key}" is empty`,
          suggestion: field.defaultValue !== null ? String(field.defaultValue) : null,
        },
      };
    }
    return { ok: true, value: null, transformed, error: null };
  }

  // Accidental secret leak check on non-PII string fields
  if (typeof val === 'string' && field.pii === 'none') {
    const leaked = detectRawSecrets(val);
    if (leaked.length > 0) {
      return {
        ok: false,
        value: val,
        transformed,
        error: {
          field: field.key,
          code: 'UNMASKED_SECRET_DETECTED',
          message: `Field "${field.key}" contains raw secret/PII (${leaked.join(', ')})`,
          suggestion: null,
        },
      };
    }
  }

  let typedVal = val;
  switch (field.type) {
    case 'email': {
      const s = String(val).trim().toLowerCase();
      if (!EMAIL_RE.test(s)) {
        return {
          ok: false,
          value: s,
          transformed,
          error: { field: field.key, code: 'INVALID_EMAIL', message: `Invalid email "${s}"`, suggestion: null },
        };
      }
      typedVal = s;
      break;
    }
    case 'integer': {
      const n = typeof val === 'number' ? val : Number(String(val).replace(/,/g, '').trim());
      if (!Number.isInteger(n)) {
        return {
          ok: false,
          value: val,
          transformed,
          error: { field: field.key, code: 'INVALID_INTEGER', message: `"${val}" is not a valid integer`, suggestion: null },
        };
      }
      typedVal = n;
      break;
    }
    case 'decimal': {
      const n = typeof val === 'number' ? val : Number(String(val).replace(/,/g, '').trim());
      if (!Number.isFinite(n)) {
        return {
          ok: false,
          value: val,
          transformed,
          error: { field: field.key, code: 'INVALID_DECIMAL', message: `"${val}" is not a valid decimal`, suggestion: null },
        };
      }
      typedVal = n;
      break;
    }
    case 'currency_cents': {
      let cents;
      if (typeof val === 'number' && Number.isInteger(val)) {
        cents = val;
      } else {
        const cleaned = String(val).replace(/[$€£¥,\s]/g, '');
        if (/^-?\d+$/.test(cleaned)) {
          cents = Number(cleaned);
        } else if (/^-?\d+\.\d{1,4}$/.test(cleaned)) {
          cents = Math.round(Number(cleaned) * 100);
          transformed = true;
        } else {
          return {
            ok: false,
            value: val,
            transformed,
            error: {
              field: field.key,
              code: 'INVALID_CURRENCY',
              message: `"${val}" is not a valid currency amount`,
              suggestion: null,
            },
          };
        }
      }
      typedVal = cents;
      break;
    }
    case 'boolean': {
      if (typeof val === 'boolean') {
        typedVal = val;
      } else {
        const low = String(val).trim().toLowerCase();
        if (['true', '1', 'yes', 'y'].includes(low)) {
          typedVal = true;
          transformed = true;
        } else if (['false', '0', 'no', 'n'].includes(low)) {
          typedVal = false;
          transformed = true;
        } else {
          return {
            ok: false,
            value: val,
            transformed,
            error: { field: field.key, code: 'INVALID_BOOLEAN', message: `"${val}" is not a boolean`, suggestion: 'false' },
          };
        }
      }
      break;
    }
    case 'date_iso': {
      const s = String(val).trim();
      if (!ISO_DATE_RE.test(s) || Number.isNaN(Date.parse(s))) {
        return {
          ok: false,
          value: s,
          transformed,
          error: { field: field.key, code: 'INVALID_DATE', message: `"${s}" is not a valid ISO-8601 date`, suggestion: null },
        };
      }
      typedVal = s;
      break;
    }
    case 'enum': {
      const s = String(val).trim();
      const matched = field.enumValues.find((ev) => ev === s) || field.enumValues.find((ev) => ev.toLowerCase() === s.toLowerCase());
      if (!matched) {
        return {
          ok: false,
          value: s,
          transformed,
          error: {
            field: field.key,
            code: 'INVALID_ENUM',
            message: `"${s}" not in allowed values [${field.enumValues.join(', ')}]`,
            suggestion: field.enumValues[0] || null,
          },
        };
      }
      if (matched !== s) transformed = true;
      typedVal = matched;
      break;
    }
    case 'phone_e164': {
      const s = String(val).trim();
      if (!E164_RE.test(s)) {
        return {
          ok: false,
          value: s,
          transformed,
          error: { field: field.key, code: 'INVALID_PHONE_E164', message: `"${s}" is not valid E.164 phone`, suggestion: null },
        };
      }
      typedVal = s;
      break;
    }
    case 'url': {
      const s = String(val).trim();
      try {
        const u = new URL(s);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('bad proto');
        typedVal = s;
      } catch {
        return {
          ok: false,
          value: s,
          transformed,
          error: { field: field.key, code: 'INVALID_URL', message: `"${s}" is not a valid http(s) URL`, suggestion: null },
        };
      }
      break;
    }
    case 'uuid': {
      const s = String(val).trim().toLowerCase();
      if (!UUID_RE.test(s)) {
        return {
          ok: false,
          value: s,
          transformed,
          error: { field: field.key, code: 'INVALID_UUID', message: `"${s}" is not a valid UUID`, suggestion: null },
        };
      }
      typedVal = s;
      break;
    }
    default: {
      typedVal = String(val);
    }
  }

  if (typeof typedVal === 'number') {
    if (field.min !== null && typedVal < field.min) {
      return {
        ok: false,
        value: typedVal,
        transformed,
        error: { field: field.key, code: 'BELOW_MIN', message: `${typedVal} < min ${field.min}`, suggestion: String(field.min) },
      };
    }
    if (field.max !== null && typedVal > field.max) {
      return {
        ok: false,
        value: typedVal,
        transformed,
        error: { field: field.key, code: 'ABOVE_MAX', message: `${typedVal} > max ${field.max}`, suggestion: String(field.max) },
      };
    }
  }

  if (typeof typedVal === 'string') {
    if (field.minLength !== null && typedVal.length < field.minLength) {
      return {
        ok: false,
        value: typedVal,
        transformed,
        error: { field: field.key, code: 'TOO_SHORT', message: `Length ${typedVal.length} < minLength ${field.minLength}`, suggestion: null },
      };
    }
    if (field.maxLength !== null && typedVal.length > field.maxLength) {
      return {
        ok: false,
        value: typedVal,
        transformed,
        error: { field: field.key, code: 'TOO_LONG', message: `Length ${typedVal.length} > maxLength ${field.maxLength}`, suggestion: typedVal.slice(0, field.maxLength) },
      };
    }
    if (field.pattern) {
      const re = new RegExp(field.pattern);
      if (!re.test(typedVal)) {
        return {
          ok: false,
          value: typedVal,
          transformed,
          error: { field: field.key, code: 'PATTERN_MISMATCH', message: `"${typedVal}" failed pattern /${field.pattern}/`, suggestion: null },
        };
      }
    }
  }

  return { ok: true, value: typedVal, transformed, error: null };
}

function validateSessionRows(rawRows, blueprint, mappings) {
  const validRows = [];
  const quarantinedRows = [];
  let transformedCellsCount = 0;

  const uniqueTrackers = new Map();
  for (const f of blueprint.fields) {
    if (f.unique) uniqueTrackers.set(f.key, new Map());
  }
  const compositeTracker = new Map();

  for (let i = 0; i < rawRows.length; i += 1) {
    const rawRow = rawRows[i] || {};
    const rowNumber = i + 1;
    const mappedData = {};
    const errors = [];

    for (const field of blueprint.fields) {
      const srcHeader = mappings[field.key];
      const cellRaw = srcHeader !== undefined ? rawRow[srcHeader] : (rawRow[field.key] !== undefined ? rawRow[field.key] : '');
      const res = coerceAndValidateCell(cellRaw, field);
      if (res.transformed) transformedCellsCount += 1;
      mappedData[field.key] = res.value;
      if (!res.ok && res.error) {
        errors.push(res.error);
      }
    }

    // Single-field uniqueness check
    for (const [uKey, seenMap] of uniqueTrackers.entries()) {
      const val = mappedData[uKey];
      if (val !== null && val !== undefined && val !== '') {
        const normVal = String(val).toLowerCase();
        if (seenMap.has(normVal)) {
          if (blueprint.duplicatePolicy === 'reject') {
            errors.push({
              field: uKey,
              code: 'DUPLICATE_IN_BATCH',
              message: `Duplicate value "${val}" on unique field "${uKey}" (first seen at row ${seenMap.get(normVal)})`,
              suggestion: null,
            });
          } else if (blueprint.duplicatePolicy === 'keep_first') {
            errors.push({
              field: uKey,
              code: 'DUPLICATE_SKIPPED_KEEP_FIRST',
              message: `Duplicate skipped under keep_first policy (kept row ${seenMap.get(normVal)})`,
              suggestion: null,
            });
          } else if (blueprint.duplicatePolicy === 'keep_last' && errors.length === 0) {
            const prevIdx = validRows.findIndex((vr) => vr.rowNumber === seenMap.get(normVal));
            if (prevIdx >= 0) validRows.splice(prevIdx, 1);
            seenMap.set(normVal, rowNumber);
          }
        } else {
          seenMap.set(normVal, rowNumber);
        }
      }
    }

    // Composite duplicate key check
    if (blueprint.duplicateKeyFields && blueprint.duplicateKeyFields.length > 0) {
      const compVal = blueprint.duplicateKeyFields.map((k) => String(mappedData[k] ?? '').toLowerCase()).join('||');
      if (compVal.replace(/\|/g, '') !== '') {
        if (compositeTracker.has(compVal)) {
          if (blueprint.duplicatePolicy === 'reject') {
            errors.push({
              field: blueprint.duplicateKeyFields.join('+'),
              code: 'COMPOSITE_DUPLICATE_IN_BATCH',
              message: `Duplicate composite key (${blueprint.duplicateKeyFields.join(', ')}) already seen at row ${compositeTracker.get(compVal)}`,
              suggestion: null,
            });
          } else if (blueprint.duplicatePolicy === 'keep_last' && errors.length === 0) {
            const prevIdx = validRows.findIndex((vr) => vr.rowNumber === compositeTracker.get(compVal));
            if (prevIdx >= 0) validRows.splice(prevIdx, 1);
            compositeTracker.set(compVal, rowNumber);
          }
        } else {
          compositeTracker.set(compVal, rowNumber);
        }
      }
    }

    if (errors.length > 0) {
      quarantinedRows.push({
        rowNumber,
        raw: rawRow,
        data: mappedData,
        errors,
      });
    } else {
      validRows.push({
        rowNumber,
        data: mappedData,
      });
    }
  }

  const totalRows = rawRows.length;
  const errorRatePct = totalRows > 0 ? Number(((quarantinedRows.length / totalRows) * 100).toFixed(2)) : 0;

  return {
    totalRows,
    validCount: validRows.length,
    quarantinedCount: quarantinedRows.length,
    errorRatePct,
    transformedCellsCount,
    validRows,
    quarantinedRows,
  };
}

function autofixQuarantinedRow(rawRow, blueprint, mappings) {
  const patched = { ...rawRow };
  let appliedFixes = 0;
  for (const field of blueprint.fields) {
    const srcKey = mappings[field.key] || field.key;
    const val = patched[srcKey];
    if (val === null || val === undefined || String(val).trim() === '') {
      if (field.defaultValue !== null && field.defaultValue !== undefined) {
        patched[srcKey] = field.defaultValue;
        appliedFixes += 1;
      }
      continue;
    }
    const str = String(val).trim();
    if (field.type === 'email') {
      const fixed = str.replace(/\s+/g, '').replace(/,+/g, '.').toLowerCase();
      if (fixed !== val) {
        patched[srcKey] = fixed;
        appliedFixes += 1;
      }
    } else if (field.type === 'phone_e164') {
      const digits = str.replace(/[^\d+]/g, '');
      const fixed = digits.startsWith('+') ? digits : digits.length === 10 ? `+1${digits}` : `+${digits}`;
      if (fixed !== val) {
        patched[srcKey] = fixed;
        appliedFixes += 1;
      }
    } else if (field.type === 'date_iso') {
      const mdy = str.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
      if (mdy) {
        patched[srcKey] = `${mdy[3]}-${mdy[1].padStart(2, '0')}-${mdy[2].padStart(2, '0')}`;
        appliedFixes += 1;
      }
    } else if (field.type === 'enum' && field.enumValues.length > 0) {
      const matched = field.enumValues.find((ev) => ev.toLowerCase() === str.toLowerCase());
      if (matched && matched !== val) {
        patched[srcKey] = matched;
        appliedFixes += 1;
      }
    } else if (field.type === 'currency_cents') {
      const cleaned = str.replace(/[$€£¥,\s]/g, '');
      if (/^-?\d+(?:\.\d{1,4})?$/.test(cleaned)) {
        patched[srcKey] = Math.round(Number(cleaned) * 100);
        appliedFixes += 1;
      }
    }
  }
  return { patched, appliedFixes };
}

module.exports = {
  applySingleTransform,
  coerceAndValidateCell,
  validateSessionRows,
  autofixQuarantinedRow,
};
