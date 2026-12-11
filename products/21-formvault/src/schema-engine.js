const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export const FIELD_TYPES = Object.freeze([
  'text',
  'email',
  'phone',
  'url',
  'number',
  'currency',
  'select',
  'multiselect',
  'checkbox',
  'date',
  'textarea',
  'hidden'
]);

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const PHONE_RE = /^[+\d][\d\s().-]{5,24}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

export function isSafeFieldKey(key) {
  const k = String(key || '');
  if (!k || k.length > 64) return false;
  if (FORBIDDEN_KEYS.has(k)) return false;
  return /^[a-zA-Z0-9_.-]+$/.test(k);
}

export function normalizeFieldSchema(fields = []) {
  if (!Array.isArray(fields)) return [];
  const seen = new Set();
  const normalized = [];
  for (const raw of fields) {
    if (!raw || typeof raw !== 'object') continue;
    const name = String(raw.name || '').trim();
    if (!isSafeFieldKey(name) || seen.has(name)) {
      const err = new Error(`Invalid or duplicate field name: ${name}`);
      err.statusCode = 400;
      err.code = 'INVALID_FIELD_SCHEMA';
      throw err;
    }
    const type = FIELD_TYPES.includes(raw.type) ? raw.type : 'text';
    seen.add(name);
    normalized.push({
      name,
      label: String(raw.label || name).trim().slice(0, 120),
      type,
      required: Boolean(raw.required),
      pii: raw.pii !== undefined ? Boolean(raw.pii) : (type === 'email' || type === 'phone'),
      placeholder: String(raw.placeholder || '').slice(0, 160),
      minLength: Number.isFinite(Number(raw.minLength)) ? Number(raw.minLength) : null,
      maxLength: Number.isFinite(Number(raw.maxLength)) ? Number(raw.maxLength) : 5000,
      min: Number.isFinite(Number(raw.min)) ? Number(raw.min) : null,
      max: Number.isFinite(Number(raw.max)) ? Number(raw.max) : null,
      options: Array.isArray(raw.options) ? raw.options.map((o) => String(o).trim()).filter(Boolean) : []
    });
  }
  return normalized;
}

export function stripControlChars(str) {
  return String(str ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
}

export function validateAndNormalizePayload(rawPayload, form) {
  if (!rawPayload || typeof rawPayload !== 'object' || Array.isArray(rawPayload)) {
    const err = new Error('Submission payload must be an object');
    err.statusCode = 400;
    err.code = 'INVALID_PAYLOAD';
    throw err;
  }

  // Prototype pollution defense
  const cleanRaw = Object.create(null);
  for (const key of Object.keys(rawPayload)) {
    if (FORBIDDEN_KEYS.has(key)) {
      const err = new Error(`Forbidden property key: ${key}`);
      err.statusCode = 400;
      err.code = 'FORBIDDEN_KEY';
      throw err;
    }
    if (!isSafeFieldKey(key)) continue;
    cleanRaw[key] = rawPayload[key];
  }

  const errors = [];
  const data = Object.create(null);
  const piiFieldNames = new Set();
  const fields = Array.isArray(form.fields) ? form.fields : [];
  const fieldMap = new Map(fields.map((f) => [f.name, f]));

  // Validate defined schema fields
  for (const field of fields) {
    if (field.pii) piiFieldNames.add(field.name);
    const val = cleanRaw[field.name];
    const isEmpty =
      val === undefined ||
      val === null ||
      (typeof val === 'string' && val.trim() === '') ||
      (Array.isArray(val) && val.length === 0);

    if (isEmpty) {
      if (field.required) {
        errors.push({ field: field.name, code: 'REQUIRED', message: `${field.label} is required` });
      }
      continue;
    }

    if (field.type === 'number' || field.type === 'currency') {
      const num = Number(val);
      if (!Number.isFinite(num)) {
        errors.push({ field: field.name, code: 'INVALID_NUMBER', message: `${field.label} must be a valid number` });
        continue;
      }
      if (field.min !== null && num < field.min) {
        errors.push({ field: field.name, code: 'MIN_VALUE', message: `${field.label} must be >= ${field.min}` });
        continue;
      }
      if (field.max !== null && num > field.max) {
        errors.push({ field: field.name, code: 'MAX_VALUE', message: `${field.label} must be <= ${field.max}` });
        continue;
      }
      data[field.name] = num;
      continue;
    }

    if (field.type === 'checkbox') {
      const truthy = val === true || val === 'true' || val === 'on' || val === '1' || val === 1;
      if (field.required && !truthy) {
        errors.push({ field: field.name, code: 'REQUIRED', message: `${field.label} must be accepted` });
        continue;
      }
      data[field.name] = truthy;
      continue;
    }

    if (field.type === 'multiselect') {
      const arr = (Array.isArray(val) ? val : String(val).split(','))
        .map((s) => stripControlChars(s).trim())
        .filter(Boolean);
      if (field.options.length > 0) {
        const invalid = arr.filter((item) => !field.options.includes(item));
        if (invalid.length > 0) {
          errors.push({ field: field.name, code: 'INVALID_OPTION', message: `Unsupported options: ${invalid.join(', ')}` });
          continue;
        }
      }
      data[field.name] = arr;
      continue;
    }

    const str = stripControlChars(val).trim();
    if (field.minLength !== null && str.length < field.minLength) {
      errors.push({ field: field.name, code: 'MIN_LENGTH', message: `${field.label} must be at least ${field.minLength} characters` });
      continue;
    }
    if (field.maxLength !== null && str.length > field.maxLength) {
      errors.push({ field: field.name, code: 'MAX_LENGTH', message: `${field.label} exceeds max length ${field.maxLength}` });
      continue;
    }
    if (field.type === 'email' && !EMAIL_RE.test(str)) {
      errors.push({ field: field.name, code: 'INVALID_EMAIL', message: `${field.label} must be a valid email address` });
      continue;
    }
    if (field.type === 'phone' && !PHONE_RE.test(str)) {
      errors.push({ field: field.name, code: 'INVALID_PHONE', message: `${field.label} must be a valid phone number` });
      continue;
    }
    if (field.type === 'url') {
      try {
        const u = new URL(str);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('bad scheme');
      } catch {
        errors.push({ field: field.name, code: 'INVALID_URL', message: `${field.label} must be a valid http(s) URL` });
        continue;
      }
    }
    if (field.type === 'date' && !DATE_RE.test(str)) {
      errors.push({ field: field.name, code: 'INVALID_DATE', message: `${field.label} must use YYYY-MM-DD format` });
      continue;
    }
    if (field.type === 'select' && field.options.length > 0 && !field.options.includes(str)) {
      errors.push({ field: field.name, code: 'INVALID_OPTION', message: `${field.label} must be one of: ${field.options.join(', ')}` });
      continue;
    }
    data[field.name] = str;
  }

  // Allow extra non-reserved fields when form.allowExtraFields !== false
  const reservedMeta = new Set([
    '_fv_ts',
    '_redirect',
    'utm_source',
    'utm_medium',
    'utm_campaign',
    'utm_term',
    'utm_content',
    '_referrer',
    '_pageUrl',
    form.spamConfig?.honeypotField || '_gotcha'
  ]);
  if (form.allowExtraFields !== false) {
    for (const key of Object.keys(cleanRaw)) {
      if (fieldMap.has(key) || reservedMeta.has(key) || key.startsWith('_fv_')) continue;
      const val = cleanRaw[key];
      if (val === undefined || val === null) continue;
      data[key] = typeof val === 'string' ? stripControlChars(val).trim().slice(0, 5000) : val;
    }
  }

  // Extract UTM & attribution metadata
  const utm = {
    source: cleanRaw.utm_source ? stripControlChars(cleanRaw.utm_source).trim().slice(0, 120) : null,
    medium: cleanRaw.utm_medium ? stripControlChars(cleanRaw.utm_medium).trim().slice(0, 120) : null,
    campaign: cleanRaw.utm_campaign ? stripControlChars(cleanRaw.utm_campaign).trim().slice(0, 120) : null,
    term: cleanRaw.utm_term ? stripControlChars(cleanRaw.utm_term).trim().slice(0, 120) : null,
    content: cleanRaw.utm_content ? stripControlChars(cleanRaw.utm_content).trim().slice(0, 120) : null
  };

  return {
    valid: errors.length === 0,
    errors,
    data: { ...data },
    piiFieldNames: [...piiFieldNames],
    utm
  };
}
