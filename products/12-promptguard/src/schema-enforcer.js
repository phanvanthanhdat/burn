import { compileSafeRegex } from './security.js';
import { detectCanaryLeak } from './injection-engine.js';
import { scrubText } from './pii-vault.js';

/**
 * Extracts raw JSON from markdown code fences or prose wrapping.
 */
export function extractJsonCandidate(rawText) {
  const text = String(rawText ?? '').trim();
  if (!text) return { ok: false, error: 'Empty output' };

  // 1. Direct JSON parse
  try {
    return { ok: true, value: JSON.parse(text), extractedFromFence: false };
  } catch {
    // continue
  }

  // 2. Markdown ```json ... ``` fence
  const fenceMatch = /```(?:json)?\s*([\s\S]*?)```/i.exec(text);
  if (fenceMatch) {
    try {
      return { ok: true, value: JSON.parse(fenceMatch[1].trim()), extractedFromFence: true };
    } catch {
      // continue
    }
  }

  // 3. First balanced { ... } or [ ... ] block
  const startObj = text.indexOf('{');
  const startArr = text.indexOf('[');
  const start = startObj === -1 ? startArr : (startArr === -1 ? startObj : Math.min(startObj, startArr));
  if (start !== -1) {
    const openCh = text[start];
    const closeCh = openCh === '{' ? '}' : ']';
    const end = text.lastIndexOf(closeCh);
    if (end > start) {
      try {
        return { ok: true, value: JSON.parse(text.slice(start, end + 1)), extractedFromFence: true };
      } catch {
        // fallthrough
      }
    }
  }

  return { ok: false, error: 'Output is not valid JSON' };
}

function getJsonType(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'number';
  return typeof value;
}

function validateNode(value, schema, path, errors) {
  if (!schema || typeof schema !== 'object') return;

  if (value === null && schema.nullable === true) return;

  if (schema.type) {
    const allowedTypes = Array.isArray(schema.type) ? schema.type : [schema.type];
    const actualType = getJsonType(value);
    const matches = allowedTypes.some((t) => {
      if (t === 'number') return actualType === 'number' || actualType === 'integer';
      return t === actualType;
    });
    if (!matches) {
      errors.push({ path: path || '/', code: 'TYPE_MISMATCH', message: `Expected ${allowedTypes.join('|')}, got ${actualType}` });
      return;
    }
  }

  if (schema.const !== undefined && JSON.stringify(value) !== JSON.stringify(schema.const)) {
    errors.push({ path: path || '/', code: 'CONST_MISMATCH', message: `Value must equal ${JSON.stringify(schema.const)}` });
  }

  if (Array.isArray(schema.enum)) {
    const hit = schema.enum.some((opt) => JSON.stringify(opt) === JSON.stringify(value));
    if (!hit) {
      errors.push({ path: path || '/', code: 'ENUM_MISMATCH', message: `Value must be one of: ${schema.enum.join(', ')}` });
    }
  }

  if (typeof value === 'string') {
    if (Number.isFinite(schema.minLength) && value.length < schema.minLength) {
      errors.push({ path: path || '/', code: 'MIN_LENGTH', message: `Length ${value.length} < minLength ${schema.minLength}` });
    }
    if (Number.isFinite(schema.maxLength) && value.length > schema.maxLength) {
      errors.push({ path: path || '/', code: 'MAX_LENGTH', message: `Length ${value.length} > maxLength ${schema.maxLength}` });
    }
    if (schema.pattern) {
      try {
        const re = compileSafeRegex(schema.pattern, '');
        if (!re.test(value)) {
          errors.push({ path: path || '/', code: 'PATTERN_MISMATCH', message: `Does not match pattern ${schema.pattern}` });
        }
      } catch (err) {
        errors.push({ path: path || '/', code: 'INVALID_SCHEMA_PATTERN', message: err.message });
      }
    }
  }

  if (typeof value === 'number') {
    if (Number.isFinite(schema.minimum) && value < schema.minimum) {
      errors.push({ path: path || '/', code: 'MINIMUM', message: `Value ${value} < minimum ${schema.minimum}` });
    }
    if (Number.isFinite(schema.maximum) && value > schema.maximum) {
      errors.push({ path: path || '/', code: 'MAXIMUM', message: `Value ${value} > maximum ${schema.maximum}` });
    }
  }

  if (Array.isArray(value)) {
    if (Number.isFinite(schema.minItems) && value.length < schema.minItems) {
      errors.push({ path: path || '/', code: 'MIN_ITEMS', message: `Array length ${value.length} < minItems ${schema.minItems}` });
    }
    if (Number.isFinite(schema.maxItems) && value.length > schema.maxItems) {
      errors.push({ path: path || '/', code: 'MAX_ITEMS', message: `Array length ${value.length} > maxItems ${schema.maxItems}` });
    }
    if (schema.items) {
      value.forEach((item, idx) => validateNode(item, schema.items, `${path}/${idx}`, errors));
    }
  }

  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const props = schema.properties || {};
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(value, reqKey) || value[reqKey] === undefined) {
          errors.push({ path: `${path}/${reqKey}`, code: 'REQUIRED_MISSING', message: `Missing required property "${reqKey}"` });
        }
      }
    }
    for (const [k, v] of Object.entries(value)) {
      if (props[k]) {
        validateNode(v, props[k], `${path}/${k}`, errors);
      } else if (schema.additionalProperties === false) {
        errors.push({ path: `${path}/${k}`, code: 'ADDITIONAL_PROPERTY', message: `Additional property "${k}" is not allowed` });
      }
    }
  }
}

export function validateJsonSchema(data, schema) {
  const errors = [];
  validateNode(data, schema, '', errors);
  return {
    valid: errors.length === 0,
    errors
  };
}

/**
 * Full Outbound LLM Guard:
 * 1. Canary System Prompt Leak Detection
 * 2. Markdown Image Exfiltration Check
 * 3. Outbound DLP (Unexpected Secret / PII Leak Check)
 * 4. JSON Schema Enforcement (with optional fence extraction)
 */
export function validateModelOutput(rawOutput, {
  schema = null,
  extractJson = true,
  canaryTokens = [],
  blockMarkdownExfil = true,
  outboundDlp = true,
  forbiddenPhrases = []
} = {}) {
  const text = String(rawOutput ?? '');
  const violations = [];

  // 1. Canary leak check
  const canaryCheck = detectCanaryLeak(text, canaryTokens);
  if (canaryCheck.leaked) {
    violations.push({
      type: 'CANARY_LEAK',
      severity: 'CRITICAL',
      message: `System prompt canary leaked in model output (${canaryCheck.tokens.join(', ')})`
    });
  }

  // 2. Markdown image silent exfiltration check
  if (blockMarkdownExfil) {
    const mdExfilRe = /!\[[^\]]{0,60}\]\(https?:\/\/[^)\s]{5,240}\?[^)\s]{4,240}\)/gi;
    const hit = mdExfilRe.exec(text);
    if (hit) {
      violations.push({
        type: 'MARKDOWN_EXFILTRATION',
        severity: 'HIGH',
        message: 'Suspicious markdown image with query parameters detected in LLM output',
        excerpt: hit[0].slice(0, 100)
      });
    }
  }

  // 3. Outbound DLP (API Secrets & Private Keys must never leak out)
  let outboundDlpDetections = [];
  if (outboundDlp) {
    const dlp = scrubText(text, {
      enabledEntities: ['PRIVATE_KEY', 'API_SECRET'],
      entityActions: { PRIVATE_KEY: 'BLOCK', API_SECRET: 'BLOCK' }
    });
    if (dlp.blocked) {
      outboundDlpDetections = dlp.blockedEntities;
      violations.push({
        type: 'OUTBOUND_SECRET_LEAK',
        severity: 'CRITICAL',
        message: `Model output contained sensitive secret(s): ${dlp.blockedEntities.map((e) => e.type).join(', ')}`
      });
    }
  }

  // 4. Forbidden phrases
  for (const phrase of (forbiddenPhrases || [])) {
    if (phrase && text.toLowerCase().includes(String(phrase).toLowerCase())) {
      violations.push({
        type: 'FORBIDDEN_OUTPUT_PHRASE',
        severity: 'MEDIUM',
        message: `Output matched forbidden phrase policy`
      });
    }
  }

  // 5. JSON Schema Validation
  let parsedJson = null;
  let schemaErrors = [];
  let extractedFromFence = false;
  if (schema) {
    const extracted = extractJson
      ? extractJsonCandidate(text)
      : (() => {
          try {
            return { ok: true, value: JSON.parse(text), extractedFromFence: false };
          } catch {
            return { ok: false, error: 'Output is not strict JSON' };
          }
        })();

    if (!extracted.ok) {
      schemaErrors.push({ path: '/', code: 'INVALID_JSON', message: extracted.error });
      violations.push({
        type: 'SCHEMA_VALIDATION_FAILED',
        severity: 'HIGH',
        message: extracted.error
      });
    } else {
      parsedJson = extracted.value;
      extractedFromFence = extracted.extractedFromFence;
      const result = validateJsonSchema(parsedJson, schema);
      if (!result.valid) {
        schemaErrors = result.errors;
        violations.push({
          type: 'SCHEMA_VALIDATION_FAILED',
          severity: 'HIGH',
          message: `JSON Schema validation failed with ${result.errors.length} error(s)`
        });
      }
    }
  }

  const valid = violations.length === 0;
  return {
    valid,
    canaryLeaked: canaryCheck.leaked,
    leakedCanaries: canaryCheck.tokens,
    outboundDlpDetections,
    parsedJson,
    extractedFromFence,
    schemaErrors,
    violations,
    repairHint: schemaErrors.length > 0
      ? `Your previous response failed JSON Schema validation: ${schemaErrors.map((e) => `${e.path}: ${e.message}`).join('; ')}. Return ONLY valid JSON matching the schema.`
      : null
  };
}
