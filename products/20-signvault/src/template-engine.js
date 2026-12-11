import { canonicalJson, generateId, sha256Hex } from './security.js';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export const ALLOWED_FIELD_TYPES = new Set([
  'signature',
  'initials',
  'text',
  'date',
  'checkbox',
  'dropdown',
  'title',
  'company'
]);

export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function resolvePath(obj, pathStr) {
  const segments = String(pathStr || '').trim().split('.').filter(Boolean);
  let cur = obj;
  for (const seg of segments) {
    if (FORBIDDEN_KEYS.has(seg)) return undefined;
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, seg)) return undefined;
    cur = cur[seg];
  }
  return cur;
}

function applyFilter(val, filterExpr) {
  const trimmed = String(filterExpr || '').trim();
  if (!trimmed) return val;

  const defaultMatch = trimmed.match(/^default\s*:\s*["']([^"']*)["']$/i);
  if (defaultMatch) {
    return val === undefined || val === null || val === '' ? defaultMatch[1] : val;
  }
  if (val === undefined || val === null) return '';

  const lower = trimmed.toLowerCase();
  if (lower === 'upper') return String(val).toUpperCase();
  if (lower === 'lower') return String(val).toLowerCase();
  if (lower === 'trim') return String(val).trim();
  if (lower === 'date') {
    const d = new Date(val);
    return Number.isNaN(d.getTime()) ? String(val) : d.toISOString().slice(0, 10);
  }
  const currMatch = trimmed.match(/^currency(?:\s*:\s*([A-Za-z]{3}))?$/i);
  if (currMatch) {
    const code = (currMatch[1] || 'USD').toUpperCase();
    const num = Number(val);
    if (!Number.isFinite(num)) return String(val);
    try {
      return new Intl.NumberFormat('en-US', { style: 'currency', currency: code }).format(num);
    } catch {
      return `${code} ${num.toFixed(2)}`;
    }
  }
  return val;
}

/**
 * Zero-eval contract template renderer:
 * - Supports {{#if key}}...{{/if}} blocks (nested safely up to 10 passes)
 * - Supports {{key}}, {{nested.key}}, and pipe filters: {{amount | currency:USD}}, {{var | default:"N/A"}}
 * - Blocks prototype-pollution segments (__proto__, constructor, prototype)
 * - Tracks referenced & missing variables
 */
export function renderContractText(templateBody, variables = {}) {
  let output = String(templateBody || '');
  const usedVariables = new Set();
  const missingVariables = new Set();

  // Conditional blocks {{#if var}}...{{/if}} (inner-most first, bounded passes)
  const ifRegex = /\{\{#if\s+([A-Za-z0-9_.-]+)\s*\}\}([\s\S]*?)\{\{\/if\}\}/g;
  for (let pass = 0; pass < 8; pass++) {
    let changed = false;
    output = output.replace(ifRegex, (_match, expr, inner) => {
      changed = true;
      usedVariables.add(expr);
      const val = resolvePath(variables, expr);
      const truthy = Boolean(val) && val !== 'false' && val !== '0';
      return truthy ? inner : '';
    });
    if (!changed) break;
  }

  // Variable expressions {{ var | filter1 | filter2 }}
  const varRegex = /\{\{\s*([^{}#\/]+?)\s*\}\}/g;
  output = output.replace(varRegex, (_match, rawExpr) => {
    const parts = rawExpr.split('|').map((s) => s.trim()).filter(Boolean);
    if (parts.length === 0) return '';
    const pathExpr = parts[0];
    if (!/^[A-Za-z0-9_.-]+$/.test(pathExpr)) return '';

    usedVariables.add(pathExpr);
    let val = resolvePath(variables, pathExpr);
    const hadDefault = parts.slice(1).some((p) => /^default\s*:/i.test(p));
    if (val === undefined || val === null || val === '') {
      if (!hadDefault) missingVariables.add(pathExpr);
    }
    for (const f of parts.slice(1)) {
      val = applyFilter(val, f);
    }
    return val === undefined || val === null ? '' : String(val);
  });

  return {
    renderedText: output,
    usedVariables: [...usedVariables].sort(),
    missingVariables: [...missingVariables].sort()
  };
}

/**
 * Extract variable placeholders from a template string.
 */
export function extractTemplateVariables(templateBody) {
  const vars = new Set();
  const body = String(templateBody || '');
  for (const m of body.matchAll(/\{\{#if\s+([A-Za-z0-9_.-]+)\s*\}\}/g)) {
    vars.add(m[1]);
  }
  for (const m of body.matchAll(/\{\{\s*([A-Za-z0-9_.-]+)(?:\s*\|[^}]+)?\s*\}\}/g)) {
    vars.add(m[1]);
  }
  return [...vars].sort();
}

/**
 * Convert rendered contract plain/markdown-lite text into XSS-safe semantic HTML.
 * Escapes all HTML first so raw <script>, <img onerror>, etc. are neutralized completely.
 */
export function renderContractSafeHtml(renderedText) {
  const lines = String(renderedText || '').replace(/\r\n/g, '\n').split('\n');
  const out = [];
  let inList = false;

  const formatInline = (line) => {
    const escaped = escapeHtml(line);
    return escaped
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code>$1</code>');
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      if (inList) {
        out.push('</ul>');
        inList = false;
      }
      continue;
    }
    if (line.startsWith('### ')) {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push(`<h4>${formatInline(line.slice(4))}</h4>`);
    } else if (line.startsWith('## ')) {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push(`<h3>${formatInline(line.slice(3))}</h3>`);
    } else if (line.startsWith('# ')) {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push(`<h2>${formatInline(line.slice(2))}</h2>`);
    } else if (line.startsWith('- ') || line.startsWith('* ')) {
      if (!inList) { out.push('<ul>'); inList = true; }
      out.push(`<li>${formatInline(line.slice(2))}</li>`);
    } else if (line === '---') {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push('<hr/>');
    } else {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push(`<p>${formatInline(line)}</p>`);
    }
  }
  if (inList) out.push('</ul>');
  return out.join('\n');
}

export function normalizeFieldDefinitions(fields = []) {
  if (!Array.isArray(fields)) return [];
  const seen = new Set();
  return fields.map((f, idx) => {
    const key = String(f.key || f.id || `field_${idx + 1}`).trim().replace(/[^A-Za-z0-9_.-]/g, '_');
    const uniqueKey = seen.has(key) ? `${key}_${idx + 1}` : key;
    seen.add(uniqueKey);
    const type = ALLOWED_FIELD_TYPES.has(f.type) ? f.type : 'text';
    return {
      key: uniqueKey,
      label: String(f.label || uniqueKey).trim().slice(0, 120),
      type,
      role: String(f.role || 'signer_1').trim().toLowerCase(),
      required: f.required !== false,
      placeholder: f.placeholder ? String(f.placeholder).slice(0, 160) : '',
      options: type === 'dropdown' && Array.isArray(f.options) ? f.options.map((o) => String(o).slice(0, 100)) : [],
      section: String(f.section || 'Signature Block').slice(0, 80)
    };
  });
}

export function normalizeSignerRoles(roles = []) {
  if (!Array.isArray(roles) || roles.length === 0) {
    return [{ role: 'signer_1', label: 'Primary Signer', routingOrder: 1, recipientType: 'signer' }];
  }
  return roles.map((r, idx) => ({
    role: String(r.role || `signer_${idx + 1}`).trim().toLowerCase(),
    label: String(r.label || `Signer ${idx + 1}`).trim().slice(0, 100),
    routingOrder: Math.max(1, Number(r.routingOrder) || (idx + 1)),
    recipientType: ['signer', 'approver', 'cc'].includes(r.recipientType) ? r.recipientType : 'signer'
  }));
}

export function computeDocumentSha256({ title, renderedText, templateId = null, templateVersion = null, fields = [] }) {
  return sha256Hex(canonicalJson({
    v: 1,
    title: String(title || ''),
    renderedText: String(renderedText || ''),
    templateId: templateId || null,
    templateVersion: templateVersion || null,
    fields: (fields || []).map((f) => ({
      key: f.key,
      label: f.label,
      type: f.type,
      role: f.role,
      required: Boolean(f.required)
    }))
  }));
}

export function createTemplate(state, input, actor = 'admin') {
  const name = String(input.name || '').trim();
  if (!name) throw new Error('Template name is required');
  const body = String(input.body || '').trim();
  if (!body) throw new Error('Template body is required');

  const now = new Date().toISOString();
  const fields = normalizeFieldDefinitions(input.fields || []);
  const signerRoles = normalizeSignerRoles(input.signerRoles || []);
  const detectedVariables = extractTemplateVariables(body);
  const template = {
    id: input.id || generateId('tpl'),
    name: name.slice(0, 140),
    category: String(input.category || 'general').trim().slice(0, 60),
    description: String(input.description || '').trim().slice(0, 500),
    routingMode: ['sequential', 'parallel', 'hybrid'].includes(input.routingMode) ? input.routingMode : 'sequential',
    defaultExpiryDays: Math.max(1, Math.min(Number(input.defaultExpiryDays) || 14, 365)),
    version: 1,
    status: input.status === 'draft' ? 'draft' : 'published',
    body,
    fields,
    signerRoles,
    detectedVariables,
    bodySha256: sha256Hex(body),
    versions: [
      {
        version: 1,
        body,
        fields,
        signerRoles,
        detectedVariables,
        bodySha256: sha256Hex(body),
        savedAt: now,
        savedBy: actor,
        changeNote: String(input.changeNote || 'Initial version').slice(0, 200)
      }
    ],
    createdAt: now,
    updatedAt: now,
    createdBy: actor
  };
  if (!Array.isArray(state.templates)) state.templates = [];
  state.templates.push(template);
  return template;
}

export function updateTemplate(state, templateId, patch, actor = 'admin') {
  const tpl = (state.templates || []).find((t) => t.id === templateId);
  if (!tpl) return null;

  const now = new Date().toISOString();
  let bumped = false;
  if (patch.name !== undefined) tpl.name = String(patch.name).trim().slice(0, 140) || tpl.name;
  if (patch.category !== undefined) tpl.category = String(patch.category).trim().slice(0, 60);
  if (patch.description !== undefined) tpl.description = String(patch.description).trim().slice(0, 500);
  if (patch.routingMode && ['sequential', 'parallel', 'hybrid'].includes(patch.routingMode)) {
    tpl.routingMode = patch.routingMode;
  }
  if (patch.defaultExpiryDays !== undefined) {
    tpl.defaultExpiryDays = Math.max(1, Math.min(Number(patch.defaultExpiryDays) || 14, 365));
  }
  if (patch.status && ['draft', 'published', 'archived'].includes(patch.status)) {
    tpl.status = patch.status;
  }

  const nextBody = patch.body !== undefined ? String(patch.body) : tpl.body;
  const nextFields = patch.fields !== undefined ? normalizeFieldDefinitions(patch.fields) : tpl.fields;
  const nextRoles = patch.signerRoles !== undefined ? normalizeSignerRoles(patch.signerRoles) : tpl.signerRoles;

  if (
    nextBody !== tpl.body ||
    canonicalJson(nextFields) !== canonicalJson(tpl.fields) ||
    canonicalJson(nextRoles) !== canonicalJson(tpl.signerRoles)
  ) {
    bumped = true;
    tpl.version += 1;
    tpl.body = nextBody;
    tpl.fields = nextFields;
    tpl.signerRoles = nextRoles;
    tpl.detectedVariables = extractTemplateVariables(nextBody);
    tpl.bodySha256 = sha256Hex(nextBody);
    tpl.versions.push({
      version: tpl.version,
      body: nextBody,
      fields: nextFields,
      signerRoles: nextRoles,
      detectedVariables: tpl.detectedVariables,
      bodySha256: tpl.bodySha256,
      savedAt: now,
      savedBy: actor,
      changeNote: String(patch.changeNote || `Updated to v${tpl.version}`).slice(0, 200)
    });
  }

  tpl.updatedAt = now;
  return { template: tpl, bumped };
}
