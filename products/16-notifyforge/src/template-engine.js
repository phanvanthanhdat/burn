import { generateId } from './security.js';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function sanitizeHtmlOutput(html) {
  if (typeof html !== 'string') return '';
  return html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<iframe\b[^>]*>[\s\S]*?<\/iframe>/gi, '')
    .replace(/<([a-z][a-z0-9-]*)\b([^>]*)>/gi, (_m, tag, attrs) => {
      const cleanAttrs = attrs
        .replace(/\son[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '')
        .replace(/javascript\s*:/gi, 'blocked:')
        .replace(/data\s*:\s*text\/html/gi, 'blocked:');
      return `<${tag}${cleanAttrs}>`;
    });
}

export function resolvePath(context, pathExpr, loopMeta = null) {
  if (!pathExpr) return undefined;
  const trimmed = pathExpr.trim();
  if (loopMeta) {
    if (trimmed === '@index') return loopMeta.index;
    if (trimmed === '@count') return loopMeta.count;
    if (trimmed === '@first') return loopMeta.first;
    if (trimmed === '@last') return loopMeta.last;
    if (trimmed === 'this') return loopMeta.item;
    if (trimmed.startsWith('this.')) {
      return resolvePath(loopMeta.item, trimmed.slice(5), null);
    }
  }
  const segments = trimmed.split('.');
  let current = context;
  for (const seg of segments) {
    if (!seg || FORBIDDEN_KEYS.has(seg)) return undefined;
    if (current === null || current === undefined) return undefined;
    if (typeof current !== 'object' && typeof current !== 'function') return undefined;
    if (!Object.prototype.hasOwnProperty.call(current, seg)) return undefined;
    current = current[seg];
  }
  return current;
}

function applyFilter(value, filterExpr) {
  const colonIdx = filterExpr.indexOf(':');
  const name = (colonIdx === -1 ? filterExpr : filterExpr.slice(0, colonIdx)).trim().toLowerCase();
  const arg = colonIdx === -1 ? '' : filterExpr.slice(colonIdx + 1).trim();

  switch (name) {
    case 'default':
      return value === undefined || value === null || value === '' ? arg : value;
    case 'upper':
      return String(value ?? '').toUpperCase();
    case 'lower':
      return String(value ?? '').toLowerCase();
    case 'capitalize': {
      const s = String(value ?? '');
      return s ? s.charAt(0).toUpperCase() + s.slice(1) : '';
    }
    case 'truncate': {
      const limit = Math.max(1, parseInt(arg, 10) || 80);
      const s = String(value ?? '');
      return s.length > limit ? `${s.slice(0, limit)}...` : s;
    }
    case 'currency': {
      const num = Number(value);
      if (!Number.isFinite(num)) return String(value ?? '');
      const curr = (arg || 'USD').toUpperCase();
      try {
        return new Intl.NumberFormat('en-US', { style: 'currency', currency: curr }).format(num);
      } catch {
        return `${curr} ${num.toFixed(2)}`;
      }
    }
    case 'date': {
      const d = value ? new Date(value) : null;
      if (!d || Number.isNaN(d.getTime())) return String(value ?? '');
      return d.toISOString().slice(0, 10);
    }
    case 'json':
      return JSON.stringify(value ?? null);
    case 'urlencode':
      return encodeURIComponent(String(value ?? ''));
    case 'escape_html':
      return escapeHtml(value ?? '');
    default:
      return value;
  }
}

function isTruthy(val) {
  if (Array.isArray(val)) return val.length > 0;
  return Boolean(val);
}

function findMatchingTag(source, startIdx, openTag, closeTag) {
  let depth = 1;
  let pos = startIdx;
  const openRe = new RegExp(`\\{\\{#${openTag}\\b`, 'g');
  const closeRe = new RegExp(`\\{\\{/${closeTag}\\}\\}`, 'g');

  while (pos < source.length) {
    openRe.lastIndex = pos;
    closeRe.lastIndex = pos;
    const nextOpen = openRe.exec(source);
    const nextClose = closeRe.exec(source);
    if (!nextClose) return -1;
    if (nextOpen && nextOpen.index < nextClose.index) {
      depth++;
      pos = nextOpen.index + nextOpen[0].length;
    } else {
      depth--;
      if (depth === 0) return nextClose.index;
      pos = nextClose.index + nextClose[0].length;
    }
  }
  return -1;
}

function splitElseTopLevel(blockContent) {
  let depth = 0;
  let i = 0;
  while (i < blockContent.length) {
    if (blockContent.startsWith('{{#if ', i) || blockContent.startsWith('{{#unless ', i)) {
      depth++;
      i += 6;
      continue;
    }
    if (blockContent.startsWith('{{/if}}', i) || blockContent.startsWith('{{/unless}}', i)) {
      depth = Math.max(0, depth - 1);
      i += 7;
      continue;
    }
    if (depth === 0 && blockContent.startsWith('{{else}}', i)) {
      return [blockContent.slice(0, i), blockContent.slice(i + 8)];
    }
    i++;
  }
  return [blockContent, ''];
}

function renderFragment(template, context, options, diagnostics, loopMeta = null, depth = 0) {
  if (typeof template !== 'string' || !template) return '';
  if (depth > 12) return template; // guard against runaway recursion

  let output = '';
  let idx = 0;
  while (idx < template.length) {
    const start = template.indexOf('{{', idx);
    if (start === -1) {
      output += template.slice(idx);
      break;
    }
    output += template.slice(idx, start);

    // Raw triple-brace {{{expr}}}
    if (template.startsWith('{{{', start)) {
      const endRaw = template.indexOf('}}}', start + 3);
      if (endRaw === -1) {
        output += template.slice(start);
        break;
      }
      const expr = template.slice(start + 3, endRaw).trim();
      const val = evaluateExpression(expr, context, loopMeta, diagnostics);
      output += String(val ?? '');
      idx = endRaw + 3;
      continue;
    }

    const end = template.indexOf('}}', start + 2);
    if (end === -1) {
      output += template.slice(start);
      break;
    }
    const token = template.slice(start + 2, end).trim();

    // {{#each expr}}...{{/each}}
    if (token.startsWith('#each ')) {
      const expr = token.slice(6).trim();
      const closeIdx = findMatchingTag(template, end + 2, 'each', 'each');
      if (closeIdx === -1) {
        diagnostics.warnings.push(`Unclosed {{#each ${expr}}}`);
        idx = end + 2;
        continue;
      }
      const inner = template.slice(end + 2, closeIdx);
      const list = resolvePath(context, expr, loopMeta);
      if (Array.isArray(list)) {
        for (let i = 0; i < list.length; i++) {
          const childMeta = {
            item: list[i],
            index: i,
            count: list.length,
            first: i === 0,
            last: i === list.length - 1
          };
          output += renderFragment(inner, context, options, diagnostics, childMeta, depth + 1);
        }
      }
      idx = closeIdx + '{{/each}}'.length;
      continue;
    }

    // {{#if expr}}...{{else}}...{{/if}}
    if (token.startsWith('#if ')) {
      const expr = token.slice(4).trim();
      const closeIdx = findMatchingTag(template, end + 2, 'if', 'if');
      if (closeIdx === -1) {
        diagnostics.warnings.push(`Unclosed {{#if ${expr}}}`);
        idx = end + 2;
        continue;
      }
      const inner = template.slice(end + 2, closeIdx);
      const [trueBranch, falseBranch] = splitElseTopLevel(inner);
      const condVal = resolvePath(context, expr, loopMeta);
      const branch = isTruthy(condVal) ? trueBranch : falseBranch;
      output += renderFragment(branch, context, options, diagnostics, loopMeta, depth + 1);
      idx = closeIdx + '{{/if}}'.length;
      continue;
    }

    // {{#unless expr}}...{{else}}...{{/unless}}
    if (token.startsWith('#unless ')) {
      const expr = token.slice(8).trim();
      const closeIdx = findMatchingTag(template, end + 2, 'unless', 'unless');
      if (closeIdx === -1) {
        diagnostics.warnings.push(`Unclosed {{#unless ${expr}}}`);
        idx = end + 2;
        continue;
      }
      const inner = template.slice(end + 2, closeIdx);
      const [trueBranch, falseBranch] = splitElseTopLevel(inner);
      const condVal = resolvePath(context, expr, loopMeta);
      const branch = !isTruthy(condVal) ? trueBranch : falseBranch;
      output += renderFragment(branch, context, options, diagnostics, loopMeta, depth + 1);
      idx = closeIdx + '{{/unless}}'.length;
      continue;
    }

    // Standard {{var | filter1 | filter2}}
    const val = evaluateExpression(token, context, loopMeta, diagnostics);
    const rendered = String(val ?? '');
    output += options.htmlEscape ? escapeHtml(rendered) : rendered;
    idx = end + 2;
  }
  return output;
}

function evaluateExpression(expr, context, loopMeta, diagnostics) {
  const parts = expr.split('|').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) return '';
  const pathExpr = parts[0];
  let val = resolvePath(context, pathExpr, loopMeta);
  const hasDefault = parts.slice(1).some((f) => f.toLowerCase().startsWith('default:'));
  if ((val === undefined || val === null) && !hasDefault) {
    if (!diagnostics.missingVariables.includes(pathExpr)) {
      diagnostics.missingVariables.push(pathExpr);
    }
  }
  for (let i = 1; i < parts.length; i++) {
    val = applyFilter(val, parts[i]);
  }
  return val;
}

export function renderTemplateString(template, context = {}, options = {}) {
  const diagnostics = { missingVariables: [], warnings: [] };
  const raw = renderFragment(template, context, { htmlEscape: Boolean(options.htmlEscape) }, diagnostics);
  const text = options.sanitizeHtml ? sanitizeHtmlOutput(raw) : raw;
  return { text, diagnostics };
}

export function renderChannelContent(templateRecord, channel, context = {}, locale = 'en', useDraft = false) {
  if (!templateRecord) {
    throw new Error('Template record not found');
  }
  const versions = Array.isArray(templateRecord.versions) ? templateRecord.versions : [];
  let versionObj = null;
  if (useDraft && templateRecord.draftVersion) {
    versionObj = versions.find((v) => v.version === templateRecord.draftVersion) || null;
  }
  if (!versionObj && templateRecord.activeVersion) {
    versionObj = versions.find((v) => v.version === templateRecord.activeVersion) || null;
  }
  if (!versionObj) {
    versionObj = versions[versions.length - 1] || null;
  }
  if (!versionObj) {
    throw new Error(`Template ${templateRecord.key} has no versions`);
  }

  const localeMap = versionObj.locales || {};
  const defaultLocale = templateRecord.defaultLocale || 'en';
  const chosenLocale = localeMap[locale] ? locale : (localeMap[defaultLocale] ? defaultLocale : Object.keys(localeMap)[0]);
  const channelDefs = (localeMap[chosenLocale] && localeMap[chosenLocale][channel]) ||
    (localeMap[defaultLocale] && localeMap[defaultLocale][channel]);

  if (!channelDefs) {
    return {
      rendered: null,
      version: versionObj.version,
      locale: chosenLocale || defaultLocale,
      diagnostics: { missingVariables: [], warnings: [`No channel definition for ${channel}`] }
    };
  }

  const mergedMissing = new Set();
  const mergedWarnings = [];
  const collect = (res) => {
    for (const v of res.diagnostics.missingVariables) mergedMissing.add(v);
    for (const w of res.diagnostics.warnings) mergedWarnings.push(w);
    return res.text;
  };

  const rendered = {};
  if (channel === 'email') {
    rendered.subject = collect(renderTemplateString(channelDefs.subject || '', context, { htmlEscape: false }));
    rendered.text = collect(renderTemplateString(channelDefs.text || '', context, { htmlEscape: false }));
    rendered.html = collect(renderTemplateString(channelDefs.html || '', context, { htmlEscape: true, sanitizeHtml: true }));
  } else if (channel === 'in_app') {
    rendered.title = collect(renderTemplateString(channelDefs.title || '', context, { htmlEscape: false }));
    rendered.body = collect(renderTemplateString(channelDefs.body || '', context, { htmlEscape: false }));
    rendered.actionUrl = channelDefs.actionUrl
      ? collect(renderTemplateString(channelDefs.actionUrl, context, { htmlEscape: false }))
      : '';
    rendered.category = channelDefs.category || templateRecord.topicKey || 'general';
  } else if (channel === 'slack' || channel === 'discord') {
    rendered.title = collect(renderTemplateString(channelDefs.title || '', context, { htmlEscape: false }));
    rendered.text = collect(renderTemplateString(channelDefs.text || '', context, { htmlEscape: false }));
    rendered.color = channelDefs.color || '#4f46e5';
  } else if (channel === 'sms') {
    rendered.body = collect(renderTemplateString(channelDefs.body || '', context, { htmlEscape: false }));
  } else {
    rendered.title = collect(renderTemplateString(channelDefs.title || '', context, { htmlEscape: false }));
    rendered.body = collect(renderTemplateString(channelDefs.body || '', context, { htmlEscape: false }));
  }

  return {
    rendered,
    version: versionObj.version,
    locale: chosenLocale || defaultLocale,
    diagnostics: {
      missingVariables: Array.from(mergedMissing),
      warnings: mergedWarnings
    }
  };
}

export function createTemplateVersion(templateRecord, { locales, notes = '', actor = 'admin', publish = false }) {
  if (!Array.isArray(templateRecord.versions)) templateRecord.versions = [];
  const nextVer = templateRecord.versions.reduce((m, v) => Math.max(m, v.version || 0), 0) + 1;
  const entry = {
    id: generateId('tplv'),
    version: nextVer,
    locales,
    notes,
    createdBy: actor,
    createdAt: new Date().toISOString(),
    publishedAt: publish ? new Date().toISOString() : null
  };
  templateRecord.versions.push(entry);
  if (publish) {
    templateRecord.activeVersion = nextVer;
    if (templateRecord.draftVersion === nextVer) templateRecord.draftVersion = null;
  } else {
    templateRecord.draftVersion = nextVer;
  }
  templateRecord.updatedAt = entry.createdAt;
  return entry;
}

export function publishTemplateVersion(templateRecord, versionNum) {
  const target = (templateRecord.versions || []).find((v) => v.version === Number(versionNum));
  if (!target) throw new Error(`Template version ${versionNum} not found`);
  target.publishedAt = new Date().toISOString();
  templateRecord.activeVersion = target.version;
  if (templateRecord.draftVersion === target.version) {
    templateRecord.draftVersion = null;
  }
  templateRecord.updatedAt = target.publishedAt;
  return target;
}
