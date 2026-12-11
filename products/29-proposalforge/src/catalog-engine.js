'use strict';

const { randomId, sanitizeObject } = require('./security');

const VALID_BILLING_CYCLES = new Set(['one_time', 'monthly', 'annual']);
const VALID_BLOCK_CATEGORIES = new Set(['executive_summary', 'scope', 'timeline', 'case_study', 'terms', 'security', 'custom']);
const FORBIDDEN_PATH_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

function normalizeVolumeTiers(rawTiers = []) {
  if (!Array.isArray(rawTiers)) return [];
  const tiers = [];
  for (const t of rawTiers) {
    if (!t || typeof t !== 'object') continue;
    const minQty = Math.max(1, Math.floor(Number(t.minQty || 0)));
    const discountBps = Math.max(0, Math.min(9000, Math.round(Number(t.discountBps || 0))));
    if (minQty >= 1 && discountBps > 0) {
      tiers.push({ minQty, discountBps });
    }
  }
  tiers.sort((a, b) => a.minQty - b.minQty);
  return tiers;
}

function createCatalogItem(state, rawInput) {
  const input = sanitizeObject(rawInput || {});
  const name = String(input.name || '').trim();
  if (!name) {
    throw Object.assign(new Error('Catalog item name is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  const sku = String(input.sku || `SKU-${randomId('i').slice(-6).toUpperCase()}`).trim().toUpperCase();
  if (state.catalog.some((c) => c.sku.toUpperCase() === sku)) {
    throw Object.assign(new Error(`Duplicate SKU: ${sku}`), { statusCode: 409, code: 'DUPLICATE_SKU' });
  }
  const billingCycle = VALID_BILLING_CYCLES.has(input.billingCycle) ? input.billingCycle : 'monthly';
  const unitPriceCents = Math.max(0, Math.round(Number(input.unitPriceCents ?? 0)));
  const unitCostCents = Math.max(0, Math.round(Number(input.unitCostCents ?? 0)));
  const defaultQty = Math.max(1, Math.floor(Number(input.defaultQty ?? 1)));
  const minQty = Math.max(1, Math.floor(Number(input.minQty ?? 1)));
  const maxQty = Math.max(minQty, Math.floor(Number(input.maxQty ?? 1000)));

  const now = new Date().toISOString();
  const item = {
    id: randomId('sku'),
    sku,
    name,
    description: String(input.description || '').trim(),
    category: String(input.category || 'Software').trim(),
    billingCycle,
    unitLabel: String(input.unitLabel || 'seat').trim(),
    unitPriceCents,
    unitCostCents,
    defaultQty: Math.min(maxQty, Math.max(minQty, defaultQty)),
    minQty,
    maxQty,
    editableQty: Boolean(input.editableQty),
    allowOptional: Boolean(input.allowOptional),
    volumeTiers: normalizeVolumeTiers(input.volumeTiers),
    internalNotes: String(input.internalNotes || '').trim(),
    active: input.active !== false,
    createdAt: now,
    updatedAt: now
  };
  state.catalog.push(item);
  return item;
}

function updateCatalogItem(state, id, rawInput) {
  const item = state.catalog.find((c) => c.id === id);
  if (!item) {
    throw Object.assign(new Error('Catalog item not found'), { statusCode: 404, code: 'NOT_FOUND' });
  }
  const input = sanitizeObject(rawInput || {});
  if (input.sku !== undefined) {
    const sku = String(input.sku || '').trim().toUpperCase();
    if (!sku) throw Object.assign(new Error('SKU cannot be empty'), { statusCode: 400, code: 'VALIDATION_ERROR' });
    if (state.catalog.some((c) => c.id !== id && c.sku.toUpperCase() === sku)) {
      throw Object.assign(new Error(`Duplicate SKU: ${sku}`), { statusCode: 409, code: 'DUPLICATE_SKU' });
    }
    item.sku = sku;
  }
  if (input.name !== undefined) {
    const name = String(input.name || '').trim();
    if (!name) throw Object.assign(new Error('Name cannot be empty'), { statusCode: 400, code: 'VALIDATION_ERROR' });
    item.name = name;
  }
  if (input.description !== undefined) item.description = String(input.description || '').trim();
  if (input.category !== undefined) item.category = String(input.category || 'Software').trim();
  if (input.billingCycle !== undefined && VALID_BILLING_CYCLES.has(input.billingCycle)) {
    item.billingCycle = input.billingCycle;
  }
  if (input.unitLabel !== undefined) item.unitLabel = String(input.unitLabel || 'unit').trim();
  if (input.unitPriceCents !== undefined) item.unitPriceCents = Math.max(0, Math.round(Number(input.unitPriceCents)));
  if (input.unitCostCents !== undefined) item.unitCostCents = Math.max(0, Math.round(Number(input.unitCostCents)));
  if (input.minQty !== undefined) item.minQty = Math.max(1, Math.floor(Number(input.minQty)));
  if (input.maxQty !== undefined) item.maxQty = Math.max(item.minQty, Math.floor(Number(input.maxQty)));
  if (input.defaultQty !== undefined) {
    item.defaultQty = Math.min(item.maxQty, Math.max(item.minQty, Math.floor(Number(input.defaultQty))));
  }
  if (input.editableQty !== undefined) item.editableQty = Boolean(input.editableQty);
  if (input.allowOptional !== undefined) item.allowOptional = Boolean(input.allowOptional);
  if (input.volumeTiers !== undefined) item.volumeTiers = normalizeVolumeTiers(input.volumeTiers);
  if (input.internalNotes !== undefined) item.internalNotes = String(input.internalNotes || '').trim();
  if (input.active !== undefined) item.active = Boolean(input.active);
  item.updatedAt = new Date().toISOString();
  return item;
}

function toPublicCatalogItem(item) {
  return {
    id: item.id,
    sku: item.sku,
    name: item.name,
    description: item.description,
    category: item.category,
    billingCycle: item.billingCycle,
    unitLabel: item.unitLabel,
    unitPriceCents: item.unitPriceCents,
    defaultQty: item.defaultQty,
    minQty: item.minQty,
    maxQty: item.maxQty,
    editableQty: item.editableQty,
    allowOptional: item.allowOptional,
    volumeTiers: item.volumeTiers || [],
    active: item.active
  };
}

function resolveTemplateVar(context, pathStr) {
  const parts = String(pathStr || '').trim().split('.');
  let curr = context;
  for (const part of parts) {
    if (!part || FORBIDDEN_PATH_SEGMENTS.has(part)) return '';
    if (curr === null || curr === undefined || typeof curr !== 'object') return '';
    if (!Object.prototype.hasOwnProperty.call(curr, part)) return '';
    curr = curr[part];
  }
  if (curr === null || curr === undefined) return '';
  return String(curr);
}

function renderTemplateString(templateStr, context = {}) {
  const src = String(templateStr ?? '');
  return src.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (_match, varPath) => {
    const val = resolveTemplateVar(context, varPath);
    return val;
  });
}

function createContentBlock(state, rawInput) {
  const input = sanitizeObject(rawInput || {});
  const title = String(input.title || '').trim();
  const body = String(input.body || '').trim();
  if (!title || !body) {
    throw Object.assign(new Error('Content block title and body are required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  const category = VALID_BLOCK_CATEGORIES.has(input.category) ? input.category : 'custom';
  const now = new Date().toISOString();
  const block = {
    id: randomId('blk'),
    title,
    category,
    body,
    tags: Array.isArray(input.tags) ? input.tags.map((t) => String(t).trim()).filter(Boolean) : [],
    createdAt: now,
    updatedAt: now
  };
  state.contentBlocks.push(block);
  return block;
}

function createProposalTemplate(state, rawInput) {
  const input = sanitizeObject(rawInput || {});
  const name = String(input.name || '').trim();
  if (!name) {
    throw Object.assign(new Error('Template name is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  const now = new Date().toISOString();
  const sections = Array.isArray(input.sections)
    ? input.sections.map((s, idx) => ({
        id: String(s.id || `sec_${idx + 1}`),
        title: String(s.title || `Section ${idx + 1}`).trim(),
        category: VALID_BLOCK_CATEGORIES.has(s.category) ? s.category : 'custom',
        body: String(s.body || '').trim()
      }))
    : [];

  const template = {
    id: randomId('tpl'),
    name,
    description: String(input.description || '').trim(),
    currency: String(input.currency || 'USD').toUpperCase(),
    contractTermMonths: Math.max(1, Math.min(60, Math.floor(Number(input.contractTermMonths || 12)))),
    taxBps: Math.max(0, Math.min(5000, Math.round(Number(input.taxBps || 0)))),
    validDays: Math.max(1, Math.min(180, Math.floor(Number(input.validDays || 30)))),
    sections,
    pricingOptions: Array.isArray(input.pricingOptions) ? sanitizeObject(input.pricingOptions) : [],
    termsText: String(input.termsText || 'Standard Master Services Agreement applies. Payment due Net 30.').trim(),
    createdAt: now,
    updatedAt: now
  };
  state.templates.push(template);
  return template;
}

module.exports = {
  VALID_BILLING_CYCLES,
  VALID_BLOCK_CATEGORIES,
  normalizeVolumeTiers,
  createCatalogItem,
  updateCatalogItem,
  toPublicCatalogItem,
  renderTemplateString,
  createContentBlock,
  createProposalTemplate
};
