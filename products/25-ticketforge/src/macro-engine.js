'use strict';

/**
 * TicketForge Canned Macro Studio & KB Self-Service Deflection Engine
 * - Zero-eval `{{path.to.var|fallback}}` interpolation with prototype-pollution blocking
 * - Multi-action macros (reply/whisper note, status, priority, assignee, tags)
 * - Pure-JS BM25-inspired KB article search for instant customer ticket deflection
 */

const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype']);

function resolvePath(context, pathStr) {
  const parts = String(pathStr || '').split('.').map((p) => p.trim()).filter(Boolean);
  let cur = context;
  for (const part of parts) {
    if (FORBIDDEN.has(part)) return undefined;
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = cur[part];
  }
  return cur;
}

function renderTemplate(template, context = {}) {
  if (typeof template !== 'string') return '';
  return template.replace(/\{\{\s*([a-zA-Z0-9_.-]+)(?:\s*\|\s*([^}]+))?\s*\}\}/g, (_match, key, fallback) => {
    const val = resolvePath(context, key);
    if (val === undefined || val === null || val === '') {
      return fallback !== undefined ? String(fallback).trim() : '';
    }
    return String(val);
  });
}

function buildMacroContext({ workspace, ticket, agent }) {
  return {
    workspace: {
      id: workspace?.id || '',
      name: workspace?.name || 'Support Desk',
      slug: workspace?.slug || ''
    },
    ticket: {
      id: ticket?.id || '',
      number: ticket?.number || '',
      subject: ticket?.subject || '',
      priority: ticket?.priority || 'normal',
      status: ticket?.status || 'open',
      queue: ticket?.queue || 'general'
    },
    customer: {
      name: ticket?.customer?.name || '',
      email: ticket?.customer?.email || '',
      company: ticket?.customer?.company || '',
      tier: ticket?.customerTier || 'standard'
    },
    agent: {
      id: agent?.id || '',
      name: agent?.name || 'Support Team',
      email: agent?.email || ''
    },
    sla: {
      frtDueAt: ticket?.sla?.frtDueAt || '',
      resolutionDueAt: ticket?.sla?.resolutionDueAt || '',
      policyName: ticket?.sla?.policyName || ''
    }
  };
}

function tokenize(text) {
  return String(text || '')
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter((t) => t.length >= 2);
}

function searchKbArticles(articles, query, options = {}) {
  const publishedOnly = options.publishedOnly !== false;
  const limit = Math.min(20, Math.max(1, Number(options.limit) || 5));
  const pool = articles.filter((a) => (!publishedOnly || a.published !== false));
  const qTokens = tokenize(query);

  if (qTokens.length === 0) {
    return pool
      .slice()
      .sort((a, b) => (b.helpfulCount || 0) - (a.helpfulCount || 0))
      .slice(0, limit)
      .map((a) => ({
        id: a.id,
        slug: a.slug,
        title: a.title,
        category: a.category,
        excerpt: a.body.slice(0, 180),
        body: a.body,
        tags: a.tags || [],
        score: 0,
        helpfulCount: a.helpfulCount || 0,
        deflectedCount: a.deflectedCount || 0
      }));
  }

  // Compute IDF across pool
  const docCount = Math.max(1, pool.length);
  const df = new Map();
  const docTokens = pool.map((article) => {
    const titleT = tokenize(article.title);
    const tagT = tokenize((article.tags || []).join(' '));
    const bodyT = tokenize(article.body);
    const unique = new Set([...titleT, ...tagT, ...bodyT]);
    for (const tok of unique) {
      df.set(tok, (df.get(tok) || 0) + 1);
    }
    return { article, titleT, tagT, bodyT };
  });

  const scored = [];
  for (const item of docTokens) {
    let score = 0;
    for (const qt of qTokens) {
      const idf = Math.log(1 + (docCount - (df.get(qt) || 0) + 0.5) / ((df.get(qt) || 0) + 0.5));
      const titleHits = item.titleT.filter((t) => t === qt || t.startsWith(qt)).length;
      const tagHits = item.tagT.filter((t) => t === qt || t.startsWith(qt)).length;
      const bodyHits = item.bodyT.filter((t) => t === qt || t.startsWith(qt)).length;
      score += (titleHits * 3.5 + tagHits * 2.5 + Math.min(bodyHits, 6) * 1.0) * Math.max(0.5, idf);
    }
    if (score > 0) {
      scored.push({
        id: item.article.id,
        slug: item.article.slug,
        title: item.article.title,
        category: item.article.category,
        excerpt: item.article.body.slice(0, 180),
        body: item.article.body,
        tags: item.article.tags || [],
        score: Math.round(score * 100) / 100,
        helpfulCount: item.article.helpfulCount || 0,
        deflectedCount: item.article.deflectedCount || 0
      });
    }
  }

  scored.sort((a, b) => b.score - a.score || b.helpfulCount - a.helpfulCount);
  return scored.slice(0, limit);
}

module.exports = {
  renderTemplate,
  buildMacroContext,
  searchKbArticles
};
