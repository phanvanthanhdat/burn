import crypto from 'node:crypto';
import {
  appendAudit,
  generateId,
  generateSlug,
  hashSecret,
  hashVisitor,
  isValidHexColor,
  sanitizePlainObject,
  signCompactToken,
  validateRedirectUrl,
  verifyCompactToken,
  verifySecret
} from './security.js';
import { evaluateRoute, parseRequestContext } from './routing-engine.js';

const SLUG_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$/;
const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const VALID_REDIRECT_CODES = new Set([301, 302, 307, 308]);

export function normalizeSlug(raw) {
  return String(raw || '').trim();
}

export function normalizeDomain(raw) {
  return String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '');
}

function sanitizeUtm(utm) {
  if (!utm || typeof utm !== 'object') return {};
  const out = {};
  for (const key of ['utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content']) {
    if (utm[key] !== undefined && utm[key] !== null && String(utm[key]).trim() !== '') {
      out[key] = String(utm[key]).trim().slice(0, 120);
    }
  }
  return out;
}

function sanitizeQrConfig(cfg = {}) {
  const ec = String(cfg.ecLevel || 'M').toUpperCase();
  return {
    ecLevel: ['L', 'M', 'Q', 'H'].includes(ec) ? ec : 'M',
    darkColor: isValidHexColor(cfg.darkColor) ? cfg.darkColor : '#0f172a',
    lightColor: isValidHexColor(cfg.lightColor) ? cfg.lightColor : '#ffffff',
    accentColor: isValidHexColor(cfg.accentColor) ? cfg.accentColor : '#4f46e5',
    moduleStyle: ['square', 'dots', 'rounded'].includes(cfg.moduleStyle) ? cfg.moduleStyle : 'rounded',
    margin: Math.max(1, Math.min(8, Number(cfg.margin ?? 4) || 4)),
    badgeText: cfg.badgeText ? String(cfg.badgeText).trim().slice(0, 4).toUpperCase() : '',
    frameLabel: cfg.frameLabel ? String(cfg.frameLabel).trim().slice(0, 28) : ''
  };
}

function validateRoutingRules(rules) {
  if (!Array.isArray(rules)) return [];
  const out = [];
  for (let i = 0; i < rules.length; i++) {
    const r = sanitizePlainObject(rules[i]);
    if (!r || typeof r !== 'object') continue;
    const urlCheck = validateRedirectUrl(r.destinationUrl);
    if (!urlCheck.valid) {
      throw new Error(`Routing rule #${i + 1} invalid destinationUrl: ${urlCheck.error}`);
    }
    out.push({
      id: r.id ? String(r.id).slice(0, 48) : generateId('rule', 4),
      name: String(r.name || `Rule ${i + 1}`).slice(0, 80),
      enabled: r.enabled !== false,
      countries: Array.isArray(r.countries) ? r.countries.map((c) => String(c).trim().toUpperCase().slice(0, 2)).filter(Boolean) : [],
      devices: Array.isArray(r.devices) ? r.devices.map((d) => String(d).trim().toLowerCase()).filter(Boolean) : [],
      oses: Array.isArray(r.oses) ? r.oses.map((o) => String(o).trim().toLowerCase()).filter(Boolean) : [],
      languages: Array.isArray(r.languages) ? r.languages.map((l) => String(l).trim().toLowerCase().slice(0, 2)).filter(Boolean) : [],
      referrerDomains: Array.isArray(r.referrerDomains) ? r.referrerDomains.map((d) => String(d).trim().toLowerCase()).filter(Boolean) : [],
      utcHours: r.utcHours && typeof r.utcHours === 'object' ? { start: Number(r.utcHours.start), end: Number(r.utcHours.end) } : null,
      destinationUrl: urlCheck.url
    });
  }
  return out;
}

function validateAbVariants(variants) {
  if (!Array.isArray(variants) || variants.length === 0) return [];
  const out = [];
  for (let i = 0; i < variants.length; i++) {
    const v = sanitizePlainObject(variants[i]);
    const urlCheck = validateRedirectUrl(v?.url);
    if (!urlCheck.valid) {
      throw new Error(`A/B variant #${i + 1} invalid url: ${urlCheck.error}`);
    }
    const weight = Number(v.weight);
    if (!Number.isFinite(weight) || weight <= 0 || weight > 1000) {
      throw new Error(`A/B variant #${i + 1} weight must be between 1 and 1000`);
    }
    out.push({
      id: v.id ? String(v.id).slice(0, 32) : `var_${String.fromCharCode(97 + i)}`,
      label: String(v.label || `Variant ${String.fromCharCode(65 + i)}`).slice(0, 60),
      url: urlCheck.url,
      weight: Math.round(weight)
    });
  }
  return out;
}

export function createWorkspace(state, input, actor = 'admin', nowIso = new Date().toISOString()) {
  const clean = sanitizePlainObject(input || {});
  const name = String(clean.name || '').trim();
  if (!name) throw new Error('Workspace name is required');
  const slug = String(clean.slug || name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')).slice(0, 48);
  if (!slug) throw new Error('Workspace slug is required');
  if (state.workspaces.some((w) => w.slug === slug)) {
    throw new Error(`Workspace slug "${slug}" already exists`);
  }
  const defaultDomain = clean.defaultDomain ? normalizeDomain(clean.defaultDomain) : 'go.linkforge.local';
  const ws = {
    id: clean.id && typeof clean.id === 'string' ? clean.id : generateId('ws', 5),
    name: name.slice(0, 100),
    slug,
    widgetKey: `wkey_${crypto.randomBytes(8).toString('hex')}`,
    defaultDomain,
    brandColor: isValidHexColor(clean.brandColor) ? clean.brandColor : '#4f46e5',
    currency: String(clean.currency || 'USD').toUpperCase().slice(0, 6),
    clientName: String(clean.clientName || name).slice(0, 100),
    portalPinHash: clean.portalPin ? hashSecret(String(clean.portalPin)) : null,
    internalAgencyNotes: String(clean.internalAgencyNotes || '').slice(0, 500),
    agencyRetainerCents: Number.isFinite(Number(clean.agencyRetainerCents)) ? Math.round(Number(clean.agencyRetainerCents)) : 0,
    retentionDays: Math.max(7, Math.min(3650, Number(clean.retentionDays ?? 90) || 90)),
    createdAt: nowIso,
    updatedAt: nowIso
  };
  state.workspaces.push(ws);
  appendAudit(state.auditLog, {
    actor,
    action: 'workspace.created',
    workspaceId: ws.id,
    targetId: ws.id,
    details: { name: ws.name, slug: ws.slug, defaultDomain: ws.defaultDomain },
    ts: nowIso
  });
  return ws;
}

export function sanitizeWorkspaceForPortal(ws) {
  // ZERO-LEAKAGE: strips portalPinHash, internalAgencyNotes, agencyRetainerCents
  return {
    id: ws.id,
    name: ws.name,
    slug: ws.slug,
    defaultDomain: ws.defaultDomain,
    brandColor: ws.brandColor,
    currency: ws.currency,
    clientName: ws.clientName
  };
}

export function sanitizeLinkForAdmin(link) {
  return {
    ...link,
    passwordProtected: Boolean(link.passwordHash),
    passwordHash: undefined
  };
}

export function sanitizeLinkForPortal(link) {
  // ZERO-LEAKAGE: strips passwordHash, internalCostNotes, adSpendCents, agencyMarginCents
  return {
    id: link.id,
    workspaceId: link.workspaceId,
    domain: link.domain,
    slug: link.slug,
    title: link.title,
    campaign: link.campaign,
    tags: link.tags,
    destinationUrl: link.destinationUrl,
    status: link.status,
    redirectCode: link.redirectCode,
    passwordProtected: Boolean(link.passwordHash),
    expiresAt: link.expiresAt,
    maxClicks: link.maxClicks,
    utm: link.utm,
    abVariants: link.abVariants,
    qrConfig: link.qrConfig,
    stats: link.stats,
    createdAt: link.createdAt
  };
}

export function registerDomain(state, input, actor = 'admin', nowIso = new Date().toISOString()) {
  const clean = sanitizePlainObject(input || {});
  const workspace = state.workspaces.find((w) => w.id === clean.workspaceId);
  if (!workspace) throw new Error('Workspace not found');
  const domain = normalizeDomain(clean.domain);
  if (!DOMAIN_RE.test(domain)) throw new Error(`Invalid custom domain "${domain}"`);
  if (state.domains.some((d) => d.domain === domain)) {
    throw new Error(`Domain "${domain}" is already registered`);
  }
  const verifyToken = `lf-verify=${crypto.randomBytes(12).toString('hex')}`;
  const rec = {
    id: generateId('dom', 5),
    workspaceId: workspace.id,
    domain,
    status: 'pending_verification',
    cnameTarget: String(clean.cnameTarget || 'edge.linkforge.app'),
    txtHost: `_linkforge-verify.${domain}`,
    txtValue: verifyToken,
    verifiedAt: null,
    createdAt: nowIso
  };
  state.domains.push(rec);
  appendAudit(state.auditLog, {
    actor,
    action: 'domain.registered',
    workspaceId: workspace.id,
    targetId: rec.id,
    details: { domain },
    ts: nowIso
  });
  return rec;
}

export function verifyDomain(state, domainId, proofToken = null, actor = 'admin', nowIso = new Date().toISOString()) {
  const rec = state.domains.find((d) => d.id === domainId);
  if (!rec) throw new Error('Domain not found');
  if (proofToken !== null && proofToken !== undefined && String(proofToken) !== rec.txtValue) {
    throw new Error('DNS TXT verification token mismatch');
  }
  rec.status = 'verified';
  rec.verifiedAt = nowIso;
  const ws = state.workspaces.find((w) => w.id === rec.workspaceId);
  if (ws && (!ws.defaultDomain || ws.defaultDomain.endsWith('.local'))) {
    ws.defaultDomain = rec.domain;
  }
  appendAudit(state.auditLog, {
    actor,
    action: 'domain.verified',
    workspaceId: rec.workspaceId,
    targetId: rec.id,
    details: { domain: rec.domain },
    ts: nowIso
  });
  return rec;
}

export function createUtmTemplate(state, input, actor = 'admin', nowIso = new Date().toISOString()) {
  const clean = sanitizePlainObject(input || {});
  const workspace = state.workspaces.find((w) => w.id === clean.workspaceId);
  if (!workspace) throw new Error('Workspace not found');
  const name = String(clean.name || '').trim();
  if (!name) throw new Error('Template name is required');
  const tpl = {
    id: generateId('utm', 5),
    workspaceId: workspace.id,
    name: name.slice(0, 80),
    description: String(clean.description || '').slice(0, 200),
    utm: sanitizeUtm(clean.utm || clean),
    createdAt: nowIso
  };
  state.utmTemplates.push(tpl);
  appendAudit(state.auditLog, {
    actor,
    action: 'utm_template.created',
    workspaceId: workspace.id,
    targetId: tpl.id,
    details: { name: tpl.name },
    ts: nowIso
  });
  return tpl;
}

export function createLink(state, input, actor = 'admin', nowIso = new Date().toISOString()) {
  const clean = sanitizePlainObject(input || {});
  const workspace = state.workspaces.find((w) => w.id === clean.workspaceId) || state.workspaces[0];
  if (!workspace) throw new Error('Workspace not found');

  const destCheck = validateRedirectUrl(clean.destinationUrl);
  if (!destCheck.valid) throw new Error(destCheck.error);

  const domain = normalizeDomain(clean.domain || workspace.defaultDomain || 'go.linkforge.local');
  let slug = clean.slug ? normalizeSlug(clean.slug) : '';
  if (slug) {
    if (!SLUG_RE.test(slug)) {
      throw new Error('Slug must be 2-64 characters using letters, numbers, hyphens, or underscores');
    }
    const exists = state.links.some(
      (l) => l.domain.toLowerCase() === domain.toLowerCase() && l.slug.toLowerCase() === slug.toLowerCase()
    );
    if (exists) {
      throw new Error(`Slug "${slug}" already exists on domain "${domain}"`);
    }
  } else {
    let attempts = 0;
    do {
      slug = generateSlug(7);
      attempts++;
    } while (
      attempts < 10 &&
      state.links.some((l) => l.domain.toLowerCase() === domain.toLowerCase() && l.slug.toLowerCase() === slug.toLowerCase())
    );
  }

  let expiredUrl = null;
  if (clean.expiredUrl) {
    const expCheck = validateRedirectUrl(clean.expiredUrl);
    if (!expCheck.valid) throw new Error(`Invalid expiredUrl: ${expCheck.error}`);
    expiredUrl = expCheck.url;
  }

  let utm = sanitizeUtm(clean.utm);
  if (clean.utmTemplateId) {
    const tpl = state.utmTemplates.find((t) => t.id === clean.utmTemplateId && t.workspaceId === workspace.id);
    if (tpl) utm = { ...tpl.utm, ...utm };
  }

  const redirectCode = VALID_REDIRECT_CODES.has(Number(clean.redirectCode)) ? Number(clean.redirectCode) : 302;
  const routingRules = validateRoutingRules(clean.routingRules || []);
  const abVariants = validateAbVariants(clean.abVariants || []);

  const socialPreview = clean.socialPreview && typeof clean.socialPreview === 'object'
    ? {
        title: String(clean.socialPreview.title || '').slice(0, 140),
        description: String(clean.socialPreview.description || '').slice(0, 300),
        image: clean.socialPreview.image && validateRedirectUrl(clean.socialPreview.image).valid ? clean.socialPreview.image : ''
      }
    : null;

  const link = {
    id: clean.id && typeof clean.id === 'string' ? clean.id : generateId('lnk', 6),
    workspaceId: workspace.id,
    domain,
    slug,
    title: String(clean.title || slug).slice(0, 140),
    campaign: String(clean.campaign || utm.utm_campaign || 'general').slice(0, 80),
    tags: Array.isArray(clean.tags) ? [...new Set(clean.tags.map((t) => String(t).trim().slice(0, 32)).filter(Boolean))] : [],
    destinationUrl: destCheck.url,
    expiredUrl,
    status: ['active', 'paused', 'archived'].includes(clean.status) ? clean.status : 'active',
    redirectCode,
    forwardParams: clean.forwardParams !== false,
    startsAt: clean.startsAt || null,
    expiresAt: clean.expiresAt || null,
    maxClicks: Number.isInteger(Number(clean.maxClicks)) && Number(clean.maxClicks) > 0 ? Number(clean.maxClicks) : null,
    clickMilestone: Number.isInteger(Number(clean.clickMilestone)) && Number(clean.clickMilestone) > 0 ? Number(clean.clickMilestone) : null,
    milestoneNotified: false,
    passwordHash: clean.password ? hashSecret(String(clean.password)) : null,
    utm,
    routingRules,
    abVariants,
    socialPreview,
    qrConfig: sanitizeQrConfig(clean.qrConfig || { accentColor: workspace.brandColor }),
    // Internal agency-only fields (STRICTLY stripped from Client Attribution Portal)
    internalCostNotes: String(clean.internalCostNotes || '').slice(0, 400),
    adSpendCents: Number.isFinite(Number(clean.adSpendCents)) ? Math.max(0, Math.round(Number(clean.adSpendCents))) : 0,
    agencyMarginCents: Number.isFinite(Number(clean.agencyMarginCents)) ? Math.round(Number(clean.agencyMarginCents)) : 0,
    stats: {
      humanClicks: 0,
      uniqueVisitors: 0,
      botClicks: 0,
      qrScans: 0,
      conversions: 0,
      revenueCents: 0,
      lastClickAt: null
    },
    createdAt: nowIso,
    updatedAt: nowIso
  };

  state.links.push(link);
  appendAudit(state.auditLog, {
    actor,
    action: 'link.created',
    workspaceId: workspace.id,
    targetId: link.id,
    details: { domain: link.domain, slug: link.slug, destinationUrl: link.destinationUrl, abVariants: link.abVariants.length },
    ts: nowIso
  });
  return link;
}

export function updateLink(state, linkId, patch, actor = 'admin', nowIso = new Date().toISOString()) {
  const link = state.links.find((l) => l.id === linkId);
  if (!link) throw new Error('Link not found');
  const clean = sanitizePlainObject(patch || {});

  if (clean.destinationUrl !== undefined) {
    const check = validateRedirectUrl(clean.destinationUrl);
    if (!check.valid) throw new Error(check.error);
    link.destinationUrl = check.url;
  }
  if (clean.expiredUrl !== undefined) {
    if (!clean.expiredUrl) {
      link.expiredUrl = null;
    } else {
      const check = validateRedirectUrl(clean.expiredUrl);
      if (!check.valid) throw new Error(`Invalid expiredUrl: ${check.error}`);
      link.expiredUrl = check.url;
    }
  }
  if (clean.title !== undefined) link.title = String(clean.title).slice(0, 140);
  if (clean.campaign !== undefined) link.campaign = String(clean.campaign).slice(0, 80);
  if (Array.isArray(clean.tags)) {
    link.tags = [...new Set(clean.tags.map((t) => String(t).trim().slice(0, 32)).filter(Boolean))];
  }
  if (clean.status !== undefined && ['active', 'paused', 'archived'].includes(clean.status)) {
    link.status = clean.status;
  }
  if (clean.redirectCode !== undefined && VALID_REDIRECT_CODES.has(Number(clean.redirectCode))) {
    link.redirectCode = Number(clean.redirectCode);
  }
  if (clean.forwardParams !== undefined) link.forwardParams = Boolean(clean.forwardParams);
  if (clean.startsAt !== undefined) link.startsAt = clean.startsAt || null;
  if (clean.expiresAt !== undefined) link.expiresAt = clean.expiresAt || null;
  if (clean.maxClicks !== undefined) {
    link.maxClicks = clean.maxClicks === null || clean.maxClicks === '' ? null : Math.max(1, Math.round(Number(clean.maxClicks)));
  }
  if (clean.utm !== undefined) link.utm = sanitizeUtm(clean.utm);
  if (clean.routingRules !== undefined) link.routingRules = validateRoutingRules(clean.routingRules);
  if (clean.abVariants !== undefined) link.abVariants = validateAbVariants(clean.abVariants);
  if (clean.qrConfig !== undefined) link.qrConfig = sanitizeQrConfig({ ...link.qrConfig, ...clean.qrConfig });
  if (clean.socialPreview !== undefined) {
    link.socialPreview = clean.socialPreview
      ? {
          title: String(clean.socialPreview.title || '').slice(0, 140),
          description: String(clean.socialPreview.description || '').slice(0, 300),
          image: clean.socialPreview.image && validateRedirectUrl(clean.socialPreview.image).valid ? clean.socialPreview.image : ''
        }
      : null;
  }
  if (clean.internalCostNotes !== undefined) link.internalCostNotes = String(clean.internalCostNotes).slice(0, 400);
  if (clean.adSpendCents !== undefined) link.adSpendCents = Math.max(0, Math.round(Number(clean.adSpendCents) || 0));
  if (clean.agencyMarginCents !== undefined) link.agencyMarginCents = Math.round(Number(clean.agencyMarginCents) || 0);
  if (clean.password !== undefined) {
    link.passwordHash = clean.password ? hashSecret(String(clean.password)) : null;
  }
  link.updatedAt = nowIso;

  appendAudit(state.auditLog, {
    actor,
    action: 'link.updated',
    workspaceId: link.workspaceId,
    targetId: link.id,
    details: { status: link.status, destinationUrl: link.destinationUrl },
    ts: nowIso
  });
  return link;
}

export function findLinkByHostAndSlug(state, host, slug) {
  const targetSlug = normalizeSlug(slug).toLowerCase();
  const normalizedHost = normalizeDomain(host || '');
  // 1. Exact host match if host is a registered custom domain or workspace domain
  if (normalizedHost && normalizedHost !== 'localhost' && normalizedHost !== '127.0.0.1') {
    const exact = state.links.find(
      (l) => l.slug.toLowerCase() === targetSlug && l.domain.toLowerCase() === normalizedHost
    );
    if (exact) return exact;
  }
  // 2. Fallback to first matching slug across workspaces
  return state.links.find((l) => l.slug.toLowerCase() === targetSlug) || null;
}

/**
 * Resolves a link click, records privacy-safe telemetry, and produces a signed attribution token.
 */
export function processLinkHit(state, link, reqInfo, secrets, options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const dayKey = nowIso.slice(0, 10);
  const ctx = parseRequestContext(reqInfo.headers || {}, reqInfo.overrides || {});
  const visitorHash = hashVisitor(reqInfo.ip || '0.0.0.0', ctx.userAgent, dayKey, secrets.visitorSalt);

  let passwordUnlocked = Boolean(options.passwordUnlocked);
  if (!passwordUnlocked && link.passwordHash && reqInfo.suppliedPassword) {
    passwordUnlocked = verifySecret(String(reqInfo.suppliedPassword), link.passwordHash);
  }

  const route = evaluateRoute(link, ctx, {
    nowMs,
    incomingQuery: reqInfo.query || null,
    visitorKey: visitorHash,
    passwordUnlocked
  });

  const isQrScan = Boolean(reqInfo.isQrScan);
  let clickRecord = null;
  let signedClickToken = null;
  const triggeredEvents = [];

  if (route.action === 'redirect' || route.action === 'social_preview') {
    const isUnique =
      !ctx.isBot &&
      !state.clicks.some(
        (c) => c.linkId === link.id && c.visitorHash === visitorHash && !c.isBot && c.ts.slice(0, 10) === dayKey
      );

    clickRecord = {
      id: generateId('clk', 6),
      linkId: link.id,
      workspaceId: link.workspaceId,
      slug: link.slug,
      ts: nowIso,
      visitorHash,
      isUnique,
      isBot: ctx.isBot,
      botType: ctx.botType,
      isQrScan,
      country: ctx.country,
      device: ctx.device,
      os: ctx.os,
      browser: ctx.browser,
      language: ctx.language,
      referrerDomain: ctx.referrerDomain,
      variantId: route.variantId || null,
      ruleId: route.ruleId || null,
      matchReason: route.reason,
      destinationUrl: route.destinationUrl,
      utmCampaign: link.utm?.utm_campaign || link.campaign || null,
      utmSource: link.utm?.utm_source || null
    };

    state.clicks.push(clickRecord);
    if (ctx.isBot) {
      link.stats.botClicks = (link.stats.botClicks || 0) + 1;
    } else {
      link.stats.humanClicks = (link.stats.humanClicks || 0) + 1;
      if (isUnique) link.stats.uniqueVisitors = (link.stats.uniqueVisitors || 0) + 1;
      if (isQrScan) {
        link.stats.qrScans = (link.stats.qrScans || 0) + 1;
        triggeredEvents.push({ event: 'qr.scanned', payload: clickRecord });
      }
      link.stats.lastClickAt = nowIso;

      if (link.clickMilestone && !link.milestoneNotified && link.stats.humanClicks >= link.clickMilestone) {
        link.milestoneNotified = true;
        triggeredEvents.push({
          event: 'link.click_milestone',
          payload: { linkId: link.id, slug: link.slug, workspaceId: link.workspaceId, milestone: link.clickMilestone, humanClicks: link.stats.humanClicks }
        });
      }
    }

    signedClickToken = signCompactToken(
      {
        clickId: clickRecord.id,
        linkId: link.id,
        workspaceId: link.workspaceId,
        variantId: clickRecord.variantId,
        iat: nowMs,
        exp: nowMs + 30 * 24 * 60 * 60 * 1000
      },
      secrets.signingSecret
    );
  } else if (route.action === 'expired') {
    triggeredEvents.push({
      event: 'link.expired',
      payload: { linkId: link.id, slug: link.slug, workspaceId: link.workspaceId, reason: route.reason }
    });
  }

  return { route, ctx, clickRecord, signedClickToken, triggeredEvents };
}

/**
 * Records a conversion attributed to a clickId or signed attribution cookie token.
 * Idempotent on (workspaceId, orderId) when orderId is provided.
 */
export function recordConversion(state, input, secrets, actor = 'pixel', nowIso = new Date().toISOString()) {
  const clean = sanitizePlainObject(input || {});
  let clickId = clean.clickId ? String(clean.clickId) : null;
  let linkId = clean.linkId ? String(clean.linkId) : null;
  let variantId = clean.variantId ? String(clean.variantId) : null;
  let workspaceId = clean.workspaceId ? String(clean.workspaceId) : null;

  if (clean.clickToken) {
    const verified = verifyCompactToken(String(clean.clickToken), secrets.signingSecret);
    if (!verified.valid) throw new Error(`Invalid attribution token: ${verified.error}`);
    clickId = verified.payload.clickId;
    linkId = verified.payload.linkId;
    workspaceId = verified.payload.workspaceId;
    variantId = verified.payload.variantId || null;
  }

  let click = null;
  if (clickId) {
    click = state.clicks.find((c) => c.id === clickId);
    if (click) {
      linkId = click.linkId;
      workspaceId = click.workspaceId;
      variantId = click.variantId || variantId;
    }
  }

  const link = state.links.find((l) => l.id === linkId);
  if (!link) throw new Error('Attributed link not found');
  workspaceId = link.workspaceId;

  const orderId = clean.orderId ? String(clean.orderId).trim().slice(0, 80) : null;
  if (orderId) {
    const existing = state.conversions.find((c) => c.workspaceId === workspaceId && c.orderId === orderId);
    if (existing) {
      return { conversion: existing, deduplicated: true };
    }
  }

  const valueCents = Math.max(0, Math.round(Number(clean.valueCents ?? 0) || 0));
  const conv = {
    id: generateId('conv', 6),
    workspaceId,
    linkId: link.id,
    slug: link.slug,
    clickId: click ? click.id : clickId,
    variantId: variantId || null,
    eventName: String(clean.eventName || 'conversion').slice(0, 64),
    valueCents,
    currency: String(clean.currency || 'USD').toUpperCase().slice(0, 6),
    orderId,
    metadata: sanitizePlainObject(clean.metadata || {}),
    ts: nowIso
  };

  state.conversions.push(conv);
  link.stats.conversions = (link.stats.conversions || 0) + 1;
  link.stats.revenueCents = (link.stats.revenueCents || 0) + valueCents;

  appendAudit(state.auditLog, {
    actor,
    action: 'conversion.recorded',
    workspaceId,
    targetId: conv.id,
    details: { linkId: link.id, eventName: conv.eventName, valueCents: conv.valueCents, variantId: conv.variantId },
    ts: nowIso
  });

  return { conversion: conv, deduplicated: false };
}

function tallyBy(items, keyFn) {
  const map = new Map();
  for (const item of items) {
    const k = keyFn(item) || 'unknown';
    map.set(k, (map.get(k) || 0) + 1);
  }
  return [...map.entries()]
    .map(([key, count]) => ({ key, count }))
    .sort((a, b) => b.count - a.count);
}

/**
 * Two-proportion Z-test approximation for A/B variant conversion lift.
 */
function computeAbSignificance(controlClicks, controlConv, challengerClicks, challengerConv) {
  if (controlClicks < 1 || challengerClicks < 1) {
    return { zScore: 0, liftPct: 0, significant95: false };
  }
  const p1 = controlConv / controlClicks;
  const p2 = challengerConv / challengerClicks;
  const liftPct = p1 > 0 ? Number((((p2 - p1) / p1) * 100).toFixed(2)) : p2 > 0 ? 100 : 0;
  const pooled = (controlConv + challengerConv) / (controlClicks + challengerClicks);
  const se = Math.sqrt(pooled * (1 - pooled) * (1 / controlClicks + 1 / challengerClicks));
  if (!Number.isFinite(se) || se === 0) return { zScore: 0, liftPct, significant95: false };
  const zScore = Number(((p2 - p1) / se).toFixed(3));
  return { zScore, liftPct, significant95: Math.abs(zScore) >= 1.96 };
}

export function computeAnalytics(state, { workspaceId = null, linkId = null, allowedWorkspaceIds = null } = {}) {
  const wsFilter = (id) => {
    if (workspaceId && id !== workspaceId) return false;
    if (Array.isArray(allowedWorkspaceIds) && allowedWorkspaceIds.length > 0 && !allowedWorkspaceIds.includes(id)) return false;
    return true;
  };

  const links = state.links.filter((l) => wsFilter(l.workspaceId) && (!linkId || l.id === linkId));
  const linkIds = new Set(links.map((l) => l.id));
  const clicks = state.clicks.filter((c) => linkIds.has(c.linkId));
  const humanClicks = clicks.filter((c) => !c.isBot);
  const botClicks = clicks.filter((c) => c.isBot);
  const conversions = state.conversions.filter((c) => linkIds.has(c.linkId));

  const uniqueVisitorSet = new Set(humanClicks.map((c) => `${c.linkId}:${c.visitorHash}`));
  const totalHuman = humanClicks.length;
  const totalQrScans = humanClicks.filter((c) => c.isQrScan).length;
  const totalConversions = conversions.length;
  const totalRevenueCents = conversions.reduce((s, c) => s + (c.valueCents || 0), 0);
  const conversionRatePct = totalHuman > 0 ? Number(((totalConversions / totalHuman) * 100).toFixed(2)) : 0;
  const revenuePerClickCents = totalHuman > 0 ? Math.round(totalRevenueCents / totalHuman) : 0;

  // Daily time-series
  const dayMap = new Map();
  for (const c of humanClicks) {
    const day = c.ts.slice(0, 10);
    const cur = dayMap.get(day) || { day, clicks: 0, qrScans: 0, conversions: 0, revenueCents: 0 };
    cur.clicks++;
    if (c.isQrScan) cur.qrScans++;
    dayMap.set(day, cur);
  }
  for (const conv of conversions) {
    const day = conv.ts.slice(0, 10);
    const cur = dayMap.get(day) || { day, clicks: 0, qrScans: 0, conversions: 0, revenueCents: 0 };
    cur.conversions++;
    cur.revenueCents += conv.valueCents || 0;
    dayMap.set(day, cur);
  }
  const timeSeries = [...dayMap.values()].sort((a, b) => a.day.localeCompare(b.day));

  // A/B Variant breakdown (when linkId is specified or across A/B links)
  let abBreakdown = [];
  const targetAbLink = linkId ? links[0] : links.find((l) => l.abVariants && l.abVariants.length > 0);
  if (targetAbLink && Array.isArray(targetAbLink.abVariants) && targetAbLink.abVariants.length > 0) {
    const linkHumanClicks = humanClicks.filter((c) => c.linkId === targetAbLink.id);
    const linkConvs = conversions.filter((c) => c.linkId === targetAbLink.id);
    abBreakdown = targetAbLink.abVariants.map((v) => {
      const vClicks = linkHumanClicks.filter((c) => c.variantId === v.id).length;
      const vConvs = linkConvs.filter((c) => c.variantId === v.id);
      const vRev = vConvs.reduce((s, c) => s + (c.valueCents || 0), 0);
      return {
        linkId: targetAbLink.id,
        variantId: v.id,
        label: v.label,
        weight: v.weight,
        url: v.url,
        clicks: vClicks,
        conversions: vConvs.length,
        conversionRatePct: vClicks > 0 ? Number(((vConvs.length / vClicks) * 100).toFixed(2)) : 0,
        revenueCents: vRev,
        rpcCents: vClicks > 0 ? Math.round(vRev / vClicks) : 0
      };
    });
    if (abBreakdown.length >= 2) {
      const control = abBreakdown[0];
      for (let i = 1; i < abBreakdown.length; i++) {
        const stats = computeAbSignificance(control.clicks, control.conversions, abBreakdown[i].clicks, abBreakdown[i].conversions);
        abBreakdown[i].vsControl = stats;
      }
    }
  }

  const topLinks = [...links]
    .sort((a, b) => (b.stats?.humanClicks || 0) - (a.stats?.humanClicks || 0))
    .slice(0, 10)
    .map((l) => ({
      id: l.id,
      slug: l.slug,
      domain: l.domain,
      title: l.title,
      campaign: l.campaign,
      humanClicks: l.stats?.humanClicks || 0,
      qrScans: l.stats?.qrScans || 0,
      conversions: l.stats?.conversions || 0,
      revenueCents: l.stats?.revenueCents || 0,
      conversionRatePct: l.stats?.humanClicks ? Number((((l.stats.conversions || 0) / l.stats.humanClicks) * 100).toFixed(2)) : 0
    }));

  return {
    totals: {
      totalLinks: links.length,
      activeLinks: links.filter((l) => l.status === 'active').length,
      humanClicks: totalHuman,
      uniqueVisitors: uniqueVisitorSet.size,
      botClicksFiltered: botClicks.length,
      qrScans: totalQrScans,
      conversions: totalConversions,
      revenueCents: totalRevenueCents,
      conversionRatePct,
      revenuePerClickCents
    },
    breakdowns: {
      countries: tallyBy(humanClicks, (c) => c.country).slice(0, 12),
      devices: tallyBy(humanClicks, (c) => c.device),
      oses: tallyBy(humanClicks, (c) => c.os),
      browsers: tallyBy(humanClicks, (c) => c.browser),
      referrers: tallyBy(humanClicks, (c) => c.referrerDomain).slice(0, 12),
      campaigns: tallyBy(humanClicks, (c) => c.utmCampaign || 'direct').slice(0, 12)
    },
    timeSeries,
    topLinks,
    abBreakdown
  };
}

export function runRetentionSweep(state, { workspaceId = null, maxAgeDays = null, nowMs = Date.now(), actor = 'admin' } = {}) {
  const beforeClicks = state.clicks.length;
  const nowIso = new Date(nowMs).toISOString();
  const wsMap = new Map(state.workspaces.map((w) => [w.id, w]));

  state.clicks = state.clicks.filter((c) => {
    if (workspaceId && c.workspaceId !== workspaceId) return true;
    const ws = wsMap.get(c.workspaceId);
    const days = maxAgeDays !== null ? Number(maxAgeDays) : ws?.retentionDays ?? 90;
    const cutoff = nowMs - days * 86400 * 1000;
    return Date.parse(c.ts) >= cutoff;
  });

  const purgedClicks = beforeClicks - state.clicks.length;
  appendAudit(state.auditLog, {
    actor,
    action: 'maintenance.retention_sweep',
    workspaceId: workspaceId || null,
    details: { purgedClicks, remainingClicks: state.clicks.length },
    ts: nowIso
  });
  return { purgedClicks, remainingClicks: state.clicks.length };
}
