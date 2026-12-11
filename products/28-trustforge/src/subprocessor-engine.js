'use strict';

const { randomId, sanitizeObject, signToken, verifyToken } = require('./security');

const VALID_SUBPROCESSOR_STATUSES = new Set(['active', 'upcoming', 'deprecated', 'removed']);

function createSubprocessor(state, workspaceId, input = {}) {
  const clean = sanitizeObject(input);
  const name = String(clean.name || '').trim();
  const purpose = String(clean.purpose || '').trim();
  if (!name || !purpose) {
    throw Object.assign(new Error('Subprocessor name and purpose are required'), { statusCode: 400, code: 'INVALID_SUBPROCESSOR' });
  }
  const status = VALID_SUBPROCESSOR_STATUSES.has(clean.status) ? clean.status : 'active';
  const now = new Date().toISOString();
  const sub = {
    id: randomId('sub'),
    workspaceId,
    name,
    purpose,
    dataCategories: Array.isArray(clean.dataCategories)
      ? clean.dataCategories.map((c) => String(c).trim()).filter(Boolean)
      : ['Customer Metadata'],
    regions: Array.isArray(clean.regions)
      ? clean.regions.map((r) => String(r).trim()).filter(Boolean)
      : ['US-East'],
    transferMechanism: String(clean.transferMechanism || 'EU SCC + UK IDTA + DPF').trim(),
    certifications: Array.isArray(clean.certifications)
      ? clean.certifications.map((c) => String(c).trim()).filter(Boolean)
      : ['SOC 2 Type II'],
    dpaUrl: String(clean.dpaUrl || '').trim() || null,
    status,
    effectiveDate: clean.effectiveDate || now.slice(0, 10),
    internalRiskTier: String(clean.internalRiskTier || 'tier_2').trim(),
    internalOwnerNote: String(clean.internalOwnerNote || '').trim(),
    createdAt: now,
    updatedAt: now
  };
  state.subprocessors.push(sub);
  return sub;
}

function updateSubprocessor(state, workspaceId, subId, input = {}) {
  const sub = (state.subprocessors || []).find((s) => s.id === subId && s.workspaceId === workspaceId);
  if (!sub) {
    throw Object.assign(new Error('Subprocessor not found'), { statusCode: 404, code: 'SUBPROCESSOR_NOT_FOUND' });
  }
  const clean = sanitizeObject(input);
  if (clean.name !== undefined) sub.name = String(clean.name).trim() || sub.name;
  if (clean.purpose !== undefined) sub.purpose = String(clean.purpose).trim() || sub.purpose;
  if (Array.isArray(clean.dataCategories)) sub.dataCategories = clean.dataCategories.map((c) => String(c).trim()).filter(Boolean);
  if (Array.isArray(clean.regions)) sub.regions = clean.regions.map((r) => String(r).trim()).filter(Boolean);
  if (clean.transferMechanism !== undefined) sub.transferMechanism = String(clean.transferMechanism).trim();
  if (Array.isArray(clean.certifications)) sub.certifications = clean.certifications.map((c) => String(c).trim()).filter(Boolean);
  if (clean.dpaUrl !== undefined) sub.dpaUrl = clean.dpaUrl ? String(clean.dpaUrl).trim() : null;
  if (clean.status !== undefined && VALID_SUBPROCESSOR_STATUSES.has(clean.status)) sub.status = clean.status;
  if (clean.effectiveDate !== undefined) sub.effectiveDate = String(clean.effectiveDate).trim();
  if (clean.internalRiskTier !== undefined) sub.internalRiskTier = String(clean.internalRiskTier).trim();
  if (clean.internalOwnerNote !== undefined) sub.internalOwnerNote = String(clean.internalOwnerNote).trim();
  sub.updatedAt = new Date().toISOString();
  return sub;
}

function toPublicSubprocessor(sub) {
  return {
    id: sub.id,
    name: sub.name,
    purpose: sub.purpose,
    dataCategories: sub.dataCategories,
    regions: sub.regions,
    transferMechanism: sub.transferMechanism,
    certifications: sub.certifications,
    dpaUrl: sub.dpaUrl,
    status: sub.status,
    effectiveDate: sub.effectiveDate,
    updatedAt: sub.updatedAt
  };
}

function subscribeTrustUpdates(state, workspaceId, input = {}) {
  const clean = sanitizeObject(input);
  const email = String(clean.email || '').trim().toLowerCase();
  if (!email || !email.includes('@') || email.length < 5) {
    throw Object.assign(new Error('Valid subscriber email is required'), { statusCode: 400, code: 'INVALID_EMAIL' });
  }
  const existing = (state.subscribers || []).find(
    (s) => s.workspaceId === workspaceId && s.email === email
  );
  const now = new Date().toISOString();
  if (existing) {
    existing.status = 'active';
    existing.company = String(clean.company || existing.company || '').trim();
    existing.updatedAt = now;
    const signed = signToken({ scope: 'trust_unsubscribe', workspaceId, subscriberId: existing.id, email }, state.jwtSecret, 86400 * 365, 'TFU1');
    return { subscriber: existing, unsubscribeToken: signed.token, reactivated: true };
  }
  const sub = {
    id: randomId('subscr'),
    workspaceId,
    email,
    company: String(clean.company || '').trim(),
    topics: Array.isArray(clean.topics) && clean.topics.length > 0
      ? clean.topics
      : ['subprocessors', 'certifications', 'security_advisories'],
    status: 'active',
    createdAt: now,
    updatedAt: now
  };
  state.subscribers.push(sub);
  const signed = signToken({ scope: 'trust_unsubscribe', workspaceId, subscriberId: sub.id, email }, state.jwtSecret, 86400 * 365, 'TFU1');
  return { subscriber: sub, unsubscribeToken: signed.token, reactivated: false };
}

function unsubscribeByToken(state, token) {
  const verified = verifyToken(token, state.jwtSecret, [], 'TFU1');
  if (!verified.valid) {
    throw Object.assign(new Error(verified.error || 'Invalid unsubscribe token'), { statusCode: 400, code: verified.code || 'INVALID_UNSUBSCRIBE_TOKEN' });
  }
  const { workspaceId, subscriberId } = verified.payload;
  const sub = (state.subscribers || []).find((s) => s.id === subscriberId && s.workspaceId === workspaceId);
  if (!sub) {
    throw Object.assign(new Error('Subscriber not found'), { statusCode: 404, code: 'SUBSCRIBER_NOT_FOUND' });
  }
  sub.status = 'unsubscribed';
  sub.unsubscribedAt = new Date().toISOString();
  sub.updatedAt = sub.unsubscribedAt;
  return sub;
}

function publishSubprocessorNotice(state, workspaceId, input = {}, actor = 'security_officer') {
  const clean = sanitizeObject(input);
  const title = String(clean.title || '').trim();
  const summary = String(clean.summary || '').trim();
  if (!title || !summary) {
    throw Object.assign(new Error('Notice title and summary are required'), { statusCode: 400, code: 'INVALID_NOTICE' });
  }
  const now = new Date().toISOString();
  const effectiveDate = clean.effectiveDate || new Date(Date.now() + 30 * 86400 * 1000).toISOString().slice(0, 10);
  const activeSubscribers = (state.subscribers || []).filter(
    (s) => s.workspaceId === workspaceId && s.status === 'active'
  );
  const notice = {
    id: randomId('ntc'),
    workspaceId,
    title,
    summary,
    subprocessorId: clean.subprocessorId || null,
    changeType: String(clean.changeType || 'addition').trim(),
    effectiveDate,
    advanceNoticeDays: Math.max(0, Math.round((Date.parse(effectiveDate) - Date.now()) / 86400000)),
    notifiedCount: activeSubscribers.length,
    publishedBy: actor,
    publishedAt: now
  };
  state.subprocessorNotices.unshift(notice);
  return { notice, notifiedSubscribers: activeSubscribers.length };
}

module.exports = {
  VALID_SUBPROCESSOR_STATUSES,
  createSubprocessor,
  updateSubprocessor,
  toPublicSubprocessor,
  subscribeTrustUpdates,
  unsubscribeByToken,
  publishSubprocessorNotice
};
