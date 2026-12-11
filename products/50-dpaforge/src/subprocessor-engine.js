'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  normalizeSlug,
  signEd25519Certificate
} = require('./security');
const { EU_ADEQUATE_COUNTRIES } = require('./dpa-engine');

const VALID_SUBPROCESSOR_STATUSES = new Set(['proposed', 'notice_period', 'active', 'deprecated']);
const VALID_OBJECTION_OUTCOMES = new Set([
  'mitigated_opt_out',
  'alternative_region_pinned',
  'subprocessor_withdrawn',
  'termination_right_granted'
]);

function evaluateCountryAdequacy(countryCode) {
  const primary = String(countryCode || 'US').trim().split('-')[0].toUpperCase();
  const isAdequate = EU_ADEQUATE_COUNTRIES.has(primary);
  return {
    countryCode: primary,
    adequacyStatus: isAdequate ? 'ADEQUATE_EU_EEA' : 'THIRD_COUNTRY_REQUIRES_SCC_TIA',
    isAdequate
  };
}

function registerSubprocessor(store, input, actor = 'system') {
  const name = String(input.name || '').trim();
  if (!name) {
    return { error: 'Subprocessor name is required', code: 'SUBPROCESSOR_NAME_REQUIRED', status: 400 };
  }
  const slug = normalizeSlug(input.slug || name);
  if (store.state.subprocessors.some((s) => s.slug === slug)) {
    return { error: `Subprocessor "${slug}" already exists`, code: 'SUBPROCESSOR_DUPLICATE', status: 409 };
  }
  const country = String(input.country || 'US').trim().toUpperCase().slice(0, 16);
  const adequacy = evaluateCountryAdequacy(country);
  const initialStatus = input.status === 'active' ? 'active' : 'proposed';
  const now = new Date().toISOString();

  const subprocessor = {
    id: randomId('subp'),
    slug,
    name: name.slice(0, 120),
    legalEntity: String(input.legalEntity || name).trim().slice(0, 160),
    country,
    adequacyStatus: adequacy.adequacyStatus,
    purpose: String(input.purpose || 'Cloud infrastructure & data processing').trim().slice(0, 260),
    dataCategories: Array.isArray(input.dataCategories) && input.dataCategories.length > 0
      ? input.dataCategories.map((x) => String(x).trim()).filter(Boolean)
      : ['Customer Application Data', 'Service Telemetry'],
    transferMechanism: String(
      input.transferMechanism || (adequacy.isAdequate ? 'EU Adequacy / Intra-EEA' : 'EU 2021 SCC Module 3 + UK IDTA + TIA')
    ).trim().slice(0, 120),
    securityCertifications: Array.isArray(input.securityCertifications) && input.securityCertifications.length > 0
      ? input.securityCertifications.map((x) => String(x).trim()).filter(Boolean)
      : ['SOC2 Type II', 'ISO 27001'],
    dpaOnFile: input.dpaOnFile !== false,
    tiaCompleted: Boolean(input.tiaCompleted || adequacy.isAdequate),
    status: initialStatus,
    activeNoticeId: null,
    activatedAt: initialStatus === 'active' ? now : null,
    activationCertId: null,
    createdBy: actor,
    createdAt: now,
    updatedAt: now
  };

  store.state.subprocessors.push(subprocessor);
  store.appendAudit({
    action: 'subprocessor.registered',
    actor,
    resourceType: 'subprocessor',
    resourceId: subprocessor.id,
    details: { slug: subprocessor.slug, country: subprocessor.country, status: subprocessor.status }
  });
  store.save();
  return { subprocessor };
}

function publishSubprocessorNotice(store, subprocessorId, input = {}, actor = 'system') {
  const sub = store.state.subprocessors.find((s) => s.id === subprocessorId || s.slug === subprocessorId);
  if (!sub) {
    return { error: 'Subprocessor not found', code: 'SUBPROCESSOR_NOT_FOUND', status: 404 };
  }
  if (sub.status === 'active') {
    return { error: 'Subprocessor is already active', code: 'SUBPROCESSOR_ALREADY_ACTIVE', status: 409 };
  }

  const minDays = Number(store.state.workspace.minSubprocessorNoticeDays || 15);
  const requestedDays = Number(input.noticeWindowDays ?? store.state.workspace.defaultSubprocessorNoticeDays ?? 30);
  if (!Number.isFinite(requestedDays) || requestedDays < minDays) {
    return {
      error: `GDPR Art. 28(2) noticeWindowDays must be at least ${minDays} days (got ${requestedDays})`,
      code: 'NOTICE_WINDOW_TOO_SHORT',
      status: 400
    };
  }

  const publishedAtMs = input.publishedAt ? Date.parse(input.publishedAt) : Date.now();
  const safePublishedMs = Number.isNaN(publishedAtMs) ? Date.now() : publishedAtMs;
  const effectiveAtMs = safePublishedMs + requestedDays * 86400 * 1000;

  const activeSubscribers = store.state.subprocessorSubscribers.filter((s) => s.active);
  const subscriberSnapshot = activeSubscribers.map((s) => ({
    id: s.id,
    customerSlug: s.customerSlug,
    email: s.email
  }));

  const notice = {
    id: randomId('spn'),
    subprocessorId: sub.id,
    subprocessorSlug: sub.slug,
    subprocessorName: sub.name,
    changeType: String(input.changeType || 'new_subprocessor').slice(0, 40),
    summary: String(
      input.summary || `Notice of intent to onboard ${sub.name} (${sub.country}) for ${sub.purpose}. Customers may raise reasonable GDPR Art. 28(2) objections prior to the effective date.`
    ).slice(0, 600),
    noticeWindowDays: requestedDays,
    publishedAt: new Date(safePublishedMs).toISOString(),
    effectiveAt: new Date(effectiveAtMs).toISOString(),
    subscriberCount: subscriberSnapshot.length,
    subscriberLedgerSha256: sha256Hex(canonicalJson(subscriberSnapshot)),
    status: 'open_notice_window',
    activatedAt: null,
    activationCertId: null,
    publishedBy: actor
  };

  store.state.subprocessorNotices.push(notice);
  sub.status = 'notice_period';
  sub.activeNoticeId = notice.id;
  sub.updatedAt = new Date().toISOString();

  store.appendAudit({
    action: 'subprocessor.notice_published',
    actor,
    resourceType: 'subprocessor_notice',
    resourceId: notice.id,
    details: {
      subprocessorId: sub.id,
      subprocessorName: sub.name,
      noticeWindowDays: notice.noticeWindowDays,
      effectiveAt: notice.effectiveAt,
      subscriberCount: notice.subscriberCount
    }
  });
  store.save();
  return { subprocessor: sub, notice };
}

function fileCustomerObjection(store, input, actor = 'customer-portal') {
  const sub = store.state.subprocessors.find(
    (s) => s.id === input.subprocessorId || s.slug === input.subprocessorSlug
  );
  if (!sub) {
    return { error: 'Subprocessor not found', code: 'SUBPROCESSOR_NOT_FOUND', status: 404 };
  }
  const customerSlug = normalizeSlug(input.customerSlug || '');
  if (!customerSlug) {
    return { error: 'customerSlug is required', code: 'CUSTOMER_SLUG_REQUIRED', status: 400 };
  }
  const reason = String(input.reason || '').trim();
  if (reason.length < 10) {
    return {
      error: 'Reasonable GDPR Art. 28(2) objection grounds (>= 10 chars) are required',
      code: 'OBJECTION_REASON_REQUIRED',
      status: 400
    };
  }
  const now = new Date().toISOString();
  const objection = {
    id: randomId('obj'),
    subprocessorId: sub.id,
    subprocessorName: sub.name,
    noticeId: sub.activeNoticeId,
    customerSlug,
    agreementId: input.agreementId || null,
    filedByEmail: String(input.filedByEmail || actor).trim().toLowerCase(),
    reason: reason.slice(0, 800),
    proposedMitigation: String(input.proposedMitigation || 'Pin tenant data to EU-only infrastructure or opt-out of optional feature').slice(0, 400),
    status: 'open',
    resolutionOutcome: null,
    resolutionNotes: null,
    resolvedBy: null,
    resolvedAt: null,
    resolutionCertId: null,
    createdAt: now
  };
  store.state.objections.push(objection);
  store.appendAudit({
    action: 'subprocessor.objection_filed',
    actor,
    resourceType: 'objection',
    resourceId: objection.id,
    details: { subprocessorId: sub.id, customerSlug, noticeId: objection.noticeId }
  });
  store.save();
  return { objection };
}

function resolveCustomerObjection(store, objectionId, input, actor = 'system', actorRole = 'dpo') {
  const obj = store.state.objections.find((o) => o.id === objectionId);
  if (!obj) {
    return { error: 'Objection not found', code: 'OBJECTION_NOT_FOUND', status: 404 };
  }
  if (obj.status !== 'open') {
    return { error: `Objection is already "${obj.status}"`, code: 'OBJECTION_ALREADY_RESOLVED', status: 409 };
  }
  const outcome = String(input.outcome || '').trim();
  if (!VALID_OBJECTION_OUTCOMES.has(outcome)) {
    return {
      error: `outcome must be one of: ${[...VALID_OBJECTION_OUTCOMES].join(', ')}`,
      code: 'INVALID_OBJECTION_OUTCOME',
      status: 400
    };
  }
  const notes = String(input.resolutionNotes || '').trim();
  if (!notes) {
    return { error: 'resolutionNotes is required', code: 'RESOLUTION_NOTES_REQUIRED', status: 400 };
  }
  const resolvedAt = new Date().toISOString();
  obj.status = 'resolved';
  obj.resolutionOutcome = outcome;
  obj.resolutionNotes = notes.slice(0, 800);
  obj.resolvedBy = actor;
  obj.resolvedAt = resolvedAt;

  // If subprocessor was withdrawn due to objection, mark it deprecated
  if (outcome === 'subprocessor_withdrawn') {
    const sub = store.state.subprocessors.find((s) => s.id === obj.subprocessorId);
    if (sub && sub.status !== 'active') {
      sub.status = 'deprecated';
      sub.updatedAt = resolvedAt;
    }
  }

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate(
    'DPAO1',
    {
      workspaceId: store.state.workspace.id,
      decisionKind: 'subprocessor_objection_resolution',
      objectionId: obj.id,
      subprocessorId: obj.subprocessorId,
      customerSlug: obj.customerSlug,
      agreementId: obj.agreementId,
      outcome: obj.resolutionOutcome,
      resolutionNotesHash: sha256Hex(obj.resolutionNotes),
      resolvedBy: actor,
      actorRole,
      resolvedAt
    },
    signingKey
  );
  obj.resolutionCertId = cert.certId;
  obj.resolutionCertToken = cert.token;

  store.recordCertificate(cert, { objectionId: obj.id, customerSlug: obj.customerSlug });
  store.appendAudit({
    action: 'subprocessor.objection_resolved',
    actor,
    resourceType: 'objection',
    resourceId: obj.id,
    details: { outcome, certId: cert.certId, subprocessorId: obj.subprocessorId }
  });
  store.save();
  return { objection: obj, certificate: cert };
}

function evaluateSubprocessorActivationReadiness(store, subprocessorId, nowMs = Date.now()) {
  const sub = store.state.subprocessors.find((s) => s.id === subprocessorId || s.slug === subprocessorId);
  if (!sub) {
    return { found: false, code: 'SUBPROCESSOR_NOT_FOUND', error: 'Subprocessor not found' };
  }
  const notice = store.state.subprocessorNotices.find((n) => n.id === sub.activeNoticeId);
  const openObjections = store.state.objections.filter(
    (o) => o.subprocessorId === sub.id && o.status === 'open'
  );
  const blockers = [];

  if (sub.status === 'active') {
    return {
      found: true,
      subprocessor: sub,
      notice,
      ready: true,
      alreadyActive: true,
      blockers: [],
      openObjectionCount: openObjections.length
    };
  }
  if (!notice) {
    blockers.push({
      code: 'NOTICE_NOT_PUBLISHED',
      message: 'GDPR Art. 28(2) prior change notice has not been published yet.'
    });
  } else {
    const effectiveMs = Date.parse(notice.effectiveAt);
    if (nowMs < effectiveMs) {
      const daysRemaining = Math.ceil((effectiveMs - nowMs) / (86400 * 1000));
      blockers.push({
        code: 'NOTICE_WINDOW_ACTIVE',
        message: `Statutory ${notice.noticeWindowDays}-day notice window has not elapsed (${daysRemaining} day(s) remaining until ${notice.effectiveAt}).`,
        effectiveAt: notice.effectiveAt,
        daysRemaining
      });
    }
  }
  if (openObjections.length > 0) {
    blockers.push({
      code: 'OPEN_CUSTOMER_OBJECTIONS',
      message: `${openObjections.length} unresolved customer objection(s) block subprocessor activation.`,
      objectionIds: openObjections.map((o) => o.id)
    });
  }
  if (!sub.dpaOnFile) {
    blockers.push({
      code: 'UPSTREAM_DPA_MISSING',
      message: 'Executed flow-down DPA with subprocessor is not on file (GDPR Art. 28(4)).'
    });
  }
  if (sub.adequacyStatus !== 'ADEQUATE_EU_EEA' && !sub.tiaCompleted) {
    blockers.push({
      code: 'THIRD_COUNTRY_TIA_MISSING',
      message: `Third-country subprocessor (${sub.country}) requires a completed Schrems II Transfer Impact Assessment (TIA).`
    });
  }

  return {
    found: true,
    subprocessor: sub,
    notice,
    ready: blockers.length === 0,
    alreadyActive: false,
    blockers,
    openObjectionCount: openObjections.length
  };
}

function activateSubprocessor(store, subprocessorId, options = {}, actor = 'system', actorRole = 'dpo') {
  const nowMs = options.evaluateAt ? Date.parse(options.evaluateAt) : Date.now();
  const safeNowMs = Number.isNaN(nowMs) ? Date.now() : nowMs;
  const check = evaluateSubprocessorActivationReadiness(store, subprocessorId, safeNowMs);
  if (!check.found) {
    return { error: check.error, code: check.code, status: 404 };
  }
  if (check.alreadyActive) {
    return { subprocessor: check.subprocessor, alreadyActive: true };
  }

  const breakGlass = Boolean(options.breakGlass && (actorRole === 'admin' || actorRole === 'dpo'));
  if (!check.ready && !breakGlass) {
    return {
      error: `Subprocessor activation blocked by GDPR Art. 28(2) gate: ${check.blockers.map((b) => b.code).join(', ')}`,
      code: 'SUBPROCESSOR_NOTICE_GATE_BLOCKED',
      status: 409,
      blockers: check.blockers
    };
  }
  if (breakGlass && !String(options.breakGlassJustification || '').trim()) {
    return {
      error: 'breakGlassJustification is required for emergency DPO/Admin activation override',
      code: 'BREAK_GLASS_JUSTIFICATION_REQUIRED',
      status: 400
    };
  }

  const sub = check.subprocessor;
  const notice = check.notice;
  const activatedAt = new Date(safeNowMs).toISOString();
  sub.status = 'active';
  sub.activatedAt = activatedAt;
  sub.updatedAt = activatedAt;
  if (notice) {
    notice.status = 'activated';
    notice.activatedAt = activatedAt;
  }

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate(
    'DPAS1',
    {
      workspaceId: store.state.workspace.id,
      subprocessorId: sub.id,
      subprocessorSlug: sub.slug,
      subprocessorName: sub.name,
      country: sub.country,
      adequacyStatus: sub.adequacyStatus,
      noticeId: notice ? notice.id : null,
      noticeWindowDays: notice ? notice.noticeWindowDays : 0,
      publishedAt: notice ? notice.publishedAt : null,
      effectiveAt: notice ? notice.effectiveAt : null,
      subscriberCount: notice ? notice.subscriberCount : 0,
      subscriberLedgerSha256: notice ? notice.subscriberLedgerSha256 : null,
      openObjectionsAtActivation: check.openObjectionCount,
      breakGlassOverride: breakGlass,
      breakGlassJustification: breakGlass ? String(options.breakGlassJustification).slice(0, 300) : null,
      activatedBy: actor,
      activatedAt
    },
    signingKey
  );

  sub.activationCertId = cert.certId;
  sub.activationCertToken = cert.token;
  if (notice) {
    notice.activationCertId = cert.certId;
  }

  store.recordCertificate(cert, {
    subprocessorId: sub.id,
    subprocessorSlug: sub.slug,
    noticeId: notice ? notice.id : null
  });
  store.appendAudit({
    action: 'subprocessor.activated',
    actor,
    resourceType: 'subprocessor',
    resourceId: sub.id,
    details: {
      slug: sub.slug,
      certId: cert.certId,
      breakGlassOverride: breakGlass,
      noticeId: notice ? notice.id : null
    }
  });
  store.save();
  return { subprocessor: sub, notice, certificate: cert };
}

function addSubscriber(store, input, actor = 'public-subscribe') {
  const email = String(input.email || '').trim().toLowerCase();
  if (!email || !email.includes('@')) {
    return { error: 'Valid subscriber email is required', code: 'INVALID_EMAIL', status: 400 };
  }
  const customerSlug = normalizeSlug(input.customerSlug || email.split('@')[1] || 'subscriber');
  const existing = store.state.subprocessorSubscribers.find((s) => s.email === email && s.active);
  if (existing) {
    return { subscriber: existing, alreadySubscribed: true };
  }
  const subscriber = {
    id: randomId('subscr'),
    customerSlug,
    customerLegalName: String(input.customerLegalName || customerSlug).slice(0, 120),
    email,
    agreementId: input.agreementId || null,
    source: String(input.source || 'api').slice(0, 40),
    active: true,
    subscribedAt: new Date().toISOString()
  };
  store.state.subprocessorSubscribers.push(subscriber);
  store.appendAudit({
    action: 'subprocessor_subscriber.added',
    actor,
    resourceType: 'subscriber',
    resourceId: subscriber.id,
    details: { email, customerSlug }
  });
  store.save();
  return { subscriber, alreadySubscribed: false };
}

module.exports = {
  VALID_SUBPROCESSOR_STATUSES,
  VALID_OBJECTION_OUTCOMES,
  evaluateCountryAdequacy,
  registerSubprocessor,
  publishSubprocessorNotice,
  fileCustomerObjection,
  resolveCustomerObjection,
  evaluateSubprocessorActivationReadiness,
  activateSubprocessor,
  addSubscriber
};
