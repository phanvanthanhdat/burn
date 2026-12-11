import {
  generateId,
  sha256Hex,
  canonicalJson,
  hashAccessCode,
  verifyAccessCodeHash,
  getActiveSigningKey,
  signPayloadEd25519,
  verifyWithJwks,
  createSignerPortalToken,
  revokePortalJti,
  appendAuditEntry
} from './security.js';
import {
  renderContractText,
  renderContractSafeHtml,
  normalizeFieldDefinitions,
  computeDocumentSha256,
  escapeHtml
} from './template-engine.js';

export const ENVELOPE_STATUSES = Object.freeze({
  DRAFT: 'draft',
  SENT: 'sent',
  IN_PROGRESS: 'in_progress',
  COMPLETED: 'completed',
  DECLINED: 'declined',
  VOIDED: 'voided',
  EXPIRED: 'expired'
});

const ACTIVE_ENVELOPE_STATUSES = new Set([ENVELOPE_STATUSES.SENT, ENVELOPE_STATUSES.IN_PROGRESS]);
const SAFE_SVG_PATH_RE = /^[MmLlHhVvCcSsQqTtAaZz0-9.,\s+-]+$/;

function httpError(statusCode, code, message, extra = {}) {
  return Object.assign(new Error(message), { statusCode, code, ...extra });
}

/**
 * Sanitizes drawn SVG stroke payloads to guarantee zero XSS/script injection in executed contracts.
 * Accepts either { paths: ["M 10 20 L 40 50", ...], width, height } or typed signature text.
 */
export function normalizeSignaturePayload(signatureInput = {}, signerName = '') {
  const mode = signatureInput.mode === 'drawn' ? 'drawn' : 'typed';
  if (mode === 'drawn') {
    const rawPaths = Array.isArray(signatureInput.paths) ? signatureInput.paths : [];
    const safePaths = rawPaths
      .map((p) => String(p || '').trim())
      .filter((p) => p.length > 0 && p.length <= 8000 && SAFE_SVG_PATH_RE.test(p))
      .slice(0, 64);

    if (safePaths.length === 0) {
      throw httpError(400, 'INVALID_SIGNATURE_SVG', 'Drawn signature must contain at least one valid SVG stroke path');
    }

    const width = Math.max(120, Math.min(Number(signatureInput.width) || 420, 900));
    const height = Math.max(48, Math.min(Number(signatureInput.height) || 120, 320));
    const svgMarkup =
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Electronic Signature">` +
      safePaths
        .map((d) => `<path d="${d}" fill="none" stroke="#0f172a" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>`)
        .join('') +
      `</svg>`;

    return {
      mode: 'drawn',
      text: String(signatureInput.text || signerName || '').trim().slice(0, 120),
      fontStyle: null,
      paths: safePaths,
      width,
      height,
      svgMarkup,
      signatureSha256: sha256Hex(canonicalJson({ mode: 'drawn', paths: safePaths, width, height }))
    };
  }

  const text = String(signatureInput.text || signerName || '').trim().slice(0, 120);
  if (!text) {
    throw httpError(400, 'SIGNATURE_TEXT_REQUIRED', 'Signature text is required');
  }
  const fontStyle = ['cursive', 'serif', 'mono'].includes(signatureInput.fontStyle)
    ? signatureInput.fontStyle
    : 'cursive';
  const fontFamily =
    fontStyle === 'serif'
      ? 'Georgia, Times New Roman, serif'
      : fontStyle === 'mono'
        ? 'ui-monospace, Menlo, Consolas, monospace'
        : 'Brush Script MT, Segoe Script, Georgia, italic, cursive';
  const svgMarkup =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 420 96" width="420" height="96" role="img" aria-label="Typed Electronic Signature">` +
    `<text x="16" y="62" fill="#0f172a" font-size="36" font-style="italic" font-family="${fontFamily}">${escapeHtml(text)}</text>` +
    `</svg>`;

  return {
    mode: 'typed',
    text,
    fontStyle,
    paths: [],
    width: 420,
    height: 96,
    svgMarkup,
    signatureSha256: sha256Hex(canonicalJson({ mode: 'typed', text, fontStyle }))
  };
}

function normalizeEnvelopeSigners(rawSigners = [], templateRoles = [], routingMode = 'sequential') {
  if (!Array.isArray(rawSigners) || rawSigners.length === 0) {
    throw httpError(400, 'SIGNERS_REQUIRED', 'At least one signer is required');
  }

  const roleMap = new Map((templateRoles || []).map((r) => [r.role, r]));
  const seenEmailsByRole = new Set();

  return rawSigners.map((s, idx) => {
    const email = String(s.email || '').trim().toLowerCase();
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      throw httpError(400, 'INVALID_SIGNER_EMAIL', `Invalid signer email at index ${idx}`);
    }
    const name = String(s.name || '').trim().slice(0, 140);
    if (!name) {
      throw httpError(400, 'SIGNER_NAME_REQUIRED', `Signer name is required for ${email}`);
    }
    const role = String(s.role || (templateRoles[idx] && templateRoles[idx].role) || `signer_${idx + 1}`).trim().toLowerCase();
    const tplRole = roleMap.get(role);
    const recipientType = ['signer', 'approver', 'cc'].includes(s.recipientType)
      ? s.recipientType
      : (tplRole ? tplRole.recipientType : 'signer');

    let routingOrder;
    if (s.routingOrder !== undefined && s.routingOrder !== null) {
      routingOrder = Math.max(1, Number(s.routingOrder) || 1);
    } else if (routingMode === 'parallel') {
      routingOrder = 1;
    } else if (tplRole) {
      routingOrder = tplRole.routingOrder;
    } else {
      routingOrder = idx + 1;
    }

    const dedupKey = `${email}:${role}`;
    if (seenEmailsByRole.has(dedupKey)) {
      throw httpError(400, 'DUPLICATE_SIGNER_ROLE', `Duplicate signer ${email} for role ${role}`);
    }
    seenEmailsByRole.add(dedupKey);

    let accessCodeHash = null;
    if (s.accessCode) {
      accessCodeHash = hashAccessCode(s.accessCode);
    }

    return {
      id: s.id || generateId('sgn'),
      name,
      email,
      title: String(s.title || '').trim().slice(0, 120),
      company: String(s.company || '').trim().slice(0, 140),
      role,
      recipientType,
      routingOrder,
      status: 'pending',
      accessCodeRequired: Boolean(accessCodeHash),
      accessCodeHash,
      tokenVersion: 1,
      activePortalJti: null,
      portalExpiresAt: null,
      sentAt: null,
      viewedAt: null,
      signedAt: null,
      declinedAt: null,
      declineReason: null,
      lastRemindedAt: null,
      reminderCount: 0,
      consentAccepted: false,
      consentStatement: null,
      consentTimestamp: null,
      signature: null,
      fieldValues: {},
      evidence: null
    };
  });
}

function getRequiredActionSigners(envelope) {
  return (envelope.signers || []).filter((s) => s.recipientType !== 'cc');
}

function getNextPendingRoutingOrder(envelope) {
  const pending = getRequiredActionSigners(envelope).filter(
    (s) => s.status !== 'signed' && s.status !== 'declined'
  );
  if (pending.length === 0) return null;
  return Math.min(...pending.map((s) => s.routingOrder));
}

function isSignerTurnActive(envelope, signer) {
  if (signer.recipientType === 'cc') return true;
  if (envelope.routingMode === 'parallel') return true;
  const minPendingOrder = getNextPendingRoutingOrder(envelope);
  return minPendingOrder !== null && signer.routingOrder <= minPendingOrder;
}

export function sanitizeSignerForAdmin(signer) {
  return {
    id: signer.id,
    name: signer.name,
    email: signer.email,
    title: signer.title,
    company: signer.company,
    role: signer.role,
    recipientType: signer.recipientType,
    routingOrder: signer.routingOrder,
    status: signer.status,
    accessCodeRequired: Boolean(signer.accessCodeRequired),
    tokenVersion: signer.tokenVersion,
    portalExpiresAt: signer.portalExpiresAt,
    sentAt: signer.sentAt,
    viewedAt: signer.viewedAt,
    signedAt: signer.signedAt,
    declinedAt: signer.declinedAt,
    declineReason: signer.declineReason,
    lastRemindedAt: signer.lastRemindedAt,
    reminderCount: signer.reminderCount,
    consentAccepted: Boolean(signer.consentAccepted),
    signature: signer.signature
      ? {
          mode: signer.signature.mode,
          text: signer.signature.text,
          fontStyle: signer.signature.fontStyle,
          signatureSha256: signer.signature.signatureSha256
        }
      : null,
    fieldValues: signer.fieldValues || {},
    evidence: signer.evidence || null
  };
}

export function sanitizeEnvelopeForAdmin(envelope) {
  return {
    id: envelope.id,
    title: envelope.title,
    subject: envelope.subject,
    message: envelope.message,
    templateId: envelope.templateId,
    templateVersion: envelope.templateVersion,
    bulkBatchId: envelope.bulkBatchId || null,
    status: envelope.status,
    routingMode: envelope.routingMode,
    documentSha256: envelope.documentSha256,
    executedContentSha256: envelope.executedContentSha256 || null,
    renderedText: envelope.renderedText,
    renderedHtml: envelope.renderedHtml,
    variables: envelope.variables || {},
    missingVariables: envelope.missingVariables || [],
    fields: envelope.fields || [],
    signers: (envelope.signers || []).map(sanitizeSignerForAdmin),
    internalNotes: envelope.internalNotes || '',
    metadata: envelope.metadata || {},
    reminderIntervalDays: envelope.reminderIntervalDays,
    expiresAt: envelope.expiresAt,
    createdAt: envelope.createdAt,
    updatedAt: envelope.updatedAt,
    sentAt: envelope.sentAt,
    completedAt: envelope.completedAt,
    voidedAt: envelope.voidedAt,
    voidReason: envelope.voidReason || null,
    declinedAt: envelope.declinedAt,
    declineReason: envelope.declineReason || null,
    createdBy: envelope.createdBy,
    certificate: envelope.certificate || null
  };
}

/**
 * ZERO-LEAKAGE Signer Portal View:
 * Never exposes internalNotes, admin metadata, accessCodeHash, activePortalJti,
 * or other signers' emails/tokens/field values (only their public name, role, order, and status).
 */
export function buildSignerPortalView(envelope, signer, { unlocked = false } = {}) {
  const locked = Boolean(signer.accessCodeRequired && !unlocked && signer.status !== 'signed');
  const assignedFields = (envelope.fields || []).filter((f) => f.role === signer.role);
  const turnActive = isSignerTurnActive(envelope, signer);

  return {
    envelope: {
      id: envelope.id,
      title: envelope.title,
      subject: envelope.subject,
      message: envelope.message,
      status: envelope.status,
      routingMode: envelope.routingMode,
      documentSha256: envelope.documentSha256,
      expiresAt: envelope.expiresAt,
      sentAt: envelope.sentAt,
      completedAt: envelope.completedAt,
      renderedText: locked ? null : envelope.renderedText,
      renderedHtml: locked ? null : envelope.renderedHtml
    },
    signer: {
      id: signer.id,
      name: signer.name,
      email: signer.email,
      title: signer.title,
      company: signer.company,
      role: signer.role,
      recipientType: signer.recipientType,
      routingOrder: signer.routingOrder,
      status: signer.status,
      accessCodeRequired: Boolean(signer.accessCodeRequired),
      accessCodeUnlocked: !locked,
      canSignNow:
        ACTIVE_ENVELOPE_STATUSES.has(envelope.status) &&
        signer.recipientType !== 'cc' &&
        signer.status !== 'signed' &&
        signer.status !== 'declined' &&
        turnActive,
      turnActive,
      signedAt: signer.signedAt,
      declinedAt: signer.declinedAt
    },
    fields: locked ? [] : assignedFields,
    participants: (envelope.signers || []).map((p) => ({
      name: p.name,
      role: p.role,
      recipientType: p.recipientType,
      routingOrder: p.routingOrder,
      status: p.status,
      signedAt: p.signedAt,
      isYou: p.id === signer.id
    })),
    certificateAvailable: envelope.status === ENVELOPE_STATUSES.COMPLETED && Boolean(envelope.certificate),
    legalDisclosure:
      'By checking the consent box and signing electronically, you agree under the U.S. ESIGN Act, UETA, and EU eIDAS that your electronic signature is legally binding and equivalent to a handwritten signature.'
  };
}

export function createEnvelope(state, input, { actor = 'admin', masterSecret = null, autoSend = false, ip = null, userAgent = null } = {}) {
  let template = null;
  if (input.templateId) {
    template = (state.templates || []).find((t) => t.id === input.templateId);
    if (!template) {
      throw httpError(404, 'TEMPLATE_NOT_FOUND', `Template ${input.templateId} not found`);
    }
  }

  const rawBody = input.body !== undefined ? String(input.body) : (template ? template.body : '');
  if (!rawBody.trim()) {
    throw httpError(400, 'DOCUMENT_BODY_REQUIRED', 'Either templateId or contract body text is required');
  }

  const variables = input.variables && typeof input.variables === 'object' ? input.variables : {};
  const rendered = renderContractText(rawBody, variables);
  if (input.strictVariables && rendered.missingVariables.length > 0) {
    throw httpError(400, 'MISSING_TEMPLATE_VARIABLES', `Missing required variables: ${rendered.missingVariables.join(', ')}`, {
      missingVariables: rendered.missingVariables
    });
  }

  const title = String(input.title || (template ? template.name : 'Untitled Agreement')).trim().slice(0, 180);
  const routingMode = ['sequential', 'parallel', 'hybrid'].includes(input.routingMode)
    ? input.routingMode
    : (template ? template.routingMode : 'sequential');
  const fields = normalizeFieldDefinitions(input.fields !== undefined ? input.fields : (template ? template.fields : []));
  const signers = normalizeEnvelopeSigners(input.signers, template ? template.signerRoles : [], routingMode);

  const nowMs = Date.now();
  const now = new Date(nowMs).toISOString();
  const expiryDays = Math.max(1, Math.min(Number(input.expiryDays) || (template ? template.defaultExpiryDays : 14), 365));
  const expiresAt = input.expiresAt ? new Date(input.expiresAt).toISOString() : new Date(nowMs + expiryDays * 86400000).toISOString();

  const documentSha256 = computeDocumentSha256({
    title,
    renderedText: rendered.renderedText,
    templateId: template ? template.id : null,
    templateVersion: template ? template.version : null,
    fields
  });

  const envelope = {
    id: input.id || generateId('env'),
    title,
    subject: String(input.subject || `Please sign: ${title}`).trim().slice(0, 200),
    message: String(input.message || 'Please review and sign this document electronically via SignVault.').trim().slice(0, 1000),
    templateId: template ? template.id : null,
    templateVersion: template ? template.version : null,
    bulkBatchId: input.bulkBatchId || null,
    status: ENVELOPE_STATUSES.DRAFT,
    routingMode,
    documentSha256,
    executedContentSha256: null,
    renderedText: rendered.renderedText,
    renderedHtml: renderContractSafeHtml(rendered.renderedText),
    variables,
    missingVariables: rendered.missingVariables,
    fields,
    signers,
    internalNotes: String(input.internalNotes || '').slice(0, 2000),
    metadata: input.metadata && typeof input.metadata === 'object' ? input.metadata : {},
    reminderIntervalDays: Math.max(1, Math.min(Number(input.reminderIntervalDays) || 3, 60)),
    expiresAt,
    createdAt: now,
    updatedAt: now,
    sentAt: null,
    completedAt: null,
    voidedAt: null,
    voidReason: null,
    declinedAt: null,
    declineReason: null,
    createdBy: actor,
    certificate: null
  };

  if (!Array.isArray(state.envelopes)) state.envelopes = [];
  state.envelopes.unshift(envelope);

  appendAuditEntry(state, {
    action: 'envelope.created',
    actor,
    envelopeId: envelope.id,
    targetId: envelope.id,
    ip,
    userAgent,
    details: {
      title: envelope.title,
      templateId: envelope.templateId,
      templateVersion: envelope.templateVersion,
      routingMode: envelope.routingMode,
      signerCount: envelope.signers.length,
      documentSha256: envelope.documentSha256
    }
  });

  let portalLinks = [];
  if (autoSend && masterSecret) {
    const sent = sendEnvelope(state, envelope.id, { masterSecret, actor, ip, userAgent });
    portalLinks = sent.portalLinks;
  }

  return { envelope, portalLinks };
}

function issueTokenForSigner(state, envelope, signer, masterSecret, ttlSeconds) {
  if (signer.activePortalJti) {
    revokePortalJti(state, signer.activePortalJti, 'superseded');
  }
  signer.tokenVersion = (signer.tokenVersion || 0) + 1;
  const maxRemainingSec = envelope.expiresAt
    ? Math.max(300, Math.floor((Date.parse(envelope.expiresAt) - Date.now()) / 1000))
    : 14 * 86400;
  const effectiveTtl = ttlSeconds ? Math.min(Number(ttlSeconds), maxRemainingSec) : maxRemainingSec;
  const created = createSignerPortalToken(
    {
      envelopeId: envelope.id,
      signerId: signer.id,
      version: signer.tokenVersion,
      ttlSeconds: effectiveTtl
    },
    masterSecret
  );
  signer.activePortalJti = created.jti;
  signer.portalExpiresAt = created.expiresAt;
  return created;
}

export function sendEnvelope(state, envelopeId, { masterSecret, actor = 'admin', ip = null, userAgent = null } = {}) {
  const env = (state.envelopes || []).find((e) => e.id === envelopeId);
  if (!env) throw httpError(404, 'ENVELOPE_NOT_FOUND', `Envelope ${envelopeId} not found`);
  if (env.status !== ENVELOPE_STATUSES.DRAFT) {
    throw httpError(409, 'ENVELOPE_NOT_DRAFT', `Only draft envelopes can be sent (current: ${env.status})`);
  }

  const now = new Date().toISOString();
  env.status = ENVELOPE_STATUSES.SENT;
  env.sentAt = now;
  env.updatedAt = now;

  const firstOrder = getNextPendingRoutingOrder(env);
  const portalLinks = [];

  for (const signer of env.signers) {
    const shouldActivate =
      signer.recipientType === 'cc' ||
      env.routingMode === 'parallel' ||
      signer.routingOrder === firstOrder;

    if (shouldActivate) {
      signer.status = signer.recipientType === 'cc' ? 'notified' : 'sent';
      signer.sentAt = now;
      const tok = issueTokenForSigner(state, env, signer, masterSecret);
      portalLinks.push({
        signerId: signer.id,
        name: signer.name,
        email: signer.email,
        role: signer.role,
        routingOrder: signer.routingOrder,
        token: tok.token,
        jti: tok.jti,
        expiresAt: tok.expiresAt,
        portalPath: `/portal.html?token=${encodeURIComponent(tok.token)}`
      });
    }
  }

  appendAuditEntry(state, {
    action: 'envelope.sent',
    actor,
    envelopeId: env.id,
    targetId: env.id,
    ip,
    userAgent,
    details: {
      routingMode: env.routingMode,
      notifiedSigners: portalLinks.map((l) => ({ signerId: l.signerId, email: l.email, role: l.role, order: l.routingOrder }))
    }
  });

  return { envelope: env, portalLinks };
}

export function issueSignerPortalLink(state, envelopeId, signerId, { masterSecret, ttlSeconds = null, actor = 'admin', ip = null, userAgent = null } = {}) {
  const env = (state.envelopes || []).find((e) => e.id === envelopeId);
  if (!env) throw httpError(404, 'ENVELOPE_NOT_FOUND', `Envelope ${envelopeId} not found`);
  if (env.status === ENVELOPE_STATUSES.VOIDED || env.status === ENVELOPE_STATUSES.EXPIRED || env.status === ENVELOPE_STATUSES.DECLINED) {
    throw httpError(409, 'ENVELOPE_CLOSED', `Cannot issue portal link for ${env.status} envelope`);
  }
  const signer = env.signers.find((s) => s.id === signerId);
  if (!signer) throw httpError(404, 'SIGNER_NOT_FOUND', `Signer ${signerId} not found`);

  const tok = issueTokenForSigner(state, env, signer, masterSecret, ttlSeconds);
  env.updatedAt = new Date().toISOString();

  appendAuditEntry(state, {
    action: 'signer.portal_link_issued',
    actor,
    envelopeId: env.id,
    targetId: signer.id,
    ip,
    userAgent,
    details: { email: signer.email, role: signer.role, tokenVersion: signer.tokenVersion, jti: tok.jti }
  });

  return {
    signerId: signer.id,
    envelopeId: env.id,
    email: signer.email,
    token: tok.token,
    jti: tok.jti,
    expiresAt: tok.expiresAt,
    portalPath: `/portal.html?token=${encodeURIComponent(tok.token)}`
  };
}

export function recordSignerView(state, envelope, signer, { ip = null, userAgent = null } = {}) {
  const now = new Date().toISOString();
  if (!signer.viewedAt) {
    signer.viewedAt = now;
    if (signer.status === 'sent' || signer.status === 'pending') {
      signer.status = 'viewed';
    }
    if (envelope.status === ENVELOPE_STATUSES.SENT) {
      envelope.status = ENVELOPE_STATUSES.IN_PROGRESS;
    }
    envelope.updatedAt = now;
    appendAuditEntry(state, {
      action: 'signer.viewed',
      actor: signer.email,
      envelopeId: envelope.id,
      targetId: signer.id,
      ip,
      userAgent,
      details: { role: signer.role, routingOrder: signer.routingOrder }
    });
  }
}

export function verifySignerPin(signer, accessCode) {
  if (!signer.accessCodeRequired) return true;
  if (!accessCode) {
    throw httpError(403, 'ACCESS_CODE_REQUIRED', 'This envelope requires a signer access code (PIN) before viewing or signing');
  }
  const ok = verifyAccessCodeHash(accessCode, signer.accessCodeHash);
  if (!ok) {
    throw httpError(403, 'ACCESS_CODE_INVALID', 'Invalid signer access code');
  }
  return true;
}

function validateAndCollectFieldValues(envelope, signer, submittedFields = {}) {
  const assigned = (envelope.fields || []).filter((f) => f.role === signer.role);
  const collected = {};
  const missing = [];

  for (const field of assigned) {
    if (field.type === 'signature') {
      collected[field.key] = '[ELECTRONIC_SIGNATURE_CAPTURED]';
      continue;
    }
    const raw = submittedFields && Object.prototype.hasOwnProperty.call(submittedFields, field.key)
      ? submittedFields[field.key]
      : undefined;

    if (field.type === 'checkbox') {
      const val = Boolean(raw);
      if (field.required && !val) missing.push(field.key);
      collected[field.key] = val;
    } else if (field.type === 'date') {
      const val = raw ? String(raw).trim().slice(0, 40) : new Date().toISOString().slice(0, 10);
      collected[field.key] = val;
    } else if (field.type === 'dropdown') {
      const val = raw !== undefined && raw !== null ? String(raw).trim() : '';
      if (field.required && !val) {
        missing.push(field.key);
      } else if (val && field.options.length > 0 && !field.options.includes(val)) {
        throw httpError(400, 'INVALID_DROPDOWN_OPTION', `Field "${field.key}" must be one of: ${field.options.join(', ')}`);
      }
      collected[field.key] = val;
    } else {
      const val = raw !== undefined && raw !== null ? String(raw).trim().slice(0, 500) : '';
      if (field.required && !val) missing.push(field.key);
      collected[field.key] = val;
    }
  }

  if (missing.length > 0) {
    throw httpError(400, 'MISSING_REQUIRED_FIELDS', `Missing required fields: ${missing.join(', ')}`, { missingFields: missing });
  }
  return collected;
}

function sealCompletedEnvelope(state, envelope, masterSecret) {
  const now = new Date().toISOString();
  envelope.status = ENVELOPE_STATUSES.COMPLETED;
  envelope.completedAt = now;
  envelope.updatedAt = now;

  const signerEvidenceList = envelope.signers.map((s) => ({
    signerId: s.id,
    name: s.name,
    email: s.email,
    role: s.role,
    recipientType: s.recipientType,
    routingOrder: s.routingOrder,
    status: s.status,
    signedAt: s.signedAt,
    ip: s.evidence ? s.evidence.ip : null,
    consentAccepted: Boolean(s.consentAccepted),
    signatureMode: s.signature ? s.signature.mode : null,
    signatureSha256: s.signature ? s.signature.signatureSha256 : null,
    fieldValuesSha256: s.evidence ? s.evidence.fieldValuesSha256 : null
  }));

  const executedContentSha256 = sha256Hex(
    canonicalJson({
      documentSha256: envelope.documentSha256,
      signers: signerEvidenceList
    })
  );
  envelope.executedContentSha256 = executedContentSha256;

  const envAudit = (state.auditLog || []).filter((a) => a.envelopeId === envelope.id);
  const auditHeadHash = envAudit.length ? envAudit[envAudit.length - 1].entryHash : '0'.repeat(64);

  const payload = {
    format: 'SV1',
    certificateId: generateId('cert'),
    envelopeId: envelope.id,
    title: envelope.title,
    templateId: envelope.templateId,
    templateVersion: envelope.templateVersion,
    routingMode: envelope.routingMode,
    documentSha256: envelope.documentSha256,
    executedContentSha256,
    createdAt: envelope.createdAt,
    sentAt: envelope.sentAt,
    completedAt: now,
    auditEventCount: envAudit.length,
    auditHeadHash,
    signers: signerEvidenceList
  };

  const activeKey = getActiveSigningKey(state);
  const seal = signPayloadEd25519(payload, activeKey, masterSecret);

  envelope.certificate = {
    payload,
    seal
  };

  appendAuditEntry(state, {
    action: 'envelope.completed_and_sealed',
    actor: 'system',
    envelopeId: envelope.id,
    targetId: payload.certificateId,
    details: {
      certificateId: payload.certificateId,
      keyId: seal.keyId,
      executedContentSha256,
      payloadSha256: seal.payloadSha256
    }
  });

  return envelope.certificate;
}

export function verifyCompletionCertificate(certificate, jwksOrKeyRecords) {
  if (!certificate || !certificate.payload || !certificate.seal) {
    return { valid: false, reason: 'MALFORMED_CERTIFICATE' };
  }
  const { payload, seal } = certificate;
  const recomputedPayloadHash = sha256Hex(canonicalJson(payload));
  if (recomputedPayloadHash !== seal.payloadSha256) {
    return { valid: false, reason: 'PAYLOAD_HASH_MISMATCH', expected: seal.payloadSha256, actual: recomputedPayloadHash };
  }
  const sigCheck = verifyWithJwks(payload, seal.signature, seal.keyId, jwksOrKeyRecords);
  if (!sigCheck.valid) {
    return { valid: false, reason: sigCheck.reason, keyId: seal.keyId };
  }
  return {
    valid: true,
    certificateId: payload.certificateId,
    envelopeId: payload.envelopeId,
    documentSha256: payload.documentSha256,
    executedContentSha256: payload.executedContentSha256,
    keyId: seal.keyId,
    keyStatus: sigCheck.keyStatus,
    fingerprint: sigCheck.fingerprint,
    signedAt: seal.signedAt
  };
}

export function submitSignerSignature(state, envelopeId, signerId, input, { masterSecret, ip = null, userAgent = null } = {}) {
  const env = (state.envelopes || []).find((e) => e.id === envelopeId);
  if (!env) throw httpError(404, 'ENVELOPE_NOT_FOUND', `Envelope ${envelopeId} not found`);
  if (!ACTIVE_ENVELOPE_STATUSES.has(env.status)) {
    throw httpError(409, 'ENVELOPE_NOT_SIGNABLE', `Envelope cannot be signed in status "${env.status}"`);
  }
  if (env.expiresAt && Date.parse(env.expiresAt) <= Date.now()) {
    throw httpError(410, 'ENVELOPE_EXPIRED', 'Envelope has expired and can no longer be signed');
  }

  const signer = env.signers.find((s) => s.id === signerId);
  if (!signer) throw httpError(404, 'SIGNER_NOT_FOUND', `Signer ${signerId} not found`);
  if (signer.recipientType === 'cc') {
    throw httpError(400, 'CC_RECIPIENT_CANNOT_SIGN', 'CC recipients receive copies only and cannot sign');
  }
  if (signer.status === 'signed') {
    throw httpError(409, 'ALREADY_SIGNED', 'This signer has already completed signing');
  }
  if (!isSignerTurnActive(env, signer)) {
    const currentOrder = getNextPendingRoutingOrder(env);
    throw httpError(
      409,
      'ROUTING_ORDER_LOCKED',
      `Sequential signing enforced: waiting for routing order ${currentOrder} before order ${signer.routingOrder} can sign`,
      { currentOrder, signerOrder: signer.routingOrder }
    );
  }

  verifySignerPin(signer, input.accessCode);

  if (input.consentAccepted !== true) {
    throw httpError(400, 'CONSENT_REQUIRED', 'Electronic signature legal consent must be explicitly accepted');
  }

  const signature = normalizeSignaturePayload(input.signature || {}, signer.name);
  const fieldValues = validateAndCollectFieldValues(env, signer, input.fieldValues || {});

  const now = new Date().toISOString();
  const consentStatement =
    'I agree to use electronic records and signatures under ESIGN/UETA/eIDAS and affirm that this signature represents my legally binding intent.';
  const fieldValuesSha256 = sha256Hex(canonicalJson(fieldValues));

  signer.status = 'signed';
  signer.viewedAt = signer.viewedAt || now;
  signer.signedAt = now;
  signer.consentAccepted = true;
  signer.consentStatement = consentStatement;
  signer.consentTimestamp = now;
  signer.signature = signature;
  signer.fieldValues = fieldValues;
  signer.evidence = {
    ip: ip || 'unknown',
    userAgent: userAgent ? String(userAgent).slice(0, 240) : 'unknown',
    signedAt: now,
    documentSha256: env.documentSha256,
    consentSha256: sha256Hex(`${consentStatement}|${now}|${signer.email}`),
    signatureSha256: signature.signatureSha256,
    fieldValuesSha256
  };

  env.status = ENVELOPE_STATUSES.IN_PROGRESS;
  env.updatedAt = now;

  appendAuditEntry(state, {
    action: 'signer.signed',
    actor: signer.email,
    envelopeId: env.id,
    targetId: signer.id,
    ip,
    userAgent,
    details: {
      role: signer.role,
      routingOrder: signer.routingOrder,
      signatureMode: signature.mode,
      signatureSha256: signature.signatureSha256,
      fieldValuesSha256
    }
  });

  // Check if all required signers/approvers are done
  const nextOrder = getNextPendingRoutingOrder(env);
  const nextPortalLinks = [];
  let completed = false;

  if (nextOrder === null) {
    completed = true;
    sealCompletedEnvelope(state, env, masterSecret);
  } else if (env.routingMode !== 'parallel') {
    for (const nextSigner of env.signers) {
      if (
        nextSigner.recipientType !== 'cc' &&
        nextSigner.routingOrder === nextOrder &&
        nextSigner.status === 'pending'
      ) {
        nextSigner.status = 'sent';
        nextSigner.sentAt = now;
        const tok = issueTokenForSigner(state, env, nextSigner, masterSecret);
        nextPortalLinks.push({
          signerId: nextSigner.id,
          name: nextSigner.name,
          email: nextSigner.email,
          role: nextSigner.role,
          routingOrder: nextSigner.routingOrder,
          token: tok.token,
          jti: tok.jti,
          expiresAt: tok.expiresAt,
          portalPath: `/portal.html?token=${encodeURIComponent(tok.token)}`
        });
      }
    }
  }

  return { envelope: env, signer, completed, nextPortalLinks };
}

export function declineEnvelope(state, envelopeId, signerId, { reason, ip = null, userAgent = null } = {}) {
  const env = (state.envelopes || []).find((e) => e.id === envelopeId);
  if (!env) throw httpError(404, 'ENVELOPE_NOT_FOUND', `Envelope ${envelopeId} not found`);
  if (!ACTIVE_ENVELOPE_STATUSES.has(env.status)) {
    throw httpError(409, 'ENVELOPE_NOT_ACTIVE', `Cannot decline envelope in status "${env.status}"`);
  }
  const signer = env.signers.find((s) => s.id === signerId);
  if (!signer) throw httpError(404, 'SIGNER_NOT_FOUND', `Signer ${signerId} not found`);

  const cleanReason = String(reason || '').trim().slice(0, 500);
  if (!cleanReason) {
    throw httpError(400, 'DECLINE_REASON_REQUIRED', 'A decline reason is required');
  }

  const now = new Date().toISOString();
  signer.status = 'declined';
  signer.declinedAt = now;
  signer.declineReason = cleanReason;
  env.status = ENVELOPE_STATUSES.DECLINED;
  env.declinedAt = now;
  env.declineReason = cleanReason;
  env.updatedAt = now;

  for (const s of env.signers) {
    if (s.activePortalJti) {
      revokePortalJti(state, s.activePortalJti, 'envelope_declined');
    }
  }

  appendAuditEntry(state, {
    action: 'envelope.declined',
    actor: signer.email,
    envelopeId: env.id,
    targetId: signer.id,
    ip,
    userAgent,
    details: { reason: cleanReason, role: signer.role }
  });

  return { envelope: env, signer };
}

export function voidEnvelope(state, envelopeId, { reason, actor = 'admin', ip = null, userAgent = null } = {}) {
  const env = (state.envelopes || []).find((e) => e.id === envelopeId);
  if (!env) throw httpError(404, 'ENVELOPE_NOT_FOUND', `Envelope ${envelopeId} not found`);
  if (env.status === ENVELOPE_STATUSES.COMPLETED || env.status === ENVELOPE_STATUSES.VOIDED) {
    throw httpError(409, 'ENVELOPE_CANNOT_VOID', `Cannot void envelope in status "${env.status}"`);
  }

  const cleanReason = String(reason || 'Voided by sender').trim().slice(0, 500);
  const now = new Date().toISOString();
  env.status = ENVELOPE_STATUSES.VOIDED;
  env.voidedAt = now;
  env.voidReason = cleanReason;
  env.updatedAt = now;

  for (const s of env.signers) {
    if (s.activePortalJti) {
      revokePortalJti(state, s.activePortalJti, 'envelope_voided');
    }
  }

  appendAuditEntry(state, {
    action: 'envelope.voided',
    actor,
    envelopeId: env.id,
    targetId: env.id,
    ip,
    userAgent,
    details: { reason: cleanReason }
  });

  return env;
}

export function reassignSigner(state, envelopeId, signerId, { name, email, masterSecret, actor = 'admin', ip = null, userAgent = null } = {}) {
  const env = (state.envelopes || []).find((e) => e.id === envelopeId);
  if (!env) throw httpError(404, 'ENVELOPE_NOT_FOUND', `Envelope ${envelopeId} not found`);
  if (env.status === ENVELOPE_STATUSES.COMPLETED || env.status === ENVELOPE_STATUSES.VOIDED || env.status === ENVELOPE_STATUSES.DECLINED) {
    throw httpError(409, 'ENVELOPE_CLOSED', `Cannot reassign signer on ${env.status} envelope`);
  }
  const signer = env.signers.find((s) => s.id === signerId);
  if (!signer) throw httpError(404, 'SIGNER_NOT_FOUND', `Signer ${signerId} not found`);
  if (signer.status === 'signed') {
    throw httpError(409, 'SIGNER_ALREADY_SIGNED', 'Cannot reassign a signer who has already signed');
  }

  const cleanEmail = String(email || '').trim().toLowerCase();
  if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    throw httpError(400, 'INVALID_SIGNER_EMAIL', 'Valid replacement email is required');
  }
  const cleanName = String(name || '').trim().slice(0, 140);
  if (!cleanName) {
    throw httpError(400, 'SIGNER_NAME_REQUIRED', 'Replacement signer name is required');
  }

  const prev = { name: signer.name, email: signer.email };
  signer.name = cleanName;
  signer.email = cleanEmail;
  signer.viewedAt = null;
  if (signer.status === 'viewed') signer.status = 'sent';

  let portalLink = null;
  if (ACTIVE_ENVELOPE_STATUSES.has(env.status) && isSignerTurnActive(env, signer)) {
    const tok = issueTokenForSigner(state, env, signer, masterSecret);
    portalLink = {
      signerId: signer.id,
      email: signer.email,
      token: tok.token,
      jti: tok.jti,
      expiresAt: tok.expiresAt,
      portalPath: `/portal.html?token=${encodeURIComponent(tok.token)}`
    };
  } else if (signer.activePortalJti) {
    revokePortalJti(state, signer.activePortalJti, 'signer_reassigned');
    signer.activePortalJti = null;
  }

  env.updatedAt = new Date().toISOString();
  appendAuditEntry(state, {
    action: 'signer.reassigned',
    actor,
    envelopeId: env.id,
    targetId: signer.id,
    ip,
    userAgent,
    details: { previous: prev, next: { name: cleanName, email: cleanEmail }, role: signer.role }
  });

  return { envelope: env, signer, portalLink };
}

export function sendEnvelopeReminder(state, envelopeId, { actor = 'admin', ip = null, userAgent = null } = {}) {
  const env = (state.envelopes || []).find((e) => e.id === envelopeId);
  if (!env) throw httpError(404, 'ENVELOPE_NOT_FOUND', `Envelope ${envelopeId} not found`);
  if (!ACTIVE_ENVELOPE_STATUSES.has(env.status)) {
    throw httpError(409, 'ENVELOPE_NOT_ACTIVE', `Cannot remind envelope in status "${env.status}"`);
  }

  const now = new Date().toISOString();
  const reminded = [];
  for (const s of env.signers) {
    if (s.recipientType !== 'cc' && s.status !== 'signed' && s.status !== 'declined' && isSignerTurnActive(env, s)) {
      s.lastRemindedAt = now;
      s.reminderCount = (s.reminderCount || 0) + 1;
      reminded.push({ signerId: s.id, name: s.name, email: s.email, reminderCount: s.reminderCount });
    }
  }
  env.updatedAt = now;

  appendAuditEntry(state, {
    action: 'envelope.reminded',
    actor,
    envelopeId: env.id,
    targetId: env.id,
    ip,
    userAgent,
    details: { reminded }
  });

  return { envelope: env, reminded };
}

export function processExpirationsAndReminders(state, nowMs = Date.now(), { actor = 'scheduler' } = {}) {
  const expiredIds = [];
  const remindedIds = [];
  const nowIso = new Date(nowMs).toISOString();

  for (const env of state.envelopes || []) {
    if (!ACTIVE_ENVELOPE_STATUSES.has(env.status)) continue;

    if (env.expiresAt && Date.parse(env.expiresAt) <= nowMs) {
      env.status = ENVELOPE_STATUSES.EXPIRED;
      env.updatedAt = nowIso;
      for (const s of env.signers) {
        if (s.activePortalJti) {
          revokePortalJti(state, s.activePortalJti, 'envelope_expired');
        }
      }
      appendAuditEntry(state, {
        action: 'envelope.expired',
        actor,
        envelopeId: env.id,
        targetId: env.id,
        details: { expiresAt: env.expiresAt }
      });
      expiredIds.push(env.id);
      continue;
    }

    const intervalMs = (env.reminderIntervalDays || 3) * 86400000;
    let didRemind = false;
    for (const s of env.signers) {
      if (s.recipientType === 'cc' || s.status === 'signed' || s.status === 'declined') continue;
      if (!isSignerTurnActive(env, s)) continue;
      const lastTouch = Date.parse(s.lastRemindedAt || s.sentAt || env.sentAt || env.createdAt);
      if (Number.isFinite(lastTouch) && nowMs - lastTouch >= intervalMs) {
        s.lastRemindedAt = nowIso;
        s.reminderCount = (s.reminderCount || 0) + 1;
        didRemind = true;
      }
    }
    if (didRemind) {
      env.updatedAt = nowIso;
      remindedIds.push(env.id);
      appendAuditEntry(state, {
        action: 'envelope.auto_reminded',
        actor,
        envelopeId: env.id,
        targetId: env.id,
        details: { nowIso }
      });
    }
  }

  return { expiredIds, remindedIds, checkedAt: nowIso };
}

export function bulkCreateFromTemplate(state, { templateId, recipientsList = [], autoSend = true, expiryDays = null }, { masterSecret, actor = 'admin', ip = null, userAgent = null } = {}) {
  const template = (state.templates || []).find((t) => t.id === templateId);
  if (!template) throw httpError(404, 'TEMPLATE_NOT_FOUND', `Template ${templateId} not found`);
  if (!Array.isArray(recipientsList) || recipientsList.length === 0) {
    throw httpError(400, 'BULK_ROWS_REQUIRED', 'recipientsList must contain at least one batch row');
  }
  if (recipientsList.length > 100) {
    throw httpError(400, 'BULK_LIMIT_EXCEEDED', 'Maximum 100 envelopes per bulk batch');
  }

  const bulkBatchId = generateId('batch');
  const results = [];
  for (const row of recipientsList) {
    const created = createEnvelope(
      state,
      {
        templateId,
        title: row.title || `${template.name} — ${row.variables?.counterparty_name || row.signers?.[0]?.name || 'Recipient'}`,
        variables: row.variables || {},
        signers: row.signers || [],
        expiryDays: row.expiryDays || expiryDays || template.defaultExpiryDays,
        metadata: { ...(row.metadata || {}), bulkBatchId },
        bulkBatchId
      },
      { actor, masterSecret, autoSend, ip, userAgent }
    );
    results.push({
      envelopeId: created.envelope.id,
      title: created.envelope.title,
      status: created.envelope.status,
      portalLinks: created.portalLinks
    });
  }

  appendAuditEntry(state, {
    action: 'envelope.bulk_created',
    actor,
    targetId: bulkBatchId,
    ip,
    userAgent,
    details: { templateId, count: results.length, autoSend }
  });

  return { bulkBatchId, count: results.length, envelopes: results };
}

export function computeAnalytics(state) {
  const envelopes = state.envelopes || [];
  const counts = {
    total: envelopes.length,
    draft: 0,
    sent: 0,
    in_progress: 0,
    completed: 0,
    declined: 0,
    voided: 0,
    expired: 0
  };
  let totalSignHours = 0;
  let completedWithTiming = 0;
  let totalSigners = 0;
  let viewedSigners = 0;
  let signedSigners = 0;

  for (const e of envelopes) {
    if (counts[e.status] !== undefined) counts[e.status] += 1;
    if (e.status === ENVELOPE_STATUSES.COMPLETED && e.sentAt && e.completedAt) {
      const diffMs = Math.max(0, Date.parse(e.completedAt) - Date.parse(e.sentAt));
      totalSignHours += diffMs / 3600000;
      completedWithTiming += 1;
    }
    for (const s of e.signers || []) {
      if (s.recipientType === 'cc') continue;
      totalSigners += 1;
      if (s.viewedAt) viewedSigners += 1;
      if (s.status === 'signed') signedSigners += 1;
    }
  }

  const actionable = counts.total - counts.draft;
  const completionRatePct = actionable > 0 ? Number(((counts.completed / actionable) * 100).toFixed(1)) : 0;
  const avgTimeToSignHours = completedWithTiming > 0 ? Number((totalSignHours / completedWithTiming).toFixed(2)) : 0;

  return {
    counts,
    completionRatePct,
    avgTimeToSignHours,
    signerFunnel: {
      totalSigners,
      viewedSigners,
      signedSigners,
      viewRatePct: totalSigners > 0 ? Number(((viewedSigners / totalSigners) * 100).toFixed(1)) : 0,
      signRatePct: totalSigners > 0 ? Number(((signedSigners / totalSigners) * 100).toFixed(1)) : 0
    },
    templateCount: (state.templates || []).length,
    activeSigningKeys: (state.signingKeys || []).filter((k) => k.status === 'active').length,
    totalSigningKeys: (state.signingKeys || []).length,
    auditEvents: (state.auditLog || []).length,
    activeWebhooks: (state.webhooks || []).filter((w) => w.active).length
  };
}
