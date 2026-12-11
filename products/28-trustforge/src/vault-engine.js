'use strict';

const {
  randomId,
  sha256Hex,
  sanitizeObject,
  hashPin,
  verifyPin,
  signToken,
  encryptVaultPayload,
  decryptVaultPayload,
  generateVaultKey,
  signNdaReceipt,
  verifyNdaReceipt,
  extractEmailDomain
} = require('./security');

const VALID_ACCESS_LEVELS = new Set(['public', 'nda_required', 'restricted']);
const VALID_DOC_CATEGORIES = new Set([
  'audit_report',
  'penetration_test',
  'security_policy',
  'architecture',
  'privacy_dpa',
  'questionnaire_pack',
  'certificate'
]);

const DEFAULT_FREE_EMAIL_DOMAINS = new Set([
  'gmail.com',
  'yahoo.com',
  'hotmail.com',
  'outlook.com',
  'icloud.com',
  'proton.me',
  'protonmail.com',
  'mailinator.com',
  'guerrillamail.com',
  'yopmail.com'
]);

function getActiveVaultKey(state) {
  const active = (state.vaultKeys || []).find((k) => k.status === 'active');
  if (active) return active;
  const fresh = generateVaultKey();
  state.vaultKeys = [fresh];
  return fresh;
}

function getActiveSigningKey(state) {
  const active = (state.signingKeys || []).find((k) => k.status === 'active');
  if (!active) {
    throw Object.assign(new Error('No active Ed25519 signing key configured'), { statusCode: 500, code: 'SIGNING_KEY_MISSING' });
  }
  return active;
}

function createVaultDocument(state, workspaceId, input = {}, actor = 'admin') {
  const clean = sanitizeObject(input);
  const title = String(clean.title || '').trim();
  const content = String(clean.content || '');
  if (!title || !content) {
    throw Object.assign(new Error('Document title and content are required'), { statusCode: 400, code: 'INVALID_DOCUMENT' });
  }
  const accessLevel = VALID_ACCESS_LEVELS.has(clean.accessLevel) ? clean.accessLevel : 'nda_required';
  const category = VALID_DOC_CATEGORIES.has(clean.category) ? clean.category : 'audit_report';
  const docId = randomId('doc');
  const version = 1;
  const now = new Date().toISOString();
  const activeKey = getActiveVaultKey(state);
  const aad = `${workspaceId}:${docId}:v${version}`;
  const encrypted = encryptVaultPayload(content, aad, activeKey);

  const doc = {
    id: docId,
    workspaceId,
    title,
    category,
    accessLevel,
    description: String(clean.description || '').trim(),
    fileName: String(clean.fileName || `${title.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.txt`),
    mimeType: String(clean.mimeType || 'text/plain; charset=utf-8'),
    frameworkCodes: Array.isArray(clean.frameworkCodes)
      ? clean.frameworkCodes.map((c) => String(c).trim().toUpperCase()).filter(Boolean)
      : [],
    version,
    status: 'active',
    watermarkEnabled: clean.watermarkEnabled !== false && accessLevel !== 'public',
    expiresAt: clean.expiresAt || null,
    owner: String(clean.owner || actor || 'Security Team').trim(),
    internalClassificationNote: String(clean.internalClassificationNote || '').trim(),
    byteSize: Buffer.byteLength(content, 'utf8'),
    contentHash: encrypted.contentHash,
    encryptedEnvelope: encrypted,
    downloadCount: 0,
    versions: [
      {
        version,
        contentHash: encrypted.contentHash,
        byteSize: Buffer.byteLength(content, 'utf8'),
        kid: encrypted.kid,
        uploadedBy: actor,
        uploadedAt: now
      }
    ],
    createdAt: now,
    updatedAt: now
  };
  state.documents.push(doc);
  return toAdminDocument(doc);
}

function updateVaultDocument(state, workspaceId, docId, input = {}, actor = 'admin') {
  const doc = (state.documents || []).find((d) => d.id === docId && d.workspaceId === workspaceId);
  if (!doc) {
    throw Object.assign(new Error('Document not found'), { statusCode: 404, code: 'DOCUMENT_NOT_FOUND' });
  }
  const clean = sanitizeObject(input);
  const now = new Date().toISOString();
  if (clean.title !== undefined) doc.title = String(clean.title).trim() || doc.title;
  if (clean.description !== undefined) doc.description = String(clean.description).trim();
  if (clean.category !== undefined && VALID_DOC_CATEGORIES.has(clean.category)) doc.category = clean.category;
  if (clean.accessLevel !== undefined && VALID_ACCESS_LEVELS.has(clean.accessLevel)) doc.accessLevel = clean.accessLevel;
  if (clean.watermarkEnabled !== undefined) doc.watermarkEnabled = Boolean(clean.watermarkEnabled);
  if (clean.expiresAt !== undefined) doc.expiresAt = clean.expiresAt || null;
  if (clean.status !== undefined && ['active', 'archived'].includes(clean.status)) doc.status = clean.status;
  if (Array.isArray(clean.frameworkCodes)) {
    doc.frameworkCodes = clean.frameworkCodes.map((c) => String(c).trim().toUpperCase()).filter(Boolean);
  }
  if (clean.internalClassificationNote !== undefined) {
    doc.internalClassificationNote = String(clean.internalClassificationNote || '').trim();
  }
  if (clean.content !== undefined && String(clean.content).length > 0) {
    const content = String(clean.content);
    doc.version += 1;
    const activeKey = getActiveVaultKey(state);
    const aad = `${workspaceId}:${doc.id}:v${doc.version}`;
    const encrypted = encryptVaultPayload(content, aad, activeKey);
    doc.encryptedEnvelope = encrypted;
    doc.contentHash = encrypted.contentHash;
    doc.byteSize = Buffer.byteLength(content, 'utf8');
    doc.versions.push({
      version: doc.version,
      contentHash: encrypted.contentHash,
      byteSize: doc.byteSize,
      kid: encrypted.kid,
      uploadedBy: actor,
      uploadedAt: now
    });
  }
  doc.updatedAt = now;
  return toAdminDocument(doc);
}

function rotateVaultEncryptionKey(state, workspaceId) {
  const previousActive = (state.vaultKeys || []).find((k) => k.status === 'active');
  const newKey = generateVaultKey();
  if (previousActive) {
    previousActive.status = 'retired';
    previousActive.retiredAt = new Date().toISOString();
  }
  state.vaultKeys.push(newKey);

  let reEncryptedCount = 0;
  const docs = (state.documents || []).filter((d) => !workspaceId || d.workspaceId === workspaceId);
  for (const doc of docs) {
    const aad = `${doc.workspaceId}:${doc.id}:v${doc.version}`;
    const plaintext = decryptVaultPayload(doc.encryptedEnvelope, aad, state.vaultKeys);
    doc.encryptedEnvelope = encryptVaultPayload(plaintext, aad, newKey);
    doc.updatedAt = new Date().toISOString();
    reEncryptedCount += 1;
  }

  return {
    newKid: newKey.kid,
    fingerprint: newKey.fingerprint,
    previousKid: previousActive ? previousActive.kid : null,
    reEncryptedCount
  };
}

function toAdminDocument(doc) {
  return {
    id: doc.id,
    workspaceId: doc.workspaceId,
    title: doc.title,
    category: doc.category,
    accessLevel: doc.accessLevel,
    description: doc.description,
    fileName: doc.fileName,
    mimeType: doc.mimeType,
    frameworkCodes: doc.frameworkCodes,
    version: doc.version,
    status: doc.status,
    watermarkEnabled: doc.watermarkEnabled,
    expiresAt: doc.expiresAt,
    owner: doc.owner,
    internalClassificationNote: doc.internalClassificationNote,
    byteSize: doc.byteSize,
    contentHash: doc.contentHash,
    encryption: {
      alg: doc.encryptedEnvelope?.alg || 'A256GCM',
      kid: doc.encryptedEnvelope?.kid || null
    },
    downloadCount: doc.downloadCount || 0,
    versions: doc.versions || [],
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt
  };
}

function toPublicDocument(doc) {
  return {
    id: doc.id,
    title: doc.title,
    category: doc.category,
    accessLevel: doc.accessLevel,
    description: doc.description,
    fileName: doc.fileName,
    mimeType: doc.mimeType,
    frameworkCodes: doc.frameworkCodes,
    version: doc.version,
    watermarkEnabled: doc.watermarkEnabled,
    expiresAt: doc.expiresAt,
    byteSize: doc.byteSize,
    contentHash: doc.contentHash,
    updatedAt: doc.updatedAt
  };
}

function applyForensicWatermark(plaintext, { doc, buyerName, buyerEmail, buyerCompany, accessRequestId, downloadedAt }) {
  const ts = downloadedAt || new Date().toISOString();
  const fingerprint = `WM-${sha256Hex(`${doc.id}:${doc.version}:${buyerEmail}:${accessRequestId}:${ts}`).slice(0, 12).toUpperCase()}`;
  const header = [
    '========================================================================',
    `CONFIDENTIAL — FORENSICALLY WATERMARKED BY TRUSTFORGE (${fingerprint})`,
    `Recipient: ${buyerName} <${buyerEmail}> (${buyerCompany})`,
    `Document: ${doc.title} (v${doc.version}) | SHA-256: ${doc.contentHash.slice(0, 16)}`,
    `Access Grant: ${accessRequestId} | Issued: ${ts}`,
    'Unauthorized redistribution is strictly prohibited under executed NDA.',
    '========================================================================',
    ''
  ].join('\n');
  const footer = `\n\n--- END CONFIDENTIAL COPY | WATERMARK ${fingerprint} | ${buyerEmail} ---\n`;
  return {
    watermarkId: fingerprint,
    watermarkedContent: `${header}${plaintext}${footer}`
  };
}

function evaluateAutoApprovePolicy(workspace, buyerEmail, requestedDocs = []) {
  const domain = extractEmailDomain(buyerEmail);
  const policy = workspace.accessPolicy || {};
  const blockedDomains = (policy.blockedDomains || []).map((d) => String(d).toLowerCase());
  const allowedDomains = (policy.autoApproveDomains || []).map((d) => String(d).toLowerCase());

  if (!domain) {
    return { decision: 'deny', reason: 'INVALID_EMAIL_DOMAIN' };
  }
  if (blockedDomains.includes(domain)) {
    return { decision: 'deny', reason: 'DOMAIN_BLOCKLISTED' };
  }
  const hasRestricted = requestedDocs.some((d) => d.accessLevel === 'restricted');
  if (hasRestricted) {
    return { decision: 'manual_review', reason: 'RESTRICTED_DOCUMENT_REQUIRES_OFFICER' };
  }
  if (policy.blockFreeEmailAutoApprove !== false && DEFAULT_FREE_EMAIL_DOMAINS.has(domain)) {
    return { decision: 'manual_review', reason: 'FREE_EMAIL_REQUIRES_MANUAL_REVIEW' };
  }
  if (allowedDomains.includes(domain) || policy.autoApproveAllCorporate === true) {
    return { decision: 'auto_approve', reason: allowedDomains.includes(domain) ? 'DOMAIN_ALLOWLIST_MATCH' : 'CORPORATE_AUTO_APPROVE' };
  }
  return { decision: 'manual_review', reason: 'DEFAULT_OFFICER_REVIEW' };
}

function submitBuyerAccessRequest(state, workspace, input = {}, meta = {}) {
  const clean = sanitizeObject(input);
  const buyerName = String(clean.buyerName || '').trim();
  const buyerEmail = String(clean.buyerEmail || '').trim().toLowerCase();
  const buyerCompany = String(clean.buyerCompany || '').trim();
  const ndaAccepted = Boolean(clean.ndaAccepted);

  if (!buyerName || !buyerEmail || !buyerEmail.includes('@') || !buyerCompany) {
    throw Object.assign(new Error('buyerName, valid buyerEmail, and buyerCompany are required'), {
      statusCode: 400,
      code: 'INVALID_ACCESS_REQUEST'
    });
  }
  if (!ndaAccepted) {
    throw Object.assign(new Error('Clickwrap NDA acceptance is mandatory to request gated security documents'), {
      statusCode: 400,
      code: 'NDA_ACCEPTANCE_REQUIRED'
    });
  }

  const wsDocs = (state.documents || []).filter(
    (d) => d.workspaceId === workspace.id && d.status === 'active' && d.accessLevel !== 'public'
  );
  let requestedDocIds = Array.isArray(clean.documentIds) && clean.documentIds.length > 0
    ? clean.documentIds.filter((id) => wsDocs.some((d) => d.id === id))
    : wsDocs.filter((d) => d.accessLevel === 'nda_required').map((d) => d.id);

  if (requestedDocIds.length === 0 && wsDocs.length > 0) {
    requestedDocIds = wsDocs.map((d) => d.id);
  }
  const requestedDocs = wsDocs.filter((d) => requestedDocIds.includes(d.id));

  const policyEval = evaluateAutoApprovePolicy(workspace, buyerEmail, requestedDocs);
  const now = new Date().toISOString();
  const reqId = randomId('req');
  const ndaConfig = workspace.nda || { version: '1.0', title: 'Mutual Confidentiality & Non-Disclosure Agreement', text: '' };
  const ndaContentHash = sha256Hex(ndaConfig.text || '');

  const signingKey = getActiveSigningKey(state);
  const ndaClaims = {
    workspaceId: workspace.id,
    workspaceName: workspace.name,
    accessRequestId: reqId,
    buyerName,
    buyerEmail,
    buyerCompany,
    ndaVersion: ndaConfig.version,
    ndaTitle: ndaConfig.title,
    ndaContentHash,
    acceptedAt: now,
    ipHash: sha256Hex(meta.ip || 'unknown').slice(0, 16),
    userAgentHash: sha256Hex(meta.userAgent || 'unknown').slice(0, 16)
  };
  const ndaReceipt = signNdaReceipt(ndaClaims, signingKey);

  let status = 'pending';
  let approvedAt = null;
  let approvedBy = null;
  let expiresAt = null;
  let token = null;
  let tokenJti = null;

  if (policyEval.decision === 'deny') {
    status = 'denied';
  } else if (policyEval.decision === 'auto_approve') {
    status = 'approved';
    approvedAt = now;
    approvedBy = 'policy:auto_approve';
    const ttlDays = Math.max(1, Number(workspace.accessPolicy?.defaultGrantDays) || 14);
    expiresAt = new Date(Date.now() + ttlDays * 86400 * 1000).toISOString();
    const signed = signToken(
      {
        scope: 'buyer_room',
        workspaceId: workspace.id,
        accessRequestId: reqId,
        buyerEmail,
        buyerCompany,
        documentIds: requestedDocIds
      },
      state.jwtSecret,
      ttlDays * 86400,
      'TFB1'
    );
    token = signed.token;
    tokenJti = signed.payload.jti;
  }

  const record = {
    id: reqId,
    workspaceId: workspace.id,
    buyerName,
    buyerEmail,
    buyerDomain: extractEmailDomain(buyerEmail),
    buyerCompany,
    buyerTitle: String(clean.buyerTitle || '').trim(),
    reason: String(clean.reason || '').trim(),
    dealValueCents: Math.max(0, Math.round(Number(clean.dealValueCents) || 0)),
    crmOpportunityId: String(clean.crmOpportunityId || '').trim() || null,
    internalSalesNote: String(clean.internalSalesNote || '').trim(),
    requestedDocumentIds: requestedDocIds,
    approvedDocumentIds: status === 'approved' ? requestedDocIds : [],
    status,
    policyDecision: policyEval.decision,
    policyReason: policyEval.reason,
    ndaVersion: ndaConfig.version,
    ndaContentHash,
    ndaReceipt,
    pinHash: clean.pin ? hashPin(clean.pin) : null,
    hasPin: Boolean(clean.pin),
    tokenJti,
    approvedAt,
    approvedBy,
    deniedReason: status === 'denied' ? policyEval.reason : null,
    revokedAt: null,
    revokedBy: null,
    expiresAt,
    createdAt: now,
    updatedAt: now
  };

  state.accessRequests.push(record);
  return {
    request: record,
    portalToken: token
  };
}

function approveAccessRequest(state, workspaceId, requestId, input = {}, actor = 'security_officer') {
  const req = (state.accessRequests || []).find((r) => r.id === requestId && r.workspaceId === workspaceId);
  if (!req) {
    throw Object.assign(new Error('Access request not found'), { statusCode: 404, code: 'ACCESS_REQUEST_NOT_FOUND' });
  }
  const clean = sanitizeObject(input);
  const ttlDays = Math.max(1, Math.min(365, Number(clean.ttlDays) || 14));
  const wsDocIds = (state.documents || [])
    .filter((d) => d.workspaceId === workspaceId && d.status === 'active')
    .map((d) => d.id);

  const approvedDocIds = Array.isArray(clean.documentIds) && clean.documentIds.length > 0
    ? clean.documentIds.filter((id) => wsDocIds.includes(id))
    : (req.requestedDocumentIds.length > 0 ? req.requestedDocumentIds : wsDocIds);

  if (req.tokenJti && !state.revokedJtis.includes(req.tokenJti)) {
    state.revokedJtis.push(req.tokenJti);
  }

  const signed = signToken(
    {
      scope: 'buyer_room',
      workspaceId,
      accessRequestId: req.id,
      buyerEmail: req.buyerEmail,
      buyerCompany: req.buyerCompany,
      documentIds: approvedDocIds
    },
    state.jwtSecret,
    ttlDays * 86400,
    'TFB1'
  );

  const now = new Date().toISOString();
  req.status = 'approved';
  req.approvedDocumentIds = approvedDocIds;
  req.approvedAt = now;
  req.approvedBy = actor;
  req.expiresAt = new Date(Date.now() + ttlDays * 86400 * 1000).toISOString();
  req.tokenJti = signed.payload.jti;
  req.revokedAt = null;
  req.revokedBy = null;
  if (clean.pin) {
    req.pinHash = hashPin(clean.pin);
    req.hasPin = true;
  }
  if (clean.dealValueCents !== undefined) {
    req.dealValueCents = Math.max(0, Math.round(Number(clean.dealValueCents) || 0));
  }
  if (clean.internalSalesNote !== undefined) {
    req.internalSalesNote = String(clean.internalSalesNote || '').trim();
  }
  req.updatedAt = now;

  return {
    request: toAdminAccessRequest(req),
    portalToken: signed.token
  };
}

function denyAccessRequest(state, workspaceId, requestId, reason = 'Denied by Security Officer', actor = 'security_officer') {
  const req = (state.accessRequests || []).find((r) => r.id === requestId && r.workspaceId === workspaceId);
  if (!req) {
    throw Object.assign(new Error('Access request not found'), { statusCode: 404, code: 'ACCESS_REQUEST_NOT_FOUND' });
  }
  if (req.tokenJti && !state.revokedJtis.includes(req.tokenJti)) {
    state.revokedJtis.push(req.tokenJti);
  }
  const now = new Date().toISOString();
  req.status = 'denied';
  req.deniedReason = String(reason || 'Denied by Security Officer').trim();
  req.approvedBy = actor;
  req.updatedAt = now;
  return toAdminAccessRequest(req);
}

function revokeAccessRequest(state, workspaceId, requestId, reason = 'Access revoked', actor = 'security_officer') {
  const req = (state.accessRequests || []).find((r) => r.id === requestId && r.workspaceId === workspaceId);
  if (!req) {
    throw Object.assign(new Error('Access request not found'), { statusCode: 404, code: 'ACCESS_REQUEST_NOT_FOUND' });
  }
  if (req.tokenJti && !state.revokedJtis.includes(req.tokenJti)) {
    state.revokedJtis.push(req.tokenJti);
  }
  const now = new Date().toISOString();
  req.status = 'revoked';
  req.revokedAt = now;
  req.revokedBy = actor;
  req.revokedReason = String(reason || 'Access revoked').trim();
  req.updatedAt = now;
  return toAdminAccessRequest(req);
}

function downloadVaultDocument(state, workspaceId, docId, context = {}) {
  const doc = (state.documents || []).find((d) => d.id === docId && d.workspaceId === workspaceId && d.status === 'active');
  if (!doc) {
    throw Object.assign(new Error('Document not found'), { statusCode: 404, code: 'DOCUMENT_NOT_FOUND' });
  }
  const aad = `${workspaceId}:${doc.id}:v${doc.version}`;
  const plaintext = decryptVaultPayload(doc.encryptedEnvelope, aad, state.vaultKeys);
  const now = new Date().toISOString();

  let finalContent = plaintext;
  let watermarkId = null;

  if (doc.watermarkEnabled && !context.skipWatermark) {
    const wm = applyForensicWatermark(plaintext, {
      doc,
      buyerName: context.buyerName || 'Authorized Buyer',
      buyerEmail: context.buyerEmail || 'buyer@unknown',
      buyerCompany: context.buyerCompany || 'External Organization',
      accessRequestId: context.accessRequestId || 'direct',
      downloadedAt: now
    });
    finalContent = wm.watermarkedContent;
    watermarkId = wm.watermarkId;
  }

  doc.downloadCount = (doc.downloadCount || 0) + 1;

  const downloadEvent = {
    id: randomId('dl'),
    workspaceId,
    documentId: doc.id,
    documentTitle: doc.title,
    documentVersion: doc.version,
    accessRequestId: context.accessRequestId || null,
    buyerName: context.buyerName || 'Public / Internal',
    buyerEmail: context.buyerEmail || null,
    buyerCompany: context.buyerCompany || null,
    watermarkId,
    downloadedAt: now
  };
  state.downloadLogs.unshift(downloadEvent);
  if (state.downloadLogs.length > 1000) state.downloadLogs.length = 1000;

  return {
    document: toPublicDocument(doc),
    content: finalContent,
    watermarkId,
    downloadEvent
  };
}

function toAdminAccessRequest(req) {
  return {
    id: req.id,
    workspaceId: req.workspaceId,
    buyerName: req.buyerName,
    buyerEmail: req.buyerEmail,
    buyerDomain: req.buyerDomain,
    buyerCompany: req.buyerCompany,
    buyerTitle: req.buyerTitle,
    reason: req.reason,
    dealValueCents: req.dealValueCents || 0,
    crmOpportunityId: req.crmOpportunityId || null,
    internalSalesNote: req.internalSalesNote || '',
    requestedDocumentIds: req.requestedDocumentIds || [],
    approvedDocumentIds: req.approvedDocumentIds || [],
    status: req.status,
    policyDecision: req.policyDecision,
    policyReason: req.policyReason,
    ndaVersion: req.ndaVersion,
    ndaContentHash: req.ndaContentHash,
    ndaReceipt: req.ndaReceipt,
    hasPin: Boolean(req.hasPin),
    tokenJti: req.tokenJti || null,
    approvedAt: req.approvedAt,
    approvedBy: req.approvedBy,
    deniedReason: req.deniedReason || null,
    revokedAt: req.revokedAt || null,
    revokedBy: req.revokedBy || null,
    expiresAt: req.expiresAt,
    createdAt: req.createdAt,
    updatedAt: req.updatedAt
  };
}

function toBuyerAccessSummary(req) {
  return {
    id: req.id,
    buyerName: req.buyerName,
    buyerEmail: req.buyerEmail,
    buyerCompany: req.buyerCompany,
    status: req.status,
    ndaVersion: req.ndaVersion,
    ndaReceipt: req.ndaReceipt
      ? {
          format: req.ndaReceipt.format,
          kid: req.ndaReceipt.kid,
          fingerprint: req.ndaReceipt.fingerprint,
          receipt: req.ndaReceipt.receipt,
          acceptedAt: req.ndaReceipt.claims?.acceptedAt || req.createdAt
        }
      : null,
    approvedDocumentIds: req.approvedDocumentIds || [],
    expiresAt: req.expiresAt,
    createdAt: req.createdAt
  };
}

function verifyRequestPin(req, pin) {
  if (!req.hasPin || !req.pinHash) return true;
  return verifyPin(pin, req.pinHash);
}

module.exports = {
  VALID_ACCESS_LEVELS,
  VALID_DOC_CATEGORIES,
  getActiveVaultKey,
  getActiveSigningKey,
  createVaultDocument,
  updateVaultDocument,
  rotateVaultEncryptionKey,
  toAdminDocument,
  toPublicDocument,
  applyForensicWatermark,
  evaluateAutoApprovePolicy,
  submitBuyerAccessRequest,
  approveAccessRequest,
  denyAccessRequest,
  revokeAccessRequest,
  downloadVaultDocument,
  toAdminAccessRequest,
  toBuyerAccessSummary,
  verifyRequestPin,
  verifyNdaReceipt
};
