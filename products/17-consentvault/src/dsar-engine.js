import crypto from 'node:crypto';
import {
  appendAudit,
  canonicalJson,
  generateId,
  sha256Hex,
  signPayloadEd25519
} from './security.js';
import { JURISDICTIONS, resolveJurisdiction } from './policy-engine.js';
import { getActiveSigningKey, recordConsentReceipt } from './consent-engine.js';

export const DSAR_TYPES = Object.freeze([
  'access',
  'erasure',
  'rectification',
  'portability',
  'opt_out_sale',
  'withdraw_consent'
]);

export const DSAR_STATUSES = Object.freeze([
  'submitted',
  'verified',
  'in_progress',
  'fulfilled',
  'rejected'
]);

const DEFAULT_SYSTEMS = ['Primary Application DB', 'CRM & Email Marketing', 'Product Analytics Warehouse', 'Encrypted Backups'];

export function computeDsarSlaHours(jurisdictionCode, requestType) {
  const rule = JURISDICTIONS[jurisdictionCode] || JURISDICTIONS.GLOBAL_DEFAULT;
  if (requestType === 'withdraw_consent') {
    return rule.withdrawalSlaHours || 72;
  }
  return rule.dsarSlaHours || 30 * 24;
}

export function createDsarRequest(state, input, { actor = 'subject', nowMs = Date.now() } = {}) {
  const site = (state.sites || []).find((s) => s.id === input.siteId || s.siteKey === input.siteId);
  if (!site) {
    const err = new Error(`Site not found: ${input.siteId}`);
    err.statusCode = 404;
    throw err;
  }
  const type = String(input.type || 'access').trim();
  if (!DSAR_TYPES.includes(type)) {
    const err = new Error(`Invalid DSAR type '${type}'. Must be one of: ${DSAR_TYPES.join(', ')}`);
    err.statusCode = 400;
    throw err;
  }
  const subjectId = String(input.subjectId || '').trim();
  const subjectEmail = String(input.subjectEmail || '').trim();
  if (!subjectId && !subjectEmail) {
    const err = new Error('Either subjectId or subjectEmail is required');
    err.statusCode = 400;
    throw err;
  }

  const jurisdiction = resolveJurisdiction({
    country: input.country || '',
    region: input.region || '',
    fallback: input.jurisdiction || site.defaultJurisdiction || 'GDPR'
  });

  const slaHours = computeDsarSlaHours(jurisdiction.code, type);
  const createdAt = new Date(nowMs).toISOString();
  const dueAt = new Date(nowMs + slaHours * 3600 * 1000).toISOString();
  const verificationCode = crypto.randomBytes(3).toString('hex').toUpperCase();

  const systems = Array.isArray(input.systems) && input.systems.length ? input.systems : DEFAULT_SYSTEMS;
  const tasks = systems.map((sysName) => ({
    id: generateId('tsk'),
    system: String(sysName),
    status: 'pending',
    completedAt: null,
    notes: ''
  }));

  const dsar = {
    id: generateId('dsar'),
    siteId: site.id,
    subjectId: subjectId || subjectEmail,
    subjectEmail: subjectEmail || null,
    type,
    jurisdiction: jurisdiction.code,
    slaHours,
    status: input.preVerified ? 'verified' : 'submitted',
    verificationCode,
    verifiedAt: input.preVerified ? createdAt : null,
    reason: String(input.reason || '').trim(),
    internalNotes: String(input.internalNotes || '').trim(),
    extensionApplied: false,
    extensionReason: null,
    tasks,
    autoWithdrawalReceiptId: null,
    fulfillmentCertificate: null,
    createdAt,
    updatedAt: createdAt,
    dueAt,
    fulfilledAt: null
  };

  if (!Array.isArray(state.dsars)) state.dsars = [];
  state.dsars.push(dsar);

  appendAudit(state, {
    actor,
    action: 'dsar.submitted',
    resourceType: 'dsar',
    resourceId: dsar.id,
    details: { siteId: site.id, type, jurisdiction: dsar.jurisdiction, slaHours, dueAt }
  });

  return dsar;
}

export function verifyDsarIdentity(state, dsarId, code, { actor = 'subject', nowMs = Date.now() } = {}) {
  const dsar = (state.dsars || []).find((d) => d.id === dsarId);
  if (!dsar) {
    const err = new Error(`DSAR not found: ${dsarId}`);
    err.statusCode = 404;
    throw err;
  }
  if (dsar.status !== 'submitted') {
    return dsar;
  }
  if (String(code || '').trim().toUpperCase() !== dsar.verificationCode) {
    const err = new Error('Invalid DSAR identity verification code');
    err.statusCode = 400;
    throw err;
  }
  const nowIso = new Date(nowMs).toISOString();
  dsar.status = 'verified';
  dsar.verifiedAt = nowIso;
  dsar.updatedAt = nowIso;

  appendAudit(state, {
    actor,
    action: 'dsar.verified',
    resourceType: 'dsar',
    resourceId: dsar.id,
    details: { siteId: dsar.siteId, type: dsar.type }
  });
  return dsar;
}

export function updateDsarWorkflow(state, dsarId, patch = {}, { masterSecret, actor = 'dpo', nowMs = Date.now() } = {}) {
  const dsar = (state.dsars || []).find((d) => d.id === dsarId);
  if (!dsar) {
    const err = new Error(`DSAR not found: ${dsarId}`);
    err.statusCode = 404;
    throw err;
  }

  const nowIso = new Date(nowMs).toISOString();

  // Update downstream system checklist items if provided
  if (Array.isArray(patch.completeTaskIds)) {
    for (const task of dsar.tasks || []) {
      if (patch.completeTaskIds.includes(task.id) && task.status !== 'completed') {
        task.status = 'completed';
        task.completedAt = nowIso;
      }
    }
  }

  if (typeof patch.internalNotes === 'string') {
    dsar.internalNotes = patch.internalNotes;
  }

  // Statutory SLA extension (only where jurisdiction allows it; VN_PDPD allows 0 extension!)
  if (patch.extendSlaHours) {
    const rule = JURISDICTIONS[dsar.jurisdiction] || JURISDICTIONS.GLOBAL_DEFAULT;
    const requested = Number(patch.extendSlaHours);
    if (!rule.dsarExtensionMaxHours || rule.dsarExtensionMaxHours <= 0) {
      const err = new Error(`Jurisdiction ${dsar.jurisdiction} does not permit statutory SLA extensions`);
      err.statusCode = 400;
      throw err;
    }
    if (dsar.extensionApplied) {
      const err = new Error('Statutory SLA extension has already been applied once');
      err.statusCode = 409;
      throw err;
    }
    if (requested <= 0 || requested > rule.dsarExtensionMaxHours) {
      const err = new Error(`Extension hours must be between 1 and ${rule.dsarExtensionMaxHours} for ${dsar.jurisdiction}`);
      err.statusCode = 400;
      throw err;
    }
    dsar.dueAt = new Date(Date.parse(dsar.dueAt) + requested * 3600 * 1000).toISOString();
    dsar.slaHours += requested;
    dsar.extensionApplied = true;
    dsar.extensionReason = String(patch.extensionReason || 'Complex multi-system verification');
  }

  let autoWithdrawalReceipt = null;
  if (patch.status) {
    const nextStatus = String(patch.status).trim();
    if (!DSAR_STATUSES.includes(nextStatus)) {
      const err = new Error(`Invalid DSAR status: ${nextStatus}`);
      err.statusCode = 400;
      throw err;
    }
    dsar.status = nextStatus;

    if (nextStatus === 'fulfilled') {
      dsar.fulfilledAt = nowIso;
      for (const task of dsar.tasks || []) {
        if (task.status !== 'completed') {
          task.status = 'completed';
          task.completedAt = nowIso;
        }
      }

      // Automatically record cryptographic consent withdrawal on erasure / withdraw_consent / opt_out_sale
      if (['erasure', 'withdraw_consent', 'opt_out_sale'].includes(dsar.type) && !dsar.autoWithdrawalReceiptId) {
        autoWithdrawalReceipt = recordConsentReceipt(
          state,
          {
            siteId: dsar.siteId,
            subjectId: dsar.subjectId,
            jurisdiction: dsar.jurisdiction,
            action: 'withdraw_all',
            source: 'dsar_fulfillment'
          },
          { masterSecret, actor, nowMs }
        );
        dsar.autoWithdrawalReceiptId = autoWithdrawalReceipt.receiptId;
      }

      // Issue Ed25519-signed DSAR Fulfillment / Erasure Certificate
      const certCore = {
        certificateId: generateId('cert'),
        dsarId: dsar.id,
        siteId: dsar.siteId,
        subjectIdHash: sha256Hex(`${state.privacySalt || 'consentvault-salt-v1'}:sub:${dsar.siteId}:${dsar.subjectId}`),
        type: dsar.type,
        jurisdiction: dsar.jurisdiction,
        autoWithdrawalReceiptId: dsar.autoWithdrawalReceiptId,
        systemsCompleted: (dsar.tasks || []).map((t) => t.system),
        fulfilledAt: nowIso,
        withinSla: Date.parse(nowIso) <= Date.parse(dsar.dueAt)
      };
      const canonical = canonicalJson(certCore);
      const activeKey = getActiveSigningKey(state);
      const signature = signPayloadEd25519(canonical, activeKey, masterSecret);
      dsar.fulfillmentCertificate = {
        ...certCore,
        certificateHash: sha256Hex(canonical),
        signingKeyId: activeKey.keyId,
        signatureAlg: 'Ed25519',
        signature
      };
    }
  }

  dsar.updatedAt = nowIso;

  appendAudit(state, {
    actor,
    action: `dsar.${dsar.status}`,
    resourceType: 'dsar',
    resourceId: dsar.id,
    details: {
      siteId: dsar.siteId,
      type: dsar.type,
      status: dsar.status,
      autoWithdrawalReceiptId: dsar.autoWithdrawalReceiptId
    }
  });

  return { dsar, autoWithdrawalReceipt };
}

export function evaluateDsarSlaStatus(dsar, nowMs = Date.now()) {
  const dueMs = Date.parse(dsar.dueAt);
  const remainingMs = dueMs - nowMs;
  const remainingHours = Number((remainingMs / 3600000).toFixed(1));
  if (dsar.status === 'fulfilled' || dsar.status === 'rejected') {
    const completedMs = Date.parse(dsar.fulfilledAt || dsar.updatedAt);
    return {
      slaState: completedMs <= dueMs ? 'met' : 'breached_fulfilled',
      remainingHours: 0,
      overdue: completedMs > dueMs
    };
  }
  if (remainingMs < 0) {
    return { slaState: 'overdue', remainingHours, overdue: true };
  }
  if (remainingHours <= 24) {
    return { slaState: 'at_risk', remainingHours, overdue: false };
  }
  return { slaState: 'on_track', remainingHours, overdue: false };
}

export function sanitizeDsarForPortal(dsar) {
  return {
    id: dsar.id,
    siteId: dsar.siteId,
    type: dsar.type,
    jurisdiction: dsar.jurisdiction,
    status: dsar.status,
    slaHours: dsar.slaHours,
    createdAt: dsar.createdAt,
    updatedAt: dsar.updatedAt,
    dueAt: dsar.dueAt,
    fulfilledAt: dsar.fulfilledAt,
    autoWithdrawalReceiptId: dsar.autoWithdrawalReceiptId,
    fulfillmentCertificate: dsar.fulfillmentCertificate,
    sla: evaluateDsarSlaStatus(dsar)
  };
}
