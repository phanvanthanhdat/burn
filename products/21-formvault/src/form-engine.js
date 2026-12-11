import crypto from 'node:crypto';
import {
  randomId,
  sha256Hex,
  encryptVaultValue,
  decryptVaultValue,
  maskPiiPreview,
  appendAuditEntry,
  assertSafeWebhookUrl,
  isOriginAllowed
} from './security.js';
import { normalizeFieldSchema, validateAndNormalizePayload } from './schema-engine.js';
import { defaultSpamConfig, evaluateSpamShield } from './spam-shield.js';
import { normalizeWorkflowRule, runWorkflowEvaluation } from './workflow-engine.js';

export const LEAD_STATUSES = Object.freeze(['new', 'contacted', 'qualified', 'won', 'lost', 'archived']);

export function createForm(state, body, { actor = 'admin', ip = null } = {}) {
  const name = String(body.name || '').trim();
  if (!name) {
    const err = new Error('Form name is required');
    err.statusCode = 400;
    err.code = 'FORM_NAME_REQUIRED';
    throw err;
  }
  const fields = normalizeFieldSchema(body.fields || []);
  let redirectUrl = null;
  if (body.redirectUrl) {
    redirectUrl = assertSafeWebhookUrl(body.redirectUrl, { allowPrivate: true });
  }
  const form = {
    id: randomId('frm', 6),
    formKey: `fv_${crypto.randomBytes(10).toString('hex')}`,
    name: name.slice(0, 120),
    clientName: String(body.clientName || 'Internal').trim().slice(0, 100),
    description: String(body.description || '').trim().slice(0, 400),
    status: body.status === 'paused' ? 'paused' : 'active',
    fields,
    allowExtraFields: body.allowExtraFields !== false,
    allowedOrigins: Array.isArray(body.allowedOrigins)
      ? body.allowedOrigins.map((o) => String(o).trim()).filter(Boolean)
      : [],
    redirectUrl,
    thankYouMessage: String(body.thankYouMessage || 'Thank you! Your submission has been securely received.').slice(0, 400),
    retentionDays: Math.max(1, Math.min(Number(body.retentionDays) || 365, 3650)),
    spamConfig: { ...defaultSpamConfig(), ...(body.spamConfig || {}) },
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    createdBy: actor
  };
  if (!Array.isArray(state.forms)) state.forms = [];
  state.forms.unshift(form);
  appendAuditEntry(state, {
    action: 'form.created',
    actor,
    formId: form.id,
    targetId: form.id,
    ip,
    details: { name: form.name, clientName: form.clientName, fieldCount: form.fields.length }
  });
  return form;
}

export function updateForm(state, formId, body, { actor = 'admin', ip = null } = {}) {
  const form = (state.forms || []).find((f) => f.id === formId);
  if (!form) {
    const err = new Error('Form not found');
    err.statusCode = 404;
    err.code = 'FORM_NOT_FOUND';
    throw err;
  }
  if (body.name !== undefined) form.name = String(body.name).trim().slice(0, 120) || form.name;
  if (body.clientName !== undefined) form.clientName = String(body.clientName).trim().slice(0, 100);
  if (body.description !== undefined) form.description = String(body.description).trim().slice(0, 400);
  if (body.status !== undefined && ['active', 'paused', 'archived'].includes(body.status)) form.status = body.status;
  if (Array.isArray(body.fields)) form.fields = normalizeFieldSchema(body.fields);
  if (body.allowExtraFields !== undefined) form.allowExtraFields = Boolean(body.allowExtraFields);
  if (Array.isArray(body.allowedOrigins)) {
    form.allowedOrigins = body.allowedOrigins.map((o) => String(o).trim()).filter(Boolean);
  }
  if (body.redirectUrl !== undefined) {
    form.redirectUrl = body.redirectUrl ? assertSafeWebhookUrl(body.redirectUrl, { allowPrivate: true }) : null;
  }
  if (body.thankYouMessage !== undefined) form.thankYouMessage = String(body.thankYouMessage).slice(0, 400);
  if (body.retentionDays !== undefined) {
    form.retentionDays = Math.max(1, Math.min(Number(body.retentionDays) || 365, 3650));
  }
  if (body.spamConfig && typeof body.spamConfig === 'object') {
    form.spamConfig = { ...form.spamConfig, ...body.spamConfig };
  }
  form.updatedAt = new Date().toISOString();
  appendAuditEntry(state, {
    action: 'form.updated',
    actor,
    formId: form.id,
    targetId: form.id,
    ip,
    details: { name: form.name, status: form.status }
  });
  return form;
}

export function ingestSubmission(
  state,
  form,
  rawPayload,
  { masterSecret, ip = '0.0.0.0', origin = null, referrer = null, pageUrl = null, userAgent = '', rateTracker, recentHashes, nowMs = Date.now() }
) {
  if (form.status !== 'active') {
    const err = new Error(`Form "${form.name}" is currently ${form.status}`);
    err.statusCode = 403;
    err.code = 'FORM_NOT_ACTIVE';
    throw err;
  }
  if (origin && !isOriginAllowed(origin, form.allowedOrigins)) {
    const err = new Error(`Origin "${origin}" is not allowed for this form`);
    err.statusCode = 403;
    err.code = 'ORIGIN_FORBIDDEN';
    throw err;
  }

  const validated = validateAndNormalizePayload(rawPayload, form);
  if (!validated.valid) {
    const err = new Error('Form validation failed');
    err.statusCode = 422;
    err.code = 'VALIDATION_FAILED';
    err.details = validated.errors;
    throw err;
  }

  const spam = evaluateSpamShield({
    rawPayload,
    normalizedData: validated.data,
    form,
    ip,
    masterSecret,
    rateTracker,
    recentHashes,
    nowMs
  });

  if (spam.verdict === 'blocked') {
    appendAuditEntry(state, {
      action: 'submission.blocked',
      actor: 'public_ingest',
      formId: form.id,
      ip,
      details: { score: spam.score, reasons: spam.reasons.map((r) => r.rule), rateLimited: spam.rateLimited }
    });
    const err = new Error(spam.rateLimited ? 'Too many submissions, please try again later' : 'Submission blocked by Anti-Spam Shield');
    err.statusCode = spam.rateLimited ? 429 : 403;
    err.code = spam.rateLimited ? 'RATE_LIMITED' : 'SPAM_BLOCKED';
    err.spam = spam;
    throw err;
  }

  const subId = randomId('sub', 7);
  const piiSet = new Set(validated.piiFieldNames);
  const fieldTypes = new Map((form.fields || []).map((f) => [f.name, f.type]));

  // Encrypt PII fields with AES-256-GCM bound to formId:subId:fieldName AAD
  const publicData = {};
  const encryptedPii = {};
  const piiPreview = {};
  for (const [k, v] of Object.entries(validated.data)) {
    if (piiSet.has(k)) {
      encryptedPii[k] = encryptVaultValue(state, masterSecret, v, `${form.id}:${subId}:${k}`);
      piiPreview[k] = maskPiiPreview(fieldTypes.get(k) || 'text', v);
    } else {
      publicData[k] = v;
    }
  }

  // Run conditional workflows ONLY for clean submissions
  let workflowResult = { matchedRules: [], tags: [], assignee: null, statusOverride: null, webhookIds: [], autoReplies: [] };
  if (spam.verdict === 'clean') {
    workflowResult = runWorkflowEvaluation(state.workflowRules || [], form.id, validated.data, validated.utm);
    for (const mr of workflowResult.matchedRules) {
      const ruleObj = (state.workflowRules || []).find((r) => r.id === mr.id);
      if (ruleObj) ruleObj.hitCount = (ruleObj.hitCount || 0) + 1;
    }
  }

  const createdAtIso = new Date(nowMs).toISOString();
  const expiresAtIso = new Date(nowMs + (form.retentionDays || 365) * 86400 * 1000).toISOString();

  const submission = {
    id: subId,
    formId: form.id,
    formName: form.name,
    status: workflowResult.statusOverride && LEAD_STATUSES.includes(workflowResult.statusOverride)
      ? workflowResult.statusOverride
      : 'new',
    spamVerdict: spam.verdict,
    spamScore: spam.score,
    spamReasons: spam.reasons,
    honeypotTripped: spam.honeypotTripped,
    publicData,
    encryptedPii,
    piiPreview,
    piiShredded: false,
    piiShreddedAt: null,
    utm: validated.utm,
    referrer: referrer || rawPayload._referrer || null,
    pageUrl: pageUrl || rawPayload._pageUrl || null,
    ipHash: sha256Hex(ip || 'unknown').slice(0, 16),
    userAgent: String(userAgent || '').slice(0, 200),
    tags: workflowResult.tags,
    assignee: workflowResult.assignee,
    matchedWorkflows: workflowResult.matchedRules,
    autoReplies: workflowResult.autoReplies,
    internalNotes: [],
    createdAt: createdAtIso,
    updatedAt: createdAtIso,
    expiresAt: expiresAtIso
  };

  if (!Array.isArray(state.submissions)) state.submissions = [];
  state.submissions.unshift(submission);

  appendAuditEntry(state, {
    action: spam.verdict === 'quarantined' ? 'submission.spam_quarantined' : 'submission.created',
    actor: 'public_ingest',
    formId: form.id,
    targetId: subId,
    ip,
    details: {
      verdict: spam.verdict,
      spamScore: spam.score,
      encryptedFieldCount: Object.keys(encryptedPii).length,
      matchedWorkflows: workflowResult.matchedRules.map((m) => m.id)
    }
  });

  return {
    submission,
    decryptedData: validated.data,
    workflowResult,
    silentFakeSuccess: Boolean(spam.honeypotTripped && form.spamConfig?.silentHoneypot)
  };
}

export function hydrateSubmission(state, submission, { masterSecret, decryptPii = false, forClientPortal = false } = {}) {
  const mergedData = { ...(submission.publicData || {}) };
  if (submission.piiShredded) {
    for (const k of Object.keys(submission.piiPreview || {})) {
      mergedData[k] = '[ERASED]';
    }
  } else if (decryptPii) {
    for (const [k, env] of Object.entries(submission.encryptedPii || {})) {
      mergedData[k] = decryptVaultValue(state, masterSecret, env, `${submission.formId}:${submission.id}:${k}`);
    }
  } else {
    for (const [k, masked] of Object.entries(submission.piiPreview || {})) {
      mergedData[k] = masked;
    }
  }

  const base = {
    id: submission.id,
    formId: submission.formId,
    formName: submission.formName,
    status: submission.status,
    data: mergedData,
    piiEncryptedFields: Object.keys(submission.encryptedPii || {}),
    piiDecrypted: Boolean(decryptPii && !submission.piiShredded),
    piiShredded: Boolean(submission.piiShredded),
    utm: submission.utm || {},
    tags: submission.tags || [],
    assignee: submission.assignee || null,
    createdAt: submission.createdAt,
    updatedAt: submission.updatedAt
  };

  if (forClientPortal) {
    // Zero-leakage client portal view: strips internalNotes, ipHash, spam internals, vault ciphertexts
    return base;
  }

  return {
    ...base,
    spamVerdict: submission.spamVerdict,
    spamScore: submission.spamScore,
    spamReasons: submission.spamReasons || [],
    honeypotTripped: Boolean(submission.honeypotTripped),
    referrer: submission.referrer,
    pageUrl: submission.pageUrl,
    ipHash: submission.ipHash,
    userAgent: submission.userAgent,
    matchedWorkflows: submission.matchedWorkflows || [],
    autoReplies: submission.autoReplies || [],
    internalNotes: submission.internalNotes || [],
    expiresAt: submission.expiresAt
  };
}

export function updateSubmissionCrm(state, submissionId, body, { actor = 'admin', ip = null, allowInternalNotes = true } = {}) {
  const sub = (state.submissions || []).find((s) => s.id === submissionId);
  if (!sub) {
    const err = new Error('Submission not found');
    err.statusCode = 404;
    err.code = 'SUBMISSION_NOT_FOUND';
    throw err;
  }
  const prevStatus = sub.status;
  if (body.status !== undefined) {
    if (!LEAD_STATUSES.includes(body.status)) {
      const err = new Error(`Invalid status: ${body.status}`);
      err.statusCode = 400;
      err.code = 'INVALID_STATUS';
      throw err;
    }
    sub.status = body.status;
  }
  if (body.assignee !== undefined && allowInternalNotes) {
    sub.assignee = body.assignee ? String(body.assignee).trim().slice(0, 120) : null;
  }
  if (Array.isArray(body.tags) && allowInternalNotes) {
    sub.tags = [...new Set(body.tags.map((t) => String(t).trim().slice(0, 40)).filter(Boolean))];
  }
  if (body.note && allowInternalNotes) {
    if (!Array.isArray(sub.internalNotes)) sub.internalNotes = [];
    sub.internalNotes.unshift({
      id: randomId('note', 5),
      author: actor,
      text: String(body.note).trim().slice(0, 2000),
      createdAt: new Date().toISOString()
    });
  }
  sub.updatedAt = new Date().toISOString();
  appendAuditEntry(state, {
    action: 'submission.updated',
    actor,
    formId: sub.formId,
    targetId: sub.id,
    ip,
    details: { prevStatus, status: sub.status, assignee: sub.assignee }
  });
  return sub;
}

export function reclassifySpamVerdict(state, submissionId, targetVerdict, { masterSecret, actor = 'admin', ip = null } = {}) {
  if (!['clean', 'quarantined'].includes(targetVerdict)) {
    const err = new Error('Target verdict must be "clean" or "quarantined"');
    err.statusCode = 400;
    err.code = 'INVALID_VERDICT';
    throw err;
  }
  const sub = (state.submissions || []).find((s) => s.id === submissionId);
  if (!sub) {
    const err = new Error('Submission not found');
    err.statusCode = 404;
    err.code = 'SUBMISSION_NOT_FOUND';
    throw err;
  }
  const prev = sub.spamVerdict;
  sub.spamVerdict = targetVerdict;
  sub.updatedAt = new Date().toISOString();

  let workflowResult = null;
  if (prev === 'quarantined' && targetVerdict === 'clean' && !sub.piiShredded) {
    const hydrated = hydrateSubmission(state, sub, { masterSecret, decryptPii: true });
    workflowResult = runWorkflowEvaluation(state.workflowRules || [], sub.formId, hydrated.data, sub.utm || {});
    sub.tags = [...new Set([...(sub.tags || []), ...workflowResult.tags])];
    if (workflowResult.assignee && !sub.assignee) sub.assignee = workflowResult.assignee;
    if (workflowResult.statusOverride && sub.status === 'new') sub.status = workflowResult.statusOverride;
    sub.matchedWorkflows = workflowResult.matchedRules;
    if (workflowResult.autoReplies.length > 0) {
      sub.autoReplies = [...(sub.autoReplies || []), ...workflowResult.autoReplies];
    }
  }

  appendAuditEntry(state, {
    action: targetVerdict === 'clean' ? 'submission.marked_ham' : 'submission.marked_spam',
    actor,
    formId: sub.formId,
    targetId: sub.id,
    ip,
    details: { previousVerdict: prev, newVerdict: targetVerdict }
  });

  return { submission: sub, workflowResult };
}

export function shredSubmissionPii(state, submissionId, { reason = 'gdpr_erasure', actor = 'admin', ip = null } = {}) {
  const sub = (state.submissions || []).find((s) => s.id === submissionId);
  if (!sub) {
    const err = new Error('Submission not found');
    err.statusCode = 404;
    err.code = 'SUBMISSION_NOT_FOUND';
    throw err;
  }
  const erasedFields = Object.keys(sub.encryptedPii || {});
  sub.encryptedPii = {};
  for (const k of Object.keys(sub.piiPreview || {})) {
    sub.piiPreview[k] = '[ERASED]';
  }
  sub.piiShredded = true;
  sub.piiShreddedAt = new Date().toISOString();
  sub.updatedAt = sub.piiShreddedAt;

  appendAuditEntry(state, {
    action: 'submission.pii_shredded',
    actor,
    formId: sub.formId,
    targetId: sub.id,
    ip,
    details: { reason, erasedFields }
  });
  return { submissionId: sub.id, erasedFields, shreddedAt: sub.piiShreddedAt };
}

export function runRetentionSweep(state, nowMs = Date.now(), { actor = 'system' } = {}) {
  let shreddedCount = 0;
  const shreddedIds = [];
  for (const sub of state.submissions || []) {
    if (sub.piiShredded) continue;
    if (sub.expiresAt && Date.parse(sub.expiresAt) <= nowMs) {
      sub.encryptedPii = {};
      for (const k of Object.keys(sub.piiPreview || {})) {
        sub.piiPreview[k] = '[EXPIRED_ERASED]';
      }
      sub.piiShredded = true;
      sub.piiShreddedAt = new Date(nowMs).toISOString();
      shreddedCount += 1;
      shreddedIds.push(sub.id);
    }
  }
  if (shreddedCount > 0) {
    appendAuditEntry(state, {
      action: 'maintenance.retention_sweep',
      actor,
      details: { shreddedCount, shreddedIds }
    });
  }
  return { sweptAt: new Date(nowMs).toISOString(), shreddedCount, shreddedIds };
}

export function createWorkflowRule(state, body, { actor = 'admin', ip = null } = {}) {
  if (body.formId && !(state.forms || []).some((f) => f.id === body.formId)) {
    const err = new Error('Target form not found');
    err.statusCode = 404;
    err.code = 'FORM_NOT_FOUND';
    throw err;
  }
  const rule = normalizeWorkflowRule(body, body.formId || null);
  if (!Array.isArray(state.workflowRules)) state.workflowRules = [];
  state.workflowRules.unshift(rule);
  appendAuditEntry(state, {
    action: 'workflow.created',
    actor,
    formId: rule.formId,
    targetId: rule.id,
    ip,
    details: { name: rule.name, conditionCount: rule.conditions.length, actionCount: rule.actions.length }
  });
  return rule;
}

export function deleteWorkflowRule(state, ruleId, { actor = 'admin', ip = null } = {}) {
  const idx = (state.workflowRules || []).findIndex((r) => r.id === ruleId);
  if (idx === -1) {
    const err = new Error('Workflow rule not found');
    err.statusCode = 404;
    err.code = 'RULE_NOT_FOUND';
    throw err;
  }
  const [removed] = state.workflowRules.splice(idx, 1);
  appendAuditEntry(state, {
    action: 'workflow.deleted',
    actor,
    formId: removed.formId,
    targetId: removed.id,
    ip,
    details: { name: removed.name }
  });
  return removed;
}

export function computeAnalyticsOverview(state, allowedFormIds = null) {
  const forms = (state.forms || []).filter(
    (f) => !Array.isArray(allowedFormIds) || allowedFormIds.length === 0 || allowedFormIds.includes(f.id)
  );
  const allowedSet = new Set(forms.map((f) => f.id));
  const subs = (state.submissions || []).filter((s) => allowedSet.has(s.formId));

  const cleanSubs = subs.filter((s) => s.spamVerdict === 'clean');
  const quarantinedSubs = subs.filter((s) => s.spamVerdict === 'quarantined');
  const funnel = { new: 0, contacted: 0, qualified: 0, won: 0, lost: 0, archived: 0 };
  const utmSources = {};
  let totalSpamScore = 0;

  for (const s of subs) {
    totalSpamScore += Number(s.spamScore || 0);
  }
  for (const s of cleanSubs) {
    if (funnel[s.status] !== undefined) funnel[s.status] += 1;
    const src = (s.utm && s.utm.source) || 'direct';
    utmSources[src] = (utmSources[src] || 0) + 1;
  }

  const perForm = forms.map((f) => {
    const fSubs = subs.filter((s) => s.formId === f.id);
    const fClean = fSubs.filter((s) => s.spamVerdict === 'clean').length;
    const fSpam = fSubs.filter((s) => s.spamVerdict === 'quarantined').length;
    const fWon = fSubs.filter((s) => s.spamVerdict === 'clean' && s.status === 'won').length;
    return {
      formId: f.id,
      formKey: f.formKey,
      name: f.name,
      clientName: f.clientName,
      status: f.status,
      total: fSubs.length,
      clean: fClean,
      quarantined: fSpam,
      won: fWon
    };
  });

  const activeKey = (state.vaultKeys || []).find((k) => k.status === 'active');
  return {
    totals: {
      forms: forms.length,
      activeForms: forms.filter((f) => f.status === 'active').length,
      submissions: subs.length,
      cleanLeads: cleanSubs.length,
      quarantinedSpam: quarantinedSubs.length,
      piiShredded: subs.filter((s) => s.piiShredded).length,
      spamBlockRatePct: subs.length > 0 ? Number(((quarantinedSubs.length / subs.length) * 100).toFixed(1)) : 0,
      avgSpamScore: subs.length > 0 ? Number((totalSpamScore / subs.length).toFixed(1)) : 0,
      workflowRules: (state.workflowRules || []).filter((r) => r.enabled).length,
      webhooks: (state.webhooks || []).filter((w) => w.enabled).length,
      activeVaultKeyVersion: activeKey ? activeKey.version : 1
    },
    funnel,
    utmSources,
    perForm
  };
}
