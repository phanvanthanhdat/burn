'use strict';

const { randomId, sanitizeObject } = require('./security');

const VALID_FRAMEWORK_STATUSES = new Set(['certified', 'audited', 'in_progress', 'planned', 'expired']);
const VALID_CONTROL_STATUSES = new Set(['passing', 'monitoring', 'remediating', 'exception']);

function daysBetween(fromIso, toIso) {
  const a = Date.parse(fromIso);
  const b = Date.parse(toIso);
  if (Number.isNaN(a) || Number.isNaN(b)) return null;
  return Math.floor((b - a) / 86400000);
}

function addDaysIso(baseIso, days) {
  const ms = Date.parse(baseIso || new Date().toISOString());
  if (Number.isNaN(ms)) return new Date(Date.now() + Number(days || 90) * 86400000).toISOString();
  return new Date(ms + Number(days || 90) * 86400000).toISOString();
}

function computeControlFreshness(control, nowIso = new Date().toISOString()) {
  const reviewCycleDays = Math.max(7, Number(control.reviewCycleDays) || 90);
  const lastTestedAt = control.lastTestedAt || control.updatedAt || control.createdAt || nowIso;
  const nextReviewDueAt = control.nextReviewDueAt || addDaysIso(lastTestedAt, reviewCycleDays);
  const daysUntilDue = daysBetween(nowIso, nextReviewDueAt);
  let freshness = 'fresh';
  if (daysUntilDue !== null && daysUntilDue < 0) freshness = 'stale';
  else if (daysUntilDue !== null && daysUntilDue <= 14) freshness = 'due_soon';
  return {
    reviewCycleDays,
    lastTestedAt,
    nextReviewDueAt,
    daysUntilDue,
    freshness
  };
}

function createFramework(state, workspaceId, input = {}) {
  const clean = sanitizeObject(input);
  const code = String(clean.code || '').trim().toUpperCase();
  const name = String(clean.name || '').trim();
  if (!code || !name) {
    throw Object.assign(new Error('Framework code and name are required'), { statusCode: 400, code: 'INVALID_FRAMEWORK' });
  }
  const status = VALID_FRAMEWORK_STATUSES.has(clean.status) ? clean.status : 'in_progress';
  const duplicate = (state.frameworks || []).find(
    (f) => f.workspaceId === workspaceId && f.code.toUpperCase() === code
  );
  if (duplicate) {
    throw Object.assign(new Error(`Framework ${code} already exists in workspace`), { statusCode: 409, code: 'FRAMEWORK_EXISTS' });
  }
  const now = new Date().toISOString();
  const fw = {
    id: randomId('fw'),
    workspaceId,
    code,
    name,
    version: String(clean.version || '').trim() || '2024',
    status,
    auditor: String(clean.auditor || '').trim() || null,
    certificateId: String(clean.certificateId || '').trim() || null,
    scope: String(clean.scope || '').trim() || 'Production SaaS Platform & Infrastructure',
    issuedAt: clean.issuedAt || null,
    expiresAt: clean.expiresAt || null,
    publicVisible: clean.publicVisible !== false,
    internalNotes: String(clean.internalNotes || '').trim(),
    createdAt: now,
    updatedAt: now
  };
  state.frameworks.push(fw);
  return fw;
}

function updateFramework(state, workspaceId, frameworkId, input = {}) {
  const fw = (state.frameworks || []).find((f) => f.id === frameworkId && f.workspaceId === workspaceId);
  if (!fw) {
    throw Object.assign(new Error('Framework not found'), { statusCode: 404, code: 'FRAMEWORK_NOT_FOUND' });
  }
  const clean = sanitizeObject(input);
  if (clean.name !== undefined) fw.name = String(clean.name).trim() || fw.name;
  if (clean.version !== undefined) fw.version = String(clean.version).trim();
  if (clean.status !== undefined) {
    if (!VALID_FRAMEWORK_STATUSES.has(clean.status)) {
      throw Object.assign(new Error('Invalid framework status'), { statusCode: 400, code: 'INVALID_STATUS' });
    }
    fw.status = clean.status;
  }
  if (clean.auditor !== undefined) fw.auditor = clean.auditor ? String(clean.auditor).trim() : null;
  if (clean.certificateId !== undefined) fw.certificateId = clean.certificateId ? String(clean.certificateId).trim() : null;
  if (clean.scope !== undefined) fw.scope = String(clean.scope).trim();
  if (clean.issuedAt !== undefined) fw.issuedAt = clean.issuedAt || null;
  if (clean.expiresAt !== undefined) fw.expiresAt = clean.expiresAt || null;
  if (clean.publicVisible !== undefined) fw.publicVisible = Boolean(clean.publicVisible);
  if (clean.internalNotes !== undefined) fw.internalNotes = String(clean.internalNotes || '').trim();
  fw.updatedAt = new Date().toISOString();
  return fw;
}

function createControl(state, workspaceId, input = {}) {
  const clean = sanitizeObject(input);
  const code = String(clean.code || '').trim().toUpperCase();
  const title = String(clean.title || '').trim();
  if (!code || !title) {
    throw Object.assign(new Error('Control code and title are required'), { statusCode: 400, code: 'INVALID_CONTROL' });
  }
  const status = VALID_CONTROL_STATUSES.has(clean.status) ? clean.status : 'passing';
  const now = new Date().toISOString();
  const reviewCycleDays = Math.max(7, Number(clean.reviewCycleDays) || 90);
  const lastTestedAt = clean.lastTestedAt || now;
  const control = {
    id: randomId('ctl'),
    workspaceId,
    code,
    title,
    category: String(clean.category || 'General Security').trim(),
    description: String(clean.description || '').trim(),
    status,
    frameworkCodes: Array.isArray(clean.frameworkCodes)
      ? clean.frameworkCodes.map((c) => String(c).trim().toUpperCase()).filter(Boolean)
      : [],
    criteriaRefs: Array.isArray(clean.criteriaRefs)
      ? clean.criteriaRefs.map((r) => String(r).trim()).filter(Boolean)
      : [],
    owner: String(clean.owner || 'Security Engineering').trim(),
    reviewCycleDays,
    lastTestedAt,
    nextReviewDueAt: clean.nextReviewDueAt || addDaysIso(lastTestedAt, reviewCycleDays),
    publicVisible: clean.publicVisible !== false,
    internalRemediationNote: String(clean.internalRemediationNote || '').trim(),
    createdAt: now,
    updatedAt: now
  };
  state.controls.push(control);
  return enrichControl(control);
}

function updateControl(state, workspaceId, controlId, input = {}) {
  const ctl = (state.controls || []).find((c) => c.id === controlId && c.workspaceId === workspaceId);
  if (!ctl) {
    throw Object.assign(new Error('Control not found'), { statusCode: 404, code: 'CONTROL_NOT_FOUND' });
  }
  const clean = sanitizeObject(input);
  if (clean.title !== undefined) ctl.title = String(clean.title).trim() || ctl.title;
  if (clean.category !== undefined) ctl.category = String(clean.category).trim() || ctl.category;
  if (clean.description !== undefined) ctl.description = String(clean.description).trim();
  if (clean.status !== undefined) {
    if (!VALID_CONTROL_STATUSES.has(clean.status)) {
      throw Object.assign(new Error('Invalid control status'), { statusCode: 400, code: 'INVALID_STATUS' });
    }
    ctl.status = clean.status;
  }
  if (Array.isArray(clean.frameworkCodes)) {
    ctl.frameworkCodes = clean.frameworkCodes.map((c) => String(c).trim().toUpperCase()).filter(Boolean);
  }
  if (Array.isArray(clean.criteriaRefs)) {
    ctl.criteriaRefs = clean.criteriaRefs.map((r) => String(r).trim()).filter(Boolean);
  }
  if (clean.owner !== undefined) ctl.owner = String(clean.owner).trim();
  if (clean.reviewCycleDays !== undefined) ctl.reviewCycleDays = Math.max(7, Number(clean.reviewCycleDays) || 90);
  if (clean.lastTestedAt !== undefined) {
    ctl.lastTestedAt = clean.lastTestedAt;
    ctl.nextReviewDueAt = clean.nextReviewDueAt || addDaysIso(ctl.lastTestedAt, ctl.reviewCycleDays);
  } else if (clean.nextReviewDueAt !== undefined) {
    ctl.nextReviewDueAt = clean.nextReviewDueAt;
  }
  if (clean.publicVisible !== undefined) ctl.publicVisible = Boolean(clean.publicVisible);
  if (clean.internalRemediationNote !== undefined) {
    ctl.internalRemediationNote = String(clean.internalRemediationNote || '').trim();
  }
  ctl.updatedAt = new Date().toISOString();
  return enrichControl(ctl);
}

function enrichControl(control, nowIso = new Date().toISOString()) {
  const freshness = computeControlFreshness(control, nowIso);
  return {
    ...control,
    ...freshness
  };
}

function toPublicFramework(fw, nowIso = new Date().toISOString()) {
  const daysToExpiry = fw.expiresAt ? daysBetween(nowIso, fw.expiresAt) : null;
  return {
    id: fw.id,
    code: fw.code,
    name: fw.name,
    version: fw.version,
    status: daysToExpiry !== null && daysToExpiry < 0 && fw.status === 'certified' ? 'expired' : fw.status,
    auditor: fw.auditor,
    certificateId: fw.certificateId,
    scope: fw.scope,
    issuedAt: fw.issuedAt,
    expiresAt: fw.expiresAt
  };
}

function toPublicControl(control, nowIso = new Date().toISOString()) {
  const enriched = enrichControl(control, nowIso);
  return {
    id: enriched.id,
    code: enriched.code,
    title: enriched.title,
    category: enriched.category,
    description: enriched.description,
    status: enriched.status,
    frameworkCodes: enriched.frameworkCodes,
    criteriaRefs: enriched.criteriaRefs,
    lastTestedAt: enriched.lastTestedAt,
    freshness: enriched.freshness
  };
}

function computeCompliancePosture(state, workspaceId, nowIso = new Date().toISOString()) {
  const frameworks = (state.frameworks || []).filter((f) => f.workspaceId === workspaceId);
  const controls = (state.controls || []).filter((c) => c.workspaceId === workspaceId).map((c) => enrichControl(c, nowIso));

  const totalControls = controls.length;
  const passingCount = controls.filter((c) => c.status === 'passing').length;
  const monitoringCount = controls.filter((c) => c.status === 'monitoring').length;
  const remediatingCount = controls.filter((c) => c.status === 'remediating').length;
  const exceptionCount = controls.filter((c) => c.status === 'exception').length;
  const staleCount = controls.filter((c) => c.freshness === 'stale').length;
  const dueSoonCount = controls.filter((c) => c.freshness === 'due_soon').length;

  let postureScore = 100;
  if (totalControls > 0) {
    const weightedPoints = controls.reduce((acc, c) => {
      let base = 100;
      if (c.status === 'monitoring') base = 85;
      else if (c.status === 'remediating') base = 50;
      else if (c.status === 'exception') base = 65;
      if (c.freshness === 'stale') base = Math.max(0, base - 15);
      else if (c.freshness === 'due_soon') base = Math.max(0, base - 5);
      return acc + base;
    }, 0);
    postureScore = Math.round(weightedPoints / totalControls);
  }

  const expiringFrameworks = [];
  const expiredFrameworks = [];
  const frameworkBreakdown = frameworks.map((fw) => {
    const mapped = controls.filter((c) => c.frameworkCodes.includes(fw.code));
    const mappedPassing = mapped.filter((c) => c.status === 'passing').length;
    const daysToExpiry = fw.expiresAt ? daysBetween(nowIso, fw.expiresAt) : null;
    const effectiveStatus = daysToExpiry !== null && daysToExpiry < 0 && fw.status === 'certified' ? 'expired' : fw.status;
    if (daysToExpiry !== null && daysToExpiry < 0) {
      expiredFrameworks.push({ id: fw.id, code: fw.code, name: fw.name, expiresAt: fw.expiresAt, daysOverdue: Math.abs(daysToExpiry) });
    } else if (daysToExpiry !== null && daysToExpiry <= 30) {
      expiringFrameworks.push({ id: fw.id, code: fw.code, name: fw.name, expiresAt: fw.expiresAt, daysRemaining: daysToExpiry });
    }
    return {
      id: fw.id,
      code: fw.code,
      name: fw.name,
      status: effectiveStatus,
      auditor: fw.auditor,
      expiresAt: fw.expiresAt,
      daysToExpiry,
      mappedControls: mapped.length,
      passingControls: mappedPassing,
      readinessPct: mapped.length > 0 ? Math.round((mappedPassing / mapped.length) * 100) : (effectiveStatus === 'certified' ? 100 : 0)
    };
  });

  const categories = {};
  for (const c of controls) {
    if (!categories[c.category]) {
      categories[c.category] = { category: c.category, total: 0, passing: 0, stale: 0 };
    }
    categories[c.category].total += 1;
    if (c.status === 'passing') categories[c.category].passing += 1;
    if (c.freshness === 'stale') categories[c.category].stale += 1;
  }

  return {
    postureScore,
    grade: postureScore >= 92 ? 'A+' : postureScore >= 85 ? 'A' : postureScore >= 75 ? 'B' : postureScore >= 60 ? 'C' : 'D',
    totalFrameworks: frameworks.length,
    certifiedFrameworks: frameworkBreakdown.filter((f) => f.status === 'certified' || f.status === 'audited').length,
    totalControls,
    passingCount,
    monitoringCount,
    remediatingCount,
    exceptionCount,
    staleCount,
    dueSoonCount,
    passRatePct: totalControls > 0 ? Math.round((passingCount / totalControls) * 100) : 100,
    expiringFrameworks,
    expiredFrameworks,
    frameworkBreakdown,
    categorySummary: Object.values(categories)
  };
}

function runFreshnessSweep(state, workspaceId, nowIso = new Date().toISOString(), cooldownHours = 24) {
  const posture = computeCompliancePosture(state, workspaceId, nowIso);
  const controls = (state.controls || []).filter((c) => c.workspaceId === workspaceId).map((c) => enrichControl(c, nowIso));
  const docs = (state.documents || []).filter((d) => d.workspaceId === workspaceId && d.status === 'active');

  if (!state.alertCooldowns) state.alertCooldowns = {};
  const nowMs = Date.parse(nowIso);
  const cooldownMs = Math.max(1, Number(cooldownHours) || 24) * 3600 * 1000;
  const alerts = [];

  const maybeTrigger = (key, alertObj) => {
    const lastMs = state.alertCooldowns[key] ? Date.parse(state.alertCooldowns[key]) : 0;
    if (lastMs && nowMs - lastMs < cooldownMs) {
      return;
    }
    state.alertCooldowns[key] = nowIso;
    alerts.push(alertObj);
  };

  for (const ctl of controls) {
    if (ctl.freshness === 'stale') {
      maybeTrigger(`stale_ctl:${workspaceId}:${ctl.id}`, {
        type: 'control.evidence_stale',
        severity: 'high',
        resourceId: ctl.id,
        code: ctl.code,
        title: ctl.title,
        nextReviewDueAt: ctl.nextReviewDueAt,
        daysOverdue: Math.abs(ctl.daysUntilDue || 0)
      });
    }
  }

  for (const fw of posture.expiringFrameworks) {
    maybeTrigger(`expiring_fw:${workspaceId}:${fw.id}`, {
      type: 'framework.expiring_soon',
      severity: 'medium',
      resourceId: fw.id,
      code: fw.code,
      name: fw.name,
      expiresAt: fw.expiresAt,
      daysRemaining: fw.daysRemaining
    });
  }

  for (const fw of posture.expiredFrameworks) {
    maybeTrigger(`expired_fw:${workspaceId}:${fw.id}`, {
      type: 'framework.expired',
      severity: 'critical',
      resourceId: fw.id,
      code: fw.code,
      name: fw.name,
      expiresAt: fw.expiresAt,
      daysOverdue: fw.daysOverdue
    });
  }

  for (const doc of docs) {
    if (doc.expiresAt) {
      const rem = daysBetween(nowIso, doc.expiresAt);
      if (rem !== null && rem <= 30) {
        maybeTrigger(`expiring_doc:${workspaceId}:${doc.id}`, {
          type: rem < 0 ? 'document.expired' : 'document.expiring_soon',
          severity: rem < 0 ? 'high' : 'medium',
          resourceId: doc.id,
          title: doc.title,
          expiresAt: doc.expiresAt,
          daysRemaining: rem
        });
      }
    }
  }

  return {
    checkedAt: nowIso,
    postureScore: posture.postureScore,
    staleControlsCount: posture.staleCount,
    expiringFrameworksCount: posture.expiringFrameworks.length,
    expiredFrameworksCount: posture.expiredFrameworks.length,
    alertsTriggered: alerts
  };
}

module.exports = {
  VALID_FRAMEWORK_STATUSES,
  VALID_CONTROL_STATUSES,
  computeControlFreshness,
  createFramework,
  updateFramework,
  createControl,
  updateControl,
  enrichControl,
  toPublicFramework,
  toPublicControl,
  computeCompliancePosture,
  runFreshnessSweep
};
