'use strict';

const {
  randomId,
  sha256Hex,
  sanitizeObject,
  signEd25519Certificate
} = require('./security');
const {
  employeeMatchesAudience,
  getPublishedVersion,
  evaluateQuiz,
  getPolicyReviewRadar
} = require('./policy-engine');

const VALID_CAMPAIGN_TYPES = new Set(['ANNUAL_REATTESTATION', 'ONBOARDING', 'POLICY_UPDATE', 'AD_HOC']);

function getActiveEd25519Key(state) {
  const keys = state.signingKeys || [];
  const active = keys.find((k) => k.kid === state.activeSigningKid) || keys[0];
  if (!active) throw new Error('No active Ed25519 signing key configured');
  return active;
}

function upsertEmployee(state, input) {
  const clean = sanitizeObject(input || {});
  const email = String(clean.email || '').trim().toLowerCase();
  if (!email || !email.includes('@')) {
    throw new Error('Valid employee email is required');
  }
  const nowIso = new Date().toISOString();
  const existing = (state.employees || []).find((e) => e.email === email);
  const status = String(clean.status || existing?.status || 'ACTIVE').toUpperCase();
  if (!['ACTIVE', 'ONBOARDING', 'TERMINATED'].includes(status)) {
    throw new Error(`Invalid employee status: ${status}`);
  }

  if (existing) {
    if (clean.fullName) existing.fullName = String(clean.fullName).trim();
    if (clean.department) existing.department = String(clean.department).trim();
    if (clean.roleTitle) existing.roleTitle = String(clean.roleTitle).trim();
    if (clean.employmentType) existing.employmentType = String(clean.employmentType).toUpperCase();
    if (clean.location) existing.location = String(clean.location).trim();
    if (clean.managerEmail !== undefined) {
      existing.managerEmail = clean.managerEmail ? String(clean.managerEmail).trim().toLowerCase() : null;
    }
    existing.status = status;
    if (status === 'TERMINATED' && !existing.terminatedAt) {
      existing.terminatedAt = nowIso;
    }
    existing.updatedAt = nowIso;
    return { employee: existing, created: false };
  }

  const employee = {
    id: randomId('emp'),
    email,
    fullName: String(clean.fullName || email.split('@')[0]).trim(),
    department: String(clean.department || 'Engineering').trim(),
    roleTitle: String(clean.roleTitle || 'Staff Member').trim(),
    employmentType: String(clean.employmentType || 'FULL_TIME').toUpperCase(),
    location: String(clean.location || 'US-Remote').trim(),
    managerEmail: clean.managerEmail ? String(clean.managerEmail).trim().toLowerCase() : null,
    status,
    hireDate: clean.hireDate ? new Date(clean.hireDate).toISOString() : nowIso,
    terminatedAt: status === 'TERMINATED' ? nowIso : null,
    createdAt: nowIso,
    updatedAt: nowIso
  };
  state.employees.push(employee);
  return { employee, created: true };
}

function createCampaign(state, input, actor) {
  const clean = sanitizeObject(input || {});
  const name = String(clean.name || '').trim();
  if (!name) throw new Error('Campaign name is required');
  const type = String(clean.type || 'ANNUAL_REATTESTATION').toUpperCase();
  if (!VALID_CAMPAIGN_TYPES.has(type)) {
    throw new Error(`Invalid campaign type: ${type}`);
  }
  const dueAt = clean.dueAt
    ? new Date(clean.dueAt).toISOString()
    : new Date(Date.now() + 14 * 86400000).toISOString();
  const reuseValidReceipts = Boolean(clean.reuseValidReceipts);

  const requestedPolicyIds = Array.isArray(clean.policyIds) && clean.policyIds.length > 0
    ? clean.policyIds
    : null;

  const targetPolicies = (state.policies || []).filter((p) => {
    if (p.status !== 'PUBLISHED' || !p.currentVersion) return false;
    if (requestedPolicyIds) {
      return requestedPolicyIds.includes(p.id) || requestedPolicyIds.includes(p.slug);
    }
    if (type === 'ONBOARDING') return p.mandatoryForOnboarding !== false;
    return true;
  });

  if (targetPolicies.length === 0) {
    throw new Error('No published policies matched for this campaign');
  }

  const requestedEmails = Array.isArray(clean.employeeEmails) && clean.employeeEmails.length > 0
    ? new Set(clean.employeeEmails.map((e) => String(e).trim().toLowerCase()))
    : null;
  const departmentFilter = Array.isArray(clean.departments) && clean.departments.length > 0
    ? new Set(clean.departments.map((d) => String(d).trim()))
    : null;

  const candidateEmployees = (state.employees || []).filter((e) => {
    if (e.status === 'TERMINATED') return false;
    if (requestedEmails && !requestedEmails.has(e.email)) return false;
    if (departmentFilter && !departmentFilter.has(e.department)) return false;
    return true;
  });

  if (candidateEmployees.length === 0) {
    throw new Error('No active employees matched for this campaign');
  }

  const nowIso = new Date().toISOString();
  const campaign = {
    id: randomId('cmp'),
    name,
    type,
    description: String(clean.description || '').trim(),
    status: 'ACTIVE',
    dueAt,
    policyIds: targetPolicies.map((p) => p.id),
    reuseValidReceipts,
    createdBy: actor || 'admin',
    createdAt: nowIso,
    closedAt: null,
    certificate: null,
    certificateFingerprint: null
  };

  const createdAssignments = [];
  for (const policy of targetPolicies) {
    const ver = getPublishedVersion(policy);
    for (const emp of candidateEmployees) {
      if (!employeeMatchesAudience(emp, policy.audience)) continue;

      let existingReceipt = null;
      if (reuseValidReceipts) {
        existingReceipt = (state.receipts || []).find(
          (r) => r.employeeEmail === emp.email
            && r.policyId === policy.id
            && r.policyVersion === ver.version
            && r.contentSha256 === ver.contentSha256
        );
      }

      const assignment = {
        id: randomId('asg'),
        campaignId: campaign.id,
        employeeId: emp.id,
        employeeEmail: emp.email,
        employeeName: emp.fullName,
        department: emp.department,
        policyId: policy.id,
        policySlug: policy.slug,
        policyTitle: policy.title,
        policyVersion: ver.version,
        contentSha256: ver.contentSha256,
        status: existingReceipt ? 'ACKNOWLEDGED' : 'PENDING',
        dueAt,
        createdAt: nowIso,
        acknowledgedAt: existingReceipt ? existingReceipt.acknowledgedAt : null,
        receiptId: existingReceipt ? existingReceipt.id : null,
        reusedReceipt: Boolean(existingReceipt),
        readSeconds: existingReceipt ? existingReceipt.readSeconds : 0,
        quizAttempts: 0,
        quizScorePct: existingReceipt ? existingReceipt.quizScorePct : null,
        rubberStampFlag: false,
        reminderCount: 0,
        lastRemindedAt: null
      };
      state.assignments.push(assignment);
      createdAssignments.push(assignment);
    }
  }

  if (createdAssignments.length === 0) {
    throw new Error('No eligible employee-policy assignments matched audience rules');
  }

  state.campaigns.push(campaign);
  return { campaign, assignments: createdAssignments };
}

function acknowledgeAssignment(state, assignmentId, input, context = {}) {
  const assignment = (state.assignments || []).find((a) => a.id === assignmentId);
  if (!assignment) {
    const err = new Error('Assignment not found');
    err.statusCode = 404;
    throw err;
  }
  if (assignment.status === 'ACKNOWLEDGED') {
    const existing = (state.receipts || []).find((r) => r.id === assignment.receiptId);
    return { assignment, receipt: existing, alreadyAcknowledged: true };
  }

  const employee = (state.employees || []).find((e) => e.email === assignment.employeeEmail);
  if (employee && employee.status === 'TERMINATED') {
    const err = new Error('Terminated employees cannot acknowledge assignments');
    err.statusCode = 409;
    err.code = 'EMPLOYEE_TERMINATED';
    throw err;
  }

  const policy = (state.policies || []).find((p) => p.id === assignment.policyId);
  if (!policy) {
    const err = new Error('Associated policy not found');
    err.statusCode = 404;
    throw err;
  }
  const versionRec = (policy.versions || []).find((v) => v.version === assignment.policyVersion);
  if (!versionRec) {
    const err = new Error('Associated policy version not found');
    err.statusCode = 404;
    throw err;
  }

  const clean = sanitizeObject(input || {});
  if (clean.contentSha256 && clean.contentSha256 !== versionRec.contentSha256) {
    const err = new Error('Policy content hash mismatch — please reload the latest version before signing');
    err.statusCode = 409;
    err.code = 'CONTENT_HASH_MISMATCH';
    throw err;
  }

  const signerName = String(clean.signerName || assignment.employeeName || '').trim();
  if (!signerName) {
    const err = new Error('signerName is required');
    err.statusCode = 400;
    throw err;
  }

  const readSeconds = Math.max(0, Number(clean.readSeconds ?? 0));
  const minReadSeconds = Number(policy.minReadSeconds ?? 0);
  const rubberStampSuspected = minReadSeconds > 0 && readSeconds < minReadSeconds;
  if (rubberStampSuspected && policy.strictReadTimer) {
    const err = new Error(`Minimum reading time of ${minReadSeconds}s required before signing (recorded ${readSeconds}s)`);
    err.statusCode = 422;
    err.code = 'READ_TIMER_NOT_MET';
    err.details = { minReadSeconds, readSeconds };
    throw err;
  }

  // Comprehension quiz gate
  let quizResult = { required: false, passed: true, scorePct: 100, correctCount: 0, totalQuestions: 0, feedback: [] };
  if (versionRec.quiz && versionRec.quiz.enabled) {
    assignment.quizAttempts = (assignment.quizAttempts || 0) + 1;
    quizResult = evaluateQuiz(versionRec.quiz, clean.quizAnswers);
    assignment.quizScorePct = quizResult.scorePct;
    if (!quizResult.passed) {
      const err = new Error(`Comprehension quiz failed (${quizResult.scorePct}% < required ${quizResult.passScorePct}%)`);
      err.statusCode = 422;
      err.code = 'QUIZ_FAILED';
      err.details = quizResult;
      throw err;
    }
  }

  const nowIso = new Date().toISOString();
  const receiptId = randomId('rcp');
  const ipHash = sha256Hex(context.remoteIp || '127.0.0.1').slice(0, 16);
  const certPayload = {
    receiptId,
    workspace: state.workspace?.name || 'PolicyForge',
    campaignId: assignment.campaignId,
    assignmentId: assignment.id,
    employeeEmail: assignment.employeeEmail,
    signerName,
    department: assignment.department,
    policyId: policy.id,
    policySlug: policy.slug,
    policyTitle: policy.title,
    policyVersion: versionRec.version,
    contentSha256: versionRec.contentSha256,
    frameworks: policy.frameworks,
    controlRefs: policy.controlRefs,
    quizRequired: quizResult.required,
    quizScorePct: quizResult.scorePct,
    readSeconds,
    rubberStampSuspected,
    acknowledgedAt: nowIso,
    ipHash,
    channel: context.channel || 'STAFF_PORTAL'
  };

  const activeKey = getActiveEd25519Key(state);
  const signed = signEd25519Certificate(certPayload, activeKey, 'PFPA1');

  const receipt = {
    id: receiptId,
    assignmentId: assignment.id,
    campaignId: assignment.campaignId,
    employeeEmail: assignment.employeeEmail,
    signerName,
    department: assignment.department,
    policyId: policy.id,
    policySlug: policy.slug,
    policyTitle: policy.title,
    policyVersion: versionRec.version,
    contentSha256: versionRec.contentSha256,
    quizRequired: quizResult.required,
    quizScorePct: quizResult.scorePct,
    readSeconds,
    rubberStampSuspected,
    acknowledgedAt: nowIso,
    ipHash,
    channel: context.channel || 'STAFF_PORTAL',
    kid: signed.kid,
    fingerprint: signed.fingerprint,
    certificate: signed.certificate
  };

  state.receipts.push(receipt);
  assignment.status = 'ACKNOWLEDGED';
  assignment.acknowledgedAt = nowIso;
  assignment.receiptId = receipt.id;
  assignment.readSeconds = readSeconds;
  assignment.quizScorePct = quizResult.scorePct;
  assignment.rubberStampFlag = rubberStampSuspected;

  return { assignment, receipt, quizResult, alreadyAcknowledged: false };
}

function getCampaignSummary(state, campaign, nowMs = Date.now()) {
  const list = (state.assignments || []).filter((a) => a.campaignId === campaign.id);
  const total = list.length;
  const acknowledged = list.filter((a) => a.status === 'ACKNOWLEDGED').length;
  const pending = list.filter((a) => a.status !== 'ACKNOWLEDGED').length;
  const overdue = list.filter((a) => a.status !== 'ACKNOWLEDGED' && Date.parse(a.dueAt) < nowMs).length;
  const rubberStampFlags = list.filter((a) => a.rubberStampFlag).length;
  const completionPct = total > 0 ? Math.round((acknowledged / total) * 1000) / 10 : 100;

  const byDept = {};
  for (const a of list) {
    if (!byDept[a.department]) {
      byDept[a.department] = { department: a.department, total: 0, acknowledged: 0, pending: 0, overdue: 0 };
    }
    byDept[a.department].total += 1;
    if (a.status === 'ACKNOWLEDGED') {
      byDept[a.department].acknowledged += 1;
    } else {
      byDept[a.department].pending += 1;
      if (Date.parse(a.dueAt) < nowMs) byDept[a.department].overdue += 1;
    }
  }
  const departmentBreakdown = Object.values(byDept).map((d) => ({
    ...d,
    completionPct: d.total > 0 ? Math.round((d.acknowledged / d.total) * 1000) / 10 : 100
  }));

  return {
    ...campaign,
    metrics: {
      total,
      acknowledged,
      pending,
      overdue,
      rubberStampFlags,
      completionPct
    },
    departmentBreakdown
  };
}

function closeAndCertifyCampaign(state, campaignId, actor) {
  const campaign = (state.campaigns || []).find((c) => c.id === campaignId);
  if (!campaign) {
    const err = new Error('Campaign not found');
    err.statusCode = 404;
    throw err;
  }
  const summary = getCampaignSummary(state, campaign);
  const nowIso = new Date().toISOString();
  const payload = {
    campaignId: campaign.id,
    name: campaign.name,
    type: campaign.type,
    workspace: state.workspace?.name || 'PolicyForge',
    closedBy: actor || 'admin',
    closedAt: nowIso,
    policyIds: campaign.policyIds,
    metrics: summary.metrics,
    departmentBreakdown: summary.departmentBreakdown
  };
  const activeKey = getActiveEd25519Key(state);
  const signed = signEd25519Certificate(payload, activeKey, 'PFCP1');

  campaign.status = 'CLOSED';
  campaign.closedAt = nowIso;
  campaign.closedBy = actor || 'admin';
  campaign.certificate = signed.certificate;
  campaign.certificateFingerprint = signed.fingerprint;
  campaign.certificateKid = signed.kid;

  return { campaign: getCampaignSummary(state, campaign), certificate: signed };
}

function computeCompliancePosture(state, nowMs = Date.now()) {
  const activeEmployees = (state.employees || []).filter((e) => e.status !== 'TERMINATED');
  const terminatedEmployees = (state.employees || []).filter((e) => e.status === 'TERMINATED');
  const publishedPolicies = (state.policies || []).filter((p) => p.status === 'PUBLISHED');
  const assignments = state.assignments || [];
  const acknowledged = assignments.filter((a) => a.status === 'ACKNOWLEDGED');
  const pending = assignments.filter((a) => a.status !== 'ACKNOWLEDGED');
  const overdue = pending.filter((a) => Date.parse(a.dueAt) < nowMs);
  const rubberStamps = acknowledged.filter((a) => a.rubberStampFlag);

  const overallCompletionPct = assignments.length > 0
    ? Math.round((acknowledged.length / assignments.length) * 1000) / 10
    : 100;

  const reviewRadar = getPolicyReviewRadar(state, nowMs);

  const activeWaivers = (state.waivers || []).filter((w) => w.status === 'APPROVED' && Date.parse(w.expiresAt) > nowMs);
  const pendingWaivers = (state.waivers || []).filter((w) => w.status === 'PENDING' || w.status === 'PENDING_SECOND_APPROVAL');
  const expiringSoonWaivers = activeWaivers.filter((w) => (Date.parse(w.expiresAt) - nowMs) <= 14 * 86400000);

  // Per-department compliance matrix
  const deptMap = {};
  for (const emp of activeEmployees) {
    if (!deptMap[emp.department]) {
      deptMap[emp.department] = { department: emp.department, employees: 0, total: 0, acknowledged: 0, overdue: 0 };
    }
    deptMap[emp.department].employees += 1;
  }
  for (const asg of assignments) {
    if (!deptMap[asg.department]) {
      deptMap[asg.department] = { department: asg.department, employees: 0, total: 0, acknowledged: 0, overdue: 0 };
    }
    deptMap[asg.department].total += 1;
    if (asg.status === 'ACKNOWLEDGED') deptMap[asg.department].acknowledged += 1;
    else if (Date.parse(asg.dueAt) < nowMs) deptMap[asg.department].overdue += 1;
  }
  const departmentPosture = Object.values(deptMap).map((d) => ({
    ...d,
    completionPct: d.total > 0 ? Math.round((d.acknowledged / d.total) * 1000) / 10 : 100
  }));

  // Onboarding coverage gap check (employees with status ONBOARDING or hired < 30 days missing mandatory policies)
  const mandatoryPolicies = publishedPolicies.filter((p) => p.mandatoryForOnboarding !== false);
  const onboardingGaps = [];
  for (const emp of activeEmployees) {
    if (emp.status !== 'ONBOARDING') continue;
    const missingSlugs = [];
    for (const pol of mandatoryPolicies) {
      if (!employeeMatchesAudience(emp, pol.audience)) continue;
      const hasAck = (state.receipts || []).some(
        (r) => r.employeeEmail === emp.email && r.policyId === pol.id && r.policyVersion === pol.currentVersion
      );
      if (!hasAck) missingSlugs.push(pol.slug);
    }
    if (missingSlugs.length > 0) {
      onboardingGaps.push({ employeeEmail: emp.email, fullName: emp.fullName, department: emp.department, missingPolicies: missingSlugs });
    }
  }

  return {
    workspaceName: state.workspace?.name || 'PolicyForge',
    evaluatedAt: new Date(nowMs).toISOString(),
    policies: {
      total: (state.policies || []).length,
      published: publishedPolicies.length,
      draft: (state.policies || []).filter((p) => p.status === 'DRAFT').length,
      retired: (state.policies || []).filter((p) => p.status === 'RETIRED').length,
      overdueReview: reviewRadar.overdueCount,
      reviewDueSoon: reviewRadar.dueSoonCount
    },
    employees: {
      active: activeEmployees.length,
      onboarding: activeEmployees.filter((e) => e.status === 'ONBOARDING').length,
      terminated: terminatedEmployees.length
    },
    acknowledgements: {
      totalAssignments: assignments.length,
      acknowledged: acknowledged.length,
      pending: pending.length,
      overdue: overdue.length,
      rubberStampFlags: rubberStamps.length,
      completionPct: overallCompletionPct,
      receiptsIssued: (state.receipts || []).length
    },
    waivers: {
      active: activeWaivers.length,
      pending: pendingWaivers.length,
      expiringSoon: expiringSoonWaivers.length,
      total: (state.waivers || []).length
    },
    onboardingGaps,
    departmentPosture
  };
}

function runGovernanceSweep(state, options = {}) {
  const nowMs = options.nowMs || Date.now();
  const force = Boolean(options.force);
  const cooldownMs = 24 * 3600 * 1000;
  if (!state.sweepCooldowns || typeof state.sweepCooldowns !== 'object') {
    state.sweepCooldowns = {};
  }

  const alerts = [];
  const expiredWaiverIds = [];

  const shouldEmit = (key) => {
    if (force) return true;
    const last = state.sweepCooldowns[key];
    return !last || (nowMs - Date.parse(last)) >= cooldownMs;
  };
  const markEmitted = (key) => {
    state.sweepCooldowns[key] = new Date(nowMs).toISOString();
  };

  // 1. Overdue assignments
  for (const asg of state.assignments || []) {
    if (asg.status === 'ACKNOWLEDGED') continue;
    if (Date.parse(asg.dueAt) < nowMs) {
      const k = `asg_overdue:${asg.id}`;
      if (shouldEmit(k)) {
        markEmitted(k);
        alerts.push({
          type: 'ASSIGNMENT_OVERDUE',
          severity: 'HIGH',
          targetId: asg.id,
          employeeEmail: asg.employeeEmail,
          policySlug: asg.policySlug,
          dueAt: asg.dueAt
        });
      }
    }
  }

  // 2. Policy annual review overdue / due soon
  const radar = getPolicyReviewRadar(state, nowMs);
  for (const item of radar.items) {
    if (item.reviewStatus === 'OVERDUE_REVIEW' || item.reviewStatus === 'REVIEW_DUE_SOON') {
      const k = `pol_review:${item.policyId}:${item.reviewStatus}`;
      if (shouldEmit(k)) {
        markEmitted(k);
        alerts.push({
          type: item.reviewStatus === 'OVERDUE_REVIEW' ? 'POLICY_REVIEW_OVERDUE' : 'POLICY_REVIEW_DUE_SOON',
          severity: item.reviewStatus === 'OVERDUE_REVIEW' ? 'HIGH' : 'MEDIUM',
          targetId: item.policyId,
          policySlug: item.slug,
          ownerEmail: item.ownerEmail,
          daysRemaining: item.daysRemaining
        });
      }
    }
  }

  // 3. Expire active waivers past expiresAt & alert expiring within 14 days
  for (const w of state.waivers || []) {
    if (w.status !== 'APPROVED') continue;
    const expMs = Date.parse(w.expiresAt);
    if (expMs <= nowMs) {
      w.status = 'EXPIRED';
      w.expiredAt = new Date(nowMs).toISOString();
      expiredWaiverIds.push(w.id);
      const k = `waiver_expired:${w.id}`;
      if (shouldEmit(k)) {
        markEmitted(k);
        alerts.push({
          type: 'WAIVER_EXPIRED',
          severity: 'HIGH',
          targetId: w.id,
          policySlug: w.policySlug,
          requesterEmail: w.requesterEmail,
          expiresAt: w.expiresAt
        });
      }
    } else if ((expMs - nowMs) <= 14 * 86400000) {
      const k = `waiver_expiring:${w.id}`;
      if (shouldEmit(k)) {
        markEmitted(k);
        alerts.push({
          type: 'WAIVER_EXPIRING_SOON',
          severity: 'MEDIUM',
          targetId: w.id,
          policySlug: w.policySlug,
          requesterEmail: w.requesterEmail,
          expiresAt: w.expiresAt
        });
      }
    }
  }

  state.lastSweepAt = new Date(nowMs).toISOString();
  return {
    sweptAt: state.lastSweepAt,
    expiredWaiverIds,
    alertsCount: alerts.length,
    alerts
  };
}

module.exports = {
  VALID_CAMPAIGN_TYPES,
  getActiveEd25519Key,
  upsertEmployee,
  createCampaign,
  acknowledgeAssignment,
  getCampaignSummary,
  closeAndCertifyCampaign,
  computeCompliancePosture,
  runGovernanceSweep
};
