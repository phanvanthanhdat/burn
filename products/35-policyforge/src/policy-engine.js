'use strict';

const { randomId, sha256Hex, sanitizeObject } = require('./security');

const VALID_FRAMEWORKS = new Set(['SOC2', 'ISO27001', 'HIPAA', 'GDPR', 'PCI_DSS', 'NIST_CSF', 'EU_AI_ACT', 'INTERNAL']);
const VALID_CATEGORIES = new Set(['SECURITY', 'HR', 'PRIVACY', 'AI_GOVERNANCE', 'ENGINEERING', 'LEGAL', 'OPERATIONS']);
const VALID_BUMPS = new Set(['major', 'minor', 'patch']);

function normalizeSlug(input) {
  return String(input || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
}

function parseSemver(ver) {
  const match = String(ver || '1.0.0').match(/^(\d+)\.(\d+)\.(\d+)$/);
  if (!match) return { major: 1, minor: 0, patch: 0 };
  return { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3]) };
}

function bumpSemver(currentVersion, bumpType = 'minor') {
  const { major, minor, patch } = parseSemver(currentVersion);
  if (bumpType === 'major') return `${major + 1}.0.0`;
  if (bumpType === 'patch') return `${major}.${minor}.${patch + 1}`;
  return `${major}.${minor + 1}.0`;
}

function computeLineDiff(oldText = '', newText = '') {
  const oldLines = String(oldText || '').split(/\r?\n/);
  const newLines = String(newText || '').split(/\r?\n/);
  const n = oldLines.length;
  const m = newLines.length;

  // Guard LCS matrix size for very large texts
  if (n * m > 250000) {
    const oldSet = new Set(oldLines);
    const newSet = new Set(newLines);
    const removed = oldLines.filter((l) => !newSet.has(l)).map((line) => ({ type: 'removed', line }));
    const added = newLines.filter((l) => !oldSet.has(l)).map((line) => ({ type: 'added', line }));
    return {
      addedCount: added.length,
      removedCount: removed.length,
      unchangedCount: Math.max(0, newLines.length - added.length),
      hunks: [...removed, ...added]
    };
  }

  const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      if (oldLines[i] === newLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const hunks = [];
  let i = 0;
  let j = 0;
  let addedCount = 0;
  let removedCount = 0;
  let unchangedCount = 0;

  while (i < n && j < m) {
    if (oldLines[i] === newLines[j]) {
      hunks.push({ type: 'unchanged', line: oldLines[i] });
      unchangedCount += 1;
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      hunks.push({ type: 'removed', line: oldLines[i] });
      removedCount += 1;
      i += 1;
    } else {
      hunks.push({ type: 'added', line: newLines[j] });
      addedCount += 1;
      j += 1;
    }
  }
  while (i < n) {
    hunks.push({ type: 'removed', line: oldLines[i] });
    removedCount += 1;
    i += 1;
  }
  while (j < m) {
    hunks.push({ type: 'added', line: newLines[j] });
    addedCount += 1;
    j += 1;
  }

  return {
    addedCount,
    removedCount,
    unchangedCount,
    hunks
  };
}

function normalizeQuiz(rawQuiz) {
  if (!rawQuiz || !Array.isArray(rawQuiz.questions) || rawQuiz.questions.length === 0) {
    return null;
  }
  const questions = rawQuiz.questions.map((q, idx) => {
    const prompt = String(q.prompt || '').trim();
    const options = Array.isArray(q.options) ? q.options.map((o) => String(o).trim()).filter(Boolean) : [];
    const correctIndex = Number(q.correctIndex);
    if (!prompt || options.length < 2) {
      throw new Error(`Quiz question #${idx + 1} must include prompt and at least 2 options`);
    }
    if (!Number.isInteger(correctIndex) || correctIndex < 0 || correctIndex >= options.length) {
      throw new Error(`Quiz question #${idx + 1} has invalid correctIndex`);
    }
    return {
      id: String(q.id || `q${idx + 1}`),
      prompt,
      options,
      correctIndex,
      explanation: String(q.explanation || '').trim()
    };
  });
  const passScorePct = Math.min(100, Math.max(50, Number(rawQuiz.passScorePct ?? 100)));
  return {
    enabled: rawQuiz.enabled !== false,
    passScorePct,
    questions
  };
}

function stripQuizAnswers(quiz) {
  if (!quiz || !quiz.enabled || !Array.isArray(quiz.questions) || quiz.questions.length === 0) {
    return null;
  }
  return {
    enabled: true,
    passScorePct: quiz.passScorePct,
    questionCount: quiz.questions.length,
    questions: quiz.questions.map((q) => ({
      id: q.id,
      prompt: q.prompt,
      options: q.options
    }))
  };
}

function evaluateQuiz(quiz, submittedAnswers) {
  if (!quiz || !quiz.enabled || !Array.isArray(quiz.questions) || quiz.questions.length === 0) {
    return { required: false, passed: true, scorePct: 100, correctCount: 0, totalQuestions: 0, feedback: [] };
  }
  const answersMap = {};
  if (Array.isArray(submittedAnswers)) {
    submittedAnswers.forEach((ans, idx) => {
      if (ans && typeof ans === 'object' && ans.questionId) {
        answersMap[ans.questionId] = Number(ans.selectedIndex);
      } else if (quiz.questions[idx]) {
        answersMap[quiz.questions[idx].id] = Number(ans);
      }
    });
  } else if (submittedAnswers && typeof submittedAnswers === 'object') {
    for (const [k, v] of Object.entries(submittedAnswers)) {
      answersMap[k] = Number(v);
    }
  }

  let correctCount = 0;
  const feedback = quiz.questions.map((q) => {
    const selectedIndex = Number.isInteger(answersMap[q.id]) ? answersMap[q.id] : -1;
    const correct = selectedIndex === q.correctIndex;
    if (correct) correctCount += 1;
    return {
      questionId: q.id,
      correct,
      explanation: correct ? (q.explanation || 'Correct') : 'Review the policy section and retry.'
    };
  });

  const totalQuestions = quiz.questions.length;
  const scorePct = Math.round((correctCount / totalQuestions) * 100);
  const passed = scorePct >= quiz.passScorePct;
  return {
    required: true,
    passed,
    scorePct,
    passScorePct: quiz.passScorePct,
    correctCount,
    totalQuestions,
    feedback
  };
}

function normalizeAudience(rawAudience) {
  const a = rawAudience && typeof rawAudience === 'object' ? rawAudience : {};
  const departments = Array.isArray(a.departments)
    ? a.departments.map((d) => String(d).trim()).filter(Boolean)
    : [];
  const employmentTypes = Array.isArray(a.employmentTypes)
    ? a.employmentTypes.map((t) => String(t).trim().toUpperCase()).filter(Boolean)
    : [];
  const locations = Array.isArray(a.locations)
    ? a.locations.map((l) => String(l).trim()).filter(Boolean)
    : [];
  const scope = (departments.length === 0 && employmentTypes.length === 0 && locations.length === 0)
    ? 'ALL'
    : 'FILTERED';
  return { scope, departments, employmentTypes, locations };
}

function employeeMatchesAudience(employee, audience) {
  if (!employee || employee.status === 'TERMINATED') return false;
  if (!audience || audience.scope === 'ALL') return true;
  if (audience.departments.length > 0 && !audience.departments.includes(employee.department)) {
    return false;
  }
  if (audience.employmentTypes.length > 0 && !audience.employmentTypes.includes(String(employee.employmentType || 'FULL_TIME').toUpperCase())) {
    return false;
  }
  if (audience.locations.length > 0 && !audience.locations.includes(employee.location)) {
    return false;
  }
  return true;
}

function createPolicy(state, input, actor) {
  const clean = sanitizeObject(input || {});
  const title = String(clean.title || '').trim();
  if (!title) throw new Error('Policy title is required');
  const slug = normalizeSlug(clean.slug || title);
  if (!slug) throw new Error('Valid policy slug is required');
  if (state.policies.some((p) => p.slug === slug)) {
    throw new Error(`Policy slug "${slug}" already exists`);
  }
  const contentMarkdown = String(clean.contentMarkdown || clean.content || '').trim();
  if (!contentMarkdown) throw new Error('Policy contentMarkdown is required');

  const category = String(clean.category || 'SECURITY').toUpperCase();
  if (!VALID_CATEGORIES.has(category)) {
    throw new Error(`Invalid category: ${category}`);
  }
  const frameworks = Array.isArray(clean.frameworks) && clean.frameworks.length > 0
    ? clean.frameworks.map((f) => String(f).toUpperCase()).filter((f) => VALID_FRAMEWORKS.has(f))
    : ['SOC2'];
  if (frameworks.length === 0) frameworks.push('SOC2');

  const controlRefs = Array.isArray(clean.controlRefs)
    ? clean.controlRefs.map((c) => String(c).trim()).filter(Boolean)
    : ['CC1.4'];
  const reviewCadenceDays = Math.max(30, Math.min(730, Number(clean.reviewCadenceDays) || 365));
  const minReadSeconds = Math.max(0, Math.min(600, Number(clean.minReadSeconds ?? 15)));
  const strictReadTimer = Boolean(clean.strictReadTimer);
  const mandatoryForOnboarding = clean.mandatoryForOnboarding !== false;
  const audience = normalizeAudience(clean.audience);
  const quiz = normalizeQuiz(clean.quiz);
  const versionStr = clean.version ? String(clean.version).trim() : '1.0.0';
  if (!/^\d+\.\d+\.\d+$/.test(versionStr)) {
    throw new Error('Version must be semantic (e.g. 1.0.0)');
  }

  const nowIso = new Date().toISOString();
  const status = clean.publishNow ? 'PUBLISHED' : 'DRAFT';
  const nextReviewDueAt = status === 'PUBLISHED'
    ? new Date(Date.now() + reviewCadenceDays * 86400000).toISOString()
    : null;

  const versionRecord = {
    version: versionStr,
    contentMarkdown,
    contentSha256: sha256Hex(contentMarkdown),
    changeSummary: String(clean.changeSummary || 'Initial policy version').trim(),
    changeType: 'major',
    requiresReattestation: true,
    quiz,
    createdBy: actor || 'admin',
    createdAt: nowIso,
    publishedAt: status === 'PUBLISHED' ? nowIso : null,
    publishedBy: status === 'PUBLISHED' ? (actor || 'admin') : null
  };

  const policy = {
    id: randomId('pol'),
    slug,
    title,
    summary: String(clean.summary || '').trim(),
    category,
    frameworks,
    controlRefs,
    ownerEmail: String(clean.ownerEmail || 'ciso@acmecloud.io').trim().toLowerCase(),
    approverEmail: String(clean.approverEmail || 'legal@acmecloud.io').trim().toLowerCase(),
    status,
    currentVersion: status === 'PUBLISHED' ? versionStr : null,
    latestDraftVersion: status === 'DRAFT' ? versionStr : null,
    reviewCadenceDays,
    lastReviewedAt: status === 'PUBLISHED' ? nowIso : null,
    nextReviewDueAt,
    mandatoryForOnboarding,
    minReadSeconds,
    strictReadTimer,
    audience,
    versions: [versionRecord],
    createdAt: nowIso,
    updatedAt: nowIso
  };

  state.policies.push(policy);
  return policy;
}

function publishPolicyVersion(state, policyId, input, actor) {
  const policy = state.policies.find((p) => p.id === policyId || p.slug === policyId);
  if (!policy) {
    const err = new Error('Policy not found');
    err.statusCode = 404;
    throw err;
  }
  if (policy.status === 'RETIRED') {
    const err = new Error('Cannot publish version for retired policy');
    err.statusCode = 409;
    throw err;
  }
  const clean = sanitizeObject(input || {});
  const nowIso = new Date().toISOString();

  // Case 1: Publish existing draft without new content
  if (policy.status === 'DRAFT' && !clean.contentMarkdown && !clean.content && policy.versions.length > 0) {
    const ver = policy.versions[policy.versions.length - 1];
    ver.publishedAt = nowIso;
    ver.publishedBy = actor || 'admin';
    policy.status = 'PUBLISHED';
    policy.currentVersion = ver.version;
    policy.latestDraftVersion = null;
    policy.lastReviewedAt = nowIso;
    policy.nextReviewDueAt = new Date(Date.now() + policy.reviewCadenceDays * 86400000).toISOString();
    policy.updatedAt = nowIso;
    return { policy, version: ver, diff: null, requiresReattestation: true };
  }

  const contentMarkdown = String(clean.contentMarkdown || clean.content || '').trim();
  if (!contentMarkdown) {
    throw new Error('contentMarkdown is required to publish a new version');
  }

  const bump = String(clean.bump || 'minor').toLowerCase();
  if (!VALID_BUMPS.has(bump)) {
    throw new Error('bump must be major, minor, or patch');
  }

  const prevPublished = getPublishedVersion(policy);
  const baseVersion = prevPublished ? prevPublished.version : (policy.versions[policy.versions.length - 1]?.version || '0.0.0');
  const nextVersion = clean.version && /^\d+\.\d+\.\d+$/.test(String(clean.version))
    ? String(clean.version)
    : (prevPublished ? bumpSemver(baseVersion, bump) : baseVersion);

  if (policy.versions.some((v) => v.version === nextVersion)) {
    throw new Error(`Policy version ${nextVersion} already exists`);
  }

  const diff = prevPublished ? computeLineDiff(prevPublished.contentMarkdown, contentMarkdown) : null;
  const requiresReattestation = clean.forceReattest === true || bump === 'major' || !prevPublished;
  const quiz = clean.quiz !== undefined
    ? normalizeQuiz(clean.quiz)
    : (prevPublished ? prevPublished.quiz : null);

  const versionRecord = {
    version: nextVersion,
    contentMarkdown,
    contentSha256: sha256Hex(contentMarkdown),
    changeSummary: String(clean.changeSummary || `${bump.toUpperCase()} update to ${nextVersion}`).trim(),
    changeType: bump,
    requiresReattestation,
    quiz,
    createdBy: actor || 'admin',
    createdAt: nowIso,
    publishedAt: nowIso,
    publishedBy: actor || 'admin'
  };

  policy.versions.push(versionRecord);
  policy.status = 'PUBLISHED';
  policy.currentVersion = nextVersion;
  policy.latestDraftVersion = null;
  policy.lastReviewedAt = nowIso;
  policy.nextReviewDueAt = new Date(Date.now() + policy.reviewCadenceDays * 86400000).toISOString();
  if (clean.audience) policy.audience = normalizeAudience(clean.audience);
  if (clean.minReadSeconds !== undefined) policy.minReadSeconds = Math.max(0, Math.min(600, Number(clean.minReadSeconds)));
  if (clean.strictReadTimer !== undefined) policy.strictReadTimer = Boolean(clean.strictReadTimer);
  if (clean.reviewCadenceDays !== undefined) {
    policy.reviewCadenceDays = Math.max(30, Math.min(730, Number(clean.reviewCadenceDays) || 365));
    policy.nextReviewDueAt = new Date(Date.now() + policy.reviewCadenceDays * 86400000).toISOString();
  }
  policy.updatedAt = nowIso;

  return { policy, version: versionRecord, diff, requiresReattestation };
}

function getPublishedVersion(policy) {
  if (!policy || !policy.currentVersion) return null;
  return (policy.versions || []).find((v) => v.version === policy.currentVersion) || null;
}

function getPolicyDiff(policy, fromVersion, toVersion) {
  const fromRec = (policy.versions || []).find((v) => v.version === fromVersion);
  const toRec = (policy.versions || []).find((v) => v.version === toVersion);
  if (!fromRec || !toRec) {
    const err = new Error(`Version not found (from=${fromVersion}, to=${toVersion})`);
    err.statusCode = 404;
    throw err;
  }
  return {
    policyId: policy.id,
    slug: policy.slug,
    title: policy.title,
    fromVersion: fromRec.version,
    toVersion: toRec.version,
    fromSha256: fromRec.contentSha256,
    toSha256: toRec.contentSha256,
    changeSummary: toRec.changeSummary,
    diff: computeLineDiff(fromRec.contentMarkdown, toRec.contentMarkdown)
  };
}

function getPolicyReviewRadar(state, nowMs = Date.now()) {
  const items = [];
  for (const p of state.policies || []) {
    if (p.status !== 'PUBLISHED' || !p.nextReviewDueAt) continue;
    const dueMs = Date.parse(p.nextReviewDueAt);
    const daysRemaining = Math.ceil((dueMs - nowMs) / 86400000);
    let reviewStatus = 'HEALTHY';
    if (daysRemaining < 0) reviewStatus = 'OVERDUE_REVIEW';
    else if (daysRemaining <= 30) reviewStatus = 'REVIEW_DUE_SOON';
    items.push({
      policyId: p.id,
      slug: p.slug,
      title: p.title,
      currentVersion: p.currentVersion,
      ownerEmail: p.ownerEmail,
      frameworks: p.frameworks,
      lastReviewedAt: p.lastReviewedAt,
      nextReviewDueAt: p.nextReviewDueAt,
      daysRemaining,
      reviewStatus
    });
  }
  items.sort((a, b) => a.daysRemaining - b.daysRemaining);
  return {
    totalPublished: items.length,
    overdueCount: items.filter((i) => i.reviewStatus === 'OVERDUE_REVIEW').length,
    dueSoonCount: items.filter((i) => i.reviewStatus === 'REVIEW_DUE_SOON').length,
    healthyCount: items.filter((i) => i.reviewStatus === 'HEALTHY').length,
    items
  };
}

module.exports = {
  VALID_FRAMEWORKS,
  VALID_CATEGORIES,
  normalizeSlug,
  parseSemver,
  bumpSemver,
  computeLineDiff,
  normalizeQuiz,
  stripQuizAnswers,
  evaluateQuiz,
  normalizeAudience,
  employeeMatchesAudience,
  createPolicy,
  publishPolicyVersion,
  getPublishedVersion,
  getPolicyDiff,
  getPolicyReviewRadar
};
