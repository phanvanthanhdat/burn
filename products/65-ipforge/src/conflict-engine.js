'use strict';

const { genId, nowIso, actorLabel, scrubSecretsInText, appendAudit } = require('./security');

const INVENTION_STATUSES = new Set([
  'disclosed',
  'under_review',
  'cleared_no_overlap',
  'conflicting_remediation_required',
  'licensed_to_company',
  'assigned_to_company',
  'isolated_clean_room'
]);

const RESOLVED_STATUSES = new Set([
  'cleared_no_overlap',
  'licensed_to_company',
  'assigned_to_company',
  'isolated_clean_room'
]);

function normalizeTokens(arr) {
  return Array.from(
    new Set(
      (Array.isArray(arr) ? arr : [])
        .map((s) => String(s || '').trim().toLowerCase())
        .filter((s) => s.length >= 2)
    )
  );
}

function evaluateOverlap(state, contributor, techDomains, keywords) {
  const invDomains = normalizeTokens(techDomains);
  const invKeywords = normalizeTokens(keywords);
  const matches = [];
  let maxScore = 0;

  for (const repo of state.repositories || []) {
    const repoDomains = normalizeTokens(repo.techDomains);
    const repoKeywords = normalizeTokens(repo.keywords);
    const sharedDomains = invDomains.filter((d) => repoDomains.includes(d));
    const sharedKeywords = invKeywords.filter((k) => repoKeywords.includes(k));
    const contributorHasAccess = (contributor.repoIds || []).includes(repo.id);

    let score = 0;
    score += Math.min(50, sharedDomains.length * 25);
    score += Math.min(35, sharedKeywords.length * 15);
    if (contributorHasAccess && (sharedDomains.length > 0 || sharedKeywords.length > 0)) {
      score += repo.tier === 'tier_0_core' ? 25 : 15;
    }
    score = Math.min(100, score);

    if (score > 0) {
      matches.push({
        repoId: repo.id,
        repoName: repo.name,
        repoTier: repo.tier,
        contributorHasAccess,
        sharedDomains,
        sharedKeywords,
        overlapScore: score
      });
      if (score > maxScore) maxScore = score;
    }
  }

  const riskLevel =
    maxScore >= 65 ? 'critical' : maxScore >= 40 ? 'high' : maxScore >= 20 ? 'medium' : 'low';

  return {
    overlapScore: maxScore,
    riskLevel,
    matchingRepos: matches
  };
}

function disclosePriorInvention(state, input, actor) {
  const contributor = (state.contributors || []).find((c) => c.id === input.contributorId);
  if (!contributor) {
    throw Object.assign(new Error('Contributor not found'), { statusCode: 404, code: 'CONTRIBUTOR_NOT_FOUND' });
  }
  const title = String(input.title || '').trim();
  if (!title) {
    throw Object.assign(new Error('Prior invention title is required'), { statusCode: 400, code: 'TITLE_REQUIRED' });
  }
  const techDomains = normalizeTokens(input.techDomains);
  const keywords = normalizeTokens(input.keywords);
  const overlap = evaluateOverlap(state, contributor, techDomains, keywords);

  let status = input.status && INVENTION_STATUSES.has(input.status) ? input.status : 'disclosed';
  if (status === 'disclosed' && overlap.overlapScore >= 50) {
    status = 'conflicting_remediation_required';
  }

  const record = {
    id: input.id || genId('pinv'),
    contributorId: contributor.id,
    contributorName: contributor.fullName,
    title: title.slice(0, 140),
    description: scrubSecretsInText(String(input.description || '')).slice(0, 1500),
    creationYear: Number(input.creationYear || 2022),
    techDomains,
    keywords,
    overlapScore: overlap.overlapScore,
    riskLevel: overlap.riskLevel,
    matchingRepos: overlap.matchingRepos,
    status,
    counselReviewNotes: input.counselReviewNotes ? scrubSecretsInText(String(input.counselReviewNotes)).slice(0, 800) : null,
    reviewedBy: RESOLVED_STATUSES.has(status) ? actorLabel(actor) : null,
    reviewedAt: RESOLVED_STATUSES.has(status) ? nowIso() : null,
    createdBy: actorLabel(actor),
    createdAt: nowIso()
  };

  state.priorInventions.push(record);
  appendAudit(state, {
    action: 'prior_invention.disclosed',
    actor,
    resourceType: 'prior_invention',
    resourceId: record.id,
    details: {
      contributorId: contributor.id,
      title: record.title,
      overlapScore: record.overlapScore,
      riskLevel: record.riskLevel,
      status: record.status
    }
  });
  return record;
}

function reviewPriorInvention(state, inventionId, input, actor) {
  const item = (state.priorInventions || []).find((p) => p.id === inventionId);
  if (!item) {
    throw Object.assign(new Error('Prior invention disclosure not found'), { statusCode: 404, code: 'PRIOR_INVENTION_NOT_FOUND' });
  }
  const nextStatus = String(input.status || '').trim();
  if (!INVENTION_STATUSES.has(nextStatus)) {
    throw Object.assign(new Error(`Invalid prior invention status: ${nextStatus}`), { statusCode: 400, code: 'INVALID_STATUS' });
  }
  const notes = String(input.counselReviewNotes || '').trim();
  if (RESOLVED_STATUSES.has(nextStatus) && notes.length < 6) {
    throw Object.assign(new Error('Legal counsel review rationale (>= 6 chars) is required to clear or remediate a prior invention'), {
      statusCode: 400,
      code: 'REVIEW_NOTES_REQUIRED'
    });
  }
  // High-overlap conflict cannot simply be marked cleared_no_overlap if overlapScore >= 70 unless licensed/assigned/clean-room
  if (nextStatus === 'cleared_no_overlap' && item.overlapScore >= 70 && !input.forceClearance) {
    throw Object.assign(new Error('Overlap score >= 70 requires license, assignment, clean-room isolation, or explicit forceClearance'), {
      statusCode: 409,
      code: 'HIGH_OVERLAP_REQUIRES_REMEDIATION'
    });
  }

  item.status = nextStatus;
  if (notes) item.counselReviewNotes = scrubSecretsInText(notes).slice(0, 800);
  item.reviewedBy = actorLabel(actor);
  item.reviewedAt = nowIso();

  appendAudit(state, {
    action: 'prior_invention.reviewed',
    actor,
    resourceType: 'prior_invention',
    resourceId: item.id,
    details: { status: item.status, overlapScore: item.overlapScore }
  });
  return item;
}

function listConflictFindings(state) {
  const findings = [];
  for (const item of state.priorInventions || []) {
    if (!RESOLVED_STATUSES.has(item.status)) {
      if (item.overlapScore >= 50 || item.status === 'conflicting_remediation_required') {
        findings.push({
          code: 'HIGH_OVERLAP_CONFLICT',
          severity: item.overlapScore >= 65 ? 'critical' : 'high',
          inventionId: item.id,
          contributorId: item.contributorId,
          title: item.title,
          overlapScore: item.overlapScore,
          status: item.status
        });
      } else {
        findings.push({
          code: 'UNREVIEWED_PRIOR_INVENTION',
          severity: 'medium',
          inventionId: item.id,
          contributorId: item.contributorId,
          title: item.title,
          overlapScore: item.overlapScore,
          status: item.status
        });
      }
    }
  }
  return findings;
}

module.exports = {
  INVENTION_STATUSES,
  RESOLVED_STATUSES,
  evaluateOverlap,
  disclosePriorInvention,
  reviewPriorInvention,
  listConflictFindings
};
