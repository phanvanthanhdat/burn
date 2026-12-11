'use strict';

const {
  genId,
  nowIso,
  sha256Hex,
  canonicalJson,
  actorLabel,
  signCertificate,
  scrubSecretsInText,
  appendAudit
} = require('./security');

const REPO_TIERS = new Set(['tier_0_core', 'tier_1_product', 'tier_2_internal']);
const CONTRIBUTOR_TYPES = new Set(['founder', 'employee', 'contractor', 'agency', 'open_source_contributor']);
const AGREEMENT_TYPES = new Set([
  'PIIA',
  'CIIA',
  'FOUNDER_IP_ASSIGNMENT',
  'CONTRACTOR_WORK_FOR_HIRE',
  'CLA'
]);

// US states with statutory employee invention carve-out notice mandates (e.g., Cal. Lab. Code §2870)
const STATUTORY_NOTICE_STATES = new Set(['CA', 'WA', 'DE', 'IL', 'MN', 'NY', 'NC', 'KS', 'UT', 'NJ', 'NV']);

function parseDateMs(dateStr) {
  if (!dateStr) return null;
  const ms = Date.parse(String(dateStr));
  return Number.isFinite(ms) ? ms : null;
}

function lintAssignmentText({ agreementType, assignmentText, jurisdictionState, contributorType, coversPriorWork }) {
  const text = String(assignmentText || '');
  const lower = text.toLowerCase();
  const issues = [];

  // Stanford v. Roche (563 U.S. 776): "hereby assigns" creates automatic present transfer;
  // "agrees to assign" / "will assign" is only a future promise that can fail in M&A chain-of-title!
  const hasPresentAssignment =
    /\bhereby\s+(?:irrevocably\s+)?assigns?\b/i.test(text) ||
    /\bdoes\s+hereby\s+assign\b/i.test(text);
  const hasWeakFutureOnly =
    !hasPresentAssignment && /\b(?:agrees?|promises?|undertakes?|shall|will)\s+to\s+assign\b/i.test(text);

  if (text.length > 0 && hasWeakFutureOnly) {
    issues.push({
      code: 'STANFORD_ROCHE_WEAK_FUTURE_TENSE',
      severity: 'critical',
      message: 'Assignment uses weak future tense ("agrees to assign") instead of Stanford v. Roche present-tense "hereby assigns".'
    });
  } else if (text.length > 0 && !hasPresentAssignment) {
    issues.push({
      code: 'MISSING_PRESENT_ASSIGNMENT_CLAUSE',
      severity: 'high',
      message: 'Assignment text lacks explicit present-tense assignment language ("hereby assigns").'
    });
  }

  if (text.length > 0 && !/\b(?:moral\s+rights|waive[sd]?\s+all\s+moral)\b/i.test(text)) {
    issues.push({
      code: 'MISSING_MORAL_RIGHTS_WAIVER',
      severity: 'medium',
      message: 'No moral rights waiver detected (important for international contractors/EU/UK/Canada contributors).'
    });
  }

  if (text.length > 0 && !/\b(?:power\s+of\s+attorney|attorney-in-fact)\b/i.test(text)) {
    issues.push({
      code: 'MISSING_POWER_OF_ATTORNEY',
      severity: 'low',
      message: 'No limited power-of-attorney clause for patent/copyright filing perfection.'
    });
  }

  const st = String(jurisdictionState || '').toUpperCase().trim();
  if (
    (contributorType === 'employee' || contributorType === 'founder') &&
    STATUTORY_NOTICE_STATES.has(st) &&
    text.length > 0 &&
    !/(?:2870|49\.44\.140|805|statutory\s+notice|invention\s+notice|excluded\s+inventions)/i.test(lower)
  ) {
    issues.push({
      code: 'MISSING_STATUTORY_STATE_NOTICE',
      severity: 'medium',
      message: `State ${st} requires statutory employee invention exclusion notice (e.g. CA Lab. Code §2870).`
    });
  }

  if ((contributorType === 'contractor' || contributorType === 'agency') && agreementType === 'PIIA') {
    issues.push({
      code: 'CONTRACTOR_WRONG_AGREEMENT_FORM',
      severity: 'high',
      message: 'Independent contractor/agency should execute CONTRACTOR_WORK_FOR_HIRE with explicit present assignment rather than employee PIIA.'
    });
  }

  if (contributorType === 'founder' && agreementType !== 'FOUNDER_IP_ASSIGNMENT' && !coversPriorWork) {
    issues.push({
      code: 'FOUNDER_MISSING_PRIOR_IP_TRANSFER',
      severity: 'high',
      message: 'Founder agreement should be FOUNDER_IP_ASSIGNMENT or explicitly set coversPriorWork=true for pre-incorporation code.'
    });
  }

  const criticalCount = issues.filter((i) => i.severity === 'critical').length;
  const highCount = issues.filter((i) => i.severity === 'high').length;
  return {
    passed: criticalCount === 0 && highCount === 0,
    hasPresentAssignment,
    criticalCount,
    highCount,
    issues
  };
}

function registerRepository(state, input, actor) {
  const name = String(input.name || '').trim();
  if (!name) throw Object.assign(new Error('Repository name is required'), { statusCode: 400, code: 'REPO_NAME_REQUIRED' });
  const tier = String(input.tier || 'tier_1_product').trim();
  if (!REPO_TIERS.has(tier)) {
    throw Object.assign(new Error(`Invalid repo tier: ${tier}`), { statusCode: 400, code: 'INVALID_REPO_TIER' });
  }
  const existing = (state.repositories || []).find((r) => r.name.toLowerCase() === name.toLowerCase());
  if (existing) {
    throw Object.assign(new Error(`Repository "${name}" already exists`), { statusCode: 409, code: 'DUPLICATE_REPOSITORY' });
  }
  const repo = {
    id: input.id || genId('repo'),
    name: name.slice(0, 120),
    vcsUrl: String(input.vcsUrl || `https://github.com/org/${name}`).slice(0, 240),
    tier,
    productLine: String(input.productLine || 'Core Platform').slice(0, 80),
    techDomains: Array.isArray(input.techDomains) ? input.techDomains.map((s) => String(s).trim().toLowerCase()).filter(Boolean) : [],
    keywords: Array.isArray(input.keywords) ? input.keywords.map((s) => String(s).trim().toLowerCase()).filter(Boolean) : [],
    aiAssistedAllowed: input.aiAssistedAllowed !== undefined ? Boolean(input.aiAssistedAllowed) : true,
    createdBy: actorLabel(actor),
    createdAt: nowIso()
  };
  state.repositories.push(repo);
  appendAudit(state, {
    action: 'repository.registered',
    actor,
    resourceType: 'repository',
    resourceId: repo.id,
    details: { name: repo.name, tier: repo.tier, productLine: repo.productLine }
  });
  return repo;
}

function registerContributor(state, input, actor) {
  const fullName = String(input.fullName || '').trim();
  const email = String(input.email || '').trim().toLowerCase();
  const contributorType = String(input.contributorType || 'employee').trim();
  if (!fullName) throw Object.assign(new Error('Contributor fullName is required'), { statusCode: 400, code: 'NAME_REQUIRED' });
  if (!email) throw Object.assign(new Error('Contributor email is required'), { statusCode: 400, code: 'EMAIL_REQUIRED' });
  if (!CONTRIBUTOR_TYPES.has(contributorType)) {
    throw Object.assign(new Error(`Invalid contributorType: ${contributorType}`), { statusCode: 400, code: 'INVALID_CONTRIBUTOR_TYPE' });
  }
  const dup = (state.contributors || []).find((c) => c.email === email);
  if (dup) {
    throw Object.assign(new Error(`Contributor with email ${email} already exists`), { statusCode: 409, code: 'DUPLICATE_CONTRIBUTOR' });
  }
  const commitCount = Math.max(0, Math.round(Number(input.commitCount || 0)));
  const repoIds = Array.isArray(input.repoIds) ? Array.from(new Set(input.repoIds.map(String))) : [];
  for (const rid of repoIds) {
    if (!(state.repositories || []).some((r) => r.id === rid)) {
      throw Object.assign(new Error(`Unknown repository ID: ${rid}`), { statusCode: 404, code: 'REPOSITORY_NOT_FOUND' });
    }
  }

  const contributor = {
    id: input.id || genId('ctr'),
    fullName: fullName.slice(0, 120),
    email: email.slice(0, 140),
    gitHandle: String(input.gitHandle || email.split('@')[0]).slice(0, 80),
    contributorType,
    jurisdictionState: String(input.jurisdictionState || 'DE').toUpperCase().slice(0, 10),
    country: String(input.country || 'US').toUpperCase().slice(0, 10),
    hireOrStartDate: input.hireOrStartDate || null,
    firstCommitDate: input.firstCommitDate || null,
    lastCommitDate: input.lastCommitDate || null,
    commitCount,
    repoIds,
    externalEmployerAffiliation: input.externalEmployerAffiliation ? String(input.externalEmployerAffiliation).slice(0, 140) : null,
    universityLabAffiliation: input.universityLabAffiliation ? String(input.universityLabAffiliation).slice(0, 140) : null,
    employerWaiverVerified: Boolean(input.employerWaiverVerified),
    active: input.active !== undefined ? Boolean(input.active) : true,
    createdBy: actorLabel(actor),
    createdAt: nowIso()
  };
  state.contributors.push(contributor);
  appendAudit(state, {
    action: 'contributor.registered',
    actor,
    resourceType: 'contributor',
    resourceId: contributor.id,
    details: { fullName: contributor.fullName, contributorType, commitCount, repoIds }
  });
  return contributor;
}

function recordAssignment(state, input, actor) {
  const contributor = (state.contributors || []).find((c) => c.id === input.contributorId);
  if (!contributor) {
    throw Object.assign(new Error('Contributor not found'), { statusCode: 404, code: 'CONTRIBUTOR_NOT_FOUND' });
  }
  const agreementType = String(input.agreementType || 'PIIA').trim();
  if (!AGREEMENT_TYPES.has(agreementType)) {
    throw Object.assign(new Error(`Unsupported agreementType: ${agreementType}`), { statusCode: 400, code: 'INVALID_AGREEMENT_TYPE' });
  }
  const effectiveDate = String(input.effectiveDate || '').trim();
  const signedDate = String(input.signedDate || effectiveDate).trim();
  if (!parseDateMs(effectiveDate)) {
    throw Object.assign(new Error('Valid effectiveDate (YYYY-MM-DD) is required'), { statusCode: 400, code: 'INVALID_EFFECTIVE_DATE' });
  }
  const scrubbedText = scrubSecretsInText(String(input.assignmentText || ''));
  const lint = lintAssignmentText({
    agreementType,
    assignmentText: scrubbedText,
    jurisdictionState: contributor.jurisdictionState,
    contributorType: contributor.contributorType,
    coversPriorWork: Boolean(input.coversPriorWork)
  });

  if (input.strictLint && !lint.passed) {
    throw Object.assign(new Error('Assignment text failed Stanford v. Roche / statutory IP linter'), {
      statusCode: 409,
      code: 'ASSIGNMENT_LINT_BLOCKED',
      details: lint
    });
  }

  const presentTenseAssignment =
    input.presentTenseAssignment !== undefined
      ? Boolean(input.presentTenseAssignment)
      : (scrubbedText.length > 0 ? lint.hasPresentAssignment : true);

  const statutoryNoticeIncluded =
    input.statutoryNoticeIncluded !== undefined
      ? Boolean(input.statutoryNoticeIncluded)
      : !lint.issues.some((i) => i.code === 'MISSING_STATUTORY_STATE_NOTICE');

  const assignment = {
    id: input.id || genId('asgn'),
    contributorId: contributor.id,
    agreementType,
    effectiveDate,
    signedDate,
    assigneeEntityName: String(input.assigneeEntityName || state.workspace.legalEntityName).trim(),
    coversPriorWork: Boolean(input.coversPriorWork),
    coversPreIncorporation: Boolean(input.coversPreIncorporation || agreementType === 'FOUNDER_IP_ASSIGNMENT'),
    presentTenseAssignment,
    moralRightsWaived: input.moralRightsWaived !== undefined ? Boolean(input.moralRightsWaived) : true,
    statutoryNoticeIncluded,
    documentSha256: input.documentSha256 ? String(input.documentSha256) : sha256Hex(scrubbedText || `${contributor.id}:${agreementType}:${effectiveDate}`),
    vaultDocId: input.vaultDocId || null,
    lintSummary: lint,
    status: input.status === 'revoked' ? 'revoked' : 'executed',
    recordedBy: actorLabel(actor),
    recordedAt: nowIso(),
    certificateId: null,
    certificateToken: null
  };

  // Seal Ed25519 IPAS1 certificate for valid executed present-tense assignments
  if (assignment.status === 'executed' && assignment.presentTenseAssignment) {
    const cert = signCertificate(state, 'IPAS1', {
      assignmentId: assignment.id,
      contributorId: contributor.id,
      contributorRole: contributor.contributorType,
      agreementType: assignment.agreementType,
      assigneeEntityName: assignment.assigneeEntityName,
      effectiveDate: assignment.effectiveDate,
      signedDate: assignment.signedDate,
      coversPriorWork: assignment.coversPriorWork,
      coversPreIncorporation: assignment.coversPreIncorporation,
      presentTenseAssignment: assignment.presentTenseAssignment,
      documentSha256: assignment.documentSha256
    });
    assignment.certificateId = cert.certId;
    assignment.certificateToken = cert.token;
    state.certificates.push(cert);
  }

  state.assignments.push(assignment);
  appendAudit(state, {
    action: 'assignment.recorded',
    actor,
    resourceType: 'assignment',
    resourceId: assignment.id,
    details: {
      contributorId: contributor.id,
      agreementType,
      presentTenseAssignment,
      certificateId: assignment.certificateId,
      lintPassed: lint.passed
    }
  });
  return assignment;
}

function evaluateContributorCoverage(state, contributor) {
  const incMs = parseDateMs(state.workspace.incorporationDate);
  const firstCommitMs = parseDateMs(contributor.firstCommitDate);
  const activeAssignments = (state.assignments || []).filter(
    (a) => a.contributorId === contributor.id && a.status === 'executed'
  );
  const repos = (contributor.repoIds || [])
    .map((rid) => (state.repositories || []).find((r) => r.id === rid))
    .filter(Boolean);
  const touchesCore = repos.some((r) => r.tier === 'tier_0_core');
  const gaps = [];

  if (activeAssignments.length === 0) {
    gaps.push({
      code: 'MISSING_PIIA',
      severity: touchesCore ? 'critical' : 'high',
      message: `${contributor.fullName} (${contributor.contributorType}) has ${contributor.commitCount} commits with zero executed IP assignments.`
    });
  } else {
    const validPresent = activeAssignments.filter((a) => a.presentTenseAssignment);
    if (validPresent.length === 0) {
      gaps.push({
        code: 'WEAK_ASSIGNMENT_LANGUAGE',
        severity: touchesCore ? 'critical' : 'high',
        message: `${contributor.fullName} lacks Stanford v. Roche present-tense ("hereby assigns") IP assignment language.`
      });
    }

    const wrongEntity = activeAssignments.every(
      (a) => a.assigneeEntityName.toLowerCase() !== state.workspace.legalEntityName.toLowerCase()
    );
    if (wrongEntity) {
      gaps.push({
        code: 'ASSIGNEE_ENTITY_MISMATCH',
        severity: 'critical',
        message: `Assignment entity does not match legal entity "${state.workspace.legalEntityName}".`
      });
    }

    if (contributor.contributorType === 'contractor' || contributor.contributorType === 'agency') {
      const hasContractorAssign = activeAssignments.some(
        (a) => (a.agreementType === 'CONTRACTOR_WORK_FOR_HIRE' || a.agreementType === 'CLA') && a.presentTenseAssignment
      );
      if (!hasContractorAssign) {
        gaps.push({
          code: 'CONTRACTOR_NO_PRESENT_ASSIGNMENT',
          severity: touchesCore ? 'critical' : 'high',
          message: `Contractor/agency ${contributor.fullName} lacks an explicit written present-tense CONTRACTOR_WORK_FOR_HIRE assignment (17 U.S.C. §101).`
        });
      }
    }

    if (incMs !== null && firstCommitMs !== null && firstCommitMs < incMs) {
      const hasPreInc = activeAssignments.some((a) => a.coversPreIncorporation || a.agreementType === 'FOUNDER_IP_ASSIGNMENT');
      if (!hasPreInc) {
        gaps.push({
          code: 'PRE_INCORPORATION_UNASSIGNED',
          severity: 'critical',
          message: `${contributor.fullName} committed code on ${contributor.firstCommitDate} prior to incorporation (${state.workspace.incorporationDate}) without a Founder/Pre-Incorporation IP Assignment.`
        });
      }
    }

    if (firstCommitMs !== null) {
      const earliestEffective = Math.min(
        ...activeAssignments.map((a) => parseDateMs(a.effectiveDate)).filter((v) => v !== null)
      );
      const coversRetro = activeAssignments.some((a) => a.coversPriorWork || a.coversPreIncorporation);
      if (Number.isFinite(earliestEffective) && firstCommitMs < earliestEffective && !coversRetro) {
        gaps.push({
          code: 'ASSIGNMENT_DATE_GAP',
          severity: touchesCore ? 'high' : 'medium',
          message: `First commit (${contributor.firstCommitDate}) predates earliest assignment effectiveDate without retroactive prior-work coverage.`
        });
      }
    }

    if (
      (contributor.contributorType === 'employee' || contributor.contributorType === 'founder') &&
      STATUTORY_NOTICE_STATES.has(contributor.jurisdictionState)
    ) {
      const hasNotice = activeAssignments.some((a) => a.statutoryNoticeIncluded);
      if (!hasNotice) {
        gaps.push({
          code: 'MISSING_STATE_CARVEOUT_NOTICE',
          severity: 'medium',
          message: `Contributor in ${contributor.jurisdictionState} lacks mandatory statutory employee invention carve-out notice.`
        });
      }
    }
  }

  if ((contributor.externalEmployerAffiliation || contributor.universityLabAffiliation) && !contributor.employerWaiverVerified) {
    gaps.push({
      code: 'EXTERNAL_AFFILIATION_NO_WAIVER',
      severity: touchesCore ? 'high' : 'medium',
      message: `Contributor has external/university affiliation (${contributor.externalEmployerAffiliation || contributor.universityLabAffiliation}) without verified IP waiver.`
    });
  }

  const hasCritical = gaps.some((g) => g.severity === 'critical');
  const hasHigh = gaps.some((g) => g.severity === 'high');
  const status = hasCritical ? 'critical_gap' : hasHigh ? 'high_gap' : gaps.length > 0 ? 'advisory' : 'covered';
  const chainOfTitleClear = !hasCritical && !hasHigh;

  return {
    contributorId: contributor.id,
    fullName: contributor.fullName,
    contributorType: contributor.contributorType,
    jurisdictionState: contributor.jurisdictionState,
    commitCount: contributor.commitCount,
    repoIds: contributor.repoIds,
    touchesCore,
    assignmentCount: activeAssignments.length,
    status,
    chainOfTitleClear,
    gaps
  };
}

function computeCoverageSummary(state, options = {}) {
  const repoFilter = options.repoId || null;
  const contributors = (state.contributors || []).filter(
    (c) => !repoFilter || (c.repoIds || []).includes(repoFilter)
  );
  const evaluations = contributors.map((c) => evaluateContributorCoverage(state, c));

  const totalContributors = evaluations.length;
  const coveredContributors = evaluations.filter((e) => e.chainOfTitleClear).length;
  const totalCommits = evaluations.reduce((acc, e) => acc + e.commitCount, 0);
  const coveredCommits = evaluations.filter((e) => e.chainOfTitleClear).reduce((acc, e) => acc + e.commitCount, 0);

  const contributorCoverageBps = totalContributors > 0 ? Math.round((coveredContributors * 10000) / totalContributors) : 10000;
  const commitCoverageBps = totalCommits > 0 ? Math.round((coveredCommits * 10000) / totalCommits) : 10000;

  const byRepo = (state.repositories || [])
    .filter((r) => !repoFilter || r.id === repoFilter)
    .map((repo) => {
      const repoEvals = evaluations.filter((e) => e.repoIds.includes(repo.id));
      const repoCommits = repoEvals.reduce((acc, e) => acc + e.commitCount, 0);
      const repoCoveredCommits = repoEvals.filter((e) => e.chainOfTitleClear).reduce((acc, e) => acc + e.commitCount, 0);
      const repoGapCount = repoEvals.reduce((acc, e) => acc + e.gaps.length, 0);
      const repoCriticalCount = repoEvals.reduce(
        (acc, e) => acc + e.gaps.filter((g) => g.severity === 'critical').length,
        0
      );
      return {
        repoId: repo.id,
        name: repo.name,
        tier: repo.tier,
        contributorCount: repoEvals.length,
        coveredContributorCount: repoEvals.filter((e) => e.chainOfTitleClear).length,
        commitCoverageBps: repoCommits > 0 ? Math.round((repoCoveredCommits * 10000) / repoCommits) : 10000,
        gapCount: repoGapCount,
        criticalCount: repoCriticalCount
      };
    });

  const allGaps = [];
  for (const ev of evaluations) {
    for (const g of ev.gaps) {
      allGaps.push(Object.assign({ contributorId: ev.contributorId, fullName: ev.fullName, touchesCore: ev.touchesCore }, g));
    }
  }

  return {
    generatedAt: nowIso(),
    legalEntityName: state.workspace.legalEntityName,
    incorporationDate: state.workspace.incorporationDate,
    totalContributors,
    coveredContributors,
    contributorCoverageBps,
    totalCommits,
    coveredCommits,
    commitCoverageBps,
    criticalGapCount: allGaps.filter((g) => g.severity === 'critical').length,
    highGapCount: allGaps.filter((g) => g.severity === 'high').length,
    mediumGapCount: allGaps.filter((g) => g.severity === 'medium').length,
    evaluations,
    byRepo,
    gaps: allGaps,
    coverageSha256: sha256Hex(canonicalJson({
      legalEntityName: state.workspace.legalEntityName,
      contributorCoverageBps,
      commitCoverageBps,
      gapCodes: allGaps.map((g) => `${g.contributorId}:${g.code}`).sort()
    }))
  };
}

module.exports = {
  REPO_TIERS,
  CONTRIBUTOR_TYPES,
  AGREEMENT_TYPES,
  STATUTORY_NOTICE_STATES,
  lintAssignmentText,
  registerRepository,
  registerContributor,
  recordAssignment,
  evaluateContributorCoverage,
  computeCoverageSummary
};
