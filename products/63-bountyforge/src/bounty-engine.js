'use strict';

const {
  genId,
  nowIso,
  sha256Hex,
  signCertificate,
  scanSecretsInText,
  scrubSecretsInText,
  appendAudit
} = require('./security');
const { calculateCvss, evaluateScope, findPotentialDuplicates } = require('./cvss-engine');
const { storeVaultDocument } = require('./vault-engine');

const DEFAULT_PAYOUT_MATRIX = Object.freeze({
  low: { minCents: 10000, defaultCents: 25000, maxCents: 50000 },
  medium: { minCents: 50000, defaultCents: 100000, maxCents: 250000 },
  high: { minCents: 250000, defaultCents: 500000, maxCents: 1000000 },
  critical: { minCents: 1000000, defaultCents: 1500000, maxCents: 2500000 }
});

const DEFAULT_REMEDIATION_SLA_DAYS = Object.freeze({
  critical: 7,
  high: 14,
  medium: 30,
  low: 90
});

const DEFAULT_SAFE_HARBOR_CLAUSES = Object.freeze([
  'Authorized Good-Faith Security Research under Disclose.io Gold Standard Safe Harbor',
  'Waiver of DMCA / CFAA / Computer Misuse claims for compliant in-scope testing',
  'No extortion, no destruction of customer data, and prompt notification via BountyForge',
  '90-day Coordinated Vulnerability Disclosure (CVD) window with mutual extension protocol'
]);

const SEVERITY_REPUTATION = Object.freeze({
  none: 0,
  low: 15,
  medium: 35,
  high: 75,
  critical: 150
});

function assertIntCents(val, label) {
  const n = Number(val);
  if (!Number.isSafeInteger(n) || n < 0) {
    throw Object.assign(new Error(`${label} must be a non-negative safe integer in cents`), {
      statusCode: 400,
      code: 'INVALID_CENTS_AMOUNT'
    });
  }
  return n;
}

function normalizePayoutMatrix(matrix) {
  const src = matrix || DEFAULT_PAYOUT_MATRIX;
  const out = {};
  for (const sev of ['low', 'medium', 'high', 'critical']) {
    const band = src[sev] || DEFAULT_PAYOUT_MATRIX[sev];
    const minCents = assertIntCents(band.minCents, `${sev}.minCents`);
    const defaultCents = assertIntCents(band.defaultCents, `${sev}.defaultCents`);
    const maxCents = assertIntCents(band.maxCents, `${sev}.maxCents`);
    if (minCents > defaultCents || defaultCents > maxCents) {
      throw Object.assign(new Error(`Invalid payout band for ${sev}: require minCents <= defaultCents <= maxCents`), {
        statusCode: 400,
        code: 'INVALID_PAYOUT_MATRIX'
      });
    }
    out[sev] = { minCents, defaultCents, maxCents };
  }
  return out;
}

function lintProgram(program, referenceTimeMs = Date.now()) {
  const errors = [];
  const warnings = [];
  if (!program || typeof program !== 'object') {
    return { valid: false, errors: ['Program object is required'], warnings: [] };
  }
  if (!program.name || String(program.name).trim().length < 3) {
    errors.push('Program name must be at least 3 characters');
  }
  const assets = Array.isArray(program.scopeAssets) ? program.scopeAssets : [];
  const inScope = assets.filter((a) => a.inScope);
  if (inScope.length === 0) {
    errors.push('Program must define at least one in-scope asset');
  }
  if (!program.safeHarbor || !program.safeHarbor.enabled) {
    warnings.push('Gold-Standard Safe Harbor is disabled; researchers may hesitate to report');
  } else if (!Array.isArray(program.safeHarbor.clauses) || program.safeHarbor.clauses.length === 0) {
    errors.push('Safe Harbor is enabled but defines zero legal clauses');
  }

  const m = program.payoutMatrix || {};
  const levels = ['low', 'medium', 'high', 'critical'];
  let prevMax = -1;
  for (const sev of levels) {
    const band = m[sev];
    if (!band) {
      errors.push(`Missing payout matrix band: ${sev}`);
      continue;
    }
    if (!Number.isSafeInteger(band.minCents) || !Number.isSafeInteger(band.defaultCents) || !Number.isSafeInteger(band.maxCents)) {
      errors.push(`Payout band ${sev} must use exact integer cents`);
    } else if (band.minCents > band.defaultCents || band.defaultCents > band.maxCents) {
      errors.push(`Payout band ${sev} violates min <= default <= max`);
    } else if (prevMax > band.maxCents) {
      errors.push(`Payout matrix is not monotonic at ${sev} (maxCents < lower severity maxCents)`);
    }
    prevMax = band.maxCents;
  }

  const sla = program.remediationSlaDays || {};
  if ((sla.critical || 7) > (sla.high || 14) || (sla.high || 14) > (sla.medium || 30) || (sla.medium || 30) > (sla.low || 90)) {
    errors.push('Remediation SLA days must be ordered critical <= high <= medium <= low');
  }

  const st = program.securityTxt || {};
  if (!st.contact) {
    errors.push('RFC 9116 security.txt requires a Contact URI (mailto: or https:)');
  }
  if (!st.expiresAt) {
    errors.push('RFC 9116 security.txt requires an Expires ISO-8601 timestamp');
  } else {
    const expMs = Date.parse(st.expiresAt);
    if (Number.isNaN(expMs)) {
      errors.push('RFC 9116 security.txt expiresAt is not a valid ISO-8601 date');
    } else if (expMs <= referenceTimeMs) {
      errors.push('RFC 9116 security.txt Expires timestamp is already expired');
    } else if (expMs - referenceTimeMs > 366 * 86400 * 1000) {
      warnings.push('RFC 9116 Section 2.5.5 recommends Expires be <= 365 days in the future');
    }
  }

  return {
    valid: errors.length === 0,
    score: Math.max(0, 100 - errors.length * 25 - warnings.length * 10),
    errors,
    warnings
  };
}

function createProgram(state, input, actor) {
  const name = String(input.name || '').trim();
  if (name.length < 3) {
    throw Object.assign(new Error('Program name must be >= 3 characters'), { statusCode: 400, code: 'PROGRAM_NAME_REQUIRED' });
  }
  const slug = String(input.slug || name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')).slice(0, 60);
  if (state.programs.some((p) => p.slug === slug)) {
    throw Object.assign(new Error(`Program slug "${slug}" already exists`), { statusCode: 409, code: 'PROGRAM_SLUG_EXISTS' });
  }
  const payoutMatrix = normalizePayoutMatrix(input.payoutMatrix);
  const embargoDays = Number.isInteger(Number(input.embargoDays)) && Number(input.embargoDays) >= 14
    ? Number(input.embargoDays)
    : state.workspace.defaultEmbargoDays;

  const defaultExpires = new Date(Date.now() + 180 * 86400 * 1000).toISOString();
  const scopeAssets = Array.isArray(input.scopeAssets)
    ? input.scopeAssets.map((a) => ({
        id: a.id || genId('ast'),
        identifier: String(a.identifier || '').trim(),
        assetType: String(a.assetType || 'domain').trim(),
        inScope: a.inScope !== false,
        bountyEligible: a.bountyEligible !== false,
        criticality: String(a.criticality || 'tier1'),
        notes: String(a.notes || '').slice(0, 240)
      })).filter((a) => a.identifier.length > 0)
    : [];

  const program = {
    id: input.id || genId('prg'),
    slug,
    name: name.slice(0, 120),
    type: input.type === 'vdp' ? 'vdp' : 'bug_bounty',
    visibility: input.visibility === 'private' ? 'private' : 'public',
    status: 'active',
    embargoDays,
    firstResponseSlaHours: Number(input.firstResponseSlaHours || state.workspace.firstResponseSlaHours || 24),
    remediationSlaDays: Object.assign({}, DEFAULT_REMEDIATION_SLA_DAYS, input.remediationSlaDays || {}),
    payoutMatrix,
    scopeAssets,
    safeHarbor: {
      enabled: input.safeHarbor ? input.safeHarbor.enabled !== false : true,
      standard: (input.safeHarbor && input.safeHarbor.standard) || 'disclose-io-gold',
      policyVersion: (input.safeHarbor && input.safeHarbor.policyVersion) || '2026.1',
      clauses: (input.safeHarbor && Array.isArray(input.safeHarbor.clauses) && input.safeHarbor.clauses.length > 0)
        ? input.safeHarbor.clauses.map(String)
        : Array.from(DEFAULT_SAFE_HARBOR_CLAUSES)
    },
    securityTxt: {
      contact: (input.securityTxt && input.securityTxt.contact) || `mailto:${state.workspace.securityEmail}`,
      expiresAt: (input.securityTxt && input.securityTxt.expiresAt) || defaultExpires,
      policyUrl: (input.securityTxt && input.securityTxt.policyUrl) || `https://${state.workspace.primaryDomain}/security/policy`,
      acknowledgmentsUrl: (input.securityTxt && input.securityTxt.acknowledgmentsUrl) || `https://${state.workspace.primaryDomain}/security/hall-of-fame`,
      canonicalUrl: (input.securityTxt && input.securityTxt.canonicalUrl) || `https://${state.workspace.primaryDomain}/.well-known/security.txt`,
      preferredLanguages: (input.securityTxt && input.securityTxt.preferredLanguages) || 'en',
      hiringUrl: (input.securityTxt && input.securityTxt.hiringUrl) || null
    },
    createdBy: actor && actor.email ? actor.email : 'system',
    createdAt: nowIso(),
    updatedAt: nowIso()
  };

  state.programs.push(program);
  appendAudit(state, {
    action: 'program.created',
    actor,
    resourceType: 'program',
    resourceId: program.id,
    details: { slug: program.slug, type: program.type, scopeCount: program.scopeAssets.length }
  });
  return program;
}

function renderSecurityTxt(state, program, baseUrl = '') {
  const prog = program || state.programs[0];
  if (!prog) {
    return [
      `Contact: mailto:${state.workspace.securityEmail}`,
      `Expires: ${new Date(Date.now() + 180 * 86400 * 1000).toISOString()}`,
      'Preferred-Languages: en'
    ].join('\n') + '\n';
  }
  const st = prog.securityTxt || {};
  const origin = baseUrl || `https://${state.workspace.primaryDomain}`;
  const lines = [
    `# RFC 9116 security.txt — Managed by BountyForge for ${state.workspace.organizationName}`,
    `# Program: ${prog.name} (${prog.slug}) | Safe Harbor: ${prog.safeHarbor && prog.safeHarbor.enabled ? prog.safeHarbor.standard : 'none'}`,
    `# Active Ed25519 Signing Key: ${state.crypto.activeSigningKid}`,
    `Contact: ${st.contact || `mailto:${state.workspace.securityEmail}`}`,
    `Expires: ${st.expiresAt}`,
    `Encryption: ${origin}/.well-known/jwks.json`,
    `Acknowledgments: ${st.acknowledgmentsUrl || `${origin}/api/v1/public/hall-of-fame`}`,
    `Preferred-Languages: ${st.preferredLanguages || 'en'}`,
    `Canonical: ${st.canonicalUrl || `${origin}/.well-known/security.txt`}`,
    `Policy: ${st.policyUrl || `${origin}/security/policy`}`
  ];
  if (st.hiringUrl) lines.push(`Hiring: ${st.hiringUrl}`);
  return lines.join('\n') + '\n';
}

function registerResearcher(state, input, actor) {
  const handle = String(input.handle || '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
  const email = String(input.email || '').trim().toLowerCase();
  if (handle.length < 2) {
    throw Object.assign(new Error('Researcher handle must be >= 2 alphanumeric characters'), {
      statusCode: 400,
      code: 'INVALID_HANDLE'
    });
  }
  if (!email.includes('@')) {
    throw Object.assign(new Error('Valid researcher email is required'), { statusCode: 400, code: 'INVALID_EMAIL' });
  }
  if (state.researchers.some((r) => r.handle === handle || r.email === email)) {
    throw Object.assign(new Error('Researcher handle or email already exists'), {
      statusCode: 409,
      code: 'RESEARCHER_EXISTS'
    });
  }
  const researcher = {
    id: input.id || genId('res'),
    handle,
    displayName: String(input.displayName || handle).slice(0, 80),
    email,
    country: String(input.country || 'US').toUpperCase().slice(0, 4),
    taxFormType: String(input.taxFormType || 'none'),
    taxFormVerified: Boolean(input.taxFormVerified),
    taxVerifiedAt: input.taxFormVerified ? nowIso() : null,
    payoutMethod: String(input.payoutMethod || 'wire'),
    hallOfFameOptIn: input.hallOfFameOptIn !== false,
    reputationPoints: 0,
    validReportsCount: 0,
    totalPaidCents: 0,
    createdAt: nowIso()
  };
  state.researchers.push(researcher);
  appendAudit(state, {
    action: 'researcher.registered',
    actor,
    resourceType: 'researcher',
    resourceId: researcher.id,
    details: { handle: researcher.handle, country: researcher.country, taxFormVerified: researcher.taxFormVerified }
  });
  return researcher;
}

function verifyResearcherTax(state, researcherId, input, actor) {
  const researcher = state.researchers.find((r) => r.id === researcherId);
  if (!researcher) {
    throw Object.assign(new Error('Researcher not found'), { statusCode: 404, code: 'RESEARCHER_NOT_FOUND' });
  }
  const allowedForms = new Set(['W-9', 'W-8BEN', 'W-8BEN-E', 'exempt']);
  const formType = String(input.taxFormType || 'W-9');
  if (!allowedForms.has(formType)) {
    throw Object.assign(new Error(`Unsupported taxFormType: ${formType}`), { statusCode: 400, code: 'INVALID_TAX_FORM' });
  }
  researcher.taxFormType = formType;
  researcher.taxFormVerified = input.verified !== false;
  researcher.taxVerifiedAt = researcher.taxFormVerified ? nowIso() : null;
  researcher.taxVerifiedBy = actor && actor.email ? actor.email : 'system';
  appendAudit(state, {
    action: 'researcher.tax_verified',
    actor,
    resourceType: 'researcher',
    resourceId: researcher.id,
    details: { taxFormType: researcher.taxFormType, taxFormVerified: researcher.taxFormVerified }
  });
  return researcher;
}

function createBudgetPool(state, input, actor) {
  const program = state.programs.find((p) => p.id === input.programId);
  if (!program) {
    throw Object.assign(new Error('Program not found'), { statusCode: 404, code: 'PROGRAM_NOT_FOUND' });
  }
  const allocatedCents = assertIntCents(input.allocatedCents, 'allocatedCents');
  if (allocatedCents <= 0) {
    throw Object.assign(new Error('allocatedCents must be > 0'), { statusCode: 400, code: 'INVALID_CENTS_AMOUNT' });
  }
  const pool = {
    id: input.id || genId('pool'),
    programId: program.id,
    name: String(input.name || `${program.name} Bounty Pool`).slice(0, 100),
    fiscalPeriod: String(input.fiscalPeriod || '2026-Q4').slice(0, 32),
    currency: String(input.currency || state.workspace.currency || 'USD').toUpperCase(),
    allocatedCents,
    encumberedCents: 0,
    paidCents: 0,
    remainingCents: allocatedCents,
    lowBalanceAlertPct: Number(input.lowBalanceAlertPct || 15),
    createdBy: actor && actor.email ? actor.email : 'system',
    createdAt: nowIso()
  };
  state.payoutBudgets.push(pool);
  appendAudit(state, {
    action: 'budget_pool.created',
    actor,
    resourceType: 'budget_pool',
    resourceId: pool.id,
    details: { programId: pool.programId, allocatedCents: pool.allocatedCents, fiscalPeriod: pool.fiscalPeriod }
  });
  return pool;
}

function submitReport(state, input, actor) {
  const program = state.programs.find((p) => p.id === input.programId);
  if (!program) {
    throw Object.assign(new Error('Program not found'), { statusCode: 404, code: 'PROGRAM_NOT_FOUND' });
  }
  const researcher = state.researchers.find((r) => r.id === input.researcherId);
  if (!researcher) {
    throw Object.assign(new Error('Researcher not found'), { statusCode: 404, code: 'RESEARCHER_NOT_FOUND' });
  }
  if (actor && actor.role === 'researcher' && actor.scopedResearcherId && actor.scopedResearcherId !== researcher.id) {
    throw Object.assign(new Error('Scoped researcher API key cannot submit on behalf of another researcher'), {
      statusCode: 403,
      code: 'RESEARCHER_SCOPE_VIOLATION'
    });
  }
  const title = String(input.title || '').trim();
  const targetAsset = String(input.targetAsset || '').trim();
  if (title.length < 5) {
    throw Object.assign(new Error('Report title must be >= 5 characters'), { statusCode: 400, code: 'TITLE_REQUIRED' });
  }
  if (!targetAsset) {
    throw Object.assign(new Error('targetAsset is required'), { statusCode: 400, code: 'TARGET_ASSET_REQUIRED' });
  }

  const scopeEvaluation = evaluateScope(program, targetAsset);
  const potentialDuplicates = findPotentialDuplicates(state.reports, {
    programId: program.id,
    title,
    targetAsset,
    cweId: input.cweId,
    endpoint: input.endpoint
  });

  const submittedAt = input.submittedAt || nowIso();
  const submittedMs = Date.parse(submittedAt) || Date.now();
  const firstResponseDueAt = new Date(submittedMs + (program.firstResponseSlaHours || 24) * 3600 * 1000).toISOString();

  const rawPoc = String(input.proofOfConcept || '');
  const secretFindings = scanSecretsInText(`${input.description || ''}\n${rawPoc}`);

  const reportId = input.id || genId('rep');
  let pocVaultDocId = null;
  if (rawPoc && input.encryptPoc !== false) {
    const vdoc = storeVaultDocument(
      state,
      {
        title: `Encrypted PoC — ${title.slice(0, 80)}`,
        docType: 'poc_exploit',
        reportId,
        researcherId: researcher.id,
        content: rawPoc,
        legalHold: Boolean(input.legalHoldPoc)
      },
      actor
    );
    pocVaultDocId = vdoc.id;
  }

  let safeHarborCert = null;
  if (scopeEvaluation.inScope && scopeEvaluation.safeHarborApplies) {
    safeHarborCert = signCertificate(state, 'BFSH1', {
      organization: state.workspace.organizationName,
      programId: program.id,
      programSlug: program.slug,
      reportId,
      researcherId: researcher.id,
      researcherHandle: researcher.handle,
      targetAsset,
      matchedScopeAsset: scopeEvaluation.matchedAsset.identifier,
      safeHarborStandard: program.safeHarbor.standard,
      policyVersion: program.safeHarbor.policyVersion,
      submittedAt
    });
    state.certificates.push(safeHarborCert);
  }

  const report = {
    id: reportId,
    programId: program.id,
    researcherId: researcher.id,
    researcherHandle: researcher.handle,
    title: title.slice(0, 180),
    description: scrubSecretsInText(String(input.description || '').slice(0, 4000)),
    targetAsset,
    endpoint: String(input.endpoint || '').slice(0, 240),
    cweId: String(input.cweId || 'CWE-000').toUpperCase().slice(0, 24),
    activelyExploited: Boolean(input.activelyExploited),
    pocVaultDocId,
    pocSecretLeakWarnings: secretFindings,
    scopeEvaluation,
    potentialDuplicates,
    status: 'new',
    severity: null,
    cvss: null,
    recommendedBounty: null,
    duplicateOfReportId: null,
    cveId: null,
    fixCommitSha: null,
    fixedVersion: null,
    safeHarborCertId: safeHarborCert ? safeHarborCert.certId : null,
    safeHarborCertToken: safeHarborCert ? safeHarborCert.token : null,
    remediationCertId: null,
    remediationCertToken: null,
    submittedAt,
    firstResponseDueAt,
    firstRespondedAt: null,
    triagedAt: null,
    remediationDueAt: null,
    disclosureDueAt: null,
    resolvedAt: null,
    disclosedAt: null,
    comments: [],
    internalNotes: []
  };

  state.reports.push(report);
  appendAudit(state, {
    action: 'report.submitted',
    actor,
    resourceType: 'report',
    resourceId: report.id,
    details: {
      programId: program.id,
      researcherId: researcher.id,
      inScope: scopeEvaluation.inScope,
      safeHarborIssued: Boolean(safeHarborCert),
      duplicateCandidates: potentialDuplicates.length,
      secretWarnings: secretFindings.length
    }
  });
  return { report, safeHarborCertificate: safeHarborCert };
}

function triageReport(state, reportId, input, actor) {
  const report = state.reports.find((r) => r.id === reportId);
  if (!report) {
    throw Object.assign(new Error('Report not found'), { statusCode: 404, code: 'REPORT_NOT_FOUND' });
  }
  const program = state.programs.find((p) => p.id === report.programId);
  const allowedStatuses = new Set(['triaging', 'triaged', 'needs_more_info', 'informative', 'not_applicable', 'out_of_scope', 'remediating']);
  const nextStatus = String(input.status || 'triaged');
  if (!allowedStatuses.has(nextStatus)) {
    throw Object.assign(new Error(`Invalid triage status: ${nextStatus}`), { statusCode: 400, code: 'INVALID_STATUS' });
  }

  let cvssResult = report.cvss;
  if (input.cvssVector) {
    cvssResult = calculateCvss(input.cvssVector);
    report.cvss = cvssResult;
    report.severity = input.severityOverride || cvssResult.severity;
  } else if (input.severity) {
    report.severity = String(input.severity).toLowerCase();
  }

  if (input.cweId) report.cweId = String(input.cweId).toUpperCase().slice(0, 24);
  if (input.activelyExploited !== undefined) report.activelyExploited = Boolean(input.activelyExploited);

  const now = nowIso();
  if (!report.firstRespondedAt) report.firstRespondedAt = now;
  report.status = nextStatus;

  if (nextStatus === 'triaged' || nextStatus === 'remediating') {
    if (!report.severity || report.severity === 'none') {
      throw Object.assign(new Error('Triaged report requires a valid CVSS vector or severity (low/medium/high/critical)'), {
        statusCode: 400,
        code: 'SEVERITY_REQUIRED'
      });
    }
    if (!report.triagedAt) {
      report.triagedAt = now;
      const slaDays = (program.remediationSlaDays && program.remediationSlaDays[report.severity]) || 30;
      const baseMs = Date.parse(report.submittedAt) || Date.now();
      report.remediationDueAt = input.remediationDueAt || new Date(Date.now() + slaDays * 86400 * 1000).toISOString();
      report.disclosureDueAt = input.disclosureDueAt || new Date(baseMs + (program.embargoDays || 90) * 86400 * 1000).toISOString();

      const researcher = state.researchers.find((r) => r.id === report.researcherId);
      if (researcher) {
        researcher.validReportsCount += 1;
        researcher.reputationPoints += (SEVERITY_REPUTATION[report.severity] || 10);
      }
    }
    const band = program.payoutMatrix[report.severity];
    if (band && report.scopeEvaluation.eligibleForBounty) {
      report.recommendedBounty = Object.assign({ severity: report.severity }, band);
    }
  }

  if (input.internalNote) {
    report.internalNotes.push({
      id: genId('note'),
      author: actor && actor.email ? actor.email : 'system',
      body: String(input.internalNote).slice(0, 2000),
      createdAt: now
    });
  }
  if (input.publicComment) {
    report.comments.push({
      id: genId('cmt'),
      author: actor && actor.email ? actor.email : 'triage',
      authorRole: actor && actor.role ? actor.role : 'triage_lead',
      body: scrubSecretsInText(String(input.publicComment).slice(0, 2000)),
      createdAt: now
    });
  }

  appendAudit(state, {
    action: 'report.triaged',
    actor,
    resourceType: 'report',
    resourceId: report.id,
    details: {
      status: report.status,
      severity: report.severity,
      cvssScore: report.cvss ? report.cvss.baseScore : null,
      cvssVersion: report.cvss ? report.cvss.version : null
    }
  });
  return report;
}

function markDuplicate(state, reportId, primaryReportId, actor) {
  const report = state.reports.find((r) => r.id === reportId);
  if (!report) throw Object.assign(new Error('Report not found'), { statusCode: 404, code: 'REPORT_NOT_FOUND' });
  const primary = state.reports.find((r) => r.id === primaryReportId);
  if (!primary) throw Object.assign(new Error('Primary report not found'), { statusCode: 404, code: 'PRIMARY_REPORT_NOT_FOUND' });
  if (report.id === primary.id) {
    throw Object.assign(new Error('Report cannot be marked duplicate of itself'), { statusCode: 400, code: 'SELF_DUPLICATE' });
  }
  report.status = 'duplicate';
  report.duplicateOfReportId = primary.id;
  if (!report.firstRespondedAt) report.firstRespondedAt = nowIso();
  appendAudit(state, {
    action: 'report.marked_duplicate',
    actor,
    resourceType: 'report',
    resourceId: report.id,
    details: { duplicateOfReportId: primary.id }
  });
  return report;
}

function addReportComment(state, reportId, { body, internal = false }, actor) {
  const report = state.reports.find((r) => r.id === reportId);
  if (!report) throw Object.assign(new Error('Report not found'), { statusCode: 404, code: 'REPORT_NOT_FOUND' });
  const text = String(body || '').trim();
  if (!text) throw Object.assign(new Error('Comment body is required'), { statusCode: 400, code: 'COMMENT_REQUIRED' });
  const entry = {
    id: genId(internal ? 'note' : 'cmt'),
    author: actor && actor.email ? actor.email : 'system',
    authorRole: actor && actor.role ? actor.role : 'system',
    body: internal ? text.slice(0, 2000) : scrubSecretsInText(text.slice(0, 2000)),
    createdAt: nowIso()
  };
  if (internal) {
    report.internalNotes.push(entry);
  } else {
    report.comments.push(entry);
  }
  appendAudit(state, {
    action: internal ? 'report.internal_note_added' : 'report.comment_added',
    actor,
    resourceType: 'report',
    resourceId: report.id,
    details: { commentId: entry.id, internal }
  });
  return entry;
}

function proposePayout(state, input, actor) {
  const report = state.reports.find((r) => r.id === input.reportId);
  if (!report) throw Object.assign(new Error('Report not found'), { statusCode: 404, code: 'REPORT_NOT_FOUND' });
  const program = state.programs.find((p) => p.id === report.programId);
  const researcher = state.researchers.find((r) => r.id === report.researcherId);
  const pool = state.payoutBudgets.find((b) => b.id === input.budgetPoolId) ||
    state.payoutBudgets.find((b) => b.programId === program.id);
  if (!pool) {
    throw Object.assign(new Error('No payout budget pool found for this program'), { statusCode: 404, code: 'BUDGET_POOL_NOT_FOUND' });
  }

  const amountCents = assertIntCents(input.amountCents, 'amountCents');
  if (amountCents <= 0) {
    throw Object.assign(new Error('Bounty payout amountCents must be > 0'), { statusCode: 400, code: 'INVALID_CENTS_AMOUNT' });
  }

  const approvedWaivers = state.embargoWaivers.filter((w) => w.reportId === report.id && w.status === 'approved');

  if (report.status === 'duplicate') {
    const hasDupWaiver = approvedWaivers.some((w) => w.waiverType === 'duplicate_goodwill_bonus');
    if (!hasDupWaiver) {
      throw Object.assign(new Error('Duplicate reports cannot receive bounty payouts without an approved duplicate_goodwill_bonus waiver'), {
        statusCode: 409,
        code: 'DUPLICATE_PAYOUT_BLOCKED'
      });
    }
  }

  if (!report.scopeEvaluation.inScope || !report.scopeEvaluation.eligibleForBounty) {
    const hasScopeWaiver = approvedWaivers.some((w) => w.waiverType === 'out_of_scope_exception');
    if (!hasScopeWaiver) {
      throw Object.assign(new Error('Out-of-scope or non-bounty-eligible report requires an approved out_of_scope_exception waiver'), {
        statusCode: 409,
        code: 'OUT_OF_SCOPE_PAYOUT_BLOCKED'
      });
    }
  }

  const sev = report.severity || 'low';
  const band = program.payoutMatrix[sev] || program.payoutMatrix.low;
  const outOfBand = amountCents > band.maxCents;
  if (outOfBand) {
    const hasBandWaiver = approvedWaivers.some((w) => w.waiverType === 'out_of_band_bounty');
    if (!hasBandWaiver) {
      throw Object.assign(
        new Error(`Payout ${amountCents}c exceeds ${sev} matrix cap ${band.maxCents}c without an approved out_of_band_bounty waiver`),
        { statusCode: 409, code: 'OUT_OF_BAND_WAIVER_REQUIRED' }
      );
    }
  }

  if (pool.remainingCents < amountCents) {
    throw Object.assign(
      new Error(`Budget pool "${pool.name}" has insufficient remaining balance (${pool.remainingCents}c < ${amountCents}c)`),
      { statusCode: 409, code: 'BUDGET_POOL_EXHAUSTED' }
    );
  }

  pool.encumberedCents += amountCents;
  pool.remainingCents = pool.allocatedCents - pool.encumberedCents - pool.paidCents;

  const payout = {
    id: input.id || genId('pay'),
    reportId: report.id,
    programId: program.id,
    researcherId: researcher.id,
    researcherHandle: researcher.handle,
    budgetPoolId: pool.id,
    severity: sev,
    cvssScore: report.cvss ? report.cvss.baseScore : null,
    amountCents,
    bonusCents: assertIntCents(input.bonusCents || 0, 'bonusCents'),
    currency: pool.currency,
    outOfBand,
    rationale: String(input.rationale || `Bounty award for ${sev} finding`).slice(0, 500),
    status: 'pending_approval',
    proposedBy: actor && actor.email ? actor.email : 'system',
    proposedAt: nowIso(),
    approvedBy: null,
    approvedAt: null,
    settledAt: null,
    certId: null,
    certToken: null
  };

  state.bountyPayouts.push(payout);
  appendAudit(state, {
    action: 'payout.proposed',
    actor,
    resourceType: 'bounty_payout',
    resourceId: payout.id,
    details: { reportId: report.id, amountCents, budgetPoolId: pool.id, outOfBand }
  });
  return { payout, budgetPool: pool };
}

function approvePayout(state, payoutId, actor) {
  const payout = state.bountyPayouts.find((p) => p.id === payoutId);
  if (!payout) throw Object.assign(new Error('Bounty payout not found'), { statusCode: 404, code: 'PAYOUT_NOT_FOUND' });
  if (payout.status !== 'pending_approval') {
    throw Object.assign(new Error(`Payout is already ${payout.status}`), { statusCode: 409, code: 'INVALID_PAYOUT_STATE' });
  }
  const approverEmail = actor && actor.email ? actor.email.toLowerCase() : 'system';
  if (approverEmail === String(payout.proposedBy || '').toLowerCase()) {
    throw Object.assign(new Error('Strict Segregation of Duties: payout proposer cannot self-approve settlement'), {
      statusCode: 409,
      code: 'SELF_APPROVAL_FORBIDDEN'
    });
  }

  const researcher = state.researchers.find((r) => r.id === payout.researcherId);
  const projectedTotal = (researcher ? researcher.totalPaidCents : 0) + payout.amountCents;
  if (researcher && projectedTotal >= state.workspace.taxThresholdCents && !researcher.taxFormVerified) {
    throw Object.assign(
      new Error(`IRS 1099 / W-8BEN tax form verification required for researcher "${researcher.handle}" (cumulative >= ${state.workspace.taxThresholdCents}c)`),
      { statusCode: 409, code: 'TAX_FORM_REQUIRED' }
    );
  }

  const pool = state.payoutBudgets.find((b) => b.id === payout.budgetPoolId);
  if (pool) {
    pool.encumberedCents = Math.max(0, pool.encumberedCents - payout.amountCents);
    pool.paidCents += payout.amountCents;
    pool.remainingCents = pool.allocatedCents - pool.encumberedCents - pool.paidCents;
  }

  const now = nowIso();
  payout.status = 'settled';
  payout.approvedBy = approverEmail;
  payout.approvedAt = now;
  payout.settledAt = now;

  if (researcher) {
    researcher.totalPaidCents += payout.amountCents;
    researcher.reputationPoints += 25;
  }

  const report = state.reports.find((r) => r.id === payout.reportId);
  const cert = signCertificate(state, 'BFPT1', {
    organization: state.workspace.organizationName,
    payoutId: payout.id,
    reportId: payout.reportId,
    programId: payout.programId,
    researcherId: payout.researcherId,
    researcherHandle: payout.researcherHandle,
    amountCents: payout.amountCents,
    currency: payout.currency,
    severity: payout.severity,
    cvssVector: report && report.cvss ? report.cvss.vector : null,
    cvssScore: report && report.cvss ? report.cvss.baseScore : null,
    taxFormType: researcher ? researcher.taxFormType : 'unknown',
    proposedBy: payout.proposedBy,
    approvedBy: payout.approvedBy,
    settledAt: now
  });
  payout.certId = cert.certId;
  payout.certToken = cert.token;
  state.certificates.push(cert);

  appendAudit(state, {
    action: 'payout.settled',
    actor,
    resourceType: 'bounty_payout',
    resourceId: payout.id,
    details: { reportId: payout.reportId, amountCents: payout.amountCents, certId: cert.certId }
  });
  return { payout, certificate: cert, budgetPool: pool };
}

function resolveReport(state, reportId, input, actor) {
  const report = state.reports.find((r) => r.id === reportId);
  if (!report) throw Object.assign(new Error('Report not found'), { statusCode: 404, code: 'REPORT_NOT_FOUND' });
  if (!['triaged', 'remediating'].includes(report.status)) {
    throw Object.assign(new Error(`Cannot resolve report in status "${report.status}"`), {
      statusCode: 409,
      code: 'INVALID_REPORT_STATE'
    });
  }

  const now = nowIso();
  report.status = 'resolved';
  report.resolvedAt = now;
  report.fixCommitSha = String(input.fixCommitSha || '').trim().slice(0, 64) || null;
  report.fixedVersion = String(input.fixedVersion || '').trim().slice(0, 64) || null;
  if (input.cveId) report.cveId = String(input.cveId).toUpperCase().trim().slice(0, 32);

  const cert = signCertificate(state, 'BFVD1', {
    organization: state.workspace.organizationName,
    certificateType: 'remediation_verified',
    reportId: report.id,
    programId: report.programId,
    researcherHandle: report.researcherHandle,
    cweId: report.cweId,
    cveId: report.cveId,
    severity: report.severity,
    cvssVector: report.cvss ? report.cvss.vector : null,
    cvssScore: report.cvss ? report.cvss.baseScore : null,
    fixCommitSha: report.fixCommitSha,
    fixedVersion: report.fixedVersion,
    verifiedBy: actor && actor.email ? actor.email : 'system',
    resolvedAt: now
  });
  report.remediationCertId = cert.certId;
  report.remediationCertToken = cert.token;
  state.certificates.push(cert);

  appendAudit(state, {
    action: 'report.resolved',
    actor,
    resourceType: 'report',
    resourceId: report.id,
    details: { fixCommitSha: report.fixCommitSha, fixedVersion: report.fixedVersion, cveId: report.cveId, certId: cert.certId }
  });
  return { report, certificate: cert };
}

function publishDisclosure(state, reportId, input, actor) {
  const report = state.reports.find((r) => r.id === reportId);
  if (!report) throw Object.assign(new Error('Report not found'), { statusCode: 404, code: 'REPORT_NOT_FOUND' });
  if (report.status !== 'resolved' && !input.forceUnpatchedDisclosure) {
    throw Object.assign(new Error('Report must be resolved before coordinated public disclosure'), {
      statusCode: 409,
      code: 'REPORT_NOT_RESOLVED'
    });
  }
  const researcher = state.researchers.find((r) => r.id === report.researcherId);
  const now = nowIso();
  const advisoryId = input.advisoryId || `BFSA-${new Date().getUTCFullYear()}-${String(state.disclosures.length + 1).padStart(4, '0')}`;
  if (input.cveId) report.cveId = String(input.cveId).toUpperCase().trim().slice(0, 32);

  // Automatically scrub any accidentally pasted live credentials before publishing public advisory
  const publicSummary = scrubSecretsInText(String(input.summary || report.description || report.title).slice(0, 3000));
  const remediationNotes = scrubSecretsInText(String(input.remediationNotes || `Patched in version ${report.fixedVersion || 'latest'}`).slice(0, 1500));

  const cert = signCertificate(state, 'BFVD1', {
    organization: state.workspace.organizationName,
    certificateType: 'coordinated_disclosure_advisory',
    advisoryId,
    reportId: report.id,
    cveId: report.cveId,
    cweId: report.cweId,
    severity: report.severity,
    cvssScore: report.cvss ? report.cvss.baseScore : null,
    creditedResearcher: researcher && researcher.hallOfFameOptIn ? researcher.handle : 'Anonymous Researcher',
    fixedVersion: report.fixedVersion,
    summarySha256: sha256Hex(publicSummary),
    publishedAt: now
  });
  state.certificates.push(cert);

  const disclosure = {
    id: genId('disc'),
    advisoryId,
    reportId: report.id,
    programId: report.programId,
    cveId: report.cveId,
    cweId: report.cweId,
    title: scrubSecretsInText(String(input.title || report.title).slice(0, 180)),
    severity: report.severity,
    cvssVector: report.cvss ? report.cvss.vector : null,
    cvssScore: report.cvss ? report.cvss.baseScore : null,
    summary: publicSummary,
    remediationNotes,
    fixedVersion: report.fixedVersion,
    creditedResearcher: researcher && researcher.hallOfFameOptIn ? researcher.handle : 'Anonymous Researcher',
    certId: cert.certId,
    certToken: cert.token,
    publishedBy: actor && actor.email ? actor.email : 'system',
    publishedAt: now
  };

  report.status = 'disclosed';
  report.disclosedAt = now;
  state.disclosures.push(disclosure);

  appendAudit(state, {
    action: 'disclosure.published',
    actor,
    resourceType: 'disclosure',
    resourceId: disclosure.id,
    details: { advisoryId, reportId: report.id, cveId: disclosure.cveId, certId: cert.certId }
  });
  return { disclosure, certificate: cert };
}

function getHallOfFame(state) {
  return state.researchers
    .filter((r) => r.hallOfFameOptIn && r.reputationPoints > 0)
    .map((r) => ({
      handle: r.handle,
      displayName: r.displayName,
      country: r.country,
      reputationPoints: r.reputationPoints,
      validReportsCount: r.validReportsCount
    }))
    .sort((a, b) => b.reputationPoints - a.reputationPoints || b.validReportsCount - a.validReportsCount);
}

module.exports = {
  DEFAULT_PAYOUT_MATRIX,
  DEFAULT_REMEDIATION_SLA_DAYS,
  DEFAULT_SAFE_HARBOR_CLAUSES,
  lintProgram,
  createProgram,
  renderSecurityTxt,
  registerResearcher,
  verifyResearcherTax,
  createBudgetPool,
  submitReport,
  triageReport,
  markDuplicate,
  addReportComment,
  proposePayout,
  approvePayout,
  resolveReport,
  publishDisclosure,
  getHallOfFame
};
