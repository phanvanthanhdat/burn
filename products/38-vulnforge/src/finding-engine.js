'use strict';

const {
  randomId,
  sanitizeObject,
  signEd25519Certificate,
  encryptVaultBlob,
  decryptVaultBlob
} = require('./security');
const {
  DEFAULT_SLA_POLICY,
  evaluateRiskPriority,
  computeSlaStatus,
  computeFindingFingerprint
} = require('./risk-engine');

const VALID_EXPOSURES = new Set(['internet_facing', 'internal_prod', 'staging', 'dev']);
const VALID_TIERS = new Set(['tier_0_crown_jewel', 'tier_1_critical', 'tier_2_standard', 'tier_3_low']);
const VALID_STATUSES = new Set([
  'open',
  'triaged',
  'in_progress',
  'ready_for_retest',
  'retest_failed',
  'verified_fixed',
  'risk_accepted',
  'false_positive',
  'duplicate'
]);

function httpError(statusCode, code, message) {
  const err = new Error(message || code);
  err.statusCode = statusCode;
  err.code = code;
  return err;
}

function getActiveSigningKey(state) {
  const keys = state.signingKeys || [];
  const active = keys.find((k) => k.kid === state.activeSigningKid) || keys[0];
  if (!active) throw httpError(500, 'NO_SIGNING_KEY', 'No Ed25519 signing key configured');
  return active;
}

function getActiveVaultKey(state) {
  const keys = state.vaultKeys || [];
  const active = keys.find((k) => k.kid === state.activeVaultKid) || keys[0];
  if (!active) throw httpError(500, 'NO_VAULT_KEY', 'No AES-256-GCM vault key configured');
  return active;
}

function createAsset(state, rawBody, actor) {
  const body = sanitizeObject(rawBody || {});
  const name = String(body.name || '').trim();
  if (!name) throw httpError(400, 'ASSET_NAME_REQUIRED', 'Asset name is required');
  const exposure = VALID_EXPOSURES.has(body.exposure) ? body.exposure : 'internal_prod';
  const tier = VALID_TIERS.has(body.tier) ? body.tier : 'tier_2_standard';
  const nowIso = new Date().toISOString();

  const asset = {
    id: randomId('ast'),
    name,
    type: String(body.type || 'web_service'),
    repoUrl: String(body.repoUrl || ''),
    exposure,
    tier,
    ownerTeam: String(body.ownerTeam || 'platform'),
    ownerEmail: String(body.ownerEmail || 'eng-lead@acme.dev').toLowerCase(),
    frameworks: Array.isArray(body.frameworks) && body.frameworks.length > 0
      ? body.frameworks.map(String)
      : ['SOC2_CC7_1', 'ISO27001_A8_8'],
    createdBy: actor,
    createdAt: nowIso,
    updatedAt: nowIso
  };
  state.assets.push(asset);
  return asset;
}

function evaluateAssetSecurityGate(state, assetId, options = {}, nowIso = new Date().toISOString()) {
  const asset = (state.assets || []).find((a) => a.id === assetId);
  if (!asset) throw httpError(404, 'ASSET_NOT_FOUND', `Asset not found: ${assetId}`);

  const maxCritical = Number.isFinite(Number(options.maxCritical)) ? Number(options.maxCritical) : 0;
  const maxHigh = Number.isFinite(Number(options.maxHigh)) ? Number(options.maxHigh) : 0;
  const blockOnKev = options.blockOnKev !== false;
  const blockOnSlaBreach = options.blockOnSlaBreach !== false;
  const minScore = Number.isFinite(Number(options.minScore)) ? Number(options.minScore) : 80;

  const activeStatuses = new Set(['open', 'triaged', 'in_progress', 'ready_for_retest', 'retest_failed']);
  const findings = (state.findings || []).filter((f) => f.assetId === assetId);
  const openFindings = findings.filter((f) => activeStatuses.has(f.status));

  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let kevCount = 0;
  let slaBreachedCount = 0;
  const blockingFindings = [];

  for (const f of openFindings) {
    const sla = computeSlaStatus(f, state.slaPolicy, nowIso);
    const sev = f.effectiveSeverity || f.severity;
    if (sev === 'critical') criticalCount += 1;
    else if (sev === 'high') highCount += 1;
    else if (sev === 'medium') mediumCount += 1;
    else if (sev === 'low') lowCount += 1;

    if (f.isKev) kevCount += 1;
    if (sla.slaState === 'BREACHED') slaBreachedCount += 1;

    if (sev === 'critical' || f.isKev || sla.slaState === 'BREACHED') {
      blockingFindings.push({
        id: f.id,
        refCode: f.refCode,
        title: f.title,
        severity: sev,
        isKev: f.isKev,
        slaState: sla.slaState,
        dueAt: sla.dueAt
      });
    }
  }

  let penalty = criticalCount * 28 + highCount * 12 + mediumCount * 4 + lowCount * 1 + kevCount * 20 + slaBreachedCount * 15;
  const score = Math.max(0, Math.min(100, 100 - penalty));

  const blockers = [];
  if (blockOnKev && kevCount > 0) blockers.push(`OPEN_CISA_KEV(${kevCount})`);
  if (criticalCount > maxCritical) blockers.push(`CRITICAL_EXCEEDS_MAX(${criticalCount}>${maxCritical})`);
  if (highCount > maxHigh) blockers.push(`HIGH_EXCEEDS_MAX(${highCount}>${maxHigh})`);
  if (blockOnSlaBreach && slaBreachedCount > 0) blockers.push(`SLA_BREACHED(${slaBreachedCount})`);
  if (score < minScore) blockers.push(`SCORE_BELOW_MIN(${score}<${minScore})`);

  return {
    assetId: asset.id,
    assetName: asset.name,
    exposure: asset.exposure,
    tier: asset.tier,
    score,
    passed: blockers.length === 0,
    openTotal: openFindings.length,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    kevCount,
    slaBreachedCount,
    blockers,
    blockingFindings,
    evaluatedAt: nowIso
  };
}

function createEngagement(state, rawBody, actor) {
  const body = sanitizeObject(rawBody || {});
  const name = String(body.name || '').trim();
  if (!name) throw httpError(400, 'ENGAGEMENT_NAME_REQUIRED', 'Engagement name is required');
  const scopeAssetIds = Array.isArray(body.scopeAssetIds) ? body.scopeAssetIds.map(String) : [];
  for (const aid of scopeAssetIds) {
    if (!(state.assets || []).some((a) => a.id === aid)) {
      throw httpError(400, 'INVALID_SCOPE_ASSET', `Unknown scope assetId: ${aid}`);
    }
  }
  const nowIso = new Date().toISOString();
  const engagement = {
    id: randomId('eng'),
    name,
    vendorName: String(body.vendorName || 'Internal AppSec'),
    leadPentesterName: String(body.leadPentesterName || 'Lead Researcher'),
    leadPentesterEmail: String(body.leadPentesterEmail || 'pentester@vendor.sec').toLowerCase(),
    engagementType: String(body.engagementType || 'external_pentest'),
    scopeAssetIds,
    startDate: body.startDate || nowIso.slice(0, 10),
    endDate: body.endDate || new Date(Date.now() + 14 * 86400000).toISOString().slice(0, 10),
    status: String(body.status || 'active'),
    createdBy: actor,
    createdAt: nowIso,
    updatedAt: nowIso
  };
  state.engagements.push(engagement);
  return engagement;
}

function createFinding(state, rawBody, actor, nowIso = new Date().toISOString()) {
  const body = sanitizeObject(rawBody || {});
  const asset = (state.assets || []).find((a) => a.id === body.assetId);
  if (!asset) throw httpError(404, 'ASSET_NOT_FOUND', `Asset not found: ${body.assetId}`);
  const title = String(body.title || '').trim();
  if (!title) throw httpError(400, 'TITLE_REQUIRED', 'Finding title is required');

  const risk = evaluateRiskPriority({
    severity: body.severity,
    cvssScore: body.cvssScore,
    cvssVector: body.cvssVector,
    epssScore: body.epssScore,
    isKev: Boolean(body.isKev)
  }, asset);

  const fingerprint = computeFindingFingerprint({
    assetId: asset.id,
    ruleId: body.ruleId,
    cveId: body.cveId,
    cweId: body.cweId,
    filePath: body.filePath,
    startLine: body.startLine,
    endpoint: body.endpoint,
    title
  });

  const finding = {
    id: randomId('fnd'),
    refCode: `VF-${String((state.findings || []).length + 1001)}`,
    assetId: asset.id,
    engagementId: body.engagementId || null,
    fingerprint,
    externalFingerprint: body.externalFingerprint || null,
    source: String(body.source || 'pentest'),
    toolName: String(body.toolName || 'manual'),
    ruleId: body.ruleId || null,
    cveId: body.cveId || null,
    cweId: body.cweId || null,
    title: title.slice(0, 200),
    description: String(body.description || ''),
    remediationGuidance: String(body.remediationGuidance || ''),
    filePath: String(body.filePath || ''),
    startLine: body.startLine ? Number(body.startLine) : null,
    endpoint: String(body.endpoint || ''),
    severity: risk.severity,
    effectiveSeverity: risk.effectiveSeverity,
    cvssVector: body.cvssVector || null,
    cvssScore: risk.cvssScore,
    epssScore: risk.epssScore,
    isKev: risk.isKev,
    compositeRiskScore: risk.compositeRiskScore,
    priorityBucket: risk.priorityBucket,
    riskFactors: risk.factors,
    status: 'open',
    ownerTeam: String(body.ownerTeam || asset.ownerTeam || 'engineering'),
    assigneeEmail: body.assigneeEmail ? String(body.assigneeEmail).toLowerCase() : asset.ownerEmail,
    reportedBy: String(body.reportedBy || actor).toLowerCase(),
    internalNotes: String(body.internalNotes || ''),
    fixedBy: null,
    fixCommitSha: null,
    fixPrUrl: null,
    fixNotes: null,
    fixedAt: null,
    verifiedBy: null,
    verifiedAt: null,
    retestNotes: null,
    retestFailCount: 0,
    retestCertificate: null,
    activeWaiverId: null,
    waiverExpiresAt: null,
    vaultItemIds: [],
    occurrenceCount: 1,
    regressionCount: 0,
    discoveredAt: body.discoveredAt || nowIso,
    lastSeenAt: nowIso,
    createdAt: nowIso,
    updatedAt: nowIso,
    timeline: [
      {
        ts: nowIso,
        event: 'FINDING_CREATED',
        actor,
        note: `Created (${risk.effectiveSeverity.toUpperCase()}, CVSS ${risk.cvssScore}, risk ${risk.compositeRiskScore}/100)`
      }
    ]
  };

  const sla = computeSlaStatus(finding, state.slaPolicy, nowIso);
  finding.slaDueAt = sla.dueAt;

  if (body.pocPayload) {
    const vaultItem = storePocVaultItem(state, {
      findingId: finding.id,
      title: body.pocTitle || `${finding.refCode} PoC Evidence`,
      contentType: body.pocContentType || 'text/plain',
      payload: String(body.pocPayload)
    }, actor);
    finding.vaultItemIds.push(vaultItem.id);
  }

  state.findings.push(finding);
  return finding;
}

function triageFinding(state, findingId, rawBody, actor) {
  const finding = (state.findings || []).find((f) => f.id === findingId);
  if (!finding) throw httpError(404, 'FINDING_NOT_FOUND', `Finding not found: ${findingId}`);
  const body = sanitizeObject(rawBody || {});
  const nowIso = new Date().toISOString();
  const asset = (state.assets || []).find((a) => a.id === finding.assetId);

  if (body.status) {
    if (!VALID_STATUSES.has(body.status)) {
      throw httpError(400, 'INVALID_STATUS', `Unsupported status: ${body.status}`);
    }
    if (body.status === 'verified_fixed') {
      throw httpError(409, 'RETEST_VERIFICATION_REQUIRED', 'Use POST /api/findings/:id/retest for dual-control verification');
    }
    finding.status = body.status;
    if (body.status === 'false_positive' || body.status === 'duplicate') {
      finding.closedAt = nowIso;
    }
  } else if (finding.status === 'open') {
    finding.status = 'triaged';
  }

  if (body.assigneeEmail !== undefined) finding.assigneeEmail = String(body.assigneeEmail).toLowerCase();
  if (body.ownerTeam !== undefined) finding.ownerTeam = String(body.ownerTeam);
  if (body.internalNotes !== undefined) finding.internalNotes = String(body.internalNotes);
  if (body.remediationGuidance !== undefined) finding.remediationGuidance = String(body.remediationGuidance);
  if (body.cvssVector !== undefined || body.cvssScore !== undefined || body.severity !== undefined || body.epssScore !== undefined || body.isKev !== undefined) {
    if (body.cvssVector !== undefined) finding.cvssVector = body.cvssVector;
    const risk = evaluateRiskPriority({
      severity: body.severity ?? finding.severity,
      cvssScore: body.cvssScore ?? finding.cvssScore,
      cvssVector: finding.cvssVector,
      epssScore: body.epssScore ?? finding.epssScore,
      isKev: body.isKev !== undefined ? Boolean(body.isKev) : finding.isKev
    }, asset);
    finding.severity = risk.severity;
    finding.effectiveSeverity = risk.effectiveSeverity;
    finding.cvssScore = risk.cvssScore;
    finding.epssScore = risk.epssScore;
    finding.isKev = risk.isKev;
    finding.compositeRiskScore = risk.compositeRiskScore;
    finding.priorityBucket = risk.priorityBucket;
    finding.riskFactors = risk.factors;
    const sla = computeSlaStatus(finding, state.slaPolicy, nowIso);
    finding.slaDueAt = sla.dueAt;
  }

  finding.updatedAt = nowIso;
  finding.timeline.push({
    ts: nowIso,
    event: 'FINDING_TRIAGED',
    actor,
    note: body.note || `Status=${finding.status}, assignee=${finding.assigneeEmail || 'unassigned'}`
  });
  return finding;
}

function submitFix(state, findingId, rawBody, actor) {
  const finding = (state.findings || []).find((f) => f.id === findingId);
  if (!finding) throw httpError(404, 'FINDING_NOT_FOUND', `Finding not found: ${findingId}`);
  const body = sanitizeObject(rawBody || {});
  const fixedBy = String(body.fixedBy || actor || '').trim().toLowerCase();
  if (!fixedBy) throw httpError(400, 'FIXED_BY_REQUIRED', 'fixedBy engineer email is required');
  const fixNotes = String(body.fixNotes || '').trim();
  if (!fixNotes) throw httpError(400, 'FIX_NOTES_REQUIRED', 'Remediation fixNotes are required');

  const nowIso = new Date().toISOString();
  finding.fixedBy = fixedBy;
  finding.fixCommitSha = String(body.commitSha || body.fixCommitSha || '');
  finding.fixPrUrl = String(body.prUrl || body.fixPrUrl || '');
  finding.fixNotes = fixNotes;
  finding.fixedAt = nowIso;
  finding.status = 'ready_for_retest';
  finding.updatedAt = nowIso;
  finding.timeline.push({
    ts: nowIso,
    event: 'FIX_SUBMITTED',
    actor: fixedBy,
    note: `Submitted fix (${finding.fixCommitSha || 'no-sha'}) for independent retest`
  });
  return finding;
}

function verifyRetest(state, findingId, rawBody, actor) {
  const finding = (state.findings || []).find((f) => f.id === findingId);
  if (!finding) throw httpError(404, 'FINDING_NOT_FOUND', `Finding not found: ${findingId}`);
  if (finding.status !== 'ready_for_retest') {
    throw httpError(409, 'FINDING_NOT_READY_FOR_RETEST', `Finding status is "${finding.status}"; submit a fix before retesting`);
  }
  const body = sanitizeObject(rawBody || {});
  const verifierEmail = String(body.verifierEmail || actor || '').trim().toLowerCase();
  if (!verifierEmail) throw httpError(400, 'VERIFIER_EMAIL_REQUIRED', 'verifierEmail is required');

  // Strict SOC2 CC7.1 / PCI-DSS 4.0 Segregation of Duties
  if (finding.fixedBy && verifierEmail === String(finding.fixedBy).toLowerCase()) {
    throw httpError(
      409,
      'SELF_VERIFICATION_FORBIDDEN',
      `Segregation of Duties violation: fixer "${finding.fixedBy}" cannot self-verify retest for ${finding.refCode}`
    );
  }

  const outcome = String(body.outcome || 'pass').toLowerCase();
  if (outcome !== 'pass' && outcome !== 'fail') {
    throw httpError(400, 'INVALID_RETEST_OUTCOME', 'outcome must be "pass" or "fail"');
  }

  const nowIso = new Date().toISOString();
  const retestRecord = {
    id: randomId('ret'),
    findingId: finding.id,
    refCode: finding.refCode,
    assetId: finding.assetId,
    verifierEmail,
    verifierRole: String(body.verifierRole || 'security_engineer'),
    outcome,
    notes: String(body.notes || ''),
    evidenceSummary: String(body.evidenceSummary || ''),
    fixCommitSha: finding.fixCommitSha || '',
    verifiedAt: nowIso,
    certificate: null
  };

  if (outcome === 'fail') {
    finding.retestFailCount = (Number(finding.retestFailCount) || 0) + 1;
    finding.status = 'retest_failed';
    finding.retestNotes = retestRecord.notes;
    finding.updatedAt = nowIso;
    finding.timeline.push({
      ts: nowIso,
      event: 'RETEST_FAILED',
      actor: verifierEmail,
      note: retestRecord.notes || 'Vulnerability still reproducible during retest'
    });
    state.retests.push(retestRecord);
    return { finding, retest: retestRecord, certificate: null };
  }

  finding.status = 'verified_fixed';
  finding.verifiedBy = verifierEmail;
  finding.verifiedAt = nowIso;
  finding.closedAt = nowIso;
  finding.retestNotes = retestRecord.notes;
  finding.updatedAt = nowIso;

  const sla = computeSlaStatus(finding, state.slaPolicy, nowIso);
  const signingKey = getActiveSigningKey(state);
  const certPayload = {
    certId: randomId('vfrr'),
    orgName: state.org.name,
    findingId: finding.id,
    refCode: finding.refCode,
    assetId: finding.assetId,
    cveId: finding.cveId,
    cweId: finding.cweId,
    effectiveSeverity: finding.effectiveSeverity,
    cvssScore: finding.cvssScore,
    isKev: finding.isKev,
    fixedBy: finding.fixedBy,
    fixCommitSha: finding.fixCommitSha,
    verifiedBy: verifierEmail,
    verifiedAt: nowIso,
    mttrHours: sla.mttrHours,
    slaMet: sla.slaMet,
    controls: ['SOC2_CC7_1', 'ISO27001_A8_8', 'PCI_DSS_4_0_REQ_6_3']
  };
  const signed = signEd25519Certificate(certPayload, signingKey, 'VFRR1');
  retestRecord.certificate = signed;
  finding.retestCertificate = signed;
  finding.timeline.push({
    ts: nowIso,
    event: 'RETEST_VERIFIED_FIXED',
    actor: verifierEmail,
    note: `Independent retest PASSED (MTTR ${sla.mttrHours}h, SLA ${sla.slaMet ? 'MET' : 'LATE'}, cert ${signed.fingerprint})`
  });

  state.retests.push(retestRecord);
  return { finding, retest: retestRecord, certificate: signed };
}

function requestRiskAcceptance(state, rawBody, actor) {
  const body = sanitizeObject(rawBody || {});
  const finding = (state.findings || []).find((f) => f.id === body.findingId);
  if (!finding) throw httpError(404, 'FINDING_NOT_FOUND', `Finding not found: ${body.findingId}`);
  const justification = String(body.justification || '').trim();
  const compensatingControls = String(body.compensatingControls || '').trim();
  if (!justification) throw httpError(400, 'JUSTIFICATION_REQUIRED', 'Business justification is required');
  if (!compensatingControls) throw httpError(400, 'COMPENSATING_CONTROLS_REQUIRED', 'Compensating controls are required');

  const sev = finding.effectiveSeverity || finding.severity || 'medium';
  const maxDaysMap = (state.slaPolicy && state.slaPolicy.maxWaiverDays) || DEFAULT_SLA_POLICY.maxWaiverDays;
  const maxAllowedDays = Number(maxDaysMap[sev]) || 90;
  const requestedDays = Math.max(1, Number(body.durationDays) || Math.min(30, maxAllowedDays));
  if (requestedDays > maxAllowedDays) {
    throw httpError(
      400,
      'WAIVER_DURATION_EXCEEDS_POLICY',
      `Requested ${requestedDays}d exceeds max policy duration of ${maxAllowedDays}d for ${sev} severity`
    );
  }
  if (finding.isKev && !body.kevOverrideConfirmed) {
    throw httpError(
      409,
      'KEV_OVERRIDE_CONFIRMATION_REQUIRED',
      'CISA KEV risk acceptance requires explicit kevOverrideConfirmed=true executive sign-off flag'
    );
  }

  const nowIso = new Date().toISOString();
  const requesterEmail = String(body.requesterEmail || actor || '').trim().toLowerCase();
  const waiver = {
    id: randomId('wvr'),
    findingId: finding.id,
    refCode: finding.refCode,
    assetId: finding.assetId,
    effectiveSeverity: sev,
    isKev: Boolean(finding.isKev),
    requesterEmail,
    justification,
    compensatingControls,
    durationDays: requestedDays,
    status: 'pending_approval',
    approverEmail: null,
    approvedAt: null,
    expiresAt: null,
    certificate: null,
    createdAt: nowIso,
    updatedAt: nowIso
  };
  state.waivers.push(waiver);
  finding.timeline.push({
    ts: nowIso,
    event: 'RISK_ACCEPTANCE_REQUESTED',
    actor: requesterEmail,
    note: `Requested ${requestedDays}d waiver (${waiver.id})`
  });
  return waiver;
}

function approveRiskAcceptance(state, waiverId, rawBody, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw httpError(404, 'WAIVER_NOT_FOUND', `Waiver not found: ${waiverId}`);
  if (waiver.status !== 'pending_approval') {
    throw httpError(409, 'WAIVER_NOT_PENDING', `Waiver status is "${waiver.status}"`);
  }
  const body = sanitizeObject(rawBody || {});
  const approverEmail = String(body.approverEmail || actor || '').trim().toLowerCase();
  if (!approverEmail) throw httpError(400, 'APPROVER_EMAIL_REQUIRED', 'approverEmail is required');

  if (approverEmail === String(waiver.requesterEmail).toLowerCase()) {
    throw httpError(
      409,
      'SELF_APPROVAL_FORBIDDEN',
      `Dual-control violation: requester "${waiver.requesterEmail}" cannot approve their own risk acceptance`
    );
  }

  const decision = String(body.decision || 'approve').toLowerCase();
  const nowIso = new Date().toISOString();
  const finding = (state.findings || []).find((f) => f.id === waiver.findingId);

  if (decision === 'reject') {
    waiver.status = 'rejected';
    waiver.approverEmail = approverEmail;
    waiver.decisionNotes = String(body.notes || '');
    waiver.updatedAt = nowIso;
    if (finding) {
      finding.timeline.push({
        ts: nowIso,
        event: 'RISK_ACCEPTANCE_REJECTED',
        actor: approverEmail,
        note: waiver.decisionNotes || 'Risk acceptance request rejected'
      });
    }
    return { waiver, finding, certificate: null };
  }

  const expiresAt = body.expiresAt
    ? new Date(body.expiresAt).toISOString()
    : new Date(Date.now() + waiver.durationDays * 86400000).toISOString();

  const signingKey = getActiveSigningKey(state);
  const certPayload = {
    certId: randomId('vfra'),
    orgName: state.org.name,
    waiverId: waiver.id,
    findingId: waiver.findingId,
    refCode: waiver.refCode,
    assetId: waiver.assetId,
    effectiveSeverity: waiver.effectiveSeverity,
    isKev: waiver.isKev,
    requesterEmail: waiver.requesterEmail,
    approverEmail,
    compensatingControls: waiver.compensatingControls,
    approvedAt: nowIso,
    expiresAt,
    controls: ['SOC2_CC7_1', 'ISO27001_A8_8', 'PCI_DSS_4_0_RISK_ACCEPTANCE']
  };
  const signed = signEd25519Certificate(certPayload, signingKey, 'VFRA1');

  waiver.status = 'approved';
  waiver.approverEmail = approverEmail;
  waiver.decisionNotes = String(body.notes || '');
  waiver.approvedAt = nowIso;
  waiver.expiresAt = expiresAt;
  waiver.certificate = signed;
  waiver.updatedAt = nowIso;

  if (finding) {
    finding.status = 'risk_accepted';
    finding.activeWaiverId = waiver.id;
    finding.waiverExpiresAt = expiresAt;
    finding.updatedAt = nowIso;
    finding.timeline.push({
      ts: nowIso,
      event: 'RISK_ACCEPTANCE_APPROVED',
      actor: approverEmail,
      note: `Approved until ${expiresAt.slice(0, 10)} (cert ${signed.fingerprint})`
    });
  }
  return { waiver, finding, certificate: signed };
}

function storePocVaultItem(state, { findingId, title, contentType = 'text/plain', payload }, actor) {
  const vaultKey = getActiveVaultKey(state);
  const id = randomId('poc');
  const aadContext = `vulnforge:poc:${id}:${findingId}`;
  const envelope = encryptVaultBlob(payload, vaultKey, aadContext);
  const nowIso = new Date().toISOString();
  const item = {
    id,
    findingId,
    title: String(title || 'PoC Evidence'),
    contentType: String(contentType || 'text/plain'),
    byteLength: Buffer.byteLength(String(payload ?? ''), 'utf8'),
    aadContext,
    envelope,
    createdBy: actor,
    createdAt: nowIso
  };
  state.pocVault.push(item);
  return item;
}

function decryptPocVaultItem(state, vaultItemId) {
  const item = (state.pocVault || []).find((v) => v.id === vaultItemId);
  if (!item) throw httpError(404, 'VAULT_ITEM_NOT_FOUND', `Vault item not found: ${vaultItemId}`);
  const plaintext = decryptVaultBlob(item.envelope, state.vaultKeys, item.aadContext);
  return {
    id: item.id,
    findingId: item.findingId,
    title: item.title,
    contentType: item.contentType,
    kid: item.envelope.kid,
    plaintext,
    createdBy: item.createdBy,
    createdAt: item.createdAt
  };
}

function sanitizeFindingForPortal(finding) {
  // Zero-leakage projection for external pentester portal: strips internalNotes & internal owner metadata
  return {
    id: finding.id,
    refCode: finding.refCode,
    assetId: finding.assetId,
    engagementId: finding.engagementId,
    title: finding.title,
    description: finding.description,
    remediationGuidance: finding.remediationGuidance,
    cveId: finding.cveId,
    cweId: finding.cweId,
    filePath: finding.filePath,
    startLine: finding.startLine,
    endpoint: finding.endpoint,
    severity: finding.severity,
    effectiveSeverity: finding.effectiveSeverity,
    cvssVector: finding.cvssVector,
    cvssScore: finding.cvssScore,
    epssScore: finding.epssScore,
    isKev: finding.isKev,
    compositeRiskScore: finding.compositeRiskScore,
    priorityBucket: finding.priorityBucket,
    status: finding.status,
    fixCommitSha: finding.fixCommitSha,
    fixNotes: finding.fixNotes,
    fixedAt: finding.fixedAt,
    verifiedBy: finding.verifiedBy,
    verifiedAt: finding.verifiedAt,
    retestFailCount: finding.retestFailCount,
    slaDueAt: finding.slaDueAt,
    discoveredAt: finding.discoveredAt,
    updatedAt: finding.updatedAt
  };
}

module.exports = {
  httpError,
  getActiveSigningKey,
  getActiveVaultKey,
  createAsset,
  evaluateAssetSecurityGate,
  createEngagement,
  createFinding,
  triageFinding,
  submitFix,
  verifyRetest,
  requestRiskAcceptance,
  approveRiskAcceptance,
  storePocVaultItem,
  decryptPocVaultItem,
  sanitizeFindingForPortal
};
