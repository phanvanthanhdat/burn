'use strict';

const {
  randomId,
  sha256Hex,
  sanitizeObject,
  hashPin,
  verifyPin,
  signToken,
  verifyToken,
  generateEd25519Keypair,
  signEd25519Certificate,
  appendAudit
} = require('./security');
const {
  computeStatutoryClock,
  evaluateClockStatus,
  scoreBreachRisk,
  getJurisdictionRule
} = require('./jurisdiction-engine');
const { sanitizeEvidenceSummary } = require('./forensics-vault');

const INCIDENT_STATUSES = new Set([
  'DETECTED',
  'CONTAINING',
  'ASSESSING',
  'NOTIFYING',
  'CLOSED_REPORTED',
  'CLOSED_NON_REPORTABLE'
]);

const FILING_STAGES = new Set([
  'EARLY_WARNING',
  'INITIAL_72H',
  'SUPPLEMENTAL',
  'FINAL_REPORT',
  'DOJ_DELAY_EXTENSION'
]);

function getActiveSigningKey(state) {
  const keys = (state.keys && state.keys.signingKeys) || [];
  const active = keys.find((k) => k.active) || keys[0];
  if (!active) throw new Error('SIGNING_KEY_UNAVAILABLE');
  return active;
}

function getJwksPublicPayload(state) {
  const keys = ((state.keys && state.keys.signingKeys) || []).map((k) => ({
    kid: k.kid,
    alg: k.alg || 'EdDSA',
    kty: k.kty || 'OKP',
    crv: k.crv || 'Ed25519',
    x: k.x,
    use: 'sig',
    active: Boolean(k.active),
    createdAt: k.createdAt
  }));
  return {
    issuer: state.workspace.name,
    product: 'BreachForge',
    keys
  };
}

function rotateSigningKeys(state, actor = 'admin') {
  const existing = (state.keys && state.keys.signingKeys) || [];
  const newKey = { ...generateEd25519Keypair(), active: true };
  for (const k of existing) {
    k.active = false;
    k.retiredAt = new Date().toISOString();
  }
  existing.unshift(newKey);
  // Keep latest 4 keys in JWKS for seamless offline verification of historical certificates
  if (existing.length > 4) {
    existing.length = 4;
  }
  state.keys.signingKeys = existing;
  appendAudit(state, 'ED25519_KEY_ROTATED', actor, 'keys', newKey.kid, {
    activeKid: newKey.kid,
    retainedJwksKeys: existing.length
  });
  return {
    activeKid: newKey.kid,
    jwksCount: existing.length
  };
}

function enrichIncident(state, incident, nowMs = Date.now()) {
  const filings = (state.filings || []).filter((f) => f.incidentId === incident.id);
  const subjectNotices = (state.subjectNotices || []).filter((n) => n.incidentId === incident.id);
  const evidence = (state.evidence || [])
    .filter((e) => e.incidentId === incident.id)
    .map(sanitizeEvidenceSummary);
  const portals = (state.counselPortals || []).filter((p) => p.incidentId === incident.id);

  const liveClocks = (incident.clocks || []).map((c) =>
    evaluateClockStatus(c, filings, incident.status, nowMs)
  );
  const overdueClocks = liveClocks.filter((c) => c.overdue).length;
  const urgentClocks = liveClocks.filter((c) => c.urgent && !c.overdue).length;

  return {
    ...incident,
    liveClocks,
    overdueClocks,
    urgentClocks,
    filingsCount: filings.length,
    subjectNoticesCount: subjectNotices.length,
    evidenceCount: evidence.length,
    activePortalsCount: portals.filter((p) => !p.revoked).length
  };
}

function nextReferenceCode(state) {
  const year = new Date().getUTCFullYear();
  const count = (state.incidents || []).length + 1;
  return `BF-${year}-${String(count).padStart(4, '0')}`;
}

function createIncident(state, input = {}, actor = 'ir_lead') {
  const clean = sanitizeObject(input);
  const title = String(clean.title || '').trim();
  if (!title) {
    const err = new Error('Incident title is required');
    err.statusCode = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }

  const now = new Date().toISOString();
  const detectedAt = clean.detectedAt && !Number.isNaN(Date.parse(clean.detectedAt))
    ? new Date(clean.detectedAt).toISOString()
    : now;
  const awareAt = clean.awareAt && !Number.isNaN(Date.parse(clean.awareAt))
    ? new Date(clean.awareAt).toISOString()
    : detectedAt;
  const materialityDeterminedAt = clean.materialityDeterminedAt && !Number.isNaN(Date.parse(clean.materialityDeterminedAt))
    ? new Date(clean.materialityDeterminedAt).toISOString()
    : null;

  const rawJurisdictions = Array.isArray(clean.jurisdictions) && clean.jurisdictions.length > 0
    ? clean.jurisdictions
    : ['GDPR_EU'];
  const jurisdictions = [...new Set(rawJurisdictions.map((j) => String(j).toUpperCase().trim()))];
  for (const j of jurisdictions) {
    if (!getJurisdictionRule(j)) {
      const err = new Error(`Unsupported jurisdiction code: ${j}`);
      err.statusCode = 400;
      err.code = 'UNSUPPORTED_JURISDICTION';
      throw err;
    }
  }

  const dataCategories = Array.isArray(clean.dataCategories) && clean.dataCategories.length > 0
    ? clean.dataCategories.map((c) => String(c).toLowerCase().trim())
    : ['standard_pii'];

  const riskProfile = {
    dataCategories,
    affectedSubjects: Math.max(0, Number(clean.affectedSubjects || 0)),
    jurisdictions,
    attackVector: String(clean.attackVector || 'unknown').toLowerCase(),
    confidentialityLoss: clean.confidentialityLoss !== false,
    integrityLoss: Boolean(clean.integrityLoss),
    availabilityLoss: Boolean(clean.availabilityLoss),
    exfiltrationConfirmed: Boolean(clean.exfiltrationConfirmed),
    financiallyMaterial: Boolean(clean.financiallyMaterial),
    dataEncryptedAtRest: Boolean(clean.dataEncryptedAtRest),
    encryptionKeysUncompromised: Boolean(clean.encryptionKeysUncompromised),
    dataPseudonymized: Boolean(clean.dataPseudonymized),
    contained: Boolean(clean.contained),
    vulnerableSubjects: Boolean(clean.vulnerableSubjects)
  };

  const assessment = scoreBreachRisk(riskProfile);
  const clocks = jurisdictions.map((code) =>
    computeStatutoryClock(code, { detectedAt, awareAt, materialityDeterminedAt })
  );

  const id = clean.id && typeof clean.id === 'string' && /^inc_[a-z0-9_-]{3,40}$/i.test(clean.id)
    ? clean.id
    : randomId('inc');
  if ((state.incidents || []).some((i) => i.id === id)) {
    const err = new Error(`Incident ID already exists: ${id}`);
    err.statusCode = 409;
    err.code = 'DUPLICATE_ID';
    throw err;
  }

  const status = INCIDENT_STATUSES.has(String(clean.status || '').toUpperCase())
    ? String(clean.status).toUpperCase()
    : 'ASSESSING';

  const incident = {
    id,
    referenceCode: clean.referenceCode || nextReferenceCode(state),
    title,
    summary: String(clean.summary || '').trim(),
    affectedSystems: Array.isArray(clean.affectedSystems) ? clean.affectedSystems.map(String) : [],
    status,
    detectedAt,
    awareAt,
    materialityDeterminedAt,
    containedAt: riskProfile.contained ? now : null,
    jurisdictions,
    riskProfile,
    assessment,
    clocks,
    nonReportableProposal: null,
    nonReportableCertificate: null,
    nonReportableFingerprint: null,
    timeline: [
      {
        id: randomId('evt'),
        ts: detectedAt,
        category: 'DETECTION',
        actor,
        message: `Incident registered (${jurisdictions.join(', ')}) — initial risk tier ${assessment.riskTier} (${assessment.residualScore}/100)`
      }
    ],
    counselNotes: [],
    createdBy: actor,
    createdAt: now,
    updatedAt: now
  };

  if (!Array.isArray(state.incidents)) state.incidents = [];
  state.incidents.unshift(incident);

  appendAudit(state, 'INCIDENT_CREATED', actor, 'incident', incident.id, {
    referenceCode: incident.referenceCode,
    jurisdictions,
    riskTier: assessment.riskTier,
    residualScore: assessment.residualScore
  });

  return enrichIncident(state, incident);
}

function getIncidentOrThrow(state, incidentId) {
  const inc = (state.incidents || []).find((i) => i.id === incidentId);
  if (!inc) {
    const err = new Error(`Incident not found: ${incidentId}`);
    err.statusCode = 404;
    err.code = 'NOT_FOUND';
    throw err;
  }
  return inc;
}

function reassessIncident(state, incidentId, updates = {}, actor = 'dpo') {
  const inc = getIncidentOrThrow(state, incidentId);
  const clean = sanitizeObject(updates);

  if (Array.isArray(clean.jurisdictions) && clean.jurisdictions.length > 0) {
    const normalized = [...new Set(clean.jurisdictions.map((j) => String(j).toUpperCase().trim()))];
    for (const j of normalized) {
      if (!getJurisdictionRule(j)) {
        const err = new Error(`Unsupported jurisdiction code: ${j}`);
        err.statusCode = 400;
        err.code = 'UNSUPPORTED_JURISDICTION';
        throw err;
      }
    }
    inc.jurisdictions = normalized;
  }

  if (clean.awareAt && !Number.isNaN(Date.parse(clean.awareAt))) {
    inc.awareAt = new Date(clean.awareAt).toISOString();
  }
  if (clean.materialityDeterminedAt && !Number.isNaN(Date.parse(clean.materialityDeterminedAt))) {
    inc.materialityDeterminedAt = new Date(clean.materialityDeterminedAt).toISOString();
  }
  if (clean.status && INCIDENT_STATUSES.has(String(clean.status).toUpperCase())) {
    const nextStatus = String(clean.status).toUpperCase();
    if (nextStatus === 'CLOSED_NON_REPORTABLE' && !inc.nonReportableCertificate) {
      const err = new Error('Cannot close as CLOSED_NON_REPORTABLE without sealing a BFAC1 assessment certificate');
      err.statusCode = 409;
      err.code = 'ASSESSMENT_CERTIFICATE_REQUIRED';
      throw err;
    }
    inc.status = nextStatus;
  }
  if (typeof clean.summary === 'string') inc.summary = clean.summary.trim();

  const mergedProfile = {
    ...inc.riskProfile,
    ...clean,
    jurisdictions: inc.jurisdictions
  };
  delete mergedProfile.status;
  delete mergedProfile.summary;
  delete mergedProfile.awareAt;
  delete mergedProfile.materialityDeterminedAt;
  delete mergedProfile.dojDelayDays;

  inc.riskProfile = mergedProfile;
  if (mergedProfile.contained && !inc.containedAt) {
    inc.containedAt = new Date().toISOString();
  }

  inc.assessment = scoreBreachRisk(inc.riskProfile);
  inc.clocks = inc.jurisdictions.map((code) => {
    const existing = (inc.clocks || []).find((c) => c.jurisdiction === code);
    const dojDelayDays = code === 'SEC_8K' && clean.dojDelayDays !== undefined
      ? Number(clean.dojDelayDays)
      : (existing ? existing.dojDelayDays : 0);
    return computeStatutoryClock(
      code,
      {
        detectedAt: inc.detectedAt,
        awareAt: inc.awareAt,
        materialityDeterminedAt: inc.materialityDeterminedAt
      },
      { dojDelayDays }
    );
  });

  const now = new Date().toISOString();
  inc.updatedAt = now;
  inc.timeline.push({
    id: randomId('evt'),
    ts: now,
    category: 'LEGAL',
    actor,
    message: `Risk assessment updated: ${inc.assessment.riskTier} (${inc.assessment.residualScore}/100) — ${inc.assessment.reportabilityRecommendation}`
  });

  appendAudit(state, 'INCIDENT_REASSESSED', actor, 'incident', inc.id, {
    riskTier: inc.assessment.riskTier,
    residualScore: inc.assessment.residualScore,
    recommendation: inc.assessment.reportabilityRecommendation
  });

  return enrichIncident(state, inc);
}

function appendTimelineEntry(state, incidentId, input = {}, actor = 'ir_lead') {
  const inc = getIncidentOrThrow(state, incidentId);
  const clean = sanitizeObject(input);
  const message = String(clean.message || '').trim();
  if (!message) {
    const err = new Error('Timeline message is required');
    err.statusCode = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  const entry = {
    id: randomId('evt'),
    ts: clean.ts && !Number.isNaN(Date.parse(clean.ts)) ? new Date(clean.ts).toISOString() : new Date().toISOString(),
    category: String(clean.category || 'CONTAINMENT').toUpperCase(),
    actor,
    message
  };
  inc.timeline.push(entry);
  inc.updatedAt = new Date().toISOString();
  appendAudit(state, 'TIMELINE_EVENT_LOGGED', actor, 'incident', inc.id, {
    category: entry.category
  });
  return entry;
}

/**
 * Dual-Control Non-Reportable Art. 33(5) Determination & BFAC1 Certificate Sealing.
 * Step 1: Propose non-reportable rationale (DPO or Counsel).
 * Step 2: Independent second approver signs off -> enforces Segregation of Duties (409 SELF_APPROVAL_FORBIDDEN).
 */
function proposeNonReportable(state, incidentId, input = {}, actor = 'dpo') {
  const inc = getIncidentOrThrow(state, incidentId);
  const clean = sanitizeObject(input);
  const justification = String(clean.justification || '').trim();
  if (justification.length < 15) {
    const err = new Error('Statutory non-reportable justification must be at least 15 characters');
    err.statusCode = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }

  const now = new Date().toISOString();
  const proposal = {
    id: randomId('nrp'),
    proposedBy: actor,
    proposedAt: now,
    justification,
    safeHarborBasis: inc.assessment.encryptionSafeHarborApplied ? 'ENCRYPTION_SAFE_HARBOR' : 'LOW_RESIDUAL_HARM',
    residualScoreAtProposal: inc.assessment.residualScore,
    riskTierAtProposal: inc.assessment.riskTier,
    requiresDualControl: true,
    status: 'PENDING_SECOND_APPROVAL',
    approvedBy: null,
    approvedAt: null,
    approverNote: null
  };
  inc.nonReportableProposal = proposal;
  inc.updatedAt = now;
  inc.timeline.push({
    id: randomId('evt'),
    ts: now,
    category: 'LEGAL',
    actor,
    message: `Proposed Art. 33(5) Non-Reportable determination (pending independent dual-control sign-off)`
  });

  appendAudit(state, 'NON_REPORTABLE_PROPOSED', actor, 'incident', inc.id, {
    proposalId: proposal.id,
    residualScore: inc.assessment.residualScore
  });
  return proposal;
}

function approveNonReportable(state, incidentId, input = {}, actor = 'counsel') {
  const inc = getIncidentOrThrow(state, incidentId);
  const proposal = inc.nonReportableProposal;
  if (!proposal) {
    const err = new Error('No pending non-reportable proposal exists for this incident');
    err.statusCode = 409;
    err.code = 'DUAL_CONTROL_REQUIRED';
    throw err;
  }
  if (proposal.status === 'APPROVED') {
    const err = new Error('Non-reportable proposal is already approved and sealed');
    err.statusCode = 409;
    err.code = 'ALREADY_SEALED';
    throw err;
  }
  if (String(proposal.proposedBy).toLowerCase() === String(actor).toLowerCase()) {
    const err = new Error('Segregation of Duties violation: proposer cannot self-approve non-reportable closure');
    err.statusCode = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const clean = sanitizeObject(input);
  const now = new Date().toISOString();
  proposal.status = 'APPROVED';
  proposal.approvedBy = actor;
  proposal.approvedAt = now;
  proposal.approverNote = String(clean.note || 'Independent legal/DPO review concurred').trim();

  const signingKey = getActiveSigningKey(state);
  const certPayload = {
    certType: 'BFAC1',
    workspace: state.workspace.name,
    incidentId: inc.id,
    referenceCode: inc.referenceCode,
    jurisdictions: inc.jurisdictions,
    determination: 'NON_REPORTABLE_ART33_5_REGISTER',
    residualScore: inc.assessment.residualScore,
    riskTier: inc.assessment.riskTier,
    encryptionSafeHarborApplied: inc.assessment.encryptionSafeHarborApplied,
    justificationHash: sha256Hex(proposal.justification),
    proposedBy: proposal.proposedBy,
    approvedBy: proposal.approvedBy,
    sealedAt: now
  };
  const signed = signEd25519Certificate(certPayload, signingKey, 'BFAC1');

  inc.nonReportableCertificate = signed.certificate;
  inc.nonReportableFingerprint = signed.fingerprint;
  inc.nonReportableKid = signed.kid;
  inc.status = 'CLOSED_NON_REPORTABLE';
  inc.updatedAt = now;

  for (const c of inc.clocks || []) {
    c.exempted = true;
  }

  inc.timeline.push({
    id: randomId('evt'),
    ts: now,
    category: 'LEGAL',
    actor,
    message: `Dual-control Art. 33(5) Non-Reportable closure sealed (BFAC1 fingerprint ${signed.fingerprint})`
  });

  appendAudit(state, 'NON_REPORTABLE_SEALED', actor, 'incident', inc.id, {
    proposedBy: proposal.proposedBy,
    approvedBy: actor,
    certificateFingerprint: signed.fingerprint,
    kid: signed.kid
  });

  return {
    incident: enrichIncident(state, inc),
    proposal,
    certificate: signed.certificate,
    fingerprint: signed.fingerprint,
    kid: signed.kid,
    typ: 'BFAC1'
  };
}

/**
 * File a Regulator Breach Notification & seal Ed25519 BFNR1 Certificate.
 */
function fileRegulatorNotification(state, incidentId, input = {}, actor = 'dpo') {
  const inc = getIncidentOrThrow(state, incidentId);
  const clean = sanitizeObject(input);
  const jurisdiction = String(clean.jurisdiction || '').toUpperCase().trim();
  const clock = (inc.clocks || []).find((c) => c.jurisdiction === jurisdiction);
  if (!clock) {
    const err = new Error(`Jurisdiction ${jurisdiction} is not attached to incident ${inc.id}`);
    err.statusCode = 400;
    err.code = 'JURISDICTION_NOT_APPLICABLE';
    throw err;
  }
  const stage = FILING_STAGES.has(String(clean.stage || 'INITIAL_72H').toUpperCase())
    ? String(clean.stage || 'INITIAL_72H').toUpperCase()
    : 'INITIAL_72H';

  const filedAt = clean.filedAt && !Number.isNaN(Date.parse(clean.filedAt))
    ? new Date(clean.filedAt).toISOString()
    : new Date().toISOString();

  const dueIso = stage === 'EARLY_WARNING' && clock.earlyWarningDueAt
    ? clock.earlyWarningDueAt
    : (stage === 'FINAL_REPORT' && clock.finalReportDueAt ? clock.finalReportDueAt : clock.primaryDueAt);

  const onTime = Date.parse(filedAt) <= Date.parse(dueIso);
  const delayExplanation = String(clean.delayExplanation || '').trim();
  if (!onTime && delayExplanation.length < 10) {
    const err = new Error('Statutory filing is past deadline; delayExplanation (>=10 chars) is mandatory under GDPR Art. 33(1) / VN PDPD Art. 23');
    err.statusCode = 400;
    err.code = 'DELAY_EXPLANATION_REQUIRED';
    throw err;
  }

  const rule = getJurisdictionRule(jurisdiction);
  const filingId = randomId('fil');
  const filingPayload = {
    formTemplate: rule ? rule.formTemplate : 'REGULATOR_FILING',
    authority: String(clean.authority || (rule ? rule.authority : 'Supervisory Authority')),
    dpoContact: String(clean.dpoContact || state.workspace.dpoEmail),
    natureOfBreach: String(clean.natureOfBreach || inc.summary || inc.title),
    dataCategories: inc.riskProfile.dataCategories,
    approximateSubjects: inc.riskProfile.affectedSubjects,
    likelyConsequences: String(clean.likelyConsequences || `Assessed risk tier: ${inc.assessment.riskTier} (${inc.assessment.residualScore}/100)`),
    mitigationMeasures: String(clean.mitigationMeasures || 'Containment initiated, credentials revoked, forensic preservation active')
  };

  const signingKey = getActiveSigningKey(state);
  const certPayload = {
    certType: 'BFNR1',
    workspace: state.workspace.name,
    filingId,
    incidentId: inc.id,
    referenceCode: inc.referenceCode,
    jurisdiction,
    stage,
    authority: filingPayload.authority,
    regulatorReferenceNo: String(clean.regulatorReferenceNo || `REG-${jurisdiction}-${Date.now().toString(36).toUpperCase()}`),
    filedAt,
    statutoryDueAt: dueIso,
    onTime,
    payloadSha256: sha256Hex(JSON.stringify(filingPayload)),
    filedBy: actor
  };
  const signed = signEd25519Certificate(certPayload, signingKey, 'BFNR1');

  const filing = {
    id: filingId,
    incidentId: inc.id,
    referenceCode: inc.referenceCode,
    jurisdiction,
    stage,
    authority: filingPayload.authority,
    regulatorReferenceNo: certPayload.regulatorReferenceNo,
    filedAt,
    statutoryDueAt: dueIso,
    onTime,
    delayExplanation: onTime ? null : delayExplanation,
    filingPayload,
    filedBy: actor,
    certificate: signed.certificate,
    fingerprint: signed.fingerprint,
    kid: signed.kid
  };

  if (!Array.isArray(state.filings)) state.filings = [];
  state.filings.unshift(filing);

  if (inc.status === 'DETECTED' || inc.status === 'CONTAINING' || inc.status === 'ASSESSING') {
    inc.status = 'NOTIFYING';
  }
  if (stage === 'FINAL_REPORT') {
    const allClocks = inc.clocks || [];
    const allFiled = allClocks.every((c) =>
      state.filings.some((f) => f.incidentId === inc.id && f.jurisdiction === c.jurisdiction)
    );
    if (allFiled && inc.riskProfile.contained) {
      inc.status = 'CLOSED_REPORTED';
    }
  }
  inc.updatedAt = new Date().toISOString();
  inc.timeline.push({
    id: randomId('evt'),
    ts: filedAt,
    category: 'REGULATOR',
    actor,
    message: `Filed ${jurisdiction} ${stage} with ${filing.authority} (${onTime ? 'ON TIME' : 'LATE'}, ref ${filing.regulatorReferenceNo}, BFNR1 ${signed.fingerprint})`
  });

  appendAudit(state, 'REGULATOR_NOTIFICATION_FILED', actor, 'filing', filing.id, {
    incidentId: inc.id,
    jurisdiction,
    stage,
    onTime,
    fingerprint: signed.fingerprint
  });

  return filing;
}

/**
 * Record an Affected Data Subject Notification Batch (GDPR Art. 34 / HIPAA / State) & seal Ed25519 BFSN1 Certificate.
 */
function recordSubjectNotificationBatch(state, incidentId, input = {}, actor = 'dpo') {
  const inc = getIncidentOrThrow(state, incidentId);
  const clean = sanitizeObject(input);
  const recipientCount = Math.max(1, Math.floor(Number(clean.recipientCount || inc.riskProfile.affectedSubjects || 0)));
  const channel = String(clean.channel || 'EMAIL').toUpperCase();
  const language = String(clean.language || 'en').toLowerCase();
  const messageSummary = String(clean.messageSummary || '').trim();
  if (!messageSummary) {
    const err = new Error('messageSummary describing the plain-language subject notice is required');
    err.statusCode = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }

  // Hash anonymized recipient identifiers or batch manifest so zero raw PII is stored
  const cohortSeed = Array.isArray(clean.recipientHashes) && clean.recipientHashes.length > 0
    ? clean.recipientHashes.map((h) => sha256Hex(String(h))).sort().join('|')
    : `${inc.id}:${channel}:${recipientCount}:${Date.now()}`;
  const recipientCohortHash = sha256Hex(cohortSeed);

  const id = randomId('snb');
  const sentAt = clean.sentAt && !Number.isNaN(Date.parse(clean.sentAt))
    ? new Date(clean.sentAt).toISOString()
    : new Date().toISOString();

  const signingKey = getActiveSigningKey(state);
  const certPayload = {
    certType: 'BFSN1',
    workspace: state.workspace.name,
    batchId: id,
    incidentId: inc.id,
    referenceCode: inc.referenceCode,
    channel,
    language,
    recipientCount,
    recipientCohortHash,
    templateSha256: sha256Hex(messageSummary),
    sentAt,
    authorizedBy: actor
  };
  const signed = signEd25519Certificate(certPayload, signingKey, 'BFSN1');

  const batch = {
    id,
    incidentId: inc.id,
    referenceCode: inc.referenceCode,
    channel,
    language,
    recipientCount,
    recipientCohortHash,
    messageSummary,
    sentAt,
    authorizedBy: actor,
    certificate: signed.certificate,
    fingerprint: signed.fingerprint,
    kid: signed.kid
  };

  if (!Array.isArray(state.subjectNotices)) state.subjectNotices = [];
  state.subjectNotices.unshift(batch);

  inc.updatedAt = new Date().toISOString();
  inc.timeline.push({
    id: randomId('evt'),
    ts: sentAt,
    category: 'SUBJECT_NOTICE',
    actor,
    message: `Dispatched Art. 34 subject notice batch via ${channel} to ${recipientCount} individuals (BFSN1 ${signed.fingerprint})`
  });

  appendAudit(state, 'SUBJECT_NOTICE_BATCH_SEALED', actor, 'subject_notice', batch.id, {
    incidentId: inc.id,
    channel,
    recipientCount,
    fingerprint: signed.fingerprint
  });

  return batch;
}

/**
 * Zero-Leakage External Counsel / Regulator Collaboration Portal (BFCP1 + scrypt PIN + JTI Revocation)
 */
function issueCounselPortal(state, incidentId, input = {}, actor = 'counsel') {
  const inc = getIncidentOrThrow(state, incidentId);
  const clean = sanitizeObject(input);
  const recipientName = String(clean.recipientName || '').trim();
  const recipientOrg = String(clean.recipientOrg || '').trim();
  const pin = String(clean.pin || '').trim();
  if (!recipientName || !recipientOrg) {
    const err = new Error('recipientName and recipientOrg are required');
    err.statusCode = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  if (!/^\d{6,12}$/.test(pin)) {
    const err = new Error('Portal PIN must be 6 to 12 numeric digits');
    err.statusCode = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }

  const portalId = randomId('prt');
  const ttlHours = Math.max(1, Math.min(720, Number(clean.ttlHours || 168)));
  const roleScope = String(clean.scope || 'EXTERNAL_COUNSEL').toUpperCase();
  const { token, payload } = signToken(
    {
      portalId,
      incidentId: inc.id,
      recipientName,
      recipientOrg,
      scope: roleScope
    },
    state.keys.portalSecret,
    ttlHours * 3600,
    'BFCP1'
  );

  const record = {
    id: portalId,
    jti: payload.jti,
    incidentId: inc.id,
    referenceCode: inc.referenceCode,
    recipientName,
    recipientOrg,
    scope: roleScope,
    pinHash: hashPin(pin),
    createdBy: actor,
    createdAt: new Date().toISOString(),
    expiresAt: new Date(payload.exp * 1000).toISOString(),
    revoked: false,
    revokedAt: null,
    lastAccessedAt: null
  };

  if (!Array.isArray(state.counselPortals)) state.counselPortals = [];
  state.counselPortals.unshift(record);

  appendAudit(state, 'COUNSEL_PORTAL_ISSUED', actor, 'portal', portalId, {
    incidentId: inc.id,
    recipientOrg,
    scope: roleScope,
    jti: payload.jti
  });

  return {
    portal: {
      id: record.id,
      jti: record.jti,
      incidentId: record.incidentId,
      referenceCode: record.referenceCode,
      recipientName: record.recipientName,
      recipientOrg: record.recipientOrg,
      scope: record.scope,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      revoked: false
    },
    token,
    portalPath: `/portal?token=${encodeURIComponent(token)}`
  };
}

function revokeCounselPortal(state, portalId, actor = 'counsel') {
  const rec = (state.counselPortals || []).find((p) => p.id === portalId);
  if (!rec) {
    const err = new Error(`Portal invite not found: ${portalId}`);
    err.statusCode = 404;
    err.code = 'NOT_FOUND';
    throw err;
  }
  rec.revoked = true;
  rec.revokedAt = new Date().toISOString();
  if (!Array.isArray(state.revokedJtis)) state.revokedJtis = [];
  if (!state.revokedJtis.includes(rec.jti)) {
    state.revokedJtis.push(rec.jti);
  }
  appendAudit(state, 'COUNSEL_PORTAL_REVOKED', actor, 'portal', portalId, {
    incidentId: rec.incidentId,
    jti: rec.jti
  });
  return { id: rec.id, jti: rec.jti, revoked: true, revokedAt: rec.revokedAt };
}

function authenticateCounselPortal(state, token, pin) {
  const check = verifyToken(token, state.keys.portalSecret, state.revokedJtis || [], 'BFCP1');
  if (!check.valid) {
    const err = new Error(check.error || 'Invalid portal token');
    err.statusCode = check.code === 'TOKEN_REVOKED' ? 401 : 401;
    err.code = check.code || 'TOKEN_INVALID';
    throw err;
  }
  const rec = (state.counselPortals || []).find((p) => p.id === check.payload.portalId && p.jti === check.payload.jti);
  if (!rec || rec.revoked) {
    const err = new Error('Portal session has been revoked');
    err.statusCode = 401;
    err.code = 'TOKEN_REVOKED';
    throw err;
  }
  if (!verifyPin(pin, rec.pinHash)) {
    const err = new Error('Invalid access PIN');
    err.statusCode = 401;
    err.code = 'INVALID_PIN';
    throw err;
  }
  rec.lastAccessedAt = new Date().toISOString();
  const inc = getIncidentOrThrow(state, rec.incidentId);
  return { portal: rec, incident: inc };
}

/**
 * Zero-Leakage Scoped Dossier Payload for External Counsel / Regulator Portal.
 * Strictly strips internal API keys, vault KEKs, raw encrypted blobs, webhooks, and other incidents.
 */
function buildZeroLeakagePortalView(state, portal, inc) {
  const enriched = enrichIncident(state, inc);
  const filings = (state.filings || [])
    .filter((f) => f.incidentId === inc.id)
    .map((f) => ({
      id: f.id,
      jurisdiction: f.jurisdiction,
      stage: f.stage,
      authority: f.authority,
      regulatorReferenceNo: f.regulatorReferenceNo,
      filedAt: f.filedAt,
      statutoryDueAt: f.statutoryDueAt,
      onTime: f.onTime,
      delayExplanation: f.delayExplanation,
      fingerprint: f.fingerprint,
      certificate: f.certificate
    }));
  const subjectNotices = (state.subjectNotices || [])
    .filter((n) => n.incidentId === inc.id)
    .map((n) => ({
      id: n.id,
      channel: n.channel,
      language: n.language,
      recipientCount: n.recipientCount,
      recipientCohortHash: n.recipientCohortHash,
      sentAt: n.sentAt,
      fingerprint: n.fingerprint,
      certificate: n.certificate
    }));
  const evidenceManifest = (state.evidence || [])
    .filter((e) => e.incidentId === inc.id)
    .map((e) => ({
      id: e.id,
      title: e.title,
      evidenceType: e.evidenceType,
      classification: e.classification,
      contentSha256: e.contentSha256,
      byteLength: e.byteLength,
      legalHold: Boolean(e.legalHold),
      collectedAt: e.collectedAt,
      currentCustodian: e.currentCustodian,
      custodySteps: (e.custodyChain || []).length,
      sealFingerprint: e.sealFingerprint,
      sealCertificate: e.sealCertificate
    }));

  return {
    workspaceName: state.workspace.name,
    dpoEmail: state.workspace.dpoEmail,
    portal: {
      id: portal.id,
      recipientName: portal.recipientName,
      recipientOrg: portal.recipientOrg,
      scope: portal.scope,
      expiresAt: portal.expiresAt
    },
    incident: {
      id: enriched.id,
      referenceCode: enriched.referenceCode,
      title: enriched.title,
      summary: enriched.summary,
      status: enriched.status,
      detectedAt: enriched.detectedAt,
      awareAt: enriched.awareAt,
      materialityDeterminedAt: enriched.materialityDeterminedAt,
      containedAt: enriched.containedAt,
      jurisdictions: enriched.jurisdictions,
      affectedSubjects: enriched.riskProfile.affectedSubjects,
      dataCategories: enriched.riskProfile.dataCategories,
      assessment: {
        residualScore: enriched.assessment.residualScore,
        riskTier: enriched.assessment.riskTier,
        encryptionSafeHarborApplied: enriched.assessment.encryptionSafeHarborApplied,
        reportabilityRecommendation: enriched.assessment.reportabilityRecommendation,
        perJurisdiction: enriched.assessment.perJurisdiction
      },
      liveClocks: enriched.liveClocks,
      nonReportableFingerprint: enriched.nonReportableFingerprint,
      nonReportableCertificate: enriched.nonReportableCertificate,
      timeline: enriched.timeline,
      counselNotes: enriched.counselNotes || []
    },
    filings,
    subjectNotices,
    evidenceManifest
  };
}

function submitCounselPortalNote(state, token, pin, noteText) {
  const { portal, incident } = authenticateCounselPortal(state, token, pin);
  const text = String(noteText || '').trim();
  if (text.length < 5) {
    const err = new Error('Counsel advisory note must be at least 5 characters');
    err.statusCode = 400;
    err.code = 'VALIDATION_ERROR';
    throw err;
  }
  const now = new Date().toISOString();
  const note = {
    id: randomId('cnt'),
    author: `${portal.recipientName} (${portal.recipientOrg})`,
    scope: portal.scope,
    note: text,
    createdAt: now
  };
  if (!Array.isArray(incident.counselNotes)) incident.counselNotes = [];
  incident.counselNotes.push(note);
  incident.timeline.push({
    id: randomId('evt'),
    ts: now,
    category: 'LEGAL',
    actor: note.author,
    message: `External counsel review note submitted via BFCP1 portal`
  });
  incident.updatedAt = now;
  appendAudit(state, 'COUNSEL_NOTE_SUBMITTED', note.author, 'incident', incident.id, {
    portalId: portal.id,
    noteId: note.id
  });
  return note;
}

module.exports = {
  INCIDENT_STATUSES,
  FILING_STAGES,
  getJwksPublicPayload,
  rotateSigningKeys,
  enrichIncident,
  createIncident,
  getIncidentOrThrow,
  reassessIncident,
  appendTimelineEntry,
  proposeNonReportable,
  approveNonReportable,
  fileRegulatorNotification,
  recordSubjectNotificationBatch,
  issueCounselPortal,
  revokeCounselPortal,
  authenticateCounselPortal,
  buildZeroLeakagePortalView,
  submitCounselPortalNote
};
