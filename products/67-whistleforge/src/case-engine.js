'use strict';

const {
  randomId,
  actorLabel,
  generateAccessKey,
  normalizeAccessKey,
  hashSecret,
  verifySecret,
  stripReporterMetadata,
  sha256Hex,
  signCertificate,
  appendAudit,
} = require('./security');
const { storeArtifact, decryptArtifact } = require('./vault-engine');
const { getJurisdictionRule, getCategoryRule, computeSlaDates, evaluateCaseSla } = require('./jurisdiction-engine');
const { evaluateConflicts, pickIndependentHandler, isActorRecused, assertNotRecused } = require('./recusal-engine');

function nextCaseCode(state) {
  const year = new Date().getUTCFullYear();
  state.caseSeq = (state.caseSeq || 0) + 1;
  return `WF-${year}-${String(state.caseSeq).padStart(4, '0')}`;
}

function submitAnonymousReport(state, input, opts = {}) {
  const title = String(input.title || '').trim();
  const rawNarrative = String(input.narrative || '').trim();
  if (title.length < 5 || rawNarrative.length < 20) {
    const err = new Error('Anonymous report requires title (min 5 chars) and narrative (min 20 chars).');
    err.status = 400;
    err.code = 'INVALID_REPORT_INPUT';
    throw err;
  }

  const jurisdictionRule = getJurisdictionRule(input.jurisdiction || (state.workspace && state.workspace.defaultJurisdiction));
  const categoryRule = getCategoryRule(input.category);
  const submittedAt = opts.submittedAt || new Date().toISOString();
  const sla = computeSlaDates(submittedAt, jurisdictionRule.code);

  const stripResult = stripReporterMetadata(rawNarrative);
  const cleanNarrative = stripResult.sanitizedText;
  const attachmentText = input.evidenceNotes ? stripReporterMetadata(String(input.evidenceNotes)).sanitizedText : '';

  const caseId = opts.id || randomId('cas', 6);
  const caseCode = opts.caseCode || nextCaseCode(state);
  const accessKey = opts.accessKey || generateAccessKey();
  const accessKeyHash = hashSecret(normalizeAccessKey(accessKey));

  const implicatedPersons = Array.isArray(input.implicatedPersons)
    ? input.implicatedPersons.map((p) => String(p).trim()).filter(Boolean)
    : [];
  const implicatedDepartments = Array.isArray(input.implicatedDepartments)
    ? input.implicatedDepartments.map((d) => String(d).trim()).filter(Boolean)
    : [];

  const coi = evaluateConflicts(state, implicatedPersons, implicatedDepartments);
  const boardAuditEscalated =
    Boolean(categoryRule.boardAuditCommitteeRequired) ||
    Boolean(coi.executiveImplicated) ||
    Boolean(jurisdictionRule.requiresBoardAuditForSox && categoryRule.code === 'financial_fraud_sox');

  const assigned = pickIndependentHandler(state, coi.recused, boardAuditEscalated);
  const severity =
    input.severity && ['critical', 'high', 'medium', 'low'].includes(String(input.severity).toLowerCase())
      ? String(input.severity).toLowerCase()
      : boardAuditEscalated
      ? 'critical'
      : categoryRule.defaultSeverity;

  const vaultPayload = JSON.stringify({
    title,
    narrative: cleanNarrative,
    evidenceNotes: attachmentText,
    incidentDate: input.incidentDate || null,
    location: input.location || null,
    anonymityMode: input.anonymityMode === 'confidential_named' ? 'confidential_named' : 'strict_anonymous',
    strippedMetadataTags: stripResult.strippedFields,
  });

  const narrativeVault = storeArtifact(
    state,
    {
      title: `Intake Statement — ${caseCode}`,
      category: 'intake_narrative',
      caseId,
      content: vaultPayload,
      retentionYears: sla.retentionYears,
      legalHold: boardAuditEscalated,
      legalHoldReason: boardAuditEscalated ? 'SOX §301 / Board Audit Mandatory Preservation' : null,
    },
    'anonymous_reporter',
    { suppressAudit: true }
  );

  const intakeCert = signCertificate(state, 'WFIN1', {
    caseId,
    caseCode,
    jurisdiction: jurisdictionRule.code,
    category: categoryRule.code,
    severity,
    boardAuditEscalated,
    zeroIpVerified: true,
    metadataStrippedCount: stripResult.strippedFields.length,
    narrativeSha256: sha256Hex(cleanNarrative),
    ackDueAt: sla.ackDueAt,
    feedbackDueAt: sla.feedbackDueAt,
    submittedAt,
  });
  state.certificates.push(intakeCert);

  const recusalCertIds = [];
  for (const r of coi.recused) {
    const rCert = signCertificate(state, 'WFRC1', {
      caseId,
      caseCode,
      recusedInvestigatorId: r.investigatorId,
      recusedTitle: r.title,
      mode: r.mode,
      reason: r.reason,
      assignedIndependentHandler: assigned ? assigned.id : null,
    });
    state.certificates.push(rCert);
    recusalCertIds.push(rCert.certId);
  }

  const caseObj = {
    id: caseId,
    caseCode,
    title,
    category: categoryRule.code,
    categoryLabel: categoryRule.label,
    jurisdiction: jurisdictionRule.code,
    severity,
    status: 'new',
    anonymityMode: input.anonymityMode === 'confidential_named' ? 'confidential_named' : 'strict_anonymous',
    zeroIpLogged: true,
    strippedMetadataTags: stripResult.strippedFields,
    accessKeyHash,
    narrativeVaultId: narrativeVault.id,
    implicatedPersons,
    implicatedDepartments,
    recusals: coi.recused,
    boardAuditEscalated,
    dualControlClosureRequired: Boolean(categoryRule.dualControlClosureRequired || boardAuditEscalated || severity === 'critical'),
    assignedInvestigatorId: assigned ? assigned.id : null,
    submittedAt,
    ackDueAt: sla.ackDueAt,
    acknowledgedAt: null,
    acknowledgedBy: null,
    feedbackDueAt: sla.feedbackDueAt,
    extensionDaysUsed: 0,
    extensionJustification: null,
    messages: [],
    findings: null,
    closureProposal: null,
    closedAt: null,
    closedBy: null,
    outcome: null,
    hrFreezeActive: true,
    certificateIds: [intakeCert.certId, ...recusalCertIds],
  };

  state.cases.push(caseObj);

  appendAudit(state, {
    actor: 'anonymous_reporter',
    action: 'ANONYMOUS_CASE_SUBMITTED',
    resourceType: 'case',
    resourceId: caseId,
    details: {
      caseCode,
      jurisdiction: jurisdictionRule.code,
      category: categoryRule.code,
      severity,
      boardAuditEscalated,
      recusalCount: coi.recused.length,
      assignedInvestigatorId: caseObj.assignedInvestigatorId,
      zeroIpLogged: true,
      intakeCertId: intakeCert.certId,
    },
  });

  return {
    caseId,
    caseCode,
    accessKey,
    jurisdiction: jurisdictionRule.code,
    ackDueAt: sla.ackDueAt,
    feedbackDueAt: sla.feedbackDueAt,
    boardAuditEscalated,
    recusedCount: coi.recused.length,
    strippedMetadataTags: stripResult.strippedFields,
    intakeCertificate: intakeCert,
  };
}

function verifyReporterCredentials(state, caseCode, accessKey) {
  const cleanCode = String(caseCode || '').trim().toUpperCase();
  const cleanKey = normalizeAccessKey(accessKey);
  const caseObj = state.cases.find((c) => c.caseCode.toUpperCase() === cleanCode);
  if (!caseObj || !cleanKey || !verifySecret(cleanKey, caseObj.accessKeyHash)) {
    const err = new Error('Invalid case code or anonymous access key.');
    err.status = 401;
    err.code = 'INVALID_REPORTER_CREDENTIALS';
    throw err;
  }
  return caseObj;
}

function decryptThreadMessages(state, caseObj) {
  const decrypted = [];
  for (const msg of caseObj.messages || []) {
    try {
      const dec = decryptArtifact(state, msg.vaultId, 'two_way_dialogue_read', 'case_mailbox', {
        internal: true,
        suppressAudit: true,
      });
      decrypted.push({
        id: msg.id,
        sender: msg.sender,
        senderLabel: msg.senderLabel,
        sentAt: msg.sentAt,
        body: dec.content,
      });
    } catch {
      decrypted.push({
        id: msg.id,
        sender: msg.sender,
        senderLabel: msg.senderLabel,
        sentAt: msg.sentAt,
        body: '[ENCRYPTED_OR_SHREDDED_CONTENT]',
      });
    }
  }
  return decrypted;
}

function openReporterMailbox(state, { caseCode, accessKey }) {
  const caseObj = verifyReporterCredentials(state, caseCode, accessKey);
  const sla = evaluateCaseSla(caseObj);
  let intakeSummary = null;
  try {
    const dec = decryptArtifact(state, caseObj.narrativeVaultId, 'reporter_self_read', 'anonymous_reporter', {
      internal: true,
      suppressAudit: true,
    });
    intakeSummary = JSON.parse(dec.content);
  } catch {
    intakeSummary = { title: caseObj.title, narrative: '[SHREDDED_PER_RETENTION]' };
  }

  return {
    caseCode: caseObj.caseCode,
    title: caseObj.title,
    category: caseObj.category,
    jurisdiction: caseObj.jurisdiction,
    severity: caseObj.severity,
    status: caseObj.status,
    submittedAt: caseObj.submittedAt,
    ackDueAt: caseObj.ackDueAt,
    acknowledgedAt: caseObj.acknowledgedAt,
    feedbackDueAt: caseObj.feedbackDueAt,
    closedAt: caseObj.closedAt,
    outcome: caseObj.outcome,
    boardAuditEscalated: caseObj.boardAuditEscalated,
    hrFreezeActive: caseObj.hrFreezeActive,
    recusalCount: caseObj.recusals.length,
    sla,
    intakeSummary,
    messages: decryptThreadMessages(state, caseObj),
    certificates: (caseObj.certificateIds || [])
      .map((cid) => state.certificates.find((c) => c.certId === cid))
      .filter(Boolean)
      .map((c) => ({ certId: c.certId, version: c.version, issuedAt: c.issuedAt, payloadSha256: c.payloadSha256 })),
  };
}

function postReporterMessage(state, { caseCode, accessKey, body }) {
  const caseObj = verifyReporterCredentials(state, caseCode, accessKey);
  const rawBody = String(body || '').trim();
  if (rawBody.length < 3) {
    const err = new Error('Follow-up message body must be at least 3 characters.');
    err.status = 400;
    err.code = 'MESSAGE_EMPTY';
    throw err;
  }
  const stripped = stripReporterMetadata(rawBody);
  const vaultRec = storeArtifact(
    state,
    {
      title: `Reporter Follow-up — ${caseObj.caseCode}`,
      category: 'dialogue_message',
      caseId: caseObj.id,
      content: stripped.sanitizedText,
      legalHold: caseObj.boardAuditEscalated,
    },
    'anonymous_reporter',
    { suppressAudit: true }
  );

  const msg = {
    id: randomId('msg', 5),
    sender: 'reporter',
    senderLabel: 'Anonymous Reporter',
    vaultId: vaultRec.id,
    sentAt: new Date().toISOString(),
  };
  caseObj.messages.push(msg);

  appendAudit(state, {
    actor: 'anonymous_reporter',
    action: 'REPORTER_MESSAGE_POSTED',
    resourceType: 'case',
    resourceId: caseObj.id,
    details: { caseCode: caseObj.caseCode, messageId: msg.id, zeroIpLogged: true },
  });

  return {
    messageId: msg.id,
    caseCode: caseObj.caseCode,
    sentAt: msg.sentAt,
    strippedMetadataTags: stripped.strippedFields,
  };
}

function sanitizeCaseSummary(caseObj, actor) {
  const recusal = isActorRecused(caseObj, actor);
  const sla = evaluateCaseSla(caseObj);
  if (recusal) {
    return {
      id: caseObj.id,
      caseCode: caseObj.caseCode,
      title: '[ETHICAL WALL REDACTED — CONFLICT OF INTEREST]',
      category: caseObj.category,
      jurisdiction: caseObj.jurisdiction,
      severity: caseObj.severity,
      status: caseObj.status,
      recusedForActor: true,
      recusalReason: recusal.reason,
      boardAuditEscalated: caseObj.boardAuditEscalated,
      submittedAt: caseObj.submittedAt,
      sla,
    };
  }
  return {
    id: caseObj.id,
    caseCode: caseObj.caseCode,
    title: caseObj.title,
    category: caseObj.category,
    categoryLabel: caseObj.categoryLabel,
    jurisdiction: caseObj.jurisdiction,
    severity: caseObj.severity,
    status: caseObj.status,
    anonymityMode: caseObj.anonymityMode,
    zeroIpLogged: caseObj.zeroIpLogged,
    boardAuditEscalated: caseObj.boardAuditEscalated,
    dualControlClosureRequired: caseObj.dualControlClosureRequired,
    assignedInvestigatorId: caseObj.assignedInvestigatorId,
    recusalCount: caseObj.recusals.length,
    recusedInvestigators: caseObj.recusals.map((r) => ({ investigatorId: r.investigatorId, name: r.name, mode: r.mode })),
    recusedForActor: false,
    submittedAt: caseObj.submittedAt,
    ackDueAt: caseObj.ackDueAt,
    acknowledgedAt: caseObj.acknowledgedAt,
    feedbackDueAt: caseObj.feedbackDueAt,
    extensionDaysUsed: caseObj.extensionDaysUsed,
    messageCount: (caseObj.messages || []).length,
    hrFreezeActive: caseObj.hrFreezeActive,
    closureProposal: caseObj.closureProposal,
    closedAt: caseObj.closedAt,
    outcome: caseObj.outcome,
    certificateIds: caseObj.certificateIds,
    sla,
  };
}

function listCasesForActor(state, actor) {
  return (state.cases || []).map((c) => sanitizeCaseSummary(c, actor));
}

function getCaseDetails(state, caseId, actor) {
  const caseObj = state.cases.find((c) => c.id === caseId || c.caseCode === caseId);
  if (!caseObj) {
    const err = new Error(`Case not found: ${caseId}`);
    err.status = 404;
    err.code = 'CASE_NOT_FOUND';
    throw err;
  }
  assertNotRecused(caseObj, actor);

  let narrativePayload = null;
  try {
    const dec = decryptArtifact(state, caseObj.narrativeVaultId, `Investigator case inspection ${caseObj.caseCode}`, actor);
    narrativePayload = JSON.parse(dec.content);
  } catch (err) {
    if (err.code === 'VAULT_TAMPER_DETECTED') throw err;
    narrativePayload = { title: caseObj.title, narrative: '[SHREDDED_PER_RETENTION]' };
  }

  return {
    ...sanitizeCaseSummary(caseObj, actor),
    implicatedPersons: caseObj.implicatedPersons,
    implicatedDepartments: caseObj.implicatedDepartments,
    recusals: caseObj.recusals,
    narrativeVaultId: caseObj.narrativeVaultId,
    narrativePayload,
    messages: decryptThreadMessages(state, caseObj),
    findings: caseObj.findings,
    extensionJustification: caseObj.extensionJustification,
  };
}

function acknowledgeCase(state, caseId, input, actor) {
  const caseObj = state.cases.find((c) => c.id === caseId || c.caseCode === caseId);
  if (!caseObj) {
    const err = new Error(`Case not found: ${caseId}`);
    err.status = 404;
    err.code = 'CASE_NOT_FOUND';
    throw err;
  }
  assertNotRecused(caseObj, actor);

  if (!caseObj.acknowledgedAt) {
    caseObj.acknowledgedAt = new Date().toISOString();
    caseObj.acknowledgedBy = actorLabel(actor);
    if (caseObj.status === 'new') caseObj.status = 'investigating';
  }

  const note = String((input && input.note) || 'Formal receipt acknowledged under statutory 7-day whistleblower protection SLA.').trim();
  const vaultRec = storeArtifact(
    state,
    {
      title: `Statutory Acknowledgement — ${caseObj.caseCode}`,
      category: 'dialogue_message',
      caseId: caseObj.id,
      content: note,
      legalHold: caseObj.boardAuditEscalated,
    },
    actor,
    { suppressAudit: true }
  );
  caseObj.messages.push({
    id: randomId('msg', 5),
    sender: 'investigator',
    senderLabel: actor && actor.name ? actor.name : actorLabel(actor),
    vaultId: vaultRec.id,
    sentAt: new Date().toISOString(),
  });

  const sla = evaluateCaseSla(caseObj);
  const ackCert = signCertificate(state, 'WFAK1', {
    caseId: caseObj.id,
    caseCode: caseObj.caseCode,
    jurisdiction: caseObj.jurisdiction,
    submittedAt: caseObj.submittedAt,
    ackDueAt: caseObj.ackDueAt,
    acknowledgedAt: caseObj.acknowledgedAt,
    acknowledgedBy: caseObj.acknowledgedBy,
    ackSlaStatus: sla.ackStatus,
  });
  state.certificates.push(ackCert);
  caseObj.certificateIds.push(ackCert.certId);

  appendAudit(state, {
    actor,
    action: 'CASE_ACKNOWLEDGED',
    resourceType: 'case',
    resourceId: caseObj.id,
    details: { caseCode: caseObj.caseCode, ackSlaStatus: sla.ackStatus, certId: ackCert.certId },
  });

  return { caseSummary: sanitizeCaseSummary(caseObj, actor), certificate: ackCert };
}

function postInvestigatorMessage(state, caseId, input, actor) {
  const caseObj = state.cases.find((c) => c.id === caseId || c.caseCode === caseId);
  if (!caseObj) {
    const err = new Error(`Case not found: ${caseId}`);
    err.status = 404;
    err.code = 'CASE_NOT_FOUND';
    throw err;
  }
  assertNotRecused(caseObj, actor);
  const body = String((input && input.body) || '').trim();
  if (body.length < 3) {
    const err = new Error('Investigator reply must be at least 3 characters.');
    err.status = 400;
    err.code = 'MESSAGE_EMPTY';
    throw err;
  }

  let ackCert = null;
  if (!caseObj.acknowledgedAt && input.markAcknowledged !== false) {
    caseObj.acknowledgedAt = new Date().toISOString();
    caseObj.acknowledgedBy = actorLabel(actor);
    if (caseObj.status === 'new') caseObj.status = 'investigating';
    const sla = evaluateCaseSla(caseObj);
    ackCert = signCertificate(state, 'WFAK1', {
      caseId: caseObj.id,
      caseCode: caseObj.caseCode,
      jurisdiction: caseObj.jurisdiction,
      submittedAt: caseObj.submittedAt,
      ackDueAt: caseObj.ackDueAt,
      acknowledgedAt: caseObj.acknowledgedAt,
      acknowledgedBy: caseObj.acknowledgedBy,
      ackSlaStatus: sla.ackStatus,
    });
    state.certificates.push(ackCert);
    caseObj.certificateIds.push(ackCert.certId);
  }

  const vaultRec = storeArtifact(
    state,
    {
      title: `Investigator Reply — ${caseObj.caseCode}`,
      category: 'dialogue_message',
      caseId: caseObj.id,
      content: body,
      legalHold: caseObj.boardAuditEscalated,
    },
    actor,
    { suppressAudit: true }
  );

  const msg = {
    id: randomId('msg', 5),
    sender: 'investigator',
    senderLabel: actor && actor.name ? actor.name : actorLabel(actor),
    vaultId: vaultRec.id,
    sentAt: new Date().toISOString(),
  };
  caseObj.messages.push(msg);

  appendAudit(state, {
    actor,
    action: 'INVESTIGATOR_MESSAGE_POSTED',
    resourceType: 'case',
    resourceId: caseObj.id,
    details: { caseCode: caseObj.caseCode, messageId: msg.id, autoAckCertId: ackCert ? ackCert.certId : null },
  });

  return { message: { id: msg.id, sender: msg.sender, senderLabel: msg.senderLabel, sentAt: msg.sentAt, body }, ackCertificate: ackCert };
}

function assignInvestigator(state, caseId, investigatorId, actor) {
  const caseObj = state.cases.find((c) => c.id === caseId || c.caseCode === caseId);
  if (!caseObj) {
    const err = new Error(`Case not found: ${caseId}`);
    err.status = 404;
    err.code = 'CASE_NOT_FOUND';
    throw err;
  }
  assertNotRecused(caseObj, actor);
  const inv = state.investigators.find((i) => i.id === investigatorId);
  if (!inv) {
    const err = new Error(`Investigator not found: ${investigatorId}`);
    err.status = 404;
    err.code = 'INVESTIGATOR_NOT_FOUND';
    throw err;
  }
  if (caseObj.recusals.some((r) => r.investigatorId === inv.id)) {
    const err = new Error(`Cannot assign recused investigator ${inv.name} (${inv.id}) behind Ethical Wall.`);
    err.status = 409;
    err.code = 'ASSIGNEE_RECUSED';
    throw err;
  }
  caseObj.assignedInvestigatorId = inv.id;
  appendAudit(state, {
    actor,
    action: 'CASE_INVESTIGATOR_ASSIGNED',
    resourceType: 'case',
    resourceId: caseObj.id,
    details: { caseCode: caseObj.caseCode, assignedInvestigatorId: inv.id },
  });
  return sanitizeCaseSummary(caseObj, actor);
}

function extendFeedbackDeadline(state, caseId, input, actor) {
  const caseObj = state.cases.find((c) => c.id === caseId || c.caseCode === caseId);
  if (!caseObj) {
    const err = new Error(`Case not found: ${caseId}`);
    err.status = 404;
    err.code = 'CASE_NOT_FOUND';
    throw err;
  }
  assertNotRecused(caseObj, actor);
  const rule = getJurisdictionRule(caseObj.jurisdiction);
  const extraDays = Number(input.extraDays);
  const justification = String(input.justification || '').trim();
  if (!Number.isInteger(extraDays) || extraDays < 1 || justification.length < 15) {
    const err = new Error('Statutory extension requires positive integer extraDays and justification (min 15 chars).');
    err.status = 400;
    err.code = 'EXTENSION_INVALID_INPUT';
    throw err;
  }
  if (caseObj.extensionDaysUsed + extraDays > rule.maxExtensionDays) {
    const err = new Error(
      `Extension exceeds statutory cap for ${rule.code} (max +${rule.maxExtensionDays} days; already used ${caseObj.extensionDaysUsed} days).`
    );
    err.status = 409;
    err.code = 'STATUTORY_EXTENSION_CAP_EXCEEDED';
    throw err;
  }
  const currentDueMs = new Date(caseObj.feedbackDueAt).getTime();
  caseObj.feedbackDueAt = new Date(currentDueMs + extraDays * 86400 * 1000).toISOString();
  caseObj.extensionDaysUsed += extraDays;
  caseObj.extensionJustification = justification;

  appendAudit(state, {
    actor,
    action: 'FEEDBACK_SLA_EXTENDED',
    resourceType: 'case',
    resourceId: caseObj.id,
    details: { caseCode: caseObj.caseCode, extraDays, newFeedbackDueAt: caseObj.feedbackDueAt, justification },
  });

  return sanitizeCaseSummary(caseObj, actor);
}

function proposeClosure(state, caseId, input, actor) {
  const caseObj = state.cases.find((c) => c.id === caseId || c.caseCode === caseId);
  if (!caseObj) {
    const err = new Error(`Case not found: ${caseId}`);
    err.status = 404;
    err.code = 'CASE_NOT_FOUND';
    throw err;
  }
  assertNotRecused(caseObj, actor);
  if (caseObj.status === 'closed') {
    const err = new Error('Case is already closed.');
    err.status = 409;
    err.code = 'CASE_ALREADY_CLOSED';
    throw err;
  }
  const outcome = String(input.outcome || '').toLowerCase();
  const validOutcomes = ['substantiated', 'partially_substantiated', 'unsubstantiated', 'referred_external_regulator'];
  if (!validOutcomes.includes(outcome)) {
    const err = new Error(`Invalid outcome. Allowed: ${validOutcomes.join(', ')}`);
    err.status = 400;
    err.code = 'INVALID_CLOSURE_OUTCOME';
    throw err;
  }
  const summary = String(input.remediationSummary || '').trim();
  if (summary.length < 15) {
    const err = new Error('Closure requires remediationSummary (min 15 chars).');
    err.status = 400;
    err.code = 'CLOSURE_SUMMARY_REQUIRED';
    throw err;
  }

  const proposer = actorLabel(actor);
  const needsDualControl = caseObj.dualControlClosureRequired || outcome === 'substantiated';

  if (!needsDualControl && input.immediateIfSingleControl) {
    return finalizeCaseClosure(state, caseObj, { outcome, remediationSummary: summary, proposedBy: proposer }, actor);
  }

  caseObj.status = 'pending_closure_approval';
  caseObj.closureProposal = {
    outcome,
    remediationSummary: summary,
    proposedBy: proposer,
    proposedAt: new Date().toISOString(),
    dualControlRequired: needsDualControl,
  };

  appendAudit(state, {
    actor,
    action: 'CASE_CLOSURE_PROPOSED',
    resourceType: 'case',
    resourceId: caseObj.id,
    details: { caseCode: caseObj.caseCode, outcome, dualControlRequired: needsDualControl },
  });

  return { caseSummary: sanitizeCaseSummary(caseObj, actor), dualControlRequired: needsDualControl };
}

function finalizeCaseClosure(state, caseObj, proposal, approverActor) {
  const approver = actorLabel(approverActor);
  caseObj.status = 'closed';
  caseObj.outcome = proposal.outcome;
  caseObj.findings = {
    outcome: proposal.outcome,
    remediationSummary: proposal.remediationSummary,
    proposedBy: proposal.proposedBy,
    approvedBy: approver,
  };
  caseObj.closedAt = new Date().toISOString();
  caseObj.closedBy = approver;
  if (!caseObj.acknowledgedAt) {
    caseObj.acknowledgedAt = caseObj.closedAt;
    caseObj.acknowledgedBy = approver;
  }

  const feedbackVault = storeArtifact(
    state,
    {
      title: `Final Statutory Feedback — ${caseObj.caseCode}`,
      category: 'dialogue_message',
      caseId: caseObj.id,
      content: `Case closed (${proposal.outcome}). Remediation summary: ${proposal.remediationSummary}`,
      legalHold: caseObj.boardAuditEscalated,
    },
    approverActor,
    { suppressAudit: true }
  );
  caseObj.messages.push({
    id: randomId('msg', 5),
    sender: 'investigator',
    senderLabel: 'Case Closure Committee',
    vaultId: feedbackVault.id,
    sentAt: caseObj.closedAt,
  });

  const sla = evaluateCaseSla(caseObj);
  const closureCert = signCertificate(state, 'WFCL1', {
    caseId: caseObj.id,
    caseCode: caseObj.caseCode,
    jurisdiction: caseObj.jurisdiction,
    category: caseObj.category,
    outcome: caseObj.outcome,
    proposedBy: proposal.proposedBy,
    approvedBy: approver,
    dualControlVerified: proposal.proposedBy !== approver,
    ackSlaStatus: sla.ackStatus,
    feedbackSlaStatus: sla.feedbackStatus,
    closedAt: caseObj.closedAt,
  });
  state.certificates.push(closureCert);
  caseObj.certificateIds.push(closureCert.certId);

  appendAudit(state, {
    actor: approverActor,
    action: 'CASE_CLOSED',
    resourceType: 'case',
    resourceId: caseObj.id,
    details: {
      caseCode: caseObj.caseCode,
      outcome: caseObj.outcome,
      proposedBy: proposal.proposedBy,
      approvedBy: approver,
      certId: closureCert.certId,
    },
  });

  return { caseSummary: sanitizeCaseSummary(caseObj, approverActor), certificate: closureCert };
}

function approveClosure(state, caseId, actor) {
  const caseObj = state.cases.find((c) => c.id === caseId || c.caseCode === caseId);
  if (!caseObj) {
    const err = new Error(`Case not found: ${caseId}`);
    err.status = 404;
    err.code = 'CASE_NOT_FOUND';
    throw err;
  }
  assertNotRecused(caseObj, actor);
  if (!caseObj.closureProposal || caseObj.status !== 'pending_closure_approval') {
    const err = new Error('Case has no pending closure proposal.');
    err.status = 409;
    err.code = 'NO_PENDING_CLOSURE';
    throw err;
  }
  const approver = actorLabel(actor);
  if (caseObj.closureProposal.dualControlRequired && caseObj.closureProposal.proposedBy === approver) {
    const err = new Error('Strict Separation of Duties (SoD): proposer cannot self-approve closure of Critical/SOX/Substantiated cases.');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  return finalizeCaseClosure(state, caseObj, caseObj.closureProposal, actor);
}

module.exports = {
  submitAnonymousReport,
  verifyReporterCredentials,
  openReporterMailbox,
  postReporterMessage,
  listCasesForActor,
  getCaseDetails,
  acknowledgeCase,
  postInvestigatorMessage,
  assignInvestigator,
  extendFeedbackDeadline,
  proposeClosure,
  approveClosure,
  sanitizeCaseSummary,
};
