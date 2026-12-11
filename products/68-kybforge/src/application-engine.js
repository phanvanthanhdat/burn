'use strict';

const { randomId, actorLabel, signCertificate, appendAudit } = require('./security');
const { verifyCorporateProfile } = require('./registry-engine');
const { upsertUboNode, evaluateUboGraph } = require('./ubo-engine');
const { calculateAmlRisk } = require('./risk-engine');
const { storeArtifact, setLegalHold } = require('./vault-engine');

function findActiveWaiverForApp(state, applicationId) {
  const nowMs = Date.now();
  return state.waivers.find(
    (w) =>
      w.applicationId === applicationId &&
      w.status === 'APPROVED' &&
      Date.parse(w.expiresAt) > nowMs
  );
}

function createApplication(state, input, actor) {
  const legalName = String(input.legalName || '').trim();
  if (!legalName) {
    const err = new Error('KYB application requires legalName.');
    err.status = 400;
    err.code = 'APPLICATION_INVALID_INPUT';
    throw err;
  }

  const id = input.id ? String(input.id).trim() : randomId('kyb', 5);
  const existing = state.applications.find((a) => a.id === id);
  if (existing) {
    const err = new Error(`Application already exists: ${id}`);
    err.status = 409;
    err.code = 'APPLICATION_ALREADY_EXISTS';
    throw err;
  }

  const incorporationCountry = String(input.incorporationCountry || 'US').trim().toUpperCase();
  const operatingCountry = String(input.operatingCountry || incorporationCountry).trim().toUpperCase();
  const entityNodeId = input.entityNodeId || `ent_${id}`;

  // Ensure root legal entity exists in UBO graph
  if (!state.uboNodes.some((n) => n.id === entityNodeId)) {
    upsertUboNode(
      state,
      {
        id: entityNodeId,
        name: legalName,
        nodeType: 'legal_entity',
        country: incorporationCountry,
        applicationId: id,
        role: 'applicant_entity',
        sanctioned: Boolean(input.directlySanctioned),
      },
      actor
    );
  }

  const now = new Date().toISOString();
  const app = {
    id,
    legalName,
    dbaName: input.dbaName ? String(input.dbaName).trim() : null,
    entityType: String(input.entityType || 'corporation').trim().toLowerCase(),
    incorporationCountry,
    operatingCountry,
    incorporatedAt: input.incorporatedAt || '2021-06-15T00:00:00.000Z',
    registeredAddress: String(input.registeredAddress || '').trim(),
    taxIdType: String(input.taxIdType || 'US_EIN').trim().toUpperCase(),
    taxId: String(input.taxId || '').trim(),
    lei: input.lei ? String(input.lei).trim().toUpperCase() : null,
    registryStanding: String(input.registryStanding || 'ACTIVE').trim().toUpperCase(),
    mcc: String(input.mcc || '5734').trim().toUpperCase(),
    website: input.website ? String(input.website).trim() : null,
    expectedMonthlyVolumeCents: Number.isFinite(Number(input.expectedMonthlyVolumeCents))
      ? Math.max(0, Math.round(Number(input.expectedMonthlyVolumeCents)))
      : 10000000,
    entityNodeId,
    status: 'IN_REVIEW',
    documents: Array.isArray(input.documents) ? input.documents : [],
    lastAssessment: null,
    approvalCertificateId: null,
    decisionCertificateId: null,
    approvedAt: null,
    approvedBy: null,
    rejectedAt: null,
    rejectedBy: null,
    rejectionReason: null,
    sarFlagged: false,
    periodicReviewDueAt: null,
    pkycTriggers: [],
    createdAt: now,
    createdBy: actorLabel(actor),
    updatedAt: now,
    updatedBy: actorLabel(actor),
  };

  state.applications.push(app);
  appendAudit(state, {
    actor,
    action: 'KYB_APPLICATION_CREATED',
    resourceType: 'kyb_application',
    resourceId: app.id,
    details: {
      legalName: app.legalName,
      incorporationCountry: app.incorporationCountry,
      taxIdType: app.taxIdType,
      mcc: app.mcc,
    },
  });

  const assessment = assessApplication(state, app.id, actor);
  return { application: app, assessment };
}

function attachDocument(state, applicationId, input, actor, source = 'internal') {
  const app = state.applications.find((a) => a.id === applicationId);
  if (!app) {
    const err = new Error(`KYB application not found: ${applicationId}`);
    err.status = 404;
    err.code = 'APPLICATION_NOT_FOUND';
    throw err;
  }
  const docType = String(input.docType || '').trim().toLowerCase();
  const title = String(input.title || docType || 'KYB Evidence Document').trim();
  const content = String(input.content || '').trim();
  if (!docType || !content) {
    const err = new Error('Document submission requires docType and content.');
    err.status = 400;
    err.code = 'DOCUMENT_INVALID_INPUT';
    throw err;
  }

  const vaultMeta = storeArtifact(
    state,
    {
      title: `${app.legalName} — ${title}`,
      category: `kyb_${docType}`,
      applicationId: app.id,
      content,
      legalHold: Boolean(input.legalHold),
      legalHoldReason: input.legalHoldReason || null,
    },
    actor
  );

  const doc = {
    id: randomId('doc', 5),
    docType,
    title,
    vaultArtifactId: vaultMeta.id,
    plaintextSha256: vaultMeta.plaintextSha256,
    status: input.autoVerify === true ? 'VERIFIED' : 'PENDING_REVIEW',
    source,
    uploadedAt: new Date().toISOString(),
    uploadedBy: actorLabel(actor),
    verifiedAt: input.autoVerify === true ? new Date().toISOString() : null,
    verifiedBy: input.autoVerify === true ? actorLabel(actor) : null,
    reviewNotes: input.reviewNotes ? String(input.reviewNotes).trim() : null,
  };

  app.documents.push(doc);
  app.updatedAt = new Date().toISOString();
  app.updatedBy = actorLabel(actor);

  appendAudit(state, {
    actor,
    action: 'KYB_DOCUMENT_ATTACHED',
    resourceType: 'kyb_application',
    resourceId: app.id,
    details: { docId: doc.id, docType, vaultArtifactId: vaultMeta.id, status: doc.status, source },
  });

  const assessment = assessApplication(state, app.id, actor);
  return { document: doc, vaultArtifact: vaultMeta, assessment };
}

function verifyDocument(state, applicationId, docId, input, actor) {
  const app = state.applications.find((a) => a.id === applicationId);
  if (!app) {
    const err = new Error(`KYB application not found: ${applicationId}`);
    err.status = 404;
    err.code = 'APPLICATION_NOT_FOUND';
    throw err;
  }
  const doc = app.documents.find((d) => d.id === docId);
  if (!doc) {
    const err = new Error(`Document not found: ${docId}`);
    err.status = 404;
    err.code = 'DOCUMENT_NOT_FOUND';
    throw err;
  }
  const status = String(input.status || 'VERIFIED').trim().toUpperCase();
  if (!['VERIFIED', 'REJECTED', 'PENDING_REVIEW'].includes(status)) {
    const err = new Error('Document status must be VERIFIED, REJECTED, or PENDING_REVIEW.');
    err.status = 400;
    err.code = 'DOCUMENT_STATUS_INVALID';
    throw err;
  }
  doc.status = status;
  doc.verifiedAt = status === 'VERIFIED' ? new Date().toISOString() : null;
  doc.verifiedBy = status === 'VERIFIED' ? actorLabel(actor) : null;
  doc.reviewNotes = input.reviewNotes ? String(input.reviewNotes).trim() : doc.reviewNotes;
  app.updatedAt = new Date().toISOString();
  app.updatedBy = actorLabel(actor);

  appendAudit(state, {
    actor,
    action: 'KYB_DOCUMENT_VERIFIED',
    resourceType: 'kyb_application',
    resourceId: app.id,
    details: { docId: doc.id, docType: doc.docType, status },
  });

  const assessment = assessApplication(state, app.id, actor);
  return { document: doc, assessment };
}

function assessApplication(state, applicationId, actor) {
  const app = state.applications.find((a) => a.id === applicationId);
  if (!app) {
    const err = new Error(`KYB application not found: ${applicationId}`);
    err.status = 404;
    err.code = 'APPLICATION_NOT_FOUND';
    throw err;
  }

  const registryReport = verifyCorporateProfile(app);
  // First pass at 25% standard FinCEN CDD threshold
  let uboReport = evaluateUboGraph(state, app.entityNodeId, { thresholdBps: 2500 });
  let risk = calculateAmlRisk(app, registryReport, uboReport);

  // If High Risk / EDD, automatically tighten UBO discovery threshold to 10% (1000 bps)!
  if (risk.riskTier === 'HIGH') {
    uboReport = evaluateUboGraph(state, app.entityNodeId, { thresholdBps: 1000 });
    risk = calculateAmlRisk(app, registryReport, uboReport);
  }

  const assessment = {
    applicationId: app.id,
    registry: registryReport,
    ubo: uboReport,
    risk,
    assessedAt: risk.assessedAt,
    assessedBy: actorLabel(actor),
  };

  app.lastAssessment = assessment;

  // Update non-terminal workflow status automatically when risk escalates
  if (app.status !== 'APPROVED' && app.status !== 'REJECTED') {
    if (risk.riskTier === 'PROHIBITED') {
      app.status = 'PROHIBITED_HOLD';
    } else if (risk.riskTier === 'HIGH') {
      app.status = 'EDD_REQUIRED';
    } else {
      app.status = 'IN_REVIEW';
    }
  }
  app.updatedAt = new Date().toISOString();

  appendAudit(state, {
    actor,
    action: 'KYB_APPLICATION_ASSESSED',
    resourceType: 'kyb_application',
    resourceId: app.id,
    details: {
      score: risk.score,
      riskTier: risk.riskTier,
      diligenceLevel: risk.diligenceLevel,
      cddCompliant: uboReport.cddCompliant,
      missingDocsCount: risk.missingDocuments.length,
    },
  });

  return assessment;
}

function approveApplication(state, applicationId, input, actor) {
  const app = state.applications.find((a) => a.id === applicationId);
  if (!app) {
    const err = new Error(`KYB application not found: ${applicationId}`);
    err.status = 404;
    err.code = 'APPLICATION_NOT_FOUND';
    throw err;
  }

  const approverId = actorLabel(actor);
  const bypassSod = Boolean(input && input._seedBypassSod);
  if (!bypassSod && app.createdBy === approverId) {
    const err = new Error('Strict Dual-Control SoD: the creator/initiator of a KYB application cannot approve it.');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const assessment = assessApplication(state, app.id, actor);
  const activeWaiver = findActiveWaiverForApp(state, app.id);

  if (assessment.risk.hasStatutoryBlockers) {
    const err = new Error(
      `Statutory BSA/AML hard blocker prevents onboarding approval: ${assessment.risk.statutoryBlockers.join(', ')}`
    );
    err.status = 409;
    err.code = 'STATUTORY_KYB_BLOCK';
    err.blockers = assessment.risk.statutoryBlockers;
    throw err;
  }

  if (!assessment.registry.taxCheck.valid && !activeWaiver) {
    const err = new Error('Primary Tax/Registry ID checksum is invalid and no active Risk Waiver exists.');
    err.status = 409;
    err.code = 'REGISTRY_VERIFICATION_INCOMPLETE';
    throw err;
  }

  if (!assessment.ubo.cddCompliant && !activeWaiver) {
    const err = new Error(
      `FinCEN CDD / EU AMLD6 UBO verification incomplete: ${assessment.ubo.gaps.map((g) => g.code).join(', ')}`
    );
    err.status = 409;
    err.code = 'UBO_CDD_INCOMPLETE';
    err.gaps = assessment.ubo.gaps;
    throw err;
  }

  if (!assessment.risk.allMandatoryDocsVerified && !activeWaiver) {
    const err = new Error(
      `Mandatory ${assessment.risk.diligenceLevel} documents unverified: ${assessment.risk.missingDocuments.map((d) => d.docType).join(', ')}`
    );
    err.status = 409;
    err.code = 'EDD_REQUIREMENTS_INCOMPLETE';
    err.missingDocuments = assessment.risk.missingDocuments;
    throw err;
  }

  const now = new Date();
  const reviewMonths = assessment.risk.periodicReviewMonths || 12;
  const dueDate = new Date(now.getTime() + reviewMonths * 30 * 86400 * 1000);
  const periodicReviewDueAt = input && input.periodicReviewDueAt
    ? input.periodicReviewDueAt
    : dueDate.toISOString();

  const cert = signCertificate(state, 'KYBA1', {
    applicationId: app.id,
    legalName: app.legalName,
    incorporationCountry: app.incorporationCountry,
    taxIdType: app.taxIdType,
    taxId: app.taxId,
    lei: app.lei,
    riskScore: assessment.risk.score,
    riskTier: assessment.risk.riskTier,
    diligenceLevel: assessment.risk.diligenceLevel,
    uboThresholdBps: assessment.ubo.thresholdBps,
    uboCount: assessment.ubo.ubos.length,
    controlPersonCount: assessment.ubo.controlPersons.length,
    waiverId: activeWaiver ? activeWaiver.id : null,
    approvedBy: approverId,
    approvedAt: now.toISOString(),
    periodicReviewDueAt,
    notes: input && input.notes ? String(input.notes).trim() : 'KYB/CDD checks passed.',
  });

  app.status = 'APPROVED';
  app.approvedAt = now.toISOString();
  app.approvedBy = approverId;
  app.periodicReviewDueAt = periodicReviewDueAt;
  app.approvalCertificateId = cert.certId;
  app.updatedAt = now.toISOString();
  app.updatedBy = approverId;

  appendAudit(state, {
    actor,
    action: 'KYB_APPLICATION_APPROVED',
    resourceType: 'kyb_application',
    resourceId: app.id,
    details: {
      certId: cert.certId,
      riskTier: assessment.risk.riskTier,
      periodicReviewDueAt,
      waiverId: activeWaiver ? activeWaiver.id : null,
    },
  });

  return { application: app, certificate: cert, assessment };
}

function rejectApplication(state, applicationId, input, actor) {
  const app = state.applications.find((a) => a.id === applicationId);
  if (!app) {
    const err = new Error(`KYB application not found: ${applicationId}`);
    err.status = 404;
    err.code = 'APPLICATION_NOT_FOUND';
    throw err;
  }

  const reason = String((input && input.reason) || '').trim();
  if (reason.length < 8) {
    const err = new Error('Adverse KYB rejection requires a documented reason (min 8 chars).');
    err.status = 400;
    err.code = 'REJECTION_REASON_REQUIRED';
    throw err;
  }

  const assessment = assessApplication(state, app.id, actor);
  const sarFlagged = Boolean(input && input.sarFlagged);
  const now = new Date().toISOString();

  // If SAR-flagged or prohibited, enforce BSA 5-year Legal Hold on all linked vault artifacts
  if (sarFlagged || assessment.risk.riskTier === 'PROHIBITED') {
    for (const doc of app.documents) {
      if (doc.vaultArtifactId) {
        try {
          setLegalHold(
            state,
            doc.vaultArtifactId,
            true,
            `BSA 31 CFR §1020.220 / SAR Preservation Hold for ${app.id}`,
            actor
          );
        } catch {
          // ignore already-shredded artifacts
        }
      }
    }
  }

  const cert = signCertificate(state, 'KYBD1', {
    applicationId: app.id,
    legalName: app.legalName,
    decision: 'REJECTED',
    reason,
    sarFlagged,
    riskScore: assessment.risk.score,
    riskTier: assessment.risk.riskTier,
    statutoryBlockers: assessment.risk.statutoryBlockers,
    decidedBy: actorLabel(actor),
    decidedAt: now,
  });

  app.status = 'REJECTED';
  app.rejectedAt = now;
  app.rejectedBy = actorLabel(actor);
  app.rejectionReason = reason;
  app.sarFlagged = sarFlagged;
  app.decisionCertificateId = cert.certId;
  app.updatedAt = now;
  app.updatedBy = actorLabel(actor);

  appendAudit(state, {
    actor,
    action: 'KYB_APPLICATION_REJECTED',
    resourceType: 'kyb_application',
    resourceId: app.id,
    details: { certId: cert.certId, reason, sarFlagged, riskTier: assessment.risk.riskTier },
  });

  return { application: app, certificate: cert, assessment };
}

function triggerPkycEvent(state, applicationId, input, actor) {
  const app = state.applications.find((a) => a.id === applicationId);
  if (!app) {
    const err = new Error(`KYB application not found: ${applicationId}`);
    err.status = 404;
    err.code = 'APPLICATION_NOT_FOUND';
    throw err;
  }
  const triggerType = String(input.triggerType || 'MATERIAL_CHANGE').trim().toUpperCase();
  const summary = String(input.summary || '').trim();
  if (!summary) {
    const err = new Error('pKYC trigger requires summary.');
    err.status = 400;
    err.code = 'PKYC_TRIGGER_INVALID';
    throw err;
  }

  const event = {
    id: randomId('pkyc', 5),
    triggerType,
    summary,
    observedMonthlyVolumeCents: input.observedMonthlyVolumeCents ? Number(input.observedMonthlyVolumeCents) : null,
    triggeredAt: new Date().toISOString(),
    triggeredBy: actorLabel(actor),
    resolved: false,
  };
  app.pkycTriggers.push(event);
  if (app.status === 'APPROVED') {
    app.status = 'EDD_REQUIRED';
  }
  app.updatedAt = event.triggeredAt;
  app.updatedBy = actorLabel(actor);

  appendAudit(state, {
    actor,
    action: 'PKYC_MATERIAL_EVENT_TRIGGERED',
    resourceType: 'kyb_application',
    resourceId: app.id,
    details: { triggerId: event.id, triggerType, summary, newStatus: app.status },
  });

  return { application: app, trigger: event };
}

module.exports = {
  createApplication,
  attachDocument,
  verifyDocument,
  assessApplication,
  approveApplication,
  rejectApplication,
  triggerPkycEvent,
  findActiveWaiverForApp,
};
