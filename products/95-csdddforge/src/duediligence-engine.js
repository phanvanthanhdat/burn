'use strict';

const crypto = require('node:crypto');
const {
  generateId,
  sha256Hex,
  canAccessMemberState,
  issueCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  appendAudit,
} = require('./security');
const {
  EU_MEMBER_STATES,
  STAKEHOLDER_TYPES,
  SUPPLIER_TIERS,
  NON_WAIVABLE_CODES,
  validateLei,
  evaluateCompanyScope,
  lintSupplierContract,
  scoreAdverseImpact,
  evaluateClimateTransitionPlan,
  computeGrievanceDeadlines,
  computeBalancedCsdddReserveEntries,
  toBigIntStrict,
} = require('./csddd-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function makeErr(message, status, code, details) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  if (details !== undefined) err.details = details;
  return err;
}

function assertNotFrozen(state, memberState) {
  const gov = state.governance || {};
  if (gov.globalFreeze) {
    throw makeErr(
      `Global CSDDD supervisory freeze active: ${gov.freezeReason || 'Regulatory investigation hold'}`,
      423,
      'SUPERVISORY_FREEZE_ACTIVE'
    );
  }
  const ms = String(memberState || '').toUpperCase();
  if (ms && gov.memberStateFreezes && gov.memberStateFreezes[ms]) {
    throw makeErr(
      `Member-State ${ms} supervisory freeze active: ${gov.memberStateFreezes[ms].reason}`,
      423,
      'MEMBER_STATE_FREEZE_ACTIVE'
    );
  }
}

function assertPeriodNotLocked(state, entityId, reportingYear) {
  const locked = (state.statements || []).find(
    (s) => s.entityId === entityId && String(s.reportingYear) === String(reportingYear) && s.status === 'SEALED'
  );
  if (locked) {
    throw makeErr(
      `Reporting year ${reportingYear} for entity ${entityId} is sealed and locked (${locked.id})`,
      423,
      'REPORTING_PERIOD_LOCKED'
    );
  }
}

function assertEntityAccess(state, entityId, actor) {
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) throw makeErr(`Entity ${entityId} not found`, 404, 'ENTITY_NOT_FOUND');
  if (!canAccessMemberState(actor, entity.memberState)) {
    throw makeErr(
      `Member-State scope ${actor.memberStateScope} cannot access ${entity.memberState} entity`,
      403,
      'MEMBER_STATE_FORBIDDEN'
    );
  }
  return entity;
}

function registerEntity(state, input, actor) {
  const name = String(input.name || '').trim();
  const memberState = String(input.memberState || '').trim().toUpperCase();
  if (!name) throw makeErr('Entity legal name is required', 400, 'MISSING_ENTITY_NAME');
  if (!EU_MEMBER_STATES.has(memberState)) {
    throw makeErr(`Invalid EU-27 memberState "${memberState}"`, 422, 'INVALID_MEMBER_STATE');
  }
  if (!canAccessMemberState(actor, memberState)) {
    throw makeErr(`Member-State scope ${actor.memberStateScope} cannot create ${memberState} entity`, 403, 'MEMBER_STATE_FORBIDDEN');
  }
  assertNotFrozen(state, memberState);
  const leiCheck = validateLei(input.lei);
  if (!leiCheck.valid) throw makeErr(leiCheck.error, 422, 'INVALID_LEI');
  if ((state.entities || []).some((e) => e.lei === leiCheck.lei)) {
    throw makeErr(`Duplicate entity LEI ${leiCheck.lei}`, 409, 'DUPLICATE_LEI');
  }

  const scope = evaluateCompanyScope({
    isEuEntity: input.isEuEntity !== false,
    memberState,
    employeeCount: input.employeeCount,
    germanyEmployees: input.germanyEmployees,
    globalTurnoverEurCents: input.globalTurnoverEurCents,
    euTurnoverEurCents: input.euTurnoverEurCents,
    euRoyaltiesEurCents: input.euRoyaltiesEurCents,
  });

  const entity = {
    id: generateId('ent'),
    name,
    lei: leiCheck.lei,
    memberState,
    sector: String(input.sector || 'INDUSTRIAL_MANUFACTURING').trim().toUpperCase(),
    scope,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.entities.push(entity);
  appendAudit(state, 'ENTITY_REGISTERED', actor, {
    entityId: entity.id,
    lei: entity.lei,
    memberState,
    csdddWave: scope.csdddWave,
    lksgInScope: scope.lksgInScope,
  });
  return entity;
}

function registerSupplier(state, input, actor) {
  const entity = assertEntityAccess(state, input.entityId, actor);
  assertNotFrozen(state, entity.memberState);
  const name = String(input.name || '').trim();
  const countryCode = String(input.countryCode || '').trim().toUpperCase();
  const tier = String(input.tier || 'TIER_1_DIRECT').trim().toUpperCase();
  if (!name) throw makeErr('Supplier name is required', 400, 'MISSING_SUPPLIER_NAME');
  if (!/^[A-Z]{2}$/.test(countryCode)) throw makeErr('Valid ISO-2 countryCode is required', 422, 'INVALID_COUNTRY_CODE');
  if (!SUPPLIER_TIERS.includes(tier)) throw makeErr(`Invalid supplier tier "${tier}"`, 422, 'INVALID_SUPPLIER_TIER');

  const supplierRef = String(input.supplierRef || '').trim();
  if (!supplierRef) throw makeErr('supplierRef is required', 400, 'MISSING_SUPPLIER_REF');
  if ((state.suppliers || []).some((s) => s.supplierRef === supplierRef)) {
    throw makeErr(`Duplicate supplierRef ${supplierRef}`, 409, 'DUPLICATE_SUPPLIER_REF');
  }

  let lei = null;
  if (input.lei) {
    const leiCheck = validateLei(input.lei);
    if (!leiCheck.valid) throw makeErr(leiCheck.error, 422, 'INVALID_LEI');
    lei = leiCheck.lei;
  }

  const annualSpendEurCents = toBigIntStrict(input.annualSpendEurCents || '0', 'annualSpendEurCents');
  const lint = lintSupplierContract({
    isSme: Boolean(input.isSme),
    clauses: input.clauses || {},
    smeAuditCostBorneByBuyer: input.smeAuditCostBorneByBuyer,
    lei,
  });

  const supplier = {
    id: generateId('sup'),
    entityId: entity.id,
    memberState: entity.memberState,
    supplierRef,
    name,
    lei,
    countryCode,
    sector: String(input.sector || 'APPAREL_TEXTILES').trim().toUpperCase(),
    tier,
    isSme: Boolean(input.isSme),
    smeAuditCostBorneByBuyer: lint.smeAuditCostBorneByBuyer,
    annualSpendEurCents: annualSpendEurCents.toString(),
    clauses: { ...(input.clauses || {}) },
    contractLint: lint,
    status: 'PENDING_VERIFICATION',
    verifiedAt: null,
    verifiedBy: null,
    disengagementRecord: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.suppliers.push(supplier);
  appendAudit(state, 'SUPPLIER_REGISTERED', actor, {
    supplierId: supplier.id,
    entityId: entity.id,
    supplierRef,
    isSme: supplier.isSme,
    contractCompliant: lint.compliant,
  });
  return supplier;
}

function updateSupplierContract(state, supplierId, input, actor) {
  const supplier = (state.suppliers || []).find((s) => s.id === supplierId);
  if (!supplier) throw makeErr(`Supplier ${supplierId} not found`, 404, 'SUPPLIER_NOT_FOUND');
  assertEntityAccess(state, supplier.entityId, actor);
  assertNotFrozen(state, supplier.memberState);
  if (supplier.status === 'DISENGAGED') {
    throw makeErr('Cannot modify disengaged supplier contract', 409, 'SUPPLIER_DISENGAGED');
  }

  if (input.clauses && typeof input.clauses === 'object') {
    supplier.clauses = { ...supplier.clauses, ...input.clauses };
  }
  if (input.isSme !== undefined) supplier.isSme = Boolean(input.isSme);
  if (input.smeAuditCostBorneByBuyer !== undefined) {
    supplier.smeAuditCostBorneByBuyer = Boolean(input.smeAuditCostBorneByBuyer);
  }
  supplier.contractLint = lintSupplierContract({
    isSme: supplier.isSme,
    clauses: supplier.clauses,
    smeAuditCostBorneByBuyer: supplier.smeAuditCostBorneByBuyer,
    lei: supplier.lei,
  });
  supplier.status = 'PENDING_VERIFICATION';
  supplier.updatedAt = new Date().toISOString();
  supplier.updatedBy = actor.id;
  appendAudit(state, 'SUPPLIER_CONTRACT_UPDATED', actor, {
    supplierId: supplier.id,
    contractCompliant: supplier.contractLint.compliant,
  });
  return supplier;
}

function verifySupplier(state, supplierId, actor) {
  const supplier = (state.suppliers || []).find((s) => s.id === supplierId);
  if (!supplier) throw makeErr(`Supplier ${supplierId} not found`, 404, 'SUPPLIER_NOT_FOUND');
  assertEntityAccess(state, supplier.entityId, actor);
  assertNotFrozen(state, supplier.memberState);

  const lastEditor = supplier.updatedBy || supplier.createdBy;
  if (lastEditor === actor.id) {
    throw makeErr(
      'Dual-Control SoD violation: actor who registered/edited supplier cannot self-verify',
      409,
      'SELF_VERIFICATION_FORBIDDEN'
    );
  }
  if (!supplier.contractLint.compliant) {
    const smeViolation = supplier.contractLint.findings.find((f) => f.code === 'SME_COST_SHIFTING_PROHIBITED');
    throw makeErr(
      smeViolation
        ? smeViolation.message
        : `Supplier contract fails CSDDD Art. 10 clause linting: ${supplier.contractLint.missingClauses.join(', ')}`,
      422,
      smeViolation ? 'SME_COST_SHIFTING_PROHIBITED' : 'ART10_CONTRACT_CLAUSE_MISSING',
      supplier.contractLint.findings
    );
  }

  supplier.status = 'VERIFIED';
  supplier.verifiedAt = new Date().toISOString();
  supplier.verifiedBy = actor.id;
  appendAudit(state, 'SUPPLIER_VERIFIED', actor, { supplierId: supplier.id, entityId: supplier.entityId });
  return supplier;
}

function disengageSupplier(state, supplierId, input, actor) {
  const supplier = (state.suppliers || []).find((s) => s.id === supplierId);
  if (!supplier) throw makeErr(`Supplier ${supplierId} not found`, 404, 'SUPPLIER_NOT_FOUND');
  assertEntityAccess(state, supplier.entityId, actor);
  assertNotFrozen(state, supplier.memberState);

  const impacts = (state.impacts || []).filter((im) => im.supplierId === supplier.id);
  const attemptedCap = impacts.some((im) => im.cap && im.cap.status && ['FAILED_ESCALATED', 'IN_PROGRESS', 'OVERDUE'].includes(im.cap.status));
  const impactAssessment = String(input.disengagementImpactAssessment || '').trim();
  const stakeholderConsulted = Boolean(input.stakeholderConsulted);

  if (!attemptedCap || impactAssessment.length < 20 || !stakeholderConsulted) {
    throw makeErr(
      'CSDDD Art. 10(6)/11(7) Last-Resort Guard: premature supplier disengagement prohibited without failed/attempted CAP, documented adverse-impact assessment of exit, and stakeholder consultation',
      422,
      'PREMATURE_DISENGAGEMENT_FORBIDDEN'
    );
  }

  supplier.status = 'DISENGAGED';
  supplier.disengagementRecord = {
    disengagedAt: new Date().toISOString(),
    disengagedBy: actor.id,
    disengagementImpactAssessment: impactAssessment,
    stakeholderConsulted,
    mitigationMeasures: String(input.mitigationMeasures || 'Phased wind-down with worker severance transition').trim(),
  };
  appendAudit(state, 'SUPPLIER_RESPONSIBLY_DISENGAGED', actor, {
    supplierId: supplier.id,
    entityId: supplier.entityId,
  });
  return supplier;
}

function registerAdverseImpact(state, input, actor) {
  const entity = assertEntityAccess(state, input.entityId, actor);
  assertNotFrozen(state, entity.memberState);
  const reportingYear = Number(input.reportingYear || 2026);
  assertPeriodNotLocked(state, entity.id, reportingYear);

  let supplier = null;
  if (input.supplierId) {
    supplier = (state.suppliers || []).find((s) => s.id === input.supplierId && s.entityId === entity.id);
    if (!supplier) throw makeErr(`Supplier ${input.supplierId} not found for entity`, 404, 'SUPPLIER_NOT_FOUND');
  }

  const scored = scoreAdverseImpact(input);
  const nowIso = new Date().toISOString();
  const capDueAt = new Date(Date.now() + scored.capSlaDays * 24 * 60 * 60 * 1000).toISOString();
  const remediationProvisionEurCents = toBigIntStrict(input.remediationProvisionEurCents || '0', 'remediationProvisionEurCents');

  const impact = {
    id: generateId('imp'),
    entityId: entity.id,
    memberState: entity.memberState,
    supplierId: supplier ? supplier.id : null,
    reportingYear,
    summary: String(input.summary || scored.rightTitle).trim(),
    ...scored,
    remediationProvisionEurCents: remediationProvisionEurCents.toString(),
    status: 'OPEN',
    cap: {
      planSummary: input.capPlanSummary ? String(input.capPlanSummary).trim() : null,
      owner: input.capOwner ? String(input.capOwner).trim() : null,
      dueAt: input.capDueAt || capDueAt,
      status: input.capPlanSummary ? 'IN_PROGRESS' : 'NOT_STARTED',
      evidenceVaultDocId: input.evidenceVaultDocId || null,
      supplierSubmittedNotes: [],
      updatedAt: nowIso,
      updatedBy: actor.id,
    },
    verificationCert: null,
    verifiedAt: null,
    verifiedBy: null,
    createdAt: nowIso,
    createdBy: actor.id,
  };
  state.impacts.push(impact);
  appendAudit(state, 'ADVERSE_IMPACT_REGISTERED', actor, {
    impactId: impact.id,
    entityId: entity.id,
    supplierId: impact.supplierId,
    rightCode: impact.rightCode,
    priorityScoreBps: impact.priorityScoreBps,
    priorityTier: impact.priorityTier,
  });
  return impact;
}

function updateImpactCap(state, impactId, input, actor) {
  const impact = (state.impacts || []).find((i) => i.id === impactId);
  if (!impact) throw makeErr(`Adverse impact ${impactId} not found`, 404, 'IMPACT_NOT_FOUND');
  assertEntityAccess(state, impact.entityId, actor);
  assertNotFrozen(state, impact.memberState);
  assertPeriodNotLocked(state, impact.entityId, impact.reportingYear);

  if (impact.status === 'REMEDIATED_VERIFIED') {
    throw makeErr('Impact CAP is already verified and sealed', 409, 'IMPACT_ALREADY_VERIFIED');
  }
  if (input.planSummary !== undefined) impact.cap.planSummary = String(input.planSummary).trim();
  if (input.owner !== undefined) impact.cap.owner = String(input.owner).trim();
  if (input.dueAt !== undefined) impact.cap.dueAt = String(input.dueAt);
  if (input.evidenceVaultDocId !== undefined) impact.cap.evidenceVaultDocId = String(input.evidenceVaultDocId);
  if (input.capStatus && ['NOT_STARTED', 'IN_PROGRESS', 'READY_FOR_VERIFICATION', 'FAILED_ESCALATED'].includes(input.capStatus)) {
    impact.cap.status = input.capStatus;
  }
  if (input.remediationProvisionEurCents !== undefined) {
    impact.remediationProvisionEurCents = toBigIntStrict(input.remediationProvisionEurCents, 'remediationProvisionEurCents').toString();
  }
  impact.cap.updatedAt = new Date().toISOString();
  impact.cap.updatedBy = actor.id;
  appendAudit(state, 'IMPACT_CAP_UPDATED', actor, {
    impactId: impact.id,
    capStatus: impact.cap.status,
    evidenceVaultDocId: impact.cap.evidenceVaultDocId,
  });
  return impact;
}

function verifyImpactRemediation(state, impactId, input, actor) {
  const impact = (state.impacts || []).find((i) => i.id === impactId);
  if (!impact) throw makeErr(`Adverse impact ${impactId} not found`, 404, 'IMPACT_NOT_FOUND');
  assertEntityAccess(state, impact.entityId, actor);
  assertNotFrozen(state, impact.memberState);
  assertPeriodNotLocked(state, impact.entityId, impact.reportingYear);

  const preparer = impact.cap.updatedBy || impact.createdBy;
  if (preparer === actor.id) {
    throw makeErr(
      'Dual-Control SoD violation: CAP preparer cannot self-verify remediation',
      409,
      'SELF_VERIFICATION_FORBIDDEN'
    );
  }
  if (!impact.cap.planSummary || impact.cap.status !== 'READY_FOR_VERIFICATION') {
    throw makeErr(
      'CAP must have planSummary and status READY_FOR_VERIFICATION before independent verification',
      422,
      'CAP_NOT_READY_FOR_VERIFICATION'
    );
  }
  const vaultDocId = input.evidenceVaultDocId || impact.cap.evidenceVaultDocId;
  const vaultDoc = (state.vault && state.vault.documents || []).find(
    (d) => d.id === vaultDocId && d.status === 'ACTIVE'
  );
  if (!vaultDoc) {
    throw makeErr(
      'Independent third-party verification requires an active AES-256-GCM Vault evidence document',
      422,
      'VERIFICATION_EVIDENCE_REQUIRED'
    );
  }

  impact.cap.evidenceVaultDocId = vaultDoc.id;
  impact.cap.status = 'VERIFIED_CLOSED';
  impact.status = 'REMEDIATED_VERIFIED';
  impact.verifiedAt = new Date().toISOString();
  impact.verifiedBy = actor.id;

  const cert = issueCertificate(state, 'CSDD1', {
    impactId: impact.id,
    entityId: impact.entityId,
    supplierId: impact.supplierId,
    rightCode: impact.rightCode,
    priorityScoreBps: impact.priorityScoreBps,
    evidenceVaultDocId: vaultDoc.id,
    evidenceSha256: vaultDoc.sha256,
    verifiedBy: actor.id,
  });
  impact.verificationCert = cert.certificate;
  appendAudit(state, 'IMPACT_REMEDIATION_VERIFIED', actor, {
    impactId: impact.id,
    certKid: cert.kid,
    evidenceVaultDocId: vaultDoc.id,
  });
  return { impact, certificate: cert.certificate, payload: cert.payload };
}

function submitPublicGrievance(state, input) {
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) throw makeErr(`Entity ${input.entityId} not found`, 404, 'ENTITY_NOT_FOUND');
  const stakeholderType = String(input.stakeholderType || 'AFFECTED_WORKER').trim().toUpperCase();
  if (!STAKEHOLDER_TYPES.includes(stakeholderType)) {
    throw makeErr(`Invalid stakeholderType "${stakeholderType}"`, 422, 'INVALID_STAKEHOLDER_TYPE');
  }
  const rightCode = String(input.rightCode || 'HR_OHS_SAFETY').trim().toUpperCase();
  const description = String(input.description || '').trim();
  if (description.length < 15) {
    throw makeErr('Grievance description must be at least 15 characters', 422, 'GRIEVANCE_DESCRIPTION_TOO_SHORT');
  }

  // Generate anonymous salted-scrypt reporter access key (never stored plaintext!)
  const rawHex = crypto.randomBytes(6).toString('hex').toUpperCase();
  const reporterAccessKey = `CSG-${rawHex.slice(0, 4)}-${rawHex.slice(4, 8)}-${rawHex.slice(8, 12)}`;
  const nowIso = new Date().toISOString();
  const deadlines = computeGrievanceDeadlines(nowIso);
  const retaliationReported = Boolean(input.retaliationReported);

  const grievance = {
    id: generateId('grv'),
    entityId: entity.id,
    memberState: entity.memberState,
    supplierId: input.supplierId || null,
    stakeholderType,
    rightCode,
    anonymous: input.anonymous !== false,
    description,
    retaliationReported,
    reporterKeyHash: hashPin(reporterAccessKey),
    status: retaliationReported ? 'ESCALATED_RETALIATION' : 'SUBMITTED',
    submittedAt: nowIso,
    ...deadlines,
    acknowledgedAt: null,
    triagedAt: null,
    resolvedAt: null,
    substantiated: null,
    linkedImpactId: null,
    messages: [
      {
        id: generateId('gmsg'),
        sender: 'REPORTER',
        body: description,
        createdAt: nowIso,
      },
    ],
  };

  state.grievances.push(grievance);
  appendAudit(state, 'PUBLIC_GRIEVANCE_SUBMITTED', { id: 'anonymous_reporter', role: 'PUBLIC', memberStateScope: 'ALL' }, {
    grievanceId: grievance.id,
    entityId: entity.id,
    stakeholderType,
    rightCode,
    retaliationReported,
  });

  return {
    grievanceId: grievance.id,
    reporterAccessKey,
    status: grievance.status,
    submittedAt: grievance.submittedAt,
    ackDeadlineAt: grievance.ackDeadlineAt,
    triageDeadlineAt: grievance.triageDeadlineAt,
    followUpDeadlineAt: grievance.followUpDeadlineAt,
  };
}

function getAnonymousGrievanceStatus(state, grievanceId, reporterAccessKey) {
  const grievance = (state.grievances || []).find((g) => g.id === grievanceId);
  if (!grievance || !verifyPin(reporterAccessKey, grievance.reporterKeyHash)) {
    throw makeErr('Invalid grievanceId or reporterAccessKey', 401, 'INVALID_GRIEVANCE_KEY');
  }
  return {
    id: grievance.id,
    entityId: grievance.entityId,
    stakeholderType: grievance.stakeholderType,
    rightCode: grievance.rightCode,
    status: grievance.status,
    retaliationReported: grievance.retaliationReported,
    submittedAt: grievance.submittedAt,
    ackDeadlineAt: grievance.ackDeadlineAt,
    triageDeadlineAt: grievance.triageDeadlineAt,
    followUpDeadlineAt: grievance.followUpDeadlineAt,
    acknowledgedAt: grievance.acknowledgedAt,
    resolvedAt: grievance.resolvedAt,
    messages: grievance.messages,
  };
}

function postAnonymousGrievanceReply(state, grievanceId, reporterAccessKey, body, retaliationReported) {
  const grievance = (state.grievances || []).find((g) => g.id === grievanceId);
  if (!grievance || !verifyPin(reporterAccessKey, grievance.reporterKeyHash)) {
    throw makeErr('Invalid grievanceId or reporterAccessKey', 401, 'INVALID_GRIEVANCE_KEY');
  }
  const text = String(body || '').trim();
  if (!text) throw makeErr('Reply message body is required', 400, 'MISSING_MESSAGE_BODY');
  const nowIso = new Date().toISOString();
  grievance.messages.push({
    id: generateId('gmsg'),
    sender: 'REPORTER',
    body: text,
    createdAt: nowIso,
  });
  if (retaliationReported) {
    grievance.retaliationReported = true;
    grievance.status = 'ESCALATED_RETALIATION';
  }
  appendAudit(state, 'PUBLIC_GRIEVANCE_REPLY', { id: 'anonymous_reporter', role: 'PUBLIC', memberStateScope: 'ALL' }, {
    grievanceId: grievance.id,
    retaliationReported: grievance.retaliationReported,
  });
  return getAnonymousGrievanceStatus(state, grievanceId, reporterAccessKey);
}

function updateGrievanceCase(state, grievanceId, input, actor) {
  const grievance = (state.grievances || []).find((g) => g.id === grievanceId);
  if (!grievance) throw makeErr(`Grievance ${grievanceId} not found`, 404, 'GRIEVANCE_NOT_FOUND');
  assertEntityAccess(state, grievance.entityId, actor);
  assertNotFrozen(state, grievance.memberState);

  const nowIso = new Date().toISOString();
  const action = String(input.action || '').trim().toUpperCase();
  if (action === 'ACKNOWLEDGE') {
    grievance.acknowledgedAt = nowIso;
    if (grievance.status === 'SUBMITTED') grievance.status = 'ACKNOWLEDGED';
  } else if (action === 'TRIAGE') {
    if (!grievance.acknowledgedAt) grievance.acknowledgedAt = nowIso;
    grievance.triagedAt = nowIso;
    grievance.substantiated = Boolean(input.substantiated);
    grievance.status = grievance.substantiated ? 'SUBSTANTIATED_REMEDIATING' : 'UNSUBSTANTIATED_CLOSED';
    if (!grievance.substantiated) grievance.resolvedAt = nowIso;
    if (input.linkedImpactId) grievance.linkedImpactId = String(input.linkedImpactId);
  } else if (action === 'RESOLVE') {
    if (grievance.retaliationReported && !input.retaliationProtectionConfirmed) {
      throw makeErr(
        'Cannot close retaliation-flagged grievance without explicit retaliationProtectionConfirmed=true',
        422,
        'RETALIATION_PROTECTION_REQUIRED'
      );
    }
    grievance.status = 'RESOLVED';
    grievance.resolvedAt = nowIso;
    grievance.retaliationReported = false;
  } else {
    throw makeErr('action must be ACKNOWLEDGE, TRIAGE, or RESOLVE', 422, 'INVALID_GRIEVANCE_ACTION');
  }

  if (input.responseMessage) {
    grievance.messages.push({
      id: generateId('gmsg'),
      sender: `OMBUDS:${actor.id}`,
      body: String(input.responseMessage).trim(),
      createdAt: nowIso,
    });
  }
  appendAudit(state, 'GRIEVANCE_UPDATED', actor, {
    grievanceId: grievance.id,
    action,
    status: grievance.status,
  });
  return sanitizeGrievance(grievance);
}

function sanitizeGrievance(g) {
  const copy = { ...g };
  delete copy.reporterKeyHash;
  return copy;
}

function registerClimatePlan(state, input, actor) {
  const entity = assertEntityAccess(state, input.entityId, actor);
  assertNotFrozen(state, entity.memberState);
  const reportingYear = Number(input.reportingYear || 2026);
  assertPeriodNotLocked(state, entity.id, reportingYear);

  const evaluation = evaluateClimateTransitionPlan(input);
  const plan = {
    id: generateId('ctp'),
    entityId: entity.id,
    memberState: entity.memberState,
    reportingYear,
    title: String(input.title || `${entity.name} Art. 22 Paris 1.5C Climate Transition Plan`).trim(),
    evaluation,
    status: 'DRAFT',
    certificationCert: null,
    glJournal: null,
    certifiedAt: null,
    certifiedBy: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.climatePlans.push(plan);
  appendAudit(state, 'CLIMATE_PLAN_REGISTERED', actor, {
    planId: plan.id,
    entityId: entity.id,
    parisAligned15C: evaluation.parisAligned15C,
  });
  return plan;
}

function certifyClimatePlan(state, planId, actor) {
  const plan = (state.climatePlans || []).find((p) => p.id === planId);
  if (!plan) throw makeErr(`Climate plan ${planId} not found`, 404, 'CLIMATE_PLAN_NOT_FOUND');
  assertEntityAccess(state, plan.entityId, actor);
  assertNotFrozen(state, plan.memberState);
  assertPeriodNotLocked(state, plan.entityId, plan.reportingYear);

  if (plan.createdBy === actor.id) {
    throw makeErr(
      'Dual-Control SoD violation: climate transition plan author cannot self-certify',
      409,
      'SELF_CERTIFICATION_FORBIDDEN'
    );
  }
  if (!plan.evaluation.parisAligned15C) {
    throw makeErr(
      `Climate transition plan fails CSDDD Art. 22 Paris 1.5C alignment: ${plan.evaluation.findings.map((f) => f.code).join(', ')}`,
      422,
      'CLIMATE_PLAN_NOT_PARIS_ALIGNED',
      plan.evaluation.findings
    );
  }

  // Sum open remediation provisions for entity + decarb CapEx for balanced double-entry GL JE
  const entityImpacts = (state.impacts || []).filter(
    (im) => im.entityId === plan.entityId && Number(im.reportingYear) === Number(plan.reportingYear)
  );
  const totalRemCents = entityImpacts.reduce(
    (acc, im) => acc + BigInt(im.remediationProvisionEurCents || '0'),
    0n
  );
  const glJournal = computeBalancedCsdddReserveEntries(
    totalRemCents,
    plan.evaluation.decarbCapexEurCents,
    plan.id
  );

  const cert = issueCertificate(state, 'CSCT1', {
    planId: plan.id,
    entityId: plan.entityId,
    reportingYear: plan.reportingYear,
    baseTotalTonnes: plan.evaluation.baseTotalTonnes,
    target2030Bps: plan.evaluation.targetsBps['2030'],
    target2050Bps: plan.evaluation.targetsBps['2050'],
    decarbCapexEurCents: plan.evaluation.decarbCapexEurCents,
    glBalanced: glJournal.balanced,
    certifiedBy: actor.id,
  });

  plan.status = 'CERTIFIED';
  plan.glJournal = glJournal;
  plan.certificationCert = cert.certificate;
  plan.certifiedAt = new Date().toISOString();
  plan.certifiedBy = actor.id;

  appendAudit(state, 'CLIMATE_PLAN_CERTIFIED', actor, {
    planId: plan.id,
    entityId: plan.entityId,
    certKid: cert.kid,
    totalDebitCents: glJournal.totalDebitCents,
  });
  return { plan, certificate: cert.certificate, payload: cert.payload, glJournal };
}

function getActiveWaivers(state, entityId) {
  const nowMs = Date.now();
  return (state.waivers || []).filter((w) => {
    if (w.status !== 'APPROVED') return false;
    if (w.expiresAt && Date.parse(w.expiresAt) < nowMs) return false;
    if (entityId && w.entityId !== entityId) return false;
    return true;
  });
}

function draftAnnualStatement(state, input, actor) {
  const entity = assertEntityAccess(state, input.entityId, actor);
  assertNotFrozen(state, entity.memberState);
  const reportingYear = Number(input.reportingYear || 2026);
  assertPeriodNotLocked(state, entity.id, reportingYear);

  const suppliers = (state.suppliers || []).filter((s) => s.entityId === entity.id);
  const impacts = (state.impacts || []).filter(
    (im) => im.entityId === entity.id && Number(im.reportingYear) === reportingYear
  );
  const grievances = (state.grievances || []).filter((g) => g.entityId === entity.id);
  const certifiedClimatePlan = (state.climatePlans || []).find(
    (p) => p.entityId === entity.id && Number(p.reportingYear) === reportingYear && p.status === 'CERTIFIED'
  );

  const openZeroTolerance = impacts.filter((im) => im.zeroTolerance && im.status !== 'REMEDIATED_VERIFIED');
  const unverifiedSmeShifting = suppliers.filter(
    (s) => s.status !== 'DISENGAGED' && s.contractLint.findings.some((f) => f.code === 'SME_COST_SHIFTING_PROHIBITED')
  );
  const activeRetaliation = grievances.filter((g) => g.retaliationReported);

  const blockers = [];
  if (openZeroTolerance.length > 0) {
    blockers.push({
      code: 'OPEN_ZERO_TOLERANCE_IMPACTS',
      count: openZeroTolerance.length,
      ids: openZeroTolerance.map((i) => i.id),
    });
  }
  if (unverifiedSmeShifting.length > 0) {
    blockers.push({
      code: 'SME_COST_SHIFTING_PROHIBITED',
      count: unverifiedSmeShifting.length,
      ids: unverifiedSmeShifting.map((s) => s.id),
    });
  }
  if (activeRetaliation.length > 0) {
    blockers.push({
      code: 'ANTI_RETALIATION_BREACH',
      count: activeRetaliation.length,
      ids: activeRetaliation.map((g) => g.id),
    });
  }
  if (entity.scope.csdddInScope && !certifiedClimatePlan) {
    blockers.push({
      code: 'ART22_1_5C_PLAN_MANDATORY',
      message: 'In-scope CSDDD entity requires a certified Art. 22 Paris 1.5C Climate Transition Plan',
    });
  }

  const totalRemCents = impacts.reduce((acc, im) => acc + BigInt(im.remediationProvisionEurCents || '0'), 0n);
  const decarbCents = certifiedClimatePlan ? BigInt(certifiedClimatePlan.evaluation.decarbCapexEurCents || '0') : 0n;
  const glJournal = computeBalancedCsdddReserveEntries(totalRemCents, decarbCents, `stmt_${entity.id}_${reportingYear}`);

  const statement = {
    id: generateId('stmt'),
    entityId: entity.id,
    memberState: entity.memberState,
    reportingYear,
    regime: entity.scope.supervisoryRegimes,
    summary: {
      totalSuppliers: suppliers.length,
      verifiedSuppliers: suppliers.filter((s) => s.status === 'VERIFIED').length,
      totalImpacts: impacts.length,
      verifiedRemediations: impacts.filter((i) => i.status === 'REMEDIATED_VERIFIED').length,
      totalGrievances: grievances.length,
      resolvedGrievances: grievances.filter((g) => g.status === 'RESOLVED' || g.status === 'UNSUBSTANTIATED_CLOSED').length,
      climatePlanId: certifiedClimatePlan ? certifiedClimatePlan.id : null,
      climatePlanAligned: Boolean(certifiedClimatePlan),
    },
    blockers,
    glJournal,
    status: 'DRAFT',
    certificate: null,
    sealedAt: null,
    sealedBy: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.statements.push(statement);
  appendAudit(state, 'ANNUAL_STATEMENT_DRAFTED', actor, {
    statementId: statement.id,
    entityId: entity.id,
    reportingYear,
    blockerCount: blockers.length,
  });
  return statement;
}

function sealAnnualStatement(state, statementId, actor) {
  const statement = (state.statements || []).find((s) => s.id === statementId);
  if (!statement) throw makeErr(`Statement ${statementId} not found`, 404, 'STATEMENT_NOT_FOUND');
  assertEntityAccess(state, statement.entityId, actor);
  assertNotFrozen(state, statement.memberState);

  if (statement.status === 'SEALED') {
    throw makeErr('Statement is already sealed', 409, 'STATEMENT_ALREADY_SEALED');
  }
  if (statement.createdBy === actor.id) {
    throw makeErr(
      'Dual-Control SoD violation: annual statement preparer cannot self-seal',
      409,
      'SELF_SEAL_FORBIDDEN'
    );
  }
  if (statement.blockers.length > 0) {
    throw makeErr(
      `Cannot seal Art. 16 / LkSG §10 statement with active statutory blockers: ${statement.blockers.map((b) => b.code).join(', ')}`,
      422,
      'STATEMENT_STATUTORY_BLOCKERS',
      statement.blockers
    );
  }

  const cert = issueCertificate(state, 'CSST1', {
    statementId: statement.id,
    entityId: statement.entityId,
    memberState: statement.memberState,
    reportingYear: statement.reportingYear,
    climatePlanId: statement.summary.climatePlanId,
    glBalanced: statement.glJournal.balanced,
    totalDebitCents: statement.glJournal.totalDebitCents,
    sealedBy: actor.id,
  });
  statement.status = 'SEALED';
  statement.certificate = cert.certificate;
  statement.sealedAt = new Date().toISOString();
  statement.sealedBy = actor.id;

  appendAudit(state, 'ANNUAL_STATEMENT_SEALED', actor, {
    statementId: statement.id,
    entityId: statement.entityId,
    reportingYear: statement.reportingYear,
    certKid: cert.kid,
  });
  return { statement, certificate: cert.certificate, payload: cert.payload };
}

function requestWaiver(state, input, actor) {
  const entity = assertEntityAccess(state, input.entityId, actor);
  assertNotFrozen(state, entity.memberState);
  const ruleCode = String(input.ruleCode || '').trim().toUpperCase();
  if (!ruleCode) throw makeErr('ruleCode is required', 400, 'MISSING_RULE_CODE');
  if (NON_WAIVABLE_CODES.has(ruleCode)) {
    throw makeErr(
      `Statutory requirement "${ruleCode}" is non-waivable under EU CSDDD / German LkSG`,
      403,
      'NON_WAIVABLE_STATUTORY_VIOLATION'
    );
  }
  const justification = String(input.justification || '').trim();
  if (justification.length < 15) {
    throw makeErr('Waiver justification must be at least 15 characters', 422, 'JUSTIFICATION_TOO_SHORT');
  }
  const ttlDays = Math.max(1, Math.min(90, Number(input.ttlDays || 30)));
  const expiresAt = new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000).toISOString();
  const waiver = {
    id: generateId('wav'),
    entityId: entity.id,
    memberState: entity.memberState,
    ruleCode,
    justification,
    ttlDays,
    expiresAt,
    status: 'PENDING',
    certificate: null,
    requestedAt: new Date().toISOString(),
    requestedBy: actor.id,
    approvedAt: null,
    approvedBy: null,
    revokedAt: null,
    revokedBy: null,
  };
  state.waivers.push(waiver);
  appendAudit(state, 'WAIVER_REQUESTED', actor, { waiverId: waiver.id, entityId: entity.id, ruleCode });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw makeErr(`Waiver ${waiverId} not found`, 404, 'WAIVER_NOT_FOUND');
  assertEntityAccess(state, waiver.entityId, actor);
  assertNotFrozen(state, waiver.memberState);

  if (waiver.requestedBy === actor.id) {
    throw makeErr('Dual-Control SoD violation: waiver requester cannot self-approve', 409, 'SELF_APPROVAL_FORBIDDEN');
  }
  if (waiver.status !== 'PENDING') {
    throw makeErr(`Waiver is in status ${waiver.status}`, 409, 'INVALID_WAIVER_STATE');
  }
  const cert = issueCertificate(state, 'CSWA1', {
    waiverId: waiver.id,
    entityId: waiver.entityId,
    ruleCode: waiver.ruleCode,
    expiresAt: waiver.expiresAt,
    approvedBy: actor.id,
  });
  waiver.status = 'APPROVED';
  waiver.certificate = cert.certificate;
  waiver.approvedAt = new Date().toISOString();
  waiver.approvedBy = actor.id;
  appendAudit(state, 'WAIVER_APPROVED', actor, { waiverId: waiver.id, certKid: cert.kid });
  return { waiver, certificate: cert.certificate, payload: cert.payload };
}

function revokeWaiver(state, waiverId, reason, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw makeErr(`Waiver ${waiverId} not found`, 404, 'WAIVER_NOT_FOUND');
  assertEntityAccess(state, waiver.entityId, actor);
  waiver.status = 'REVOKED';
  waiver.revokedAt = new Date().toISOString();
  waiver.revokedBy = actor.id;
  waiver.revokeReason = String(reason || 'Superseded by remediation').trim();
  appendAudit(state, 'WAIVER_REVOKED', actor, { waiverId: waiver.id, reason: waiver.revokeReason });
  return waiver;
}

function toggleFreeze(state, input, actor) {
  if (!state.governance) state.governance = { globalFreeze: false, freezeReason: null, memberStateFreezes: {} };
  const memberState = input.memberState ? String(input.memberState).trim().toUpperCase() : null;
  const frozen = Boolean(input.frozen);
  const reason = String(input.reason || 'Supervisory BAFA / EU CSDDD investigation hold').trim();

  if (memberState) {
    if (!EU_MEMBER_STATES.has(memberState)) throw makeErr(`Invalid memberState ${memberState}`, 422, 'INVALID_MEMBER_STATE');
    if (frozen) {
      state.governance.memberStateFreezes[memberState] = {
        frozen: true,
        reason,
        updatedAt: new Date().toISOString(),
        updatedBy: actor.id,
      };
    } else {
      delete state.governance.memberStateFreezes[memberState];
    }
  } else {
    state.governance.globalFreeze = frozen;
    state.governance.freezeReason = frozen ? reason : null;
  }
  appendAudit(state, 'SUPERVISORY_FREEZE_UPDATED', actor, { memberState: memberState || 'GLOBAL', frozen, reason });
  return state.governance;
}

function evaluateCsdddGate(state, entityId, supplierId = null) {
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) throw makeErr(`Entity ${entityId} not found`, 404, 'ENTITY_NOT_FOUND');

  const blockers = [];
  const gov = state.governance || {};
  if (gov.globalFreeze) {
    blockers.push({ code: 'SUPERVISORY_FREEZE_ACTIVE', message: gov.freezeReason || 'Global freeze' });
  }
  if (gov.memberStateFreezes && gov.memberStateFreezes[entity.memberState]) {
    blockers.push({ code: 'MEMBER_STATE_FREEZE_ACTIVE', message: gov.memberStateFreezes[entity.memberState].reason });
  }

  const activeWaivers = getActiveWaivers(state, entity.id);
  const waivedCodes = new Set(activeWaivers.map((w) => w.ruleCode));

  const targetSuppliers = (state.suppliers || []).filter(
    (s) => s.entityId === entity.id && s.status !== 'DISENGAGED' && (!supplierId || s.id === supplierId)
  );
  for (const s of targetSuppliers) {
    if (s.contractLint.findings.some((f) => f.code === 'SME_COST_SHIFTING_PROHIBITED')) {
      blockers.push({ code: 'SME_COST_SHIFTING_PROHIBITED', supplierId: s.id, supplierRef: s.supplierRef });
    } else if (s.status !== 'VERIFIED' && !waivedCodes.has('SUPPLIER_CONTRACT_PENDING')) {
      blockers.push({ code: 'SUPPLIER_CONTRACT_PENDING', supplierId: s.id, supplierRef: s.supplierRef });
    }
  }

  const targetImpacts = (state.impacts || []).filter(
    (im) => im.entityId === entity.id && (!supplierId || im.supplierId === supplierId)
  );
  for (const im of targetImpacts) {
    if (im.zeroTolerance && im.status !== 'REMEDIATED_VERIFIED') {
      blockers.push({ code: im.rightCode, impactId: im.id, message: `Open zero-tolerance violation: ${im.rightTitle}` });
    } else if (im.priorityTier === 'CRITICAL_IMMEDIATE' && im.status !== 'REMEDIATED_VERIFIED' && !waivedCodes.has('CRITICAL_CAP_IN_PROGRESS')) {
      blockers.push({ code: 'CRITICAL_CAP_OPEN', impactId: im.id, rightCode: im.rightCode });
    }
  }

  const retaliationCases = (state.grievances || []).filter(
    (g) => g.entityId === entity.id && g.retaliationReported && (!supplierId || g.supplierId === supplierId)
  );
  for (const g of retaliationCases) {
    blockers.push({ code: 'ANTI_RETALIATION_BREACH', grievanceId: g.id });
  }

  if (!supplierId && entity.scope.csdddInScope) {
    const hasCertifiedPlan = (state.climatePlans || []).some(
      (p) => p.entityId === entity.id && p.status === 'CERTIFIED'
    );
    if (!hasCertifiedPlan) {
      blockers.push({ code: 'ART22_1_5C_PLAN_MANDATORY', message: 'Missing certified Art. 22 Paris 1.5C Climate Transition Plan' });
    }
  }

  const decision = blockers.length === 0 ? 'PASS' : 'BLOCKED';
  return {
    decision,
    entityId: entity.id,
    entityName: entity.name,
    memberState: entity.memberState,
    supplierId: supplierId || null,
    activeWaiversCount: activeWaivers.length,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function runPostureRadar(state, input, actor) {
  const force = Boolean(input && input.force);
  const nowMs = Date.now();
  if (!state.radar) state.radar = { lastRunAt: null, runs: [] };
  if (state.radar.lastRunAt && !force) {
    const elapsed = nowMs - Date.parse(state.radar.lastRunAt);
    if (elapsed < RADAR_COOLDOWN_MS) {
      throw makeErr(
        'Posture radar 24h cooldown active; pass force=true as ADMIN to override',
        429,
        'RADAR_COOLDOWN_ACTIVE'
      );
    }
  }
  if (force && actor.role !== 'ADMIN') {
    throw makeErr('Only ADMIN may force radar sweep during 24h cooldown', 403, 'ADMIN_REQUIRED_FOR_FORCE');
  }

  const entityResults = (state.entities || []).map((e) => evaluateCsdddGate(state, e.id));
  const passCount = entityResults.filter((r) => r.decision === 'PASS').length;
  const blockedCount = entityResults.length - passCount;
  const runId = generateId('rad');
  const cert = issueCertificate(state, 'CSPS1', {
    runId,
    totalEntities: entityResults.length,
    passCount,
    blockedCount,
    triggeredBy: actor.id,
  });
  const record = {
    id: runId,
    ranAt: new Date(nowMs).toISOString(),
    triggeredBy: actor.id,
    forced: force,
    totalEntities: entityResults.length,
    passCount,
    blockedCount,
    entityResults,
    certificate: cert.certificate,
  };
  state.radar.lastRunAt = record.ranAt;
  state.radar.runs.push(record);
  if (state.radar.runs.length > 50) state.radar.runs = state.radar.runs.slice(-50);
  appendAudit(state, 'POSTURE_RADAR_EXECUTED', actor, {
    runId,
    passCount,
    blockedCount,
    certKid: cert.kid,
  });
  return { record, certificate: cert.certificate, payload: cert.payload };
}

function createPortalInvite(state, input, actor) {
  const entity = assertEntityAccess(state, input.entityId, actor);
  const partnerRole = String(input.partnerRole || 'TIER1_SUPPLIER').trim().toUpperCase();
  if (!['TIER1_SUPPLIER', 'THIRD_PARTY_VERIFIER', 'SUPERVISORY_AUTHORITY'].includes(partnerRole)) {
    throw makeErr(`Invalid partnerRole "${partnerRole}"`, 422, 'INVALID_PARTNER_ROLE');
  }
  const partnerName = String(input.partnerName || '').trim();
  const pin = String(input.pin || '').trim();
  if (!partnerName || pin.length < 4) {
    throw makeErr('partnerName and PIN (>=4 chars) are required', 422, 'INVALID_PORTAL_INVITE');
  }
  if (partnerRole === 'TIER1_SUPPLIER' && !input.supplierId) {
    throw makeErr('supplierId is required for TIER1_SUPPLIER portal invites', 422, 'SUPPLIER_ID_REQUIRED');
  }

  const invite = {
    id: generateId('pinv'),
    entityId: entity.id,
    memberState: entity.memberState,
    partnerRole,
    partnerName,
    supplierId: input.supplierId || null,
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    issuedJtis: [],
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    revokedAt: null,
  };
  state.portalInvites.push(invite);
  appendAudit(state, 'PORTAL_INVITE_CREATED', actor, {
    inviteId: invite.id,
    entityId: entity.id,
    partnerRole,
    supplierId: invite.supplierId,
  });
  const sanitized = { ...invite };
  delete sanitized.pinHash;
  return sanitized;
}

function loginPortal(state, input) {
  const inviteId = String(input.inviteId || '').trim();
  const pin = String(input.pin || '').trim();
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE' || !verifyPin(pin, invite.pinHash)) {
    throw makeErr('Invalid portal invite or PIN', 401, 'INVALID_PORTAL_CREDENTIALS');
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    entityId: invite.entityId,
    memberState: invite.memberState,
    partnerRole: invite.partnerRole,
    partnerName: invite.partnerName,
    supplierId: invite.supplierId,
  });
  invite.issuedJtis.push(issued.jti);
  appendAudit(state, 'PORTAL_LOGIN_SUCCESS', { id: invite.id, role: invite.partnerRole, memberStateScope: invite.memberState }, {
    inviteId: invite.id,
    jti: issued.jti,
  });
  return {
    token: issued.token,
    jti: issued.jti,
    partnerRole: invite.partnerRole,
    partnerName: invite.partnerName,
    entityId: invite.entityId,
    supplierId: invite.supplierId,
  };
}

function revokePortalInvite(state, inviteId, actor) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite) throw makeErr(`Portal invite ${inviteId} not found`, 404, 'INVITE_NOT_FOUND');
  assertEntityAccess(state, invite.entityId, actor);
  invite.status = 'REVOKED';
  invite.revokedAt = new Date().toISOString();
  if (!Array.isArray(state.security.revokedPortalJtis)) state.security.revokedPortalJtis = [];
  for (const jti of invite.issuedJtis || []) {
    if (!state.security.revokedPortalJtis.includes(jti)) {
      state.security.revokedPortalJtis.push(jti);
    }
  }
  appendAudit(state, 'PORTAL_INVITE_REVOKED', actor, {
    inviteId: invite.id,
    revokedJtiCount: (invite.issuedJtis || []).length,
  });
  return { id: invite.id, status: invite.status, revokedAt: invite.revokedAt };
}

function getPortalWorkspace(state, portalPayload) {
  const entity = (state.entities || []).find((e) => e.id === portalPayload.entityId);
  if (!entity) throw makeErr('Entity not found', 404, 'ENTITY_NOT_FOUND');

  // Strict Zero-Leakage projection by partnerRole
  if (portalPayload.partnerRole === 'TIER1_SUPPLIER') {
    const supplier = (state.suppliers || []).find((s) => s.id === portalPayload.supplierId);
    const impacts = (state.impacts || [])
      .filter((im) => im.entityId === entity.id && im.supplierId === portalPayload.supplierId)
      .map((im) => ({
        id: im.id,
        rightCode: im.rightCode,
        rightTitle: im.rightTitle,
        priorityTier: im.priorityTier,
        status: im.status,
        cap: {
          planSummary: im.cap.planSummary,
          dueAt: im.cap.dueAt,
          status: im.cap.status,
          supplierSubmittedNotes: im.cap.supplierSubmittedNotes,
        },
      }));
    return {
      partnerRole: portalPayload.partnerRole,
      partnerName: portalPayload.partnerName,
      entityName: entity.name,
      memberState: entity.memberState,
      supplier: supplier
        ? {
            id: supplier.id,
            supplierRef: supplier.supplierRef,
            name: supplier.name,
            tier: supplier.tier,
            isSme: supplier.isSme,
            smeAuditCostBorneByBuyer: supplier.smeAuditCostBorneByBuyer,
            status: supplier.status,
            contractCompliant: supplier.contractLint.compliant,
          }
        : null,
      impacts,
    };
  }

  // THIRD_PARTY_VERIFIER or SUPERVISORY_AUTHORITY (scoped to single entity, zero internal secrets/keys)
  return {
    partnerRole: portalPayload.partnerRole,
    partnerName: portalPayload.partnerName,
    entityName: entity.name,
    entityLei: entity.lei,
    memberState: entity.memberState,
    scope: entity.scope,
    suppliers: (state.suppliers || [])
      .filter((s) => s.entityId === entity.id)
      .map((s) => ({
        id: s.id,
        supplierRef: s.supplierRef,
        name: s.name,
        countryCode: s.countryCode,
        tier: s.tier,
        isSme: s.isSme,
        status: s.status,
        contractCompliant: s.contractLint.compliant,
      })),
    impacts: (state.impacts || [])
      .filter((im) => im.entityId === entity.id)
      .map((im) => ({
        id: im.id,
        supplierId: im.supplierId,
        rightCode: im.rightCode,
        priorityScoreBps: im.priorityScoreBps,
        priorityTier: im.priorityTier,
        status: im.status,
        capStatus: im.cap.status,
        hasCertificate: Boolean(im.verificationCert),
      })),
    statements: (state.statements || [])
      .filter((st) => st.entityId === entity.id)
      .map((st) => ({
        id: st.id,
        reportingYear: st.reportingYear,
        status: st.status,
        sealedAt: st.sealedAt,
        hasCertificate: Boolean(st.certificate),
      })),
    climatePlans: (state.climatePlans || [])
      .filter((cp) => cp.entityId === entity.id)
      .map((cp) => ({
        id: cp.id,
        reportingYear: cp.reportingYear,
        parisAligned15C: cp.evaluation.parisAligned15C,
        status: cp.status,
        targetsBps: cp.evaluation.targetsBps,
      })),
  };
}

function submitPortalResponse(state, portalPayload, input) {
  if (portalPayload.partnerRole === 'SUPERVISORY_AUTHORITY') {
    throw makeErr('SUPERVISORY_AUTHORITY portal session is strictly read-only', 403, 'PORTAL_READ_ONLY');
  }
  const impactId = String(input.impactId || '').trim();
  const note = String(input.note || '').trim();
  if (!impactId || note.length < 5) {
    throw makeErr('impactId and note (>=5 chars) are required', 422, 'INVALID_PORTAL_SUBMISSION');
  }
  const impact = (state.impacts || []).find((im) => im.id === impactId);
  if (!impact || impact.entityId !== portalPayload.entityId) {
    throw makeErr('Impact not accessible in this portal scope', 403, 'PORTAL_SCOPE_FORBIDDEN');
  }
  if (portalPayload.partnerRole === 'TIER1_SUPPLIER' && impact.supplierId !== portalPayload.supplierId) {
    throw makeErr('Supplier portal cannot submit evidence for another supplier impact', 403, 'CROSS_SUPPLIER_FORBIDDEN');
  }
  const entry = {
    id: generateId('pnote'),
    partnerRole: portalPayload.partnerRole,
    partnerName: portalPayload.partnerName,
    note,
    evidenceHash: sha256Hex(note),
    submittedAt: new Date().toISOString(),
  };
  impact.cap.supplierSubmittedNotes.push(entry);
  if (impact.cap.status === 'NOT_STARTED') impact.cap.status = 'IN_PROGRESS';
  appendAudit(state, 'PORTAL_CAP_RESPONSE_SUBMITTED', {
    id: portalPayload.inviteId,
    role: portalPayload.partnerRole,
    memberStateScope: portalPayload.memberState,
  }, {
    impactId: impact.id,
    partnerRole: portalPayload.partnerRole,
    noteId: entry.id,
  });
  return entry;
}

function computeOverview(state, actor) {
  const entities = (state.entities || []).filter((e) => canAccessMemberState(actor, e.memberState));
  const entityIds = new Set(entities.map((e) => e.id));
  const suppliers = (state.suppliers || []).filter((s) => entityIds.has(s.entityId));
  const impacts = (state.impacts || []).filter((im) => entityIds.has(im.entityId));
  const grievances = (state.grievances || []).filter((g) => entityIds.has(g.entityId));
  const climatePlans = (state.climatePlans || []).filter((p) => entityIds.has(p.entityId));
  const statements = (state.statements || []).filter((st) => entityIds.has(st.entityId));

  const gateSummaries = entities.map((e) => evaluateCsdddGate(state, e.id));
  return {
    product: 'CSDDDForge',
    regulation: 'EU 2024/1760 (CSDDD) & German LkSG',
    counts: {
      entities: entities.length,
      suppliers: suppliers.length,
      verifiedSuppliers: suppliers.filter((s) => s.status === 'VERIFIED').length,
      smeSuppliers: suppliers.filter((s) => s.isSme).length,
      impacts: impacts.length,
      openZeroToleranceImpacts: impacts.filter((i) => i.zeroTolerance && i.status !== 'REMEDIATED_VERIFIED').length,
      verifiedRemediations: impacts.filter((i) => i.status === 'REMEDIATED_VERIFIED').length,
      grievances: grievances.length,
      activeRetaliationGrievances: grievances.filter((g) => g.retaliationReported).length,
      certifiedClimatePlans: climatePlans.filter((p) => p.status === 'CERTIFIED').length,
      sealedStatements: statements.filter((s) => s.status === 'SEALED').length,
    },
    governance: state.governance || { globalFreeze: false, memberStateFreezes: {} },
    gateSummaries,
  };
}

module.exports = {
  registerEntity,
  registerSupplier,
  updateSupplierContract,
  verifySupplier,
  disengageSupplier,
  registerAdverseImpact,
  updateImpactCap,
  verifyImpactRemediation,
  submitPublicGrievance,
  getAnonymousGrievanceStatus,
  postAnonymousGrievanceReply,
  updateGrievanceCase,
  sanitizeGrievance,
  registerClimatePlan,
  certifyClimatePlan,
  draftAnnualStatement,
  sealAnnualStatement,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  toggleFreeze,
  evaluateCsdddGate,
  runPostureRadar,
  createPortalInvite,
  loginPortal,
  revokePortalInvite,
  getPortalWorkspace,
  submitPortalResponse,
  computeOverview,
};
