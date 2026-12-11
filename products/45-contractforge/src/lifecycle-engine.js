'use strict';

const {
  randomId,
  sanitizeObject,
  parseUsdToCents,
  sha256Hex,
  hashPin,
  signToken,
  signEd25519Certificate
} = require('./security');
const { analyzeContractRisk } = require('./playbook-engine');
const { getRenewalRadar, getObligationRadar, computeContractRenewalState } = require('./radar-engine');
const { storeVaultDocument } = require('./vault-engine');

function createContract(store, input, actorEmail = 'revops@company.com') {
  const clean = sanitizeObject(input || {});
  if (!clean.title || !clean.counterparty) {
    const err = new Error('Contract requires title and counterparty');
    err.status = 400;
    err.code = 'CONTRACT_INVALID';
    throw err;
  }

  const acvCents = clean.acvCents !== undefined
    ? Math.max(0, Math.trunc(Number(clean.acvCents) || 0))
    : parseUsdToCents(clean.acvUsd ?? 0);
  const termMonths = Math.max(1, Math.trunc(Number(clean.termMonths) || 12));
  const tcvCents = clean.tcvCents !== undefined
    ? Math.max(0, Math.trunc(Number(clean.tcvCents) || 0))
    : Math.round((acvCents * termMonths) / 12);

  const financials = {
    currency: String(clean.currency || store.state.workspace.currency || 'USD').toUpperCase(),
    acvCents,
    tcvCents,
    termMonths,
    paymentTerms: String(clean.paymentTerms || 'Net 30'),
    autoRenew: clean.autoRenew !== undefined ? Boolean(clean.autoRenew) : true,
    noticePeriodDays: Math.max(0, Math.trunc(Number(clean.noticePeriodDays ?? 30))),
    cpiCapBps: Math.max(0, Math.trunc(Number(clean.cpiCapBps ?? 500))), // 500 bps = 5.00%
    uncappedEscalator: Boolean(clean.uncappedEscalator),
    liabilityCapType: String(clean.liabilityCapType || '12mo'), // 12mo | 24mo | supercap_2x | uncapped
    slaUptimeTarget: String(clean.slaUptimeTarget || '99.9%')
  };

  const direction = String(clean.direction || 'SELL_SIDE').toUpperCase(); // SELL_SIDE | BUY_SIDE
  const bodyText = String(clean.bodyText || `MASTER SUBSCRIPTION AGREEMENT between ${store.state.workspace.name} and ${clean.counterparty}.\nGoverning Law: ${clean.governingLaw || store.state.workspace.defaultGoverningLaw}.`);
  const clauses = Array.isArray(clean.clauses) ? clean.clauses : [];

  const riskAssessment = analyzeContractRisk(store, {
    text: bodyText,
    clauses,
    financials,
    direction
  });

  const nowIso = new Date().toISOString();
  const contentSha256 = sha256Hex(bodyText);

  const contract = {
    id: clean.id || randomId('ctr'),
    title: String(clean.title),
    counterparty: String(clean.counterparty),
    counterpartyEmail: String(clean.counterpartyEmail || ''),
    contractType: String(clean.contractType || 'MSA').toUpperCase(), // MSA | DPA | SOW | ORDER_FORM | NDA | VENDOR_SAAS
    direction,
    status: String(clean.status || 'IN_REVIEW').toUpperCase(),
    governingLaw: String(clean.governingLaw || store.state.workspace.defaultGoverningLaw),
    startDate: clean.startDate ? String(clean.startDate).slice(0, 10) : nowIso.slice(0, 10),
    endDate: clean.endDate ? String(clean.endDate).slice(0, 10) : null,
    ownerEmail: String(clean.ownerEmail || actorEmail),
    submittedBy: String(clean.submittedBy || actorEmail),
    internalNotes: String(clean.internalNotes || ''), // Stripped strictly in counterparty portal!
    internalWalkAwayCents: Math.max(0, Math.trunc(Number(clean.internalWalkAwayCents) || 0)), // Never leaked!
    financials,
    clauses,
    bodyText,
    contentSha256,
    currentVersion: 1,
    versions: [
      {
        version: 1,
        bodyText,
        contentSha256,
        summary: 'Initial contract draft',
        author: actorEmail,
        source: 'INITIAL',
        diffSummary: { added: bodyText.split('\n').length, removed: 0, unchanged: 0 },
        createdAt: nowIso
      }
    ],
    riskAssessment,
    approvals: [],
    executionRecord: null,
    killSwitchRecord: null,
    createdAt: nowIso,
    updatedAt: nowIso
  };

  store.state.contracts.push(contract);
  store.appendAudit({
    action: 'contract.created',
    actor: actorEmail,
    resourceType: 'contract',
    resourceId: contract.id,
    details: {
      title: contract.title,
      counterparty: contract.counterparty,
      direction: contract.direction,
      acvCents: financials.acvCents,
      riskScore: riskAssessment.riskScore,
      riskBand: riskAssessment.riskBand
    }
  });
  store.save();
  return contract;
}

/**
 * Dual-Control Legal & Finance Deviation Approval Gate.
 * Strictly enforces Segregation of Duties (409 SELF_APPROVAL_FORBIDDEN)
 * and distinct actors across Legal and Finance tracks.
 */
function approveContractDeviation(store, contractId, input = {}, { actorEmail, actorRole } = {}) {
  const clean = sanitizeObject(input || {});
  const contract = store.state.contracts.find((c) => c.id === contractId);
  if (!contract) {
    const err = new Error('Contract not found');
    err.status = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }
  if (contract.status === 'EXECUTED' || contract.status === 'TERMINATED') {
    const err = new Error(`Cannot approve deviation on ${contract.status} contract`);
    err.status = 409;
    err.code = 'CONTRACT_LOCKED';
    throw err;
  }

  const approver = String(actorEmail || '').trim().toLowerCase();
  const owner = String(contract.ownerEmail || '').trim().toLowerCase();
  const submitter = String(contract.submittedBy || '').trim().toLowerCase();

  if (!approver || approver === owner || approver === submitter) {
    const err = new Error('Segregation of Duties violation: contract owner/submitter cannot self-approve legal or finance deviations');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const track = String(clean.track || (actorRole === 'finance_approver' ? 'FINANCE' : 'LEGAL')).toUpperCase();
  if (!['LEGAL', 'FINANCE'].includes(track)) {
    const err = new Error('Approval track must be LEGAL or FINANCE');
    err.status = 400;
    err.code = 'APPROVAL_TRACK_INVALID';
    throw err;
  }
  if (track === 'LEGAL' && !['admin', 'legal_counsel'].includes(actorRole)) {
    const err = new Error('Only Legal Counsel or Admin can grant LEGAL track approval');
    err.status = 403;
    err.code = 'ROLE_FORBIDDEN';
    throw err;
  }
  if (track === 'FINANCE' && !['admin', 'finance_approver'].includes(actorRole)) {
    const err = new Error('Only Finance Approver or Admin can grant FINANCE track approval');
    err.status = 403;
    err.code = 'ROLE_FORBIDDEN';
    throw err;
  }

  const activeApprovals = (contract.approvals || []).filter((a) => !a.supersededByVersion);
  const sameActorOtherTrack = activeApprovals.find((a) => a.approverEmail.toLowerCase() === approver && a.track !== track);
  if (sameActorOtherTrack && contract.riskAssessment?.dualControlRequired) {
    const err = new Error('Dual-control violation: Legal and Finance approvals on high-risk contracts must be granted by two distinct individuals');
    err.status = 409;
    err.code = 'DUAL_CONTROL_DISTINCT_ACTORS_REQUIRED';
    throw err;
  }

  const justification = String(clean.justification || 'Reviewed against fallback playbook and approved').trim();
  const approvalRecord = {
    id: randomId('apr'),
    track,
    approverEmail: actorEmail,
    approverRole: actorRole,
    contractVersion: contract.currentVersion,
    contentSha256: contract.contentSha256,
    justification,
    approvedAt: new Date().toISOString(),
    supersededByVersion: null
  };

  contract.approvals.push(approvalRecord);
  contract.status = 'PENDING_APPROVAL';

  // Check if all required tracks are satisfied for current version
  const refreshedActive = contract.approvals.filter((a) => !a.supersededByVersion && a.contractVersion === contract.currentVersion);
  const grantedTracks = new Set(refreshedActive.map((a) => a.track));
  const requiredTracks = contract.riskAssessment?.requiredApproverTracks || [];
  const missingTracks = requiredTracks.filter((t) => !grantedTracks.has(t));

  let certificate = null;
  if (missingTracks.length === 0) {
    const signingKey = store.getActiveSigningKey();
    certificate = signEd25519Certificate('CTLA1', {
      workspaceId: store.state.workspace.id,
      contractId: contract.id,
      contractTitle: contract.title,
      counterparty: contract.counterparty,
      version: contract.currentVersion,
      contentSha256: contract.contentSha256,
      acvCents: contract.financials.acvCents,
      riskScore: contract.riskAssessment.riskScore,
      riskBand: contract.riskAssessment.riskBand,
      approvers: refreshedActive.map((a) => ({ track: a.track, email: a.approverEmail, approvedAt: a.approvedAt }))
    }, signingKey);
    store.state.certificates.push(certificate);
    contract.latestApprovalCertId = certificate.certId;
    contract.latestApprovalCertToken = certificate.token;
  }

  contract.updatedAt = new Date().toISOString();
  store.appendAudit({
    action: 'contract.deviation.approved',
    actor: actorEmail,
    role: actorRole,
    resourceType: 'contract',
    resourceId: contract.id,
    details: {
      track,
      version: contract.currentVersion,
      missingTracks,
      certId: certificate ? certificate.certId : null
    }
  });
  store.save();

  return {
    approval: approvalRecord,
    missingTracks,
    allTracksSatisfied: missingTracks.length === 0,
    certificate,
    contract
  };
}

/**
 * Executes a contract ONLY when Legal/Finance Gate prerequisites are 100% satisfied.
 * Seals the executed text into the AES-256-GCM vault and issues/attaches Ed25519 CTLA1 certificate.
 */
function executeContract(store, contractId, input = {}, { actorEmail = 'legal@company.com', actorRole = 'legal_counsel' } = {}) {
  const clean = sanitizeObject(input || {});
  const contract = store.state.contracts.find((c) => c.id === contractId);
  if (!contract) {
    const err = new Error('Contract not found');
    err.status = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }
  if (contract.status === 'EXECUTED') {
    const err = new Error('Contract is already executed');
    err.status = 409;
    err.code = 'ALREADY_EXECUTED';
    throw err;
  }

  const openRedlines = store.state.redlineProposals.filter((p) => p.contractId === contract.id && p.status === 'OPEN');
  if (openRedlines.length > 0) {
    const err = new Error(`Cannot execute contract while ${openRedlines.length} counterparty redline proposal(s) remain OPEN`);
    err.status = 409;
    err.code = 'LEGAL_GATE_BLOCKED';
    err.details = { openRedlineCount: openRedlines.length };
    throw err;
  }

  const requiredTracks = contract.riskAssessment?.requiredApproverTracks || [];
  const activeApprovals = (contract.approvals || []).filter(
    (a) => !a.supersededByVersion && a.contractVersion === contract.currentVersion
  );
  const grantedTracks = new Set(activeApprovals.map((a) => a.track));
  const missingTracks = requiredTracks.filter((t) => !grantedTracks.has(t));

  if (missingTracks.length > 0) {
    const err = new Error(`Legal/Finance Approval Gate blocked execution: missing required sign-off track(s): ${missingTracks.join(', ')}`);
    err.status = 409;
    err.code = 'LEGAL_GATE_BLOCKED';
    err.details = { missingTracks, riskScore: contract.riskAssessment.riskScore, riskBand: contract.riskAssessment.riskBand };
    throw err;
  }

  // Seal executed copy in AES-256-GCM vault
  const vaultDoc = storeVaultDocument(store, {
    contractId: contract.id,
    title: `Executed ${contract.contractType} v${contract.currentVersion} — ${contract.counterparty}`,
    docType: 'executed_msa',
    counterparty: contract.counterparty,
    classification: 'EXECUTED_LEGAL',
    content: contract.bodyText
  }, actorEmail);

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate('CTLA1', {
    workspaceId: store.state.workspace.id,
    contractId: contract.id,
    contractTitle: contract.title,
    counterparty: contract.counterparty,
    executedVersion: contract.currentVersion,
    contentSha256: contract.contentSha256,
    vaultDocId: vaultDoc.id,
    acvCents: contract.financials.acvCents,
    riskScore: contract.riskAssessment.riskScore,
    riskBand: contract.riskAssessment.riskBand,
    executedBy: actorEmail,
    counterpartySigner: String(clean.counterpartySigner || contract.counterpartyEmail || 'Authorized Signatory'),
    approvers: activeApprovals.map((a) => ({ track: a.track, email: a.approverEmail }))
  }, signingKey);

  store.state.certificates.push(cert);
  contract.status = 'EXECUTED';
  contract.executionRecord = {
    executedAt: new Date().toISOString(),
    executedBy: actorEmail,
    counterpartySigner: String(clean.counterpartySigner || contract.counterpartyEmail || 'Authorized Signatory'),
    executedVersion: contract.currentVersion,
    contentSha256: contract.contentSha256,
    vaultDocId: vaultDoc.id,
    certId: cert.certId,
    certToken: cert.token
  };
  contract.latestApprovalCertId = cert.certId;
  contract.latestApprovalCertToken = cert.token;
  contract.updatedAt = contract.executionRecord.executedAt;

  store.appendAudit({
    action: 'contract.executed',
    actor: actorEmail,
    role: actorRole,
    resourceType: 'contract',
    resourceId: contract.id,
    details: {
      version: contract.currentVersion,
      contentSha256: contract.contentSha256,
      vaultDocId: vaultDoc.id,
      certId: cert.certId
    }
  });
  store.save();

  return { contract, vaultDoc, certificate: cert };
}

/**
 * Provisions a Zero-Leakage Counterparty Review Portal (CTCP1 HS256 token + Salted Scrypt PIN).
 */
function createCounterpartyPortal(store, input = {}, actorEmail = 'legal@company.com') {
  const clean = sanitizeObject(input || {});
  const contract = store.state.contracts.find((c) => c.id === clean.contractId);
  if (!contract) {
    const err = new Error('Contract not found for counterparty portal');
    err.status = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }

  const pin = String(clean.pin || '482910');
  if (pin.length < 4) {
    const err = new Error('Portal PIN must be at least 4 characters');
    err.status = 400;
    err.code = 'PORTAL_PIN_INVALID';
    throw err;
  }

  const portalId = randomId('prt');
  const ttlSeconds = Math.max(300, Number(clean.ttlSeconds) || 86400 * 14);
  const signed = signToken(
    {
      portalId,
      contractId: contract.id,
      counterparty: contract.counterparty,
      scope: 'counterparty_review'
    },
    store.state.workspace.portalSigningSecret,
    ttlSeconds,
    'CTCP1'
  );

  const portal = {
    id: portalId,
    contractId: contract.id,
    counterparty: contract.counterparty,
    counterpartyEmail: String(clean.counterpartyEmail || contract.counterpartyEmail || 'counsel@counterparty.com'),
    jti: signed.payload.jti,
    pinHash: hashPin(pin),
    allowRedlineSubmission: clean.allowRedlineSubmission !== false,
    expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
    revoked: false,
    createdBy: actorEmail,
    createdAt: new Date().toISOString()
  };

  store.state.portals.push(portal);
  store.appendAudit({
    action: 'portal.created',
    actor: actorEmail,
    resourceType: 'portal',
    resourceId: portal.id,
    details: { contractId: contract.id, counterparty: contract.counterparty, jti: portal.jti }
  });
  store.save();

  return {
    portal: {
      id: portal.id,
      contractId: portal.contractId,
      counterparty: portal.counterparty,
      counterpartyEmail: portal.counterpartyEmail,
      jti: portal.jti,
      allowRedlineSubmission: portal.allowRedlineSubmission,
      expiresAt: portal.expiresAt,
      revoked: portal.revoked,
      createdAt: portal.createdAt
    },
    token: signed.token,
    portalUrl: `/portal?token=${encodeURIComponent(signed.token)}`
  };
}

function revokeCounterpartyPortal(store, portalId, actorEmail = 'legal@company.com') {
  const portal = store.state.portals.find((p) => p.id === portalId);
  if (!portal) {
    const err = new Error('Portal not found');
    err.status = 404;
    err.code = 'PORTAL_NOT_FOUND';
    throw err;
  }
  portal.revoked = true;
  portal.revokedAt = new Date().toISOString();
  if (!store.state.revokedJtis.includes(portal.jti)) {
    store.state.revokedJtis.push(portal.jti);
  }
  store.appendAudit({
    action: 'portal.revoked',
    actor: actorEmail,
    resourceType: 'portal',
    resourceId: portal.id,
    details: { contractId: portal.contractId, jti: portal.jti }
  });
  store.save();
  return { id: portal.id, jti: portal.jti, revoked: true, revokedAt: portal.revokedAt };
}

/**
 * Strict Zero-Leakage Counterparty View:
 * Strips internalNotes, internalWalkAwayCents, internal fallback playbooks, internal approver emails,
 * and internal vault keys before serving data to external counterparty counsel.
 */
function buildSanitizedCounterpartyView(store, contract) {
  const proposals = store.state.redlineProposals
    .filter((p) => p.contractId === contract.id)
    .map((p) => ({
      id: p.id,
      clauseType: p.clauseType,
      originalText: p.originalText,
      proposedText: p.proposedText,
      rationale: p.rationale,
      status: p.status,
      counterText: p.counterText || null,
      resolutionNote: p.resolutionNote || null,
      createdAt: p.createdAt,
      resolvedAt: p.resolvedAt
    }));

  return {
    id: contract.id,
    title: contract.title,
    counterparty: contract.counterparty,
    contractType: contract.contractType,
    status: contract.status,
    governingLaw: contract.governingLaw,
    startDate: contract.startDate,
    endDate: contract.endDate,
    currentVersion: contract.currentVersion,
    contentSha256: contract.contentSha256,
    bodyText: contract.bodyText,
    commercialTerms: {
      currency: contract.financials.currency,
      termMonths: contract.financials.termMonths,
      paymentTerms: contract.financials.paymentTerms,
      autoRenew: contract.financials.autoRenew,
      noticePeriodDays: contract.financials.noticePeriodDays,
      slaUptimeTarget: contract.financials.slaUptimeTarget
    },
    clauseSummary: (contract.riskAssessment?.findings || []).map((f) => ({
      clauseType: f.clauseType,
      title: f.title,
      status: f.tier === 'STANDARD' || f.tier === 'FALLBACK_APPROVED' ? 'ALIGNED' : 'UNDER_REVIEW'
    })),
    redlineProposals: proposals,
    executionCertificateAvailable: Boolean(contract.executionRecord?.certToken)
  };
}

function getPortfolioSummary(store, { asOfDate = null } = {}) {
  const renewalRadar = getRenewalRadar(store, { asOfDate });
  const obligationRadar = getObligationRadar(store, { asOfDate });
  const contracts = store.state.contracts;

  const sellSideAcvCents = contracts
    .filter((c) => c.direction === 'SELL_SIDE' && !['TERMINATED', 'EXPIRED'].includes(c.status))
    .reduce((acc, c) => acc + (c.financials?.acvCents || 0), 0);
  const buySideAcvCents = contracts
    .filter((c) => c.direction === 'BUY_SIDE' && !['TERMINATED', 'EXPIRED', 'OPTED_OUT'].includes(c.status))
    .reduce((acc, c) => acc + (c.financials?.acvCents || 0), 0);
  const executedCount = contracts.filter((c) => c.status === 'EXECUTED').length;
  const highRiskCount = contracts.filter((c) => ['HIGH', 'CRITICAL'].includes(c.riskAssessment?.riskBand)).length;
  const openRedlinesCount = store.state.redlineProposals.filter((p) => p.status === 'OPEN').length;
  const avgRiskScore = contracts.length
    ? Math.round(contracts.reduce((acc, c) => acc + (c.riskAssessment?.riskScore || 0), 0) / contracts.length)
    : 0;
  const totalAvoidedExposureCents = contracts
    .filter((c) => c.killSwitchRecord)
    .reduce((acc, c) => acc + (c.killSwitchRecord.avoidedExposureCents || 0), 0);

  return {
    workspace: {
      id: store.state.workspace.id,
      name: store.state.workspace.name,
      currency: store.state.workspace.currency
    },
    asOfDate: renewalRadar.summary.asOfDate,
    contractsTotal: contracts.length,
    executedCount,
    inFlightCount: contracts.filter((c) => ['DRAFT', 'IN_REVIEW', 'NEGOTIATING', 'PENDING_APPROVAL'].includes(c.status)).length,
    optedOutCount: renewalRadar.summary.optedOutCount,
    highRiskCount,
    avgRiskScore,
    openRedlinesCount,
    sellSideAcvCents,
    buySideAcvCents,
    buySideLockedExposureCents: renewalRadar.summary.buySideLockedExposureCents,
    sellSideRenewalAtRiskCents: renewalRadar.summary.sellSideRenewalAtRiskCents,
    totalAvoidedExposureCents,
    obligationsTotal: obligationRadar.total,
    overdueObligationsCount: obligationRadar.overdueCount,
    fulfilledObligationsCount: obligationRadar.fulfilledCount,
    vaultDocumentsCount: store.state.vaultDocuments.length,
    certificatesIssuedCount: store.state.certificates.length,
    urgentRenewalsCount: renewalRadar.summary.missedWindowCount + renewalRadar.summary.critical14dCount + renewalRadar.summary.urgent30dCount
  };
}

function issuePostureCertificate(store, actorEmail = 'legal@company.com', asOfDate = null) {
  const summary = getPortfolioSummary(store, { asOfDate });
  const auditCheck = store.verifyAuditChain();
  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate('CTPS1', {
    workspaceId: store.state.workspace.id,
    workspaceName: store.state.workspace.name,
    asOfDate: summary.asOfDate,
    contractsTotal: summary.contractsTotal,
    executedCount: summary.executedCount,
    highRiskCount: summary.highRiskCount,
    avgRiskScore: summary.avgRiskScore,
    overdueObligationsCount: summary.overdueObligationsCount,
    buySideLockedExposureCents: summary.buySideLockedExposureCents,
    totalAvoidedExposureCents: summary.totalAvoidedExposureCents,
    auditChainValid: auditCheck.valid,
    auditHeadHash: auditCheck.headHash,
    issuedBy: actorEmail
  }, signingKey);

  store.state.certificates.push(cert);
  store.appendAudit({
    action: 'posture.certificate.issued',
    actor: actorEmail,
    resourceType: 'certificate',
    resourceId: cert.certId,
    details: { avgRiskScore: summary.avgRiskScore, contractsTotal: summary.contractsTotal }
  });
  store.save();
  return { summary, certificate: cert };
}

module.exports = {
  createContract,
  approveContractDeviation,
  executeContract,
  createCounterpartyPortal,
  revokeCounterpartyPortal,
  buildSanitizedCounterpartyView,
  getPortfolioSummary,
  issuePostureCertificate,
  computeContractRenewalState
};
