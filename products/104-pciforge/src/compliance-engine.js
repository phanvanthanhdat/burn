'use strict';

const {
  generateId,
  issueCertificate,
  appendAudit,
  canAccessCdeScope,
  hashPin,
  verifyPin,
  issuePortalToken,
  ensureSigningKeys,
} = require('./security');
const {
  PCI_V401_CONTROLS,
  validateMid,
  validateAcquirerBin,
  scanForCardholderData,
  classifyPciScope,
  evaluatePaymentPageIntegrity,
  evaluateAsvScan,
  scoreTargetedRiskAnalysis,
  evaluateTpspCompliance,
  compileAocDossier,
} = require('./pci-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function makeError(message, status, code, details) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  if (details !== undefined) err.details = details;
  return err;
}

function assertNotFrozen(state, actionLabel) {
  if (state.governance && state.governance.acquirerFreeze && state.governance.acquirerFreeze.active) {
    throw makeError(
      `Action "${actionLabel}" blocked by active Card-Brand PFI / Acquiring-Bank Forensic Freeze: ${state.governance.acquirerFreeze.reason}`,
      423,
      'ACQUIRER_FREEZE_ACTIVE'
    );
  }
}

function assertDualControl(authorId, approverId, actionLabel) {
  if (authorId && approverId && String(authorId) === String(approverId)) {
    throw makeError(
      `Strict Separation of Duties (SoD) violation: author "${authorId}" cannot self-certify "${actionLabel}"`,
      403,
      'SOD_SELF_APPROVAL_BLOCKED'
    );
  }
}

function assertChdSafe(text, fieldName) {
  const scan = scanForCardholderData(text);
  if (!scan.chdSafe) {
    throw makeError(
      `PCI-DSS Req. 3.3/3.4 guard blocked raw PAN or Sensitive Authentication Data (SAD) in "${fieldName}"`,
      400,
      'RAW_CHD_SAD_BLOCKED',
      scan.findings
    );
  }
}

function getCdeOrThrow(state, cdeId, actor) {
  const cde = (state.cdes || []).find((c) => c.id === cdeId);
  if (!cde) {
    throw makeError(`CDE environment ${cdeId} not found`, 404, 'CDE_NOT_FOUND');
  }
  if (actor && !canAccessCdeScope(actor, cde.cdeScope)) {
    throw makeError(
      `Role ${actor.role} scoped to ${actor.cdeScope} cannot access CDE in scope ${cde.cdeScope}`,
      403,
      'CDE_SCOPE_FORBIDDEN'
    );
  }
  return cde;
}

// ---------------------------------------------------------------------------
// 1. CDE Scope Registration & 24-Control PCI-DSS v4.0.1 Provisioning
// ---------------------------------------------------------------------------

function createCde(state, input, actor) {
  assertNotFrozen(state, 'CREATE_CDE');
  const name = String(input.name || '').trim();
  const cdeScope = String(input.cdeScope || 'PAYMENTS_CORE').trim().toUpperCase();
  if (!name) throw makeError('CDE name is required', 400, 'INVALID_CDE_NAME');
  assertChdSafe(name, 'name');
  if (!canAccessCdeScope(actor, cdeScope)) {
    throw makeError(`Actor scope ${actor.cdeScope} cannot create CDE in ${cdeScope}`, 403, 'CDE_SCOPE_FORBIDDEN');
  }

  const midCheck = validateMid(input.mid);
  if (!midCheck.valid) throw makeError(midCheck.error, 400, midCheck.code);
  const binCheck = validateAcquirerBin(input.acquirerBin);
  if (!binCheck.valid) throw makeError(binCheck.error, 400, binCheck.code);

  const classification = classifyPciScope({
    entityRole: input.entityRole || 'MERCHANT',
    annualTransactions: input.annualTransactions || 500000,
    channel: input.channel || 'ECOMMERCE',
    storesChd: Boolean(input.storesChd),
    processesChd: Boolean(input.processesChd),
    transmitsChd: Boolean(input.transmitsChd),
    outsourcedIframeOnly: Boolean(input.outsourcedIframeOnly),
    usesP2peHardware: Boolean(input.usesP2peHardware),
    priorBreachCompromise: Boolean(input.priorBreachCompromise),
  });

  const nowIso = new Date().toISOString();
  const cde = {
    id: generateId('cde'),
    name,
    cdeScope,
    mid: midCheck.mid,
    acquirerBin: binCheck.bin,
    acquirerName: String(input.acquirerName || 'Global Acquiring Bank N.A.').trim(),
    qsaCompanyName: String(input.qsaCompanyName || 'Independent PCI QSA Partners LLC').trim(),
    entityRole: classification.entityRole,
    annualTransactions: Number(input.annualTransactions || 500000),
    channel: String(input.channel || 'ECOMMERCE').toUpperCase(),
    classification,
    aocStatus: 'DRAFT',
    aocCertifiedAt: null,
    aocExpiresAt: null,
    aocCertificate: null,
    lastScopeReviewAt: nowIso,
    createdAt: nowIso,
    createdBy: actor.id,
  };

  if (!Array.isArray(state.cdes)) state.cdes = [];
  if (!Array.isArray(state.controls)) state.controls = [];
  state.cdes.push(cde);

  const defaultStatus = input.initializeAsInPlace ? 'IN_PLACE' : 'NOT_MET';
  for (const tpl of PCI_V401_CONTROLS) {
    state.controls.push({
      id: generateId('ctl'),
      cdeId: cde.id,
      cdeScope: cde.cdeScope,
      reqId: tpl.reqId,
      principalReq: tpl.principalReq,
      title: tpl.title,
      march2025Mandate: tpl.march2025Mandate,
      nonWaivable: tpl.nonWaivable,
      customizedEligible: tpl.customizedEligible,
      approach: tpl.defaultApproach,
      status: defaultStatus,
      evidenceRef: defaultStatus === 'IN_PLACE' ? `ev_${tpl.reqId.replace(/\./g, '_')}` : null,
      traId: null,
      updatedAt: nowIso,
      updatedBy: actor.id,
    });
  }

  appendAudit(state, 'CDE_CREATED', actor, {
    cdeId: cde.id,
    cdeScope: cde.cdeScope,
    level: classification.level,
    validationInstrument: classification.validationInstrument,
  });
  return cde;
}

function updateControl(state, controlId, input, actor) {
  assertNotFrozen(state, 'UPDATE_CONTROL');
  const ctl = (state.controls || []).find((c) => c.id === controlId);
  if (!ctl) throw makeError(`Control ${controlId} not found`, 404, 'CONTROL_NOT_FOUND');
  getCdeOrThrow(state, ctl.cdeId, actor);

  const allowedStatuses = new Set(['IN_PLACE', 'IN_PLACE_WITH_CCW', 'NOT_MET', 'NOT_APPLICABLE']);
  const nextStatus = input.status ? String(input.status).toUpperCase() : ctl.status;
  if (!allowedStatuses.has(nextStatus)) {
    throw makeError(`Invalid control status "${nextStatus}"`, 400, 'INVALID_CONTROL_STATUS');
  }

  const nextApproach = input.approach ? String(input.approach).toUpperCase() : ctl.approach;
  if (nextApproach !== 'DEFINED' && nextApproach !== 'CUSTOMIZED') {
    throw makeError(`Invalid approach "${nextApproach}" (must be DEFINED or CUSTOMIZED)`, 400, 'INVALID_APPROACH');
  }
  if (nextApproach === 'CUSTOMIZED' && !ctl.customizedEligible) {
    throw makeError(
      `PCI-DSS v4.0.1 Req. ${ctl.reqId} is not eligible for Customized Approach`,
      403,
      'CUSTOMIZED_APPROACH_FORBIDDEN'
    );
  }
  if (nextApproach === 'CUSTOMIZED') {
    const traId = input.traId || ctl.traId;
    const tra = (state.tras || []).find((t) => t.id === traId && t.cdeId === ctl.cdeId && t.status === 'APPROVED');
    if (!tra) {
      throw makeError(
        `PCI-DSS v4.0.1 Req. 12.3.2 requires an APPROVED Targeted Risk Analysis (traId) for Customized Approach on Req. ${ctl.reqId}`,
        409,
        'CUSTOMIZED_APPROACH_TRA_REQUIRED'
      );
    }
    ctl.traId = tra.id;
  }

  if (input.evidenceRef !== undefined) {
    assertChdSafe(String(input.evidenceRef || ''), 'evidenceRef');
    ctl.evidenceRef = input.evidenceRef ? String(input.evidenceRef).trim() : null;
  }
  if (input.notes !== undefined) {
    assertChdSafe(String(input.notes || ''), 'notes');
    ctl.notes = String(input.notes || '').trim();
  }

  ctl.status = nextStatus;
  ctl.approach = nextApproach;
  ctl.updatedAt = new Date().toISOString();
  ctl.updatedBy = actor.id;

  appendAudit(state, 'CONTROL_UPDATED', actor, {
    controlId: ctl.id,
    cdeId: ctl.cdeId,
    reqId: ctl.reqId,
    status: ctl.status,
    approach: ctl.approach,
  });
  return ctl;
}

// ---------------------------------------------------------------------------
// 2. Req. 6.4.3 & Req. 11.6.1 Payment-Page Script Integrity & E-Skimming Guard
// ---------------------------------------------------------------------------

function createPaymentPage(state, input, actor) {
  assertNotFrozen(state, 'CREATE_PAYMENT_PAGE');
  const cde = getCdeOrThrow(state, input.cdeId, actor);
  const pageUrl = String(input.pageUrl || '').trim();
  const pageName = String(input.pageName || '').trim();
  if (!pageUrl || !pageName) {
    throw makeError('pageUrl and pageName are required', 400, 'INVALID_PAYMENT_PAGE');
  }
  assertChdSafe(`${pageName} ${pageUrl}`, 'paymentPage');

  const authorizedScripts = Array.isArray(input.authorizedScripts)
    ? input.authorizedScripts.map((s) => {
        const justification = String(s.businessJustification || '').trim();
        assertChdSafe(`${s.scriptUrl || ''} ${justification}`, 'authorizedScript');
        return {
          scriptUrl: String(s.scriptUrl || '').trim(),
          sha384Integrity: String(s.sha384Integrity || '').trim(),
          businessJustification: justification,
          cspDirective: String(s.cspDirective || "script-src 'self'").trim(),
          authorizedBy: actor.id,
          authorizedAt: new Date().toISOString(),
        };
      })
    : [];

  const expectedHeaders = input.expectedHeaders && typeof input.expectedHeaders === 'object'
    ? { ...input.expectedHeaders }
    : {
        'Content-Security-Policy': "default-src 'self'; script-src 'self'",
        'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
        'X-Frame-Options': 'DENY',
      };

  const nowIso = new Date().toISOString();
  const page = {
    id: generateId('pg'),
    cdeId: cde.id,
    cdeScope: cde.cdeScope,
    pageName,
    pageUrl,
    checkCadenceDays: Math.max(1, Number(input.checkCadenceDays || 7)),
    authorizedScripts,
    expectedHeaders,
    lastCheckedAt: nowIso,
    lastEvaluation: null,
    status: 'REGISTERED',
    attestedAt: null,
    attestedBy: null,
    certificate: null,
    createdAt: nowIso,
    createdBy: actor.id,
  };

  // Run baseline evaluation immediately if observedSnapshot provided, else assume clean baseline
  const initialSnapshot = input.observedSnapshot || {
    scripts: authorizedScripts.map((s) => ({ scriptUrl: s.scriptUrl, sha384Integrity: s.sha384Integrity })),
    headers: expectedHeaders,
    checkedAt: nowIso,
  };
  page.lastEvaluation = evaluatePaymentPageIntegrity(page, initialSnapshot);
  page.status = page.lastEvaluation.status;

  if (!Array.isArray(state.paymentPages)) state.paymentPages = [];
  state.paymentPages.push(page);
  appendAudit(state, 'PAYMENT_PAGE_REGISTERED', actor, {
    pageId: page.id,
    cdeId: cde.id,
    scriptCount: authorizedScripts.length,
    status: page.status,
  });
  return page;
}

function monitorPaymentPage(state, pageId, snapshot, actor) {
  assertNotFrozen(state, 'MONITOR_PAYMENT_PAGE');
  const page = (state.paymentPages || []).find((p) => p.id === pageId);
  if (!page) throw makeError(`Payment page ${pageId} not found`, 404, 'PAYMENT_PAGE_NOT_FOUND');
  getCdeOrThrow(state, page.cdeId, actor);

  const nowIso = snapshot.checkedAt || new Date().toISOString();
  const evaluation = evaluatePaymentPageIntegrity(page, {
    scripts: Array.isArray(snapshot.scripts) ? snapshot.scripts : [],
    headers: snapshot.headers && typeof snapshot.headers === 'object' ? snapshot.headers : {},
    checkedAt: nowIso,
  });

  page.lastCheckedAt = nowIso;
  page.lastEvaluation = evaluation;
  page.status = evaluation.status;
  if (!evaluation.compliant) {
    // Any tamper or drift invalidates prior attestation
    page.attestedAt = null;
    page.certificate = null;
  }

  appendAudit(state, 'PAYMENT_PAGE_MONITORED', actor, {
    pageId: page.id,
    cdeId: page.cdeId,
    status: evaluation.status,
    alertCount: evaluation.alertCount,
    unauthorizedCount: evaluation.unauthorizedCount,
    hashMismatchCount: evaluation.hashMismatchCount,
  });
  return { page, evaluation };
}

function attestPaymentPage(state, pageId, actor) {
  assertNotFrozen(state, 'ATTEST_PAYMENT_PAGE');
  const page = (state.paymentPages || []).find((p) => p.id === pageId);
  if (!page) throw makeError(`Payment page ${pageId} not found`, 404, 'PAYMENT_PAGE_NOT_FOUND');
  getCdeOrThrow(state, page.cdeId, actor);
  assertDualControl(page.createdBy, actor.id, 'REQ_6_4_3_SCRIPT_ATTESTATION');

  if (!page.lastEvaluation || !page.lastEvaluation.compliant) {
    throw makeError(
      'Cannot attest Req. 6.4.3 / 11.6.1 payment page while unauthorized scripts, SRI hash drift, or header tamper alerts remain unresolved',
      409,
      'PAYMENT_PAGE_DRIFT_UNRESOLVED',
      page.lastEvaluation ? page.lastEvaluation.alerts : []
    );
  }

  const cert = issueCertificate(state, 'PCIS1', {
    pageId: page.id,
    cdeId: page.cdeId,
    pageUrl: page.pageUrl,
    authorizedScriptCount: page.authorizedScripts.length,
    checkCadenceDays: page.checkCadenceDays,
    attestedBy: actor.id,
    requirement: 'PCI-DSS v4.0.1 Req. 6.4.3 & 11.6.1',
  });
  page.attestedAt = new Date().toISOString();
  page.attestedBy = actor.id;
  page.certificate = cert.certificate;
  page.status = 'ATTESTED_CLEAN';

  appendAudit(state, 'PAYMENT_PAGE_ATTESTED', actor, {
    pageId: page.id,
    cdeId: page.cdeId,
    kid: cert.kid,
  });
  return { page, certificate: cert };
}

// ---------------------------------------------------------------------------
// 3. Quarterly ASV External Scans (Req. 11.3.2) & Pentest / Segmentation Ledger
// ---------------------------------------------------------------------------

function recordAsvOrPentestScan(state, input, actor) {
  assertNotFrozen(state, 'RECORD_SCAN');
  const cde = getCdeOrThrow(state, input.cdeId, actor);
  const vendorName = String(input.vendorName || 'PCI SSC Approved Scanning Vendor').trim();
  const quarter = String(input.quarter || '2026-Q4').trim().toUpperCase();
  assertChdSafe(`${vendorName} ${input.summary || ''}`, 'scan');

  const scanDate = input.scanDate || new Date().toISOString();
  const evaluation = evaluateAsvScan({
    scanType: input.scanType || 'QUARTERLY_ASV_EXTERNAL',
    findings: Array.isArray(input.findings) ? input.findings : [],
    scanDate,
  });

  const scan = {
    id: generateId('scn'),
    cdeId: cde.id,
    cdeScope: cde.cdeScope,
    scanType: evaluation.scanType,
    quarter,
    vendorName,
    asvCertificateId: String(input.asvCertificateId || `ASV-${Date.now()}`).trim(),
    targetHosts: Array.isArray(input.targetHosts) ? input.targetHosts : ['checkout.example.com'],
    findings: Array.isArray(input.findings) ? input.findings : [],
    scanDate,
    evaluation,
    status: evaluation.status,
    attestedAt: null,
    attestedBy: null,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };

  if (!Array.isArray(state.scans)) state.scans = [];
  state.scans.push(scan);
  appendAudit(state, 'SCAN_RECORDED', actor, {
    scanId: scan.id,
    cdeId: cde.id,
    scanType: scan.scanType,
    status: scan.status,
    maxCvss: evaluation.maxCvss,
    blockingCount: evaluation.blockingCount,
  });
  return scan;
}

function attestScan(state, scanId, actor) {
  assertNotFrozen(state, 'ATTEST_SCAN');
  const scan = (state.scans || []).find((s) => s.id === scanId);
  if (!scan) throw makeError(`Scan ${scanId} not found`, 404, 'SCAN_NOT_FOUND');
  getCdeOrThrow(state, scan.cdeId, actor);
  assertDualControl(scan.createdBy, actor.id, 'ASV_PENTEST_ATTESTATION');

  if (!scan.evaluation || !scan.evaluation.passed) {
    throw makeError(
      `Cannot attest failing or expired scan (${scan.status}): resolve all CVSS >= 4.0 and ASV automatic-failure findings first`,
      409,
      'ASV_SCAN_FAILED_BLOCKED',
      scan.evaluation ? scan.evaluation.blockingFindings : []
    );
  }

  const cert = issueCertificate(state, 'PCAV1', {
    scanId: scan.id,
    cdeId: scan.cdeId,
    scanType: scan.scanType,
    quarter: scan.quarter,
    vendorName: scan.vendorName,
    maxCvss: scan.evaluation.maxCvss,
    nextDueAt: scan.evaluation.nextDueAt,
    attestedBy: actor.id,
    requirement: 'PCI-DSS v4.0.1 Req. 11.3.2 / 11.4',
  });
  scan.attestedAt = new Date().toISOString();
  scan.attestedBy = actor.id;
  scan.certificate = cert.certificate;
  scan.status = 'ATTESTED_PASS';

  appendAudit(state, 'SCAN_ATTESTED', actor, {
    scanId: scan.id,
    cdeId: scan.cdeId,
    kid: cert.kid,
  });
  return { scan, certificate: cert };
}

// ---------------------------------------------------------------------------
// 4. Req. 12.3.1 Targeted Risk Analysis (TRA) & Remediation Closeout
// ---------------------------------------------------------------------------

function createTra(state, input, actor) {
  assertNotFrozen(state, 'CREATE_TRA');
  const cde = getCdeOrThrow(state, input.cdeId, actor);
  const title = String(input.title || '').trim();
  const targetRequirement = String(input.targetRequirement || '11.6.1').trim();
  if (!title) throw makeError('TRA title is required', 400, 'INVALID_TRA_TITLE');
  assertChdSafe(`${title} ${input.justification || ''}`, 'tra');

  const scoring = scoreTargetedRiskAnalysis(input);
  const nowIso = new Date().toISOString();
  const nextReview = new Date();
  nextReview.setUTCFullYear(nextReview.getUTCFullYear() + 1);

  const tra = {
    id: generateId('tra'),
    cdeId: cde.id,
    cdeScope: cde.cdeScope,
    title,
    targetRequirement,
    traType: String(input.traType || 'PERIODIC_FREQUENCY_12_3_1').toUpperCase(),
    justification: String(input.justification || 'Documented PCI-DSS v4.0.1 Req. 12.3.1 targeted risk evaluation').trim(),
    scoring,
    status: 'PENDING_APPROVAL',
    remediationStatus: scoring.tier === 'CRITICAL' ? 'OPEN_REMEDIATION' : 'MONITORED',
    approvedAt: null,
    approvedBy: null,
    remediationClosedAt: null,
    remediationClosedBy: null,
    certificate: null,
    remediationCertificate: null,
    nextReviewAt: nextReview.toISOString(),
    createdAt: nowIso,
    createdBy: actor.id,
  };

  if (!Array.isArray(state.tras)) state.tras = [];
  state.tras.push(tra);
  appendAudit(state, 'TRA_CREATED', actor, {
    traId: tra.id,
    cdeId: cde.id,
    targetRequirement,
    tier: scoring.tier,
    totalExposureUsd: scoring.totalExposureUsd,
  });
  return tra;
}

function approveTra(state, traId, actor) {
  assertNotFrozen(state, 'APPROVE_TRA');
  const tra = (state.tras || []).find((t) => t.id === traId);
  if (!tra) throw makeError(`TRA ${traId} not found`, 404, 'TRA_NOT_FOUND');
  getCdeOrThrow(state, tra.cdeId, actor);
  assertDualControl(tra.createdBy, actor.id, 'REQ_12_3_1_TRA_APPROVAL');

  if (!tra.scoring.cadenceJustified) {
    throw makeError(
      `Proposed cadence (${tra.scoring.proposedCadenceDays}d) exceeds maximum allowed cadence (${tra.scoring.maxAllowedCadenceDays}d) for ${tra.scoring.tier} risk tier`,
      409,
      'TRA_CADENCE_UNJUSTIFIED'
    );
  }

  const cert = issueCertificate(state, 'PCTR1', {
    traId: tra.id,
    cdeId: tra.cdeId,
    targetRequirement: tra.targetRequirement,
    tier: tra.scoring.tier,
    proposedCadenceDays: tra.scoring.proposedCadenceDays,
    totalExposureCents: tra.scoring.totalExposureCents,
    approvedBy: actor.id,
    requirement: 'PCI-DSS v4.0.1 Req. 12.3.1 / 12.3.2',
  });
  tra.status = 'APPROVED';
  tra.approvedAt = new Date().toISOString();
  tra.approvedBy = actor.id;
  tra.certificate = cert.certificate;

  appendAudit(state, 'TRA_APPROVED', actor, {
    traId: tra.id,
    cdeId: tra.cdeId,
    kid: cert.kid,
  });
  return { tra, certificate: cert };
}

function closeTraRemediation(state, traId, input, actor) {
  assertNotFrozen(state, 'CLOSE_TRA_REMEDIATION');
  const tra = (state.tras || []).find((t) => t.id === traId);
  if (!tra) throw makeError(`TRA ${traId} not found`, 404, 'TRA_NOT_FOUND');
  getCdeOrThrow(state, tra.cdeId, actor);
  assertDualControl(tra.createdBy, actor.id, 'REMEDIATION_CLOSEOUT');

  const evidenceSummary = String((input && input.evidenceSummary) || 'Verified remediation control implementation').trim();
  assertChdSafe(evidenceSummary, 'evidenceSummary');

  const cert = issueCertificate(state, 'PCRM1', {
    traId: tra.id,
    cdeId: tra.cdeId,
    targetRequirement: tra.targetRequirement,
    evidenceSummary,
    closedBy: actor.id,
  });
  tra.remediationStatus = 'CLOSED';
  tra.remediationClosedAt = new Date().toISOString();
  tra.remediationClosedBy = actor.id;
  tra.remediationEvidence = evidenceSummary;
  tra.remediationCertificate = cert.certificate;

  appendAudit(state, 'TRA_REMEDIATION_CLOSED', actor, {
    traId: tra.id,
    cdeId: tra.cdeId,
    kid: cert.kid,
  });
  return { tra, certificate: cert };
}

// ---------------------------------------------------------------------------
// 5. Req. 12.8 Third-Party Service Provider (TPSP) Responsibility & AOC Ledger
// ---------------------------------------------------------------------------

function createTpsp(state, input, actor) {
  assertNotFrozen(state, 'CREATE_TPSP');
  const cde = getCdeOrThrow(state, input.cdeId, actor);
  const vendorName = String(input.vendorName || '').trim();
  if (!vendorName) throw makeError('TPSP vendorName is required', 400, 'INVALID_TPSP');
  assertChdSafe(`${vendorName} ${input.serviceCategory || ''}`, 'tpsp');

  const defaultExpiry = new Date(Date.now() + 300 * 86400000).toISOString();
  const tpsp = {
    id: generateId('tpsp'),
    cdeId: cde.id,
    cdeScope: cde.cdeScope,
    vendorName,
    serviceCategory: String(input.serviceCategory || 'PAYMENT_GATEWAY').toUpperCase(),
    pciLevel: String(input.pciLevel || 'SERVICE_PROVIDER_LEVEL_1').toUpperCase(),
    aocExpiresAt: input.aocExpiresAt || defaultExpiry,
    writtenChdAcknowledgement: Boolean(input.writtenChdAcknowledgement),
    responsibilityMatrixDocumented: Boolean(input.responsibilityMatrixDocumented),
    sharedResponsibilities: Array.isArray(input.sharedResponsibilities)
      ? input.sharedResponsibilities
      : ['Req. 3.5 Keyed Cryptography (TPSP)', 'Req. 6.4.3 Checkout Script Inventory (Merchant)', 'Req. 11.3.2 External ASV (Shared)'],
    compliance: null,
    status: 'PENDING_REVIEW',
    attestedAt: null,
    attestedBy: null,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  tpsp.compliance = evaluateTpspCompliance(tpsp);
  tpsp.status = tpsp.compliance.compliant ? 'COMPLIANT_PENDING_ATTESTATION' : 'NON_COMPLIANT';

  if (!Array.isArray(state.tpsps)) state.tpsps = [];
  state.tpsps.push(tpsp);
  appendAudit(state, 'TPSP_REGISTERED', actor, {
    tpspId: tpsp.id,
    cdeId: cde.id,
    vendorName,
    compliant: tpsp.compliance.compliant,
  });
  return tpsp;
}

function attestTpsp(state, tpspId, actor) {
  assertNotFrozen(state, 'ATTEST_TPSP');
  const tpsp = (state.tpsps || []).find((t) => t.id === tpspId);
  if (!tpsp) throw makeError(`TPSP ${tpspId} not found`, 404, 'TPSP_NOT_FOUND');
  getCdeOrThrow(state, tpsp.cdeId, actor);
  assertDualControl(tpsp.createdBy, actor.id, 'REQ_12_8_TPSP_ATTESTATION');

  tpsp.compliance = evaluateTpspCompliance(tpsp);
  if (!tpsp.compliance.compliant) {
    throw makeError(
      'Cannot attest TPSP with expired AOC or missing Req. 12.8.2/12.8.5 written CHD responsibility acknowledgement',
      409,
      'TPSP_NON_COMPLIANT',
      tpsp.compliance.issues
    );
  }

  const cert = issueCertificate(state, 'PCTP1', {
    tpspId: tpsp.id,
    cdeId: tpsp.cdeId,
    vendorName: tpsp.vendorName,
    aocExpiresAt: tpsp.aocExpiresAt,
    attestedBy: actor.id,
    requirement: 'PCI-DSS v4.0.1 Req. 12.8.2 / 12.8.4 / 12.8.5',
  });
  tpsp.status = 'ATTESTED_COMPLIANT';
  tpsp.attestedAt = new Date().toISOString();
  tpsp.attestedBy = actor.id;
  tpsp.certificate = cert.certificate;

  appendAudit(state, 'TPSP_ATTESTED', actor, {
    tpspId: tpsp.id,
    cdeId: tpsp.cdeId,
    kid: cert.kid,
  });
  return { tpsp, certificate: cert };
}

// ---------------------------------------------------------------------------
// 6. Compensating Control Worksheets (CCW) / Waivers with Non-Waivable Guard
// ---------------------------------------------------------------------------

function createWaiver(state, input, actor) {
  assertNotFrozen(state, 'CREATE_WAIVER');
  const cde = getCdeOrThrow(state, input.cdeId, actor);
  const reqId = String(input.reqId || '').trim();
  const ctlDef = PCI_V401_CONTROLS.find((c) => c.reqId === reqId);
  if (!ctlDef) {
    throw makeError(`Unknown PCI-DSS v4.0.1 requirement "${reqId}"`, 400, 'UNKNOWN_REQUIREMENT');
  }
  if (ctlDef.nonWaivable) {
    throw makeError(
      `PCI-DSS v4.0.1 Req. ${reqId} (${ctlDef.title}) is a NON-WAIVABLE core payment security mandate and cannot be waived`,
      403,
      'NON_WAIVABLE_STATUTORY_CONTROL'
    );
  }

  const justification = String(input.justification || '').trim();
  const compensatingControl = String(input.compensatingControl || '').trim();
  if (!justification || !compensatingControl) {
    throw makeError('justification and compensatingControl are required', 400, 'INVALID_WAIVER');
  }
  assertChdSafe(`${justification} ${compensatingControl}`, 'waiver');

  const expiresAt = input.expiresAt || new Date(Date.now() + 90 * 86400000).toISOString();
  const waiver = {
    id: generateId('wvr'),
    cdeId: cde.id,
    cdeScope: cde.cdeScope,
    reqId,
    justification,
    compensatingControl,
    expiresAt,
    status: 'PENDING_APPROVAL',
    approvedAt: null,
    approvedBy: null,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.push(waiver);
  appendAudit(state, 'WAIVER_REQUESTED', actor, { waiverId: waiver.id, cdeId: cde.id, reqId });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  assertNotFrozen(state, 'APPROVE_WAIVER');
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw makeError(`Waiver ${waiverId} not found`, 404, 'WAIVER_NOT_FOUND');
  getCdeOrThrow(state, waiver.cdeId, actor);
  assertDualControl(waiver.createdBy, actor.id, 'COMPENSATING_CONTROL_WAIVER');

  const cert = issueCertificate(state, 'PCWA1', {
    waiverId: waiver.id,
    cdeId: waiver.cdeId,
    reqId: waiver.reqId,
    expiresAt: waiver.expiresAt,
    approvedBy: actor.id,
  });
  waiver.status = 'APPROVED';
  waiver.approvedAt = new Date().toISOString();
  waiver.approvedBy = actor.id;
  waiver.certificate = cert.certificate;

  // Reflect IN_PLACE_WITH_CCW on the linked control
  const ctl = (state.controls || []).find((c) => c.cdeId === waiver.cdeId && c.reqId === waiver.reqId);
  if (ctl && ctl.status === 'NOT_MET') {
    ctl.status = 'IN_PLACE_WITH_CCW';
    ctl.evidenceRef = `CCW:${waiver.id}`;
    ctl.updatedAt = new Date().toISOString();
    ctl.updatedBy = actor.id;
  }

  appendAudit(state, 'WAIVER_APPROVED', actor, { waiverId: waiver.id, cdeId: waiver.cdeId, kid: cert.kid });
  return { waiver, certificate: cert };
}

// ---------------------------------------------------------------------------
// 7. PCI Readiness Gate & Annual ROC / SAQ AOC Certification
// ---------------------------------------------------------------------------

function evaluatePciGate(state, cdeId, actor) {
  const cde = getCdeOrThrow(state, cdeId, actor);
  const controls = (state.controls || []).filter((c) => c.cdeId === cde.id);
  const pages = (state.paymentPages || []).filter((p) => p.cdeId === cde.id);
  const scans = (state.scans || []).filter((s) => s.cdeId === cde.id);
  const tras = (state.tras || []).filter((t) => t.cdeId === cde.id);
  const tpsps = (state.tpsps || []).filter((t) => t.cdeId === cde.id);
  const waivers = (state.waivers || []).filter((w) => w.cdeId === cde.id);

  const blockers = [];

  if (state.governance && state.governance.acquirerFreeze && state.governance.acquirerFreeze.active) {
    blockers.push({
      code: 'ACQUIRER_FREEZE_ACTIVE',
      severity: 'CRITICAL',
      detail: `Acquiring-Bank / Card-Brand PFI Freeze active: ${state.governance.acquirerFreeze.reason}`,
    });
  }

  const openControls = controls.filter((c) => c.status === 'NOT_MET');
  if (openControls.length > 0) {
    blockers.push({
      code: 'OPEN_PCI_CONTROLS',
      severity: 'CRITICAL',
      count: openControls.length,
      requirements: openControls.map((c) => c.reqId),
      detail: `${openControls.length} PCI-DSS v4.0.1 control(s) NOT_MET`,
    });
  }

  // Req. 6.4.3 / 11.6.1 Payment-page script integrity gate
  const nonCompliantPages = pages.filter((p) => !p.lastEvaluation || !p.lastEvaluation.compliant);
  if (cde.classification.paymentPageIntegrityRequired && pages.length === 0) {
    blockers.push({
      code: 'MISSING_PAYMENT_PAGE_INVENTORY',
      severity: 'HIGH',
      detail: 'Req. 6.4.3/11.6.1 requires at least one monitored checkout payment page',
    });
  }
  if (nonCompliantPages.length > 0) {
    blockers.push({
      code: 'PAYMENT_PAGE_TAMPER_OR_DRIFT',
      severity: 'CRITICAL',
      count: nonCompliantPages.length,
      pages: nonCompliantPages.map((p) => ({ id: p.id, url: p.pageUrl, status: p.status })),
      detail: `${nonCompliantPages.length} payment page(s) have unauthorized scripts, SRI hash mismatch, or HTTP header drift`,
    });
  }

  // Req. 11.3.2 Quarterly ASV Scan Gate
  if (cde.classification.requiresQuarterlyAsv) {
    const passingAsv = scans.filter((s) => s.scanType === 'QUARTERLY_ASV_EXTERNAL' && s.evaluation && s.evaluation.passed);
    if (passingAsv.length === 0) {
      blockers.push({
        code: 'ASV_QUARTERLY_SCAN_MISSING_OR_FAILED',
        severity: 'CRITICAL',
        detail: 'No valid passing (<90d, CVSS < 4.0) Quarterly ASV External Vulnerability Scan on record',
      });
    }
  }

  // Req. 12.3.1 TRA Gate & Critical Open Remediation
  const openCriticalTras = tras.filter((t) => t.scoring && t.scoring.tier === 'CRITICAL' && t.remediationStatus !== 'CLOSED');
  if (openCriticalTras.length > 0) {
    blockers.push({
      code: 'OPEN_CRITICAL_TRA_REMEDIATION',
      severity: 'CRITICAL',
      count: openCriticalTras.length,
      detail: `${openCriticalTras.length} CRITICAL Targeted Risk Analysis remediation(s) remain open`,
    });
  }

  // Req. 12.8 TPSP Expired AOC Gate
  const badTpsps = tpsps.filter((t) => {
    const evalRes = evaluateTpspCompliance(t);
    return !evalRes.compliant;
  });
  if (badTpsps.length > 0) {
    blockers.push({
      code: 'TPSP_AOC_EXPIRED_OR_NONCOMPLIANT',
      severity: 'HIGH',
      count: badTpsps.length,
      vendors: badTpsps.map((t) => t.vendorName),
      detail: `${badTpsps.length} Third-Party Service Provider(s) have expired AOCs or missing Req. 12.8.2 acknowledgements`,
    });
  }

  const dossier = compileAocDossier(cde, controls, pages, scans, tras, tpsps, waivers);
  const decision = blockers.length === 0 ? 'PASS' : 'BLOCK';
  return {
    cdeId: cde.id,
    cdeName: cde.name,
    cdeScope: cde.cdeScope,
    level: cde.classification.level,
    validationInstrument: cde.classification.validationInstrument,
    aocStatus: cde.aocStatus,
    decision,
    frozen: Boolean(state.governance && state.governance.acquirerFreeze && state.governance.acquirerFreeze.active),
    readinessPct: dossier.readiness.readinessPct,
    march2025Pct: dossier.readiness.march2025Pct,
    blockerCount: blockers.length,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function certifyAoc(state, cdeId, actor) {
  assertNotFrozen(state, 'CERTIFY_AOC');
  const cde = getCdeOrThrow(state, cdeId, actor);
  assertDualControl(cde.createdBy, actor.id, 'PCI_AOC_ROC_CERTIFICATION');

  const gate = evaluatePciGate(state, cde.id, actor);
  if (gate.decision !== 'PASS') {
    throw makeError(
      `Cannot certify PCI-DSS v4.0.1 AOC/ROC while ${gate.blockerCount} compliance blocker(s) remain unresolved`,
      409,
      'AOC_CERTIFICATION_BLOCKED',
      gate.blockers
    );
  }

  const controls = (state.controls || []).filter((c) => c.cdeId === cde.id);
  const pages = (state.paymentPages || []).filter((p) => p.cdeId === cde.id);
  const scans = (state.scans || []).filter((s) => s.cdeId === cde.id);
  const tras = (state.tras || []).filter((t) => t.cdeId === cde.id);
  const tpsps = (state.tpsps || []).filter((t) => t.cdeId === cde.id);
  const waivers = (state.waivers || []).filter((w) => w.cdeId === cde.id);
  const dossier = compileAocDossier(cde, controls, pages, scans, tras, tpsps, waivers);

  const expiresAt = new Date();
  expiresAt.setUTCFullYear(expiresAt.getUTCFullYear() + 1);

  const cert = issueCertificate(state, 'PCAO1', {
    cdeId: cde.id,
    cdeName: cde.name,
    mid: cde.mid,
    level: cde.classification.level,
    validationInstrument: cde.classification.validationInstrument,
    readinessPct: dossier.readiness.readinessPct,
    march2025Pct: dossier.readiness.march2025Pct,
    dossierDigest: dossier.canonicalDigest,
    expiresAt: expiresAt.toISOString(),
    certifiedBy: actor.id,
  });

  cde.aocStatus = 'CERTIFIED_ACTIVE';
  cde.aocCertifiedAt = new Date().toISOString();
  cde.aocExpiresAt = expiresAt.toISOString();
  cde.aocCertifiedBy = actor.id;
  cde.aocCertificate = cert.certificate;

  appendAudit(state, 'AOC_CERTIFIED', actor, {
    cdeId: cde.id,
    validationInstrument: cde.classification.validationInstrument,
    kid: cert.kid,
    dossierDigest: dossier.canonicalDigest,
  });
  return { cde, certificate: cert, dossier };
}

// ---------------------------------------------------------------------------
// 8. Governance: Global Acquirer/PFI Forensic Freeze & 24h Posture Radar
// ---------------------------------------------------------------------------

function setAcquirerFreeze(state, active, reason, actor) {
  if (!state.governance) state.governance = {};
  state.governance.acquirerFreeze = {
    active: Boolean(active),
    reason: active ? String(reason || 'Card-Brand PFI Forensic Investigation Freeze').trim() : null,
    updatedAt: new Date().toISOString(),
    updatedBy: actor.id,
  };
  appendAudit(state, active ? 'ACQUIRER_FREEZE_ENABLED' : 'ACQUIRER_FREEZE_LIFTED', actor, {
    active: Boolean(active),
    reason: state.governance.acquirerFreeze.reason,
  });
  return state.governance.acquirerFreeze;
}

function runPostureRadar(state, actor, options = {}) {
  if (!state.governance) state.governance = {};
  const force = Boolean(options.force);
  const lastRunMs = state.governance.lastRadarRunAt ? Date.parse(state.governance.lastRadarRunAt) : 0;
  if (!force && lastRunMs && Date.now() - lastRunMs < RADAR_COOLDOWN_MS) {
    const retryAfterSec = Math.ceil((RADAR_COOLDOWN_MS - (Date.now() - lastRunMs)) / 1000);
    throw makeError(
      `PCI-DSS v4.0.1 Posture Radar is in 24-hour cooldown (retry in ${retryAfterSec}s)`,
      429,
      'RADAR_COOLDOWN_ACTIVE',
      { retryAfterSec }
    );
  }

  const cdeSummaries = (state.cdes || []).map((c) => evaluatePciGate(state, c.id, { role: 'ADMIN', cdeScope: 'ALL' }));
  const totalCdes = cdeSummaries.length;
  const passingCdes = cdeSummaries.filter((s) => s.decision === 'PASS').length;
  const blockedCdes = totalCdes - passingCdes;

  const cert = issueCertificate(state, 'PCPS1', {
    totalCdes,
    passingCdes,
    blockedCdes,
    triggeredBy: actor.id,
  });

  const snapshot = {
    id: generateId('rdr'),
    runAt: new Date().toISOString(),
    triggeredBy: actor.id,
    totalCdes,
    passingCdes,
    blockedCdes,
    cdeSummaries,
    certificate: cert.certificate,
    kid: cert.kid,
  };
  state.governance.lastRadarRunAt = snapshot.runAt;
  if (!Array.isArray(state.radarHistory)) state.radarHistory = [];
  state.radarHistory.push(snapshot);
  appendAudit(state, 'POSTURE_RADAR_EXECUTED', actor, {
    radarId: snapshot.id,
    passingCdes,
    blockedCdes,
    kid: cert.kid,
  });
  return snapshot;
}

// ---------------------------------------------------------------------------
// 9. Zero-Leakage External QSA / Acquiring-Bank / Card-Brand PFI Portal
// ---------------------------------------------------------------------------

const ALLOWED_PORTAL_ROLES = new Set(['QSA_ASSESSOR', 'ACQUIRING_BANK_RISK', 'CARD_BRAND_PFI']);

function createPortalInvite(state, input, actor) {
  assertNotFrozen(state, 'CREATE_PORTAL_INVITE');
  const cde = getCdeOrThrow(state, input.cdeId, actor);
  const recipientOrg = String(input.recipientOrg || '').trim();
  const recipientRole = String(input.recipientRole || 'QSA_ASSESSOR').trim().toUpperCase();
  const pin = String(input.pin || '').trim();
  if (!recipientOrg || !pin || pin.length < 4) {
    throw makeError('recipientOrg and pin (min 4 chars) are required', 400, 'INVALID_PORTAL_INVITE');
  }
  if (!ALLOWED_PORTAL_ROLES.has(recipientRole)) {
    throw makeError(`Invalid recipientRole "${recipientRole}"`, 400, 'INVALID_PORTAL_ROLE');
  }

  const invite = {
    id: input.id ? String(input.id) : generateId('pinv'),
    cdeId: cde.id,
    cdeScope: cde.cdeScope,
    recipientOrg,
    recipientRole,
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.push(invite);
  appendAudit(state, 'PORTAL_INVITE_CREATED', actor, {
    inviteId: invite.id,
    cdeId: cde.id,
    recipientOrg,
    recipientRole,
  });
  return {
    id: invite.id,
    cdeId: invite.cdeId,
    cdeScope: invite.cdeScope,
    recipientOrg: invite.recipientOrg,
    recipientRole: invite.recipientRole,
    status: invite.status,
    createdAt: invite.createdAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    throw makeError('Portal invite not found or revoked', 401, 'PORTAL_AUTH_FAILED');
  }
  if (!verifyPin(pin, invite.pinHash)) {
    throw makeError('Invalid portal PIN', 401, 'PORTAL_AUTH_FAILED');
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    cdeId: invite.cdeId,
    cdeScope: invite.cdeScope,
    recipientOrg: invite.recipientOrg,
    recipientRole: invite.recipientRole,
  });
  appendAudit(state, 'PORTAL_SESSION_ISSUED', { id: invite.id, role: invite.recipientRole, cdeScope: invite.cdeScope }, {
    inviteId: invite.id,
    jti: issued.jti,
    cdeId: invite.cdeId,
  });
  return {
    token: issued.token,
    jti: issued.jti,
    invite: {
      id: invite.id,
      cdeId: invite.cdeId,
      recipientOrg: invite.recipientOrg,
      recipientRole: invite.recipientRole,
    },
  };
}

function revokePortalAccess(state, input, actor) {
  const sec = ensureSigningKeys(state);
  if (input.jti && !sec.revokedPortalJtis.includes(input.jti)) {
    sec.revokedPortalJtis.push(String(input.jti));
  }
  if (input.inviteId) {
    const inv = (state.portalInvites || []).find((i) => i.id === input.inviteId);
    if (inv) inv.status = 'REVOKED';
  }
  appendAudit(state, 'PORTAL_ACCESS_REVOKED', actor, {
    jti: input.jti || null,
    inviteId: input.inviteId || null,
  });
  return { revoked: true, jti: input.jti || null, inviteId: input.inviteId || null };
}

function buildZeroLeakagePortalView(state, portalClaims) {
  const cde = (state.cdes || []).find((c) => c.id === portalClaims.cdeId);
  if (!cde) throw makeError('Scoped CDE not found', 404, 'CDE_NOT_FOUND');

  // Strict Zero-Leakage projection: ONLY the invite's single CDE, NO raw vault ciphertexts, NO API keys, NO other CDEs
  const gate = evaluatePciGate(state, cde.id, { role: 'ADMIN', cdeScope: 'ALL' });
  const pages = (state.paymentPages || [])
    .filter((p) => p.cdeId === cde.id)
    .map((p) => ({
      id: p.id,
      pageName: p.pageName,
      pageUrl: p.pageUrl,
      status: p.status,
      scriptCount: p.authorizedScripts.length,
      lastCheckedAt: p.lastCheckedAt,
      compliant: Boolean(p.lastEvaluation && p.lastEvaluation.compliant),
      attestedAt: p.attestedAt,
    }));
  const scans = (state.scans || [])
    .filter((s) => s.cdeId === cde.id)
    .map((s) => ({
      id: s.id,
      scanType: s.scanType,
      quarter: s.quarter,
      vendorName: s.vendorName,
      status: s.status,
      maxCvss: s.evaluation ? s.evaluation.maxCvss : 0,
      passed: Boolean(s.evaluation && s.evaluation.passed),
      nextDueAt: s.evaluation ? s.evaluation.nextDueAt : null,
    }));
  const tpsps = (state.tpsps || [])
    .filter((t) => t.cdeId === cde.id)
    .map((t) => ({
      id: t.id,
      vendorName: t.vendorName,
      serviceCategory: t.serviceCategory,
      aocExpiresAt: t.aocExpiresAt,
      compliant: Boolean(t.compliance && t.compliance.compliant),
      status: t.status,
    }));
  const rfis = (state.portalRfis || []).filter((r) => r.cdeId === cde.id);

  return {
    portalScope: {
      inviteId: portalClaims.inviteId,
      recipientOrg: portalClaims.recipientOrg,
      recipientRole: portalClaims.recipientRole,
      cdeId: cde.id,
    },
    cde: {
      id: cde.id,
      name: cde.name,
      mid: cde.mid,
      acquirerBin: cde.acquirerBin,
      level: cde.classification.level,
      validationInstrument: cde.classification.validationInstrument,
      aocStatus: cde.aocStatus,
      aocCertifiedAt: cde.aocCertifiedAt,
      aocExpiresAt: cde.aocExpiresAt,
      aocCertificate: cde.aocCertificate,
    },
    gate,
    paymentPages: pages,
    scans,
    tpsps,
    rfis,
  };
}

function submitPortalRfi(state, portalClaims, input) {
  const question = String(input.question || '').trim();
  const requirementRef = String(input.requirementRef || 'Req. 6.4.3').trim();
  if (!question) throw makeError('RFI question is required', 400, 'INVALID_RFI');
  assertChdSafe(`${requirementRef} ${question}`, 'portalRfi');

  const rfi = {
    id: generateId('rfi'),
    cdeId: portalClaims.cdeId,
    inviteId: portalClaims.inviteId,
    submittedByOrg: portalClaims.recipientOrg,
    submittedByRole: portalClaims.recipientRole,
    requirementRef,
    question,
    status: 'OPEN',
    response: null,
    createdAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.portalRfis)) state.portalRfis = [];
  state.portalRfis.push(rfi);
  appendAudit(state, 'PORTAL_RFI_SUBMITTED', {
    id: portalClaims.inviteId,
    role: portalClaims.recipientRole,
    cdeScope: portalClaims.cdeScope,
  }, { rfiId: rfi.id, cdeId: rfi.cdeId, requirementRef });
  return rfi;
}

module.exports = {
  RADAR_COOLDOWN_MS,
  getCdeOrThrow,
  createCde,
  updateControl,
  createPaymentPage,
  monitorPaymentPage,
  attestPaymentPage,
  recordAsvOrPentestScan,
  attestScan,
  createTra,
  approveTra,
  closeTraRemediation,
  createTpsp,
  attestTpsp,
  createWaiver,
  approveWaiver,
  evaluatePciGate,
  certifyAoc,
  setAcquirerFreeze,
  runPostureRadar,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalAccess,
  buildZeroLeakagePortalView,
  submitPortalRfi,
};
