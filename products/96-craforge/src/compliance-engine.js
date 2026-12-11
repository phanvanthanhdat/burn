'use strict';

const {
  ANNEX_I_REQUIREMENTS,
  ANNEX_I_CODES,
  NON_WAIVABLE_CODES,
  validateEori,
  validateCpe23,
  classifyProduct,
  evaluateSupportPeriod,
  computeFineExposure,
  lintSbomDocument,
  evaluateEnisaSla,
} = require('./cra-engine');
const {
  generateId,
  sha256Hex,
  canonicalStringify,
  issueCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  appendAudit,
  canAccessMemberState,
} = require('./security');

function makeErr(status, code, message) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  return err;
}

function getProductOrThrow(state, productId) {
  const product = (state.products || []).find((p) => p.id === productId);
  if (!product) throw makeErr(404, 'PRODUCT_NOT_FOUND', `Product ${productId} not found`);
  return product;
}

function assertNotFrozen(state, memberState) {
  const gov = state.governance || {};
  if (gov.globalFreeze) {
    throw makeErr(423, 'MSA_FREEZE_ACTIVE', `Global Market-Surveillance freeze active: ${gov.freezeReason || 'MSA hold'}`);
  }
  const ms = String(memberState || '').toUpperCase();
  if (ms && gov.memberStateFreezes && gov.memberStateFreezes[ms]) {
    throw makeErr(423, 'MEMBER_STATE_FREEZE_ACTIVE', `Member-State freeze active for ${ms}: ${gov.memberStateFreezes[ms]}`);
  }
}

function registerProduct(state, input, actor) {
  const name = String(input.name || '').trim();
  const manufacturerName = String(input.manufacturerName || '').trim();
  const memberState = String(input.memberState || 'DE').trim().toUpperCase();
  if (!name || !manufacturerName) {
    throw makeErr(400, 'INVALID_PRODUCT', 'name and manufacturerName are required');
  }
  if (!canAccessMemberState(actor, memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', `Actor restricted to ${actor.memberStateScope}, cannot write ${memberState}`);
  }
  assertNotFrozen(state, memberState);

  const eoriCheck = validateEori(input.eori);
  if (!eoriCheck.valid) {
    throw makeErr(400, eoriCheck.code, eoriCheck.error);
  }
  const cpeCheck = input.cpe23 ? validateCpe23(input.cpe23) : { valid: true, cpe: null };
  if (input.cpe23 && !cpeCheck.valid) {
    throw makeErr(400, 'INVALID_CPE_2_3', 'cpe23 must be valid CPE 2.3 format (cpe:2.3:a|h|o:...)');
  }

  const classification = classifyProduct({
    category: input.category || 'GENERAL_PDE',
    exclusionRegime: input.exclusionRegime || 'NONE',
    usesHarmonisedStandard: Boolean(input.usesHarmonisedStandard),
    memberState,
    operatorRole: input.operatorRole || 'MANUFACTURER',
  });

  const support = evaluateSupportPeriod({
    placedOnMarketAt: input.placedOnMarketAt || new Date().toISOString(),
    supportPeriodMonths: input.supportPeriodMonths !== undefined ? Number(input.supportPeriodMonths) : 60,
    expectedLifetimeMonths: input.expectedLifetimeMonths ? Number(input.expectedLifetimeMonths) : 60,
    shorterLifetimeJustified: Boolean(input.shorterLifetimeJustified),
  });

  const fineExposure = computeFineExposure(input.globalTurnoverEurCents || '5000000000');

  const product = {
    id: input.id || generateId('pde'),
    name,
    modelNumber: String(input.modelNumber || 'REV-1.0').trim(),
    manufacturerName,
    eori: eoriCheck.eori,
    cpe23: cpeCheck.cpe,
    memberState,
    operatorRole: classification.operatorRole,
    category: classification.category || 'GENERAL_PDE',
    exclusionRegime: classification.exclusionRegime,
    usesHarmonisedStandard: Boolean(input.usesHarmonisedStandard),
    harmonisedStandardRef: input.harmonisedStandardRef || null,
    classification,
    support,
    fineExposure,
    securityContactEmail: String(input.securityContactEmail || 'psirt@example.eu').trim(),
    cvdPolicyUrl: String(input.cvdPolicyUrl || 'https://security.example.eu/.well-known/security.txt').trim(),
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };

  if (!Array.isArray(state.products)) state.products = [];
  state.products.push(product);
  appendAudit(state, 'PRODUCT_REGISTERED', actor, {
    productId: product.id,
    memberState,
    riskClass: classification.riskClass,
    conformityPath: classification.conformityPath,
  });
  return product;
}

function createOrUpdateAssessment(state, input, actor) {
  const product = getProductOrThrow(state, input.productId);
  if (!canAccessMemberState(actor, product.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State assessment write denied');
  }
  assertNotFrozen(state, product.memberState);

  const rawControls = input.controls || {};
  const controlStatuses = {};
  for (const req of ANNEX_I_REQUIREMENTS) {
    const entry = rawControls[req.code];
    if (entry && typeof entry === 'object') {
      controlStatuses[req.code] = {
        status: String(entry.status || 'PASS').toUpperCase(),
        evidenceRef: String(entry.evidenceRef || 'Technical File Annex VII'),
        notes: String(entry.notes || ''),
      };
    } else if (typeof entry === 'string') {
      controlStatuses[req.code] = {
        status: entry.toUpperCase(),
        evidenceRef: 'Technical File Annex VII',
        notes: '',
      };
    } else {
      controlStatuses[req.code] = {
        status: input.defaultAllPass ? 'PASS' : 'PENDING',
        evidenceRef: input.defaultAllPass ? 'Verified against EN/IEC 62443 & CRA Annex I' : '',
        notes: '',
      };
    }
  }
  for (const k of Object.keys(rawControls)) {
    if (!ANNEX_I_CODES.has(k)) {
      throw makeErr(400, 'UNKNOWN_ANNEX_I_CONTROL', `Unknown Annex I requirement code "${k}"`);
    }
  }

  const passedCount = Object.values(controlStatuses).filter((c) => c.status === 'PASS' || c.status === 'NA_JUSTIFIED').length;
  const failedCodes = Object.entries(controlStatuses)
    .filter(([, c]) => c.status !== 'PASS' && c.status !== 'NA_JUSTIFIED')
    .map(([code]) => code);

  const assessment = {
    id: generateId('asm'),
    productId: product.id,
    memberState: product.memberState,
    riskClass: product.classification.riskClass,
    conformityModule: String(input.conformityModule || product.classification.conformityPath),
    notifiedBodyId: input.notifiedBodyId || null,
    notifiedBodyCertRef: input.notifiedBodyCertRef || null,
    euccCertRef: input.euccCertRef || null,
    controls: controlStatuses,
    totalControls: ANNEX_I_REQUIREMENTS.length,
    passedCount,
    failedCodes,
    status: failedCodes.length === 0 ? 'READY_FOR_VERIFICATION' : 'GAPS_FOUND',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    verifiedAt: null,
    verifiedBy: null,
    certificate: null,
  };

  if (!Array.isArray(state.assessments)) state.assessments = [];
  state.assessments.push(assessment);
  appendAudit(state, 'ANNEX_I_ASSESSMENT_CREATED', actor, {
    assessmentId: assessment.id,
    productId: product.id,
    passedCount,
    totalControls: ANNEX_I_REQUIREMENTS.length,
  });
  return assessment;
}

function verifyAssessment(state, assessmentId, input, actor) {
  const asm = (state.assessments || []).find((a) => a.id === assessmentId);
  if (!asm) throw makeErr(404, 'ASSESSMENT_NOT_FOUND', `Assessment ${assessmentId} not found`);
  const product = getProductOrThrow(state, asm.productId);
  if (!canAccessMemberState(actor, product.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State verification denied');
  }
  assertNotFrozen(state, product.memberState);

  // Strict Dual-Control Separation of Duties (SoD)
  if (asm.createdBy === actor.id) {
    throw makeErr(403, 'SOD_VIOLATION', 'Dual-Control SoD violation: assessment verifier must differ from creator');
  }
  if (asm.failedCodes.length > 0) {
    throw makeErr(409, 'ANNEX_I_CONTROLS_INCOMPLETE', `Cannot verify Annex I assessment with unpassed controls: ${asm.failedCodes.join(', ')}`);
  }
  if (product.classification.thirdPartyMandatory) {
    const hasNb = Boolean(asm.notifiedBodyId && asm.notifiedBodyCertRef);
    const hasEucc = Boolean(asm.euccCertRef);
    if (product.classification.riskClass === 'CRITICAL' && !hasEucc && !hasNb) {
      throw makeErr(409, 'CRITICAL_EUCC_OR_NB_REQUIRED', 'Annex IV Critical product requires EUCC or Notified Body Module B+C/H certificate');
    }
    if (product.classification.riskClass !== 'CRITICAL' && !hasNb && !hasEucc) {
      throw makeErr(409, 'NOTIFIED_BODY_CERT_REQUIRED', `${product.classification.riskClass} requires Notified Body certificate reference`);
    }
  }

  asm.status = 'VERIFIED';
  asm.verifiedAt = new Date().toISOString();
  asm.verifiedBy = actor.id;
  asm.verificationNotes = String((input && input.notes) || 'Verified compliant with EU CRA Annex I (21/21 controls)');

  const cert = issueCertificate(state, 'CRAS1', {
    assessmentId: asm.id,
    productId: product.id,
    eori: product.eori,
    riskClass: product.classification.riskClass,
    conformityModule: asm.conformityModule,
    notifiedBodyId: asm.notifiedBodyId,
    euccCertRef: asm.euccCertRef,
    passedCount: asm.passedCount,
    totalControls: asm.totalControls,
    createdBy: asm.createdBy,
    verifiedBy: actor.id,
  });
  asm.certificate = cert.certificate;
  asm.certificateKid = cert.kid;

  appendAudit(state, 'ANNEX_I_ASSESSMENT_VERIFIED', actor, {
    assessmentId: asm.id,
    productId: product.id,
    kid: cert.kid,
  });
  return { assessment: asm, certificate: cert };
}

function registerRelease(state, input, actor) {
  const product = getProductOrThrow(state, input.productId);
  if (!canAccessMemberState(actor, product.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State release registration denied');
  }
  assertNotFrozen(state, product.memberState);

  const version = String(input.version || '').trim();
  if (!version) throw makeErr(400, 'INVALID_RELEASE', 'version is required');

  const sbomResult = lintSbomDocument(input.sbom || {});
  const sbomDigest = sha256Hex(canonicalStringify(sbomResult.components));

  const release = {
    id: generateId('rel'),
    productId: product.id,
    memberState: product.memberState,
    version,
    firmwareSha256: String(input.firmwareSha256 || sha256Hex(`${product.id}:${version}`)),
    sbom: {
      format: sbomResult.format,
      componentCount: sbomResult.componentCount,
      unpatchedKevCount: sbomResult.unpatchedKevCount,
      criticalVulnCount: sbomResult.criticalVulnCount,
      compliant: sbomResult.compliant,
      findings: sbomResult.findings,
      components: sbomResult.components,
      digestSha256: sbomDigest,
    },
    euDocNumber: `DOC-${product.memberState}-${new Date().getUTCFullYear()}-${String((state.releases || []).length + 1).padStart(4, '0')}`,
    docStatus: 'DRAFT',
    locked: false,
    ceMarked: false,
    sealedAt: null,
    sealedBy: null,
    docCertificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };

  if (!Array.isArray(state.releases)) state.releases = [];
  state.releases.push(release);
  appendAudit(state, 'RELEASE_SBOM_INGESTED', actor, {
    releaseId: release.id,
    productId: product.id,
    version,
    componentCount: sbomResult.componentCount,
    unpatchedKevCount: sbomResult.unpatchedKevCount,
  });
  return release;
}

function updateReleaseSbom(state, releaseId, sbomInput, actor) {
  const rel = (state.releases || []).find((r) => r.id === releaseId);
  if (!rel) throw makeErr(404, 'RELEASE_NOT_FOUND', `Release ${releaseId} not found`);
  if (!canAccessMemberState(actor, rel.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State release edit denied');
  }
  assertNotFrozen(state, rel.memberState);
  if (rel.locked) {
    throw makeErr(423, 'RELEASE_DOC_LOCKED', `Release ${rel.version} EU Declaration of Conformity is sealed & locked`);
  }
  const sbomResult = lintSbomDocument(sbomInput || {});
  rel.sbom = {
    format: sbomResult.format,
    componentCount: sbomResult.componentCount,
    unpatchedKevCount: sbomResult.unpatchedKevCount,
    criticalVulnCount: sbomResult.criticalVulnCount,
    compliant: sbomResult.compliant,
    findings: sbomResult.findings,
    components: sbomResult.components,
    digestSha256: sha256Hex(canonicalStringify(sbomResult.components)),
  };
  rel.updatedAt = new Date().toISOString();
  appendAudit(state, 'RELEASE_SBOM_UPDATED', actor, {
    releaseId: rel.id,
    unpatchedKevCount: sbomResult.unpatchedKevCount,
  });
  return rel;
}

function sealReleaseDoc(state, releaseId, input, actor) {
  const rel = (state.releases || []).find((r) => r.id === releaseId);
  if (!rel) throw makeErr(404, 'RELEASE_NOT_FOUND', `Release ${releaseId} not found`);
  const product = getProductOrThrow(state, rel.productId);
  if (!canAccessMemberState(actor, product.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State DoC sealing denied');
  }
  assertNotFrozen(state, product.memberState);

  if (rel.locked) {
    throw makeErr(423, 'RELEASE_DOC_LOCKED', `Release ${rel.version} EU DoC is already sealed and immutable`);
  }
  if (rel.createdBy === actor.id) {
    throw makeErr(403, 'SOD_VIOLATION', 'Dual-Control SoD violation: EU DoC sealer must differ from release creator');
  }
  if (!rel.sbom || !rel.sbom.compliant || rel.sbom.unpatchedKevCount > 0) {
    throw makeErr(
      409,
      'SBOM_OR_KEV_BLOCKER',
      `Cannot seal EU DoC: SBOM non-compliant or ${rel.sbom ? rel.sbom.unpatchedKevCount : 0} unpatched KEV(s) detected`
    );
  }
  if (!product.support.meetsArt13_8Floor) {
    throw makeErr(409, 'SUPPORT_PERIOD_BELOW_5YR_FLOOR', 'Cannot seal EU DoC: product support period violates Art. 13(8) 5-year minimum');
  }
  const verifiedAsm = (state.assessments || [])
    .filter((a) => a.productId === product.id && a.status === 'VERIFIED')
    .slice(-1)[0];
  if (!verifiedAsm) {
    throw makeErr(409, 'ANNEX_I_UNVERIFIED', 'Cannot seal EU DoC: verified Annex I (21/21) assessment (CRAS1) is required');
  }

  rel.docStatus = 'SEALED_CE_MARKED';
  rel.locked = true;
  rel.ceMarked = true;
  rel.sealedAt = new Date().toISOString();
  rel.sealedBy = actor.id;
  rel.signatoryTitle = String((input && input.signatoryTitle) || 'Head of Product Security & Regulatory Conformity');
  rel.assessmentId = verifiedAsm.id;

  const cert = issueCertificate(state, 'CRDC1', {
    releaseId: rel.id,
    euDocNumber: rel.euDocNumber,
    productId: product.id,
    productName: product.name,
    version: rel.version,
    eori: product.eori,
    riskClass: product.classification.riskClass,
    conformityModule: verifiedAsm.conformityModule,
    notifiedBodyId: verifiedAsm.notifiedBodyId,
    euccCertRef: verifiedAsm.euccCertRef,
    sbomDigestSha256: rel.sbom.digestSha256,
    supportEndDate: product.support.supportEndDate,
    createdBy: rel.createdBy,
    sealedBy: actor.id,
  });
  rel.docCertificate = cert.certificate;
  rel.docCertificateKid = cert.kid;

  appendAudit(state, 'EU_DOC_SEALED', actor, {
    releaseId: rel.id,
    euDocNumber: rel.euDocNumber,
    productId: product.id,
    kid: cert.kid,
  });
  return { release: rel, certificate: cert };
}

function registerEnisaReport(state, input, actor) {
  const product = getProductOrThrow(state, input.productId);
  if (!canAccessMemberState(actor, product.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State ENISA report write denied');
  }
  assertNotFrozen(state, product.memberState);

  const title = String(input.title || '').trim();
  if (!title) throw makeErr(400, 'INVALID_ENISA_REPORT', 'title is required');
  const reportType = String(input.reportType || 'ACTIVELY_EXPLOITED_VULNERABILITY').toUpperCase();
  if (!['ACTIVELY_EXPLOITED_VULNERABILITY', 'SEVERE_SECURITY_INCIDENT'].includes(reportType)) {
    throw makeErr(400, 'INVALID_REPORT_TYPE', 'reportType must be ACTIVELY_EXPLOITED_VULNERABILITY or SEVERE_SECURITY_INCIDENT');
  }

  const awareAt = input.awareAt || new Date().toISOString();
  const report = {
    id: generateId('enisa'),
    srpReference: `ENISA-CRA-${product.memberState}-${new Date().getUTCFullYear()}-${String((state.enisaReports || []).length + 1).padStart(4, '0')}`,
    productId: product.id,
    releaseId: input.releaseId || null,
    memberState: product.memberState,
    designatedCsirt: product.classification.authority.csirt,
    reportType,
    cveId: input.cveId ? String(input.cveId).trim().toUpperCase() : null,
    cvssScore: input.cvssScore !== undefined ? Number(input.cvssScore) : 9.1,
    title,
    affectedVersions: Array.isArray(input.affectedVersions) ? input.affectedVersions : [input.affectedVersion || '1.0.0'],
    awareAt,
    earlyWarningSubmittedAt: input.earlyWarningSubmittedAt || null,
    earlyWarningSummary: input.earlyWarningSummary || null,
    notificationSubmittedAt: input.notificationSubmittedAt || null,
    notificationSummary: input.notificationSummary || null,
    mitigationAvailableAt: input.mitigationAvailableAt || null,
    mitigationDetails: input.mitigationDetails || null,
    userAdvisorySentAt: input.userAdvisorySentAt || null,
    finalReportSubmittedAt: input.finalReportSubmittedAt || null,
    finalReportSummary: input.finalReportSummary || null,
    status: 'OPEN',
    certifiedAt: null,
    certifiedBy: null,
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  report.sla = evaluateEnisaSla(report);

  if (!Array.isArray(state.enisaReports)) state.enisaReports = [];
  state.enisaReports.push(report);
  appendAudit(state, 'ENISA_ART14_REPORT_OPENED', actor, {
    reportId: report.id,
    srpReference: report.srpReference,
    productId: product.id,
    reportType,
    cveId: report.cveId,
  });
  return report;
}

function advanceEnisaStage(state, reportId, input, actor) {
  const report = (state.enisaReports || []).find((r) => r.id === reportId);
  if (!report) throw makeErr(404, 'ENISA_REPORT_NOT_FOUND', `ENISA report ${reportId} not found`);
  if (!canAccessMemberState(actor, report.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State ENISA update denied');
  }
  assertNotFrozen(state, report.memberState);

  const stage = String(input.stage || '').toUpperCase();
  const ts = input.timestamp || new Date().toISOString();
  const summary = String(input.summary || '').trim();

  if (stage === 'EARLY_WARNING_24H') {
    report.earlyWarningSubmittedAt = ts;
    report.earlyWarningSummary = summary || 'Art. 14(2)(a) 24h Early Warning submitted to designated CSIRT & ENISA SRP';
    report.status = 'EARLY_WARNING_FILED';
  } else if (stage === 'NOTIFICATION_72H') {
    if (!report.earlyWarningSubmittedAt) {
      throw makeErr(409, 'EARLY_WARNING_REQUIRED_FIRST', '24h Early Warning must be filed before 72h Notification');
    }
    report.notificationSubmittedAt = ts;
    report.notificationSummary = summary || 'Art. 14(2)(b) 72h Notification with severity & initial mitigations filed';
    report.status = 'NOTIFICATION_72H_FILED';
  } else if (stage === 'MITIGATION_AVAILABLE') {
    report.mitigationAvailableAt = ts;
    report.mitigationDetails = summary || 'Security patch / firmware update published free of charge';
    report.status = 'MITIGATION_PUBLISHED';
  } else if (stage === 'USER_ADVISORY') {
    report.userAdvisorySentAt = ts;
    report.userAdvisorySummary = summary || 'Art. 14(8) Customer security advisory & remediation notice dispatched';
  } else if (stage === 'FINAL_REPORT') {
    if (!report.notificationSubmittedAt) {
      throw makeErr(409, 'NOTIFICATION_72H_REQUIRED_FIRST', '72h Notification must be filed before Final Report');
    }
    report.finalReportSubmittedAt = ts;
    report.finalReportSummary = summary || 'Art. 14 Final Report with root cause, patch details & threat indicators filed';
    report.status = 'FINAL_REPORT_FILED';
  } else {
    throw makeErr(400, 'INVALID_ENISA_STAGE', `Unsupported stage "${stage}"`);
  }

  report.sla = evaluateEnisaSla(report);
  appendAudit(state, 'ENISA_ART14_STAGE_ADVANCED', actor, {
    reportId: report.id,
    stage,
    slaBreached: report.sla.slaBreached,
  });
  return report;
}

function certifyEnisaReport(state, reportId, actor) {
  const report = (state.enisaReports || []).find((r) => r.id === reportId);
  if (!report) throw makeErr(404, 'ENISA_REPORT_NOT_FOUND', `ENISA report ${reportId} not found`);
  if (!canAccessMemberState(actor, report.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State ENISA certification denied');
  }
  assertNotFrozen(state, report.memberState);

  if (report.createdBy === actor.id) {
    throw makeErr(403, 'SOD_VIOLATION', 'Dual-Control SoD violation: ENISA report certifier must differ from creator');
  }
  if (!report.earlyWarningSubmittedAt || !report.notificationSubmittedAt || !report.finalReportSubmittedAt) {
    throw makeErr(409, 'ENISA_STAGES_INCOMPLETE', 'Early warning (24h), Notification (72h), and Final Report must all be filed before closure certification');
  }
  if (!report.userAdvisorySentAt) {
    throw makeErr(409, 'USER_ADVISORY_REQUIRED', 'Art. 14(8) affected-user security advisory must be sent before closure');
  }

  report.sla = evaluateEnisaSla(report);
  report.status = 'CERTIFIED_CLOSED';
  report.certifiedAt = new Date().toISOString();
  report.certifiedBy = actor.id;

  const cert = issueCertificate(state, 'CREN1', {
    reportId: report.id,
    srpReference: report.srpReference,
    productId: report.productId,
    memberState: report.memberState,
    reportType: report.reportType,
    cveId: report.cveId,
    slaBreached: report.sla.slaBreached,
    earlyWarningSubmittedAt: report.earlyWarningSubmittedAt,
    notificationSubmittedAt: report.notificationSubmittedAt,
    finalReportSubmittedAt: report.finalReportSubmittedAt,
    userAdvisorySentAt: report.userAdvisorySentAt,
    createdBy: report.createdBy,
    certifiedBy: actor.id,
  });
  report.certificate = cert.certificate;
  report.certificateKid = cert.kid;

  appendAudit(state, 'ENISA_ART14_REPORT_CERTIFIED', actor, {
    reportId: report.id,
    srpReference: report.srpReference,
    kid: cert.kid,
  });
  return { report, certificate: cert };
}

function submitCvdReport(state, input, actor) {
  const product = getProductOrThrow(state, input.productId);
  const summary = String(input.summary || '').trim();
  if (!summary) throw makeErr(400, 'INVALID_CVD_REPORT', 'summary is required');
  const cvd = {
    id: generateId('cvd'),
    productId: product.id,
    memberState: product.memberState,
    reporterAlias: String(input.reporterAlias || 'anonymous-researcher').trim(),
    severity: String(input.severity || 'HIGH').toUpperCase(),
    activelyExploitedSuspected: Boolean(input.activelyExploitedSuspected),
    summary,
    status: 'TRIAGE_OPEN',
    remediationNote: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  if (!Array.isArray(state.cvdReports)) state.cvdReports = [];
  state.cvdReports.push(cvd);
  appendAudit(state, 'CVD_DISCLOSURE_SUBMITTED', actor, {
    cvdId: cvd.id,
    productId: product.id,
    severity: cvd.severity,
    activelyExploitedSuspected: cvd.activelyExploitedSuspected,
  });
  return cvd;
}

function triageCvdReport(state, cvdId, input, actor) {
  const cvd = (state.cvdReports || []).find((c) => c.id === cvdId);
  if (!cvd) throw makeErr(404, 'CVD_NOT_FOUND', `CVD report ${cvdId} not found`);
  if (!canAccessMemberState(actor, cvd.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State CVD triage denied');
  }
  assertNotFrozen(state, cvd.memberState);
  cvd.status = String(input.status || 'FIXED_DISCLOSED').toUpperCase();
  cvd.remediationNote = String(input.remediationNote || 'Patched & published in security advisory');
  cvd.triagedAt = new Date().toISOString();
  cvd.triagedBy = actor.id;
  appendAudit(state, 'CVD_DISCLOSURE_TRIAGED', actor, { cvdId: cvd.id, status: cvd.status });
  return cvd;
}

function requestWaiver(state, input, actor) {
  const product = getProductOrThrow(state, input.productId);
  if (!canAccessMemberState(actor, product.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State waiver denied');
  }
  assertNotFrozen(state, product.memberState);

  const obligationCode = String(input.obligationCode || '').trim().toUpperCase();
  if (!obligationCode) throw makeErr(400, 'INVALID_WAIVER', 'obligationCode is required');
  if (NON_WAIVABLE_CODES.has(obligationCode)) {
    throw makeErr(
      403,
      'NON_WAIVABLE_STATUTORY_REQUIREMENT',
      `EU CRA statutory requirement "${obligationCode}" cannot be waived`
    );
  }
  const expiresAt = input.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
  const waiver = {
    id: generateId('wav'),
    productId: product.id,
    memberState: product.memberState,
    obligationCode,
    justification: String(input.justification || 'Compensating control active pending next firmware sprint'),
    expiresAt,
    status: 'PENDING_APPROVAL',
    requestedAt: new Date().toISOString(),
    requestedBy: actor.id,
    approvedAt: null,
    approvedBy: null,
    certificate: null,
  };
  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.push(waiver);
  appendAudit(state, 'CRA_WAIVER_REQUESTED', actor, {
    waiverId: waiver.id,
    productId: product.id,
    obligationCode,
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw makeErr(404, 'WAIVER_NOT_FOUND', `Waiver ${waiverId} not found`);
  if (!canAccessMemberState(actor, waiver.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State waiver approval denied');
  }
  assertNotFrozen(state, waiver.memberState);
  if (waiver.requestedBy === actor.id) {
    throw makeErr(403, 'SOD_VIOLATION', 'Dual-Control SoD violation: waiver approver must differ from requester');
  }
  waiver.status = 'APPROVED';
  waiver.approvedAt = new Date().toISOString();
  waiver.approvedBy = actor.id;
  const cert = issueCertificate(state, 'CRWA1', {
    waiverId: waiver.id,
    productId: waiver.productId,
    obligationCode: waiver.obligationCode,
    expiresAt: waiver.expiresAt,
    requestedBy: waiver.requestedBy,
    approvedBy: actor.id,
  });
  waiver.certificate = cert.certificate;
  waiver.certificateKid = cert.kid;
  appendAudit(state, 'CRA_WAIVER_APPROVED', actor, {
    waiverId: waiver.id,
    obligationCode: waiver.obligationCode,
    kid: cert.kid,
  });
  return { waiver, certificate: cert };
}

function revokeWaiver(state, waiverId, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw makeErr(404, 'WAIVER_NOT_FOUND', `Waiver ${waiverId} not found`);
  if (!canAccessMemberState(actor, waiver.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State waiver revocation denied');
  }
  waiver.status = 'REVOKED';
  waiver.revokedAt = new Date().toISOString();
  waiver.revokedBy = actor.id;
  appendAudit(state, 'CRA_WAIVER_REVOKED', actor, { waiverId: waiver.id });
  return waiver;
}

function hasActiveWaiver(state, productId, obligationCode, nowMs = Date.now()) {
  return (state.waivers || []).some(
    (w) =>
      w.productId === productId &&
      w.obligationCode === obligationCode &&
      w.status === 'APPROVED' &&
      Date.parse(w.expiresAt) > nowMs
  );
}

function evaluateCraGate(state, productId, releaseId = null, nowMs = Date.now()) {
  const product = getProductOrThrow(state, productId);
  const blockers = [];
  const warnings = [];
  const gov = state.governance || {};

  if (gov.globalFreeze) {
    blockers.push({ code: 'MSA_FREEZE_ACTIVE', message: gov.freezeReason || 'Global Market-Surveillance freeze active' });
  }
  if (gov.memberStateFreezes && gov.memberStateFreezes[product.memberState]) {
    blockers.push({
      code: 'MEMBER_STATE_FREEZE_ACTIVE',
      message: `Member-State freeze active for ${product.memberState}: ${gov.memberStateFreezes[product.memberState]}`,
    });
  }

  if (!product.classification.inScope) {
    return {
      productId: product.id,
      productName: product.name,
      memberState: product.memberState,
      riskClass: 'EXCLUDED',
      decision: blockers.length === 0 ? 'PASS' : 'BLOCKED',
      exclusionReason: product.classification.exclusionReason,
      blockers,
      warnings,
      evaluatedAt: new Date(nowMs).toISOString(),
    };
  }

  // 1. Art. 13(8) Support period check
  const supportEval = evaluateSupportPeriod({
    placedOnMarketAt: product.support.placedOnMarketAt,
    supportPeriodMonths: product.support.supportPeriodMonths,
    shorterLifetimeJustified: product.support.shorterLifetimeJustified,
  }, nowMs);
  if (!supportEval.meetsArt13_8Floor) {
    blockers.push({
      code: 'SUPPORT_PERIOD_BELOW_5YR_FLOOR',
      message: `Support period (${supportEval.supportPeriodMonths}m) violates Art. 13(8) minimum (${supportEval.statutoryMinMonths}m)`,
    });
  } else if (supportEval.status === 'EXPIRED_EOL') {
    blockers.push({
      code: 'SUPPORT_PERIOD_EXPIRED',
      message: `Support period ended on ${supportEval.supportEndDate}; product cannot be newly placed on EU market`,
    });
  } else if (supportEval.status === 'EXPIRING_SOON') {
    warnings.push({
      code: 'SUPPORT_PERIOD_EXPIRING_SOON',
      message: `Support period ends in ${supportEval.remainingDays} days`,
    });
  }

  // 2. Annex I verified assessment (CRAS1)
  const verifiedAsm = (state.assessments || [])
    .filter((a) => a.productId === product.id && a.status === 'VERIFIED')
    .slice(-1)[0];
  if (!verifiedAsm) {
    blockers.push({
      code: 'ANNEX_I_UNVERIFIED',
      message: 'Verified Annex I 21-requirement assessment (CRAS1) required before CE placement',
    });
  } else if (product.classification.thirdPartyMandatory) {
    const hasThirdParty = Boolean((verifiedAsm.notifiedBodyId && verifiedAsm.notifiedBodyCertRef) || verifiedAsm.euccCertRef);
    if (!hasThirdParty) {
      blockers.push({
        code: product.classification.riskClass === 'CRITICAL' ? 'CRITICAL_ANNEX_IV_NO_CERT' : 'NOTIFIED_BODY_CERT_REQUIRED',
        message: `${product.classification.riskClass} mandates Notified Body or EUCC certification`,
      });
    }
  }

  // 3. Target release SBOM, KEV & EU DoC (CRDC1)
  const productReleases = (state.releases || []).filter((r) => r.productId === product.id);
  const targetRelease = releaseId
    ? productReleases.find((r) => r.id === releaseId)
    : productReleases.slice(-1)[0];

  if (!targetRelease) {
    blockers.push({
      code: 'MISSING_RELEASE_SBOM',
      message: 'At least one release with machine-readable CycloneDX/SPDX SBOM is required',
    });
  } else {
    if (!targetRelease.sbom || !targetRelease.sbom.compliant) {
      blockers.push({
        code: 'SBOM_NON_COMPLIANT',
        message: `Release ${targetRelease.version} SBOM failed Annex I Part II(1) linting`,
      });
    }
    if (targetRelease.sbom && targetRelease.sbom.unpatchedKevCount > 0) {
      blockers.push({
        code: 'UNPATCHED_KEV_AT_PLACEMENT',
        message: `Release ${targetRelease.version} has ${targetRelease.sbom.unpatchedKevCount} unpatched actively exploited vulnerability (KEV)`,
      });
    }
    if (targetRelease.docStatus !== 'SEALED_CE_MARKED') {
      if (!hasActiveWaiver(state, product.id, 'DOC_SEALING_PENDING', nowMs) || product.classification.riskClass === 'IMPORTANT_CLASS_II' || product.classification.riskClass === 'CRITICAL') {
        blockers.push({
          code: 'EU_DOC_NOT_SEALED',
          message: `Release ${targetRelease.version} lacks sealed Annex V EU Declaration of Conformity (CRDC1)`,
        });
      }
    }
  }

  // 4. Art. 14 ENISA SRP SLA Breaches
  const prodReports = (state.enisaReports || []).filter((r) => r.productId === product.id);
  for (const rep of prodReports) {
    const sla = evaluateEnisaSla(rep, nowMs);
    if (rep.status !== 'CERTIFIED_CLOSED' && sla.slaBreached) {
      blockers.push({
        code: 'ART14_ENISA_SLA_OVERDUE',
        reportId: rep.id,
        srpReference: rep.srpReference,
        message: `Art. 14 ENISA SRP report ${rep.srpReference} breached statutory clock: ${sla.breachCodes.join(', ')}`,
      });
    }
  }

  return {
    productId: product.id,
    productName: product.name,
    memberState: product.memberState,
    riskClass: product.classification.riskClass,
    conformityPath: product.classification.conformityPath,
    releaseId: targetRelease ? targetRelease.id : null,
    releaseVersion: targetRelease ? targetRelease.version : null,
    decision: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    blockers,
    warnings,
    fineExposure: product.fineExposure,
    evaluatedAt: new Date(nowMs).toISOString(),
  };
}

function setGovernanceFreeze(state, input, actor) {
  if (!state.governance) state.governance = { globalFreeze: false, freezeReason: null, memberStateFreezes: {} };
  if (input.memberState && input.memberState !== 'ALL') {
    const ms = String(input.memberState).toUpperCase();
    if (!state.governance.memberStateFreezes) state.governance.memberStateFreezes = {};
    if (input.enabled) {
      state.governance.memberStateFreezes[ms] = String(input.reason || `Market Surveillance Authority hold in ${ms}`);
    } else {
      delete state.governance.memberStateFreezes[ms];
    }
  } else {
    state.governance.globalFreeze = Boolean(input.enabled);
    state.governance.freezeReason = input.enabled ? String(input.reason || 'Global EU CRA Market-Surveillance Freeze') : null;
  }
  appendAudit(state, 'GOVERNANCE_FREEZE_UPDATED', actor, {
    memberState: input.memberState || 'ALL',
    enabled: Boolean(input.enabled),
    reason: input.reason || null,
  });
  return state.governance;
}

function runPostureRadar(state, input, actor) {
  const nowMs = Date.now();
  const force = Boolean(input && input.force);
  const cooldownMs = 24 * 3600 * 1000;
  if (state.lastRadarRun && !force) {
    const elapsed = nowMs - Date.parse(state.lastRadarRun.ranAt);
    if (elapsed < cooldownMs) {
      throw makeErr(
        429,
        'RADAR_COOLDOWN_ACTIVE',
        `24h Posture Radar cooldown active (${Math.ceil((cooldownMs - elapsed) / 60000)}m remaining; pass force:true to override)`
      );
    }
  }

  const gates = (state.products || []).map((p) => evaluateCraGate(state, p.id, null, nowMs));
  const passingProducts = gates.filter((g) => g.decision === 'PASS').length;
  const blockedProducts = gates.filter((g) => g.decision === 'BLOCKED').length;
  const overdueEnisaReports = (state.enisaReports || []).filter(
    (r) => r.status !== 'CERTIFIED_CLOSED' && evaluateEnisaSla(r, nowMs).slaBreached
  ).length;
  const sealedDocs = (state.releases || []).filter((r) => r.docStatus === 'SEALED_CE_MARKED').length;

  const summary = {
    ranAt: new Date(nowMs).toISOString(),
    ranBy: actor.id,
    totalProducts: gates.length,
    passingProducts,
    blockedProducts,
    sealedDocs,
    overdueEnisaReports,
    gates,
  };

  const cert = issueCertificate(state, 'CRPS1', {
    ranAt: summary.ranAt,
    totalProducts: summary.totalProducts,
    passingProducts,
    blockedProducts,
    sealedDocs,
    overdueEnisaReports,
    ranBy: actor.id,
  });
  summary.certificate = cert.certificate;
  summary.certificateKid = cert.kid;
  state.lastRadarRun = summary;

  appendAudit(state, 'POSTURE_RADAR_EXECUTED', actor, {
    totalProducts: gates.length,
    passingProducts,
    blockedProducts,
    kid: cert.kid,
  });
  return { radar: summary, certificate: cert };
}

function createPortalInvite(state, input, actor) {
  const product = getProductOrThrow(state, input.productId);
  if (!canAccessMemberState(actor, product.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State portal invite denied');
  }
  const partnerName = String(input.partnerName || '').trim();
  const partnerRole = String(input.partnerRole || 'NOTIFIED_BODY').toUpperCase();
  const pin = String(input.pin || '').trim();
  if (!partnerName || pin.length < 6) {
    throw makeErr(400, 'INVALID_PORTAL_INVITE', 'partnerName and pin (min 6 chars) are required');
  }
  if (!['NOTIFIED_BODY', 'CSIRT_MSA', 'SECURITY_RESEARCHER'].includes(partnerRole)) {
    throw makeErr(400, 'INVALID_PARTNER_ROLE', 'partnerRole must be NOTIFIED_BODY, CSIRT_MSA, or SECURITY_RESEARCHER');
  }

  const invite = {
    id: generateId('pinv'),
    productId: product.id,
    memberState: product.memberState,
    partnerName,
    partnerRole,
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    issuedJtis: [],
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.push(invite);
  appendAudit(state, 'PORTAL_INVITE_CREATED', actor, {
    inviteId: invite.id,
    productId: product.id,
    partnerRole,
  });
  return {
    id: invite.id,
    productId: invite.productId,
    memberState: invite.memberState,
    partnerName: invite.partnerName,
    partnerRole: invite.partnerRole,
    status: invite.status,
    createdAt: invite.createdAt,
  };
}

function loginPortal(state, inviteId, pin) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    throw makeErr(401, 'INVALID_PORTAL_CREDENTIALS', 'Invalid or revoked portal invite');
  }
  if (!verifyPin(pin, invite.pinHash)) {
    throw makeErr(401, 'INVALID_PORTAL_CREDENTIALS', 'Invalid portal PIN');
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    productId: invite.productId,
    memberState: invite.memberState,
    partnerName: invite.partnerName,
    partnerRole: invite.partnerRole,
  });
  invite.issuedJtis.push(issued.jti);
  appendAudit(state, 'PORTAL_LOGIN_SUCCESS', { id: invite.id, role: invite.partnerRole, memberStateScope: invite.memberState }, {
    inviteId: invite.id,
    productId: invite.productId,
  });
  return {
    token: issued.token,
    jti: issued.jti,
    partnerName: invite.partnerName,
    partnerRole: invite.partnerRole,
    productId: invite.productId,
  };
}

function revokePortalInvite(state, inviteId, actor) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite) throw makeErr(404, 'INVITE_NOT_FOUND', `Invite ${inviteId} not found`);
  if (!canAccessMemberState(actor, invite.memberState)) {
    throw makeErr(403, 'MEMBER_STATE_SCOPE_VIOLATION', 'Cross-Member-State invite revocation denied');
  }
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
    revokedJtis: (invite.issuedJtis || []).length,
  });
  return { id: invite.id, status: invite.status, revokedJtis: (invite.issuedJtis || []).length };
}

function getZeroLeakagePortalWorkspace(state, portalAuth) {
  const product = getProductOrThrow(state, portalAuth.payload.productId);
  const role = portalAuth.payload.partnerRole;

  const releases = (state.releases || [])
    .filter((r) => r.productId === product.id)
    .map((r) => ({
      id: r.id,
      version: r.version,
      euDocNumber: r.euDocNumber,
      docStatus: r.docStatus,
      ceMarked: r.ceMarked,
      sbomFormat: r.sbom.format,
      sbomComponentCount: r.sbom.componentCount,
      sbomDigestSha256: r.sbom.digestSha256,
      docCertificate: r.docCertificate,
    }));

  const base = {
    partnerName: portalAuth.payload.partnerName,
    partnerRole: role,
    productId: product.id,
    productName: product.name,
    modelNumber: product.modelNumber,
    manufacturerName: product.manufacturerName,
    memberState: product.memberState,
    riskClass: product.classification.riskClass,
    conformityPath: product.classification.conformityPath,
    supportEndDate: product.support.supportEndDate,
    releases,
  };

  if (role === 'NOTIFIED_BODY') {
    base.assessments = (state.assessments || [])
      .filter((a) => a.productId === product.id)
      .map((a) => ({
        id: a.id,
        status: a.status,
        passedCount: a.passedCount,
        totalControls: a.totalControls,
        conformityModule: a.conformityModule,
        notifiedBodyId: a.notifiedBodyId,
        notifiedBodyCertRef: a.notifiedBodyCertRef,
        euccCertRef: a.euccCertRef,
      }));
    base.submissions = (state.portalSubmissions || []).filter((s) => s.productId === product.id && s.partnerRole === 'NOTIFIED_BODY');
  } else if (role === 'CSIRT_MSA') {
    base.enisaReports = (state.enisaReports || [])
      .filter((r) => r.productId === product.id)
      .map((r) => ({
        id: r.id,
        srpReference: r.srpReference,
        reportType: r.reportType,
        cveId: r.cveId,
        status: r.status,
        sla: evaluateEnisaSla(r),
      }));
    base.submissions = (state.portalSubmissions || []).filter((s) => s.productId === product.id && s.partnerRole === 'CSIRT_MSA');
  } else if (role === 'SECURITY_RESEARCHER') {
    base.cvdPolicyUrl = product.cvdPolicyUrl;
    base.securityContactEmail = product.securityContactEmail;
    base.myDisclosures = (state.cvdReports || [])
      .filter((c) => c.productId === product.id && c.createdBy === portalAuth.payload.inviteId)
      .map((c) => ({
        id: c.id,
        severity: c.severity,
        status: c.status,
        summary: c.summary,
        remediationNote: c.remediationNote,
        createdAt: c.createdAt,
      }));
  }
  return base;
}

function submitPortalResponse(state, portalAuth, input) {
  const productId = portalAuth.payload.productId;
  const role = portalAuth.payload.partnerRole;
  const note = String(input.note || '').trim();
  if (!note) throw makeErr(400, 'INVALID_PORTAL_SUBMISSION', 'note is required');

  if (role === 'SECURITY_RESEARCHER') {
    return submitCvdReport(
      state,
      {
        productId,
        reporterAlias: portalAuth.payload.partnerName,
        severity: input.severity || 'HIGH',
        activelyExploitedSuspected: Boolean(input.activelyExploitedSuspected),
        summary: note,
      },
      { id: portalAuth.payload.inviteId, role: 'SECURITY_RESEARCHER', memberStateScope: portalAuth.payload.memberState }
    );
  }

  const submission = {
    id: generateId('psub'),
    inviteId: portalAuth.payload.inviteId,
    productId,
    memberState: portalAuth.payload.memberState,
    partnerName: portalAuth.payload.partnerName,
    partnerRole: role,
    referenceCode: input.referenceCode ? String(input.referenceCode).trim() : null,
    note,
    submittedAt: new Date().toISOString(),
  };
  if (!Array.isArray(state.portalSubmissions)) state.portalSubmissions = [];
  state.portalSubmissions.push(submission);
  appendAudit(state, 'PORTAL_EXTERNAL_SUBMISSION', { id: portalAuth.payload.inviteId, role, memberStateScope: portalAuth.payload.memberState }, {
    submissionId: submission.id,
    productId,
    partnerRole: role,
  });
  return submission;
}

module.exports = {
  registerProduct,
  createOrUpdateAssessment,
  verifyAssessment,
  registerRelease,
  updateReleaseSbom,
  sealReleaseDoc,
  registerEnisaReport,
  advanceEnisaStage,
  certifyEnisaReport,
  submitCvdReport,
  triageCvdReport,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  evaluateCraGate,
  setGovernanceFreeze,
  runPostureRadar,
  createPortalInvite,
  loginPortal,
  revokePortalInvite,
  getZeroLeakagePortalWorkspace,
  submitPortalResponse,
};
