'use strict';

const {
  genId,
  nowIso,
  sha256Hex,
  canonicalJson,
  actorLabel,
  signCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  revokePortalJti,
  appendAudit
} = require('./security');
const { computeTaxYearCalculation } = require('./tax-engine');
const { lintTaxYear } = require('./ledger-engine');

function computeStudyDigest(calc) {
  return sha256Hex(canonicalJson({
    taxYearId: calc.taxYearId,
    fiscalYear: calc.fiscalYear,
    jurisdiction: calc.jurisdiction,
    qre: calc.qre,
    credit: calc.credit,
    section174: {
      domesticTotalCents: calc.section174.domesticTotalCents,
      foreignTotalCents: calc.section174.foreignTotalCents
    },
    sectionG: calc.sectionG.components
  }));
}

function getActiveWaiver(state, taxYearId, studySha256) {
  const now = Date.now();
  return (state.waivers || []).find(
    (w) =>
      w.status === 'APPROVED' &&
      w.taxYearId === taxYearId &&
      (!w.studySha256 || !studySha256 || w.studySha256 === studySha256) &&
      Date.parse(w.expiresAt) > now
  );
}

function evaluateFilingGate(state, taxYearId) {
  const taxYear = (state.taxYears || []).find((ty) => ty.id === taxYearId);
  if (!taxYear) {
    throw Object.assign(new Error(`Tax year ${taxYearId} not found`), { statusCode: 404, code: 'TAX_YEAR_NOT_FOUND' });
  }
  const calc = computeTaxYearCalculation(state, taxYearId);
  const lint = lintTaxYear(state, taxYearId);
  const studySha256 = computeStudyDigest(calc);
  const blockers = [];

  if (state.workspace && state.workspace.globalFreeze) {
    blockers.push({
      code: 'GLOBAL_FILING_FREEZE',
      message: state.workspace.globalFreezeReason || 'Workspace global filing freeze is active'
    });
  }
  for (const f of lint.findings) {
    if (f.severity === 'BLOCKER') {
      blockers.push({ code: f.code, message: f.message });
    }
  }

  const waiver = getActiveWaiver(state, taxYearId, studySha256);
  const allowed = blockers.length === 0 || (Boolean(waiver) && !state.workspace.globalFreeze);

  return {
    decision: allowed ? 'ALLOW' : 'BLOCK',
    allowed,
    taxYearId: taxYear.id,
    fiscalYear: taxYear.fiscalYear,
    jurisdiction: taxYear.jurisdiction,
    status: taxYear.status,
    studySha256,
    totalQreCents: calc.qre.totalQreCents,
    netCreditCents: calc.credit.netCreditCents,
    waiverApplied: waiver ? { id: waiver.id, certId: waiver.certId, expiresAt: waiver.expiresAt } : null,
    blockers,
    warningCount: lint.warningCount,
    evaluatedAt: nowIso()
  };
}

function reconcilePayroll(state, taxYearId, input, actor) {
  const taxYear = (state.taxYears || []).find((ty) => ty.id === taxYearId);
  if (!taxYear) throw Object.assign(new Error('Tax year not found'), { statusCode: 404, code: 'TAX_YEAR_NOT_FOUND' });
  if (taxYear.status === 'CERTIFIED_LOCKED') {
    throw Object.assign(new Error('Tax year is already certified and locked'), { statusCode: 409, code: 'TAX_YEAR_LOCKED' });
  }
  const form941TotalCents = Math.round(Number(input.form941TotalCents || 0));
  const w2Box1TotalCents = Math.round(Number(input.w2Box1TotalCents || 0));
  if (form941TotalCents <= 0 || w2Box1TotalCents <= 0) {
    throw Object.assign(new Error('Positive form941TotalCents and w2Box1TotalCents are required'), { statusCode: 400, code: 'INVALID_PAYROLL_TOTALS' });
  }
  const varianceCents = Math.abs(form941TotalCents - w2Box1TotalCents);
  const maxAllowedVarianceCents = Math.round(Number(input.maxVarianceCents ?? 10000));
  if (varianceCents > maxAllowedVarianceCents) {
    throw Object.assign(new Error(`Form 941 vs W-2 Box 1 variance ($${(varianceCents / 100).toFixed(2)}) exceeds tolerance`), {
      statusCode: 409,
      code: 'PAYROLL_RECONCILIATION_MISMATCH'
    });
  }
  taxYear.payrollReconciled = true;
  taxYear.payrollReconciliation = {
    form941TotalCents,
    w2Box1TotalCents,
    varianceCents,
    reconciledBy: actorLabel(actor),
    reconciledAt: nowIso()
  };
  appendAudit(state, {
    action: 'tax_year.payroll_reconciled',
    actor,
    resourceType: 'tax_year',
    resourceId: taxYear.id,
    details: { form941TotalCents, w2Box1TotalCents, varianceCents }
  });
  return taxYear.payrollReconciliation;
}

function certifyTaxYearStudy(state, taxYearId, input, actor) {
  const taxYear = (state.taxYears || []).find((ty) => ty.id === taxYearId);
  if (!taxYear) throw Object.assign(new Error('Tax year not found'), { statusCode: 404, code: 'TAX_YEAR_NOT_FOUND' });
  if (taxYear.status === 'CERTIFIED_LOCKED') {
    throw Object.assign(new Error(`FY${taxYear.fiscalYear} is already certified and locked`), { statusCode: 409, code: 'ALREADY_CERTIFIED' });
  }

  const certifierEmail = actorLabel(actor).toLowerCase();
  const preparerEmail = String(taxYear.preparedBy || '').toLowerCase();
  if (preparerEmail && certifierEmail === preparerEmail) {
    throw Object.assign(new Error('Strict Separation of Duties (SoD): Tax year preparer cannot self-certify R&D tax study'), {
      statusCode: 409,
      code: 'SELF_APPROVAL_FORBIDDEN'
    });
  }

  const gate = evaluateFilingGate(state, taxYearId);
  if (!gate.allowed) {
    throw Object.assign(new Error(`Filing gate blocked certification: ${gate.blockers.map((b) => b.code).join(', ')}`), {
      statusCode: 409,
      code: 'FILING_GATE_BLOCKED',
      blockers: gate.blockers
    });
  }

  const calc = computeTaxYearCalculation(state, taxYearId);
  const cpaLicenseNumber = String(input && input.cpaLicenseNumber || 'CPA-VERIFIED').trim().slice(0, 60);
  const opinionNote = String(input && input.opinionNote || 'Contemporaneous QRE & IRC §41 Four-Part Test verified.').trim().slice(0, 400);

  const qreCert = signCertificate(state, 'GFQR1', {
    organizationName: state.workspace.organizationName,
    taxYearId: taxYear.id,
    fiscalYear: taxYear.fiscalYear,
    jurisdiction: taxYear.jurisdiction,
    studySha256: gate.studySha256,
    qualifiedWageCents: calc.qre.qualifiedWageCents,
    qualifiedContractorCents: calc.qre.qualifiedContractorCents,
    qualifiedSupplyCents: calc.qre.qualifiedSupplyCents,
    qualifiedCloudCents: calc.qre.qualifiedCloudCents,
    totalQreCents: calc.qre.totalQreCents,
    doubleDipBlockedCents: calc.qre.doubleDipBlockedCents,
    foreignBlockedCents: calc.qre.foreignBlockedCents,
    sectionGCoverageBps: calc.sectionG.substantiatedCoverageBps,
    preparedBy: taxYear.preparedBy,
    certifiedBy: certifierEmail,
    cpaLicenseNumber
  });

  const creditCert = signCertificate(state, 'GFCR1', {
    organizationName: state.workspace.organizationName,
    taxYearId: taxYear.id,
    fiscalYear: taxYear.fiscalYear,
    jurisdiction: taxYear.jurisdiction,
    studySha256: gate.studySha256,
    selectedMethod: calc.credit.selectedMethod,
    grossCreditCents: calc.credit.grossCreditCents,
    netCreditCents: calc.credit.netCreditCents,
    section280cElectionApplied: Boolean(calc.credit.section280cElectionApplied),
    payrollTaxOffsetCents: calc.credit.qsbPayrollOffset ? calc.credit.qsbPayrollOffset.totalPayrollOffsetCents : 0,
    section174Year1DeductionCents: calc.section174.year1TotalDeductionCents,
    preparedBy: taxYear.preparedBy,
    certifiedBy: certifierEmail,
    cpaLicenseNumber,
    opinionNote
  });

  state.certificates.push(qreCert, creditCert);
  taxYear.status = 'CERTIFIED_LOCKED';
  taxYear.certifiedBy = certifierEmail;
  taxYear.certifiedAt = nowIso();
  taxYear.cpaLicenseNumber = cpaLicenseNumber;
  taxYear.opinionNote = opinionNote;
  taxYear.studySha256 = gate.studySha256;
  taxYear.qreCertId = qreCert.certId;
  taxYear.creditCertId = creditCert.certId;

  appendAudit(state, {
    action: 'tax_year.certified_locked',
    actor,
    resourceType: 'tax_year',
    resourceId: taxYear.id,
    details: {
      fiscalYear: taxYear.fiscalYear,
      totalQreCents: calc.qre.totalQreCents,
      netCreditCents: calc.credit.netCreditCents,
      qreCertId: qreCert.certId,
      creditCertId: creditCert.certId,
      cpaLicenseNumber
    }
  });

  return { taxYear, qreCert, creditCert, gate };
}

function requestWaiver(state, input, actor) {
  const taxYear = (state.taxYears || []).find((ty) => ty.id === input.taxYearId);
  if (!taxYear) throw Object.assign(new Error('Tax year not found'), { statusCode: 404, code: 'TAX_YEAR_NOT_FOUND' });
  const reason = String(input.reason || '').trim();
  if (reason.length < 10) {
    throw Object.assign(new Error('Waiver reason (>= 10 chars) is required'), { statusCode: 400, code: 'WAIVER_REASON_REQUIRED' });
  }
  const calc = computeTaxYearCalculation(state, taxYear.id);
  const studySha256 = computeStudyDigest(calc);
  const ttlHours = Math.max(1, Math.min(720, Number(input.ttlHours || 72)));
  const record = {
    id: genId('waiv'),
    taxYearId: taxYear.id,
    fiscalYear: taxYear.fiscalYear,
    studySha256,
    reason: reason.slice(0, 400),
    blockerCodes: Array.isArray(input.blockerCodes) ? input.blockerCodes.map(String) : [],
    status: 'PENDING',
    requestedBy: actorLabel(actor).toLowerCase(),
    approvedBy: null,
    approvedAt: null,
    certId: null,
    certToken: null,
    expiresAt: new Date(Date.now() + ttlHours * 3600 * 1000).toISOString(),
    createdAt: nowIso()
  };
  state.waivers.push(record);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    resourceType: 'waiver',
    resourceId: record.id,
    details: { taxYearId: taxYear.id, studySha256, ttlHours }
  });
  return record;
}

function approveWaiver(state, waiverId, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw Object.assign(new Error('Waiver not found'), { statusCode: 404, code: 'WAIVER_NOT_FOUND' });
  if (waiver.status !== 'PENDING') {
    throw Object.assign(new Error(`Waiver is already ${waiver.status}`), { statusCode: 409, code: 'WAIVER_NOT_PENDING' });
  }
  const approverEmail = actorLabel(actor).toLowerCase();
  if (approverEmail === String(waiver.requestedBy).toLowerCase()) {
    throw Object.assign(new Error('Strict Separation of Duties (SoD): Requester cannot self-approve exception waiver'), {
      statusCode: 409,
      code: 'SELF_APPROVAL_FORBIDDEN'
    });
  }
  const cert = signCertificate(state, 'GFWA1', {
    waiverId: waiver.id,
    taxYearId: waiver.taxYearId,
    fiscalYear: waiver.fiscalYear,
    studySha256: waiver.studySha256,
    reason: waiver.reason,
    requestedBy: waiver.requestedBy,
    approvedBy: approverEmail,
    expiresAt: waiver.expiresAt
  });
  state.certificates.push(cert);
  waiver.status = 'APPROVED';
  waiver.approvedBy = approverEmail;
  waiver.approvedAt = nowIso();
  waiver.certId = cert.certId;
  waiver.certToken = cert.token;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { approvedBy: approverEmail, certId: cert.certId, studySha256: waiver.studySha256 }
  });
  return { waiver, cert };
}

function issuePostureCertificate(state, actor) {
  const summaries = (state.taxYears || []).map((ty) => {
    const c = computeTaxYearCalculation(state, ty.id);
    return {
      taxYearId: ty.id,
      fiscalYear: ty.fiscalYear,
      jurisdiction: ty.jurisdiction,
      status: ty.status,
      totalQreCents: c.qre.totalQreCents,
      netCreditCents: c.credit.netCreditCents
    };
  });
  const totalQreAllYearsCents = summaries.reduce((s, x) => s + x.totalQreCents, 0);
  const totalNetCreditAllYearsCents = summaries.reduce((s, x) => s + x.netCreditCents, 0);
  const cert = signCertificate(state, 'GFPS1', {
    organizationName: state.workspace.organizationName,
    einMasked: state.workspace.einMasked,
    taxYearCount: summaries.length,
    certifiedTaxYearCount: summaries.filter((s) => s.status === 'CERTIFIED_LOCKED').length,
    totalQreAllYearsCents,
    totalNetCreditAllYearsCents,
    summaries,
    attestedBy: actorLabel(actor)
  });
  state.certificates.push(cert);
  appendAudit(state, {
    action: 'certificate.posture_issued',
    actor,
    resourceType: 'certificate',
    resourceId: cert.certId,
    details: { totalQreAllYearsCents, totalNetCreditAllYearsCents }
  });
  return cert;
}

function createCpaPortal(state, input, actor) {
  const taxYear = (state.taxYears || []).find((ty) => ty.id === input.taxYearId);
  if (!taxYear) throw Object.assign(new Error('Tax year not found'), { statusCode: 404, code: 'TAX_YEAR_NOT_FOUND' });
  const slug = String(input.slug || `cpa-fy${taxYear.fiscalYear}-${genId('p').slice(-6)}`).toLowerCase().replace(/[^a-z0-9-]/g, '');
  if ((state.cpaPortals || []).some((p) => p.slug === slug)) {
    throw Object.assign(new Error(`Portal slug "${slug}" already exists`), { statusCode: 409, code: 'PORTAL_SLUG_DUPLICATE' });
  }
  const pin = String(input.pin || '').trim();
  if (pin.length < 4) {
    throw Object.assign(new Error('Portal PIN (>= 4 chars) is required'), { statusCode: 400, code: 'PIN_REQUIRED' });
  }
  const record = {
    id: genId('prt'),
    slug,
    taxYearId: taxYear.id,
    fiscalYear: taxYear.fiscalYear,
    cpaFirmName: String(input.cpaFirmName || 'External R&D Tax CPA Firm').slice(0, 120),
    cpaEmail: String(input.cpaEmail || 'partner@cpafirm.example').toLowerCase().slice(0, 120),
    pinHash: hashPin(pin),
    active: true,
    issuedJtis: [],
    auditorNotes: [],
    createdBy: actorLabel(actor),
    createdAt: nowIso()
  };
  state.cpaPortals.push(record);
  appendAudit(state, {
    action: 'portal.created',
    actor,
    resourceType: 'cpa_portal',
    resourceId: record.id,
    details: { slug, taxYearId: taxYear.id, cpaFirmName: record.cpaFirmName }
  });
  return sanitizePortalMeta(record);
}

function sanitizePortalMeta(portal) {
  return {
    id: portal.id,
    slug: portal.slug,
    taxYearId: portal.taxYearId,
    fiscalYear: portal.fiscalYear,
    cpaFirmName: portal.cpaFirmName,
    cpaEmail: portal.cpaEmail,
    active: portal.active,
    issuedJtisCount: (portal.issuedJtis || []).length,
    auditorNotesCount: (portal.auditorNotes || []).length,
    createdBy: portal.createdBy,
    createdAt: portal.createdAt
  };
}

function authenticateCpaPortal(state, slug, pin) {
  const portal = (state.cpaPortals || []).find((p) => p.slug === slug && p.active);
  if (!portal) throw Object.assign(new Error('CPA portal not found or inactive'), { statusCode: 404, code: 'PORTAL_NOT_FOUND' });
  if (!verifyPin(pin, portal.pinHash)) {
    throw Object.assign(new Error('Invalid CPA portal PIN'), { statusCode: 401, code: 'PORTAL_INVALID_PIN' });
  }
  const issued = issuePortalToken(state, portal.slug, portal.taxYearId, 3600);
  portal.issuedJtis.push({ jti: issued.jti, issuedAt: nowIso(), expiresAt: issued.expiresAt });
  appendAudit(state, {
    action: 'portal.session_issued',
    actor: portal.cpaEmail,
    resourceType: 'cpa_portal',
    resourceId: portal.id,
    details: { slug: portal.slug, jti: issued.jti }
  });
  return Object.assign({}, issued, { slug: portal.slug, taxYearId: portal.taxYearId, cpaFirmName: portal.cpaFirmName });
}

function revokeCpaPortalSessions(state, portalId, jti, actor) {
  const portal = (state.cpaPortals || []).find((p) => p.id === portalId || p.slug === portalId);
  if (!portal) throw Object.assign(new Error('CPA portal not found'), { statusCode: 404, code: 'PORTAL_NOT_FOUND' });
  const revoked = [];
  if (jti) {
    revokePortalJti(state, jti);
    revoked.push(jti);
  } else {
    for (const item of portal.issuedJtis || []) {
      revokePortalJti(state, item.jti);
      revoked.push(item.jti);
    }
  }
  appendAudit(state, {
    action: 'portal.sessions_revoked',
    actor,
    resourceType: 'cpa_portal',
    resourceId: portal.id,
    details: { slug: portal.slug, revokedCount: revoked.length }
  });
  return { portalId: portal.id, slug: portal.slug, revokedJtis: revoked };
}

function getZeroLeakagePortalData(state, slug, bearerToken) {
  const check = verifyPortalToken(state, bearerToken, slug);
  if (!check.valid) {
    throw Object.assign(new Error(`Portal authentication failed: ${check.code}`), { statusCode: 401, code: check.code });
  }
  const portal = (state.cpaPortals || []).find((p) => p.slug === slug && p.active);
  if (!portal) throw Object.assign(new Error('CPA portal not found or inactive'), { statusCode: 404, code: 'PORTAL_NOT_FOUND' });

  const taxYear = state.taxYears.find((ty) => ty.id === portal.taxYearId);
  const calc = computeTaxYearCalculation(state, portal.taxYearId);
  const lint = lintTaxYear(state, portal.taxYearId);
  const certs = (state.certificates || [])
    .filter((c) => c.payload && c.payload.taxYearId === portal.taxYearId)
    .map((c) => ({ certId: c.certId, prefix: c.prefix, kid: c.kid, issuedAt: c.issuedAt, token: c.token }));

  // ZERO-LEAKAGE projection: never expose raw SSNs, other tax years, API keys, KEKs, or decrypted vault payroll files
  const evidenceIndex = (state.evidenceItems || [])
    .filter((e) => e.taxYearId === portal.taxYearId)
    .map((e) => ({
      id: e.id,
      projectId: e.projectId,
      evidenceType: e.evidenceType,
      title: e.title,
      sourceRef: e.sourceRef,
      contentSha256: e.contentSha256,
      recordedAt: e.recordedAt,
      contemporaneous: e.contemporaneous
    }));

  return {
    portal: {
      slug: portal.slug,
      cpaFirmName: portal.cpaFirmName,
      fiscalYear: taxYear.fiscalYear,
      jurisdiction: taxYear.jurisdiction,
      organizationName: state.workspace.organizationName,
      einMasked: state.workspace.einMasked
    },
    taxYearSummary: {
      id: taxYear.id,
      fiscalYear: taxYear.fiscalYear,
      jurisdiction: taxYear.jurisdiction,
      status: taxYear.status,
      filingDeadline: taxYear.filingDeadline,
      payrollReconciled: taxYear.payrollReconciled,
      certifiedBy: taxYear.certifiedBy,
      certifiedAt: taxYear.certifiedAt
    },
    qre: calc.qre,
    credit: calc.credit,
    section174: {
      domesticTotalCents: calc.section174.domesticTotalCents,
      foreignTotalCents: calc.section174.foreignTotalCents,
      year1TotalDeductionCents: calc.section174.year1TotalDeductionCents,
      year1DeferredAddBackCents: calc.section174.year1DeferredAddBackCents
    },
    sectionG: calc.sectionG,
    projects: calc.projects,
    grants: calc.grants,
    evidenceIndex,
    lintSummary: {
      blockerCount: lint.blockerCount,
      warningCount: lint.warningCount,
      readyForCpaCertification: lint.readyForCpaCertification
    },
    certificates: certs,
    auditorNotes: portal.auditorNotes
  };
}

function addPortalAuditorNote(state, slug, bearerToken, input) {
  const check = verifyPortalToken(state, bearerToken, slug);
  if (!check.valid) {
    throw Object.assign(new Error(`Portal authentication failed: ${check.code}`), { statusCode: 401, code: check.code });
  }
  const portal = (state.cpaPortals || []).find((p) => p.slug === slug && p.active);
  if (!portal) throw Object.assign(new Error('CPA portal not found'), { statusCode: 404, code: 'PORTAL_NOT_FOUND' });
  const verdict = ['CONCUR', 'IDR_QUESTION', 'ADJUSTMENT_REQUIRED'].includes(input.verdict) ? input.verdict : 'CONCUR';
  const note = String(input.note || '').trim();
  if (note.length < 5) {
    throw Object.assign(new Error('Auditor note (>= 5 chars) is required'), { statusCode: 400, code: 'NOTE_REQUIRED' });
  }
  const entry = {
    id: genId('cnote'),
    verdict,
    reviewerName: String(input.reviewerName || portal.cpaFirmName).slice(0, 100),
    note: note.slice(0, 600),
    createdAt: nowIso()
  };
  portal.auditorNotes.push(entry);
  appendAudit(state, {
    action: 'portal.auditor_note_submitted',
    actor: portal.cpaEmail,
    resourceType: 'cpa_portal',
    resourceId: portal.id,
    details: { slug: portal.slug, verdict, noteId: entry.id }
  });
  return entry;
}

module.exports = {
  computeStudyDigest,
  evaluateFilingGate,
  reconcilePayroll,
  certifyTaxYearStudy,
  requestWaiver,
  approveWaiver,
  issuePostureCertificate,
  createCpaPortal,
  sanitizePortalMeta,
  authenticateCpaPortal,
  revokeCpaPortalSessions,
  getZeroLeakagePortalData,
  addPortalAuditorNote
};
