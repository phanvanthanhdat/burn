'use strict';

const {
  randomId,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
  toBigIntInt,
} = require('./security');
const { validateCasNumber, lintFmdDeclaration, evaluateExemptionStatus } = require('./substance-engine');

function assertRegionNotFrozen(state, regionCode, operationLabel) {
  const rc = String(regionCode || 'EU').toUpperCase();
  const freeze = (state.regionFreezes || {})[rc];
  if (freeze && freeze.frozen) {
    const err = new Error(`Region ${rc} is under Compliance Governance Freeze (${freeze.reason}); cannot ${operationLabel}`);
    err.status = 423;
    err.code = 'REGION_GOVERNANCE_FROZEN';
    throw err;
  }
}

function registerProduct(state, actor, input) {
  if (!Array.isArray(state.products)) state.products = [];
  const sku = String(input.sku || '').trim().toUpperCase();
  if (!sku) {
    const err = new Error('Product sku is required');
    err.status = 400;
    err.code = 'MISSING_PRODUCT_SKU';
    throw err;
  }
  if (state.products.some((p) => p.sku === sku)) {
    const err = new Error(`Product SKU ${sku} already exists`);
    err.status = 409;
    err.code = 'DUPLICATE_PRODUCT_SKU';
    throw err;
  }
  const regionCode = String(input.regionCode || 'EU').trim().toUpperCase();
  const bomLines = (Array.isArray(input.bomLines) ? input.bomLines : []).map((line) => ({
    partNumber: String(line.partNumber || '').trim().toUpperCase(),
    description: String(line.description || 'Component').trim(),
    supplierId: String(line.supplierId || '').trim(),
    articleMassUg: Number(toBigIntInt(line.articleMassUg ?? 1000000, 'articleMassUg')),
    quantity: Number(toBigIntInt(line.quantity ?? 1, 'quantity')),
    taricCode: String(line.taricCode || '8542319000').trim(),
  }));

  const product = {
    id: input.id || randomId('prod'),
    sku,
    name: String(input.name || sku).trim(),
    regionCode,
    rohsCategory: String(input.rohsCategory || 'CAT_3_IT_TELECOM').trim().toUpperCase(),
    taricCode: String(input.taricCode || '8517620000').trim(),
    targetMarkets: Array.isArray(input.targetMarkets) && input.targetMarkets.length > 0
      ? input.targetMarkets.map((m) => String(m).toUpperCase())
      : ['EU', 'US', 'UK'],
    bomLines,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.products.push(product);
  appendAudit(state, {
    action: 'product.registered',
    actor,
    regionCode,
    targetId: product.id,
    details: { sku, rohsCategory: product.rohsCategory, bomLineCount: bomLines.length },
  });
  return product;
}

function registerSupplier(state, actor, input) {
  if (!Array.isArray(state.suppliers)) state.suppliers = [];
  const code = String(input.code || '').trim().toUpperCase();
  if (!code) {
    const err = new Error('Supplier code is required');
    err.status = 400;
    err.code = 'MISSING_SUPPLIER_CODE';
    throw err;
  }
  if (state.suppliers.some((s) => s.code === code)) {
    const err = new Error(`Supplier code ${code} already exists`);
    err.status = 409;
    err.code = 'DUPLICATE_SUPPLIER_CODE';
    throw err;
  }
  const regionCode = String(input.regionCode || 'EU').trim().toUpperCase();
  const supplier = {
    id: input.id || randomId('sup'),
    code,
    name: String(input.name || code).trim(),
    countryCode: String(input.countryCode || 'DE').trim().toUpperCase(),
    regionCode,
    contactEmail: String(input.contactEmail || `compliance@${code.toLowerCase()}.example.com`).trim(),
    tier: Number(input.tier || 1),
    iso17025LabPartner: String(input.iso17025LabPartner || 'TÜV SÜD Chemical Testing').trim(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.suppliers.push(supplier);
  appendAudit(state, {
    action: 'supplier.registered',
    actor,
    regionCode,
    targetId: supplier.id,
    details: { code, name: supplier.name, countryCode: supplier.countryCode },
  });
  return supplier;
}

function registerSubstance(state, actor, input) {
  if (!Array.isArray(state.substances)) state.substances = [];
  const casCheck = validateCasNumber(input.casNumber);
  if (!casCheck.valid) {
    const err = new Error(casCheck.message);
    err.status = 400;
    err.code = casCheck.reason;
    throw err;
  }
  if (state.substances.some((s) => s.casNumber === casCheck.cas)) {
    const err = new Error(`Substance CAS ${casCheck.cas} already registered`);
    err.status = 409;
    err.code = 'DUPLICATE_CAS_NUMBER';
    throw err;
  }
  const substance = {
    id: input.id || randomId('sub'),
    casNumber: casCheck.cas,
    ecNumber: String(input.ecNumber || '').trim() || null,
    name: String(input.name || casCheck.cas).trim(),
    rohsRestricted: Boolean(input.rohsRestricted),
    rohsLimitPpm: input.rohsRestricted ? Number(input.rohsLimitPpm ?? 1000) : null,
    reachSvhc: Boolean(input.reachSvhc),
    svhcInclusionDate: input.svhcInclusionDate || null,
    reachAnnexXVII: Boolean(input.reachAnnexXVII),
    annexXVIILimitPpm: input.reachAnnexXVII ? Number(input.annexXVIILimitPpm ?? 0) : null,
    tscaPbt: Boolean(input.tscaPbt),
    pfasFamily: Boolean(input.pfasFamily),
    pfasPopBanned: Boolean(input.pfasPopBanned),
    status: 'DRAFT',
    createdBy: actorLabel(actor),
    createdByIdentity: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };
  state.substances.push(substance);
  appendAudit(state, {
    action: 'substance.registered',
    actor,
    targetId: substance.id,
    details: { casNumber: substance.casNumber, name: substance.name, reachSvhc: substance.reachSvhc, rohsRestricted: substance.rohsRestricted },
  });
  return substance;
}

function certifySubstance(state, actor, idOrCas) {
  const sub = (state.substances || []).find((s) => s.id === idOrCas || s.casNumber === idOrCas);
  if (!sub) {
    const err = new Error('Substance not found');
    err.status = 404;
    err.code = 'SUBSTANCE_NOT_FOUND';
    throw err;
  }
  if (sub.createdByIdentity && sub.createdByIdentity === actorIdentity(actor)) {
    const err = new Error('Strict Separation of Duties (SoD): substance creator cannot self-certify regulatory rule');
    err.status = 409;
    err.code = 'SOD_SELF_CERTIFICATION_FORBIDDEN';
    throw err;
  }
  sub.status = 'CERTIFIED';
  sub.certifiedBy = actorLabel(actor);
  sub.certifiedAt = new Date().toISOString();
  sub.certificate = signCertificate(state, 'RFSB1', {
    substanceId: sub.id,
    casNumber: sub.casNumber,
    name: sub.name,
    rohsRestricted: sub.rohsRestricted,
    rohsLimitPpm: sub.rohsLimitPpm,
    reachSvhc: sub.reachSvhc,
    reachAnnexXVII: sub.reachAnnexXVII,
    tscaPbt: sub.tscaPbt,
    pfasFamily: sub.pfasFamily,
    certifiedBy: sub.certifiedBy,
  });
  appendAudit(state, {
    action: 'substance.certified',
    actor,
    targetId: sub.id,
    details: { casNumber: sub.casNumber, certKid: sub.certificate.kid },
  });
  return sub;
}

function registerExemption(state, actor, input) {
  if (!Array.isArray(state.exemptions)) state.exemptions = [];
  const code = String(input.code || '').trim();
  if (!code) {
    const err = new Error('RoHS exemption code is required');
    err.status = 400;
    err.code = 'MISSING_EXEMPTION_CODE';
    throw err;
  }
  const existing = state.exemptions.find((e) => e.code.toUpperCase() === code.toUpperCase());
  if (existing) {
    const err = new Error(`Exemption ${code} already exists`);
    err.status = 409;
    err.code = 'DUPLICATE_EXEMPTION_CODE';
    throw err;
  }
  const ex = {
    id: input.id || randomId('exm'),
    code,
    annex: String(input.annex || 'ANNEX_III').toUpperCase(),
    description: String(input.description || code).trim(),
    applicableCas: Array.isArray(input.applicableCas) ? input.applicableCas : ['7439-92-1'],
    maxPpmAllowed: Number(input.maxPpmAllowed ?? 40000),
    expiresAt: input.expiresAt,
    renewalSubmitted: Boolean(input.renewalSubmitted),
    renewalPendingGrace: Boolean(input.renewalPendingGrace),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.exemptions.push(ex);
  appendAudit(state, {
    action: 'exemption.registered',
    actor,
    targetId: ex.id,
    details: { code: ex.code, expiresAt: ex.expiresAt, status: evaluateExemptionStatus(ex).status },
  });
  return { ...ex, evaluation: evaluateExemptionStatus(ex) };
}

function submitFmdDeclaration(state, actor, input) {
  if (!Array.isArray(state.declarations)) state.declarations = [];
  const supplier = (state.suppliers || []).find((s) => s.id === input.supplierId || s.code === input.supplierCode);
  if (!supplier) {
    const err = new Error('Supplier not found for FMD declaration');
    err.status = 404;
    err.code = 'SUPPLIER_NOT_FOUND';
    throw err;
  }
  const partNumber = String(input.partNumber || '').trim().toUpperCase();
  if (!partNumber) {
    const err = new Error('partNumber is required for IPC-1752A FMD declaration');
    err.status = 400;
    err.code = 'MISSING_PART_NUMBER';
    throw err;
  }

  const reportingYear = Number(input.reportingYear || 2026);
  const priorRevs = state.declarations.filter(
    (d) => d.supplierId === supplier.id && d.partNumber === partNumber && d.reportingYear === reportingYear
  );
  const revision = priorRevs.length + 1;

  const lint = lintFmdDeclaration(
    {
      ipcClass: input.ipcClass || 'CLASS_D',
      partTotalMassUg: input.partTotalMassUg,
      materials: input.materials,
      signatoryName: input.signatoryName,
      safeUseInstructions: input.safeUseInstructions,
      targetMarkets: input.targetMarkets || ['EU', 'US', 'UK'],
    },
    state.substances || [],
    state.exemptions || [],
    input.asOfDate || new Date().toISOString()
  );

  // Reject structurally invalid CAS checksums or zero/negative mass on submission
  const structuralFailure = lint.issues.find((i) =>
    ['INVALID_CAS_FORMAT', 'INVALID_CAS_CHECKSUM', 'ZERO_PART_MASS', 'SUBSTANCE_EXCEEDS_MATERIAL_MASS', 'MATERIAL_SUBSTANCE_SUM_EXCEEDS_MASS'].includes(i.code)
  );
  if (structuralFailure) {
    const err = new Error(structuralFailure.message);
    err.status = 400;
    err.code = structuralFailure.code;
    err.lint = lint;
    throw err;
  }

  const decl = {
    id: input.id || randomId('fmd'),
    supplierId: supplier.id,
    supplierCode: supplier.code,
    supplierName: supplier.name,
    regionCode: supplier.regionCode,
    partNumber,
    reportingYear,
    revision,
    ipcClass: lint.ipcClass,
    ipcVersion: String(input.ipcVersion || '2.0').trim(),
    partTotalMassUg: lint.partTotalMassUg,
    declaredMaterialsMassUg: lint.declaredMaterialsMassUg,
    massBalanceDriftBps: lint.massBalanceDriftBps,
    materials: input.materials || [],
    signatoryName: String(input.signatoryName || '').trim(),
    safeUseInstructions: String(input.safeUseInstructions || '').trim(),
    scipMaterialCategory: String(input.scipMaterialCategory || 'Metal > Copper alloy').trim(),
    lintSummary: {
      passed: lint.passed,
      issueCount: lint.issues.length,
      warningCount: lint.warnings.length,
      issues: lint.issues,
      warnings: lint.warnings,
    },
    status: 'SUBMITTED',
    submittedVia: input.submittedVia || 'INTERNAL_STUDIO',
    createdBy: actorLabel(actor),
    createdByIdentity: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };

  state.declarations.push(decl);
  appendAudit(state, {
    action: 'declaration.submitted',
    actor,
    regionCode: supplier.regionCode,
    targetId: decl.id,
    details: {
      supplierCode: supplier.code,
      partNumber,
      ipcClass: decl.ipcClass,
      revision,
      massBalanceDriftBps: decl.massBalanceDriftBps,
      lintPassed: lint.passed,
    },
  });
  return decl;
}

function certifyFmdDeclaration(state, actor, declarationId) {
  const decl = (state.declarations || []).find((d) => d.id === declarationId);
  if (!decl) {
    const err = new Error('FMD declaration not found');
    err.status = 404;
    err.code = 'DECLARATION_NOT_FOUND';
    throw err;
  }
  assertRegionNotFrozen(state, decl.regionCode, 'certify FMD declaration');
  if (decl.createdByIdentity && decl.createdByIdentity === actorIdentity(actor)) {
    const err = new Error('Strict Separation of Duties (SoD): FMD submitter cannot self-certify declaration');
    err.status = 409;
    err.code = 'SOD_SELF_CERTIFICATION_FORBIDDEN';
    throw err;
  }
  const hasMassBalanceErr = (decl.lintSummary?.issues || []).some((i) => i.code === 'IPC1752A_MASS_BALANCE_MISMATCH');
  if (hasMassBalanceErr) {
    const err = new Error('Cannot certify IPC-1752A Class D FMD with unresolved mass-balance mismatch');
    err.status = 422;
    err.code = 'IPC1752A_MASS_BALANCE_MISMATCH';
    throw err;
  }

  // Mark prior certified revisions for same supplier/part/year as SUPERSEDED
  for (const prev of state.declarations) {
    if (
      prev.id !== decl.id &&
      prev.supplierId === decl.supplierId &&
      prev.partNumber === decl.partNumber &&
      prev.reportingYear === decl.reportingYear &&
      prev.status === 'CERTIFIED'
    ) {
      prev.status = 'SUPERSEDED';
    }
  }

  decl.status = 'CERTIFIED';
  decl.certifiedBy = actorLabel(actor);
  decl.certifiedAt = new Date().toISOString();
  decl.certificate = signCertificate(state, 'RFFM1', {
    declarationId: decl.id,
    supplierId: decl.supplierId,
    supplierCode: decl.supplierCode,
    partNumber: decl.partNumber,
    reportingYear: decl.reportingYear,
    revision: decl.revision,
    ipcClass: decl.ipcClass,
    partTotalMassUg: decl.partTotalMassUg,
    massBalanceDriftBps: decl.massBalanceDriftBps,
    certifiedBy: decl.certifiedBy,
  });

  appendAudit(state, {
    action: 'declaration.certified',
    actor,
    regionCode: decl.regionCode,
    targetId: decl.id,
    details: { partNumber: decl.partNumber, supplierCode: decl.supplierCode, certKid: decl.certificate.kid },
  });
  return decl;
}

function registerLabReport(state, actor, input) {
  if (!Array.isArray(state.labReports)) state.labReports = [];
  const supplier = (state.suppliers || []).find((s) => s.id === input.supplierId);
  const regionCode = supplier?.regionCode || String(input.regionCode || 'EU').toUpperCase();
  const report = {
    id: input.id || randomId('lab'),
    supplierId: input.supplierId || null,
    partNumber: String(input.partNumber || '').trim().toUpperCase(),
    regionCode,
    labName: String(input.labName || 'SGS ISO/IEC 17025 Chemical Lab').trim(),
    accreditationNumber: String(input.accreditationNumber || 'ISO17025-EU-4421').trim(),
    testMethod: String(input.testMethod || 'IEC 62321-5 ICP-MS / XRF').trim(),
    testedAt: input.testedAt || new Date().toISOString(),
    expiresAt: input.expiresAt || new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
    passed: input.passed !== false,
    vaultDocId: input.vaultDocId || null,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.labReports.push(report);
  appendAudit(state, {
    action: 'lab_report.registered',
    actor,
    regionCode,
    targetId: report.id,
    details: { partNumber: report.partNumber, labName: report.labName, testMethod: report.testMethod, passed: report.passed },
  });
  return report;
}

function createCap(state, actor, input) {
  if (!Array.isArray(state.caps)) state.caps = [];
  const product = (state.products || []).find((p) => p.id === input.productId || p.sku === input.productSku);
  const regionCode = product?.regionCode || String(input.regionCode || 'EU').toUpperCase();
  const cap = {
    id: input.id || randomId('cap'),
    productId: product?.id || input.productId || null,
    productSku: product?.sku || input.productSku || null,
    supplierId: input.supplierId || null,
    partNumber: input.partNumber ? String(input.partNumber).trim().toUpperCase() : null,
    regionCode,
    issueCode: String(input.issueCode || 'ROHS3_HOMOGENEOUS_LIMIT_EXCEEDED').trim().toUpperCase(),
    remediationPlan: String(input.remediationPlan || 'Reformulate component to RoHS 3 lead-free / PFAS-free resin').trim(),
    dueDate: input.dueDate || new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(),
    status: 'OPEN',
    createdBy: actorLabel(actor),
    createdByIdentity: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    verifiedBy: null,
    verifiedAt: null,
  };
  state.caps.push(cap);
  appendAudit(state, {
    action: 'cap.created',
    actor,
    regionCode,
    targetId: cap.id,
    details: { productSku: cap.productSku, partNumber: cap.partNumber, issueCode: cap.issueCode },
  });
  return cap;
}

function verifyCap(state, actor, capId, notes = '') {
  const cap = (state.caps || []).find((c) => c.id === capId);
  if (!cap) {
    const err = new Error('Corrective Action Plan not found');
    err.status = 404;
    err.code = 'CAP_NOT_FOUND';
    throw err;
  }
  assertRegionNotFrozen(state, cap.regionCode, 'verify CAP');
  if (cap.createdByIdentity && cap.createdByIdentity === actorIdentity(actor)) {
    const err = new Error('Strict Separation of Duties (SoD): CAP creator cannot self-verify closure');
    err.status = 409;
    err.code = 'SOD_SELF_CERTIFICATION_FORBIDDEN';
    throw err;
  }
  cap.status = 'CLOSED_VERIFIED';
  cap.verificationNotes = String(notes || 'Lab re-test & updated IPC-1752A FMD verified').trim();
  cap.verifiedBy = actorLabel(actor);
  cap.verifiedAt = new Date().toISOString();
  appendAudit(state, {
    action: 'cap.closed_verified',
    actor,
    regionCode: cap.regionCode,
    targetId: cap.id,
    details: { productSku: cap.productSku, issueCode: cap.issueCode },
  });
  return cap;
}

function requestWaiver(state, actor, input) {
  if (!Array.isArray(state.waivers)) state.waivers = [];
  const product = (state.products || []).find((p) => p.id === input.productId || p.sku === input.productSku);
  if (!product) {
    const err = new Error('Product not found for chemical compliance waiver');
    err.status = 404;
    err.code = 'PRODUCT_NOT_FOUND';
    throw err;
  }
  const waiver = {
    id: input.id || randomId('waiv'),
    productId: product.id,
    productSku: product.sku,
    regionCode: product.regionCode,
    waiverCode: String(input.waiverCode || 'ROHS_EXEMPTION_TRANSITION').trim().toUpperCase(),
    scopeBlockerCode: String(input.scopeBlockerCode || 'ROHS_EXEMPTION_EXPIRED').trim().toUpperCase(),
    justification: String(input.justification || 'Authorized regulatory transition period pending EU Commission renewal').trim(),
    expiresAt: input.expiresAt || new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedByIdentity: actorIdentity(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
  };
  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    regionCode: product.regionCode,
    targetId: waiver.id,
    details: { productSku: product.sku, scopeBlockerCode: waiver.scopeBlockerCode },
  });
  return waiver;
}

function approveWaiver(state, actor, waiverId) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  assertRegionNotFrozen(state, waiver.regionCode, 'approve compliance waiver');
  if (waiver.requestedByIdentity && waiver.requestedByIdentity === actorIdentity(actor)) {
    const err = new Error('Strict Separation of Duties (SoD): waiver requester cannot self-approve');
    err.status = 409;
    err.code = 'SOD_SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  waiver.status = 'APPROVED';
  waiver.approvedBy = actorLabel(actor);
  waiver.approvedAt = new Date().toISOString();
  waiver.certificate = signCertificate(state, 'RFWA1', {
    waiverId: waiver.id,
    productId: waiver.productId,
    productSku: waiver.productSku,
    regionCode: waiver.regionCode,
    scopeBlockerCode: waiver.scopeBlockerCode,
    expiresAt: waiver.expiresAt,
    approvedBy: waiver.approvedBy,
  });
  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    regionCode: waiver.regionCode,
    targetId: waiver.id,
    details: { productSku: waiver.productSku, certKid: waiver.certificate.kid },
  });
  return waiver;
}

function setRegionFreeze(state, actor, regionCode, frozen, reason) {
  if (!state.regionFreezes) state.regionFreezes = {};
  const rc = String(regionCode || 'EU').trim().toUpperCase();
  state.regionFreezes[rc] = {
    regionCode: rc,
    frozen: Boolean(frozen),
    reason: frozen ? String(reason || 'Regulatory audit / ECHA enforcement freeze').trim() : null,
    updatedBy: actorLabel(actor),
    updatedAt: new Date().toISOString(),
  };
  appendAudit(state, {
    action: frozen ? 'governance.region_frozen' : 'governance.region_unfrozen',
    actor,
    regionCode: rc,
    targetId: rc,
    details: { frozen: Boolean(frozen), reason: state.regionFreezes[rc].reason },
  });
  return state.regionFreezes[rc];
}

module.exports = {
  assertRegionNotFrozen,
  registerProduct,
  registerSupplier,
  registerSubstance,
  certifySubstance,
  registerExemption,
  submitFmdDeclaration,
  certifyFmdDeclaration,
  registerLabReport,
  createCap,
  verifyCap,
  requestWaiver,
  approveWaiver,
  setRegionFreeze,
};
