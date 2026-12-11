'use strict';

const {
  randomId,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
  toBigIntInt,
} = require('./security');
const {
  MINERALS_CATALOG,
  VALID_RMAP_STATUSES,
  VALID_UFLPA_SECTORS,
  validateSmelterCid,
  isCoveredCountry,
  isCahraCountry,
  isUflpaPresumptionRegion,
  lintDeclaration,
} = require('./smelter-engine');

const DUNS_REGEX = /^\d{9}$/;

function assertNotAuditFrozen(state) {
  if (state.governance && state.governance.auditFreeze && state.governance.auditFreeze.active) {
    const err = new Error(`Global SEC/CBP Audit Freeze active: ${state.governance.auditFreeze.reason || 'Regulatory review'}`);
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
}

function assertYearNotLocked(state, reportingYear) {
  const yr = Number(reportingYear);
  const locked = (state.formSdFilings || []).find((f) => Number(f.reportingYear) === yr && f.status === 'CERTIFIED_LOCKED');
  if (locked) {
    const err = new Error(`Reporting year ${yr} is permanently locked by SEC Form SD filing ${locked.id}`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }
}

function registerProduct(state, actor, input) {
  assertNotAuditFrozen(state);
  if (!Array.isArray(state.products)) state.products = [];

  const sku = String(input.sku || '').trim().toUpperCase();
  if (!sku) {
    const err = new Error('Product SKU is required');
    err.status = 400;
    err.code = 'MISSING_PRODUCT_SKU';
    throw err;
  }
  if (state.products.some((p) => p.sku === sku)) {
    const err = new Error(`Product SKU already exists: ${sku}`);
    err.status = 409;
    err.code = 'DUPLICATE_PRODUCT_SKU';
    throw err;
  }

  const regionCode = String(input.regionCode || 'US').trim().toUpperCase();
  const uflpaSector = String(input.uflpaSector || 'NONE').trim().toUpperCase();
  if (!VALID_UFLPA_SECTORS.has(uflpaSector)) {
    const err = new Error(`Invalid UFLPA high-priority sector: ${uflpaSector}`);
    err.status = 422;
    err.code = 'INVALID_UFLPA_SECTOR';
    throw err;
  }

  const bomComponents = Array.isArray(input.bomComponents) ? input.bomComponents : [];
  const normalizedBom = bomComponents.map((b, idx) => {
    const mineral = String(b.mineral || 'TIN').trim().toUpperCase();
    if (!MINERALS_CATALOG[mineral]) {
      const err = new Error(`Unknown mineral at bomComponents[${idx}]: ${mineral}`);
      err.status = 422;
      err.code = 'INVALID_MINERAL_CODE';
      throw err;
    }
    const compGrams = toBigIntInt(b.componentMassGrams ?? 100, `bomComponents[${idx}].componentMassGrams`);
    const minGrams = toBigIntInt(b.mineralMassGrams ?? 10, `bomComponents[${idx}].mineralMassGrams`);
    if (compGrams > 0n && minGrams > compGrams) {
      const err = new Error(`bomComponents[${idx}].mineralMassGrams exceeds componentMassGrams`);
      err.status = 400;
      err.code = 'MINERAL_EXCEEDS_COMPONENT_MASS';
      throw err;
    }
    return {
      partNumber: String(b.partNumber || `PART-${idx + 1}`).trim().toUpperCase(),
      supplierId: String(b.supplierId || '').trim(),
      mineral,
      componentMassGrams: compGrams.toString(),
      mineralMassGrams: minGrams.toString(),
    };
  });

  const product = {
    id: input.id || randomId('prod'),
    sku,
    name: String(input.name || sku).trim(),
    regionCode,
    regime: String(input.regime || (regionCode === 'EU' ? 'EU_2017_821' : 'SEC_FORM_SD')).toUpperCase(),
    uflpaSector,
    inScope3TG: input.inScope3TG !== false,
    inScopeExtended: Boolean(input.inScopeExtended),
    minCoverageBps: Number(input.minCoverageBps ?? 9000),
    bomComponents: normalizedBom,
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
  };

  state.products.push(product);
  appendAudit(state, {
    action: 'product.registered',
    actor,
    regionCode,
    targetId: product.id,
    details: { sku, regionCode, uflpaSector, bomLines: normalizedBom.length },
  });
  return product;
}

function registerSupplier(state, actor, input) {
  assertNotAuditFrozen(state);
  if (!Array.isArray(state.suppliers)) state.suppliers = [];

  const supplierCode = String(input.supplierCode || '').trim().toUpperCase();
  if (!supplierCode) {
    const err = new Error('supplierCode is required');
    err.status = 400;
    err.code = 'MISSING_SUPPLIER_CODE';
    throw err;
  }
  if (state.suppliers.some((s) => s.supplierCode === supplierCode)) {
    const err = new Error(`Supplier code already exists: ${supplierCode}`);
    err.status = 409;
    err.code = 'DUPLICATE_SUPPLIER_CODE';
    throw err;
  }

  const duns = String(input.duns || '').replace(/[-\s]/g, '');
  if (!DUNS_REGEX.test(duns)) {
    const err = new Error(`Invalid 9-digit DUNS number: ${input.duns}`);
    err.status = 422;
    err.code = 'INVALID_DUNS_FORMAT';
    throw err;
  }

  const regionCode = String(input.regionCode || 'US').trim().toUpperCase();
  const countryCode = String(input.countryCode || (regionCode === 'EU' ? 'DE' : 'US')).trim().toUpperCase();
  const uflpaSector = String(input.uflpaSector || 'NONE').trim().toUpperCase();
  if (!VALID_UFLPA_SECTORS.has(uflpaSector)) {
    const err = new Error(`Invalid UFLPA sector: ${uflpaSector}`);
    err.status = 422;
    err.code = 'INVALID_UFLPA_SECTOR';
    throw err;
  }

  const supplier = {
    id: input.id || randomId('sup'),
    supplierCode,
    name: String(input.name || supplierCode).trim(),
    duns,
    regionCode,
    countryCode,
    tier: Number(input.tier || 1),
    contactEmail: String(input.contactEmail || 'compliance@supplier.example').trim(),
    inScopeMinerals: Array.isArray(input.inScopeMinerals) && input.inScopeMinerals.length > 0
      ? input.inScopeMinerals.map((m) => String(m).toUpperCase())
      : ['TIN', 'TANTALUM', 'TUNGSTEN', 'GOLD'],
    uflpaSector,
    active: input.active !== false,
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
  };

  state.suppliers.push(supplier);
  appendAudit(state, {
    action: 'supplier.registered',
    actor,
    regionCode,
    targetId: supplier.id,
    details: { supplierCode, duns, regionCode, countryCode, uflpaSector },
  });
  return supplier;
}

function registerSmelter(state, actor, input) {
  assertNotAuditFrozen(state);
  if (!Array.isArray(state.smelters)) state.smelters = [];

  const cid = validateSmelterCid(input.cid);
  if (state.smelters.some((s) => s.cid === cid)) {
    const err = new Error(`Smelter CID already exists: ${cid}`);
    err.status = 409;
    err.code = 'DUPLICATE_SMELTER_CID';
    throw err;
  }

  const mineral = String(input.mineral || 'TIN').trim().toUpperCase();
  if (!MINERALS_CATALOG[mineral]) {
    const err = new Error(`Unknown mineral: ${mineral}`);
    err.status = 422;
    err.code = 'INVALID_MINERAL_CODE';
    throw err;
  }

  const rmapStatus = String(input.rmapStatus || 'OUTREACH_REQUIRED').trim().toUpperCase();
  if (!VALID_RMAP_STATUSES.has(rmapStatus)) {
    const err = new Error(`Invalid RMAP status: ${rmapStatus}`);
    err.status = 422;
    err.code = 'INVALID_RMAP_STATUS';
    throw err;
  }

  const countryCode = String(input.countryCode || 'US').trim().toUpperCase();
  const smelter = {
    id: input.id || randomId('sm'),
    cid,
    name: String(input.name || cid).trim(),
    mineral,
    countryCode,
    rmapStatus,
    coveredCountry: isCoveredCountry(countryCode),
    cahraArea: isCahraCountry(countryCode),
    uflpaPresumption: rmapStatus === 'UFLPA_ENTITY_LIST' || isUflpaPresumptionRegion(countryCode),
    auditCycleDate: input.auditCycleDate || null,
    status: 'PENDING_VERIFICATION',
    verifiedBy: null,
    verifiedAt: null,
    certificate: null,
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
  };

  state.smelters.push(smelter);
  appendAudit(state, {
    action: 'smelter.registered',
    actor,
    targetId: smelter.id,
    details: { cid, mineral, countryCode, rmapStatus, uflpaPresumption: smelter.uflpaPresumption },
  });
  return smelter;
}

function certifySmelter(state, actor, smelterIdOrCid, input = {}) {
  assertNotAuditFrozen(state);
  const sm = (state.smelters || []).find((s) => s.id === smelterIdOrCid || s.cid === String(smelterIdOrCid).toUpperCase());
  if (!sm) {
    const err = new Error('Smelter not found');
    err.status = 404;
    err.code = 'SMELTER_NOT_FOUND';
    throw err;
  }
  if (sm.createdById && sm.createdById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: smelter creator cannot self-certify RCOI status');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  if (input.rmapStatus) {
    const nextStatus = String(input.rmapStatus).trim().toUpperCase();
    if (!VALID_RMAP_STATUSES.has(nextStatus)) {
      const err = new Error(`Invalid RMAP status: ${nextStatus}`);
      err.status = 422;
      err.code = 'INVALID_RMAP_STATUS';
      throw err;
    }
    sm.rmapStatus = nextStatus;
    sm.uflpaPresumption = nextStatus === 'UFLPA_ENTITY_LIST' || isUflpaPresumptionRegion(sm.countryCode);
  }

  sm.status = 'VERIFIED';
  sm.verifiedBy = actorLabel(actor);
  sm.verifiedAt = new Date().toISOString();
  sm.certificate = signCertificate(state, 'CFSM1', {
    smelterId: sm.id,
    cid: sm.cid,
    name: sm.name,
    mineral: sm.mineral,
    countryCode: sm.countryCode,
    rmapStatus: sm.rmapStatus,
    coveredCountry: sm.coveredCountry,
    uflpaPresumption: sm.uflpaPresumption,
    verifiedBy: sm.verifiedBy,
  });

  appendAudit(state, {
    action: 'smelter.certified',
    actor,
    targetId: sm.id,
    details: { cid: sm.cid, rmapStatus: sm.rmapStatus, certPrefix: 'CFSM1' },
  });
  return sm;
}

function submitDeclaration(state, actor, input) {
  assertNotAuditFrozen(state);
  if (!Array.isArray(state.declarations)) state.declarations = [];

  const supplier = (state.suppliers || []).find(
    (s) => s.id === input.supplierId || s.supplierCode === String(input.supplierCode || '').toUpperCase()
  );
  if (!supplier) {
    const err = new Error('Supplier not found');
    err.status = 404;
    err.code = 'SUPPLIER_NOT_FOUND';
    throw err;
  }

  const reportingYear = Number(input.reportingYear || 2026);
  if (!Number.isInteger(reportingYear) || reportingYear < 2014 || reportingYear > 2100) {
    const err = new Error('Invalid reportingYear');
    err.status = 400;
    err.code = 'INVALID_REPORTING_YEAR';
    throw err;
  }
  assertYearNotLocked(state, reportingYear);

  const templateType = String(input.templateType || 'CMRT').trim().toUpperCase();
  const templateVersion = String(input.templateVersion || (templateType === 'EMRT' ? '1.3' : '6.4')).trim();
  const revision = Number(input.revision ?? 1);

  const dup = state.declarations.find(
    (d) =>
      d.supplierId === supplier.id &&
      Number(d.reportingYear) === reportingYear &&
      d.templateType === templateType &&
      Number(d.revision) === revision
  );
  if (dup) {
    const err = new Error(
      `Duplicate ${templateType} declaration for supplier ${supplier.supplierCode} year ${reportingYear} rev ${revision}`
    );
    err.status = 409;
    err.code = 'DUPLICATE_DECLARATION';
    throw err;
  }

  const smelterCids = Array.isArray(input.smelterCids)
    ? [...new Set(input.smelterCids.map((c) => String(c || '').trim().toUpperCase()).filter(Boolean))]
    : [];
  const originCountries = Array.isArray(input.originCountries)
    ? [...new Set(input.originCountries.map((c) => String(c || '').trim().toUpperCase()).filter(Boolean))]
    : [];

  const recycledBps = Number(toBigIntInt(input.recycledBps ?? 0, 'recycledBps'));
  const draft = {
    id: input.id || randomId('decl'),
    supplierId: supplier.id,
    supplierCode: supplier.supplierCode,
    supplierName: supplier.name,
    regionCode: supplier.regionCode,
    reportingYear,
    templateType,
    templateVersion,
    revision,
    scope: String(input.scope || 'COMPANY_WIDE').toUpperCase(),
    containsInScopeMinerals: input.containsInScopeMinerals !== false,
    drcCoveredCountrySourcing: Boolean(input.drcCoveredCountrySourcing) || originCountries.some(isCoveredCountry),
    recycledBps,
    recycledChainOfCustodyRef: input.recycledChainOfCustodyRef || null,
    originCountries,
    smelterCids,
    signatoryName: String(input.signatoryName || '').trim(),
    signatoryTitle: String(input.signatoryTitle || 'Compliance Officer').trim(),
    submittedVia: input.submittedVia || 'API',
    status: 'SUBMITTED',
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
  };

  const lint = lintDeclaration(draft, state.smelters || [], state.caps || []);
  draft.lintResult = lint;
  draft.uflpaRiskDetected = lint.issues.some((i) => i.code === 'UFLPA_FORCED_LABOR_HIT');
  draft.sanctionedSmelterDetected = lint.issues.some((i) => i.code === 'SANCTIONED_SMELTER_HIT');
  draft.nonConformantCount = smelterCids.filter((cid) => {
    const sm = (state.smelters || []).find((x) => x.cid === cid);
    return sm && sm.rmapStatus === 'NON_CONFORMANT';
  }).length;

  state.declarations.push(draft);
  appendAudit(state, {
    action: 'declaration.submitted',
    actor,
    regionCode: supplier.regionCode,
    targetId: draft.id,
    details: {
      supplierCode: supplier.supplierCode,
      reportingYear,
      templateType,
      templateVersion,
      smelterCount: smelterCids.length,
      lintPassed: lint.passed,
      uflpaRiskDetected: draft.uflpaRiskDetected,
      sanctionedSmelterDetected: draft.sanctionedSmelterDetected,
    },
  });
  return draft;
}

function certifyDeclaration(state, actor, declarationId) {
  assertNotAuditFrozen(state);
  const decl = (state.declarations || []).find((d) => d.id === declarationId);
  if (!decl) {
    const err = new Error('Declaration not found');
    err.status = 404;
    err.code = 'DECLARATION_NOT_FOUND';
    throw err;
  }
  assertYearNotLocked(state, decl.reportingYear);

  if (decl.createdById && decl.createdById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: declaration submitter cannot self-certify acceptance');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  // Re-evaluate lint against latest smelter registry & active CAPs
  const lint = lintDeclaration(decl, state.smelters || [], state.caps || []);
  decl.lintResult = lint;
  decl.uflpaRiskDetected = lint.issues.some((i) => i.code === 'UFLPA_FORCED_LABOR_HIT');
  decl.sanctionedSmelterDetected = lint.issues.some((i) => i.code === 'SANCTIONED_SMELTER_HIT');

  if (decl.uflpaRiskDetected || decl.sanctionedSmelterDetected) {
    const err = new Error('Cannot certify declaration containing UFLPA Forced-Labor or OFAC-Sanctioned smelter hits');
    err.status = 409;
    err.code = 'HIGH_RISK_SMELTER_BLOCKED';
    err.details = lint.issues.filter((i) => i.severity === 'CRITICAL');
    throw err;
  }

  if (!lint.passed) {
    const err = new Error('Cannot certify declaration with unresolved lint errors');
    err.status = 409;
    err.code = 'DECLARATION_LINT_BLOCKED';
    err.details = lint.issues;
    throw err;
  }

  decl.status = 'CERTIFIED';
  decl.certifiedBy = actorLabel(actor);
  decl.certifiedAt = new Date().toISOString();
  decl.certificate = signCertificate(state, 'CFCM1', {
    declarationId: decl.id,
    supplierId: decl.supplierId,
    supplierCode: decl.supplierCode,
    reportingYear: decl.reportingYear,
    templateType: decl.templateType,
    templateVersion: decl.templateVersion,
    smelterCount: decl.smelterCids.length,
    recycledBps: decl.recycledBps,
    drcCoveredCountrySourcing: decl.drcCoveredCountrySourcing,
    certifiedBy: decl.certifiedBy,
  });

  appendAudit(state, {
    action: 'declaration.certified',
    actor,
    regionCode: decl.regionCode,
    targetId: decl.id,
    details: { supplierCode: decl.supplierCode, reportingYear: decl.reportingYear, certPrefix: 'CFCM1' },
  });
  return decl;
}

function createSmelterCap(state, actor, input) {
  assertNotAuditFrozen(state);
  if (!Array.isArray(state.caps)) state.caps = [];

  const supplier = (state.suppliers || []).find((s) => s.id === input.supplierId);
  if (!supplier) {
    const err = new Error('Supplier not found');
    err.status = 404;
    err.code = 'SUPPLIER_NOT_FOUND';
    throw err;
  }

  const smelterCid = validateSmelterCid(input.smelterCid);
  const smelter = (state.smelters || []).find((s) => s.cid === smelterCid);
  if (!smelter) {
    const err = new Error(`Smelter ${smelterCid} not found in registry`);
    err.status = 404;
    err.code = 'SMELTER_NOT_FOUND';
    throw err;
  }

  const now = Date.now();
  const dueDays = Number(input.dueDays || 90);
  const dueDate = input.dueDate || new Date(now + dueDays * 86400000).toISOString().slice(0, 10);

  const cap = {
    id: input.id || randomId('cap'),
    supplierId: supplier.id,
    supplierCode: supplier.supplierCode,
    regionCode: supplier.regionCode,
    smelterCid,
    smelterName: smelter.name,
    replacementCid: input.replacementCid ? validateSmelterCid(input.replacementCid) : null,
    actionPlan: String(input.actionPlan || 'Transition off non-conformant smelter within 90 days per OECD Step 3').trim(),
    dueDate,
    status: 'OPEN',
    evidenceRef: input.evidenceRef || null,
    verifiedBy: null,
    verifiedAt: null,
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date(now).toISOString(),
  };

  state.caps.push(cap);
  appendAudit(state, {
    action: 'cap.created',
    actor,
    regionCode: supplier.regionCode,
    targetId: cap.id,
    details: { supplierCode: supplier.supplierCode, smelterCid, dueDate },
  });
  return cap;
}

function verifyCapClosure(state, actor, capId, input = {}) {
  assertNotAuditFrozen(state);
  const cap = (state.caps || []).find((c) => c.id === capId);
  if (!cap) {
    const err = new Error('Corrective Action Plan not found');
    err.status = 404;
    err.code = 'CAP_NOT_FOUND';
    throw err;
  }
  if (cap.createdById && cap.createdById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: CAP creator cannot self-verify smelter removal closure');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const replacementCid = input.replacementCid ? validateSmelterCid(input.replacementCid) : cap.replacementCid;
  if (replacementCid) {
    const repl = (state.smelters || []).find((s) => s.cid === replacementCid);
    if (!repl || repl.rmapStatus !== 'RMAP_CONFORMANT') {
      const err = new Error(`Replacement smelter ${replacementCid} must be RMAP_CONFORMANT`);
      err.status = 422;
      err.code = 'INVALID_REPLACEMENT_SMELTER';
      throw err;
    }
    cap.replacementCid = replacementCid;
  }

  if (!input.evidenceRef && !cap.evidenceRef) {
    const err = new Error('Removal verification evidence reference is required to close CAP');
    err.status = 422;
    err.code = 'MISSING_CAP_EVIDENCE';
    throw err;
  }

  cap.evidenceRef = String(input.evidenceRef || cap.evidenceRef).trim();
  cap.status = 'VERIFIED_CLOSED';
  cap.verifiedBy = actorLabel(actor);
  cap.verifiedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'cap.verified_closed',
    actor,
    regionCode: cap.regionCode,
    targetId: cap.id,
    details: { smelterCid: cap.smelterCid, replacementCid: cap.replacementCid, evidenceRef: cap.evidenceRef },
  });
  return cap;
}

module.exports = {
  assertNotAuditFrozen,
  assertYearNotLocked,
  registerProduct,
  registerSupplier,
  registerSmelter,
  certifySmelter,
  submitDeclaration,
  certifyDeclaration,
  createSmelterCap,
  verifyCapClosure,
};
