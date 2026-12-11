'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  actorLabel,
  actorIdentity,
  signCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  appendAudit,
  canAccessMemberState,
  ensureSigningKeys,
} = require('./security');
const {
  ESPR_PRODUCT_GROUPS,
  VALID_COMPANY_SIZES,
  validateEori,
  validateGtin14,
  buildGs1DigitalLink,
  buildEuRegistryUri,
  generateGs1QrSvg,
  calculateRepairabilityIndex,
  evaluateCircularityAndSoc,
  evaluateUnsoldGoodsDisposal,
  compileUnsoldGoodsDisclosure,
} = require('./espr-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

const NON_WAIVABLE_CODES = new Set([
  'BANNED_SUBSTANCE_EXCEEDED',
  'ANNEX_VII_DESTRUCTION_BAN_VIOLATION',
  'MISSING_GTIN14_OR_URI',
  'INVALID_GTIN14_CHECKSUM',
]);

function assertNotFrozen(state) {
  if (state.governance?.globalFreeze?.active) {
    const err = new Error(
      `Global ESPR regulatory freeze is active: ${state.governance.globalFreeze.reason || 'Market surveillance audit hold'}`
    );
    err.status = 423;
    err.code = 'GLOBAL_REGULATORY_FREEZE_ACTIVE';
    throw err;
  }
}

function assertPeriodNotLocked(state, operatorId, reportingYear) {
  const year = Number(reportingYear) || 2026;
  const locked = (state.disclosures || []).find(
    (d) => d.operatorId === operatorId && Number(d.reportingYear) === year && d.status === 'CERTIFIED_LOCKED'
  );
  if (locked) {
    const err = new Error(
      `Art. 24 reporting period ${year} for operator ${operatorId} is sealed & locked (${locked.id})`
    );
    err.status = 423;
    err.code = 'REPORTING_PERIOD_LOCKED';
    throw err;
  }
}

function getOperatorOrThrow(state, operatorId) {
  const op = (state.operators || []).find((o) => o.id === operatorId);
  if (!op) {
    const err = new Error(`Economic operator not found: ${operatorId}`);
    err.status = 404;
    err.code = 'OPERATOR_NOT_FOUND';
    throw err;
  }
  return op;
}

function getProductOrThrow(state, productId) {
  const prod = (state.products || []).find((p) => p.id === productId);
  if (!prod) {
    const err = new Error(`Product SKU not found: ${productId}`);
    err.status = 404;
    err.code = 'PRODUCT_NOT_FOUND';
    throw err;
  }
  return prod;
}

function registerOperator(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.operators)) state.operators = [];
  const eoriCheck = validateEori(input.eori);
  if (!eoriCheck.valid) {
    const err = new Error(eoriCheck.reason);
    err.status = 400;
    err.code = eoriCheck.code;
    throw err;
  }
  if (!canAccessMemberState(actor, eoriCheck.memberState)) {
    const err = new Error(`Actor scope forbids registering operator in member state ${eoriCheck.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  if (state.operators.some((o) => o.eori === eoriCheck.eori)) {
    const err = new Error(`Operator with EORI ${eoriCheck.eori} already exists`);
    err.status = 409;
    err.code = 'DUPLICATE_OPERATOR_EORI';
    throw err;
  }
  const companySize = String(input.companySize || 'LARGE').trim().toUpperCase();
  if (!VALID_COMPANY_SIZES.has(companySize)) {
    const err = new Error(`Invalid companySize: ${input.companySize}`);
    err.status = 400;
    err.code = 'INVALID_COMPANY_SIZE';
    throw err;
  }
  const op = {
    id: input.id || randomId('op'),
    legalName: String(input.legalName || 'EU Economic Operator').trim(),
    eori: eoriCheck.eori,
    memberState: eoriCheck.memberState,
    operatorRole: String(input.operatorRole || 'MANUFACTURER').trim().toUpperCase(),
    companySize,
    gln: input.gln ? String(input.gln).trim() : null,
    contactEmail: String(input.contactEmail || 'compliance@operator.eu').trim(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.operators.push(op);
  appendAudit(state, {
    action: 'operator.registered',
    actor,
    memberState: op.memberState,
    targetId: op.id,
    details: { legalName: op.legalName, eori: op.eori, companySize: op.companySize },
  });
  return op;
}

function registerProduct(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.products)) state.products = [];
  const op = getOperatorOrThrow(state, input.operatorId);
  if (!canAccessMemberState(actor, op.memberState)) {
    const err = new Error(`Actor scope forbids registering product in member state ${op.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  const gtinCheck = validateGtin14(input.gtin14);
  if (!gtinCheck.valid) {
    const err = new Error(gtinCheck.reason);
    err.status = 400;
    err.code = gtinCheck.code;
    throw err;
  }
  const groupCode = String(input.productGroup || 'TEXTILES_APPAREL').trim().toUpperCase();
  const groupSpec = ESPR_PRODUCT_GROUPS[groupCode];
  if (!groupSpec) {
    const err = new Error(`Unsupported ESPR product group: ${input.productGroup}`);
    err.status = 400;
    err.code = 'INVALID_ESPR_PRODUCT_GROUP';
    throw err;
  }
  if (state.products.some((p) => p.gtin14 === gtinCheck.gtin)) {
    const err = new Error(`Product SKU with GTIN-14 ${gtinCheck.gtin} already exists`);
    err.status = 409;
    err.code = 'DUPLICATE_PRODUCT_GTIN14';
    throw err;
  }

  const product = {
    id: input.id || randomId('prod'),
    operatorId: op.id,
    memberState: op.memberState,
    sku: String(input.sku || `SKU-${gtinCheck.gtin.slice(-6)}`).trim(),
    name: String(input.name || 'ESPR Regulated Product').trim(),
    brand: String(input.brand || op.legalName).trim(),
    productGroup: groupCode,
    gtin14: gtinCheck.gtin,
    defaultGranularity: String(input.defaultGranularity || groupSpec.defaultGranularity).trim().toUpperCase(),
    countryOfOrigin: String(input.countryOfOrigin || op.memberState).trim().toUpperCase(),
    careAndEndOfLifeInstructions: String(
      input.careAndEndOfLifeInstructions ||
        'Wash cold 30C; repair via authorized EU service center; return to certified circular take-back point.'
    ).trim(),
    disassemblyGuide: String(
      input.disassemblyGuide ||
        'Standard Torx T5 fasteners; modular sub-assemblies; zero permanent structural adhesives; see Annex repair schematics.'
    ).trim(),
    sparePartsCatalog: Array.isArray(input.sparePartsCatalog) ? input.sparePartsCatalog : [],
    supplierUnitCostEurCents: input.supplierUnitCostEurCents !== undefined ? String(input.supplierUnitCostEurCents) : null,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.products.push(product);
  appendAudit(state, {
    action: 'product.registered',
    actor,
    memberState: product.memberState,
    targetId: product.id,
    details: { sku: product.sku, gtin14: product.gtin14, productGroup: product.productGroup },
  });
  return product;
}

function submitAssessment(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.assessments)) state.assessments = [];
  const product = getProductOrThrow(state, input.productId);
  if (!canAccessMemberState(actor, product.memberState)) {
    const err = new Error(`Actor scope forbids assessment in member state ${product.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }

  const repairability = calculateRepairabilityIndex({
    productGroup: product.productGroup,
    documentationHundredths: input.documentationHundredths,
    disassemblyHundredths: input.disassemblyHundredths,
    sparePartsAvailabilityHundredths: input.sparePartsAvailabilityHundredths,
    sparePartsPriceRatioHundredths: input.sparePartsPriceRatioHundredths,
    productPriceEurCents: input.productPriceEurCents,
    sparePartsBasketEurCents: input.sparePartsBasketEurCents,
    durabilityReliabilityHundredths: input.durabilityReliabilityHundredths,
    sparePartsCommitmentYears: input.sparePartsCommitmentYears,
    softwareUpdateYears: input.softwareUpdateYears,
  });

  const circularity = evaluateCircularityAndSoc({
    productGroup: product.productGroup,
    materials: input.materials,
    substances: input.substances || [],
    cradleToGateGramsCo2e: input.cradleToGateGramsCo2e ?? 0,
    waterLiters: input.waterLiters ?? 0,
  });

  const violations = [...repairability.violations, ...circularity.violations];
  const assessment = {
    id: input.id || randomId('asm'),
    productId: product.id,
    operatorId: product.operatorId,
    memberState: product.memberState,
    productGroup: product.productGroup,
    reportingYear: Number(input.reportingYear) || 2026,
    repairability,
    circularity,
    compliant: violations.length === 0,
    hasNonWaivableViolation: violations.some((v) => v.nonWaivable),
    violations,
    evidenceVaultDocId: input.evidenceVaultDocId || null,
    status: 'SUBMITTED',
    createdBy: actorLabel(actor),
    createdByIdentity: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    verifiedBy: null,
    verifiedAt: null,
    certificate: null,
  };

  state.assessments.push(assessment);
  appendAudit(state, {
    action: 'assessment.submitted',
    actor,
    memberState: assessment.memberState,
    targetId: assessment.id,
    details: {
      productId: product.id,
      indexDisplay: repairability.indexDisplay,
      grade: repairability.grade,
      recycledContentBps: circularity.recycledContentBps,
      violationCount: violations.length,
    },
  });
  return assessment;
}

function verifyAssessment(state, actor, assessmentId, input = {}) {
  assertNotFrozen(state);
  const asm = (state.assessments || []).find((a) => a.id === assessmentId);
  if (!asm) {
    const err = new Error(`Assessment not found: ${assessmentId}`);
    err.status = 404;
    err.code = 'ASSESSMENT_NOT_FOUND';
    throw err;
  }
  if (!canAccessMemberState(actor, asm.memberState)) {
    const err = new Error(`Actor scope forbids verifying assessment in member state ${asm.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  if (asm.status === 'VERIFIED') {
    const err = new Error('Assessment is already verified and sealed');
    err.status = 409;
    err.code = 'ASSESSMENT_ALREADY_VERIFIED';
    throw err;
  }
  if (asm.createdByIdentity === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: assessment creator cannot self-verify');
    err.status = 409;
    err.code = 'SELF_VERIFICATION_FORBIDDEN';
    throw err;
  }
  if (asm.hasNonWaivableViolation) {
    const err = new Error('Cannot verify ecodesign assessment with non-waivable banned substance violations');
    err.status = 422;
    err.code = 'NON_WAIVABLE_VIOLATION_PRESENT';
    throw err;
  }

  asm.status = 'VERIFIED';
  asm.verifiedBy = actorLabel(actor);
  asm.verifiedAt = new Date().toISOString();
  asm.verifierNotes = String(input.notes || 'Verified against EU ESPR 2024/1781 Annex I & French/EU Repairability methodology').trim();
  asm.certificate = signCertificate(state, 'DPPR1', {
    assessmentId: asm.id,
    productId: asm.productId,
    operatorId: asm.operatorId,
    productGroup: asm.productGroup,
    indexHundredths: asm.repairability.indexHundredths,
    grade: asm.repairability.grade,
    recycledContentBps: asm.circularity.recycledContentBps,
    cradleToGateGramsCo2e: asm.circularity.cradleToGateGramsCo2e,
    verifiedBy: asm.verifiedBy,
    contentHash: sha256Hex(canonicalJson({ repairability: asm.repairability, circularity: asm.circularity })),
  });

  appendAudit(state, {
    action: 'assessment.verified',
    actor,
    memberState: asm.memberState,
    targetId: asm.id,
    details: { kid: asm.certificate.kid, grade: asm.repairability.grade },
  });
  return asm;
}

function draftPassport(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.passports)) state.passports = [];
  const product = getProductOrThrow(state, input.productId);
  const op = getOperatorOrThrow(state, product.operatorId);
  if (!canAccessMemberState(actor, product.memberState)) {
    const err = new Error(`Actor scope forbids drafting passport in member state ${product.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }

  const assessment = (state.assessments || []).find((a) => a.id === input.assessmentId && a.productId === product.id);
  if (!assessment) {
    const err = new Error(`Valid assessment for product ${product.id} is required before drafting a DPP`);
    err.status = 400;
    err.code = 'ASSESSMENT_REQUIRED_FOR_DPP';
    throw err;
  }

  const granularity = String(input.granularity || product.defaultGranularity).trim().toUpperCase();
  const gs1 = buildGs1DigitalLink({
    gtin14: product.gtin14,
    granularity,
    batchNumber: input.batchNumber,
    serialNumber: input.serialNumber,
    resolverBase: input.resolverBase || 'https://id.dppforge.eu',
  });

  if (state.passports.some((p) => p.digitalLinkUri === gs1.digitalLinkUri)) {
    const err = new Error(`Digital Product Passport already exists for GS1 Digital Link ${gs1.digitalLinkUri}`);
    err.status = 409;
    err.code = 'DUPLICATE_PASSPORT_URI';
    throw err;
  }

  const passportId = input.id || randomId('dpp');
  const reportingYear = Number(input.reportingYear) || assessment.reportingYear || 2026;
  const euRegistryUri = buildEuRegistryUri(op.memberState, reportingYear, `${passportId}:${gs1.digitalLinkUri}`);
  const qrSvg = generateGs1QrSvg(gs1.digitalLinkUri, {
    title: `EU ESPR DPP ${product.sku} (${gs1.gtin14})`,
  });

  const passport = {
    id: passportId,
    productId: product.id,
    operatorId: op.id,
    assessmentId: assessment.id,
    memberState: op.memberState,
    productGroup: product.productGroup,
    reportingYear,
    version: 1,
    granularity: gs1.granularity,
    gtin14: gs1.gtin14,
    batchNumber: gs1.batchNumber,
    serialNumber: gs1.serialNumber,
    digitalLinkUri: gs1.digitalLinkUri,
    euRegistryUri,
    qrSvg,
    backupServiceProvider: String(input.backupServiceProvider || 'EU-ESPR-Backup-Node-01').trim(),
    warrantyMonths: Number(input.warrantyMonths ?? 24),
    status: 'DRAFT',
    repairEvents: [],
    createdBy: actorLabel(actor),
    createdByIdentity: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    sealedBy: null,
    sealedAt: null,
    certificate: null,
  };

  state.passports.push(passport);
  appendAudit(state, {
    action: 'passport.drafted',
    actor,
    memberState: passport.memberState,
    targetId: passport.id,
    details: {
      gtin14: passport.gtin14,
      granularity: passport.granularity,
      digitalLinkUri: passport.digitalLinkUri,
      euRegistryUri: passport.euRegistryUri,
    },
  });
  return passport;
}

function updateDraftPassport(state, actor, passportId, patch) {
  assertNotFrozen(state);
  const dpp = (state.passports || []).find((p) => p.id === passportId);
  if (!dpp) {
    const err = new Error(`Passport not found: ${passportId}`);
    err.status = 404;
    err.code = 'PASSPORT_NOT_FOUND';
    throw err;
  }
  if (!canAccessMemberState(actor, dpp.memberState)) {
    const err = new Error(`Actor scope forbids modifying passport in member state ${dpp.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  if (dpp.status === 'SEALED') {
    const err = new Error(`Passport ${dpp.id} is cryptographically sealed and immutable (ESPR Art. 10)`);
    err.status = 423;
    err.code = 'PASSPORT_SEALED_IMMUTABLE';
    throw err;
  }
  if (patch.warrantyMonths !== undefined) dpp.warrantyMonths = Number(patch.warrantyMonths);
  if (patch.backupServiceProvider) dpp.backupServiceProvider = String(patch.backupServiceProvider).trim();
  dpp.updatedAt = new Date().toISOString();
  appendAudit(state, {
    action: 'passport.updated',
    actor,
    memberState: dpp.memberState,
    targetId: dpp.id,
    details: { warrantyMonths: dpp.warrantyMonths, backupServiceProvider: dpp.backupServiceProvider },
  });
  return dpp;
}

function sealPassport(state, actor, passportId) {
  assertNotFrozen(state);
  const dpp = (state.passports || []).find((p) => p.id === passportId);
  if (!dpp) {
    const err = new Error(`Passport not found: ${passportId}`);
    err.status = 404;
    err.code = 'PASSPORT_NOT_FOUND';
    throw err;
  }
  if (!canAccessMemberState(actor, dpp.memberState)) {
    const err = new Error(`Actor scope forbids sealing passport in member state ${dpp.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  if (dpp.status === 'SEALED') {
    const err = new Error('Passport is already sealed');
    err.status = 409;
    err.code = 'PASSPORT_ALREADY_SEALED';
    throw err;
  }
  if (dpp.createdByIdentity === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: passport drafter cannot self-seal');
    err.status = 409;
    err.code = 'SELF_SEALING_FORBIDDEN';
    throw err;
  }
  const asm = (state.assessments || []).find((a) => a.id === dpp.assessmentId);
  if (!asm || asm.status !== 'VERIFIED') {
    const err = new Error('Underlying ecodesign assessment must be VERIFIED (DPPR1) before sealing DPP');
    err.status = 409;
    err.code = 'ASSESSMENT_NOT_VERIFIED';
    throw err;
  }

  dpp.status = 'SEALED';
  dpp.sealedBy = actorLabel(actor);
  dpp.sealedAt = new Date().toISOString();
  dpp.certificate = signCertificate(state, 'DPPP1', {
    passportId: dpp.id,
    euRegistryUri: dpp.euRegistryUri,
    digitalLinkUri: dpp.digitalLinkUri,
    gtin14: dpp.gtin14,
    granularity: dpp.granularity,
    productId: dpp.productId,
    operatorId: dpp.operatorId,
    assessmentId: dpp.assessmentId,
    repairabilityGrade: asm.repairability.grade,
    repairabilityIndex: asm.repairability.indexHundredths,
    sealedBy: dpp.sealedBy,
    qrSha256: sha256Hex(dpp.qrSvg),
  });

  appendAudit(state, {
    action: 'passport.sealed',
    actor,
    memberState: dpp.memberState,
    targetId: dpp.id,
    details: { kid: dpp.certificate.kid, euRegistryUri: dpp.euRegistryUri },
  });
  return dpp;
}

function recordRepairEvent(state, actor, passportId, input) {
  assertNotFrozen(state);
  const dpp = (state.passports || []).find((p) => p.id === passportId);
  if (!dpp) {
    const err = new Error(`Passport not found: ${passportId}`);
    err.status = 404;
    err.code = 'PASSPORT_NOT_FOUND';
    throw err;
  }
  if (actor.role !== 'PORTAL_REPAIRER' && !canAccessMemberState(actor, dpp.memberState)) {
    const err = new Error(`Actor scope forbids logging repair event in member state ${dpp.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  if (!Array.isArray(dpp.repairEvents)) dpp.repairEvents = [];
  const evt = {
    id: randomId('rep'),
    passportId: dpp.id,
    eventType: String(input.eventType || 'REPAIR').trim().toUpperCase(),
    repairerName: String(input.repairerName || actorLabel(actor)).trim(),
    partsReplaced: Array.isArray(input.partsReplaced) ? input.partsReplaced.map(String) : [],
    summary: String(input.summary || 'Component repaired per ESPR disassembly manual').trim(),
    performedAt: input.performedAt || new Date().toISOString(),
    recordedBy: actorLabel(actor),
  };
  dpp.repairEvents.push(evt);
  appendAudit(state, {
    action: 'passport.repair_event_recorded',
    actor,
    memberState: dpp.memberState,
    targetId: dpp.id,
    details: { repairEventId: evt.id, eventType: evt.eventType, partsCount: evt.partsReplaced.length },
  });
  return evt;
}

/**
 * ESPR Art. 9 & Art. 10 Need-to-Know 3-Tier JSON-LD Digital Product Passport Projection
 * Tiers: PUBLIC | REPAIRER_RECYCLER | AUTHORITY_CUSTOMS
 */
function projectPassportView(state, passportId, tier = 'PUBLIC') {
  const dpp = (state.passports || []).find((p) => p.id === passportId);
  if (!dpp) {
    const err = new Error(`Passport not found: ${passportId}`);
    err.status = 404;
    err.code = 'PASSPORT_NOT_FOUND';
    throw err;
  }
  const product = getProductOrThrow(state, dpp.productId);
  const operator = getOperatorOrThrow(state, dpp.operatorId);
  const asm = (state.assessments || []).find((a) => a.id === dpp.assessmentId);
  const normalizedTier = String(tier || 'PUBLIC').trim().toUpperCase();

  const publicJsonLd = {
    '@context': [
      'https://www.w3.org/2018/credentials/v1',
      'https://ec.europa.eu/espr/2024-1781/dpp-context.jsonld',
      'https://gs1.org/voc/',
    ],
    '@type': 'DigitalProductPassport',
    '@id': dpp.digitalLinkUri,
    accessTier: normalizedTier,
    passportId: dpp.id,
    status: dpp.status,
    granularity: dpp.granularity,
    gtin14: dpp.gtin14,
    batchNumber: dpp.batchNumber,
    serialNumber: dpp.serialNumber,
    product: {
      sku: product.sku,
      name: product.name,
      brand: product.brand,
      productGroup: product.productGroup,
      countryOfOrigin: product.countryOfOrigin,
      warrantyMonths: dpp.warrantyMonths,
      careAndEndOfLifeInstructions: product.careAndEndOfLifeInstructions,
    },
    ecodesignPerformance: asm
      ? {
          repairabilityIndex: asm.repairability.indexDisplay,
          repairabilityGrade: asm.repairability.grade,
          repairabilityColorHex: asm.repairability.colorHex,
          sparePartsCommitmentYears: asm.repairability.sparePartsCommitmentYears,
          softwareUpdateYears: asm.repairability.softwareUpdateYears,
          recycledContentPct: asm.circularity.recycledContentPct,
          recyclabilityRatePct: asm.circularity.recyclabilityRatePct,
          cradleToGateKgCo2e: asm.circularity.cradleToGateKgCo2e,
          totalMassGrams: asm.circularity.totalMassGrams,
        }
      : null,
    substancesOfConcernPublicDisclosure: asm
      ? asm.circularity.substances
          .filter((s) => s.requiresPassportDisclosure)
          .map((s) => ({
            casNumber: s.casNumber,
            name: s.name,
            componentName: s.componentName,
            regulation: s.regulation,
          }))
      : [],
    lifecycleRepairCount: (dpp.repairEvents || []).length,
  };

  if (normalizedTier === 'PUBLIC') {
    return publicJsonLd;
  }

  const repairerView = {
    ...publicJsonLd,
    technicalRepairData: {
      disassemblyGuide: product.disassemblyGuide,
      sparePartsCatalog: product.sparePartsCatalog,
      materialComposition: asm ? asm.circularity.materials : [],
      repairHistory: dpp.repairEvents || [],
    },
  };

  if (normalizedTier === 'REPAIRER_RECYCLER') {
    return repairerView;
  }

  // AUTHORITY_CUSTOMS full dossier
  return {
    ...repairerView,
    regulatoryAuthorityData: {
      euRegistryUri: dpp.euRegistryUri,
      backupServiceProvider: dpp.backupServiceProvider,
      economicOperator: {
        id: operator.id,
        legalName: operator.legalName,
        eori: operator.eori,
        memberState: operator.memberState,
        companySize: operator.companySize,
        contactEmail: operator.contactEmail,
      },
      detailedSubstancesMeasurements: asm ? asm.circularity.substances : [],
      evidenceVaultDocId: asm ? asm.evidenceVaultDocId : null,
      assessmentCertificate: asm?.certificate || null,
      passportCertificate: dpp.certificate || null,
      sealedBy: dpp.sealedBy,
      sealedAt: dpp.sealedAt,
    },
  };
}

function recordUnsoldGoodsEvent(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.unsoldEvents)) state.unsoldEvents = [];
  const op = getOperatorOrThrow(state, input.operatorId);
  if (!canAccessMemberState(actor, op.memberState)) {
    const err = new Error(`Actor scope forbids logging unsold-goods event in member state ${op.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }

  const eventDate = String(input.eventDate || new Date().toISOString().slice(0, 10)).slice(0, 10);
  const reportingYear = Number(eventDate.slice(0, 4)) || 2026;
  assertPeriodNotLocked(state, op.id, reportingYear);

  let productGroup = input.productGroup;
  let productId = input.productId || null;
  if (productId) {
    const p = getProductOrThrow(state, productId);
    productGroup = p.productGroup;
  }

  const evalResult = evaluateUnsoldGoodsDisposal({
    companySize: op.companySize,
    productGroup: productGroup || 'TEXTILES_APPAREL',
    eventDate,
    units: input.units,
    unitMassGrams: input.unitMassGrams,
    unitFairValueEurCents: input.unitFairValueEurCents,
    treatmentOutcome: input.treatmentOutcome,
    derogationReason: input.derogationReason,
    evidenceVaultDocId: input.evidenceVaultDocId,
  });

  if (evalResult.prohibitedDestruction && !input.logAsComplianceIncident) {
    const err = new Error(
      `EU ESPR Art. 25(1) & Annex VII Prohibits Destruction of Unsold ${evalResult.productGroup} by ${op.companySize} Enterprise on ${evalResult.eventDate}`
    );
    err.status = 422;
    err.code = 'ANNEX_VII_DESTRUCTION_BAN_VIOLATION';
    err.details = evalResult;
    throw err;
  }

  if (evalResult.complianceStatus === 'PENDING_DEROGATION_EVIDENCE') {
    const err = new Error(
      `ESPR Art. 25(5) derogation (${evalResult.derogationReason}) requires an encrypted evidenceVaultDocId`
    );
    err.status = 422;
    err.code = 'DEROGATION_EVIDENCE_REQUIRED';
    throw err;
  }

  if (evalResult.evidenceVaultDocId) {
    const doc = (state.vault?.documents || []).find((d) => d.id === evalResult.evidenceVaultDocId && !d.shredded);
    if (!doc) {
      const err = new Error(`Referenced evidenceVaultDocId not found or shredded: ${evalResult.evidenceVaultDocId}`);
      err.status = 404;
      err.code = 'EVIDENCE_DOC_NOT_FOUND';
      throw err;
    }
  }

  const rec = {
    id: input.id || randomId('uns'),
    operatorId: op.id,
    productId,
    memberState: op.memberState,
    reportingYear,
    recipientPartner: String(input.recipientPartner || 'Circular Take-Back Network').trim(),
    notes: String(input.notes || '').trim(),
    ...evalResult,
    createdBy: actorLabel(actor),
    createdByIdentity: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
  };

  state.unsoldEvents.push(rec);
  appendAudit(state, {
    action: rec.prohibitedDestruction ? 'unsold.prohibited_incident_logged' : 'unsold.event_recorded',
    actor,
    memberState: rec.memberState,
    targetId: rec.id,
    details: {
      productGroup: rec.productGroup,
      treatmentOutcome: rec.treatmentOutcome,
      units: rec.units,
      complianceStatus: rec.complianceStatus,
    },
  });
  return rec;
}

function approveUnsoldDerogation(state, actor, eventId) {
  assertNotFrozen(state);
  const rec = (state.unsoldEvents || []).find((e) => e.id === eventId);
  if (!rec) {
    const err = new Error(`Unsold-goods event not found: ${eventId}`);
    err.status = 404;
    err.code = 'UNSOLD_EVENT_NOT_FOUND';
    throw err;
  }
  if (!canAccessMemberState(actor, rec.memberState)) {
    const err = new Error(`Actor scope forbids approving derogation in member state ${rec.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  if (rec.prohibitedDestruction) {
    const err = new Error('Prohibited Annex VII destruction cannot be approved via derogation');
    err.status = 403;
    err.code = 'NON_WAIVABLE_STATUTORY_VIOLATION';
    throw err;
  }
  if (rec.complianceStatus !== 'DEROGATION_PENDING_APPROVAL') {
    const err = new Error(`Event ${rec.id} is not pending derogation approval (${rec.complianceStatus})`);
    err.status = 409;
    err.code = 'INVALID_DEROGATION_STATE';
    throw err;
  }
  if (rec.createdByIdentity === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: requester cannot self-approve Art. 25(5) derogation');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  rec.complianceStatus = 'DEROGATION_APPROVED';
  rec.approvedBy = actorLabel(actor);
  rec.approvedAt = new Date().toISOString();
  appendAudit(state, {
    action: 'unsold.derogation_approved',
    actor,
    memberState: rec.memberState,
    targetId: rec.id,
    details: { derogationReason: rec.derogationReason, evidenceVaultDocId: rec.evidenceVaultDocId },
  });
  return rec;
}

function draftUnsoldDisclosure(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.disclosures)) state.disclosures = [];
  const op = getOperatorOrThrow(state, input.operatorId);
  if (!canAccessMemberState(actor, op.memberState)) {
    const err = new Error(`Actor scope forbids drafting disclosure in member state ${op.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  const year = Number(input.reportingYear) || 2026;
  assertPeriodNotLocked(state, op.id, year);

  const summary = compileUnsoldGoodsDisclosure(state.unsoldEvents || [], {
    operatorId: op.id,
    reportingYear: year,
  });

  const disclosure = {
    id: input.id || randomId('disc'),
    operatorId: op.id,
    operatorLegalName: op.legalName,
    eori: op.eori,
    companySize: op.companySize,
    memberState: op.memberState,
    reportingYear: year,
    publicReportUrl: String(input.publicReportUrl || `https://${op.legalName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.eu/espr-art24-${year}`).trim(),
    summary,
    status: 'DRAFT',
    createdBy: actorLabel(actor),
    createdByIdentity: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };

  state.disclosures.push(disclosure);
  appendAudit(state, {
    action: 'disclosure.drafted',
    actor,
    memberState: disclosure.memberState,
    targetId: disclosure.id,
    details: {
      operatorId: op.id,
      reportingYear: year,
      totalUnits: summary.totalUnits,
      circularDiversionRateBps: summary.circularDiversionRateBps,
    },
  });
  return disclosure;
}

function certifyUnsoldDisclosure(state, actor, disclosureId) {
  assertNotFrozen(state);
  const disc = (state.disclosures || []).find((d) => d.id === disclosureId);
  if (!disc) {
    const err = new Error(`Art. 24 disclosure not found: ${disclosureId}`);
    err.status = 404;
    err.code = 'DISCLOSURE_NOT_FOUND';
    throw err;
  }
  if (!canAccessMemberState(actor, disc.memberState)) {
    const err = new Error(`Actor scope forbids certifying disclosure in member state ${disc.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  if (disc.status === 'CERTIFIED_LOCKED') {
    const err = new Error('Disclosure is already certified and locked');
    err.status = 409;
    err.code = 'DISCLOSURE_ALREADY_CERTIFIED';
    throw err;
  }
  if (disc.createdByIdentity === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: disclosure drafter cannot self-certify');
    err.status = 409;
    err.code = 'SELF_CERTIFICATION_FORBIDDEN';
    throw err;
  }

  // Re-compile fresh summary at certification time
  disc.summary = compileUnsoldGoodsDisclosure(state.unsoldEvents || [], {
    operatorId: disc.operatorId,
    reportingYear: disc.reportingYear,
  });
  if (!disc.summary.compliant) {
    const err = new Error(
      `Cannot certify Art. 24 disclosure with ${disc.summary.prohibitedEventsCount} prohibited destruction(s) or ${disc.summary.unapprovedDerogationCount} unapproved derogation(s)`
    );
    err.status = 422;
    err.code = 'DISCLOSURE_NON_COMPLIANT';
    throw err;
  }

  disc.status = 'CERTIFIED_LOCKED';
  disc.certifiedBy = actorLabel(actor);
  disc.certifiedAt = new Date().toISOString();
  disc.certificate = signCertificate(state, 'DPUD1', {
    disclosureId: disc.id,
    operatorId: disc.operatorId,
    eori: disc.eori,
    reportingYear: disc.reportingYear,
    totalUnits: disc.summary.totalUnits,
    totalMassGrams: disc.summary.totalMassGrams,
    circularDiversionRateBps: disc.summary.circularDiversionRateBps,
    totalDebitsCents: disc.summary.totalDebitsCents,
    totalCreditsCents: disc.summary.totalCreditsCents,
    certifiedBy: disc.certifiedBy,
  });

  appendAudit(state, {
    action: 'disclosure.certified_locked',
    actor,
    memberState: disc.memberState,
    targetId: disc.id,
    details: { kid: disc.certificate.kid, reportingYear: disc.reportingYear },
  });
  return disc;
}

function getActiveWaiversForTarget(state, { productId, operatorId }) {
  const now = Date.now();
  return (state.waivers || []).filter((w) => {
    if (w.status !== 'APPROVED') return false;
    if (w.expiresAt && Date.parse(w.expiresAt) < now) return false;
    if (productId && w.productId && w.productId === productId) return true;
    if (operatorId && !w.productId && w.operatorId === operatorId) return true;
    return false;
  });
}

function requestWaiver(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.waivers)) state.waivers = [];
  const violationCode = String(input.violationCode || '').trim().toUpperCase();
  if (!violationCode) {
    const err = new Error('violationCode is required for waiver request');
    err.status = 400;
    err.code = 'MISSING_VIOLATION_CODE';
    throw err;
  }
  if (NON_WAIVABLE_CODES.has(violationCode)) {
    const err = new Error(
      `Statutory ESPR violation ${violationCode} is strictly NON-WAIVABLE under Regulation (EU) 2024/1781`
    );
    err.status = 403;
    err.code = 'NON_WAIVABLE_STATUTORY_VIOLATION';
    throw err;
  }

  let operatorId = input.operatorId || null;
  let productId = input.productId || null;
  let memberState = input.memberState ? String(input.memberState).toUpperCase() : null;
  if (productId) {
    const prod = getProductOrThrow(state, productId);
    operatorId = prod.operatorId;
    memberState = prod.memberState;
  } else if (operatorId) {
    const op = getOperatorOrThrow(state, operatorId);
    memberState = op.memberState;
  } else {
    const err = new Error('Either productId or operatorId is required for waiver');
    err.status = 400;
    err.code = 'MISSING_WAIVER_TARGET';
    throw err;
  }

  if (!canAccessMemberState(actor, memberState)) {
    const err = new Error(`Actor scope forbids requesting waiver in member state ${memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }

  const waiver = {
    id: input.id || randomId('waiv'),
    operatorId,
    productId,
    memberState,
    violationCode,
    justification: String(input.justification || 'Transitional delegated-act remediation plan').trim(),
    expiresAt: input.expiresAt || new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString(),
    status: 'PENDING',
    requestedBy: actorLabel(actor),
    requestedByIdentity: actorIdentity(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    revokedBy: null,
    revokedAt: null,
    certificate: null,
  };

  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    memberState,
    targetId: waiver.id,
    details: { violationCode, productId, operatorId },
  });
  return waiver;
}

function approveWaiver(state, actor, waiverId) {
  assertNotFrozen(state);
  const w = (state.waivers || []).find((x) => x.id === waiverId);
  if (!w) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (!canAccessMemberState(actor, w.memberState)) {
    const err = new Error(`Actor scope forbids approving waiver in member state ${w.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  if (NON_WAIVABLE_CODES.has(w.violationCode)) {
    const err = new Error(`Violation ${w.violationCode} is strictly non-waivable`);
    err.status = 403;
    err.code = 'NON_WAIVABLE_STATUTORY_VIOLATION';
    throw err;
  }
  if (w.status !== 'PENDING') {
    const err = new Error(`Waiver ${w.id} is not pending (${w.status})`);
    err.status = 409;
    err.code = 'INVALID_WAIVER_STATE';
    throw err;
  }
  if (w.requestedByIdentity === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: waiver requester cannot self-approve');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  w.status = 'APPROVED';
  w.approvedBy = actorLabel(actor);
  w.approvedAt = new Date().toISOString();
  w.certificate = signCertificate(state, 'DPWA1', {
    waiverId: w.id,
    operatorId: w.operatorId,
    productId: w.productId,
    violationCode: w.violationCode,
    expiresAt: w.expiresAt,
    approvedBy: w.approvedBy,
  });

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    memberState: w.memberState,
    targetId: w.id,
    details: { violationCode: w.violationCode, kid: w.certificate.kid },
  });
  return w;
}

function revokeWaiver(state, actor, waiverId) {
  const w = (state.waivers || []).find((x) => x.id === waiverId);
  if (!w) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (!canAccessMemberState(actor, w.memberState)) {
    const err = new Error(`Actor scope forbids revoking waiver in member state ${w.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  w.status = 'REVOKED';
  w.revokedBy = actorLabel(actor);
  w.revokedAt = new Date().toISOString();
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    memberState: w.memberState,
    targetId: w.id,
    details: { violationCode: w.violationCode },
  });
  return w;
}

function toggleGlobalFreeze(state, actor, { active, reason }) {
  if (!state.governance) state.governance = {};
  state.governance.globalFreeze = {
    active: Boolean(active),
    reason: active ? String(reason || 'EU Market Surveillance Authority Investigation Freeze').trim() : null,
    updatedBy: actorLabel(actor),
    updatedAt: new Date().toISOString(),
  };
  appendAudit(state, {
    action: active ? 'governance.global_freeze_enabled' : 'governance.global_freeze_released',
    actor,
    targetId: 'global_freeze',
    details: state.governance.globalFreeze,
  });
  return state.governance.globalFreeze;
}

/**
 * EU ESPR Art. 15 Customs & Art. 35 Online Marketplace Placement Gate
 */
function evaluateMarketGate(state, query = {}) {
  const reportingYear = Number(query.reportingYear || query.year) || 2026;
  const blockers = [];

  if (state.governance?.globalFreeze?.active) {
    blockers.push({
      code: 'GLOBAL_REGULATORY_FREEZE_ACTIVE',
      message: state.governance.globalFreeze.reason || 'Global ESPR freeze active',
    });
  }

  let passport = null;
  let product = null;
  let operator = null;

  if (query.passportId) {
    passport = (state.passports || []).find((p) => p.id === query.passportId) || null;
  } else if (query.euRegistryUri) {
    passport = (state.passports || []).find((p) => p.euRegistryUri === query.euRegistryUri) || null;
  } else if (query.gtin14) {
    product = (state.products || []).find((p) => p.gtin14 === String(query.gtin14).trim()) || null;
    if (product) {
      passport =
        (state.passports || []).find((p) => p.productId === product.id && p.status === 'SEALED') ||
        (state.passports || []).find((p) => p.productId === product.id) ||
        null;
    }
  } else if (query.productId) {
    product = (state.products || []).find((p) => p.id === query.productId) || null;
    if (product) {
      passport =
        (state.passports || []).find((p) => p.productId === product.id && p.status === 'SEALED') ||
        (state.passports || []).find((p) => p.productId === product.id) ||
        null;
    }
  }

  if (passport && !product) {
    product = (state.products || []).find((p) => p.id === passport.productId) || null;
  }
  if (product) {
    operator = (state.operators || []).find((o) => o.id === product.operatorId) || null;
  } else if (query.operatorId) {
    operator = (state.operators || []).find((o) => o.id === query.operatorId) || null;
  } else if (query.eori) {
    const cleanEori = String(query.eori).trim().toUpperCase();
    operator = (state.operators || []).find((o) => o.eori === cleanEori) || null;
  }

  if (!operator && !product && !passport) {
    blockers.push({ code: 'TARGET_NOT_FOUND', message: 'No matching EU operator, SKU, or Digital Product Passport found' });
    return {
      decision: 'BLOCKED',
      reportingYear,
      blockers,
      evaluatedAt: new Date().toISOString(),
    };
  }

  // Product / Passport checks when product or passport queried
  if (product || query.passportId || query.gtin14 || query.productId || query.euRegistryUri) {
    if (!passport) {
      blockers.push({ code: 'PASSPORT_MISSING', message: 'No EU ESPR Digital Product Passport minted for this SKU' });
    } else {
      if (passport.status !== 'SEALED' || !passport.certificate) {
        blockers.push({ code: 'PASSPORT_NOT_SEALED', message: `Passport ${passport.id} is in status ${passport.status} (must be SEALED)` });
      }
      const asm = (state.assessments || []).find((a) => a.id === passport.assessmentId);
      if (!asm || asm.status !== 'VERIFIED') {
        blockers.push({ code: 'ASSESSMENT_NOT_VERIFIED', message: 'Ecodesign repairability & circularity assessment is not verified' });
      } else {
        const waivers = getActiveWaiversForTarget(state, {
          productId: product?.id,
          operatorId: operator?.id,
        });
        const waivedCodes = new Set(waivers.map((w) => w.violationCode));
        for (const v of asm.violations || []) {
          if (v.nonWaivable || !waivedCodes.has(v.code)) {
            blockers.push({ code: v.code, message: `${v.code}: ${v.article || 'ESPR requirement unmet'}` });
          }
        }
      }
    }
  }

  // Operator-level Chapter VI Unsold-Goods Ban & Disclosure checks
  if (operator) {
    const unsoldSummary = compileUnsoldGoodsDisclosure(state.unsoldEvents || [], {
      operatorId: operator.id,
      reportingYear,
    });
    if (unsoldSummary.prohibitedEventsCount > 0) {
      blockers.push({
        code: 'ANNEX_VII_DESTRUCTION_BAN_VIOLATION',
        message: `Operator has ${unsoldSummary.prohibitedEventsCount} prohibited Annex VII unsold-goods destruction incident(s) in ${reportingYear}`,
      });
    }
    if (unsoldSummary.unapprovedDerogationCount > 0) {
      blockers.push({
        code: 'UNAPPROVED_ART25_DEROGATION',
        message: `Operator has ${unsoldSummary.unapprovedDerogationCount} unapproved Art. 25(5) destruction derogation(s)`,
      });
    }
  }

  return {
    decision: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    reportingYear,
    operatorId: operator?.id || null,
    eori: operator?.eori || null,
    productId: product?.id || null,
    gtin14: product?.gtin14 || null,
    passportId: passport?.id || null,
    euRegistryUri: passport?.euRegistryUri || null,
    digitalLinkUri: passport?.digitalLinkUri || null,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function runPostureRadar(state, actor, options = {}) {
  if (!state.governance) state.governance = {};
  const lastRunAt = state.governance.lastRadarRunAt;
  const force = Boolean(options.force);
  const canForce = actor && (actor.role === 'ADMIN' || actor.role === 'ESPR_DIRECTOR');
  if (lastRunAt && Date.now() - Date.parse(lastRunAt) < RADAR_COOLDOWN_MS && !(force && canForce)) {
    const err = new Error('ESPR Posture Radar sweep is under 24-hour cooldown');
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    throw err;
  }

  const reportingYear = Number(options.reportingYear || options.year) || 2026;
  const totalProducts = (state.products || []).length;
  const sealedPassports = (state.passports || []).filter((p) => p.status === 'SEALED').length;
  const draftPassports = (state.passports || []).filter((p) => p.status !== 'SEALED').length;
  const verifiedAssessments = (state.assessments || []).filter((a) => a.status === 'VERIFIED').length;
  const certifiedDisclosures = (state.disclosures || []).filter(
    (d) => d.status === 'CERTIFIED_LOCKED' && Number(d.reportingYear) === reportingYear
  ).length;
  const prohibitedUnsoldEvents = (state.unsoldEvents || []).filter((e) => e.prohibitedDestruction).length;
  const unapprovedDerogations = (state.unsoldEvents || []).filter(
    (e) => e.complianceStatus === 'DEROGATION_PENDING_APPROVAL'
  ).length;
  const activeWaivers = (state.waivers || []).filter((w) => w.status === 'APPROVED').length;

  const scoreRaw =
    100 -
    draftPassports * 8 -
    prohibitedUnsoldEvents * 35 -
    unapprovedDerogations * 12 -
    (state.governance?.globalFreeze?.active ? 25 : 0);
  const postureScore = Math.max(0, Math.min(100, scoreRaw));

  const sweep = {
    id: randomId('rad'),
    reportingYear,
    postureScore,
    totalProducts,
    sealedPassports,
    draftPassports,
    verifiedAssessments,
    certifiedDisclosures,
    prohibitedUnsoldEvents,
    unapprovedDerogations,
    activeWaivers,
    globalFreezeActive: Boolean(state.governance?.globalFreeze?.active),
    executedBy: actorLabel(actor),
    executedAt: new Date().toISOString(),
  };

  sweep.certificate = signCertificate(state, 'DPPS1', {
    sweepId: sweep.id,
    reportingYear,
    postureScore,
    sealedPassports,
    prohibitedUnsoldEvents,
    globalFreezeActive: sweep.globalFreezeActive,
  });

  if (!Array.isArray(state.radarHistory)) state.radarHistory = [];
  state.radarHistory.unshift(sweep);
  state.radarHistory = state.radarHistory.slice(0, 50);
  state.governance.lastRadarRunAt = sweep.executedAt;

  appendAudit(state, {
    action: 'radar.sweep_executed',
    actor,
    targetId: sweep.id,
    details: { postureScore, sealedPassports, prohibitedUnsoldEvents, kid: sweep.certificate.kid },
  });
  return sweep;
}

// Zero-Leakage Salted-Scrypt PIN-Gated External Portal (SUPPLIER | REPAIRER | MARKET_SURVEILLANCE)
function createPortalInvite(state, actor, input) {
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  const op = getOperatorOrThrow(state, input.operatorId);
  if (!canAccessMemberState(actor, op.memberState)) {
    const err = new Error(`Actor scope forbids creating portal invite in member state ${op.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  const stakeholderType = String(input.stakeholderType || 'SUPPLIER').trim().toUpperCase();
  if (!['SUPPLIER', 'REPAIRER', 'MARKET_SURVEILLANCE'].includes(stakeholderType)) {
    const err = new Error(`Invalid stakeholderType: ${stakeholderType}`);
    err.status = 400;
    err.code = 'INVALID_STAKEHOLDER_TYPE';
    throw err;
  }
  const pin = String(input.pin || '').trim();
  if (pin.length < 6) {
    const err = new Error('Portal invite PIN must be at least 6 characters');
    err.status = 400;
    err.code = 'WEAK_PORTAL_PIN';
    throw err;
  }

  const invite = {
    id: input.id || randomId('pinv'),
    operatorId: op.id,
    memberState: op.memberState,
    stakeholderType,
    partnerName: String(input.partnerName || `${stakeholderType} Partner`).trim(),
    email: String(input.email || 'partner@external.eu').trim().toLowerCase(),
    pinHash: hashPin(pin),
    active: true,
    issuedJtis: [],
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
    revokedAt: null,
  };
  state.portalInvites.push(invite);
  appendAudit(state, {
    action: 'portal.invite_created',
    actor,
    memberState: op.memberState,
    targetId: invite.id,
    details: { operatorId: op.id, stakeholderType, email: invite.email },
  });
  const { pinHash, ...safeInvite } = invite;
  return safeInvite;
}

function loginPortal(state, { inviteId, email, pin }) {
  const inv = (state.portalInvites || []).find(
    (i) => (inviteId && i.id === inviteId) || (email && i.email === String(email).trim().toLowerCase())
  );
  if (!inv || !inv.active) {
    const err = new Error('Invalid or revoked portal invite');
    err.status = 401;
    err.code = 'PORTAL_AUTH_FAILED';
    throw err;
  }
  if (!verifyPin(pin, inv.pinHash)) {
    const err = new Error('Invalid portal PIN');
    err.status = 401;
    err.code = 'PORTAL_PIN_INVALID';
    throw err;
  }
  const tokenObj = issuePortalToken(state, {
    inviteId: inv.id,
    operatorId: inv.operatorId,
    memberState: inv.memberState,
    stakeholderType: inv.stakeholderType,
    partnerName: inv.partnerName,
    email: inv.email,
  });
  if (!Array.isArray(inv.issuedJtis)) inv.issuedJtis = [];
  inv.issuedJtis.push(tokenObj.jti);
  appendAudit(state, {
    action: 'portal.login',
    actor: { id: inv.id, email: inv.email, role: `PORTAL_${inv.stakeholderType}` },
    memberState: inv.memberState,
    targetId: inv.id,
    details: { stakeholderType: inv.stakeholderType, jti: tokenObj.jti },
  });
  return {
    token: tokenObj.token,
    jti: tokenObj.jti,
    expiresAt: tokenObj.expiresAt,
    stakeholderType: inv.stakeholderType,
    operatorId: inv.operatorId,
    partnerName: inv.partnerName,
  };
}

function revokePortalInvite(state, actor, inviteId) {
  const sec = ensureSigningKeys(state);
  const inv = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!inv) {
    const err = new Error(`Portal invite not found: ${inviteId}`);
    err.status = 404;
    err.code = 'PORTAL_INVITE_NOT_FOUND';
    throw err;
  }
  if (!canAccessMemberState(actor, inv.memberState)) {
    const err = new Error(`Actor scope forbids revoking portal invite in member state ${inv.memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_FORBIDDEN';
    throw err;
  }
  inv.active = false;
  inv.revokedAt = new Date().toISOString();
  for (const jti of inv.issuedJtis || []) {
    if (!sec.revokedPortalJtis.includes(jti)) {
      sec.revokedPortalJtis.push(jti);
    }
  }
  appendAudit(state, {
    action: 'portal.invite_revoked',
    actor,
    memberState: inv.memberState,
    targetId: inv.id,
    details: { revokedJtiCount: (inv.issuedJtis || []).length },
  });
  const { pinHash, ...safe } = inv;
  return safe;
}

function getPortalWorkspace(state, portalClaims) {
  const op = getOperatorOrThrow(state, portalClaims.operatorId);
  const products = (state.products || []).filter((p) => p.operatorId === op.id);
  const passports = (state.passports || []).filter((p) => p.operatorId === op.id);
  const tier =
    portalClaims.stakeholderType === 'MARKET_SURVEILLANCE'
      ? 'AUTHORITY_CUSTOMS'
      : portalClaims.stakeholderType === 'REPAIRER'
        ? 'REPAIRER_RECYCLER'
        : 'PUBLIC';

  const projectedPassports = passports.map((p) => projectPassportView(state, p.id, tier));
  const disclosures =
    portalClaims.stakeholderType === 'MARKET_SURVEILLANCE'
      ? (state.disclosures || []).filter((d) => d.operatorId === op.id)
      : [];
  const messages = (state.portalMessages || []).filter((m) => m.operatorId === op.id);

  return {
    stakeholderType: portalClaims.stakeholderType,
    partnerName: portalClaims.partnerName,
    operator: {
      id: op.id,
      legalName: op.legalName,
      eori: op.eori,
      memberState: op.memberState,
      companySize: op.companySize,
    },
    products: products.map((p) => ({
      id: p.id,
      sku: p.sku,
      name: p.name,
      gtin14: p.gtin14,
      productGroup: p.productGroup,
      disassemblyGuide: portalClaims.stakeholderType !== 'SUPPLIER' ? p.disassemblyGuide : undefined,
      sparePartsCatalog: portalClaims.stakeholderType !== 'SUPPLIER' ? p.sparePartsCatalog : undefined,
    })),
    passports: projectedPassports,
    disclosures,
    messages,
  };
}

function submitPortalMessage(state, portalClaims, input) {
  if (input.operatorId && input.operatorId !== portalClaims.operatorId) {
    const err = new Error('Cross-operator portal access forbidden');
    err.status = 403;
    err.code = 'PORTAL_OPERATOR_ISOLATION_FORBIDDEN';
    throw err;
  }
  if (!Array.isArray(state.portalMessages)) state.portalMessages = [];
  const msg = {
    id: randomId('pmsg'),
    operatorId: portalClaims.operatorId,
    inviteId: portalClaims.inviteId,
    stakeholderType: portalClaims.stakeholderType,
    partnerName: portalClaims.partnerName,
    passportId: input.passportId || null,
    subject: String(input.subject || 'ESPR Declaration / Inquiry').trim(),
    body: String(input.body || '').trim(),
    createdAt: new Date().toISOString(),
  };
  if (!msg.body) {
    const err = new Error('Message body is required');
    err.status = 400;
    err.code = 'EMPTY_PORTAL_MESSAGE';
    throw err;
  }
  state.portalMessages.push(msg);
  appendAudit(state, {
    action: 'portal.message_submitted',
    actor: { id: portalClaims.inviteId, email: portalClaims.email, role: `PORTAL_${portalClaims.stakeholderType}` },
    memberState: portalClaims.memberState,
    targetId: msg.id,
    details: { stakeholderType: portalClaims.stakeholderType, subject: msg.subject },
  });
  return msg;
}

function computeOverview(state, actor, reportingYear = 2026) {
  const year = Number(reportingYear) || 2026;
  const operators = (state.operators || []).filter((o) => canAccessMemberState(actor, o.memberState));
  const opIds = new Set(operators.map((o) => o.id));
  const products = (state.products || []).filter((p) => opIds.has(p.operatorId));
  const assessments = (state.assessments || []).filter((a) => opIds.has(a.operatorId));
  const passports = (state.passports || []).filter((p) => opIds.has(p.operatorId));
  const unsoldEvents = (state.unsoldEvents || []).filter((e) => opIds.has(e.operatorId) && Number(e.reportingYear) === year);
  const disclosures = (state.disclosures || []).filter((d) => opIds.has(d.operatorId) && Number(d.reportingYear) === year);

  let totalRepairabilitySum = 0n;
  let verifiedCount = 0n;
  for (const a of assessments) {
    if (a.status === 'VERIFIED') {
      totalRepairabilitySum += BigInt(a.repairability.indexHundredths);
      verifiedCount += 1n;
    }
  }
  const avgRepairabilityHundredths = verifiedCount > 0n ? Number(totalRepairabilitySum / verifiedCount) : 0;

  let totalDivertedMassGrams = 0n;
  let totalUnsoldMassGrams = 0n;
  for (const e of unsoldEvents) {
    const m = BigInt(e.totalMassGrams || 0);
    totalUnsoldMassGrams += m;
    if (e.treatmentOutcome !== 'DESTROYED') totalDivertedMassGrams += m;
  }

  return {
    reportingYear: year,
    operatorCount: operators.length,
    productCount: products.length,
    assessmentCount: assessments.length,
    verifiedAssessmentCount: Number(verifiedCount),
    avgRepairabilityDisplay: `${(avgRepairabilityHundredths / 100).toFixed(2)}/10.00`,
    passportCount: passports.length,
    sealedPassportCount: passports.filter((p) => p.status === 'SEALED').length,
    unsoldEventCount: unsoldEvents.length,
    totalUnsoldMassGrams: totalUnsoldMassGrams.toString(),
    totalDivertedMassGrams: totalDivertedMassGrams.toString(),
    prohibitedDestructionCount: unsoldEvents.filter((e) => e.prohibitedDestruction).length,
    certifiedDisclosureCount: disclosures.filter((d) => d.status === 'CERTIFIED_LOCKED').length,
    activeWaiverCount: (state.waivers || []).filter((w) => w.status === 'APPROVED' && opIds.has(w.operatorId)).length,
    vaultDocumentCount: (state.vault?.documents || []).filter((d) => !d.shredded && opIds.has(d.operatorId)).length,
    globalFreezeActive: Boolean(state.governance?.globalFreeze?.active),
    latestRadarScore: state.radarHistory?.[0]?.postureScore ?? null,
  };
}

module.exports = {
  RADAR_COOLDOWN_MS,
  NON_WAIVABLE_CODES,
  registerOperator,
  registerProduct,
  submitAssessment,
  verifyAssessment,
  draftPassport,
  updateDraftPassport,
  sealPassport,
  recordRepairEvent,
  projectPassportView,
  recordUnsoldGoodsEvent,
  approveUnsoldDerogation,
  draftUnsoldDisclosure,
  certifyUnsoldDisclosure,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  toggleGlobalFreeze,
  evaluateMarketGate,
  runPostureRadar,
  createPortalInvite,
  loginPortal,
  revokePortalInvite,
  getPortalWorkspace,
  submitPortalMessage,
  computeOverview,
};
