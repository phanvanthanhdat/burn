'use strict';

const { randomId, signEd25519Token, appendAudit } = require('./security');
const {
  CBAM_REGIMES,
  validateCnCode,
  calculateEmbeddedEmissions,
  evaluateDeMinimis,
  evaluateCertificateHolding,
  lintCbamSubmission,
} = require('./cbam-engine');

const EORI_REGEX = /^[A-Z]{2}[A-Z0-9]{8,15}$/;

function assertNotAuditFrozen(state) {
  if (state.governance && state.governance.auditFreezeActive) {
    const err = new Error('Global Customs/CBAM Audit Freeze is active; mutations are locked');
    err.code = 'AUDIT_FREEZE_ACTIVE';
    err.statusCode = 423;
    throw err;
  }
}

function createImporter(state, input, actor) {
  assertNotAuditFrozen(state);
  const eori = String(input.eori || '').trim().toUpperCase();
  if (!EORI_REGEX.test(eori)) {
    const err = new Error(`Invalid EORI "${eori}". Expected 2-letter country prefix + 8-15 alphanumeric chars.`);
    err.code = 'INVALID_EORI';
    err.statusCode = 422;
    throw err;
  }
  if (state.importers.some((imp) => imp.eori === eori)) {
    const err = new Error(`Importer EORI "${eori}" already exists`);
    err.code = 'DUPLICATE_EORI';
    err.statusCode = 409;
    throw err;
  }
  const regime = String(input.regime || 'EU_CBAM').toUpperCase();
  if (!CBAM_REGIMES[regime]) {
    const err = new Error(`Unsupported CBAM regime "${regime}"`);
    err.code = 'INVALID_REGIME';
    err.statusCode = 400;
    throw err;
  }
  const memberState = String(input.memberState || eori.slice(0, 2)).toUpperCase();
  const status = String(input.authorizedDeclarantStatus || 'ACTIVE').toUpperCase();
  if (!['ACTIVE', 'PENDING', 'SUSPENDED'].includes(status)) {
    const err = new Error('authorizedDeclarantStatus must be ACTIVE, PENDING, or SUSPENDED');
    err.code = 'INVALID_DECLARANT_STATUS';
    err.statusCode = 400;
    throw err;
  }
  const importer = {
    id: randomId('imp'),
    eori,
    legalName: String(input.legalName || '').trim(),
    memberState,
    regime,
    cbamAccountNumber: String(input.cbamAccountNumber || `CBAM-${memberState}-${Math.floor(100000 + Math.random() * 899999)}`),
    authorizedDeclarantStatus: status,
    reportingYear: Number(input.reportingYear || 2026),
    certificatesHeld: Number.isInteger(input.certificatesHeld) && input.certificatesHeld >= 0 ? input.certificatesHeld : 0,
    certificatesPurchasedYtd: Number.isInteger(input.certificatesPurchasedYtd) && input.certificatesPurchasedYtd >= 0 ? input.certificatesPurchasedYtd : 0,
    certificatesRepurchasedYtd: 0,
    certificatesSurrenderedYtd: 0,
    priorNonComplianceCount: 0,
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };
  if (!importer.legalName) {
    const err = new Error('Importer legalName is required');
    err.code = 'MISSING_LEGAL_NAME';
    err.statusCode = 400;
    throw err;
  }
  state.importers.push(importer);
  appendAudit(state, actor, 'IMPORTER_CREATED', 'IMPORTER', importer.id, { eori, memberState, regime });
  return importer;
}

function createInstallation(state, input, actor) {
  assertNotAuditFrozen(state);
  const operatorCode = String(input.operatorCode || '').trim().toUpperCase();
  if (!operatorCode) {
    const err = new Error('operatorCode is required');
    err.code = 'MISSING_OPERATOR_CODE';
    err.statusCode = 400;
    throw err;
  }
  if (state.installations.some((inst) => inst.operatorCode === operatorCode)) {
    const err = new Error(`Installation operatorCode "${operatorCode}" already exists`);
    err.code = 'DUPLICATE_OPERATOR_CODE';
    err.statusCode = 409;
    throw err;
  }
  const cn = validateCnCode(input.primaryCnCode);
  const country = String(input.country || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(country)) {
    const err = new Error('Installation country must be a 2-letter ISO code');
    err.code = 'INVALID_COUNTRY';
    err.statusCode = 422;
    throw err;
  }
  const directSeeGPerKg = Number(input.directSeeGPerKg ?? 0);
  const indirectSeeGPerKg = Number(input.indirectSeeGPerKg ?? 0);
  if (!Number.isInteger(directSeeGPerKg) || directSeeGPerKg < 0 || !Number.isInteger(indirectSeeGPerKg) || indirectSeeGPerKg < 0) {
    const err = new Error('directSeeGPerKg and indirectSeeGPerKg must be non-negative integers');
    err.code = 'INVALID_SEE_VALUE';
    err.statusCode = 400;
    throw err;
  }
  const installation = {
    id: randomId('inst'),
    operatorCode,
    name: String(input.name || '').trim(),
    country,
    memberStateScope: String(input.memberStateScope || 'DE').toUpperCase(),
    primaryCnCode: cn.cnCode,
    sector: cn.sector,
    directSeeGPerKg,
    indirectSeeGPerKg,
    precursors: Array.isArray(input.precursors) ? input.precursors : [],
    accreditedVerifierId: String(input.accreditedVerifierId || 'EU-ACC-VER-001'),
    verificationStatus: 'PENDING_VERIFICATION',
    verifiedBy: null,
    verifiedAt: null,
    verificationCert: null,
    submittedBy: actor.id,
    createdAt: new Date().toISOString(),
  };
  if (!installation.name) {
    const err = new Error('Installation name is required');
    err.code = 'MISSING_INSTALLATION_NAME';
    err.statusCode = 400;
    throw err;
  }
  state.installations.push(installation);
  appendAudit(state, actor, 'INSTALLATION_CREATED', 'INSTALLATION', installation.id, {
    operatorCode,
    country,
    primaryCnCode: cn.cnCode,
  });
  return installation;
}

function certifyInstallation(state, installationId, input, actor) {
  assertNotAuditFrozen(state);
  const inst = state.installations.find((x) => x.id === installationId);
  if (!inst) {
    const err = new Error('Installation not found');
    err.code = 'INSTALLATION_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  if (inst.submittedBy === actor.id) {
    const err = new Error('Strict Separation of Duties: submitter cannot self-verify installation actual emissions');
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    err.statusCode = 409;
    throw err;
  }
  const verifierBody = String(input?.accreditedVerifierId || inst.accreditedVerifierId || 'EU-ACC-VER-001');
  inst.accreditedVerifierId = verifierBody;
  inst.verificationStatus = 'VERIFIED';
  inst.verifiedBy = actor.id;
  inst.verifiedAt = new Date().toISOString();
  const cert = signEd25519Token(state, 'CBIN1', {
    installationId: inst.id,
    operatorCode: inst.operatorCode,
    country: inst.country,
    primaryCnCode: inst.primaryCnCode,
    sector: inst.sector,
    directSeeGPerKg: inst.directSeeGPerKg,
    indirectSeeGPerKg: inst.indirectSeeGPerKg,
    accreditedVerifierId: verifierBody,
    verifiedBy: actor.id,
    verifiedAt: inst.verifiedAt,
  });
  inst.verificationCert = cert;
  appendAudit(state, actor, 'INSTALLATION_VERIFIED', 'INSTALLATION', inst.id, {
    operatorCode: inst.operatorCode,
    kid: cert.kid,
    digest: cert.digest,
  });
  return inst;
}

function isPeriodLocked(state, importerId, reportingYear, quarter) {
  return state.declarations.some(
    (d) =>
      d.importerId === importerId &&
      d.reportingYear === reportingYear &&
      (d.periodType === 'ANNUAL' || d.quarter === quarter) &&
      d.status === 'CERTIFIED_SURRENDERED'
  );
}

function recordShipment(state, input, actor) {
  assertNotAuditFrozen(state);
  const importer = state.importers.find((i) => i.id === input.importerId || i.eori === String(input.eori || '').toUpperCase());
  if (!importer) {
    const err = new Error('Importer not found');
    err.code = 'IMPORTER_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  const customsMrn = String(input.customsMrn || '').trim().toUpperCase();
  if (!customsMrn) {
    const err = new Error('customsMrn (Customs Movement Reference Number) is required');
    err.code = 'MISSING_CUSTOMS_MRN';
    err.statusCode = 400;
    throw err;
  }
  if (state.shipments.some((s) => s.customsMrn === customsMrn)) {
    const err = new Error(`Duplicate Customs MRN "${customsMrn}" rejected`);
    err.code = 'DUPLICATE_MRN';
    err.statusCode = 409;
    throw err;
  }
  const reportingYear = Number(input.reportingYear || importer.reportingYear || 2026);
  const quarter = String(input.quarter || 'Q1').toUpperCase();
  if (!['Q1', 'Q2', 'Q3', 'Q4'].includes(quarter)) {
    const err = new Error('quarter must be Q1, Q2, Q3, or Q4');
    err.code = 'INVALID_QUARTER';
    err.statusCode = 400;
    throw err;
  }
  if (isPeriodLocked(state, importer.id, reportingYear, quarter)) {
    const err = new Error(`Reporting period ${reportingYear}-${quarter} for ${importer.eori} is permanently locked`);
    err.code = 'PERIOD_LOCKED';
    err.statusCode = 423;
    throw err;
  }

  let installation = null;
  if (input.installationId) {
    installation = state.installations.find((inst) => inst.id === input.installationId);
    if (!installation) {
      const err = new Error('Referenced installation not found');
      err.code = 'INSTALLATION_NOT_FOUND';
      err.statusCode = 404;
      throw err;
    }
  }

  let reportingMethod = String(input.reportingMethod || (installation ? (installation.verificationStatus === 'VERIFIED' ? 'ACTUAL_VERIFIED' : 'ACTUAL_UNVERIFIED') : 'DEFAULT_VALUE')).toUpperCase();
  if (reportingMethod === 'ACTUAL_VERIFIED' && installation && installation.verificationStatus !== 'VERIFIED') {
    reportingMethod = 'ACTUAL_UNVERIFIED';
  }

  const etsPrice = input.euEtsPriceEurCentsPerTonne ?? state.marketConfig.weeklyEuEtsPriceEurCents;
  const calc = calculateEmbeddedEmissions({
    regime: importer.regime,
    cnCode: input.cnCode || installation?.primaryCnCode,
    reportingYear,
    originCountry: input.originCountry || installation?.country || 'VN',
    reportingMethod,
    massKg: input.massKg,
    directSeeGPerKg: input.directSeeGPerKg ?? installation?.directSeeGPerKg ?? 0,
    indirectSeeGPerKg: input.indirectSeeGPerKg ?? installation?.indirectSeeGPerKg ?? 0,
    precursors: input.precursors ?? installation?.precursors ?? [],
    euEtsPriceEurCentsPerTonne: etsPrice,
    foreignCarbonPriceEurCentsPerTonne: input.foreignCarbonPriceEurCentsPerTonne ?? 0,
    exportRebateEurCentsPerTonne: input.exportRebateEurCentsPerTonne ?? 0,
    proofOfPaymentVerified: Boolean(input.proofOfPaymentVerified),
  });

  const existingShipments = state.shipments.filter((s) => s.importerId === importer.id && s.reportingYear === reportingYear);
  const deMinimisPreview = evaluateDeMinimis([...existingShipments, calc], importer.regime);

  const lint = lintCbamSubmission({
    cnCode: calc.cnCode,
    authorizedDeclarantStatus: importer.authorizedDeclarantStatus,
    deMinimisExempt: deMinimisPreview.exempt,
    reportingMethod: calc.reportingMethod,
    installationVerified: installation ? installation.verificationStatus === 'VERIFIED' : calc.reportingMethod !== 'ACTUAL_UNVERIFIED',
    foreignCarbonPriceEurCentsPerTonne: input.foreignCarbonPriceEurCentsPerTonne ?? 0,
    exportRebateEurCentsPerTonne: input.exportRebateEurCentsPerTonne ?? 0,
    proofOfPaymentVerified: Boolean(input.proofOfPaymentVerified),
    precursors: input.precursors ?? installation?.precursors ?? [],
    massKg: calc.massKg,
  });

  const shipment = {
    id: randomId('shp'),
    importerId: importer.id,
    importerEori: importer.eori,
    memberState: importer.memberState,
    installationId: installation ? installation.id : null,
    installationName: installation ? installation.name : 'Default EU Fallback',
    customsMrn,
    importDate: String(input.importDate || new Date().toISOString().slice(0, 10)),
    reportingYear,
    quarter,
    ...calc,
    lint,
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };

  state.shipments.push(shipment);
  appendAudit(state, actor, 'SHIPMENT_RECORDED', 'SHIPMENT', shipment.id, {
    customsMrn,
    eori: importer.eori,
    cnCode: shipment.cnCode,
    massKg: shipment.massKg,
    netCertificatesRequired: shipment.netCertificatesRequired,
  });
  return shipment;
}

function postBalancedJournalEntry(state, entry) {
  const totalDebits = entry.lines.reduce((s, l) => s + (l.debitEurCents || 0), 0);
  const totalCredits = entry.lines.reduce((s, l) => s + (l.creditEurCents || 0), 0);
  if (totalDebits !== totalCredits) {
    const err = new Error(`Unbalanced GAAP/IFRS JE detected: debits=${totalDebits} credits=${totalCredits}`);
    err.code = 'UNBALANCED_JOURNAL_ENTRY';
    err.statusCode = 500;
    throw err;
  }
  const je = {
    id: randomId('je'),
    ...entry,
    totalDebitsEurCents: totalDebits,
    totalCreditsEurCents: totalCredits,
    balanced: true,
    postedAt: new Date().toISOString(),
  };
  state.journalEntries.push(je);
  return je;
}

function purchaseCertificates(state, input, actor) {
  assertNotAuditFrozen(state);
  const importer = state.importers.find((i) => i.id === input.importerId || i.eori === String(input.eori || '').toUpperCase());
  if (!importer) {
    const err = new Error('Importer not found');
    err.code = 'IMPORTER_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  const quantity = Number(input.quantity);
  if (!Number.isInteger(quantity) || quantity <= 0) {
    const err = new Error('Certificate purchase quantity must be a positive integer');
    err.code = 'INVALID_QUANTITY';
    err.statusCode = 400;
    throw err;
  }
  const unitPriceEurCents = Number(input.unitPriceEurCents ?? state.marketConfig.weeklyEuEtsPriceEurCents);
  if (!Number.isInteger(unitPriceEurCents) || unitPriceEurCents <= 0) {
    const err = new Error('unitPriceEurCents must be a positive integer');
    err.code = 'INVALID_UNIT_PRICE';
    err.statusCode = 400;
    throw err;
  }
  const totalCostEurCents = quantity * unitPriceEurCents;
  importer.certificatesHeld += quantity;
  importer.certificatesPurchasedYtd += quantity;

  const txn = {
    id: randomId('certtx'),
    type: 'PURCHASE',
    importerId: importer.id,
    importerEori: importer.eori,
    memberState: importer.memberState,
    quantity,
    unitPriceEurCents,
    totalEurCents: totalCostEurCents,
    registryRef: String(input.registryRef || `EU-CBAM-BUY-${Date.now()}`),
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };
  state.certificateTransactions.push(txn);

  const je = postBalancedJournalEntry(state, {
    importerId: importer.id,
    importerEori: importer.eori,
    memberState: importer.memberState,
    referenceType: 'CERTIFICATE_PURCHASE',
    referenceId: txn.id,
    standard: 'IAS_38_IFRIC_3',
    description: `Purchase ${quantity} EU CBAM Certificates @ EUR ${(unitPriceEurCents / 100).toFixed(2)}`,
    lines: [
      { accountCode: '1450', accountName: 'CBAM Certificate Inventory (Asset)', debitEurCents: totalCostEurCents, creditEurCents: 0 },
      { accountCode: '1010', accountName: 'Cash - EU CBAM Central Registry', debitEurCents: 0, creditEurCents: totalCostEurCents },
    ],
  });

  appendAudit(state, actor, 'CERTIFICATES_PURCHASED', 'IMPORTER', importer.id, {
    quantity,
    totalCostEurCents,
    certificatesHeld: importer.certificatesHeld,
    jeId: je.id,
  });
  return { transaction: txn, journalEntry: je, certificatesHeld: importer.certificatesHeld };
}

function repurchaseCertificates(state, input, actor) {
  assertNotAuditFrozen(state);
  const importer = state.importers.find((i) => i.id === input.importerId || i.eori === String(input.eori || '').toUpperCase());
  if (!importer) {
    const err = new Error('Importer not found');
    err.code = 'IMPORTER_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  const quantity = Number(input.quantity);
  if (!Number.isInteger(quantity) || quantity <= 0) {
    const err = new Error('Repurchase quantity must be a positive integer');
    err.code = 'INVALID_QUANTITY';
    err.statusCode = 400;
    throw err;
  }
  if (quantity > importer.certificatesHeld) {
    const err = new Error('Cannot repurchase more certificates than currently held');
    err.code = 'INSUFFICIENT_CERTIFICATES';
    err.statusCode = 409;
    throw err;
  }
  const maxRepurchaseAllowed = Math.floor(importer.certificatesPurchasedYtd / 3);
  if (importer.certificatesRepurchasedYtd + quantity > maxRepurchaseAllowed) {
    const err = new Error(
      `EU CBAM Art. 23 Repurchase Cap Exceeded: max 1/3 of purchased certificates (${maxRepurchaseAllowed}) may be repurchased; requested cumulative=${importer.certificatesRepurchasedYtd + quantity}`
    );
    err.code = 'REPURCHASE_LIMIT_EXCEEDED';
    err.statusCode = 409;
    throw err;
  }
  const unitPriceEurCents = Number(input.unitPriceEurCents ?? state.marketConfig.weeklyEuEtsPriceEurCents);
  const totalProceedsEurCents = quantity * unitPriceEurCents;
  importer.certificatesHeld -= quantity;
  importer.certificatesRepurchasedYtd += quantity;

  const txn = {
    id: randomId('certtx'),
    type: 'REPURCHASE',
    importerId: importer.id,
    importerEori: importer.eori,
    memberState: importer.memberState,
    quantity,
    unitPriceEurCents,
    totalEurCents: totalProceedsEurCents,
    registryRef: String(input.registryRef || `EU-CBAM-REPO-${Date.now()}`),
    createdBy: actor.id,
    createdAt: new Date().toISOString(),
  };
  state.certificateTransactions.push(txn);

  const je = postBalancedJournalEntry(state, {
    importerId: importer.id,
    importerEori: importer.eori,
    memberState: importer.memberState,
    referenceType: 'CERTIFICATE_REPURCHASE',
    referenceId: txn.id,
    standard: 'IAS_38_IFRIC_3',
    description: `Art. 23 Repurchase of ${quantity} Excess CBAM Certificates`,
    lines: [
      { accountCode: '1010', accountName: 'Cash - EU CBAM Central Registry', debitEurCents: totalProceedsEurCents, creditEurCents: 0 },
      { accountCode: '1450', accountName: 'CBAM Certificate Inventory (Asset)', debitEurCents: 0, creditEurCents: totalProceedsEurCents },
    ],
  });

  appendAudit(state, actor, 'CERTIFICATES_REPURCHASED', 'IMPORTER', importer.id, {
    quantity,
    maxRepurchaseAllowed,
    totalProceedsEurCents,
  });
  return { transaction: txn, journalEntry: je, certificatesHeld: importer.certificatesHeld, maxRepurchaseAllowed };
}

function createDeclaration(state, input, actor) {
  assertNotAuditFrozen(state);
  const importer = state.importers.find((i) => i.id === input.importerId || i.eori === String(input.eori || '').toUpperCase());
  if (!importer) {
    const err = new Error('Importer not found');
    err.code = 'IMPORTER_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  const reportingYear = Number(input.reportingYear || importer.reportingYear || 2026);
  const periodType = String(input.periodType || 'QUARTERLY').toUpperCase();
  if (!['QUARTERLY', 'ANNUAL'].includes(periodType)) {
    const err = new Error('periodType must be QUARTERLY or ANNUAL');
    err.code = 'INVALID_PERIOD_TYPE';
    err.statusCode = 400;
    throw err;
  }
  const quarter = periodType === 'QUARTERLY' ? String(input.quarter || 'Q1').toUpperCase() : 'FY';
  if (
    state.declarations.some(
      (d) => d.importerId === importer.id && d.reportingYear === reportingYear && d.periodType === periodType && d.quarter === quarter
    )
  ) {
    const err = new Error(`Declaration already exists for ${importer.eori} ${reportingYear}-${quarter}`);
    err.code = 'DUPLICATE_DECLARATION';
    err.statusCode = 409;
    throw err;
  }

  const allYearShipments = state.shipments.filter((s) => s.importerId === importer.id && s.reportingYear === reportingYear);
  const periodShipments = periodType === 'QUARTERLY' ? allYearShipments.filter((s) => s.quarter === quarter) : allYearShipments;
  const deMinimis = evaluateDeMinimis(allYearShipments, importer.regime);

  const ytdRequiredCertificates = deMinimis.exempt
    ? 0
    : allYearShipments.reduce((acc, s) => acc + (s.netCertificatesRequired || 0), 0);
  const periodRequiredCertificates = deMinimis.exempt
    ? 0
    : periodShipments.reduce((acc, s) => acc + (s.netCertificatesRequired || 0), 0);

  const holding = evaluateCertificateHolding({
    regime: importer.regime,
    ytdRequiredCertificates,
    certificatesHeld: importer.certificatesHeld,
    certificatesPurchasedInYear: importer.certificatesPurchasedYtd,
    euEtsPriceEurCentsPerTonne: state.marketConfig.weeklyEuEtsPriceEurCents,
    priorNonComplianceCount: importer.priorNonComplianceCount,
  });

  const unverifiedActualCount = periodShipments.filter((s) => s.reportingMethod === 'ACTUAL_UNVERIFIED').length;

  const declaration = {
    id: randomId('decl'),
    importerId: importer.id,
    importerEori: importer.eori,
    importerLegalName: importer.legalName,
    memberState: importer.memberState,
    regime: importer.regime,
    reportingYear,
    periodType,
    quarter,
    shipmentIds: periodShipments.map((s) => s.id),
    shipmentCount: periodShipments.length,
    totalMassKg: periodShipments.reduce((acc, s) => acc + (s.massKg || 0), 0),
    totalChargeableEmissionsGrams: periodShipments.reduce((acc, s) => acc + (s.chargeableEmissionsGrams || 0), 0),
    periodRequiredCertificates,
    ytdRequiredCertificates,
    deMinimis,
    holdingEvaluation: holding,
    unverifiedActualCount,
    status: 'DRAFT',
    submittedBy: actor.id,
    certifiedBy: null,
    certifiedAt: null,
    declarationCert: null,
    holdingCert: null,
    journalEntryIds: [],
    createdAt: new Date().toISOString(),
  };

  state.declarations.push(declaration);
  appendAudit(state, actor, 'DECLARATION_CREATED', 'DECLARATION', declaration.id, {
    eori: importer.eori,
    reportingYear,
    periodType,
    quarter,
    ytdRequiredCertificates,
  });
  return declaration;
}

function certifyDeclaration(state, declarationId, actor) {
  assertNotAuditFrozen(state);
  const decl = state.declarations.find((d) => d.id === declarationId);
  if (!decl) {
    const err = new Error('Declaration not found');
    err.code = 'DECLARATION_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  if (decl.status === 'CERTIFIED_SURRENDERED') {
    const err = new Error('Declaration is already certified and locked');
    err.code = 'PERIOD_LOCKED';
    err.statusCode = 423;
    throw err;
  }
  if (decl.submittedBy === actor.id) {
    const err = new Error('Strict Separation of Duties: declarant preparer cannot self-certify CBAM declaration');
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    err.statusCode = 409;
    throw err;
  }
  const importer = state.importers.find((i) => i.id === decl.importerId);
  if (!importer) {
    const err = new Error('Importer not found');
    err.code = 'IMPORTER_NOT_FOUND';
    err.statusCode = 404;
    throw err;
  }
  if (!decl.deMinimis.exempt && importer.authorizedDeclarantStatus !== 'ACTIVE') {
    const err = new Error('Cannot certify declaration: importer does not hold ACTIVE Authorized CBAM Declarant status');
    err.code = 'UNAUTHORIZED_DECLARANT';
    err.statusCode = 409;
    throw err;
  }
  if (decl.unverifiedActualCount > 0) {
    const err = new Error('Cannot certify declaration with unverified actual embedded emissions (Art. 8)');
    err.code = 'UNVERIFIED_ACTUAL_EMISSIONS';
    err.statusCode = 409;
    throw err;
  }

  // Re-evaluate live holdings at certification time
  const liveHolding = evaluateCertificateHolding({
    regime: importer.regime,
    ytdRequiredCertificates: decl.ytdRequiredCertificates,
    certificatesHeld: importer.certificatesHeld,
    certificatesPurchasedInYear: importer.certificatesPurchasedYtd,
    euEtsPriceEurCentsPerTonne: state.marketConfig.weeklyEuEtsPriceEurCents,
    priorNonComplianceCount: importer.priorNonComplianceCount,
  });
  decl.holdingEvaluation = liveHolding;

  if (decl.periodType === 'QUARTERLY' && !liveHolding.quarterly80PctCompliant) {
    const err = new Error(
      `Art. 22(2) 80% Quarterly Certificate Holding Shortfall: need ${liveHolding.required80PctCertificates}, hold ${liveHolding.certificatesHeld}`
    );
    err.code = 'QUARTERLY_80PCT_HOLDING_SHORTFALL';
    err.statusCode = 409;
    throw err;
  }
  if (decl.periodType === 'ANNUAL' && !liveHolding.annualSurrenderCompliant) {
    const err = new Error(
      `Art. 22(1) Annual Certificate Surrender Shortfall: need ${liveHolding.ytdRequiredCertificates}, hold ${liveHolding.certificatesHeld}`
    );
    err.code = 'CERTIFICATE_SHORTFALL';
    err.statusCode = 409;
    throw err;
  }

  const etsPrice = state.marketConfig.weeklyEuEtsPriceEurCents;
  const jeIds = [];

  if (decl.periodType === 'ANNUAL' && decl.ytdRequiredCertificates > 0) {
    const surrenderCount = decl.ytdRequiredCertificates;
    const surrenderValueEurCents = surrenderCount * etsPrice;
    importer.certificatesHeld -= surrenderCount;
    importer.certificatesSurrenderedYtd += surrenderCount;

    const jeAccrual = postBalancedJournalEntry(state, {
      importerId: importer.id,
      importerEori: importer.eori,
      memberState: importer.memberState,
      referenceType: 'CBAM_ANNUAL_SURRENDER',
      referenceId: decl.id,
      standard: 'IAS_37_IFRIC_3',
      description: `Annual CBAM Surrender of ${surrenderCount} Certificates (${decl.reportingYear})`,
      lines: [
        { accountCode: '5420', accountName: 'CBAM Carbon Border Compliance Expense', debitEurCents: surrenderValueEurCents, creditEurCents: 0 },
        { accountCode: '2180', accountName: 'CBAM Surrender Obligation Liability', debitEurCents: 0, creditEurCents: surrenderValueEurCents },
        { accountCode: '2180', accountName: 'CBAM Surrender Obligation Liability', debitEurCents: surrenderValueEurCents, creditEurCents: 0 },
        { accountCode: '1450', accountName: 'CBAM Certificate Inventory (Asset)', debitEurCents: 0, creditEurCents: surrenderValueEurCents },
      ],
    });
    jeIds.push(jeAccrual.id);
  } else if (decl.periodType === 'QUARTERLY' && decl.periodRequiredCertificates > 0) {
    const accrualValueEurCents = decl.periodRequiredCertificates * etsPrice;
    const jeQuarter = postBalancedJournalEntry(state, {
      importerId: importer.id,
      importerEori: importer.eori,
      memberState: importer.memberState,
      referenceType: 'CBAM_QUARTERLY_ACCRUAL',
      referenceId: decl.id,
      standard: 'IAS_37',
      description: `Quarterly IAS 37 CBAM Accrual (${decl.reportingYear}-${decl.quarter}, ${decl.periodRequiredCertificates} certs)`,
      lines: [
        { accountCode: '5420', accountName: 'CBAM Carbon Border Compliance Expense', debitEurCents: accrualValueEurCents, creditEurCents: 0 },
        { accountCode: '2180', accountName: 'CBAM Surrender Obligation Liability', debitEurCents: 0, creditEurCents: accrualValueEurCents },
      ],
    });
    jeIds.push(jeQuarter.id);
  }

  decl.status = 'CERTIFIED_SURRENDERED';
  decl.certifiedBy = actor.id;
  decl.certifiedAt = new Date().toISOString();
  decl.journalEntryIds = jeIds;

  decl.declarationCert = signEd25519Token(state, 'CBDC1', {
    declarationId: decl.id,
    importerEori: decl.importerEori,
    regime: decl.regime,
    reportingYear: decl.reportingYear,
    periodType: decl.periodType,
    quarter: decl.quarter,
    totalMassKg: decl.totalMassKg,
    totalChargeableEmissionsGrams: decl.totalChargeableEmissionsGrams,
    ytdRequiredCertificates: decl.ytdRequiredCertificates,
    certifiedBy: actor.id,
    certifiedAt: decl.certifiedAt,
  });

  decl.holdingCert = signEd25519Token(state, 'CBCH1', {
    declarationId: decl.id,
    importerEori: decl.importerEori,
    required80PctCertificates: liveHolding.required80PctCertificates,
    certificatesHeld: importer.certificatesHeld,
    quarterly80PctCompliant: liveHolding.quarterly80PctCompliant,
    certifiedAt: decl.certifiedAt,
  });

  appendAudit(state, actor, 'DECLARATION_CERTIFIED', 'DECLARATION', decl.id, {
    eori: decl.importerEori,
    periodType: decl.periodType,
    quarter: decl.quarter,
    kid: decl.declarationCert.kid,
    jeIds,
  });
  return decl;
}

module.exports = {
  EORI_REGEX,
  assertNotAuditFrozen,
  createImporter,
  createInstallation,
  certifyInstallation,
  recordShipment,
  purchaseCertificates,
  repurchaseCertificates,
  createDeclaration,
  certifyDeclaration,
};
