'use strict';

const {
  randomId,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
  toBigIntInt,
  canAccessMemberState,
} = require('./security');
const {
  validateEori,
  lookupCnCode,
  calculateEmbeddedEmissions,
  evaluateDeMinimis,
  evaluateCertificateAccount,
  DEFAULT_ETS_PRICE_EUR_CENTS,
  DEFAULT_PENALTY_EUR_CENTS,
} = require('./cbam-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;
const NON_WAIVABLE_SCOPE_TYPES = new Set([
  'UNAUTHORIZED_DECLARANT',
  'CERTIFICATE_SURRENDER_SHORTFALL',
]);

function isPeriodLocked(state, importerId, reportingYear, quarter = null) {
  const year = Number(reportingYear);
  return (state.declarations || []).some((d) => {
    if (d.importerId !== importerId || Number(d.reportingYear) !== year) return false;
    if (d.status !== 'CERTIFIED') return false;
    if (d.periodType === 'FY') return true;
    if (quarter && d.quarter === quarter) return true;
    return false;
  });
}

function getActiveFreeze(state, memberState = null) {
  const g = state.governance || {};
  if (g.globalFreeze?.active) return g.globalFreeze;
  if (memberState && g.memberStateFreezes?.[memberState]?.active) {
    return g.memberStateFreezes[memberState];
  }
  return null;
}

function registerImporter(state, actor, input) {
  const eoriCheck = validateEori(input.eori);
  if (!eoriCheck.valid) {
    const err = new Error(eoriCheck.reason);
    err.status = 400;
    err.code = eoriCheck.code;
    throw err;
  }
  if ((state.importers || []).some((i) => i.eori === eoriCheck.eori)) {
    const err = new Error(`Importer EORI ${eoriCheck.eori} is already registered`);
    err.status = 409;
    err.code = 'DUPLICATE_EORI';
    throw err;
  }
  const declarantStatus = String(input.declarantStatus || 'AUTHORIZED').toUpperCase();
  if (!['AUTHORIZED', 'PENDING', 'REVOKED'].includes(declarantStatus)) {
    const err = new Error('declarantStatus must be AUTHORIZED, PENDING, or REVOKED');
    err.status = 400;
    err.code = 'INVALID_DECLARANT_STATUS';
    throw err;
  }
  const holdingThresholdBps = toBigIntInt(input.holdingThresholdBps ?? 5000, 'holdingThresholdBps');
  if (holdingThresholdBps < 5000n || holdingThresholdBps > 10000n) {
    const err = new Error('holdingThresholdBps must be between 5000 (50% Omnibus) and 10000 (100%)');
    err.status = 400;
    err.code = 'INVALID_HOLDING_THRESHOLD';
    throw err;
  }

  const record = {
    id: input.id || randomId('imp'),
    eori: eoriCheck.eori,
    memberState: eoriCheck.memberState,
    legalName: String(input.legalName || 'EU Importer Entity').trim(),
    cbamAccountNumber: String(input.cbamAccountNumber || `CBAM-${eoriCheck.memberState}-${Math.floor(100000 + Math.random() * 899999)}`).trim(),
    declarantStatus,
    holdingThresholdBps: holdingThresholdBps.toString(),
    contactEmail: String(input.contactEmail || 'cbam@importer.eu').trim(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.importers.push(record);
  appendAudit(state, {
    action: 'importer.registered',
    actor,
    memberState: record.memberState,
    targetId: record.id,
    details: { eori: record.eori, declarantStatus: record.declarantStatus, memberState: record.memberState },
  });
  return record;
}

function registerInstallation(state, actor, input) {
  const countryCode = String(input.countryCode || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(countryCode)) {
    const err = new Error('countryCode must be a 2-letter ISO country code');
    err.status = 400;
    err.code = 'INVALID_COUNTRY_CODE';
    throw err;
  }
  const sector = String(input.sector || 'IRON_STEEL').toUpperCase();
  const allowedSectors = new Set(['IRON_STEEL', 'ALUMINUM', 'CEMENT', 'FERTILIZERS', 'HYDROGEN', 'ELECTRICITY']);
  if (!allowedSectors.has(sector)) {
    const err = new Error(`Unsupported Annex I sector: ${sector}`);
    err.status = 400;
    err.code = 'INVALID_SECTOR';
    throw err;
  }

  const record = {
    id: input.id || randomId('inst'),
    name: String(input.name || 'Non-EU Production Installation').trim(),
    operatorName: String(input.operatorName || 'Producer Operator Ltd.').trim(),
    countryCode,
    unLocode: String(input.unLocode || `${countryCode}XXX`).trim().toUpperCase(),
    sector,
    productionRoute: String(input.productionRoute || 'EAF').toUpperCase(),
    accreditedVerifierName: String(input.accreditedVerifierName || 'TUV Rheinland ISO 14065').trim(),
    verifierAccreditationId: String(input.verifierAccreditationId || 'DAkkS-EU-CBAM-14065').trim(),
    originCarbonScheme: input.originCarbonScheme ? String(input.originCarbonScheme) : null,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.installations.push(record);
  appendAudit(state, {
    action: 'installation.registered',
    actor,
    targetId: record.id,
    details: { name: record.name, countryCode: record.countryCode, sector: record.sector },
  });
  return record;
}

function submitEmissionsDisclosure(state, actor, input) {
  const inst = (state.installations || []).find((x) => x.id === input.installationId);
  if (!inst) {
    const err = new Error(`Installation not found: ${input.installationId}`);
    err.status = 404;
    err.code = 'INSTALLATION_NOT_FOUND';
    throw err;
  }
  const cn = lookupCnCode(input.cnCode);
  const reportingYear = Number(input.reportingYear || 2026);
  const directSee = toBigIntInt(input.directSeeGco2ePerUnit ?? 0, 'directSeeGco2ePerUnit');
  const indirectSee = toBigIntInt(input.indirectSeeGco2ePerUnit ?? 0, 'indirectSeeGco2ePerUnit');

  // Preview 1-unit calculation to validate precursors & arithmetic
  const unitPreview = calculateEmbeddedEmissions({
    cnCode: cn.cnCode,
    reportingYear,
    netMassKg: cn.unit === 'MWH' ? 0 : 1000,
    quantityMwhMilli: cn.unit === 'MWH' ? 1000 : 0,
    methodology: 'ACTUAL_UNVERIFIED',
    directSeeGco2ePerUnit: directSee,
    indirectSeeGco2ePerUnit: indirectSee,
    precursors: input.precursors || [],
  });

  const record = {
    id: input.id || randomId('em'),
    installationId: inst.id,
    installationName: inst.name,
    countryCode: inst.countryCode,
    cnCode: cn.cnCode,
    sector: cn.sector,
    reportingYear,
    productionRoute: String(input.productionRoute || inst.productionRoute).toUpperCase(),
    directSeeGco2ePerUnit: directSee.toString(),
    indirectSeeGco2ePerUnit: indirectSee.toString(),
    precursors: Array.isArray(input.precursors) ? input.precursors : [],
    totalDirectSeeGco2ePerUnit: unitPreview.totalDirectSeeGco2ePerUnit,
    totalIndirectSeeGco2ePerUnit: unitPreview.totalIndirectSeeGco2ePerUnit,
    verificationStatus: 'PENDING_VERIFICATION',
    submittedBy: actorLabel(actor),
    submittedById: actorIdentity(actor),
    submittedAt: new Date().toISOString(),
    verifiedBy: null,
    verifiedAt: null,
    verifierAccreditationId: null,
    certificate: null,
  };

  state.emissionsDisclosures.push(record);
  appendAudit(state, {
    action: 'emissions.disclosure_submitted',
    actor,
    targetId: record.id,
    details: {
      installationId: inst.id,
      cnCode: cn.cnCode,
      reportingYear,
      totalDirectSeeGco2ePerUnit: record.totalDirectSeeGco2ePerUnit,
    },
  });
  return record;
}

function verifyEmissionsDisclosure(state, actor, disclosureId, input = {}) {
  const rec = (state.emissionsDisclosures || []).find((x) => x.id === disclosureId);
  if (!rec) {
    const err = new Error('Emissions disclosure not found');
    err.status = 404;
    err.code = 'DISCLOSURE_NOT_FOUND';
    throw err;
  }
  if (rec.verificationStatus === 'ACTUAL_VERIFIED') {
    const err = new Error('Emissions disclosure is already verified and sealed');
    err.status = 409;
    err.code = 'ALREADY_VERIFIED';
    throw err;
  }
  // Dual-Control SoD (ISO 14065 / EU 2023/956 Art. 8 independent verification)
  if (rec.submittedById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: submitter cannot independently verify their own emissions disclosure');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const inst = (state.installations || []).find((x) => x.id === rec.installationId);
  rec.verificationStatus = 'ACTUAL_VERIFIED';
  rec.verifiedBy = actorLabel(actor);
  rec.verifiedAt = new Date().toISOString();
  rec.verifierAccreditationId = String(
    input.verifierAccreditationId || inst?.verifierAccreditationId || 'ISO14065-EU-CBAM'
  );
  rec.verificationNotes = String(input.notes || 'Materiality threshold <5% verified per EU Reg 2018/2067').trim();

  const cert = signCertificate(state, 'CBEM1', {
    disclosureId: rec.id,
    installationId: rec.installationId,
    countryCode: rec.countryCode,
    cnCode: rec.cnCode,
    reportingYear: rec.reportingYear,
    totalDirectSeeGco2ePerUnit: rec.totalDirectSeeGco2ePerUnit,
    totalIndirectSeeGco2ePerUnit: rec.totalIndirectSeeGco2ePerUnit,
    verifierAccreditationId: rec.verifierAccreditationId,
    verifiedBy: rec.verifiedBy,
  });
  rec.certificate = cert;

  appendAudit(state, {
    action: 'emissions.disclosure_verified',
    actor,
    targetId: rec.id,
    details: {
      installationId: rec.installationId,
      cnCode: rec.cnCode,
      kid: cert.kid,
      verifierAccreditationId: rec.verifierAccreditationId,
    },
  });
  return rec;
}

function recordImportConsignment(state, actor, input) {
  const importer = (state.importers || []).find((i) => i.id === input.importerId || i.eori === input.eori);
  if (!importer) {
    const err = new Error(`Importer not found: ${input.importerId || input.eori}`);
    err.status = 404;
    err.code = 'IMPORTER_NOT_FOUND';
    throw err;
  }
  const freeze = getActiveFreeze(state, importer.memberState);
  if (freeze) {
    const err = new Error(`Customs import processing is frozen: ${freeze.reason}`);
    err.status = 423;
    err.code = 'CUSTOMS_FREEZE_ACTIVE';
    throw err;
  }
  const reportingYear = Number(input.reportingYear || 2026);
  const quarter = String(input.quarter || 'Q1').toUpperCase();
  if (!['Q1', 'Q2', 'Q3', 'Q4'].includes(quarter)) {
    const err = new Error('quarter must be Q1, Q2, Q3, or Q4');
    err.status = 400;
    err.code = 'INVALID_QUARTER';
    throw err;
  }
  if (isPeriodLocked(state, importer.id, reportingYear, quarter)) {
    const err = new Error(`Period ${reportingYear}-${quarter} for ${importer.eori} is locked by a certified CBAM declaration`);
    err.status = 423;
    err.code = 'DECLARATION_LOCKED';
    throw err;
  }

  const inst = input.installationId
    ? (state.installations || []).find((x) => x.id === input.installationId)
    : null;
  if (input.installationId && !inst) {
    const err = new Error(`Installation not found: ${input.installationId}`);
    err.status = 404;
    err.code = 'INSTALLATION_NOT_FOUND';
    throw err;
  }

  let methodology = input.methodology ? String(input.methodology).toUpperCase() : null;
  let directSee = input.directSeeGco2ePerUnit;
  let indirectSee = input.indirectSeeGco2ePerUnit;
  let precursors = input.precursors;
  let disclosureId = input.disclosureId || null;

  if (disclosureId) {
    const disc = (state.emissionsDisclosures || []).find((d) => d.id === disclosureId);
    if (!disc) {
      const err = new Error(`Emissions disclosure not found: ${disclosureId}`);
      err.status = 404;
      err.code = 'DISCLOSURE_NOT_FOUND';
      throw err;
    }
    methodology = disc.verificationStatus === 'ACTUAL_VERIFIED' ? 'ACTUAL_VERIFIED' : 'ACTUAL_UNVERIFIED';
    directSee = disc.directSeeGco2ePerUnit;
    indirectSee = disc.indirectSeeGco2ePerUnit;
    precursors = disc.precursors;
  }
  methodology = methodology || 'DEFAULT_FALLBACK';

  const etsPrice = input.etsPriceEurCentsPerTonne ?? state.config?.weeklyEtsPriceEurCents ?? DEFAULT_ETS_PRICE_EUR_CENTS;
  const calc = calculateEmbeddedEmissions({
    cnCode: input.cnCode,
    reportingYear,
    netMassKg: input.netMassKg,
    quantityMwhMilli: input.quantityMwhMilli,
    methodology,
    directSeeGco2ePerUnit: directSee,
    indirectSeeGco2ePerUnit: indirectSee,
    precursors,
    etsPriceEurCentsPerTonne: etsPrice,
    originCarbonPricePaid: input.originCarbonPricePaid,
    strictOriginVerification: Boolean(input.strictOriginVerification),
    cscfBps: input.cscfBps ?? 10000,
    penaltyEurCentsPerTonne: state.config?.penaltyEurCentsPerTonne ?? DEFAULT_PENALTY_EUR_CENTS,
  });

  const mrn = String(input.mrn || `26${importer.memberState}${Math.floor(100000000000 + Math.random() * 899999999999)}`).trim().toUpperCase();
  if ((state.imports || []).some((x) => x.mrn === mrn)) {
    const err = new Error(`Duplicate customs MRN detected: ${mrn}`);
    err.status = 409;
    err.code = 'DUPLICATE_MRN';
    throw err;
  }

  const record = {
    id: input.id || randomId('imp_lot'),
    mrn,
    importerId: importer.id,
    eori: importer.eori,
    memberState: importer.memberState,
    installationId: inst?.id || null,
    installationName: inst?.name || 'Default / Unspecified Installation',
    originCountry: String(input.originCountry || inst?.countryCode || 'TR').toUpperCase(),
    disclosureId,
    quarter,
    ...calc,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.imports.push(record);
  const deMinimis = evaluateDeMinimis(state.imports, importer.id, reportingYear);

  appendAudit(state, {
    action: 'import.recorded',
    actor,
    memberState: importer.memberState,
    targetId: record.id,
    details: {
      mrn: record.mrn,
      eori: importer.eori,
      cnCode: record.cnCode,
      methodology: record.methodology,
      netChargeableTco2e: record.netChargeableTco2e,
      certificatesRequired: record.certificatesRequired,
      deMinimisStatus: deMinimis.status,
    },
  });

  return { consignment: record, deMinimis };
}

function purchaseCertificates(state, actor, input) {
  const importer = (state.importers || []).find((i) => i.id === input.importerId || i.eori === input.eori);
  if (!importer) {
    const err = new Error('Importer not found');
    err.status = 404;
    err.code = 'IMPORTER_NOT_FOUND';
    throw err;
  }
  const reportingYear = Number(input.reportingYear || 2026);
  const qty = toBigIntInt(input.quantityCertificates, 'quantityCertificates');
  if (qty <= 0n) {
    const err = new Error('quantityCertificates must be positive');
    err.status = 400;
    err.code = 'INVALID_QUANTITY';
    throw err;
  }
  const unitPrice = toBigIntInt(
    input.unitPriceEurCents ?? state.config?.weeklyEtsPriceEurCents ?? DEFAULT_ETS_PRICE_EUR_CENTS,
    'unitPriceEurCents'
  );
  const totalEurCents = qty * unitPrice;

  const txn = {
    id: input.id || randomId('cert_tx'),
    type: 'PURCHASE',
    status: 'SETTLED',
    importerId: importer.id,
    eori: importer.eori,
    memberState: importer.memberState,
    reportingYear,
    quantityCertificates: qty.toString(),
    unitPriceEurCents: unitPrice.toString(),
    totalEurCents: totalEurCents.toString(),
    registryRef: String(input.registryRef || `EU-CBAM-BUY-${Date.now()}`).trim(),
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
  };

  state.certificateTransactions.push(txn);
  appendAudit(state, {
    action: 'certificates.purchased',
    actor,
    memberState: importer.memberState,
    targetId: txn.id,
    details: { eori: importer.eori, reportingYear, quantityCertificates: txn.quantityCertificates, totalEurCents: txn.totalEurCents },
  });
  const account = evaluateCertificateAccount(
    state.certificateTransactions,
    state.imports,
    importer.id,
    reportingYear,
    BigInt(importer.holdingThresholdBps || '5000'),
    BigInt(state.config?.penaltyEurCentsPerTonne ?? DEFAULT_PENALTY_EUR_CENTS)
  );
  return { transaction: txn, account };
}

function repurchaseCertificates(state, actor, input) {
  const importer = (state.importers || []).find((i) => i.id === input.importerId || i.eori === input.eori);
  if (!importer) {
    const err = new Error('Importer not found');
    err.status = 404;
    err.code = 'IMPORTER_NOT_FOUND';
    throw err;
  }
  const reportingYear = Number(input.reportingYear || 2026);
  const qty = toBigIntInt(input.quantityCertificates, 'quantityCertificates');
  if (qty <= 0n) {
    const err = new Error('quantityCertificates must be positive');
    err.status = 400;
    err.code = 'INVALID_QUANTITY';
    throw err;
  }

  const acct = evaluateCertificateAccount(
    state.certificateTransactions,
    state.imports,
    importer.id,
    reportingYear,
    BigInt(importer.holdingThresholdBps || '5000')
  );
  if (qty > BigInt(acct.heldBalanceCertificates)) {
    const err = new Error(`Insufficient CBAM certificate balance: held=${acct.heldBalanceCertificates}, requested=${qty}`);
    err.status = 409;
    err.code = 'INSUFFICIENT_CERTIFICATES';
    throw err;
  }
  // Art. 23(2) Statutory 1/3 Repurchase Limit
  if (qty > BigInt(acct.remainingRepurchaseQuotaCertificates)) {
    const err = new Error(
      `EU 2023/956 Art. 23(2) 1/3 repurchase cap exceeded: remaining quota=${acct.remainingRepurchaseQuotaCertificates}, requested=${qty}`
    );
    err.status = 409;
    err.code = 'REPURCHASE_CAP_EXCEEDED';
    throw err;
  }

  const unitPrice = toBigIntInt(
    input.unitPriceEurCents ?? state.config?.weeklyEtsPriceEurCents ?? DEFAULT_ETS_PRICE_EUR_CENTS,
    'unitPriceEurCents'
  );
  const totalEurCents = qty * unitPrice;

  const txn = {
    id: input.id || randomId('cert_tx'),
    type: 'REPURCHASE',
    status: 'SETTLED',
    importerId: importer.id,
    eori: importer.eori,
    memberState: importer.memberState,
    reportingYear,
    quantityCertificates: qty.toString(),
    unitPriceEurCents: unitPrice.toString(),
    totalEurCents: totalEurCents.toString(),
    registryRef: String(input.registryRef || `EU-CBAM-REPURCH-${Date.now()}`).trim(),
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
  };

  state.certificateTransactions.push(txn);
  appendAudit(state, {
    action: 'certificates.repurchased',
    actor,
    memberState: importer.memberState,
    targetId: txn.id,
    details: { eori: importer.eori, reportingYear, quantityCertificates: txn.quantityCertificates },
  });
  const updated = evaluateCertificateAccount(
    state.certificateTransactions,
    state.imports,
    importer.id,
    reportingYear,
    BigInt(importer.holdingThresholdBps || '5000')
  );
  return { transaction: txn, account: updated };
}

function submitSurrender(state, actor, input) {
  const importer = (state.importers || []).find((i) => i.id === input.importerId || i.eori === input.eori);
  if (!importer) {
    const err = new Error('Importer not found');
    err.status = 404;
    err.code = 'IMPORTER_NOT_FOUND';
    throw err;
  }
  const reportingYear = Number(input.reportingYear || 2026);
  const qty = toBigIntInt(input.quantityCertificates, 'quantityCertificates');
  if (qty <= 0n) {
    const err = new Error('quantityCertificates must be positive');
    err.status = 400;
    err.code = 'INVALID_QUANTITY';
    throw err;
  }
  const acct = evaluateCertificateAccount(
    state.certificateTransactions,
    state.imports,
    importer.id,
    reportingYear,
    BigInt(importer.holdingThresholdBps || '5000')
  );
  if (qty > BigInt(acct.heldBalanceCertificates)) {
    const err = new Error(`Insufficient CBAM certificate balance to surrender: held=${acct.heldBalanceCertificates}, requested=${qty}`);
    err.status = 409;
    err.code = 'INSUFFICIENT_CERTIFICATES';
    throw err;
  }
  const unitPrice = toBigIntInt(
    input.unitPriceEurCents ?? state.config?.weeklyEtsPriceEurCents ?? DEFAULT_ETS_PRICE_EUR_CENTS,
    'unitPriceEurCents'
  );
  const txn = {
    id: input.id || randomId('surr'),
    type: 'SURRENDER',
    status: 'PENDING_CERTIFICATION',
    importerId: importer.id,
    eori: importer.eori,
    memberState: importer.memberState,
    reportingYear,
    quantityCertificates: qty.toString(),
    unitPriceEurCents: unitPrice.toString(),
    totalEurCents: (qty * unitPrice).toString(),
    registryRef: String(input.registryRef || `EU-CBAM-SURR-${Date.now()}`).trim(),
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };
  state.certificateTransactions.push(txn);
  appendAudit(state, {
    action: 'certificates.surrender_submitted',
    actor,
    memberState: importer.memberState,
    targetId: txn.id,
    details: { eori: importer.eori, reportingYear, quantityCertificates: txn.quantityCertificates },
  });
  return txn;
}

function certifySurrender(state, actor, surrenderId) {
  const txn = (state.certificateTransactions || []).find((t) => t.id === surrenderId && t.type === 'SURRENDER');
  if (!txn) {
    const err = new Error('Surrender transaction not found');
    err.status = 404;
    err.code = 'SURRENDER_NOT_FOUND';
    throw err;
  }
  if (txn.status === 'CERTIFIED') {
    const err = new Error('Surrender transaction is already certified');
    err.status = 409;
    err.code = 'ALREADY_CERTIFIED';
    throw err;
  }
  if (txn.createdById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: submitter cannot certify their own CBAM certificate surrender');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const importer = (state.importers || []).find((i) => i.id === txn.importerId);
  const acct = evaluateCertificateAccount(
    state.certificateTransactions,
    state.imports,
    txn.importerId,
    txn.reportingYear,
    BigInt(importer?.holdingThresholdBps || '5000')
  );
  if (BigInt(txn.quantityCertificates) > BigInt(acct.heldBalanceCertificates)) {
    const err = new Error('Insufficient held CBAM certificates at certification time');
    err.status = 409;
    err.code = 'INSUFFICIENT_CERTIFICATES';
    throw err;
  }

  txn.status = 'CERTIFIED';
  txn.certifiedBy = actorLabel(actor);
  txn.certifiedAt = new Date().toISOString();
  txn.certificate = signCertificate(state, 'CBSR1', {
    surrenderId: txn.id,
    importerId: txn.importerId,
    eori: txn.eori,
    memberState: txn.memberState,
    reportingYear: txn.reportingYear,
    quantityCertificates: txn.quantityCertificates,
    totalEurCents: txn.totalEurCents,
    registryRef: txn.registryRef,
    certifiedBy: txn.certifiedBy,
  });

  appendAudit(state, {
    action: 'certificates.surrender_certified',
    actor,
    memberState: txn.memberState,
    targetId: txn.id,
    details: { eori: txn.eori, quantityCertificates: txn.quantityCertificates, kid: txn.certificate.kid },
  });
  const updatedAccount = evaluateCertificateAccount(
    state.certificateTransactions,
    state.imports,
    txn.importerId,
    txn.reportingYear,
    BigInt(importer?.holdingThresholdBps || '5000')
  );
  return { transaction: txn, account: updatedAccount };
}

function draftDeclaration(state, actor, input) {
  const importer = (state.importers || []).find((i) => i.id === input.importerId || i.eori === input.eori);
  if (!importer) {
    const err = new Error('Importer not found');
    err.status = 404;
    err.code = 'IMPORTER_NOT_FOUND';
    throw err;
  }
  const reportingYear = Number(input.reportingYear || 2026);
  const periodType = String(input.periodType || 'FY').toUpperCase();
  const quarter = periodType === 'QUARTERLY' ? String(input.quarter || 'Q1').toUpperCase() : null;
  if (!['FY', 'QUARTERLY'].includes(periodType)) {
    const err = new Error('periodType must be FY or QUARTERLY');
    err.status = 400;
    err.code = 'INVALID_PERIOD_TYPE';
    throw err;
  }

  const scopedImports = (state.imports || []).filter((imp) => {
    if (imp.importerId !== importer.id || Number(imp.reportingYear) !== reportingYear) return false;
    if (periodType === 'QUARTERLY' && imp.quarter !== quarter) return false;
    return true;
  });

  let totalMassKg = 0n;
  let totalDirectGco2e = 0n;
  let totalIndirectGco2e = 0n;
  let totalFreeAllocGco2e = 0n;
  let totalOriginDeductionGco2e = 0n;
  let totalNetChargeableGco2e = 0n;
  let totalCertificatesRequired = 0n;
  let totalLiabilityEurCents = 0n;
  let unverifiedActualCount = 0;

  for (const imp of scopedImports) {
    totalMassKg += BigInt(imp.netMassKg || '0');
    totalDirectGco2e += BigInt(imp.directEmissionsGco2e || '0');
    totalIndirectGco2e += BigInt(imp.indirectEmissionsGco2e || '0');
    totalFreeAllocGco2e += BigInt(imp.freeAllocationDeductionGco2e || '0');
    totalOriginDeductionGco2e += BigInt(imp.carbonPriceDeductionGco2e || '0');
    totalNetChargeableGco2e += BigInt(imp.netChargeableEmissionsGco2e || '0');
    totalCertificatesRequired += BigInt(imp.certificatesRequired || '0');
    totalLiabilityEurCents += BigInt(imp.estimatedLiabilityEurCents || '0');
    if (imp.methodology === 'ACTUAL_UNVERIFIED') unverifiedActualCount += 1;
  }

  const deMinimis = evaluateDeMinimis(state.imports, importer.id, reportingYear);
  const account = evaluateCertificateAccount(
    state.certificateTransactions,
    state.imports,
    importer.id,
    reportingYear,
    BigInt(importer.holdingThresholdBps || '5000')
  );

  const rec = {
    id: input.id || randomId('decl'),
    importerId: importer.id,
    eori: importer.eori,
    memberState: importer.memberState,
    legalName: importer.legalName,
    cbamAccountNumber: importer.cbamAccountNumber,
    reportingYear,
    periodType,
    quarter,
    status: 'DRAFT',
    importCount: scopedImports.length,
    importIds: scopedImports.map((x) => x.id),
    unverifiedActualCount,
    totalMassKg: totalMassKg.toString(),
    totalDirectEmissionsGco2e: totalDirectGco2e.toString(),
    totalIndirectEmissionsGco2e: totalIndirectGco2e.toString(),
    totalFreeAllocationDeductionGco2e: totalFreeAllocGco2e.toString(),
    totalCarbonPriceDeductionGco2e: totalOriginDeductionGco2e.toString(),
    totalNetChargeableEmissionsGco2e: totalNetChargeableGco2e.toString(),
    totalCertificatesRequired: totalCertificatesRequired.toString(),
    totalLiabilityEurCents: totalLiabilityEurCents.toString(),
    deMinimisStatus: deMinimis.status,
    obligatedDeclarant: deMinimis.obligated,
    surrenderedCertificatesAtDraft: account.surrenderedCertificates,
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };

  state.declarations.push(rec);
  appendAudit(state, {
    action: 'declaration.drafted',
    actor,
    memberState: importer.memberState,
    targetId: rec.id,
    details: { eori: importer.eori, reportingYear, periodType, quarter, totalCertificatesRequired: rec.totalCertificatesRequired },
  });
  return rec;
}

function certifyDeclaration(state, actor, declarationId) {
  const decl = (state.declarations || []).find((d) => d.id === declarationId);
  if (!decl) {
    const err = new Error('CBAM declaration not found');
    err.status = 404;
    err.code = 'DECLARATION_NOT_FOUND';
    throw err;
  }
  if (decl.status === 'CERTIFIED') {
    const err = new Error('CBAM declaration is already certified and locked');
    err.status = 409;
    err.code = 'ALREADY_CERTIFIED';
    throw err;
  }
  if (decl.createdById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: preparer cannot certify their own CBAM declaration');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const importer = (state.importers || []).find((i) => i.id === decl.importerId);
  const deMinimis = evaluateDeMinimis(state.imports, decl.importerId, decl.reportingYear);
  if (deMinimis.obligated && importer.declarantStatus !== 'AUTHORIZED') {
    const err = new Error(`Importer ${importer.eori} lacks Authorized CBAM Declarant status (Art. 5/17)`);
    err.status = 409;
    err.code = 'UNAUTHORIZED_DECLARANT';
    throw err;
  }

  // Re-evaluate imports in period for unverified actuals
  const scopedImports = (state.imports || []).filter((imp) => {
    if (imp.importerId !== decl.importerId || Number(imp.reportingYear) !== Number(decl.reportingYear)) return false;
    if (decl.periodType === 'QUARTERLY' && imp.quarter !== decl.quarter) return false;
    return true;
  });
  const unverified = scopedImports.filter((imp) => imp.methodology === 'ACTUAL_UNVERIFIED');
  if (unverified.length > 0 && deMinimis.obligated) {
    const err = new Error(
      `Art. 8 blocks certification: ${unverified.length} import consignment(s) still have ACTUAL_UNVERIFIED emissions`
    );
    err.status = 409;
    err.code = 'UNVERIFIED_ACTUALS_PRESENT';
    throw err;
  }

  const account = evaluateCertificateAccount(
    state.certificateTransactions,
    state.imports,
    decl.importerId,
    decl.reportingYear,
    BigInt(importer.holdingThresholdBps || '5000')
  );

  if (deMinimis.obligated && Number(decl.reportingYear) >= 2026) {
    if (decl.periodType === 'FY' && BigInt(account.annualSurrenderShortfallCertificates) > 0n) {
      const err = new Error(
        `Art. 22(1) Annual CBAM certificate surrender shortfall: ${account.annualSurrenderShortfallCertificates} certificates remaining`
      );
      err.status = 409;
      err.code = 'CERTIFICATE_SHORTFALL';
      throw err;
    }
    if (decl.periodType === 'QUARTERLY' && !account.quarterlyHoldingCompliant) {
      const err = new Error(
        `Art. 22(2) Quarterly certificate holding shortfall: ${account.holdingShortfallCertificates} certificates short`
      );
      err.status = 409;
      err.code = 'QUARTERLY_HOLDING_SHORTFALL';
      throw err;
    }
  }

  decl.status = 'CERTIFIED';
  decl.unverifiedActualCount = unverified.length;
  decl.surrenderedCertificatesAtCertification = account.surrenderedCertificates;
  decl.certifiedBy = actorLabel(actor);
  decl.certifiedAt = new Date().toISOString();
  decl.certificate = signCertificate(state, 'CBDC1', {
    declarationId: decl.id,
    importerId: decl.importerId,
    eori: decl.eori,
    memberState: decl.memberState,
    reportingYear: decl.reportingYear,
    periodType: decl.periodType,
    quarter: decl.quarter,
    totalNetChargeableEmissionsGco2e: decl.totalNetChargeableEmissionsGco2e,
    totalCertificatesRequired: decl.totalCertificatesRequired,
    surrenderedCertificates: account.surrenderedCertificates,
    certifiedBy: decl.certifiedBy,
  });

  appendAudit(state, {
    action: 'declaration.certified',
    actor,
    memberState: decl.memberState,
    targetId: decl.id,
    details: {
      eori: decl.eori,
      reportingYear: decl.reportingYear,
      periodType: decl.periodType,
      kid: decl.certificate.kid,
    },
  });
  return decl;
}

function requestWaiver(state, actor, input) {
  const scopeType = String(input.scopeType || 'PROVISIONAL_DEFAULT_GRACE').toUpperCase();
  if (NON_WAIVABLE_SCOPE_TYPES.has(scopeType)) {
    const err = new Error(`EU 2023/956 forbids administrative waivers for statutory requirement: ${scopeType}`);
    err.status = 403;
    err.code = 'NON_WAIVABLE_STATUTORY_LIMIT';
    throw err;
  }
  const importer = (state.importers || []).find((i) => i.id === input.importerId || i.eori === input.eori);
  if (!importer) {
    const err = new Error('Importer not found for waiver');
    err.status = 404;
    err.code = 'IMPORTER_NOT_FOUND';
    throw err;
  }
  const rec = {
    id: input.id || randomId('waiv'),
    importerId: importer.id,
    eori: importer.eori,
    memberState: importer.memberState,
    reportingYear: Number(input.reportingYear || 2026),
    scopeType,
    justification: String(input.justification || 'Temporary administrative grace pending verifier accreditation renewal').trim(),
    expiresAt: input.expiresAt || new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedById: actorIdentity(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    revokedAt: null,
    certificate: null,
  };
  state.waivers.push(rec);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    memberState: importer.memberState,
    targetId: rec.id,
    details: { eori: importer.eori, scopeType: rec.scopeType },
  });
  return rec;
}

function approveWaiver(state, actor, waiverId) {
  const w = (state.waivers || []).find((x) => x.id === waiverId);
  if (!w) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (w.status !== 'PENDING_APPROVAL') {
    const err = new Error(`Waiver is not pending approval (current: ${w.status})`);
    err.status = 409;
    err.code = 'INVALID_WAIVER_STATE';
    throw err;
  }
  if (w.requestedById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: requester cannot approve their own CBAM waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  w.status = 'APPROVED';
  w.approvedBy = actorLabel(actor);
  w.approvedAt = new Date().toISOString();
  w.certificate = signCertificate(state, 'CBWA1', {
    waiverId: w.id,
    importerId: w.importerId,
    eori: w.eori,
    memberState: w.memberState,
    reportingYear: w.reportingYear,
    scopeType: w.scopeType,
    expiresAt: w.expiresAt,
    approvedBy: w.approvedBy,
  });
  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    memberState: w.memberState,
    targetId: w.id,
    details: { eori: w.eori, scopeType: w.scopeType, kid: w.certificate.kid },
  });
  return w;
}

function revokeWaiver(state, actor, waiverId, reason = 'Administrative revocation') {
  const w = (state.waivers || []).find((x) => x.id === waiverId);
  if (!w) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  w.status = 'REVOKED';
  w.revokedBy = actorLabel(actor);
  w.revokedAt = new Date().toISOString();
  w.revocationReason = String(reason);
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    memberState: w.memberState,
    targetId: w.id,
    details: { eori: w.eori, reason: w.revocationReason },
  });
  return w;
}

function toggleFreeze(state, actor, input) {
  if (!state.governance) state.governance = { globalFreeze: { active: false }, memberStateFreezes: {} };
  const active = Boolean(input.active);
  const reason = String(input.reason || 'EU Commission / National Competent Authority CBAM Audit Hold').trim();
  const memberState = input.memberState ? String(input.memberState).toUpperCase() : null;
  const payload = { active, reason, updatedBy: actorLabel(actor), updatedAt: new Date().toISOString() };

  if (memberState && memberState !== 'ALL') {
    if (!state.governance.memberStateFreezes) state.governance.memberStateFreezes = {};
    state.governance.memberStateFreezes[memberState] = payload;
  } else {
    state.governance.globalFreeze = payload;
  }
  appendAudit(state, {
    action: active ? 'governance.freeze_enabled' : 'governance.freeze_released',
    actor,
    memberState: memberState || 'ALL',
    targetId: memberState || 'GLOBAL',
    details: { active, reason },
  });
  return state.governance;
}

function evaluateCustomsGate(state, query = {}) {
  const reportingYear = Number(query.reportingYear || 2026);
  const importer = (state.importers || []).find(
    (i) => i.id === query.importerId || (query.eori && i.eori === String(query.eori).toUpperCase())
  );
  if (!importer) {
    return {
      decision: 'BLOCKED',
      code: 'IMPORTER_NOT_FOUND',
      blockers: ['IMPORTER_NOT_REGISTERED'],
      warnings: [],
    };
  }

  const blockers = [];
  const warnings = [];
  const freeze = getActiveFreeze(state, importer.memberState);
  if (freeze) {
    blockers.push(`CUSTOMS_FREEZE_ACTIVE:${freeze.reason}`);
  }

  const prospective =
    query.cnCode
      ? { cnCode: query.cnCode, netMassKg: query.netMassKg ?? 0 }
      : null;
  const deMinimis = evaluateDeMinimis(state.imports, importer.id, reportingYear, prospective);
  const account = evaluateCertificateAccount(
    state.certificateTransactions,
    state.imports,
    importer.id,
    reportingYear,
    BigInt(importer.holdingThresholdBps || '5000'),
    BigInt(state.config?.penaltyEurCentsPerTonne ?? DEFAULT_PENALTY_EUR_CENTS)
  );

  const activeWaivers = (state.waivers || []).filter(
    (w) =>
      w.importerId === importer.id &&
      Number(w.reportingYear) === reportingYear &&
      w.status === 'APPROVED' &&
      Date.parse(w.expiresAt) > Date.now()
  );
  const hasHoldingGrace = activeWaivers.some((w) => w.scopeType === 'QUARTERLY_HOLDING_GRACE');

  if (deMinimis.obligated) {
    if (importer.declarantStatus !== 'AUTHORIZED') {
      blockers.push('UNAUTHORIZED_CBAM_DECLARANT');
    }
    if (reportingYear >= 2026 && !account.quarterlyHoldingCompliant) {
      if (hasHoldingGrace) {
        warnings.push('QUARTERLY_HOLDING_SHORTFALL_WAIVED');
      } else {
        blockers.push(`QUARTERLY_HOLDING_SHORTFALL:${account.holdingShortfallCertificates}`);
      }
    }
    const unverifiedCount = (state.imports || []).filter(
      (imp) => imp.importerId === importer.id && Number(imp.reportingYear) === reportingYear && imp.methodology === 'ACTUAL_UNVERIFIED'
    ).length;
    if (unverifiedCount > 0) {
      warnings.push(`UNVERIFIED_ACTUALS_COUNT:${unverifiedCount}`);
    }
  } else if (deMinimis.status === 'APPROACHING_THRESHOLD') {
    warnings.push(`DE_MINIMIS_APPROACHING_50T:${deMinimis.cumulativeMassKg}kg`);
  }

  return {
    decision: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    importerId: importer.id,
    eori: importer.eori,
    memberState: importer.memberState,
    declarantStatus: importer.declarantStatus,
    reportingYear,
    blockers,
    warnings,
    deMinimis,
    certificateAccount: account,
    activeWaivers: activeWaivers.map((w) => ({ id: w.id, scopeType: w.scopeType, expiresAt: w.expiresAt })),
  };
}

function runPostureRadar(state, actor, options = {}) {
  const reportingYear = Number(options.reportingYear || 2026);
  const lastRun = state.radarRuns && state.radarRuns.length > 0 ? state.radarRuns[state.radarRuns.length - 1] : null;
  if (lastRun && !options.bypassCooldownForTest) {
    const elapsed = Date.now() - Date.parse(lastRun.createdAt);
    if (elapsed < RADAR_COOLDOWN_MS) {
      const err = new Error('CBAM Posture Radar is within its 24-hour cooldown window');
      err.status = 429;
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      err.retryAfterSeconds = Math.ceil((RADAR_COOLDOWN_MS - elapsed) / 1000);
      throw err;
    }
  }

  const findings = [];
  let blockedCount = 0;
  let totalPenaltyExposureEurCents = 0n;

  for (const imp of state.importers || []) {
    const gate = evaluateCustomsGate(state, { importerId: imp.id, reportingYear });
    totalPenaltyExposureEurCents += BigInt(gate.certificateAccount.nonCompliancePenaltyEurCents || '0');
    if (gate.decision === 'BLOCKED') blockedCount += 1;
    findings.push({
      importerId: imp.id,
      eori: imp.eori,
      memberState: imp.memberState,
      decision: gate.decision,
      deMinimisStatus: gate.deMinimis.status,
      holdingCompliant: gate.certificateAccount.quarterlyHoldingCompliant,
      holdingShortfall: gate.certificateAccount.holdingShortfallCertificates,
      blockers: gate.blockers,
      warnings: gate.warnings,
    });
  }

  const runId = randomId('rdr');
  const cert = signCertificate(state, 'CBPS1', {
    radarRunId: runId,
    reportingYear,
    importersScanned: findings.length,
    blockedImporters: blockedCount,
    totalPenaltyExposureEurCents: totalPenaltyExposureEurCents.toString(),
    runBy: actorLabel(actor),
  });

  const record = {
    id: runId,
    reportingYear,
    importersScanned: findings.length,
    blockedImporters: blockedCount,
    totalPenaltyExposureEurCents: totalPenaltyExposureEurCents.toString(),
    findings,
    runBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
    certificate: cert,
  };
  if (!Array.isArray(state.radarRuns)) state.radarRuns = [];
  state.radarRuns.push(record);

  appendAudit(state, {
    action: 'radar.sweep_completed',
    actor,
    targetId: runId,
    details: { reportingYear, importersScanned: findings.length, blockedImporters: blockedCount, kid: cert.kid },
  });
  return record;
}

function computePortfolioOverview(state, actor = null, reportingYear = 2026) {
  const year = Number(reportingYear);
  const importers = (state.importers || []).filter((i) => !actor || canAccessMemberState(actor, i.memberState));
  const importerIds = new Set(importers.map((i) => i.id));
  const imports = (state.imports || []).filter(
    (imp) => importerIds.has(imp.importerId) && Number(imp.reportingYear) === year
  );
  const txns = (state.certificateTransactions || []).filter(
    (t) => importerIds.has(t.importerId) && Number(t.reportingYear) === year
  );

  let totalMassKg = 0n;
  let totalDirectGco2e = 0n;
  let totalIndirectGco2e = 0n;
  let totalFreeAllocGco2e = 0n;
  let totalCarbonPriceDeductionGco2e = 0n;
  let totalNetChargeableGco2e = 0n;
  let totalCertificatesRequired = 0n;
  let totalEstimatedLiabilityEurCents = 0n;
  let verifiedImportCount = 0;
  let defaultImportCount = 0;
  let unverifiedImportCount = 0;

  for (const imp of imports) {
    totalMassKg += BigInt(imp.netMassKg || '0');
    totalDirectGco2e += BigInt(imp.directEmissionsGco2e || '0');
    totalIndirectGco2e += BigInt(imp.indirectEmissionsGco2e || '0');
    totalFreeAllocGco2e += BigInt(imp.freeAllocationDeductionGco2e || '0');
    totalCarbonPriceDeductionGco2e += BigInt(imp.carbonPriceDeductionGco2e || '0');
    totalNetChargeableGco2e += BigInt(imp.netChargeableEmissionsGco2e || '0');
    totalCertificatesRequired += BigInt(imp.certificatesRequired || '0');
    totalEstimatedLiabilityEurCents += BigInt(imp.estimatedLiabilityEurCents || '0');
    if (imp.methodology === 'ACTUAL_VERIFIED') verifiedImportCount += 1;
    else if (imp.methodology === 'DEFAULT_FALLBACK') defaultImportCount += 1;
    else unverifiedImportCount += 1;
  }

  let totalCertificatesHeld = 0n;
  let totalCertificatesSurrendered = 0n;
  let totalHoldingShortfall = 0n;
  const importerSummaries = [];

  for (const imp of importers) {
    const dm = evaluateDeMinimis(state.imports, imp.id, year);
    const acct = evaluateCertificateAccount(
      txns,
      imports,
      imp.id,
      year,
      BigInt(imp.holdingThresholdBps || '5000')
    );
    const gate = evaluateCustomsGate(state, { importerId: imp.id, reportingYear: year });
    totalCertificatesHeld += BigInt(acct.heldBalanceCertificates);
    totalCertificatesSurrendered += BigInt(acct.surrenderedCertificates);
    totalHoldingShortfall += BigInt(acct.holdingShortfallCertificates);
    importerSummaries.push({
      id: imp.id,
      eori: imp.eori,
      legalName: imp.legalName,
      memberState: imp.memberState,
      declarantStatus: imp.declarantStatus,
      deMinimis: dm,
      account: acct,
      gateDecision: gate.decision,
      blockers: gate.blockers,
    });
  }

  return {
    reportingYear: year,
    weeklyEtsPriceEurCents: String(state.config?.weeklyEtsPriceEurCents ?? DEFAULT_ETS_PRICE_EUR_CENTS),
    importerCount: importers.length,
    installationCount: (state.installations || []).length,
    importCount: imports.length,
    verifiedImportCount,
    defaultImportCount,
    unverifiedImportCount,
    totalMassKg: totalMassKg.toString(),
    totalDirectEmissionsGco2e: totalDirectGco2e.toString(),
    totalIndirectEmissionsGco2e: totalIndirectGco2e.toString(),
    totalFreeAllocationDeductionGco2e: totalFreeAllocGco2e.toString(),
    totalCarbonPriceDeductionGco2e: totalCarbonPriceDeductionGco2e.toString(),
    totalNetChargeableEmissionsGco2e: totalNetChargeableGco2e.toString(),
    totalCertificatesRequired: totalCertificatesRequired.toString(),
    totalCertificatesHeld: totalCertificatesHeld.toString(),
    totalCertificatesSurrendered: totalCertificatesSurrendered.toString(),
    totalHoldingShortfall: totalHoldingShortfall.toString(),
    totalEstimatedLiabilityEurCents: totalEstimatedLiabilityEurCents.toString(),
    declarationsCertified: (state.declarations || []).filter(
      (d) => importerIds.has(d.importerId) && d.status === 'CERTIFIED'
    ).length,
    globalFreezeActive: Boolean(state.governance?.globalFreeze?.active),
    importerSummaries,
  };
}

module.exports = {
  RADAR_COOLDOWN_MS,
  NON_WAIVABLE_SCOPE_TYPES,
  isPeriodLocked,
  getActiveFreeze,
  registerImporter,
  registerInstallation,
  submitEmissionsDisclosure,
  verifyEmissionsDisclosure,
  recordImportConsignment,
  purchaseCertificates,
  repurchaseCertificates,
  submitSurrender,
  certifySurrender,
  draftDeclaration,
  certifyDeclaration,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  toggleFreeze,
  evaluateCustomsGate,
  runPostureRadar,
  computePortfolioOverview,
};
