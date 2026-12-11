'use strict';

const crypto = require('node:crypto');
const { appendAudit, signCertificate, sha256Hex, actorLabel } = require('./security');
const { normalizeHsDigits } = require('./classifier-engine');

const FTA_AGREEMENTS = {
  USMCA: {
    code: 'USMCA',
    name: 'United States–Mexico–Canada Agreement',
    parties: ['US', 'MX', 'CA'],
    rvcBuildDownMinBps: 6000,
    rvcBuildUpMinBps: 5000,
    rvcNetCostMinBps: 5000,
    deMinimisBps: 1000,
    tariffShiftRule: 'CTH',
    preferentialDutyBps: 0,
    mpfExempt: true,
    cumulationType: 'REGIONAL',
  },
  EVFTA: {
    code: 'EVFTA',
    name: 'EU–Vietnam Free Trade Agreement',
    parties: [
      'VN', 'DE', 'FR', 'NL', 'IT', 'ES', 'BE', 'PL', 'SE', 'AT', 'IE', 'DK', 'FI', 'PT', 'CZ', 'RO', 'HU', 'GR', 'EU',
    ],
    rvcBuildDownMinBps: 5000, // MaxNOM <= 50%
    rvcBuildUpMinBps: 5000,
    rvcNetCostMinBps: 5000,
    deMinimisBps: 1000,
    tariffShiftRule: 'CTH',
    preferentialDutyBps: 0,
    mpfExempt: false,
    cumulationType: 'BILATERAL',
  },
  RCEP: {
    code: 'RCEP',
    name: 'Regional Comprehensive Economic Partnership',
    parties: ['VN', 'SG', 'TH', 'MY', 'ID', 'PH', 'JP', 'KR', 'CN', 'AU', 'NZ', 'KH', 'LA', 'BN', 'MM'],
    rvcBuildDownMinBps: 4000,
    rvcBuildUpMinBps: 4000,
    rvcNetCostMinBps: 4000,
    deMinimisBps: 1000,
    tariffShiftRule: 'CTH',
    preferentialDutyBps: 0,
    mpfExempt: false,
    cumulationType: 'REGIONAL',
  },
  CPTPP: {
    code: 'CPTPP',
    name: 'Comprehensive and Progressive Agreement for Trans-Pacific Partnership',
    parties: ['VN', 'JP', 'SG', 'MY', 'AU', 'NZ', 'CA', 'MX', 'CL', 'PE', 'BN', 'GB'],
    rvcBuildDownMinBps: 4500,
    rvcBuildUpMinBps: 3500,
    rvcNetCostMinBps: 4000,
    deMinimisBps: 1000,
    tariffShiftRule: 'CTH',
    preferentialDutyBps: 0,
    mpfExempt: false,
    cumulationType: 'FULL_REGIONAL',
  },
  UK_EU_TCA: {
    code: 'UK_EU_TCA',
    name: 'UK–EU Trade and Cooperation Agreement',
    parties: ['GB', 'DE', 'FR', 'NL', 'IT', 'ES', 'BE', 'IE', 'PL', 'SE', 'EU'],
    rvcBuildDownMinBps: 5000,
    rvcBuildUpMinBps: 5000,
    rvcNetCostMinBps: 5000,
    deMinimisBps: 1000,
    tariffShiftRule: 'CTH',
    preferentialDutyBps: 0,
    mpfExempt: false,
    cumulationType: 'BILATERAL',
  },
};

function checkTariffShift(productHsDigits, componentHsDigits, shiftRule) {
  if (!productHsDigits || !componentHsDigits) return false;
  if (shiftRule === 'CC') {
    return productHsDigits.slice(0, 2) !== componentHsDigits.slice(0, 2);
  }
  if (shiftRule === 'CTSH') {
    return productHsDigits.slice(0, 6) !== componentHsDigits.slice(0, 6);
  }
  // Default CTH: 4-digit heading shift
  return productHsDigits.slice(0, 4) !== componentHsDigits.slice(0, 4);
}

function evaluateRulesOfOrigin(input = {}) {
  const ftaCode = String(input.ftaCode || 'USMCA').trim().toUpperCase();
  const agreement = FTA_AGREEMENTS[ftaCode];
  if (!agreement) {
    const err = new Error(`Unsupported FTA agreement: ${ftaCode}`);
    err.status = 400;
    err.code = 'UNSUPPORTED_FTA';
    throw err;
  }

  const exportCountry = String(input.exportCountry || '').trim().toUpperCase();
  const importCountry = String(input.importCountry || '').trim().toUpperCase();
  const productHsDigits = normalizeHsDigits(input.productHsCode || input.hsCode || '');
  if (productHsDigits.length < 6) {
    const err = new Error('productHsCode must have at least 6 digits');
    err.status = 400;
    err.code = 'INVALID_PRODUCT_HS';
    throw err;
  }

  const transactionValueCents = Math.round(Number(input.transactionValueCents || 0));
  if (transactionValueCents <= 0) {
    const err = new Error('transactionValueCents (FOB/Transaction Value) must be positive integer cents');
    err.status = 400;
    err.code = 'INVALID_TRANSACTION_VALUE';
    throw err;
  }
  const netCostCents = input.netCostCents ? Math.round(Number(input.netCostCents)) : null;

  const bom = Array.isArray(input.bom) ? input.bom : [];
  if (bom.length === 0) {
    const err = new Error('BOM components array must contain at least 1 component');
    err.status = 400;
    err.code = 'EMPTY_BOM';
    throw err;
  }

  const partiesSet = new Set(agreement.parties);
  const corridorEligible = partiesSet.has(exportCountry) && partiesSet.has(importCountry) && exportCountry !== importCountry;

  const shiftRule = String(input.tariffShiftRule || agreement.tariffShiftRule).toUpperCase();
  const method = String(input.rvcMethod || 'BUILD_DOWN').toUpperCase();

  let vomCents = 0; // Value of Originating Materials (with FTA cumulation)
  let vnmCents = 0; // Value of Non-Originating Materials
  let nonShiftingVnmCents = 0;
  let cnOriginMaterialCents = 0;
  const evaluatedBom = [];

  for (const line of bom) {
    const compOrigin = String(line.originCountry || '').trim().toUpperCase();
    const compHs = normalizeHsDigits(line.hsCode || '');
    const lineValueCents = Math.round(Number(line.valueCents || 0));
    const originating = Boolean(line.isOriginating) || partiesSet.has(compOrigin);
    const shifted = originating ? true : checkTariffShift(productHsDigits, compHs, shiftRule);

    if (originating) {
      vomCents += lineValueCents;
    } else {
      vnmCents += lineValueCents;
      if (!shifted) {
        nonShiftingVnmCents += lineValueCents;
      }
    }
    if (compOrigin === 'CN') {
      cnOriginMaterialCents += lineValueCents;
    }

    evaluatedBom.push({
      partNumber: String(line.partNumber || 'PART').trim(),
      description: String(line.description || '').trim(),
      hsCode: compHs,
      originCountry: compOrigin,
      valueCents: lineValueCents,
      originating,
      tariffShiftPassed: shifted,
    });
  }

  const totalBomCents = vomCents + vnmCents;
  const buildDownRvcBps = Math.max(0, Math.floor(((transactionValueCents - vnmCents) * 10000) / transactionValueCents));
  const buildUpRvcBps = Math.min(10000, Math.floor((vomCents * 10000) / transactionValueCents));
  const netCostRvcBps = netCostCents && netCostCents > 0
    ? Math.max(0, Math.floor(((netCostCents - vnmCents) * 10000) / netCostCents))
    : null;

  const requiredRvcBps =
    input.customRvcThresholdBps !== undefined
      ? Math.round(Number(input.customRvcThresholdBps))
      : method === 'BUILD_UP'
        ? agreement.rvcBuildUpMinBps
        : method === 'NET_COST'
          ? agreement.rvcNetCostMinBps
          : agreement.rvcBuildDownMinBps;

  const selectedRvcBps =
    method === 'BUILD_UP'
      ? buildUpRvcBps
      : method === 'NET_COST'
        ? (netCostRvcBps !== null ? netCostRvcBps : buildDownRvcBps)
        : buildDownRvcBps;

  const rvcPassed = selectedRvcBps >= requiredRvcBps;
  const nonShiftingBps = Math.floor((nonShiftingVnmCents * 10000) / transactionValueCents);
  const deMinimisApplied = nonShiftingVnmCents > 0 && nonShiftingBps <= agreement.deMinimisBps;
  const tariffShiftPassed = nonShiftingVnmCents === 0 || deMinimisApplied;

  // Direct consignment / transshipment check
  const transitCountries = Array.isArray(input.transitCountries)
    ? input.transitCountries.map((c) => String(c).trim().toUpperCase())
    : [];
  const customsSupervisionProof = Boolean(input.customsSupervisionProof);
  const nonPartyTransit = transitCountries.filter((c) => !partiesSet.has(c));
  const directConsignmentPassed = nonPartyTransit.length === 0 || customsSupervisionProof;

  // Section 301 / AD-CVD Substantial Transformation & Circumvention Radar
  const cnShareOfBomBps = totalBomCents > 0 ? Math.floor((cnOriginMaterialCents * 10000) / totalBomCents) : 0;
  const circumventionFlag = exportCountry !== 'CN' && importCountry === 'US' && cnShareOfBomBps >= 6000;

  const reasons = [];
  if (!corridorEligible) {
    reasons.push(`CORRIDOR_NOT_IN_${ftaCode}: ${exportCountry} -> ${importCountry}`);
  }
  if (!rvcPassed) {
    reasons.push(`RVC_BELOW_THRESHOLD: ${selectedRvcBps} bps < required ${requiredRvcBps} bps (${method})`);
  }
  if (!tariffShiftPassed) {
    reasons.push(`TARIFF_SHIFT_${shiftRule}_FAILED: non-shifting VNM ${nonShiftingBps} bps exceeds De Minimis ${agreement.deMinimisBps} bps`);
  }
  if (!directConsignmentPassed) {
    reasons.push(`TRANSSHIPMENT_UNSUPERVISED: non-party transit via ${nonPartyTransit.join(',')} lacks customs non-manipulation proof`);
  }
  if (circumventionFlag) {
    reasons.push(`SECTION_301_CIRCUMVENTION_RISK: CN BOM inputs represent ${cnShareOfBomBps} bps (>=60%) on non-CN export to US`);
  }

  const qualifies = corridorEligible && rvcPassed && tariffShiftPassed && directConsignmentPassed && !circumventionFlag;

  return {
    ftaCode,
    ftaName: agreement.name,
    exportCountry,
    importCountry,
    productHsCode: productHsDigits,
    corridorEligible,
    method,
    shiftRule,
    transactionValueCents,
    netCostCents,
    totalBomCents,
    vomCents,
    vnmCents,
    buildDownRvcBps,
    buildUpRvcBps,
    netCostRvcBps,
    selectedRvcBps,
    requiredRvcBps,
    rvcPassed,
    nonShiftingVnmCents,
    nonShiftingBps,
    deMinimisLimitBps: agreement.deMinimisBps,
    deMinimisApplied,
    tariffShiftPassed,
    directConsignmentPassed,
    cnOriginMaterialCents,
    cnShareOfBomBps,
    circumventionFlag,
    preferentialDutyBps: qualifies ? agreement.preferentialDutyBps : null,
    mpfExempt: qualifies && agreement.mpfExempt,
    qualifies,
    reasons,
    bomDigestSha256: sha256Hex(evaluatedBom),
    evaluatedBom,
  };
}

function createOriginAssessment(state, input, actor = 'system') {
  const importerId = String(input.importerId || '').trim();
  const sku = (state.skus || []).find((s) => s.id === input.skuId || s.skuCode === input.skuId);
  if (!sku) {
    const err = new Error(`SKU not found: ${input.skuId}`);
    err.status = 404;
    err.code = 'SKU_NOT_FOUND';
    throw err;
  }
  if (importerId && sku.importerId !== importerId) {
    const err = new Error('SKU does not belong to specified importerId');
    err.status = 400;
    err.code = 'IMPORTER_SKU_MISMATCH';
    throw err;
  }

  const evaluation = evaluateRulesOfOrigin({
    ...input,
    productHsCode: input.productHsCode || sku.hsDigits,
  });

  if (!Array.isArray(state.originCertificates)) state.originCertificates = [];
  const validFrom = input.validFrom || new Date().toISOString().slice(0, 10);
  const validUntil =
    input.validUntil || new Date(Date.now() + 365 * 86400 * 1000).toISOString().slice(0, 10);

  const record = {
    id: input.id || `coo_${crypto.randomBytes(5).toString('hex')}`,
    importerId: sku.importerId,
    skuId: sku.id,
    skuCode: sku.skuCode,
    hsCode: sku.hsCode,
    ftaCode: evaluation.ftaCode,
    exportCountry: evaluation.exportCountry,
    importCountry: evaluation.importCountry,
    exporterName: String(input.exporterName || 'Approved Supplier').trim(),
    validFrom,
    validUntil,
    evaluation,
    status: evaluation.qualifies ? 'PENDING_CERTIFICATION' : 'REJECTED_NOT_QUALIFYING',
    preparedBy: actorLabel(actor),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
  };

  state.originCertificates.push(record);
  appendAudit(state, {
    action: 'origin.assessed',
    actor,
    importerId: sku.importerId,
    targetId: record.id,
    details: {
      skuCode: sku.skuCode,
      ftaCode: evaluation.ftaCode,
      selectedRvcBps: evaluation.selectedRvcBps,
      qualifies: evaluation.qualifies,
      circumventionFlag: evaluation.circumventionFlag,
    },
  });

  return record;
}

function certifyOriginCertificate(state, certId, input = {}, actor = 'system') {
  const record = (state.originCertificates || []).find((c) => c.id === certId);
  if (!record) {
    const err = new Error(`Origin assessment not found: ${certId}`);
    err.status = 404;
    err.code = 'ORIGIN_CERT_NOT_FOUND';
    throw err;
  }
  if (!record.evaluation.qualifies) {
    const err = new Error(`Cannot issue TFCO1 certificate: FTA qualification failed (${record.evaluation.reasons.join('; ')})`);
    err.status = 409;
    err.code = 'FTA_QUALIFICATION_FAILED';
    throw err;
  }
  const approver = actorLabel(actor);
  if (approver.toLowerCase() === String(record.preparedBy || '').toLowerCase()) {
    const err = new Error('Dual-control SoD violation: preparer cannot self-certify Certificate of Origin');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'TFCO1', {
    originCertId: record.id,
    importerId: record.importerId,
    skuId: record.skuId,
    skuCode: record.skuCode,
    hsCode: record.hsCode,
    ftaCode: record.ftaCode,
    exportCountry: record.exportCountry,
    importCountry: record.importCountry,
    selectedRvcBps: record.evaluation.selectedRvcBps,
    requiredRvcBps: record.evaluation.requiredRvcBps,
    rvcMethod: record.evaluation.method,
    tariffShiftRule: record.evaluation.shiftRule,
    bomDigestSha256: record.evaluation.bomDigestSha256,
    validFrom: record.validFrom,
    validUntil: record.validUntil,
    preparedBy: record.preparedBy,
    approvedBy: approver,
  });

  record.status = 'CERTIFIED';
  record.approvedBy = approver;
  record.approvedAt = new Date().toISOString();
  record.certificationNotes = String(input.notes || '').trim();
  record.certificate = cert;

  appendAudit(state, {
    action: 'origin.certified',
    actor,
    importerId: record.importerId,
    targetId: record.id,
    details: {
      ftaCode: record.ftaCode,
      skuCode: record.skuCode,
      certKid: cert.kid,
      approvedBy: approver,
    },
  });

  return record;
}

module.exports = {
  FTA_AGREEMENTS,
  checkTariffShift,
  evaluateRulesOfOrigin,
  createOriginAssessment,
  certifyOriginCertificate,
};
