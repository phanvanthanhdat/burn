'use strict';

const { randomId, actorLabel, signCertificate, appendAudit } = require('./security');
const { EMBARGOED_TERRITORIES, HIGH_RISK_D5_COUNTRIES } = require('./watchlist-engine');

const GROUP_A1_WASSENAAR = new Set([
  'AR', 'AU', 'AT', 'BE', 'BG', 'CA', 'HR', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE',
  'IT', 'JP', 'KR', 'LV', 'LT', 'LU', 'MT', 'MX', 'NL', 'NZ', 'NO', 'PL', 'PT', 'RO', 'SK', 'SI',
  'ZA', 'ES', 'SE', 'CH', 'TR', 'UA', 'GB', 'US',
]);

function classifySoftwareProduct(input) {
  const usesEncryption = Boolean(input.usesEncryption);
  const symmetricKeyBits = Number(input.symmetricKeyBits || 0);
  const asymmetricKeyBits = Number(input.asymmetricKeyBits || 0);
  const isOpenSourcePublic = Boolean(input.isOpenSourcePublic);
  const isMassMarket = Boolean(input.isMassMarket);
  const encryptionIsAuthOnly = Boolean(input.encryptionIsAuthOnly);
  const nonStandardCrypto = Boolean(input.nonStandardCrypto);
  const militaryOrIntelSpec = Boolean(input.militaryOrIntelSpec);

  let eccn = 'EAR99';
  let licenseException = 'NLR';
  let bisSelfClassificationRequired = false;
  let bisSemiAnnualReportRequired = false;
  let rationale = [];

  if (militaryOrIntelSpec) {
    eccn = '5D001';
    licenseException = 'LICENSE_REQUIRED';
    rationale.push('Specially designed for military/intelligence cryptanalytic systems -> ECCN 5D001.');
  } else if (!usesEncryption || encryptionIsAuthOnly) {
    eccn = 'EAR99';
    licenseException = 'NLR';
    rationale.push('No controlled encryption or limited strictly to authentication/hashing/digital signatures (Note 4 / Cat 5 Pt 2 exclusion) -> EAR99.');
  } else if (isOpenSourcePublic) {
    eccn = '5D002';
    licenseException = 'TSU_740_13_E';
    rationale.push('Publicly available open-source encryption software eligible for License Exception TSU (§740.13(e)) upon BIS/NSA email notification.');
  } else if (nonStandardCrypto) {
    eccn = '5D002';
    licenseException = 'ENC_RESTRICTED_740_17_B2';
    bisSemiAnnualReportRequired = true;
    rationale.push('Non-standard cryptography requires formal BIS CCATS classification and semi-annual ENC reporting (§740.17(b)(2)).');
  } else if (isMassMarket && (symmetricKeyBits <= 256 || asymmetricKeyBits <= 4096)) {
    eccn = '5D992.c';
    licenseException = 'NLR_MASS_MARKET';
    bisSelfClassificationRequired = true;
    rationale.push('Generally available commercial retail/SaaS encryption qualifies as Mass Market ECCN 5D992.c (§740.17(b)(1)) with Annual BIS Self-Classification Report due Feb 1.');
  } else if (symmetricKeyBits > 56 || asymmetricKeyBits > 512) {
    eccn = '5D002.c.1';
    licenseException = 'ENC_UNRESTRICTED_740_17_B1';
    bisSelfClassificationRequired = true;
    rationale.push('Commercial strong encryption software (>56-bit symmetric or >512-bit asymmetric) classified ECCN 5D002.c.1 eligible for License Exception ENC (§740.17(b)(1)) with Annual BIS Self-Classification Report.');
  } else {
    eccn = 'EAR99';
    licenseException = 'NLR';
    rationale.push('Encryption strength below Cat 5 Part 2 thresholds -> EAR99.');
  }

  return {
    eccn,
    licenseException,
    bisSelfClassificationRequired,
    bisSemiAnnualReportRequired,
    rationale,
  };
}

function registerSoftwareProduct(state, input, actor) {
  const name = String(input.name || '').trim();
  const version = String(input.version || '1.0.0').trim();
  if (!name) {
    const err = new Error('Software product requires name.');
    err.status = 400;
    err.code = 'PRODUCT_INVALID_INPUT';
    throw err;
  }

  const classification = classifySoftwareProduct(input);
  const existing = input.id ? state.exportProducts.find((p) => p.id === input.id) : null;
  const product = {
    id: existing ? existing.id : (input.id || randomId('prd', 5)),
    name,
    version,
    productType: String(input.productType || 'saas_cloud').trim(),
    usesEncryption: Boolean(input.usesEncryption),
    symmetricKeyBits: Number(input.symmetricKeyBits || 0),
    asymmetricKeyBits: Number(input.asymmetricKeyBits || 0),
    isOpenSourcePublic: Boolean(input.isOpenSourcePublic),
    isMassMarket: Boolean(input.isMassMarket),
    encryptionIsAuthOnly: Boolean(input.encryptionIsAuthOnly),
    nonStandardCrypto: Boolean(input.nonStandardCrypto),
    militaryOrIntelSpec: Boolean(input.militaryOrIntelSpec),
    ccatsNumber: input.ccatsNumber ? String(input.ccatsNumber).trim() : null,
    ...classification,
    classifiedAt: new Date().toISOString(),
    classifiedBy: actorLabel(actor),
  };

  const cert = signCertificate(state, 'SFEC1', {
    productId: product.id,
    name: product.name,
    version: product.version,
    eccn: product.eccn,
    licenseException: product.licenseException,
    bisSelfClassificationRequired: product.bisSelfClassificationRequired,
    bisSemiAnnualReportRequired: product.bisSemiAnnualReportRequired,
  });
  product.certificateId = cert.certId;
  product.certificate = cert;
  state.certificates[cert.certId] = cert;

  if (existing) {
    Object.assign(existing, product);
  } else {
    state.exportProducts.push(product);
  }

  appendAudit(state, {
    actor,
    action: 'ECCN_PRODUCT_CLASSIFIED',
    resourceType: 'export_product',
    resourceId: product.id,
    details: { name: product.name, version: product.version, eccn: product.eccn, licenseException: product.licenseException, certId: cert.certId },
  });

  return product;
}

function evaluateExportTransaction(state, input, actor) {
  const productId = String(input.productId || '').trim();
  const destinationCountry = String(input.destinationCountry || '').trim().toUpperCase();
  const endUserType = String(input.endUserType || 'commercial').trim().toLowerCase();
  const specificLicenseId = input.specificLicenseId ? String(input.specificLicenseId).trim() : null;

  const product = state.exportProducts.find((p) => p.id === productId);
  if (!product) {
    const err = new Error(`Export product not found: ${productId}`);
    err.status = 404;
    err.code = 'PRODUCT_NOT_FOUND';
    throw err;
  }
  if (!destinationCountry) {
    const err = new Error('destinationCountry is required.');
    err.status = 400;
    err.code = 'DESTINATION_REQUIRED';
    throw err;
  }

  const embargo = EMBARGOED_TERRITORIES[destinationCountry] || null;
  const isD5 = HIGH_RISK_D5_COUNTRIES.has(destinationCountry);
  const isWassenaarAlly = GROUP_A1_WASSENAAR.has(destinationCountry);

  // Check if a valid approved specific license waiver exists for this product/country
  const matchingWaiver = specificLicenseId
    ? state.waivers.find(
        (w) =>
          w.id === specificLicenseId &&
          w.status === 'APPROVED' &&
          (!w.expiresAt || new Date(w.expiresAt).getTime() > Date.now())
      )
    : null;

  const blockers = [];
  const warnings = [];
  let decision = 'ALLOW';

  if (embargo) {
    if (matchingWaiver && matchingWaiver.waiverType === 'OFAC_BIS_SPECIFIC_LICENSE') {
      warnings.push(`Authorized under approved Specific License waiver ${matchingWaiver.id}`);
    } else {
      decision = 'BLOCK';
      blockers.push({
        code: 'EMBARGOED_DESTINATION_BLOCKED',
        message: `Destination ${destinationCountry} (${embargo.name}) is under comprehensive ${embargo.regime} embargo.`,
      });
    }
  }

  if (product.eccn === '5D001' && !matchingWaiver) {
    decision = 'BLOCK';
    blockers.push({
      code: 'ECCN_5D001_LICENSE_REQUIRED',
      message: 'ECCN 5D001 military/intelligence software requires an individual BIS export license.',
    });
  }

  if (endUserType === 'military_end_user' && isD5 && !matchingWaiver) {
    decision = 'BLOCK';
    blockers.push({
      code: 'MEU_RESTRICTED_DESTINATION',
      message: `EAR §744.21 Military End-User (MEU) restriction blocks software export to ${destinationCountry}.`,
    });
  }

  if (product.licenseException === 'ENC_RESTRICTED_740_17_B2' && endUserType === 'government' && !isWassenaarAlly && !matchingWaiver) {
    decision = 'BLOCK';
    blockers.push({
      code: 'ENC_NON_ALLY_GOV_LICENSE_REQUIRED',
      message: `ENC Restricted (§740.17(b)(2)) to non-Supplement-3 government end-user (${destinationCountry}) requires BIS license.`,
    });
  }

  if (isD5 && decision === 'ALLOW') {
    warnings.push(`Destination ${destinationCountry} is in BIS Country Group D:1/D:5 — maintain enhanced end-use documentation.`);
  }

  const record = {
    id: randomId('exp', 5),
    productId: product.id,
    productName: product.name,
    eccn: product.eccn,
    licenseException: product.licenseException,
    destinationCountry,
    endUserType,
    accountId: input.accountId || null,
    decision,
    blockers,
    warnings,
    specificLicenseWaiverId: matchingWaiver ? matchingWaiver.id : null,
    evaluatedAt: new Date().toISOString(),
    evaluatedBy: actorLabel(actor),
  };

  state.exportEvaluations.push(record);
  appendAudit(state, {
    actor,
    action: 'EXPORT_TRANSACTION_EVALUATED',
    resourceType: 'export_evaluation',
    resourceId: record.id,
    details: { productId: product.id, eccn: product.eccn, destinationCountry, endUserType, decision },
  });

  return record;
}

module.exports = {
  GROUP_A1_WASSENAAR,
  classifySoftwareProduct,
  registerSoftwareProduct,
  evaluateExportTransaction,
};
