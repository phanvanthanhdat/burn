'use strict';

const crypto = require('node:crypto');
const { base64UrlEncode, base64UrlDecode, sha256Base64Url, sha256Hex, canonicalStringify } = require('./security');

const EU_MEMBER_STATES = new Set([
  'AT', 'BE', 'BG', 'CY', 'CZ', 'DE', 'DK', 'EE', 'ES', 'FI',
  'FR', 'GR', 'HR', 'HU', 'IE', 'IT', 'LT', 'LU', 'LV', 'MT',
  'NL', 'PL', 'PT', 'RO', 'SE', 'SI', 'SK',
]);

// Art. 5f EU 2024/1183 Mandatory EUDI Wallet Acceptance Sectors
const MANDATORY_SECTORS = {
  BANKING_FINANCE: { mandatory: true, article: 'Art. 5f(2)(a)', deadline: '2027-12-31', label: 'Banking & Financial Services (PSD2/AMLD SCA)' },
  TRANSPORT: { mandatory: true, article: 'Art. 5f(2)(b)', deadline: '2027-12-31', label: 'Transport & Mobility' },
  ENERGY: { mandatory: true, article: 'Art. 5f(2)(c)', deadline: '2027-12-31', label: 'Energy & Utilities' },
  HEALTHCARE: { mandatory: true, article: 'Art. 5f(2)(d)', deadline: '2027-12-31', label: 'Healthcare & ePrescription' },
  TELECOM: { mandatory: true, article: 'Art. 5f(2)(e)', deadline: '2027-12-31', label: 'Telecommunications & SIM Registration' },
  EDUCATION: { mandatory: true, article: 'Art. 5f(2)(f)', deadline: '2027-12-31', label: 'Education & Academic Credentials' },
  SOCIAL_SECURITY: { mandatory: true, article: 'Art. 5f(2)(g)', deadline: '2027-12-31', label: 'Social Security & Public Benefits' },
  PUBLIC_SERVICE: { mandatory: true, article: 'Art. 5f(1)', deadline: '2026-12-31', label: 'Public Sector Online Services' },
  VLOP_DSA: { mandatory: true, article: 'Art. 5f(3) / DSA Art. 33', deadline: '2027-12-31', label: 'Very Large Online Platform (>=45M EU MAUs)' },
  PRIVATE_VOLUNTARY: { mandatory: false, article: 'Art. 5b', deadline: null, label: 'Private Voluntary Relying Party' },
};

// Official EUDI ARF Annex VI PID & QEAA/PuB-EAA Attribute Catalog
const ATTRIBUTE_CATALOG = {
  // Mandatory & Optional PID (Annex VI)
  family_name: { category: 'PID', sensitive: false },
  given_name: { category: 'PID', sensitive: false },
  birth_date: { category: 'PID', sensitive: true },
  age_over_18: { category: 'PID_ZKP', sensitive: false },
  age_over_21: { category: 'PID_ZKP', sensitive: false },
  nationality: { category: 'PID', sensitive: false },
  resident_country: { category: 'PID', sensitive: false },
  resident_city: { category: 'PID', sensitive: false },
  birth_place: { category: 'PID', sensitive: true },
  personal_administrative_number: { category: 'PID_UNIQUE', sensitive: true },
  portrait: { category: 'PID_BIOMETRIC', sensitive: true },
  document_number: { category: 'PID', sensitive: true },
  pseudonym_id: { category: 'PSEUDONYM', sensitive: false },
  // QEAA / PuB-EAA / EAA
  iban: { category: 'QEAA', sensitive: true },
  tax_id: { category: 'QEAA', sensitive: true },
  professional_qualification: { category: 'QEAA', sensitive: false },
  university_degree: { category: 'QEAA', sensitive: false },
  driving_privileges: { category: 'PUB_EAA', sensitive: false },
  ehic_number: { category: 'PUB_EAA', sensitive: true },
  company_registration_number: { category: 'QEAA', sensitive: false },
  power_of_representation: { category: 'QEAA', sensitive: false },
  vat_number: { category: 'QEAA', sensitive: false },
  email_address: { category: 'EAA', sensitive: false },
};

// Art. 5b(2) Purpose-Bound Allowed Attribute Profiles
const PURPOSE_PROFILES = {
  AGE_VERIFICATION: {
    allowed: new Set(['age_over_18', 'age_over_21', 'pseudonym_id']),
    forbiddenWithReason: {
      birth_date: 'OVER_COLLECTION_AGE_PROOF: Art. 5b(2) mandates ZKP predicate (age_over_18/21) instead of raw birth_date',
      family_name: 'OVER_COLLECTION_AGE_PROOF: Identity names are excessive for anonymous age gating',
      given_name: 'OVER_COLLECTION_AGE_PROOF: Identity names are excessive for anonymous age gating',
      portrait: 'OVER_COLLECTION_AGE_PROOF: Biometric portrait is forbidden for age-only checks',
      personal_administrative_number: 'OVER_COLLECTION_AGE_PROOF: National ID numbers are forbidden for age verification',
    },
    requiresPseudonymSupport: true,
    minLoa: 'SUBSTANTIAL',
  },
  VLOP_PSEUDONYM_LOGIN: {
    allowed: new Set(['pseudonym_id', 'age_over_18', 'resident_country', 'email_address']),
    forbiddenWithReason: {
      portrait: 'OVER_COLLECTION_EXCESSIVE_PID: VLOP authentication must respect Art. 5a(4)(b) pseudonymity',
      personal_administrative_number: 'OVER_COLLECTION_EXCESSIVE_PID: Persistent national identifier forbidden for VLOP login',
      birth_place: 'OVER_COLLECTION_EXCESSIVE_PID: Birth place is unrelated to platform login',
      ehic_number: 'OVER_COLLECTION_EXCESSIVE_PID: Health insurance card number unrelated to VLOP login',
    },
    requiresPseudonymSupport: true,
    minLoa: 'SUBSTANTIAL',
  },
  PSD2_SCA_LOGIN: {
    allowed: new Set(['family_name', 'given_name', 'birth_date', 'iban', 'pseudonym_id', 'resident_country']),
    forbiddenWithReason: {
      ehic_number: 'OVER_COLLECTION_EXCESSIVE_PID: Healthcare EHIC number unrelated to PSD2 SCA',
      birth_place: 'OVER_COLLECTION_EXCESSIVE_PID: Birth place unnecessary for recurring SCA login',
      portrait: 'OVER_COLLECTION_EXCESSIVE_PID: Portrait not needed for routine PSD2 SCA login',
    },
    requiresPseudonymSupport: false,
    minLoa: 'HIGH',
  },
  CROSS_BORDER_KYC_AML: {
    allowed: new Set([
      'family_name', 'given_name', 'birth_date', 'nationality', 'resident_country',
      'resident_city', 'birth_place', 'document_number', 'portrait', 'tax_id',
      'personal_administrative_number', 'iban',
    ]),
    forbiddenWithReason: {
      ehic_number: 'OVER_COLLECTION_EXCESSIVE_PID: Healthcare EHIC number not required for AML/KYC',
      university_degree: 'OVER_COLLECTION_EXCESSIVE_PID: Academic degree not required for AML/KYC',
    },
    requiresPseudonymSupport: false,
    minLoa: 'HIGH',
  },
  HEALTHCARE_EHIC: {
    allowed: new Set(['family_name', 'given_name', 'birth_date', 'ehic_number', 'resident_country', 'personal_administrative_number']),
    forbiddenWithReason: {
      iban: 'OVER_COLLECTION_EXCESSIVE_PID: Bank IBAN excessive for EHIC healthcare triage',
      tax_id: 'OVER_COLLECTION_EXCESSIVE_PID: Tax ID excessive for EHIC healthcare triage',
    },
    requiresPseudonymSupport: false,
    minLoa: 'HIGH',
  },
  DRIVING_RENTAL: {
    allowed: new Set(['family_name', 'given_name', 'birth_date', 'age_over_21', 'driving_privileges', 'portrait', 'resident_country']),
    forbiddenWithReason: {
      ehic_number: 'OVER_COLLECTION_EXCESSIVE_PID: EHIC unrelated to vehicle rental',
      tax_id: 'OVER_COLLECTION_EXCESSIVE_PID: Tax ID unrelated to vehicle rental',
    },
    requiresPseudonymSupport: false,
    minLoa: 'HIGH',
  },
  CORPORATE_KYB_REPRESENTATION: {
    allowed: new Set([
      'family_name', 'given_name', 'company_registration_number',
      'power_of_representation', 'vat_number', 'resident_country', 'email_address',
    ]),
    forbiddenWithReason: {
      ehic_number: 'OVER_COLLECTION_EXCESSIVE_PID: Personal EHIC unrelated to corporate representation',
      birth_place: 'OVER_COLLECTION_EXCESSIVE_PID: Birth place excessive for corporate KYB representation',
    },
    requiresPseudonymSupport: false,
    minLoa: 'HIGH',
  },
  QES_REMOTE_SIGNING: {
    allowed: new Set(['family_name', 'given_name', 'birth_date', 'nationality', 'document_number', 'personal_administrative_number']),
    forbiddenWithReason: {
      ehic_number: 'OVER_COLLECTION_EXCESSIVE_PID: EHIC unrelated to QES remote signing',
      iban: 'OVER_COLLECTION_EXCESSIVE_PID: IBAN unrelated to QES identity proofing',
    },
    requiresPseudonymSupport: false,
    minLoa: 'HIGH',
  },
};

const QTSP_SERVICE_TYPES = new Set([
  'QCertForESig',
  'QCertForESeal',
  'QValForQESig',
  'QValForQESeal',
  'QTimestamp',
  'QEAA_ISSUER',
  'QERDS',
  'QLEDGER',
  'QWAC',
  'QPresForQESig',
]);

const QTSP_STATUSES = new Set(['GRANTED', 'RECOGNIZED_AT_NATIONAL_LEVEL', 'SUSPENDED', 'WITHDRAWN']);

const ADES_FORMATS = new Set(['PAdES', 'XAdES', 'CAdES', 'JAdES', 'QTimestamp']);

const NON_WAIVABLE_PROHIBITIONS = new Set([
  'UNLINKABILITY_TRACKING_VIOLATION',
  'WALLET_CITIZEN_FEE_VIOLATION',
  'OVER_COLLECTION_BEYOND_ART5B_PURPOSE',
  'UNQUALIFIED_QES_EQUIVALENCE',
  'WALLET_PRIVACY_DASHBOARD_BYPASS',
]);

const ALLOWED_WAIVER_TYPES = new Set([
  'MDOC_DUAL_FORMAT_MIGRATION_WINDOW',
  'LEGACY_EIDAS1_LOA_BRIDGE',
  'CAB_AUDIT_RENEWAL_GRACE_30D',
  'QWAC_CERT_ROTATION_WINDOW',
]);

function computeBps(numerator, denominator) {
  const num = BigInt(numerator || 0);
  const den = BigInt(denominator || 0);
  if (den <= 0n) return 0;
  return Number((num * 10000n + den / 2n) / den);
}

// ISO 17442 LEI Mod-97-10 Checksum Validator
function validateLei(rawLei) {
  const cleaned = String(rawLei || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{18}[0-9]{2}$/.test(cleaned)) {
    return { valid: false, normalized: cleaned, code: 'INVALID_LEI_FORMAT', error: 'LEI must be 20 alphanumeric chars ending in 2 check digits' };
  }
  let numericStr = '';
  for (let i = 0; i < cleaned.length; i += 1) {
    const ch = cleaned.charCodeAt(i);
    if (ch >= 48 && ch <= 57) {
      numericStr += cleaned[i];
    } else {
      numericStr += String(ch - 55);
    }
  }
  let remainder = 0n;
  for (let i = 0; i < numericStr.length; i += 12) {
    const chunk = numericStr.slice(i, i + 12);
    remainder = BigInt(`${remainder}${chunk}`) % 97n;
  }
  if (remainder !== 1n) {
    return { valid: false, normalized: cleaned, code: 'INVALID_LEI_CHECKSUM', error: `ISO 17442 Mod-97 checksum failed (remainder=${remainder})` };
  }
  return { valid: true, normalized: cleaned, louPrefix: cleaned.slice(0, 4), checkDigits: cleaned.slice(18) };
}

function validateEudiRpId(rawRpId) {
  const normalized = String(rawRpId || '').trim().toUpperCase();
  const match = normalized.match(/^EU\.RP\.([A-Z]{2})\.([A-Z0-9]{6,16})$/);
  if (!match) {
    return {
      valid: false,
      normalized,
      code: 'INVALID_EUDI_RP_ID',
      error: 'EUDI RP ID must follow format EU.RP.<EU_MS>.<6-16_ALNUM> (e.g. EU.RP.DE.FINTECH001)',
    };
  }
  const memberState = match[1];
  if (!EU_MEMBER_STATES.has(memberState)) {
    return {
      valid: false,
      normalized,
      code: 'INVALID_EU_MEMBER_STATE',
      error: `Member State "${memberState}" is not a valid EU-27 Member State`,
    };
  }
  return { valid: true, normalized, memberState, registryNumber: match[2] };
}

function classifyMandatoryAcceptance({ sector, euMonthlyActiveUsers = 0, memberState = 'DE' }) {
  const secKey = String(sector || 'PRIVATE_VOLUNTARY').trim().toUpperCase();
  const profile = MANDATORY_SECTORS[secKey];
  if (!profile) {
    return {
      valid: false,
      code: 'INVALID_SECTOR',
      error: `Unknown Art. 5f sector "${secKey}"`,
    };
  }
  const mau = Number(euMonthlyActiveUsers || 0);
  const autoVlop = mau >= 45_000_000;
  const mandatory = profile.mandatory || autoVlop;
  const effectiveArticle = autoVlop && secKey !== 'VLOP_DSA' ? 'Art. 5f(3) (Auto-Classified VLOP >= 45M EU MAUs)' : profile.article;
  const deadline = mandatory ? (profile.deadline || '2027-12-31') : null;
  return {
    valid: true,
    sector: secKey,
    memberState: String(memberState).toUpperCase(),
    mandatoryAcceptance: mandatory,
    vlopThresholdTriggered: autoVlop,
    euMonthlyActiveUsers: mau,
    statutoryBasis: effectiveArticle,
    mandatoryDeadline: deadline,
    label: profile.label,
  };
}

// Art. 5b(2) Purpose-Bound Data-Minimization, Art. 5a(16) Unlinkability & Art. 5a(17) Free-Use Linter
function lintPurposeAttributes({
  purpose,
  requestedAttributes = [],
  unlinkabilityMode = 'EPHEMERAL_PAIRWISE',
  walletFeeEurCents = 0,
  supportsPseudonyms = true,
  legalBasisRef = '',
  privacyDashboardEnabled = true,
}) {
  const purposeKey = String(purpose || '').trim().toUpperCase();
  const profile = PURPOSE_PROFILES[purposeKey];
  const violations = [];
  const warnings = [];

  if (!profile) {
    violations.push({
      severity: 'CRITICAL',
      code: 'UNKNOWN_ART5B_PURPOSE',
      article: 'Art. 5b(1)',
      message: `Unregistered eIDAS 2.0 relying-party purpose "${purposeKey}"`,
    });
  }

  const feeBig = BigInt(String(walletFeeEurCents || '0').replace(/[^0-9-]/g, '') || '0');
  if (feeBig !== 0n) {
    violations.push({
      severity: 'CRITICAL',
      code: 'WALLET_CITIZEN_FEE_VIOLATION',
      article: 'Art. 5a(17)',
      message: `Charging citizens ${feeBig} EUR cents violates Art. 5a(17) mandatory free-of-charge EUDI Wallet use`,
    });
  }

  const unlink = String(unlinkabilityMode || '').trim().toUpperCase();
  if (!['EPHEMERAL_PAIRWISE', 'SINGLE_USE_BATCH', 'ZKP_PREDICATE'].includes(unlink)) {
    violations.push({
      severity: 'CRITICAL',
      code: 'UNLINKABILITY_TRACKING_VIOLATION',
      article: 'Art. 5a(16)',
      message: `Unlinkability mode "${unlink}" enables cross-RP citizen tracking and violates Art. 5a(16)`,
    });
  }

  if (!privacyDashboardEnabled) {
    violations.push({
      severity: 'CRITICAL',
      code: 'WALLET_PRIVACY_DASHBOARD_BYPASS',
      article: 'Art. 5a(4)(d)',
      message: 'Citizen transaction privacy dashboard / erasure disclosure cannot be disabled',
    });
  }

  const attrs = Array.isArray(requestedAttributes) ? requestedAttributes.map((a) => String(a).trim()) : [];
  if (attrs.length === 0) {
    violations.push({
      severity: 'CRITICAL',
      code: 'EMPTY_ATTRIBUTE_REQUEST',
      article: 'Art. 5b(2)',
      message: 'At least one declared PID/QEAA/EAA attribute must be registered for the purpose',
    });
  }

  const seen = new Set();
  for (const attr of attrs) {
    if (seen.has(attr)) {
      warnings.push({ code: 'DUPLICATE_ATTRIBUTE', attribute: attr, message: `Duplicate attribute "${attr}"` });
      continue;
    }
    seen.add(attr);
    if (!ATTRIBUTE_CATALOG[attr]) {
      violations.push({
        severity: 'CRITICAL',
        code: 'UNKNOWN_ARF_ATTRIBUTE',
        article: 'Annex VI / EUDI ARF',
        attribute: attr,
        message: `Attribute "${attr}" is not in the official EUDI ARF PID/QEAA/EAA catalog`,
      });
      continue;
    }
    if (profile) {
      if (profile.forbiddenWithReason[attr]) {
        violations.push({
          severity: 'CRITICAL',
          code: 'OVER_COLLECTION_BEYOND_ART5B_PURPOSE',
          article: 'Art. 5b(2)',
          attribute: attr,
          message: profile.forbiddenWithReason[attr],
        });
      } else if (!profile.allowed.has(attr)) {
        violations.push({
          severity: 'CRITICAL',
          code: 'UNREGISTERED_ATTRIBUTE_REQUEST',
          article: 'Art. 5b(2)',
          attribute: attr,
          message: `Attribute "${attr}" exceeds the data-minimization boundary for purpose ${purposeKey}`,
        });
      }
    }
    if (attr === 'personal_administrative_number' && !String(legalBasisRef || '').trim()) {
      violations.push({
        severity: 'CRITICAL',
        code: 'MISSING_UNIQUE_ID_LEGAL_BASIS',
        article: 'Art. 11a / Art. 5b(2)',
        attribute: attr,
        message: 'Requesting personal_administrative_number requires an explicit statutory legalBasisRef',
      });
    }
  }

  if (profile && profile.requiresPseudonymSupport && !supportsPseudonyms) {
    violations.push({
      severity: 'CRITICAL',
      code: 'PSEUDONYM_SUPPORT_REQUIRED',
      article: 'Art. 5(2) / Art. 5a(4)(b)',
      message: `Purpose ${purposeKey} must support privacy-preserving EUDI Wallet pseudonyms`,
    });
  }

  const criticalCount = violations.filter((v) => v.severity === 'CRITICAL').length;
  return {
    compliant: criticalCount === 0,
    purpose: purposeKey,
    minLoaRequired: profile ? profile.minLoa : 'HIGH',
    requestedCount: seen.size,
    unlinkabilityMode: unlink,
    walletFeeEurCents: feeBig.toString(),
    criticalCount,
    violations,
    warnings,
  };
}

// Cryptographic SD-JWT VC Generator (RFC / IETF draft-ietf-oauth-sd-jwt-vc with Ed25519 + SHA-256 disclosures)
function createSdJwtPresentation({
  issuerKeyRecord,
  issuerDid = 'did:web:qtsp.eu-lotl.example',
  vct = 'urn:eu.europa.ec.eudi:pid:1',
  disclosableClaims = {},
  discloseKeys = null,
  plainClaims = {},
  statusListIndex = 101,
  expiresInSec = 3600,
  holderKeyRecord = null,
  kbNonce = null,
  kbAud = null,
}) {
  const nowSec = Math.floor(Date.now() / 1000);
  const allKeys = Object.keys(disclosableClaims);
  const selectedKeys = Array.isArray(discloseKeys) ? new Set(discloseKeys) : new Set(allKeys);

  const sdDigests = [];
  const emittedDisclosures = [];

  for (const key of allKeys) {
    const salt = base64UrlEncode(crypto.randomBytes(16));
    const disclosureArr = [salt, key, disclosableClaims[key]];
    const encodedDisclosure = base64UrlEncode(Buffer.from(JSON.stringify(disclosureArr), 'utf8'));
    const digest = sha256Base64Url(encodedDisclosure);
    sdDigests.push(digest);
    if (selectedKeys.has(key)) {
      emittedDisclosures.push(encodedDisclosure);
    }
  }

  const header = { alg: 'EdDSA', typ: 'vc+sd-jwt', kid: issuerKeyRecord.kid };
  const payload = {
    iss: issuerDid,
    vct,
    iat: nowSec,
    nbf: nowSec - 5,
    exp: nowSec + Number(expiresInSec || 3600),
    _sd_alg: 'sha-256',
    _sd: sdDigests,
    status: { status_list: { idx: statusListIndex, uri: 'https://lotl.eudi.eu/status/1' } },
    ...plainClaims,
  };
  if (holderKeyRecord) {
    payload.cnf = {
      jwk: { kty: 'OKP', crv: 'Ed25519', x: holderKeyRecord.x, kid: holderKeyRecord.kid },
    };
  }

  const hB64 = base64UrlEncode(Buffer.from(JSON.stringify(header), 'utf8'));
  const pB64 = base64UrlEncode(Buffer.from(JSON.stringify(payload), 'utf8'));
  const priv = crypto.createPrivateKey(issuerKeyRecord.privatePem);
  const sig = crypto.sign(null, Buffer.from(`${hB64}.${pB64}`, 'utf8'), priv);
  const issuerJwt = `${hB64}.${pB64}.${base64UrlEncode(sig)}`;

  const withoutKb = `${issuerJwt}~${emittedDisclosures.join('~')}~`;
  let kbJwt = '';
  if (holderKeyRecord && kbNonce && kbAud) {
    const kbHeader = { alg: 'EdDSA', typ: 'kb+jwt', kid: holderKeyRecord.kid };
    const kbPayload = {
      iat: nowSec,
      nonce: kbNonce,
      aud: kbAud,
      sd_hash: sha256Base64Url(withoutKb),
    };
    const khB64 = base64UrlEncode(Buffer.from(JSON.stringify(kbHeader), 'utf8'));
    const kpB64 = base64UrlEncode(Buffer.from(JSON.stringify(kbPayload), 'utf8'));
    const hPriv = crypto.createPrivateKey(holderKeyRecord.privatePem);
    const hSig = crypto.sign(null, Buffer.from(`${khB64}.${kpB64}`, 'utf8'), hPriv);
    kbJwt = `${khB64}.${kpB64}.${base64UrlEncode(hSig)}`;
  }

  return {
    compact: `${withoutKb}${kbJwt}`,
    issuerJwt,
    disclosures: emittedDisclosures,
    kbJwt: kbJwt || null,
    disclosedKeys: Array.from(selectedKeys).filter((k) => Object.prototype.hasOwnProperty.call(disclosableClaims, k)),
    hiddenCount: allKeys.length - emittedDisclosures.length,
  };
}

// Cryptographic SD-JWT VC Verifier
function verifySdJwtPresentation({
  compactSdJwt,
  trustedKeys = [],
  revokedStatusIndices = [],
  expectedNonce = null,
  expectedAudience = null,
  requireHolderBinding = false,
  allowedAttributes = null,
  nowSec = Math.floor(Date.now() / 1000),
}) {
  const errors = [];
  const raw = String(compactSdJwt || '').trim();
  const segments = raw.split('~');
  if (segments.length < 2) {
    return { valid: false, code: 'MALFORMED_SD_JWT', errors: ['SD-JWT must contain issuer JWT and "~" delimiter'] };
  }

  const issuerJwt = segments[0];
  const lastSeg = segments[segments.length - 1];
  const hasKbJwt = lastSeg.length > 0 && lastSeg.split('.').length === 3;
  const disclosureSegs = segments.slice(1, hasKbJwt ? -1 : segments.length).filter((s) => s.length > 0);
  const kbJwt = hasKbJwt ? lastSeg : null;

  const jwtParts = issuerJwt.split('.');
  if (jwtParts.length !== 3) {
    return { valid: false, code: 'MALFORMED_ISSUER_JWT', errors: ['Issuer JWT must have 3 dot-separated segments'] };
  }

  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecode(jwtParts[0]).toString('utf8'));
    payload = JSON.parse(base64UrlDecode(jwtParts[1]).toString('utf8'));
  } catch {
    return { valid: false, code: 'INVALID_JWT_ENCODING', errors: ['Failed to decode issuer JWT header or payload'] };
  }

  if (header.alg !== 'EdDSA') {
    errors.push(`UNSUPPORTED_ALG: expected EdDSA, got ${header.alg}`);
  }
  const issuerKey = trustedKeys.find((k) => k.kid === header.kid);
  if (!issuerKey) {
    errors.push(`UNTRUSTED_ISSUER_KID: ${header.kid || 'missing'}`);
  } else {
    try {
      const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: issuerKey.x }, format: 'jwk' });
      const sigOk = crypto.verify(null, Buffer.from(`${jwtParts[0]}.${jwtParts[1]}`, 'utf8'), pub, base64UrlDecode(jwtParts[2]));
      if (!sigOk) errors.push('INVALID_ISSUER_SIGNATURE');
    } catch {
      errors.push('INVALID_ISSUER_SIGNATURE');
    }
  }

  if (typeof payload.exp === 'number' && nowSec > payload.exp) {
    errors.push('CREDENTIAL_EXPIRED');
  }
  if (typeof payload.nbf === 'number' && nowSec < payload.nbf) {
    errors.push('CREDENTIAL_NOT_YET_VALID');
  }
  if (payload._sd_alg && payload._sd_alg !== 'sha-256') {
    errors.push(`UNSUPPORTED_SD_ALG: ${payload._sd_alg}`);
  }

  const statusIdx = payload.status && payload.status.status_list ? payload.status.status_list.idx : null;
  if (statusIdx !== null && revokedStatusIndices.includes(statusIdx)) {
    errors.push(`CREDENTIAL_REVOKED: status_list idx ${statusIdx} is revoked`);
  }

  const sdSet = new Set(Array.isArray(payload._sd) ? payload._sd : []);
  const disclosedClaims = {};
  const seenClaimNames = new Set();

  for (const disc of disclosureSegs) {
    const digest = sha256Base64Url(disc);
    if (!sdSet.has(digest)) {
      errors.push('SD_DISCLOSURE_DIGEST_MISMATCH');
      continue;
    }
    let arr;
    try {
      arr = JSON.parse(base64UrlDecode(disc).toString('utf8'));
    } catch {
      errors.push('MALFORMED_SD_DISCLOSURE');
      continue;
    }
    if (!Array.isArray(arr) || arr.length !== 3) {
      errors.push('INVALID_SD_DISCLOSURE_TUPLE');
      continue;
    }
    const [, claimName, claimValue] = arr;
    if (seenClaimNames.has(claimName)) {
      errors.push(`SD_DUPLICATE_CLAIM: ${claimName}`);
      continue;
    }
    seenClaimNames.add(claimName);
    disclosedClaims[claimName] = claimValue;
  }

  // Holder Key Binding verification
  let holderBindingVerified = false;
  if (requireHolderBinding && !kbJwt) {
    errors.push('MISSING_HOLDER_KEY_BINDING_JWT');
  } else if (kbJwt) {
    const kbParts = kbJwt.split('.');
    try {
      const kbHeader = JSON.parse(base64UrlDecode(kbParts[0]).toString('utf8'));
      const kbPayload = JSON.parse(base64UrlDecode(kbParts[1]).toString('utf8'));
      const cnfJwk = payload.cnf && payload.cnf.jwk;
      if (!cnfJwk || cnfJwk.crv !== 'Ed25519' || !cnfJwk.x) {
        errors.push('MISSING_CNF_HOLDER_KEY');
      } else {
        const hPub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: cnfJwk.x }, format: 'jwk' });
        const kbSigOk = crypto.verify(null, Buffer.from(`${kbParts[0]}.${kbParts[1]}`, 'utf8'), hPub, base64UrlDecode(kbParts[2]));
        if (!kbSigOk) errors.push('INVALID_KB_JWT_SIGNATURE');
        if (kbHeader.typ !== 'kb+jwt') errors.push('INVALID_KB_JWT_TYP');
        const prefixWithoutKb = `${segments.slice(0, -1).join('~')}~`;
        const expectedSdHash = sha256Base64Url(prefixWithoutKb);
        if (kbPayload.sd_hash !== expectedSdHash) errors.push('KB_JWT_SD_HASH_MISMATCH');
        if (expectedNonce && kbPayload.nonce !== expectedNonce) errors.push('KB_JWT_NONCE_MISMATCH');
        if (expectedAudience && kbPayload.aud !== expectedAudience) errors.push('KB_JWT_AUD_MISMATCH');
        if (kbSigOk && kbPayload.sd_hash === expectedSdHash && (!expectedNonce || kbPayload.nonce === expectedNonce) && (!expectedAudience || kbPayload.aud === expectedAudience)) {
          holderBindingVerified = true;
        }
      }
    } catch {
      errors.push('MALFORMED_KB_JWT');
    }
  }

  // Purpose-bound attribute check (no excess claims beyond RP Art. 5b registration)
  const disclosedClaimNames = Object.keys(disclosedClaims);
  const excessiveAttributes = [];
  if (Array.isArray(allowedAttributes) && allowedAttributes.length > 0) {
    const allowSet = new Set(allowedAttributes);
    for (const name of disclosedClaimNames) {
      if (!allowSet.has(name)) {
        excessiveAttributes.push(name);
      }
    }
    if (excessiveAttributes.length > 0) {
      errors.push(`ART5B_EXCESSIVE_DISCLOSURE: ${excessiveAttributes.join(', ')}`);
    }
  }

  return {
    valid: errors.length === 0,
    format: 'SD_JWT_VC',
    vct: payload.vct || null,
    issuer: payload.iss || null,
    issuerKid: header.kid || null,
    disclosedClaimNames,
    disclosedCount: disclosedClaimNames.length,
    totalCommittedDisclosures: sdSet.size,
    selectiveMinimizationRatioBps: computeBps(sdSet.size - disclosedClaimNames.length, Math.max(sdSet.size, 1)),
    holderBindingVerified,
    excessiveAttributes,
    presentationDigest: sha256Hex(raw),
    errors,
  };
}

// ISO/IEC 18013-5 mdoc Presentation Generator & Verifier
function createMdocPresentation({
  issuerKeyRecord,
  docType = 'eu.europa.ec.eudi.pid.1',
  namespace = 'eu.europa.ec.eudi.pid.1',
  elements = {},
  validFrom = new Date(Date.now() - 3600_000).toISOString(),
  validUntil = new Date(Date.now() + 86400_000 * 30).toISOString(),
}) {
  const valueDigests = {};
  const issuerSignedItems = [];
  let digestId = 0;
  for (const [elementIdentifier, elementValue] of Object.entries(elements)) {
    const randomSalt = crypto.randomBytes(16).toString('hex');
    const item = { digestID: digestId, random: randomSalt, elementIdentifier, elementValue };
    const digest = sha256Hex(canonicalStringify(item));
    valueDigests[String(digestId)] = digest;
    issuerSignedItems.push(item);
    digestId += 1;
  }
  const mso = {
    version: '1.0',
    digestAlgorithm: 'SHA-256',
    docType,
    kid: issuerKeyRecord.kid,
    valueDigests: { [namespace]: valueDigests },
    validityInfo: { signed: new Date().toISOString(), validFrom, validUntil },
  };
  const msoCanonical = canonicalStringify(mso);
  const priv = crypto.createPrivateKey(issuerKeyRecord.privatePem);
  const msoSignature = base64UrlEncode(crypto.sign(null, Buffer.from(msoCanonical, 'utf8'), priv));
  return {
    docType,
    namespace,
    mso,
    msoSignature,
    issuerSignedItems,
  };
}

function verifyMdocPresentation({
  mdoc,
  trustedKeys = [],
  allowedAttributes = null,
  nowMs = Date.now(),
}) {
  const errors = [];
  if (!mdoc || !mdoc.mso || !Array.isArray(mdoc.issuerSignedItems)) {
    return { valid: false, format: 'ISO_18013_5_MDOC', errors: ['MALFORMED_MDOC_PAYLOAD'] };
  }
  const { mso, msoSignature, issuerSignedItems, namespace } = mdoc;
  const ns = namespace || mso.docType;

  const issuerKey = trustedKeys.find((k) => k.kid === mso.kid);
  if (!issuerKey) {
    errors.push(`UNTRUSTED_MDOC_ISSUER_KID: ${mso.kid || 'missing'}`);
  } else {
    try {
      const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: issuerKey.x }, format: 'jwk' });
      const ok = crypto.verify(null, Buffer.from(canonicalStringify(mso), 'utf8'), pub, base64UrlDecode(msoSignature || ''));
      if (!ok) errors.push('INVALID_MDOC_MSO_SIGNATURE');
    } catch {
      errors.push('INVALID_MDOC_MSO_SIGNATURE');
    }
  }

  const validFromMs = Date.parse(mso.validityInfo && mso.validityInfo.validFrom);
  const validUntilMs = Date.parse(mso.validityInfo && mso.validityInfo.validUntil);
  if (!Number.isFinite(validFromMs) || !Number.isFinite(validUntilMs) || nowMs < validFromMs || nowMs > validUntilMs) {
    errors.push('MDOC_VALIDITY_WINDOW_INVALID');
  }

  const nsDigests = (mso.valueDigests && mso.valueDigests[ns]) || {};
  const disclosedClaimNames = [];
  for (const item of issuerSignedItems) {
    const expected = nsDigests[String(item.digestID)];
    const computed = sha256Hex(canonicalStringify(item));
    if (!expected || expected !== computed) {
      errors.push(`MDOC_ELEMENT_DIGEST_MISMATCH: ${item.elementIdentifier}`);
    } else {
      disclosedClaimNames.push(item.elementIdentifier);
    }
  }

  const excessiveAttributes = [];
  if (Array.isArray(allowedAttributes) && allowedAttributes.length > 0) {
    const allowSet = new Set(allowedAttributes);
    for (const name of disclosedClaimNames) {
      if (!allowSet.has(name)) excessiveAttributes.push(name);
    }
    if (excessiveAttributes.length > 0) {
      errors.push(`ART5B_EXCESSIVE_DISCLOSURE: ${excessiveAttributes.join(', ')}`);
    }
  }

  return {
    valid: errors.length === 0,
    format: 'ISO_18013_5_MDOC',
    docType: mso.docType,
    issuerKid: mso.kid || null,
    disclosedClaimNames,
    disclosedCount: disclosedClaimNames.length,
    excessiveAttributes,
    presentationDigest: sha256Hex(canonicalStringify(mdoc)),
    errors,
  };
}

// EU LOTL QTSP Biennial CAB Audit Evaluator (Art. 20(1) — max 24 months / 730 days)
function evaluateQtspStatus(qtsp, nowMs = Date.now()) {
  const issues = [];
  if (qtsp.qualifiedStatus !== 'GRANTED') {
    issues.push(`QTSP_STATUS_${qtsp.qualifiedStatus}`);
  }
  const cabExpiryMs = Date.parse(qtsp.cabAuditExpiresAt);
  const cabExpired = !Number.isFinite(cabExpiryMs) || nowMs > cabExpiryMs;
  if (cabExpired) {
    issues.push('ART20_CAB_AUDIT_EXPIRED');
  }
  const daysToCabExpiry = Number.isFinite(cabExpiryMs) ? Math.floor((cabExpiryMs - nowMs) / 86_400_000) : -1;
  return {
    compliant: issues.length === 0,
    qualifiedStatus: qtsp.qualifiedStatus,
    cabExpired,
    daysToCabExpiry,
    issues,
  };
}

// Art. 25 / Art. 32 / ETSI TS 119 102-2 QES, QSeal & QTimestamp Validator
function validateQualifiedSignature({
  qtsp,
  signatureFormat = 'PAdES',
  signatureLevel = 'QES',
  documentSha256,
  signedAt,
  certValidFrom,
  certValidUntil,
  qscdBacked = true,
  loa = 'HIGH',
  revocationChecked = true,
  revocationStatus = 'GOOD',
}) {
  const errors = [];
  const fmt = String(signatureFormat || '').trim();
  const lvl = String(signatureLevel || 'QES').trim().toUpperCase();
  if (!ADES_FORMATS.has(fmt)) {
    errors.push(`UNSUPPORTED_ADES_FORMAT: ${fmt}`);
  }
  if (!['QES', 'QSEAL', 'QTIMESTAMP'].includes(lvl)) {
    errors.push(`UNSUPPORTED_QUALIFIED_LEVEL: ${lvl}`);
  }
  if (!/^[a-f0-9]{64}$/i.test(String(documentSha256 || ''))) {
    errors.push('INVALID_DOCUMENT_SHA256');
  }
  if (!qtsp) {
    errors.push('QTSP_NOT_FOUND_IN_EU_LOTL');
  } else {
    if (qtsp.qualifiedStatus !== 'GRANTED') {
      errors.push(`QTSP_NOT_GRANTED: status=${qtsp.qualifiedStatus}`);
    }
    const cabCheck = evaluateQtspStatus(qtsp);
    if (cabCheck.cabExpired) {
      errors.push('QTSP_ART20_CAB_AUDIT_EXPIRED');
    }
    if (lvl === 'QES' && !['QCertForESig', 'QValForQESig'].includes(qtsp.serviceType)) {
      errors.push(`QTSP_SERVICE_TYPE_MISMATCH: ${qtsp.serviceType} cannot issue/validate QES`);
    }
    if (lvl === 'QSEAL' && !['QCertForESeal', 'QValForQESeal'].includes(qtsp.serviceType)) {
      errors.push(`QTSP_SERVICE_TYPE_MISMATCH: ${qtsp.serviceType} cannot issue/validate QSeal`);
    }
    if (lvl === 'QTIMESTAMP' && qtsp.serviceType !== 'QTimestamp') {
      errors.push(`QTSP_SERVICE_TYPE_MISMATCH: ${qtsp.serviceType} cannot issue QTimestamp`);
    }
  }

  const signedMs = Date.parse(signedAt || new Date().toISOString());
  const fromMs = Date.parse(certValidFrom);
  const untilMs = Date.parse(certValidUntil);
  if (!Number.isFinite(signedMs) || !Number.isFinite(fromMs) || !Number.isFinite(untilMs) || signedMs < fromMs || signedMs > untilMs) {
    errors.push('SIGNING_CERT_OUT_OF_VALIDITY_WINDOW');
  }

  if ((lvl === 'QES' || lvl === 'QSEAL') && !qscdBacked) {
    errors.push('ART25_QSCD_REQUIRED_FOR_QUALIFIED_EQUIVALENCE');
  }
  if (String(loa || '').toUpperCase() !== 'HIGH') {
    errors.push('ART24_LOA_HIGH_REQUIRED');
  }
  if (!revocationChecked) {
    errors.push('ETSI_REVOCATION_CHECK_MISSING');
  } else if (String(revocationStatus || '').toUpperCase() !== 'GOOD') {
    errors.push(`CERT_REVOCATION_STATUS_${String(revocationStatus || 'UNKNOWN').toUpperCase()}`);
  }

  const valid = errors.length === 0;
  return {
    valid,
    etsiStatus: valid ? 'TOTAL_PASSED' : 'TOTAL_FAILED',
    signatureFormat: fmt,
    signatureLevel: lvl,
    legalEquivalence: valid && lvl === 'QES'
      ? 'ART25_2_HANDWRITTEN_SIGNATURE_EQUIVALENT'
      : valid && lvl === 'QSEAL'
        ? 'ART35_2_INTEGRITY_AND_ORIGIN_PRESUMPTION'
        : valid && lvl === 'QTIMESTAMP'
          ? 'ART41_2_ACCURATE_TIME_AND_INTEGRITY_PRESUMPTION'
          : 'NO_QUALIFIED_PRESUMPTION',
    qscdBacked: Boolean(qscdBacked),
    loa: String(loa || '').toUpperCase(),
    errors,
  };
}

// Art. 19a / Art. 5c 24-Hour Supervisory Body Breach Notification SLA Evaluator
function evaluateIncidentSla({ detectedAt, notifiedAt = null, nowMs = Date.now() }) {
  const detectedMs = Date.parse(detectedAt);
  if (!Number.isFinite(detectedMs)) {
    return { valid: false, status: 'INVALID_TIMESTAMP', elapsedHours: 0, slaHours: 24, compliant: false };
  }
  const deadlineMs = detectedMs + 24 * 3600_000;
  const endMs = notifiedAt ? Date.parse(notifiedAt) : nowMs;
  const elapsedMs = Math.max(0, endMs - detectedMs);
  const elapsedHours = Number((elapsedMs / 3600_000).toFixed(2));
  const breached = endMs > deadlineMs;
  const status = notifiedAt
    ? (breached ? 'NOTIFIED_LATE_BREACH' : 'NOTIFIED_WITHIN_24H_SLA')
    : (breached ? 'OVERDUE_24H_BREACH' : (deadlineMs - nowMs <= 4 * 3600_000 ? 'AT_RISK_UNDER_4H' : 'OPEN_WITHIN_SLA'));
  return {
    valid: true,
    slaHours: 24,
    deadlineAt: new Date(deadlineMs).toISOString(),
    elapsedHours,
    breached,
    compliant: !breached,
    status,
  };
}

module.exports = {
  EU_MEMBER_STATES,
  MANDATORY_SECTORS,
  ATTRIBUTE_CATALOG,
  PURPOSE_PROFILES,
  QTSP_SERVICE_TYPES,
  QTSP_STATUSES,
  ADES_FORMATS,
  NON_WAIVABLE_PROHIBITIONS,
  ALLOWED_WAIVER_TYPES,
  computeBps,
  validateLei,
  validateEudiRpId,
  classifyMandatoryAcceptance,
  lintPurposeAttributes,
  createSdJwtPresentation,
  verifySdJwtPresentation,
  createMdocPresentation,
  verifyMdocPresentation,
  evaluateQtspStatus,
  validateQualifiedSignature,
  evaluateIncidentSla,
};
