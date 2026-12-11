'use strict';

const INVALID_IRS_EIN_PREFIXES = new Set([
  '00', '07', '08', '09', '17', '18', '19', '28', '29',
  '49', '69', '70', '78', '79', '89', '96', '97',
]);

const MAIL_DROP_PATTERNS = [
  /\bp\.?\s*o\.?\s*box\b/i,
  /\bpmb\s*#?\d+/i,
  /\b1209\s+orange\s+st/i,
  /\b8\s+the\s+green\b/i,
  /\b30\s+n\.?\s+gould\s+st/i,
  /\bvirtual\s+office\b/i,
  /\bmail\s*drop\b/i,
];

function alphaNumericToDigits(str) {
  let out = '';
  for (const ch of str.toUpperCase()) {
    const code = ch.charCodeAt(0);
    if (code >= 48 && code <= 57) {
      out += ch;
    } else if (code >= 65 && code <= 90) {
      out += String(code - 55);
    } else {
      return null;
    }
  }
  return out;
}

function validateUsEin(raw) {
  const clean = String(raw || '').trim();
  const match = clean.match(/^(\d{2})-?(\d{7})$/);
  if (!match) {
    return { valid: false, type: 'US_EIN', normalized: clean, reason: 'EIN_FORMAT_INVALID' };
  }
  const prefix = match[1];
  const serial = match[2];
  if (INVALID_IRS_EIN_PREFIXES.has(prefix)) {
    return {
      valid: false,
      type: 'US_EIN',
      normalized: `${prefix}-${serial}`,
      reason: `IRS_INVALID_EIN_PREFIX_${prefix}`,
    };
  }
  if (/^(\d)\1{6}$/.test(serial) && serial === '0000000') {
    return { valid: false, type: 'US_EIN', normalized: `${prefix}-${serial}`, reason: 'EIN_ZERO_SERIAL' };
  }
  return {
    valid: true,
    type: 'US_EIN',
    normalized: `${prefix}-${serial}`,
    country: 'US',
    details: { irsCampusPrefix: prefix },
  };
}

function validateLei(raw) {
  const clean = String(raw || '').trim().toUpperCase().replace(/\s+/g, '');
  if (!/^[0-9A-Z]{18}\d{2}$/.test(clean)) {
    return { valid: false, type: 'LEI', normalized: clean, reason: 'LEI_FORMAT_INVALID' };
  }
  const numericStr = alphaNumericToDigits(clean);
  if (!numericStr) {
    return { valid: false, type: 'LEI', normalized: clean, reason: 'LEI_CHAR_INVALID' };
  }
  const remainder = BigInt(numericStr) % 97n;
  if (remainder !== 1n) {
    return {
      valid: false,
      type: 'LEI',
      normalized: clean,
      reason: 'LEI_ISO7064_MOD97_CHECKSUM_FAILED',
    };
  }
  return {
    valid: true,
    type: 'LEI',
    normalized: clean,
    details: { louPrefix: clean.slice(0, 4), entityCode: clean.slice(4, 18), checkDigits: clean.slice(18) },
  };
}

function computeLeiCheckDigits(body18) {
  const clean = String(body18 || '').trim().toUpperCase();
  if (!/^[0-9A-Z]{18}$/.test(clean)) {
    throw new Error('LEI body must be 18 alphanumeric characters.');
  }
  const numStr = alphaNumericToDigits(`${clean}00`);
  const rem = BigInt(numStr) % 97n;
  const check = (98n - rem).toString().padStart(2, '0');
  return `${clean}${check}`;
}

function validateVnMst(raw) {
  const clean = String(raw || '').trim().replace(/\s+/g, '');
  const match = clean.match(/^(\d{10})(?:-(\d{3}))?$/);
  if (!match) {
    return { valid: false, type: 'VN_MST', normalized: clean, reason: 'VN_MST_FORMAT_INVALID' };
  }
  const base10 = match[1];
  const branch = match[2] || null;
  const weights = [31, 29, 23, 19, 17, 13, 7, 5, 3];
  let sum = 0;
  for (let i = 0; i < 9; i += 1) {
    sum += Number(base10[i]) * weights[i];
  }
  const expectedDigit = 10 - (sum % 11);
  const actualDigit = Number(base10[9]);
  if (expectedDigit === 10 || expectedDigit !== actualDigit) {
    return {
      valid: false,
      type: 'VN_MST',
      normalized: branch ? `${base10}-${branch}` : base10,
      reason: 'VN_MST_MOD11_CHECKSUM_FAILED',
    };
  }
  return {
    valid: true,
    type: 'VN_MST',
    normalized: branch ? `${base10}-${branch}` : base10,
    country: 'VN',
    details: { provincePrefix: base10.slice(0, 2), branchCode: branch },
  };
}

function validateDeVat(digits) {
  if (!/^\d{9}$/.test(digits) || digits[0] === '0') {
    return { valid: false, reason: 'DE_VAT_FORMAT_INVALID' };
  }
  let product = 10;
  for (let i = 0; i < 8; i += 1) {
    let sum = (Number(digits[i]) + product) % 10;
    if (sum === 0) sum = 10;
    product = (2 * sum) % 11;
  }
  let check = 11 - product;
  if (check === 10) check = 0;
  if (check !== Number(digits[8])) {
    return { valid: false, reason: 'DE_VAT_ISO7064_CHECKSUM_FAILED' };
  }
  return { valid: true };
}

function validateFrVat(body) {
  if (!/^\d{2}\d{9}$/.test(body)) {
    return { valid: false, reason: 'FR_VAT_FORMAT_INVALID' };
  }
  const key = Number(body.slice(0, 2));
  const siren = Number(body.slice(2));
  const expected = (12 + 3 * (siren % 97)) % 97;
  if (key !== expected) {
    return { valid: false, reason: 'FR_VAT_MOD97_CHECKSUM_FAILED' };
  }
  return { valid: true };
}

function validateNlVat(body) {
  if (!/^\d{9}B\d{2}$/.test(body)) {
    return { valid: false, reason: 'NL_VAT_FORMAT_INVALID' };
  }
  // Netherlands supports both official Belastingdienst schemes:
  // 1. Post-2020 BTW-id (sole proprietors): ISO 7064 Mod-97 on "NL" + 9 digits + "B" + 2 digits === 1
  const numStr = alphaNumericToDigits(`NL${body}`);
  if (BigInt(numStr) % 97n === 1n) {
    return { valid: true };
  }
  // 2. Corporate B.V./N.V. Omzetbelastingnummer: 11-proef weighted sum on first 9 digits
  const weights = [9, 8, 7, 6, 5, 4, 3, 2, -1];
  let sum = 0;
  for (let i = 0; i < 9; i += 1) {
    sum += Number(body[i]) * weights[i];
  }
  if (sum % 11 === 0) {
    return { valid: true };
  }
  return { valid: false, reason: 'NL_VAT_CHECKSUM_FAILED' };
}

function validateBeVat(body) {
  if (!/^[01]\d{9}$/.test(body)) {
    return { valid: false, reason: 'BE_VAT_FORMAT_INVALID' };
  }
  const base8 = Number(body.slice(0, 8));
  const check = Number(body.slice(8, 10));
  const expected = 97 - (base8 % 97);
  if (check !== expected) {
    return { valid: false, reason: 'BE_VAT_MOD97_CHECKSUM_FAILED' };
  }
  return { valid: true };
}

function validatePlVat(body) {
  if (!/^\d{10}$/.test(body)) {
    return { valid: false, reason: 'PL_VAT_FORMAT_INVALID' };
  }
  const weights = [6, 5, 7, 2, 3, 4, 5, 6, 7];
  let sum = 0;
  for (let i = 0; i < 9; i += 1) {
    sum += Number(body[i]) * weights[i];
  }
  const mod = sum % 11;
  if (mod === 10 || mod !== Number(body[9])) {
    return { valid: false, reason: 'PL_VAT_MOD11_CHECKSUM_FAILED' };
  }
  return { valid: true };
}

function validateGbVat(body) {
  if (!/^\d{9}$/.test(body)) {
    return { valid: false, reason: 'GB_VAT_FORMAT_INVALID' };
  }
  const weights = [8, 7, 6, 5, 4, 3, 2];
  let sum = 0;
  for (let i = 0; i < 7; i += 1) {
    sum += Number(body[i]) * weights[i];
  }
  const check = Number(body.slice(7, 9));
  const stdOk = (sum + check) % 97 === 0;
  const altOk = (sum + check + 55) % 97 === 0;
  if (!stdOk && !altOk) {
    return { valid: false, reason: 'GB_VAT_MOD97_CHECKSUM_FAILED' };
  }
  return { valid: true };
}

function validateEuVat(raw) {
  const clean = String(raw || '').trim().toUpperCase().replace(/[\s.-]+/g, '');
  if (clean.length < 6) {
    return { valid: false, type: 'EU_VAT', normalized: clean, reason: 'EU_VAT_TOO_SHORT' };
  }
  const cc = clean.slice(0, 2);
  const body = clean.slice(2);
  let res;
  if (cc === 'DE') res = validateDeVat(body);
  else if (cc === 'FR') res = validateFrVat(body);
  else if (cc === 'NL') res = validateNlVat(body);
  else if (cc === 'BE') res = validateBeVat(body);
  else if (cc === 'PL') res = validatePlVat(body);
  else if (cc === 'GB') res = validateGbVat(body);
  else if (/^(AT|ES|IT|IE|SE|DK|FI|PT|LU|CZ|HU|RO|BG|HR|CY|EE|EL|LV|LT|MT|SK|SI)$/.test(cc) && /^[A-Z0-9]{7,12}$/.test(body)) {
    res = { valid: true };
  } else {
    return { valid: false, type: 'EU_VAT', normalized: clean, reason: 'EU_VAT_UNSUPPORTED_OR_INVALID' };
  }
  if (!res.valid) {
    return { valid: false, type: 'EU_VAT', country: cc, normalized: clean, reason: res.reason };
  }
  return { valid: true, type: 'EU_VAT', country: cc, normalized: clean };
}

function validateSgUen(raw) {
  const clean = String(raw || '').trim().toUpperCase().replace(/\s+/g, '');
  const validPattern =
    /^\d{8}[A-Z]$/.test(clean) ||
    /^(19|20)\d{7}[A-Z]$/.test(clean) ||
    /^[TSR]\d{2}[A-Z]{2}\d{4}[A-Z]$/.test(clean);
  if (!validPattern) {
    return { valid: false, type: 'SG_UEN', normalized: clean, reason: 'SG_UEN_FORMAT_INVALID' };
  }
  return { valid: true, type: 'SG_UEN', country: 'SG', normalized: clean };
}

function validateUkCrn(raw) {
  const clean = String(raw || '').trim().toUpperCase().replace(/\s+/g, '');
  const validPattern = /^\d{8}$/.test(clean) || /^(SC|NI|OC|SO|NC|LP|SL|FC|SE)\d{6}$/.test(clean);
  if (!validPattern) {
    return { valid: false, type: 'UK_CRN', normalized: clean, reason: 'UK_CRN_FORMAT_INVALID' };
  }
  return { valid: true, type: 'UK_CRN', country: 'GB', normalized: clean };
}

function validateRegistryIdentifier(type, value) {
  const kind = String(type || '').trim().toUpperCase();
  if (kind === 'US_EIN' || kind === 'EIN') return validateUsEin(value);
  if (kind === 'LEI') return validateLei(value);
  if (kind === 'VN_MST' || kind === 'MST') return validateVnMst(value);
  if (kind === 'EU_VAT' || kind === 'VAT' || kind === 'GB_VAT') return validateEuVat(value);
  if (kind === 'SG_UEN' || kind === 'UEN') return validateSgUen(value);
  if (kind === 'UK_CRN' || kind === 'CRN') return validateUkCrn(value);
  return { valid: false, type: kind || 'UNKNOWN', normalized: String(value || ''), reason: 'UNSUPPORTED_IDENTIFIER_TYPE' };
}

function verifyCorporateProfile(app) {
  const findings = [];
  const taxCheck = app.taxIdType && app.taxId
    ? validateRegistryIdentifier(app.taxIdType, app.taxId)
    : { valid: false, type: app.taxIdType || 'MISSING', reason: 'TAX_ID_MISSING' };

  if (!taxCheck.valid) {
    findings.push({
      code: 'TAX_ID_INVALID',
      severity: 'HIGH',
      message: `Primary Tax/Registry ID failed checksum validation (${taxCheck.reason}).`,
    });
  }

  let leiCheck = null;
  if (app.lei) {
    leiCheck = validateLei(app.lei);
    if (!leiCheck.valid) {
      findings.push({
        code: 'LEI_INVALID',
        severity: 'MEDIUM',
        message: `ISO 17442 LEI failed MOD 97-10 check (${leiCheck.reason}).`,
      });
    }
  }

  const standing = String(app.registryStanding || 'ACTIVE').trim().toUpperCase();
  const standingValid = standing === 'ACTIVE' || standing === 'GOOD_STANDING';
  if (!standingValid) {
    findings.push({
      code: `REGISTRY_STANDING_${standing}`,
      severity: 'CRITICAL',
      message: `Corporate registry standing is ${standing} (must be ACTIVE or GOOD_STANDING).`,
    });
  }

  const address = String(app.registeredAddress || '');
  const isMailDropAddress = MAIL_DROP_PATTERNS.some((rx) => rx.test(address));
  if (isMailDropAddress) {
    findings.push({
      code: 'MAIL_DROP_OR_VIRTUAL_ADDRESS',
      severity: 'MEDIUM',
      message: 'Registered address matches known PO Box / virtual office / registered-agent mail-drop heuristic.',
    });
  }

  const incCountry = String(app.incorporationCountry || '').toUpperCase();
  const opCountry = String(app.operatingCountry || incCountry).toUpperCase();
  const jurisdictionMismatch = Boolean(incCountry && opCountry && incCountry !== opCountry);
  if (jurisdictionMismatch) {
    findings.push({
      code: 'CROSS_BORDER_JURISDICTION_MISMATCH',
      severity: 'LOW',
      message: `Incorporated in ${incCountry} while primarily operating from ${opCountry}.`,
    });
  }

  return {
    taxCheck,
    leiCheck,
    standing,
    standingValid,
    isMailDropAddress,
    jurisdictionMismatch,
    verified: Boolean(taxCheck.valid && standingValid && (!leiCheck || leiCheck.valid)),
    findings,
  };
}

module.exports = {
  validateUsEin,
  validateLei,
  computeLeiCheckDigits,
  validateVnMst,
  validateEuVat,
  validateSgUen,
  validateUkCrn,
  validateRegistryIdentifier,
  verifyCorporateProfile,
};
