'use strict';

// Valid IRS US EIN campus prefixes
const INVALID_EIN_PREFIXES = new Set([
  '00', '07', '08', '09', '17', '18', '19', '28', '29',
  '49', '69', '70', '78', '79', '89', '96', '97',
]);

const EU_MEMBER_STATES = new Set([
  'AT', 'BE', 'BG', 'CY', 'CZ', 'DE', 'DK', 'EE', 'EL', 'ES', 'FI', 'FR',
  'HR', 'HU', 'IE', 'IT', 'LT', 'LU', 'LV', 'MT', 'NL', 'PL', 'PT', 'RO',
  'SE', 'SI', 'SK',
]);

const STANDARD_VAT_RATES_BPS = {
  AT: 2000, BE: 2100, BG: 2000, CY: 1900, CZ: 2100, DE: 1900, DK: 2500,
  EE: 2200, EL: 2400, ES: 2100, FI: 2550, FR: 2000, HR: 2500, HU: 2700,
  IE: 2300, IT: 2200, LT: 2100, LU: 1700, LV: 2100, MT: 1800, NL: 2100,
  PL: 2300, PT: 2300, RO: 1900, SE: 2500, SI: 2200, SK: 2000,
  GB: 2000, AU: 1000, CA: 500, SG: 900, VN: 1000, JP: 1000, NZ: 1500,
};

// US State SaaS Taxability Rules (B2B SaaS / Cloud Software)
// rateBps = representative combined state+local rate in bps (100 bps = 1.00%)
// taxableBaseBps = percentage of SaaS price subject to sales tax (Texas = 8000 bps / 80% statutory carve-out!)
const US_STATE_SAAS_RULES = {
  TX: { name: 'Texas', b2bSaasTaxable: true, rateBps: 825, taxableBaseBps: 8000, statute: 'TX Tax Code §151.351 (Data Processing 20% Exemption — 80% Taxable Base)' },
  NY: { name: 'New York', b2bSaasTaxable: true, rateBps: 888, taxableBaseBps: 10000, statute: 'NY Tax Law §1101(b)(6) (Prewritten Software Delivered Remotely)' },
  WA: { name: 'Washington', b2bSaasTaxable: true, rateBps: 1025, taxableBaseBps: 10000, statute: 'RCW 82.04.050(6)(b) (Remote Access Software)' },
  MA: { name: 'Massachusetts', b2bSaasTaxable: true, rateBps: 625, taxableBaseBps: 10000, statute: '830 CMR 64H.1.3 (Prewritten Software / SaaS)' },
  PA: { name: 'Pennsylvania', b2bSaasTaxable: true, rateBps: 600, taxableBaseBps: 10000, statute: '72 P.S. §7201(m) (Canned Software Delivered Electronically)' },
  OH: { name: 'Ohio', b2bSaasTaxable: true, rateBps: 725, taxableBaseBps: 10000, statute: 'ORC §5739.01(B)(3)(e) (Automatic Data Processing — B2B Taxable)' },
  CT: { name: 'Connecticut', b2bSaasTaxable: true, rateBps: 100, taxableBaseBps: 10000, statute: 'Conn. Gen. Stat. §12-408(1)(C) (B2B Computer/Data Processing Reduced 1% Rate)' },
  UT: { name: 'Utah', b2bSaasTaxable: true, rateBps: 725, taxableBaseBps: 10000, statute: 'Utah Code §59-12-103 (Remotely Accessed Software)' },
  AZ: { name: 'Arizona', b2bSaasTaxable: true, rateBps: 860, taxableBaseBps: 10000, statute: 'A.R.S. §42-5071 (Personal Property Rental — SaaS)' },
  HI: { name: 'Hawaii', b2bSaasTaxable: true, rateBps: 450, taxableBaseBps: 10000, statute: 'HRS §237-13 (General Excise Tax)' },
  NM: { name: 'New Mexico', b2bSaasTaxable: true, rateBps: 763, taxableBaseBps: 10000, statute: 'NMSA §7-9-4 (Gross Receipts Tax)' },
  SD: { name: 'South Dakota', b2bSaasTaxable: true, rateBps: 620, taxableBaseBps: 10000, statute: 'SDCL §10-45-2.4 (Electronically Delivered Software)' },
  SC: { name: 'South Carolina', b2bSaasTaxable: true, rateBps: 700, taxableBaseBps: 10000, statute: 'SC Revenue Ruling #05-13 (ASP/SaaS Communications)' },
  TN: { name: 'Tennessee', b2bSaasTaxable: true, rateBps: 955, taxableBaseBps: 10000, statute: 'Tenn. Code §67-6-231 (Remotely Accessed Computer Software)' },
  DC: { name: 'District of Columbia', b2bSaasTaxable: true, rateBps: 600, taxableBaseBps: 10000, statute: 'D.C. Code §47-2001(n)(1)(N) (Data Processing & Information Services)' },
  CA: { name: 'California', b2bSaasTaxable: false, rateBps: 0, taxableBaseBps: 0, statute: 'CA Reg. 1502 (Electronic/Cloud SaaS Exempt Without Tangible Media)' },
  FL: { name: 'Florida', b2bSaasTaxable: false, rateBps: 0, taxableBaseBps: 0, statute: 'FL TAA 16A-014 (SaaS Non-Taxable Service)' },
  GA: { name: 'Georgia', b2bSaasTaxable: false, rateBps: 0, taxableBaseBps: 0, statute: 'GA Comp. R. & Regs. 560-12-2-.111 (Cloud SaaS Exempt)' },
  IL: { name: 'Illinois', b2bSaasTaxable: false, rateBps: 0, taxableBaseBps: 0, statute: 'IL ST 20-0035-GIL (State SaaS Exempt; Chicago Lease Tax Separate)' },
  VA: { name: 'Virginia', b2bSaasTaxable: false, rateBps: 0, taxableBaseBps: 0, statute: 'VA P.D. 12-191 (SaaS Exempt)' },
  NJ: { name: 'New Jersey', b2bSaasTaxable: false, rateBps: 0, taxableBaseBps: 0, statute: 'NJ TB-72 (B2B Cloud SaaS Exempt)' },
  CO: { name: 'Colorado', b2bSaasTaxable: false, rateBps: 0, taxableBaseBps: 0, statute: 'CO GIL-19-002 (State SaaS Exempt)' },
  NC: { name: 'North Carolina', b2bSaasTaxable: false, rateBps: 0, taxableBaseBps: 0, statute: 'NC SUTB §32-3 (SaaS Exempt)' },
  OR: { name: 'Oregon', b2bSaasTaxable: false, rateBps: 0, taxableBaseBps: 0, statute: 'NOMAD State — No General Sales Tax' },
  DE: { name: 'Delaware', b2bSaasTaxable: false, rateBps: 0, taxableBaseBps: 0, statute: 'NOMAD State — No General Sales Tax' },
  MT: { name: 'Montana', b2bSaasTaxable: false, rateBps: 0, taxableBaseBps: 0, statute: 'NOMAD State — No General Sales Tax' },
  NH: { name: 'New Hampshire', b2bSaasTaxable: false, rateBps: 0, taxableBaseBps: 0, statute: 'NOMAD State — No General Sales Tax' },
};

function mod97NumericString(numericStr) {
  let rem = 0;
  for (let i = 0; i < numericStr.length; i += 1) {
    rem = (rem * 10 + Number(numericStr[i])) % 97;
  }
  return rem;
}

function validateUsEin(value) {
  const clean = String(value || '').trim();
  const m = clean.match(/^(\d{2})-?(\d{7})$/);
  if (!m) {
    return { valid: false, type: 'US_EIN', normalized: clean, reason: 'FORMAT_INVALID_XX_XXXXXXX' };
  }
  const [, prefix, serial] = m;
  if (INVALID_EIN_PREFIXES.has(prefix)) {
    return { valid: false, type: 'US_EIN', normalized: `${prefix}-${serial}`, reason: 'INVALID_IRS_CAMPUS_PREFIX' };
  }
  if (serial === '0000000') {
    return { valid: false, type: 'US_EIN', normalized: `${prefix}-${serial}`, reason: 'ZERO_SERIAL_INVALID' };
  }
  return { valid: true, type: 'US_EIN', country: 'US', normalized: `${prefix}-${serial}`, reason: 'VALID_US_EIN' };
}

function validateVnMst(value) {
  const clean = String(value || '').replace(/\s+/g, '').trim();
  const m = clean.match(/^(\d{10})(?:-(\d{3}))?$/);
  if (!m) {
    return { valid: false, type: 'VN_MST', normalized: clean, reason: 'FORMAT_INVALID_10_OR_13_DIGITS' };
  }
  const base = m[1];
  const branch = m[2] || null;
  const weights = [31, 29, 23, 19, 17, 13, 7, 5, 3];
  let sum = 0;
  for (let i = 0; i < 9; i += 1) {
    sum += Number(base[i]) * weights[i];
  }
  const expected = 10 - (sum % 11);
  if (expected < 0 || expected > 9 || Number(base[9]) !== expected) {
    return { valid: false, type: 'VN_MST', country: 'VN', normalized: clean, reason: 'VN_MST_MOD11_CHECKSUM_FAILED' };
  }
  if (branch && branch === '000') {
    return { valid: false, type: 'VN_MST', country: 'VN', normalized: clean, reason: 'VN_MST_BRANCH_ZERO_INVALID' };
  }
  return {
    valid: true,
    type: 'VN_MST',
    country: 'VN',
    normalized: branch ? `${base}-${branch}` : base,
    reason: 'VALID_VN_MST_GDT_MOD11',
  };
}

function validateAuAbn(value) {
  const digits = String(value || '').replace(/[\s-]/g, '');
  if (!/^\d{11}$/.test(digits)) {
    return { valid: false, type: 'AU_ABN', country: 'AU', normalized: digits, reason: 'FORMAT_INVALID_11_DIGITS' };
  }
  const weights = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19];
  const nums = digits.split('').map(Number);
  nums[0] -= 1;
  if (nums[0] < 0) {
    return { valid: false, type: 'AU_ABN', country: 'AU', normalized: digits, reason: 'LEADING_ZERO_INVALID' };
  }
  let sum = 0;
  for (let i = 0; i < 11; i += 1) {
    sum += nums[i] * weights[i];
  }
  if (sum % 89 !== 0) {
    return { valid: false, type: 'AU_ABN', country: 'AU', normalized: digits, reason: 'AU_ABN_MOD89_CHECKSUM_FAILED' };
  }
  return {
    valid: true,
    type: 'AU_ABN',
    country: 'AU',
    normalized: `${digits.slice(0, 2)} ${digits.slice(2, 5)} ${digits.slice(5, 8)} ${digits.slice(8, 11)}`,
    reason: 'VALID_AU_ABN_MOD89',
  };
}

function validateCaGst(value) {
  const clean = String(value || '').replace(/[\s-]/g, '').toUpperCase();
  const m = clean.match(/^(\d{9})RT(\d{4})$/);
  if (!m) {
    return { valid: false, type: 'CA_GST', country: 'CA', normalized: clean, reason: 'FORMAT_INVALID_9DIGITS_RT0001' };
  }
  const bn = m[1];
  // CRA Business Number 9-digit Luhn checksum
  let sum = 0;
  for (let i = 0; i < 9; i += 1) {
    let d = Number(bn[i]);
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  if (sum % 10 !== 0) {
    return { valid: false, type: 'CA_GST', country: 'CA', normalized: clean, reason: 'CA_BN_LUHN_CHECKSUM_FAILED' };
  }
  return { valid: true, type: 'CA_GST', country: 'CA', normalized: clean, reason: 'VALID_CA_GST_HST' };
}

function validateEuOrUkVat(value) {
  const clean = String(value || '').replace(/[\s.-]/g, '').toUpperCase();
  if (clean.length < 4) {
    return { valid: false, type: 'EU_VAT', normalized: clean, reason: 'TOO_SHORT' };
  }
  const country = clean.slice(0, 2);
  const body = clean.slice(2);

  if (country === 'DE') {
    if (!/^\d{9}$/.test(body)) {
      return { valid: false, type: 'EU_VAT', country, normalized: clean, reason: 'DE_VAT_FORMAT_9_DIGITS' };
    }
    // ISO 7064 Mod 11,10
    let product = 10;
    for (let i = 0; i < 8; i += 1) {
      let sum = (Number(body[i]) + product) % 10;
      if (sum === 0) sum = 10;
      product = (2 * sum) % 11;
    }
    let check = 11 - product;
    if (check === 10) check = 0;
    if (check !== Number(body[8])) {
      return { valid: false, type: 'EU_VAT', country, normalized: clean, reason: 'DE_VAT_ISO7064_CHECKSUM_FAILED' };
    }
    return { valid: true, type: 'EU_VAT', country, normalized: clean, reason: 'VALID_DE_VAT' };
  }

  if (country === 'FR') {
    if (!/^[0-9A-Z]{2}\d{9}$/.test(body)) {
      return { valid: false, type: 'EU_VAT', country, normalized: clean, reason: 'FR_VAT_FORMAT_INVALID' };
    }
    const keyPart = body.slice(0, 2);
    const siren = Number(body.slice(2));
    if (/^\d{2}$/.test(keyPart)) {
      const expected = (12 + 3 * (siren % 97)) % 97;
      if (Number(keyPart) !== expected) {
        return { valid: false, type: 'EU_VAT', country, normalized: clean, reason: 'FR_VAT_MOD97_CHECKSUM_FAILED' };
      }
    }
    return { valid: true, type: 'EU_VAT', country, normalized: clean, reason: 'VALID_FR_VAT' };
  }

  if (country === 'BE') {
    if (!/^[01]\d{9}$/.test(body)) {
      return { valid: false, type: 'EU_VAT', country, normalized: clean, reason: 'BE_VAT_FORMAT_10_DIGITS' };
    }
    const base = Number(body.slice(0, 8));
    const check = Number(body.slice(8));
    const expected = 97 - (base % 97);
    if (check !== expected) {
      return { valid: false, type: 'EU_VAT', country, normalized: clean, reason: 'BE_VAT_MOD97_CHECKSUM_FAILED' };
    }
    return { valid: true, type: 'EU_VAT', country, normalized: clean, reason: 'VALID_BE_VAT' };
  }

  if (country === 'NL') {
    if (!/^\d{9}B\d{2}$/.test(body)) {
      return { valid: false, type: 'EU_VAT', country, normalized: clean, reason: 'NL_VAT_FORMAT_INVALID' };
    }
    // Check either Mod-11 (legacy) or Mod-97 (2020+ Dutch BTW-id)
    const numericMapped = clean
      .split('')
      .map((ch) => (/[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch))
      .join('');
    const mod97Ok = mod97NumericString(numericMapped) === 1;
    let sum11 = 0;
    for (let i = 0; i < 8; i += 1) sum11 += Number(body[i]) * (9 - i);
    const mod11Ok = sum11 % 11 === Number(body[8]);
    if (!mod97Ok && !mod11Ok) {
      return { valid: false, type: 'EU_VAT', country, normalized: clean, reason: 'NL_VAT_CHECKSUM_FAILED' };
    }
    return { valid: true, type: 'EU_VAT', country, normalized: clean, reason: 'VALID_NL_VAT' };
  }

  if (country === 'PL') {
    if (!/^\d{10}$/.test(body)) {
      return { valid: false, type: 'EU_VAT', country, normalized: clean, reason: 'PL_VAT_FORMAT_10_DIGITS' };
    }
    const weights = [6, 5, 7, 2, 3, 4, 5, 6, 7];
    let sum = 0;
    for (let i = 0; i < 9; i += 1) sum += Number(body[i]) * weights[i];
    const check = sum % 11;
    if (check === 10 || check !== Number(body[9])) {
      return { valid: false, type: 'EU_VAT', country, normalized: clean, reason: 'PL_VAT_MOD11_CHECKSUM_FAILED' };
    }
    return { valid: true, type: 'EU_VAT', country, normalized: clean, reason: 'VALID_PL_VAT' };
  }

  if (country === 'GB') {
    if (!/^\d{9}$/.test(body)) {
      return { valid: false, type: 'UK_VAT', country: 'GB', normalized: clean, reason: 'GB_VAT_FORMAT_9_DIGITS' };
    }
    const weights = [8, 7, 6, 5, 4, 3, 2];
    let sum = 0;
    for (let i = 0; i < 7; i += 1) sum += Number(body[i]) * weights[i];
    const check = Number(body.slice(7));
    let rem1 = sum + check;
    const oldValid = rem1 % 97 === 0;
    const newValid = (rem1 + 55) % 97 === 0;
    if (!oldValid && !newValid) {
      return { valid: false, type: 'UK_VAT', country: 'GB', normalized: clean, reason: 'GB_VAT_MOD97_CHECKSUM_FAILED' };
    }
    return { valid: true, type: 'UK_VAT', country: 'GB', normalized: clean, reason: 'VALID_GB_VAT' };
  }

  if (EU_MEMBER_STATES.has(country) && /^[0-9A-Z]{7,12}$/.test(body)) {
    return { valid: true, type: 'EU_VAT', country, normalized: clean, reason: `VALID_EU_VAT_FORMAT_${country}` };
  }

  return { valid: false, type: 'EU_VAT', country, normalized: clean, reason: 'UNSUPPORTED_OR_INVALID_VAT' };
}

function validateTaxId(type, value) {
  const normType = String(type || '').toUpperCase();
  if (normType === 'US_EIN') return validateUsEin(value);
  if (normType === 'VN_MST') return validateVnMst(value);
  if (normType === 'AU_ABN') return validateAuAbn(value);
  if (normType === 'CA_GST') return validateCaGst(value);
  if (normType === 'EU_VAT' || normType === 'UK_VAT') return validateEuOrUkVat(value);
  if (normType === 'SG_GST') {
    const clean = String(value || '').replace(/[\s-]/g, '').toUpperCase();
    const ok = /^(M[29]\d{7}[A-Z]|\d{8,9}[A-Z]|[TSR]\d{2}[A-Z]{2}\d{4}[A-Z])$/.test(clean);
    return {
      valid: ok,
      type: 'SG_GST',
      country: 'SG',
      normalized: clean,
      reason: ok ? 'VALID_SG_GST_REG' : 'SG_GST_FORMAT_INVALID',
    };
  }
  return { valid: false, type: normType || 'UNKNOWN', normalized: String(value || ''), reason: 'UNSUPPORTED_TAX_ID_TYPE' };
}

function determineTaxTreatment({
  sellerCountry = 'US',
  buyerCountry = 'US',
  buyerState = '',
  buyerType = 'B2B',
  amountCents = 0,
  taxIdType = '',
  taxId = '',
  hasValidExemptionCert = false,
  exemptionCertId = null,
  sellerRegisteredInJurisdiction = true,
}) {
  const sCountry = String(sellerCountry || 'US').toUpperCase();
  const bCountry = String(buyerCountry || 'US').toUpperCase();
  const bState = String(buyerState || '').toUpperCase();
  const bType = String(buyerType || 'B2B').toUpperCase();
  const gross = Math.max(0, Math.round(Number(amountCents || 0)));

  let idValidation = null;
  if (taxId) {
    const inferredType =
      taxIdType ||
      (bCountry === 'GB' ? 'UK_VAT' : EU_MEMBER_STATES.has(bCountry) ? 'EU_VAT' : bCountry === 'AU' ? 'AU_ABN' : bCountry === 'CA' ? 'CA_GST' : bCountry === 'VN' ? 'VN_MST' : bCountry === 'SG' ? 'SG_GST' : 'US_EIN');
    idValidation = validateTaxId(inferredType, taxId);
  }

  // Case 1: US Destination
  if (bCountry === 'US') {
    const jurisdictionCode = bState ? `US-${bState}` : 'US-UNKNOWN';
    const rule = US_STATE_SAAS_RULES[bState] || {
      name: bState || 'Unknown US State',
      b2bSaasTaxable: false,
      rateBps: 0,
      taxableBaseBps: 0,
      statute: 'Default Non-Taxable B2B SaaS Treatment',
    };

    if (hasValidExemptionCert) {
      return {
        jurisdictionCode,
        regime: 'US_SALES_TAX',
        treatment: 'EXEMPT_CERTIFICATE',
        taxableBaseCents: 0,
        rateBps: 0,
        expectedTaxCents: 0,
        taxToCollectCents: 0,
        reverseCharge: false,
        invoiceLegend: `Tax Exempt — Valid Exemption Certificate on file (${exemptionCertId || 'VERIFIED'}).`,
        statute: rule.statute,
        idValidation,
      };
    }

    if (!rule.b2bSaasTaxable || rule.rateBps === 0) {
      return {
        jurisdictionCode,
        regime: 'US_SALES_TAX',
        treatment: 'SAAS_NON_TAXABLE',
        taxableBaseCents: 0,
        rateBps: 0,
        expectedTaxCents: 0,
        taxToCollectCents: 0,
        reverseCharge: false,
        invoiceLegend: `SaaS Exempt in ${rule.name} (${rule.statute}).`,
        statute: rule.statute,
        idValidation,
      };
    }

    const taxableBaseCents = Math.round((gross * rule.taxableBaseBps) / 10000);
    const expectedTaxCents = Math.round((taxableBaseCents * rule.rateBps) / 10000);
    const taxToCollectCents = sellerRegisteredInJurisdiction ? expectedTaxCents : 0;
    return {
      jurisdictionCode,
      regime: 'US_SALES_TAX',
      treatment: sellerRegisteredInJurisdiction ? 'TAXABLE_COLLECT' : 'TAXABLE_UNREGISTERED_EXPOSURE',
      taxableBaseCents,
      rateBps: rule.rateBps,
      taxableBaseBps: rule.taxableBaseBps,
      expectedTaxCents,
      taxToCollectCents,
      reverseCharge: false,
      invoiceLegend: `${rule.name} SaaS Sales Tax (${(rule.rateBps / 100).toFixed(2)}% on ${(rule.taxableBaseBps / 100).toFixed(0)}% taxable base).`,
      statute: rule.statute,
      idValidation,
    };
  }

  // Case 2: EU Member State Destination
  if (EU_MEMBER_STATES.has(bCountry)) {
    const vatRateBps = STANDARD_VAT_RATES_BPS[bCountry] || 2000;
    const isCrossBorder = sCountry !== bCountry;
    const validMatchingVat =
      idValidation &&
      idValidation.valid &&
      (idValidation.country === bCountry || (bCountry === 'GR' && idValidation.country === 'EL'));

    if (bType === 'B2B' && isCrossBorder && validMatchingVat) {
      return {
        jurisdictionCode: `EU-${bCountry}`,
        regime: 'EU_VAT_REVERSE_CHARGE',
        treatment: 'EU_ART_196_REVERSE_CHARGE',
        taxableBaseCents: 0,
        rateBps: 0,
        expectedTaxCents: 0,
        taxToCollectCents: 0,
        reverseCharge: true,
        invoiceLegend: `Reverse charge — VAT to be accounted for by the recipient under Art. 196 of EU Directive 2006/112/EC (Verified VAT: ${idValidation.normalized}).`,
        statute: 'EU VAT Directive 2006/112/EC Art. 44 & Art. 196',
        idValidation,
      };
    }

    const expectedTaxCents = Math.round((gross * vatRateBps) / 10000);
    return {
      jurisdictionCode: `EU-${bCountry}`,
      regime: 'EU_OSS_VAT',
      treatment: bType === 'B2B' && taxId ? 'VAT_ID_INVALID_FALLBACK_TAXABLE' : 'EU_DESTINATION_VAT',
      taxableBaseCents: gross,
      rateBps: vatRateBps,
      expectedTaxCents,
      taxToCollectCents: sellerRegisteredInJurisdiction ? expectedTaxCents : 0,
      reverseCharge: false,
      invoiceLegend: `EU Destination VAT (${bCountry} ${(vatRateBps / 100).toFixed(1)}%) — ${bType === 'B2B' && taxId ? 'Supplied VAT ID failed checksum; standard VAT applied.' : 'OSS B2C Digital Services.'}`,
      statute: 'EU VAT Directive Art. 58 / One-Stop Shop (OSS)',
      idValidation,
    };
  }

  // Case 3: UK / AU / CA / SG / VN / Other International Digital GST/VAT
  const intlRateBps = STANDARD_VAT_RATES_BPS[bCountry] || 0;
  const validIntlB2bId = idValidation && idValidation.valid && idValidation.country === bCountry;

  if (bType === 'B2B' && sCountry !== bCountry && validIntlB2bId && ['GB', 'AU', 'SG', 'NZ', 'CA'].includes(bCountry)) {
    return {
      jurisdictionCode: bCountry,
      regime: `${bCountry}_REVERSE_CHARGE`,
      treatment: 'INTL_B2B_REVERSE_CHARGE',
      taxableBaseCents: 0,
      rateBps: 0,
      expectedTaxCents: 0,
      taxToCollectCents: 0,
      reverseCharge: true,
      invoiceLegend: `Zero-rated cross-border B2B digital supply — recipient self-assesses ${bCountry} GST/VAT (Verified ID: ${idValidation.normalized}).`,
      statute: `${bCountry} Imported Digital Services B2B Reverse-Charge Rule`,
      idValidation,
    };
  }

  if (bCountry === 'VN' && bType === 'B2B' && sCountry !== 'VN' && validIntlB2bId) {
    return {
      jurisdictionCode: 'VN',
      regime: 'VN_FCT_WITHHOLDING',
      treatment: 'VN_B2B_FCT_SELF_ACCOUNTED',
      taxableBaseCents: 0,
      rateBps: 0,
      expectedTaxCents: 0,
      taxToCollectCents: 0,
      reverseCharge: true,
      invoiceLegend: `Cross-border B2B SaaS to Vietnam Enterprise (${idValidation.normalized}) — Vietnamese buyer withholds Foreign Contractor Tax (Circular 103/2014/TT-BTC).`,
      statute: 'Vietnam Circular 103/2014/TT-BTC (Foreign Contractor Tax)',
      idValidation,
    };
  }

  const expectedTaxCents = Math.round((gross * intlRateBps) / 10000);
  return {
    jurisdictionCode: bCountry,
    regime: intlRateBps > 0 ? `${bCountry}_DIGITAL_VAT_GST` : 'ZERO_RATED_EXPORT',
    treatment: intlRateBps > 0 ? 'INTL_DESTINATION_TAX' : 'EXPORT_ZERO_RATED',
    taxableBaseCents: intlRateBps > 0 ? gross : 0,
    rateBps: intlRateBps,
    expectedTaxCents,
    taxToCollectCents: sellerRegisteredInJurisdiction ? expectedTaxCents : 0,
    reverseCharge: false,
    invoiceLegend: intlRateBps > 0 ? `${bCountry} Digital Services VAT/GST (${(intlRateBps / 100).toFixed(1)}%).` : 'Zero-rated export of SaaS services.',
    statute: `${bCountry} Digital Services Indirect Tax Rule`,
    idValidation,
  };
}

module.exports = {
  EU_MEMBER_STATES,
  STANDARD_VAT_RATES_BPS,
  US_STATE_SAAS_RULES,
  validateUsEin,
  validateVnMst,
  validateAuAbn,
  validateCaGst,
  validateEuOrUkVat,
  validateTaxId,
  determineTaxTreatment,
};
