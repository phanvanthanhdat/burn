'use strict';

const {
  randomId,
  toBigIntCents,
  mulBpsBigInt,
  signCertificate,
  appendAudit,
} = require('./security');

// IRS Chapter 3 Treaty table for independent personal services / consulting
const TAX_TREATY_RATES_BPS = {
  US: { hasTreaty: false, defaultRateBps: 0, article: 'DOMESTIC_W9' },
  GB: { hasTreaty: true, defaultRateBps: 0, article: 'US-UK Tax Treaty Art. 7 / Art. 14' },
  UK: { hasTreaty: true, defaultRateBps: 0, article: 'US-UK Tax Treaty Art. 7 / Art. 14' },
  DE: { hasTreaty: true, defaultRateBps: 0, article: 'US-Germany Tax Treaty Art. 7' },
  CA: { hasTreaty: true, defaultRateBps: 0, article: 'US-Canada Tax Treaty Art. VII' },
  AU: { hasTreaty: true, defaultRateBps: 0, article: 'US-Australia Tax Treaty Art. 7' },
  IE: { hasTreaty: true, defaultRateBps: 0, article: 'US-Ireland Tax Treaty Art. 7' },
  FR: { hasTreaty: true, defaultRateBps: 0, article: 'US-France Tax Treaty Art. 7' },
  VN: { hasTreaty: false, defaultRateBps: 0, article: 'Foreign-Source Services (IRC §862(a)(3))' },
  SG: { hasTreaty: false, defaultRateBps: 0, article: 'Foreign-Source Services (IRC §862(a)(3))' },
  IN: { hasTreaty: true, defaultRateBps: 0, article: 'US-India Tax Treaty Art. 15' },
};

const US_BACKUP_WITHHOLDING_BPS = 2400; // IRS §3406 statutory 24%
const US_CHAPTER3_DEFAULT_BPS = 3000;   // IRS §1441 statutory 30%
const IRS_1099_NEC_THRESHOLD_CENTS = 60000; // $600.00 statutory threshold

const INVALID_EIN_PREFIXES = new Set(['00', '07', '08', '09', '17', '18', '19', '28', '29', '49', '69', '70', '78', '79', '89', '96', '97']);

function validateUsTin(tinRaw, tinType = 'SSN') {
  const digits = String(tinRaw || '').replace(/\D/g, '');
  if (digits.length !== 9) {
    return { valid: false, reason: 'US TIN must contain exactly 9 digits' };
  }
  const type = String(tinType || 'SSN').toUpperCase();
  if (type === 'EIN') {
    const prefix = digits.slice(0, 2);
    if (INVALID_EIN_PREFIXES.has(prefix)) {
      return { valid: false, reason: `Invalid IRS EIN campus prefix "${prefix}"` };
    }
    return { valid: true, masked: `**-***${digits.slice(-4)}`, normalizedType: 'EIN' };
  }
  // SSN validation per SSA rules: area cannot be 000, 666, or 900-999; group != 00; serial != 0000
  const area = Number(digits.slice(0, 3));
  const group = Number(digits.slice(3, 5));
  const serial = Number(digits.slice(5, 9));
  if (area === 0 || area === 666 || area >= 900 || group === 0 || serial === 0) {
    return { valid: false, reason: 'Invalid US SSN area/group/serial segment per SSA rules' };
  }
  return { valid: true, masked: `***-**-${digits.slice(-4)}`, normalizedType: 'SSN' };
}

/**
 * IRS Form W-8BEN / W-8BEN-E statutory 3-calendar-year expiry calculation:
 * Valid from the signature date until the last day (Dec 31) of the 3rd succeeding calendar year.
 * Example: signed 2023-06-15 -> expires 2026-12-31.
 */
function computeW8ExpiryDate(signedDateIso) {
  const d = new Date(signedDateIso);
  if (Number.isNaN(d.getTime())) {
    const err = new Error('Invalid W-8 signature date');
    err.status = 400;
    err.code = 'INVALID_DATE';
    throw err;
  }
  const expiryYear = d.getUTCFullYear() + 3;
  return `${expiryYear}-12-31`;
}

function getContractorTaxStatus(contractor, referenceDateIso = new Date().toISOString()) {
  const refDate = new Date(referenceDateIso);
  const country = String(contractor.country || 'US').toUpperCase();
  const isUsPerson = Boolean(contractor.isUsPerson ?? (country === 'US'));
  const form = contractor.taxForm || null;

  if (isUsPerson) {
    if (!form || form.formType !== 'W9') {
      return {
        isUsPerson: true,
        requiredForm: 'W9',
        status: 'MISSING_W9',
        expired: false,
        expiringSoon: false,
        daysToExpiry: null,
        backupWithholdingRequired: true,
        withholdingRateBps: US_BACKUP_WITHHOLDING_BPS,
        withholdingReason: 'IRS §3406 Mandatory 24% Backup Withholding (Missing Form W-9)',
      };
    }
    if (form.irsBNoticeActive || form.tinStatus !== 'VERIFIED') {
      return {
        isUsPerson: true,
        requiredForm: 'W9',
        status: form.irsBNoticeActive ? 'IRS_B_NOTICE_ACTIVE' : 'TIN_UNVERIFIED',
        expired: false,
        expiringSoon: false,
        daysToExpiry: null,
        backupWithholdingRequired: true,
        withholdingRateBps: US_BACKUP_WITHHOLDING_BPS,
        withholdingReason: form.irsBNoticeActive
          ? 'IRS CP2100 B-Notice active — mandatory 24% backup withholding'
          : 'Unverified W-9 TIN — mandatory 24% IRS §3406 backup withholding',
      };
    }
    return {
      isUsPerson: true,
      requiredForm: 'W9',
      status: 'VALID',
      expired: false,
      expiringSoon: false,
      daysToExpiry: null,
      backupWithholdingRequired: false,
      withholdingRateBps: 0,
      withholdingReason: 'Verified Form W-9 on file (0% withholding)',
    };
  }

  // Foreign contractor: W-8BEN or W-8BEN-E
  const requiredForm = contractor.entityType === 'ENTITY' ? 'W8BEN_E' : 'W8BEN';
  const usSourcedServices = Boolean(contractor.usSourcedServices);
  if (!form || (form.formType !== 'W8BEN' && form.formType !== 'W8BEN_E')) {
    return {
      isUsPerson: false,
      requiredForm,
      status: 'MISSING_W8',
      expired: false,
      expiringSoon: false,
      daysToExpiry: null,
      backupWithholdingRequired: usSourcedServices,
      withholdingRateBps: usSourcedServices ? US_CHAPTER3_DEFAULT_BPS : US_BACKUP_WITHHOLDING_BPS,
      withholdingReason: usSourcedServices
        ? 'Missing W-8BEN for US-sourced services — 30% Chapter 3 withholding required'
        : 'Missing W-8BEN/W-8BEN-E foreign status proof — 24% statutory presumption withholding',
    };
  }

  const expiresOn = form.expiresOn || computeW8ExpiryDate(form.signedAt);
  const expMs = Date.parse(`${expiresOn}T23:59:59.999Z`);
  const diffDays = Math.ceil((expMs - refDate.getTime()) / (24 * 60 * 60 * 1000));
  const expired = diffDays < 0;
  const expiringSoon = !expired && diffDays <= 60;

  if (expired) {
    return {
      isUsPerson: false,
      requiredForm,
      status: 'EXPIRED_W8',
      expiresOn,
      expired: true,
      expiringSoon: false,
      daysToExpiry: diffDays,
      backupWithholdingRequired: true,
      withholdingRateBps: usSourcedServices ? US_CHAPTER3_DEFAULT_BPS : US_BACKUP_WITHHOLDING_BPS,
      withholdingReason: `Form ${form.formType} expired on ${expiresOn} — renewal required before zero-withholding release`,
    };
  }

  const treaty = TAX_TREATY_RATES_BPS[country] || { hasTreaty: false, defaultRateBps: 0, article: 'IRC §862 Foreign-Source' };
  let rateBps = 0;
  let reason = `Valid ${form.formType} through ${expiresOn} (${treaty.article})`;
  if (usSourcedServices) {
    if (form.treatyClaimed && treaty.hasTreaty) {
      rateBps = treaty.defaultRateBps;
      reason = `Valid ${form.formType} with ${treaty.article} treaty claim (${rateBps} bps)`;
    } else {
      rateBps = US_CHAPTER3_DEFAULT_BPS;
      reason = `US-sourced services without applicable tax treaty claim — 30% Chapter 3 withholding`;
    }
  }

  return {
    isUsPerson: false,
    requiredForm,
    status: expiringSoon ? 'EXPIRING_SOON' : 'VALID',
    expiresOn,
    expired: false,
    expiringSoon,
    daysToExpiry: diffDays,
    backupWithholdingRequired: rateBps > 0,
    withholdingRateBps: rateBps,
    withholdingReason: reason,
  };
}

function submitTaxForm(state, actor, contractorId, input = {}) {
  const contractor = (state.contractors || []).find((c) => c.id === contractorId);
  if (!contractor) {
    const err = new Error('Contractor not found');
    err.status = 404;
    err.code = 'CONTRACTOR_NOT_FOUND';
    throw err;
  }

  const formType = String(input.formType || (contractor.isUsPerson ? 'W9' : 'W8BEN')).toUpperCase();
  const signedAt = input.signedAt || new Date().toISOString().slice(0, 10);

  if (formType === 'W9') {
    const check = validateUsTin(input.tin, input.tinType || 'SSN');
    if (!check.valid) {
      const err = new Error(check.reason);
      err.status = 422;
      err.code = 'INVALID_US_TIN';
      throw err;
    }
    contractor.taxForm = {
      id: randomId('taxf'),
      formType: 'W9',
      tinType: check.normalizedType,
      tinMasked: check.masked,
      tinStatus: input.irsBNoticeActive ? 'B_NOTICE_HOLD' : 'VERIFIED',
      irsBNoticeActive: Boolean(input.irsBNoticeActive),
      legalNameOnForm: String(input.legalNameOnForm || contractor.legalName).trim(),
      signedAt,
      expiresOn: null,
      submittedBy: typeof actor === 'object' ? actor.id : String(actor || 'system'),
      submittedAt: new Date().toISOString(),
    };
  } else if (formType === 'W8BEN' || formType === 'W8BEN_E') {
    const ftin = String(input.foreignTin || '').trim();
    if (!ftin && !input.ftinNotLegallyRequired) {
      const err = new Error('Foreign TIN (FTIN) is required unless ftinNotLegallyRequired is asserted');
      err.status = 422;
      err.code = 'MISSING_FOREIGN_TIN';
      throw err;
    }
    const expiresOn = input.expiresOn || computeW8ExpiryDate(signedAt);
    contractor.taxForm = {
      id: randomId('taxf'),
      formType,
      countryOfResidence: String(input.countryOfResidence || contractor.country).toUpperCase(),
      foreignTinMasked: ftin ? `***-${ftin.slice(-4)}` : 'NOT_LEGALLY_REQUIRED',
      treatyClaimed: Boolean(input.treatyClaimed),
      treatyArticle: input.treatyArticle || (TAX_TREATY_RATES_BPS[contractor.country]?.article || 'IRC §862'),
      signedAt,
      expiresOn,
      submittedBy: typeof actor === 'object' ? actor.id : String(actor || 'system'),
      submittedAt: new Date().toISOString(),
    };
  } else {
    const err = new Error(`Unsupported tax formType: ${formType}`);
    err.status = 400;
    err.code = 'UNSUPPORTED_TAX_FORM';
    throw err;
  }

  const taxStatus = getContractorTaxStatus(contractor);
  appendAudit(state, actor, 'tax.form_submitted', contractor.taxForm.id, {
    contractorId: contractor.id,
    formType,
    status: taxStatus.status,
    expiresOn: contractor.taxForm.expiresOn,
  });

  return { contractorId: contractor.id, taxForm: contractor.taxForm, taxStatus };
}

function calculateWithholding(contractor, grossUsdCents, referenceDateIso = new Date().toISOString()) {
  const gross = toBigIntCents(grossUsdCents, 'grossUsdCents');
  const taxStatus = getContractorTaxStatus(contractor, referenceDateIso);
  const rateBps = BigInt(taxStatus.withholdingRateBps);
  const withheld = mulBpsBigInt(gross, rateBps);
  const net = gross - withheld;
  return {
    grossUsdCents: Number(gross),
    withholdingRateBps: taxStatus.withholdingRateBps,
    withheldUsdCents: Number(withheld),
    netUsdCents: Number(net),
    taxStatus,
  };
}

function compute1099Summary(state, taxYear = 2026) {
  const yr = Number(taxYear);
  const invoices = (state.invoices || []).filter(
    (inv) => inv.status === 'PAID' && Number(String(inv.paidAt || inv.period || '').slice(0, 4)) === yr
  );

  const byContractor = new Map();
  for (const inv of invoices) {
    const cur = byContractor.get(inv.contractorId) || { grossUsdCents: 0n, withheldUsdCents: 0n, netUsdCents: 0n, invoiceCount: 0 };
    cur.grossUsdCents += BigInt(inv.grossUsdCents || 0);
    cur.withheldUsdCents += BigInt(inv.withheldUsdCents || 0);
    cur.netUsdCents += BigInt(inv.netUsdCents || 0);
    cur.invoiceCount += 1;
    byContractor.set(inv.contractorId, cur);
  }

  const filings1099Nec = [];
  const filings1042S = [];

  for (const c of state.contractors || []) {
    const totals = byContractor.get(c.id) || { grossUsdCents: 0n, withheldUsdCents: 0n, netUsdCents: 0n, invoiceCount: 0 };
    const grossNum = Number(totals.grossUsdCents);
    const withheldNum = Number(totals.withheldUsdCents);
    const taxStatus = getContractorTaxStatus(c);

    if (c.isUsPerson) {
      // IRS 1099-NEC must be filed if >= $600 OR ANY federal backup withholding occurred
      const filingRequired = grossNum >= IRS_1099_NEC_THRESHOLD_CENTS || withheldNum > 0;
      const existingFiling = (state.taxFilings || []).find((f) => f.taxYear === yr && f.contractorId === c.id && f.form === '1099-NEC');
      filings1099Nec.push({
        taxYear: yr,
        form: '1099-NEC',
        contractorId: c.id,
        legalName: c.legalName,
        country: c.country,
        tinMasked: c.taxForm ? c.taxForm.tinMasked : 'MISSING_TIN',
        tinStatus: taxStatus.status,
        box1NonemployeeCompCents: grossNum,
        box4FederalTaxWithheldCents: withheldNum,
        thresholdCents: IRS_1099_NEC_THRESHOLD_CENTS,
        filingRequired,
        invoiceCount: totals.invoiceCount,
        certified: Boolean(existingFiling && existingFiling.status === 'CERTIFIED'),
        filingId: existingFiling ? existingFiling.id : null,
        certificate: existingFiling ? existingFiling.certificate : null,
      });
    } else if (grossNum > 0 && (c.usSourcedServices || withheldNum > 0)) {
      const existingFiling = (state.taxFilings || []).find((f) => f.taxYear === yr && f.contractorId === c.id && f.form === '1042-S');
      filings1042S.push({
        taxYear: yr,
        form: '1042-S',
        contractorId: c.id,
        legalName: c.legalName,
        country: c.country,
        foreignTinMasked: c.taxForm ? c.taxForm.foreignTinMasked : 'MISSING_FTIN',
        taxStatus: taxStatus.status,
        box2GrossIncomeCents: grossNum,
        box7FederalTaxWithheldCents: withheldNum,
        filingRequired: true,
        invoiceCount: totals.invoiceCount,
        certified: Boolean(existingFiling && existingFiling.status === 'CERTIFIED'),
        filingId: existingFiling ? existingFiling.id : null,
        certificate: existingFiling ? existingFiling.certificate : null,
      });
    }
  }

  return {
    taxYear: yr,
    thresholdCents: IRS_1099_NEC_THRESHOLD_CENTS,
    filings1099Nec,
    filings1042S,
    total1099ReportableCount: filings1099Nec.filter((f) => f.filingRequired).length,
    total1099Box1Cents: filings1099Nec.reduce((s, x) => s + x.box1NonemployeeCompCents, 0),
    total1099Box4WithheldCents: filings1099Nec.reduce((s, x) => s + x.box4FederalTaxWithheldCents, 0),
  };
}

function prepareTaxFiling(state, actor, input = {}) {
  const taxYear = Number(input.taxYear || 2026);
  const contractorId = String(input.contractorId || '');
  const summary = compute1099Summary(state, taxYear);
  const row = summary.filings1099Nec.find((r) => r.contractorId === contractorId)
    || summary.filings1042S.find((r) => r.contractorId === contractorId);
  if (!row) {
    const err = new Error('No reportable 1099-NEC or 1042-S record found for contractor/year');
    err.status = 404;
    err.code = 'TAX_FILING_NOT_FOUND';
    throw err;
  }
  if (!row.filingRequired) {
    const err = new Error(`Contractor below $${(IRS_1099_NEC_THRESHOLD_CENTS / 100).toFixed(2)} IRS 1099-NEC threshold with $0 withholding`);
    err.status = 409;
    err.code = 'BELOW_1099_THRESHOLD';
    throw err;
  }
  if (!Array.isArray(state.taxFilings)) state.taxFilings = [];
  const existing = state.taxFilings.find((f) => f.taxYear === taxYear && f.contractorId === contractorId && f.form === row.form);
  if (existing && existing.status === 'CERTIFIED') {
    const err = new Error('Tax filing already certified for this tax year');
    err.status = 409;
    err.code = 'FILING_ALREADY_CERTIFIED';
    throw err;
  }

  const actorId = typeof actor === 'object' ? actor.id : String(actor || 'system');
  const rec = existing || {
    id: randomId('tf1099'),
    taxYear,
    form: row.form,
    contractorId,
    legalName: row.legalName,
  };
  rec.box1NonemployeeCompCents = row.box1NonemployeeCompCents ?? row.box2GrossIncomeCents;
  rec.box4FederalTaxWithheldCents = row.box4FederalTaxWithheldCents ?? row.box7FederalTaxWithheldCents;
  rec.tinMasked = row.tinMasked || row.foreignTinMasked;
  rec.status = 'PENDING_CERTIFICATION';
  rec.preparedBy = actorId;
  rec.preparedAt = new Date().toISOString();
  rec.certifiedBy = null;
  rec.certifiedAt = null;
  rec.certificate = null;

  if (!existing) state.taxFilings.push(rec);
  appendAudit(state, actor, 'tax.filing_prepared', rec.id, {
    taxYear,
    form: rec.form,
    contractorId,
    box1Cents: rec.box1NonemployeeCompCents,
    box4Cents: rec.box4FederalTaxWithheldCents,
  });
  return rec;
}

function certifyTaxFiling(state, actor, filingId) {
  const rec = (state.taxFilings || []).find((f) => f.id === filingId);
  if (!rec) {
    const err = new Error('Tax filing draft not found');
    err.status = 404;
    err.code = 'TAX_FILING_NOT_FOUND';
    throw err;
  }
  const actorId = typeof actor === 'object' ? actor.id : String(actor || 'system');
  if (rec.preparedBy === actorId) {
    const err = new Error('Strict Dual-Control SoD: preparer cannot self-certify IRS 1099-NEC / 1042-S filing');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (rec.status === 'CERTIFIED') {
    const err = new Error('Tax filing already certified');
    err.status = 409;
    err.code = 'FILING_ALREADY_CERTIFIED';
    throw err;
  }

  const cert = signCertificate(state, 'PF1099', {
    filingId: rec.id,
    taxYear: rec.taxYear,
    form: rec.form,
    contractorId: rec.contractorId,
    legalName: rec.legalName,
    tinMasked: rec.tinMasked,
    box1NonemployeeCompCents: rec.box1NonemployeeCompCents,
    box4FederalTaxWithheldCents: rec.box4FederalTaxWithheldCents,
    preparedBy: rec.preparedBy,
    certifiedBy: actorId,
  });

  rec.status = 'CERTIFIED';
  rec.certifiedBy = actorId;
  rec.certifiedAt = cert.issuedAt;
  rec.certificate = cert;

  appendAudit(state, actor, 'tax.filing_certified', rec.id, {
    certId: cert.certId,
    form: rec.form,
    taxYear: rec.taxYear,
    contractorId: rec.contractorId,
  });
  return rec;
}

module.exports = {
  TAX_TREATY_RATES_BPS,
  US_BACKUP_WITHHOLDING_BPS,
  US_CHAPTER3_DEFAULT_BPS,
  IRS_1099_NEC_THRESHOLD_CENTS,
  validateUsTin,
  computeW8ExpiryDate,
  getContractorTaxStatus,
  submitTaxForm,
  calculateWithholding,
  compute1099Summary,
  prepareTaxFiling,
  certifyTaxFiling,
};
