'use strict';

const {
  randomId,
  toBigIntInt,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
} = require('./security');
const {
  getRegime,
  evaluateWorkerLine,
  calculateIraWageCure,
  lintCertifiedPayroll,
} = require('./wage-engine');

function assertNotFrozen(state) {
  if (state.governance?.auditFreezeActive) {
    const err = new Error(
      `Global DOL/IRS Audit Freeze is active (${state.governance.auditFreezeReason || 'Regulatory hold'}). Mutations are blocked.`
    );
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
}

function createProject(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.projects)) state.projects = [];
  const projectCode = String(input.projectCode || '').trim().toUpperCase();
  if (!projectCode) {
    const err = new Error('projectCode is required');
    err.status = 400;
    err.code = 'MISSING_PROJECT_CODE';
    throw err;
  }
  if (state.projects.some((p) => p.projectCode === projectCode)) {
    const err = new Error(`Project code ${projectCode} already exists`);
    err.status = 409;
    err.code = 'DUPLICATE_PROJECT_CODE';
    throw err;
  }
  const regime = getRegime(input.regimeCode || 'IRA_PWA');
  const stateCode = String(input.stateCode || 'CA').trim().toUpperCase();
  const contractValueCents = toBigIntInt(input.contractValueCents ?? 0, 'contractValueCents');
  const taxCreditValueCents = toBigIntInt(input.taxCreditValueCents ?? 0, 'taxCreditValueCents');
  const constructionStartYear = Number(input.constructionStartYear ?? 2024);

  const project = {
    id: input.id || randomId('proj'),
    projectCode,
    name: String(input.name || projectCode).trim(),
    stateCode,
    county: String(input.county || 'Alameda County').trim(),
    regimeCode: regime.code,
    ownerAgency: String(input.ownerAgency || 'CleanGrid Energy Partners').trim(),
    constructionStartYear,
    contractValueCents: contractValueCents.toString(),
    taxCreditValueCents: taxCreditValueCents.toString(),
    status: 'ACTIVE',
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.projects.push(project);
  appendAudit(state, {
    action: 'project.created',
    actor,
    stateCode,
    targetId: project.id,
    details: { projectCode, regimeCode: regime.code, stateCode },
  });
  return project;
}

function createSubcontractor(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.subcontractors)) state.subcontractors = [];
  const project = (state.projects || []).find((p) => p.id === input.projectId);
  if (!project) {
    const err = new Error('Project not found');
    err.status = 404;
    err.code = 'PROJECT_NOT_FOUND';
    throw err;
  }
  const ein = String(input.ein || '').trim();
  if (!/^\d{2}-\d{7}$/.test(ein)) {
    const err = new Error('Subcontractor EIN must match XX-XXXXXXX format');
    err.status = 422;
    err.code = 'INVALID_SUBCONTRACTOR_EIN';
    throw err;
  }

  const sub = {
    id: input.id || randomId('sub'),
    projectId: project.id,
    stateCode: project.stateCode,
    legalName: String(input.legalName || '').trim() || 'Unnamed Subcontractor LLC',
    ein,
    tradeScope: String(input.tradeScope || 'Electrical & Solar EPC').trim(),
    contactEmail: String(input.contactEmail || 'payroll@subcontractor.example').trim(),
    tier: Number(input.tier || 1),
    status: 'ACTIVE',
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.subcontractors.push(sub);
  appendAudit(state, {
    action: 'subcontractor.created',
    actor,
    stateCode: project.stateCode,
    targetId: sub.id,
    details: { projectId: project.id, legalName: sub.legalName, ein: sub.ein },
  });
  return sub;
}

function createWageDetermination(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.wageDeterminations)) state.wageDeterminations = [];
  const project = (state.projects || []).find((p) => p.id === input.projectId);
  if (!project) {
    const err = new Error('Project not found');
    err.status = 404;
    err.code = 'PROJECT_NOT_FOUND';
    throw err;
  }
  const wdNumber = String(input.wdNumber || '').trim().toUpperCase();
  if (!/^[A-Z]{2}\d{8}$/.test(wdNumber)) {
    const err = new Error(`Invalid SAM.gov / DOL Wage Determination number "${wdNumber}" (expected e.g. CA20260018)`);
    err.status = 422;
    err.code = 'INVALID_WD_NUMBER_FORMAT';
    throw err;
  }
  const modNumber = Number(input.modNumber ?? 0);
  if (!Number.isInteger(modNumber) || modNumber < 0) {
    const err = new Error('modNumber must be a non-negative integer');
    err.status = 400;
    err.code = 'INVALID_MOD_NUMBER';
    throw err;
  }
  if (
    state.wageDeterminations.some(
      (w) => w.projectId === project.id && w.wdNumber === wdNumber && w.modNumber === modNumber
    )
  ) {
    const err = new Error(`Wage Determination ${wdNumber} Mod ${modNumber} already exists for project ${project.projectCode}`);
    err.status = 409;
    err.code = 'DUPLICATE_WAGE_DETERMINATION';
    throw err;
  }

  const rawRates = Array.isArray(input.rates) ? input.rates : [];
  if (rawRates.length === 0) {
    const err = new Error('At least one craft classification rate is required');
    err.status = 400;
    err.code = 'EMPTY_WAGE_RATES';
    throw err;
  }

  const rates = rawRates.map((r) => {
    const craftCode = String(r.craftCode || '').trim().toUpperCase();
    if (!craftCode) {
      const err = new Error('craftCode is required on every rate');
      err.status = 400;
      err.code = 'MISSING_CRAFT_CODE';
      throw err;
    }
    const baseRateCents = toBigIntInt(r.baseRateCents, 'baseRateCents');
    const fringeRateCents = toBigIntInt(r.fringeRateCents, 'fringeRateCents');
    if (baseRateCents <= 0n) {
      const err = new Error('baseRateCents must be positive');
      err.status = 400;
      err.code = 'INVALID_BASE_RATE';
      throw err;
    }
    const maxApprenticesPerJw = Number(r.maxApprenticesPerJw ?? 1);
    const defaultApprenticeStepBps = Number(r.defaultApprenticeStepBps ?? 6000);
    return {
      craftCode,
      craftTitle: String(r.craftTitle || craftCode).trim(),
      baseRateCents: baseRateCents.toString(),
      fringeRateCents: fringeRateCents.toString(),
      apprenticeFringeCents:
        r.apprenticeFringeCents !== undefined && r.apprenticeFringeCents !== null
          ? toBigIntInt(r.apprenticeFringeCents, 'apprenticeFringeCents').toString()
          : fringeRateCents.toString(),
      maxApprenticesPerJw,
      defaultApprenticeStepBps,
    };
  });

  const wd = {
    id: input.id || randomId('wd'),
    projectId: project.id,
    stateCode: project.stateCode,
    regimeCode: project.regimeCode,
    wdNumber,
    modNumber,
    constructionType: String(input.constructionType || 'HEAVY').toUpperCase(),
    effectiveDate: String(input.effectiveDate || '2026-01-01'),
    rates,
    status: 'DRAFT',
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };

  state.wageDeterminations.push(wd);
  appendAudit(state, {
    action: 'wage_determination.created',
    actor,
    stateCode: project.stateCode,
    targetId: wd.id,
    details: { projectId: project.id, wdNumber, modNumber, craftCount: rates.length },
  });
  return wd;
}

function certifyWageDetermination(state, actor, wdId) {
  assertNotFrozen(state);
  const wd = (state.wageDeterminations || []).find((w) => w.id === wdId);
  if (!wd) {
    const err = new Error('Wage Determination not found');
    err.status = 404;
    err.code = 'WD_NOT_FOUND';
    throw err;
  }
  if (wd.status === 'CERTIFIED') {
    const err = new Error('Wage Determination is already certified');
    err.status = 409;
    err.code = 'WD_ALREADY_CERTIFIED';
    throw err;
  }
  if (wd.createdById === actorIdentity(actor)) {
    const err = new Error('Strict SoD Violation: Wage Determination creator cannot self-certify');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'PFWG1', {
    wdId: wd.id,
    projectId: wd.projectId,
    stateCode: wd.stateCode,
    wdNumber: wd.wdNumber,
    modNumber: wd.modNumber,
    craftCount: wd.rates.length,
    certifiedBy: actorLabel(actor),
  });

  wd.status = 'CERTIFIED';
  wd.certifiedBy = actorLabel(actor);
  wd.certifiedById = actorIdentity(actor);
  wd.certifiedAt = cert.issuedAt;
  wd.certificate = cert;

  appendAudit(state, {
    action: 'wage_determination.certified',
    actor,
    stateCode: wd.stateCode,
    targetId: wd.id,
    details: { wdNumber: wd.wdNumber, modNumber: wd.modNumber, kid: cert.kid },
  });
  return wd;
}

function getActiveWageDetermination(state, projectId, wdId = null) {
  const list = (state.wageDeterminations || []).filter((w) => w.projectId === projectId);
  if (wdId) {
    return list.find((w) => w.id === wdId) || null;
  }
  const certified = list.filter((w) => w.status === 'CERTIFIED');
  if (certified.length > 0) return certified[certified.length - 1];
  return list[list.length - 1] || null;
}

function submitCertifiedPayroll(state, actor, input) {
  assertNotFrozen(state);
  if (!Array.isArray(state.payrolls)) state.payrolls = [];

  const project = (state.projects || []).find((p) => p.id === input.projectId);
  if (!project) {
    const err = new Error('Project not found');
    err.status = 404;
    err.code = 'PROJECT_NOT_FOUND';
    throw err;
  }
  const sub = (state.subcontractors || []).find((s) => s.id === input.subcontractorId && s.projectId === project.id);
  if (!sub) {
    const err = new Error('Subcontractor not found on this project');
    err.status = 404;
    err.code = 'SUBCONTRACTOR_NOT_FOUND';
    throw err;
  }

  const weekEndingDate = String(input.weekEndingDate || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(weekEndingDate)) {
    const err = new Error('weekEndingDate must match YYYY-MM-DD');
    err.status = 400;
    err.code = 'INVALID_WEEK_ENDING_DATE';
    throw err;
  }

  const existing = state.payrolls.find(
    (p) => p.projectId === project.id && p.subcontractorId === sub.id && p.weekEndingDate === weekEndingDate
  );
  if (existing) {
    if (existing.status === 'CERTIFIED') {
      const err = new Error(`Certified Payroll for week ${weekEndingDate} is permanently locked`);
      err.status = 423;
      err.code = 'PERIOD_LOCKED';
      throw err;
    }
    const err = new Error(`Payroll already submitted for ${sub.legalName} week ending ${weekEndingDate}`);
    err.status = 409;
    err.code = 'DUPLICATE_PAYROLL_WEEK';
    throw err;
  }

  const wd = getActiveWageDetermination(state, project.id, input.wdId);
  if (!wd) {
    const err = new Error(`No Wage Determination configured for project ${project.projectCode}`);
    err.status = 409;
    err.code = 'MISSING_WAGE_DETERMINATION';
    throw err;
  }

  const noWorkPerformed = Boolean(input.noWorkPerformed);
  const rawLines = noWorkPerformed ? [] : Array.isArray(input.lines) ? input.lines : [];
  const lint = lintCertifiedPayroll(
    {
      noWorkPerformed,
      statementOfComplianceSigned: Boolean(input.statementOfComplianceSigned),
      lines: rawLines,
    },
    wd,
    project.regimeCode
  );

  const rateMap = new Map(wd.rates.map((r) => [r.craftCode, r]));
  // Track daily journeyworker-to-apprentice ratio upgrades per craft
  const craftJwCounts = {};
  for (const l of rawLines) {
    const c = String(l.craftCode || '').trim().toUpperCase();
    if (!l.isApprentice) craftJwCounts[c] = (craftJwCounts[c] || 0) + 1;
  }
  const craftAppSeen = {};

  const evaluatedLines = [];
  let totalHoursH = 0n;
  let apprenticeHoursH = 0n;
  let totalRequiredCompCents = 0n;
  let totalPaidCashCents = 0n;
  let totalPaidFringeTrustCents = 0n;
  let totalBaseShortfallCents = 0n;
  let totalFringeShortfallCents = 0n;
  let totalUnauthorizedDeductionsCents = 0n;
  let totalUnderpaymentCents = 0n;
  const affectedWorkerSet = new Set();
  const distinctWorkerSet = new Set();
  const distinctQualifiedApprenticeSet = new Set();

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const craftCode = String(raw.craftCode || '').trim().toUpperCase();
    const rateSpec = rateMap.get(craftCode);
    if (!rateSpec) continue;

    let ratioUpgradedToJw = false;
    if (raw.isApprentice) {
      craftAppSeen[craftCode] = (craftAppSeen[craftCode] || 0) + 1;
      const allowedApp = (craftJwCounts[craftCode] || 0) * Number(rateSpec.maxApprenticesPerJw ?? 1);
      if (craftAppSeen[craftCode] > allowedApp) {
        ratioUpgradedToJw = true;
      }
    }

    const ev = evaluateWorkerLine(raw, rateSpec, project.regimeCode, { ratioUpgradedToJw });
    evaluatedLines.push(ev);

    const lineHrs = BigInt(ev.totalHoursH);
    totalHoursH += lineHrs;
    if (ev.qualifiedApprentice) {
      apprenticeHoursH += lineHrs;
      distinctQualifiedApprenticeSet.add(ev.workerId || `w_${i}`);
    }
    distinctWorkerSet.add(ev.workerId || `w_${i}`);

    totalRequiredCompCents += BigInt(ev.requiredTotalCompCents);
    totalPaidCashCents += BigInt(ev.paidGrossCashCents);
    totalPaidFringeTrustCents += BigInt(ev.paidTotalFringeTrustCents);
    totalBaseShortfallCents += BigInt(ev.baseShortfallCents);
    totalFringeShortfallCents += BigInt(ev.fringeShortfallCents);
    totalUnauthorizedDeductionsCents += BigInt(ev.unauthorizedDeductionCents);
    totalUnderpaymentCents += BigInt(ev.totalUnderpaymentCents);
    if (BigInt(ev.totalUnderpaymentCents) > 0n) {
      affectedWorkerSet.add(ev.workerId || `w_${i}`);
    }
  }

  const iraCureEstimate = calculateIraWageCure({
    underpaymentCents: totalUnderpaymentCents.toString(),
    daysLate: Number(input.daysLate ?? 15),
    affectedWorkers: affectedWorkerSet.size,
    intentionalDisregard: Boolean(input.intentionalDisregard),
  });

  const payrollNumber =
    state.payrolls.filter((p) => p.projectId === project.id && p.subcontractorId === sub.id).length + 1;

  const payroll = {
    id: input.id || randomId('wh347'),
    payrollNumber,
    projectId: project.id,
    projectCode: project.projectCode,
    subcontractorId: sub.id,
    subcontractorName: sub.legalName,
    stateCode: project.stateCode,
    regimeCode: project.regimeCode,
    wdId: wd.id,
    wdNumber: wd.wdNumber,
    wdModNumber: wd.modNumber,
    weekEndingDate,
    noWorkPerformed,
    statementOfComplianceSigned: Boolean(input.statementOfComplianceSigned),
    signerName: input.signerName ? String(input.signerName).trim() : actorLabel(actor),
    signerTitle: input.signerTitle ? String(input.signerTitle).trim() : 'Payroll Officer',
    lines: evaluatedLines,
    lint,
    totals: {
      workerCount: distinctWorkerSet.size,
      qualifiedApprenticeCount: distinctQualifiedApprenticeSet.size,
      totalHoursH: totalHoursH.toString(),
      apprenticeHoursH: apprenticeHoursH.toString(),
      totalRequiredCompCents: totalRequiredCompCents.toString(),
      totalPaidCashCents: totalPaidCashCents.toString(),
      totalPaidFringeTrustCents: totalPaidFringeTrustCents.toString(),
      totalBaseShortfallCents: totalBaseShortfallCents.toString(),
      totalFringeShortfallCents: totalFringeShortfallCents.toString(),
      totalUnauthorizedDeductionsCents: totalUnauthorizedDeductionsCents.toString(),
      totalUnderpaymentCents: totalUnderpaymentCents.toString(),
      affectedWorkersCount: affectedWorkerSet.size,
    },
    iraCureEstimate,
    restitution: {
      cured: totalUnderpaymentCents === 0n,
      backPayPaidCents: '0',
      interestPaidCents: '0',
      irsPenaltyPaidCents: '0',
      paymentRef: null,
      curedBy: null,
      curedAt: null,
    },
    journalEntries: [],
    status: totalUnderpaymentCents > 0n ? 'SHORTFALL_OPEN' : 'SUBMITTED',
    submittedBy: actorLabel(actor),
    submittedById: actorIdentity(actor),
    submittedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };

  state.payrolls.push(payroll);
  appendAudit(state, {
    action: 'payroll.submitted',
    actor,
    stateCode: project.stateCode,
    targetId: payroll.id,
    details: {
      projectCode: project.projectCode,
      subcontractorId: sub.id,
      weekEndingDate,
      noWorkPerformed,
      totalHoursH: payroll.totals.totalHoursH,
      totalUnderpaymentCents: payroll.totals.totalUnderpaymentCents,
      lintPassed: lint.passed,
    },
  });
  return payroll;
}

function recordRestitutionCure(state, actor, payrollId, input) {
  assertNotFrozen(state);
  const payroll = (state.payrolls || []).find((p) => p.id === payrollId);
  if (!payroll) {
    const err = new Error('Certified Payroll not found');
    err.status = 404;
    err.code = 'PAYROLL_NOT_FOUND';
    throw err;
  }
  if (payroll.status === 'CERTIFIED') {
    const err = new Error('Payroll is already certified and locked');
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }
  const requiredUnderpayment = BigInt(payroll.totals.totalUnderpaymentCents || '0');
  if (requiredUnderpayment === 0n) {
    const err = new Error('Payroll has no open wage shortfall to cure');
    err.status = 409;
    err.code = 'NO_OPEN_SHORTFALL';
    throw err;
  }

  const backPayPaidCents = toBigIntInt(input.backPayPaidCents ?? 0, 'backPayPaidCents');
  const interestPaidCents = toBigIntInt(input.interestPaidCents ?? 0, 'interestPaidCents');
  const irsPenaltyPaidCents = toBigIntInt(input.irsPenaltyPaidCents ?? 0, 'irsPenaltyPaidCents');
  const paymentRef = String(input.paymentRef || '').trim();
  if (!paymentRef) {
    const err = new Error('Restitution paymentRef (check/ACH trace ID) is required');
    err.status = 400;
    err.code = 'MISSING_PAYMENT_REF';
    throw err;
  }

  const requiredBackPay = BigInt(payroll.iraCureEstimate.backPayCureCents || requiredUnderpayment.toString());
  const requiredInterest = payroll.regimeCode === 'IRA_PWA' ? BigInt(payroll.iraCureEstimate.interestCents || '0') : 0n;
  if (backPayPaidCents < requiredBackPay || interestPaidCents < requiredInterest) {
    const err = new Error(
      `Insufficient restitution cure: paid ${backPayPaidCents} back-pay / ${interestPaidCents} interest vs required ${requiredBackPay} / ${requiredInterest}`
    );
    err.status = 422;
    err.code = 'INSUFFICIENT_RESTITUTION_AMOUNT';
    throw err;
  }

  payroll.restitution = {
    cured: true,
    backPayPaidCents: backPayPaidCents.toString(),
    interestPaidCents: interestPaidCents.toString(),
    irsPenaltyPaidCents: irsPenaltyPaidCents.toString(),
    paymentRef,
    curedBy: actorLabel(actor),
    curedAt: new Date().toISOString(),
  };
  payroll.status = 'RESTITUTION_CURED';

  appendAudit(state, {
    action: 'payroll.restitution_cured',
    actor,
    stateCode: payroll.stateCode,
    targetId: payroll.id,
    details: {
      backPayPaidCents: backPayPaidCents.toString(),
      interestPaidCents: interestPaidCents.toString(),
      irsPenaltyPaidCents: irsPenaltyPaidCents.toString(),
      paymentRef,
    },
  });
  return payroll;
}

function buildPayrollJournalEntries(payroll) {
  const cashWages = BigInt(payroll.totals.totalPaidCashCents || '0');
  const fringeTrust = BigInt(payroll.totals.totalPaidFringeTrustCents || '0');
  const backPay = BigInt(payroll.restitution?.backPayPaidCents || '0');
  const interest = BigInt(payroll.restitution?.interestPaidCents || '0');
  const penalty = BigInt(payroll.restitution?.irsPenaltyPaidCents || '0');
  const totalRestitution = backPay + interest + penalty;

  const entries = [];
  if (cashWages > 0n) {
    entries.push({
      accountCode: '5110',
      accountName: 'Direct Prevailing Wage Labor Expense',
      debitCents: cashWages.toString(),
      creditCents: '0',
    });
    entries.push({
      accountCode: '2110',
      accountName: 'Accrued Prevailing Wages Payable',
      debitCents: '0',
      creditCents: cashWages.toString(),
    });
  }
  if (fringeTrust > 0n) {
    entries.push({
      accountCode: '5120',
      accountName: 'Bona Fide Fringe Benefits Expense',
      debitCents: fringeTrust.toString(),
      creditCents: '0',
    });
    entries.push({
      accountCode: '2120',
      accountName: 'ERISA / Bona Fide Fringe Trust Payable',
      debitCents: '0',
      creditCents: fringeTrust.toString(),
    });
  }
  if (totalRestitution > 0n) {
    entries.push({
      accountCode: '6490',
      accountName: 'Wage Restitution & IRS §45(b)(7) Cure Expense',
      debitCents: totalRestitution.toString(),
      creditCents: '0',
    });
    entries.push({
      accountCode: '2190',
      accountName: 'Statutory Back-Pay & IRS Penalty Payable',
      debitCents: '0',
      creditCents: totalRestitution.toString(),
    });
  }

  let totalDebits = 0n;
  let totalCredits = 0n;
  for (const e of entries) {
    totalDebits += BigInt(e.debitCents);
    totalCredits += BigInt(e.creditCents);
  }
  return {
    entries,
    totalDebitCents: totalDebits.toString(),
    totalCreditCents: totalCredits.toString(),
    balanced: totalDebits === totalCredits,
  };
}

function certifyPayroll(state, actor, payrollId) {
  assertNotFrozen(state);
  const payroll = (state.payrolls || []).find((p) => p.id === payrollId);
  if (!payroll) {
    const err = new Error('Certified Payroll not found');
    err.status = 404;
    err.code = 'PAYROLL_NOT_FOUND';
    throw err;
  }
  if (payroll.status === 'CERTIFIED') {
    const err = new Error('Payroll is already certified and permanently locked');
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }
  if (payroll.submittedById === actorIdentity(actor)) {
    const err = new Error('Strict SoD Violation: Payroll submitter cannot self-certify WH-347');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (!payroll.statementOfComplianceSigned) {
    const err = new Error('Cannot certify WH-347 without signed Copeland Statement of Compliance');
    err.status = 409;
    err.code = 'MISSING_STATEMENT_OF_COMPLIANCE';
    throw err;
  }

  // Block non-wage critical violations (kickback, non-bona-fide fringe, unregistered apprentice, daily OT)
  const nonWageCriticals = (payroll.lint?.findings || []).filter(
    (f) =>
      f.severity === 'CRITICAL' &&
      !['BASE_WAGE_SHORTFALL', 'FRINGE_SHORTFALL'].includes(f.code)
  );
  if (nonWageCriticals.length > 0) {
    const err = new Error(`Critical statutory payroll lint violation blocks certification: ${nonWageCriticals[0].code}`);
    err.status = 409;
    err.code = 'PAYROLL_LINT_BLOCKED';
    throw err;
  }

  if (BigInt(payroll.totals.totalUnderpaymentCents || '0') > 0n && !payroll.restitution?.cured) {
    const err = new Error(
      `Cannot certify payroll with uncured wage shortfall (${payroll.totals.totalUnderpaymentCents} cents). Record restitution cure first.`
    );
    err.status = 409;
    err.code = 'PAYROLL_SHORTFALL_UNCURED';
    throw err;
  }

  const je = buildPayrollJournalEntries(payroll);
  const cert = signCertificate(state, 'PFPR1', {
    payrollId: payroll.id,
    payrollNumber: payroll.payrollNumber,
    projectId: payroll.projectId,
    projectCode: payroll.projectCode,
    subcontractorId: payroll.subcontractorId,
    stateCode: payroll.stateCode,
    weekEndingDate: payroll.weekEndingDate,
    noWorkPerformed: payroll.noWorkPerformed,
    totalHoursH: payroll.totals.totalHoursH,
    apprenticeHoursH: payroll.totals.apprenticeHoursH,
    totalUnderpaymentCents: payroll.totals.totalUnderpaymentCents,
    restitutionCured: Boolean(payroll.restitution?.cured),
    totalDebitCents: je.totalDebitCents,
    totalCreditCents: je.totalCreditCents,
    certifiedBy: actorLabel(actor),
  });

  payroll.journalEntries = je.entries;
  payroll.journalSummary = {
    totalDebitCents: je.totalDebitCents,
    totalCreditCents: je.totalCreditCents,
    balanced: je.balanced,
  };
  payroll.status = 'CERTIFIED';
  payroll.certifiedBy = actorLabel(actor);
  payroll.certifiedById = actorIdentity(actor);
  payroll.certifiedAt = cert.issuedAt;
  payroll.certificate = cert;

  appendAudit(state, {
    action: 'payroll.certified',
    actor,
    stateCode: payroll.stateCode,
    targetId: payroll.id,
    details: {
      projectCode: payroll.projectCode,
      weekEndingDate: payroll.weekEndingDate,
      totalDebitCents: je.totalDebitCents,
      kid: cert.kid,
    },
  });
  return payroll;
}

module.exports = {
  assertNotFrozen,
  createProject,
  createSubcontractor,
  createWageDetermination,
  certifyWageDetermination,
  getActiveWageDetermination,
  submitCertifiedPayroll,
  recordRestitutionCure,
  buildPayrollJournalEntries,
  certifyPayroll,
};
