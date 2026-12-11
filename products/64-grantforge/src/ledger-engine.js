'use strict';

const {
  genId,
  nowIso,
  sha256Hex,
  actorLabel,
  scanSecretsInText,
  scrubSecretsInText,
  appendAudit
} = require('./security');
const {
  JURISDICTIONS,
  EXCLUDED_ACTIVITY_FLAGS,
  clampInt,
  evaluateFourPartTest,
  computeTaxYearCalculation
} = require('./tax-engine');

const ALLOWED_EXPENSE_CATEGORIES = new Set(['CONTRACTOR', 'SUPPLY', 'CLOUD_COMPUTING']);
const ALLOWED_EVIDENCE_TYPES = new Set([
  'git_commit_log',
  'architecture_adr',
  'jira_epic_export',
  'benchmark_failure_log',
  'lab_notebook',
  'design_spec',
  'sbir_progress_report'
]);
const ALLOWED_GRANT_PHASES = new Set(['PHASE_I', 'PHASE_II', 'FAST_TRACK']);

function assertTaxYearWritable(taxYear) {
  if (!taxYear) {
    throw Object.assign(new Error('Tax year not found'), { statusCode: 404, code: 'TAX_YEAR_NOT_FOUND' });
  }
  if (taxYear.status === 'CERTIFIED_LOCKED') {
    throw Object.assign(new Error(`Tax year FY${taxYear.fiscalYear} is CPA-certified and locked against mutation`), {
      statusCode: 409,
      code: 'TAX_YEAR_LOCKED'
    });
  }
}

function createTaxYear(state, input, actor) {
  const fiscalYear = clampInt(input.fiscalYear, 2018, 2040);
  const jurisdiction = String(input.jurisdiction || 'US_IRC_41').trim().toUpperCase();
  if (!JURISDICTIONS[jurisdiction]) {
    throw Object.assign(new Error(`Unsupported jurisdiction: ${jurisdiction}`), { statusCode: 400, code: 'INVALID_JURISDICTION' });
  }
  const existing = (state.taxYears || []).find((ty) => ty.fiscalYear === fiscalYear && ty.jurisdiction === jurisdiction);
  if (existing) {
    throw Object.assign(new Error(`Tax year FY${fiscalYear} (${jurisdiction}) already exists`), {
      statusCode: 409,
      code: 'TAX_YEAR_DUPLICATE'
    });
  }
  const record = {
    id: input.id || genId('ty'),
    fiscalYear,
    jurisdiction,
    filingDeadline: String(input.filingDeadline || `${fiscalYear + 1}-04-15`),
    extendedDeadline: String(input.extendedDeadline || `${fiscalYear + 1}-10-15`),
    preferredMethod: ['AUTO_OPTIMAL', 'ASC', 'REGULAR'].includes(input.preferredMethod) ? input.preferredMethod : 'AUTO_OPTIMAL',
    prior3YearQreCents: Array.isArray(input.prior3YearQreCents) ? input.prior3YearQreCents.slice(0, 3).map((n) => Math.max(0, Math.round(Number(n || 0)))) : [0, 0, 0],
    avg4YrGrossReceiptsCents: Math.max(0, Math.round(Number(input.avg4YrGrossReceiptsCents || 0))),
    currentYearGrossReceiptsCents: Math.max(0, Math.round(Number(input.currentYearGrossReceiptsCents || 0))),
    yearsWithGrossReceipts: clampInt(input.yearsWithGrossReceipts ?? 2, 0, 50),
    fixedBasePercentageBps: clampInt(input.fixedBasePercentageBps ?? 300, 0, 1600),
    electSection280cReduced: Boolean(input.electSection280cReduced),
    electPayrollTaxOffset: input.electPayrollTaxOffset !== false,
    isCcpc: input.isCcpc !== false,
    payrollReconciled: Boolean(input.payrollReconciled),
    preparedBy: actorLabel(actor),
    status: 'OPEN',
    certifiedBy: null,
    certifiedAt: null,
    qreCertId: null,
    creditCertId: null,
    createdAt: nowIso()
  };
  state.taxYears.push(record);
  appendAudit(state, {
    action: 'tax_year.created',
    actor,
    resourceType: 'tax_year',
    resourceId: record.id,
    details: { fiscalYear, jurisdiction, filingDeadline: record.filingDeadline }
  });
  return record;
}

function createProject(state, input, actor) {
  const taxYear = (state.taxYears || []).find((ty) => ty.id === input.taxYearId);
  assertTaxYearWritable(taxYear);
  const name = String(input.name || '').trim();
  const code = String(input.code || '').trim().toUpperCase().replace(/[^A-Z0-9_-]/g, '');
  if (!name || !code) {
    throw Object.assign(new Error('Project name and alphanumeric code are required'), { statusCode: 400, code: 'PROJECT_FIELDS_REQUIRED' });
  }
  if ((state.projects || []).some((p) => p.taxYearId === taxYear.id && p.code === code)) {
    throw Object.assign(new Error(`Project code ${code} already exists in FY${taxYear.fiscalYear}`), { statusCode: 409, code: 'PROJECT_CODE_DUPLICATE' });
  }

  const excludedFlags = Array.isArray(input.excludedActivityFlags)
    ? input.excludedActivityFlags.filter((f) => EXCLUDED_ACTIVITY_FLAGS.has(f))
    : [];

  const fourPartTest = {
    permittedPurpose: Boolean(input.fourPartTest && input.fourPartTest.permittedPurpose),
    permittedPurposeNarrative: scrubSecretsInText(String(input.fourPartTest && input.fourPartTest.permittedPurposeNarrative || '').trim()),
    eliminationOfUncertainty: Boolean(input.fourPartTest && input.fourPartTest.eliminationOfUncertainty),
    uncertaintyNarrative: scrubSecretsInText(String(input.fourPartTest && input.fourPartTest.uncertaintyNarrative || '').trim()),
    processOfExperimentation: Boolean(input.fourPartTest && input.fourPartTest.processOfExperimentation),
    experimentationNarrative: scrubSecretsInText(String(input.fourPartTest && input.fourPartTest.experimentationNarrative || '').trim()),
    technologicalInNature: Boolean(input.fourPartTest && input.fourPartTest.technologicalInNature),
    technologicalNarrative: scrubSecretsInText(String(input.fourPartTest && input.fourPartTest.technologicalNarrative || '').trim())
  };

  const record = {
    id: input.id || genId('prj'),
    taxYearId: taxYear.id,
    code,
    name: name.slice(0, 140),
    businessComponentType: ['SOFTWARE', 'PRODUCT', 'PROCESS', 'TECHNIQUE', 'FORMULA', 'INVENTION'].includes(input.businessComponentType)
      ? input.businessComponentType
      : 'SOFTWARE',
    leadEngineer: String(input.leadEngineer || actorLabel(actor)).slice(0, 100),
    fundedByGrantId: input.fundedByGrantId || null,
    excludedActivityFlags: excludedFlags,
    fourPartTest,
    createdBy: actorLabel(actor),
    createdAt: nowIso()
  };

  const evalRes = evaluateFourPartTest(record);
  state.projects.push(record);
  appendAudit(state, {
    action: 'project.created',
    actor,
    resourceType: 'project',
    resourceId: record.id,
    details: { taxYearId: taxYear.id, code, qualifiedStatus: evalRes.qualifiedStatus, fourPartScore: evalRes.fourPartScore }
  });
  return Object.assign({}, record, { evaluation: evalRes });
}

function updateProjectFourPartTest(state, projectId, input, actor) {
  const project = (state.projects || []).find((p) => p.id === projectId);
  if (!project) throw Object.assign(new Error('Project not found'), { statusCode: 404, code: 'PROJECT_NOT_FOUND' });
  const taxYear = (state.taxYears || []).find((ty) => ty.id === project.taxYearId);
  assertTaxYearWritable(taxYear);

  if (input.fourPartTest && typeof input.fourPartTest === 'object') {
    const fp = input.fourPartTest;
    project.fourPartTest = {
      permittedPurpose: fp.permittedPurpose !== undefined ? Boolean(fp.permittedPurpose) : project.fourPartTest.permittedPurpose,
      permittedPurposeNarrative: fp.permittedPurposeNarrative !== undefined ? scrubSecretsInText(String(fp.permittedPurposeNarrative).trim()) : project.fourPartTest.permittedPurposeNarrative,
      eliminationOfUncertainty: fp.eliminationOfUncertainty !== undefined ? Boolean(fp.eliminationOfUncertainty) : project.fourPartTest.eliminationOfUncertainty,
      uncertaintyNarrative: fp.uncertaintyNarrative !== undefined ? scrubSecretsInText(String(fp.uncertaintyNarrative).trim()) : project.fourPartTest.uncertaintyNarrative,
      processOfExperimentation: fp.processOfExperimentation !== undefined ? Boolean(fp.processOfExperimentation) : project.fourPartTest.processOfExperimentation,
      experimentationNarrative: fp.experimentationNarrative !== undefined ? scrubSecretsInText(String(fp.experimentationNarrative).trim()) : project.fourPartTest.experimentationNarrative,
      technologicalInNature: fp.technologicalInNature !== undefined ? Boolean(fp.technologicalInNature) : project.fourPartTest.technologicalInNature,
      technologicalNarrative: fp.technologicalNarrative !== undefined ? scrubSecretsInText(String(fp.technologicalNarrative).trim()) : project.fourPartTest.technologicalNarrative
    };
  }
  if (Array.isArray(input.excludedActivityFlags)) {
    project.excludedActivityFlags = input.excludedActivityFlags.filter((f) => EXCLUDED_ACTIVITY_FLAGS.has(f));
  }
  const evalRes = evaluateFourPartTest(project);
  appendAudit(state, {
    action: 'project.four_part_updated',
    actor,
    resourceType: 'project',
    resourceId: project.id,
    details: { qualifiedStatus: evalRes.qualifiedStatus, fourPartScore: evalRes.fourPartScore }
  });
  return Object.assign({}, project, { evaluation: evalRes });
}

function addTimeAllocation(state, input, actor) {
  const taxYear = (state.taxYears || []).find((ty) => ty.id === input.taxYearId);
  assertTaxYearWritable(taxYear);
  const project = (state.projects || []).find((p) => p.id === input.projectId && p.taxYearId === taxYear.id);
  if (!project) throw Object.assign(new Error('Project not found in tax year'), { statusCode: 404, code: 'PROJECT_NOT_FOUND' });

  const employeeName = String(input.employeeName || '').trim();
  const employeeId = String(input.employeeId || '').trim() || `emp_${sha256Hex(employeeName.toLowerCase()).slice(0, 8)}`;
  const w2WagesCents = Math.round(Number(input.w2WagesCents));
  const allocationBps = clampInt(input.allocationBps, 0, 10000);
  if (!employeeName || !Number.isFinite(w2WagesCents) || w2WagesCents <= 0) {
    throw Object.assign(new Error('employeeName and positive integer w2WagesCents are required'), { statusCode: 400, code: 'INVALID_TIME_ALLOCATION' });
  }

  // Ensure total employee allocation across all projects in the same tax year does not exceed 100% (10000 bps)
  const existingTotalBps = (state.timeAllocations || [])
    .filter((t) => t.taxYearId === taxYear.id && t.employeeId === employeeId)
    .reduce((sum, t) => sum + Number(t.allocationBps || 0), 0);
  if (existingTotalBps + allocationBps > 10000) {
    throw Object.assign(new Error(`Employee ${employeeName} allocation (${existingTotalBps + allocationBps} bps) exceeds 100.00% (10000 bps)`), {
      statusCode: 409,
      code: 'ALLOCATION_EXCEEDS_100PCT'
    });
  }

  const record = {
    id: input.id || genId('tlog'),
    taxYearId: taxYear.id,
    projectId: project.id,
    employeeId,
    employeeName: employeeName.slice(0, 100),
    roleTitle: String(input.roleTitle || 'Software Engineer').slice(0, 80),
    activityRole: ['DIRECT_RESEARCH', 'DIRECT_SUPERVISION', 'DIRECT_SUPPORT'].includes(input.activityRole)
      ? input.activityRole
      : 'DIRECT_RESEARCH',
    w2WagesCents,
    allocationBps,
    isForeignPerformed: Boolean(input.isForeignPerformed),
    fundedByGrantId: input.fundedByGrantId || null,
    claimedAsQreIntent: Boolean(input.claimedAsQreIntent),
    evidenceSource: String(input.evidenceSource || 'git_commits_and_jira').slice(0, 80),
    createdBy: actorLabel(actor),
    createdAt: nowIso()
  };
  state.timeAllocations.push(record);
  appendAudit(state, {
    action: 'qre.time_allocation_added',
    actor,
    resourceType: 'time_allocation',
    resourceId: record.id,
    details: { taxYearId: taxYear.id, projectId: project.id, employeeId, allocationBps, w2WagesCents }
  });
  return record;
}

function addExpense(state, input, actor) {
  const taxYear = (state.taxYears || []).find((ty) => ty.id === input.taxYearId);
  assertTaxYearWritable(taxYear);
  const project = (state.projects || []).find((p) => p.id === input.projectId && p.taxYearId === taxYear.id);
  if (!project) throw Object.assign(new Error('Project not found in tax year'), { statusCode: 404, code: 'PROJECT_NOT_FOUND' });

  const category = String(input.category || '').trim().toUpperCase();
  if (!ALLOWED_EXPENSE_CATEGORIES.has(category)) {
    throw Object.assign(new Error(`Unsupported expense category: ${category}`), { statusCode: 400, code: 'INVALID_EXPENSE_CATEGORY' });
  }
  const vendorName = String(input.vendorName || '').trim();
  const amountCents = Math.round(Number(input.amountCents));
  if (!vendorName || !Number.isFinite(amountCents) || amountCents <= 0) {
    throw Object.assign(new Error('vendorName and positive integer amountCents are required'), { statusCode: 400, code: 'INVALID_EXPENSE' });
  }

  const record = {
    id: input.id || genId('exp'),
    taxYearId: taxYear.id,
    projectId: project.id,
    category,
    vendorName: vendorName.slice(0, 120),
    invoiceRef: String(input.invoiceRef || `INV-${Date.now().toString().slice(-6)}`).slice(0, 60),
    amountCents,
    isForeignPerformed: Boolean(input.isForeignPerformed),
    isQualifiedConsortium: Boolean(input.isQualifiedConsortium),
    bearsEconomicRisk: input.bearsEconomicRisk !== false,
    retainsSubstantialRights: input.retainsSubstantialRights !== false,
    isDepreciableCapital: Boolean(input.isDepreciableCapital),
    isProductionHosting: Boolean(input.isProductionHosting),
    fundedByGrantId: input.fundedByGrantId || null,
    claimedAsQreIntent: Boolean(input.claimedAsQreIntent),
    createdBy: actorLabel(actor),
    createdAt: nowIso()
  };
  state.expenses.push(record);
  appendAudit(state, {
    action: 'qre.expense_added',
    actor,
    resourceType: 'expense',
    resourceId: record.id,
    details: { taxYearId: taxYear.id, projectId: project.id, category, vendorName: record.vendorName, amountCents, isForeignPerformed: record.isForeignPerformed }
  });
  return record;
}

function addEvidenceItem(state, input, actor) {
  const taxYear = (state.taxYears || []).find((ty) => ty.id === input.taxYearId);
  assertTaxYearWritable(taxYear);
  const project = (state.projects || []).find((p) => p.id === input.projectId && p.taxYearId === taxYear.id);
  if (!project) throw Object.assign(new Error('Project not found in tax year'), { statusCode: 404, code: 'PROJECT_NOT_FOUND' });

  const evidenceType = String(input.evidenceType || 'git_commit_log').trim();
  if (!ALLOWED_EVIDENCE_TYPES.has(evidenceType)) {
    throw Object.assign(new Error(`Unsupported evidenceType: ${evidenceType}`), { statusCode: 400, code: 'INVALID_EVIDENCE_TYPE' });
  }
  const title = String(input.title || '').trim();
  const rawSummary = String(input.summary || '').trim();
  if (!title || rawSummary.length < 10) {
    throw Object.assign(new Error('Evidence title and summary (>= 10 chars) are required'), { statusCode: 400, code: 'INVALID_EVIDENCE' });
  }

  const secretFindings = scanSecretsInText(rawSummary);
  const cleanSummary = scrubSecretsInText(rawSummary);
  const recordedAt = String(input.recordedAt || nowIso());
  const recordedYear = new Date(recordedAt).getUTCFullYear();
  const contemporaneous = Number.isFinite(recordedYear) && recordedYear <= taxYear.fiscalYear;

  const record = {
    id: input.id || genId('evd'),
    taxYearId: taxYear.id,
    projectId: project.id,
    evidenceType,
    title: title.slice(0, 140),
    sourceRef: String(input.sourceRef || '').slice(0, 180),
    summary: cleanSummary.slice(0, 1200),
    contentSha256: sha256Hex(`${project.code}|${evidenceType}|${title}|${cleanSummary}`),
    recordedAt,
    contemporaneous,
    secretsScrubbedCount: secretFindings.reduce((s, f) => s + f.count, 0),
    authorEmail: String(input.authorEmail || actorLabel(actor)).toLowerCase(),
    createdAt: nowIso()
  };
  state.evidenceItems.push(record);
  appendAudit(state, {
    action: 'evidence.recorded',
    actor,
    resourceType: 'evidence_item',
    resourceId: record.id,
    details: { taxYearId: taxYear.id, projectId: project.id, evidenceType, contemporaneous, contentSha256: record.contentSha256 }
  });
  return record;
}

function createGrant(state, input, actor) {
  const taxYear = (state.taxYears || []).find((ty) => ty.id === input.taxYearId);
  assertTaxYearWritable(taxYear);
  const grantNumber = String(input.grantNumber || '').trim();
  const agency = String(input.agency || 'NSF').trim().toUpperCase();
  const phase = String(input.phase || 'PHASE_I').trim().toUpperCase();
  const awardAmountCents = Math.round(Number(input.awardAmountCents));
  if (!grantNumber || !ALLOWED_GRANT_PHASES.has(phase) || !Number.isFinite(awardAmountCents) || awardAmountCents <= 0) {
    throw Object.assign(new Error('grantNumber, valid phase (PHASE_I/PHASE_II/FAST_TRACK), and positive awardAmountCents are required'), {
      statusCode: 400,
      code: 'INVALID_GRANT'
    });
  }
  const record = {
    id: input.id || genId('grt'),
    taxYearId: taxYear.id,
    grantNumber: grantNumber.slice(0, 80),
    title: String(input.title || `${agency} SBIR ${phase}`).slice(0, 140),
    agency: agency.slice(0, 40),
    phase,
    awardAmountCents,
    indirectRateBps: clampInt(input.indirectRateBps ?? 2500, 0, 10000),
    periodStart: String(input.periodStart || `${taxYear.fiscalYear}-01-01`),
    periodEnd: String(input.periodEnd || `${taxYear.fiscalYear}-12-31`),
    principalInvestigator: String(input.principalInvestigator || actorLabel(actor)).slice(0, 100),
    createdBy: actorLabel(actor),
    createdAt: nowIso()
  };
  state.grants.push(record);
  appendAudit(state, {
    action: 'grant.created',
    actor,
    resourceType: 'grant',
    resourceId: record.id,
    details: { grantNumber: record.grantNumber, agency: record.agency, phase, awardAmountCents }
  });
  return record;
}

function lintTaxYear(state, taxYearId) {
  const calc = computeTaxYearCalculation(state, taxYearId);
  const taxYear = state.taxYears.find((ty) => ty.id === taxYearId);
  const findings = [];

  if (!taxYear.payrollReconciled) {
    findings.push({
      severity: 'BLOCKER',
      code: 'PAYROLL_NOT_RECONCILED',
      message: `W-2 Box 1 / Form 941 payroll register has not been reconciled for FY${taxYear.fiscalYear}.`
    });
  }

  for (const p of calc.projects) {
    if (p.qualifiedStatus === 'QUALIFIED' && p.totalQreCents > 0 && p.evidenceCount === 0) {
      findings.push({
        severity: 'BLOCKER',
        code: 'MISSING_CONTEMPORANEOUS_EVIDENCE',
        projectId: p.projectId,
        message: `Qualified project ${p.code} (${p.name}) claims $${(p.totalQreCents / 100).toFixed(2)} QRE with zero contemporaneous technical evidence.`
      });
    }
    if (p.qualifiedStatus === 'NEEDS_SUBSTANTIATION') {
      findings.push({
        severity: 'WARNING',
        code: 'PROJECT_FOUR_PART_INCOMPLETE',
        projectId: p.projectId,
        message: `Project ${p.code} passed ${p.passedCount}/4 IRS Four-Part Test criteria (${p.excludedCents > 0 ? `$${(p.excludedCents / 100).toFixed(2)} held out of QRE` : 'no costs logged'}).`
      });
    }
  }

  if (!calc.sectionG.compliant) {
    findings.push({
      severity: 'BLOCKER',
      code: 'FORM_6765_SECTION_G_UNDER_80PCT',
      message: `Form 6765 Section G substantiated business component coverage is ${(calc.sectionG.substantiatedCoverageBps / 100).toFixed(2)}% (minimum 80.00% required).`
    });
  }

  for (const v of calc.complianceViolations) {
    findings.push({
      severity: 'BLOCKER',
      code: v.code,
      resourceId: v.resourceId,
      message: v.message
    });
  }

  for (const g of calc.grants) {
    if (g.subawardCapBreached) {
      findings.push({
        severity: 'BLOCKER',
        code: 'SBIR_SUBAWARD_CAP_BREACHED',
        grantId: g.grantId,
        message: `Grant ${g.grantNumber} (${g.phase}) subaward spend ${(g.subawardActualBps / 100).toFixed(2)}% exceeds federal ${(g.subawardCapBps / 100).toFixed(2)}% cap.`
      });
    }
    if (g.overBudget) {
      findings.push({
        severity: 'BLOCKER',
        code: 'SBIR_AWARD_OVER_BUDGET',
        grantId: g.grantId,
        message: `Grant ${g.grantNumber} expended $${(g.totalExpendedCents / 100).toFixed(2)} exceeding award $${(g.awardAmountCents / 100).toFixed(2)}.`
      });
    }
  }

  // Optimization advisory: employee between 75% and 79.99% (near 80% substantially-all cliff)
  const empMap = new Map();
  for (const w of calc.wageBreakdown) {
    if (w.qreCents > 0 && !w.substantiallyAllApplied) {
      empMap.set(w.employeeName, (empMap.get(w.employeeName) || 0) + w.allocationBps);
    }
  }
  for (const [name, bps] of empMap.entries()) {
    if (bps >= 7500 && bps < 8000) {
      findings.push({
        severity: 'INFO',
        code: 'NEAR_80PCT_SUBSTANTIALLY_ALL_CLIFF',
        message: `${name} is at ${(bps / 100).toFixed(2)}% qualified time — review contemporaneous logs to verify whether IRC §41(b)(2)(B) 80% substantially-all threshold applies.`
      });
    }
  }

  const blockerCount = findings.filter((f) => f.severity === 'BLOCKER').length;
  const warningCount = findings.filter((f) => f.severity === 'WARNING').length;
  return {
    taxYearId,
    fiscalYear: taxYear.fiscalYear,
    jurisdiction: taxYear.jurisdiction,
    blockerCount,
    warningCount,
    readyForCpaCertification: blockerCount === 0,
    findings
  };
}

module.exports = {
  ALLOWED_EXPENSE_CATEGORIES,
  ALLOWED_EVIDENCE_TYPES,
  ALLOWED_GRANT_PHASES,
  createTaxYear,
  createProject,
  updateProjectFourPartTest,
  addTimeAllocation,
  addExpense,
  addEvidenceItem,
  createGrant,
  lintTaxYear
};
