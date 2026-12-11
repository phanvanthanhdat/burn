'use strict';

const { createApiKey, ensureCryptoKeys, appendAudit } = require('./security');
const {
  createTaxYear,
  createProject,
  addTimeAllocation,
  addExpense,
  addEvidenceItem,
  createGrant
} = require('./ledger-engine');
const { createCpaPortal } = require('./governance-engine');
const { storeVaultDocument } = require('./vault-engine');
const { runComplianceRadarSweep } = require('./radar-engine');

function seedDemoWorkspace(state) {
  ensureCryptoKeys(state);
  const bootstrapKeys = {};

  if (!state.apiKeys || state.apiKeys.length === 0) {
    const specs = [
      { role: 'admin', name: 'Workspace Admin', actorEmail: 'admin@novascale.example' },
      { role: 'cfo', name: 'CFO Executive', actorEmail: 'cfo@novascale.example' },
      { role: 'cpa_reviewer', name: 'External R&D Tax CPA', actorEmail: 'partner@meridian-cpa.example' },
      { role: 'eng_lead', name: 'VP Engineering', actorEmail: 'vp-eng@novascale.example' },
      { role: 'grant_manager', name: 'SBIR Grant Manager', actorEmail: 'grants@novascale.example' },
      { role: 'auditor', name: 'Read-Only IRS/SOX Auditor', actorEmail: 'auditor@novascale.example' }
    ];
    for (const s of specs) {
      const { rawKey } = createApiKey(state, s);
      bootstrapKeys[s.role] = rawKey;
    }
  }

  if (state.taxYears && state.taxYears.length > 0) {
    return { seeded: false, bootstrapKeys };
  }

  const cfoActor = { email: 'cfo@novascale.example', role: 'cfo' };
  const engActor = { email: 'vp-eng@novascale.example', role: 'eng_lead' };
  const grantActor = { email: 'grants@novascale.example', role: 'grant_manager' };

  // 1. Primary FY2025 US IRC §41 Tax Year (Qualified Small Business eligible for §41(h) payroll tax offset)
  const ty2025 = createTaxYear(
    state,
    {
      id: 'ty_fy2025',
      fiscalYear: 2025,
      jurisdiction: 'US_IRC_41',
      filingDeadline: '2026-04-15',
      extendedDeadline: '2026-10-15',
      preferredMethod: 'AUTO_OPTIMAL',
      prior3YearQreCents: [18000000, 24000000, 30000000],
      avg4YrGrossReceiptsCents: 220000000,
      currentYearGrossReceiptsCents: 340000000,
      yearsWithGrossReceipts: 3,
      fixedBasePercentageBps: 300,
      electSection280cReduced: false,
      electPayrollTaxOffset: true,
      payrollReconciled: true
    },
    cfoActor
  );

  // 2. Secondary FY2026 UK RDEC Subsidiary Year
  const ty2026Uk = createTaxYear(
    state,
    {
      id: 'ty_fy2026_uk',
      fiscalYear: 2026,
      jurisdiction: 'UK_RDEC',
      filingDeadline: '2027-03-31',
      payrollReconciled: false
    },
    cfoActor
  );

  // 3. SBIR Phase I Federal Grant (NSF)
  const sbirGrant = createGrant(
    state,
    {
      id: 'grt_nsf_phase1',
      taxYearId: ty2025.id,
      grantNumber: 'NSF-SBIR-25-0419',
      title: 'Deterministic Zero-Copy Vector Indexing for Edge AI',
      agency: 'NSF',
      phase: 'PHASE_I',
      awardAmountCents: 27500000,
      indirectRateBps: 2500,
      periodStart: '2025-01-15',
      periodEnd: '2025-12-31',
      principalInvestigator: 'Dr. Elena Vance'
    },
    grantActor
  );

  // 4. R&D Projects / Business Components
  const prjVector = createProject(
    state,
    {
      id: 'prj_demo_vector',
      taxYearId: ty2025.id,
      code: 'VEC-CORE',
      name: 'Sub-Millisecond SIMD Vector Quantization Engine',
      businessComponentType: 'SOFTWARE',
      leadEngineer: 'Dr. Elena Vance',
      fourPartTest: {
        permittedPurpose: true,
        permittedPurposeNarrative: 'Develop a new SIMD-accelerated product quantization index achieving 4x memory reduction with <2% recall degradation.',
        eliminationOfUncertainty: true,
        uncertaintyNarrative: 'Uncertain whether 4-bit asymmetric residual quantization can maintain p99 latency under 1.2ms on 100M vectors without GPU offload.',
        processOfExperimentation: true,
        experimentationNarrative: 'Evaluated 5 alternative distance-kernel architectures (AVX-512, NEON, scalar LUT) across 42 automated benchmark iterations.',
        technologicalInNature: true,
        technologicalNarrative: 'Grounded in computer science algorithms, linear algebra, CPU cache-line optimization, and SIMD instruction sets.'
      }
    },
    engActor
  );

  const prjCompiler = createProject(
    state,
    {
      id: 'prj_demo_compiler',
      taxYearId: ty2025.id,
      code: 'DSL-OPT',
      name: 'Zero-Allocation Cost-Based Query Planner',
      businessComponentType: 'SOFTWARE',
      leadEngineer: 'Marcus Chen',
      fourPartTest: {
        permittedPurpose: true,
        permittedPurposeNarrative: 'Create a deterministic cost-based query optimizer that eliminates heap allocations during multi-join graph traversal.',
        eliminationOfUncertainty: true,
        uncertaintyNarrative: 'Uncertain whether arena-allocated bytecode execution can avoid GC pauses under 15k concurrent multi-tenant queries.',
        processOfExperimentation: true,
        experimentationNarrative: 'Prototyped three intermediate representations (SSA, tree-walk, register VM) and ran systematic stress tests with flamegraph profiling.',
        technologicalInNature: true,
        technologicalNarrative: 'Relies on compiler theory, formal static analysis, and systems-level memory management.'
      }
    },
    engActor
  );

  const prjUiSkin = createProject(
    state,
    {
      id: 'prj_demo_uiskin',
      taxYearId: ty2025.id,
      code: 'UI-THEME',
      name: 'Marketing Website Visual Rebrand & CSS Refresh',
      businessComponentType: 'SOFTWARE',
      leadEngineer: 'Design Team',
      excludedActivityFlags: ['aesthetic_style_only'],
      fourPartTest: {
        permittedPurpose: false,
        permittedPurposeNarrative: 'Cosmetic color and typography refresh.',
        eliminationOfUncertainty: false,
        uncertaintyNarrative: '',
        processOfExperimentation: false,
        experimentationNarrative: '',
        technologicalInNature: false,
        technologicalNarrative: ''
      }
    },
    engActor
  );

  const prjSbir = createProject(
    state,
    {
      id: 'prj_demo_sbir',
      taxYearId: ty2025.id,
      code: 'SBIR-EDGE',
      name: 'NSF Phase I Edge Inference Runtime (Grant-Funded)',
      businessComponentType: 'SOFTWARE',
      leadEngineer: 'Priya Nair',
      fundedByGrantId: sbirGrant.id,
      fourPartTest: {
        permittedPurpose: true,
        permittedPurposeNarrative: 'Develop deterministic quantized inference runtime for low-power ARM edge sensors under NSF SBIR Phase I.',
        eliminationOfUncertainty: true,
        uncertaintyNarrative: 'Uncertain how to fit transformer attention KV-cache within 48MB SRAM envelope without accuracy collapse.',
        processOfExperimentation: true,
        experimentationNarrative: 'Tested 6 structured pruning and integer-only attention kernels across embedded hardware testbeds.',
        technologicalInNature: true,
        technologicalNarrative: 'Grounded in machine learning systems engineering and embedded computer architecture.'
      }
    },
    grantActor
  );

  // UK RDEC Demo Project
  createProject(
    state,
    {
      id: 'prj_demo_uk',
      taxYearId: ty2026Uk.id,
      code: 'UK-ZKP',
      name: 'Zero-Knowledge Telemetry Verification Kernel',
      businessComponentType: 'SOFTWARE',
      leadEngineer: 'Oliver Bennett',
      fourPartTest: {
        permittedPurpose: true,
        permittedPurposeNarrative: 'Advance cryptographic telemetry verification performance for resource-constrained cloud gateways.',
        eliminationOfUncertainty: true,
        uncertaintyNarrative: 'Uncertain whether recursive folding proofs can verify within 15ms budget on standard x86 CPUs.',
        processOfExperimentation: true,
        experimentationNarrative: 'Benchmarked Halo2 vs Nova folding commitments across 18 synthetic proof circuits.',
        technologicalInNature: true,
        technologicalNarrative: 'Grounded in applied cryptography, finite field arithmetic, and computer science.'
      }
    },
    engActor
  );

  // 5. Personnel Time Allocations (W-2 Wages)
  // Dr. Elena Vance: 85% total on qualified projects -> triggers IRC §41(b)(2)(B) 80% Substantially All Rule -> 100% W-2 QRE!
  addTimeAllocation(
    state,
    {
      id: 'tlog_elena_vec',
      taxYearId: ty2025.id,
      projectId: prjVector.id,
      employeeId: 'emp_elena',
      employeeName: 'Dr. Elena Vance',
      roleTitle: 'Principal Systems Architect',
      activityRole: 'DIRECT_RESEARCH',
      w2WagesCents: 24000000,
      allocationBps: 8500
    },
    cfoActor
  );

  // Marcus Chen: 78% on qualified compiler -> triggers near-80% radar optimization advisory
  addTimeAllocation(
    state,
    {
      id: 'tlog_marcus_dsl',
      taxYearId: ty2025.id,
      projectId: prjCompiler.id,
      employeeId: 'emp_marcus',
      employeeName: 'Marcus Chen',
      roleTitle: 'Staff Compiler Engineer',
      activityRole: 'DIRECT_RESEARCH',
      w2WagesCents: 20000000,
      allocationBps: 7800
    },
    cfoActor
  );

  // Priya Nair: 60% funded by NSF SBIR grant -> excluded from IRC §41 QRE (Double-Dip Prevention)
  addTimeAllocation(
    state,
    {
      id: 'tlog_priya_sbir',
      taxYearId: ty2025.id,
      projectId: prjSbir.id,
      employeeId: 'emp_priya',
      employeeName: 'Priya Nair',
      roleTitle: 'Senior ML Systems Engineer',
      activityRole: 'DIRECT_RESEARCH',
      w2WagesCents: 18000000,
      allocationBps: 6000,
      fundedByGrantId: sbirGrant.id
    },
    grantActor
  );

  // 6. Non-Wage Expenses
  // US Domestic Contractor -> exact 65% cap ($120,000 * 65% = $78,000 QRE)
  addExpense(
    state,
    {
      id: 'exp_us_contractor',
      taxYearId: ty2025.id,
      projectId: prjVector.id,
      category: 'CONTRACTOR',
      vendorName: 'Apex Distributed Labs LLC (US)',
      invoiceRef: 'INV-2025-108',
      amountCents: 12000000,
      isForeignPerformed: false,
      bearsEconomicRisk: true,
      retainsSubstantialRights: true
    },
    cfoActor
  );

  // Qualified Research Consortium -> exact 75% cap ($40,000 * 75% = $30,000 QRE)
  addExpense(
    state,
    {
      id: 'exp_consortium',
      taxYearId: ty2025.id,
      projectId: prjCompiler.id,
      category: 'CONTRACTOR',
      vendorName: 'Pacific Systems Research Consortium',
      invoiceRef: 'INV-2025-214',
      amountCents: 4000000,
      isForeignPerformed: false,
      isQualifiedConsortium: true,
      bearsEconomicRisk: true,
      retainsSubstantialRights: true
    },
    cfoActor
  );

  // Offshore Foreign Contractor -> $0 QRE (IRC §41(d)(4)(F)), amortized 15 years under IRC §174
  addExpense(
    state,
    {
      id: 'exp_foreign_contractor',
      taxYearId: ty2025.id,
      projectId: prjVector.id,
      category: 'CONTRACTOR',
      vendorName: 'Offshore Kernel Solutions Ltd (Non-US)',
      invoiceRef: 'INV-2025-309',
      amountCents: 6000000,
      isForeignPerformed: true,
      bearsEconomicRisk: true,
      retainsSubstantialRights: true
    },
    cfoActor
  );

  // Dedicated R&D Dev/Test Cloud Computing -> 100% QRE ($45,000)
  addExpense(
    state,
    {
      id: 'exp_rd_cloud',
      taxYearId: ty2025.id,
      projectId: prjVector.id,
      category: 'CLOUD_COMPUTING',
      vendorName: 'AWS Dedicated R&D Benchmark Cluster',
      invoiceRef: 'AWS-RD-2025-Q1Q4',
      amountCents: 4500000,
      isProductionHosting: false
    },
    cfoActor
  );

  // SBIR Grant Subaward ($70,000 / $275,000 = 25.45% <= 33% Phase I cap)
  addExpense(
    state,
    {
      id: 'exp_sbir_subaward',
      taxYearId: ty2025.id,
      projectId: prjSbir.id,
      category: 'CONTRACTOR',
      vendorName: 'State University Edge Systems Lab',
      invoiceRef: 'SUB-NSF-001',
      amountCents: 7000000,
      fundedByGrantId: sbirGrant.id,
      bearsEconomicRisk: true,
      retainsSubstantialRights: true
    },
    grantActor
  );

  // Excluded UI theme expense (disqualified project)
  addExpense(
    state,
    {
      id: 'exp_ui_excluded',
      taxYearId: ty2025.id,
      projectId: prjUiSkin.id,
      category: 'CONTRACTOR',
      vendorName: 'Brand Pixel Studio',
      invoiceRef: 'INV-BRAND-99',
      amountCents: 1500000
    },
    cfoActor
  );

  // 7. Contemporaneous Evidence (dated within FY2025)
  addEvidenceItem(
    state,
    {
      id: 'evd_vec_adr',
      taxYearId: ty2025.id,
      projectId: prjVector.id,
      evidenceType: 'architecture_adr',
      title: 'ADR-042: 4-Bit Asymmetric Residual SIMD Kernel Benchmarks',
      sourceRef: 'git://novascale/vec-core@9a8f12c',
      summary: 'Documented failure of naive 8-bit scalar quantization (p99=4.8ms) and iterative evaluation of AVX-512 register-tiled LUTs achieving 0.94ms p99.',
      recordedAt: '2025-05-14T16:20:00.000Z',
      authorEmail: 'elena.vance@novascale.example'
    },
    engActor
  );

  addEvidenceItem(
    state,
    {
      id: 'evd_dsl_bench',
      taxYearId: ty2025.id,
      projectId: prjCompiler.id,
      evidenceType: 'benchmark_failure_log',
      title: 'IR-019: Arena Bytecode vs Tree-Walk GC Pause Experiment',
      sourceRef: 'jira://ENG-1842',
      summary: 'Systematic load testing at 15,000 QPS showed tree-walk IR triggered 140ms GC spikes; custom register VM reduced heap allocations by 98.7%.',
      recordedAt: '2025-08-22T11:10:00.000Z',
      authorEmail: 'marcus.chen@novascale.example'
    },
    engActor
  );

  // 8. Encrypted W-2 Payroll Register in AES-256-GCM Vault under IRC §6001 7-Year Legal Hold
  storeVaultDocument(
    state,
    {
      title: 'FY2025 Reconciled W-2 Box 1 & Form 941 Payroll Register',
      docType: 'w2_payroll_register',
      taxYearId: ty2025.id,
      content: 'FY2025 Payroll Summary | Total W-2 Box 1: $620,000.00 | Form 941 Q1-Q4 Reconciled: $620,000.00 | Variance: $0.00',
      legalHold: true,
      legalHoldReason: 'IRC §6001 7-Year IRS Audit Preservation Hold'
    },
    cfoActor
  );

  // 9. Zero-Leakage External CPA Audit Portal
  createCpaPortal(
    state,
    {
      slug: 'cpa-fy2025-audit',
      taxYearId: ty2025.id,
      cpaFirmName: 'Meridian R&D Tax Advisory LLP',
      cpaEmail: 'partner@meridian-cpa.example',
      pin: '20256765'
    },
    cfoActor
  );

  // 10. Initial Radar Sweep
  runComplianceRadarSweep(state, cfoActor);

  appendAudit(state, {
    action: 'workspace.demo_seeded',
    actor: cfoActor,
    resourceType: 'workspace',
    resourceId: 'novascale',
    details: { taxYears: 2, projects: 5, grants: 1 }
  });

  return { seeded: true, bootstrapKeys };
}

module.exports = { seedDemoWorkspace };
