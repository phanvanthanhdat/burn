'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createGrantForgeServer } = require('../src/server');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const { computeSection174Amortization } = require('../src/tax-engine');
const {
  GrantForgeClient,
  verifyCertificate,
  verifyQreCertificate,
  verifyCreditCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireGrantComplianceGate,
  grantForgeWebhookMiddleware
} = require('../sdk');

async function startServer(opts = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'grantforge-test-'));
  const stateFile = path.join(tmpDir, 'state.json');
  const app = createGrantForgeServer(Object.assign({ stateFile, allowLocalhostWebhooks: true }, opts));
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    app,
    baseUrl,
    keys: app.bootstrapKeys,
    stateFile,
    async cleanup() {
      await app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

async function reqJson(baseUrl, method, route, { key, body, headers = {} } = {}) {
  const h = Object.assign({}, headers);
  if (key) h['Authorization'] = `Bearer ${key}`;
  const opts = { method, headers: h };
  if (body !== undefined) {
    h['Content-Type'] = 'application/json';
    opts.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${route}`, opts);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* plain text */ }
  return { status: res.status, headers: res.headers, json, text };
}

test('GrantForge Commercial 36-Test Verification Suite', async (t) => {
  const env = await startServer();
  t.after(async () => env.cleanup());

  await t.test('01. Health check, JWKS publication & demo seed', async () => {
    const h = await reqJson(env.baseUrl, 'GET', '/api/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.service, 'grantforge');
    assert.equal(h.json.auditChainValid, true);

    const jwks = await reqJson(env.baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
  });

  await t.test('02. RBAC authentication & role authorization guards', async () => {
    const unauth = await reqJson(env.baseUrl, 'GET', '/api/overview');
    assert.equal(unauth.status, 401);

    const audMutate = await reqJson(env.baseUrl, 'POST', '/api/tax-years', {
      key: env.keys.auditor,
      body: { fiscalYear: 2027, jurisdiction: 'US_IRC_41' }
    });
    assert.equal(audMutate.status, 403);
    assert.equal(audMutate.json.error, 'FORBIDDEN');

    const okOverview = await reqJson(env.baseUrl, 'GET', '/api/overview', { key: env.keys.auditor });
    assert.equal(okOverview.status, 200);
    assert.equal(okOverview.json.actor.role, 'auditor');
  });

  await t.test('03. Exact IRC §41 W-2 80% Substantially-All Rule', async () => {
    const r = await reqJson(env.baseUrl, 'GET', '/api/tax-years/ty_fy2025/calculate', { key: env.keys.cfo });
    assert.equal(r.status, 200);
    const elena = r.json.wageBreakdown.find((w) => w.employeeName === 'Dr. Elena Vance');
    const marcus = r.json.wageBreakdown.find((w) => w.employeeName === 'Marcus Chen');
    // Elena: 85% -> boosted to 100% of $240,000 = $240,000 (24,000,000 cents), bonus = $36,000 (3,600,000 cents)
    assert.equal(elena.substantiallyAllApplied, true);
    assert.equal(elena.effectiveBps, 10000);
    assert.equal(elena.qreCents, 24000000);
    assert.equal(r.json.qre.substantiallyAllBonusCents, 3600000);
    // Marcus: 78% -> exact 78% of $200,000 = $156,000 (15,600,000 cents)
    assert.equal(marcus.substantiallyAllApplied, false);
    assert.equal(marcus.qreCents, 15600000);
    assert.equal(r.json.qre.qualifiedWageCents, 39600000);
  });

  await t.test('04. Exact 65% US Contractor Cap & 75% Qualified Consortium Cap', async () => {
    const r = await reqJson(env.baseUrl, 'GET', '/api/tax-years/ty_fy2025/calculate', { key: env.keys.cfo });
    const usCon = r.json.expenseBreakdown.find((e) => e.id === 'exp_us_contractor');
    const cons = r.json.expenseBreakdown.find((e) => e.id === 'exp_consortium');
    // $120,000 * 65% = $78,000 (7,800,000 cents)
    assert.equal(usCon.capBps, 6500);
    assert.equal(usCon.qreCents, 7800000);
    // $40,000 * 75% = $30,000 (3,000,000 cents)
    assert.equal(cons.capBps, 7500);
    assert.equal(cons.qreCents, 3000000);
    assert.equal(r.json.qre.qualifiedContractorCents, 10800000);
    assert.equal(r.json.qre.qualifiedCloudCents, 4500000);
    // Total FY2025 QRE = $396k + $108k + $45k = $549,000 (54,900,000 cents)
    assert.equal(r.json.qre.totalQreCents, 54900000);
  });

  await t.test('05. Foreign contractor exclusion (IRC §41(d)(4)(F)) & 15-year §174 routing', async () => {
    const r = await reqJson(env.baseUrl, 'GET', '/api/tax-years/ty_fy2025/calculate', { key: env.keys.cfo });
    const fgn = r.json.expenseBreakdown.find((e) => e.id === 'exp_foreign_contractor');
    assert.equal(fgn.qreCents, 0);
    assert.equal(fgn.reason, 'EXCLUDED_FOREIGN_RESEARCH_IRC_41_D_4_F');
    assert.equal(r.json.qre.foreignBlockedCents, 6000000);
    assert.equal(r.json.section174.foreignTotalCents, 6000000);
    // Year 1 foreign deduction = round(6,000,000 / 30) = 200,000 cents ($2,000)
    assert.equal(r.json.section174.year1ForeignDeductionCents, 200000);
  });

  await t.test('06. Contractor Rights & Risk failure blocked and flagged', async () => {
    const ty = await reqJson(env.baseUrl, 'POST', '/api/tax-years', {
      key: env.keys.cfo,
      body: { fiscalYear: 2024, jurisdiction: 'US_IRC_41', payrollReconciled: true }
    });
    assert.equal(ty.status, 201);
    const prj = await reqJson(env.baseUrl, 'POST', '/api/projects', {
      key: env.keys.eng_lead,
      body: {
        taxYearId: ty.json.id,
        code: 'RISK-TEST',
        name: 'Rights & Risk Verification Kernel',
        fourPartTest: {
          permittedPurpose: true,
          permittedPurposeNarrative: 'Improve distributed checkpoint throughput by 3x across clusters.',
          eliminationOfUncertainty: true,
          uncertaintyNarrative: 'Uncertain if lockless snapshots preserve linearizability under partition.',
          processOfExperimentation: true,
          experimentationNarrative: 'Ran Jepsen fault-injection benchmarks across 3 snapshot protocols.',
          technologicalInNature: true,
          technologicalNarrative: 'Computer science distributed systems consensus protocols.'
        }
      }
    });
    const exp = await reqJson(env.baseUrl, 'POST', '/api/expenses', {
      key: env.keys.cfo,
      body: {
        taxYearId: ty.json.id,
        projectId: prj.json.id,
        category: 'CONTRACTOR',
        vendorName: 'Fixed-Fee No-Risk Agency',
        amountCents: 10000000,
        bearsEconomicRisk: false,
        retainsSubstantialRights: true
      }
    });
    assert.equal(exp.status, 201);
    const calc = await reqJson(env.baseUrl, 'GET', `/api/tax-years/${ty.json.id}/calculate`, { key: env.keys.cfo });
    assert.equal(calc.json.qre.qualifiedContractorCents, 0);
    assert.equal(calc.json.qre.rightsRiskBlockedCents, 10000000);
    assert.ok(calc.json.complianceViolations.some((v) => v.code === 'CONTRACTOR_RIGHTS_RISK_FAILED'));
  });

  await t.test('07. Depreciable capital supply & production cloud hosting exclusions', async () => {
    const ty = await reqJson(env.baseUrl, 'POST', '/api/tax-years', {
      key: env.keys.cfo,
      body: { fiscalYear: 2023, jurisdiction: 'US_IRC_41', payrollReconciled: true }
    });
    const prj = await reqJson(env.baseUrl, 'POST', '/api/projects', {
      key: env.keys.eng_lead,
      body: {
        taxYearId: ty.json.id,
        code: 'EXCL-TEST',
        name: 'Hardware Lab Controller',
        fourPartTest: {
          permittedPurpose: true,
          permittedPurposeNarrative: 'Design deterministic embedded actuator firmware with sub-ms jitter.',
          eliminationOfUncertainty: true,
          uncertaintyNarrative: 'Uncertain whether DMA ring buffers can achieve deterministic latency.',
          processOfExperimentation: true,
          experimentationNarrative: 'Tested 4 interrupt-coalescing schemes on logic analyzer traces.',
          technologicalInNature: true,
          technologicalNarrative: 'Electrical engineering and real-time systems computer science.'
        }
      }
    });
    await reqJson(env.baseUrl, 'POST', '/api/expenses', {
      key: env.keys.cfo,
      body: {
        taxYearId: ty.json.id,
        projectId: prj.json.id,
        category: 'SUPPLY',
        vendorName: 'CNC Machine Co',
        amountCents: 5000000,
        isDepreciableCapital: true
      }
    });
    await reqJson(env.baseUrl, 'POST', '/api/expenses', {
      key: env.keys.cfo,
      body: {
        taxYearId: ty.json.id,
        projectId: prj.json.id,
        category: 'CLOUD_COMPUTING',
        vendorName: 'AWS Customer Prod',
        amountCents: 3000000,
        isProductionHosting: true
      }
    });
    await reqJson(env.baseUrl, 'POST', '/api/expenses', {
      key: env.keys.cfo,
      body: {
        taxYearId: ty.json.id,
        projectId: prj.json.id,
        category: 'SUPPLY',
        vendorName: 'Prototype PCB Sensors',
        amountCents: 1200000,
        isDepreciableCapital: false
      }
    });
    const calc = await reqJson(env.baseUrl, 'GET', `/api/tax-years/${ty.json.id}/calculate`, { key: env.keys.cfo });
    assert.equal(calc.json.qre.qualifiedSupplyCents, 1200000);
    assert.equal(calc.json.qre.qualifiedCloudCents, 0);
    assert.equal(calc.json.qre.totalQreCents, 1200000);
  });

  await t.test('08. SBIR Double-Dip Prevention & Phase I 33% subaward cap enforcement', async () => {
    const r = await reqJson(env.baseUrl, 'GET', '/api/tax-years/ty_fy2025/calculate', { key: env.keys.cfo });
    // Priya ($180k * 60% = $108k) + SBIR subaward ($70k) = $178k blocked from IRC §41 double-dipping
    assert.equal(r.json.qre.doubleDipBlockedCents, 17800000);
    const grantEval = r.json.grants.find((g) => g.grantId === 'grt_nsf_phase1');
    assert.equal(grantEval.status, 'COMPLIANT');
    assert.equal(grantEval.subawardCapBps, 3300);
    assert.equal(grantEval.subawardCapBreached, false);

    // Create a second grant that breaches the 33% Phase I subaward cap
    const ty = await reqJson(env.baseUrl, 'POST', '/api/tax-years', {
      key: env.keys.cfo,
      body: { fiscalYear: 2022, jurisdiction: 'US_IRC_41', payrollReconciled: true }
    });
    const grt = await reqJson(env.baseUrl, 'POST', '/api/grants', {
      key: env.keys.grant_manager,
      body: {
        taxYearId: ty.json.id,
        grantNumber: 'DOE-SBIR-22-999',
        agency: 'DOE',
        phase: 'PHASE_I',
        awardAmountCents: 10000000
      }
    });
    const prj = await reqJson(env.baseUrl, 'POST', '/api/projects', {
      key: env.keys.grant_manager,
      body: {
        taxYearId: ty.json.id,
        code: 'DOE-SUB',
        name: 'DOE Battery Testbed',
        fundedByGrantId: grt.json.id,
        fourPartTest: {
          permittedPurpose: true,
          permittedPurposeNarrative: 'Develop solid-state electrolyte thermal runaway suppression architecture.',
          eliminationOfUncertainty: true,
          uncertaintyNarrative: 'Uncertain ion conductivity under sub-zero thermal cycling.',
          processOfExperimentation: true,
          experimentationNarrative: 'Synthesized 12 ceramic separator compositions and measured impedance.',
          technologicalInNature: true,
          technologicalNarrative: 'Materials science and electrochemistry.'
        }
      }
    });
    await reqJson(env.baseUrl, 'POST', '/api/expenses', {
      key: env.keys.grant_manager,
      body: {
        taxYearId: ty.json.id,
        projectId: prj.json.id,
        category: 'CONTRACTOR',
        vendorName: 'Oversized Subcontractor',
        amountCents: 4000000,
        fundedByGrantId: grt.json.id,
        claimedAsQreIntent: true
      }
    });
    const lint = await reqJson(env.baseUrl, 'GET', `/api/tax-years/${ty.json.id}/lint`, { key: env.keys.cfo });
    assert.ok(lint.json.findings.some((f) => f.code === 'SBIR_SUBAWARD_CAP_BREACHED'));
    assert.ok(lint.json.findings.some((f) => f.code === 'DOUBLE_DIP_BLOCKED'));
  });

  await t.test('09. Dual US §41 Credit Methods (ASC 14% vs Regular 20% & 6% Startup Rule)', async () => {
    const r = await reqJson(env.baseUrl, 'GET', '/api/tax-years/ty_fy2025/calculate', { key: env.keys.cfo });
    // FY2025 QRE = 54,900,000c. Prior 3-yr QRE = [18M, 24M, 30M] -> avg = 24M -> ASC base = 12M -> excess = 42.9M -> 14% = 6,006,000c
    assert.equal(r.json.credit.asc.rule, 'ASC_14PCT_STANDARD');
    assert.equal(r.json.credit.asc.baseAmountCents, 12000000);
    assert.equal(r.json.credit.asc.grossCreditCents, 6006000);
    // Regular: minBaseFloor = 50% of 54.9M = 27.45M > (220M * 3% = 6.6M) -> excess = 27.45M -> 20% = 5,490,000c
    assert.equal(r.json.credit.regular.baseAmountCents, 27450000);
    assert.equal(r.json.credit.regular.grossCreditCents, 5490000);
    // AUTO_OPTIMAL picks ASC ($60,060.00 > $54,900.00)
    assert.equal(r.json.credit.selectedMethod, 'ASC');
    assert.equal(r.json.credit.netCreditCents, 6006000);

    // Startup 6% ASC rule when prior 3 years has 0
    const ty2023 = await reqJson(env.baseUrl, 'GET', '/api/tax-years', { key: env.keys.cfo });
    const y2023 = ty2023.json.taxYears.find((x) => x.fiscalYear === 2023);
    const calc23 = await reqJson(env.baseUrl, 'GET', `/api/tax-years/${y2023.id}/calculate`, { key: env.keys.cfo });
    assert.equal(calc23.json.credit.asc.rule, 'ASC_6PCT_STARTUP');
    assert.equal(calc23.json.credit.asc.grossCreditCents, 72000); // 6% of 1,200,000c
  });

  await t.test('10. IRC §280C(c) 79% Reduced Credit Election exact integer-cent math', async () => {
    const ty = await reqJson(env.baseUrl, 'POST', '/api/tax-years', {
      key: env.keys.cfo,
      body: {
        fiscalYear: 2021,
        jurisdiction: 'US_IRC_41',
        preferredMethod: 'ASC',
        prior3YearQreCents: [0, 0, 0],
        electSection280cReduced: true,
        payrollReconciled: true
      }
    });
    const prj = await reqJson(env.baseUrl, 'POST', '/api/projects', {
      key: env.keys.eng_lead,
      body: {
        taxYearId: ty.json.id,
        code: 'SEC280C',
        name: '280C Precision Module',
        fourPartTest: {
          permittedPurpose: true,
          permittedPurposeNarrative: 'Develop compressed columnar storage format for time-series telemetry.',
          eliminationOfUncertainty: true,
          uncertaintyNarrative: 'Uncertain SIMD delta-of-delta decoding throughput on variable intervals.',
          processOfExperimentation: true,
          experimentationNarrative: 'Benchmarked Gorilla, Chimp, and custom bit-packed codecs on 1B rows.',
          technologicalInNature: true,
          technologicalNarrative: 'Computer science data compression and information theory.'
        }
      }
    });
    await reqJson(env.baseUrl, 'POST', '/api/expenses', {
      key: env.keys.cfo,
      body: { taxYearId: ty.json.id, projectId: prj.json.id, category: 'CLOUD_COMPUTING', vendorName: 'GCP Dev', amountCents: 10000000 }
    });
    const calc = await reqJson(env.baseUrl, 'GET', `/api/tax-years/${ty.json.id}/calculate`, { key: env.keys.cfo });
    // Gross ASC 6% of $100,000 = $6,000 (600,000c); 280C 79% = $4,740 (474,000c)
    assert.equal(calc.json.credit.grossCreditCents, 600000);
    assert.equal(calc.json.credit.section280cElectionApplied, true);
    assert.equal(calc.json.credit.netCreditCents, 474000);
  });

  await t.test('11. IRC §41(h) QSB Payroll Tax Offset ($500k cap split OASDI + Medicare)', async () => {
    const r = await reqJson(env.baseUrl, 'GET', '/api/tax-years/ty_fy2025/calculate', { key: env.keys.cfo });
    assert.equal(r.json.credit.qsbPayrollOffset.eligible, true);
    assert.equal(r.json.credit.qsbPayrollOffset.totalPayrollOffsetCents, 6006000);
    assert.equal(r.json.credit.qsbPayrollOffset.oasdiOffsetCents, 6006000);
    assert.equal(r.json.credit.qsbPayrollOffset.medicareOffsetCents, 0);

    // Non-QSB company (>= $5M gross receipts) gets $0 payroll offset
    const tyBig = await reqJson(env.baseUrl, 'POST', '/api/tax-years', {
      key: env.keys.cfo,
      body: {
        fiscalYear: 2020,
        jurisdiction: 'US_IRC_41',
        currentYearGrossReceiptsCents: 800000000,
        yearsWithGrossReceipts: 4,
        payrollReconciled: true
      }
    });
    const calcBig = await reqJson(env.baseUrl, 'GET', `/api/tax-years/${tyBig.json.id}/calculate`, { key: env.keys.cfo });
    assert.equal(calcBig.json.credit.qsbPayrollOffset.eligible, false);
    assert.equal(calcBig.json.credit.qsbPayrollOffset.totalPayrollOffsetCents, 0);
  });

  await t.test('12. IRC §174 5-year domestic & 15-year foreign schedules sum cleanly to exact cents', () => {
    const sch = computeSection174Amortization(10000001, 6000005);
    const domSum = sch.domesticSchedule.reduce((s, y) => s + y.deductionCents, 0);
    const fgnSum = sch.foreignSchedule.reduce((s, y) => s + y.deductionCents, 0);
    assert.equal(domSum, 10000001);
    assert.equal(fgnSum, 6000005);
    assert.equal(sch.domesticSchedule.length, 6);
    assert.equal(sch.foreignSchedule.length, 16);
  });

  await t.test('13. Multi-jurisdiction Canada SR&ED (35% + 55% Proxy) & UK Merged RDEC (20% gross)', async () => {
    const tyCa = await reqJson(env.baseUrl, 'POST', '/api/tax-years', {
      key: env.keys.cfo,
      body: { fiscalYear: 2025, jurisdiction: 'CA_SRED', isCcpc: true, payrollReconciled: true }
    });
    assert.equal(tyCa.status, 201);
    const prjCa = await reqJson(env.baseUrl, 'POST', '/api/projects', {
      key: env.keys.eng_lead,
      body: {
        taxYearId: tyCa.json.id,
        code: 'CA-ML',
        name: 'Canadian Acoustic Beamforming Engine',
        fourPartTest: {
          permittedPurpose: true,
          permittedPurposeNarrative: 'Advance real-time multi-microphone acoustic beamforming in noisy factories.',
          eliminationOfUncertainty: true,
          uncertaintyNarrative: 'Uncertain phase-alignment stability under reverberant reflections.',
          processOfExperimentation: true,
          experimentationNarrative: 'Iteratively evaluated 6 adaptive MVDR filter banks in anechoic chambers.',
          technologicalInNature: true,
          technologicalNarrative: 'Digital signal processing and acoustic physics.'
        }
      }
    });
    await reqJson(env.baseUrl, 'POST', '/api/time-allocations', {
      key: env.keys.cfo,
      body: { taxYearId: tyCa.json.id, projectId: prjCa.json.id, employeeName: 'Chloe Tremblay', w2WagesCents: 10000000, allocationBps: 10000 }
    });
    await reqJson(env.baseUrl, 'POST', '/api/expenses', {
      key: env.keys.cfo,
      body: { taxYearId: tyCa.json.id, projectId: prjCa.json.id, category: 'CONTRACTOR', vendorName: 'Montreal DSP Lab', amountCents: 5000000 }
    });
    const calcCa = await reqJson(env.baseUrl, 'GET', `/api/tax-years/${tyCa.json.id}/calculate`, { key: env.keys.cfo });
    // Wages = 10M, Proxy 55% = 5.5M, Contractor 80% of 5M = 4M -> Total Pool = 19.5M -> 35% CCPC = 6,825,000c
    assert.equal(calcCa.json.qre.qualifiedContractorCents, 4000000);
    assert.equal(calcCa.json.credit.proxyOverheadCents, 5500000);
    assert.equal(calcCa.json.credit.netCreditCents, 6825000);

    // UK RDEC
    await reqJson(env.baseUrl, 'POST', '/api/expenses', {
      key: env.keys.cfo,
      body: { taxYearId: 'ty_fy2026_uk', projectId: 'prj_demo_uk', category: 'CLOUD_COMPUTING', vendorName: 'London GPU Cloud', amountCents: 10000000 }
    });
    const calcUk = await reqJson(env.baseUrl, 'GET', '/api/tax-years/ty_fy2026_uk/calculate', { key: env.keys.cfo });
    // Gross 20% = 2,000,000c, net after 25% corp tax = 1,500,000c
    assert.equal(calcUk.json.credit.grossCreditCents, 2000000);
    assert.equal(calcUk.json.credit.netCreditCents, 1500000);
  });

  await t.test('14. Four-Part Test scoring, disqualification & PATCH substantiation upgrade', async () => {
    const partial = await reqJson(env.baseUrl, 'POST', '/api/projects', {
      key: env.keys.eng_lead,
      body: {
        taxYearId: 'ty_fy2026_uk',
        code: 'PART-4PT',
        name: 'Partial Substantiation Prototype',
        fourPartTest: {
          permittedPurpose: true,
          permittedPurposeNarrative: 'New zero-copy serialization engine for high-frequency telemetry streams.',
          eliminationOfUncertainty: false
        }
      }
    });
    assert.equal(partial.status, 201);
    assert.equal(partial.json.evaluation.qualifiedStatus, 'NEEDS_SUBSTANTIATION');
    assert.equal(partial.json.evaluation.fourPartScore, 25);

    const upgraded = await reqJson(env.baseUrl, 'PATCH', `/api/projects/${partial.json.id}/four-part-test`, {
      key: env.keys.eng_lead,
      body: {
        fourPartTest: {
          eliminationOfUncertainty: true,
          uncertaintyNarrative: 'Uncertain if alignment-free framing avoids unaligned bus faults on ARM64.',
          processOfExperimentation: true,
          experimentationNarrative: 'Benchmarked 4 framing layouts across ARM64 and x86_64 test runners.',
          technologicalInNature: true,
          technologicalNarrative: 'Computer architecture and binary serialization engineering.'
        }
      }
    });
    assert.equal(upgraded.status, 200);
    assert.equal(upgraded.json.evaluation.qualifiedStatus, 'QUALIFIED');
    assert.equal(upgraded.json.evaluation.fourPartScore, 100);
  });

  await t.test('15. Employee total allocation > 100% guard (409 ALLOCATION_EXCEEDS_100PCT)', async () => {
    const over = await reqJson(env.baseUrl, 'POST', '/api/time-allocations', {
      key: env.keys.cfo,
      body: {
        taxYearId: 'ty_fy2025',
        projectId: 'prj_demo_compiler',
        employeeId: 'emp_elena',
        employeeName: 'Dr. Elena Vance',
        w2WagesCents: 24000000,
        allocationBps: 2000 // Elena already at 8500 -> 10500 > 10000
      }
    });
    assert.equal(over.status, 409);
    assert.equal(over.json.error, 'ALLOCATION_EXCEEDS_100PCT');
  });

  await t.test('16. Contemporaneous technical evidence SHA-256 & secret/SSN scrubbing', async () => {
    const ev = await reqJson(env.baseUrl, 'POST', '/api/evidence', {
      key: env.keys.eng_lead,
      body: {
        taxYearId: 'ty_fy2026_uk',
        projectId: 'prj_demo_uk',
        evidenceType: 'git_commit_log',
        title: 'Commit 4f99b1: Folding Proof Benchmark',
        sourceRef: 'git://novascale/uk-zkp@4f99b1',
        summary: 'Benchmark run passed with key AKIAIOSFODNN7EXAMPLE and SSN 123-45-6789 scrubbed cleanly.',
        recordedAt: '2026-06-01T10:00:00.000Z'
      }
    });
    assert.equal(ev.status, 201);
    assert.equal(ev.json.contemporaneous, true);
    assert.equal(ev.json.secretsScrubbedCount, 2);
    assert.ok(ev.json.summary.includes('[REDACTED:AWS_ACCESS_KEY]'));
    assert.ok(ev.json.summary.includes('[REDACTED:US_SSN]'));
    assert.equal(ev.json.contentSha256.length, 64);
  });

  await t.test('17. Form 6765 Section G Linter & near-80% cliff advisory', async () => {
    const lint25 = await reqJson(env.baseUrl, 'GET', '/api/tax-years/ty_fy2025/lint', { key: env.keys.cfo });
    assert.equal(lint25.status, 200);
    assert.equal(lint25.json.blockerCount, 0);
    assert.equal(lint25.json.readyForCpaCertification, true);
    assert.ok(lint25.json.findings.some((f) => f.code === 'NEAR_80PCT_SUBSTANTIALLY_ALL_CLIFF'));

    const lintUk = await reqJson(env.baseUrl, 'GET', '/api/tax-years/ty_fy2026_uk/lint', { key: env.keys.cfo });
    assert.ok(lintUk.json.findings.some((f) => f.code === 'PAYROLL_NOT_RECONCILED'));
  });

  await t.test('18. Payroll Form 941 vs W-2 Box 1 reconciliation tolerance check', async () => {
    const bad = await reqJson(env.baseUrl, 'POST', '/api/tax-years/ty_fy2026_uk/reconcile-payroll', {
      key: env.keys.cfo,
      body: { form941TotalCents: 50000000, w2Box1TotalCents: 48000000 }
    });
    assert.equal(bad.status, 409);
    assert.equal(bad.json.error, 'PAYROLL_RECONCILIATION_MISMATCH');

    const ok = await reqJson(env.baseUrl, 'POST', '/api/tax-years/ty_fy2026_uk/reconcile-payroll', {
      key: env.keys.cfo,
      body: { form941TotalCents: 50000000, w2Box1TotalCents: 50000000 }
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.varianceCents, 0);
  });

  await t.test('19. Strict Separation of Duties (SoD) blocks preparer self-certification', async () => {
    // ty_fy2025 was preparedBy cfo@novascale.example -> CFO attempting to self-certify must get 409
    const selfCert = await reqJson(env.baseUrl, 'POST', '/api/tax-years/ty_fy2025/certify', {
      key: env.keys.cfo,
      body: { cpaLicenseNumber: 'SELF-001' }
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.error, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('20. Filing Gate BLOCK -> Dual-Control SoD Waiver (GFWA1) -> Gate ALLOW', async () => {
    // Create un-reconciled tax year so filing gate blocks
    const ty = await reqJson(env.baseUrl, 'POST', '/api/tax-years', {
      key: env.keys.cfo,
      body: { fiscalYear: 2019, jurisdiction: 'US_IRC_41', payrollReconciled: false }
    });
    const blockedGate = await reqJson(env.baseUrl, 'GET', `/api/tax-years/${ty.json.id}/filing-gate`, { key: env.keys.cfo });
    assert.equal(blockedGate.json.decision, 'BLOCK');

    const certBlocked = await reqJson(env.baseUrl, 'POST', `/api/tax-years/${ty.json.id}/certify`, {
      key: env.keys.cpa_reviewer,
      body: { cpaLicenseNumber: 'CPA-999' }
    });
    assert.equal(certBlocked.status, 409);
    assert.equal(certBlocked.json.error, 'FILING_GATE_BLOCKED');

    // Request waiver as eng_lead
    const waiv = await reqJson(env.baseUrl, 'POST', '/api/waivers', {
      key: env.keys.eng_lead,
      body: { taxYearId: ty.json.id, reason: 'Pending amended Form 941 transcript from payroll provider', ttlHours: 48 }
    });
    assert.equal(waiv.status, 201);

    // Self-approval blocked (first elevate? eng_lead lacks approver role -> test with cfo requesting & self-approving)
    const waivCfo = await reqJson(env.baseUrl, 'POST', '/api/waivers', {
      key: env.keys.cfo,
      body: { taxYearId: ty.json.id, reason: 'Temporary CPA filing extension waiver for FY2019', ttlHours: 48 }
    });
    const selfAppr = await reqJson(env.baseUrl, 'POST', `/api/waivers/${waivCfo.json.id}/approve`, { key: env.keys.cfo });
    assert.equal(selfAppr.status, 409);
    assert.equal(selfAppr.json.error, 'SELF_APPROVAL_FORBIDDEN');

    // CPA reviewer approves -> issues GFWA1 -> gate switches to ALLOW
    const appr = await reqJson(env.baseUrl, 'POST', `/api/waivers/${waivCfo.json.id}/approve`, { key: env.keys.cpa_reviewer });
    assert.equal(appr.status, 200);
    assert.equal(appr.json.cert.prefix, 'GFWA1');

    const allowGate = await reqJson(env.baseUrl, 'GET', `/api/tax-years/${ty.json.id}/filing-gate`, { key: env.keys.cfo });
    assert.equal(allowGate.json.decision, 'ALLOW');
    assert.equal(allowGate.json.waiverApplied.id, waivCfo.json.id);

    const jwks = (await reqJson(env.baseUrl, 'GET', '/.well-known/jwks.json')).json;
    assert.equal(verifyWaiverCertificate(appr.json.cert.token, jwks).valid, true);
  });

  let fy2025QreToken = '';
  let fy2025CreditToken = '';

  await t.test('21. CPA Certification locks tax year & issues Ed25519 GFQR1 + GFCR1', async () => {
    const certRes = await reqJson(env.baseUrl, 'POST', '/api/tax-years/ty_fy2025/certify', {
      key: env.keys.cpa_reviewer,
      body: { cpaLicenseNumber: 'CPA-CA-88412', opinionNote: 'Full IRC §41 & Section G audit pass.' }
    });
    assert.equal(certRes.status, 200);
    assert.equal(certRes.json.taxYear.status, 'CERTIFIED_LOCKED');
    assert.equal(certRes.json.qreCert.prefix, 'GFQR1');
    assert.equal(certRes.json.creditCert.prefix, 'GFCR1');
    fy2025QreToken = certRes.json.qreCert.token;
    fy2025CreditToken = certRes.json.creditCert.token;

    // Locked tax year rejects mutations
    const mutateLocked = await reqJson(env.baseUrl, 'POST', '/api/expenses', {
      key: env.keys.cfo,
      body: { taxYearId: 'ty_fy2025', projectId: 'prj_demo_vector', category: 'SUPPLY', vendorName: 'Late Vendor', amountCents: 10000 }
    });
    assert.equal(mutateLocked.status, 409);
    assert.equal(mutateLocked.json.error, 'TAX_YEAR_LOCKED');
  });

  await t.test('22. Offline Ed25519 verification & zero-downtime dual-key JWKS rotation', async () => {
    const rot = await reqJson(env.baseUrl, 'POST', '/api/keys/rotate-signing', { key: env.keys.admin });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwksCount, 2);

    const posture = await reqJson(env.baseUrl, 'POST', '/api/certificates/posture', { key: env.keys.cfo });
    assert.equal(posture.status, 201);
    assert.equal(posture.json.prefix, 'GFPS1');
    assert.equal(posture.json.kid, rot.json.activeKid);

    const jwks = (await reqJson(env.baseUrl, 'GET', '/.well-known/jwks.json')).json;
    // Old key certs (GFQR1, GFCR1) AND rotated new key cert (GFPS1) both verify offline!
    assert.equal(verifyQreCertificate(fy2025QreToken, jwks).valid, true);
    assert.equal(verifyCreditCertificate(fy2025CreditToken, jwks).valid, true);
    assert.equal(verifyPostureCertificate(posture.json.token, jwks).valid, true);

    // Tampered token fails verification
    const tampered = fy2025CreditToken.slice(0, -4) + 'AAAA';
    assert.equal(verifyCertificate(tampered, jwks).valid, false);
  });

  await t.test('23. AES-256-GCM AAD Vault store, decrypt reason guard & KEK rotation', async () => {
    const stored = await reqJson(env.baseUrl, 'POST', '/api/vault/documents', {
      key: env.keys.cfo,
      body: {
        title: 'Apex Contractor MSA & Rights/Risk Clause',
        docType: 'contractor_sow',
        taxYearId: 'ty_fy2025',
        content: 'MSA Section 8.2: NovaScale retains exclusive IP rights and bears full economic risk.',
        legalHold: false
      }
    });
    assert.equal(stored.status, 201);

    const noReason = await reqJson(env.baseUrl, 'POST', `/api/vault/documents/${stored.json.id}/decrypt`, {
      key: env.keys.cfo,
      body: { reason: 'ok' }
    });
    assert.equal(noReason.status, 400);

    const rot = await reqJson(env.baseUrl, 'POST', '/api/vault/rotate-kek', { key: env.keys.admin });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.activeKekId, 'kek-v2');
    assert.ok(rot.json.reEncryptedCount >= 2);

    const dec = await reqJson(env.baseUrl, 'POST', `/api/vault/documents/${stored.json.id}/decrypt`, {
      key: env.keys.cpa_reviewer,
      body: { reason: 'CPA Rights & Risk SOW inspection' }
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.meta.kekId, 'kek-v2');
    assert.ok(dec.json.content.includes('bears full economic risk'));
  });

  await t.test('24. Vault AAD tamper detection, IRC §6001 Legal Hold & permanent crypto-shredding', async () => {
    const docs = (await reqJson(env.baseUrl, 'GET', '/api/vault/documents', { key: env.keys.cfo })).json.documents;
    const heldDoc = docs.find((d) => d.legalHold === true);
    assert.ok(heldDoc);

    // Legal hold blocks shredding
    const blockedShred = await reqJson(env.baseUrl, 'POST', `/api/vault/documents/${heldDoc.id}/shred`, {
      key: env.keys.admin,
      body: { reason: 'Premature cleanup attempt' }
    });
    assert.equal(blockedShred.status, 409);
    assert.equal(blockedShred.json.error, 'LEGAL_HOLD_ACTIVE');

    // Create disposable doc, tamper ciphertext directly in state -> 422 VAULT_TAMPER_DETECTED
    const disp = await reqJson(env.baseUrl, 'POST', '/api/vault/documents', {
      key: env.keys.cfo,
      body: { title: 'Draft Scratchpad', docType: 'cpa_signoff_memo', content: 'Temporary draft notes', legalHold: false }
    });
    const rawDoc = env.app.store.state.vaultDocuments.find((d) => d.id === disp.json.id);
    const savedCt = rawDoc.ciphertext;
    rawDoc.ciphertext = Buffer.from('tampered-bytes').toString('base64');
    const tamperedDec = await reqJson(env.baseUrl, 'POST', `/api/vault/documents/${disp.json.id}/decrypt`, {
      key: env.keys.cfo,
      body: { reason: 'Verify tamper alert' }
    });
    assert.equal(tamperedDec.status, 422);
    assert.equal(tamperedDec.json.error, 'VAULT_TAMPER_DETECTED');
    rawDoc.ciphertext = savedCt;

    // Crypto-shred disposable doc -> 410 on subsequent decrypt
    const shredded = await reqJson(env.baseUrl, 'POST', `/api/vault/documents/${disp.json.id}/shred`, {
      key: env.keys.admin,
      body: { reason: 'Retention expired' }
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.shredded, true);

    const postShred = await reqJson(env.baseUrl, 'POST', `/api/vault/documents/${disp.json.id}/decrypt`, {
      key: env.keys.cfo,
      body: { reason: 'Post-shred attempt' }
    });
    assert.equal(postShred.status, 410);
    assert.equal(postShred.json.error, 'VAULT_DOC_SHREDDED');
  });

  await t.test('25. Zero-Leakage PIN-gated CPA Portal (GFAP1), auditor note & instant JTI revocation', async () => {
    const badPin = await reqJson(env.baseUrl, 'POST', '/api/portal/cpa-fy2025-audit/auth', { body: { pin: '000000' } });
    assert.equal(badPin.status, 401);

    const auth = await reqJson(env.baseUrl, 'POST', '/api/portal/cpa-fy2025-audit/auth', { body: { pin: '20256765' } });
    assert.equal(auth.status, 200);
    assert.ok(auth.json.token.startsWith('GFAP1.'));

    const pData = await reqJson(env.baseUrl, 'GET', '/api/portal/cpa-fy2025-audit/data', { key: auth.json.token });
    assert.equal(pData.status, 200);
    assert.equal(pData.json.portal.fiscalYear, 2025);
    assert.equal(pData.json.qre.totalQreCents, 54900000);
    assert.equal(pData.json.certificates.length, 2);
    // Zero-leakage check: no API keys, no vaultDocuments, no KEKs, no other tax years
    const rawStr = JSON.stringify(pData.json);
    assert.equal(rawStr.includes('gf_adm_'), false);
    assert.equal(rawStr.includes('vaultDocuments'), false);
    assert.equal(rawStr.includes('ty_fy2026_uk'), false);

    const note = await reqJson(env.baseUrl, 'POST', '/api/portal/cpa-fy2025-audit/notes', {
      key: auth.json.token,
      body: { reviewerName: 'Partner CPA', verdict: 'CONCUR', note: 'Concur with IRC §41 ASC 14% study and Form 6765 Section G.' }
    });
    assert.equal(note.status, 201);

    // Instant JTI revocation
    const rev = await reqJson(env.baseUrl, 'POST', '/api/cpa-portals/cpa-fy2025-audit/revoke', {
      key: env.keys.cfo,
      body: { jti: auth.json.jti }
    });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(env.baseUrl, 'GET', '/api/portal/cpa-fy2025-audit/data', { key: auth.json.token });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.error, 'TOKEN_REVOKED');
  });

  await t.test('26. Hardened Protocol-First SSRF validation blocks metadata, mapped IPv6 & numeric IPs', () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('gopher://127.0.0.1:6379').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('http://127.0.0.1:3064/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:169.254.169.254]/latest/meta-data/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:127.0.0.1]/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/hook').code, 'SSRF_NUMERIC_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('http://0x7f000001/hook').code, 'SSRF_NUMERIC_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('http://0177.0.0.1/hook').code, 'SSRF_OCTAL_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('https://user:pass@hooks.example.com/in').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.example.com/grantforge').ok, true);
  });

  await t.test('27. Live local dual-secret HMAC webhook delivery, rotation & replay', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          headers: req.headers,
          rawBody: Buffer.concat(chunks).toString('utf8')
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
    const hookUrl = `http://127.0.0.1:${receiver.address().port}/hook`;
    t.after(() => new Promise((r) => receiver.close(r)));

    const reg = await reqJson(env.baseUrl, 'POST', '/api/webhooks', {
      key: env.keys.admin,
      body: { name: 'ERP Tax Sync', url: hookUrl, events: ['radar.swept'] }
    });
    assert.equal(reg.status, 201);
    const oldSecret = reg.json.secret;

    const rot = await reqJson(env.baseUrl, 'POST', `/api/webhooks/${reg.json.id}/rotate`, { key: env.keys.admin });
    assert.equal(rot.status, 200);
    const newSecret = rot.json.secret;

    await reqJson(env.baseUrl, 'POST', '/api/radar/sweep', { key: env.keys.cfo, body: {} });
    await new Promise((r) => setTimeout(r, 150));

    assert.ok(received.length >= 1);
    const last = received[received.length - 1];
    // Both rotated new secret and previous grace-window secret validate cleanly!
    assert.equal(
      verifyWebhookSignature({
        rawBody: last.rawBody,
        timestamp: last.headers['x-grantforge-timestamp'],
        signatureHeader: last.headers['x-grantforge-signature'],
        secret: newSecret
      }).valid,
      true
    );
    assert.equal(
      verifyWebhookSignature({
        rawBody: last.rawBody,
        timestamp: last.headers['x-grantforge-timestamp'],
        signatureHeader: last.headers['x-grantforge-signature'],
        secret: oldSecret
      }).valid,
      true
    );

    const hooksState = (await reqJson(env.baseUrl, 'GET', '/api/webhooks', { key: env.keys.admin })).json;
    const delId = hooksState.deliveries[hooksState.deliveries.length - 1].id;
    const replayed = await reqJson(env.baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, { key: env.keys.admin });
    assert.equal(replayed.status, 200);
    assert.equal(replayed.json.status, 'delivered');
  });

  await t.test('28. Live SSE event stream (/api/events) receives real-time broadcasts', async () => {
    const controller = new AbortController();
    const sseRes = await fetch(`${env.baseUrl}/api/events`, {
      headers: { Authorization: `Bearer ${env.keys.cfo}` },
      signal: controller.signal
    });
    assert.equal(sseRes.status, 200);
    const reader = sseRes.body.getReader();
    const firstChunk = await reader.read();
    const firstText = Buffer.from(firstChunk.value).toString('utf8');
    assert.ok(firstText.includes('event: connected'));

    await reqJson(env.baseUrl, 'POST', '/api/radar/sweep', { key: env.keys.cfo, body: {} });
    const nextChunk = await reader.read();
    const nextText = Buffer.from(nextChunk.value).toString('utf8');
    assert.ok(nextText.includes('event: radar.swept'));
    controller.abort();
  });

  await t.test('29. Idempotency-Key replay & Prototype Pollution protection', async () => {
    const idem = 'idem-grant-test-001';
    const r1 = await reqJson(env.baseUrl, 'POST', '/api/evidence', {
      key: env.keys.eng_lead,
      headers: { 'Idempotency-Key': idem },
      body: {
        taxYearId: 'ty_fy2026_uk',
        projectId: 'prj_demo_uk',
        evidenceType: 'design_spec',
        title: 'Idempotent Spec',
        summary: 'Deterministic design specification for recursive folding proof circuits.'
      }
    });
    const r2 = await reqJson(env.baseUrl, 'POST', '/api/evidence', {
      key: env.keys.eng_lead,
      headers: { 'Idempotency-Key': idem },
      body: {
        taxYearId: 'ty_fy2026_uk',
        projectId: 'prj_demo_uk',
        evidenceType: 'design_spec',
        title: 'Idempotent Spec',
        summary: 'Deterministic design specification for recursive folding proof circuits.'
      }
    });
    assert.equal(r1.status, 201);
    assert.equal(r2.status, 201);
    assert.equal(r2.headers.get('x-idempotent-replay'), 'true');
    assert.equal(r1.json.id, r2.json.id);

    const poll = await reqJson(env.baseUrl, 'POST', '/api/tax-years', {
      key: env.keys.cfo,
      body: '{"__proto__":{"polluted":true},"fiscalYear":2030}'
    });
    assert.equal(poll.status, 400);
    assert.equal(poll.json.error, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('30. Workspace Global Freeze overrides waivers and blocks filing gate', async () => {
    const fOn = await reqJson(env.baseUrl, 'POST', '/api/workspace/freeze', {
      key: env.keys.cfo,
      body: { frozen: true, reason: 'IRS IDR examination hold' }
    });
    assert.equal(fOn.status, 200);
    const gate = await reqJson(env.baseUrl, 'GET', '/api/tax-years/ty_fy2025/filing-gate', { key: env.keys.cfo });
    assert.equal(gate.json.decision, 'BLOCK');
    assert.ok(gate.json.blockers.some((b) => b.code === 'GLOBAL_FILING_FREEZE'));

    await reqJson(env.baseUrl, 'POST', '/api/workspace/freeze', { key: env.keys.cfo, body: { frozen: false } });
    const gateClear = await reqJson(env.baseUrl, 'GET', '/api/tax-years/ty_fy2025/filing-gate', { key: env.keys.cfo });
    assert.equal(gateClear.json.decision, 'ALLOW');
  });

  await t.test('31. Raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) & formula-safe CSV exports', async () => {
    // Add formula-injection vendor name in UK tax year
    await reqJson(env.baseUrl, 'POST', '/api/expenses', {
      key: env.keys.cfo,
      body: { taxYearId: 'ty_fy2026_uk', projectId: 'prj_demo_uk', category: 'SUPPLY', vendorName: '=CMD|calc', amountCents: 50000 }
    });
    const routes = [
      '/api/exports/tax-years/ty_fy2026_uk/qre.csv',
      '/api/exports/tax-years/ty_fy2025/section-g.csv',
      '/api/exports/grants.csv',
      '/api/exports/audit-log.csv'
    ];
    for (const route of routes) {
      const res = await fetch(`${env.baseUrl}${route}`, { headers: { Authorization: `Bearer ${env.keys.cfo}` } });
      assert.equal(res.status, 200);
      const raw = Buffer.from(await res.arrayBuffer());
      assert.equal(raw[0], 0xef);
      assert.equal(raw[1], 0xbb);
      assert.equal(raw[2], 0xbf);
      if (route.includes('qre.csv')) {
        const text = raw.toString('utf8');
        assert.ok(text.includes("'=CMD|calc"));
      }
    }
  });

  await t.test('32. Form 6765 Preview JSON, XSS-escaped A4 Audit Dossier HTML & Prometheus /metrics', async () => {
    const f6765 = await reqJson(env.baseUrl, 'GET', '/api/exports/tax-years/ty_fy2025/form-6765.json', { key: env.keys.cfo });
    assert.equal(f6765.status, 200);
    assert.equal(f6765.json.form, 'IRS_FORM_6765_PREVIEW');
    assert.equal(f6765.json.sectionF_qualifiedResearchExpenses.line48_totalQreCents, 54900000);
    assert.equal(f6765.json.sectionG_businessComponentInformation.compliant, true);

    // Inject XSS attempt into UK project name and verify escaping in A4 HTML
    await reqJson(env.baseUrl, 'POST', '/api/projects', {
      key: env.keys.eng_lead,
      body: { taxYearId: 'ty_fy2026_uk', code: 'XSS-CHK', name: '<script>alert(1)</script> SafeName' }
    });
    const html = await reqJson(env.baseUrl, 'GET', '/api/exports/tax-years/ty_fy2026_uk/audit-dossier.html', { key: env.keys.cfo });
    assert.equal(html.status, 200);
    assert.equal(html.text.includes('<script>alert(1)</script>'), false);
    assert.ok(html.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    const met = await reqJson(env.baseUrl, 'GET', '/metrics');
    assert.equal(met.status, 200);
    assert.ok(met.text.includes('grantforge_tax_year_qre_cents{fiscal_year="2025",jurisdiction="US_IRC_41"} 54900000'));
  });

  await t.test('33. Tamper-evident SHA-256 audit log chain detects mutation', () => {
    const intact = verifyAuditChain(env.app.store.state.auditLog);
    assert.equal(intact.valid, true);
    assert.ok(intact.totalEntries > 15);

    const copy = env.app.store.state.auditLog.map((e) => Object.assign({}, e));
    copy[2].action = 'tampered.action';
    const broken = verifyAuditChain(copy);
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAtSeq, copy[2].seq);
  });

  await t.test('34. Official SDK & Express middlewares (requireGrantComplianceGate 451 & webhook verify)', async () => {
    const sdk = new GrantForgeClient({ baseUrl: env.baseUrl, apiKey: env.keys.cfo });
    const calc = await sdk.calculateTaxYear('ty_fy2025');
    assert.equal(calc.qre.totalQreCents, 54900000);

    // Gate middleware allows ty_fy2025
    const mwAllow = requireGrantComplianceGate({ baseUrl: env.baseUrl, apiKey: env.keys.cfo, taxYearId: 'ty_fy2025' });
    let nextCalled = false;
    const reqAllow = {};
    const resMock = {
      statusCode: 200,
      payload: null,
      status(c) { this.statusCode = c; return this; },
      json(p) { this.payload = p; return this; }
    };
    await mwAllow(reqAllow, resMock, () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(reqAllow.grantForgeGate.decision, 'ALLOW');

    // Freeze workspace -> middleware blocks with HTTP 451
    await reqJson(env.baseUrl, 'POST', '/api/workspace/freeze', { key: env.keys.cfo, body: { frozen: true, reason: 'MW test' } });
    let blockedNext = false;
    await mwAllow({}, resMock, () => { blockedNext = true; });
    assert.equal(blockedNext, false);
    assert.equal(resMock.statusCode, 451);
    assert.equal(resMock.payload.error, 'GRANT_COMPLIANCE_GATE_BLOCKED');
    await reqJson(env.baseUrl, 'POST', '/api/workspace/freeze', { key: env.keys.cfo, body: { frozen: false } });

    // Webhook middleware rejects invalid signature with 401
    const whMw = grantForgeWebhookMiddleware({ secret: 'whsec_test' });
    const whRes = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(p) { this.payload = p; return this; } };
    let whNext = false;
    whMw({ headers: { 'x-grantforge-timestamp': String(Math.floor(Date.now() / 1000)), 'x-grantforge-signature': 'v1=bad' }, body: '{}' }, whRes, () => { whNext = true; });
    assert.equal(whNext, false);
    assert.equal(whRes.statusCode, 401);
  });

  await t.test('35. Official Async CLI (status, calculate, filing-gate exit 0/2, verify-cert)', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'grantforge.js');

    const st = await execFileAsync(process.execPath, [cliPath, 'status', '--url', env.baseUrl, '--key', env.keys.cfo]);
    assert.equal(JSON.parse(st.stdout).health.service, 'grantforge');

    const gateOk = await execFileAsync(process.execPath, [cliPath, 'filing-gate', 'ty_fy2025', '--url', env.baseUrl, '--key', env.keys.cfo]);
    assert.equal(JSON.parse(gateOk.stdout).decision, 'ALLOW');

    // Freeze -> CLI filing-gate exits with code 2
    await reqJson(env.baseUrl, 'POST', '/api/workspace/freeze', { key: env.keys.cfo, body: { frozen: true, reason: 'CLI exit 2 test' } });
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [cliPath, 'filing-gate', 'ty_fy2025', '--url', env.baseUrl, '--key', env.keys.cfo]);
    } catch (err) {
      exitCode = err.code;
      assert.equal(JSON.parse(err.stdout).decision, 'BLOCK');
    }
    assert.equal(exitCode, 2);
    await reqJson(env.baseUrl, 'POST', '/api/workspace/freeze', { key: env.keys.cfo, body: { frozen: false } });

    const verOk = await execFileAsync(process.execPath, [cliPath, 'verify-cert', fy2025CreditToken, '--url', env.baseUrl]);
    assert.equal(JSON.parse(verOk.stdout).valid, true);
  });

  await t.test('36. Strict CSP hygiene & 100% UI-to-API route parity', async () => {
    const rootRes = await fetch(`${env.baseUrl}/`);
    assert.equal(rootRes.status, 200);
    const csp = rootRes.headers.get('content-security-policy');
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(csp.includes("style-src 'self'"));

    const pubDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(pubDir, htmlFile), 'utf8');
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(content), false, `${htmlFile} must not contain inline <script>`);
      assert.equal(/\bon[a-z]+\s*=/i.test(content), false, `${htmlFile} must not contain inline event handlers`);
      assert.equal(/\sstyle\s*=/i.test(content), false, `${htmlFile} must not contain inline style attributes`);
    }

    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(pubDir, jsFile), 'utf8');
      assert.equal(/\binnerHTML\b/.test(content), false, `${jsFile} must not use innerHTML`);
    }

    // Verify every /api/... route referenced in public JS bundles exists in src/server.js
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiRefs = new Set();
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(pubDir, f), 'utf8');
      const matches = src.matchAll(/['"`](\/api\/[a-zA-Z0-9_${}().\-/?=&]+)['"`]/g);
      for (const m of matches) {
        const cleaned = m[1].split('?')[0].replace(/\$\{[^}]+\}/g, ':param');
        apiRefs.add(cleaned);
      }
    }
    assert.ok(apiRefs.size >= 15);
    for (const ref of apiRefs) {
      const literalParts = ref.split(':param').filter(Boolean);
      for (const part of literalParts) {
        const escaped = part.replace(/[/.]/g, (ch) => '\\' + ch);
        const present = serverSrc.includes(part) || serverSrc.includes(escaped);
        assert.equal(present, true, `UI API route segment "${part}" from "${ref}" missing in src/server.js`);
      }
    }
  });
});
