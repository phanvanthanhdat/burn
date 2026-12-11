'use strict';

const { createApiKey, hashPin, genId, nowIso } = require('./security');
const { createCompPlan, createRep, acknowledgePlan, ingestDeal } = require('./commission-engine');
const { createAsc606ScheduleForDeal, postMonthlyAmortization, generatePayrollRun } = require('./accounting-engine');
const { approveAndLockPayrollRun } = require('./governance-engine');
const { storeVaultDocument } = require('./vault-engine');

function seedDemoData(state) {
  if (state.apiKeys.length > 0 || state.plans.length > 0) {
    return { seeded: false, keys: {} };
  }

  const adminKey = createApiKey(state, { name: 'Workspace Admin', role: 'admin', actorEmail: 'admin@novacloud.io' });
  const cfoKey = createApiKey(state, { name: 'CFO Approver', role: 'cfo', actorEmail: 'cfo@novacloud.io' });
  const revopsKey = createApiKey(state, { name: 'RevOps Lead', role: 'revops', actorEmail: 'revops@novacloud.io' });
  const mgrKey = createApiKey(state, { name: 'VP Sales Manager', role: 'sales_mgr', actorEmail: 'vp.sales@novacloud.io' });
  const obsKey = createApiKey(state, { name: 'External Auditor', role: 'observer', actorEmail: 'audit@bigfour.example' });

  const adminActor = { email: 'admin@novacloud.io', role: 'admin' };
  const revopsActor = { email: 'revops@novacloud.io', role: 'revops' };
  const cfoActor = { email: 'cfo@novacloud.io', role: 'cfo' };

  // 1. VP Sales Manager Plan (2% manager override on team bookings)
  const vpPlan = createCompPlan(state, {
    name: 'VP Sales Override Plan FY2026',
    code: 'VP-OVR-2026',
    model: 'flat_rate',
    quotaCadence: 'monthly',
    baseRateBps: 200,
    managerOverrideBps: 200,
    clawbackWindowDays: 90,
    amortizationMonths: 36,
    drawType: 'none'
  }, adminActor);

  // 2. Enterprise AE Marginal Accelerator Plan
  const entAePlan = createCompPlan(state, {
    name: 'Enterprise AE Marginal Accelerator FY2026',
    code: 'ENT-AE-2026',
    model: 'marginal_tiered',
    quotaCadence: 'monthly',
    tiers: [
      { label: 'Base (0-100%)', minAttainmentBps: 0, maxAttainmentBps: 10000, rateBps: 1000 },
      { label: 'Tier 1 Accelerator (100-150%)', minAttainmentBps: 10000, maxAttainmentBps: 15000, rateBps: 1500 },
      { label: 'Super Accelerator (150%+)', minAttainmentBps: 15000, maxAttainmentBps: null, rateBps: 2000 }
    ],
    multiYearMinMonths: 24,
    multiYearKickerBps: 200,
    spiffNewLogoCents: 150000,
    clawbackWindowDays: 90,
    amortizationMonths: 36,
    drawType: 'none'
  }, adminActor);

  // 3. Ramping Mid-Market AE Plan with Recoverable Draw
  const mmAePlan = createCompPlan(state, {
    name: 'Mid-Market AE Ramp & Recoverable Draw FY2026',
    code: 'MM-AE-RAMP-2026',
    model: 'marginal_tiered',
    quotaCadence: 'monthly',
    tiers: [
      { label: 'Base (0-100%)', minAttainmentBps: 0, maxAttainmentBps: 10000, rateBps: 800 },
      { label: 'Accelerator (100%+)', minAttainmentBps: 10000, maxAttainmentBps: null, rateBps: 1200 }
    ],
    multiYearMinMonths: 24,
    multiYearKickerBps: 100,
    spiffNewLogoCents: 50000,
    clawbackWindowDays: 90,
    amortizationMonths: 24,
    drawType: 'recoverable',
    drawMonthlyCents: 400000,
    drawMonths: 3
  }, adminActor);

  // 4. Solutions Engineer Overlay Plan
  const sePlan = createCompPlan(state, {
    name: 'Solutions Engineer Technical Overlay FY2026',
    code: 'SE-OVL-2026',
    model: 'flat_rate',
    quotaCadence: 'monthly',
    baseRateBps: 250,
    clawbackWindowDays: 90,
    amortizationMonths: 36,
    drawType: 'none'
  }, adminActor);

  const vpRep = createRep(state, {
    fullName: 'Elena Rostova',
    email: 'elena.rostova@novacloud.io',
    roleTitle: 'VP of Sales',
    territory: 'Global',
    planId: vpPlan.id,
    baseSalaryCents: 22000000,
    variableOteCents: 18000000,
    periodQuotaCents: 40000000
  }, adminActor);

  const mayaRep = createRep(state, {
    fullName: 'Maya Chen',
    email: 'maya.chen@novacloud.io',
    roleTitle: 'Senior Enterprise AE',
    territory: 'US-West Enterprise',
    planId: entAePlan.id,
    managerRepId: vpRep.id,
    baseSalaryCents: 14000000,
    variableOteCents: 14000000,
    periodQuotaCents: 10000000
  }, adminActor);

  const liamRep = createRep(state, {
    fullName: 'Liam O\'Connor',
    email: 'liam.oconnor@novacloud.io',
    roleTitle: 'Mid-Market AE (Ramping)',
    territory: 'US-East Commercial',
    planId: mmAePlan.id,
    managerRepId: vpRep.id,
    baseSalaryCents: 9500000,
    variableOteCents: 9500000,
    periodQuotaCents: 6000000,
    rampMonthIndex: 0
  }, adminActor);

  const devonRep = createRep(state, {
    fullName: 'Devon Brooks',
    email: 'devon.brooks@novacloud.io',
    roleTitle: 'Principal Solutions Engineer',
    territory: 'Global Enterprise',
    planId: sePlan.id,
    baseSalaryCents: 16000000,
    variableOteCents: 4500000,
    periodQuotaCents: 20000000
  }, adminActor);

  const repKey = createApiKey(state, {
    name: 'Maya Chen Rep Key',
    role: 'rep',
    actorEmail: mayaRep.email,
    scopedRepId: mayaRep.id
  });

  // Acknowledge active plans for all 4 reps
  acknowledgePlan(state, { repId: vpRep.id, planId: vpPlan.id }, { email: vpRep.email, role: 'sales_mgr' });
  acknowledgePlan(state, { repId: mayaRep.id, planId: entAePlan.id }, { email: mayaRep.email, role: 'rep' });
  acknowledgePlan(state, { repId: liamRep.id, planId: mmAePlan.id }, { email: liamRep.email, role: 'rep' });
  acknowledgePlan(state, { repId: devonRep.id, planId: sePlan.id }, { email: devonRep.email, role: 'rep' });

  // Closed-Won Deals in 2026-11 (prior closed month)
  const d1 = ingestDeal(state, {
    idempotencyKey: 'seed-deal-2026-11-01',
    customerName: 'Apex Financial Corp',
    period: '2026-11',
    closeDate: '2026-11-12',
    acvCents: 12000000,
    termMonths: 24,
    isNewLogo: true,
    splits: [
      { repId: mayaRep.id, splitBps: 10000, role: 'primary' },
      { repId: devonRep.id, splitBps: 10000, role: 'overlay' }
    ]
  }, revopsActor);
  createAsc606ScheduleForDeal(state, d1.deal, revopsActor);

  const d2 = ingestDeal(state, {
    idempotencyKey: 'seed-deal-2026-11-02',
    customerName: 'Beacon Health Systems',
    period: '2026-11',
    closeDate: '2026-11-22',
    acvCents: 2000000,
    termMonths: 12,
    isNewLogo: true,
    splits: [{ repId: liamRep.id, splitBps: 10000, role: 'primary' }]
  }, revopsActor);
  createAsc606ScheduleForDeal(state, d2.deal, revopsActor);

  postMonthlyAmortization(state, '2026-11', cfoActor);

  // Generate and dual-control lock 2026-11 payroll
  const novPayroll = generatePayrollRun(state, { period: '2026-11', applyDraws: true }, revopsActor);
  approveAndLockPayrollRun(state, novPayroll.run.id, cfoActor);

  // Active month 2026-12 deal
  const d3 = ingestDeal(state, {
    idempotencyKey: 'seed-deal-2026-12-01',
    customerName: 'Meridian Logistics Group',
    period: '2026-12',
    closeDate: '2026-12-04',
    acvCents: 8000000,
    termMonths: 24,
    isNewLogo: true,
    splits: [
      { repId: mayaRep.id, splitBps: 7500, role: 'primary' },
      { repId: liamRep.id, splitBps: 2500, role: 'primary' },
      { repId: devonRep.id, splitBps: 10000, role: 'overlay' }
    ]
  }, revopsActor);
  createAsc606ScheduleForDeal(state, d3.deal, revopsActor);

  // Demo Zero-Leakage Stakeholder/Rep Portal
  state.repPortals.push({
    id: genId('prt'),
    slug: 'maya-chen-comp',
    repId: mayaRep.id,
    repName: mayaRep.fullName,
    repEmail: mayaRep.email,
    pinHash: hashPin('620606'),
    active: true,
    createdAt: nowIso()
  });

  // Demo Encrypted Comp Plan Vault Document
  storeVaultDocument(state, {
    title: 'FY2026 Enterprise AE Signed Compensation Plan — Maya Chen',
    docType: 'signed_plan_ack',
    repId: mayaRep.id,
    period: '2026-12',
    legalHold: true,
    legalHoldReason: 'FY2026 SOX / ASC 606 Audit Retention',
    content: 'FY2026 Enterprise AE Plan: 10% base (0-100%), 15% tier-1 (100-150%), 20% super accelerator (150%+), +2% multi-year kicker >=24m, $1,500 new-logo SPIFF, 90-day clawback.'
  }, adminActor);

  return {
    seeded: true,
    keys: {
      admin: adminKey.rawKey,
      cfo: cfoKey.rawKey,
      revops: revopsKey.rawKey,
      sales_mgr: mgrKey.rawKey,
      rep: repKey.rawKey,
      observer: obsKey.rawKey
    },
    reps: {
      vp: vpRep.id,
      maya: mayaRep.id,
      liam: liamRep.id,
      devon: devonRep.id
    },
    plans: {
      vp: vpPlan.id,
      entAe: entAePlan.id,
      mmAe: mmAePlan.id,
      se: sePlan.id
    }
  };
}

module.exports = { seedDemoData };
