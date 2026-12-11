'use strict';

const crypto = require('node:crypto');
const {
  randomId,
  generateEd25519Keypair,
  generateApiKey,
  appendAudit
} = require('./security');
const {
  createRoleRate,
  createRetainer,
  closePeriodAndRollover
} = require('./retainer-engine');
const { logTimeEntry } = require('./ledger-engine');
const { createOverageRequest, decideOverageRequest } = require('./overage-engine');

function createInitialState(options = {}) {
  const workspaceId = 'ws_northstar_studio';
  const adminKey = generateApiKey('admin');
  const defaultAdminRaw = options.adminApiKey || adminKey.raw;
  const adminRecord = {
    id: 'key_admin_boot',
    name: 'Primary Agency Admin Key',
    role: 'admin',
    prefix: defaultAdminRaw.slice(0, 15),
    hash: crypto.createHash('sha256').update(defaultAdminRaw).digest('hex'),
    scopedRetainerIds: [],
    active: true,
    createdAt: new Date().toISOString()
  };

  const edKey = generateEd25519Keypair('rfk_primary_01');

  const state = {
    schemaVersion: 1,
    workspace: {
      id: workspaceId,
      name: 'Northstar Digital Studio',
      slug: 'northstar-studio',
      currency: 'USD',
      tokenSecret: options.tokenSecret || crypto.randomBytes(32).toString('hex'),
      allowLoopbackWebhooks: Boolean(options.allowLoopbackWebhooks),
      createdAt: new Date().toISOString()
    },
    apiKeys: [adminRecord],
    signingKeys: [edKey],
    revokedJtis: [],
    roleRates: [],
    teamMembers: [
      { id: 'mem_elena', name: 'Elena Rostova', email: 'elena@northstar.studio', defaultRoleId: 'role_arch', weeklyCapacityMinutes: 2400 },
      { id: 'mem_marcus', name: 'Marcus Chen', email: 'marcus@northstar.studio', defaultRoleId: 'role_sr_eng', weeklyCapacityMinutes: 2400 },
      { id: 'mem_priya', name: 'Priya Nair', email: 'priya@northstar.studio', defaultRoleId: 'role_design', weeklyCapacityMinutes: 2400 },
      { id: 'mem_liam', name: 'Liam O\'Connor', email: 'liam@northstar.studio', defaultRoleId: 'role_qa', weeklyCapacityMinutes: 2400 }
    ],
    retainers: [],
    periods: [],
    timeEntries: [],
    activeTimers: [],
    overageRequests: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
    bootstrapAdminKey: options.exposeBootstrapKey !== false ? defaultAdminRaw : null
  };

  createRoleRate(state, { id: 'role_arch', name: 'Principal Architect', billableRateCentsPerHour: 22000, internalCostCentsPerHour: 9500 });
  createRoleRate(state, { id: 'role_sr_eng', name: 'Senior Engineer', billableRateCentsPerHour: 17500, internalCostCentsPerHour: 7200 });
  createRoleRate(state, { id: 'role_design', name: 'Lead Product Designer', billableRateCentsPerHour: 15500, internalCostCentsPerHour: 6400 });
  createRoleRate(state, { id: 'role_qa', name: 'QA & DevOps Specialist', billableRateCentsPerHour: 13500, internalCostCentsPerHour: 5600 });

  const now = new Date();
  const prevMonthStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1, 0, 0, 0, 0)).toISOString();
  const curMonthStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1, 0, 0, 0, 0)).toISOString();

  // Retainer 1: Acme FinTech (40h/mo, $7,200/mo, capped 10h rollover, require_preapproval, PIN 4829)
  const acme = createRetainer(state, {
    id: 'ret_acme_platform',
    slug: 'acme-fintech-platform',
    clientName: 'Acme FinTech',
    clientEmail: 'vp-eng@acmefintech.io',
    name: 'Platform Engineering Retainer',
    currency: 'USD',
    monthlyMinutes: 2400, // 40h
    monthlyFeeCents: 720000, // $7,200
    overageRateCentsPerHour: 19500, // $195/hr
    rolloverMode: 'capped',
    rolloverCapMinutes: 600, // max 10h rollover
    rolloverExpiryPeriods: 1,
    overagePolicy: 'require_preapproval',
    watermarks: [75, 90, 100],
    portalPin: '4829',
    internalAccountNotes: 'INTERNAL: High-margin flagship account; watch Q4 payment migration scope creep.',
    periodStartDate: prevMonthStart
  }, { nowIso: prevMonthStart });

  // Log 34h in prior month -> 6h rolls over into current month
  logTimeEntry(state, {
    retainerId: acme.retainer.id,
    periodId: acme.period.id,
    memberId: 'mem_elena',
    roleId: 'role_arch',
    taskCategory: 'engineering',
    durationMinutes: 1200, // 20h
    workDate: prevMonthStart.slice(0, 10),
    description: 'Core ledger microservice architecture & failover benchmarking',
    internalNote: 'INTERNAL: Client infra team needed extra guidance on connection pooling.'
  }, { actor: 'seed', actorRole: 'admin', nowIso: prevMonthStart });

  logTimeEntry(state, {
    retainerId: acme.retainer.id,
    periodId: acme.period.id,
    memberId: 'mem_marcus',
    roleId: 'role_sr_eng',
    taskCategory: 'engineering',
    durationMinutes: 840, // 14h
    workDate: prevMonthStart.slice(0, 10),
    description: 'Webhook idempotency hardening & automated regression suite',
    internalNote: 'INTERNAL: Reusable pattern for other agency clients.'
  }, { actor: 'seed', actorRole: 'admin', nowIso: prevMonthStart });

  // Close prior month -> creates RFMSC1 certificate and carries 6h (360m) into current month
  const acmeClosed = closePeriodAndRollover(state, acme.retainer.id, {
    actor: 'seed',
    nowIso: curMonthStart,
    nextStartDate: curMonthStart
  });

  // Current month entries on Acme (total capacity = 40h + 6h rollover = 46h = 2760m)
  // Log 39h (2340m) billable + 2h non-billable internal sync
  logTimeEntry(state, {
    retainerId: acme.retainer.id,
    periodId: acmeClosed.nextPeriod.id,
    memberId: 'mem_elena',
    roleId: 'role_arch',
    taskCategory: 'strategy',
    durationMinutes: 600, // 10h
    workDate: curMonthStart.slice(0, 10),
    description: 'ISO 20022 settlement gateway schema design & compliance review',
    internalNote: 'INTERNAL: Keep margin above 55% on this sprint.'
  }, { actor: 'seed', actorRole: 'admin' });

  logTimeEntry(state, {
    retainerId: acme.retainer.id,
    periodId: acmeClosed.nextPeriod.id,
    memberId: 'mem_marcus',
    roleId: 'role_sr_eng',
    taskCategory: 'engineering',
    durationMinutes: 1140, // 19h
    workDate: curMonthStart.slice(0, 10),
    description: 'Settlement worker queue implementation & zero-downtime migration script',
    internalNote: 'INTERNAL: Reused QueueForge template internally.'
  }, { actor: 'seed', actorRole: 'admin' });

  logTimeEntry(state, {
    retainerId: acme.retainer.id,
    periodId: acmeClosed.nextPeriod.id,
    memberId: 'mem_liam',
    roleId: 'role_qa',
    taskCategory: 'qa',
    durationMinutes: 600, // 10h
    workDate: curMonthStart.slice(0, 10),
    description: 'Load testing & chaos resilience verification in staging',
    internalNote: 'INTERNAL: Found minor memory leak in client legacy worker.'
  }, { actor: 'seed', actorRole: 'admin' });

  logTimeEntry(state, {
    retainerId: acme.retainer.id,
    periodId: acmeClosed.nextPeriod.id,
    memberId: 'mem_marcus',
    roleId: 'role_sr_eng',
    billable: false,
    taskCategory: 'meetings',
    durationMinutes: 120, // 2h internal unbilled alignment
    workDate: curMonthStart.slice(0, 10),
    description: 'Internal architecture handoff & QA triage sync',
    internalNote: 'INTERNAL: Non-billable agency overhead.'
  }, { actor: 'seed', actorRole: 'admin' });

  // Approved 5h overage buffer on Acme with Ed25519 RFOAC1 certificate
  const acmeOvr = createOverageRequest(state, {
    retainerId: acme.retainer.id,
    periodId: acmeClosed.nextPeriod.id,
    requestedMinutes: 300, // 5h
    rateCentsPerHour: 19500,
    reason: 'Emergency PCI-DSS audit remediation sprint',
    scopeSummary: 'Add automated key rotation telemetry and redact legacy webhook logs before auditor review.',
    internalNote: 'INTERNAL: Urgent compliance deadline — client verbally pre-confirmed.'
  }, { actor: 'seed' });

  decideOverageRequest(state, acmeOvr.request.id, 'approve', {
    signerName: 'Sarah Jenkins',
    signerEmail: 'vp-eng@acmefintech.io',
    poNumber: 'PO-2026-8841',
    consentAccepted: true
  });

  // Retainer 2: Veloce Commerce (25h/mo, $4,250/mo, hard_stop, ~92% burned, pending overage request)
  const veloce = createRetainer(state, {
    id: 'ret_veloce_growth',
    slug: 'veloce-commerce-ux',
    clientName: 'Veloce Commerce',
    clientEmail: 'head-product@velocecommerce.com',
    name: 'Growth & UX Optimization Retainer',
    currency: 'USD',
    monthlyMinutes: 1500, // 25h
    monthlyFeeCents: 425000, // $4,250
    overageRateCentsPerHour: 18500,
    rolloverMode: 'capped',
    rolloverCapMinutes: 300, // 5h
    rolloverExpiryPeriods: 1,
    overagePolicy: 'hard_stop',
    watermarks: [75, 90, 100],
    internalAccountNotes: 'INTERNAL: Strict CFO budget cap — never exceed hours without signed RFOAC1 approval.',
    periodStartDate: curMonthStart
  }, { nowIso: curMonthStart });

  logTimeEntry(state, {
    retainerId: veloce.retainer.id,
    periodId: veloce.period.id,
    memberId: 'mem_priya',
    roleId: 'role_design',
    taskCategory: 'design',
    durationMinutes: 900, // 15h
    workDate: curMonthStart.slice(0, 10),
    description: 'Checkout conversion redesign, mobile sticky cart & Figma design system updates',
    internalNote: 'INTERNAL: Client requested 3 extra rounds of hero variants.'
  }, { actor: 'seed', actorRole: 'admin' });

  logTimeEntry(state, {
    retainerId: veloce.retainer.id,
    periodId: veloce.period.id,
    memberId: 'mem_marcus',
    roleId: 'role_sr_eng',
    taskCategory: 'engineering',
    durationMinutes: 480, // 8h (total 23h / 25h = 92%)
    workDate: curMonthStart.slice(0, 10),
    description: 'Headless storefront checkout A/B instrumentation & speed optimizations',
    internalNote: 'INTERNAL: 2h remaining before hard stop.'
  }, { actor: 'seed', actorRole: 'admin' });

  createOverageRequest(state, {
    retainerId: veloce.retainer.id,
    periodId: veloce.period.id,
    requestedMinutes: 360, // 6h
    rateCentsPerHour: 18500,
    reason: 'Black Friday flash-sale landing page & checkout stress test',
    scopeSummary: 'Build promotional bundle selector and run 5x peak traffic checkout verification.',
    internalNote: 'INTERNAL: Pending VP Product click-to-approve.'
  }, { actor: 'seed' });

  // Retainer 3: Helios BioLabs (15h/mo, $3,750/mo, auto_bill, no rollover, low burn -> under-utilization watch)
  const helios = createRetainer(state, {
    id: 'ret_helios_cto',
    slug: 'helios-biolabs-cto',
    clientName: 'Helios BioLabs',
    clientEmail: 'ceo@heliosbiolabs.com',
    name: 'Fractional CTO Advisory',
    currency: 'USD',
    monthlyMinutes: 900, // 15h
    monthlyFeeCents: 375000, // $3,750
    overageRateCentsPerHour: 27500,
    rolloverMode: 'none',
    rolloverCapMinutes: 0,
    rolloverExpiryPeriods: 1,
    overagePolicy: 'auto_bill',
    watermarks: [75, 90, 100],
    internalAccountNotes: 'INTERNAL: Under-burning this cycle — proactively schedule Q1 roadmap workshop so client sees strong value.',
    periodStartDate: curMonthStart
  }, { nowIso: curMonthStart });

  logTimeEntry(state, {
    retainerId: helios.retainer.id,
    periodId: helios.period.id,
    memberId: 'mem_elena',
    roleId: 'role_arch',
    taskCategory: 'strategy',
    durationMinutes: 270, // 4.5h (30%)
    workDate: curMonthStart.slice(0, 10),
    description: 'HIPAA data pipeline vendor evaluation & executive board tech brief',
    internalNote: 'INTERNAL: Very high effective hourly rate.'
  }, { actor: 'seed', actorRole: 'admin' });

  appendAudit(state, {
    workspaceId,
    actor: 'system',
    action: 'workspace.initialized',
    resourceType: 'workspace',
    resourceId: workspaceId,
    details: {
      retainersSeeded: state.retainers.length,
      entriesSeeded: state.timeEntries.length,
      overagesSeeded: state.overageRequests.length
    }
  });

  return state;
}

module.exports = { createInitialState };
