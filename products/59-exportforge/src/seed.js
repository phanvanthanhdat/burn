'use strict';

const {
  randomId,
  generateApiKey,
  hashPin,
  ROLES,
} = require('./security');
const { createBlueprint } = require('./blueprint-engine');
const { ingestDatasetRows, runExport } = require('./export-engine');
const { createSchedule } = require('./schedule-engine');
const { runRadarSweep } = require('./radar-engine');

function seedDemoWorkspace(store) {
  if (store.state.blueprints.length > 0 && store.state.apiKeys.length > 0) {
    return { alreadySeeded: true };
  }

  // 1. Provision demo API keys for all 6 RBAC roles
  const demoKeys = {};
  for (const role of ROLES) {
    const gen = generateApiKey(role);
    store.state.apiKeys.push({
      id: randomId('key', 6),
      name: `Demo ${role} key`,
      role,
      keyHash: gen.keyHash,
      keyPrefix: gen.keyPrefix,
      tenantScope: null,
      blueprintScope: null,
      revoked: false,
      createdAt: new Date().toISOString(),
      createdBy: 'seed',
    });
    demoKeys[role] = gen.rawKey;
  }

  // 2. Create 2 commercial White-Label Report Blueprints
  const bpBilling = createBlueprint(
    store,
    {
      id: 'bp-tenant-billing-ledger',
      name: 'Customer Billing & Invoice Ledger',
      description: 'White-label invoice export with automatic email partial-masking, card last4 masking, and MRR bucketing',
      datasetKey: 'billing_invoices',
      allowedFormats: ['csv', 'json', 'ndjson', 'html'],
      maxRows: 5000,
      defaultTtlHours: 48,
      defaultMaxDownloads: 5,
      requiresWaiverForRawPii: true,
      allowPortalSelfServe: true,
      columns: [
        { key: 'invoiceId', label: 'Invoice ID', type: 'string', piiClass: 'none', maskStrategy: 'none' },
        { key: 'billingDate', label: 'Billing Date', type: 'string', piiClass: 'none', maskStrategy: 'none' },
        { key: 'customerEmail', label: 'Customer Email', type: 'string', piiClass: 'email', maskStrategy: 'partial_email' },
        { key: 'cardNumber', label: 'Card Number', type: 'string', piiClass: 'card', maskStrategy: 'last4' },
        { key: 'amountUsd', label: 'Amount (USD)', type: 'currency', piiClass: 'none', maskStrategy: 'none' },
        { key: 'status', label: 'Status', type: 'string', piiClass: 'none', maskStrategy: 'none' },
      ],
      defaultSort: { field: 'billingDate', direction: 'desc' },
      branding: {
        companyName: 'CloudScale SaaS Platform',
        accentColor: '#0284c7',
        logoText: 'CLOUDSCALE',
        footerNote: 'Certified White-Label Billing Statement — Masked by ExportForge',
        watermarkEnabled: true,
      },
    },
    'seed'
  );

  const bpUsage = createBlueprint(
    store,
    {
      id: 'bp-usage-analytics-summary',
      name: 'Monthly Usage & SLA Rollup Report',
      description: 'Aggregated per-region API volume and latency rollup for customer QBR packs',
      datasetKey: 'usage_events',
      allowedFormats: ['csv', 'json', 'html'],
      maxRows: 10000,
      defaultTtlHours: 72,
      defaultMaxDownloads: 10,
      requiresWaiverForRawPii: true,
      allowPortalSelfServe: true,
      groupBy: ['region'],
      aggregations: [
        { op: 'count', as: 'eventCount' },
        { op: 'sum', field: 'apiCalls', as: 'totalApiCalls' },
        { op: 'avg', field: 'latencyMs', as: 'avgLatencyMs' },
      ],
      columns: [
        { key: 'region', label: 'Region', type: 'string', piiClass: 'none', maskStrategy: 'none' },
        { key: 'eventCount', label: 'Samples', type: 'number', piiClass: 'none', maskStrategy: 'none' },
        { key: 'totalApiCalls', label: 'Total API Calls', type: 'number', piiClass: 'none', maskStrategy: 'none' },
        { key: 'avgLatencyMs', label: 'Avg Latency (ms)', type: 'number', piiClass: 'none', maskStrategy: 'none' },
      ],
      defaultSort: { field: 'totalApiCalls', direction: 'desc' },
      branding: {
        companyName: 'CloudScale Analytics',
        accentColor: '#0f766e',
        logoText: 'CLOUDSCALE',
        footerNote: 'Official Customer Usage Rollup',
        watermarkEnabled: true,
      },
    },
    'seed'
  );

  // 3. Ingest multi-tenant demo datasets (strict tenant separation: acme-corp vs globex-inc)
  ingestDatasetRows(
    store,
    'billing_invoices',
    [
      { id: 'inv-1', tenantId: 'acme-corp', invoiceId: 'INV-2026-101', billingDate: '2026-11-01', customerEmail: 'alice.chen@acme.io', cardNumber: '4242424242424242', amountUsd: 2450, status: 'paid' },
      { id: 'inv-2', tenantId: 'acme-corp', invoiceId: 'INV-2026-102', billingDate: '2026-12-01', customerEmail: 'finance.ops@acme.io', cardNumber: '4111111111119876', amountUsd: 2950, status: 'paid' },
      { id: 'inv-3', tenantId: 'globex-inc', invoiceId: 'INV-2026-901', billingDate: '2026-12-01', customerEmail: 'cfo.secret@globex.example', cardNumber: '5500000000001234', amountUsd: 9800, status: 'paid' },
    ],
    { mode: 'replace', actor: 'seed' }
  );

  ingestDatasetRows(
    store,
    'usage_events',
    [
      { id: 'u-1', tenantId: 'acme-corp', region: 'us-east-1', apiCalls: 140000, latencyMs: 42 },
      { id: 'u-2', tenantId: 'acme-corp', region: 'us-east-1', apiCalls: 160000, latencyMs: 38 },
      { id: 'u-3', tenantId: 'acme-corp', region: 'eu-west-1', apiCalls: 85000, latencyMs: 55 },
      { id: 'u-4', tenantId: 'globex-inc', region: 'ap-southeast-1', apiCalls: 510000, latencyMs: 29 },
    ],
    { mode: 'replace', actor: 'seed' }
  );

  // 4. Seed 2 initial export runs with EXPR1 certs + expiring download links
  runExport(store, {
    blueprintId: bpBilling.id,
    tenantId: 'acme-corp',
    format: 'csv',
    recipientEmail: 'finance@acme.io',
    notes: 'Monthly white-label billing ledger for Acme Corp',
    actor: 'seed',
  });

  runExport(store, {
    blueprintId: bpUsage.id,
    tenantId: 'acme-corp',
    format: 'html',
    recipientEmail: 'cto@acme.io',
    notes: 'Q4 aggregated usage & SLA summary pack',
    actor: 'seed',
  });

  // 5. Seed 2 Scheduled Reports
  createSchedule(store, {
    name: 'Acme Weekly Billing CSV',
    blueprintId: bpBilling.id,
    tenantId: 'acme-corp',
    format: 'csv',
    cadence: 'weekly',
    recipients: ['finance@acme.io'],
    actor: 'seed',
  });

  createSchedule(store, {
    name: 'Acme Monthly Usage HTML Pack',
    blueprintId: bpUsage.id,
    tenantId: 'acme-corp',
    format: 'html',
    cadence: 'monthly',
    recipients: ['cto@acme.io'],
    actor: 'seed',
  });

  // 6. Seed Demo Zero-Leakage Customer Download Portal (PIN: 5924)
  store.state.portals.push({
    id: randomId('prt', 6),
    slug: 'acme-corp-reports',
    tenantId: 'acme-corp',
    title: 'Acme Corp White-Label Report Portal',
    pinHash: hashPin('5924'),
    allowedBlueprintIds: [bpBilling.id, bpUsage.id],
    allowSelfServeExport: true,
    active: true,
    createdAt: new Date().toISOString(),
    createdBy: 'seed',
  });

  // 7. Run initial Radar Sweep to issue initial EXPS1 posture certificate
  runRadarSweep(store, { actor: 'seed' });

  store.save();
  return {
    alreadySeeded: false,
    demoKeys,
    demoPortalSlug: 'acme-corp-reports',
    demoPortalPin: '5924',
  };
}

module.exports = { seedDemoWorkspace };
