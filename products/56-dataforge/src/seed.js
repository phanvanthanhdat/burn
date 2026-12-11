'use strict';

const { generateApiKey } = require('./security');
const { createContract } = require('./contract-engine');
const { addLineageEdge } = require('./lineage-engine');
const { ingestQualityRun } = require('./quality-engine');
const { certifyWorkspacePosture } = require('./radar-engine');
const { storeVaultArtifact, createPortalShare } = require('./vault-engine');

function registerApiKey(store, { name, role, allowedDomains = [], allowedDatasets = [] }, actor = 'seed') {
  const generated = generateApiKey(role);
  const rec = {
    id: `key_${generated.keyHash.slice(0, 12)}`,
    name,
    role,
    prefix: generated.prefix,
    keyHash: generated.keyHash,
    masked: generated.masked,
    allowedDomains: allowedDomains.map((d) => String(d).trim().toLowerCase()),
    allowedDatasets: allowedDatasets.map((d) => String(d).trim().toLowerCase()),
    active: true,
    createdAt: new Date().toISOString(),
    createdBy: actor,
  };
  store.state.apiKeys.push(rec);
  return { record: rec, plaintext: generated.plaintext };
}

function seedDemoWorkspace(store) {
  if ((store.state.contracts || []).length > 0) {
    return { seeded: false };
  }

  const adminKey = registerApiKey(store, { name: 'Workspace Admin Key', role: 'admin' }, 'bootstrap');
  const observerKey = registerApiKey(store, { name: 'Read-Only Observer Key', role: 'observer' }, 'bootstrap');

  // 5 Realistic Commercial Data Contracts
  createContract(
    store,
    {
      datasetKey: 'orders_fact',
      name: 'Orders Fact Ledger',
      description: 'Canonical settled SaaS & marketplace order ledger powering MRR, rev-rec, and billing.',
      domain: 'revenue',
      tier: 'tier0',
      warehouse: 'snowflake.prod.finance.orders_fact',
      ownerName: 'Core Revenue Data Team',
      ownerEmail: 'rev-data@acme-saas.io',
      internalNotes: 'INTERNAL_ONLY: Connects via svc_snowflake_rev_ro warehouse_xl',
      warehouseConnectionHint: 'snowflake://svc_rev@xy12345.us-east-1/FINANCE',
      freshnessSlaMinutes: 60,
      psiThreshold: 0.25,
      volumeZThreshold: 3.0,
      volumeBounds: { minRows: 5000, maxRows: 500000 },
      baselineDistribution: { US: 0.55, EU: 0.30, APAC: 0.15 },
      columns: [
        { name: 'order_id', type: 'uuid', nullable: false, primaryKey: true, pii: 'none', masked: false },
        { name: 'customer_id', type: 'string', nullable: false, primaryKey: false, pii: 'none', masked: false },
        { name: 'customer_email', type: 'string', nullable: false, primaryKey: false, pii: 'pii_email', masked: true },
        { name: 'amount_cents', type: 'integer', nullable: false, primaryKey: false, pii: 'pii_financial', masked: true },
        { name: 'region', type: 'string', nullable: false, primaryKey: false, pii: 'none', masked: false },
        { name: 'settled_at', type: 'timestamp', nullable: false, primaryKey: false, pii: 'none', masked: false },
      ],
      rules: [
        { id: 'order_id_not_null', type: 'not_null', column: 'order_id', severity: 'critical', maxNullRate: 0 },
        { id: 'order_id_unique', type: 'unique', column: 'order_id', severity: 'critical', maxDuplicates: 0 },
        { id: 'amount_positive', type: 'range', column: 'amount_cents', severity: 'high', min: 1, max: 100000000 },
        { id: 'region_enum', type: 'accepted_values', column: 'region', severity: 'high', acceptedValues: ['US', 'EU', 'APAC'] },
        { id: 'email_masked_guard', type: 'no_unmasked_pii', column: 'customer_email', severity: 'critical' },
      ],
    },
    'bootstrap'
  );

  createContract(
    store,
    {
      datasetKey: 'subscriptions_mrr',
      name: 'Subscriptions MRR Snapshot',
      description: 'Daily and intraday recurring revenue table feeding executive ARR and enterprise billing APIs.',
      domain: 'revenue',
      tier: 'tier0',
      warehouse: 'snowflake.prod.finance.subscriptions_mrr',
      ownerName: 'RevOps Analytics',
      ownerEmail: 'revops@acme-saas.io',
      internalNotes: 'INTERNAL_ONLY: Net-retention margin multiplier = 0.84',
      freshnessSlaMinutes: 120,
      psiThreshold: 0.25,
      volumeZThreshold: 3.0,
      volumeBounds: { minRows: 1000, maxRows: 200000 },
      baselineDistribution: { starter: 0.60, growth: 0.30, enterprise: 0.10 },
      columns: [
        { name: 'subscription_id', type: 'uuid', nullable: false, primaryKey: true, pii: 'none', masked: false },
        { name: 'account_id', type: 'string', nullable: false, primaryKey: false, pii: 'none', masked: false },
        { name: 'mrr_cents', type: 'integer', nullable: false, primaryKey: false, pii: 'none', masked: false },
        { name: 'plan_tier', type: 'string', nullable: false, primaryKey: false, pii: 'none', masked: false },
        { name: 'updated_at', type: 'timestamp', nullable: false, primaryKey: false, pii: 'none', masked: false },
      ],
      rules: [
        { id: 'sub_id_unique', type: 'unique', column: 'subscription_id', severity: 'critical', maxDuplicates: 0 },
        { id: 'mrr_non_negative', type: 'range', column: 'mrr_cents', severity: 'critical', min: 0 },
      ],
    },
    'bootstrap'
  );

  createContract(
    store,
    {
      datasetKey: 'user_events_clean',
      name: 'Product Telemetry Events',
      description: 'Deduplicated product usage events for PLG activation funnels and ML churn features.',
      domain: 'product',
      tier: 'tier1',
      warehouse: 'bigquery.prod.telemetry.user_events_clean',
      ownerName: 'Product Telemetry',
      ownerEmail: 'telemetry@acme-saas.io',
      freshnessSlaMinutes: 30,
      volumeBounds: { minRows: 10000, maxRows: 5000000 },
      columns: [
        { name: 'event_id', type: 'uuid', nullable: false, primaryKey: true, pii: 'none', masked: false },
        { name: 'account_id', type: 'string', nullable: false, primaryKey: false, pii: 'none', masked: false },
        { name: 'event_name', type: 'string', nullable: false, primaryKey: false, pii: 'none', masked: false },
        { name: 'occurred_at', type: 'timestamp', nullable: false, primaryKey: false, pii: 'none', masked: false },
      ],
      rules: [
        { id: 'event_not_null', type: 'not_null', column: 'event_name', severity: 'high', maxNullRate: 0.001 },
      ],
    },
    'bootstrap'
  );

  createContract(
    store,
    {
      datasetKey: 'churn_features_v2',
      name: 'ML Churn Feature Store v2',
      description: 'Online/offline feature vector table powering real-time renewal risk scoring.',
      domain: 'ml',
      tier: 'tier1',
      warehouse: 'snowflake.prod.ml.churn_features_v2',
      ownerName: 'Applied ML Platform',
      ownerEmail: 'ml-ops@acme-saas.io',
      freshnessSlaMinutes: 180,
      psiThreshold: 0.25,
      baselineDistribution: { low_risk: 0.70, med_risk: 0.20, high_risk: 0.10 },
      columns: [
        { name: 'account_id', type: 'string', nullable: false, primaryKey: true, pii: 'none', masked: false },
        { name: 'mrr_delta_30d', type: 'decimal', nullable: false, primaryKey: false, pii: 'none', masked: false },
        { name: 'active_days_14d', type: 'integer', nullable: false, primaryKey: false, pii: 'none', masked: false },
        { name: 'risk_bucket', type: 'string', nullable: false, primaryKey: false, pii: 'none', masked: false },
      ],
      rules: [
        { id: 'active_days_bounds', type: 'range', column: 'active_days_14d', severity: 'high', min: 0, max: 14 },
      ],
    },
    'bootstrap'
  );

  createContract(
    store,
    {
      datasetKey: 'marketing_spend_daily',
      name: 'Marketing Ad Spend Daily',
      description: 'Cross-channel ad spend rollups for CAC and payback analytics.',
      domain: 'growth',
      tier: 'tier2',
      warehouse: 'bigquery.prod.growth.marketing_spend_daily',
      ownerName: 'Growth Ops',
      ownerEmail: 'growth-ops@acme-saas.io',
      freshnessSlaMinutes: 1440,
      columns: [
        { name: 'spend_date', type: 'date', nullable: false, primaryKey: true, pii: 'none', masked: false },
        { name: 'channel', type: 'string', nullable: false, primaryKey: false, pii: 'none', masked: false },
        { name: 'spend_cents', type: 'integer', nullable: false, primaryKey: false, pii: 'none', masked: false },
      ],
      rules: [
        { id: 'spend_non_neg', type: 'range', column: 'spend_cents', severity: 'medium', min: 0 },
      ],
    },
    'bootstrap'
  );

  // 6 Realistic Multi-Hop Lineage Edges
  addLineageEdge(
    store,
    {
      upstreamDatasetKey: 'orders_fact',
      downstreamDatasetKey: 'subscriptions_mrr',
      downstreamType: 'dataset',
      downstreamName: 'Subscriptions MRR Snapshot',
      criticality: 'critical',
      customerImpactArrCents: 240000000,
      columnMappings: [
        { from: 'amount_cents', to: 'mrr_cents', transform: 'sum_monthly_recurring' },
        { from: 'customer_id', to: 'account_id', transform: 'direct' },
      ],
    },
    'bootstrap'
  );
  addLineageEdge(
    store,
    {
      upstreamDatasetKey: 'subscriptions_mrr',
      downstreamDatasetKey: 'churn_features_v2',
      downstreamType: 'dataset',
      downstreamName: 'ML Churn Feature Store v2',
      criticality: 'high',
      customerImpactArrCents: 95000000,
      columnMappings: [
        { from: 'mrr_cents', to: 'mrr_delta_30d', transform: 'rolling_30d_delta' },
        { from: 'account_id', to: 'account_id', transform: 'direct' },
      ],
    },
    'bootstrap'
  );
  addLineageEdge(
    store,
    {
      upstreamDatasetKey: 'user_events_clean',
      downstreamDatasetKey: 'churn_features_v2',
      downstreamType: 'dataset',
      downstreamName: 'ML Churn Feature Store v2',
      criticality: 'high',
      customerImpactArrCents: 60000000,
      columnMappings: [
        { from: 'event_name', to: 'active_days_14d', transform: 'distinct_day_count' },
      ],
    },
    'bootstrap'
  );
  addLineageEdge(
    store,
    {
      upstreamDatasetKey: 'subscriptions_mrr',
      downstreamDatasetKey: 'exec_arr_dashboard',
      downstreamType: 'dashboard',
      downstreamName: 'Board & Executive ARR Dashboard',
      criticality: 'critical',
      customerImpactArrCents: 180000000,
      columnMappings: [{ from: 'mrr_cents', to: 'arr_total_usd', transform: 'mul_12' }],
    },
    'bootstrap'
  );
  addLineageEdge(
    store,
    {
      upstreamDatasetKey: 'subscriptions_mrr',
      downstreamDatasetKey: 'enterprise_billing_api',
      downstreamType: 'customer_api',
      downstreamName: 'Enterprise Customer Usage & Billing API',
      criticality: 'critical',
      customerImpactArrCents: 310000000,
      columnMappings: [{ from: 'mrr_cents', to: 'invoice_preview_cents', transform: 'direct' }],
    },
    'bootstrap'
  );
  addLineageEdge(
    store,
    {
      upstreamDatasetKey: 'churn_features_v2',
      downstreamDatasetKey: 'renewal_risk_model',
      downstreamType: 'ml_model',
      downstreamName: 'Renewal Risk XGBoost Scorer',
      criticality: 'high',
      customerImpactArrCents: 125000000,
      columnMappings: [{ from: 'mrr_delta_30d', to: 'f_mrr_velocity', transform: 'standardize' }],
    },
    'bootstrap'
  );

  // Baseline historical quality runs for Z-score stability
  const now = Date.now();
  for (const [offsetMin, rows] of [
    [180, 100200],
    [120, 99800],
    [60, 100500],
    [10, 100150],
  ]) {
    ingestQualityRun(
      store,
      {
        datasetKey: 'orders_fact',
        evaluatedAt: new Date(now - offsetMin * 60000).toISOString(),
        freshnessLagMinutes: 12,
        rowCount: rows,
        observedDistribution: { US: 0.54, EU: 0.31, APAC: 0.15 },
        columnMetrics: {
          order_id: { nullRate: 0, duplicateCount: 0 },
          amount_cents: { min: 1900, max: 4500000 },
          region: { invalidValuesCount: 0 },
          customer_email: { piiViolationsCount: 0, sampleValues: ['sha256:9f86d081884c'] },
        },
        pipelineRunRef: `airflow_orders_${offsetMin}`,
      },
      'bootstrap'
    );
  }

  ingestQualityRun(
    store,
    {
      datasetKey: 'subscriptions_mrr',
      freshnessLagMinutes: 22,
      rowCount: 18420,
      observedDistribution: { starter: 0.59, growth: 0.31, enterprise: 0.10 },
      columnMetrics: {
        subscription_id: { duplicateCount: 0 },
        mrr_cents: { min: 0, max: 9500000 },
      },
      pipelineRunRef: 'dbt_mrr_latest',
    },
    'bootstrap'
  );

  ingestQualityRun(
    store,
    {
      datasetKey: 'user_events_clean',
      freshnessLagMinutes: 8,
      rowCount: 842100,
      columnMetrics: { event_name: { nullRate: 0 } },
      pipelineRunRef: 'kafka_sink_latest',
    },
    'bootstrap'
  );

  ingestQualityRun(
    store,
    {
      datasetKey: 'churn_features_v2',
      freshnessLagMinutes: 45,
      rowCount: 18420,
      observedDistribution: { low_risk: 0.69, med_risk: 0.21, high_risk: 0.10 },
      columnMetrics: { active_days_14d: { min: 0, max: 14 } },
      pipelineRunRef: 'feast_sync_latest',
    },
    'bootstrap'
  );

  ingestQualityRun(
    store,
    {
      datasetKey: 'marketing_spend_daily',
      freshnessLagMinutes: 180,
      rowCount: 940,
      columnMetrics: { spend_cents: { min: 0, max: 1200000 } },
      pipelineRunRef: 'fivetran_ads_latest',
    },
    'bootstrap'
  );

  // Seed 1 Vault Artifact & 1 Zero-Leakage Consumer SLA Portal Share
  storeVaultArtifact(
    store,
    {
      datasetKey: 'orders_fact',
      title: 'Q4 Schema Change Review Evidence',
      classification: 'schema_evidence',
      content: JSON.stringify({ ticket: 'DATA-101', reviewer: 'governance@acme-saas.io', approved: true }),
    },
    'bootstrap'
  );

  createPortalShare(
    store,
    {
      slug: 'acme-analytics-sla',
      consumerName: 'Acme Enterprise Analytics Consumer',
      allowedDomains: ['revenue', 'ml'],
      pin: '5619',
    },
    'bootstrap'
  );

  certifyWorkspacePosture(store, 'bootstrap');

  return {
    seeded: true,
    adminApiKey: adminKey.plaintext,
    observerApiKey: observerKey.plaintext,
  };
}

module.exports = {
  registerApiKey,
  seedDemoWorkspace,
};
