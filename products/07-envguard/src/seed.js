/**
 * Seeds realistic commercial agency projects, deliberate cross-environment drift,
 * an overdue rotation key, schema validation rules, scoped service tokens,
 * and an active burn-after-read ephemeral share drop.
 */
export function seedDemoData(store) {
  if (!store.isEmpty()) return;

  const daysAgoIso = (days) => new Date(Date.now() - days * 86_400_000).toISOString();

  // Project 1: Agency Client SaaS Platform (with drift & overdue rotation for live demo)
  const acme = store.createProject({
    name: 'Acme SaaS Core',
    slug: 'acme-saas-core',
    clientName: 'Acme Cloud Holdings',
    description: 'Multi-tenant B2B SaaS backend & billing microservices',
    environments: ['development', 'staging', 'production'],
    schema: [
      { key: 'DATABASE_URL', required: true, type: 'url', description: 'Primary PostgreSQL DSN' },
      { key: 'PORT', required: true, type: 'port', description: 'HTTP listen port' },
      { key: 'JWT_SECRET', required: true, type: 'string', minLength: 24, description: 'JWT signing secret (>=24 chars)' },
      { key: 'STRIPE_SECRET_KEY', required: true, type: 'string', pattern: '^sk_(test|live)_', description: 'Stripe API secret' },
      { key: 'LOG_LEVEL', required: true, type: 'string', allowedValues: ['debug', 'info', 'warn', 'error'], description: 'Structured log verbosity' }
    ]
  }, 'seed');

  // Development secrets
  store.upsertSecret(acme.id, 'development', 'PORT', { value: '4000', isSecret: false, rotationDays: 0 }, 'seed');
  store.upsertSecret(acme.id, 'development', 'LOG_LEVEL', { value: 'debug', isSecret: false, rotationDays: 0 }, 'seed');
  store.upsertSecret(acme.id, 'development', 'DATABASE_URL', { value: 'postgres://dev_user:dev_local_pass@localhost:5432/acme_dev', isSecret: true, rotationDays: 90 }, 'seed');
  store.upsertSecret(acme.id, 'development', 'JWT_SECRET', { value: 'dev_jwt_signing_key_9f82c1a4e7b30912a8', isSecret: true, rotationDays: 90 }, 'seed');
  store.upsertSecret(acme.id, 'development', 'STRIPE_SECRET_KEY', { value: 'sk_test_' + '51N9xAcmeDevKey000012345678', isSecret: true, rotationDays: 90 }, 'seed');
  store.upsertSecret(acme.id, 'development', 'FEATURE_AI_COPILOT', { value: 'true', isSecret: false, rotationDays: 0, note: 'New flag added in dev — not yet promoted to prod' }, 'seed');
  store.upsertSecret(acme.id, 'development', 'API_BASE_URL', { value: 'http://localhost:${PORT}/v1', isSecret: false, rotationDays: 0, note: 'Uses ${PORT} interpolation' }, 'seed');

  // Staging secrets
  store.upsertSecret(acme.id, 'staging', 'PORT', { value: '8080', isSecret: false, rotationDays: 0 }, 'seed');
  store.upsertSecret(acme.id, 'staging', 'LOG_LEVEL', { value: 'info', isSecret: false, rotationDays: 0 }, 'seed');
  store.upsertSecret(acme.id, 'staging', 'DATABASE_URL', { value: 'postgres://stg_user:StgPass#9912@stg-db.internal:5432/acme_stg', isSecret: true, rotationDays: 90 }, 'seed');
  store.upsertSecret(acme.id, 'staging', 'JWT_SECRET', { value: 'stg_jwt_signing_key_4b71f8c2d9a10345f1', isSecret: true, rotationDays: 90, lastRotatedAt: daysAgoIso(82) }, 'seed');
  store.upsertSecret(acme.id, 'staging', 'STRIPE_SECRET_KEY', { value: 'sk_test_' + '51N9xAcmeStgKey999987654321', isSecret: true, rotationDays: 90 }, 'seed');

  // Production secrets (note: missing FEATURE_AI_COPILOT -> drift; JWT_SECRET rotated 115 days ago -> OVERDUE!)
  store.upsertSecret(acme.id, 'production', 'PORT', { value: '8080', isSecret: false, rotationDays: 0 }, 'seed');
  store.upsertSecret(acme.id, 'production', 'LOG_LEVEL', { value: 'warn', isSecret: false, rotationDays: 0 }, 'seed');
  store.upsertSecret(acme.id, 'production', 'DATABASE_URL', { value: 'postgres://prod_app:Pr0dVault!8821x@prod-pg.acme.cloud:5432/acme_prod', isSecret: true, rotationDays: 90, lastRotatedAt: daysAgoIso(35) }, 'seed');
  store.upsertSecret(acme.id, 'production', 'JWT_SECRET', { value: 'prod_jwt_v1_initial_key_0000111122223333', isSecret: true, rotationDays: 90, lastRotatedAt: daysAgoIso(115) }, 'seed');
  // Create a v2 history entry while keeping lastRotatedAt overdue to showcase version history + rollback
  store.upsertSecret(acme.id, 'production', 'JWT_SECRET', { value: 'prod_jwt_v2_rotated_key_8a21cc9f10b4e772', isSecret: true, rotationDays: 90, lastRotatedAt: daysAgoIso(115), note: 'Due for quarterly rotation' }, 'seed');
  store.upsertSecret(acme.id, 'production', 'STRIPE_SECRET_KEY', { value: 'sk_live_' + '51N9xAcmeProdKey777766665555', isSecret: true, rotationDays: 60, lastRotatedAt: daysAgoIso(52) }, 'seed');
  store.upsertSecret(acme.id, 'production', 'SENTRY_DSN', { value: 'https://a8f12c9@o123456.ingest.sentry.io/987654', isSecret: true, rotationDays: 0 }, 'seed');

  // Create an initial production release snapshot
  store.createSnapshot(acme.id, 'production', { name: 'release-v2.4.0', note: 'Verified pre-deployment production baseline' }, 'seed');

  // Project 2: FinFlow Payments API
  const finflow = store.createProject({
    name: 'FinFlow Payments Gateway',
    slug: 'finflow-payments',
    clientName: 'FinFlow APAC Pte Ltd',
    description: 'High-compliance ledger & payment webhook microservice',
    environments: ['staging', 'production'],
    schema: [
      { key: 'LEDGER_HMAC_KEY', required: true, type: 'string', minLength: 32, description: 'Ledger signing secret' },
      { key: 'WEBHOOK_SIGNING_SECRET', required: true, type: 'string', minLength: 24, description: 'Outbound webhook secret' }
    ]
  }, 'seed');

  store.upsertSecret(finflow.id, 'staging', 'LEDGER_HMAC_KEY', { value: 'ff_stg_hmac_9c8e7a6b5d4f3a2e1c0b9a8d7e6f5a4c', isSecret: true, rotationDays: 60 }, 'seed');
  store.upsertSecret(finflow.id, 'staging', 'WEBHOOK_SIGNING_SECRET', { value: 'whsec_finflow_stg_2298a7c1b3e4f5a6', isSecret: true, rotationDays: 60 }, 'seed');
  store.upsertSecret(finflow.id, 'production', 'LEDGER_HMAC_KEY', { value: 'ff_prod_hmac_7a1e2b3c4d5e6f7a8b9c0d1e2f3a4b5c', isSecret: true, rotationDays: 60, lastRotatedAt: daysAgoIso(18) }, 'seed');
  store.upsertSecret(finflow.id, 'production', 'WEBHOOK_SIGNING_SECRET', { value: 'whsec_finflow_prod_91f0c8d7e6a5b4c3', isSecret: true, rotationDays: 60, lastRotatedAt: daysAgoIso(74) }, 'seed');

  // Scoped Service Tokens
  store.createToken({
    name: 'GitHub Actions — Acme Staging Deploy',
    projectId: acme.id,
    environments: ['staging'],
    permissions: ['read', 'diff'],
    expiresInDays: 90
  }, 'seed');

  store.createToken({
    name: 'Production K8s Init Container (Read-Only)',
    projectId: acme.id,
    environments: ['production'],
    permissions: ['read'],
    expiresInDays: 180
  }, 'seed');

  // Ephemeral Burn-After-Read Share Drop
  store.createShare({
    title: 'Client Onboarding — Staging DB Credentials',
    note: 'One-time credentials for Acme QA engineer. Burns automatically after 2 views.',
    payload: 'STAGING_DB_HOST=stg-db.acme.internal\nSTAGING_DB_USER=qa_readonly\nSTAGING_DB_PASS=QaTmp#918273!',
    maxViews: 2,
    ttlMinutes: 1440
  }, 'seed');
}
