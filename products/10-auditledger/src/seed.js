export function populateSeedData(store) {
  const now = Date.now();
  const minsAgo = (m) => new Date(now - m * 60_000).toISOString();

  // Default custom PII redaction rules
  store.state.piiRules.push(
    {
      id: 'pii_seed_phone',
      name: 'Hash Customer Phone Numbers',
      field: 'phoneNumber',
      mode: 'hash',
      tenantId: '*',
      enabled: true,
      createdAt: minsAgo(240)
    },
    {
      id: 'pii_seed_dob',
      name: 'Drop Patient Date of Birth (HIPAA)',
      field: 'dateOfBirth',
      mode: 'drop',
      tenantId: 'nova-health',
      enabled: true,
      createdAt: minsAgo(240)
    }
  );

  // 3 realistic B2B SaaS enterprise tenants
  const tAcme = store.createTenant({
    id: 'acme-fintech',
    name: 'Acme FinTech Corp',
    plan: 'enterprise',
    retentionDays: 365,
    brandingName: 'Acme FinTech Security Portal',
    brandingAccent: '#06b6d4'
  });

  const tNova = store.createTenant({
    id: 'nova-health',
    name: 'Nova Health Systems',
    plan: 'hipaa-enterprise',
    retentionDays: 2555,
    brandingName: 'Nova Health Compliance Log',
    brandingAccent: '#10b981'
  });

  const tOrbit = store.createTenant({
    id: 'orbit-cloud',
    name: 'Orbit Cloud AI',
    plan: 'growth',
    retentionDays: 90,
    brandingName: 'Orbit Cloud Activity Ledger',
    brandingAccent: '#8b5cf6'
  });

  // Seed Acme FinTech events
  const acmeEvents = [
    {
      tenantId: tAcme.id,
      occurredAt: minsAgo(180),
      action: 'sso.saml_configured',
      category: 'security',
      severity: 'high',
      outcome: 'success',
      actor: { id: 'usr_01', email: 'elena.vance@acmefintech.io', name: 'Elena Vance', role: 'security_admin' },
      target: { type: 'idp', id: 'okta_prod_01', name: 'Okta Enterprise SAML' },
      context: { ip: '198.51.100.42', region: 'us-east-1', requestId: 'req_991a' },
      before: { enforceSso: false, scimEnabled: false, sessionTtlHours: 72 },
      after: { enforceSso: true, scimEnabled: true, sessionTtlHours: 12 },
      metadata: { provider: 'Okta', certFingerprint: 'SHA256:9f86d08188' }
    },
    {
      tenantId: tAcme.id,
      occurredAt: minsAgo(125),
      action: 'member.role_updated',
      category: 'iam',
      severity: 'medium',
      outcome: 'success',
      actor: { id: 'usr_01', email: 'elena.vance@acmefintech.io', name: 'Elena Vance', role: 'security_admin' },
      target: { type: 'user', id: 'usr_14', name: 'Marcus Chen' },
      context: { ip: '198.51.100.42', region: 'us-east-1', requestId: 'req_992b' },
      before: { role: 'developer', canApprovePayouts: false, mfaEnforced: false },
      after: { role: 'billing_admin', canApprovePayouts: true, mfaEnforced: true },
      metadata: { ticket: 'SEC-402', phoneNumber: '+1-415-555-0199' }
    },
    {
      tenantId: tAcme.id,
      occurredAt: minsAgo(64),
      action: 'api_key.rotated',
      category: 'credentials',
      severity: 'high',
      outcome: 'success',
      actor: { id: 'usr_14', email: 'marcus.chen@acmefintech.io', name: 'Marcus Chen', role: 'billing_admin' },
      target: { type: 'api_key', id: 'key_live_881', name: 'Treasury Payout Worker' },
      context: { ip: '203.0.113.19', region: 'us-west-2', requestId: 'req_993c' },
      before: { status: 'active', scopes: ['payouts:read', 'payouts:write'] },
      after: { status: 'rotated', scopes: ['payouts:read', 'payouts:write'] },
      metadata: { rotatedSecret: 'sk_live_' + '51N9x8YzAbCdEfGhIjKlMnOpQr', reason: '90-day SOC2 key rotation' }
    },
    {
      tenantId: tAcme.id,
      occurredAt: minsAgo(18),
      action: 'payout.limit_override',
      category: 'billing',
      severity: 'critical',
      outcome: 'denied',
      actor: { id: 'usr_29', email: 'ops-bot@acmefintech.io', name: 'Treasury Automation', role: 'service' },
      target: { type: 'wire_transfer', id: 'tx_77821', name: 'Wire Batch #442' },
      context: { ip: '203.0.113.88', region: 'us-east-1', requestId: 'req_994d' },
      before: { dailyLimitUsd: 250000 },
      after: { dailyLimitUsd: 1000000 },
      metadata: { policyDenied: 'DUAL_APPROVAL_REQUIRED', attemptedAmountUsd: 640000 }
    }
  ];

  // Seed Nova Health events
  const novaEvents = [
    {
      tenantId: tNova.id,
      occurredAt: minsAgo(150),
      action: 'patient_record.exported',
      category: 'data_access',
      severity: 'high',
      outcome: 'success',
      actor: { id: 'dr_102', email: 'dr.linh@novahealth.org', name: 'Dr. Linh Nguyen', role: 'compliance_officer' },
      target: { type: 'dataset', id: 'cohort_2026_q4', name: 'De-identified Cardiology Cohort' },
      context: { ip: '192.0.2.55', region: 'ap-southeast-1', requestId: 'req_nh_01' },
      metadata: { recordCount: 1420, dateOfBirth: '1988-05-14', patientSsn: '123-45-6789', approvedBy: 'IRB-2026-19' }
    },
    {
      tenantId: tNova.id,
      occurredAt: minsAgo(45),
      action: 'encryption.kms_rotated',
      category: 'security',
      severity: 'medium',
      outcome: 'success',
      actor: { id: 'sys_kms', type: 'system', email: 'kms-rotator@novahealth.org', name: 'AWS KMS Rotator', role: 'system' },
      target: { type: 'kms_key', id: 'arn:aws:kms:us-east-1:key/912', name: 'PHI Envelope Key' },
      context: { ip: '192.0.2.10', region: 'us-east-1', requestId: 'req_nh_02' },
      before: { keyVersion: 3, algorithm: 'AES-256-GCM' },
      after: { keyVersion: 4, algorithm: 'AES-256-GCM' },
      metadata: { zeroDowntime: true }
    }
  ];

  // Seed Orbit Cloud events
  const orbitEvents = [
    {
      tenantId: tOrbit.id,
      occurredAt: minsAgo(90),
      action: 'billing.plan_upgraded',
      category: 'billing',
      severity: 'info',
      outcome: 'success',
      actor: { id: 'usr_orb_1', email: 'founder@orbitcloud.dev', name: 'Samira Patel', role: 'owner' },
      target: { type: 'subscription', id: 'sub_orb_2026', name: 'Enterprise Annual Plan' },
      context: { ip: '198.51.100.99', region: 'eu-west-1', requestId: 'req_orb_1' },
      before: { plan: 'starter', seats: 5, monthlyPriceUsd: 49 },
      after: { plan: 'enterprise', seats: 25, monthlyPriceUsd: 199 },
      metadata: { coupon: 'ANNUAL20' }
    },
    {
      tenantId: tOrbit.id,
      occurredAt: minsAgo(12),
      action: 'webhook.endpoint_created',
      category: 'integrations',
      severity: 'low',
      outcome: 'success',
      actor: { id: 'usr_orb_2', email: 'dev@orbitcloud.dev', name: 'Devon Brooks', role: 'engineer' },
      target: { type: 'webhook', id: 'wh_prod_01', name: 'Datadog Audit Forwarder' },
      context: { ip: '198.51.100.104', region: 'eu-west-1', requestId: 'req_orb_2' },
      before: null,
      after: { url: 'https://http-intake.logs.datadoghq.com/api/v2/logs', format: 'datadog', enabled: true },
      metadata: { apiKey: 'dd_api_secret_value_should_be_masked' }
    }
  ];

  for (const ev of [...acmeEvents, ...novaEvents, ...orbitEvents]) {
    store.appendEvent(ev, { skipSave: true });
  }

  // Anchor initial Merkle Checkpoints for all 3 tenants
  store.createCheckpoint(tAcme.id, 'system:initial-anchor', { skipSave: true });
  store.createCheckpoint(tNova.id, 'system:initial-anchor', { skipSave: true });
  store.createCheckpoint(tOrbit.id, 'system:initial-anchor', { skipSave: true });

  // Active Legal Hold on Nova Health
  store.state.legalHolds.push({
    id: 'hold_seed_hipaa',
    tenantId: tNova.id,
    name: 'SOC2 + HIPAA 2026 Audit Preservation',
    matterNumber: 'COMP-2026-08',
    reason: 'Mandatory 7-year audit log preservation for active healthcare compliance review',
    scope: 'tenant',
    targetId: null,
    actorId: null,
    active: true,
    createdBy: 'compliance@novahealth.org',
    createdAt: minsAgo(200),
    expiresAt: null,
    releasedAt: null,
    releasedBy: null
  });

  // Example disabled SIEM stream (so demo UI shows realistic SIEM configuration without making external calls)
  store.state.siemStreams.push({
    id: 'siem_seed_splunk',
    name: 'Enterprise Splunk HEC (CEF)',
    url: 'https://siem.example.com/services/collector/raw',
    format: 'cef',
    tenantId: '*',
    minSeverity: 'medium',
    actionPrefixes: ['*'],
    enabled: false,
    secret: 'alsec_seed_demo_signing_key_rotate_in_prod',
    previousSecret: null,
    previousSecretExpiresAt: null,
    createdAt: minsAgo(220)
  });
}
