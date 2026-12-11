'use strict';

const crypto = require('node:crypto');
const {
  randomId,
  generateApiKey,
  generateEd25519Keypair,
  generateVaultKey,
  signEd25519Certificate,
  encryptVaultBlob,
  appendAudit
} = require('./security');
const { DEFAULT_SLA_POLICY, evaluateRiskPriority, computeSlaStatus, computeFindingFingerprint } = require('./risk-engine');

function createSeedState() {
  const now = Date.now();
  const daysAgo = (d) => new Date(now - d * 86400000).toISOString();
  const daysFromNow = (d) => new Date(now + d * 86400000).toISOString();

  const signingKey = generateEd25519Keypair('vfk_primary_2026');
  const vaultKey = generateVaultKey('vfv_primary_2026');
  const portalSecret = crypto.randomBytes(32).toString('hex');

  const adminKey = generateApiKey('admin');
  const secKey = generateApiKey('security_engineer');
  const devKey = generateApiKey('engineering_lead');
  const ptrKey = generateApiKey('external_pentester');
  const obsKey = generateApiKey('observer');

  const assets = [
    {
      id: 'ast_payment_core',
      name: 'Payment Core API',
      type: 'microservice_api',
      repoUrl: 'https://github.com/acme-fintech/payment-core',
      exposure: 'internet_facing',
      tier: 'tier_0_crown_jewel',
      ownerTeam: 'payments-eng',
      ownerEmail: 'maya.payments@acme.dev',
      frameworks: ['SOC2_CC7_1', 'PCI_DSS_4_0', 'ISO27001_A8_8'],
      createdBy: 'system',
      createdAt: daysAgo(120),
      updatedAt: daysAgo(5)
    },
    {
      id: 'ast_identity_gw',
      name: 'Customer Identity Gateway',
      type: 'auth_gateway',
      repoUrl: 'https://github.com/acme-fintech/identity-gateway',
      exposure: 'internet_facing',
      tier: 'tier_0_crown_jewel',
      ownerTeam: 'iam-eng',
      ownerEmail: 'liam.iam@acme.dev',
      frameworks: ['SOC2_CC7_1', 'ISO27001_A8_8', 'FEDRAMP_RA5'],
      createdBy: 'system',
      createdAt: daysAgo(120),
      updatedAt: daysAgo(3)
    },
    {
      id: 'ast_web_portal',
      name: 'Merchant Web Portal',
      type: 'web_frontend',
      repoUrl: 'https://github.com/acme-fintech/merchant-portal',
      exposure: 'internet_facing',
      tier: 'tier_1_critical',
      ownerTeam: 'web-platform',
      ownerEmail: 'chloe.web@acme.dev',
      frameworks: ['SOC2_CC7_1', 'PCI_DSS_4_0'],
      createdBy: 'system',
      createdAt: daysAgo(90),
      updatedAt: daysAgo(2)
    },
    {
      id: 'ast_analytics_worker',
      name: 'Internal ETL Analytics Worker',
      type: 'batch_worker',
      repoUrl: 'https://github.com/acme-fintech/analytics-worker',
      exposure: 'internal_prod',
      tier: 'tier_2_standard',
      ownerTeam: 'data-eng',
      ownerEmail: 'noah.data@acme.dev',
      frameworks: ['SOC2_CC7_1', 'ISO27001_A8_8'],
      createdBy: 'system',
      createdAt: daysAgo(60),
      updatedAt: daysAgo(1)
    }
  ];

  const engagements = [
    {
      id: 'eng_q4_redpeak',
      name: 'Q4 2026 External Penetration Test (Payment & Identity)',
      vendorName: 'RedPeak Offensive Security',
      leadPentesterName: 'Elena Vance',
      leadPentesterEmail: 'elena@redpeak.sec',
      engagementType: 'external_pentest',
      scopeAssetIds: ['ast_payment_core', 'ast_identity_gw', 'ast_web_portal'],
      startDate: daysAgo(18).slice(0, 10),
      endDate: daysFromNow(12).slice(0, 10),
      status: 'retesting',
      createdBy: 'ciso@acme.dev',
      createdAt: daysAgo(20),
      updatedAt: daysAgo(1)
    },
    {
      id: 'eng_ci_sast',
      name: 'Continuous CI/CD SARIF SAST & SCA Pipeline',
      vendorName: 'Internal AppSec Automation',
      leadPentesterName: 'AppSec Bot',
      leadPentesterEmail: 'appsec@acme.dev',
      engagementType: 'continuous_scanner',
      scopeAssetIds: ['ast_payment_core', 'ast_identity_gw', 'ast_web_portal', 'ast_analytics_worker'],
      startDate: daysAgo(90).slice(0, 10),
      endDate: daysFromNow(275).slice(0, 10),
      status: 'active',
      createdBy: 'appsec@acme.dev',
      createdAt: daysAgo(90),
      updatedAt: daysAgo(1)
    }
  ];

  const assetMap = new Map(assets.map((a) => [a.id, a]));
  const findings = [];
  const retests = [];
  const waivers = [];
  const pocVault = [];

  function makeFinding(spec) {
    const asset = assetMap.get(spec.assetId);
    const risk = evaluateRiskPriority(spec, asset);
    const f = {
      id: spec.id,
      refCode: spec.refCode,
      assetId: spec.assetId,
      engagementId: spec.engagementId,
      fingerprint: computeFindingFingerprint({
        assetId: spec.assetId,
        ruleId: spec.ruleId,
        cveId: spec.cveId,
        cweId: spec.cweId,
        filePath: spec.filePath,
        startLine: spec.startLine,
        endpoint: spec.endpoint,
        title: spec.title
      }),
      externalFingerprint: null,
      source: spec.source,
      toolName: spec.toolName,
      ruleId: spec.ruleId || null,
      cveId: spec.cveId || null,
      cweId: spec.cweId || null,
      title: spec.title,
      description: spec.description,
      remediationGuidance: spec.remediationGuidance,
      filePath: spec.filePath || '',
      startLine: spec.startLine || null,
      endpoint: spec.endpoint || '',
      severity: risk.severity,
      effectiveSeverity: risk.effectiveSeverity,
      cvssVector: spec.cvssVector || null,
      cvssScore: risk.cvssScore,
      epssScore: risk.epssScore,
      isKev: risk.isKev,
      compositeRiskScore: risk.compositeRiskScore,
      priorityBucket: risk.priorityBucket,
      riskFactors: risk.factors,
      status: spec.status,
      ownerTeam: asset.ownerTeam,
      assigneeEmail: asset.ownerEmail,
      reportedBy: spec.reportedBy,
      internalNotes: spec.internalNotes || '',
      fixedBy: spec.fixedBy || null,
      fixCommitSha: spec.fixCommitSha || null,
      fixPrUrl: spec.fixPrUrl || null,
      fixNotes: spec.fixNotes || null,
      fixedAt: spec.fixedAt || null,
      verifiedBy: spec.verifiedBy || null,
      verifiedAt: spec.verifiedAt || null,
      retestNotes: spec.retestNotes || null,
      retestFailCount: spec.retestFailCount || 0,
      retestCertificate: null,
      activeWaiverId: spec.activeWaiverId || null,
      waiverExpiresAt: spec.waiverExpiresAt || null,
      vaultItemIds: [],
      occurrenceCount: 1,
      regressionCount: 0,
      discoveredAt: spec.discoveredAt,
      lastSeenAt: spec.discoveredAt,
      createdAt: spec.discoveredAt,
      updatedAt: spec.updatedAt || spec.discoveredAt,
      timeline: [
        { ts: spec.discoveredAt, event: 'FINDING_CREATED', actor: spec.reportedBy, note: `Initial triage (${risk.effectiveSeverity.toUpperCase()})` }
      ]
    };
    const sla = computeSlaStatus(f, DEFAULT_SLA_POLICY, spec.discoveredAt);
    f.slaDueAt = sla.dueAt;
    findings.push(f);
    return f;
  }

  // 1. Verified Fixed Critical IDOR with genuine Ed25519 VFRR1 certificate
  const f1 = makeFinding({
    id: 'fnd_seed_idor',
    refCode: 'VF-1001',
    assetId: 'ast_payment_core',
    engagementId: 'eng_q4_redpeak',
    source: 'pentest',
    toolName: 'RedPeak Manual Pentest',
    cweId: 'CWE-639',
    title: 'Cross-Tenant Payout Ledger IDOR via Unscoped payoutId Parameter',
    description: 'Authenticated merchant tokens could enumerate settlement records belonging to other tenants by mutating payoutId.',
    remediationGuidance: 'Enforce tenantId ownership predicate in repository SQL query and add cross-tenant integration tests.',
    endpoint: 'GET /v2/payouts/:payoutId',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N',
    epssScore: 0.72,
    isKev: false,
    status: 'verified_fixed',
    reportedBy: 'elena@redpeak.sec',
    internalNotes: 'Escalated directly to VP Eng; patched within 36 hours.',
    fixedBy: 'maya.payments@acme.dev',
    fixCommitSha: '9c82f1a4b2',
    fixPrUrl: 'https://github.com/acme-fintech/payment-core/pull/412',
    fixNotes: 'Added mandatory WHERE tenant_id = $2 check and tenant ownership unit tests.',
    fixedAt: daysAgo(12),
    verifiedBy: 'elena@redpeak.sec',
    verifiedAt: daysAgo(11),
    retestNotes: 'Replayed Burp request across 3 merchant tenants; all returned 403 Forbidden.',
    discoveredAt: daysAgo(14),
    updatedAt: daysAgo(11)
  });
  const f1Sla = computeSlaStatus(f1, DEFAULT_SLA_POLICY, f1.verifiedAt);
  const f1Cert = signEd25519Certificate({
    certId: 'vfrr_seed_1001',
    orgName: 'Acme FinTech Cloud Inc.',
    findingId: f1.id,
    refCode: f1.refCode,
    assetId: f1.assetId,
    cveId: f1.cveId,
    cweId: f1.cweId,
    effectiveSeverity: f1.effectiveSeverity,
    cvssScore: f1.cvssScore,
    isKev: f1.isKev,
    fixedBy: f1.fixedBy,
    fixCommitSha: f1.fixCommitSha,
    verifiedBy: f1.verifiedBy,
    verifiedAt: f1.verifiedAt,
    mttrHours: f1Sla.mttrHours,
    slaMet: f1Sla.slaMet,
    controls: ['SOC2_CC7_1', 'ISO27001_A8_8', 'PCI_DSS_4_0_REQ_6_3']
  }, signingKey, 'VFRR1');
  f1.retestCertificate = f1Cert;
  retests.push({
    id: 'ret_seed_1001',
    findingId: f1.id,
    refCode: f1.refCode,
    assetId: f1.assetId,
    verifierEmail: f1.verifiedBy,
    verifierRole: 'external_pentester',
    outcome: 'pass',
    notes: f1.retestNotes,
    evidenceSummary: 'Burp Repeater 403 cross-tenant proof verified',
    fixCommitSha: f1.fixCommitSha,
    verifiedAt: f1.verifiedAt,
    certificate: f1Cert
  });

  // 2. Ready for Retest High SSRF on Identity Gateway
  const f2 = makeFinding({
    id: 'fnd_seed_ssrf',
    refCode: 'VF-1002',
    assetId: 'ast_identity_gw',
    engagementId: 'eng_q4_redpeak',
    source: 'pentest',
    toolName: 'RedPeak Manual Pentest',
    cweId: 'CWE-918',
    title: 'Blind SSRF in OIDC Discovery Metadata Fetcher (IPv4-Mapped IPv6 Bypass)',
    description: 'JWKS discovery fetcher rejected 169.254.169.254 directly but permitted ::ffff:169.254.169.254.',
    remediationGuidance: 'Canonicalize IPv6-mapped IPv4 addresses prior to CIDR denylist enforcement.',
    endpoint: 'POST /sso/oidc/discover',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N',
    epssScore: 0.61,
    isKev: false,
    status: 'ready_for_retest',
    reportedBy: 'elena@redpeak.sec',
    internalNotes: 'CONFIDENTIAL INTERNAL NOTE: AWS IMDSv2 enforced at VPC layer so blast radius mitigated.',
    fixedBy: 'liam.iam@acme.dev',
    fixCommitSha: '4a71de90c3',
    fixPrUrl: 'https://github.com/acme-fintech/identity-gateway/pull/208',
    fixNotes: 'Added IPv4-mapped IPv6 dotted & hex parser in assertSafeUrl() and regression tests.',
    fixedAt: daysAgo(1),
    discoveredAt: daysAgo(6),
    updatedAt: daysAgo(1)
  });

  // Encrypt PoC evidence for f2 inside AES-256-GCM vault
  const pocId = 'poc_seed_ssrf_01';
  const pocAad = `vulnforge:poc:${pocId}:${f2.id}`;
  const pocPayload = 'POST /sso/oidc/discover HTTP/1.1\nHost: id.acme.dev\nContent-Type: application/json\n\n{"issuerUrl":"http://[::ffff:169.254.169.254]/latest/meta-data/"}';
  pocVault.push({
    id: pocId,
    findingId: f2.id,
    title: 'VF-1002 IPv6-Mapped SSRF HTTP Reproduction PoC',
    contentType: 'message/http',
    byteLength: Buffer.byteLength(pocPayload, 'utf8'),
    aadContext: pocAad,
    envelope: encryptVaultBlob(pocPayload, vaultKey, pocAad),
    createdBy: 'elena@redpeak.sec',
    createdAt: daysAgo(6)
  });
  f2.vaultItemIds.push(pocId);

  // 3. Open Critical CISA KEV on Payment Core (discovered 1 day ago, 3d KEV SLA)
  makeFinding({
    id: 'fnd_seed_kev',
    refCode: 'VF-1003',
    assetId: 'ast_payment_core',
    engagementId: 'eng_ci_sast',
    source: 'sarif:trivy',
    toolName: 'Trivy SCA',
    ruleId: 'CVE-2025-49112',
    cveId: 'CVE-2025-49112',
    cweId: 'CWE-502',
    title: 'Active CISA KEV Deserialization RCE in XML Settlement Parser',
    description: 'Vulnerable native XML settlement library allows unauthenticated remote code execution via crafted DTD entity.',
    remediationGuidance: 'Upgrade xml-settlement-parser to >= 4.8.2 and disable external DTD resolution.',
    filePath: 'services/settlement/xml-parser.js',
    startLine: 88,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    epssScore: 0.94,
    isKev: true,
    status: 'in_progress',
    reportedBy: 'appsec@acme.dev',
    internalNotes: 'Emergency patch PR #421 running CI canary.',
    discoveredAt: daysAgo(1),
    updatedAt: daysAgo(0.5)
  });

  // 4. Open High SLA-Breached Finding on Merchant Web Portal (discovered 38 days ago, 30d High SLA -> BREACHED)
  makeFinding({
    id: 'fnd_seed_xss_breach',
    refCode: 'VF-1004',
    assetId: 'ast_web_portal',
    engagementId: 'eng_q4_redpeak',
    source: 'pentest',
    toolName: 'RedPeak Manual Pentest',
    cweId: 'CWE-79',
    title: 'Stored XSS in Merchant Invoice Custom Footer Markdown Preview',
    description: 'Unsanitized SVG onload attribute renders inside admin preview iframe.',
    remediationGuidance: 'Strip SVG event attributes and apply strict Content-Security-Policy without unsafe-inline.',
    endpoint: 'POST /portal/invoices/preview',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N',
    epssScore: 0.42,
    isKev: false,
    status: 'triaged',
    reportedBy: 'elena@redpeak.sec',
    internalNotes: 'Breached 30d High SLA — escalated to Q4 sprint lock.',
    discoveredAt: daysAgo(38),
    updatedAt: daysAgo(5)
  });

  // 5. Risk Accepted Medium Finding on Analytics Worker with valid VFRA1 certificate
  const waiverExp = daysFromNow(45);
  const f5 = makeFinding({
    id: 'fnd_seed_waived',
    refCode: 'VF-1005',
    assetId: 'ast_analytics_worker',
    engagementId: 'eng_ci_sast',
    source: 'sarif:semgrep',
    toolName: 'Semgrep SAST',
    ruleId: 'js.crypto.weak-tls-legacy-partner',
    cweId: 'CWE-327',
    title: 'Legacy TLS 1.1 Client Fallback Enabled for Bank SFTP Bridge',
    description: 'Outbound ETL connector allows TLS 1.1 negotiation for a single legacy clearing partner.',
    remediationGuidance: 'Enforce TLS 1.3 minimum once partner finishes gateway migration.',
    filePath: 'workers/sftp-bridge.js',
    startLine: 142,
    cvssVector: 'CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
    epssScore: 0.04,
    isKev: false,
    status: 'risk_accepted',
    reportedBy: 'appsec@acme.dev',
    activeWaiverId: 'wvr_seed_1005',
    waiverExpiresAt: waiverExp,
    discoveredAt: daysAgo(25),
    updatedAt: daysAgo(20)
  });
  const w5Cert = signEd25519Certificate({
    certId: 'vfra_seed_1005',
    orgName: 'Acme FinTech Cloud Inc.',
    waiverId: 'wvr_seed_1005',
    findingId: f5.id,
    refCode: f5.refCode,
    assetId: f5.assetId,
    effectiveSeverity: f5.effectiveSeverity,
    isKev: false,
    requesterEmail: 'noah.data@acme.dev',
    approverEmail: 'ciso@acme.dev',
    compensatingControls: 'Dedicated IPsec VPN tunnel + mutual-TLS client cert + isolated egress subnet',
    approvedAt: daysAgo(20),
    expiresAt: waiverExp,
    controls: ['SOC2_CC7_1', 'ISO27001_A8_8', 'PCI_DSS_4_0_RISK_ACCEPTANCE']
  }, signingKey, 'VFRA1');
  waivers.push({
    id: 'wvr_seed_1005',
    findingId: f5.id,
    refCode: f5.refCode,
    assetId: f5.assetId,
    effectiveSeverity: f5.effectiveSeverity,
    isKev: false,
    requesterEmail: 'noah.data@acme.dev',
    justification: 'Clearing bank partner completing TLS 1.3 cutover next month.',
    compensatingControls: 'Dedicated IPsec VPN tunnel + mutual-TLS client cert + isolated egress subnet',
    durationDays: 65,
    status: 'approved',
    approverEmail: 'ciso@acme.dev',
    decisionNotes: 'Approved with compensating IPsec + mTLS controls; hard sunset in 45 days.',
    approvedAt: daysAgo(20),
    expiresAt: waiverExp,
    certificate: w5Cert,
    createdAt: daysAgo(21),
    updatedAt: daysAgo(20)
  });

  // 6. Clean Low Finding on Analytics Worker
  makeFinding({
    id: 'fnd_seed_low',
    refCode: 'VF-1006',
    assetId: 'ast_analytics_worker',
    engagementId: 'eng_ci_sast',
    source: 'sarif:semgrep',
    toolName: 'Semgrep SAST',
    ruleId: 'js.headers.server-banner',
    cweId: 'CWE-200',
    title: 'Verbose Health Endpoint Exposes Node Runtime Patch Version',
    description: 'Internal healthcheck returns process.version string.',
    remediationGuidance: 'Remove runtime version string from /healthz response payload.',
    filePath: 'workers/health.js',
    startLine: 19,
    cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N',
    epssScore: 0.01,
    isKev: false,
    status: 'open',
    reportedBy: 'appsec@acme.dev',
    discoveredAt: daysAgo(4),
    updatedAt: daysAgo(4)
  });

  const state = {
    version: '1.0.0',
    org: {
      name: 'Acme FinTech Cloud Inc.',
      slug: 'acme-fintech',
      domain: 'acme.dev',
      securityContact: 'security@acme.dev'
    },
    slaPolicy: { ...DEFAULT_SLA_POLICY },
    portalSecret,
    revokedPortalJtis: [],
    portalSessions: [],
    activeSigningKid: signingKey.kid,
    signingKeys: [signingKey],
    activeVaultKid: vaultKey.kid,
    vaultKeys: [vaultKey],
    apiKeys: [
      { id: randomId('key'), name: 'CISO Admin Master Key', role: 'admin', prefix: adminKey.prefix, hash: adminKey.hash, active: true, createdAt: daysAgo(90) },
      { id: randomId('key'), name: 'AppSec Lead Key', role: 'security_engineer', prefix: secKey.prefix, hash: secKey.hash, active: true, createdAt: daysAgo(90) },
      { id: randomId('key'), name: 'Engineering Remediation Key', role: 'engineering_lead', prefix: devKey.prefix, hash: devKey.hash, active: true, createdAt: daysAgo(90) },
      { id: randomId('key'), name: 'External Pentester API Key', role: 'external_pentester', prefix: ptrKey.prefix, hash: ptrKey.hash, active: true, createdAt: daysAgo(20) },
      { id: randomId('key'), name: 'SOC2 Auditor Read-Only Key', role: 'observer', prefix: obsKey.prefix, hash: obsKey.hash, active: true, createdAt: daysAgo(10) }
    ],
    bootstrapRawKeys: {
      admin: adminKey.raw,
      security_engineer: secKey.raw,
      engineering_lead: devKey.raw,
      external_pentester: ptrKey.raw,
      observer: obsKey.raw
    },
    assets,
    engagements,
    findings,
    retests,
    waivers,
    pocVault,
    postureCertificates: [],
    webhooks: [],
    webhookDeliveries: [],
    sweepCooldowns: {},
    auditLog: []
  };

  appendAudit(state, 'WORKSPACE_INITIALIZED', 'system', 'org', state.org.slug, {
    assets: assets.length,
    engagements: engagements.length,
    findings: findings.length,
    activeSigningKid: signingKey.kid,
    activeVaultKid: vaultKey.kid
  });

  return state;
}

module.exports = { createSeedState };
