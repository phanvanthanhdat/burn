'use strict';

const { createControl, createAuditWindow } = require('./framework-engine');
const { executeControlTest, submitManualEvidence } = require('./test-engine');
const {
  createPbcRequest,
  submitPbcEvidence,
  reviewPbcRequest,
  requestControlException,
  decideControlException,
} = require('./pbc-engine');
const { createVaultArtifact, createAuditorPortal } = require('./vault-engine');
const { issueWorkspacePostureCertificate } = require('./radar-engine');

function seedDemoWorkspace(store) {
  if (store.state.controls.length > 0 && store.state.apiKeys.length > 0) {
    return null;
  }

  const nowMs = Date.now();
  const daysAgo = (d) => new Date(nowMs - d * 86400 * 1000).toISOString();
  const daysFromNow = (d) => new Date(nowMs + d * 86400 * 1000).toISOString();

  const keys = {
    admin: store.createApiKey({ name: 'Platform Compliance Admin', role: 'admin', createdBy: 'seed@meridian.local' }),
    complianceLead: store.createApiKey({ name: 'VP Compliance Lead', role: 'compliance_lead', createdBy: 'seed@meridian.local' }),
    controlOwner: store.createApiKey({ name: 'Cloud Security Control Owner', role: 'control_owner', createdBy: 'seed@meridian.local' }),
    securityReviewer: store.createApiKey({ name: 'Principal Security Reviewer', role: 'security_reviewer', createdBy: 'seed@meridian.local' }),
    auditor: store.createApiKey({
      name: 'External CPA Auditor (SOC2)',
      role: 'auditor',
      allowedFrameworks: ['SOC2', 'ISO27001'],
      createdBy: 'seed@meridian.local',
    }),
    observer: store.createApiKey({ name: 'Executive Dashboard Observer', role: 'observer', createdBy: 'seed@meridian.local' }),
  };

  const soc2Window = createAuditWindow(
    store,
    {
      name: 'SOC 2 Type II — FY2026 Observation Window',
      framework: 'SOC2',
      windowType: 'type2_observation',
      auditorFirm: 'A-LIGN Independent Assurance LLP',
      leadAuditorEmail: 'elena.vance@align-audit.local',
      periodStart: daysAgo(120),
      periodEnd: daysFromNow(60),
      status: 'fieldwork',
    },
    'compliance-lead@meridian.local'
  );

  createAuditWindow(
    store,
    {
      name: 'ISO/IEC 27001:2022 Annual Surveillance Audit',
      framework: 'ISO27001',
      windowType: 'type2_observation',
      auditorFirm: 'BSI Global Assurance',
      leadAuditorEmail: 'm.keller@bsi-audit.local',
      periodStart: daysAgo(90),
      periodEnd: daysFromNow(90),
      status: 'active',
    },
    'compliance-lead@meridian.local'
  );

  // 10 Unified Crosswalk Controls ("Collect Once, Comply Many")
  const cMfa = createControl(
    store,
    {
      controlCode: 'IAM-MFA-01',
      title: 'Phishing-Resistant MFA Enforced for 100% of Production & IdP Users',
      description: 'All active AWS IAM and Okta SSO users must have hardware/TOTP MFA enrolled with zero password-only production accounts.',
      domain: 'CC6',
      severity: 'critical',
      evidenceType: 'automated_test',
      collectorSource: 'okta_aws_iam_collector',
      frequencyDays: 7,
      ownerEmail: 'iam-lead@meridian.local',
      frameworkMappings: [
        { framework: 'SOC2', criterion: 'CC6.1', title: 'Logical Access Security' },
        { framework: 'ISO27001', criterion: 'A.8.5', title: 'Secure Authentication' },
        { framework: 'HIPAA', criterion: '164.312(d)', title: 'Person or Entity Authentication' },
        { framework: 'PCI_DSS_4', criterion: 'REQ8.4.2', title: 'MFA for All Access to CDE' },
      ],
      assertionRules: [
        {
          id: 'all_users_mfa_enabled',
          field: 'users',
          operator: 'all_match',
          itemField: 'mfaEnabled',
          value: true,
          entityIdField: 'email',
          description: 'Every active IdP/IAM user must have mfaEnabled=true',
        },
        {
          id: 'no_root_access_keys',
          field: 'awsRootAccessKeysActive',
          operator: 'eq',
          value: 0,
          description: 'AWS root account must have zero active access keys',
        },
      ],
    },
    'compliance-lead@meridian.local'
  );

  const cPrReview = createControl(
    store,
    {
      controlCode: 'CHG-PR-02',
      title: 'Mandatory Peer Code Review & Branch Protection on Production Repositories',
      description: 'All production repositories require >= 1 independent reviewer approval, dismissed stale reviews, and no direct force pushes.',
      domain: 'CC8',
      severity: 'critical',
      evidenceType: 'automated_test',
      collectorSource: 'github_org_collector',
      frequencyDays: 7,
      ownerEmail: 'eng-platform@meridian.local',
      frameworkMappings: [
        { framework: 'SOC2', criterion: 'CC8.1', title: 'Change Management Authorization' },
        { framework: 'ISO27001', criterion: 'A.8.32', title: 'Change Management' },
        { framework: 'PCI_DSS_4', criterion: 'REQ6.5.1', title: 'Change Control Procedures' },
      ],
      assertionRules: [
        {
          id: 'branch_protection_enabled',
          field: 'repositories',
          operator: 'all_match',
          itemField: 'branchProtection',
          value: true,
          entityIdField: 'repo',
          description: 'Every production repository must enable main branch protection',
        },
        {
          id: 'min_approvals_enforced',
          field: 'repositories',
          operator: 'all_match',
          itemField: 'requiredApprovals',
          value: { gte: 1 },
          entityIdField: 'repo',
          description: 'At least 1 peer approval required before merge',
        },
      ],
    },
    'compliance-lead@meridian.local'
  );

  const cEncrypt = createControl(
    store,
    {
      controlCode: 'DAT-ENC-03',
      title: 'AES-256 Encryption at Rest for All Production Databases & Buckets',
      description: 'Production RDS PostgreSQL clusters, S3 buckets, and EBS volumes must enforce KMS-backed encryption at rest.',
      domain: 'CC6',
      severity: 'critical',
      evidenceType: 'automated_test',
      collectorSource: 'aws_kms_rds_collector',
      frequencyDays: 14,
      ownerEmail: 'infra-sec@meridian.local',
      frameworkMappings: [
        { framework: 'SOC2', criterion: 'CC6.7', title: 'Data Encryption Protection' },
        { framework: 'ISO27001', criterion: 'A.8.24', title: 'Use of Cryptography' },
        { framework: 'HIPAA', criterion: '164.312(a)(2)(iv)', title: 'ePHI Encryption' },
        { framework: 'PCI_DSS_4', criterion: 'REQ3.5.1', title: 'PAN Stored Unreadable' },
      ],
      assertionRules: [
        {
          id: 'all_datastores_encrypted',
          field: 'datastores',
          operator: 'all_match',
          itemField: 'encryptedAtRest',
          value: true,
          entityIdField: 'resourceId',
          description: 'All production datastores must have encryptedAtRest=true',
        },
        {
          id: 'no_public_buckets',
          field: 'datastores',
          operator: 'none_match',
          itemField: 'publicAccess',
          value: true,
          entityIdField: 'resourceId',
          description: 'Zero production datastores may allow public access',
        },
      ],
    },
    'compliance-lead@meridian.local'
  );

  const cBackup = createControl(
    store,
    {
      controlCode: 'BCP-RST-04',
      title: 'Automated Production Database Backup & Quarterly Restore Verification',
      description: 'Point-in-time recovery backups run daily and full restore verification completes within 60-minute RTO SLA.',
      domain: 'A1',
      severity: 'high',
      evidenceType: 'automated_test',
      collectorSource: 'backup_drill_collector',
      frequencyDays: 30,
      ownerEmail: 'sre-lead@meridian.local',
      frameworkMappings: [
        { framework: 'SOC2', criterion: 'A1.2', title: 'Recovery & Backup Testing' },
        { framework: 'ISO27001', criterion: 'A.8.13', title: 'Information Backup' },
        { framework: 'HIPAA', criterion: '164.308(a)(7)', title: 'Contingency Plan' },
      ],
      assertionRules: [
        {
          id: 'restore_verified',
          field: 'lastRestoreVerified',
          operator: 'eq',
          value: true,
          description: 'Latest restore test must succeed with checksum match',
        },
        {
          id: 'rto_within_sla',
          field: 'measuredRtoMinutes',
          operator: 'lte',
          value: 60,
          description: 'Measured RTO must be <= 60 minutes',
        },
      ],
    },
    'compliance-lead@meridian.local'
  );

  const cVuln = createControl(
    store,
    {
      controlCode: 'SEC-VLN-05',
      title: 'Zero Overdue Critical/High Production CVEs Beyond Remediation SLA',
      description: 'Critical vulnerabilities remediated within 7 days and High within 30 days across all container images and hosts.',
      domain: 'CC7',
      severity: 'high',
      evidenceType: 'automated_test',
      collectorSource: 'vuln_scanner_collector',
      frequencyDays: 14,
      ownerEmail: 'appsec@meridian.local',
      frameworkMappings: [
        { framework: 'SOC2', criterion: 'CC7.1', title: 'Vulnerability Detection & Remediation' },
        { framework: 'ISO27001', criterion: 'A.8.8', title: 'Technical Vulnerability Management' },
        { framework: 'PCI_DSS_4', criterion: 'REQ11.3.1', title: 'Internal Vulnerability Scans' },
      ],
      assertionRules: [
        {
          id: 'zero_overdue_critical',
          field: 'findings',
          operator: 'max_count',
          itemField: 'slaBreached',
          value: true,
          maxCount: 0,
          entityIdField: 'cve',
          description: 'Zero SLA-breached vulnerabilities allowed in production',
        },
      ],
    },
    'compliance-lead@meridian.local'
  );

  const cMdm = createControl(
    store,
    {
      controlCode: 'END-MDM-06',
      title: 'Endpoint Disk Encryption (FileVault/BitLocker) & EDR Agent Coverage >= 98%',
      description: 'All corporate laptops must enroll in MDM with full-disk encryption and active EDR telemetry.',
      domain: 'CC6',
      severity: 'high',
      evidenceType: 'automated_test',
      collectorSource: 'kandji_crowdstrike_collector',
      frequencyDays: 14,
      ownerEmail: 'it-ops@meridian.local',
      frameworkMappings: [
        { framework: 'SOC2', criterion: 'CC6.7', title: 'Endpoint Encryption' },
        { framework: 'ISO27001', criterion: 'A.8.1', title: 'User Endpoint Devices' },
        { framework: 'HIPAA', criterion: '164.310(d)(1)', title: 'Device & Media Controls' },
      ],
      assertionRules: [
        {
          id: 'disk_encryption_ratio',
          field: 'devices',
          operator: 'min_ratio',
          itemField: 'diskEncrypted',
          value: true,
          minRatio: 0.98,
          entityIdField: 'serial',
          description: 'At least 98% of managed endpoints must have disk encryption active',
        },
        {
          id: 'edr_active_ratio',
          field: 'devices',
          operator: 'min_ratio',
          itemField: 'edrHealthy',
          value: true,
          minRatio: 0.98,
          entityIdField: 'serial',
          description: 'At least 98% of managed endpoints must have healthy EDR',
        },
      ],
    },
    'compliance-lead@meridian.local'
  );

  const cTls = createControl(
    store,
    {
      controlCode: 'NET-TLS-07',
      title: 'TLS 1.2+ / HSTS Enforced on All External API & Customer Ingress Endpoints',
      description: 'Deprecated TLS 1.0/1.1 ciphers disabled and valid certificates maintained with >= 14 days remaining.',
      domain: 'CC6',
      severity: 'critical',
      evidenceType: 'automated_test',
      collectorSource: 'tls_ingress_collector',
      frequencyDays: 14,
      ownerEmail: 'infra-sec@meridian.local',
      frameworkMappings: [
        { framework: 'SOC2', criterion: 'CC6.7', title: 'Transmission Security' },
        { framework: 'ISO27001', criterion: 'A.8.20', title: 'Networks Security' },
        { framework: 'HIPAA', criterion: '164.312(e)(1)', title: 'Transmission Security' },
        { framework: 'PCI_DSS_4', criterion: 'REQ4.2.1', title: 'Strong Cryptography in Transit' },
      ],
      assertionRules: [
        {
          id: 'min_tls_1_2',
          field: 'endpoints',
          operator: 'all_match',
          itemField: 'tlsVersion',
          value: { in: ['TLSv1.2', 'TLSv1.3'] },
          entityIdField: 'host',
          description: 'All external endpoints must negotiate TLSv1.2 or TLSv1.3 only',
        },
        {
          id: 'cert_days_remaining',
          field: 'endpoints',
          operator: 'all_match',
          itemField: 'daysRemaining',
          value: { gte: 14 },
          entityIdField: 'host',
          description: 'All TLS certificates must have >= 14 days before expiry',
        },
      ],
    },
    'compliance-lead@meridian.local'
  );

  const cUar = createControl(
    store,
    {
      controlCode: 'IAM-UAR-08',
      title: 'Quarterly Privileged User Access Review & Manager Certification',
      description: 'Managers review and certify production AWS, DB, and GitHub admin privileges every 90 days.',
      domain: 'CC6',
      severity: 'high',
      evidenceType: 'manual_upload',
      collectorSource: 'accessforge_export',
      frequencyDays: 90,
      ownerEmail: 'iam-lead@meridian.local',
      frameworkMappings: [
        { framework: 'SOC2', criterion: 'CC6.2', title: 'User Access Reviews' },
        { framework: 'ISO27001', criterion: 'A.5.18', title: 'Access Rights' },
        { framework: 'PCI_DSS_4', criterion: 'REQ7.2.4', title: 'Periodic Account Review' },
      ],
      assertionRules: [],
    },
    'compliance-lead@meridian.local'
  );

  const cLog = createControl(
    store,
    {
      controlCode: 'MON-LOG-09',
      title: 'Centralized Immutable Security Logging & 365-Day Retention Active',
      description: 'CloudTrail, Kubernetes audit logs, and application auth logs stream continuously to tamper-evident storage.',
      domain: 'CC7',
      severity: 'medium',
      evidenceType: 'automated_test',
      collectorSource: 'siem_log_collector',
      frequencyDays: 14,
      ownerEmail: 'sre-lead@meridian.local',
      frameworkMappings: [
        { framework: 'SOC2', criterion: 'CC7.2', title: 'Security Monitoring & Logging' },
        { framework: 'ISO27001', criterion: 'A.8.15', title: 'Logging' },
        { framework: 'HIPAA', criterion: '164.312(b)', title: 'Audit Controls' },
        { framework: 'PCI_DSS_4', criterion: 'REQ10.5.1', title: 'Audit Log Retention >= 12 Months' },
      ],
      assertionRules: [
        {
          id: 'retention_days_365',
          field: 'retentionDays',
          operator: 'gte',
          value: 365,
          description: 'Immutable log retention must be >= 365 days',
        },
        {
          id: 'cloudtrail_multi_region',
          field: 'cloudTrailMultiRegion',
          operator: 'eq',
          value: true,
          description: 'Multi-region CloudTrail must be active',
        },
      ],
    },
    'compliance-lead@meridian.local'
  );

  const cVendor = createControl(
    store,
    {
      controlCode: 'VND-TPR-10',
      title: 'Annual Critical Subprocessor & Vendor Security Risk Assessment',
      description: 'All Tier-1 subprocessors maintain current SOC 2 Type II / ISO 27001 certificates reviewed annually.',
      domain: 'CC9',
      severity: 'medium',
      evidenceType: 'manual_upload',
      collectorSource: 'vendorforge_export',
      frequencyDays: 90,
      ownerEmail: 'compliance-lead@meridian.local',
      frameworkMappings: [
        { framework: 'SOC2', criterion: 'CC9.2', title: 'Vendor Risk Management' },
        { framework: 'ISO27001', criterion: 'A.5.19', title: 'Supplier Relationships' },
      ],
      assertionRules: [],
    },
    'compliance-lead@meridian.local'
  );

  // Run automated passing tests across controls (giving realistic Type II history)
  const mfaRun = executeControlTest(
    store,
    cMfa.id,
    {
      evaluatedAt: daysAgo(2),
      snapshot: {
        awsRootAccessKeysActive: 0,
        users: [
          { email: 'alice@meridian.local', mfaEnabled: true, role: 'admin' },
          { email: 'bob@meridian.local', mfaEnabled: true, role: 'sre' },
          { email: 'carol@meridian.local', mfaEnabled: true, role: 'engineer' },
        ],
      },
    },
    'okta-collector@meridian.local'
  );

  const prRun = executeControlTest(
    store,
    cPrReview.id,
    {
      evaluatedAt: daysAgo(1),
      snapshot: {
        repositories: [
          { repo: 'meridian/core-api', branchProtection: true, requiredApprovals: 2 },
          { repo: 'meridian/billing-ledger', branchProtection: true, requiredApprovals: 2 },
          { repo: 'meridian/infra-terraform', branchProtection: true, requiredApprovals: 1 },
        ],
      },
    },
    'github-collector@meridian.local'
  );

  const encRun = executeControlTest(
    store,
    cEncrypt.id,
    {
      evaluatedAt: daysAgo(3),
      snapshot: {
        datastores: [
          { resourceId: 'rds-prod-primary', encryptedAtRest: true, publicAccess: false },
          { resourceId: 's3-customer-docs-prod', encryptedAtRest: true, publicAccess: false },
          { resourceId: 'rds-analytics-replica', encryptedAtRest: true, publicAccess: false },
        ],
      },
    },
    'aws-collector@meridian.local'
  );

  executeControlTest(
    store,
    cBackup.id,
    {
      evaluatedAt: daysAgo(5),
      snapshot: { lastRestoreVerified: true, measuredRtoMinutes: 24, targetDb: 'rds-prod-primary' },
    },
    'sre-collector@meridian.local'
  );

  // Failing vuln scan control covered by an approved Dual-Control Exception (EFEX1)!
  executeControlTest(
    store,
    cVuln.id,
    {
      evaluatedAt: daysAgo(1),
      snapshot: {
        findings: [
          { cve: 'CVE-2026-41190', package: 'legacy-pdf-worker', severity: 'high', slaBreached: true },
        ],
      },
    },
    'appsec-collector@meridian.local'
  );

  const vulnException = requestControlException(
    store,
    {
      controlId: cVuln.id,
      justification: 'Legacy PDF microservice scheduled for container replacement in Sprint 44; upstream patch breaks glibc ABI.',
      compensatingControl: 'Container isolated on non-routable egress-blocked subnet with WAF virtual patching and read-only rootfs.',
      durationDays: 21,
      requestedBy: 'appsec@meridian.local',
    },
    'appsec@meridian.local'
  );
  decideControlException(
    store,
    vulnException.id,
    {
      decision: 'approve',
      approver: 'ciso@meridian.local',
      notes: 'Verified network isolation and WAF rule compensating controls for 21-day migration window.',
    },
    'ciso@meridian.local',
    'security_reviewer'
  );

  executeControlTest(
    store,
    cMdm.id,
    {
      evaluatedAt: daysAgo(2),
      snapshot: {
        devices: [
          { serial: 'C02X1001', diskEncrypted: true, edrHealthy: true },
          { serial: 'C02X1002', diskEncrypted: true, edrHealthy: true },
          { serial: 'C02X1003', diskEncrypted: true, edrHealthy: true },
        ],
      },
    },
    'mdm-collector@meridian.local'
  );

  executeControlTest(
    store,
    cTls.id,
    {
      evaluatedAt: daysAgo(1),
      snapshot: {
        endpoints: [
          { host: 'api.meridiancloud.io', tlsVersion: 'TLSv1.3', daysRemaining: 74 },
          { host: 'app.meridiancloud.io', tlsVersion: 'TLSv1.3', daysRemaining: 74 },
        ],
      },
    },
    'tls-collector@meridian.local'
  );

  const uarEv = submitManualEvidence(
    store,
    cUar.id,
    {
      title: 'Q3 2026 Production Privileged User Access Review Sign-Off',
      evidenceKind: 'manager_certification_export',
      sourceSystem: 'AccessForge',
      summary: '100% of 42 privileged accounts reviewed; 3 ex-contractor tokens revoked.',
      content: 'UAR-2026-Q3 CERTIFIED: 42/42 production IAM/DB accounts attested by engineering managers. 3 orphaned accounts revoked within 24h.',
      collectedAt: daysAgo(12),
      validDays: 90,
    },
    'iam-lead@meridian.local'
  );

  executeControlTest(
    store,
    cLog.id,
    {
      evaluatedAt: daysAgo(4),
      snapshot: { retentionDays: 400, cloudTrailMultiRegion: true, s3ObjectLock: 'COMPLIANCE' },
    },
    'siem-collector@meridian.local'
  );

  submitManualEvidence(
    store,
    cVendor.id,
    {
      title: '2026 Tier-1 Subprocessor Security & SOC 2 Type II Review',
      evidenceKind: 'tprm_assessment_packet',
      sourceSystem: 'VendorForge',
      summary: 'AWS, Cloudflare, Stripe, and Datadog SOC2 Type II bridge letters verified.',
      content: 'Annual vendor risk review completed for 12 Tier-1 subprocessors; zero unmitigated high-risk findings.',
      collectedAt: daysAgo(20),
      validDays: 90,
    },
    'compliance-lead@meridian.local'
  );

  // Encrypted Vault Artifacts
  const vaultBridge = createVaultArtifact(
    store,
    {
      title: 'Annual External Gray-Box Penetration Test Executive Attestation (2026)',
      artifactType: 'pentest_attestation',
      classification: 'auditor_shareable',
      controlId: cVuln.id,
      frameworks: ['SOC2', 'ISO27001', 'PCI_DSS_4'],
      content: 'CONFIDENTIAL PENTEST SUMMARY: Performed by Bishop Fox. 0 Critical, 0 High open after retest on 2026-10-15.',
    },
    'compliance-lead@meridian.local'
  );

  createVaultArtifact(
    store,
    {
      title: 'Internal HR Background Check Raw Verification Roster (Restricted PII)',
      artifactType: 'hr_background_roster',
      classification: 'restricted',
      controlId: cUar.id,
      frameworks: ['SOC2'],
      content: 'RESTRICTED INTERNAL ONLY: Checkr verification batch #2026-Q3 — 18/18 hires cleared prior to start date.',
    },
    'compliance-lead@meridian.local'
  );

  // Auditor PBC Requests
  const pbc1 = createPbcRequest(
    store,
    {
      pbcCode: 'PBC-001',
      title: 'Production IAM & Okta MFA Population Evidence (CC6.1)',
      description: 'Provide timestamped automated population export proving 100% MFA enforcement and zero active AWS root access keys.',
      framework: 'SOC2',
      auditWindowId: soc2Window.id,
      controlId: cMfa.id,
      priority: 'critical',
      dueAt: daysFromNow(5),
    },
    'elena.vance@align-audit.local'
  );
  submitPbcEvidence(
    store,
    pbc1.id,
    {
      testRunIds: [mfaRun.run.id],
      notes: 'Attached automated Okta/AWS IAM collector test run with signed EFCT1 certificate.',
    },
    'iam-lead@meridian.local'
  );
  reviewPbcRequest(
    store,
    pbc1.id,
    {
      decision: 'accept',
      notes: 'Verified 100% MFA population and Ed25519 EFCT1 digest. Accepted without exception.',
    },
    'elena.vance@align-audit.local'
  );

  const pbc2 = createPbcRequest(
    store,
    {
      pbcCode: 'PBC-002',
      title: 'Production Repository Branch Protection & PR Review Sample (CC8.1)',
      description: 'Provide GitHub branch protection configuration proof across core production repositories.',
      framework: 'SOC2',
      auditWindowId: soc2Window.id,
      controlId: cPrReview.id,
      priority: 'high',
      dueAt: daysFromNow(7),
    },
    'elena.vance@align-audit.local'
  );
  submitPbcEvidence(
    store,
    pbc2.id,
    {
      testRunIds: [prRun.run.id],
      notes: 'Submitted latest automated GitHub org branch protection test evidence.',
    },
    'eng-platform@meridian.local'
  );

  const pbc3 = createPbcRequest(
    store,
    {
      pbcCode: 'PBC-003',
      title: 'Q3 Quarterly Privileged User Access Review & Pentest Summary (CC6.2 / CC7.1)',
      description: 'Provide signed Q3 UAR completion pack and 2026 external pentest attestation letter.',
      framework: 'SOC2',
      auditWindowId: soc2Window.id,
      controlId: cUar.id,
      priority: 'high',
      dueAt: daysFromNow(10),
    },
    'elena.vance@align-audit.local'
  );
  submitPbcEvidence(
    store,
    pbc3.id,
    {
      evidenceIds: [uarEv.evidence.id],
      vaultArtifactIds: [vaultBridge.id],
      notes: 'Attached Q3 UAR sign-off and auditor-shareable 2026 pentest attestation.',
    },
    'compliance-lead@meridian.local'
  );

  createPbcRequest(
    store,
    {
      pbcCode: 'PBC-004',
      title: 'Production KMS Key Rotation Policy & RDS Encryption Snapshot (A.8.24)',
      description: 'Provide AWS KMS encryption configuration evidence for ISO 27001 surveillance fieldwork.',
      framework: 'ISO27001',
      controlId: cEncrypt.id,
      priority: 'medium',
      dueAt: daysFromNow(14),
    },
    'm.keller@bsi-audit.local'
  );

  // Demo Zero-Leakage External Auditor PBC Room Portal (PIN: 4920)
  createAuditorPortal(
    store,
    {
      slug: 'meridian-soc2-type2-2026',
      name: 'Meridian Cloud — SOC 2 Type II External Auditor PBC Room',
      auditorFirm: 'A-LIGN Independent Assurance LLP',
      auditorEmail: 'elena.vance@align-audit.local',
      allowedFrameworks: ['SOC2'],
      auditWindowId: soc2Window.id,
      pin: '4920',
      allowPbcSubmission: true,
    },
    'compliance-lead@meridian.local'
  );

  // Issue initial signed Workspace Posture Certificate
  issueWorkspacePostureCertificate(store, 'compliance-lead@meridian.local');

  return {
    keys,
    demoPortalSlug: 'meridian-soc2-type2-2026',
    demoPortalPin: '4920',
    soc2WindowId: soc2Window.id,
    sampleIds: {
      mfaControlId: cMfa.id,
      vulnControlId: cVuln.id,
      encControlId: cEncrypt.id,
      mfaRunId: mfaRun.run.id,
      encRunId: encRun.run.id,
      pbc1Id: pbc1.id,
      pbc2Id: pbc2.id,
      vaultBridgeId: vaultBridge.id,
    },
  };
}

module.exports = { seedDemoWorkspace };
