'use strict';

const {
  randomId,
  sha256Hex,
  hashPin,
  signToken,
  generateEd25519Keypair,
  signEd25519Certificate,
  generateVaultKey,
  encryptVaultBlob,
  appendAudit
} = require('./security');

const DEMO_ADMIN_KEY = 'acf_adm_demo_accessforge_admin_key_2026_v1';

function createInitialState(options = {}) {
  const now = new Date();
  const nowIso = now.toISOString();
  const daysAgo = (d) => new Date(now.getTime() - d * 86400000).toISOString();
  const hoursFromNow = (h) => new Date(now.getTime() + h * 3600000).toISOString();
  const daysFromNow = (d) => new Date(now.getTime() + d * 86400000).toISOString();

  const signingKey = generateEd25519Keypair('afk_primary_v1');
  const vaultKey = generateVaultKey('afv_primary_v1');
  const portalSecret = options.portalSecret || `af_portal_${sha256Hex('accessforge-portal-secret-2026').slice(0, 32)}`;

  const identities = [
    {
      id: 'usr_elena',
      name: 'Elena Vance',
      email: 'elena.vance@acmefincloud.io',
      title: 'VP of Engineering',
      department: 'Engineering',
      managerEmail: 'david.park@acmefincloud.io',
      status: 'active',
      hiredAt: daysAgo(720),
      terminatedAt: null
    },
    {
      id: 'usr_david',
      name: 'David Park',
      email: 'david.park@acmefincloud.io',
      title: 'Chief Information Security Officer',
      department: 'Security',
      managerEmail: null,
      status: 'active',
      hiredAt: daysAgo(900),
      terminatedAt: null
    },
    {
      id: 'usr_priya',
      name: 'Priya Nair',
      email: 'priya.nair@acmefincloud.io',
      title: 'Staff Infrastructure Engineer',
      department: 'Engineering',
      managerEmail: 'elena.vance@acmefincloud.io',
      status: 'active',
      hiredAt: daysAgo(540),
      terminatedAt: null
    },
    {
      id: 'usr_marcus',
      name: 'Marcus Chen',
      email: 'marcus.chen@acmefincloud.io',
      title: 'Former Backend Engineer',
      department: 'Engineering',
      managerEmail: 'elena.vance@acmefincloud.io',
      status: 'terminated',
      hiredAt: daysAgo(600),
      terminatedAt: daysAgo(12)
    },
    {
      id: 'usr_sofia',
      name: 'Sofia Morales',
      email: 'sofia.morales@acmefincloud.io',
      title: 'Finance Operations Manager',
      department: 'Finance',
      managerEmail: 'david.park@acmefincloud.io',
      status: 'active',
      hiredAt: daysAgo(410),
      terminatedAt: null
    },
    {
      id: 'usr_liam',
      name: 'Liam OConnor',
      email: 'liam.oconnor@acmefincloud.io',
      title: 'Senior DevOps Engineer',
      department: 'Engineering',
      managerEmail: 'elena.vance@acmefincloud.io',
      status: 'active',
      hiredAt: daysAgo(310),
      terminatedAt: null
    },
    {
      id: 'usr_hannah',
      name: 'Hannah Kim',
      email: 'hannah.kim@acmefincloud.io',
      title: 'IT Operations Specialist',
      department: 'IT',
      managerEmail: 'david.park@acmefincloud.io',
      status: 'active',
      hiredAt: daysAgo(260),
      terminatedAt: null
    }
  ];

  const applications = [
    {
      id: 'app_aws_prod',
      slug: 'aws-prod',
      name: 'AWS Production Account',
      category: 'Cloud Infrastructure',
      criticality: 'tier1_critical',
      ownerEmail: 'elena.vance@acmefincloud.io',
      requireDualControl: true,
      maxJitTtlMinutes: 240,
      ssoEnforced: true
    },
    {
      id: 'app_pg_ledger',
      slug: 'postgres-ledger',
      name: 'PostgreSQL Core Ledger',
      category: 'Database',
      criticality: 'tier1_critical',
      ownerEmail: 'david.park@acmefincloud.io',
      requireDualControl: true,
      maxJitTtlMinutes: 120,
      ssoEnforced: true
    },
    {
      id: 'app_github_ent',
      slug: 'github-enterprise',
      name: 'GitHub Enterprise',
      category: 'Source Control',
      criticality: 'tier1_critical',
      ownerEmail: 'elena.vance@acmefincloud.io',
      requireDualControl: true,
      maxJitTtlMinutes: 240,
      ssoEnforced: true
    },
    {
      id: 'app_stripe_treasury',
      slug: 'stripe-treasury',
      name: 'Stripe Treasury & Payouts',
      category: 'Financial',
      criticality: 'tier1_critical',
      ownerEmail: 'sofia.morales@acmefincloud.io',
      requireDualControl: true,
      maxJitTtlMinutes: 120,
      ssoEnforced: true
    },
    {
      id: 'app_snowflake',
      slug: 'snowflake-bi',
      name: 'Snowflake Analytics Warehouse',
      category: 'Data Warehouse',
      criticality: 'tier2_important',
      ownerEmail: 'elena.vance@acmefincloud.io',
      requireDualControl: false,
      maxJitTtlMinutes: 360,
      ssoEnforced: true
    },
    {
      id: 'app_okta_admin',
      slug: 'okta-admin',
      name: 'Okta Identity Admin Console',
      category: 'Identity Provider',
      criticality: 'tier1_critical',
      ownerEmail: 'david.park@acmefincloud.io',
      requireDualControl: true,
      maxJitTtlMinutes: 120,
      ssoEnforced: true
    }
  ];

  const sodRules = [
    {
      id: 'sod_prod_deploy',
      code: 'SOD-001',
      name: 'Code Merge Admin + Production Deploy Admin',
      severity: 'critical',
      enforcement: 'hard_block',
      frameworkRef: 'SOC2 CC8.1 / CC6.1',
      enabled: true,
      sideA: { appId: 'app_github_ent', role: 'repo_admin' },
      sideB: { appId: 'app_aws_prod', role: 'prod_deploy_admin' },
      rationale: 'Prevents a single engineer from both approving/merging unreviewed code and deploying it directly to production.'
    },
    {
      id: 'sod_payment_dual',
      code: 'SOD-002',
      name: 'Treasury Payout Initiator + Ledger Superuser',
      severity: 'critical',
      enforcement: 'hard_block',
      frameworkRef: 'SOX / SOC2 CC6.1',
      enabled: true,
      sideA: { appId: 'app_stripe_treasury', role: 'payout_initiator' },
      sideB: { appId: 'app_pg_ledger', role: 'db_superuser' },
      rationale: 'Separates fund disbursement from direct database ledger mutation to prevent financial fraud.'
    },
    {
      id: 'sod_idp_db',
      code: 'SOD-003',
      name: 'IdP Super Admin + Production DB Superuser',
      severity: 'high',
      enforcement: 'hard_block',
      frameworkRef: 'ISO 27001 A.5.15',
      enabled: true,
      sideA: { appId: 'app_okta_admin', role: 'super_admin' },
      sideB: { appId: 'app_pg_ledger', role: 'db_superuser' },
      rationale: 'Prevents identity provider administrators from unilaterally elevating into financial production databases.'
    }
  ];

  const entitlements = [
    {
      id: 'ent_01',
      identityId: 'usr_marcus',
      userEmail: 'marcus.chen@acmefincloud.io',
      appId: 'app_aws_prod',
      role: 'prod_admin',
      privilegeLevel: 'admin',
      status: 'active',
      isJit: false,
      mfaEnabled: true,
      grantedAt: daysAgo(400),
      lastUsedAt: daysAgo(15)
    },
    {
      id: 'ent_02',
      identityId: 'usr_priya',
      userEmail: 'priya.nair@acmefincloud.io',
      appId: 'app_github_ent',
      role: 'repo_admin',
      privilegeLevel: 'admin',
      status: 'active',
      isJit: false,
      mfaEnabled: true,
      grantedAt: daysAgo(210),
      lastUsedAt: daysAgo(2)
    },
    {
      id: 'ent_03',
      identityId: 'usr_priya',
      userEmail: 'priya.nair@acmefincloud.io',
      appId: 'app_aws_prod',
      role: 'prod_deploy_admin',
      privilegeLevel: 'deploy_prod',
      status: 'active',
      isJit: false,
      mfaEnabled: true,
      grantedAt: daysAgo(180),
      lastUsedAt: daysAgo(4)
    },
    {
      id: 'ent_04',
      identityId: 'usr_priya',
      userEmail: 'priya.nair@acmefincloud.io',
      appId: 'app_snowflake',
      role: 'warehouse_admin',
      privilegeLevel: 'admin',
      status: 'active',
      isJit: false,
      mfaEnabled: true,
      grantedAt: daysAgo(300),
      lastUsedAt: daysAgo(118)
    },
    {
      id: 'ent_05',
      identityId: 'usr_elena',
      userEmail: 'elena.vance@acmefincloud.io',
      appId: 'app_github_ent',
      role: 'org_maintainer',
      privilegeLevel: 'write',
      status: 'active',
      isJit: false,
      mfaEnabled: true,
      grantedAt: daysAgo(500),
      lastUsedAt: daysAgo(1)
    },
    {
      id: 'ent_06',
      identityId: 'usr_sofia',
      userEmail: 'sofia.morales@acmefincloud.io',
      appId: 'app_stripe_treasury',
      role: 'payout_initiator',
      privilegeLevel: 'billing_approve',
      status: 'active',
      isJit: false,
      mfaEnabled: true,
      grantedAt: daysAgo(320),
      lastUsedAt: daysAgo(1)
    },
    {
      id: 'ent_07',
      identityId: 'usr_liam',
      userEmail: 'liam.oconnor@acmefincloud.io',
      appId: 'app_aws_prod',
      role: 'readonly_auditor',
      privilegeLevel: 'read',
      status: 'active',
      isJit: false,
      mfaEnabled: true,
      grantedAt: daysAgo(190),
      lastUsedAt: daysAgo(2)
    },
    {
      id: 'ent_08',
      identityId: 'usr_liam',
      userEmail: 'liam.oconnor@acmefincloud.io',
      appId: 'app_github_ent',
      role: 'developer_write',
      privilegeLevel: 'write',
      status: 'active',
      isJit: false,
      mfaEnabled: true,
      grantedAt: daysAgo(240),
      lastUsedAt: daysAgo(1)
    },
    {
      id: 'ent_09',
      identityId: 'usr_david',
      userEmail: 'david.park@acmefincloud.io',
      appId: 'app_okta_admin',
      role: 'super_admin',
      privilegeLevel: 'super_admin',
      status: 'active',
      isJit: false,
      mfaEnabled: true,
      grantedAt: daysAgo(620),
      lastUsedAt: daysAgo(3)
    },
    {
      id: 'ent_10',
      identityId: 'usr_hannah',
      userEmail: 'hannah.kim@acmefincloud.io',
      appId: 'app_okta_admin',
      role: 'helpdesk_admin',
      privilegeLevel: 'write',
      status: 'active',
      isJit: false,
      mfaEnabled: true,
      grantedAt: daysAgo(200),
      lastUsedAt: daysAgo(2)
    },
    {
      id: 'ent_11',
      identityId: 'usr_liam',
      userEmail: 'liam.oconnor@acmefincloud.io',
      appId: 'app_pg_ledger',
      role: 'incident_readonly',
      privilegeLevel: 'read',
      status: 'active',
      isJit: true,
      jitGrantId: 'jit_seed_active',
      mfaEnabled: true,
      grantedAt: nowIso,
      expiresAt: hoursFromNow(2),
      lastUsedAt: nowIso
    }
  ];

  // Seed 1 historical certified Q3 campaign with a real Ed25519 AFUR1 certificate
  const q3CertPayload = {
    iss: 'Acme FinCloud Corp',
    sub: 'uar_q3_2026',
    campaignName: 'Q3 2026 SOC2 CC6.2 Tier-1 Production Access Review',
    framework: 'SOC2 CC6.2 / ISO 27001 A.5.18',
    quarter: 'Q3-2026',
    certifiedAt: daysAgo(45),
    certifiedBy: 'david.park@acmefincloud.io',
    summary: {
      totalItems: 8,
      kept: 6,
      revoked: 2,
      downgraded: 0,
      orphanedRemediated: 1,
      sodConflictsReviewed: 0,
      rubberStampFlagged: 0,
      integrityScore: 100
    },
    reviewers: ['elena.vance@acmefincloud.io', 'david.park@acmefincloud.io'],
    auditHeadHash: 'GENESIS',
    auditSeqCount: 1
  };
  const q3Cert = signEd25519Certificate(q3CertPayload, signingKey, 'AFUR1');

  const campaigns = [
    {
      id: 'uar_q3_2026',
      name: 'Q3 2026 SOC2 CC6.2 Tier-1 Production Access Review',
      framework: 'SOC2 CC6.2 / ISO 27001 A.5.18',
      quarter: 'Q3-2026',
      status: 'certified',
      createdAt: daysAgo(60),
      createdBy: 'david.park@acmefincloud.io',
      dueAt: daysAgo(46),
      completedAt: daysAgo(45),
      certifiedBy: 'david.park@acmefincloud.io',
      scope: { appIds: ['app_aws_prod', 'app_pg_ledger'], criticalities: ['tier1_critical'], privilegedOnly: true },
      items: [
        {
          id: 'uri_q3_1',
          campaignId: 'uar_q3_2026',
          entitlementId: 'ent_05',
          identityId: 'usr_elena',
          userName: 'Elena Vance',
          userEmail: 'elena.vance@acmefincloud.io',
          userDepartment: 'Engineering',
          identityStatus: 'active',
          appId: 'app_github_ent',
          appName: 'GitHub Enterprise',
          appCriticality: 'tier1_critical',
          role: 'org_maintainer',
          privilegeLevel: 'write',
          riskScore: 51,
          riskTier: 'medium',
          orphaned: false,
          dormant: false,
          mfaGap: false,
          flags: [],
          sodConflicts: [],
          reviewerEmail: 'david.park@acmefincloud.io',
          reviewerName: 'David Park',
          decision: 'keep',
          downgradeToRole: null,
          justification: 'VP Engineering oversees release governance repositories.',
          decidedAt: daysAgo(48),
          decidedBy: 'david.park@acmefincloud.io',
          rubberStampFlagged: false,
          revocationTicketId: null
        }
      ],
      rubberStampEvents: [],
      certificate: {
        ...q3Cert,
        issuedAt: daysAgo(45),
        payload: q3CertPayload
      }
    },
    {
      id: 'uar_q4_2026',
      name: 'Q4 2026 SOC2 CC6.2 Quarterly Privileged Access Review',
      framework: 'SOC2 CC6.2 / ISO 27001 A.5.18',
      quarter: 'Q4-2026',
      status: 'active',
      createdAt: daysAgo(2),
      createdBy: 'david.park@acmefincloud.io',
      dueAt: daysFromNow(10),
      completedAt: null,
      scope: { appIds: ['*'], criticalities: ['tier1_critical', 'tier2_important'], privilegedOnly: false },
      items: [
        {
          id: 'uri_q4_orphan',
          campaignId: 'uar_q4_2026',
          entitlementId: 'ent_01',
          identityId: 'usr_marcus',
          userName: 'Marcus Chen',
          userEmail: 'marcus.chen@acmefincloud.io',
          userDepartment: 'Engineering',
          identityStatus: 'terminated',
          appId: 'app_aws_prod',
          appName: 'AWS Production Account',
          appCriticality: 'tier1_critical',
          role: 'prod_admin',
          privilegeLevel: 'admin',
          riskScore: 100,
          riskTier: 'critical',
          orphaned: true,
          dormant: false,
          mfaGap: false,
          flags: ['ORPHANED_TERMINATED', 'STANDING_PRIVILEGE_400D'],
          sodConflicts: [],
          reviewerEmail: 'elena.vance@acmefincloud.io',
          reviewerName: 'Elena Vance',
          decision: 'pending',
          downgradeToRole: null,
          justification: '',
          decidedAt: null,
          decidedBy: null,
          rubberStampFlagged: false,
          revocationTicketId: null
        },
        {
          id: 'uri_q4_sod',
          campaignId: 'uar_q4_2026',
          entitlementId: 'ent_03',
          identityId: 'usr_priya',
          userName: 'Priya Nair',
          userEmail: 'priya.nair@acmefincloud.io',
          userDepartment: 'Engineering',
          identityStatus: 'active',
          appId: 'app_aws_prod',
          appName: 'AWS Production Account',
          appCriticality: 'tier1_critical',
          role: 'prod_deploy_admin',
          privilegeLevel: 'deploy_prod',
          riskScore: 80,
          riskTier: 'critical',
          orphaned: false,
          dormant: false,
          mfaGap: false,
          flags: ['STANDING_PRIVILEGE_180D'],
          sodConflicts: [
            {
              ruleId: 'sod_prod_deploy',
              code: 'SOD-001',
              name: 'Code Merge Admin + Production Deploy Admin',
              severity: 'critical'
            }
          ],
          reviewerEmail: 'elena.vance@acmefincloud.io',
          reviewerName: 'Elena Vance',
          decision: 'pending',
          downgradeToRole: null,
          justification: '',
          decidedAt: null,
          decidedBy: null,
          rubberStampFlagged: false,
          revocationTicketId: null
        },
        {
          id: 'uri_q4_dormant',
          campaignId: 'uar_q4_2026',
          entitlementId: 'ent_04',
          identityId: 'usr_priya',
          userName: 'Priya Nair',
          userEmail: 'priya.nair@acmefincloud.io',
          userDepartment: 'Engineering',
          identityStatus: 'active',
          appId: 'app_snowflake',
          appName: 'Snowflake Analytics Warehouse',
          appCriticality: 'tier2_important',
          role: 'warehouse_admin',
          privilegeLevel: 'admin',
          riskScore: 85,
          riskTier: 'critical',
          orphaned: false,
          dormant: true,
          mfaGap: false,
          flags: ['DORMANT_118D', 'STANDING_PRIVILEGE_300D'],
          sodConflicts: [],
          reviewerEmail: 'elena.vance@acmefincloud.io',
          reviewerName: 'Elena Vance',
          decision: 'pending',
          downgradeToRole: null,
          justification: '',
          decidedAt: null,
          decidedBy: null,
          rubberStampFlagged: false,
          revocationTicketId: null
        },
        {
          id: 'uri_q4_liam',
          campaignId: 'uar_q4_2026',
          entitlementId: 'ent_07',
          identityId: 'usr_liam',
          userName: 'Liam OConnor',
          userEmail: 'liam.oconnor@acmefincloud.io',
          userDepartment: 'Engineering',
          identityStatus: 'active',
          appId: 'app_aws_prod',
          appName: 'AWS Production Account',
          appCriticality: 'tier1_critical',
          role: 'readonly_auditor',
          privilegeLevel: 'read',
          riskScore: 40,
          riskTier: 'medium',
          orphaned: false,
          dormant: false,
          mfaGap: false,
          flags: [],
          sodConflicts: [],
          reviewerEmail: 'elena.vance@acmefincloud.io',
          reviewerName: 'Elena Vance',
          decision: 'pending',
          downgradeToRole: null,
          justification: '',
          decidedAt: null,
          decidedBy: null,
          rubberStampFlagged: false,
          revocationTicketId: null
        },
        {
          id: 'uri_q4_sofia',
          campaignId: 'uar_q4_2026',
          entitlementId: 'ent_06',
          identityId: 'usr_sofia',
          userName: 'Sofia Morales',
          userEmail: 'sofia.morales@acmefincloud.io',
          userDepartment: 'Finance',
          identityStatus: 'active',
          appId: 'app_stripe_treasury',
          appName: 'Stripe Treasury & Payouts',
          appCriticality: 'tier1_critical',
          role: 'payout_initiator',
          privilegeLevel: 'billing_approve',
          riskScore: 78,
          riskTier: 'high',
          orphaned: false,
          dormant: false,
          mfaGap: false,
          flags: ['STANDING_PRIVILEGE_320D'],
          sodConflicts: [],
          reviewerEmail: 'david.park@acmefincloud.io',
          reviewerName: 'David Park',
          decision: 'pending',
          downgradeToRole: null,
          justification: '',
          decidedAt: null,
          decidedBy: null,
          rubberStampFlagged: false,
          revocationTicketId: null
        }
      ],
      rubberStampEvents: [],
      certificate: null
    }
  ];

  // Active JIT grant with valid Ed25519 AFJG1 certificate
  const activeJitPayload = {
    iss: 'Acme FinCloud Corp',
    sub: 'liam.oconnor@acmefincloud.io',
    grantId: 'jit_seed_active',
    identityId: 'usr_liam',
    appId: 'app_pg_ledger',
    appName: 'PostgreSQL Core Ledger',
    role: 'incident_readonly',
    privilegeLevel: 'read',
    approvers: ['elena.vance@acmefincloud.io', 'david.park@acmefincloud.io'],
    iat: Math.floor(now.getTime() / 1000),
    exp: Math.floor(Date.parse(hoursFromNow(2)) / 1000),
    activatedAt: nowIso,
    expiresAt: hoursFromNow(2)
  };
  const activeJitCert = signEd25519Certificate(activeJitPayload, signingKey, 'AFJG1');

  const jitGrants = [
    {
      id: 'jit_seed_active',
      identityId: 'usr_liam',
      requesterName: 'Liam OConnor',
      requesterEmail: 'liam.oconnor@acmefincloud.io',
      department: 'Engineering',
      appId: 'app_pg_ledger',
      appName: 'PostgreSQL Core Ledger',
      appCriticality: 'tier1_critical',
      role: 'incident_readonly',
      privilegeLevel: 'read',
      ttlMinutes: 120,
      justification: 'Investigating INC-4821 settlement latency spike in read replica.',
      ticketRef: 'INC-4821',
      requiredApprovals: 2,
      approvals: [
        {
          approverEmail: 'elena.vance@acmefincloud.io',
          approverName: 'Elena Vance',
          comment: 'Approved for read-only diagnostics.',
          approvedAt: nowIso
        },
        {
          approverEmail: 'david.park@acmefincloud.io',
          approverName: 'David Park',
          comment: 'Dual-control security sign-off granted.',
          approvedAt: nowIso
        }
      ],
      status: 'active',
      sodCheck: { hasConflicts: false, waiverApplied: false, violations: [] },
      requestedAt: nowIso,
      activatedAt: nowIso,
      expiresAt: hoursFromNow(2),
      revokedAt: null,
      revokedBy: null,
      revokeReason: null,
      temporaryEntitlementId: 'ent_11',
      certificate: {
        ...activeJitCert,
        issuedAt: nowIso,
        payload: activeJitPayload
      }
    },
    {
      id: 'jit_seed_pending',
      identityId: 'usr_liam',
      requesterName: 'Liam OConnor',
      requesterEmail: 'liam.oconnor@acmefincloud.io',
      department: 'Engineering',
      appId: 'app_aws_prod',
      appName: 'AWS Production Account',
      appCriticality: 'tier1_critical',
      role: 'eks_cluster_operator',
      privilegeLevel: 'admin',
      ttlMinutes: 60,
      justification: 'Hotfix node pool autoscaler memory limit for EU-West pods.',
      ticketRef: 'CHG-9104',
      requiredApprovals: 2,
      approvals: [
        {
          approverEmail: 'elena.vance@acmefincloud.io',
          approverName: 'Elena Vance',
          comment: 'Engineering manager approval granted; awaiting security lead.',
          approvedAt: nowIso
        }
      ],
      status: 'pending_approval',
      sodCheck: { hasConflicts: false, waiverApplied: false, violations: [] },
      requestedAt: nowIso,
      activatedAt: null,
      expiresAt: null,
      revokedAt: null,
      revokedBy: null,
      revokeReason: null,
      temporaryEntitlementId: null,
      certificate: null
    }
  ];

  // Seed 1 completed revocation from Q3 for realistic MTTR metrics
  const revocations = [
    {
      id: 'rev_q3_completed',
      campaignId: 'uar_q3_2026',
      reviewItemId: 'uri_q3_legacy',
      entitlementId: 'ent_legacy_01',
      identityId: 'usr_former_contractor',
      userName: 'Jordan Bell (Contractor)',
      userEmail: 'jordan.bell@contractor.example',
      appId: 'app_aws_prod',
      appName: 'AWS Production Account',
      currentRole: 'iam_developer',
      action: 'revoke',
      targetRole: null,
      reasonType: 'orphaned',
      priority: 'critical',
      status: 'completed',
      requestedBy: 'david.park@acmefincloud.io',
      requestedAt: daysAgo(47),
      slaDueAt: daysAgo(46),
      completedAt: new Date(Date.parse(daysAgo(47)) + 4.5 * 3600000).toISOString(),
      completedBy: 'hannah.kim@acmefincloud.io',
      executionProof: 'IAM user deleted & STS sessions revoked (Ticket IT-3829)'
    }
  ];

  // Seed 1 encrypted AES-256-GCM Evidence Artifact
  const sampleEvidenceId = 'evd_okta_q4_snapshot';
  const sampleEvidenceContent = JSON.stringify({
    source: 'Okta + Workday HRIS Sync',
    exportedAt: daysAgo(2),
    activeUsers: 6,
    terminatedUsersFlagged: ['marcus.chen@acmefincloud.io'],
    checksum: 'sha256-verified-idp-feed'
  }, null, 2);
  const aadContext = `accessforge:evidence:${sampleEvidenceId}:idp_snapshot`;
  const evidenceArtifacts = [
    {
      id: sampleEvidenceId,
      title: 'Q4 2026 Okta & HRIS Termination Snapshot',
      category: 'idp_snapshot',
      campaignId: 'uar_q4_2026',
      sha256: sha256Hex(sampleEvidenceContent),
      sizeBytes: Buffer.byteLength(sampleEvidenceContent, 'utf8'),
      envelope: encryptVaultBlob(sampleEvidenceContent, vaultKey, aadContext),
      aadContext,
      uploadedAt: daysAgo(2),
      uploadedBy: 'david.park@acmefincloud.io'
    }
  ];

  // Seed 1 Manager Certification Portal Link for Elena Vance (Demo PIN: 2026)
  const demoPortalLink = signToken(
    {
      campaignId: 'uar_q4_2026',
      reviewerEmail: 'elena.vance@acmefincloud.io',
      reviewerName: 'Elena Vance'
    },
    portalSecret,
    86400 * 14,
    'AFMC1'
  );
  const portalLinks = [
    {
      id: randomId('plk'),
      jti: demoPortalLink.payload.jti,
      campaignId: 'uar_q4_2026',
      reviewerEmail: 'elena.vance@acmefincloud.io',
      reviewerName: 'Elena Vance',
      pinHash: hashPin('2026'),
      pinRequired: true,
      issuedAt: nowIso,
      expiresAt: new Date(demoPortalLink.payload.exp * 1000).toISOString(),
      issuedBy: 'david.park@acmefincloud.io',
      demoToken: demoPortalLink.token
    }
  ];

  const apiKeys = [
    {
      id: 'key_demo_admin',
      name: 'Default Workspace Admin Key',
      role: 'admin',
      prefix: DEMO_ADMIN_KEY.slice(0, 15),
      hash: sha256Hex(DEMO_ADMIN_KEY),
      actorEmail: 'david.park@acmefincloud.io',
      enabled: true,
      createdAt: nowIso
    }
  ];

  const state = {
    workspace: {
      id: 'ws_acmefincloud',
      name: 'Acme FinCloud Corp',
      domain: 'acmefincloud.io',
      securityLeadEmail: 'david.park@acmefincloud.io',
      dormantDaysThreshold: 60,
      standingAdminMaxDays: 90,
      rubberStampWindowMs: 10000,
      rubberStampMinCount: 3,
      allowLoopbackWebhooks: Boolean(options.allowLoopbackWebhooks),
      createdAt: nowIso
    },
    portalSecret,
    revokedPortalJtis: [],
    portalLinks,
    activeSigningKid: signingKey.kid,
    signingKeys: [signingKey],
    activeVaultKid: vaultKey.kid,
    vaultKeys: [vaultKey],
    apiKeys,
    identities,
    applications,
    sodRules,
    entitlements,
    campaigns,
    jitGrants,
    revocations,
    evidenceArtifacts,
    webhooks: [],
    webhookDeliveries: [],
    sweepCooldowns: {},
    auditLog: []
  };

  appendAudit(state, 'workspace.initialized', 'system', 'workspace', state.workspace.id, {
    identities: identities.length,
    applications: applications.length,
    entitlements: entitlements.length,
    signingKid: signingKey.kid,
    vaultKid: vaultKey.kid
  });

  return state;
}

module.exports = {
  DEMO_ADMIN_KEY,
  createInitialState
};
