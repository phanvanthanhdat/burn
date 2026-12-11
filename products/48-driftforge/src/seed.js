'use strict';

const {
  registerEnvironment,
  createCustomPolicy,
  submitAndAnalyzePlan,
  approvePlanForApply,
  requestWaiver,
  ingestDriftScan,
  createEnvironmentPortal
} = require('./governance-engine');
const { storeVaultDocument } = require('./vault-engine');

function seedDemoWorkspace(store) {
  if (store.state.environments.length > 0 && store.state.apiKeys.length > 0) {
    return null;
  }

  const adminKey = store.createApiKey({
    name: 'Platform Admin Master Key',
    role: 'admin',
    createdBy: 'bootstrap@driftforge.local'
  });
  const architectKey = store.createApiKey({
    name: 'Principal Platform Architect',
    role: 'platform_architect',
    createdBy: 'bootstrap@driftforge.local'
  });
  const engineerKey = store.createApiKey({
    name: 'CI/CD DevOps Engineer (prod-us-east-1)',
    role: 'devops_engineer',
    allowedEnvSlugs: ['prod-us-east-1', 'staging-eu-west-1'],
    createdBy: 'bootstrap@driftforge.local'
  });
  const securityKey = store.createApiKey({
    name: 'AppSec / CloudSec Reviewer',
    role: 'security_reviewer',
    createdBy: 'bootstrap@driftforge.local'
  });
  const auditorKey = store.createApiKey({
    name: 'External SOC2 Auditor (Read-Only)',
    role: 'auditor',
    createdBy: 'bootstrap@driftforge.local'
  });
  const observerKey = store.createApiKey({
    name: 'Dashboard Observer',
    role: 'observer',
    createdBy: 'bootstrap@driftforge.local'
  });

  // 1. Register 3 realistic cloud environments
  const prodBaseline = [
    {
      address: 'aws_s3_bucket.customer_ledger_archive',
      type: 'aws_s3_bucket',
      attributes: {
        bucket: 'apex-prod-ledger-archive',
        acl: 'private',
        block_public_acls: true,
        block_public_policy: true,
        restrict_public_buckets: true,
        sse_algorithm: 'aws:kms',
        versioning_enabled: true,
        tags: { owner: 'fintech-core', environment: 'prod', cost_center: 'CC-100' }
      }
    },
    {
      address: 'aws_security_group.api_ingress',
      type: 'aws_security_group',
      attributes: {
        name: 'apex-prod-api-sg',
        ingress: [{ from_port: 443, to_port: 443, protocol: 'tcp', cidr_blocks: ['10.0.0.0/8'] }],
        tags: { owner: 'fintech-core', environment: 'prod', cost_center: 'CC-100' }
      }
    },
    {
      address: 'aws_db_instance.ledger_primary',
      type: 'aws_db_instance',
      attributes: {
        identifier: 'apex-ledger-prod',
        storage_encrypted: true,
        publicly_accessible: false,
        deletion_protection: true,
        backup_retention_period: 30,
        multi_az: true,
        tags: { owner: 'fintech-core', environment: 'prod', cost_center: 'CC-100' }
      }
    }
  ];

  registerEnvironment(
    store,
    {
      slug: 'prod-us-east-1',
      name: 'Production AWS US-East-1 (Core Ledger)',
      cloudProvider: 'aws',
      region: 'us-east-1',
      accountId: '418290112233',
      tier: 'tier0_prod',
      ownerTeam: 'Core Platform SRE',
      monthlyInfraSpendUsd: 48500,
      complianceFrameworks: ['SOC2', 'CIS', 'ISO27001'],
      maxRiskScore: 55,
      blockOnHighViolations: true,
      scanCadenceHours: 12,
      desiredBaseline: prodBaseline
    },
    'architect@apex.example'
  );

  registerEnvironment(
    store,
    {
      slug: 'pci-payments-prod',
      name: 'PCI-DSS Cardholder Production Cluster',
      cloudProvider: 'aws',
      region: 'us-west-2',
      accountId: '991100223344',
      tier: 'tier0_prod',
      ownerTeam: 'Payments Security Infra',
      monthlyInfraSpendUsd: 31200,
      complianceFrameworks: ['PCI-DSS', 'SOC2', 'CIS'],
      maxRiskScore: 45,
      blockOnHighViolations: true,
      scanCadenceHours: 6,
      changeFreezeActive: true,
      freezeReason: 'Q4 PCI-DSS 4.0 QSA Audit Evidence Freeze Window',
      freezeUntil: new Date(Date.now() + 7 * 86_400_000).toISOString(),
      desiredBaseline: [
        {
          address: 'aws_kms_key.pan_encryption',
          type: 'aws_kms_key',
          attributes: {
            enable_key_rotation: true,
            deletion_window_in_days: 30,
            tags: { owner: 'payments-sec', environment: 'pci-prod', cost_center: 'CC-200' }
          }
        }
      ]
    },
    'architect@apex.example'
  );

  registerEnvironment(
    store,
    {
      slug: 'staging-eu-west-1',
      name: 'Staging Kubernetes EU-West-1',
      cloudProvider: 'kubernetes',
      region: 'eu-west-1',
      accountId: 'eks-stg-eu-01',
      tier: 'tier1_staging',
      ownerTeam: 'Product Engineering',
      monthlyInfraSpendUsd: 6400,
      complianceFrameworks: ['CIS', 'SOC2'],
      maxRiskScore: 80,
      blockOnHighViolations: false,
      scanCadenceHours: 24,
      desiredBaseline: []
    },
    'architect@apex.example'
  );

  // 2. Register a custom Policy-as-Code rule
  createCustomPolicy(
    store,
    {
      ruleId: 'APEX-FINOPS-01',
      name: 'Require FinOps Cost Center Tag on S3',
      resourceType: 'aws_s3_bucket',
      attributePath: 'tags.cost_center',
      operator: 'exists',
      mode: 'require',
      expected: true,
      severity: 'medium',
      framework: 'Internal FinOps Policy',
      message: 'Every S3 bucket must declare tags.cost_center for showback allocation'
    },
    'architect@apex.example'
  );

  // 3. Submit 1 clean Terraform plan and approve it (DFPA1)
  const cleanPlan = {
    format_version: '1.2',
    terraform_version: '1.9.5',
    resource_changes: [
      {
        address: 'aws_kms_key.analytics_cmk',
        type: 'aws_kms_key',
        name: 'analytics_cmk',
        provider_name: 'registry.terraform.io/hashicorp/aws',
        change: {
          actions: ['create'],
          before: null,
          after: {
            description: 'Analytics warehouse CMK',
            enable_key_rotation: true,
            tags: { owner: 'data-platform', environment: 'prod', cost_center: 'CC-140' }
          }
        }
      }
    ]
  };
  const cleanPlanRec = submitAndAnalyzePlan(store, {
    envSlug: 'prod-us-east-1',
    plan: cleanPlan,
    gitCommit: 'a4f9c21d8b30',
    prNumber: 'PR-1412',
    branch: 'feat/analytics-kms-cmk',
    submittedBy: 'devops@apex.example'
  });
  approvePlanForApply(store, cleanPlanRec.id, 'architect@apex.example');

  // 4. Submit 1 high-risk blocked Terraform plan + pending Dual-Control Waiver
  const riskyPlan = {
    format_version: '1.2',
    terraform_version: '1.9.5',
    resource_changes: [
      {
        address: 'aws_security_group.bastion_debug',
        type: 'aws_security_group',
        name: 'bastion_debug',
        provider_name: 'registry.terraform.io/hashicorp/aws',
        change: {
          actions: ['update'],
          before: {
            ingress: [{ from_port: 22, to_port: 22, protocol: 'tcp', cidr_blocks: ['10.20.0.0/16'] }]
          },
          after: {
            ingress: [{ from_port: 22, to_port: 22, protocol: 'tcp', cidr_blocks: ['0.0.0.0/0'] }],
            tags: { owner: 'sre-ops', environment: 'prod', cost_center: 'CC-100' }
          }
        }
      },
      {
        address: 'aws_db_instance.ledger_primary',
        type: 'aws_db_instance',
        name: 'ledger_primary',
        provider_name: 'registry.terraform.io/hashicorp/aws',
        change: {
          actions: ['delete', 'create'],
          replace_paths: [['engine_version']],
          before: {
            engine_version: '15.4',
            storage_encrypted: true,
            publicly_accessible: false,
            deletion_protection: true,
            backup_retention_period: 30,
            multi_az: true
          },
          after: {
            engine_version: '16.3',
            storage_encrypted: true,
            publicly_accessible: false,
            deletion_protection: true,
            backup_retention_period: 30,
            multi_az: true,
            tags: { owner: 'fintech-core', environment: 'prod', cost_center: 'CC-100' }
          }
        }
      }
    ]
  };
  const riskyPlanRec = submitAndAnalyzePlan(store, {
    envSlug: 'prod-us-east-1',
    plan: riskyPlan,
    gitCommit: 'e91d44b02c11',
    prNumber: 'PR-1428',
    branch: 'chore/pg16-emergency-upgrade',
    submittedBy: 'devops@apex.example'
  });

  requestWaiver(store, {
    planId: riskyPlanRec.id,
    justification: 'Scheduled Sunday 02:00 UTC maintenance window for PostgreSQL 16 major upgrade with blue/green snapshot.',
    rollbackPlan: 'Promote pre-upgrade Aurora snapshot apex-ledger-snap-20261206 and revert Route53 weighted CNAME within 5 minutes.',
    ttlHours: 48,
    requestedBy: 'devops@apex.example'
  });

  // 5. Seed 1 live ClickOps Drift scan on prod-us-east-1 (out-of-band SSH + shadow EC2)
  const driftedLiveSnapshot = [
    ...prodBaseline.slice(0, 1),
    {
      address: 'aws_security_group.api_ingress',
      type: 'aws_security_group',
      attributes: {
        name: 'apex-prod-api-sg',
        ingress: [
          { from_port: 443, to_port: 443, protocol: 'tcp', cidr_blocks: ['10.0.0.0/8'] },
          { from_port: 22, to_port: 22, protocol: 'tcp', cidr_blocks: ['0.0.0.0/0'] }
        ],
        tags: { owner: 'fintech-core', environment: 'prod', cost_center: 'CC-100' }
      }
    },
    prodBaseline[2],
    {
      address: 'aws_instance.clickops_temp_debug_box',
      type: 'aws_instance',
      attributes: {
        instance_type: 'm6i.large',
        metadata_options: { http_tokens: 'optional' },
        tags: { owner: 'unknown' }
      }
    }
  ];
  ingestDriftScan(store, {
    envSlug: 'prod-us-east-1',
    liveSnapshot: driftedLiveSnapshot,
    scannedBy: 'aws-config-collector',
    detectedAt: new Date(Date.now() - 6 * 3_600_000).toISOString()
  });

  // 6. Store an encrypted Terraform Plan Artifact in AES-256-GCM Vault
  storeVaultDocument(store, {
    envSlug: 'prod-us-east-1',
    docType: 'tfplan_json',
    title: 'PR-1412 Verified Analytics CMK Terraform Plan',
    content: JSON.stringify(cleanPlan, null, 2),
    metadata: { planId: cleanPlanRec.id, gitCommit: 'a4f9c21d8b30' },
    uploadedBy: 'architect@apex.example'
  });

  // 7. Create a PIN-gated External SOC2 Auditor Portal (DFEP1)
  const portalRes = createEnvironmentPortal(store, {
    envSlug: 'prod-us-east-1',
    audienceName: 'Deloitte SOC2 Type II Auditor',
    pin: '778899',
    ttlDays: 30,
    createdBy: 'architect@apex.example'
  });

  return {
    apiKeys: {
      admin: adminKey.rawKey,
      platform_architect: architectKey.rawKey,
      devops_engineer: engineerKey.rawKey,
      security_reviewer: securityKey.rawKey,
      auditor: auditorKey.rawKey,
      observer: observerKey.rawKey
    },
    demoPortal: {
      envSlug: 'prod-us-east-1',
      pin: '778899',
      token: portalRes.token
    }
  };
}

module.exports = {
  seedDemoWorkspace
};
