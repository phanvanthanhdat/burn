'use strict';

const { canonicalJson, sha256Hex } = require('./security');

const STATEFUL_RESOURCE_TYPES = new Set([
  'aws_db_instance',
  'aws_rds_cluster',
  'aws_rds_cluster_instance',
  'aws_dynamodb_table',
  'aws_s3_bucket',
  'aws_kms_key',
  'aws_vpc',
  'aws_subnet',
  'aws_eks_cluster',
  'aws_elasticsearch_domain',
  'aws_opensearch_domain',
  'aws_elasticache_replication_group',
  'aws_route53_zone',
  'aws_iam_role',
  'google_sql_database_instance',
  'google_storage_bucket',
  'google_kms_crypto_key',
  'azurerm_mssql_database',
  'azurerm_postgresql_flexible_server',
  'azurerm_storage_account',
  'k8s_persistentvolumeclaim',
  'k8s_statefulset'
]);

const SENSITIVE_KEY_PATTERN = /(password|secret|token|private_key|api_key|access_key|connection_string|master_password|client_secret)/i;

const SECRET_VALUE_PATTERNS = [
  { label: 'AWS Access Key', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Stripe Live Secret', regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/ },
  { label: 'PEM Private Key', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { label: 'GitHub PAT', regex: /\bghp_[0-9a-zA-Z]{24,}\b/ },
  { label: 'Hardcoded Password Literal', regex: /^(?!\$\{|var\.|arn:)(?=.*[A-Za-z])(?=.*\d).{8,}$/ }
];

const SEVERITY_WEIGHT = {
  critical: 30,
  high: 18,
  medium: 10,
  low: 4
};

const TIER_RISK_MULTIPLIER = {
  tier0_prod: 1.4,
  tier1_staging: 1.0,
  tier2_dev: 0.65
};

const BUILTIN_POLICY_CATALOG = [
  { id: 'CIS-AWS-4.1', framework: 'CIS AWS 4.1 / SOC2 CC6.6', severity: 'critical', title: 'Security group allows unrestricted SSH (port 22) from 0.0.0.0/0 or ::/0' },
  { id: 'CIS-AWS-4.2', framework: 'CIS AWS 4.2 / SOC2 CC6.6', severity: 'critical', title: 'Security group allows unrestricted RDP (port 3389) from 0.0.0.0/0 or ::/0' },
  { id: 'CIS-AWS-4.3', framework: 'CIS AWS 4.3 / SOC2 CC6.6', severity: 'critical', title: 'Security group exposes database port (5432/3306/27017/6379/1433) to internet' },
  { id: 'CIS-AWS-2.1.1', framework: 'CIS AWS 2.1.1 / SOC2 CC6.1', severity: 'critical', title: 'S3 bucket allows public ACL or disables public access block' },
  { id: 'CIS-AWS-2.1.2', framework: 'CIS AWS 2.1.2 / SOC2 CC6.7', severity: 'high', title: 'S3 bucket missing server-side encryption (AES256/aws:kms)' },
  { id: 'CIS-AWS-2.1.3', framework: 'CIS AWS 2.1.3 / SOC2 A1.2', severity: 'medium', title: 'S3 bucket versioning disabled in production environment' },
  { id: 'CIS-AWS-2.3.1', framework: 'CIS AWS 2.3.1 / SOC2 CC6.7', severity: 'critical', title: 'RDS database missing storage_encrypted = true' },
  { id: 'CIS-AWS-2.3.2', framework: 'CIS AWS 2.3.2 / SOC2 CC6.6', severity: 'critical', title: 'RDS database configured with publicly_accessible = true' },
  { id: 'CIS-AWS-2.3.3', framework: 'CIS AWS 2.3.3 / SOC2 A1.2', severity: 'high', title: 'Production RDS missing deletion_protection = true or backup_retention_period < 7' },
  { id: 'CIS-AWS-1.16', framework: 'CIS AWS 1.16 / SOC2 CC6.3', severity: 'critical', title: 'IAM policy grants wildcard Action="*" on Resource="*"' },
  { id: 'CIS-AWS-3.7', framework: 'CIS AWS 3.7 / SOC2 CC6.7', severity: 'medium', title: 'KMS key missing enable_key_rotation = true' },
  { id: 'CIS-AWS-3.1', framework: 'CIS AWS 3.1 / SOC2 CC7.2', severity: 'high', title: 'CloudTrail missing multi-region or log file integrity validation' },
  { id: 'CIS-AWS-2.2.1', framework: 'CIS AWS 2.2.1 / SOC2 CC6.7', severity: 'high', title: 'EBS volume missing encrypted = true' },
  { id: 'CIS-AWS-5.4', framework: 'CIS AWS 5.4 / SOC2 CC6.6', severity: 'high', title: 'EC2 instance missing IMDSv2 enforcement (http_tokens = "required")' },
  { id: 'CIS-GCP-6.2', framework: 'CIS GCP 6.2 / SOC2 CC6.6', severity: 'critical', title: 'GCP Cloud SQL allows 0.0.0.0/0 authorized network or lacks require_ssl' },
  { id: 'CIS-K8S-5.2.1', framework: 'CIS K8s 5.2.1 / SOC2 CC6.1', severity: 'critical', title: 'Kubernetes container runs privileged or as root' },
  { id: 'CIS-K8S-5.2.6', framework: 'CIS K8s 5.2.6 / SOC2 CC6.1', severity: 'high', title: 'Kubernetes container allows privilege escalation or writable root FS' },
  { id: 'CIS-K8S-5.1.1', framework: 'CIS K8s 5.1.1 / SOC2 CC6.3', severity: 'critical', title: 'Kubernetes ClusterRoleBinding binds cluster-admin to default/broad subject' },
  { id: 'SOC2-CC8.1-DESTRUCTIVE', framework: 'SOC2 CC8.1', severity: 'critical', title: 'Destructive delete or force-replacement of stateful infrastructure resource' },
  { id: 'SOC2-CC6.1-SECRETS', framework: 'SOC2 CC6.1', severity: 'critical', title: 'Plaintext secret or credential literal detected in IaC resource attributes' },
  { id: 'FINOPS-TAG-01', framework: 'FinOps / Governance', severity: 'low', title: 'Resource missing mandatory governance tags (owner, environment, cost_center)' },
  { id: 'SOC2-CC8.1-MULTI-AZ', framework: 'SOC2 A1.2', severity: 'medium', title: 'Production RDS database missing multi_az = true' }
];

function getPathValue(obj, dottedPath) {
  if (!obj || typeof obj !== 'object' || !dottedPath) return undefined;
  const parts = String(dottedPath).split('.');
  let cur = obj;
  for (const part of parts) {
    if (cur === null || cur === undefined || typeof cur !== 'object') return undefined;
    cur = cur[part];
  }
  return cur;
}

function classifyAction(actions = []) {
  const arr = Array.isArray(actions) ? actions.map((a) => String(a).toLowerCase()) : [];
  if (arr.length === 0 || (arr.length === 1 && (arr[0] === 'no-op' || arr[0] === 'read'))) return 'no-op';
  if (arr.includes('delete') && arr.includes('create')) return 'replace';
  if (arr.includes('delete')) return 'delete';
  if (arr.includes('create')) return 'create';
  if (arr.includes('update')) return 'update';
  return arr[0];
}

function redactSensitiveObject(obj, sensitiveMap = null, depth = 0) {
  if (depth > 20 || obj === null || obj === undefined) return obj;
  if (sensitiveMap === true) return '[REDACTED_SENSITIVE]';
  if (typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) {
    return obj.map((item, idx) => {
      const subSens = Array.isArray(sensitiveMap) ? sensitiveMap[idx] : null;
      return redactSensitiveObject(item, subSens, depth + 1);
    });
  }
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    const subSens = sensitiveMap && typeof sensitiveMap === 'object' ? sensitiveMap[k] : null;
    if (subSens === true || SENSITIVE_KEY_PATTERN.test(k)) {
      out[k] = '[REDACTED_SENSITIVE]';
    } else {
      out[k] = redactSensitiveObject(v, subSens, depth + 1);
    }
  }
  return out;
}

function diffAttributes(beforeObj, afterObj, beforeSens = null, afterSens = null, prefix = '', depth = 0) {
  if (depth > 10) return [];
  const diffs = [];
  const b = beforeObj && typeof beforeObj === 'object' ? beforeObj : {};
  const a = afterObj && typeof afterObj === 'object' ? afterObj : {};
  const keys = Array.from(new Set([...Object.keys(b), ...Object.keys(a)])).sort();

  for (const k of keys) {
    const fullPath = prefix ? `${prefix}.${k}` : k;
    const bVal = b[k];
    const aVal = a[k];
    const bS = beforeSens && typeof beforeSens === 'object' ? beforeSens[k] : null;
    const aS = afterSens && typeof afterSens === 'object' ? afterSens[k] : null;
    const isSensitive = bS === true || aS === true || SENSITIVE_KEY_PATTERN.test(k);

    if (canonicalJson(bVal) === canonicalJson(aVal)) continue;

    if (
      !isSensitive &&
      bVal && aVal &&
      typeof bVal === 'object' && typeof aVal === 'object' &&
      !Array.isArray(bVal) && !Array.isArray(aVal)
    ) {
      diffs.push(...diffAttributes(bVal, aVal, bS, aS, fullPath, depth + 1));
    } else {
      diffs.push({
        path: fullPath,
        before: isSensitive ? '[REDACTED_SENSITIVE]' : (bVal === undefined ? null : bVal),
        after: isSensitive ? '[REDACTED_SENSITIVE]' : (aVal === undefined ? null : aVal),
        sensitive: isSensitive
      });
    }
  }
  return diffs;
}

function normalizePlanInput(rawPlan) {
  if (!rawPlan || typeof rawPlan !== 'object') {
    const err = new Error('IaC plan payload must be a JSON object');
    err.statusCode = 400;
    err.code = 'INVALID_PLAN_PAYLOAD';
    throw err;
  }

  // Native Terraform Plan JSON (`terraform show -json tfplan`)
  if (Array.isArray(rawPlan.resource_changes)) {
    return {
      format: 'terraform_plan_json',
      toolVersion: rawPlan.terraform_version || rawPlan.format_version || '1.x',
      changes: rawPlan.resource_changes.map((rc) => {
        const change = rc.change || {};
        return {
          address: String(rc.address || `${rc.type || 'unknown'}.${rc.name || 'unnamed'}`),
          type: String(rc.type || 'unknown'),
          name: String(rc.name || 'unnamed'),
          provider: String(rc.provider_name || 'registry.terraform.io/hashicorp/aws'),
          action: classifyAction(change.actions),
          rawActions: Array.isArray(change.actions) ? change.actions : [],
          before: change.before || null,
          after: change.after || null,
          beforeSensitive: change.before_sensitive || null,
          afterSensitive: change.after_sensitive || null,
          replacePaths: Array.isArray(change.replace_paths) ? change.replace_paths : []
        };
      })
    };
  }

  // Kubernetes Manifest List or single K8s object
  if (rawPlan.kind && (rawPlan.metadata || Array.isArray(rawPlan.items))) {
    const items = Array.isArray(rawPlan.items) ? rawPlan.items : [rawPlan];
    return {
      format: 'kubernetes_manifest',
      toolVersion: rawPlan.apiVersion || 'v1',
      changes: items.map((item) => {
        const kindLower = String(item.kind || 'resource').toLowerCase();
        const ns = item.metadata && item.metadata.namespace ? item.metadata.namespace : 'default';
        const name = item.metadata && item.metadata.name ? item.metadata.name : 'unnamed';
        return {
          address: `k8s.${ns}.${kindLower}.${name}`,
          type: `k8s_${kindLower}`,
          name,
          provider: 'kubernetes',
          action: item._action ? classifyAction([item._action]) : 'create',
          rawActions: [item._action || 'create'],
          before: item._before || null,
          after: item,
          beforeSensitive: null,
          afterSensitive: null,
          replacePaths: []
        };
      })
    };
  }

  // Generic normalized resources array
  if (Array.isArray(rawPlan.resources)) {
    return {
      format: 'generic_iac_json',
      toolVersion: rawPlan.version || '1.0',
      changes: rawPlan.resources.map((r) => ({
        address: String(r.address || `${r.type || 'resource'}.${r.name || 'unnamed'}`),
        type: String(r.type || 'resource'),
        name: String(r.name || 'unnamed'),
        provider: String(r.provider || 'cloud'),
        action: classifyAction(r.actions || [r.action || 'update']),
        rawActions: Array.isArray(r.actions) ? r.actions : [r.action || 'update'],
        before: r.before || null,
        after: r.after || r.attributes || null,
        beforeSensitive: r.before_sensitive || null,
        afterSensitive: r.after_sensitive || null,
        replacePaths: []
      }))
    };
  }

  const err = new Error('Unsupported IaC plan format: expected Terraform Plan JSON (resource_changes), Kubernetes manifest, or resources[]');
  err.statusCode = 400;
  err.code = 'UNSUPPORTED_PLAN_FORMAT';
  throw err;
}

function cidrExposesInternet(cidrList) {
  if (!Array.isArray(cidrList)) return false;
  return cidrList.some((c) => {
    const s = String(c || '').trim();
    return s === '0.0.0.0/0' || s === '::/0';
  });
}

function portInRange(fromPort, toPort, targetPort) {
  const f = Number(fromPort);
  const t = Number(toPort);
  if (Number.isNaN(f) || Number.isNaN(t)) return false;
  if (f === 0 && t === 0) return true; // all ports in AWS SG when protocol=-1
  return f <= targetPort && targetPort <= t;
}

function scanPlaintextSecrets(attrs, address, violations, pathPrefix = '', depth = 0) {
  if (depth > 10 || !attrs || typeof attrs !== 'object') return;
  if (Array.isArray(attrs)) {
    attrs.forEach((v, i) => scanPlaintextSecrets(v, address, violations, `${pathPrefix}[${i}]`, depth + 1));
    return;
  }
  for (const [k, v] of Object.entries(attrs)) {
    const curPath = pathPrefix ? `${pathPrefix}.${k}` : k;
    if (typeof v === 'string') {
      for (const pat of SECRET_VALUE_PATTERNS) {
        if (pat.label === 'Hardcoded Password Literal') {
          if (SENSITIVE_KEY_PATTERN.test(k) && v.length >= 8 && pat.regex.test(v)) {
            violations.push({
              ruleId: 'SOC2-CC6.1-SECRETS',
              framework: 'SOC2 CC6.1',
              severity: 'critical',
              resourceAddress: address,
              attribute: curPath,
              message: `Hardcoded secret/password literal detected at "${curPath}" (use Vault/Secrets Manager reference)`
            });
            break;
          }
        } else if (pat.regex.test(v)) {
          violations.push({
            ruleId: 'SOC2-CC6.1-SECRETS',
            framework: 'SOC2 CC6.1',
            severity: 'critical',
            resourceAddress: address,
            attribute: curPath,
            message: `${pat.label} detected in plaintext at "${curPath}"`
          });
          break;
        }
      }
    } else if (v && typeof v === 'object') {
      scanPlaintextSecrets(v, address, violations, curPath, depth + 1);
    }
  }
}

function evaluateIamWildcard(policyDoc) {
  let doc = policyDoc;
  if (typeof doc === 'string') {
    try {
      doc = JSON.parse(doc);
    } catch {
      return false;
    }
  }
  if (!doc || typeof doc !== 'object') return false;
  const stmts = Array.isArray(doc.Statement) ? doc.Statement : (doc.Statement ? [doc.Statement] : []);
  for (const s of stmts) {
    if (String(s.Effect || '').toLowerCase() !== 'allow') continue;
    const actions = Array.isArray(s.Action) ? s.Action : [s.Action];
    const resources = Array.isArray(s.Resource) ? s.Resource : [s.Resource];
    if (actions.includes('*') && resources.includes('*')) return true;
  }
  return false;
}

function evaluateBuiltinPoliciesOnResource(rc, envTier = 'tier0_prod') {
  const violations = [];
  const { address, type, action, after } = rc;
  const isProd = envTier === 'tier0_prod';

  // Destructive change on stateful resource
  if ((action === 'delete' || action === 'replace') && STATEFUL_RESOURCE_TYPES.has(type)) {
    violations.push({
      ruleId: 'SOC2-CC8.1-DESTRUCTIVE',
      framework: 'SOC2 CC8.1',
      severity: isProd ? 'critical' : 'high',
      resourceAddress: address,
      attribute: 'change.actions',
      message: `Destructive "${action}" planned on stateful resource ${type} (${address})`
    });
  }

  // If purely deleting, skip post-create attribute checks
  if (action === 'delete' || !after || typeof after !== 'object') {
    return violations;
  }

  // Secret literal scan
  scanPlaintextSecrets(after, address, violations);

  // AWS Security Group / SG Rule
  if (type === 'aws_security_group' || type === 'aws_security_group_rule') {
    const ingressRules = type === 'aws_security_group'
      ? (Array.isArray(after.ingress) ? after.ingress : [])
      : (after.type === 'ingress' ? [after] : []);

    for (const rule of ingressRules) {
      const openV4 = cidrExposesInternet(rule.cidr_blocks);
      const openV6 = cidrExposesInternet(rule.ipv6_cidr_blocks);
      if (!openV4 && !openV6) continue;
      const fromP = rule.from_port ?? 0;
      const toP = rule.to_port ?? 0;
      const proto = String(rule.protocol || 'tcp');

      if (proto === '-1' || portInRange(fromP, toP, 22)) {
        violations.push({
          ruleId: 'CIS-AWS-4.1',
          framework: 'CIS AWS 4.1 / SOC2 CC6.6',
          severity: 'critical',
          resourceAddress: address,
          attribute: 'ingress',
          message: `Security group allows SSH (22) from public internet (0.0.0.0/0 or ::/0)`
        });
      }
      if (proto === '-1' || portInRange(fromP, toP, 3389)) {
        violations.push({
          ruleId: 'CIS-AWS-4.2',
          framework: 'CIS AWS 4.2 / SOC2 CC6.6',
          severity: 'critical',
          resourceAddress: address,
          attribute: 'ingress',
          message: `Security group allows RDP (3389) from public internet`
        });
      }
      for (const dbPort of [5432, 3306, 27017, 6379, 1433]) {
        if (proto === '-1' || portInRange(fromP, toP, dbPort)) {
          violations.push({
            ruleId: 'CIS-AWS-4.3',
            framework: 'CIS AWS 4.3 / SOC2 CC6.6',
            severity: 'critical',
            resourceAddress: address,
            attribute: 'ingress',
            message: `Security group exposes database port ${dbPort} to 0.0.0.0/0`
          });
          break;
        }
      }
    }
  }

  // AWS S3 Bucket & Public Access Block
  if (type === 'aws_s3_bucket' || type === 'aws_s3_bucket_public_access_block') {
    const acl = String(after.acl || '').toLowerCase();
    if (
      acl === 'public-read' ||
      acl === 'public-read-write' ||
      after.block_public_acls === false ||
      after.block_public_policy === false ||
      after.restrict_public_buckets === false
    ) {
      violations.push({
        ruleId: 'CIS-AWS-2.1.1',
        framework: 'CIS AWS 2.1.1 / SOC2 CC6.1',
        severity: 'critical',
        resourceAddress: address,
        attribute: 'public_access',
        message: 'S3 bucket allows public access or disables public access block safeguards'
      });
    }
    if (type === 'aws_s3_bucket') {
      const hasSse = Boolean(
        after.server_side_encryption_configuration ||
        after.sse_algorithm ||
        after.kms_master_key_id
      );
      if (!hasSse) {
        violations.push({
          ruleId: 'CIS-AWS-2.1.2',
          framework: 'CIS AWS 2.1.2 / SOC2 CC6.7',
          severity: 'high',
          resourceAddress: address,
          attribute: 'server_side_encryption_configuration',
          message: 'S3 bucket missing server-side encryption configuration'
        });
      }
      if (isProd) {
        const verEnabled = Boolean(
          (after.versioning && (after.versioning.enabled === true || (Array.isArray(after.versioning) && after.versioning[0]?.enabled === true))) ||
          after.versioning_enabled === true
        );
        if (!verEnabled) {
          violations.push({
            ruleId: 'CIS-AWS-2.1.3',
            framework: 'CIS AWS 2.1.3 / SOC2 A1.2',
            severity: 'medium',
            resourceAddress: address,
            attribute: 'versioning',
            message: 'Production S3 bucket does not enable object versioning'
          });
        }
      }
    }
  }

  // AWS RDS / Aurora
  if (type === 'aws_db_instance' || type === 'aws_rds_cluster') {
    if (after.storage_encrypted !== true) {
      violations.push({
        ruleId: 'CIS-AWS-2.3.1',
        framework: 'CIS AWS 2.3.1 / SOC2 CC6.7',
        severity: 'critical',
        resourceAddress: address,
        attribute: 'storage_encrypted',
        message: 'RDS database does not enforce storage_encrypted = true'
      });
    }
    if (after.publicly_accessible === true) {
      violations.push({
        ruleId: 'CIS-AWS-2.3.2',
        framework: 'CIS AWS 2.3.2 / SOC2 CC6.6',
        severity: 'critical',
        resourceAddress: address,
        attribute: 'publicly_accessible',
        message: 'RDS database has publicly_accessible = true'
      });
    }
    if (isProd) {
      const backupDays = Number(after.backup_retention_period ?? 0);
      if (after.deletion_protection !== true || backupDays < 7) {
        violations.push({
          ruleId: 'CIS-AWS-2.3.3',
          framework: 'CIS AWS 2.3.3 / SOC2 A1.2',
          severity: 'high',
          resourceAddress: address,
          attribute: 'deletion_protection',
          message: 'Production RDS must set deletion_protection = true and backup_retention_period >= 7'
        });
      }
      if (type === 'aws_db_instance' && after.multi_az !== true) {
        violations.push({
          ruleId: 'SOC2-CC8.1-MULTI-AZ',
          framework: 'SOC2 A1.2',
          severity: 'medium',
          resourceAddress: address,
          attribute: 'multi_az',
          message: 'Production RDS instance does not enable multi_az = true'
        });
      }
    }
  }

  // AWS IAM Policy
  if (type === 'aws_iam_policy' || type === 'aws_iam_role_policy' || type === 'aws_iam_user_policy') {
    if (evaluateIamWildcard(after.policy)) {
      violations.push({
        ruleId: 'CIS-AWS-1.16',
        framework: 'CIS AWS 1.16 / SOC2 CC6.3',
        severity: 'critical',
        resourceAddress: address,
        attribute: 'policy',
        message: 'IAM policy grants wildcard Action="*" on Resource="*" (violates least privilege)'
      });
    }
  }

  // AWS KMS
  if (type === 'aws_kms_key' && after.enable_key_rotation !== true) {
    violations.push({
      ruleId: 'CIS-AWS-3.7',
      framework: 'CIS AWS 3.7 / SOC2 CC6.7',
      severity: 'medium',
      resourceAddress: address,
      attribute: 'enable_key_rotation',
      message: 'KMS key missing automatic annual key rotation (enable_key_rotation = true)'
    });
  }

  // AWS CloudTrail
  if (type === 'aws_cloudtrail') {
    if (after.is_multi_region_trail !== true || after.enable_log_file_validation !== true) {
      violations.push({
        ruleId: 'CIS-AWS-3.1',
        framework: 'CIS AWS 3.1 / SOC2 CC7.2',
        severity: 'high',
        resourceAddress: address,
        attribute: 'is_multi_region_trail',
        message: 'CloudTrail must enable both is_multi_region_trail and enable_log_file_validation'
      });
    }
  }

  // AWS EBS Volume
  if (type === 'aws_ebs_volume' && after.encrypted !== true) {
    violations.push({
      ruleId: 'CIS-AWS-2.2.1',
      framework: 'CIS AWS 2.2.1 / SOC2 CC6.7',
      severity: 'high',
      resourceAddress: address,
      attribute: 'encrypted',
      message: 'EBS volume does not enforce encrypted = true'
    });
  }

  // AWS EC2 IMDSv2
  if (type === 'aws_instance') {
    const meta = Array.isArray(after.metadata_options) ? after.metadata_options[0] : after.metadata_options;
    if (!meta || meta.http_tokens !== 'required') {
      violations.push({
        ruleId: 'CIS-AWS-5.4',
        framework: 'CIS AWS 5.4 / SOC2 CC6.6',
        severity: 'high',
        resourceAddress: address,
        attribute: 'metadata_options.http_tokens',
        message: 'EC2 instance must require IMDSv2 (metadata_options.http_tokens = "required")'
      });
    }
  }

  // GCP Cloud SQL
  if (type === 'google_sql_database_instance') {
    const settings = Array.isArray(after.settings) ? after.settings[0] : after.settings;
    const ipCfg = settings && (Array.isArray(settings.ip_configuration) ? settings.ip_configuration[0] : settings.ip_configuration);
    const authNets = ipCfg && Array.isArray(ipCfg.authorized_networks) ? ipCfg.authorized_networks : [];
    const hasPublicNet = authNets.some((n) => String(n.value || '') === '0.0.0.0/0');
    if (hasPublicNet || (ipCfg && ipCfg.require_ssl === false)) {
      violations.push({
        ruleId: 'CIS-GCP-6.2',
        framework: 'CIS GCP 6.2 / SOC2 CC6.6',
        severity: 'critical',
        resourceAddress: address,
        attribute: 'settings.ip_configuration',
        message: 'GCP Cloud SQL exposes 0.0.0.0/0 or disables require_ssl'
      });
    }
  }

  // Kubernetes workloads
  if (type === 'k8s_deployment' || type === 'k8s_statefulset' || type === 'k8s_pod' || type === 'k8s_daemonset') {
    const podSpec = getPathValue(after, 'spec.template.spec') || getPathValue(after, 'spec') || {};
    const containers = Array.isArray(podSpec.containers) ? podSpec.containers : [];
    for (const c of containers) {
      const sc = c.securityContext || {};
      if (sc.privileged === true || sc.runAsNonRoot === false || sc.runAsUser === 0) {
        violations.push({
          ruleId: 'CIS-K8S-5.2.1',
          framework: 'CIS K8s 5.2.1 / SOC2 CC6.1',
          severity: 'critical',
          resourceAddress: address,
          attribute: `containers.${c.name || 'app'}.securityContext`,
          message: `Container "${c.name || 'app'}" runs privileged or as root`
        });
      }
      if (sc.allowPrivilegeEscalation === true || sc.readOnlyRootFilesystem === false) {
        violations.push({
          ruleId: 'CIS-K8S-5.2.6',
          framework: 'CIS K8s 5.2.6 / SOC2 CC6.1',
          severity: 'high',
          resourceAddress: address,
          attribute: `containers.${c.name || 'app'}.securityContext`,
          message: `Container "${c.name || 'app'}" permits privilege escalation or writable root filesystem`
        });
      }
    }
  }

  // Kubernetes ClusterRoleBinding
  if (type === 'k8s_clusterrolebinding') {
    const roleName = getPathValue(after, 'roleRef.name');
    const subjects = Array.isArray(after.subjects) ? after.subjects : [];
    const broadSubject = subjects.some((s) => s.name === 'default' || s.name === 'system:authenticated' || s.name === 'system:unauthenticated');
    if (roleName === 'cluster-admin' && broadSubject) {
      violations.push({
        ruleId: 'CIS-K8S-5.1.1',
        framework: 'CIS K8s 5.1.1 / SOC2 CC6.3',
        severity: 'critical',
        resourceAddress: address,
        attribute: 'roleRef',
        message: 'ClusterRoleBinding assigns cluster-admin to default or unauthenticated subject'
      });
    }
  }

  // Governance Tags check on major cloud resources
  if (type.startsWith('aws_') || type.startsWith('google_') || type.startsWith('azurerm_')) {
    const tags = after.tags || after.labels || null;
    if (tags && typeof tags === 'object') {
      const missing = ['owner', 'environment', 'cost_center'].filter((t) => !tags[t]);
      if (missing.length > 0) {
        violations.push({
          ruleId: 'FINOPS-TAG-01',
          framework: 'FinOps / Governance',
          severity: 'low',
          resourceAddress: address,
          attribute: 'tags',
          message: `Missing required governance tags: ${missing.join(', ')}`
        });
      }
    }
  }

  return violations;
}

function evaluateCustomPoliciesOnResource(rc, customPolicies = []) {
  const violations = [];
  if (!Array.isArray(customPolicies) || customPolicies.length === 0) return violations;
  if (rc.action === 'delete' || !rc.after) return violations;

  for (const rule of customPolicies) {
    if (rule.enabled === false) continue;
    if (rule.resourceType && rule.resourceType !== '*' && rule.resourceType !== rc.type) continue;
    const actual = getPathValue(rc.after, rule.attributePath);
    const op = String(rule.operator || 'eq').toLowerCase();
    const expected = rule.expected;
    let violated = false;

    // A custom rule defines a REQUIRED condition (if not met => violation) OR a FORBIDDEN condition
    const mode = rule.mode === 'forbid' ? 'forbid' : 'require';
    let conditionMet = false;
    if (op === 'eq') conditionMet = actual === expected;
    else if (op === 'neq') conditionMet = actual !== expected;
    else if (op === 'exists') conditionMet = actual !== undefined && actual !== null && actual !== '';
    else if (op === 'missing') conditionMet = actual === undefined || actual === null || actual === '';
    else if (op === 'contains') {
      conditionMet = Array.isArray(actual)
        ? actual.includes(expected)
        : String(actual ?? '').includes(String(expected ?? ''));
    } else if (op === 'gt') conditionMet = Number(actual) > Number(expected);
    else if (op === 'lt') conditionMet = Number(actual) < Number(expected);

    violated = mode === 'forbid' ? conditionMet : !conditionMet;
    if (violated) {
      violations.push({
        ruleId: rule.ruleId || rule.id,
        framework: rule.framework || 'Custom Policy-as-Code',
        severity: rule.severity || 'high',
        resourceAddress: rc.address,
        attribute: rule.attributePath,
        message: rule.message || `Custom rule "${rule.name || rule.ruleId}" failed on ${rc.attributePath}`
      });
    }
  }
  return violations;
}

function computeGrade(riskScore) {
  if (riskScore <= 15) return 'A';
  if (riskScore <= 30) return 'B';
  if (riskScore <= 50) return 'C';
  if (riskScore <= 75) return 'D';
  return 'F';
}

function analyzeIaCPlan(rawPlan, { envTier = 'tier0_prod', customPolicies = [] } = {}) {
  const normalized = normalizePlanInput(rawPlan);
  const planSha256 = sha256Hex(canonicalJson(rawPlan));

  const actionCounts = { create: 0, update: 0, delete: 0, replace: 0, 'no-op': 0 };
  const resourceSummaries = [];
  const violations = [];
  const destructiveStatefulResources = [];

  for (const rc of normalized.changes) {
    actionCounts[rc.action] = (actionCounts[rc.action] || 0) + 1;
    if (rc.action === 'no-op') continue;

    const isStateful = STATEFUL_RESOURCE_TYPES.has(rc.type);
    const isDestructive = rc.action === 'delete' || rc.action === 'replace';
    if (isStateful && isDestructive) {
      destructiveStatefulResources.push({
        address: rc.address,
        type: rc.type,
        action: rc.action,
        replacePaths: rc.replacePaths
      });
    }

    const attrDiffs = diffAttributes(rc.before, rc.after, rc.beforeSensitive, rc.afterSensitive);
    const rcViolations = [
      ...evaluateBuiltinPoliciesOnResource(rc, envTier),
      ...evaluateCustomPoliciesOnResource(rc, customPolicies)
    ];
    violations.push(...rcViolations);

    resourceSummaries.push({
      address: rc.address,
      type: rc.type,
      provider: rc.provider,
      action: rc.action,
      stateful: isStateful,
      destructive: isDestructive,
      changedAttributes: attrDiffs,
      violationCount: rcViolations.length
    });
  }

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  let rawRisk = 0;
  for (const v of violations) {
    const sev = v.severity || 'medium';
    severityCounts[sev] = (severityCounts[sev] || 0) + 1;
    rawRisk += SEVERITY_WEIGHT[sev] || 10;
  }

  // Structural blast-radius base score
  rawRisk += actionCounts.delete * 12;
  rawRisk += actionCounts.replace * 16;
  rawRisk += actionCounts.update * 3;
  rawRisk += actionCounts.create * 1;
  rawRisk += destructiveStatefulResources.length * 25;

  const multiplier = TIER_RISK_MULTIPLIER[envTier] || 1.0;
  const riskScore = Math.min(100, Math.round(rawRisk * multiplier));
  const grade = computeGrade(riskScore);

  const complianceScore = Math.max(
    0,
    100 - (severityCounts.critical * 25 + severityCounts.high * 12 + severityCounts.medium * 5 + severityCounts.low * 2)
  );

  return {
    format: normalized.format,
    toolVersion: normalized.toolVersion,
    planSha256,
    envTier,
    totalResourcesEvaluated: normalized.changes.length,
    mutatingChangesCount: resourceSummaries.length,
    actionCounts,
    destructiveStatefulCount: destructiveStatefulResources.length,
    destructiveStatefulResources,
    severityCounts,
    riskScore,
    grade,
    complianceScore,
    violations,
    resourceSummaries
  };
}

function normalizeSnapshotMap(snapshot) {
  const map = new Map();
  if (!snapshot) return map;
  const list = Array.isArray(snapshot)
    ? snapshot
    : (Array.isArray(snapshot.resources) ? snapshot.resources : []);
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const address = String(item.address || `${item.type || 'resource'}.${item.name || 'unnamed'}`);
    map.set(address, {
      address,
      type: String(item.type || 'resource'),
      name: String(item.name || address.split('.').pop() || 'unnamed'),
      attributes: item.attributes || item.values || {}
    });
  }
  return map;
}

/**
 * Deterministic Live-vs-Desired Cloud Config Drift Differ.
 * Detects MODIFIED_OUT_OF_BAND, UNMANAGED_SHADOW_RESOURCE (ClickOps), and MISSING_IN_LIVE.
 */
function compareSnapshots(desiredSnapshot, liveSnapshot, { envTier = 'tier0_prod', customPolicies = [] } = {}) {
  const desiredMap = normalizeSnapshotMap(desiredSnapshot);
  const liveMap = normalizeSnapshotMap(liveSnapshot);
  const allAddresses = Array.from(new Set([...desiredMap.keys(), ...liveMap.keys()])).sort();

  const driftedItems = [];
  const policyRegressions = [];
  const counts = {
    modifiedOutOfBand: 0,
    unmanagedShadow: 0,
    missingInLive: 0,
    cleanResources: 0
  };

  for (const address of allAddresses) {
    const desired = desiredMap.get(address);
    const live = liveMap.get(address);

    if (desired && !live) {
      counts.missingInLive += 1;
      const isStateful = STATEFUL_RESOURCE_TYPES.has(desired.type);
      driftedItems.push({
        address,
        type: desired.type,
        driftType: 'MISSING_IN_LIVE',
        severity: isStateful && envTier === 'tier0_prod' ? 'critical' : 'high',
        stateful: isStateful,
        attributeDiffs: [],
        remediation: `Run "terraform apply -target=${address}" to restore missing managed resource`,
        policyRegressions: []
      });
      continue;
    }

    if (!desired && live) {
      counts.unmanagedShadow += 1;
      const liveViolations = [
        ...evaluateBuiltinPoliciesOnResource({ address, type: live.type, action: 'create', after: live.attributes }, envTier),
        ...evaluateCustomPoliciesOnResource({ address, type: live.type, action: 'create', after: live.attributes }, customPolicies)
      ];
      policyRegressions.push(...liveViolations);
      const maxSev = liveViolations.some((v) => v.severity === 'critical')
        ? 'critical'
        : (liveViolations.some((v) => v.severity === 'high') ? 'high' : 'medium');

      driftedItems.push({
        address,
        type: live.type,
        driftType: 'UNMANAGED_SHADOW_RESOURCE',
        severity: maxSev,
        stateful: STATEFUL_RESOURCE_TYPES.has(live.type),
        attributeDiffs: [],
        liveAttributesRedacted: redactSensitiveObject(live.attributes),
        remediation: `Inspect ClickOps resource "${address}"; either terminate out-of-band or run "terraform import ${address} <cloud-id>"`,
        policyRegressions: liveViolations
      });
      continue;
    }

    // Both exist -> compare attributes
    const attrDiffs = diffAttributes(desired.attributes, live.attributes);
    if (attrDiffs.length === 0) {
      counts.cleanResources += 1;
      continue;
    }

    counts.modifiedOutOfBand += 1;
    const desiredViolations = [
      ...evaluateBuiltinPoliciesOnResource({ address, type: desired.type, action: 'update', after: desired.attributes }, envTier),
      ...evaluateCustomPoliciesOnResource({ address, type: desired.type, action: 'update', after: desired.attributes }, customPolicies)
    ];
    const liveViolations = [
      ...evaluateBuiltinPoliciesOnResource({ address, type: live.type, action: 'update', after: live.attributes }, envTier),
      ...evaluateCustomPoliciesOnResource({ address, type: live.type, action: 'update', after: live.attributes }, customPolicies)
    ];
    const desiredRuleKeys = new Set(desiredViolations.map((v) => `${v.ruleId}:${v.attribute}`));
    const newRegressions = liveViolations.filter((v) => !desiredRuleKeys.has(`${v.ruleId}:${v.attribute}`));
    policyRegressions.push(...newRegressions);

    let sev = 'low';
    if (newRegressions.some((v) => v.severity === 'critical')) sev = 'critical';
    else if (newRegressions.some((v) => v.severity === 'high') || STATEFUL_RESOURCE_TYPES.has(live.type)) sev = 'high';
    else if (attrDiffs.length >= 2) sev = 'medium';

    driftedItems.push({
      address,
      type: live.type,
      driftType: 'MODIFIED_OUT_OF_BAND',
      severity: sev,
      stateful: STATEFUL_RESOURCE_TYPES.has(live.type),
      attributeDiffs: attrDiffs,
      remediation: `Revert ClickOps drift by running "terraform apply -target=${address}" or update Git IaC baseline`,
      policyRegressions: newRegressions
    });
  }

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const item of driftedItems) {
    severityCounts[item.severity] = (severityCounts[item.severity] || 0) + 1;
  }

  const rawDriftScore =
    severityCounts.critical * 32 +
    severityCounts.high * 18 +
    severityCounts.medium * 10 +
    severityCounts.low * 4;
  const driftScore = Math.min(100, rawDriftScore);
  const status = driftedItems.length === 0 ? 'clean' : 'drifted';

  return {
    status,
    snapshotSha256: sha256Hex(canonicalJson(liveSnapshot)),
    desiredCount: desiredMap.size,
    liveCount: liveMap.size,
    counts,
    severityCounts,
    driftScore,
    driftedItems,
    policyRegressions
  };
}

module.exports = {
  STATEFUL_RESOURCE_TYPES,
  BUILTIN_POLICY_CATALOG,
  redactSensitiveObject,
  normalizePlanInput,
  analyzeIaCPlan,
  compareSnapshots
};
