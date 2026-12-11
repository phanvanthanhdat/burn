'use strict';

const {
  sha256Hex,
  hashPin,
  signToken,
  generateEd25519Keypair,
  signEd25519Certificate,
  generateVaultKey,
  encryptVaultBlob,
  appendAudit
} = require('./security');
const { generateX509Certificate, inspectPem } = require('./x509-engine');
const { buildAad } = require('./vault-engine');
const { RUNBOOK_TEMPLATES } = require('./rotation-engine');

const DAY_MS = 86400 * 1000;

const DEV_API_KEYS = {
  admin: 'cf_adm_dev_admin_key_certforge_2026',
  pki_lead: 'cf_pki_dev_pki_key_certforge_2026',
  secops: 'cf_sec_dev_secops_key_certforge_2026',
  sre_owner: 'cf_sre_dev_sre_key_certforge_2026',
  auditor: 'cf_aud_dev_auditor_key_certforge_2026',
  observer: 'cf_obs_dev_observer_key_certforge_2026'
};

function buildCertRecord(id, pemBundle, extra) {
  const leafPem = pemBundle.split(/(?=-----BEGIN CERTIFICATE-----)/)[0].trim();
  const meta = inspectPem(leafPem);
  const nowIso = new Date().toISOString();
  return {
    id,
    pem: pemBundle,
    ...meta,
    category: extra.category || 'TLS_PUBLIC',
    environment: extra.environment || 'production',
    ownerEmail: extra.ownerEmail || 'sre@cloudpay.io',
    endpointHost: extra.endpointHost || meta.commonName,
    endpointPort: extra.endpointPort || 443,
    serviceIds: extra.serviceIds || [],
    autoRenewProvider: extra.autoRenewProvider || 'manual',
    status: 'ACTIVE',
    rotationHistory: extra.rotationHistory || [],
    createdAt: nowIso,
    updatedAt: nowIso
  };
}

function createInitialState() {
  const now = Date.now();
  const edKey = generateEd25519Keypair('cfk_primary_2026');
  const vaultKey = generateVaultKey('cfv_primary_2026');
  const tokenSecret = sha256Hex('certforge_portal_token_secret_2026_' + edKey.kid);

  // Real PKI hierarchy: Root CA -> Issuing CA -> Leaf certificates
  const rootCa = generateX509Certificate({
    subject: { C: 'US', O: 'CloudPay PKI', CN: 'CloudPay Internal Root CA 2026' },
    keyType: 'ec-p256',
    notBefore: new Date(now - 365 * DAY_MS),
    notAfter: new Date(now + 3650 * DAY_MS),
    isCa: true
  });

  const issuingCa = generateX509Certificate({
    subject: { C: 'US', O: 'CloudPay PKI', CN: 'CloudPay Issuing CA G2' },
    issuer: rootCa.subject,
    issuerPrivateKey: rootCa.privateKey,
    issuerSigAlg: rootCa.sigAlg,
    keyType: 'ec-p256',
    notBefore: new Date(now - 180 * DAY_MS),
    notAfter: new Date(now + 1825 * DAY_MS),
    isCa: true
  });

  // 1. Healthy Tier-0 Public TLS Gateway (180d remaining, ECDSA P-256)
  const gatewayLeaf = generateX509Certificate({
    subject: { C: 'US', O: 'CloudPay Inc.', CN: 'api.cloudpay.io' },
    issuer: issuingCa.subject,
    issuerPrivateKey: issuingCa.privateKey,
    issuerSigAlg: issuingCa.sigAlg,
    keyType: 'ec-p256',
    notBefore: new Date(now - 60 * DAY_MS),
    notAfter: new Date(now + 180 * DAY_MS),
    sans: ['api.cloudpay.io', 'checkout.cloudpay.io']
  });

  // 2. Urgent 11d Tier-0 SAML IdP Signing Cert (RSA 2048)
  const samlLeaf = generateX509Certificate({
    subject: { C: 'US', O: 'CloudPay Inc.', OU: 'Identity', CN: 'sso.cloudpay.io' },
    issuer: issuingCa.subject,
    issuerPrivateKey: issuingCa.privateKey,
    issuerSigAlg: issuingCa.sigAlg,
    keyType: 'rsa-2048',
    notBefore: new Date(now - 354 * DAY_MS),
    notAfter: new Date(now + 11 * DAY_MS),
    sans: ['sso.cloudpay.io']
  });

  // 3. Critical 5d Tier-0 Core Ledger Internal mTLS (ECDSA P-256)
  const mtlsLeaf = generateX509Certificate({
    subject: { C: 'US', O: 'CloudPay Internal', OU: 'Mesh', CN: 'ledger.internal.cloudpay' },
    issuer: issuingCa.subject,
    issuerPrivateKey: issuingCa.privateKey,
    issuerSigAlg: issuingCa.sigAlg,
    keyType: 'ec-p256',
    notBefore: new Date(now - 85 * DAY_MS),
    notAfter: new Date(now + 5 * DAY_MS),
    sans: ['ledger.internal.cloudpay', '10.42.0.15']
  });

  // Replacement cert staged for mtlsLeaf rotation runbook
  const mtlsReplacement = generateX509Certificate({
    subject: { C: 'US', O: 'CloudPay Internal', OU: 'Mesh', CN: 'ledger.internal.cloudpay' },
    issuer: issuingCa.subject,
    issuerPrivateKey: issuingCa.privateKey,
    issuerSigAlg: issuingCa.sigAlg,
    keyType: 'ec-p256',
    notBefore: new Date(now - DAY_MS),
    notAfter: new Date(now + 180 * DAY_MS),
    sans: ['ledger.internal.cloudpay', '10.42.0.15']
  });

  // 4. Warning 24d Tier-1 Partner Bank API Client mTLS
  const partnerLeaf = generateX509Certificate({
    subject: { C: 'US', O: 'PartnerBank Clearing', CN: 'webhooks.partnerbank.com' },
    issuer: issuingCa.subject,
    issuerPrivateKey: issuingCa.privateKey,
    issuerSigAlg: issuingCa.sigAlg,
    keyType: 'rsa-2048',
    notBefore: new Date(now - 340 * DAY_MS),
    notAfter: new Date(now + 24 * DAY_MS),
    sans: ['webhooks.partnerbank.com']
  });

  // 5. Weak Crypto Legacy Portal (RSA 1024 + SHA-1, 45d remaining)
  const legacyLeaf = generateX509Certificate({
    subject: { C: 'US', O: 'CloudPay Legacy', CN: 'legacy-billing.cloudpay.io' },
    keyType: 'rsa-1024',
    sigAlg: 'rsa-sha1',
    notBefore: new Date(now - 500 * DAY_MS),
    notAfter: new Date(now + 45 * DAY_MS),
    sans: ['legacy-billing.cloudpay.io']
  });

  // 6. Expired Code-Signing Cert (Ed25519, expired 3 days ago)
  const codeSignLeaf = generateX509Certificate({
    subject: { C: 'US', O: 'CloudPay Engineering', CN: 'CloudPay Release Signer' },
    issuer: issuingCa.subject,
    issuerPrivateKey: issuingCa.privateKey,
    issuerSigAlg: issuingCa.sigAlg,
    keyType: 'ed25519',
    notBefore: new Date(now - 368 * DAY_MS),
    notAfter: new Date(now - 3 * DAY_MS),
    sans: ['releases.cloudpay.io']
  });

  const certificates = [
    buildCertRecord('cert_gateway_tls', `${gatewayLeaf.pem}\n${issuingCa.pem}\n${rootCa.pem}`, {
      category: 'TLS_PUBLIC',
      environment: 'production',
      ownerEmail: 'platform-sre@cloudpay.io',
      endpointHost: 'api.cloudpay.io',
      endpointPort: 443,
      serviceIds: ['svc_payment_gw'],
      autoRenewProvider: 'acme-letsencrypt'
    }),
    buildCertRecord('cert_saml_idp', `${samlLeaf.pem}\n${issuingCa.pem}`, {
      category: 'SAML_IDP',
      environment: 'production',
      ownerEmail: 'iam-team@cloudpay.io',
      endpointHost: 'sso.cloudpay.io',
      endpointPort: 443,
      serviceIds: ['svc_enterprise_sso'],
      autoRenewProvider: 'manual-dual-metadata'
    }),
    buildCertRecord('cert_mtls_ledger', `${mtlsLeaf.pem}\n${issuingCa.pem}\n${rootCa.pem}`, {
      category: 'MTLS_INTERNAL',
      environment: 'production',
      ownerEmail: 'core-ledger@cloudpay.io',
      endpointHost: 'ledger.internal.cloudpay',
      endpointPort: 8443,
      serviceIds: ['svc_core_ledger'],
      autoRenewProvider: 'internal-pki-mesh'
    }),
    buildCertRecord('cert_partner_webhook', `${partnerLeaf.pem}\n${issuingCa.pem}`, {
      category: 'API_CLIENT',
      environment: 'production',
      ownerEmail: 'clearing-ops@cloudpay.io',
      endpointHost: 'webhooks.partnerbank.com',
      endpointPort: 443,
      serviceIds: ['svc_settlement_engine'],
      autoRenewProvider: 'partner-portal'
    }),
    buildCertRecord('cert_legacy_portal', legacyLeaf.pem, {
      category: 'TLS_PUBLIC',
      environment: 'production',
      ownerEmail: 'billing-sre@cloudpay.io',
      endpointHost: 'legacy-billing.cloudpay.io',
      endpointPort: 443,
      serviceIds: ['svc_billing_admin'],
      autoRenewProvider: 'manual'
    }),
    buildCertRecord('cert_codesign_cli', `${codeSignLeaf.pem}\n${issuingCa.pem}`, {
      category: 'CODE_SIGNING',
      environment: 'production',
      ownerEmail: 'release-eng@cloudpay.io',
      endpointHost: 'releases.cloudpay.io',
      endpointPort: 443,
      serviceIds: ['svc_release_pipeline'],
      autoRenewProvider: 'hsm-offline'
    })
  ];

  // Interconnected production service topology for transitive blast-radius calculation
  const services = [
    {
      id: 'svc_core_ledger',
      name: 'Core Double-Entry Ledger',
      tier: 'TIER_0_CRITICAL',
      ownerTeam: 'Core Banking SRE',
      hourlyImpactUsd: 42000,
      activeCustomers: 1850,
      hasFallbackCert: false,
      dependsOnServiceIds: [],
      certificateIds: ['cert_mtls_ledger']
    },
    {
      id: 'svc_payment_gw',
      name: 'Public Payment API Gateway',
      tier: 'TIER_0_CRITICAL',
      ownerTeam: 'Edge Platform',
      hourlyImpactUsd: 35000,
      activeCustomers: 1850,
      hasFallbackCert: true,
      dependsOnServiceIds: ['svc_core_ledger'],
      certificateIds: ['cert_gateway_tls']
    },
    {
      id: 'svc_settlement_engine',
      name: 'Partner Bank Settlement Engine',
      tier: 'TIER_1_HIGH',
      ownerTeam: 'Clearing Ops',
      hourlyImpactUsd: 14500,
      activeCustomers: 420,
      hasFallbackCert: false,
      dependsOnServiceIds: ['svc_core_ledger'],
      certificateIds: ['cert_partner_webhook']
    },
    {
      id: 'svc_enterprise_sso',
      name: 'Enterprise SAML 2.0 Identity Broker',
      tier: 'TIER_0_CRITICAL',
      ownerTeam: 'IAM Platform',
      hourlyImpactUsd: 18000,
      activeCustomers: 960,
      hasFallbackCert: false,
      dependsOnServiceIds: [],
      certificateIds: ['cert_saml_idp']
    },
    {
      id: 'svc_billing_admin',
      name: 'Merchant Billing Console',
      tier: 'TIER_2_STANDARD',
      ownerTeam: 'Billing Apps',
      hourlyImpactUsd: 4200,
      activeCustomers: 640,
      hasFallbackCert: false,
      dependsOnServiceIds: ['svc_enterprise_sso'],
      certificateIds: ['cert_legacy_portal']
    },
    {
      id: 'svc_release_pipeline',
      name: 'CLI & Agent Release Signing Pipeline',
      tier: 'TIER_1_HIGH',
      ownerTeam: 'Release Engineering',
      hourlyImpactUsd: 3200,
      activeCustomers: 120,
      hasFallbackCert: false,
      dependsOnServiceIds: [],
      certificateIds: ['cert_codesign_cli']
    }
  ];

  // Seed 2 rotation runbooks: 1 COMPLETED with real Ed25519 CFRC1, 1 AWAITING_APPROVAL for cert_mtls_ledger
  const completedCertPayload = {
    certType: 'CFRC1',
    workspaceId: 'ws_cloudpay_pki',
    workspaceName: 'CloudPay FinTech Platform — Production PKI',
    rotationId: 'rot_seed_gateway_01',
    certId: 'cert_gateway_tls',
    commonName: 'api.cloudpay.io',
    category: 'TLS_PUBLIC',
    oldFingerprint256: 'AA:BB:CC:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:11:22:33',
    newFingerprint256: certificates[0].fingerprint256,
    newValidTo: certificates[0].validTo,
    initiatedBy: 'platform-sre@cloudpay.io',
    approvedBy: 'pki-lead@cloudpay.io',
    dualControlVerified: true,
    issuedAt: new Date(now - 59 * DAY_MS).toISOString()
  };
  const signedSeedRot = signEd25519Certificate(completedCertPayload, edKey, 'CFRC1');

  const mtlsReplMeta = inspectPem(mtlsReplacement.pem);
  const rotations = [
    {
      id: 'rot_seed_mtls_02',
      certId: 'cert_mtls_ledger',
      commonName: 'ledger.internal.cloudpay',
      category: 'MTLS_INTERNAL',
      status: 'AWAITING_APPROVAL',
      initiatedBy: 'core-ledger@cloudpay.io',
      initiatedAt: new Date(now - 6 * 3600 * 1000).toISOString(),
      targetDate: new Date(now + 2 * DAY_MS).toISOString(),
      notes: 'Emergency pre-expiry rotation staged on canary mesh nodes; ready for dual-control PKI sign-off.',
      oldFingerprint256: certificates[2].fingerprint256,
      oldValidTo: certificates[2].validTo,
      stagedPem: `${mtlsReplacement.pem}\n${issuingCa.pem}\n${rootCa.pem}`,
      stagedInspection: mtlsReplMeta,
      stagedAt: new Date(now - 2 * 3600 * 1000).toISOString(),
      stagedBy: 'core-ledger@cloudpay.io',
      steps: RUNBOOK_TEMPLATES.MTLS_INTERNAL.map((title, idx) => ({
        stepNumber: idx + 1,
        title,
        completed: idx < 3,
        completedBy: idx < 3 ? 'core-ledger@cloudpay.io' : null,
        completedAt: idx < 3 ? new Date(now - (4 - idx) * 3600 * 1000).toISOString() : null
      })),
      approvedBy: null,
      approvedAt: null,
      completedAt: null,
      rotationCertificate: null,
      certificateFingerprint: null
    },
    {
      id: 'rot_seed_gateway_01',
      certId: 'cert_gateway_tls',
      commonName: 'api.cloudpay.io',
      category: 'TLS_PUBLIC',
      status: 'COMPLETED',
      initiatedBy: 'platform-sre@cloudpay.io',
      initiatedAt: new Date(now - 60 * DAY_MS).toISOString(),
      targetDate: new Date(now - 59 * DAY_MS).toISOString(),
      notes: 'Zero-downtime ECDSA P-256 edge rotation completed with canary TLS 1.3 verification.',
      oldFingerprint256: completedCertPayload.oldFingerprint256,
      oldValidTo: new Date(now - 45 * DAY_MS).toISOString(),
      newFingerprint256: certificates[0].fingerprint256,
      newValidTo: certificates[0].validTo,
      stagedPem: certificates[0].pem,
      stagedInspection: null,
      stagedAt: new Date(now - 59.5 * DAY_MS).toISOString(),
      stagedBy: 'platform-sre@cloudpay.io',
      steps: RUNBOOK_TEMPLATES.TLS_PUBLIC.map((title, idx) => ({
        stepNumber: idx + 1,
        title,
        completed: true,
        completedBy: 'platform-sre@cloudpay.io',
        completedAt: new Date(now - 59 * DAY_MS).toISOString()
      })),
      approvedBy: 'pki-lead@cloudpay.io',
      approvedAt: new Date(now - 59 * DAY_MS).toISOString(),
      completedAt: new Date(now - 59 * DAY_MS).toISOString(),
      rotationCertificate: signedSeedRot.certificate,
      certificateFingerprint: signedSeedRot.fingerprint,
      certificateKid: signedSeedRot.kid
    }
  ];

  // Seed 1 encrypted vault artifact (full CA chain & CSR metadata)
  const vltId = 'vlt_seed_ca_bundle';
  const vltContent = `${issuingCa.pem}\n${rootCa.pem}`;
  const vltAad = buildAad('cert_mtls_ledger', vltId, 'CA_CHAIN_PEM');
  const vaultArtifacts = [
    {
      id: vltId,
      certId: 'cert_mtls_ledger',
      commonName: 'ledger.internal.cloudpay',
      artifactType: 'CA_CHAIN_PEM',
      label: 'CloudPay Issuing CA G2 + Root CA Trust Bundle',
      byteLength: Buffer.byteLength(vltContent, 'utf8'),
      contentSha256: sha256Hex(vltContent),
      envelope: encryptVaultBlob(vltContent, vaultKey, vltAad),
      createdBy: 'pki-lead@cloudpay.io',
      createdAt: new Date(now - 30 * DAY_MS).toISOString(),
      decryptCount: 0,
      lastDecryptedAt: null
    }
  ];

  // Seed 1 Zero-Leakage Partner Rotation Portal (CFPP1) for cert_partner_webhook (PIN 4343)
  const portalPin = '4343';
  const mintedPortal = signToken({
    certId: 'cert_partner_webhook',
    partnerName: 'PartnerBank Clearing Engineering',
    partnerEmail: 'pki@partnerbank.com'
  }, tokenSecret, 30 * 86400, 'CFPP1');

  const portals = [
    {
      jti: mintedPortal.payload.jti,
      certId: 'cert_partner_webhook',
      commonName: 'webhooks.partnerbank.com',
      partnerName: 'PartnerBank Clearing Engineering',
      partnerEmail: 'pki@partnerbank.com',
      pinHash: hashPin(portalPin),
      token: mintedPortal.token,
      createdBy: 'pki-lead@cloudpay.io',
      createdAt: new Date(now - 2 * DAY_MS).toISOString(),
      expiresAt: new Date(mintedPortal.payload.exp * 1000).toISOString(),
      revoked: false,
      submissions: []
    }
  ];

  const apiKeys = Object.entries(DEV_API_KEYS).map(([role, raw]) => ({
    id: `key_dev_${role}`,
    name: `Dev ${role.toUpperCase()} Key`,
    role,
    prefix: raw.slice(0, 15),
    hash: sha256Hex(raw),
    active: true,
    createdAt: new Date(now).toISOString()
  }));

  const state = {
    workspace: {
      id: 'ws_cloudpay_pki',
      name: 'CloudPay FinTech Platform — Production PKI',
      plan: 'SELF_HOSTED_PRO',
      createdAt: new Date(now).toISOString()
    },
    policy: {
      maxPublicValidityDays: 398,
      maxInternalValidityDays: 825,
      minRsaBits: 2048,
      gateDefaultMinDays: 14
    },
    tokenSecret,
    ed25519Keys: [edKey],
    vaultKeys: [vaultKey],
    apiKeys,
    certificates,
    services,
    rotations,
    waivers: [],
    vaultArtifacts,
    portals,
    revokedPortalJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    postureSnapshots: [],
    alertCooldowns: {},
    lastSweepAt: null,
    auditLog: []
  };

  appendAudit(state, 'workspace.initialized', 'system', 'workspace', state.workspace.id, {
    certificatesSeeded: certificates.length,
    servicesSeeded: services.length,
    signingKid: edKey.kid,
    vaultKid: vaultKey.kid
  });

  return state;
}

module.exports = {
  DEV_API_KEYS,
  createInitialState
};
