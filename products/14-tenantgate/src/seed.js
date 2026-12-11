import {
  computeAuditHash,
  encryptSecret,
  generateEd25519KeyPair,
  generateRsaKeyPair,
  randomId,
  sha256Hex
} from './security.js';

export function createInitialState({ masterKeyBuffer, adminApiKey, portalSecret, nowMs = Date.now() }) {
  const ts = new Date(nowMs).toISOString();
  const activeEdKey = generateEd25519KeyPair('tg_ed25519_v1');
  const spRsaKey = generateRsaKeyPair('tg_sp_rsa_v1');
  // Demo simulated Okta SAML IdP RSA keypair & Entra OIDC keypair (for instant out-of-box test drives)
  const acmeIdpRsa = generateRsaKeyPair('acme_okta_idp_v1');
  const globexIdpRsa = generateRsaKeyPair('globex_entra_idp_v1');

  const acmeId = 'ten_acme';
  const globexId = 'ten_globex';

  const tenants = [
    {
      id: acmeId,
      slug: 'acme-fintech',
      name: 'Acme FinTech Corp',
      plan: 'enterprise',
      enforceSso: true,
      defaultRole: 'member',
      impersonationPolicy: 'approval_required',
      maxImpersonationMinutes: 30,
      impersonationBlockedPermissions: ['billing:delete_org', 'api_keys:rotate', 'sso:configure'],
      ipAllowlist: [],
      domains: [
        {
          domain: 'acme.com',
          verified: true,
          dnsChallenge: 'tenantgate-verify=acme-77c9b120',
          verifiedAt: ts,
          connectionId: 'conn_acme_okta_saml'
        }
      ],
      groupRoleMappings: [
        { groupName: 'Okta-Engineering-Admins', role: 'admin' },
        { groupName: 'Okta-Finance-Billing', role: 'billing_manager' },
        { groupName: 'Okta-Product-Editors', role: 'editor' }
      ],
      customRoles: [
        {
          name: 'compliance_auditor',
          inherits: ['viewer'],
          permissions: ['audit:read', 'reports:export'],
          description: 'Read-only SOC2 compliance auditor'
        }
      ],
      policyRules: [
        {
          id: 'rule_acme_mfa_keys',
          name: 'Require MFA for API Key Rotation',
          permission: 'api_keys:rotate',
          effect: 'deny',
          condition: 'require_mfa',
          enabled: true,
          description: 'Blocks API key rotation unless session has MFA verified'
        }
      ],
      createdAt: ts,
      updatedAt: ts
    },
    {
      id: globexId,
      slug: 'globex-health',
      name: 'Globex Health Systems',
      plan: 'enterprise',
      enforceSso: true,
      defaultRole: 'viewer',
      impersonationPolicy: 'ticket_only',
      maxImpersonationMinutes: 20,
      impersonationBlockedPermissions: ['billing:delete_org', 'api_keys:rotate', 'sso:configure', 'users:delete'],
      ipAllowlist: [],
      domains: [
        {
          domain: 'globex.io',
          verified: true,
          dnsChallenge: 'tenantgate-verify=globex-91f0a422',
          verifiedAt: ts,
          connectionId: 'conn_globex_entra_oidc'
        }
      ],
      groupRoleMappings: [
        { groupName: 'Entra-Platform-Owners', role: 'owner' },
        { groupName: 'Entra-Clinicians', role: 'editor' }
      ],
      customRoles: [],
      policyRules: [],
      createdAt: ts,
      updatedAt: ts
    }
  ];

  const ssoConnections = [
    {
      id: 'conn_acme_okta_saml',
      tenantId: acmeId,
      name: 'Okta Enterprise SAML 2.0',
      protocol: 'saml',
      provider: 'okta',
      enabled: true,
      idpEntityId: 'http://www.okta.com/exk_acme_prod',
      idpSsoUrl: 'https://acme.okta.com/app/tenantgate/sso/saml',
      idpPublicKeyPem: acmeIdpRsa.publicKeyPem,
      // Stored encrypted only for the built-in Sandbox IdP Simulator in demo mode
      demoIdpPrivateKeyEncrypted: encryptSecret(acmeIdpRsa.privateKeyPem, masterKeyBuffer, 'conn:demo_key'),
      spEntityId: null,
      jitProvisioning: true,
      createdAt: ts,
      updatedAt: ts
    },
    {
      id: 'conn_globex_entra_oidc',
      tenantId: globexId,
      name: 'Microsoft Entra ID (OIDC)',
      protocol: 'oidc',
      provider: 'entra_id',
      enabled: true,
      issuer: 'https://login.microsoftonline.com/globex-tenant-uuid/v2.0',
      authorizationEndpoint: 'https://login.microsoftonline.com/globex-tenant-uuid/oauth2/v2.0/authorize',
      tokenEndpoint: 'https://login.microsoftonline.com/globex-tenant-uuid/oauth2/v2.0/token',
      clientId: 'globex-tg-client-01',
      clientSecretEncrypted: encryptSecret('globex-entra-demo-secret', masterKeyBuffer, 'conn:oidc_secret'),
      idpPublicKeyPem: globexIdpRsa.publicKeyPem,
      jwks: { keys: [globexIdpRsa.publicJwk] },
      demoIdpPrivateKeyEncrypted: encryptSecret(globexIdpRsa.privateKeyPem, masterKeyBuffer, 'conn:demo_key'),
      scopes: ['openid', 'profile', 'email', 'groups'],
      jitProvisioning: true,
      createdAt: ts,
      updatedAt: ts
    }
  ];

  const users = [
    {
      id: 'usr_acme_elena',
      tenantId: acmeId,
      externalId: 'okta_00u1elena',
      userName: 'elena.chen@acme.com',
      email: 'elena.chen@acme.com',
      firstName: 'Elena',
      lastName: 'Chen',
      department: 'Platform Security',
      active: true,
      source: 'scim',
      roles: ['admin'],
      groups: ['Okta-Engineering-Admins'],
      groupIds: ['grp_acme_eng'],
      createdAt: ts,
      updatedAt: ts
    },
    {
      id: 'usr_acme_marcus',
      tenantId: acmeId,
      externalId: 'okta_00u2marcus',
      userName: 'marcus.vance@acme.com',
      email: 'marcus.vance@acme.com',
      firstName: 'Marcus',
      lastName: 'Vance',
      department: 'Finance',
      active: true,
      source: 'scim',
      roles: ['billing_manager'],
      groups: ['Okta-Finance-Billing'],
      groupIds: ['grp_acme_fin'],
      createdAt: ts,
      updatedAt: ts
    },
    {
      id: 'usr_globex_priya',
      tenantId: globexId,
      externalId: 'entra_99priya',
      userName: 'priya.patel@globex.io',
      email: 'priya.patel@globex.io',
      firstName: 'Priya',
      lastName: 'Patel',
      department: 'Clinical Ops',
      active: true,
      source: 'sso_jit',
      roles: ['owner'],
      groups: ['Entra-Platform-Owners'],
      groupIds: ['grp_globex_owners'],
      createdAt: ts,
      updatedAt: ts
    }
  ];

  const groups = [
    {
      id: 'grp_acme_eng',
      tenantId: acmeId,
      externalId: 'okta_g_eng',
      displayName: 'Okta-Engineering-Admins',
      memberIds: ['usr_acme_elena'],
      createdAt: ts,
      updatedAt: ts
    },
    {
      id: 'grp_acme_fin',
      tenantId: acmeId,
      externalId: 'okta_g_fin',
      displayName: 'Okta-Finance-Billing',
      memberIds: ['usr_acme_marcus'],
      createdAt: ts,
      updatedAt: ts
    },
    {
      id: 'grp_globex_owners',
      tenantId: globexId,
      externalId: 'entra_g_owners',
      displayName: 'Entra-Platform-Owners',
      memberIds: ['usr_globex_priya'],
      createdAt: ts,
      updatedAt: ts
    }
  ];

  const relationTuples = [
    {
      id: 'tup_acme_1',
      tenantId: acmeId,
      subject: 'group:grp_acme_eng',
      relation: 'editor',
      object: 'folder:sec_runbooks',
      createdAt: ts
    },
    {
      id: 'tup_acme_2',
      tenantId: acmeId,
      subject: 'folder:sec_runbooks',
      relation: 'parent',
      object: 'doc:soc2_evidence_q4',
      createdAt: ts
    },
    {
      id: 'tup_acme_3',
      tenantId: acmeId,
      subject: 'user:usr_acme_marcus',
      relation: 'owner',
      object: 'ledger:q4_payouts',
      createdAt: ts
    }
  ];

  const apiKeys = [
    {
      id: 'key_root_admin',
      name: 'Bootstrap Admin Key',
      prefix: adminApiKey.slice(0, 12),
      hash: sha256Hex(adminApiKey),
      scopes: ['admin'],
      tenantId: null,
      revokedAt: null,
      createdAt: ts
    }
  ];

  const seedAudit = {
    seq: 1,
    id: randomId('aud'),
    ts,
    tenantId: null,
    category: 'system',
    action: 'factory.bootstrap',
    actor: 'system:tenantgate',
    resourceType: 'system',
    resourceId: 'tenantgate',
    summary: 'Initialized TenantGate Enterprise SSO, SCIM 2.0, RBAC/ReBAC & Impersonation Studio with Ed25519/RSA signing keys',
    metadata: { tenants: 2, connections: 2, activeKid: activeEdKey.kid },
    prevHash: 'GENESIS'
  };
  seedAudit.hash = computeAuditHash(seedAudit, 'GENESIS');

  return {
    version: 1,
    createdAt: ts,
    portalSecretEncrypted: encryptSecret(portalSecret, masterKeyBuffer, 'system:portal_secret'),
    signingKeys: {
      active: activeEdKey,
      spRsa: spRsaKey,
      previous: []
    },
    tenants,
    ssoConnections,
    users,
    groups,
    relationTuples,
    sessions: [],
    impersonations: [],
    pendingAuthRequests: {},
    seenReplayIds: [],
    apiKeys,
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [seedAudit],
    metrics: {
      ssoLoginsSucceeded: 0,
      ssoLoginsFailed: 0,
      scimProvisions: 0,
      scimDeprovisions: 0,
      scimGroupSyncs: 0,
      policyChecksAllowed: 0,
      policyChecksDenied: 0,
      webhookDeliveriesTotal: 0,
      webhookFailuresTotal: 0
    }
  };
}
