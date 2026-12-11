'use strict';

const crypto = require('node:crypto');
const {
  generateApiKey,
  generateEd25519Keypair,
  generateVaultKey,
  appendAudit
} = require('./security');
const {
  createIncident,
  proposeNonReportable,
  approveNonReportable,
  fileRegulatorNotification,
  recordSubjectNotificationBatch,
  issueCounselPortal
} = require('./breach-engine');
const { addForensicEvidence } = require('./forensics-vault');

function createSeedState() {
  const adminKey = generateApiKey('admin');
  const dpoKey = generateApiKey('dpo');
  const counselKey = generateApiKey('counsel');
  const irKey = generateApiKey('ir_lead');
  const auditorKey = generateApiKey('auditor');
  const observerKey = generateApiKey('observer');

  const signingKey = { ...generateEd25519Keypair('bfk_primary_v1'), active: true };
  const vaultKey = { ...generateVaultKey('bfv_primary_v1'), active: true };

  const state = {
    workspace: {
      name: 'Acme Cloud Systems Inc.',
      dpoEmail: 'dpo@acmecloud.io',
      headquarters: 'EU / Singapore / US',
      createdAt: new Date().toISOString()
    },
    apiKeys: [
      { id: 'key_admin', label: 'Workspace Admin (CISO)', role: 'admin', prefix: adminKey.prefix, hash: adminKey.hash, active: true },
      { id: 'key_dpo', label: 'Data Protection Officer', role: 'dpo', prefix: dpoKey.prefix, hash: dpoKey.hash, active: true },
      { id: 'key_counsel', label: 'General Counsel', role: 'counsel', prefix: counselKey.prefix, hash: counselKey.hash, active: true },
      { id: 'key_ir', label: 'Incident Response Lead', role: 'ir_lead', prefix: irKey.prefix, hash: irKey.hash, active: true },
      { id: 'key_auditor', label: 'External SOC2/ISO Auditor', role: 'auditor', prefix: auditorKey.prefix, hash: auditorKey.hash, active: true },
      { id: 'key_observer', label: 'Executive Board Observer', role: 'observer', prefix: observerKey.prefix, hash: observerKey.hash, active: true }
    ],
    demoCredentials: {
      adminKey: adminKey.raw,
      dpoKey: dpoKey.raw,
      counselKey: counselKey.raw,
      irKey: irKey.raw,
      auditorKey: auditorKey.raw,
      observerKey: observerKey.raw,
      counselPortalToken: null,
      counselPortalPin: '482910'
    },
    keys: {
      signingKeys: [signingKey],
      vaultKeys: [vaultKey],
      portalSecret: crypto.randomBytes(32).toString('hex')
    },
    incidents: [],
    filings: [],
    subjectNotices: [],
    evidence: [],
    counselPortals: [],
    revokedJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    sweepLedger: {},
    lastSweepAt: null,
    lastPostureCertificate: null,
    auditLog: []
  };

  appendAudit(state, 'WORKSPACE_INITIALIZED', 'system', 'workspace', state.workspace.name, {
    product: 'BreachForge',
    version: '1.0.0'
  });

  const nowMs = Date.now();
  const hoursAgo = (h) => new Date(nowMs - h * 3600 * 1000).toISOString();

  // Incident 1: Active multi-jurisdiction OAuth token & PII breach (GDPR 72h, VN PDPD 72h, NIS2 24h/72h, SEC 8-K 4 business days)
  const inc1 = createIncident(state, {
    id: 'inc_prod_oauth',
    referenceCode: 'BF-2026-0001',
    title: 'Production OAuth Refresh Token & Customer Profile Exfiltration',
    summary: 'Compromised CI runner credential enabled unauthorized read queries against EU/VN/US tenant profile replica before revocation.',
    affectedSystems: ['auth-edge-eu', 'profile-replica-ap', 'billing-api'],
    status: 'NOTIFYING',
    detectedAt: hoursAgo(18),
    awareAt: hoursAgo(16),
    materialityDeterminedAt: hoursAgo(10),
    jurisdictions: ['GDPR_EU', 'VN_PDPD', 'NIS2_EU', 'SEC_8K'],
    dataCategories: ['oauth_tokens', 'standard_pii', 'credentials'],
    affectedSubjects: 14200,
    attackVector: 'malicious_exfiltration',
    confidentialityLoss: true,
    exfiltrationConfirmed: true,
    financiallyMaterial: true,
    contained: true
  }, 'ir_lead:sara.chen');

  // File NIS2 24h Early Warning on time
  fileRegulatorNotification(state, inc1.id, {
    jurisdiction: 'NIS2_EU',
    stage: 'EARLY_WARNING',
    regulatorReferenceNo: 'CSIRT-EU-2026-9914',
    filedAt: hoursAgo(6),
    natureOfBreach: 'Suspicious OAuth refresh token replay and profile export detected; token signing keys rotated.',
    mitigationMeasures: 'All refresh tokens invalidated globally, CI runner OIDC federated credentials rotated, WAF block applied.'
  }, 'dpo:elena.rostova');

  // Add encrypted forensic evidence under Legal Hold
  const inc1Raw = state.incidents.find((i) => i.id === inc1.id);
  addForensicEvidence(state, inc1Raw, {
    title: 'SIEM OAuth Token Replay & Exfiltration Query Extract',
    evidenceType: 'SIEM_LOG_EXTRACT',
    classification: 'CONFIDENTIAL_PRIVILEGED',
    sourceSystem: 'siem-eu-west-1',
    custodian: 'ir_lead:sara.chen',
    legalHold: true,
    legalHoldReason: 'GDPR Art. 33 / SEC Form 8-K statutory litigation hold',
    content: JSON.stringify({
      sourceIp: '198.51.100.77',
      compromisedPrincipal: 'svc-ci-deploy-04',
      exportedRows: 14200,
      firstSeenUtc: hoursAgo(19),
      containedUtc: hoursAgo(14),
      iocs: ['sha256:9f86d081884c7d659a2feaa0c55ad015', 'asn:AS64512']
    }, null, 2)
  }, 'ir_lead:sara.chen');

  // Issue External Counsel Portal (BFCP1) for Incident 1
  const issuedPortal = issueCounselPortal(state, inc1.id, {
    recipientName: 'Marcus Vance, Esq.',
    recipientOrg: 'Vance & Sterling Privacy LLP',
    scope: 'EXTERNAL_COUNSEL',
    pin: '482910',
    ttlHours: 168
  }, 'counsel:david.lin');
  state.demoCredentials.counselPortalToken = issuedPortal.token;

  // Incident 2: Encrypted S3 Snapshot Misconfiguration -> Encryption Safe Harbor -> Dual-Control Non-Reportable Art. 33(5) Closure (BFAC1)
  const inc2 = createIncident(state, {
    id: 'inc_s3_encrypted',
    referenceCode: 'BF-2026-0002',
    title: 'Misconfigured Staging Backup Bucket (AES-256-GCM KMS Uncompromised)',
    summary: 'Staging backup archive briefly exposed via presigned URL for 11 minutes. KMS envelope keys were isolated in HSM and never accessed.',
    affectedSystems: ['s3-staging-backups', 'aws-kms-eu'],
    status: 'ASSESSING',
    detectedAt: hoursAgo(96),
    awareAt: hoursAgo(94),
    jurisdictions: ['GDPR_EU', 'UK_GDPR'],
    dataCategories: ['standard_pii'],
    affectedSubjects: 320,
    attackVector: 'misconfiguration',
    confidentialityLoss: true,
    exfiltrationConfirmed: false,
    dataEncryptedAtRest: true,
    encryptionKeysUncompromised: true,
    contained: true
  }, 'ir_lead:sara.chen');

  proposeNonReportable(state, inc2.id, {
    justification: 'All objects were encrypted with AES-256-GCM envelope encryption using isolated HSM KMS keys that remained uncompromised; zero unauthorized decryption possible under GDPR Art. 34(3)(a) / Art. 33(1).'
  }, 'dpo:elena.rostova');

  approveNonReportable(state, inc2.id, {
    note: 'Independent General Counsel review confirms KMS CloudTrail logs show zero Decrypt calls from external principals. Sealed in Art. 33(5) register.'
  }, 'counsel:david.lin');

  // Incident 3: Resolved Partner Billing CSV Disclosure -> On-time GDPR & UK ICO Filings (BFNR1) + Subject Notice Batch (BFSN1)
  const inc3 = createIncident(state, {
    id: 'inc_billing_export',
    referenceCode: 'BF-2026-0003',
    title: 'Partner Invoice CSV Misrouting (EU & UK SMB Contacts)',
    summary: 'Scheduled invoice export script emailed 640 SMB billing contact records to wrong distribution list; recipient confirmed deletion.',
    affectedSystems: ['billing-cron-worker'],
    status: 'NOTIFYING',
    detectedAt: hoursAgo(120),
    awareAt: hoursAgo(118),
    jurisdictions: ['GDPR_EU', 'UK_GDPR'],
    dataCategories: ['standard_pii', 'financial'],
    affectedSubjects: 640,
    attackVector: 'misconfiguration',
    confidentialityLoss: true,
    exfiltrationConfirmed: false,
    contained: true
  }, 'ir_lead:sara.chen');

  fileRegulatorNotification(state, inc3.id, {
    jurisdiction: 'GDPR_EU',
    stage: 'FINAL_REPORT',
    regulatorReferenceNo: 'CNIL-2026-44102',
    filedAt: hoursAgo(80),
    natureOfBreach: 'Misdirected automated SMB invoice export containing billing contacts and invoice totals.',
    mitigationMeasures: 'Cron job disabled, recipient attestation of permanent deletion collected, domain allowlist enforced.'
  }, 'dpo:elena.rostova');

  fileRegulatorNotification(state, inc3.id, {
    jurisdiction: 'UK_GDPR',
    stage: 'FINAL_REPORT',
    regulatorReferenceNo: 'ICO-2026-88219',
    filedAt: hoursAgo(78),
    natureOfBreach: 'Misdirected automated SMB invoice export affecting UK billing contacts.',
    mitigationMeasures: 'Recipient deletion verified; export gateway now requires signed customer portal retrieval.'
  }, 'dpo:elena.rostova');

  recordSubjectNotificationBatch(state, inc3.id, {
    channel: 'EMAIL',
    language: 'en',
    recipientCount: 640,
    sentAt: hoursAgo(76),
    messageSummary: 'Plain-language Art. 34 notice detailing misdirected billing contact CSV, confirmed deletion attestation, and DPO contact.'
  }, 'dpo:elena.rostova');

  return state;
}

module.exports = { createSeedState };
