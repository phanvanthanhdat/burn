import crypto from 'node:crypto';
import {
  appendAuditEntry,
  generateEd25519KeyRecord,
  signCertificate,
} from './security.js';
import {
  classifyPqcProfile,
  evaluateMoscaHndl,
  evaluatePqcReleaseGate,
  generateValidLei,
} from './pqc-engine.js';
import { buildDefaultControlStates } from './compliance-engine.js';
import { storeVaultArtifact } from './vault-engine.js';

/**
 * Generates an initial enterprise seed state for PQCForge.
 * All credentials/keys can be overridden via environment variables or options.
 */
export function createInitialState(options = {}) {
  const signingKey = generateEd25519KeyRecord('pqcforge-sig');
  const initialKek = {
    keyId: `kek-${crypto.randomBytes(4).toString('hex')}`,
    secretHex: crypto.randomBytes(32).toString('hex'),
    createdAt: new Date().toISOString(),
    status: 'active',
  };

  const apiKey = options.apiKey || process.env.PQCFORGE_API_KEY || 'pqcforge_dev_admin_key_2026';
  const operatorKey = options.operatorKey || process.env.PQCFORGE_OPERATOR_KEY || 'pqcforge_dev_operator_key_2026';
  const totpSecret = options.totpSecret || process.env.PQCFORGE_TOTP_SECRET || 'JBSWY3DPEHPK3PXP';

  const state = {
    meta: {
      product: 'PQCForge',
      version: '1.0.0',
      createdAt: new Date().toISOString(),
    },
    security: {
      apiKeys: [
        { key: apiKey, role: 'admin', label: 'Primary Admin API Key' },
        { key: operatorKey, role: 'operator', label: 'CI/CD Operator Key' },
      ],
      totpSecret,
    },
    signingKeys: [signingKey],
    vaultKeys: [initialKek],
    vaultArtifacts: [],
    profiles: [],
    webhooks: [],
    webhookDeliveries: [],
    portalTokens: [],
    revokedJtis: [],
    auditChain: [],
  };

  appendAuditEntry(state.auditChain, 'system', 'FACTORY_INIT', 'system', 'pqcforge', {
    signingKid: signingKey.kid,
    vaultKekId: initialKek.keyId,
  });

  // Profile 1: Defense / Sovereign Cloud (NSA CNSA 2.0 High Assurance)
  const defenseLei = generateValidLei('5493', 'AEGISDEF0001');
  const defenseClass = classifyPqcProfile({
    sector: 'defense-govtech',
    region: 'us',
    isNssOrDefense: true,
    dataShelfLifeYears: 15,
  });
  const defenseScopeCert = signCertificate(
    'PQSC1',
    {
      profileId: 'prof_aegis_cnsa20',
      name: 'Aegis Sovereign Cloud & Defense PKI',
      lei: defenseLei,
      tier: defenseClass.tier,
      frameworks: defenseClass.frameworks,
    },
    signingKey
  );

  const defenseAssets = [
    {
      id: 'ast_mlkem1024_edge',
      cbomRef: 'cbom:aegis:prod:algorithm:ml-kem-1024-edge',
      name: 'ML-KEM-1024',
      assetType: 'algorithm',
      oid: '2.16.840.1.101.3.4.4.3',
      primitive: 'kem',
      parameterSet: 'ML-KEM-1024',
      classicalBits: 256,
      pqLevel: 5,
      quantumSafe: true,
      cnsa20Approved: true,
      fipsModuleId: 'CMVP-4921',
      location: 'edge-tls13-ingress',
    },
    {
      id: 'ast_mldsa87_root',
      cbomRef: 'cbom:aegis:prod:algorithm:ml-dsa-87-codesign',
      name: 'ML-DSA-87',
      assetType: 'algorithm',
      oid: '2.16.840.1.101.3.4.3.19',
      primitive: 'signature',
      parameterSet: 'ML-DSA-87',
      classicalBits: 256,
      pqLevel: 5,
      quantumSafe: true,
      cnsa20Approved: true,
      fipsModuleId: 'CMVP-4921',
      location: 'firmware-signing-hsm',
    },
    {
      id: 'ast_aes256gcm_storage',
      cbomRef: 'cbom:aegis:prod:algorithm:aes-256-gcm-vault',
      name: 'AES-256-GCM',
      assetType: 'algorithm',
      oid: '2.16.840.1.101.3.4.1.46',
      primitive: 'ae',
      parameterSet: 'AES-256-GCM',
      classicalBits: 256,
      pqLevel: 5,
      quantumSafe: true,
      cnsa20Approved: true,
      fipsModuleId: 'CMVP-4921',
      location: 'classified-object-store',
    },
    {
      id: 'ast_rsa2048_legacy_vpn',
      cbomRef: 'cbom:aegis:prod:certificate:legacy-ipsec-rsa2048',
      name: 'RSA-2048 Legacy Partner VPN',
      assetType: 'certificate',
      oid: '1.2.840.113549.1.1.1',
      primitive: 'pke',
      parameterSet: 'RSA-2048',
      classicalBits: 112,
      pqLevel: 0,
      quantumSafe: false,
      cnsa20Approved: false,
      location: 'legacy-site2site-gateway',
    },
  ];

  const defenseMosca = evaluateMoscaHndl({
    dataShelfLifeYears: 15,
    migrationLeadYears: 2,
    crqcHorizonYears: 10,
    currentPrimitive: 'RSA-2048',
    annualTurnoverUsd: 420_000_000,
    recordsAtRisk: 250_000,
  });

  const defenseGateEval = evaluatePqcReleaseGate({
    keyExchange: 'SecP384r1MLKEM1024',
    symmetricCipher: 'AES-256-GCM',
    hashAlgorithm: 'SHA-384',
    signatureAlgorithm: 'ML-DSA-87',
    tlsMinVersion: '1.3',
    hndlUrgent: true,
    cnsa20Mode: true,
    hsmModuleId: 'CMVP-4921',
    hsmPqcFirmwareVerified: true,
    sp80090bEntropyHealthy: true,
    downgradeProtectionEnabled: true,
    pqcMtuTested: true,
    hardcodedCryptoOids: false,
    policyDrivenCryptoAgility: true,
    emergencyAlgorithmSwapHours: 6,
  });
  const defenseGateCert = signCertificate(
    'PQGT1',
    {
      profileId: 'prof_aegis_cnsa20',
      decision: defenseGateEval.decision,
      hardBlockCount: defenseGateEval.hardBlocks.length,
      telemetry: defenseGateEval.telemetry,
    },
    signingKey
  );

  const defenseControls = buildDefaultControlStates({
    'PQC-01': { status: 'PASS', evidenceRef: 'cbom:aegis:prod:system:root' },
    'PQC-02': { status: 'PASS', evidenceRef: 'mosca-2026-q4' },
    'PQC-03': { status: 'PASS', evidenceRef: 'edge-mlkem1024-verified' },
    'PQC-04': { status: 'PASS', evidenceRef: 'tls13-scsv-policy' },
    'PQC-05': { status: 'PASS', evidenceRef: 'mtu-1500-clienthello-bench' },
    'PQC-06': { status: 'PASS', evidenceRef: 'zero-broken-primitives-scan' },
    'PQC-07': { status: 'PASS', evidenceRef: 'aes256-sha384-enforced' },
    'PQC-08': { status: 'PASS', evidenceRef: 'mldsa87-firmware-gate' },
    'PQC-09': { status: 'PASS', evidenceRef: 'short-lived-30d-certs' },
    'PQC-10': { status: 'PASS', evidenceRef: 'CMVP-4921' },
    'PQC-11': { status: 'PASS', evidenceRef: 'sp800-90b-health-ok' },
    'PQC-12': { status: 'PASS', evidenceRef: 'policy-registry-v2' },
    'PQC-13': { status: 'PASS', evidenceRef: '6h-algo-swap-drill' },
    'PQC-14': { status: 'WARN', notes: '1 legacy IPsec partner scheduled for Q2 ML-KEM upgrade' },
    'PQC-15': { status: 'PASS', evidenceRef: 'openssl-3.5-pqc-clean' },
    'PQC-16': { status: 'PASS', evidenceRef: 'ir-playbook-v4' },
    'PQC-17': { status: 'PASS', evidenceRef: 'vault-10y-aad-active' },
    'PQC-18': { status: 'PASS', evidenceRef: 'totp-dual-control-enabled' },
  });

  state.profiles.push({
    id: 'prof_aegis_cnsa20',
    slug: 'aegis-cnsa20',
    name: 'Aegis Sovereign Cloud & Defense PKI',
    sector: 'defense-govtech',
    region: 'us',
    lei: defenseLei,
    cbomRef: 'cbom:aegis:prod:system:root',
    dataShelfLifeYears: 15,
    annualTurnoverUsd: 420_000_000,
    isNssOrDefense: true,
    isEuCritical: false,
    classification: defenseClass,
    scopeCertificate: defenseScopeCert.token,
    cryptoAssets: defenseAssets,
    moscaAssessments: [defenseMosca],
    releaseGates: [{ ...defenseGateEval, certificate: defenseGateCert.token }],
    artifactGates: [],
    controls: defenseControls,
    baselineComplianceScore: 95,
    waivers: [],
    vendors: [
      {
        id: 'pqvn_thales_luna',
        profileId: 'prof_aegis_cnsa20',
        vendorName: 'Luna PQC HSM Cluster (FIPS 140-3)',
        category: 'hsm-kms',
        hasPublishedCbom: true,
        supportsHybridMlKem: true,
        supportsMlDsa: true,
        fips140ModuleId: 'CMVP-4921',
        contractualPqcSlaDate: '2026-12-31',
        supportedPqcOids: [
          { oid: '2.16.840.1.101.3.4.4.3', name: 'ML-KEM-1024', cnsa20Approved: true },
          { oid: '2.16.840.1.101.3.4.3.19', name: 'ML-DSA-87', cnsa20Approved: true },
        ],
        readinessScore: 100,
        tier: 'PQC_READY',
        assessedAt: new Date().toISOString(),
        certificate: signCertificate(
          'PQVN1',
          {
            vendorId: 'pqvn_thales_luna',
            profileId: 'prof_aegis_cnsa20',
            vendorName: 'Luna PQC HSM Cluster (FIPS 140-3)',
            readinessScore: 100,
            tier: 'PQC_READY',
          },
          signingKey
        ).token,
      },
    ],
    incidents: [],
    auditPacks: [],
    releaseFreeze: { active: false, reason: null, updatedAt: null },
    createdAt: new Date().toISOString(),
  });

  // Profile 2: EU Banking / DORA Core Payments
  const euroLei = generateValidLei('5299', 'EUROCLEARPQC');
  const euroClass = classifyPqcProfile({
    sector: 'finance-dora',
    region: 'eu',
    isNssOrDefense: false,
    isEuCritical: true,
    pciScope: true,
    dataShelfLifeYears: 10,
  });
  const euroScopeCert = signCertificate(
    'PQSC1',
    {
      profileId: 'prof_euroclear_dora',
      name: 'EuroClear SEPA Instant & DORA Core Banking',
      lei: euroLei,
      tier: euroClass.tier,
      frameworks: euroClass.frameworks,
    },
    signingKey
  );

  state.profiles.push({
    id: 'prof_euroclear_dora',
    slug: 'euroclear-dora',
    name: 'EuroClear SEPA Instant & DORA Core Banking',
    sector: 'finance-dora',
    region: 'eu',
    lei: euroLei,
    cbomRef: 'cbom:euroclear:prod:system:sepa-core',
    dataShelfLifeYears: 10,
    annualTurnoverUsd: 890_000_000,
    isNssOrDefense: false,
    isEuCritical: true,
    classification: euroClass,
    scopeCertificate: euroScopeCert.token,
    cryptoAssets: [
      {
        id: 'ast_mlkem768_sepa',
        cbomRef: 'cbom:euroclear:prod:algorithm:x25519-mlkem768',
        name: 'ML-KEM-768',
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.4.2',
        primitive: 'kem',
        parameterSet: 'X25519MLKEM768',
        classicalBits: 192,
        pqLevel: 3,
        quantumSafe: true,
        cnsa20Approved: false,
        fipsModuleId: 'CMVP-4810',
        location: 'sepa-mtls-gateway',
      },
      {
        id: 'ast_ecdsa_swift',
        cbomRef: 'cbom:euroclear:prod:certificate:swift-ecdsa-p256',
        name: 'ECDSA-P256 Legacy Clearing',
        assetType: 'certificate',
        oid: '1.2.840.10045.2.1',
        primitive: 'signature',
        parameterSet: 'ECDSA-P256',
        classicalBits: 128,
        pqLevel: 0,
        quantumSafe: false,
        cnsa20Approved: false,
        location: 'clearing-settlement-bus',
      },
    ],
    moscaAssessments: [
      evaluateMoscaHndl({
        dataShelfLifeYears: 10,
        migrationLeadYears: 3,
        crqcHorizonYears: 10,
        currentPrimitive: 'ECDSA-P256',
        annualTurnoverUsd: 890_000_000,
        recordsAtRisk: 1_500_000,
      }),
    ],
    releaseGates: [],
    artifactGates: [],
    controls: buildDefaultControlStates({
      'PQC-01': { status: 'PASS', evidenceRef: 'cbom:euroclear:prod:system:sepa-core' },
      'PQC-02': { status: 'PASS', evidenceRef: 'dora-hndl-register' },
      'PQC-03': { status: 'PASS', evidenceRef: 'x25519mlkem768-live' },
      'PQC-04': { status: 'PASS', evidenceRef: 'tls13-only' },
      'PQC-06': { status: 'PASS', evidenceRef: 'no-md5-sha1' },
      'PQC-11': { status: 'PASS', evidenceRef: 'hsm-drbg-verified' },
      'PQC-15': { status: 'PASS', evidenceRef: 'crypto-cve-zero' },
      'PQC-18': { status: 'PASS', evidenceRef: 'dual-control-2fa' },
    }),
    baselineComplianceScore: 0,
    waivers: [],
    vendors: [],
    incidents: [],
    auditPacks: [],
    releaseFreeze: { active: false, reason: null, updatedAt: null },
    createdAt: new Date().toISOString(),
  });

  // Seal an initial 10-year AAD evidence artifact
  storeVaultArtifact(state, {
    id: 'pqv_root_ceremony_2026',
    profileId: 'prof_aegis_cnsa20',
    title: 'ML-DSA-87 Root CA Key Ceremony & FIPS 140-3 HSM Attestation',
    category: 'pki-key-ceremony',
    classification: 'RESTRICTED-PQC-ROOT-EVIDENCE',
    retentionDays: 3653,
    legalHold: false,
    actor: 'system',
    payload: {
      ceremonyDate: '2026-11-15T14:00:00Z',
      hsmModule: 'CMVP-4921',
      algorithm: 'ML-DSA-87 (OID 2.16.840.1.101.3.4.3.19)',
      witnesses: ['ciso@aegis-defense.example', 'pki-lead@aegis-defense.example'],
      entropyHealth: 'NIST SP 800-90B PASS',
    },
  });

  return state;
}
