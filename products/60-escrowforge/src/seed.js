'use strict';

const {
  ROLES,
  generateApiKey,
  hashPin,
  randomId,
  sha256Hex,
} = require('./security');
const { createAgreement, enrollBeneficiary } = require('./agreement-engine');
const { submitDeposit } = require('./deposit-engine');
const { verifyDeposit } = require('./verification-engine');
const { runContinuityRadarSweep } = require('./radar-engine');

function seedDemoWorkspace(store) {
  if (store.state.agreements.length > 0 || store.state.apiKeys.length > 0) {
    return { seeded: false, apiKeys: {}, splitCustodyDemoShares: null };
  }

  const rawKeys = {};
  for (const role of ROLES) {
    const gen = generateApiKey(role);
    rawKeys[role] = gen.rawKey;
    store.state.apiKeys.push({
      id: randomId('key', 6),
      name: `Default ${role.replace('_', ' ')} key`,
      role,
      agreementScope: null,
      keyHash: gen.keyHash,
      keyPrefix: gen.keyPrefix,
      active: true,
      createdAt: new Date().toISOString(),
      createdBy: 'seed',
    });
  }

  const bankAgreement = createAgreement(
    store,
    {
      id: 'agr-finledger-banking-master',
      slug: 'finledger-banking-master',
      name: 'FinLedger Core SaaS — Banking Master Tech Escrow',
      depositorName: 'CloudScale Fintech Systems Inc.',
      applicationName: 'FinLedger Core Clearing Engine',
      agreementType: 'multi_beneficiary_master',
      depositCadenceDays: 30,
      requiredVerificationLevel: 'L2_BUILD_REPRO',
      disputeWindowDays: 10,
      releaseTriggers: [
        'bankruptcy_insolvency',
        'cessation_of_business',
        'sla_material_breach',
        'failure_to_support',
        'mutual_written_consent',
      ],
      requiredArtifactKinds: ['source_archive', 'build_manifest', 'db_schema', 'deploy_runbook'],
      splitCustody: true,
      splitThreshold: 2,
      splitTotalShares: 3,
      targetRtoMinutes: 120,
      annualContractValueCents: 48000000,
      internalNotes: 'CONFIDENTIAL_INTERNAL: Depositor negotiated 18% fee rebate on Tier-1 banking bundle.',
    },
    'seed-agent'
  );

  const govAgreement = createAgreement(
    store,
    {
      id: 'agr-civicpulse-govtech',
      slug: 'civicpulse-govtech',
      name: 'CivicPulse Analytics — GovTech Two-Party Continuity Escrow',
      depositorName: 'CivicPulse Data Corp.',
      applicationName: 'CivicPulse Municipal Telemetry',
      agreementType: 'three_party_single',
      depositCadenceDays: 60,
      requiredVerificationLevel: 'L1_MANIFEST',
      disputeWindowDays: 14,
      releaseTriggers: [
        'bankruptcy_insolvency',
        'cessation_of_business',
        'change_of_control_discontinuation',
      ],
      requiredArtifactKinds: ['source_archive', 'build_manifest', 'deploy_runbook'],
      splitCustody: false,
      targetRtoMinutes: 240,
      annualContractValueCents: 18500000,
      internalNotes: 'CONFIDENTIAL_INTERNAL: Annual municipal renewal scheduled Q4.',
    },
    'seed-agent'
  );

  const apexBank = enrollBeneficiary(
    store,
    bankAgreement.id,
    {
      id: 'ben-apex-global-bank',
      organizationName: 'Apex Global Bank N.A.',
      contactName: 'Elena Vance, VP Vendor Risk',
      contactEmail: 'vendor-risk@apexbank.example',
      tier: 'tier1_bank',
      arrCoveredCents: 32000000,
      internalBillingCode: 'INT-COST-APEX-991',
    },
    'seed-agent'
  );

  enrollBeneficiary(
    store,
    bankAgreement.id,
    {
      id: 'ben-meridian-clearing',
      organizationName: 'Meridian Clearing Corp.',
      contactName: 'Marcus Chen, Chief Continuity Officer',
      contactEmail: 'continuity@meridianclearing.example',
      tier: 'tier1_bank',
      arrCoveredCents: 16000000,
      internalBillingCode: 'INT-COST-MERIDIAN-402',
    },
    'seed-agent'
  );

  enrollBeneficiary(
    store,
    govAgreement.id,
    {
      id: 'ben-metro-civic-cloud',
      organizationName: 'Metro Civic Authority',
      contactName: 'Director of IT Procurement',
      contactEmail: 'procurement@metrocivic.example',
      tier: 'govtech',
      arrCoveredCents: 18500000,
      internalBillingCode: 'INT-COST-METRO-107',
    },
    'seed-agent'
  );

  const bankDep = submitDeposit(
    store,
    {
      agreementId: bankAgreement.id,
      releaseTag: 'v4.12.0-lts',
      gitCommitSha: '9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b',
      buildInstructions: 'docker build --no-cache -f Dockerfile.release . && npm ci && npm run build:repro',
      dependencies: ['node@20.18.0', 'postgres@16.4'],
      files: [
        { path: 'src/ledger/engine.js', artifactKind: 'source_archive', content: 'export function settleBatch(entries){ return entries.length; }\n' },
        { path: 'package-lock.json', artifactKind: 'build_manifest', content: '{"name":"finledger-core","lockfileVersion":3}\n' },
        { path: 'db/migrations/001_core_schema.sql', artifactKind: 'db_schema', content: 'CREATE TABLE ledger_entries (id TEXT PRIMARY KEY, amount_cents BIGINT NOT NULL);\n' },
        { path: 'ops/deploy-runbook.md', artifactKind: 'deploy_runbook', content: '# FinLedger Clean-Room Recovery Runbook\n1. Restore schema\n2. Boot API\n' },
      ],
    },
    'depositor-bot@cloudscale.example'
  );

  const buildDigest = sha256Hex('finledger-v4.12.0-reproducible-binary');
  verifyDeposit(
    store,
    bankDep.deposit.id,
    {
      level: 'L2_BUILD_REPRO',
      buildExitCode: 0,
      expectedBuildSha256: buildDigest,
      observedBuildSha256: buildDigest,
      notes: 'Clean-room Docker build reproduced identical SHA-256 artifact digest in 42 seconds.',
    },
    'independent-verifier@escrowforge.example'
  );

  const govDep = submitDeposit(
    store,
    {
      agreementId: govAgreement.id,
      releaseTag: 'v2.4.1',
      gitCommitSha: '1f2e3d4c5b6a7980a1b2c3d4e5f6a7b8c9d0e1f2',
      buildInstructions: 'npm ci && npm run build',
      files: [
        { path: 'src/telemetry/ingest.js', artifactKind: 'source_archive', content: 'export const VERSION = "2.4.1";\n' },
        { path: 'package-lock.json', artifactKind: 'build_manifest', content: '{"name":"civicpulse","lockfileVersion":3}\n' },
        { path: 'ops/runbook.md', artifactKind: 'deploy_runbook', content: '# CivicPulse Recovery Guide\n' },
      ],
    },
    'depositor-bot@civicpulse.example'
  );

  verifyDeposit(
    store,
    govDep.deposit.id,
    {
      level: 'L1_MANIFEST',
      notes: 'SHA-256 manifest digest and artifact completeness verified.',
    },
    'independent-verifier@escrowforge.example'
  );

  // Create demo PIN-gated Beneficiary Continuity Portal for Apex Global Bank
  const portalPin = '246810';
  store.state.portals.push({
    id: randomId('prt', 6),
    slug: 'apex-bank-continuity',
    title: 'Apex Global Bank — FinLedger Escrow Continuity Portal',
    agreementId: bankAgreement.id,
    beneficiaryId: apexBank.id,
    pinHash: hashPin(portalPin),
    active: true,
    createdAt: new Date().toISOString(),
    createdBy: 'seed-agent',
  });

  runContinuityRadarSweep(store, { actor: 'seed-agent' });
  store.save();

  return {
    seeded: true,
    apiKeys: rawKeys,
    demoPortal: { slug: 'apex-bank-continuity', pin: portalPin },
    splitCustodyDemoShares: bankDep.custodianShares,
  };
}

module.exports = { seedDemoWorkspace };
