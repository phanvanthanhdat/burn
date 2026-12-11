'use strict';

const { createService, createSlo, createMaintenanceWindow, ingestSliSamples } = require('./slo-engine');
const { createSlaContract, issueSlaAttestationCertificate } = require('./sla-engine');
const { storeVaultDocument } = require('./vault-engine');
const { signToken, hashPin, randomId } = require('./security');

function seedDemoData(store) {
  if (store.state.services.length > 0) return null;

  const nowMs = Date.now();
  const minMs = 60_000;
  const hourMs = 3_600_000;

  // Bootstrap admin API key
  const adminKey = store.createApiKey({
    name: 'Bootstrap Admin Key',
    role: 'admin',
    createdBy: 'bootstrap'
  });

  // 1. Services
  createService(store, {
    slug: 'payments-api',
    name: 'Payments Authorization API',
    tier: 'tier-0',
    ownerTeam: 'core-payments-sre',
    onCallEmail: 'payments-oncall@apexcloud.io',
    description: 'Card & ACH settlement gateway handling real-time merchant checkouts.',
    actor: 'seed'
  });
  createService(store, {
    slug: 'checkout-edge',
    name: 'Checkout Edge Gateway',
    tier: 'tier-0',
    ownerTeam: 'edge-platform',
    onCallEmail: 'edge-oncall@apexcloud.io',
    description: 'Global API edge proxy & merchant session routing layer.',
    actor: 'seed'
  });
  createService(store, {
    slug: 'auth-idp',
    name: 'Identity & SSO Broker',
    tier: 'tier-1',
    ownerTeam: 'identity-sec',
    onCallEmail: 'idp-oncall@apexcloud.io',
    description: 'OIDC/SAML token issuance and tenant session verification.',
    actor: 'seed'
  });

  // 2. SLOs
  const sloPayAvail = createSlo(store, {
    serviceSlug: 'payments-api',
    name: 'Payments API 99.95% Availability',
    sliType: 'availability',
    targetPercent: 99.95,
    windowDays: 30,
    budgetingMethod: 'occurrences',
    freezeThresholdPercent: 0,
    warningThresholdPercent: 25,
    blocking: true,
    description: 'HTTP non-5xx payment authorization responses over 30-day rolling window.',
    actor: 'seed'
  });

  const sloEdgeLat = createSlo(store, {
    serviceSlug: 'checkout-edge',
    name: 'Checkout Edge p95 < 250ms Latency',
    sliType: 'latency',
    targetPercent: 99.9,
    windowDays: 30,
    latencyThresholdMs: 250,
    budgetingMethod: 'occurrences',
    freezeThresholdPercent: 0,
    warningThresholdPercent: 20,
    blocking: true,
    description: 'Proportion of checkout requests completing within 250ms.',
    actor: 'seed'
  });

  const sloAuthAvail = createSlo(store, {
    serviceSlug: 'auth-idp',
    name: 'Auth IdP 99.99% Token Availability',
    sliType: 'availability',
    targetPercent: 99.99,
    windowDays: 30,
    budgetingMethod: 'occurrences',
    freezeThresholdPercent: 0,
    warningThresholdPercent: 20,
    blocking: true,
    description: 'Zero-downtime OIDC/SAML token signing endpoint availability.',
    actor: 'seed'
  });

  // 3. Scheduled maintenance window (demonstrates maintenance exclusion transparency)
  createMaintenanceWindow(store, {
    serviceSlug: 'auth-idp',
    sloIds: [sloAuthAvail.id],
    title: 'Planned Primary DB Failover & HSM Patch',
    startAt: new Date(nowMs - 48 * hourMs).toISOString(),
    endAt: new Date(nowMs - 47 * hourMs).toISOString(),
    reason: 'Pre-announced quarterly HSM firmware upgrade with 14-day customer notice',
    actor: 'seed'
  });

  // 4. Ingest realistic SLI telemetry samples
  // payments-api: Healthy baseline + recent active fast-burn incident -> triggers CRITICAL MWMBR & exhausts budget!
  ingestSliSamples(
    store,
    sloPayAvail.id,
    [
      { timestamp: new Date(nowMs - 72 * hourMs).toISOString(), goodEvents: 199950, totalEvents: 200000, p95Ms: 118, source: 'prometheus' },
      { timestamp: new Date(nowMs - 24 * hourMs).toISOString(), goodEvents: 199920, totalEvents: 200000, p95Ms: 125, source: 'prometheus' },
      { timestamp: new Date(nowMs - 40 * minMs).toISOString(), goodEvents: 98200, totalEvents: 100000, p95Ms: 410, deploySha: 'a1b2c3d4', source: 'prometheus' },
      { timestamp: new Date(nowMs - 2 * minMs).toISOString(), goodEvents: 19600, totalEvents: 20000, p95Ms: 520, deploySha: 'a1b2c3d4', source: 'prometheus' }
    ],
    { actor: 'seed', nowMs }
  );

  // checkout-edge: Healthy (plenty of budget left)
  ingestSliSamples(
    store,
    sloEdgeLat.id,
    [
      { timestamp: new Date(nowMs - 48 * hourMs).toISOString(), goodEvents: 249900, totalEvents: 250000, p95Ms: 142, source: 'prometheus' },
      { timestamp: new Date(nowMs - 10 * minMs).toISOString(), goodEvents: 49990, totalEvents: 50000, p95Ms: 138, source: 'prometheus' },
      { timestamp: new Date(nowMs - 2 * minMs).toISOString(), goodEvents: 9998, totalEvents: 10000, p95Ms: 145, source: 'prometheus' }
    ],
    { actor: 'seed', nowMs }
  );

  // auth-idp: Healthy, with 1 maintenance spike cleanly excluded
  ingestSliSamples(
    store,
    sloAuthAvail.id,
    [
      { timestamp: new Date(nowMs - 47.5 * hourMs).toISOString(), goodEvents: 9000, totalEvents: 10000, p95Ms: 800, source: 'maintenance-drill' },
      { timestamp: new Date(nowMs - 12 * hourMs).toISOString(), goodEvents: 499990, totalEvents: 500000, p95Ms: 48, source: 'prometheus' },
      { timestamp: new Date(nowMs - 2 * minMs).toISOString(), goodEvents: 20000, totalEvents: 20000, p95Ms: 44, source: 'prometheus' }
    ],
    { actor: 'seed', nowMs }
  );

  // 5. Enterprise Customer SLA Contracts
  const acmeSla = createSlaContract(store, {
    customerName: 'Acme Global Fintech',
    customerTier: 'strategic',
    monthlyContractValueCents: 2500000, // $25,000.00 / mo
    guaranteedSlaPercent: 99.95,
    sloIds: [sloPayAvail.id, sloEdgeLat.id],
    aggregationMode: 'weakest_link',
    renewalDate: '2027-06-30',
    actor: 'seed'
  });

  const nordicSla = createSlaContract(store, {
    customerName: 'Nordic Health Cloud',
    customerTier: 'enterprise',
    monthlyContractValueCents: 1200000, // $12,000.00 / mo
    guaranteedSlaPercent: 99.9,
    sloIds: [sloEdgeLat.id, sloAuthAvail.id],
    aggregationMode: 'weakest_link',
    renewalDate: '2027-09-15',
    actor: 'seed'
  });

  // Issue initial SLOC1 attainment cert for Nordic Health Cloud
  issueSlaAttestationCertificate(store, nordicSla.id, { periodLabel: '2026-12', actor: 'seed', nowMs });

  // 6. Encrypted Postmortem in AES-256-GCM Vault
  storeVaultDocument(store, {
    serviceSlug: 'payments-api',
    docType: 'postmortem_rca',
    title: 'INC-2026-1206 Payments DB Pool Saturation RCA',
    content: JSON.stringify(
      {
        incidentId: 'INC-2026-1206',
        service: 'payments-api',
        rootCause: 'Connection pool exhaustion after deploy a1b2c3d4 disabled idle timeout reaping.',
        remediation: 'Rollback to previous pool config and add circuit-breaker queue limit.',
        actionItems: ['Add pool saturation SLI alert', 'Automate load test in staging CI gate']
      },
      null,
      2
    ),
    metadata: { severity: 'SEV-1', owner: 'sre-lead@apexcloud.io' },
    uploadedBy: 'seed'
  });

  // 7. Zero-Leakage Customer SLA Portal for Acme Global Fintech (PIN: 4949)
  const portalId = randomId('prt');
  const signed = signToken(
    { portalId, contractId: acmeSla.id, customerName: acmeSla.customerName },
    store.state.workspace.portalSigningSecret,
    86400 * 30,
    'SLCP1'
  );
  store.state.portals.push({
    id: portalId,
    contractId: acmeSla.id,
    customerName: acmeSla.customerName,
    jti: signed.payload.jti,
    token: signed.token,
    pinProtected: true,
    pinHash: hashPin('4949'),
    expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
    revoked: false,
    createdBy: 'seed',
    createdAt: new Date().toISOString()
  });

  store.save();
  return {
    adminApiKey: adminKey.rawKey,
    acmeContractId: acmeSla.id,
    nordicContractId: nordicSla.id,
    demoPortalPin: '4949'
  };
}

module.exports = { seedDemoData };
