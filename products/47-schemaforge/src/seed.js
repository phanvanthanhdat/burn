'use strict';

const { addDaysUtc, formatUtcDate } = require('./security');
const {
  registerApi,
  publishApiVersion,
  registerConsumer,
  runContractDiff,
  requestBreakingWaiver,
  createDeprecationSchedule,
  updateConsumerMigrationStatus,
  createPartnerPortal
} = require('./governance-engine');
const { storeVaultDocument } = require('./vault-engine');

const PAYMENTS_V2_1 = {
  openapi: '3.1.0',
  info: { title: 'Payments Core API', version: '2.1.0' },
  servers: [{ url: 'https://api.acme-pay.example/v2' }],
  security: [{ bearerAuth: [] }],
  components: {
    schemas: {
      ChargeRequest: {
        type: 'object',
        required: ['amountCents', 'currency', 'customerId'],
        properties: {
          amountCents: { type: 'integer', minimum: 50, maximum: 50000000 },
          currency: { type: 'string', enum: ['USD', 'EUR', 'GBP', 'SGD'] },
          customerId: { type: 'string', minLength: 4, maxLength: 64 },
          idempotencyKey: { type: 'string' }
        }
      },
      ChargeResponse: {
        type: 'object',
        required: ['chargeId', 'status', 'amountCents', 'currency'],
        properties: {
          chargeId: { type: 'string', format: 'uuid' },
          status: { type: 'string', enum: ['PENDING', 'CAPTURED', 'FAILED'] },
          amountCents: { type: 'integer' },
          currency: { type: 'string' },
          legacyRef: { type: 'string' }
        }
      }
    }
  },
  paths: {
    '/v2/charges': {
      post: {
        operationId: 'createCharge',
        summary: 'Create a payment charge',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/ChargeRequest' }
            }
          }
        },
        responses: {
          '201': {
            description: 'Charge created',
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/ChargeResponse' }
              }
            }
          },
          '400': { description: 'Validation error' }
        }
      }
    },
    '/v1/charges/legacy': {
      post: {
        operationId: 'createLegacyCharge',
        summary: 'Legacy charge endpoint scheduled for RFC 8594 sunset',
        deprecated: true,
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/ChargeRequest' }
            }
          }
        },
        responses: {
          '200': {
            description: 'Legacy charge accepted',
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/ChargeResponse' }
              }
            }
          },
          '400': { description: 'Bad request' }
        }
      }
    }
  }
};

const PAYMENTS_V2_2_ADDITIVE = {
  ...PAYMENTS_V2_1,
  info: { title: 'Payments Core API', version: '2.2.0' },
  components: {
    schemas: {
      ChargeRequest: {
        ...PAYMENTS_V2_1.components.schemas.ChargeRequest,
        properties: {
          ...PAYMENTS_V2_1.components.schemas.ChargeRequest.properties,
          currency: { type: 'string', enum: ['USD', 'EUR', 'GBP', 'SGD', 'VND'] },
          metadata: { type: 'object' }
        }
      },
      ChargeResponse: {
        ...PAYMENTS_V2_1.components.schemas.ChargeResponse,
        properties: {
          ...PAYMENTS_V2_1.components.schemas.ChargeResponse.properties,
          settledAt: { type: 'string', format: 'date-time' }
        }
      }
    }
  }
};

const PAYMENTS_V3_0_BREAKING_CANDIDATE = {
  ...PAYMENTS_V2_2_ADDITIVE,
  info: { title: 'Payments Core API', version: '3.0.0' },
  components: {
    schemas: {
      ChargeRequest: {
        type: 'object',
        required: ['amountCents', 'currency', 'customerId', 'idempotencyKey'],
        properties: {
          amountCents: { type: 'integer', minimum: 100, maximum: 50000000 },
          currency: { type: 'string', enum: ['USD', 'EUR', 'GBP'] },
          customerId: { type: 'string', minLength: 4, maxLength: 64 },
          idempotencyKey: { type: 'string' }
        }
      },
      ChargeResponse: {
        type: 'object',
        required: ['chargeId', 'status', 'amountCents', 'currency'],
        properties: {
          chargeId: { type: 'string', format: 'uuid' },
          status: { type: 'string', enum: ['PENDING', 'CAPTURED', 'FAILED', 'DISPUTED'] },
          amountCents: { type: 'integer' },
          currency: { type: 'string' }
        }
      }
    }
  },
  paths: {
    '/v2/charges': PAYMENTS_V2_2_ADDITIVE.paths['/v2/charges']
  }
};

const WEBHOOKS_V1_4 = {
  openapi: '3.1.0',
  info: { title: 'Identity & Event Webhooks API', version: '1.4.0' },
  servers: [{ url: 'https://hooks.acme-pay.example' }],
  security: [{ apiKeyAuth: [] }],
  paths: {
    '/v1/webhooks/subscriptions': {
      get: {
        operationId: 'listSubscriptions',
        parameters: [
          { name: 'limit', in: 'query', required: false, schema: { type: 'integer', minimum: 1, maximum: 100 } }
        ],
        responses: {
          '200': {
            description: 'OK',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['items'],
                  properties: {
                    items: {
                      type: 'array',
                      items: {
                        type: 'object',
                        required: ['id', 'url'],
                        properties: { id: { type: 'string' }, url: { type: 'string', format: 'uri' } }
                      }
                    }
                  }
                }
              }
            }
          },
          '401': { description: 'Unauthorized' }
        }
      }
    }
  }
};

const LEDGER_EVENT_SCHEMA_V1_1 = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  title: 'LedgerSettlementEvent',
  version: '1.1.0',
  type: 'object',
  required: ['eventId', 'accountId', 'amountCents', 'currency'],
  properties: {
    eventId: { type: 'string', format: 'uuid' },
    accountId: { type: 'string', minLength: 3 },
    amountCents: { type: 'integer' },
    currency: { type: 'string', enum: ['USD', 'EUR', 'SGD'] },
    memo: { type: 'string', maxLength: 256 }
  }
};

function seedDemoWorkspace(store) {
  if (store.state.apis.length > 0) return { seeded: false };

  const adminKey = store.registerApiKey({
    label: 'Bootstrap Platform Admin Key',
    role: 'admin',
    createdBy: 'bootstrap',
    rawKeyOverride: 'sf_adm_demo_admin_key_2026_schemaforge'
  });
  const archKey = store.registerApiKey({
    label: 'Lead API Architect Key',
    role: 'api_architect',
    createdBy: 'bootstrap',
    rawKeyOverride: 'sf_arc_demo_architect_key_2026_schema'
  });
  const engKey = store.registerApiKey({
    label: 'Payments Service Engineer Key',
    role: 'service_engineer',
    createdBy: 'bootstrap',
    rawKeyOverride: 'sf_eng_demo_engineer_key_2026_schema'
  });
  const audKey = store.registerApiKey({
    label: 'External SOC2 Auditor Key',
    role: 'auditor',
    createdBy: 'bootstrap',
    rawKeyOverride: 'sf_aud_demo_auditor_key_2026_schema'
  });

  // 1. Register 3 APIs
  registerApi(store, {
    slug: 'payments-core',
    name: 'Payments Core API',
    ownerTeam: 'Core Payments',
    ownerEmail: 'payments-lead@acme.example',
    tier: 'tier0_critical',
    protocol: 'openapi',
    baseUrl: 'https://api.acme-pay.example/v2',
    description: 'Primary B2B card & ACH settlement OpenAPI 3.1 contract',
    initialVersion: '2.1.0',
    initialSpec: PAYMENTS_V2_1
  }, 'architect@acme.example');

  publishApiVersion(store, 'payments-core', {
    version: '2.2.0',
    spec: PAYMENTS_V2_2_ADDITIVE,
    changelog: 'Added VND currency support, optional metadata object, and settledAt response timestamp'
  }, { actorEmail: 'eng-alice@acme.example', actorRole: 'service_engineer' });

  registerApi(store, {
    slug: 'identity-webhooks',
    name: 'Identity & Event Webhooks API',
    ownerTeam: 'Developer Platform',
    ownerEmail: 'devex@acme.example',
    tier: 'tier1_external',
    protocol: 'openapi',
    baseUrl: 'https://hooks.acme-pay.example',
    description: 'Partner webhook subscription management API',
    initialVersion: '1.4.0',
    initialSpec: WEBHOOKS_V1_4
  }, 'architect@acme.example');

  registerApi(store, {
    slug: 'ledger-events',
    name: 'Ledger Settlement Event Schema',
    ownerTeam: 'FinOps & Ledger',
    ownerEmail: 'ledger@acme.example',
    tier: 'tier1_external',
    protocol: 'json_schema',
    baseUrl: 'kafka://events.acme-pay.example/ledger.settlement.v1',
    description: 'Canonical JSON Schema 2020-12 event contract for Kafka & Webhook settlement events',
    initialVersion: '1.1.0',
    initialSpec: LEDGER_EVENT_SCHEMA_V1_1
  }, 'architect@acme.example');

  // 2. Register 4 Consumers with real ARR at risk
  const cApex = registerConsumer(store, {
    apiSlug: 'payments-core',
    name: 'Apex Payroll Enterprise',
    tier: 'enterprise_partner',
    ownerEmail: 'integrations@apexpayroll.example',
    pinnedVersion: '2.1.0',
    arrUsd: 185000,
    endpoints: ['POST /v2/charges', 'POST /v1/charges/legacy']
  }, 'architect@acme.example');

  const cNova = registerConsumer(store, {
    apiSlug: 'payments-core',
    name: 'NovaCheckout Mobile iOS',
    tier: 'mobile_client',
    ownerEmail: 'mobile@novacheckout.example',
    pinnedVersion: '2.2.0',
    arrUsd: 95000,
    endpoints: ['POST /v2/charges']
  }, 'architect@acme.example');

  const cVertex = registerConsumer(store, {
    apiSlug: 'payments-core',
    name: 'Vertex ERP Connector',
    tier: 'enterprise_partner',
    ownerEmail: 'erp-ops@vertex.example',
    pinnedVersion: '2.1.0',
    arrUsd: 120000,
    endpoints: ['POST /v1/charges/legacy']
  }, 'architect@acme.example');

  registerConsumer(store, {
    apiSlug: 'ledger-events',
    name: 'Internal Reconciliation Worker',
    tier: 'tier1_internal',
    ownerEmail: 'ledger-sre@acme.example',
    pinnedVersion: '1.1.0',
    arrUsd: 0,
    endpoints: ['*']
  }, 'architect@acme.example');

  // 3. Run Breaking-Change Diff & Submit Pending Waiver for v3.0.0 candidate
  const breakingDiff = runContractDiff(store, 'payments-core', {
    baseVersion: '2.2.0',
    targetVersion: '3.0.0',
    targetSpec: PAYMENTS_V3_0_BREAKING_CANDIDATE
  }, 'eng-alice@acme.example');

  requestBreakingWaiver(store, {
    apiSlug: 'payments-core',
    targetVersion: '3.0.0',
    diffId: breakingDiff.id,
    justification: 'Mandatory PCI-DSS idempotency enforcement and removal of deprecated /v1/charges/legacy endpoint in Q1 major release.',
    migrationGuideUrl: 'https://developers.acme-pay.example/migrations/payments-v3',
    requestedBy: 'eng-alice@acme.example'
  }, 'eng-alice@acme.example');

  // 4. Schedule 2 RFC 8594 Deprecations (one imminent 18 days out, one healthy 120 days out)
  const today = formatUtcDate(Date.now());
  const depImminent = createDeprecationSchedule(store, {
    apiSlug: 'payments-core',
    endpoint: 'POST /v1/charges/legacy',
    successorEndpoint: 'POST /v2/charges',
    migrationGuideUrl: 'https://developers.acme-pay.example/migrations/legacy-charges-sunset',
    reason: 'Legacy v1 charge handler lacks strict idempotency & 3DS2 support',
    deprecationDate: addDaysUtc(today, -80),
    sunsetDate: addDaysUtc(today, 18)
  }, { actorEmail: 'architect@acme.example', actorRole: 'api_architect' });

  // Vertex ERP already migrated; Apex Payroll is still IN_PROGRESS
  updateConsumerMigrationStatus(store, depImminent.id, cVertex.id, {
    status: 'VERIFIED_MIGRATED',
    notes: 'Cut over to POST /v2/charges with zero traffic on legacy route'
  }, 'release@acme.example');
  updateConsumerMigrationStatus(store, depImminent.id, cApex.id, {
    status: 'IN_PROGRESS',
    notes: 'Sandbox cutover verified; production rollout targeted next sprint'
  }, 'release@acme.example');

  createDeprecationSchedule(store, {
    apiSlug: 'identity-webhooks',
    endpoint: 'GET /v1/webhooks/subscriptions',
    successorEndpoint: 'GET /v2/webhooks/subscriptions',
    migrationGuideUrl: 'https://developers.acme-pay.example/migrations/webhooks-v2',
    reason: 'Cursor-based pagination v2 replaces offset pagination',
    deprecationDate: today,
    sunsetDate: addDaysUtc(today, 120)
  }, { actorEmail: 'architect@acme.example', actorRole: 'api_architect' });

  // 5. Store Encrypted Vault Artifacts
  storeVaultDocument(store, {
    apiSlug: 'payments-core',
    title: 'Payments Core v3.0.0 Breaking Migration Runbook',
    docType: 'migration_runbook',
    classification: 'PARTNER_NDA',
    content: JSON.stringify({
      title: 'Payments Core v3.0.0 Cutover Checklist',
      breakingChanges: ['Mandatory idempotencyKey header/body field', 'Removal of legacyRef response attribute', 'Sunset of POST /v1/charges/legacy'],
      rollbackWindowMinutes: 30
    }, null, 2)
  }, 'architect@acme.example');

  storeVaultDocument(store, {
    apiSlug: 'payments-core',
    title: 'Payments Core v2.2.0 Canonical OpenAPI Snapshot',
    docType: 'openapi_spec',
    classification: 'CONFIDENTIAL_CONTRACT',
    content: PAYMENTS_V2_2_ADDITIVE
  }, 'eng-alice@acme.example');

  // 6. Create Pre-Seeded Zero-Leakage Partner Migration Portal for Apex Payroll (PIN: 2026)
  const demoPortal = createPartnerPortal(store, {
    consumerId: cApex.id,
    pin: '2026',
    ttlDays: 60
  }, 'architect@acme.example');

  return {
    seeded: true,
    demoKeys: {
      admin: adminKey.rawKey,
      architect: archKey.rawKey,
      engineer: engKey.rawKey,
      auditor: audKey.rawKey
    },
    demoPortal: {
      id: demoPortal.id,
      consumerId: cApex.id,
      pin: '2026',
      token: demoPortal.token,
      url: demoPortal.portalUrl
    },
    demoConsumers: {
      apexId: cApex.id,
      novaId: cNova.id,
      vertexId: cVertex.id
    }
  };
}

module.exports = {
  PAYMENTS_V2_1,
  PAYMENTS_V2_2_ADDITIVE,
  PAYMENTS_V3_0_BREAKING_CANDIDATE,
  WEBHOOKS_V1_4,
  LEDGER_EVENT_SCHEMA_V1_1,
  seedDemoWorkspace
};
