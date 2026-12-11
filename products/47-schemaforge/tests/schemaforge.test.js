'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createSchemaForgeServer } = require('../src/server');
const { diffContracts, lintContract, normalizeSpecInput } = require('../src/schema-engine');
const { validateOutboundUrl, addDaysUtc, formatUtcDate } = require('../src/security');
const { buildSignatureHeader, verifyWebhookSignature } = require('../src/webhook-engine');
const {
  PAYMENTS_V2_1,
  PAYMENTS_V2_2_ADDITIVE,
  PAYMENTS_V3_0_BREAKING_CANDIDATE,
  LEDGER_EVENT_SCHEMA_V1_1
} = require('../src/seed');
const {
  SchemaForgeClient,
  verifyContractCertificate,
  verifyWaiverCertificate,
  verifySunsetCertificate,
  verifyPostureCertificate,
  rfc8594SunsetMiddleware,
  requireContractComplianceGate,
  schemaForgeWebhookMiddleware
} = require('../sdk/index');

let server;
let baseUrl;
let tmpDir;
let adminKey;
let archKey;
let engKey;
let audKey;
let demoPortal;
let demoConsumers;

async function startTestServer(extraOpts = {}) {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'schemaforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const srv = createSchemaForgeServer({
    dataFile,
    seedDemo: true,
    allowLocalTestWebhooks: true,
    ...extraOpts
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address();
  return {
    srv,
    url: `http://127.0.0.1:${addr.port}`,
    dir: tmpDir
  };
}

async function apiJson(method, routePath, { key = adminKey, actor = 'architect@acme.example', body = null } = {}) {
  const headers = {};
  if (key) headers['x-api-key'] = key;
  if (actor) headers['x-actor-email'] = actor;
  const opts = { method, headers };
  if (body !== null) {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${routePath}`, opts);
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, headers: res.headers, data, rawText: text };
}

test.before(async () => {
  const started = await startTestServer();
  server = started.srv;
  baseUrl = started.url;
  adminKey = server.seedInfo.demoKeys.admin;
  archKey = server.seedInfo.demoKeys.architect;
  engKey = server.seedInfo.demoKeys.engineer;
  audKey = server.seedInfo.demoKeys.auditor;
  demoPortal = server.seedInfo.demoPortal;
  demoConsumers = server.seedInfo.demoConsumers;
});

test.after(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  if (tmpDir && fs.existsSync(tmpDir)) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('01. Health endpoint, demo seed bootstrap & executive overview KPIs', async () => {
  const health = await apiJson('GET', '/health', { key: '' });
  assert.equal(health.status, 200);
  assert.equal(health.data.service, 'SchemaForge');
  assert.equal(health.data.apis, 3);

  const ov = await apiJson('GET', '/api/overview');
  assert.equal(ov.status, 200);
  assert.equal(ov.data.posture.totalApis, 3);
  assert.equal(ov.data.posture.totalConsumers, 4);
  assert.equal(ov.data.auditIntegrity.valid, true);
  assert.ok(ov.data.posture.totalArrAtRiskUsd >= 185000);
});

test('02. OpenAPI $ref resolution, allOf flattening & key-order-independent canonical SHA-256', () => {
  const reordered = {
    paths: PAYMENTS_V2_1.paths,
    components: PAYMENTS_V2_1.components,
    security: PAYMENTS_V2_1.security,
    servers: PAYMENTS_V2_1.servers,
    info: { version: '2.1.0', title: 'Payments Core API' },
    openapi: '3.1.0'
  };
  const n1 = normalizeSpecInput(PAYMENTS_V2_1);
  const n2 = normalizeSpecInput(reordered);
  assert.equal(n1.canonicalFingerprint, n2.canonicalFingerprint);
  assert.equal(n1.endpointCount, 2);

  // allOf merging verification
  const baseAllOf = {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    allOf: [
      { type: 'object', required: ['id'], properties: { id: { type: 'string' } } },
      { type: 'object', properties: { amount: { type: 'integer' } } }
    ]
  };
  const targetAllOf = {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    type: 'object',
    required: ['id'],
    properties: { id: { type: 'string' }, amount: { type: 'integer' } }
  };
  const d = diffContracts(baseAllOf, targetAllOf);
  assert.equal(d.breakingCount, 0);
});

test('03. Cyclic $ref self-referencing schema is safely guarded without stack overflow', () => {
  const cyclicSpec = {
    openapi: '3.1.0',
    info: { title: 'Tree API', version: '1.0.0' },
    servers: [{ url: 'https://api.tree.example' }],
    paths: {
      '/nodes': {
        get: {
          operationId: 'getTree',
          responses: {
            '200': {
              description: 'OK',
              content: { 'application/json': { schema: { $ref: '#/components/schemas/TreeNode' } } }
            },
            '400': { description: 'Err' }
          }
        }
      }
    },
    components: {
      schemas: {
        TreeNode: {
          type: 'object',
          required: ['id'],
          properties: {
            id: { type: 'string' },
            child: { $ref: '#/components/schemas/TreeNode' }
          }
        }
      }
    }
  };
  const diff = diffContracts(cyclicSpec, cyclicSpec);
  assert.equal(diff.breakingCount, 0);
  assert.equal(diff.identical, true);
});

test('04. AST Differ classifies additive non-breaking changes cleanly as minor Grade A', () => {
  const diff = diffContracts(PAYMENTS_V2_1, PAYMENTS_V2_2_ADDITIVE, {
    baseVersion: '2.1.0',
    targetVersion: '2.2.0'
  });
  assert.equal(diff.breakingCount, 0);
  assert.equal(diff.dangerousCount, 0);
  assert.ok(diff.nonBreakingCount >= 3);
  assert.equal(diff.recommendedSemverBump, 'minor');
  assert.equal(diff.semverViolation, false);
  assert.equal(diff.riskGrade, 'A');
});

test('05. AST Differ detects contravariant Request breaking rules & security tightening', () => {
  const base = {
    openapi: '3.1.0',
    info: { title: 'Orders', version: '1.0.0' },
    servers: [{ url: 'https://api.orders.example' }],
    paths: {
      '/orders': {
        post: {
          operationId: 'createOrder',
          parameters: [
            { name: 'region', in: 'query', required: false, schema: { type: 'string' } },
            { name: 'traceId', in: 'header', required: false, schema: { type: 'string' } }
          ],
          requestBody: {
            required: false,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    sku: { type: 'string', maxLength: 64, nullable: true },
                    qty: { type: 'integer', minimum: 1 },
                    tier: { type: 'string', enum: ['FREE', 'PRO', 'ENTERPRISE'] }
                  }
                }
              }
            }
          },
          responses: { '201': { description: 'Created' }, '400': { description: 'Err' } }
        }
      }
    }
  };
  const target = {
    openapi: '3.1.0',
    info: { title: 'Orders', version: '1.1.0' },
    servers: [{ url: 'https://api.orders.example' }],
    paths: {
      '/orders': {
        post: {
          operationId: 'createOrder',
          security: [{ bearerAuth: [] }],
          parameters: [
            { name: 'region', in: 'query', required: true, schema: { type: 'string' } },
            { name: 'tenantId', in: 'header', required: true, schema: { type: 'string' } }
          ],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  additionalProperties: false,
                  properties: {
                    sku: { type: 'string', maxLength: 32, nullable: false },
                    qty: { type: 'integer', minimum: 5 },
                    tier: { type: 'string', enum: ['PRO', 'ENTERPRISE'] }
                  }
                }
              }
            }
          },
          responses: { '201': { description: 'Created' }, '400': { description: 'Err' } }
        }
      }
    }
  };

  const diff = diffContracts(base, target, { baseVersion: '1.0.0', targetVersion: '1.1.0' });
  const rules = new Set(diff.changes.filter((c) => c.severity === 'BREAKING').map((c) => c.rule));
  assert.ok(rules.has('SECURITY_REQUIREMENT_ADDED'));
  assert.ok(rules.has('PARAM_REMOVED'));
  assert.ok(rules.has('PARAM_REQUIRED_ADDED'));
  assert.ok(rules.has('PARAM_BECAME_REQUIRED'));
  assert.ok(rules.has('REQUEST_BODY_BECAME_REQUIRED'));
  assert.ok(rules.has('REQUEST_SCHEMA_NARROWED'));
  assert.equal(diff.semverViolation, true);
  assert.equal(diff.recommendedSemverBump, 'major');
});

test('06. AST Differ detects covariant Response breaking rules (nested array prop removal, nullable widening, enum expansion)', () => {
  const base = {
    openapi: '3.1.0',
    info: { title: 'Catalog', version: '1.0.0' },
    servers: [{ url: 'https://api.catalog.example' }],
    paths: {
      '/items': {
        get: {
          operationId: 'listItems',
          responses: {
            '200': {
              description: 'OK',
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    required: ['items', 'cursor'],
                    properties: {
                      cursor: { type: 'string', nullable: false },
                      items: {
                        type: 'array',
                        items: {
                          type: 'object',
                          required: ['id', 'state'],
                          properties: {
                            id: { type: 'string' },
                            state: { type: 'string', enum: ['ACTIVE', 'ARCHIVED'] },
                            legacySku: { type: 'string' }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  };
  const target = {
    openapi: '3.1.0',
    info: { title: 'Catalog', version: '2.0.0' },
    servers: [{ url: 'https://api.catalog.example' }],
    paths: {
      '/items': {
        get: {
          operationId: 'listItems',
          responses: {
            '200': {
              description: 'OK',
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    required: ['items'],
                    properties: {
                      cursor: { type: 'string', nullable: true },
                      items: {
                        type: 'array',
                        items: {
                          type: 'object',
                          required: ['id', 'state'],
                          properties: {
                            id: { type: 'string' },
                            state: { type: 'string', enum: ['ACTIVE', 'ARCHIVED', 'DELETED'] }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  };

  const diff = diffContracts(base, target);
  const breakingRules = diff.changes.filter((c) => c.severity === 'BREAKING').map((c) => c.rule);
  const dangerousRules = diff.changes.filter((c) => c.severity === 'DANGEROUS').map((c) => c.rule);
  assert.ok(breakingRules.includes('RESPONSE_PROPERTY_REMOVED'));
  assert.ok(breakingRules.includes('RESPONSE_SCHEMA_INCOMPATIBLE'));
  assert.ok(dangerousRules.includes('RESPONSE_PROPERTY_BECAME_OPTIONAL'));
});

test('07. Standalone JSON Schema Draft 2020-12 diffing & linting', async () => {
  const brokenLedger = {
    ...LEDGER_EVENT_SCHEMA_V1_1,
    required: ['eventId', 'accountId', 'amountCents', 'currency', 'tenantId'],
    properties: {
      ...LEDGER_EVENT_SCHEMA_V1_1.properties,
      currency: { type: 'string', enum: ['USD', 'EUR'] },
      tenantId: { type: 'string' }
    }
  };
  const res = await apiJson('POST', '/api/apis/ledger-events/diff', {
    body: { targetVersion: '1.2.0', targetSpec: brokenLedger }
  });
  assert.equal(res.status, 201);
  assert.equal(res.data.diff.breakingCount, 2);
  assert.equal(res.data.diff.semverViolation, true);
  assert.ok(res.data.markdown.includes('REQUEST_PROPERTY_REQUIRED_ADDED'));
});

test('08. Spectral-style Governance Linter catches HTTP server, missing operationId & unauthenticated mutating route', () => {
  const badSpec = {
    openapi: '3.0.3',
    info: { title: 'Insecure API', version: '1.0.0' },
    servers: [{ url: 'http://prod.insecure.example' }],
    paths: {
      '/delete-all': {
        delete: {
          responses: { '200': { description: 'ok' } }
        }
      }
    }
  };
  const lint = lintContract(normalizeSpecInput(badSpec));
  const rules = lint.issues.map((i) => i.rule);
  assert.ok(rules.includes('OAS_HTTPS_REQUIRED'));
  assert.ok(rules.includes('OAS_OPERATION_ID_REQUIRED'));
  assert.ok(rules.includes('OAS_MUTATING_AUTH_REQUIRED'));
  assert.ok(rules.includes('OAS_ERROR_RESPONSE_REQUIRED'));
  assert.ok(lint.score <= 71);
});

test('09. SemVer violation flagged when breaking changes proposed under minor version bump', () => {
  const diff = diffContracts(PAYMENTS_V2_2_ADDITIVE, PAYMENTS_V3_0_BREAKING_CANDIDATE, {
    baseVersion: '2.2.0',
    targetVersion: '2.3.0'
  });
  assert.ok(diff.breakingCount >= 4);
  assert.equal(diff.semverViolation, true);
  assert.equal(diff.recommendedSemverBump, 'major');
});

test('10. Hard Breaking-Change Publish Gate blocks unwaived breaking release with 409', async () => {
  const res = await apiJson('POST', '/api/apis/payments-core/versions', {
    key: engKey,
    actor: 'eng-alice@acme.example',
    body: {
      version: '3.0.0',
      spec: PAYMENTS_V3_0_BREAKING_CANDIDATE,
      changelog: 'Trying to bypass waiver gate'
    }
  });
  assert.equal(res.status, 409);
  assert.equal(res.data.code, 'BREAKING_CHANGE_GATE_BLOCKED');
  assert.ok(res.data.details.breakingCount >= 4);
  assert.ok(res.data.details.arrAtRiskUsd >= 185000);
});

test('11. Dual-Control SoD Waiver enforces 409 SELF_APPROVAL_FORBIDDEN when requester tries to self-approve', async () => {
  const list = await apiJson('GET', '/api/waivers');
  const pending = list.data.waivers.find((w) => w.status === 'PENDING');
  assert.ok(pending);

  const selfApprove = await apiJson('POST', `/api/waivers/${pending.id}/decide`, {
    key: archKey,
    actor: pending.requestedBy,
    body: { decision: 'APPROVED', notes: 'Attempting self-approval' }
  });
  assert.equal(selfApprove.status, 409);
  assert.equal(selfApprove.data.code, 'SELF_APPROVAL_FORBIDDEN');
});

test('12. Independent Architect approves Waiver (SFDW1) -> unlocks breaking publish -> mints SFCR1 cert', async () => {
  const list = await apiJson('GET', '/api/waivers');
  const pending = list.data.waivers.find((w) => w.status === 'PENDING');

  const approved = await apiJson('POST', `/api/waivers/${pending.id}/decide`, {
    key: archKey,
    actor: 'chief-architect@acme.example',
    body: { decision: 'APPROVED', notes: 'Enterprise partners notified via portal' }
  });
  assert.equal(approved.status, 200);
  assert.equal(approved.data.waiver.status, 'APPROVED');
  assert.ok(approved.data.certificate.token);

  const jwks = (await apiJson('GET', '/.well-known/jwks.json', { key: '' })).data;
  const sfdwCheck = verifyWaiverCertificate(approved.data.certificate.token, jwks);
  assert.equal(sfdwCheck.valid, true);
  assert.equal(sfdwCheck.certType, 'SFDW1');

  const pub = await apiJson('POST', '/api/apis/payments-core/versions', {
    key: engKey,
    actor: 'eng-alice@acme.example',
    body: {
      version: '3.0.0',
      spec: PAYMENTS_V3_0_BREAKING_CANDIDATE,
      waiverId: pending.id,
      changelog: 'Major v3.0.0 release with approved SFDW1 waiver'
    }
  });
  assert.equal(pub.status, 201);
  assert.equal(pub.data.version.waiverId, pending.id);

  const sfcrCheck = verifyContractCertificate(pub.data.certificate.token, jwks);
  assert.equal(sfcrCheck.valid, true);
  assert.equal(sfcrCheck.payload.waiverId, pending.id);
});

test('13. Admin Break-Glass override allows emergency breaking publish with audited flag in SFCR1', async () => {
  await apiJson('POST', '/api/apis', {
    body: {
      slug: 'emergency-auth',
      name: 'Emergency Auth API',
      initialVersion: '1.0.0',
      initialSpec: {
        openapi: '3.1.0',
        info: { title: 'Auth', version: '1.0.0' },
        servers: [{ url: 'https://auth.acme.example' }],
        security: [{ bearerAuth: [] }],
        paths: {
          '/token': { post: { operationId: 'issueToken', responses: { '200': { description: 'ok' }, '401': { description: 'unauth' } } } },
          '/legacy-basic': { post: { operationId: 'legacyBasic', responses: { '200': { description: 'ok' }, '401': { description: 'unauth' } } } }
        }
      }
    }
  });

  const patchedSpec = {
    openapi: '3.1.0',
    info: { title: 'Auth', version: '2.0.0' },
    servers: [{ url: 'https://auth.acme.example' }],
    security: [{ bearerAuth: [] }],
    paths: {
      '/token': { post: { operationId: 'issueToken', responses: { '200': { description: 'ok' }, '401': { description: 'unauth' } } } }
    }
  };

  const pub = await apiJson('POST', '/api/apis/emergency-auth/versions', {
    key: adminKey,
    actor: 'ciso@acme.example',
    body: {
      version: '2.0.0',
      spec: patchedSpec,
      breakGlassReason: 'CVE-2026-9999 emergency removal of vulnerable legacy basic auth endpoint'
    }
  });
  assert.equal(pub.status, 201);
  assert.equal(pub.data.certificate.payload.breakGlassUsed, true);
});

test('14. Consumer Blast-Radius Matrix accurately sums impacted enterprise ARR per endpoint', async () => {
  const res = await apiJson('POST', '/api/consumers/blast-radius', {
    body: { apiSlug: 'payments-core', endpoints: ['POST /v1/charges/legacy'] }
  });
  assert.equal(res.status, 200);
  // Apex Payroll ($185k) + Vertex ERP ($120k) = $305k
  assert.equal(res.data.blastRadius.impactedConsumerCount, 2);
  assert.equal(res.data.blastRadius.enterprisePartnerCount, 2);
  assert.equal(res.data.blastRadius.totalArrAtRiskUsd, 305000);
  assert.equal(res.data.blastRadius.severity, 'CRITICAL');
});

test('15. RFC 8594 Deprecation notice-window guard rejects < 90d notice for enterprise partners & generates standard headers', async () => {
  const today = formatUtcDate(Date.now());
  const shortRes = await apiJson('POST', '/api/deprecations', {
    key: archKey,
    body: {
      apiSlug: 'payments-core',
      endpoint: 'POST /v2/charges',
      successorEndpoint: 'POST /v3/charges',
      deprecationDate: today,
      sunsetDate: addDaysUtc(today, 20)
    }
  });
  assert.equal(shortRes.status, 409);
  assert.equal(shortRes.data.code, 'NOTICE_WINDOW_TOO_SHORT');

  const validRes = await apiJson('POST', '/api/deprecations', {
    key: archKey,
    body: {
      apiSlug: 'payments-core',
      endpoint: 'POST /v2/charges',
      successorEndpoint: 'POST /v3/charges',
      migrationGuideUrl: 'https://developers.acme-pay.example/migrations/v3-charges',
      deprecationDate: today,
      sunsetDate: addDaysUtc(today, 120)
    }
  });
  assert.equal(validRes.status, 201);
  const h = validRes.data.deprecation.rfc8594Headers;
  assert.match(h.Deprecation, /^@\d+$/);
  assert.ok(h.Sunset.endsWith('GMT'));
  assert.ok(h.Link.includes('rel="sunset"'));
  assert.ok(h.Link.includes('rel="successor-version"'));
});

test('16. Safe Decommission Gate blocks decommission while active consumers remain unmigrated (409)', async () => {
  const deps = (await apiJson('GET', '/api/deprecations?apiSlug=payments-core')).data.deprecations;
  const legacyDep = deps.find((d) => d.endpoint === 'POST /v1/charges/legacy');
  assert.ok(legacyDep);

  const blocked = await apiJson('POST', `/api/deprecations/${legacyDep.id}/decommission`, {
    key: archKey,
    body: {}
  });
  assert.equal(blocked.status, 409);
  assert.equal(blocked.data.code, 'DECOMMISSION_GATE_BLOCKED');
  assert.equal(blocked.data.details.arrBlockedUsd, 185000);
});

test('17. Marking remaining consumers migrated unlocks Decommission Gate & mints Ed25519 SFDS1 cert', async () => {
  const deps = (await apiJson('GET', '/api/deprecations?apiSlug=payments-core')).data.deprecations;
  const legacyDep = deps.find((d) => d.endpoint === 'POST /v1/charges/legacy');

  const mig = await apiJson('POST', `/api/deprecations/${legacyDep.id}/migrations/${demoConsumers.apexId}`, {
    key: archKey,
    body: { status: 'VERIFIED_MIGRATED', notes: 'Zero legacy traffic for 72h' }
  });
  assert.equal(mig.status, 200);

  const decomm = await apiJson('POST', `/api/deprecations/${legacyDep.id}/decommission`, {
    key: archKey,
    body: {}
  });
  assert.equal(decomm.status, 200);
  assert.equal(decomm.data.deprecation.status, 'DECOMMISSIONED');

  const jwks = (await apiJson('GET', '/.well-known/jwks.json', { key: '' })).data;
  const check = verifySunsetCertificate(decomm.data.certificate.token, jwks);
  assert.equal(check.valid, true);
  assert.equal(check.certType, 'SFDS1');
  assert.equal(check.payload.migratedCount, 2);
});

test('18. CI/CD Release Gate evaluates breaking changes, SemVer & lint thresholds accurately', async () => {
  const passGate = await apiJson('POST', '/api/gate/evaluate', {
    body: { apiSlug: 'identity-webhooks' }
  });
  assert.equal(passGate.status, 200);
  assert.equal(passGate.data.passed, true);
  assert.equal(passGate.data.decision, 'PASS');

  const failGate = await apiJson('POST', '/api/gate/evaluate', {
    body: {
      apiSlug: 'payments-core',
      targetVersion: '3.1.0',
      candidateSpec: {
        openapi: '3.1.0',
        info: { title: 'Broken', version: '3.1.0' },
        servers: [{ url: 'http://insecure.example' }],
        paths: {}
      }
    }
  });
  assert.equal(failGate.status, 200);
  assert.equal(failGate.data.passed, false);
  const codes = failGate.data.reasons.map((r) => r.code);
  assert.ok(codes.includes('BREAKING_CHANGES_UNWAIVED'));
  assert.ok(codes.includes('SEMVER_MAJOR_REQUIRED'));
});

test('19. Idempotent 24h-cooldown Governance Radar Sweep suppresses duplicate alerts unless forced', async () => {
  // Schedule an imminent sunset (5 days out) via admin override so sweep has an active alert to emit
  const today = formatUtcDate(Date.now());
  await apiJson('POST', '/api/deprecations', {
    key: adminKey,
    body: {
      apiSlug: 'ledger-events',
      endpoint: 'EVENT ledger.v1',
      sunsetDate: addDaysUtc(today, 5),
      overrideNoticeWindow: true
    }
  });

  const first = await apiJson('POST', '/api/radar/sweep', { body: {} });
  assert.equal(first.status, 200);
  assert.ok(first.data.alertsEmitted >= 1);

  const second = await apiJson('POST', '/api/radar/sweep', { body: {} });
  assert.equal(second.status, 200);
  assert.equal(second.data.alertsEmitted, 0);
  assert.ok(second.data.suppressedByCooldown >= 1);

  const forced = await apiJson('POST', '/api/radar/sweep', { body: { force: true } });
  assert.equal(forced.status, 200);
  assert.ok(forced.data.alertsEmitted >= 1);
});

test('20. AES-256-GCM AAD Vault encrypts at rest, enforces decrypt reason, detects tampering & rotates KEK cleanly', async () => {
  const stored = await apiJson('POST', '/api/vault/documents', {
    body: {
      apiSlug: 'payments-core',
      title: 'Partner Secret Spec Addendum',
      docType: 'partner_sla_addendum',
      content: 'CONFIDENTIAL_API_SLA_2026_TOKEN_XYZ'
    }
  });
  assert.equal(stored.status, 201);
  const docId = stored.data.document.id;

  // Verify raw stored state does not contain plaintext
  const rawRecord = server.store.state.vaultDocuments.find((d) => d.id === docId);
  assert.ok(rawRecord.ciphertextBase64);
  assert.equal(JSON.stringify(rawRecord).includes('CONFIDENTIAL_API_SLA_2026_TOKEN_XYZ'), false);

  // Reject missing/short reason
  const badReason = await apiJson('POST', `/api/vault/documents/${docId}/reveal`, { body: { reason: 'ok' } });
  assert.equal(badReason.status, 400);
  assert.equal(badReason.data.code, 'VAULT_DECRYPT_REASON_REQUIRED');

  // Decrypt with valid reason
  const revealed = await apiJson('POST', `/api/vault/documents/${docId}/reveal`, {
    key: audKey,
    body: { reason: 'SOC2 quarterly audit check' }
  });
  assert.equal(revealed.status, 200);
  assert.equal(revealed.data.content, 'CONFIDENTIAL_API_SLA_2026_TOKEN_XYZ');

  // Rotate KEK and re-verify decryption
  const rotated = await apiJson('POST', '/api/vault/rotate-key', { key: adminKey, body: {} });
  assert.equal(rotated.status, 200);
  assert.ok(rotated.data.rewrappedCount >= 3);
  assert.notEqual(rotated.data.previousKeyId, rotated.data.activeKeyId);

  const afterRotate = await apiJson('POST', `/api/vault/documents/${docId}/reveal`, {
    body: { reason: 'Post-KEK rotation integrity check' }
  });
  assert.equal(afterRotate.status, 200);
  assert.equal(afterRotate.data.content, 'CONFIDENTIAL_API_SLA_2026_TOKEN_XYZ');

  // Tamper ciphertext and assert 409 integrity failure
  const savedAuthTag = rawRecord.authTagHex;
  rawRecord.authTagHex = '00'.repeat(16);
  const tampered = await apiJson('POST', `/api/vault/documents/${docId}/reveal`, {
    body: { reason: 'Tamper detection test' }
  });
  rawRecord.authTagHex = savedAuthTag;
  assert.equal(tampered.status, 409);
  assert.equal(tampered.data.code, 'VAULT_DECRYPT_INTEGRITY_FAILED');
});

test('21. Ed25519 Dual-Key JWKS Rotation verifies both pre-rotation and post-rotation certificates offline', async () => {
  const preCert = (await apiJson('POST', '/api/certificates/posture', { body: {} })).data.certificate;
  const rot = await apiJson('POST', '/api/jwks/rotate', { key: adminKey, body: {} });
  assert.equal(rot.status, 200);
  assert.equal(rot.data.jwks.keys.length, 2);

  const postCert = (await apiJson('POST', '/api/certificates/posture', { body: {} })).data.certificate;
  assert.notEqual(preCert.kid, postCert.kid);

  const jwks = (await apiJson('GET', '/.well-known/jwks.json', { key: '' })).data;
  assert.equal(verifyPostureCertificate(preCert.token, jwks).valid, true);
  assert.equal(verifyPostureCertificate(postCert.token, jwks).valid, true);

  // Tampered payload fails verification
  const parts = postCert.token.split('.');
  const badToken = `${parts[0]}.${parts[1].slice(0, -2)}AA.${parts[2]}`;
  assert.equal(verifyPostureCertificate(badToken, jwks).valid, false);
});

test('22. Zero-Leakage PIN-Gated Partner Portal (SFPP1): wrong PIN blocked, zero ARR/peer leakage, partner ack & instant JTI revocation', async () => {
  // Wrong PIN rejected
  const wrongPin = await apiJson('POST', `/api/portal/${encodeURIComponent(demoPortal.token)}/verify`, {
    key: '',
    body: { pin: '0000' }
  });
  assert.equal(wrongPin.status, 403);
  assert.equal(wrongPin.data.code, 'PORTAL_PIN_MISMATCH');

  // Correct PIN unlocks strictly scoped view
  const ok = await apiJson('POST', `/api/portal/${encodeURIComponent(demoPortal.token)}/verify`, {
    key: '',
    body: { pin: demoPortal.pin }
  });
  assert.equal(ok.status, 200);
  assert.equal(ok.data.partner.name, 'Apex Payroll Enterprise');
  // Zero-leakage assertions: no ARR, no Vertex ERP, no NovaCheckout
  const serialized = JSON.stringify(ok.data);
  assert.equal(serialized.includes('185000'), false);
  assert.equal(serialized.includes('Vertex ERP'), false);
  assert.equal(serialized.includes('NovaCheckout'), false);

  // Partner self-service acknowledgement on the active POST /v2/charges deprecation
  const activeDep = ok.data.deprecations.find((d) => d.endpoint === 'POST /v2/charges');
  assert.ok(activeDep);
  const ack = await apiJson('POST', `/api/portal/${encodeURIComponent(demoPortal.token)}/acknowledge`, {
    key: '',
    body: {
      pin: demoPortal.pin,
      deprecationId: activeDep.deprecationId,
      status: 'VERIFIED_MIGRATED',
      notes: 'Migrated to /v3/charges in production'
    }
  });
  assert.equal(ack.status, 200);
  const updatedEntry = ack.data.portal.deprecations.find((d) => d.deprecationId === activeDep.deprecationId);
  assert.equal(updatedEntry.myMigrationStatus, 'VERIFIED_MIGRATED');

  // Instant JTI revocation
  const rev = await apiJson('POST', `/api/portals/${demoPortal.id}/revoke`, { key: archKey, body: {} });
  assert.equal(rev.status, 200);
  const afterRev = await apiJson('POST', `/api/portal/${encodeURIComponent(demoPortal.token)}/verify`, {
    key: '',
    body: { pin: demoPortal.pin }
  });
  assert.equal(afterRev.status, 401);
  assert.equal(afterRev.data.code, 'TOKEN_REVOKED');
});

test('23. Hardened SSRF guard blocks loopback, metadata, obfuscated numeric/hex/octal IPs & IPv4-mapped IPv6', () => {
  const cases = [
    ['http://127.0.0.1/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://localhost:8080/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://169.254.169.254/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
    ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_METADATA_BLOCKED'],
    ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
    ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['http://0177.0.0.1/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['https://user:pass@hooks.example.com/cb', 'SSRF_CREDENTIALS_BLOCKED'],
    ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED']
  ];
  for (const [url, expectedCode] of cases) {
    const check = validateOutboundUrl(url, { allowLocalTestWebhooks: false });
    assert.equal(check.valid, false, `Expected SSRF block for ${url}`);
    assert.equal(check.code, expectedCode, `Expected ${expectedCode} for ${url}, got ${check.code}`);
  }
  assert.equal(validateOutboundUrl('https://hooks.partner.example/schemaforge').valid, true);
});

test('24. Signed HMAC-SHA256 Webhooks deliver live events & support dual-secret rotation (v1 + v0)', async () => {
  const received = [];
  const hookSrv = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((resolve) => hookSrv.listen(0, '127.0.0.1', resolve));
  const hookPort = hookSrv.address().port;

  try {
    const reg = await apiJson('POST', '/api/webhooks', {
      key: adminKey,
      body: { name: 'Local Receiver', url: `http://127.0.0.1:${hookPort}/cb`, events: ['*'] }
    });
    assert.equal(reg.status, 201);
    const oldSecret = reg.data.webhook.secret;
    const whId = reg.data.webhook.id;

    const test1 = await apiJson('POST', `/api/webhooks/${whId}/test`, { key: adminKey, body: {} });
    assert.equal(test1.data.deliveries[0].status, 'DELIVERED');
    const sig1 = received[0].headers['x-schemaforge-signature'];
    assert.equal(verifyWebhookSignature(received[0].rawBody, sig1, oldSecret).valid, true);

    const rot = await apiJson('POST', `/api/webhooks/${whId}/rotate`, { key: adminKey, body: {} });
    const newSecret = rot.data.secret;
    assert.notEqual(newSecret, oldSecret);

    await apiJson('POST', `/api/webhooks/${whId}/test`, { key: adminKey, body: {} });
    const sig2 = received[1].headers['x-schemaforge-signature'];
    const v1Check = verifyWebhookSignature(received[1].rawBody, sig2, newSecret);
    const v0Check = verifyWebhookSignature(received[1].rawBody, sig2, oldSecret);
    assert.equal(v1Check.valid, true);
    assert.equal(v1Check.matchedScheme, 'v1');
    assert.equal(v0Check.valid, true);
    assert.equal(v0Check.matchedScheme, 'v0');

    // Replay tolerance expiration check
    const expiredSig = buildSignatureHeader('{"a":1}', newSecret, null, Math.floor(Date.now() / 1000) - 600);
    const expCheck = verifyWebhookSignature('{"a":1}', expiredSig, newSecret, 300);
    assert.equal(expCheck.valid, false);
    assert.equal(expCheck.code, 'TIMESTAMP_EXPIRED');
  } finally {
    await new Promise((resolve) => hookSrv.close(resolve));
  }
});

test('25. RBAC Enforcement across Admin, Architect, Engineer, Auditor & Unauthenticated requests', async () => {
  const unauth = await apiJson('GET', '/api/apis', { key: '' });
  assert.equal(unauth.status, 401);

  const audWrite = await apiJson('POST', '/api/apis', { key: audKey, body: { slug: 'forbidden-api' } });
  assert.equal(audWrite.status, 403);

  const engRotate = await apiJson('POST', '/api/jwks/rotate', { key: engKey, body: {} });
  assert.equal(engRotate.status, 403);

  const engDecideWaiver = await apiJson('POST', '/api/waivers/wvr_fake/decide', { key: engKey, body: { decision: 'APPROVED' } });
  assert.equal(engDecideWaiver.status, 403);
});

test('26. Prototype Pollution Guard strips __proto__/constructor keys cleanly', async () => {
  const payload = JSON.stringify({
    slug: 'clean-proto-api',
    name: 'Clean Proto API',
    __proto__: { polluted: true },
    constructor: { prototype: { hacked: true } }
  });
  const res = await fetch(`${baseUrl}/api/apis`, {
    method: 'POST',
    headers: { 'x-api-key': adminKey, 'Content-Type': 'application/json' },
    body: payload
  });
  assert.equal(res.status, 201);
  assert.equal(({}).polluted, undefined);
  assert.equal(({}).hacked, undefined);
});

test('27. Exports: UTF-8 BOM raw bytes, CSV formula-injection neutralization, Nginx RFC 8594 config & HTML XSS escaping', async () => {
  // Inject a consumer with CSV formula & XSS payload in name
  await apiJson('POST', '/api/consumers', {
    body: {
      apiSlug: 'identity-webhooks',
      name: '=HYPERLINK("http://evil.example") <script>alert(1)</script>',
      tier: 'public_sdk',
      arrUsd: 5000,
      endpoints: ['GET /v1/webhooks/subscriptions']
    }
  });

  // Raw wire bytes BOM check on consumers CSV
  const csvRes = await fetch(`${baseUrl}/api/exports/consumers.csv`, { headers: { 'x-api-key': adminKey } });
  const buf = Buffer.from(await csvRes.arrayBuffer());
  assert.deepEqual([buf[0], buf[1], buf[2]], [0xef, 0xbb, 0xbf]);
  const csvText = buf.toString('utf8');
  assert.ok(csvText.includes(`"'=HYPERLINK(`));

  // Nginx RFC 8594 config check
  const nginxRes = await apiJson('GET', '/api/exports/nginx-sunset.conf?apiSlug=payments-core');
  assert.equal(nginxRes.status, 200);
  assert.ok(nginxRes.rawText.includes('add_header Deprecation'));
  assert.ok(nginxRes.rawText.includes('add_header Sunset'));
  assert.ok(nginxRes.rawText.includes('add_header Link'));

  // Executive HTML XSS escaping check
  await apiJson('POST', '/api/apis', {
    body: { slug: 'xss-probe-api', name: '<img src=x onerror=alert(1)>' }
  });
  const htmlRes = await apiJson('GET', '/api/exports/executive-report.html');
  assert.equal(htmlRes.status, 200);
  assert.equal(htmlRes.rawText.includes('<img src=x onerror=alert(1)>'), false);
  assert.ok(htmlRes.rawText.includes('&lt;img src=x onerror=alert(1)&gt;'));
});

test('28. Tamper-Evident SHA-256 Hash-Chained Audit Log verifies intact chain and detects direct mutation', async () => {
  const ok = await apiJson('GET', '/api/audit/verify');
  assert.equal(ok.status, 200);
  assert.equal(ok.data.valid, true);
  assert.ok(ok.data.length >= 10);

  // Tamper entry #2 and confirm detection, then restore
  const origAction = server.store.state.auditLog[1].action;
  server.store.state.auditLog[1].action = 'TAMPERED_ACTION';
  const broken = await apiJson('GET', '/api/audit/verify');
  server.store.state.auditLog[1].action = origAction;
  assert.equal(broken.data.valid, false);
  assert.equal(broken.data.brokenAtSeq, 2);
});

test('29. Live SSE Stream (/api/events) delivers connected frame and real-time mutation broadcast', async () => {
  const controller = new AbortController();
  const res = await fetch(`${baseUrl}/api/events?apiKey=${encodeURIComponent(adminKey)}`, {
    signal: controller.signal
  });
  assert.equal(res.status, 200);
  assert.ok((res.headers.get('content-type') || '').includes('text/event-stream'));

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let collected = '';

  const firstChunk = await reader.read();
  collected += decoder.decode(firstChunk.value);
  assert.ok(collected.includes('event: connected'));

  // Trigger a live mutation
  await apiJson('POST', '/api/apis', { body: { slug: 'sse-live-api', name: 'SSE Live API' } });
  const secondChunk = await reader.read();
  collected += decoder.decode(secondChunk.value);
  assert.ok(collected.includes('event: api.registered'));
  assert.ok(collected.includes('sse-live-api'));
  controller.abort();
});

test('30. Strict CSP Hygiene (zero inline scripts/styles/handlers) & Public Widget CORS check', async () => {
  for (const page of ['/', '/portal']) {
    const res = await fetch(`${baseUrl}${page}`);
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(csp.includes("style-src 'self'"));
    const html = await res.text();
    assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, `Inline script found in ${page}`);
    assert.equal(/\son[a-z]+\s*=/i.test(html), false, `Inline event handler found in ${page}`);
    assert.equal(/\sstyle\s*=/i.test(html), false, `Inline style found in ${page}`);
  }

  const widgetRes = await fetch(`${baseUrl}/widget.js`);
  assert.equal(widgetRes.status, 200);
  assert.equal(widgetRes.headers.get('access-control-allow-origin'), '*');

  const sumRes = await fetch(`${baseUrl}/api/widget/summary`);
  assert.equal(sumRes.status, 200);
  const sum = await sumRes.json();
  assert.equal(typeof sum.postureScore, 'number');
  assert.equal(sum.totalArrAtRiskUsd, undefined); // Never leak internal ARR publicly
});

test('31. Official Zero-Dependency SDK + Express Middlewares (RFC 8594 Sunset injection, 451 Compliance Gate & Webhook Verifier)', async () => {
  const client = new SchemaForgeClient({ baseUrl, apiKey: adminKey });
  const csv = await client.exportApisCsv();
  assert.equal(csv.charCodeAt(0), 0xfeff, 'SDK must preserve UTF-8 BOM on CSV export');

  // 1) rfc8594SunsetMiddleware injects Deprecation/Sunset/Link headers on matching route
  const sunsetMw = rfc8594SunsetMiddleware(client, { apiSlug: 'payments-core', cacheTtlMs: 0 });
  const injectedHeaders = {};
  let nextCalled = false;
  await sunsetMw(
    { method: 'POST', path: '/v2/charges' },
    { setHeader(k, v) { injectedHeaders[k] = v; } },
    () => { nextCalled = true; }
  );
  assert.equal(nextCalled, true);
  assert.ok(injectedHeaders.Deprecation);
  assert.ok(injectedHeaders.Sunset);
  assert.ok(injectedHeaders.Link);

  // 2) requireContractComplianceGate allows healthy API (next called) & blocks overdue sunset API (HTTP 451)
  const passMw = requireContractComplianceGate(client, { apiSlug: 'identity-webhooks' });
  let allowed = false;
  await passMw({}, { setHeader() {}, end() {} }, () => { allowed = true; });
  assert.equal(allowed, true);

  // Create an overdue sunset on clean-proto-api with an unmigrated consumer to trigger 451
  const today = formatUtcDate(Date.now());
  await client.registerConsumer({
    apiSlug: 'clean-proto-api',
    name: 'Blocked Consumer',
    tier: 'tier1_internal',
    endpoints: ['GET /old']
  });
  await client.createDeprecation({
    apiSlug: 'clean-proto-api',
    endpoint: 'GET /old',
    deprecationDate: addDaysUtc(today, -60),
    sunsetDate: addDaysUtc(today, -2),
    overrideNoticeWindow: true
  });
  const blockMw = requireContractComplianceGate(client, { apiSlug: 'clean-proto-api' });
  const mockRes = { statusCode: 200, body: '', setHeader() {}, end(b) { this.body = b; } };
  let blockedNext = false;
  await blockMw({}, mockRes, () => { blockedNext = true; });
  assert.equal(blockedNext, false);
  assert.equal(mockRes.statusCode, 451);
  assert.ok(mockRes.body.includes('CONTRACT_GOVERNANCE_BLOCKED'));

  // 3) schemaForgeWebhookMiddleware validates dual-secret signatures
  const raw = JSON.stringify({ event: 'contract.version_published' });
  const sig = buildSignatureHeader(raw, 'new_sec', 'old_sec');
  const whMw = schemaForgeWebhookMiddleware({ secret: 'old_sec' });
  const reqObj = { headers: { 'x-schemaforge-signature': sig }, rawBody: raw };
  let whPassed = false;
  whMw(reqObj, { setHeader() {}, end() {} }, () => { whPassed = true; });
  assert.equal(whPassed, true);
  assert.equal(reqObj.schemaForgeWebhook.matchedScheme, 'v0');
});

test('32. Official Async CLI (bin/schemaforge.js): offline diff (exit 0/2), lint, ci-gate (exit 0/2), sunset-nginx & status', async () => {
  const cliPath = path.join(__dirname, '..', 'bin', 'schemaforge.js');
  const baseFile = path.join(tmpDir, 'base.json');
  const goodFile = path.join(tmpDir, 'good.json');
  const badFile = path.join(tmpDir, 'bad.json');
  fs.writeFileSync(baseFile, JSON.stringify(PAYMENTS_V2_1), 'utf8');
  fs.writeFileSync(goodFile, JSON.stringify(PAYMENTS_V2_2_ADDITIVE), 'utf8');
  fs.writeFileSync(badFile, JSON.stringify(PAYMENTS_V3_0_BREAKING_CANDIDATE), 'utf8');

  // Offline diff: non-breaking -> exit 0
  const okDiff = await execFileAsync(process.execPath, [cliPath, 'diff', '--base', baseFile, '--target', goodFile, '--markdown']);
  assert.ok(okDiff.stdout.includes('Compatibility Score'));

  // Offline diff: breaking -> exit 2
  let breakingExitCode = 0;
  try {
    await execFileAsync(process.execPath, [cliPath, 'diff', '--base', goodFile, '--target', badFile]);
  } catch (err) {
    breakingExitCode = err.code;
  }
  assert.equal(breakingExitCode, 2);

  // Remote status -> exit 0
  const statusRes = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl, '--key', adminKey]);
  const posture = JSON.parse(statusRes.stdout);
  assert.equal(typeof posture.postureScore, 'number');

  // Remote ci-gate pass (identity-webhooks) -> exit 0
  const gatePass = await execFileAsync(process.execPath, [cliPath, 'ci-gate', '--url', baseUrl, '--key', adminKey, '--api', 'identity-webhooks']);
  assert.equal(JSON.parse(gatePass.stdout).passed, true);

  // Remote ci-gate fail (clean-proto-api has overdue sunset) -> exit 2
  let gateFailCode = 0;
  try {
    await execFileAsync(process.execPath, [cliPath, 'ci-gate', '--url', baseUrl, '--key', adminKey, '--api', 'clean-proto-api']);
  } catch (err) {
    gateFailCode = err.code;
  }
  assert.equal(gateFailCode, 2);

  // Remote sunset-nginx -> outputs Nginx config
  const nginxCli = await execFileAsync(process.execPath, [cliPath, 'sunset-nginx', '--url', baseUrl, '--key', adminKey, '--api', 'payments-core']);
  assert.ok(nginxCli.stdout.includes('add_header Sunset'));
});
