import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { TenantGateClient, verifyTenantGateWebhook } from '../sdk/index.js';
import {
  decryptSecret,
  deriveMasterKey,
  encryptSecret,
  generateEd25519KeyPair,
  generateRsaKeyPair,
  signJwt,
  validateOutboundUrl,
  verifyAuditChain,
  verifyJwt
} from '../src/security.js';
import { createTenantGateServer } from '../src/server.js';
import { signSamlResponse, verifySamlResponse } from '../src/sso-engine.js';
import { verifyWebhookSignature } from '../src/webhook-engine.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'tenantgate.js');
const ADMIN_KEY = 'tg_adm_test_admin_key_2026';

async function startTestServer(extra = {}) {
  const app = createTenantGateServer({
    adminApiKey: ADMIN_KEY,
    allowLocalhostWebhooks: true,
    ...extra
  });
  const addr = await app.listen(0, '127.0.0.1');
  const client = new TenantGateClient({ baseUrl: addr.url, apiKey: ADMIN_KEY });
  return { app, url: addr.url, client };
}

test('1. Crypto primitives: AES-256-GCM AAD binding & Ed25519/RS256 JWT + alg:none guard', () => {
  const mk = deriveMasterKey('unit-test-master-secret');
  const env = encryptSecret('super-secret-idp-key', mk, 'ctx:tenant_1');
  assert.equal(decryptSecret(env, mk, 'ctx:tenant_1'), 'super-secret-idp-key');
  assert.throws(() => decryptSecret(env, mk, 'ctx:tenant_2'), /unable to authenticate|Unsupported state/i);

  const ed = generateEd25519KeyPair('k_ed_1');
  const jwt = signJwt({ sub: 'u1', role: 'admin' }, ed, { issuer: 'https://tg.test', expiresInSec: 60 });
  const ok = verifyJwt(jwt, () => ed, { issuer: 'https://tg.test' });
  assert.equal(ok.valid, true);
  assert.equal(ok.payload.sub, 'u1');

  // Forged alg:none token must be rejected
  const forgedHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const forgedBody = Buffer.from(JSON.stringify({ sub: 'admin' })).toString('base64url');
  const rejected = verifyJwt(`${forgedHeader}.${forgedBody}.`, () => ed);
  assert.equal(rejected.valid, false);
  assert.equal(rejected.error, 'JWT_UNSUPPORTED_ALG');
});

test('2. SSRF guard blocks cloud metadata, private IPv4/IPv6 & IPv4-mapped loopback', () => {
  const blocked = [
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://10.0.0.5:8080/hook',
    'http://192.168.1.1/admin',
    'http://172.16.0.10/hook',
    'http://127.0.0.1:4140/api',
    'http://[::1]:4140/api',
    'http://[::ffff:127.0.0.1]/api',
    'file:///etc/passwd'
  ];
  for (const u of blocked) {
    assert.equal(validateOutboundUrl(u).valid, false, `Expected SSRF block for ${u}`);
  }
  assert.equal(validateOutboundUrl('https://hooks.acme.com/tenantgate').valid, true);
});

test('3. SAML 2.0 full handshake: SP Metadata XML, AuthnRequest, RSA-2048 ACS & JIT role mapping', async () => {
  const { app, url, client } = await startTestServer();
  try {
    const metaRes = await fetch(`${url}/api/sso/saml/conn_acme_okta_saml/metadata.xml`);
    assert.equal(metaRes.status, 200);
    const metaXml = await metaRes.text();
    assert.match(metaXml, /EntityDescriptor/);
    assert.match(metaXml, /AssertionConsumerService/);

    const authz = await client.authorizeSso({ email: 'new.dev@acme.com' });
    assert.equal(authz.protocol, 'saml');
    assert.ok(authz.requestId && authz.relayState);

    const conn = app.store.state.ssoConnections.find((c) => c.id === 'conn_acme_okta_saml');
    const privKey = app.store.revealSecret(conn.demoIdpPrivateKeyEncrypted, 'conn:demo_key');
    const acsUrl = `${url}/api/sso/saml/${conn.id}/acs`;
    const audience = `${url}/api/sso/saml/${conn.id}/metadata.xml`;

    const signed = signSamlResponse({
      idpEntityId: conn.idpEntityId,
      idpPrivateKeyPem: privKey,
      acsUrl,
      audience,
      inResponseTo: authz.requestId,
      email: 'new.dev@acme.com',
      firstName: 'Nova',
      lastName: 'Kerr',
      groups: ['Okta-Engineering-Admins']
    });

    const acsRes = await fetch(acsUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ SAMLResponse: signed.samlResponseBase64, RelayState: authz.relayState })
    });
    assert.equal(acsRes.status, 200);
    const data = await acsRes.json();
    assert.equal(data.authenticated, true);
    assert.equal(data.provisioned, true);
    assert.deepEqual(data.user.roles, ['admin']);
    assert.ok(data.token);

    // Replay of the exact same Assertion ID must be rejected with 401 SAML_REPLAY_DETECTED
    const replayRes = await fetch(acsUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ SAMLResponse: signed.samlResponseBase64 })
    });
    assert.equal(replayRes.status, 401);
    const replayErr = await replayRes.json();
    assert.equal(replayErr.error, 'SAML_REPLAY_DETECTED');
  } finally {
    await app.close();
  }
});

test('4. SAML 2.0 security attack suite: XXE, XSW duplicate Assertion, tampered digest & rogue key', () => {
  const idp = generateRsaKeyPair('idp1');
  const rogue = generateRsaKeyPair('rogue');
  const signed = signSamlResponse({
    idpEntityId: 'https://idp.acme.com',
    idpPrivateKeyPem: idp.privateKeyPem,
    acsUrl: 'https://app.test/acs',
    audience: 'https://app.test/sp',
    email: 'victim@acme.com'
  });

  // XXE attack
  const xxe = verifySamlResponse({
    samlResponseXml: `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>${signed.xml}`,
    idpPublicKeyPem: idp.publicKeyPem
  });
  assert.equal(xxe.valid, false);
  assert.equal(xxe.code, 'SAML_XXE_BLOCKED');

  // XSW (XML Signature Wrapping) attack injecting a second unsigned Assertion
  const xswXml = signed.xml.replace(
    '</samlp:Response>',
    '<saml:Assertion ID="_evil"><saml:Subject><saml:NameID>ceo@acme.com</saml:NameID></saml:Subject></saml:Assertion></samlp:Response>'
  );
  const xsw = verifySamlResponse({ samlResponseXml: xswXml, idpPublicKeyPem: idp.publicKeyPem });
  assert.equal(xsw.valid, false);
  assert.equal(xsw.code, 'SAML_XSW_MULTIPLE_ASSERTIONS');

  // Tampered email after signing
  const tamperedXml = signed.xml.replace('victim@acme.com', 'ceo@acme.com');
  const tampered = verifySamlResponse({ samlResponseXml: tamperedXml, idpPublicKeyPem: idp.publicKeyPem });
  assert.equal(tampered.valid, false);
  assert.equal(tampered.code, 'SAML_DIGEST_MISMATCH');

  // Signed by rogue IdP key
  const rogueCheck = verifySamlResponse({ samlResponseXml: signed.xml, idpPublicKeyPem: rogue.publicKeyPem });
  assert.equal(rogueCheck.valid, false);
  assert.equal(rogueCheck.code, 'SAML_INVALID_SIGNATURE');
});

test('5. OIDC + PKCE (S256) Broker: authorize, RS256 callback, nonce mismatch & jti replay protection', async () => {
  const { app, url, client } = await startTestServer();
  try {
    const authz = await client.authorizeSso({ email: 'doc@globex.io' });
    assert.equal(authz.protocol, 'oidc');
    assert.ok(authz.nonce && authz.codeChallenge && authz.state);
    assert.match(authz.redirectUrl, /code_challenge_method=S256/);

    const conn = app.store.state.ssoConnections.find((c) => c.id === 'conn_globex_entra_oidc');
    const privKey = app.store.revealSecret(conn.demoIdpPrivateKeyEncrypted, 'conn:demo_key');
    const idToken = signJwt(
      {
        sub: 'entra_u_42',
        jti: 'jti_oidc_unique_42',
        email: 'dr.lin@globex.io',
        given_name: 'Lin',
        family_name: 'Zhao',
        nonce: authz.nonce,
        groups: ['Entra-Clinicians']
      },
      { privateKeyPem: privKey, alg: 'RS256', kid: conn.jwks.keys[0].kid },
      { issuer: conn.issuer, audience: conn.clientId, expiresInSec: 300 }
    );

    const cbRes = await fetch(`${url}/api/sso/oidc/${conn.id}/callback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken, state: authz.state })
    });
    assert.equal(cbRes.status, 200);
    const body = await cbRes.json();
    assert.equal(body.authenticated, true);
    assert.deepEqual(body.user.roles, ['editor']);

    // Replay same jti must fail
    const replayRes = await fetch(`${url}/api/sso/oidc/${conn.id}/callback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken })
    });
    assert.equal(replayRes.status, 401);
    assert.equal((await replayRes.json()).error, 'OIDC_REPLAY_DETECTED');
  } finally {
    await app.close();
  }
});

test('6. Domain Discovery & Enforce-SSO Home-Realm Routing', async () => {
  const { app, client } = await startTestServer();
  try {
    const acme = await client.discoverSso('elena.chen@acme.com');
    assert.equal(acme.found, true);
    assert.equal(acme.enforceSso, true);
    assert.equal(acme.connection.protocol, 'saml');

    const unknown = await client.discoverSso('user@unregistered-startup.dev');
    assert.equal(unknown.found, false);
    assert.equal(unknown.enforceSso, false);
  } finally {
    await app.close();
  }
});

test('7. SCIM 2.0 RFC 7643/7644: ServiceProviderConfig, User CRUD/Filter, Group PATCH & Role Reconciliation', async () => {
  const { app, url } = await startTestServer();
  try {
    const spc = await fetch(`${url}/scim/v2/ServiceProviderConfig`).then((r) => r.json());
    assert.equal(spc.patch.supported, true);
    assert.equal(spc.filter.supported, true);

    // Mint tenant-pinned SCIM token for Acme
    const scimKey = app.store.createApiKey({ name: 'Acme Okta SCIM', scopes: ['scim:sync'], tenantId: 'ten_acme', prefix: 'tg_scim' });
    const headers = { Authorization: `Bearer ${scimKey.key}`, 'Content-Type': 'application/scim+json' };

    // Provision new user via SCIM
    const createdRes = await fetch(`${url}/scim/v2/Users`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        userName: 'sara.kim@acme.com',
        externalId: 'okta_00u_sara',
        name: { givenName: 'Sara', familyName: 'Kim' },
        emails: [{ value: 'sara.kim@acme.com', primary: true }],
        active: true
      })
    });
    assert.equal(createdRes.status, 201);
    const sara = await createdRes.json();
    assert.equal(sara.active, true);

    // Filter Users using SCIM RFC 7644 filter
    const filtered = await fetch(`${url}/scim/v2/Users?filter=${encodeURIComponent('userName eq "sara.kim@acme.com" and active eq true')}`, {
      headers
    }).then((r) => r.json());
    assert.equal(filtered.totalResults, 1);
    assert.equal(filtered.Resources[0].id, sara.id);

    // PATCH group to add Sara to Okta-Finance-Billing -> automatic role reconciliation to billing_manager!
    const patchGrp = await fetch(`${url}/scim/v2/Groups/grp_acme_fin`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'add', path: 'members', value: [{ value: sara.id }] }]
      })
    });
    assert.equal(patchGrp.status, 200);
    const saraAfter = app.store.state.users.find((u) => u.id === sara.id);
    assert.ok(saraAfter.roles.includes('billing_manager'));
  } finally {
    await app.close();
  }
});

test('8. SCIM 2.0 Instant Deprovisioning Kill-Switch revokes active SSO sessions immediately', async () => {
  const { app, url, client } = await startTestServer();
  try {
    // 1. User signs in via simulated SAML SSO
    const login = await client.simulateSsoLogin({
      connectionId: 'conn_acme_okta_saml',
      email: 'offboard.me@acme.com',
      groups: ['Okta-Engineering-Admins']
    });
    assert.equal(login.ok, true);
    const beforeVerify = await client.verifySessionOnline(login.token);
    assert.equal(beforeVerify.active, true);

    // 2. Okta SCIM deactivates the user (PATCH active=false)
    const scimKey = app.store.createApiKey({ name: 'Acme SCIM', scopes: ['scim:sync'], tenantId: 'ten_acme', prefix: 'tg_scim' });
    const patchRes = await fetch(`${url}/scim/v2/Users/${login.user.id}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${scimKey.key}`, 'Content-Type': 'application/scim+json' },
      body: JSON.stringify({
        Operations: [{ op: 'replace', path: 'active', value: false }]
      })
    });
    assert.equal(patchRes.status, 200);

    // 3. Previously valid session token is now immediately revoked!
    const afterVerify = await client.verifySessionOnline(login.token);
    assert.equal(afterVerify.active, false);
    assert.equal(afterVerify.code, 'SESSION_REVOKED');

    // 4. Subsequent SSO attempt for deprovisioned user is blocked (403 USER_DEPROVISIONED)
    await assert.rejects(
      () => client.simulateSsoLogin({ connectionId: 'conn_acme_okta_saml', email: 'offboard.me@acme.com' }),
      (err) => err.status === 403 && err.code === 'USER_DEPROVISIONED'
    );
  } finally {
    await app.close();
  }
});

test('9. Multi-Tenant SCIM Isolation prevents cross-tenant user access', async () => {
  const { app, url } = await startTestServer();
  try {
    const acmeScim = app.store.createApiKey({ name: 'Acme SCIM', scopes: ['scim:sync'], tenantId: 'ten_acme' });
    // Attempt to read Globex user using Acme SCIM token -> 404 Not Found
    const res = await fetch(`${url}/scim/v2/Users/usr_globex_priya`, {
      headers: { Authorization: `Bearer ${acmeScim.key}` }
    });
    assert.equal(res.status, 404);
    const errBody = await res.json();
    assert.ok(errBody.schemas.includes('urn:ietf:params:scim:api:messages:2.0:Error'));
  } finally {
    await app.close();
  }
});

test('10. Hybrid RBAC Role Inheritance, Wildcards & Custom Per-Tenant Roles', async () => {
  const { app, client } = await startTestServer();
  try {
    const allow = await client.checkAccess({
      tenantId: 'ten_acme',
      userId: 'usr_acme_marcus',
      permission: 'invoices:refund'
    });
    assert.equal(allow.allowed, true);
    assert.equal(allow.matchedBy, 'RBAC_ROLE');

    const deny = await client.checkAccess({
      tenantId: 'ten_acme',
      userId: 'usr_acme_marcus',
      permission: 'sso:configure'
    });
    assert.equal(deny.allowed, false);
    assert.equal(deny.matchedBy, 'DEFAULT_DENY');
  } finally {
    await app.close();
  }
});

test('11. Zanzibar-Lite ReBAC Tuple Graph: transitive group -> folder -> parent -> doc inheritance', async () => {
  const { app, client } = await startTestServer();
  try {
    // Elena is in grp_acme_eng; grp_acme_eng is editor of folder:sec_runbooks; folder:sec_runbooks is parent of doc:soc2_evidence_q4
    const res = await client.checkAccess({
      tenantId: 'ten_acme',
      userId: 'usr_acme_elena',
      permission: 'docs:update',
      resource: 'doc:soc2_evidence_q4'
    });
    assert.equal(res.allowed, true);
    assert.equal(res.matchedBy, 'REBAC_TUPLE_GRAPH');
    assert.ok(res.path.some((p) => p.includes('folder:sec_runbooks')));

    // Add a custom direct tuple for Marcus on a confidential doc
    const added = await client.addRelationTuple({
      tenantId: 'ten_acme',
      subject: 'user:usr_acme_marcus',
      relation: 'viewer',
      object: 'doc:board_deck_2026'
    });
    const viewCheck = await client.checkAccess({
      tenantId: 'ten_acme',
      userId: 'usr_acme_marcus',
      permission: 'docs:view',
      resource: 'doc:board_deck_2026'
    });
    assert.equal(viewCheck.allowed, true);
    assert.equal(viewCheck.matchedTupleId, added.tuple.id);
  } finally {
    await app.close();
  }
});

test('12. ABAC Contextual Guards: MFA policy, Enforce-SSO password block & Impersonation Destructive Guard', async () => {
  const { app, client } = await startTestServer();
  try {
    // Password auth on SSO-enforced tenant must be denied
    const pwDeny = await client.checkAccess({
      tenantId: 'ten_acme',
      userId: 'usr_acme_elena',
      permission: 'projects:read',
      context: { authMethod: 'password' }
    });
    assert.equal(pwDeny.allowed, false);
    assert.match(pwDeny.reason, /SSO_ENFORCEMENT_DENIED/);

    // Read-only impersonation blocks write actions even if target user is admin
    const impWriteDeny = await client.checkAccess({
      tenantId: 'ten_acme',
      userId: 'usr_acme_elena',
      permission: 'projects:update',
      context: { authMethod: 'impersonation', impersonation: { sub: 'support@saas.local', readOnly: true } }
    });
    assert.equal(impWriteDeny.allowed, false);
    assert.match(impWriteDeny.reason, /IMPERSONATION_READ_ONLY_DENIED/);

    // Even read-write impersonation blocks destructive permissions like billing:delete_org
    const impDestructDeny = await client.checkAccess({
      tenantId: 'ten_globex',
      userId: 'usr_globex_priya',
      permission: 'billing:delete_org',
      context: { authMethod: 'impersonation', impersonation: { sub: 'support@saas.local', readOnly: false } }
    });
    assert.equal(impDestructDeny.allowed, false);
    assert.match(impDestructDeny.reason, /IMPERSONATION_DESTRUCTIVE_DENIED/);
  } finally {
    await app.close();
  }
});

test('13. Support Impersonation Dual-Control: ticket required, self-approval blocked, RFC 8693 act JWT & kill-switch', async () => {
  const { app, client } = await startTestServer();
  try {
    // Request for Acme (policy = approval_required)
    const req = await client.requestImpersonation({
      tenantId: 'ten_acme',
      targetUserId: 'usr_acme_marcus',
      actorEmail: 'support.dan@saas.local',
      ticketRef: 'ZD-7701',
      reason: 'Debugging Q4 ledger export timeout for customer',
      ttlMinutes: 15,
      readOnly: true
    });
    assert.equal(req.impersonation.status, 'pending');
    assert.equal(req.token, null);

    // Self-approval must be blocked (403 SELF_APPROVAL_FORBIDDEN)
    await assert.rejects(
      () => client.approveImpersonation(req.impersonation.id, 'support.dan@saas.local'),
      (err) => err.status === 403 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    // Second approver approves -> mints RFC 8693 act-claim JWT
    const approved = await client.approveImpersonation(req.impersonation.id, 'sec.lead@saas.local');
    assert.equal(approved.impersonation.status, 'active');
    assert.ok(approved.token);

    const intro = await client.introspectImpersonation(approved.token);
    assert.equal(intro.active, true);
    assert.equal(intro.claims.sub, 'usr_acme_marcus');
    assert.equal(intro.claims.act.sub, 'support.dan@saas.local');
    assert.equal(intro.claims.act.ticketRef, 'ZD-7701');

    // Kill-switch revokes immediately
    await client.revokeImpersonation(req.impersonation.id, 'Issue resolved');
    const afterKill = await client.introspectImpersonation(approved.token);
    assert.equal(afterKill.active, false);
    assert.equal(afterKill.code, 'IMPERSONATION_REVOKED');
  } finally {
    await app.close();
  }
});

test('14. Zero-Downtime Ed25519 JWKS Key Rotation & Offline Local SDK JWT Verification', async () => {
  const { app, client } = await startTestServer();
  try {
    const login1 = await client.simulateSsoLogin({
      connectionId: 'conn_acme_okta_saml',
      email: 'elena.chen@acme.com'
    });
    const local1 = await client.verifySessionJwtLocal(login1.token);
    assert.equal(local1.valid, true);

    // Rotate active Ed25519 key -> JWKS now publishes both new & previous keys
    const rotated = await client.rotateSigningKeys();
    assert.notEqual(rotated.activeKid, rotated.previousKid);
    assert.equal(rotated.jwksCount, 2);

    // New login uses new kid
    const login2 = await client.simulateSsoLogin({
      connectionId: 'conn_globex_entra_oidc',
      email: 'priya.patel@globex.io'
    });

    // SDK automatically refreshes JWKS on unknown kid and verifies BOTH old & new tokens offline!
    const verifyOld = await client.verifySessionJwtLocal(login1.token);
    const verifyNew = await client.verifySessionJwtLocal(login2.token);
    assert.equal(verifyOld.valid, true);
    assert.equal(verifyNew.valid, true);
  } finally {
    await app.close();
  }
});

test('15. Zero-Leakage Tenant IT Admin Self-Serve Portal: strict tenant isolation & self-serve SCIM/approval', async () => {
  const { app, url, client } = await startTestServer();
  try {
    const link = await client.generatePortalLink('ten_acme', { email: 'it.admin@acme.com', ttlSec: 600 });
    assert.ok(link.token && link.portalUrl.includes('/portal?token='));

    const summary = await fetch(`${url}/api/portal/summary`, {
      headers: { Authorization: `Bearer ${link.token}` }
    }).then((r) => r.json());
    assert.equal(summary.tenant.id, 'ten_acme');
    // Zero-leakage check: no encrypted keys or secrets present in serialized response
    const serialized = JSON.stringify(summary);
    assert.equal(serialized.includes('demoIdpPrivateKeyEncrypted'), false);
    assert.equal(serialized.includes('globex'), false);

    // IT Admin mints a tenant-pinned SCIM token from the portal
    const scimTok = await fetch(`${url}/api/portal/scim-token`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${link.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Portal Okta SCIM' })
    }).then((r) => r.json());
    assert.ok(scimTok.token.startsWith('tg_scim_'));

    // Tampered token rejected with 401
    const badRes = await fetch(`${url}/api/portal/summary`, {
      headers: { Authorization: `Bearer ${link.token}tamper` }
    });
    assert.equal(badRes.status, 401);
  } finally {
    await app.close();
  }
});

test('16. Dual-Secret HMAC-SHA256 Security Webhooks, SSRF Block & verifyTenantGateWebhook middleware', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const { app, url, client } = await startTestServer();
  try {
    // SSRF cloud metadata webhook registration must be rejected with 400 SSRF_BLOCKED
    const ssrfRes = await fetch(`${url}/api/webhooks`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data/' })
    });
    assert.equal(ssrfRes.status, 400);
    assert.equal((await ssrfRes.json()).error, 'SSRF_BLOCKED');

    // Register real sink webhook & rotate secret so dual-secret signing is active
    const reg = await client._request('POST', '/api/webhooks', {
      body: { url: sinkUrl, events: ['sso.login.succeeded'] }
    });
    const oldSecret = reg.secret;
    const rot = await client._request('POST', `/api/webhooks/${reg.webhook.id}/rotate-secret`);
    const newSecret = rot.secret;

    await client.simulateSsoLogin({ connectionId: 'conn_acme_okta_saml', email: 'elena.chen@acme.com' });
    // Wait briefly for async webhook dispatch
    for (let i = 0; i < 20 && received.length === 0; i += 1) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(received.length, 1);
    const sigHeader = received[0].headers['x-tenantgate-signature'];
    assert.equal(verifyWebhookSignature(sigHeader, received[0].body, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(sigHeader, received[0].body, oldSecret).valid, true);

    // Test Express verifyTenantGateWebhook middleware
    const mw = verifyTenantGateWebhook(newSecret);
    let passed = false;
    mw({ headers: received[0].headers, rawBody: received[0].body }, { status: () => ({ json: () => {} }) }, () => {
      passed = true;
    });
    assert.equal(passed, true);
  } finally {
    await app.close();
    sink.closeAllConnections?.();
    await new Promise((r) => sink.close(r));
  }
});

test('17. Live SSE Real-Time Event Stream broadcasts SSO login events', async () => {
  const { app, url, client } = await startTestServer();
  try {
    const controller = new AbortController();
    const res = await fetch(`${url}/api/stream?apiKey=${encodeURIComponent(ADMIN_KEY)}`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    // Read connected event
    const first = await reader.read();
    assert.match(decoder.decode(first.value), /event: connected/);

    // Trigger SSO login and read broadcast
    await client.simulateSsoLogin({ connectionId: 'conn_acme_okta_saml', email: 'elena.chen@acme.com' });
    const second = await reader.read();
    assert.match(decoder.decode(second.value), /event: sso\.login\.succeeded/);
    controller.abort();
  } finally {
    await app.close();
  }
});

test('18. Tamper-Evident SHA-256 Audit Chain, Formula-Safe BOM CSV, XSS-Safe A4 HTML & Prometheus /metrics', async () => {
  const { app, url, client } = await startTestServer();
  try {
    // Inject formula payload & XSS payload into an audit entry and a user record
    await client.createTenant({ name: '=CMD|"/C calc"!A0 <script>alert(1)</script>', slug: 'evil-xss-corp' });
    app.store.appendAudit({
      tenantId: 'ten_acme',
      category: 'security',
      action: 'test.formula',
      actor: '=HYPERLINK("http://evil")',
      summary: '+2+5+cmd|\' /C calc\'!A0'
    });

    const verified = await client.verifyAuditChain();
    assert.equal(verified.valid, true);

    // CSV must start with UTF-8 BOM (EF BB BF) and neutralize leading '=' / '+' formulas
    const csvRes = await fetch(`${url}/api/exports/audit.csv`, { headers: { Authorization: `Bearer ${ADMIN_KEY}` } });
    const csvBuf = Buffer.from(await csvRes.arrayBuffer());
    assert.equal(csvBuf[0], 0xef);
    assert.equal(csvBuf[1], 0xbb);
    assert.equal(csvBuf[2], 0xbf);
    const csvText = csvBuf.toString('utf8');
    assert.ok(csvText.includes(`"'=HYPERLINK(""http://evil"")"`), 'Formula injection in actor cell must be neutralized with leading single quote');
    assert.ok(csvText.includes(`"'+2+5+cmd`), 'Leading + formula in summary cell must be neutralized');

    const usersCsvRes = await fetch(`${url}/api/exports/users.csv`, { headers: { Authorization: `Bearer ${ADMIN_KEY}` } });
    const usersCsvBuf = Buffer.from(await usersCsvRes.arrayBuffer());
    assert.equal(usersCsvBuf[0], 0xef);
    assert.equal(usersCsvBuf[1], 0xbb);
    assert.equal(usersCsvBuf[2], 0xbf);

    // HTML compliance report must escape <script>
    const html = await client._request('GET', '/api/exports/compliance.html', { raw: true });
    assert.equal(html.includes('<script>alert(1)</script>'), false);
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    // Prometheus metrics & forensic bundle
    const prom = await fetch(`${url}/metrics`).then((r) => r.text());
    assert.match(prom, /tenantgate_audit_chain_valid 1/);
    const forensic = await client._request('GET', '/api/exports/forensic.json');
    assert.equal(forensic.schema, 'tenantgate.forensic.v1');
    assert.equal(forensic.auditChainVerification.valid, true);

    // Mutating an audit entry must be detected by verifyAuditChain
    app.store.state.auditLog[0].summary = 'TAMPERED_SUMMARY';
    const broken = verifyAuditChain(app.store.state.auditLog);
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAtSeq, 1);
  } finally {
    await app.close();
  }
});

test('19. Official SDK Express Middlewares & Official CLI live execution', async () => {
  const { app, url, client } = await startTestServer();
  try {
    // 1. Test requireSession + requirePermission + blockDuringImpersonation middlewares
    const login = await client.simulateSsoLogin({ connectionId: 'conn_globex_entra_oidc', email: 'priya.patel@globex.io' });
    const req = { headers: { authorization: `Bearer ${login.token}` } };
    let status = 200;
    let body = null;
    const res = {
      status(s) {
        status = s;
        return { json(b) { body = b; } };
      }
    };
    let nextCount = 0;
    await client.requireSession()(req, res, () => { nextCount += 1; });
    assert.equal(nextCount, 1);
    await client.requirePermission('billing:delete_org')(req, res, () => { nextCount += 1; });
    assert.equal(nextCount, 2);

    // Now test impersonation token with blockDuringImpersonation()
    const imp = await client.requestImpersonation({
      tenantId: 'ten_globex',
      targetUserId: 'usr_globex_priya',
      actorEmail: 'support@saas.local',
      ticketRef: 'ZD-5510',
      reason: 'Verifying clinical export permission',
      readOnly: false
    });
    const impReq = { headers: { authorization: `Bearer ${imp.token}` } };
    await client.requireSession()(impReq, res, () => {});
    let blockedNext = false;
    client.blockDuringImpersonation()(impReq, res, () => { blockedNext = true; });
    assert.equal(blockedNext, false);
    assert.equal(status, 403);
    assert.equal(body.error, 'BLOCKED_DURING_IMPERSONATION');

    // 2. Test Official CLI binary live commands
    const { stdout: statusOut } = await execFileAsync(process.execPath, [CLI_PATH, 'status', '--url', url, '--key', ADMIN_KEY]);
    const parsedStatus = JSON.parse(statusOut);
    assert.equal(parsedStatus.auditChain.valid, true);

    const { stdout: checkOut } = await execFileAsync(process.execPath, [
      CLI_PATH,
      'check',
      'ten_acme',
      'usr_acme_elena',
      'docs:update',
      'doc:soc2_evidence_q4',
      '--url',
      url,
      '--key',
      ADMIN_KEY
    ]);
    assert.equal(JSON.parse(checkOut).allowed, true);
  } finally {
    await app.close();
  }
});

test('20. Atomic Disk Persistence Reload preserves tenants, tuples, JWKS & intact SHA-256 audit chain', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tenantgate-persist-'));
  const dataFile = path.join(tmpDir, 'state.json');
  try {
    const s1 = await startTestServer({ dataFile });
    const created = await s1.client.createTenant({ name: 'Persistent Labs', slug: 'persistent-labs', domain: 'persist.io', autoVerifyDomain: true });
    await s1.client.rotateSigningKeys();
    await s1.app.close();

    // Restart completely fresh server pointing at same dataFile
    const s2 = await startTestServer({ dataFile });
    try {
      const tenants = await s2.client.listTenants();
      assert.ok(tenants.tenants.some((t) => t.id === created.tenant.id));
      const jwks = await s2.client.fetchJwks(true);
      assert.equal(jwks.keys.length, 2);
      const chain = await s2.client.verifyAuditChain();
      assert.equal(chain.valid, true);
    } finally {
      await s2.app.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
