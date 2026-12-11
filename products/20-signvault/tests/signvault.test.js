import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { createSignVaultServer } from '../src/server.js';
import { signWebhookPayload } from '../src/security.js';
import { renderContractText, renderContractSafeHtml, computeDocumentSha256 } from '../src/template-engine.js';
import { normalizeSignaturePayload } from '../src/envelope-engine.js';
import {
  SignVaultClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  requireExecutedEnvelopeMiddleware
} from '../sdk/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'signvault.js');

const DEFAULT_ADMIN_KEY = 'sv_test_admin_key_2026';
const DEFAULT_MASTER_SECRET = 'sv_test_master_secret_for_aes_and_hmac_2026';

async function startTestServer(options = {}) {
  const adminKey = options.adminKey || DEFAULT_ADMIN_KEY;
  const masterSecret = options.masterSecret || DEFAULT_MASTER_SECRET;
  const instance = createSignVaultServer({
    port: 0,
    host: '127.0.0.1',
    adminKey,
    masterSecret,
    seedDemo: options.seedDemo !== undefined ? options.seedDemo : true,
    allowPrivateWebhooks: options.allowPrivateWebhooks !== undefined ? options.allowPrivateWebhooks : false,
    dataFile: options.dataFile !== undefined ? options.dataFile : null
  });
  const addr = await instance.start();
  return {
    instance,
    baseUrl: addr.baseUrl,
    port: addr.port,
    adminKey,
    masterSecret,
    close: () => instance.close()
  };
}

async function apiJson(baseUrl, route, { method = 'GET', token = null, portalToken = null, headers = {}, body = undefined } = {}) {
  const reqHeaders = { Accept: 'application/json', ...headers };
  if (token) reqHeaders.Authorization = `Bearer ${token}`;
  if (portalToken) reqHeaders['X-Portal-Token'] = portalToken;
  if (body !== undefined) reqHeaders['Content-Type'] = 'application/json';

  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers: reqHeaders,
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { raw: text };
  }
  return { status: res.status, headers: res.headers, data, text };
}

async function apiRaw(baseUrl, route, { method = 'GET', token = null, portalToken = null, headers = {} } = {}) {
  const reqHeaders = { ...headers };
  if (token) reqHeaders.Authorization = `Bearer ${token}`;
  if (portalToken) reqHeaders['X-Portal-Token'] = portalToken;

  const res = await fetch(`${baseUrl}${route}`, { method, headers: reqHeaders });
  const buf = Buffer.from(await res.arrayBuffer());
  return { status: res.status, headers: res.headers, buffer: buf, text: buf.toString('utf8') };
}

function createMockExpressRes() {
  const state = {
    statusCode: 200,
    headers: {},
    body: null,
    jsonPayload: null,
    ended: false
  };
  const res = {
    get statusCode() {
      return state.statusCode;
    },
    set statusCode(code) {
      state.statusCode = code;
    },
    setHeader(k, v) {
      state.headers[String(k).toLowerCase()] = v;
    },
    status(code) {
      state.statusCode = code;
      return res;
    },
    json(obj) {
      state.jsonPayload = obj;
      state.body = JSON.stringify(obj);
      state.ended = true;
      return res;
    },
    end(payload) {
      state.body = payload !== undefined ? String(payload) : '';
      try {
        state.jsonPayload = state.body ? JSON.parse(state.body) : null;
      } catch {
        state.jsonPayload = null;
      }
      state.ended = true;
      return res;
    }
  };
  return { res, state };
}

async function startLocalReceiver() {
  const received = [];
  const receiver = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const rawBody = Buffer.concat(chunks).toString('utf8');
    let parsed = null;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      parsed = null;
    }
    received.push({
      method: req.method,
      url: req.url,
      headers: req.headers,
      rawBody,
      parsed
    });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });

  await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
  const addr = receiver.address();
  return {
    url: `http://127.0.0.1:${addr.port}/webhook`,
    received,
    async close() {
      if (typeof receiver.closeAllConnections === 'function') {
        receiver.closeAllConnections();
      }
      await new Promise((resolve) => receiver.close(resolve));
    }
  };
}

// =========================================================================
// 1. Health, Seeded Demo State & Public JWKS Endpoint
// =========================================================================
test('1. Health, seeded demo state & public Ed25519 JWKS endpoint', async () => {
  const srv = await startTestServer();
  try {
    const health = await apiJson(srv.baseUrl, '/health');
    assert.equal(health.status, 200);
    assert.equal(health.data.status, 'ok');
    assert.equal(health.data.service, 'SignVault');
    assert.equal(health.data.version, '1.0.0');
    assert.ok(health.data.envelopes >= 2);
    assert.ok(health.data.completed >= 1);
    assert.equal(health.data.activeSigningKeys, 1);

    const jwksRes = await apiJson(srv.baseUrl, '/.well-known/signvault-keys.json');
    assert.equal(jwksRes.status, 200);
    assert.ok(Array.isArray(jwksRes.data.keys));
    assert.equal(jwksRes.data.keys.length, 1);
    const jwk = jwksRes.data.keys[0];
    assert.equal(jwk.kty, 'OKP');
    assert.equal(jwk.crv, 'Ed25519');
    assert.equal(jwk.alg, 'EdDSA');
    assert.equal(jwk.use, 'sig');
    assert.equal(jwk.kid, 'svk_primary_01');
    assert.equal(jwk.status, 'active');
    assert.ok(typeof jwk.x === 'string' && jwk.x.length > 20);

    const certRes = await apiJson(srv.baseUrl, '/api/envelopes/env_demo_nda_01/certificate', {
      token: srv.adminKey
    });
    assert.equal(certRes.status, 200);
    assert.equal(certRes.data.certificate.payload.format, 'SV1');
    assert.equal(certRes.data.certificate.payload.envelopeId, 'env_demo_nda_01');
    assert.equal(certRes.data.certificate.seal.alg, 'Ed25519');
    assert.equal(certRes.data.verification.valid, true);
    assert.equal(certRes.data.verification.keyStatus, 'active');

    const pubVerify = await apiJson(srv.baseUrl, '/api/certificates/verify', {
      method: 'POST',
      body: { certificate: certRes.data.certificate }
    });
    assert.equal(pubVerify.status, 200);
    assert.equal(pubVerify.data.valid, true);
    assert.equal(pubVerify.data.envelopeId, 'env_demo_nda_01');

    const offline = verifyCertificateOffline(certRes.data.certificate, jwksRes.data);
    assert.equal(offline.valid, true);
    assert.equal(offline.keyId, 'svk_primary_01');
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 2. Zero-Eval Contract Template Engine & Prototype-Pollution Defense
// =========================================================================
test('2. Zero-eval contract template engine, filters, XSS escaping, prototype-pollution defense & versioning', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    const bodyText = [
      '# Master Agreement for {{client.legal_name}}',
      'Tier: {{plan | upper}} | Region: {{region | lower}}',
      'Effective: {{effective_date | date}} | Value: {{acv | currency:USD}}',
      'Fallback: {{optional_clause | default:"Net 30 Standard"}}',
      '{{#if include_dpa}}## Data Processing Addendum\nGDPR & eIDAS clauses included.{{/if}}',
      '{{#if disabled_flag}}SHOULD_NOT_APPEAR{{/if}}',
      'ProtoProbe: [{{__proto__.polluted}}][{{constructor.name}}][{{client.prototype.x}}]',
      'UserInput: {{unsafe_note}}'
    ].join('\n');

    const direct = renderContractText(bodyText, {
      client: { legal_name: 'Helios Cloud LLC' },
      plan: 'enterprise',
      region: 'EU-WEST',
      effective_date: '2026-12-15T10:30:00Z',
      acv: 42500,
      include_dpa: true,
      disabled_flag: false,
      unsafe_note: '<script>alert("xss")</script> <img src=x onerror=alert(1)>'
    });

    assert.ok(direct.renderedText.includes('Helios Cloud LLC'));
    assert.ok(direct.renderedText.includes('Tier: ENTERPRISE | Region: eu-west'));
    assert.ok(direct.renderedText.includes('Effective: 2026-12-15 | Value: $42,500.00'));
    assert.ok(direct.renderedText.includes('Fallback: Net 30 Standard'));
    assert.ok(direct.renderedText.includes('GDPR & eIDAS clauses included.'));
    assert.ok(!direct.renderedText.includes('SHOULD_NOT_APPEAR'));
    assert.ok(direct.renderedText.includes('ProtoProbe: [][][]'));
    assert.equal(({}).polluted, undefined);
    assert.ok(!direct.missingVariables.includes('optional_clause'));

    const safeHtml = renderContractSafeHtml(direct.renderedText);
    assert.ok(!safeHtml.includes('<script>'));
    assert.ok(!safeHtml.includes('<img '));
    assert.ok(safeHtml.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
    assert.ok(safeHtml.includes('&lt;img src=x onerror=alert(1)&gt;'));

    const created = await apiJson(srv.baseUrl, '/api/templates', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        name: 'Custom Enterprise MSA',
        category: 'sales',
        routingMode: 'sequential',
        body: bodyText,
        signerRoles: [{ role: 'customer', label: 'Customer', routingOrder: 1, recipientType: 'signer' }],
        fields: [{ key: 'sig', label: 'Signature', type: 'signature', role: 'customer', required: true }]
      }
    });
    assert.equal(created.status, 201);
    assert.equal(created.data.template.version, 1);
    const tplId = created.data.template.id;

    const preview = await apiJson(srv.baseUrl, `/api/templates/${tplId}/preview`, {
      method: 'POST',
      token: srv.adminKey,
      body: {
        variables: {
          client: { legal_name: 'Orbital AI Inc.' },
          plan: 'scale',
          region: 'US-EAST',
          effective_date: '2026-12-20',
          acv: 19900,
          include_dpa: true,
          unsafe_note: '<script>evil()</script>'
        }
      }
    });
    assert.equal(preview.status, 200);
    assert.equal(preview.data.version, 1);
    assert.ok(preview.data.renderedText.includes('Orbital AI Inc.'));
    assert.ok(preview.data.renderedText.includes('SCALE'));
    assert.ok(preview.data.renderedText.includes('$19,900.00'));
    assert.ok(!preview.data.renderedHtml.includes('<script>'));
    assert.ok(preview.data.renderedHtml.includes('&lt;script&gt;evil()&lt;/script&gt;'));

    const updated = await apiJson(srv.baseUrl, `/api/templates/${tplId}`, {
      method: 'PUT',
      token: srv.adminKey,
      body: {
        body: bodyText + '\n\n## Jurisdiction\nDelaware, USA.',
        changeNote: 'Added Delaware jurisdiction clause'
      }
    });
    assert.equal(updated.status, 200);
    assert.equal(updated.data.bumped, true);
    assert.equal(updated.data.template.version, 2);
    assert.equal(updated.data.template.versions.length, 2);

    const metaOnly = await apiJson(srv.baseUrl, `/api/templates/${tplId}`, {
      method: 'PUT',
      token: srv.adminKey,
      body: { description: 'Metadata-only edit should not bump version' }
    });
    assert.equal(metaOnly.status, 200);
    assert.equal(metaOnly.data.bumped, false);
    assert.equal(metaOnly.data.template.version, 2);
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 3. Strict Variable Validation & Envelope Creation
// =========================================================================
test('3. Strict variable validation rejects missing vars and computes deterministic documentSha256', async () => {
  const srv = await startTestServer();
  try {
    const missingRes = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        templateId: 'tpl_mutual_nda',
        title: 'Strict NDA Check',
        strictVariables: true,
        variables: {
          effective_date: '2026-12-05',
          disclosing_party: 'Alpha Corp'
          // receiving_party intentionally missing
        },
        signers: [
          { name: 'Alice', email: 'alice@alpha.test', role: 'party_a' },
          { name: 'Bob', email: 'bob@beta.test', role: 'party_b' }
        ]
      }
    });
    assert.equal(missingRes.status, 400);
    assert.equal(missingRes.data.code, 'MISSING_TEMPLATE_VARIABLES');
    assert.ok(Array.isArray(missingRes.data.missingVariables));
    assert.ok(missingRes.data.missingVariables.includes('receiving_party'));

    const payload = {
      templateId: 'tpl_mutual_nda',
      title: 'Deterministic Hash NDA',
      strictVariables: true,
      variables: {
        effective_date: '2026-12-05',
        disclosing_party: 'Alpha Corp',
        receiving_party: 'Beta Corp',
        include_non_solicit: false
      },
      signers: [
        { name: 'Alice', email: 'alice@alpha.test', role: 'party_a' },
        { name: 'Bob', email: 'bob@beta.test', role: 'party_b' }
      ]
    };

    const envA = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: payload
    });
    assert.equal(envA.status, 201);
    assert.equal(envA.data.envelope.status, 'draft');
    assert.match(envA.data.envelope.documentSha256, /^[a-f0-9]{64}$/);

    const envB = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: payload
    });
    assert.equal(envB.status, 201);
    assert.equal(envA.data.envelope.documentSha256, envB.data.envelope.documentSha256);

    const expectedSha = computeDocumentSha256({
      title: envA.data.envelope.title,
      renderedText: envA.data.envelope.renderedText,
      templateId: envA.data.envelope.templateId,
      templateVersion: envA.data.envelope.templateVersion,
      fields: envA.data.envelope.fields
    });
    assert.equal(envA.data.envelope.documentSha256, expectedSha);
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 4. Sequential Multi-Signer Routing Enforcement
// =========================================================================
test('4. Sequential multi-signer routing blocks out-of-order signers & CC, seals Ed25519 certificate on completion', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    const created = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Sequential 2-Party Agreement + CC',
        routingMode: 'sequential',
        body: '# Sequential Contract\nExecuted in strict signing order.',
        signers: [
          { name: 'First Signer', email: 'first@example.com', role: 'signer_1', routingOrder: 1, recipientType: 'signer' },
          { name: 'Second Signer', email: 'second@example.com', role: 'signer_2', routingOrder: 2, recipientType: 'signer' },
          { name: 'Legal Archive CC', email: 'cc@example.com', role: 'legal_cc', routingOrder: 3, recipientType: 'cc' }
        ],
        fields: [
          { key: 's1_sig', label: 'Signer 1 Sig', type: 'signature', role: 'signer_1', required: true },
          { key: 's2_sig', label: 'Signer 2 Sig', type: 'signature', role: 'signer_2', required: true }
        ]
      }
    });
    assert.equal(created.status, 201);
    const env = created.data.envelope;
    const s1 = env.signers.find((s) => s.role === 'signer_1');
    const s2 = env.signers.find((s) => s.role === 'signer_2');
    const cc = env.signers.find((s) => s.role === 'legal_cc');

    const sent = await apiJson(srv.baseUrl, `/api/envelopes/${env.id}/send`, {
      method: 'POST',
      token: srv.adminKey
    });
    assert.equal(sent.status, 200);
    const s1Link = sent.data.portalLinks.find((l) => l.signerId === s1.id);
    const ccLink = sent.data.portalLinks.find((l) => l.signerId === cc.id);
    assert.ok(s1Link && ccLink);
    assert.equal(sent.data.portalLinks.find((l) => l.signerId === s2.id), undefined);

    // Pre-issue portal link for Order #2 to test strict routing enforcement
    const s2EarlyLink = await apiJson(srv.baseUrl, `/api/envelopes/${env.id}/signers/${s2.id}/portal-link`, {
      method: 'POST',
      token: srv.adminKey,
      body: {}
    });
    assert.equal(s2EarlyLink.status, 200);

    const s2LockedView = await apiJson(srv.baseUrl, '/api/portal/envelope', {
      portalToken: s2EarlyLink.data.token
    });
    assert.equal(s2LockedView.status, 200);
    assert.equal(s2LockedView.data.signer.turnActive, false);
    assert.equal(s2LockedView.data.signer.canSignNow, false);

    // Order #2 attempting to sign early -> 409 ROUTING_ORDER_LOCKED
    const s2BlockedSign = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: s2EarlyLink.data.token,
      body: {
        consentAccepted: true,
        signature: { mode: 'typed', text: 'Second Signer', fontStyle: 'serif' }
      }
    });
    assert.equal(s2BlockedSign.status, 409);
    assert.equal(s2BlockedSign.data.code, 'ROUTING_ORDER_LOCKED');
    assert.equal(s2BlockedSign.data.currentOrder, 1);
    assert.equal(s2BlockedSign.data.signerOrder, 2);

    // CC attempting to sign -> 400 CC_RECIPIENT_CANNOT_SIGN
    const ccSign = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: ccLink.token,
      body: {
        consentAccepted: true,
        signature: { mode: 'typed', text: 'Legal Archive' }
      }
    });
    assert.equal(ccSign.status, 400);
    assert.equal(ccSign.data.code, 'CC_RECIPIENT_CANNOT_SIGN');

    // Order #1 signs -> unlocks Order #2
    const s1Sign = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: s1Link.token,
      body: {
        consentAccepted: true,
        signature: { mode: 'typed', text: 'First Signer', fontStyle: 'cursive' }
      }
    });
    assert.equal(s1Sign.status, 200);
    assert.equal(s1Sign.data.signed, true);
    assert.equal(s1Sign.data.completed, false);
    assert.equal(s1Sign.data.certificate, null);

    // Issue fresh active link for Order #2 (now unlocked)
    const s2ActiveLink = await apiJson(srv.baseUrl, `/api/envelopes/${env.id}/signers/${s2.id}/portal-link`, {
      method: 'POST',
      token: srv.adminKey,
      body: {}
    });
    assert.equal(s2ActiveLink.status, 200);

    const s2UnlockedView = await apiJson(srv.baseUrl, '/api/portal/envelope', {
      portalToken: s2ActiveLink.data.token
    });
    assert.equal(s2UnlockedView.status, 200);
    assert.equal(s2UnlockedView.data.signer.turnActive, true);
    assert.equal(s2UnlockedView.data.signer.canSignNow, true);

    const s2Sign = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: s2ActiveLink.data.token,
      body: {
        consentAccepted: true,
        signature: { mode: 'drawn', paths: ['M 12 40 L 88 22 L 164 48'] }
      }
    });
    assert.equal(s2Sign.status, 200);
    assert.equal(s2Sign.data.signed, true);
    assert.equal(s2Sign.data.completed, true);
    assert.ok(s2Sign.data.certificate);
    assert.equal(s2Sign.data.certificate.payload.format, 'SV1');
    assert.equal(s2Sign.data.certificate.seal.alg, 'Ed25519');

    const verify = await apiJson(srv.baseUrl, '/api/certificates/verify', {
      method: 'POST',
      body: { certificate: s2Sign.data.certificate }
    });
    assert.equal(verify.status, 200);
    assert.equal(verify.data.valid, true);
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 5. Parallel Multi-Signer Routing
// =========================================================================
test('5. Parallel multi-signer routing allows reverse order signing and seals on final signature', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    const created = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Parallel Contractor Offer',
        routingMode: 'parallel',
        autoSend: true,
        body: '# Parallel Agreement\nBoth signers may execute in any order.',
        signers: [
          { name: 'Signer One', email: 'one@example.com', role: 'signer_1', routingOrder: 1 },
          { name: 'Signer Two', email: 'two@example.com', role: 'signer_2', routingOrder: 1 }
        ]
      }
    });
    assert.equal(created.status, 201);
    assert.equal(created.data.portalLinks.length, 2);
    const link1 = created.data.portalLinks.find((l) => l.role === 'signer_1');
    const link2 = created.data.portalLinks.find((l) => l.role === 'signer_2');

    // signer_2 signs FIRST
    const sign2 = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: link2.token,
      body: {
        consentAccepted: true,
        signature: { mode: 'typed', text: 'Signer Two', fontStyle: 'mono' }
      }
    });
    assert.equal(sign2.status, 200);
    assert.equal(sign2.data.signed, true);
    assert.equal(sign2.data.completed, false);
    assert.equal(sign2.data.certificate, null);

    // signer_1 signs SECOND -> completes and seals envelope
    const sign1 = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: link1.token,
      body: {
        consentAccepted: true,
        signature: { mode: 'typed', text: 'Signer One', fontStyle: 'serif' }
      }
    });
    assert.equal(sign1.status, 200);
    assert.equal(sign1.data.signed, true);
    assert.equal(sign1.data.completed, true);
    assert.ok(sign1.data.certificate);
    assert.equal(sign1.data.certificate.payload.routingMode, 'parallel');
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 6. Drawn SVG Signature Sanitization & Typed Signatures
// =========================================================================
test('6. Drawn SVG signature sanitization blocks XSS payloads & typed signatures escape HTML across styles', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    const created = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Signature Sanitization Test',
        routingMode: 'parallel',
        autoSend: true,
        body: '# Signature Verification',
        signers: [
          { name: 'Drawn Signer', email: 'drawn@example.com', role: 's_drawn', routingOrder: 1 },
          { name: 'Typed Cursive', email: 'cursive@example.com', role: 's_cursive', routingOrder: 1 },
          { name: 'Typed Serif', email: 'serif@example.com', role: 's_serif', routingOrder: 1 },
          { name: 'Typed Mono', email: 'mono@example.com', role: 's_mono', routingOrder: 1 }
        ]
      }
    });
    assert.equal(created.status, 201);
    const links = Object.fromEntries(created.data.portalLinks.map((l) => [l.role, l.token]));

    // Reject script tag inside SVG path
    const badScript = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: links.s_drawn,
      body: {
        consentAccepted: true,
        signature: { mode: 'drawn', paths: ['<script>alert(1)</script>'] }
      }
    });
    assert.equal(badScript.status, 400);
    assert.equal(badScript.data.code, 'INVALID_SIGNATURE_SVG');

    // Reject attribute breakout inside SVG path
    const badAttr = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: links.s_drawn,
      body: {
        consentAccepted: true,
        signature: { mode: 'drawn', paths: ['M 0 0" onload="alert(1)'] }
      }
    });
    assert.equal(badAttr.status, 400);
    assert.equal(badAttr.data.code, 'INVALID_SIGNATURE_SVG');

    // Valid drawn SVG path succeeds
    const validDrawn = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: links.s_drawn,
      body: {
        consentAccepted: true,
        signature: { mode: 'drawn', paths: ['M 10 50 C 40 10, 90 10, 120 50', 'M 130 40 L 210 40'], width: 420, height: 100 }
      }
    });
    assert.equal(validDrawn.status, 200);
    assert.equal(validDrawn.data.signed, true);

    // Typed signatures across cursive, serif, mono with HTML special characters escaped
    for (const [role, fontStyle, rawName] of [
      ['s_cursive', 'cursive', 'Alice <script>alert(1)</script>'],
      ['s_serif', 'serif', 'Bob & "Carol"'],
      ['s_mono', 'mono', 'Dev <img onerror=alert(2)>']
    ]) {
      const normalized = normalizeSignaturePayload({ mode: 'typed', text: rawName, fontStyle });
      assert.equal(normalized.fontStyle, fontStyle);
      assert.ok(!normalized.svgMarkup.includes('<script>'));
      assert.ok(!normalized.svgMarkup.includes('<img '));

      const res = await apiJson(srv.baseUrl, '/api/portal/sign', {
        method: 'POST',
        portalToken: links[role],
        body: {
          consentAccepted: true,
          signature: { mode: 'typed', text: rawName, fontStyle }
        }
      });
      assert.equal(res.status, 200);
      assert.equal(res.data.signed, true);
    }

    const htmlRes = await apiRaw(srv.baseUrl, `/api/envelopes/${created.data.envelope.id}/executed.html`, {
      token: srv.adminKey
    });
    assert.equal(htmlRes.status, 200);
    assert.ok(!htmlRes.text.includes('<script>'));
    assert.ok(htmlRes.text.includes('M 10 50 C 40 10, 90 10, 120 50'));
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 7. Mandatory Consent & Required Field Validation
// =========================================================================
test('7. Mandatory consent, required fields, dropdown option validation & duplicate sign rejection', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    const created = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Strict Field & Consent Contract',
        routingMode: 'parallel',
        autoSend: true,
        body: '# Order Form',
        signers: [
          { name: 'Buyer One', email: 'buyer@example.com', role: 'buyer', routingOrder: 1 },
          { name: 'Vendor Two', email: 'vendor@example.com', role: 'vendor', routingOrder: 1 }
        ],
        fields: [
          { key: 'agree_dpa', label: 'Agree DPA', type: 'checkbox', role: 'buyer', required: true },
          { key: 'legal_entity', label: 'Legal Entity', type: 'text', role: 'buyer', required: true },
          { key: 'billing_cycle', label: 'Billing Cycle', type: 'dropdown', role: 'buyer', required: true, options: ['Monthly', 'Annual', 'Multi-Year'] },
          { key: 'buyer_sig', label: 'Signature', type: 'signature', role: 'buyer', required: true }
        ]
      }
    });
    assert.equal(created.status, 201);
    const buyerToken = created.data.portalLinks.find((l) => l.role === 'buyer').token;

    // Missing consentAccepted: true -> 400 CONSENT_REQUIRED
    const noConsent = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: buyerToken,
      body: {
        consentAccepted: false,
        signature: { mode: 'typed', text: 'Buyer One' },
        fieldValues: { agree_dpa: true, legal_entity: 'Acme Ltd', billing_cycle: 'Annual' }
      }
    });
    assert.equal(noConsent.status, 400);
    assert.equal(noConsent.data.code, 'CONSENT_REQUIRED');

    // Missing required checkbox, text, dropdown -> 400 MISSING_REQUIRED_FIELDS
    const missingFields = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: buyerToken,
      body: {
        consentAccepted: true,
        signature: { mode: 'typed', text: 'Buyer One' },
        fieldValues: {}
      }
    });
    assert.equal(missingFields.status, 400);
    assert.equal(missingFields.data.code, 'MISSING_REQUIRED_FIELDS');
    assert.ok(missingFields.data.missingFields.includes('agree_dpa'));
    assert.ok(missingFields.data.missingFields.includes('legal_entity'));
    assert.ok(missingFields.data.missingFields.includes('billing_cycle'));

    // Invalid dropdown option -> 400 INVALID_DROPDOWN_OPTION
    const badDropdown = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: buyerToken,
      body: {
        consentAccepted: true,
        signature: { mode: 'typed', text: 'Buyer One' },
        fieldValues: { agree_dpa: true, legal_entity: 'Acme Ltd', billing_cycle: 'LifetimeFree' }
      }
    });
    assert.equal(badDropdown.status, 400);
    assert.equal(badDropdown.data.code, 'INVALID_DROPDOWN_OPTION');

    // Valid sign succeeds (envelope stays in_progress because vendor hasn't signed yet)
    const okSign = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: buyerToken,
      body: {
        consentAccepted: true,
        signature: { mode: 'typed', text: 'Buyer One' },
        fieldValues: { agree_dpa: true, legal_entity: 'Acme Ltd', billing_cycle: 'Annual' }
      }
    });
    assert.equal(okSign.status, 200);
    assert.equal(okSign.data.signed, true);

    // Duplicate sign attempt by buyer -> 409 ALREADY_SIGNED
    const dupSign = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: buyerToken,
      body: {
        consentAccepted: true,
        signature: { mode: 'typed', text: 'Buyer One' },
        fieldValues: { agree_dpa: true, legal_entity: 'Acme Ltd', billing_cycle: 'Annual' }
      }
    });
    assert.equal(dupSign.status, 409);
    assert.equal(dupSign.data.code, 'ALREADY_SIGNED');
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 8. Salted Scrypt Signer Access Code (PIN) Gate
// =========================================================================
test('8. Salted scrypt signer access code (PIN) gates viewing and signing', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    const created = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Confidential Board Resolution',
        autoSend: true,
        body: '# Board Resolution\nTOP_SECRET_EQUITY_TERMS_XYZ',
        signers: [
          { name: 'Director Jane', email: 'jane@board.test', role: 'director', accessCode: '849201' }
        ],
        fields: [
          { key: 'dir_title', label: 'Board Title', type: 'text', role: 'director', required: true },
          { key: 'dir_sig', label: 'Signature', type: 'signature', role: 'director', required: true }
        ]
      }
    });
    assert.equal(created.status, 201);
    const token = created.data.portalLinks[0].token;

    // Before unlock: content & fields hidden
    const locked = await apiJson(srv.baseUrl, '/api/portal/envelope', { portalToken: token });
    assert.equal(locked.status, 200);
    assert.equal(locked.data.signer.accessCodeRequired, true);
    assert.equal(locked.data.signer.accessCodeUnlocked, false);
    assert.equal(locked.data.envelope.renderedText, null);
    assert.equal(locked.data.envelope.renderedHtml, null);
    assert.deepEqual(locked.data.fields, []);

    // Wrong PIN -> 403 ACCESS_CODE_INVALID
    const wrongPin = await apiJson(srv.baseUrl, '/api/portal/unlock', {
      method: 'POST',
      portalToken: token,
      body: { accessCode: '000000' }
    });
    assert.equal(wrongPin.status, 403);
    assert.equal(wrongPin.data.code, 'ACCESS_CODE_INVALID');

    // Correct PIN unlocks document & fields
    const unlocked = await apiJson(srv.baseUrl, '/api/portal/unlock', {
      method: 'POST',
      portalToken: token,
      body: { accessCode: '849201' }
    });
    assert.equal(unlocked.status, 200);
    assert.equal(unlocked.data.signer.accessCodeUnlocked, true);
    assert.ok(unlocked.data.envelope.renderedText.includes('TOP_SECRET_EQUITY_TERMS_XYZ'));
    assert.ok(unlocked.data.envelope.renderedHtml.includes('TOP_SECRET_EQUITY_TERMS_XYZ'));
    assert.equal(unlocked.data.fields.length, 2);

    // Signing without PIN -> 403 ACCESS_CODE_REQUIRED
    const signNoPin = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: token,
      body: {
        consentAccepted: true,
        signature: { mode: 'typed', text: 'Director Jane' },
        fieldValues: { dir_title: 'Board Chair' }
      }
    });
    assert.equal(signNoPin.status, 403);
    assert.equal(signNoPin.data.code, 'ACCESS_CODE_REQUIRED');

    // Signing with wrong PIN -> 403 ACCESS_CODE_INVALID
    const signWrongPin = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: token,
      body: {
        accessCode: '111111',
        consentAccepted: true,
        signature: { mode: 'typed', text: 'Director Jane' },
        fieldValues: { dir_title: 'Board Chair' }
      }
    });
    assert.equal(signWrongPin.status, 403);
    assert.equal(signWrongPin.data.code, 'ACCESS_CODE_INVALID');

    // Signing with correct PIN succeeds
    const signOk = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: token,
      body: {
        accessCode: '849201',
        consentAccepted: true,
        signature: { mode: 'typed', text: 'Director Jane' },
        fieldValues: { dir_title: 'Board Chair' }
      }
    });
    assert.equal(signOk.status, 200);
    assert.equal(signOk.data.signed, true);
    assert.equal(signOk.data.completed, true);
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 9. Zero-Leakage Signer Portal Isolation
// =========================================================================
test('9. Zero-leakage signer portal isolates internal notes, secrets, hashes & other signers private data', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    const created = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Zero-Leakage Commercial Contract',
        routingMode: 'parallel',
        autoSend: true,
        body: '# Commercial Terms\nStandard enterprise license.',
        internalNotes: 'INTERNAL_SECRET_MARGIN_35PCT_DO_NOT_SHARE',
        metadata: { internalCrmDeal: 'CRM_PRIVATE_9981' },
        signers: [
          { name: 'Alice Private', email: 'alice.private@alpha-hidden.test', role: 'party_a', accessCode: '774411' },
          { name: 'Bob Viewer', email: 'bob.viewer@beta-public.test', role: 'party_b' }
        ],
        fields: [
          { key: 'party_a_tax_id', label: 'Party A Tax ID', type: 'text', role: 'party_a', required: true },
          { key: 'party_b_title', label: 'Party B Title', type: 'text', role: 'party_b', required: true }
        ]
      }
    });
    assert.equal(created.status, 201);
    const aliceToken = created.data.portalLinks.find((l) => l.role === 'party_a').token;
    const bobToken = created.data.portalLinks.find((l) => l.role === 'party_b').token;

    // Alice signs with sensitive field value
    const aliceSigned = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: aliceToken,
      body: {
        accessCode: '774411',
        consentAccepted: true,
        signature: { mode: 'typed', text: 'Alice Private' },
        fieldValues: { party_a_tax_id: 'SECRET_EIN_98_7654321' }
      }
    });
    assert.equal(aliceSigned.status, 200);

    // Bob fetches his portal view
    const bobPortal = await apiJson(srv.baseUrl, '/api/portal/envelope', { portalToken: bobToken });
    assert.equal(bobPortal.status, 200);
    const serialized = JSON.stringify(bobPortal.data);

    assert.ok(!serialized.includes('internalNotes'));
    assert.ok(!serialized.includes('INTERNAL_SECRET_MARGIN_35PCT_DO_NOT_SHARE'));
    assert.ok(!serialized.includes('CRM_PRIVATE_9981'));
    assert.ok(!serialized.includes('accessCodeHash'));
    assert.ok(!serialized.includes('activePortalJti'));
    assert.ok(!serialized.includes('privateKeyEnc'));
    assert.ok(!serialized.includes('alice.private@alpha-hidden.test'));
    assert.ok(!serialized.includes('SECRET_EIN_98_7654321'));

    // Bob sees only his assigned fields and safe public participant summary
    assert.equal(bobPortal.data.fields.length, 1);
    assert.equal(bobPortal.data.fields[0].key, 'party_b_title');
    const aliceParticipant = bobPortal.data.participants.find((p) => p.role === 'party_a');
    assert.ok(aliceParticipant);
    assert.equal(aliceParticipant.name, 'Alice Private');
    assert.equal(aliceParticipant.status, 'signed');
    assert.equal(aliceParticipant.email, undefined);
    assert.equal(aliceParticipant.fieldValues, undefined);
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 10. Native Ed25519 Zero-Downtime Dual-Key Rotation & Offline Verification
// =========================================================================
test('10. Native Ed25519 zero-downtime dual-key rotation, offline verification & tamper detection', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    // Seal Envelope A with initial key (svk_primary_01)
    const envA = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Pre-Rotation Agreement',
        autoSend: true,
        body: '# Pre-Rotation Contract',
        signers: [{ name: 'Signer A', email: 'a@example.com', role: 'signer_1' }]
      }
    });
    const signA = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: envA.data.portalLinks[0].token,
      body: { consentAccepted: true, signature: { mode: 'typed', text: 'Signer A' } }
    });
    assert.equal(signA.status, 200);
    const certA = signA.data.certificate;
    assert.equal(certA.seal.keyId, 'svk_primary_01');

    // Rotate Ed25519 signing key
    const rotated = await apiJson(srv.baseUrl, '/api/keys/rotate', {
      method: 'POST',
      token: srv.adminKey
    });
    assert.equal(rotated.status, 201);
    const newKeyId = rotated.data.activeKey.keyId;
    assert.notEqual(newKeyId, 'svk_primary_01');
    assert.equal(rotated.data.activeKey.status, 'active');
    const oldKeyRecord = rotated.data.keys.find((k) => k.keyId === 'svk_primary_01');
    assert.equal(oldKeyRecord.status, 'retired');
    assert.ok(oldKeyRecord.retiredAt);

    // Fetch dual-key JWKS
    const jwksRes = await apiJson(srv.baseUrl, '/.well-known/signvault-keys.json');
    assert.equal(jwksRes.data.keys.length, 2);

    // OLD certificate still verifies online AND offline with keyStatus='retired'
    const onlineOld = await apiJson(srv.baseUrl, '/api/certificates/verify', {
      method: 'POST',
      body: { certificate: certA }
    });
    assert.equal(onlineOld.status, 200);
    assert.equal(onlineOld.data.valid, true);
    assert.equal(onlineOld.data.keyId, 'svk_primary_01');
    assert.equal(onlineOld.data.keyStatus, 'retired');

    const offlineOld = verifyCertificateOffline(certA, jwksRes.data);
    assert.equal(offlineOld.valid, true);
    assert.equal(offlineOld.keyId, 'svk_primary_01');
    assert.equal(offlineOld.keyStatus, 'retired');

    // NEW envelope seals with rotated active key
    const envB = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Post-Rotation Agreement',
        autoSend: true,
        body: '# Post-Rotation Contract',
        signers: [{ name: 'Signer B', email: 'b@example.com', role: 'signer_1' }]
      }
    });
    const signB = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: envB.data.portalLinks[0].token,
      body: { consentAccepted: true, signature: { mode: 'typed', text: 'Signer B' } }
    });
    const certB = signB.data.certificate;
    assert.equal(certB.seal.keyId, newKeyId);

    const offlineNew = verifyCertificateOffline(certB, jwksRes.data);
    assert.equal(offlineNew.valid, true);
    assert.equal(offlineNew.keyId, newKeyId);
    assert.equal(offlineNew.keyStatus, 'active');

    // Tamper payload -> PAYLOAD_HASH_MISMATCH
    const tamperedPayload = structuredClone(certB);
    tamperedPayload.payload.title = 'Forged Contract Title';
    const onlineTamperPayload = await apiJson(srv.baseUrl, '/api/certificates/verify', {
      method: 'POST',
      body: { certificate: tamperedPayload }
    });
    assert.equal(onlineTamperPayload.data.valid, false);
    assert.equal(onlineTamperPayload.data.reason, 'PAYLOAD_HASH_MISMATCH');
    const offlineTamperPayload = verifyCertificateOffline(tamperedPayload, jwksRes.data);
    assert.equal(offlineTamperPayload.valid, false);
    assert.equal(offlineTamperPayload.reason, 'PAYLOAD_HASH_MISMATCH');

    // Tamper Ed25519 signature -> ED25519_SIGNATURE_INVALID
    const tamperedSig = structuredClone(certB);
    const sigStr = tamperedSig.seal.signature;
    tamperedSig.seal.signature = (sigStr[0] === 'A' ? 'B' : 'A') + sigStr.slice(1);
    const onlineTamperSig = await apiJson(srv.baseUrl, '/api/certificates/verify', {
      method: 'POST',
      body: { certificate: tamperedSig }
    });
    assert.equal(onlineTamperSig.data.valid, false);
    assert.equal(onlineTamperSig.data.reason, 'ED25519_SIGNATURE_INVALID');
    const offlineTamperSig = verifyCertificateOffline(tamperedSig, jwksRes.data);
    assert.equal(offlineTamperSig.valid, false);
    assert.equal(offlineTamperSig.reason, 'ED25519_SIGNATURE_INVALID');
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 11. Signer Reassignment & Instant Old-Token Superseding
// =========================================================================
test('11. Signer reassignment instantly revokes old portal token and issues working replacement link', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    const created = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Reassignment Test Agreement',
        autoSend: true,
        body: '# Reassignment Contract',
        signers: [{ name: 'Original Signer', email: 'orig@example.com', role: 'signer_1' }]
      }
    });
    const envId = created.data.envelope.id;
    const signerId = created.data.envelope.signers[0].id;
    const oldToken = created.data.portalLinks[0].token;

    // Old token initially valid
    const beforeView = await apiJson(srv.baseUrl, '/api/portal/envelope', { portalToken: oldToken });
    assert.equal(beforeView.status, 200);

    // Reassign signer
    const reassigned = await apiJson(srv.baseUrl, `/api/envelopes/${envId}/signers/${signerId}/reassign`, {
      method: 'POST',
      token: srv.adminKey,
      body: { name: 'General Counsel Replacement', email: 'counsel@example.com' }
    });
    assert.equal(reassigned.status, 200);
    assert.equal(reassigned.data.envelope.signers[0].email, 'counsel@example.com');
    assert.ok(reassigned.data.portalLink && reassigned.data.portalLink.token);
    const newToken = reassigned.data.portalLink.token;
    assert.notEqual(newToken, oldToken);

    // Old token immediately returns 410 PORTAL_TOKEN_REVOKED
    const oldAttempt = await apiJson(srv.baseUrl, '/api/portal/envelope', { portalToken: oldToken });
    assert.equal(oldAttempt.status, 410);
    assert.equal(oldAttempt.data.code, 'PORTAL_TOKEN_REVOKED');

    // New token works cleanly and signs envelope
    const newView = await apiJson(srv.baseUrl, '/api/portal/envelope', { portalToken: newToken });
    assert.equal(newView.status, 200);
    assert.equal(newView.data.signer.name, 'General Counsel Replacement');
    assert.equal(newView.data.signer.email, 'counsel@example.com');

    const newSign = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: newToken,
      body: { consentAccepted: true, signature: { mode: 'typed', text: 'General Counsel Replacement' } }
    });
    assert.equal(newSign.status, 200);
    assert.equal(newSign.data.completed, true);
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 12. Manual Portal JTI Revocation
// =========================================================================
test('12. Manual portal JTI revocation immediately invalidates active signer link', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    const created = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Manual Revocation Test',
        autoSend: true,
        body: '# Revocable Link Contract',
        signers: [{ name: 'Alex', email: 'alex@example.com', role: 'signer_1' }]
      }
    });
    const { token, jti } = created.data.portalLinks[0];
    assert.ok(jti);

    const okView = await apiJson(srv.baseUrl, '/api/portal/envelope', { portalToken: token });
    assert.equal(okView.status, 200);

    const missingJti = await apiJson(srv.baseUrl, '/api/portal/revoke', {
      method: 'POST',
      token: srv.adminKey,
      body: {}
    });
    assert.equal(missingJti.status, 400);
    assert.equal(missingJti.data.code, 'JTI_REQUIRED');

    const revoked = await apiJson(srv.baseUrl, '/api/portal/revoke', {
      method: 'POST',
      token: srv.adminKey,
      body: { jti, reason: 'forwarded_to_wrong_inbox' }
    });
    assert.equal(revoked.status, 200);
    assert.equal(revoked.data.revoked, true);
    assert.equal(revoked.data.jti, jti);

    const afterView = await apiJson(srv.baseUrl, '/api/portal/envelope', { portalToken: token });
    assert.equal(afterView.status, 410);
    assert.equal(afterView.data.code, 'PORTAL_TOKEN_REVOKED');
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 13. Decline Workflow
// =========================================================================
test('13. Decline workflow enforces non-blank reason, marks envelope declined and revokes all portal tokens', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    const created = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Decline Workflow Agreement',
        routingMode: 'parallel',
        autoSend: true,
        body: '# Liability Cap Clauses',
        signers: [
          { name: 'Signer One', email: 's1@example.com', role: 's1' },
          { name: 'Signer Two', email: 's2@example.com', role: 's2' }
        ]
      }
    });
    const [link1, link2] = created.data.portalLinks;

    // Blank decline reason -> 400 DECLINE_REASON_REQUIRED
    const blankDecline = await apiJson(srv.baseUrl, '/api/portal/decline', {
      method: 'POST',
      portalToken: link1.token,
      body: { reason: '   ' }
    });
    assert.equal(blankDecline.status, 400);
    assert.equal(blankDecline.data.code, 'DECLINE_REASON_REQUIRED');

    // Valid decline
    const declined = await apiJson(srv.baseUrl, '/api/portal/decline', {
      method: 'POST',
      portalToken: link1.token,
      body: { reason: 'Section 7 indemnity cap requires mutual limitation' }
    });
    assert.equal(declined.status, 200);
    assert.equal(declined.data.declined, true);
    assert.equal(declined.data.status, 'declined');
    assert.equal(declined.data.declineReason, 'Section 7 indemnity cap requires mutual limitation');

    // All portal tokens revoked (410) and cannot sign afterwards
    const p1 = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: link1.token,
      body: { consentAccepted: true, signature: { mode: 'typed', text: 'Signer One' } }
    });
    assert.equal(p1.status, 410);
    assert.equal(p1.data.code, 'PORTAL_TOKEN_REVOKED');

    const p2 = await apiJson(srv.baseUrl, '/api/portal/envelope', { portalToken: link2.token });
    assert.equal(p2.status, 410);
    assert.equal(p2.data.code, 'PORTAL_TOKEN_REVOKED');
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 14. Void Workflow
// =========================================================================
test('14. Void workflow cancels active envelope, revokes portal tokens, and blocks voiding completed envelopes', async () => {
  const srv = await startTestServer();
  try {
    const created = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Envelope To Void',
        autoSend: true,
        body: '# Draft Pricing Schedule',
        signers: [{ name: 'Client', email: 'client@example.com', role: 'signer_1' }]
      }
    });
    const envId = created.data.envelope.id;
    const token = created.data.portalLinks[0].token;

    const voided = await apiJson(srv.baseUrl, `/api/envelopes/${envId}/void`, {
      method: 'POST',
      token: srv.adminKey,
      body: { reason: 'Pricing table superseded by Q1 amendment' }
    });
    assert.equal(voided.status, 200);
    assert.equal(voided.data.envelope.status, 'voided');
    assert.equal(voided.data.envelope.voidReason, 'Pricing table superseded by Q1 amendment');

    // Portal token revoked
    const portalAfterVoid = await apiJson(srv.baseUrl, '/api/portal/envelope', { portalToken: token });
    assert.equal(portalAfterVoid.status, 410);
    assert.equal(portalAfterVoid.data.code, 'PORTAL_TOKEN_REVOKED');

    // Completed envelope cannot be voided -> 409 ENVELOPE_CANNOT_VOID
    const voidCompleted = await apiJson(srv.baseUrl, '/api/envelopes/env_demo_nda_01/void', {
      method: 'POST',
      token: srv.adminKey,
      body: { reason: 'Attempt to void sealed contract' }
    });
    assert.equal(voidCompleted.status, 409);
    assert.equal(voidCompleted.data.code, 'ENVELOPE_CANNOT_VOID');
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 15. Manual Remind & Automated Expiry / Reminder Maintenance Sweep
// =========================================================================
test('15. Manual remind increments reminderCount and maintenance sweep triggers auto-reminders then expiry', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    const created = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Expiring Quote Approval',
        autoSend: true,
        expiryDays: 7,
        reminderIntervalDays: 3,
        body: '# Time-Sensitive Quote',
        signers: [{ name: 'Prospect', email: 'prospect@example.com', role: 'signer_1' }]
      }
    });
    const envId = created.data.envelope.id;
    const portalToken = created.data.portalLinks[0].token;

    // Manual reminder -> reminderCount becomes 1
    const remind = await apiJson(srv.baseUrl, `/api/envelopes/${envId}/remind`, {
      method: 'POST',
      token: srv.adminKey
    });
    assert.equal(remind.status, 200);
    assert.equal(remind.data.reminded.length, 1);
    assert.equal(remind.data.reminded[0].reminderCount, 1);
    assert.equal(remind.data.envelope.signers[0].reminderCount, 1);

    // Sweep at +4 days -> triggers auto-reminder (reminderCount becomes 2), not expired yet
    const plus4Days = new Date(Date.now() + 4 * 86400000).toISOString();
    const sweep1 = await apiJson(srv.baseUrl, '/api/maintenance/sweep', {
      method: 'POST',
      token: srv.adminKey,
      body: { simulatedNow: plus4Days }
    });
    assert.equal(sweep1.status, 200);
    assert.ok(sweep1.data.remindedIds.includes(envId));
    assert.ok(!sweep1.data.expiredIds.includes(envId));

    const midState = await apiJson(srv.baseUrl, `/api/envelopes/${envId}`, { token: srv.adminKey });
    assert.equal(midState.data.envelope.status, 'sent');
    assert.equal(midState.data.envelope.signers[0].reminderCount, 2);

    // Sweep at +10 days -> transitions envelope to expired and revokes active portal tokens
    const plus10Days = new Date(Date.now() + 10 * 86400000).toISOString();
    const sweep2 = await apiJson(srv.baseUrl, '/api/maintenance/sweep', {
      method: 'POST',
      token: srv.adminKey,
      body: { simulatedNow: plus10Days }
    });
    assert.equal(sweep2.status, 200);
    assert.ok(sweep2.data.expiredIds.includes(envId));

    const finalState = await apiJson(srv.baseUrl, `/api/envelopes/${envId}`, { token: srv.adminKey });
    assert.equal(finalState.data.envelope.status, 'expired');

    const portalAfterExpiry = await apiJson(srv.baseUrl, '/api/portal/envelope', { portalToken });
    assert.equal(portalAfterExpiry.status, 410);
    assert.equal(portalAfterExpiry.data.code, 'PORTAL_TOKEN_REVOKED');
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 16. Bulk Send from Template
// =========================================================================
test('16. Bulk send creates and auto-sends multiple envelopes under shared bulkBatchId with portal links', async () => {
  const srv = await startTestServer();
  try {
    const bulk = await apiJson(srv.baseUrl, '/api/envelopes/bulk', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        templateId: 'tpl_mutual_nda',
        autoSend: true,
        recipientsList: [
          {
            title: 'Bulk NDA — Partner Alpha',
            variables: { effective_date: '2026-12-05', disclosing_party: 'SignVault Inc.', receiving_party: 'Partner Alpha' },
            signers: [
              { name: 'Sender Ops', email: 'ops@signvault.test', role: 'party_a' },
              { name: 'Alpha CEO', email: 'ceo@alpha.test', role: 'party_b' }
            ]
          },
          {
            title: 'Bulk NDA — Partner Beta',
            variables: { effective_date: '2026-12-05', disclosing_party: 'SignVault Inc.', receiving_party: 'Partner Beta' },
            signers: [
              { name: 'Sender Ops', email: 'ops@signvault.test', role: 'party_a' },
              { name: 'Beta CEO', email: 'ceo@beta.test', role: 'party_b' }
            ]
          },
          {
            title: 'Bulk NDA — Partner Gamma',
            variables: { effective_date: '2026-12-05', disclosing_party: 'SignVault Inc.', receiving_party: 'Partner Gamma' },
            signers: [
              { name: 'Sender Ops', email: 'ops@signvault.test', role: 'party_a' },
              { name: 'Gamma CEO', email: 'ceo@gamma.test', role: 'party_b' }
            ]
          }
        ]
      }
    });
    assert.equal(bulk.status, 201);
    assert.ok(bulk.data.bulkBatchId.startsWith('batch_'));
    assert.equal(bulk.data.count, 3);
    assert.equal(bulk.data.envelopes.length, 3);

    const tokens = new Set();
    for (const item of bulk.data.envelopes) {
      assert.equal(item.status, 'sent');
      assert.ok(item.portalLinks.length >= 1);
      tokens.add(item.portalLinks[0].token);
    }
    assert.equal(tokens.size, 3);

    const detail = await apiJson(srv.baseUrl, `/api/envelopes/${bulk.data.envelopes[0].envelopeId}`, {
      token: srv.adminKey
    });
    assert.equal(detail.status, 200);
    assert.equal(detail.data.envelope.bulkBatchId, bulk.data.bulkBatchId);
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 17. Scoped RBAC API Tokens & Template Pinning Isolation
// =========================================================================
test('17. Scoped RBAC API tokens enforce role boundaries, template pinning & immediate revocation', async () => {
  const srv = await startTestServer();
  try {
    const obsTok = await apiJson(srv.baseUrl, '/api/tokens', {
      method: 'POST',
      token: srv.adminKey,
      body: { name: 'ReadOnly Auditor', role: 'observer' }
    });
    const sndTok = await apiJson(srv.baseUrl, '/api/tokens', {
      method: 'POST',
      token: srv.adminKey,
      body: { name: 'NDA-Only Sender', role: 'sender', allowedTemplateIds: ['tpl_mutual_nda'] }
    });
    const lglTok = await apiJson(srv.baseUrl, '/api/tokens', {
      method: 'POST',
      token: srv.adminKey,
      body: { name: 'General Counsel', role: 'legal' }
    });
    assert.equal(obsTok.status, 201);
    assert.equal(sndTok.status, 201);
    assert.equal(lglTok.status, 201);

    // Observer: read allowed, writes forbidden
    assert.equal((await apiJson(srv.baseUrl, '/api/overview', { token: obsTok.data.token })).status, 200);
    assert.equal(
      (await apiJson(srv.baseUrl, '/api/envelopes', {
        method: 'POST',
        token: obsTok.data.token,
        body: { title: 'Blocked', body: 'x', signers: [{ name: 'A', email: 'a@b.com' }] }
      })).status,
      403
    );
    assert.equal(
      (await apiJson(srv.baseUrl, '/api/templates', {
        method: 'POST',
        token: obsTok.data.token,
        body: { name: 'Blocked', body: 'x' }
      })).status,
      403
    );

    // Pinned sender: allowed on tpl_mutual_nda, blocked on tpl_saas_msa & key rotation
    const sndTemplates = await apiJson(srv.baseUrl, '/api/templates', { token: sndTok.data.token });
    assert.equal(sndTemplates.status, 200);
    assert.deepEqual(sndTemplates.data.templates.map((t) => t.id), ['tpl_mutual_nda']);

    const ndaCreate = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: sndTok.data.token,
      body: {
        templateId: 'tpl_mutual_nda',
        title: 'Scoped NDA',
        variables: { effective_date: '2026-12-05', disclosing_party: 'A', receiving_party: 'B' },
        signers: [{ name: 'A', email: 'a@test.com', role: 'party_a' }]
      }
    });
    assert.equal(ndaCreate.status, 201);

    const msaCreateBlocked = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: sndTok.data.token,
      body: {
        templateId: 'tpl_saas_msa',
        title: 'Forbidden MSA',
        signers: [{ name: 'A', email: 'a@test.com', role: 'customer' }]
      }
    });
    assert.equal(msaCreateBlocked.status, 403);
    assert.equal(msaCreateBlocked.data.code, 'TEMPLATE_SCOPE_FORBIDDEN');

    const msaReadBlocked = await apiJson(srv.baseUrl, '/api/envelopes/env_demo_msa_02', {
      token: sndTok.data.token
    });
    assert.equal(msaReadBlocked.status, 403);
    assert.equal(msaReadBlocked.data.code, 'ENVELOPE_SCOPE_FORBIDDEN');

    const keyRotateBlocked = await apiJson(srv.baseUrl, '/api/keys/rotate', {
      method: 'POST',
      token: sndTok.data.token
    });
    assert.equal(keyRotateBlocked.status, 403);

    // Legal: can create templates & export forensic bundle, cannot manage tokens
    const lglTpl = await apiJson(srv.baseUrl, '/api/templates', {
      method: 'POST',
      token: lglTok.data.token,
      body: { name: 'Legal DPA', body: '# Data Processing Addendum' }
    });
    assert.equal(lglTpl.status, 201);

    const lglForensic = await apiJson(srv.baseUrl, '/api/exports/forensic.json', {
      token: lglTok.data.token
    });
    assert.equal(lglForensic.status, 200);
    assert.equal(lglForensic.data.product, 'SignVault');

    const lglTokensBlocked = await apiJson(srv.baseUrl, '/api/tokens', {
      token: lglTok.data.token
    });
    assert.equal(lglTokensBlocked.status, 403);

    // Revoking API token immediately rejects with 401
    const revokeRes = await apiJson(srv.baseUrl, `/api/tokens/${obsTok.data.record.id}/revoke`, {
      method: 'POST',
      token: srv.adminKey
    });
    assert.equal(revokeRes.status, 200);
    assert.equal(revokeRes.data.record.status, 'revoked');

    const revokedUse = await apiJson(srv.baseUrl, '/api/overview', { token: obsTok.data.token });
    assert.equal(revokedUse.status, 401);
    assert.equal(revokedUse.data.code, 'UNAUTHORIZED');
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 18. SSRF Cloud Metadata & Private Network Protection
// =========================================================================
test('18. SSRF protection blocks cloud metadata, loopback, RFC1918, IPv6 ::1, URL creds & non-HTTP schemes', async () => {
  const srv = await startTestServer({ seedDemo: false, allowPrivateWebhooks: false });
  try {
    const blockedUrls = [
      'http://169.254.169.254/latest/meta-data',
      'http://127.0.0.1:8080',
      'http://localhost/hook',
      'http://10.0.0.1/hook',
      'http://[::1]/hook',
      'http://user:pass@example.com/hook',
      'file:///etc/passwd'
    ];

    for (const url of blockedUrls) {
      const res = await apiJson(srv.baseUrl, '/api/webhooks', {
        method: 'POST',
        token: srv.adminKey,
        body: { name: 'Blocked SSRF', url, events: ['*'] }
      });
      assert.equal(res.status, 400, `Expected 400 for blocked webhook URL: ${url}`);
    }

    const allowed = await apiJson(srv.baseUrl, '/api/webhooks', {
      method: 'POST',
      token: srv.adminKey,
      body: { name: 'Public Hook', url: 'https://hooks.example.com/signvault', events: ['envelope.completed'] }
    });
    assert.equal(allowed.status, 201);
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 19. Live Dual-Secret HMAC-SHA256 Webhook Delivery & Zero-Downtime Rotation
// =========================================================================
test('19. Live dual-secret HMAC-SHA256 webhook delivery supports zero-downtime secret rotation & replay defense', async () => {
  const receiver = await startLocalReceiver();
  const srv = await startTestServer({ seedDemo: false, allowPrivateWebhooks: true });
  try {
    const createdWh = await apiJson(srv.baseUrl, '/api/webhooks', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        name: 'Local Test Receiver',
        url: receiver.url,
        events: ['envelope.created', 'signer.signed', 'envelope.completed']
      }
    });
    assert.equal(createdWh.status, 201);
    const secretV1 = createdWh.data.signingSecret;
    const whId = createdWh.data.endpoint.id;

    // Rotate webhook secret -> enables dual-secret signing (v1 + v1_prev)
    const rotatedWh = await apiJson(srv.baseUrl, `/api/webhooks/${whId}/rotate`, {
      method: 'POST',
      token: srv.adminKey
    });
    assert.equal(rotatedWh.status, 200);
    assert.equal(rotatedWh.data.endpoint.dualSecretRotationActive, true);
    const secretV2 = rotatedWh.data.newSigningSecret;
    assert.notEqual(secretV2, secretV1);

    // Create + auto-send + complete envelope to emit envelope.created, signer.signed, envelope.completed
    const envRes = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Webhook Trigger Agreement',
        autoSend: true,
        body: '# Webhook Test',
        signers: [{ name: 'Hook Signer', email: 'hook@example.com', role: 'signer_1' }]
      }
    });
    assert.equal(envRes.status, 201);

    const signRes = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: envRes.data.portalLinks[0].token,
      body: { consentAccepted: true, signature: { mode: 'typed', text: 'Hook Signer' } }
    });
    assert.equal(signRes.status, 200);
    assert.equal(signRes.data.completed, true);

    const eventTypes = receiver.received.map((r) => r.headers['x-signvault-event']);
    assert.ok(eventTypes.includes('envelope.created'));
    assert.ok(eventTypes.includes('signer.signed'));
    assert.ok(eventTypes.includes('envelope.completed'));

    for (const reqItem of receiver.received) {
      const sigHeader = reqItem.headers['x-signvault-signature'];
      assert.ok(sigHeader && sigHeader.includes('v1=') && sigHeader.includes('v1_prev='));

      // Verifies with primary (rotated) secret
      const primaryOk = verifyWebhookSignature(reqItem.rawBody, sigHeader, { secret: secretV2 });
      assert.equal(primaryOk.valid, true);
      assert.equal(primaryOk.matchedSecret, 'primary');

      // Verifies with previous secret during rotation window
      const prevOk = verifyWebhookSignature(reqItem.rawBody, sigHeader, {
        secret: 'whsec_unmatched_placeholder',
        previousSecret: secretV1
      });
      assert.equal(prevOk.valid, true);
      assert.equal(prevOk.matchedSecret, 'previous');

      // Fails on tampered payload
      const tampered = verifyWebhookSignature(`${reqItem.rawBody} `, sigHeader, {
        secret: secretV2,
        previousSecret: secretV1
      });
      assert.equal(tampered.valid, false);
      assert.equal(tampered.reason, 'SIGNATURE_MISMATCH');

      // Fails on expired timestamp
      const expired = verifyWebhookSignature(reqItem.rawBody, sigHeader, {
        secret: secretV2,
        toleranceSeconds: 300,
        nowSec: Math.floor(Date.now() / 1000) + 900
      });
      assert.equal(expired.valid, false);
      assert.equal(expired.reason, 'TIMESTAMP_OUT_OF_TOLERANCE');
    }

    const deliveries = await apiJson(srv.baseUrl, '/api/webhooks/deliveries', { token: srv.adminKey });
    assert.equal(deliveries.status, 200);
    assert.ok(deliveries.data.deliveries.length >= 3);
    assert.ok(deliveries.data.deliveries.every((d) => d.status === 'delivered' && d.statusCode === 200));
  } finally {
    await srv.close();
    await receiver.close();
  }
});

// =========================================================================
// 20. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & Formula-Safe CSV Exports
// =========================================================================
test('20. CSV exports start with exact UTF-8 BOM bytes (0xEF 0xBB 0xBF) and neutralize formula injection', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: '=HYPERLINK("http://evil.com","Click")',
        body: '# Formula Test 1',
        signers: [{ name: 'User1', email: 'u1@example.com' }]
      }
    });
    await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: '+2+5+cmd',
        body: '# Formula Test 2',
        signers: [{ name: 'User2', email: 'u2@example.com' }]
      }
    });
    // Also inject a formula-prefixed targetId into audit log to verify audit.csv neutralization
    await apiJson(srv.baseUrl, '/api/portal/revoke', {
      method: 'POST',
      token: srv.adminKey,
      body: { jti: '=HYPERLINK("http://evil.com","AuditClick")', reason: 'formula_test' }
    });

    const envCsv = await apiRaw(srv.baseUrl, '/api/exports/envelopes.csv', { token: srv.adminKey });
    assert.equal(envCsv.status, 200);
    assert.equal(envCsv.buffer[0], 0xef);
    assert.equal(envCsv.buffer[1], 0xbb);
    assert.equal(envCsv.buffer[2], 0xbf);
    const envCsvText = envCsv.buffer.subarray(3).toString('utf8');
    assert.ok(envCsvText.includes("'=HYPERLINK(\"\"http://evil.com\"\",\"\"Click\"\")"));
    assert.ok(envCsvText.includes("'+2+5+cmd"));

    const auditCsv = await apiRaw(srv.baseUrl, '/api/exports/audit.csv', { token: srv.adminKey });
    assert.equal(auditCsv.status, 200);
    assert.equal(auditCsv.buffer[0], 0xef);
    assert.equal(auditCsv.buffer[1], 0xbb);
    assert.equal(auditCsv.buffer[2], 0xbf);
    const auditCsvText = auditCsv.buffer.subarray(3).toString('utf8');
    assert.ok(auditCsvText.startsWith('"Sequence","Event ID"'));
    assert.ok(auditCsvText.includes("'=HYPERLINK(\"\"http://evil.com\"\",\"\"AuditClick\"\")"));
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 21. XSS-Safe Printable A4 Executed Contract HTML & Compliance Report HTML
// =========================================================================
test('21. Printable A4 executed contract HTML & compliance report HTML escape XSS and embed Ed25519 cert + SVG', async () => {
  const srv = await startTestServer({ seedDemo: false });
  try {
    const created = await apiJson(srv.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv.adminKey,
      body: {
        title: 'Deal <script>alert("xss")</script> Agreement',
        autoSend: true,
        body: '# Terms\nClause with <script>alert("body-xss")</script> and <img src=x onerror=alert(1)>',
        signers: [{ name: 'Signer <script>alert("name-xss")</script>', email: 'xss@example.com', role: 'signer_1' }]
      }
    });
    const envId = created.data.envelope.id;
    const portalToken = created.data.portalLinks[0].token;

    const signed = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken,
      body: {
        consentAccepted: true,
        signature: { mode: 'drawn', paths: ['M 15 45 L 95 20 L 185 55'], width: 420, height: 100 }
      }
    });
    assert.equal(signed.status, 200);
    const cert = signed.data.certificate;

    const adminHtml = await apiRaw(srv.baseUrl, `/api/envelopes/${envId}/executed.html`, { token: srv.adminKey });
    assert.equal(adminHtml.status, 200);
    assert.ok(adminHtml.headers.get('content-type').includes('text/html'));
    assert.ok(!adminHtml.text.includes('<script>'));
    assert.ok(adminHtml.text.includes('&lt;script&gt;'));
    assert.ok(adminHtml.text.includes(cert.payload.certificateId));
    assert.ok(adminHtml.text.includes(cert.seal.signature));
    assert.ok(adminHtml.text.includes('<svg xmlns="http://www.w3.org/2000/svg"'));
    assert.ok(adminHtml.text.includes('M 15 45 L 95 20 L 185 55'));

    const portalHtml = await apiRaw(srv.baseUrl, '/api/portal/executed.html', { portalToken });
    assert.equal(portalHtml.status, 200);
    assert.ok(!portalHtml.text.includes('<script>'));
    assert.ok(portalHtml.text.includes(cert.payload.certificateId));
    assert.ok(portalHtml.text.includes('<svg xmlns="http://www.w3.org/2000/svg"'));

    const complianceHtml = await apiRaw(srv.baseUrl, '/api/exports/compliance.html', { token: srv.adminKey });
    assert.equal(complianceHtml.status, 200);
    assert.ok(!complianceHtml.text.includes('<script>'));
    assert.ok(complianceHtml.text.includes('&lt;script&gt;'));
    assert.ok(complianceHtml.text.includes('VERIFIED'));
    assert.ok(complianceHtml.text.includes(cert.payload.certificateId));
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 22. Tamper-Evident SHA-256 Legal Audit Chain, Forensic Bundle & Prometheus Metrics
// =========================================================================
test('22. SHA-256 legal audit chain detects mutation, forensic bundle & Prometheus metrics expose live state', async () => {
  const srv = await startTestServer();
  try {
    const verifyOk = await apiJson(srv.baseUrl, '/api/audit/verify', { token: srv.adminKey });
    assert.equal(verifyOk.status, 200);
    assert.equal(verifyOk.data.valid, true);
    assert.ok(verifyOk.data.checked > 0);
    assert.match(verifyOk.data.headHash, /^[a-f0-9]{64}$/);

    const metricsOk = await apiRaw(srv.baseUrl, '/metrics', { token: srv.adminKey });
    assert.equal(metricsOk.status, 200);
    assert.ok(metricsOk.text.includes('signvault_envelopes_total{status="completed"}'));
    assert.ok(metricsOk.text.includes('signvault_audit_chain_valid 1'));

    const forensic = await apiJson(srv.baseUrl, '/api/exports/forensic.json', { token: srv.adminKey });
    assert.equal(forensic.status, 200);
    assert.equal(forensic.data.product, 'SignVault');
    assert.ok(Array.isArray(forensic.data.jwks.keys) && forensic.data.jwks.keys.length >= 1);
    assert.ok(Array.isArray(forensic.data.auditLog) && forensic.data.auditLog.length > 0);
    assert.ok(Array.isArray(forensic.data.envelopes) && forensic.data.envelopes.length >= 2);
    assert.equal(forensic.data.auditChainVerification.valid, true);

    // Mutate an entry in the live audit chain directly
    srv.instance.state.auditLog[0].actor = 'malicious_editor';

    const verifyTampered = await apiJson(srv.baseUrl, '/api/audit/verify', { token: srv.adminKey });
    assert.equal(verifyTampered.status, 200);
    assert.equal(verifyTampered.data.valid, false);
    assert.equal(verifyTampered.data.brokenAt, 0);
    assert.ok(verifyTampered.data.reason.includes('entryHash tamper detected'));

    const metricsTampered = await apiRaw(srv.baseUrl, '/metrics', { token: srv.adminKey });
    assert.ok(metricsTampered.text.includes('signvault_audit_chain_valid 0'));
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 23. Atomic Disk Persistence Reload
// =========================================================================
test('23. Atomic disk persistence preserves templates, sealed envelopes, rotated keys & audit chain across restarts', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'signvault-persist-'));
  const dataFile = path.join(tmpDir, 'state.json');
  let srv1 = null;
  let srv2 = null;

  try {
    srv1 = await startTestServer({ dataFile, seedDemo: true });

    const tpl = await apiJson(srv1.baseUrl, '/api/templates', {
      method: 'POST',
      token: srv1.adminKey,
      body: { name: 'Persisted Advisory Agreement', body: '# Advisory\nAdvisor: {{advisor}}' }
    });
    assert.equal(tpl.status, 201);

    const env = await apiJson(srv1.baseUrl, '/api/envelopes', {
      method: 'POST',
      token: srv1.adminKey,
      body: {
        templateId: tpl.data.template.id,
        title: 'Persisted Deal #1',
        autoSend: true,
        variables: { advisor: 'Dr. Rivera' },
        signers: [{ name: 'Dr. Rivera', email: 'rivera@example.com', role: 'signer_1' }]
      }
    });
    assert.equal(env.status, 201);
    const envId = env.data.envelope.id;

    const signed = await apiJson(srv1.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: env.data.portalLinks[0].token,
      body: { consentAccepted: true, signature: { mode: 'typed', text: 'Dr. Rivera' } }
    });
    assert.equal(signed.status, 200);
    const cert = signed.data.certificate;

    const rotated = await apiJson(srv1.baseUrl, '/api/keys/rotate', {
      method: 'POST',
      token: srv1.adminKey
    });
    assert.equal(rotated.status, 201);
    const rotatedKeyId = rotated.data.activeKey.keyId;

    await srv1.close();
    srv1 = null;
    assert.equal(fs.existsSync(dataFile), true);

    // Start second instance pointing to the exact same atomic state file
    srv2 = await startTestServer({ dataFile, seedDemo: true });

    const tpls = await apiJson(srv2.baseUrl, '/api/templates', { token: srv2.adminKey });
    assert.ok(tpls.data.templates.some((t) => t.id === tpl.data.template.id));

    const reloadedEnv = await apiJson(srv2.baseUrl, `/api/envelopes/${envId}`, { token: srv2.adminKey });
    assert.equal(reloadedEnv.status, 200);
    assert.equal(reloadedEnv.data.envelope.status, 'completed');
    assert.equal(reloadedEnv.data.envelope.certificate.payload.certificateId, cert.payload.certificateId);

    const verifyCert = await apiJson(srv2.baseUrl, '/api/certificates/verify', {
      method: 'POST',
      body: { certificate: cert }
    });
    assert.equal(verifyCert.status, 200);
    assert.equal(verifyCert.data.valid, true);
    assert.equal(verifyCert.data.keyStatus, 'retired');

    const keysAfter = await apiJson(srv2.baseUrl, '/api/keys', { token: srv2.adminKey });
    assert.ok(keysAfter.data.keys.some((k) => k.keyId === rotatedKeyId && k.status === 'active'));

    const auditAfter = await apiJson(srv2.baseUrl, '/api/audit/verify', { token: srv2.adminKey });
    assert.equal(auditAfter.status, 200);
    assert.equal(auditAfter.data.valid, true);
  } finally {
    if (srv1) await srv1.close();
    if (srv2) await srv2.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =========================================================================
// 24. Official Zero-Dependency SDK & Express Middlewares
// =========================================================================
test('24. Official SignVaultClient SDK, webhookVerifierMiddleware & requireExecutedEnvelopeMiddleware', async () => {
  const srv = await startTestServer();
  try {
    const client = new SignVaultClient({ baseUrl: srv.baseUrl, apiKey: srv.adminKey });

    // End-to-end SignVaultClient calls
    const health = await client.health();
    assert.equal(health.status, 'ok');

    const overview = await client.overview();
    assert.equal(overview.auditStatus.valid, true);
    assert.ok(overview.analytics.counts.total >= 2);

    const created = await client.createEnvelope({
      title: 'SDK End-to-End Agreement',
      body: '# SDK Contract\nClient: {{client}}',
      variables: { client: 'SdkCorp' },
      signers: [{ name: 'SDK Signer', email: 'sdk@example.com', role: 'signer_1' }]
    });
    assert.equal(created.envelope.status, 'draft');
    const envId = created.envelope.id;
    const signerId = created.envelope.signers[0].id;

    const sent = await client.sendEnvelope(envId);
    assert.equal(sent.envelope.status, 'sent');

    const portalLink = await client.issuePortalLink(envId, signerId, { ttlSeconds: 3600 });
    assert.ok(portalLink.token && portalLink.jti);

    // Offline verification via SDK client against seeded completed envelope
    const seededCert = await client.getCertificate('env_demo_nda_01');
    const offlineCheck = await client.verifyCertificateOffline(seededCert.certificate);
    assert.equal(offlineCheck.valid, true);
    assert.equal(offlineCheck.envelopeId, 'env_demo_nda_01');

    // SDK exports
    const csvBuf = await client.exportEnvelopesCsv();
    assert.equal(csvBuf[0], 0xef);
    assert.equal(csvBuf[1], 0xbb);
    assert.equal(csvBuf[2], 0xbf);
    const forensic = await client.exportForensicBundle();
    assert.equal(forensic.product, 'SignVault');

    // Test webhookVerifierMiddleware (valid passes, invalid returns 401)
    const hookSecret = 'whsec_middleware_primary_2026';
    const whMiddleware = webhookVerifierMiddleware({ secret: hookSecret, toleranceSeconds: 300 });
    const rawPayload = JSON.stringify({ id: 'evt_1', type: 'envelope.completed', data: { envelopeId: envId } });
    const validSig = signWebhookPayload(rawPayload, hookSecret);

    let nextCalled = false;
    const validReq = {
      rawBody: rawPayload,
      headers: {
        'x-signvault-signature': validSig,
        'x-signvault-event': 'envelope.completed',
        'x-signvault-delivery': 'dlv_1'
      }
    };
    const validMock = createMockExpressRes();
    whMiddleware(validReq, validMock.res, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(validReq.signvaultWebhook.verified, true);

    let badNextCalled = false;
    const badReq = {
      rawBody: rawPayload,
      headers: { 'x-signvault-signature': 't=1700000000,v1=deadbeef' }
    };
    const badMock = createMockExpressRes();
    whMiddleware(badReq, badMock.res, () => {
      badNextCalled = true;
    });
    assert.equal(badNextCalled, false);
    assert.equal(badMock.state.statusCode, 401);
    assert.equal(badMock.state.jsonPayload.code, 'INVALID_WEBHOOK_SIGNATURE');

    // Test requireExecutedEnvelopeMiddleware (pending blocked with 403 ENVELOPE_NOT_EXECUTED)
    const execGuard = requireExecutedEnvelopeMiddleware({
      client,
      getEnvelopeId: (req) => req.headers['x-signvault-envelope-id'],
      verifyOffline: true
    });

    let pendingNext = false;
    const pendingMock = createMockExpressRes();
    await execGuard(
      { headers: { 'x-signvault-envelope-id': envId } },
      pendingMock.res,
      () => {
        pendingNext = true;
      }
    );
    assert.equal(pendingNext, false);
    assert.equal(pendingMock.state.statusCode, 403);
    assert.equal(pendingMock.state.jsonPayload.code, 'ENVELOPE_NOT_EXECUTED');

    // Complete the envelope via portal, then verify middleware passes with offline Ed25519 check
    const signed = await apiJson(srv.baseUrl, '/api/portal/sign', {
      method: 'POST',
      portalToken: portalLink.token,
      body: { consentAccepted: true, signature: { mode: 'typed', text: 'SDK Signer' } }
    });
    assert.equal(signed.status, 200);
    assert.equal(signed.data.completed, true);

    let completedNext = false;
    const completedReq = { headers: { 'x-signvault-envelope-id': envId } };
    const completedMock = createMockExpressRes();
    await execGuard(completedReq, completedMock.res, () => {
      completedNext = true;
    });
    assert.equal(completedNext, true);
    assert.equal(completedReq.signvaultEnvelope.id, envId);
    assert.equal(completedReq.signvaultEnvelope.status, 'completed');
  } finally {
    await srv.close();
  }
});

// =========================================================================
// 25. Official CLI, Live SSE Stream & Static UI Assets Delivery
// =========================================================================
test('25. Official CLI commands, live SSE event stream & static Studio/Portal assets delivery', async () => {
  const srv = await startTestServer();
  try {
    // 1. Official CLI commands via execFile
    const cliHealth = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'health', '--url', srv.baseUrl, '--key', srv.adminKey, '--json'],
      { timeout: 10000 }
    );
    const healthJson = JSON.parse(cliHealth.stdout);
    assert.equal(healthJson.status, 'ok');
    assert.equal(healthJson.service, 'SignVault');

    const cliOverview = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'overview', '--url', srv.baseUrl, '--key', srv.adminKey, '--json'],
      { timeout: 10000 }
    );
    const overviewJson = JSON.parse(cliOverview.stdout);
    assert.equal(overviewJson.auditStatus.valid, true);
    assert.ok(overviewJson.analytics.counts.completed >= 1);

    const cliAudit = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'audit-verify', '--url', srv.baseUrl, '--key', srv.adminKey, '--json'],
      { timeout: 10000 }
    );
    const auditJson = JSON.parse(cliAudit.stdout);
    assert.equal(auditJson.valid, true);

    const cliVerifyCert = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'verify-cert', 'env_demo_nda_01', '--url', srv.baseUrl, '--key', srv.adminKey, '--json'],
      { timeout: 10000 }
    );
    const certJson = JSON.parse(cliVerifyCert.stdout);
    assert.equal(certJson.valid, true);
    assert.equal(certJson.envelopeId, 'env_demo_nda_01');

    // 2. Live SSE Stream (/api/stream) delivers connected + live envelope.created frame
    const sseResult = await new Promise((resolve, reject) => {
      let buffer = '';
      let triggered = false;
      const timer = setTimeout(() => {
        req.destroy();
        reject(new Error(`SSE timeout. Buffer so far: ${buffer}`));
      }, 6000);

      const req = http.get(
        `${srv.baseUrl}/api/stream`,
        { headers: { Authorization: `Bearer ${srv.adminKey}`, Accept: 'text/event-stream' } },
        (res) => {
          assert.equal(res.statusCode, 200);
          assert.ok(String(res.headers['content-type'] || '').includes('text/event-stream'));

          res.setEncoding('utf8');
          res.on('data', (chunk) => {
            buffer += chunk;
            if (!triggered && buffer.includes('event: connected')) {
              triggered = true;
              apiJson(srv.baseUrl, '/api/envelopes', {
                method: 'POST',
                token: srv.adminKey,
                body: {
                  title: 'SSE Live Broadcast Envelope',
                  body: '# Live SSE Check',
                  signers: [{ name: 'Stream Watcher', email: 'sse@example.com' }]
                }
              }).catch((err) => {
                clearTimeout(timer);
                req.destroy();
                reject(err);
              });
            }
            if (buffer.includes('event: envelope.created') && buffer.includes('SSE Live Broadcast Envelope')) {
              clearTimeout(timer);
              req.destroy();
              resolve(buffer);
            }
          });
          res.on('error', (err) => {
            clearTimeout(timer);
            reject(err);
          });
        }
      );
      req.on('error', (err) => {
        // Ignore expected ECONNRESET after we explicitly destroy req on success
        if (!buffer.includes('SSE Live Broadcast Envelope')) {
          clearTimeout(timer);
          reject(err);
        }
      });
    });
    assert.ok(sseResult.includes('event: connected'));
    assert.ok(sseResult.includes('event: envelope.created'));
    assert.ok(sseResult.includes('SSE Live Broadcast Envelope'));

    // 3. Static Studio & Signer Portal Assets Delivery
    const assetChecks = [
      { path: '/', mime: 'text/html' },
      { path: '/portal', mime: 'text/html' },
      { path: '/styles.css', mime: 'text/css' },
      { path: '/app.js', mime: 'application/javascript' },
      { path: '/portal.js', mime: 'application/javascript' }
    ];
    for (const asset of assetChecks) {
      const res = await apiRaw(srv.baseUrl, asset.path);
      assert.equal(res.status, 200, `Expected 200 OK for ${asset.path}`);
      assert.ok(
        String(res.headers.get('content-type') || '').includes(asset.mime),
        `Expected content-type ${asset.mime} for ${asset.path}, got ${res.headers.get('content-type')}`
      );
      assert.ok(res.buffer.length > 0, `Expected non-empty body for ${asset.path}`);
    }
  } finally {
    await srv.close();
  }
});
