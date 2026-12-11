import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createApp } from '../src/server.js';
import { createAuditEntry, verifyAuditChain } from '../src/audit-chain.js';
import { evaluatePolicies } from '../src/policy-engine.js';
import { AgentGateClient, verifyWebhookSignature, signWebhookPayload } from '../sdk/index.js';

describe('AgentGate Core — Policy Engine', () => {
  it('evaluates rules by descending priority and returns matching decision', () => {
    const policies = [
      {
        id: 'pol_low',
        name: 'Allow small refunds',
        enabled: true,
        priority: 50,
        decision: 'AUTO_APPROVE',
        conditions: [{ field: 'payload.amount', op: 'lte', value: 100 }]
      },
      {
        id: 'pol_high',
        name: 'Block huge refunds',
        enabled: true,
        priority: 100,
        decision: 'AUTO_REJECT',
        conditions: [{ field: 'payload.amount', op: 'gt', value: 5000 }]
      }
    ];

    const small = evaluatePolicies({ tool_name: 'refund', payload: { amount: 50 } }, policies);
    assert.equal(small.decision, 'AUTO_APPROVE');
    assert.equal(small.matched_policy_id, 'pol_low');

    const huge = evaluatePolicies({ tool_name: 'refund', payload: { amount: 9000 } }, policies);
    assert.equal(huge.decision, 'AUTO_REJECT');
    assert.equal(huge.matched_policy_id, 'pol_high');

    const mid = evaluatePolicies({ tool_name: 'refund', payload: { amount: 500 } }, policies);
    assert.equal(mid.decision, 'REQUIRE_APPROVAL');
    assert.equal(mid.matched_policy_id, null);
  });
});

describe('AgentGate Core — Tamper-Evident Audit Chain', () => {
  it('verifies intact chain and detects payload tampering', () => {
    const chain = [];
    chain.push(createAuditEntry(chain, { event_type: 'INIT', actor: 'sys', target_id: 'ws_1', details: { v: 1 } }));
    chain.push(createAuditEntry(chain, { event_type: 'ACTION_SUBMITTED', actor: 'bot', target_id: 'act_1', details: { amount: 250 } }));
    chain.push(createAuditEntry(chain, { event_type: 'ACTION_APPROVED', actor: 'alice', target_id: 'act_1', details: { note: 'ok' } }));

    const ok = verifyAuditChain(chain);
    assert.equal(ok.valid, true);
    assert.equal(ok.total_entries, 3);

    // Tamper with middle entry
    chain[1].details.amount = 99999;
    const tampered = verifyAuditChain(chain);
    assert.equal(tampered.valid, false);
    assert.equal(tampered.broken_at_index, 1);
  });
});

describe('AgentGate Core — Webhook HMAC-SHA256 Signing', () => {
  it('signs and verifies payload with timing-safe comparison', () => {
    const payload = JSON.stringify({ event: 'action.approved', id: 'act_123' });
    const ts = '1733300000';
    const secret = 'whsec_test_secret_123';
    const sig = signWebhookPayload(payload, secret, ts);

    assert.equal(verifyWebhookSignature(payload, sig, ts, secret), true);
    assert.equal(verifyWebhookSignature(payload, sig, ts, 'wrong_secret'), false);
    assert.equal(verifyWebhookSignature(payload + ' ', sig, ts, secret), false);
  });
});

describe('AgentGate HTTP API & SDK End-to-End', () => {
  const API_KEY = 'ag_test_key_0123456789';
  const WEBHOOK_SECRET = 'whsec_e2e_secret';
  let server;
  let baseUrl;
  let client;
  let webhookServer;
  let webhookUrl;
  const receivedWebhooks = [];

  before(async () => {
    // Local webhook receiver
    webhookServer = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        receivedWebhooks.push({
          rawBody,
          body: JSON.parse(rawBody),
          signature: req.headers['x-agentgate-signature'],
          timestamp: req.headers['x-agentgate-timestamp']
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ received: true }));
      });
    });
    await new Promise((resolve) => webhookServer.listen(0, '127.0.0.1', resolve));
    const whAddr = webhookServer.address();
    webhookUrl = `http://127.0.0.1:${whAddr.port}/hook`;

    // AgentGate server (in-memory store, no disk mutation)
    const app = createApp({
      dataDir: null,
      apiKey: API_KEY,
      webhookSecret: WEBHOOK_SECRET,
      seedDemo: true
    });
    server = app.server;
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
    client = new AgentGateClient({ baseUrl, apiKey: API_KEY });
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => webhookServer.close(resolve));
  });

  it('serves /api/health and static Dashboard HTML', async () => {
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.status, 'ok');

    const uiRes = await fetch(`${baseUrl}/`);
    assert.equal(uiRes.status, 200);
    const html = await uiRes.text();
    assert.match(html, /AgentGate/);
  });

  it('rejects unauthorized requests to /api/v1/*', async () => {
    const res = await fetch(`${baseUrl}/api/v1/actions`);
    assert.equal(res.status, 401);
  });

  it('submits action, approves it, delivers signed webhook, and prevents double-decision (409)', async () => {
    const action = await client.submitAction({
      agent_id: 'billing-agent',
      tool_name: 'stripe_refund',
      summary: 'Refund $450 for duplicate charge',
      risk_level: 'high',
      payload: { amount: 450, currency: 'USD', customer: 'cus_999' },
      callback_url: webhookUrl
    });

    assert.equal(action.status, 'PENDING_REVIEW');
    assert.ok(action.id);

    const approval = await client.approveAction(action.id, {
      reviewer: 'finance-lead',
      note: 'Verified duplicate invoice'
    });
    assert.equal(approval.action.status, 'APPROVED');
    assert.equal(approval.webhook.ok, true);

    // Verify signed webhook received
    assert.equal(receivedWebhooks.length, 1);
    const wh = receivedWebhooks[0];
    assert.equal(wh.body.event, 'action.approved');
    assert.equal(verifyWebhookSignature(wh.rawBody, wh.signature, wh.timestamp, WEBHOOK_SECRET), true);

    // Double decision must fail with 409
    await assert.rejects(
      () => client.rejectAction(action.id, { reviewer: 'finance-lead' }),
      (err) => err.status === 409 && err.code === 'ALREADY_DECIDED'
    );
  });

  it('SDK guard() waits for human approval and executes callback only when approved', async () => {
    let executed = false;
    const guardPromise = client.guard(
      {
        agent_id: 'crm-agent',
        tool_name: 'bulk_delete_contacts',
        summary: 'Delete 120 inactive leads',
        payload: { count: 120 }
      },
      async (approvedAction) => {
        executed = true;
        return { deleted: approvedAction.payload.count };
      },
      { pollIntervalMs: 50, timeoutMs: 5000 }
    );

    // Wait briefly, find the pending action, and approve it
    await new Promise((r) => setTimeout(r, 120));
    const pending = await client.listActions({ status: 'PENDING_REVIEW', agent_id: 'crm-agent' });
    assert.ok(pending.length >= 1);
    await client.approveAction(pending[0].id, { reviewer: 'ops-admin', note: 'Approved via test' });

    const outcome = await guardPromise;
    assert.equal(outcome.allowed, true);
    assert.equal(executed, true);
    assert.deepEqual(outcome.result, { deleted: 120 });
  });

  it('maintains valid SHA-256 audit chain across all API operations', async () => {
    const verify = await client.verifyAuditChain();
    assert.equal(verify.valid, true);
    assert.ok(verify.total_entries >= 5);
  });
});
