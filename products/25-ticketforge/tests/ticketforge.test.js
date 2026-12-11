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

const { createApp } = require('../src/server');
const { elapsedBusinessMinutes, addBusinessMinutes } = require('../src/sla-engine');
const { verifyAuditChain } = require('../src/security');
const { renderTemplate } = require('../src/macro-engine');
const {
  TicketForgeClient,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  ticketForgeWidgetMiddleware
} = require('../sdk/index');

async function startTestServer(extraOpts = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ticketforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const app = createApp({ dataFile, allowLocalhostWebhooks: true, ...extraOpts });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const port = app.server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const creds = app.state.meta.demoCredentials;
  return { app, baseUrl, creds, tmpDir, dataFile };
}

async function cleanupServer(ctx) {
  await ctx.app.close();
  fs.rmSync(ctx.tmpDir, { recursive: true, force: true });
}

test('1. Business-hours SLA math skips weekends, after-hours, holidays & US DST spring-forward cleanly', () => {
  const schedule = {
    mode: 'business_hours',
    timeZone: 'America/New_York',
    holidays: ['2026-03-09'],
    days: {
      1: [{ start: '09:00', end: '17:00' }],
      2: [{ start: '09:00', end: '17:00' }],
      3: [{ start: '09:00', end: '17:00' }],
      4: [{ start: '09:00', end: '17:00' }],
      5: [{ start: '09:00', end: '17:00' }]
    }
  };
  // Friday 2026-03-06 16:30 EST (-05:00 = 21:30Z). US DST spring-forward happens Sun 2026-03-08 02:00.
  // Mon 2026-03-09 is a holiday! So +60 business minutes = 30m Fri (16:30-17:00) + 30m Tue 2026-03-10 (09:00-09:30 EDT = 13:30Z).
  const startIso = '2026-03-06T21:30:00.000Z';
  const dueIso = addBusinessMinutes(startIso, 60, schedule);
  assert.equal(dueIso, '2026-03-10T13:30:00.000Z');

  const elapsed = elapsedBusinessMinutes(startIso, dueIso, schedule);
  assert.equal(elapsed, 60);
});

test('2. Health, Bootstrap & Seeded Workspace Integrity', async () => {
  const ctx = await startTestServer();
  try {
    const health = await fetch(`${ctx.baseUrl}/api/health`).then((r) => r.json());
    assert.equal(health.ok, true);
    assert.equal(health.service, 'TicketForge');
    assert.equal(health.tickets, 4);

    const boot = await fetch(`${ctx.baseUrl}/api/bootstrap`).then((r) => r.json());
    assert.equal(boot.workspace.slug, 'acme-support');
    assert.ok(boot.demoCredentials.adminKey.startsWith('tf_adm_'));
  } finally {
    await cleanupServer(ctx);
  }
});

test('3. Auto-Triage AST assigns Enterprise Outage -> Urgent + Enterprise Queue + Least Busy + 24/7 SLA', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    const res = await client.createTicket({
      subject: 'Urgent production 503 outage in checkout',
      body: 'API returning 503 errors',
      customerEmail: 'vp@megacorp.io',
      customerName: 'Samira Lee',
      customerCompany: 'MegaCorp',
      customerTier: 'enterprise'
    });
    assert.equal(res.ticket.priority, 'urgent');
    assert.equal(res.ticket.queue, 'enterprise');
    assert.equal(res.ticket.slaPolicyId, 'sla_ent_24x7');
    assert.ok(res.ticket.assigneeId, 'Should auto-assign agent via least_busy');
    assert.ok(res.ticket.tags.includes('enterprise-p0'));
    assert.equal(res.ticket.sla.frtTargetMinutes, 15);
  } finally {
    await cleanupServer(ctx);
  }
});

test('4. Triage Dry-Run Simulator does not mutate state & ReDoS guard rejects nested quantifiers', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    const beforeRules = await client.request('GET', '/api/triage-rules');
    const entBefore = beforeRules.triageRules.find((r) => r.id === 'rule_ent_outage').hitCount;

    const sim = await client.simulateTriage({
      subject: 'Production 503 outage',
      customerTier: 'enterprise',
      customerEmail: 'ops@acme.com'
    });
    assert.equal(sim.result.priority, 'urgent');
    assert.equal(sim.matchedRules[0].id, 'rule_ent_outage');

    const afterRules = await client.request('GET', '/api/triage-rules');
    const entAfter = afterRules.triageRules.find((r) => r.id === 'rule_ent_outage').hitCount;
    assert.equal(entAfter, entBefore, 'Dry-run must not increment hitCount');

    // ReDoS rejection
    const badRes = await fetch(`${ctx.baseUrl}/api/triage-rules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': ctx.creds.adminKey },
      body: JSON.stringify({
        name: 'Evil ReDoS Rule',
        conditions: [{ field: 'subject', operator: 'regex', value: '(a+)+' }],
        actions: { setPriority: 'urgent' }
      })
    });
    assert.equal(badRes.status, 400);
    const badJson = await badRes.json();
    assert.equal(badJson.code, 'REDOS_REJECTED');
  } finally {
    await cleanupServer(ctx);
  }
});

test('5. Idempotency Deduplication & Email Thread Matching (In-Reply-To & Subject Token [#TF-xxxx])', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    const first = await client.createTicket({
      subject: 'Cannot export CSV reports',
      body: 'Getting empty file',
      customerEmail: 'ana@studio.io',
      idempotencyKey: 'idem-csv-001',
      emailMessageId: '<eml-100@studio.io>'
    });
    assert.equal(first.deduplicated, false);

    // Same idempotencyKey returns existing ticket
    const dup = await client.createTicket({
      subject: 'Cannot export CSV reports',
      body: 'Getting empty file',
      customerEmail: 'ana@studio.io',
      idempotencyKey: 'idem-csv-001'
    });
    assert.equal(dup.deduplicated, true);
    assert.equal(dup.ticket.id, first.ticket.id);

    // Reply via In-Reply-To threads onto existing ticket
    const reply1 = await client.createTicket({
      subject: 'Re: Cannot export CSV reports',
      body: 'Attached screenshot of the issue',
      customerEmail: 'ana@studio.io',
      inReplyTo: '<eml-100@studio.io>'
    });
    assert.equal(reply1.threaded, true);
    assert.equal(reply1.ticket.id, first.ticket.id);

    // Reply via subject token [#TF-xxxx] threads onto existing ticket
    const reply2 = await client.createTicket({
      subject: `Re: [${first.ticket.number}] Follow-up`,
      body: 'Any updates?',
      customerEmail: 'ana@studio.io'
    });
    assert.equal(reply2.threaded, true);
    assert.equal(reply2.ticket.id, first.ticket.id);
    assert.equal(reply2.ticket.messages.length, 3);
  } finally {
    await cleanupServer(ctx);
  }
});

test('6. Internal Whisper Notes do NOT satisfy FRT SLA; Public Agent Reply records FRT accurately', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    const createdAt = '2026-06-01T10:00:00.000Z';
    const { ticket } = await client.createTicket({
      subject: 'Enterprise SLA check',
      body: 'Checking response clock',
      customerEmail: 'vip@corp.io',
      customerTier: 'enterprise',
      priority: 'urgent',
      createdAt
    });
    assert.equal(ticket.sla.firstResponseAt, null);

    // Post internal whisper note 5 minutes later -> FRT MUST remain null
    const whisper = await client.replyTicket(ticket.id, {
      visibility: 'internal',
      body: 'Internal check: pulling logs from eu-west',
      at: '2026-06-01T10:05:00.000Z'
    });
    assert.equal(whisper.ticket.sla.firstResponseAt, null);

    // Post public reply 10 minutes after creation (target is 15m) -> FRT MET!
    const pub = await client.replyTicket(ticket.id, {
      visibility: 'public',
      body: 'Hi! We are looking into this now.',
      at: '2026-06-01T10:10:00.000Z'
    });
    assert.equal(pub.ticket.sla.firstResponseAt, '2026-06-01T10:10:00.000Z');
    assert.equal(pub.ticket.sla.firstResponseBusinessMinutes, 10);
    assert.equal(pub.ticket.sla.frtMet, true);
    assert.equal(pub.ticket.sla.frtStatus, 'met');
  } finally {
    await cleanupServer(ctx);
  }
});

test('7. SLA Clock Pause in pending/on_hold protects against customer wait-time false breaches', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    // Enterprise Urgent 24/7 -> Resolution target = 120m
    const { ticket } = await client.createTicket({
      subject: 'Pause SLA test',
      body: 'Waiting for customer logs',
      customerEmail: 'pause@corp.io',
      customerTier: 'enterprise',
      priority: 'urgent',
      createdAt: '2026-06-01T10:00:00.000Z'
    });

    // At 10:30 (30m elapsed) move to pending -> clock pauses
    await client.updateTicket(ticket.id, { status: 'pending', at: '2026-06-01T10:30:00.000Z' });

    // Customer waits 10 HOURS (600m) then replies/reopens at 20:30
    await client.updateTicket(ticket.id, { status: 'open', at: '2026-06-01T20:30:00.000Z' });

    // Agent solves 40 minutes later at 21:10 -> Net active time = 30m + 40m = 70m (<= 120m target => MET!)
    const solved = await client.updateTicket(ticket.id, { status: 'solved', at: '2026-06-01T21:10:00.000Z' });
    assert.equal(solved.ticket.sla.pausedBusinessMinutes, 600);
    assert.equal(solved.ticket.sla.resolutionBusinessMinutes, 70);
    assert.equal(solved.ticket.sla.resolutionMet, true);
    assert.equal(solved.ticket.sla.resolutionStatus, 'met');
  } finally {
    await cleanupServer(ctx);
  }
});

test('8. SLA Tick Sweep detects warning & breach idempotently without duplicate alert spam', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    const { ticket } = await client.createTicket({
      subject: 'Unanswered enterprise ticket',
      body: 'Needs fast reply',
      customerEmail: 'alert@corp.io',
      customerTier: 'enterprise',
      priority: 'urgent', // FRT 15m, warn 80% = 12m
      createdAt: '2026-06-02T10:00:00.000Z'
    });

    // At +13m -> FRT warning fires once
    const tick1 = await client.runSlaTick('2026-06-02T10:13:00.000Z');
    assert.ok(tick1.triggeredEvents.some((e) => e.ticketId === ticket.id && e.type === 'sla.warning' && e.metric === 'frt'));

    // Repeating at +14m -> idempotent, no duplicate warning
    const tick2 = await client.runSlaTick('2026-06-02T10:14:00.000Z');
    assert.ok(!tick2.triggeredEvents.some((e) => e.ticketId === ticket.id && e.type === 'sla.warning'));

    // At +20m -> FRT breach fires once
    const tick3 = await client.runSlaTick('2026-06-02T10:20:00.000Z');
    assert.ok(tick3.triggeredEvents.some((e) => e.ticketId === ticket.id && e.type === 'sla.breached' && e.metric === 'frt'));
  } finally {
    await cleanupServer(ctx);
  }
});

test('9. Real-Time Agent Collision Presence Locks & Mid-Air 409 REPLY_COLLISION Guard', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    const tId = 'tkt_seed_4';

    // Agent 1 (Maya) views ticket -> no collision
    const p1 = await client.heartbeatPresence(tId, { agentId: 'agt_maya', agentName: 'Maya Chen', mode: 'viewing' });
    assert.equal(p1.collisionWarning, false);

    // Agent 2 (Liam) starts typing -> sees Maya -> collisionWarning = true
    const p2 = await client.heartbeatPresence(tId, { agentId: 'agt_liam', agentName: 'Liam Patel', mode: 'typing' });
    assert.equal(p2.collisionWarning, true);
    assert.equal(p2.activeViewers[0].agentId, 'agt_maya');

    // Maya heartbeats again -> sees Liam typing -> typingCollision = true
    const p3 = await client.heartbeatPresence(tId, { agentId: 'agt_maya', agentName: 'Maya Chen', mode: 'viewing' });
    assert.equal(p3.typingCollision, true);

    // Mid-air reply collision guard: both read count=1; Liam replies first, Maya's stale reply gets 409 REPLY_COLLISION
    const initial = await client.getTicket(tId);
    const staleCount = initial.ticket.messages.length;
    await client.replyTicket(tId, { body: 'Liam got this!', expectedMessageCount: staleCount });

    await assert.rejects(
      () => client.replyTicket(tId, { body: 'Maya conflicting answer!', expectedMessageCount: staleCount }),
      (err) => err.statusCode === 409 && err.code === 'REPLY_COLLISION'
    );
  } finally {
    await cleanupServer(ctx);
  }
});

test('10. Zero-Leakage Customer Portal strips internal whisper notes, internal summaries & SLA internals', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    // tkt_seed_1 has an internal whisper note: "DO NOT share internal cost rate or cluster node IP"
    const link = await client.issuePortalLink({ ticketId: 'tkt_seed_1' });

    const session = await fetch(`${ctx.baseUrl}/api/portal/session`, {
      headers: { 'X-Portal-Token': link.token }
    }).then((r) => r.json());

    assert.equal(session.unlocked, true);
    assert.equal(session.tickets.length, 1);
    const serialized = JSON.stringify(session);
    assert.ok(!serialized.includes('INTERNAL WHISPER'), 'Internal whisper note leaked!');
    assert.ok(!serialized.includes('cluster node IP'), 'Internal secret leaked!');
    assert.ok(!serialized.includes('internalNotesSummary'), 'Internal summary field leaked!');
    assert.ok(!serialized.includes('VIP $48k ARR'), 'Internal ARR summary leaked!');
    assert.equal(session.tickets[0].messages.length, 1, 'Only public customer message should be visible');
  } finally {
    await cleanupServer(ctx);
  }
});

test('11. Portal Salted Scrypt PIN Gate, Customer Reply, CSAT Submission & Instant JTI Revocation', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    // Enable portal PIN
    await client.request('PATCH', '/api/workspace/portal-pin', { enabled: true, pin: '7391' });

    const link = await client.issuePortalLink({ customerEmail: 'marcus@kestrel.de' });

    // Without PIN -> pinRequired=true, unlocked=false, no tickets exposed
    const locked = await fetch(`${ctx.baseUrl}/api/portal/session`, {
      headers: { 'X-Portal-Token': link.token }
    }).then((r) => r.json());
    assert.equal(locked.pinRequired, true);
    assert.equal(locked.unlocked, false);
    assert.equal(locked.tickets, undefined);

    // Wrong PIN -> 403 INVALID_PIN
    const badPin = await fetch(`${ctx.baseUrl}/api/portal/session`, {
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '0000' }
    });
    assert.equal(badPin.status, 403);

    // Correct PIN -> unlocked
    const unlocked = await fetch(`${ctx.baseUrl}/api/portal/session`, {
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '7391' }
    }).then((r) => r.json());
    assert.equal(unlocked.unlocked, true);
    assert.equal(unlocked.tickets[0].id, 'tkt_seed_2');

    // Customer replies via portal -> automatically reopens pending ticket to 'open'
    const replyRes = await fetch(`${ctx.baseUrl}/api/portal/tickets/tkt_seed_2/reply`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Portal-Token': link.token, 'X-Portal-Pin': '7391' },
      body: JSON.stringify({ body: 'Confirmed: Friedrichstrasse 100, Berlin.' })
    }).then((r) => r.json());
    assert.equal(replyRes.ticket.status, 'open');

    // Customer submits 5-star CSAT
    const csatRes = await fetch(`${ctx.baseUrl}/api/portal/tickets/tkt_seed_2/csat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Portal-Token': link.token },
      body: JSON.stringify({ rating: 5, comment: 'Fast invoice update!' })
    }).then((r) => r.json());
    assert.equal(csatRes.csat.rating, 5);

    // Instant JTI revocation -> 401 TOKEN_REVOKED
    await client.revokePortalLink(link.jti);
    const revoked = await fetch(`${ctx.baseUrl}/api/portal/session`, {
      headers: { 'X-Portal-Token': link.token, 'X-Portal-Pin': '7391' }
    });
    assert.equal(revoked.status, 401);
    const revBody = await revoked.json();
    assert.equal(revBody.code, 'TOKEN_REVOKED');
  } finally {
    await cleanupServer(ctx);
  }
});

test('12. Zero-Eval Macro Studio renders {{var|fallback}}, blocks prototype pollution & executes multi-actions', async () => {
  const ctx = await startTestServer();
  try {
    // Prototype pollution check on template engine
    const safeOut = renderTemplate('Hello {{customer.name|Guest}} {{__proto__.polluted|SAFE}} {{constructor.name|BLOCKED}}', {
      customer: { name: '' }
    });
    assert.equal(safeOut, 'Hello Guest SAFE BLOCKED');

    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    const res = await client.applyMacro('tkt_seed_4', 'mac_ack_investigate', 'agt_liam');
    assert.equal(res.ticket.status, 'pending');
    assert.ok(res.ticket.tags.includes('awaiting-logs'));
    assert.ok(res.message.body.includes('Devon Brooks'));
    assert.ok(res.message.body.includes('TF-1004'));
    assert.ok(res.message.body.includes('Liam Patel'));
    assert.ok(res.macroUsageCount >= 15);
  } finally {
    await cleanupServer(ctx);
  }
});

test('13. Knowledge Base Self-Service Deflection Search & Counter Tracking', async () => {
  const ctx = await startTestServer();
  try {
    const pubClient = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.publicKey });
    const search = await pubClient.searchKb('saml okta sso');
    assert.ok(search.results.length >= 1);
    assert.equal(search.results[0].id, 'kb_sso_setup');

    const deflect = await pubClient.request('POST', '/api/public/kb/kb_sso_setup/deflect', { helpful: true });
    assert.equal(deflect.ok, true);
    assert.equal(deflect.deflectedCount, 20);
  } finally {
    await cleanupServer(ctx);
  }
});

test('14. Atomic Ticket Merge transfers messages chronologically, merges tags/CCs & closes secondary', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    const a = await client.createTicket({
      subject: 'Primary billing thread',
      body: 'First email about Q1 invoice',
      customerEmail: 'cfo@alpha.io',
      tags: ['q1']
    });
    const b = await client.createTicket({
      subject: 'Duplicate billing follow-up',
      body: 'Second email from teammate',
      customerEmail: 'ap@alpha.io',
      tags: ['urgent-ap']
    });

    const merged = await client.mergeTickets(a.ticket.id, b.ticket.id);
    assert.equal(merged.ok, true);
    assert.equal(merged.secondaryTicket.status, 'closed');
    assert.equal(merged.secondaryTicket.mergedIntoTicketId, a.ticket.id);
    assert.ok(merged.primaryTicket.tags.includes('q1'));
    assert.ok(merged.primaryTicket.tags.includes('urgent-ap'));
    assert.ok(merged.primaryTicket.tags.includes('merged'));
    assert.ok(merged.primaryTicket.cc.includes('ap@alpha.io'));
    assert.ok(merged.primaryTicket.messages.some((m) => m.body.includes('Second email from teammate')));

    // Closed secondary rejects further replies with 409 TICKET_CLOSED
    await assert.rejects(
      () => client.replyTicket(b.ticket.id, { body: 'Late reply' }),
      (err) => err.statusCode === 409 && err.code === 'TICKET_CLOSED'
    );
  } finally {
    await cleanupServer(ctx);
  }
});

test('15. Bulk Ticket Operations update multiple tickets atomically', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    const bulk = await client.request('POST', '/api/tickets/bulk', {
      ticketIds: ['tkt_seed_1', 'tkt_seed_4'],
      patch: { queue: 'escalation', tags: ['bulk-reviewed'] }
    });
    assert.equal(bulk.updatedCount, 2);
    const t4 = await client.getTicket('tkt_seed_4');
    assert.equal(t4.ticket.queue, 'escalation');
    assert.ok(t4.ticket.tags.includes('bulk-reviewed'));
  } finally {
    await cleanupServer(ctx);
  }
});

test('16. Scoped RBAC API Keys enforce Admin vs Agent vs Public vs Observer boundaries & Revocation', async () => {
  const ctx = await startTestServer();
  try {
    const obsClient = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.observerKey });
    const analytics = await obsClient.getAnalytics();
    assert.ok(analytics.totals.tickets >= 4);

    // Observer cannot create tickets (403)
    await assert.rejects(
      () => obsClient.createTicket({ subject: 'Nope', body: 'Blocked', customerEmail: 'x@y.com' }),
      (err) => err.statusCode === 403 && err.code === 'FORBIDDEN'
    );

    // Public key can submit widget ticket & search KB, but cannot read internal /api/tickets (403)
    const pubClient = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.publicKey });
    const pubCreated = await pubClient.request('POST', '/api/public/tickets', {
      subject: 'Widget help',
      body: 'Testing widget endpoint',
      customerEmail: 'widget@user.io'
    });
    assert.ok(pubCreated.ticket.number.startsWith('TF-'));
    assert.ok(pubCreated.portalUrl.includes('/portal?token='));
    await assert.rejects(() => pubClient.listTickets(), (err) => err.statusCode === 403);

    // Agent key cannot create API keys (403)
    const agtClient = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.agentKey });
    await assert.rejects(
      () => agtClient.request('POST', '/api/api-keys', { name: 'Rogue', role: 'admin' }),
      (err) => err.statusCode === 403
    );

    // Admin creates & revokes a new agent key
    const admClient = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    const issued = await admClient.request('POST', '/api/api-keys', { name: 'Temp Bot', role: 'agent' });
    assert.ok(issued.rawKey.startsWith('tf_agt_'));
    const tempClient = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: issued.rawKey });
    assert.ok((await tempClient.listTickets()).total >= 4);

    await admClient.request('POST', `/api/api-keys/${issued.apiKey.id}/revoke`, {});
    await assert.rejects(() => tempClient.listTickets(), (err) => err.statusCode === 401);
  } finally {
    await cleanupServer(ctx);
  }
});

test('17. SSRF Guard blocks AWS Metadata, Private IPv4 & IPv4-Mapped IPv6 webhook targets', async () => {
  const ctx = await startTestServer({ allowLocalhostWebhooks: false });
  try {
    const blockedUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://127.0.0.1:8080/hook',
      'http://10.0.0.5/internal',
      'http://192.168.1.1/admin',
      'http://[::ffff:127.0.0.1]/hook',
      'http://metadata.google.internal/computeMetadata/v1/'
    ];
    for (const url of blockedUrls) {
      const res = await fetch(`${ctx.baseUrl}/api/webhooks`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': ctx.creds.adminKey },
        body: JSON.stringify({ url })
      });
      assert.equal(res.status, 400, `Expected SSRF block for ${url}`);
      const json = await res.json();
      assert.equal(json.code, 'SSRF_BLOCKED');
    }
  } finally {
    await cleanupServer(ctx);
  }
});

test('18. Dual-Secret HMAC-SHA256 Signed Webhooks, Rotation, Middleware Verification & 1-Click Replay', async () => {
  const ctx = await startTestServer({ allowLocalhostWebhooks: true });
  const received = [];
  const sink = http.createServer((req, res) => {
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
  await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    const whRes = await client.request('POST', '/api/webhooks', {
      url: sinkUrl,
      format: 'json',
      events: ['ticket.created', 'ticket.reply']
    });
    const oldSecret = whRes.webhook.secret;

    // Rotate secret -> both new (v1) and old (v1_prev) should verify!
    const rot = await client.request('POST', `/api/webhooks/${whRes.webhook.id}/rotate-secret`, {});
    const newSecret = rot.secret;

    await client.createTicket({
      subject: 'Webhook trigger ticket',
      body: 'Testing dual-secret HMAC',
      customerEmail: 'wh@client.io'
    });

    assert.equal(received.length, 1);
    const sigHeader = received[0].headers['x-ticketforge-signature'];
    assert.ok(sigHeader.includes('v1='));
    assert.ok(sigHeader.includes('v1_prev='));

    const vNew = verifyWebhookSignature(received[0].rawBody, sigHeader, newSecret);
    assert.equal(vNew.valid, true);
    assert.equal(vNew.matchedSlot, 'v1');

    const vOld = verifyWebhookSignature(received[0].rawBody, sigHeader, oldSecret);
    assert.equal(vOld.valid, true);
    assert.equal(vOld.matchedSlot, 'v1_prev');

    // Express middleware test
    let nextCalled = false;
    const mw = webhookVerifierMiddleware({ secret: newSecret });
    mw({ headers: received[0].headers, rawBody: received[0].rawBody }, {}, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // 1-click delivery replay
    const listWh = await client.request('GET', '/api/webhooks');
    const deliveryId = listWh.deliveries[0].id;
    const replay = await client.request('POST', `/api/webhooks/deliveries/${deliveryId}/replay`, {});
    assert.equal(replay.delivery.status, 'delivered');
    assert.equal(received.length, 2);
  } finally {
    sink.close();
    if (typeof sink.closeAllConnections === 'function') sink.closeAllConnections();
    await cleanupServer(ctx);
  }
});

test('19. Live SSE Stream (/api/stream) pushes real-time ticket.created events', async () => {
  const ctx = await startTestServer();
  try {
    const controller = new AbortController();
    const res = await fetch(`${ctx.baseUrl}/api/stream?apiKey=${encodeURIComponent(ctx.creds.adminKey)}`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    // Read initial connected event
    const first = await reader.read();
    assert.ok(decoder.decode(first.value).includes('event: connected'));

    // Trigger ticket creation while subscribed
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    await client.createTicket({
      subject: 'SSE Live Stream Ticket',
      body: 'Real-time event verification',
      customerEmail: 'sse@live.io'
    });

    const second = await reader.read();
    const text = decoder.decode(second.value);
    assert.ok(text.includes('event: ticket.created'));
    assert.ok(text.includes('SSE Live Stream Ticket'));
    controller.abort();
  } finally {
    await cleanupServer(ctx);
  }
});

test('20. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & Formula-Injection Neutralization on Tickets & Audit CSVs', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    await client.createTicket({
      subject: '=HYPERLINK("http://evil.com","Click")',
      body: '+2+5+cmd|\' /C calc\'!A0',
      customerName: '@SUM(A1:A5)',
      customerEmail: 'csv@inject.io'
    });

    const res = await fetch(`${ctx.baseUrl}/api/exports/tickets.csv`, {
      headers: { 'X-API-Key': ctx.creds.adminKey }
    });
    assert.equal(res.status, 200);
    const buf = Buffer.from(await res.arrayBuffer());
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);

    const text = buf.slice(3).toString('utf8');
    assert.ok(text.includes(`"'=HYPERLINK(""`));
    assert.ok(text.includes(`"'@SUM(A1:A5)"`));

    const audRes = await fetch(`${ctx.baseUrl}/api/exports/audit.csv`, {
      headers: { 'X-API-Key': ctx.creds.adminKey }
    });
    const audBuf = Buffer.from(await audRes.arrayBuffer());
    assert.equal(audBuf[0], 0xef);
    assert.equal(audBuf[1], 0xbb);
    assert.equal(audBuf[2], 0xbf);
  } finally {
    await cleanupServer(ctx);
  }
});

test('21. XSS-Safe Printable A4 Executive SLA Report HTML & Forensic JSON Bundle', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    await client.createTicket({
      subject: '<script>alert("xss")</script> Critical Bug',
      body: 'XSS attempt in subject',
      customerEmail: 'xss@test.io'
    });

    const html = await fetch(`${ctx.baseUrl}/api/exports/sla-report.html`, {
      headers: { 'X-API-Key': ctx.creds.adminKey }
    }).then((r) => r.text());
    assert.ok(html.includes('Executive Support &amp; SLA Compliance Report'));
    assert.ok(!html.includes('<script>alert("xss")</script>'), 'Unescaped script tag in report!');
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const forensic = await client.request('GET', '/api/exports/forensic.json');
    assert.equal(forensic.schema, 'ticketforge.forensic.v1');
    assert.equal(forensic.auditVerification.valid, true);
    assert.ok(forensic.ticketsCount >= 5);
  } finally {
    await cleanupServer(ctx);
  }
});

test('22. Prometheus /metrics exposes live ticket, SLA breach, CSAT, KB deflection & audit metrics', async () => {
  const ctx = await startTestServer();
  try {
    const text = await fetch(`${ctx.baseUrl}/metrics`).then((r) => r.text());
    assert.ok(text.includes('ticketforge_tickets_total'));
    assert.ok(text.includes('ticketforge_sla_breaches_total'));
    assert.ok(text.includes('ticketforge_csat_average'));
    assert.ok(text.includes('ticketforge_kb_deflections_total'));
    assert.ok(text.includes('ticketforge_audit_entries_total'));
  } finally {
    await cleanupServer(ctx);
  }
});

test('23. SHA-256 Tamper-Evident Audit Chain verifies clean & detects tampering immediately', async () => {
  const ctx = await startTestServer();
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    await client.createTicket({ subject: 'Audit check', body: 'Body', customerEmail: 'aud@check.io' });
    const ok = await client.verifyAuditChain();
    assert.equal(ok.valid, true);
    assert.ok(ok.checked >= 2);

    // Mutate an entry in-memory -> verifyAuditChain catches tampering
    const clone = JSON.parse(JSON.stringify(ctx.app.state.auditLog));
    clone[0].actor = 'tampered-attacker';
    const broken = verifyAuditChain(clone);
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'ENTRY_HASH_TAMPERED');
  } finally {
    await cleanupServer(ctx);
  }
});

test('24. Prototype Pollution Defense strips __proto__/constructor/prototype on JSON ingest', async () => {
  const ctx = await startTestServer();
  try {
    const res = await fetch(`${ctx.baseUrl}/api/tickets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': ctx.creds.adminKey },
      body: '{"subject":"Proto test","body":"Checking","customerEmail":"p@t.io","__proto__":{"polluted":true},"customFields":{"constructor":{"bad":1},"safe":"ok"}}'
    });
    assert.equal(res.status, 201);
    const json = await res.json();
    assert.equal(({}).polluted, undefined);
    assert.equal(json.ticket.customFields.safe, 'ok');
    assert.equal(Object.prototype.hasOwnProperty.call(json.ticket.customFields, 'constructor'), false);
  } finally {
    await cleanupServer(ctx);
  }
});

test('25. Atomic Persistence Reload preserves tickets, SLA states & valid SHA-256 audit chain across restarts', async () => {
  const ctx = await startTestServer();
  const dataFile = ctx.dataFile;
  const adminKey = ctx.creds.adminKey;
  let ticketId;
  try {
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: adminKey });
    const created = await client.createTicket({
      subject: 'Survive Restart Ticket',
      body: 'Persisted atomically',
      customerEmail: 'persist@test.io'
    });
    ticketId = created.ticket.id;
    await ctx.app.close();

    // Restart fresh server pointing at same dataFile
    const app2 = createApp({ dataFile });
    await new Promise((resolve) => app2.server.listen(0, '127.0.0.1', resolve));
    const url2 = `http://127.0.0.1:${app2.server.address().port}`;
    try {
      const client2 = new TicketForgeClient({ baseUrl: url2, apiKey: adminKey });
      const fetched = await client2.getTicket(ticketId);
      assert.equal(fetched.ticket.subject, 'Survive Restart Ticket');
      const audit = await client2.verifyAuditChain();
      assert.equal(audit.valid, true);
    } finally {
      await app2.close();
    }
  } finally {
    fs.rmSync(ctx.tmpDir, { recursive: true, force: true });
  }
});

test('26. 1-Line Shadow-DOM Embeddable Help Widget (/widget/:workspaceKey.js) & SDK Widget Middleware', async () => {
  const ctx = await startTestServer();
  try {
    const res = await fetch(`${ctx.baseUrl}/widget/${encodeURIComponent(ctx.creds.publicKey)}.js`);
    assert.equal(res.status, 200);
    assert.ok(res.headers.get('content-type').includes('application/javascript'));
    const js = await res.text();
    assert.ok(js.includes('__TICKETFORGE_WIDGET_CONFIG__'));
    assert.ok(js.includes('attachShadow'));
    assert.ok(js.includes('/api/public/kb/search'));
    assert.ok(js.includes('/api/public/tickets'));

    // SDK Express middleware test
    const localsRes = { locals: {} };
    let called = false;
    ticketForgeWidgetMiddleware({ baseUrl: ctx.baseUrl, workspaceKey: ctx.creds.publicKey })({}, localsRes, () => {
      called = true;
    });
    assert.equal(called, true);
    assert.ok(localsRes.locals.ticketForgeWidgetTag.includes(`/widget/${ctx.creds.publicKey}.js`));
  } finally {
    await cleanupServer(ctx);
  }
});

test('27. Official CLI (bin/ticketforge.js) executes health, tickets list, kb search & audit verify cleanly', async () => {
  const ctx = await startTestServer();
  const cliPath = path.join(__dirname, '..', 'bin', 'ticketforge.js');
  try {
    const hOut = await execFileAsync(process.execPath, [cliPath, 'health', '--url', ctx.baseUrl]);
    assert.equal(JSON.parse(hOut.stdout).ok, true);

    const tOut = await execFileAsync(process.execPath, [cliPath, 'tickets', 'list', '--url', ctx.baseUrl, '--key', ctx.creds.adminKey]);
    assert.ok(JSON.parse(tOut.stdout).total >= 4);

    const kOut = await execFileAsync(process.execPath, [cliPath, 'kb', 'search', '--url', ctx.baseUrl, '--key', ctx.creds.publicKey, '--q', 'webhook']);
    assert.ok(JSON.parse(kOut.stdout).results.length >= 1);

    const aOut = await execFileAsync(process.execPath, [cliPath, 'audit', 'verify', '--url', ctx.baseUrl, '--key', ctx.creds.adminKey]);
    assert.equal(JSON.parse(aOut.stdout).valid, true);
  } finally {
    await cleanupServer(ctx);
  }
});

test('28. 100% UI-to-API Route Parity & Support Analytics Fairness Verification', async () => {
  const ctx = await startTestServer();
  try {
    // Verify all static HTML/CSS/JS bundles serve HTTP 200
    for (const p of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const r = await fetch(`${ctx.baseUrl}${p}`);
      assert.equal(r.status, 200, `Static asset ${p} failed`);
    }

    // Static route parity audit: every /api/... route referenced in public/*.js must exist in src/server.js
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPaths = new Set();
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
      const matches = src.match(/\/api\/[a-z0-9/_-]+/gi) || [];
      for (const m of matches) {
        // Normalize trailing slash before dynamic segment
        const clean = m.replace(/\/$/, '');
        apiPaths.add(clean);
      }
    }
    assert.ok(apiPaths.size >= 15, 'Should discover all UI API routes');
    for (const p of apiPaths) {
      // Check either literal route or regex prefix exists in server.js
      const normalized = p.replace(/\//g, '\\/');
      const found = serverSrc.includes(`'${p}'`) || serverSrc.includes(p) || serverSrc.includes(normalized);
      assert.ok(found, `UI route ${p} missing in src/server.js`);
    }

    // Analytics & Jain Fairness sanity
    const client = new TicketForgeClient({ baseUrl: ctx.baseUrl, apiKey: ctx.creds.adminKey });
    const analytics = await client.getAnalytics();
    assert.ok(analytics.fairnessIndex > 0 && analytics.fairnessIndex <= 1);
    assert.equal(analytics.agentLeaderboard.length, 3);
    assert.ok(analytics.csat.responses >= 1);
  } finally {
    await cleanupServer(ctx);
  }
});
