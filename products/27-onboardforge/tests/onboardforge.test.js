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
const {
  addBusinessDays,
  businessDaysBetween,
  validateTaskDag,
  computeCriticalPath
} = require('../src/schedule-engine');
const { verifyAuditChain } = require('../src/security');
const { evaluatePlanHealth } = require('../src/health-engine');
const {
  OnboardForgeClient,
  verifyWebhookSignature,
  verifySignOffCertificateOffline,
  webhookVerifierMiddleware,
  onboardForgeWidgetMiddleware
} = require('../sdk');

const ADMIN_KEY = 'ob_adm_demo_admin_key_onboardforge_2026';
const CSM_KEY = 'ob_csm_demo_csm_key_onboardforge_2026';
const PUB_KEY = 'ob_pub_demo_pub_key_onboardforge_2026';
const OBS_KEY = 'ob_obs_demo_obs_key_onboardforge_2026';

async function startTestServer(opts = {}) {
  const app = createApp({
    dataFile: opts.dataFile !== undefined ? opts.dataFile : null,
    allowLocalhostWebhooks: Boolean(opts.allowLocalhostWebhooks)
  });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return { app, baseUrl };
}

async function reqJson(baseUrl, endpoint, { method = 'GET', headers = {}, body = undefined } = {}) {
  const hdrs = { ...headers };
  const init = { method, headers: hdrs };
  if (body !== undefined) {
    hdrs['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${endpoint}`, init);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* not json */ }
  return { status: res.status, headers: res.headers, json, text };
}

test('1. Business-Day Calendar Math skips weekends and workspace holidays accurately', () => {
  // 2026-12-24 is Thursday; 2026-12-25 is Friday (holiday), Dec 26-27 weekend -> +1 business day = Monday 2026-12-28
  const next = addBusinessDays('2026-12-24', 1, [1, 2, 3, 4, 5], ['2026-12-25']);
  assert.equal(next, '2026-12-28');

  // Adding 0 on Saturday 2026-12-26 rolls forward to Monday 2026-12-28
  const rolled = addBusinessDays('2026-12-26', 0, [1, 2, 3, 4, 5], []);
  assert.equal(rolled, '2026-12-28');

  // Negative offset skips weekends
  const prev = addBusinessDays('2026-12-28', -1, [1, 2, 3, 4, 5], ['2026-12-25']);
  assert.equal(prev, '2026-12-24');

  const diff = businessDaysBetween('2026-12-24', '2026-12-30', [1, 2, 3, 4, 5], ['2026-12-25']);
  assert.equal(diff, 3); // Dec 28, 29, 30
});

test('2. Kahn DAG Cycle Detection blocks circular dependencies & CPM identifies exact Critical Path', () => {
  assert.throws(
    () =>
      validateTaskDag(
        [
          { id: 'a', dependsOn: ['c'] },
          { id: 'b', dependsOn: ['a'] },
          { id: 'c', dependsOn: ['b'] }
        ],
        'id'
      ),
    (err) => err.code === 'CYCLIC_DEPENDENCY' && err.statusCode === 400
  );

  // Diamond DAG: A(2d) -> B(5d) -> D(2d) = 9d (critical); A(2d) -> C(1d) -> D(2d) = 5d (slack=4)
  const plan = {
    kickoffDate: '2026-12-01',
    targetGoLiveDate: '2026-12-10',
    tasks: [
      { id: 'A', durationBusinessDays: 2, dependsOn: [], dueDate: '2026-12-03' },
      { id: 'B', durationBusinessDays: 5, dependsOn: ['A'], dueDate: '2026-12-10' },
      { id: 'C', durationBusinessDays: 1, dependsOn: ['A'], dueDate: '2026-12-04' },
      { id: 'D', durationBusinessDays: 2, dependsOn: ['B', 'C'], dueDate: '2026-12-14' }
    ]
  };
  const cpm = computeCriticalPath(plan, { businessDays: [1, 2, 3, 4, 5], holidays: [] });
  assert.equal(cpm.totalDurationDays, 9);
  assert.deepEqual(cpm.criticalTaskIds, ['A', 'B', 'D']);
  assert.equal(cpm.nodes.C.slackBusinessDays, 4);
  assert.equal(cpm.nodes.B.slackBusinessDays, 0);
  assert.ok(cpm.slipDays > 0);
});

test('3. Playbook Template CRUD, Versioning, Cloning & 1-Click MAP Instantiation', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const createRes = await reqJson(baseUrl, '/api/playbooks', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        workspaceId: 'ws_acme_cs',
        name: 'Fintech Compliance Go-Live',
        targetDurationBusinessDays: 12,
        milestones: [
          { key: 'm1', title: 'Security Review', requiresSignOff: true, targetOffsetBusinessDays: 5 },
          { key: 'm2', title: 'Production Launch', requiresSignOff: true, targetOffsetBusinessDays: 12 }
        ],
        tasks: [
          { key: 't1', milestoneKey: 'm1', title: 'Submit SOC2 Packet', ownerRole: 'client', durationBusinessDays: 2, offsetBusinessDays: 2, dependsOn: [] },
          { key: 't2', milestoneKey: 'm2', title: 'Enable Live API Keys', ownerRole: 'vendor', durationBusinessDays: 3, offsetBusinessDays: 6, dependsOn: ['t1'] }
        ]
      }
    });
    assert.equal(createRes.status, 201);
    const pb = createRes.json.playbook;
    assert.equal(pb.version, 1);

    // Clone playbook
    const cloneRes = await reqJson(baseUrl, `/api/playbooks/${pb.id}/clone`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { name: 'Fintech Fast Track' }
    });
    assert.equal(cloneRes.status, 201);
    assert.notEqual(cloneRes.json.playbook.id, pb.id);

    // Update playbook -> bumps version to 2
    const updRes = await reqJson(baseUrl, `/api/playbooks/${pb.id}`, {
      method: 'PUT',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { ...pb, name: 'Fintech Compliance Go-Live v2' }
    });
    assert.equal(updRes.status, 200);
    assert.equal(updRes.json.playbook.version, 2);

    // Instantiate MAP
    const planRes = await reqJson(baseUrl, '/api/plans', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        playbookId: pb.id,
        clientName: 'Helio Payments',
        clientContactName: 'Priya Nair',
        clientContactEmail: 'priya@heliopay.io',
        arrCents: 6000000,
        kickoffDate: '2026-12-01'
      }
    });
    assert.equal(planRes.status, 201);
    assert.equal(planRes.json.plan.tasks.length, 2);
    assert.equal(planRes.json.plan.tasks[1].dependsOn[0], planRes.json.plan.tasks[0].id);
  } finally {
    await app.close();
  }
});

test('4. Automatic Due-Date Cascade (push_only & shift_all) propagates downstream slips accurately', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const planRes = await reqJson(baseUrl, '/api/plans/pln_northstar_ent', {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    const plan = planRes.json.plan;
    const ssoTask = plan.tasks.find((t) => t.templateKey === 't_sso_intake');
    const prodTaskBefore = plan.tasks.find((t) => t.templateKey === 't_prod_cutover');

    // Push SSO task out by ~10 days
    const casRes = await reqJson(baseUrl, `/api/plans/${plan.id}/tasks/${ssoTask.id}/cascade`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { newDueDate: '2026-12-21', cascadeMode: 'push_only' }
    });
    assert.equal(casRes.status, 200);
    assert.ok(casRes.json.cascade.changedCount >= 4); // anchor + sandbox + uat + prod
    const prodTaskAfter = casRes.json.plan.tasks.find((t) => t.templateKey === 't_prod_cutover');
    assert.ok(prodTaskAfter.dueDate > prodTaskBefore.dueDate);
    assert.ok(casRes.json.cascade.slipDays > 0);

    // Now test shift_all pulling schedule earlier
    const pullRes = await reqJson(baseUrl, `/api/plans/${plan.id}/tasks/${ssoTask.id}/cascade`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { newDueDate: '2026-12-09', cascadeMode: 'shift_all' }
    });
    assert.equal(pullRes.status, 200);
    const prodTaskPulled = pullRes.json.plan.tasks.find((t) => t.templateKey === 't_prod_cutover');
    assert.ok(prodTaskPulled.dueDate < prodTaskAfter.dueDate);
  } finally {
    await app.close();
  }
});

test('5. Dependency Lock Enforcement blocks premature completion (409) & allows audited CSM override', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const { json } = await reqJson(baseUrl, '/api/plans/pln_northstar_ent', { headers: { 'X-API-Key': ADMIN_KEY } });
    const sandboxTask = json.plan.tasks.find((t) => t.templateKey === 't_sandbox_verify');

    // Attempt completion while t_sso_intake is incomplete -> 409 DEPENDENCY_BLOCKED
    const blockedRes = await reqJson(baseUrl, `/api/plans/pln_northstar_ent/tasks/${sandboxTask.id}`, {
      method: 'PATCH',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { status: 'completed' }
    });
    assert.equal(blockedRes.status, 409);
    assert.equal(blockedRes.json.code, 'DEPENDENCY_BLOCKED');
    assert.ok(blockedRes.json.blockingTasks.length >= 1);

    // Explicit CSM override succeeds and records overriddenDependencies in audit
    const overrideRes = await reqJson(baseUrl, `/api/plans/pln_northstar_ent/tasks/${sandboxTask.id}`, {
      method: 'PATCH',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { status: 'completed', overrideDependencies: true }
    });
    assert.equal(overrideRes.status, 200);
    assert.equal(overrideRes.json.task.status, 'completed');
    assert.ok(overrideRes.json.overriddenDependencies.length >= 1);
  } finally {
    await app.close();
  }
});

test('6. Structured Client Task Intake Collector validates email/url/select/required fields atomically', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const { json } = await reqJson(baseUrl, '/api/plans/pln_northstar_ent', { headers: { 'X-API-Key': ADMIN_KEY } });
    const ssoTask = json.plan.tasks.find((t) => t.templateKey === 't_sso_intake');

    // Invalid URL + invalid select + invalid email -> 400 INTAKE_VALIDATION_FAILED
    const badRes = await reqJson(baseUrl, `/api/plans/pln_northstar_ent/tasks/${ssoTask.id}/intake`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        values: {
          idpProvider: 'UnknownIdP',
          metadataUrl: 'ftp://bad-scheme.local',
          itAdminEmail: 'not-an-email'
        }
      }
    });
    assert.equal(badRes.status, 400);
    assert.equal(badRes.json.code, 'INTAKE_VALIDATION_FAILED');
    assert.equal(badRes.json.errors.length, 3);

    // Valid submission saves and auto-completes task
    const okRes = await reqJson(baseUrl, `/api/plans/pln_northstar_ent/tasks/${ssoTask.id}/intake`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        values: {
          idpProvider: 'Okta',
          metadataUrl: 'https://northstar.okta.com/app/saml/metadata.xml',
          itAdminEmail: 'it@northstarfintech.io',
          enforceSso: true
        },
        autoComplete: true
      }
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.json.task.status, 'completed');
    assert.equal(okRes.json.task.intakeSubmission.values.idpProvider, 'Okta');
  } finally {
    await app.close();
  }
});

test('7. Deterministic Go-Live Health Score & Risk Tier respond to overdue tasks, blockers & inactivity', () => {
  const plan = {
    id: 'pln_health_test',
    status: 'active',
    kickoffDate: '2026-11-01',
    targetGoLiveDate: '2026-11-15',
    lastClientActivityAt: '2026-11-02T00:00:00.000Z',
    tasks: [
      { id: 't1', title: 'SSO', ownerRole: 'client', status: 'blocked', dueDate: '2026-11-05', durationBusinessDays: 3, dependsOn: [], blocker: { owner: 'client', reason: 'Waiting on IT' } },
      { id: 't2', title: 'Sync', ownerRole: 'vendor', status: 'not_started', dueDate: '2026-11-10', durationBusinessDays: 4, dependsOn: ['t1'] },
      { id: 't3', title: 'GoLive', ownerRole: 'shared', status: 'not_started', dueDate: '2026-11-20', durationBusinessDays: 3, dependsOn: ['t2'] }
    ]
  };
  const h = evaluatePlanHealth(plan, { businessDays: [1, 2, 3, 4, 5], holidays: [], stalledDaysThreshold: 5 }, { nowDate: '2026-11-22' });
  assert.ok(h.score < 35, `Expected critical score < 35, got ${h.score}`);
  assert.equal(h.tier, 'critical');
  assert.equal(h.overdueTasks.length, 3);
  assert.equal(h.blockedTasks.length, 1);
  assert.ok(h.clientInactivityDays >= 20);
});

test('8. Overdue SLA Nudge Tick Engine queues nudges and deduplicates within cooldown window', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const t1 = await reqJson(baseUrl, '/api/nudges/tick', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { nowDate: '2027-01-15', cooldownHours: 24 }
    });
    assert.equal(t1.status, 200);
    assert.ok(t1.json.createdCount >= 4);

    // Immediate second tick -> 100% deduplicated!
    const t2 = await reqJson(baseUrl, '/api/nudges/tick', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { nowDate: '2027-01-15', cooldownHours: 24 }
    });
    assert.equal(t2.status, 200);
    assert.equal(t2.json.createdCount, 0);
    assert.ok(t2.json.skippedDedupCount >= 4);
  } finally {
    await app.close();
  }
});

test('9. Native Ed25519 Milestone Sign-Off Certificates, JWKS & Dual-Key Zero-Downtime Rotation', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    // Verify seeded sign-off against /.well-known/onboardforge-keys.json offline
    const soRes = await reqJson(baseUrl, '/api/signoffs', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.ok(soRes.json.signOffs.length >= 1);
    const certV1 = soRes.json.signOffs[0].certificate;

    // Rotate signing key
    const rotRes = await reqJson(baseUrl, '/api/keys/signing/rotate', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });
    assert.equal(rotRes.status, 201);
    assert.equal(rotRes.json.totalKeys, 2);

    // Sign a new milestone with the newly rotated key
    const planRes = await reqJson(baseUrl, '/api/plans/pln_veloce_agency', { headers: { 'X-API-Key': ADMIN_KEY } });
    const ms2 = planRes.json.plan.milestones[1];
    const signNew = await reqJson(baseUrl, `/api/plans/pln_veloce_agency/milestones/${ms2.id}/signoff`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { signerName: 'Sofia Chen', signerEmail: 'sofia@veloceroasters.com', signerTitle: 'Founder', forceSignOff: true }
    });
    assert.equal(signNew.status, 201);
    const certV2 = signNew.json.signOff.certificate;
    assert.equal(signNew.json.signOff.kid, rotRes.json.activeKey.kid);

    // Fetch public JWKS and verify BOTH historical v1 cert and new v2 cert offline!
    const jwksRes = await reqJson(baseUrl, '/.well-known/onboardforge-keys.json');
    assert.equal(jwksRes.status, 200);
    assert.equal(jwksRes.json.keys.length, 2);

    const checkV1 = verifySignOffCertificateOffline(certV1, jwksRes.json);
    const checkV2 = verifySignOffCertificateOffline(certV2, jwksRes.json);
    assert.equal(checkV1.valid, true);
    assert.equal(checkV2.valid, true);

    // Tampered certificate MUST fail verification
    const parts = certV2.split('.');
    const tampered = `${parts[0]}.${parts[1]}X.${parts[2]}`;
    const badCheck = verifySignOffCertificateOffline(tampered, jwksRes.json);
    assert.equal(badCheck.valid, false);
  } finally {
    await app.close();
  }
});

test('10. Zero-Leakage PIN-Gated Client Hub strips internal tasks, whispers & ARR, supports client intake & sign-off', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    // Issue portal link for pln_northstar_ent (has PIN 2468, internal task, internal whisper, confidential ARR note)
    const linkRes = await reqJson(baseUrl, '/api/plans/pln_northstar_ent/portal-link', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });
    assert.equal(linkRes.status, 201);
    assert.equal(linkRes.json.pinEnabled, true);
    const initialToken = linkRes.json.token;

    // Fetch before PIN unlock -> returns pinRequired: true and NO tasks
    const lockedRes = await reqJson(baseUrl, '/api/portal/plan', {
      headers: { 'X-Portal-Token': initialToken }
    });
    assert.equal(lockedRes.status, 200);
    assert.equal(lockedRes.json.pinRequired, true);
    assert.equal(lockedRes.json.plan, undefined);

    // Wrong PIN -> 403 INVALID_PIN
    const wrongPin = await reqJson(baseUrl, '/api/portal/unlock', {
      method: 'POST',
      headers: { 'X-Portal-Token': initialToken },
      body: { pin: '9999' }
    });
    assert.equal(wrongPin.status, 403);
    assert.equal(wrongPin.json.code, 'INVALID_PIN');

    // Correct PIN -> unlocked token + sanitized plan
    const unlockRes = await reqJson(baseUrl, '/api/portal/unlock', {
      method: 'POST',
      headers: { 'X-Portal-Token': initialToken },
      body: { pin: '2468' }
    });
    assert.equal(unlockRes.status, 200);
    assert.equal(unlockRes.json.unlocked, true);
    const unlockedToken = unlockRes.json.token;

    // ZERO-LEAKAGE ASSERTION: Check raw serialized payload for forbidden internal markers!
    const rawPortalStr = JSON.stringify(unlockRes.json.plan);
    assert.ok(!rawPortalStr.includes('CONFIDENTIAL_ARR_NOTE'), 'Leaked internalNotes!');
    assert.ok(!rawPortalStr.includes('SECRET_CSM_WHISPER'), 'Leaked internal whisper comment!');
    assert.ok(!rawPortalStr.includes('[Internal]'), 'Leaked internal-only task!');
    assert.ok(!rawPortalStr.includes('arrCents'), 'Leaked contract ARR!');
    assert.ok(!rawPortalStr.includes('portalPinHash'), 'Leaked PIN hash!');

    // Client submits intake + public comment via portal
    const ssoTask = unlockRes.json.plan.tasks.find((t) => t.intakeSchema.length > 0);
    const intakeRes = await reqJson(baseUrl, `/api/portal/tasks/${ssoTask.id}/intake`, {
      method: 'POST',
      headers: { 'X-Portal-Token': unlockedToken },
      body: {
        values: {
          idpProvider: 'Entra ID',
          metadataUrl: 'https://login.microsoftonline.com/northstar/federationmetadata.xml',
          itAdminEmail: 'sec@northstarfintech.io',
          enforceSso: true
        }
      }
    });
    assert.equal(intakeRes.status, 200);
    assert.equal(intakeRes.json.plan.tasks.find((t) => t.id === ssoTask.id).status, 'completed');

    const cmtRes = await reqJson(baseUrl, `/api/portal/tasks/${ssoTask.id}/comments`, {
      method: 'POST',
      headers: { 'X-Portal-Token': unlockedToken },
      body: { body: 'Metadata uploaded, ready for sandbox verification!', visibility: 'internal' }
    });
    assert.equal(cmtRes.status, 201);
    assert.equal(cmtRes.json.comment.visibility, 'public'); // Client cannot create internal comments
  } finally {
    await app.close();
  }
});

test('11. Instant Portal Token JTI Revocation immediately invalidates unlocked client session (401 TOKEN_REVOKED)', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const linkRes = await reqJson(baseUrl, '/api/plans/pln_veloce_agency/portal-link', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });
    const token = linkRes.json.token;

    // Works initially
    const ok = await reqJson(baseUrl, '/api/portal/plan', { headers: { 'X-Portal-Token': token } });
    assert.equal(ok.status, 200);

    // Revoke by JTI
    const rev = await reqJson(baseUrl, '/api/portal/revoke', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { jti: linkRes.json.jti }
    });
    assert.equal(rev.status, 200);

    // Immediately rejected with 401 TOKEN_REVOKED
    const denied = await reqJson(baseUrl, '/api/portal/plan', { headers: { 'X-Portal-Token': token } });
    assert.equal(denied.status, 401);
    assert.equal(denied.json.code, 'TOKEN_REVOKED');
  } finally {
    await app.close();
  }
});

test('12. Scoped Workspace-Pinned RBAC Keys enforce strict role and cross-workspace isolation', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    // CSM key pinned to ws_acme_cs sees only Acme plans
    const csmPlans = await reqJson(baseUrl, '/api/plans', { headers: { 'X-API-Key': CSM_KEY } });
    assert.equal(csmPlans.status, 200);
    assert.ok(csmPlans.json.plans.every((p) => p.workspaceId === 'ws_acme_cs'));

    // CSM key attempting to read ws_apex_agency plan -> 403 WORKSPACE_SCOPE_FORBIDDEN
    const crossWs = await reqJson(baseUrl, '/api/plans/pln_veloce_agency', { headers: { 'X-API-Key': CSM_KEY } });
    assert.equal(crossWs.status, 403);
    assert.equal(crossWs.json.code, 'WORKSPACE_SCOPE_FORBIDDEN');

    // Observer key cannot mutate plans -> 403 FORBIDDEN_ROLE
    const obsMut = await reqJson(baseUrl, '/api/plans/pln_northstar_ent', {
      method: 'PATCH',
      headers: { 'X-API-Key': OBS_KEY },
      body: { status: 'archived' }
    });
    assert.equal(obsMut.status, 403);
    assert.equal(obsMut.json.code, 'FORBIDDEN_ROLE');

    // Public key cannot access admin API keys -> 403
    const pubDenied = await reqJson(baseUrl, '/api/api-keys', { headers: { 'X-API-Key': PUB_KEY } });
    assert.equal(pubDenied.status, 403);

    // Admin creates & revokes a scoped key
    const created = await reqJson(baseUrl, '/api/api-keys', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { name: 'Temp CSM Key', role: 'csm', workspaceId: 'ws_apex_agency' }
    });
    assert.equal(created.status, 201);
    assert.ok(created.json.apiKey.raw.startsWith('ob_csm_'));
    const rawKey = created.json.apiKey.raw;

    const works = await reqJson(baseUrl, '/api/plans/pln_veloce_agency', { headers: { 'X-API-Key': rawKey } });
    assert.equal(works.status, 200);

    await reqJson(baseUrl, `/api/api-keys/${created.json.apiKey.id}/revoke`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });
    const revokedRes = await reqJson(baseUrl, '/api/plans/pln_veloce_agency', { headers: { 'X-API-Key': rawKey } });
    assert.equal(revokedRes.status, 401);
  } finally {
    await app.close();
  }
});

test('13. 1-Line Shadow-DOM Embeddable Widget (/widget/:workspaceKey.js) & Public Preview', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const jsRes = await reqJson(baseUrl, '/widget/acme-cloud-cs.js');
    assert.equal(jsRes.status, 200);
    assert.ok(jsRes.text.includes('attachShadow'));
    assert.ok(jsRes.text.includes('acme-cloud-cs'));
    assert.ok(jsRes.text.includes('Acme Cloud Customer Success'));

    const prevRes = await reqJson(baseUrl, '/api/widget/acme-cloud-cs/preview');
    assert.equal(prevRes.status, 200);
    assert.equal(prevRes.json.workspace.key, 'acme-cloud-cs');
    assert.ok(prevRes.json.activeOnboardingCount >= 2);
  } finally {
    await app.close();
  }
});

test('14. SSRF Guard blocks Cloud Metadata, Private IPv4, Localhost & IPv4-Mapped IPv6 webhook URLs', async () => {
  const { app, baseUrl } = await startTestServer({ allowLocalhostWebhooks: false });
  try {
    const blockedUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/internal-hook',
      'http://127.0.0.1:8080/hook',
      'http://localhost:3000/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://metadata.google.internal/computeMetadata/v1/'
    ];
    for (const url of blockedUrls) {
      const res = await reqJson(baseUrl, '/api/webhooks', {
        method: 'POST',
        headers: { 'X-API-Key': ADMIN_KEY },
        body: { name: 'SSRF Probe', url, events: ['*'] }
      });
      assert.equal(res.status, 400, `Expected 400 SSRF_BLOCKED for ${url}, got ${res.status}`);
      assert.equal(res.json.code, 'SSRF_BLOCKED');
    }
  } finally {
    await app.close();
  }
});

test('15. Live Dual-Secret HMAC-SHA256 Webhook Delivery, 24h Rotation Grace, Slack Format & 1-Click Replay', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const { app, baseUrl } = await startTestServer({ allowLocalhostWebhooks: true });
  try {
    const whRes = await reqJson(baseUrl, '/api/webhooks', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { workspaceId: 'ws_acme_cs', name: 'Slack Live Sink', url: sinkUrl, format: 'slack', events: ['*'] }
    });
    assert.equal(whRes.status, 201);
    const wh = whRes.json.webhook;
    const oldSecret = wh.secret;

    // Rotate secret -> 24h grace window emits dual signatures (new + old)
    const rotRes = await reqJson(baseUrl, `/api/webhooks/${wh.id}/rotate-secret`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { graceHours: 24 }
    });
    const newSecret = rotRes.json.webhook.secret;
    assert.notEqual(newSecret, oldSecret);

    // Trigger event
    await reqJson(baseUrl, '/api/plans/pln_northstar_ent', {
      method: 'PATCH',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { title: 'Northstar FinTech — Priority Go-Live' }
    });
    assert.equal(received.length, 1);
    const msg = received[0];
    const parsedSlack = JSON.parse(msg.rawBody);
    assert.ok(Array.isArray(parsedSlack.blocks));

    // Verify signature passes with BOTH oldSecret (grace) and newSecret!
    const vOld = verifyWebhookSignature(msg.rawBody, msg.headers['x-onboardforge-signature'], msg.headers['x-onboardforge-timestamp'], oldSecret);
    const vNew = verifyWebhookSignature(msg.rawBody, msg.headers['x-onboardforge-signature'], msg.headers['x-onboardforge-timestamp'], newSecret);
    assert.equal(vOld.valid, true);
    assert.equal(vNew.valid, true);

    // Replay delivery
    const listRes = await reqJson(baseUrl, '/api/webhooks', { headers: { 'X-API-Key': ADMIN_KEY } });
    const deliveryId = listRes.json.deliveries[0].id;
    const replayRes = await reqJson(baseUrl, `/api/webhooks/deliveries/${deliveryId}/replay`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });
    assert.equal(replayRes.status, 200);
    assert.equal(replayRes.json.delivery.ok, true);
    assert.equal(received.length, 2);
  } finally {
    await app.close();
    sink.closeAllConnections?.();
    await new Promise((r) => sink.close(r));
  }
});

test('16. Live Real-Time SSE Stream (/api/stream) broadcasts plan updates in real time', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/stream?apiKey=${ADMIN_KEY}&workspaceId=ws_acme_cs`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    const firstChunk = await reader.read();
    assert.ok(decoder.decode(firstChunk.value).includes('event: connected'));

    // Trigger an event while SSE is open
    const patchPromise = reqJson(baseUrl, '/api/plans/pln_northstar_ent', {
      method: 'PATCH',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { internalNotes: 'SSE check' }
    });
    const secondChunk = await reader.read();
    await patchPromise;
    assert.ok(decoder.decode(secondChunk.value).includes('event: plan.updated'));
    controller.abort();
  } finally {
    await app.close();
  }
});

test('17. Prototype-Pollution Sanitization strips __proto__, constructor & prototype keys on API inputs', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const rawPayload = '{"name":"Safe WS","__proto__":{"polluted":true},"constructor":{"prototype":{"pwned":true}}}';
    const res = await fetch(`${baseUrl}/api/workspaces`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY, 'Content-Type': 'application/json' },
      body: rawPayload
    });
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).pwned, undefined);
  } finally {
    await app.close();
  }
});

test('18. Portfolio Analytics computes TTV, On-Time Go-Live %, Onboarding ARR, Bottlenecks & Jain Fairness Index', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const res = await reqJson(baseUrl, '/api/analytics?workspaceId=ws_acme_cs', {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.equal(res.status, 200);
    const a = res.json.analytics;
    assert.equal(a.activePlans, 1);
    assert.equal(a.completedPlans, 1);
    assert.equal(a.onboardingArrCents, 4800000);
    assert.equal(a.onTimeGoLiveRatePct, 100);
    assert.ok(a.avgTtvDays >= 20);
    assert.ok(a.csmFairnessIndex > 0 && a.csmFairnessIndex <= 1);
    assert.ok(a.playbookBreakdown.length >= 1);
  } finally {
    await app.close();
  }
});

test('19. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & Formula-Injection Neutralization across CSV exports', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    // Inject formula-attack payloads into a new plan
    await reqJson(baseUrl, '/api/plans', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        playbookId: 'pbk_ent_saas_30d',
        clientName: '=HYPERLINK("http://evil.com","Click")',
        clientContactName: '+2+5+cmd|\' /C calc\'!A0',
        clientContactEmail: 'evil@test.io',
        kickoffDate: '2026-12-01'
      }
    });

    const csvRes = await fetch(`${baseUrl}/api/exports/plans.csv`, {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.equal(csvRes.status, 200);
    const rawBuf = Buffer.from(await csvRes.arrayBuffer());
    assert.equal(rawBuf[0], 0xef);
    assert.equal(rawBuf[1], 0xbb);
    assert.equal(rawBuf[2], 0xbf);
    const text = rawBuf.subarray(3).toString('utf8');
    assert.ok(text.includes(`"'=HYPERLINK`), 'Expected = formula neutralized with leading single quote');
    assert.ok(text.includes(`"'+2+5+cmd`), 'Expected + formula neutralized with leading single quote');

    const tasksCsv = await fetch(`${baseUrl}/api/exports/tasks.csv`, { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(tasksCsv.status, 200);
    const soCsv = await fetch(`${baseUrl}/api/exports/signoffs.csv`, { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(soCsv.status, 200);
  } finally {
    await app.close();
  }
});

test('20. XSS-Safe Printable A4 Kickoff & Sign-Off Pack HTML escapes <script> & enforces client-safe zero-leakage', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    await reqJson(baseUrl, '/api/plans/pln_northstar_ent', {
      method: 'PATCH',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { title: 'Northstar <script>alert(1)</script> Go-Live' }
    });

    const execHtml = await reqJson(baseUrl, '/api/plans/pln_northstar_ent/pack.html?mode=executive', {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.equal(execHtml.status, 200);
    assert.ok(!execHtml.text.includes('<script>alert(1)</script>'));
    assert.ok(execHtml.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(execHtml.text.includes('CONFIDENTIAL_ARR_NOTE'));

    const clientHtml = await reqJson(baseUrl, '/api/plans/pln_northstar_ent/pack.html?mode=client', {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.equal(clientHtml.status, 200);
    assert.ok(!clientHtml.text.includes('CONFIDENTIAL_ARR_NOTE'));
    assert.ok(!clientHtml.text.includes('[Internal]'));
    assert.ok(clientHtml.text.includes('Client-Safe Zero-Leakage'));
  } finally {
    await app.close();
  }
});

test('21. Prometheus /metrics & Forensic Compliance Bundle JSON expose full observability & redaction', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const metricsRes = await reqJson(baseUrl, '/metrics', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(metricsRes.status, 200);
    assert.ok(metricsRes.text.includes('onboardforge_plans_total'));
    assert.ok(metricsRes.text.includes('onboardforge_onboarding_arr_cents'));
    assert.ok(metricsRes.text.includes('onboardforge_csm_fairness_index'));

    const bundleRes = await reqJson(baseUrl, '/api/exports/forensic-bundle.json', {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.equal(bundleRes.status, 200);
    assert.equal(bundleRes.json.product, 'OnboardForge');
    assert.equal(bundleRes.json.auditVerification.valid, true);
    assert.ok(bundleRes.json.jwks.keys.length >= 1);
    const northstar = bundleRes.json.plans.find((p) => p.id === 'pln_northstar_ent');
    assert.equal(northstar.portalPinHash, '[REDACTED]');
  } finally {
    await app.close();
  }
});

test('22. SHA-256 Tamper-Evident Audit Chain verifies cleanly and detects mid-chain tampering', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const okRes = await reqJson(baseUrl, '/api/audit/verify', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.json.valid, true);

    // Mutate an entry in memory to simulate DB tampering
    const clone = JSON.parse(JSON.stringify(app.state.auditLog));
    clone[0].action = 'tampered.action';
    const broken = verifyAuditChain(clone);
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'ENTRY_HASH_TAMPERED');
  } finally {
    await app.close();
  }
});

test('23. Atomic Disk Persistence survives full server restart with plans, sign-offs & audit intact', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'onboardforge-persist-'));
  const dataFile = path.join(tmpDir, 'state.json');

  try {
    const s1 = await startTestServer({ dataFile });
    const created = await reqJson(s1.baseUrl, '/api/plans', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        playbookId: 'pbk_ent_saas_30d',
        clientName: 'PersistCorp',
        clientContactName: 'Dana Lin',
        clientContactEmail: 'dana@persistcorp.com',
        arrCents: 2500000
      }
    });
    assert.equal(created.status, 201);
    const newPlanId = created.json.plan.id;
    await s1.app.close();

    // Cold restart from same file
    const s2 = await startTestServer({ dataFile });
    const fetched = await reqJson(s2.baseUrl, `/api/plans/${newPlanId}`, {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.equal(fetched.status, 200);
    assert.equal(fetched.json.plan.clientName, 'PersistCorp');
    const audit = await reqJson(s2.baseUrl, '/api/audit/verify', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(audit.json.valid, true);
    await s2.app.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('24. Official Zero-Dependency SDK (OnboardForgeClient + Middlewares) end-to-end verification', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const client = new OnboardForgeClient({ baseUrl, apiKey: ADMIN_KEY });
    const health = await client.health();
    assert.equal(health.ok, true);

    const { plans } = await client.listPlans('ws_acme_cs');
    assert.equal(plans.length, 2);

    const { analytics } = await client.getAnalytics('ws_acme_cs');
    assert.equal(analytics.activePlans, 1);

    // Express webhookVerifierMiddleware test
    const mw = webhookVerifierMiddleware('whsec_test_secret');
    let nextCalled = false;
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify({ event: 'plan.created' });
    const sig = `v1=${require('node:crypto').createHmac('sha256', 'whsec_test_secret').update(`${ts}.${rawBody}`).digest('hex')}`;
    mw(
      { rawBody, headers: { 'x-onboardforge-signature': sig, 'x-onboardforge-timestamp': ts, 'x-onboardforge-event': 'plan.created' } },
      { setHeader() {}, end() {} },
      () => { nextCalled = true; }
    );
    assert.equal(nextCalled, true);

    // Express onboardForgeWidgetMiddleware test
    const wmw = onboardForgeWidgetMiddleware({ baseUrl, workspaceKey: 'acme-cloud-cs' });
    const fakeRes = {};
    wmw({}, fakeRes, () => {});
    const tag = fakeRes.locals.onboardForgeWidgetTag('tok_abc');
    assert.ok(tag.includes('/widget/acme-cloud-cs.js'));
    assert.ok(tag.includes('data-portal-token="tok_abc"'));
  } finally {
    await app.close();
  }
});

test('25. Official Async CLI (bin/onboardforge.js) executes status, analytics & verify-audit cleanly', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const cliPath = path.join(__dirname, '..', 'bin', 'onboardforge.js');
    const st = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl, '--key', ADMIN_KEY]);
    const stJson = JSON.parse(st.stdout);
    assert.equal(stJson.ok, true);
    assert.equal(stJson.product, 'OnboardForge');

    const aud = await execFileAsync(process.execPath, [cliPath, 'verify-audit', '--url', baseUrl, '--key', ADMIN_KEY]);
    const audJson = JSON.parse(aud.stdout);
    assert.equal(audJson.valid, true);
  } finally {
    await app.close();
  }
});

test('26. Plan Lifecycle Transitions, Custom Task Creation & Task Reordering', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const addRes = await reqJson(baseUrl, '/api/plans/pln_veloce_agency/tasks', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { title: 'Post-Launch 7-Day Telemetry Check', ownerRole: 'vendor', durationBusinessDays: 1, offsetBusinessDays: 16 }
    });
    assert.equal(addRes.status, 201);
    const ids = addRes.json.plan.tasks.map((t) => t.id).reverse();

    const reord = await reqJson(baseUrl, '/api/plans/pln_veloce_agency/tasks/reorder', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { orderedTaskIds: ids }
    });
    assert.equal(reord.status, 200);
    assert.equal(reord.json.plan.tasks[0].id, ids[0]);

    const done = await reqJson(baseUrl, '/api/plans/pln_veloce_agency', {
      method: 'PATCH',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { status: 'completed' }
    });
    assert.equal(done.status, 200);
    assert.equal(done.json.plan.status, 'completed');
    assert.ok(done.json.plan.completedAt);
  } finally {
    await app.close();
  }
});

test('27. Playbook Template-to-Plan Independence: editing a playbook never mutates running client plans', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const beforePlan = await reqJson(baseUrl, '/api/plans/pln_northstar_ent', { headers: { 'X-API-Key': ADMIN_KEY } });
    const origTaskCount = beforePlan.json.plan.tasks.length;
    const origPlaybookVer = beforePlan.json.plan.playbookVersion;

    const pbs = await reqJson(baseUrl, '/api/playbooks', { headers: { 'X-API-Key': ADMIN_KEY } });
    const pb = pbs.json.playbooks.find((p) => p.id === 'pbk_ent_saas_30d');
    await reqJson(baseUrl, `/api/playbooks/${pb.id}`, {
      method: 'PUT',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        ...pb,
        tasks: pb.tasks.slice(0, 1) // shrink template to 1 task
      }
    });

    const afterPlan = await reqJson(baseUrl, '/api/plans/pln_northstar_ent', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(afterPlan.json.plan.tasks.length, origTaskCount);
    assert.equal(afterPlan.json.plan.playbookVersion, origPlaybookVer);
  } finally {
    await app.close();
  }
});

test('28. 100% UI-to-API Route Parity Static Audit across app.js, portal.js, widget.js & server.js', () => {
  const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
  const uiFiles = ['app.js', 'portal.js', 'widget.js'].map((f) =>
    fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8')
  );
  const combinedUi = uiFiles.join('\n');

  const expectedRoutes = [
    '/api/bootstrap',
    '/api/stream',
    '/api/analytics',
    '/api/plans',
    '/api/playbooks',
    '/api/signoffs',
    '/api/signoffs/verify',
    '/api/keys/signing/rotate',
    '/api/nudges',
    '/api/nudges/tick',
    '/api/api-keys',
    '/api/webhooks',
    '/api/audit',
    '/api/exports/plans.csv',
    '/api/exports/tasks.csv',
    '/api/exports/signoffs.csv',
    '/api/exports/forensic-bundle.json',
    '/metrics',
    '/api/portal/plan',
    '/api/portal/unlock',
    '/api/portal/pack.html'
  ];

  for (const route of expectedRoutes) {
    assert.ok(combinedUi.includes(route), `UI missing expected route reference: ${route}`);
    assert.ok(serverSrc.includes(route), `Server missing route handler: ${route}`);
  }
});
