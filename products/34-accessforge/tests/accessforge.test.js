'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const execFileAsync = promisify(execFile);

const { createApp, DEMO_ADMIN_KEY } = require('../src/server');
const { decryptVaultBlob, verifyAuditChain } = require('../src/security');
const {
  AccessForgeClient,
  verifyUarCertificateOffline,
  verifyJitGrantOffline,
  verifyWebhookSignature,
  requireActiveJitGrant,
  accessForgeWebhookMiddleware
} = require('../sdk');

async function startTestServer(extraOptions = {}) {
  const app = createApp({ dataFile: null, allowLoopbackWebhooks: false, ...extraOptions });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return { app, baseUrl };
}

async function httpReq(baseUrl, method, routePath, { body, headers = {}, token = DEMO_ADMIN_KEY } = {}) {
  const url = new URL(`${baseUrl}${routePath}`);
  const reqHeaders = { ...headers };
  if (token) reqHeaders.Authorization = `Bearer ${token}`;
  const bodyStr = body !== undefined && body !== null ? JSON.stringify(body) : null;
  if (bodyStr !== null) {
    reqHeaders['Content-Type'] = 'application/json';
    reqHeaders['Content-Length'] = Buffer.byteLength(bodyStr);
  }
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: `${url.pathname}${url.search}`,
        method,
        headers: reqHeaders
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on('error', reject);
    if (bodyStr !== null) req.write(bodyStr);
    req.end();
  });
}

test('01. Health, Security Headers, Public JWKS & Zero-Leakage Public Posture', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const health = await httpReq(baseUrl, 'GET', '/health', { token: null });
    assert.equal(health.status, 200);
    assert.equal(health.json.service, 'accessforge');
    assert.equal(health.headers['x-content-type-options'], 'nosniff');
    assert.equal(health.headers['x-frame-options'], 'DENY');
    assert.ok(String(health.headers['content-security-policy']).includes("script-src 'self'"));

    const jwks = await httpReq(baseUrl, 'GET', '/api/jwks.json', { token: null });
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
    assert.equal(jwks.json.keys[0].privatePem, undefined);

    const pub = await httpReq(baseUrl, 'GET', '/api/public/posture', { token: null });
    assert.equal(pub.status, 200);
    assert.equal(typeof pub.json.complianceScore, 'number');
    assert.ok(!pub.text.includes('marcus.chen'));
    assert.ok(!pub.text.includes('privatePem'));
  } finally {
    await app.close();
  }
});

test('02. Scoped RBAC API Keys Enforcement & Instant Revocation', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const unauth = await httpReq(baseUrl, 'GET', '/api/overview', { token: null });
    assert.equal(unauth.status, 401);

    const obsKeyRes = await httpReq(baseUrl, 'POST', '/api/keys', {
      body: { name: 'Auditor ReadOnly', role: 'observer', actorEmail: 'auditor@external.test' }
    });
    assert.equal(obsKeyRes.status, 201);
    const obsRaw = obsKeyRes.json.key.rawKey;
    assert.ok(obsRaw.startsWith('acf_obs_'));

    const obsGet = await httpReq(baseUrl, 'GET', '/api/overview', { token: obsRaw });
    assert.equal(obsGet.status, 200);

    const obsMutate = await httpReq(baseUrl, 'POST', '/api/campaigns', {
      token: obsRaw,
      body: { name: 'Unauthorized Campaign' }
    });
    assert.equal(obsMutate.status, 403);
    assert.equal(obsMutate.json.code, 'FORBIDDEN');

    const revRes = await httpReq(baseUrl, 'POST', `/api/keys/${obsKeyRes.json.key.id}/revoke`, { body: {} });
    assert.equal(revRes.status, 200);

    const afterRevoke = await httpReq(baseUrl, 'GET', '/api/overview', { token: obsRaw });
    assert.equal(afterRevoke.status, 401);
  } finally {
    await app.close();
  }
});

test('03. Deterministic Entitlement Risk Scoring, Orphaned, Dormant & MFA Gap Detection', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const orphans = await httpReq(baseUrl, 'GET', '/api/entitlements?filter=orphaned');
    assert.equal(orphans.status, 200);
    assert.equal(orphans.json.entitlements.length, 1);
    assert.equal(orphans.json.entitlements[0].userEmail, 'marcus.chen@acmefincloud.io');
    assert.equal(orphans.json.entitlements[0].analysis.riskTier, 'critical');
    assert.equal(orphans.json.entitlements[0].analysis.score, 100);

    const dormant = await httpReq(baseUrl, 'GET', '/api/entitlements?filter=dormant');
    assert.equal(dormant.status, 200);
    assert.ok(dormant.json.entitlements.some((e) => e.id === 'ent_04' && e.analysis.dormant));

    const mfaEnt = await httpReq(baseUrl, 'POST', '/api/entitlements', {
      body: {
        identityId: 'usr_liam',
        appId: 'app_pg_ledger',
        role: 'backup_admin',
        privilegeLevel: 'admin',
        mfaEnabled: false
      }
    });
    assert.equal(mfaEnt.status, 201);
    assert.equal(mfaEnt.json.entitlement.analysis.mfaGap, true);
    assert.ok(mfaEnt.json.entitlement.analysis.flags.includes('MFA_MISSING'));
  } finally {
    await app.close();
  }
});

test('04. Separation-of-Duties (SoD) Matrix Scan & Custom Rule Creation', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const scan = await httpReq(baseUrl, 'GET', '/api/sod/violations');
    assert.equal(scan.status, 200);
    assert.equal(scan.json.count, 1);
    assert.equal(scan.json.violations[0].code, 'SOD-001');
    assert.equal(scan.json.violations[0].userEmail, 'priya.nair@acmefincloud.io');

    const newRule = await httpReq(baseUrl, 'POST', '/api/sod/rules', {
      body: {
        code: 'SOD-099',
        name: 'AWS Auditor + GitHub Developer',
        severity: 'high',
        enforcement: 'warn',
        sideA: { appId: 'app_aws_prod', role: 'readonly_auditor' },
        sideB: { appId: 'app_github_ent', role: 'developer_write' }
      }
    });
    assert.equal(newRule.status, 201);

    const rescan = await httpReq(baseUrl, 'GET', '/api/sod/violations');
    assert.equal(rescan.json.count, 2);
    assert.ok(rescan.json.violations.some((v) => v.code === 'SOD-099'));
  } finally {
    await app.close();
  }
});

test('05. Dynamic HR Termination Immediately Flags Newly Orphaned Access', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const patch = await httpReq(baseUrl, 'PATCH', '/api/identities/usr_sofia/status', {
      body: { status: 'terminated' }
    });
    assert.equal(patch.status, 200);
    assert.equal(patch.json.identity.status, 'terminated');

    const orphans = await httpReq(baseUrl, 'GET', '/api/entitlements?filter=orphaned');
    assert.ok(orphans.json.entitlements.some((e) => e.userEmail === 'sofia.morales@acmefincloud.io'));
  } finally {
    await app.close();
  }
});

test('06. Launch Scoped UAR Campaign & Auto-Reviewer Assignment Avoiding Self-Review', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const res = await httpReq(baseUrl, 'POST', '/api/campaigns', {
      body: {
        name: 'Q1 2027 Privileged Access Review',
        quarter: 'Q1-2027',
        privilegedOnly: true,
        dueDays: 10
      }
    });
    assert.equal(res.status, 201);
    const camp = res.json.campaign;
    assert.ok(camp.items.length >= 4);
    for (const item of camp.items) {
      assert.notEqual(item.reviewerEmail, item.userEmail, 'Auto-assigned reviewer must never equal userEmail');
    }
  } finally {
    await app.close();
  }
});

test('07. Strict SOC2 CC6.2 Self-Review Prohibition (409 SELF_REVIEW_FORBIDDEN)', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const res = await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/items/uri_q4_liam/decide', {
      body: {
        decision: 'keep',
        reviewerEmail: 'liam.oconnor@acmefincloud.io',
        justification: 'Trying to approve my own AWS access'
      }
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'SELF_REVIEW_FORBIDDEN');
  } finally {
    await app.close();
  }
});

test('08. Orphaned Account Keep Hard-Block (409 ORPHANED_ACCOUNT_MUST_REVOKE)', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const res = await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/items/uri_q4_orphan/decide', {
      body: {
        decision: 'keep',
        reviewerEmail: 'elena.vance@acmefincloud.io',
        justification: 'Attempting to keep terminated employee account active'
      }
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'ORPHANED_ACCOUNT_MUST_REVOKE');
  } finally {
    await app.close();
  }
});

test('09. Mandatory Justification on High/Critical/SoD Keep (400 JUSTIFICATION_REQUIRED)', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const bad = await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/items/uri_q4_sod/decide', {
      body: {
        decision: 'keep',
        reviewerEmail: 'elena.vance@acmefincloud.io',
        justification: 'ok'
      }
    });
    assert.equal(bad.status, 400);
    assert.equal(bad.json.code, 'JUSTIFICATION_REQUIRED');

    const ok = await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/items/uri_q4_sod/decide', {
      body: {
        decision: 'keep',
        reviewerEmail: 'elena.vance@acmefincloud.io',
        justification: 'Temporary compensating control in place while migrating deployment pipeline to OIDC.'
      }
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.item.decision, 'keep');
  } finally {
    await app.close();
  }
});

test('10. Anti-Rubber-Stamp Bulk Approval Velocity Detector Lowers Integrity Score', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    // Launch a campaign with multiple low/medium items so rapid short KEEP triggers rubber-stamp detection
    await httpReq(baseUrl, 'POST', '/api/entitlements', {
      body: { identityId: 'usr_hannah', appId: 'app_snowflake', role: 'analyst_read', privilegeLevel: 'read' }
    });
    await httpReq(baseUrl, 'POST', '/api/entitlements', {
      body: { identityId: 'usr_sofia', appId: 'app_snowflake', role: 'bi_viewer', privilegeLevel: 'read' }
    });
    await httpReq(baseUrl, 'POST', '/api/entitlements', {
      body: { identityId: 'usr_liam', appId: 'app_snowflake', role: 'metrics_viewer', privilegeLevel: 'read' }
    });
    const campRes = await httpReq(baseUrl, 'POST', '/api/campaigns', {
      body: { name: 'Snowflake Bulk Review', appIds: ['app_snowflake'] }
    });
    const camp = campRes.json.campaign;
    const lowItems = camp.items.filter((i) => !i.orphaned && i.riskTier !== 'critical' && i.riskTier !== 'high').slice(0, 3);
    assert.equal(lowItems.length, 3);

    const ts = new Date().toISOString();
    for (const item of lowItems) {
      await httpReq(baseUrl, 'POST', `/api/campaigns/${camp.id}/items/${item.id}/decide`, {
        body: { decision: 'keep', reviewerEmail: 'david.park@acmefincloud.io', justification: 'ok', nowIso: ts }
      });
    }

    const detail = await httpReq(baseUrl, 'GET', `/api/campaigns/${camp.id}`);
    assert.ok(detail.json.campaign.rubberStampEvents.length >= 1);
    assert.ok(detail.json.campaign.summary.rubberStamped >= 3);
    assert.ok(detail.json.campaign.summary.integrityScore < 100);
  } finally {
    await app.close();
  }
});

test('11. Revoke & Downgrade Decisions Auto-Create Revocation SLA Tickets & Execution Updates Entitlements', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const revDec = await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/items/uri_q4_orphan/decide', {
      body: {
        decision: 'revoke',
        reviewerEmail: 'elena.vance@acmefincloud.io',
        justification: 'Employee terminated 12 days ago; immediate deprovisioning required.'
      }
    });
    assert.equal(revDec.status, 200);
    assert.ok(revDec.json.revocationTicket);
    assert.equal(revDec.json.revocationTicket.priority, 'critical');

    const downDec = await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/items/uri_q4_dormant/decide', {
      body: {
        decision: 'downgrade',
        downgradeToRole: 'warehouse_readonly',
        reviewerEmail: 'elena.vance@acmefincloud.io',
        justification: 'Dormant 118d admin downgraded to least-privilege readonly.'
      }
    });
    assert.equal(downDec.status, 200);
    assert.ok(downDec.json.revocationTicket);

    const exec1 = await httpReq(baseUrl, 'POST', `/api/revocations/${revDec.json.revocationTicket.id}/execute`, {
      body: { executionProof: 'AWS IAM user marcus.chen deleted; STS tokens invalidated' }
    });
    assert.equal(exec1.status, 200);
    assert.equal(exec1.json.entitlement.status, 'revoked');

    const exec2 = await httpReq(baseUrl, 'POST', `/api/revocations/${downDec.json.revocationTicket.id}/execute`, {
      body: { executionProof: 'Snowflake role downgraded to warehouse_readonly' }
    });
    assert.equal(exec2.status, 200);
    assert.equal(exec2.json.entitlement.role, 'warehouse_readonly');
    assert.equal(exec2.json.entitlement.privilegeLevel, 'read');
  } finally {
    await app.close();
  }
});

test('12. Campaign Certification Gates (Incomplete & Open Orphan) & Ed25519 AFUR1 Sealing', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    // Still pending items -> 409 CAMPAIGN_INCOMPLETE
    const blockPending = await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/certify', { body: {} });
    assert.equal(blockPending.status, 409);
    assert.equal(blockPending.json.code, 'CAMPAIGN_INCOMPLETE');

    // Decide all 5 items in uar_q4_2026
    const orphanDec = await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/items/uri_q4_orphan/decide', {
      body: { decision: 'revoke', reviewerEmail: 'elena.vance@acmefincloud.io', justification: 'Terminated user revoke' }
    });
    await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/items/uri_q4_sod/decide', {
      body: { decision: 'revoke', reviewerEmail: 'elena.vance@acmefincloud.io', justification: 'Resolve SOD-001 conflict' }
    });
    await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/items/uri_q4_dormant/decide', {
      body: { decision: 'revoke', reviewerEmail: 'elena.vance@acmefincloud.io', justification: 'Remove dormant admin' }
    });
    await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/items/uri_q4_liam/decide', {
      body: { decision: 'keep', reviewerEmail: 'elena.vance@acmefincloud.io', justification: 'Active DevOps read-only auditing role' }
    });
    await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/items/uri_q4_sofia/decide', {
      body: { decision: 'keep', reviewerEmail: 'david.park@acmefincloud.io', justification: 'Finance manager authorized for Stripe payouts' }
    });

    // Critical/orphan ticket still open -> 409 ORPHAN_REVOCATIONS_OPEN
    const blockOrphan = await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/certify', { body: {} });
    assert.equal(blockOrphan.status, 409);
    assert.equal(blockOrphan.json.code, 'ORPHAN_REVOCATIONS_OPEN');

    // Execute all open revocation tickets for uar_q4_2026
    const revs = await httpReq(baseUrl, 'GET', '/api/revocations');
    for (const r of revs.json.revocations.filter((t) => t.campaignId === 'uar_q4_2026' && t.status !== 'completed')) {
      await httpReq(baseUrl, 'POST', `/api/revocations/${r.id}/execute`, {
        body: { executionProof: `Deprovisioned ${r.userEmail} in ${r.appName}` }
      });
    }
    assert.ok(orphanDec.json.revocationTicket.id);

    const sealed = await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/certify', { body: {} });
    assert.equal(sealed.status, 200);
    assert.equal(sealed.json.campaign.status, 'certified');
    assert.equal(sealed.json.certificate.typ, 'AFUR1');
    assert.equal(sealed.json.certificate.payload.summary.orphanedRemediated, 1);
  } finally {
    await app.close();
  }
});

test('13. Offline Ed25519 AFUR1 Verification & Tamper Rejection', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const camps = await httpReq(baseUrl, 'GET', '/api/campaigns');
    const q3 = camps.json.campaigns.find((c) => c.id === 'uar_q3_2026');
    const jwks = (await httpReq(baseUrl, 'GET', '/api/jwks.json', { token: null })).json;

    const ok = verifyUarCertificateOffline(q3.certificate.certificate, jwks);
    assert.equal(ok.valid, true);
    assert.equal(ok.payload.quarter, 'Q3-2026');

    const parts = q3.certificate.certificate.split('.');
    const tamperedPayload = Buffer.from(JSON.stringify({ ...ok.payload, quarter: 'Q9-TAMPERED' })).toString('base64url');
    const tampered = `${parts[0]}.${tamperedPayload}.${parts[2]}`;
    const bad = verifyUarCertificateOffline(tampered, jwks);
    assert.equal(bad.valid, false);
    assert.equal(bad.code, 'INVALID_SIGNATURE');
  } finally {
    await app.close();
  }
});

test('14. Zero-Downtime Dual-Key Ed25519 JWKS Rotation Keeps Old & New Certs Valid', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const q3Cert = (await httpReq(baseUrl, 'GET', '/api/campaigns/uar_q3_2026')).json.campaign.certificate.certificate;
    const rot = await httpReq(baseUrl, 'POST', '/api/crypto/rotate-signing-key', { body: {} });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.json.previousKid, rot.json.activeSigningKid);
    assert.equal(rot.json.jwks.keys.length, 2);

    // Issue a fresh JIT approval to mint a cert under the NEW signing key
    const jitAct = await httpReq(baseUrl, 'POST', '/api/jit/jit_seed_pending/decide', {
      body: { decision: 'approve', approverEmail: 'david.park@acmefincloud.io' }
    });
    assert.equal(jitAct.status, 200);
    assert.equal(jitAct.json.grant.certificate.kid, rot.json.activeSigningKid);

    const jwks = (await httpReq(baseUrl, 'GET', '/api/jwks.json', { token: null })).json;
    assert.equal(verifyUarCertificateOffline(q3Cert, jwks).valid, true);
    assert.equal(verifyJitGrantOffline(jitAct.json.grant.certificate.certificate, jwks).valid, true);
  } finally {
    await app.close();
  }
});

test('15. Zero-Leakage PIN-Gated Manager Certification Portal Scoping & PIN Guard', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const linkRes = await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/portal-links', {
      body: { reviewerEmail: 'elena.vance@acmefincloud.io', pin: '8842' }
    });
    assert.equal(linkRes.status, 201);
    const token = linkRes.json.link.token;

    const wrongPin = await httpReq(baseUrl, 'POST', '/api/portal/manager/unlock', {
      token: null,
      body: { token, pin: '0000' }
    });
    assert.equal(wrongPin.status, 403);
    assert.equal(wrongPin.json.code, 'INVALID_PIN');

    const unlocked = await httpReq(baseUrl, 'POST', '/api/portal/manager/unlock', {
      token: null,
      body: { token, pin: '8842' }
    });
    assert.equal(unlocked.status, 200);
    assert.equal(unlocked.json.items.length, 4);
    assert.ok(!unlocked.text.includes('sofia.morales'), 'Portal must NOT leak items assigned to other managers');

    // Attempt to decide David Park's assigned item via Elena's portal token -> 403 ITEM_NOT_ASSIGNED
    const cross = await httpReq(baseUrl, 'POST', '/api/portal/manager/decide', {
      token: null,
      body: { token, pin: '8842', itemId: 'uri_q4_sofia', decision: 'keep', justification: 'Cross-manager probe' }
    });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.code, 'ITEM_NOT_ASSIGNED');
  } finally {
    await app.close();
  }
});

test('16. Manager Portal End-to-End Decision & Instant JTI Token Revocation', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const linkRes = await httpReq(baseUrl, 'POST', '/api/campaigns/uar_q4_2026/portal-links', {
      body: { reviewerEmail: 'elena.vance@acmefincloud.io', pin: '4321' }
    });
    const { token, jti } = linkRes.json.link;

    const dec = await httpReq(baseUrl, 'POST', '/api/portal/manager/decide', {
      token: null,
      body: {
        token,
        pin: '4321',
        itemId: 'uri_q4_orphan',
        decision: 'revoke',
        justification: 'Confirmed Marcus Chen departed; revoke immediately.'
      }
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.item.decision, 'revoke');
    assert.ok(dec.json.revocationTicketId);

    const rev = await httpReq(baseUrl, 'POST', `/api/portal-links/${jti}/revoke`, { body: {} });
    assert.equal(rev.status, 200);

    const blocked = await httpReq(baseUrl, 'POST', '/api/portal/manager/unlock', {
      token: null,
      body: { token, pin: '4321' }
    });
    assert.equal(blocked.status, 401);
    assert.equal(blocked.json.code, 'TOKEN_REVOKED');
  } finally {
    await app.close();
  }
});

test('17. JIT Request Policy Bounds (TTL Cap & Inactive Identity Rejection)', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const terminatedReq = await httpReq(baseUrl, 'POST', '/api/jit', {
      body: {
        identityId: 'usr_marcus',
        appId: 'app_snowflake',
        role: 'analyst_admin',
        ttlMinutes: 60,
        justification: 'Terminated user requesting elevation'
      }
    });
    assert.equal(terminatedReq.status, 409);
    assert.equal(terminatedReq.json.code, 'IDENTITY_INACTIVE');

    const badTtl = await httpReq(baseUrl, 'POST', '/api/jit', {
      body: {
        identityId: 'usr_liam',
        appId: 'app_pg_ledger',
        role: 'db_ro_debug',
        ttlMinutes: 600,
        justification: 'Exceeding 120m maxJitTtlMinutes for postgres ledger'
      }
    });
    assert.equal(badTtl.status, 400);
    assert.equal(badTtl.json.code, 'TTL_OUT_OF_BOUNDS');

    const valid = await httpReq(baseUrl, 'POST', '/api/jit', {
      body: {
        identityId: 'usr_liam',
        appId: 'app_snowflake',
        role: 'bi_temp_admin',
        ttlMinutes: 90,
        ticketRef: 'INC-9001',
        justification: 'Diagnosing nightly ETL warehouse stall for Q4 reporting.'
      }
    });
    assert.equal(valid.status, 201);
    assert.equal(valid.json.grant.requiredApprovals, 1);
  } finally {
    await app.close();
  }
});

test('18. JIT SoD Toxic-Combination Pre-Flight Hard-Block & Admin Waiver Override', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    // Sofia already holds stripe-treasury:payout_initiator -> requesting postgres-ledger:db_superuser violates SOD-002
    const blocked = await httpReq(baseUrl, 'POST', '/api/jit', {
      body: {
        identityId: 'usr_sofia',
        appId: 'app_pg_ledger',
        role: 'db_superuser',
        privilegeLevel: 'super_admin',
        ttlMinutes: 60,
        justification: 'Need direct DB ledger access during reconciliation.'
      }
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'SOD_TOXIC_COMBO_BLOCKED');

    // Admin explicit break-glass waiver allowed and logged
    const waived = await httpReq(baseUrl, 'POST', '/api/jit', {
      body: {
        identityId: 'usr_sofia',
        appId: 'app_pg_ledger',
        role: 'db_superuser',
        privilegeLevel: 'super_admin',
        ttlMinutes: 60,
        sodWaiverApproved: true,
        justification: 'CISO break-glass waiver INC-7777 with dual screen-recording.'
      }
    });
    assert.equal(waived.status, 201);
    assert.equal(waived.json.grant.sodCheck.waiverApplied, true);
  } finally {
    await app.close();
  }
});

test('19. JIT Dual-Control Quorum, Self-Approval Prohibition & Duplicate Approver Block', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const reqRes = await httpReq(baseUrl, 'POST', '/api/jit', {
      body: {
        identityId: 'usr_liam',
        appId: 'app_aws_prod',
        role: 'rds_failover_operator',
        privilegeLevel: 'admin',
        ttlMinutes: 60,
        justification: 'Failover drill for primary RDS cluster in us-east-1.'
      }
    });
    const grantId = reqRes.json.grant.id;
    assert.equal(reqRes.json.grant.requiredApprovals, 2);

    const selfApp = await httpReq(baseUrl, 'POST', `/api/jit/${grantId}/decide`, {
      body: { decision: 'approve', approverEmail: 'liam.oconnor@acmefincloud.io' }
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.code, 'SELF_APPROVAL_FORBIDDEN');

    const first = await httpReq(baseUrl, 'POST', `/api/jit/${grantId}/decide`, {
      body: { decision: 'approve', approverEmail: 'elena.vance@acmefincloud.io' }
    });
    assert.equal(first.status, 200);
    assert.equal(first.json.activated, false);
    assert.equal(first.json.grant.status, 'pending_approval');

    const dup = await httpReq(baseUrl, 'POST', `/api/jit/${grantId}/decide`, {
      body: { decision: 'approve', approverEmail: 'elena.vance@acmefincloud.io' }
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_APPROVER');

    const second = await httpReq(baseUrl, 'POST', `/api/jit/${grantId}/decide`, {
      body: { decision: 'approve', approverEmail: 'david.park@acmefincloud.io' }
    });
    assert.equal(second.status, 200);
    assert.equal(second.json.activated, true);
    assert.equal(second.json.grant.status, 'active');
    assert.equal(second.json.grant.certificate.typ, 'AFJG1');
  } finally {
    await app.close();
  }
});

test('20. Offline JIT Verification & Express requireActiveJitGrant Middleware', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const jwks = (await httpReq(baseUrl, 'GET', '/api/jwks.json', { token: null })).json;
    const grants = (await httpReq(baseUrl, 'GET', '/api/jit')).json.grants;
    const active = grants.find((g) => g.id === 'jit_seed_active');
    const cert = active.certificate.certificate;

    const mw = requireActiveJitGrant({
      jwks,
      expectedAppId: 'app_pg_ledger',
      expectedRole: 'incident_readonly'
    });

    const mockRes = () => {
      const state = { statusCode: 200, headers: {}, body: '' };
      return {
        state,
        set statusCode(v) { state.statusCode = v; },
        get statusCode() { return state.statusCode; },
        setHeader(k, v) { state.headers[k] = v; },
        end(b) { state.body = b; }
      };
    };

    // Missing header -> 403
    const rMissing = mockRes();
    await mw({ headers: {} }, rMissing, () => assert.fail('Should not call next'));
    assert.equal(rMissing.state.statusCode, 403);

    // Valid certificate -> calls next and attaches req.jitGrant
    let nextCalled = false;
    const reqOk = { headers: { 'x-accessforge-jit-cert': cert } };
    await mw(reqOk, mockRes(), () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(reqOk.jitGrant.sub, 'liam.oconnor@acmefincloud.io');

    // Wrong role -> 403 JIT_ROLE_MISMATCH
    const mwWrongRole = requireActiveJitGrant({ jwks, expectedAppId: 'app_pg_ledger', expectedRole: 'db_superuser' });
    const rRole = mockRes();
    await mwWrongRole({ headers: { 'x-accessforge-jit-cert': cert } }, rRole, () => assert.fail('Should not call next'));
    assert.equal(rRole.state.statusCode, 403);
    assert.ok(rRole.state.body.includes('JIT_ROLE_MISMATCH'));

    // Expired timestamp -> 403 JIT_CERT_EXPIRED
    const expiredCheck = verifyJitGrantOffline(cert, jwks, { nowSec: Math.floor(Date.now() / 1000) + 86400 });
    assert.equal(expiredCheck.valid, false);
    assert.equal(expiredCheck.code, 'JIT_CERT_EXPIRED');
  } finally {
    await app.close();
  }
});

test('21. JIT Emergency Early Revoke & Auto-Revoke TTL Reaper', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    // Activate pending grant and then early-revoke it
    await httpReq(baseUrl, 'POST', '/api/jit/jit_seed_pending/decide', {
      body: { decision: 'approve', approverEmail: 'david.park@acmefincloud.io' }
    });
    const early = await httpReq(baseUrl, 'POST', '/api/jit/jit_seed_pending/revoke', {
      body: { reason: 'Incident resolved early' }
    });
    assert.equal(early.status, 200);
    assert.equal(early.json.grant.status, 'revoked');

    // Reap jit_seed_active by simulating clock +3 hours
    const futureIso = new Date(Date.now() + 3 * 3600000).toISOString();
    const reap = await httpReq(baseUrl, 'POST', '/api/jit/reap', { body: { nowIso: futureIso } });
    assert.equal(reap.status, 200);
    assert.equal(reap.json.reapedCount, 1);
    assert.equal(reap.json.expiredGrants[0].id, 'jit_seed_active');
    assert.equal(reap.json.expiredGrants[0].status, 'expired');

    const tempEnt = app.state.entitlements.find((e) => e.id === 'ent_11');
    assert.equal(tempEnt.status, 'expired');
  } finally {
    await app.close();
  }
});

test('22. Idempotent 24h-Cooldown Governance SLA Sweep', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const t0 = new Date(Date.now() + 3 * 3600000).toISOString();
    const first = await httpReq(baseUrl, 'POST', '/api/sweep', { body: { nowIso: t0 } });
    assert.equal(first.status, 200);
    assert.ok(first.json.alertsEmitted >= 2);
    assert.equal(first.json.expiredJit.length, 1);
    assert.ok(first.json.newOrphanAlerts.length >= 1);

    // Immediate second sweep within 24h cooldown emits 0 duplicate alerts
    const t1 = new Date(Date.parse(t0) + 60000).toISOString();
    const second = await httpReq(baseUrl, 'POST', '/api/sweep', { body: { nowIso: t1 } });
    assert.equal(second.status, 200);
    assert.equal(second.json.alertsEmitted, 0);

    // Sweep after +25 hours re-emits persistent orphan alert
    const t2 = new Date(Date.parse(t0) + 25 * 3600000).toISOString();
    const third = await httpReq(baseUrl, 'POST', '/api/sweep', { body: { nowIso: t2 } });
    assert.equal(third.status, 200);
    assert.ok(third.json.newOrphanAlerts.length >= 1);
  } finally {
    await app.close();
  }
});

test('23. AES-256-GCM AAD-Bound Evidence Vault & Zero-Downtime KEK Re-Wrap Rotation', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const secretPayload = 'CONFIDENTIAL_OKTA_FEED_USER_LIST_2026';
    const up = await httpReq(baseUrl, 'POST', '/api/evidence', {
      body: { title: 'HR Termination Feed', category: 'hr_termination_feed', content: secretPayload }
    });
    assert.equal(up.status, 201);
    const artId = up.json.artifact.id;

    // Ensure raw stored artifact is encrypted and does not contain plaintext
    const stored = app.state.evidenceArtifacts.find((a) => a.id === artId);
    assert.ok(!JSON.stringify(stored).includes(secretPayload));
    const oldKid = stored.envelope.kid;

    // Tampered AAD must fail decryption
    assert.throws(() => decryptVaultBlob(stored.envelope, app.state.vaultKeys, 'tampered:aad'));

    // Rotate Vault KEK and re-wrap all artifacts
    const rot = await httpReq(baseUrl, 'POST', '/api/crypto/rotate-vault-key', { body: {} });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.json.activeVaultKid, oldKid);
    assert.ok(rot.json.rewrappedCount >= 2);
    assert.equal(stored.envelope.kid, rot.json.activeVaultKid);

    // Decrypt via API still yields exact plaintext
    const dec = await httpReq(baseUrl, 'GET', `/api/evidence/${artId}/decrypt`);
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, secretPayload);
    assert.equal(dec.json.vaultKid, rot.json.activeVaultKid);
  } finally {
    await app.close();
  }
});

test('24. SSRF Guard & Live Dual-Secret HMAC-SHA256 Webhook Delivery + Middleware Verification', async () => {
  const { app, baseUrl } = await startTestServer({ allowLoopbackWebhooks: false });
  try {
    const ssrfTargets = [
      'http://169.254.169.254/latest/meta-data',
      'http://10.0.0.12/internal',
      'http://[::ffff:127.0.0.1]/hook',
      'http://admin:secret@hooks.example.com/wh',
      'http://service.internal/notify'
    ];
    for (const url of ssrfTargets) {
      const r = await httpReq(baseUrl, 'POST', '/api/webhooks', { body: { name: 'Bad', url } });
      assert.equal(r.status, 400, `SSRF should block ${url}`);
      assert.equal(r.json.code, 'SSRF_BLOCKED');
    }
  } finally {
    await app.close();
  }

  // Live loopback webhook with dual-secret rotation
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
  const sinkPort = sink.address().port;

  const { app: app2, baseUrl: baseUrl2 } = await startTestServer({ allowLoopbackWebhooks: true });
  try {
    const wh = await httpReq(baseUrl2, 'POST', '/api/webhooks', {
      body: { name: 'Local SecOps Sink', url: `http://127.0.0.1:${sinkPort}/hook`, secret: 'whsec_old_111' }
    });
    assert.equal(wh.status, 201);
    const whId = wh.json.webhook.id;

    const rot = await httpReq(baseUrl2, 'POST', `/api/webhooks/${whId}/rotate-secret`, {
      body: { newSecret: 'whsec_new_222', graceHours: 24 }
    });
    assert.equal(rot.status, 200);

    const testFire = await httpReq(baseUrl2, 'POST', `/api/webhooks/${whId}/test`, { body: {} });
    assert.equal(testFire.status, 200);
    assert.equal(testFire.json.delivery.status, 'delivered');
    assert.equal(received.length, 1);

    const sigHeader = received[0].headers['x-accessforge-signature'];
    assert.ok(sigHeader.includes('v1='));
    assert.ok(sigHeader.includes('v1_prev='));
    assert.equal(verifyWebhookSignature(received[0].rawBody, sigHeader, 'whsec_new_222').valid, true);
    assert.equal(verifyWebhookSignature(received[0].rawBody, sigHeader, 'whsec_old_111').valid, true);

    let mwOk = false;
    const whMw = accessForgeWebhookMiddleware({ secret: 'whsec_new_222', previousSecret: 'whsec_old_111' });
    whMw(received[0], { setHeader() {}, end() {} }, () => { mwOk = true; });
    assert.equal(mwOk, true);
  } finally {
    await app2.close();
    await new Promise((resolve) => sink.close(resolve));
  }
});

test('25. Tamper-Evident SHA-256 Hash-Chained Audit Ledger & Tamper Detection', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    await httpReq(baseUrl, 'POST', '/api/sweep', { body: {} });
    const ok = await httpReq(baseUrl, 'GET', '/api/audit/verify');
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);
    assert.ok(ok.json.checked >= 2);

    // Tamper with entry #1
    app.state.auditLog[0].actor = 'malicious_editor';
    const tampered = verifyAuditChain(app.state.auditLog);
    assert.equal(tampered.valid, false);
    assert.equal(tampered.brokenAtSeq, 1);
  } finally {
    await app.close();
  }
});

test('26. Formula-Safe UTF-8 BOM CSV Exporters Neutralize Excel Injection', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    await httpReq(baseUrl, 'POST', '/api/entitlements', {
      body: {
        identityId: 'usr_liam',
        appId: 'app_snowflake',
        role: '=CMD|\'/C calc\'!A0',
        privilegeLevel: 'read'
      }
    });

    const entCsv = await httpReq(baseUrl, 'GET', '/api/exports/entitlements.csv');
    assert.equal(entCsv.status, 200);
    assert.ok(entCsv.text.startsWith('\uFEFF'), 'CSV must start with UTF-8 BOM');
    assert.ok(entCsv.text.includes('"\'=CMD|\'/C calc\'!A0"'), 'Leading = formula must be neutralized');

    const campCsv = await httpReq(baseUrl, 'GET', '/api/exports/campaigns/uar_q4_2026/items.csv');
    assert.equal(campCsv.status, 200);
    assert.ok(campCsv.text.startsWith('\uFEFF'));

    const jitCsv = await httpReq(baseUrl, 'GET', '/api/exports/jit.csv');
    assert.equal(jitCsv.status, 200);
    assert.ok(jitCsv.text.startsWith('\uFEFF'));

    const revCsv = await httpReq(baseUrl, 'GET', '/api/exports/revocations.csv');
    assert.equal(revCsv.status, 200);
    assert.ok(revCsv.text.startsWith('\uFEFF'));
  } finally {
    await app.close();
  }
});

test('27. XSS-Safe A4 SOC2 CC6.2 Evidence Pack HTML, Prometheus /metrics & Forensic Bundle', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    await httpReq(baseUrl, 'POST', '/api/campaigns', {
      body: { name: 'Q4 <script>alert("xss")</script> Audit' }
    });

    const htmlRes = await httpReq(baseUrl, 'GET', '/api/exports/soc2-evidence-pack.html');
    assert.equal(htmlRes.status, 200);
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
    assert.ok(!htmlRes.text.includes('<script>alert("xss")</script>'));

    const metrics = await httpReq(baseUrl, 'GET', '/metrics', { token: null });
    assert.equal(metrics.status, 200);
    assert.ok(metrics.text.includes('accessforge_compliance_score'));
    assert.ok(metrics.text.includes('accessforge_orphaned_accounts_total'));
    assert.ok(metrics.text.includes('accessforge_audit_chain_valid 1'));

    const forensic = await httpReq(baseUrl, 'GET', '/api/exports/forensic-bundle.json');
    assert.equal(forensic.status, 200);
    assert.equal(forensic.json.schemaVersion, 'accessforge-forensic-v1');
    assert.equal(forensic.json.auditVerification.valid, true);
    assert.ok(Array.isArray(forensic.json.jwks.keys));
  } finally {
    await app.close();
  }
});

test('28. Atomic Disk Persistence Reload Preserves State, Vault Decryption & Audit Chain', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'accessforge-persist-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const srv1 = await startTestServer({ dataFile });
  let evId;
  try {
    const up = await httpReq(srv1.baseUrl, 'POST', '/api/evidence', {
      body: { title: 'Persisted Evidence', category: 'idp_snapshot', content: 'PERSISTED_SECRET_OK' }
    });
    evId = up.json.artifact.id;
    await httpReq(srv1.baseUrl, 'POST', '/api/campaigns', { body: { name: 'Persisted Campaign' } });
  } finally {
    await srv1.app.close();
  }

  const srv2 = await startTestServer({ dataFile });
  try {
    const camps = await httpReq(srv2.baseUrl, 'GET', '/api/campaigns');
    assert.ok(camps.json.campaigns.some((c) => c.name === 'Persisted Campaign'));
    const dec = await httpReq(srv2.baseUrl, 'GET', `/api/evidence/${evId}/decrypt`);
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'PERSISTED_SECRET_OK');
    const audit = await httpReq(srv2.baseUrl, 'GET', '/api/audit/verify');
    assert.equal(audit.json.valid, true);
  } finally {
    await srv2.app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('29. Official SDK (AccessForgeClient) & Async CLI (bin/accessforge.js) End-to-End', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const sdk = new AccessForgeClient({ baseUrl, apiKey: DEMO_ADMIN_KEY });
    const ov = await sdk.getOverview();
    assert.equal(ov.workspace.name, 'Acme FinCloud Corp');
    const sod = await sdk.listSodViolations();
    assert.equal(sod.count, 1);
    const q3 = (await sdk.listCampaigns()).campaigns.find((c) => c.id === 'uar_q3_2026');

    const cliPath = path.join(__dirname, '..', 'bin', 'accessforge.js');
    const statusRes = await execFileAsync(
      process.execPath,
      [cliPath, 'status', '--url', baseUrl, '--key', DEMO_ADMIN_KEY],
      { encoding: 'utf8' }
    );
    const statusOut = JSON.parse(statusRes.stdout);
    assert.equal(statusOut.workspace, 'Acme FinCloud Corp');
    assert.equal(statusOut.audit.valid, true);

    const verifyRes = await execFileAsync(
      process.execPath,
      [cliPath, 'verify-cert', '--url', baseUrl, '--cert', q3.certificate.certificate, '--type', 'AFUR1'],
      { encoding: 'utf8' }
    );
    const verifyOut = JSON.parse(verifyRes.stdout);
    assert.equal(verifyOut.valid, true);

    const auditRes = await execFileAsync(
      process.execPath,
      [cliPath, 'audit-verify', '--url', baseUrl, '--key', DEMO_ADMIN_KEY],
      { encoding: 'utf8' }
    );
    const auditOut = JSON.parse(auditRes.stdout);
    assert.equal(auditOut.valid, true);
  } finally {
    await app.close();
  }
});

test('30. 1-Line Shadow-DOM Widget, CSP Hygiene & 100% UI-to-API Route Parity', async () => {
  const { app, baseUrl } = await startTestServer();
  try {
    const assets = ['/', '/portal', '/app.js', '/portal.js', '/styles.css', '/widget.js'];
    for (const a of assets) {
      const r = await httpReq(baseUrl, 'GET', a, { token: null });
      assert.equal(r.status, 200, `Static asset ${a} must return 200`);
    }

    const indexHtml = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
    const portalHtml = fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.html'), 'utf8');
    assert.ok(!/\sonclick=/i.test(indexHtml), 'index.html must not have inline onclick handlers (CSP)');
    assert.ok(!/\sonclick=/i.test(portalHtml), 'portal.html must not have inline onclick handlers (CSP)');

    // Route parity check: every /api/... path literal in app.js, portal.js, widget.js must exist in server.js
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'].map((f) =>
      fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8')
    );
    const uiRoutes = new Set();
    for (const src of uiFiles) {
      const matches = src.match(/\/api\/[a-zA-Z0-9_/.:-]+/g) || [];
      for (const m of matches) uiRoutes.add(m);
    }
    assert.ok(uiRoutes.size >= 15, 'Should discover all UI API routes');
    for (const route of uiRoutes) {
      const normalized = route.replace(/\/$/, '');
      const hasStatic = serverSrc.includes(`'${normalized}'`) || serverSrc.includes(`"${normalized}"`);
      const prefixSegment = normalized.split('/').slice(0, 3).join('/');
      const hasDynamic = serverSrc.includes(prefixSegment.replace(/\//g, '\\/'));
      assert.ok(hasStatic || hasDynamic, `UI route ${route} must match a handler in src/server.js`);
    }
  } finally {
    await app.close();
  }
});
