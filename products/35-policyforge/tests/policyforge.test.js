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

const { createPolicyForgeServer } = require('../src/server');
const { verifyAuditChain, encryptVaultBlob, decryptVaultBlob, generateVaultKey } = require('../src/security');
const {
  PolicyForgeClient,
  verifyPolicyReceiptOffline,
  verifyWaiverCertificateOffline,
  verifyCampaignCertificateOffline,
  verifyWebhookSignature,
  requirePolicyAcknowledged,
  policyForgeWebhookMiddleware
} = require('../sdk/index');

const ADMIN_KEY = 'pf_adm_demo_policyforge_master_key_2026';
const COMPLIANCE_KEY = 'pf_cmp_demo_compliance_lead_key_2026';
const HR_KEY = 'pf_hr_demo_hr_operations_key_2026';
const OBSERVER_KEY = 'pf_obs_demo_auditor_readonly_key_2026';

async function startTestInstance(extraOpts = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'policyforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  const inst = createPolicyForgeServer({
    dataFile,
    allowLoopbackWebhooks: true,
    ...extraOpts
  });
  await new Promise((resolve) => inst.server.listen(0, '127.0.0.1', resolve));
  const { port } = inst.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const admin = new PolicyForgeClient({ baseUrl, apiKey: ADMIN_KEY });
  return {
    ...inst,
    baseUrl,
    dataFile,
    tmpDir,
    admin,
    async close() {
      await new Promise((resolve) => inst.server.close(resolve));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

async function rawFetch(url, opts = {}) {
  const res = await fetch(url, opts);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* plain */ }
  return { status: res.status, headers: res.headers, text, json };
}

test('01. Health, Public Widget Summary & Zero-Leakage Check', async () => {
  const app = await startTestInstance();
  try {
    const h = await rawFetch(`${app.baseUrl}/health`);
    assert.equal(h.status, 200);
    assert.equal(h.json.service, 'policyforge');

    const pub = await rawFetch(`${app.baseUrl}/api/public/summary`);
    assert.equal(pub.status, 200);
    assert.equal(pub.json.workspaceName, 'Acme Cloud Technologies, Inc.');
    assert.equal(pub.json.auditChainValid, true);
    assert.ok(pub.json.publishedPolicies >= 4);
    // Zero-leakage: no employee emails, internal risk notes, or secrets
    assert.ok(!pub.text.includes('elena.vance@acmecloud.io'));
    assert.ok(!pub.text.includes('internalRiskNotes'));
    assert.ok(!pub.text.includes('pf_adm_'));
  } finally {
    await app.close();
  }
});

test('02. Executive Overview Posture & Annual Policy Review Radar', async () => {
  const app = await startTestInstance();
  try {
    const ov = await app.admin.getOverview();
    assert.equal(ov.role, 'admin');
    assert.equal(ov.auditChain.valid, true);
    assert.ok(ov.posture.policies.published >= 4);
    assert.ok(ov.posture.policies.reviewDueSoon >= 1);
    assert.ok(ov.posture.acknowledgements.overdue >= 1);
    assert.ok(ov.posture.onboardingGaps.length >= 1);
    assert.ok(ov.reviewRadar.dueSoonCount >= 1);
  } finally {
    await app.close();
  }
});

test('03. Policy Lifecycle: Draft Creation, Publish, Semantic Bump & Line Diff', async () => {
  const app = await startTestInstance();
  try {
    const created = await app.admin.createPolicy({
      title: 'Remote Work & Endpoint Security',
      category: 'SECURITY',
      frameworks: ['SOC2', 'ISO27001'],
      contentMarkdown: '# Remote Work\nLine A: Use VPN.\nLine B: Lock screen in 5m.',
      publishNow: false
    });
    assert.equal(created.policy.status, 'DRAFT');
    assert.equal(created.policy.currentVersion, null);

    const pub1 = await app.admin.publishPolicy(created.policy.id, {});
    assert.equal(pub1.policy.status, 'PUBLISHED');
    assert.equal(pub1.policy.currentVersion, '1.0.0');

    const pub2 = await app.admin.publishPolicy(created.policy.id, {
      bump: 'major',
      changeSummary: 'Mandate hardware FIDO2 keys & 2m screen lock',
      contentMarkdown: '# Remote Work\nLine A: Use VPN.\nLine B: Lock screen in 2m.\nLine C: Enforce FIDO2 MFA.'
    });
    assert.equal(pub2.version.version, '2.0.0');
    assert.equal(pub2.requiresReattestation, true);

    const diffRes = await app.admin.getPolicyDiff(created.policy.id, '1.0.0', '2.0.0');
    assert.equal(diffRes.fromVersion, '1.0.0');
    assert.equal(diffRes.toVersion, '2.0.0');
    assert.equal(diffRes.diff.addedCount, 2);
    assert.equal(diffRes.diff.removedCount, 1);
  } finally {
    await app.close();
  }
});

test('04. Minor/Patch Policy Bump Does Not Force Re-Attestation Unless Requested', async () => {
  const app = await startTestInstance();
  try {
    const list = await app.admin.listPolicies();
    const privacy = list.policies.find((p) => p.slug === 'data-classification-privacy-policy');
    const minorPub = await app.admin.publishPolicy(privacy.id, {
      bump: 'patch',
      changeSummary: 'Fixed punctuation typo',
      contentMarkdown: '# Data Classification & Privacy Policy\nMinor typo fix.'
    });
    assert.equal(minorPub.version.version, '1.0.1');
    assert.equal(minorPub.requiresReattestation, false);

    const forcedPub = await app.admin.publishPolicy(privacy.id, {
      bump: 'minor',
      forceReattest: true,
      changeSummary: 'Added explicit GDPR SCC clause',
      contentMarkdown: '# Data Classification & Privacy Policy\nGDPR SCC clause added.'
    });
    assert.equal(forcedPub.version.version, '1.1.0');
    assert.equal(forcedPub.requiresReattestation, true);
  } finally {
    await app.close();
  }
});

test('05. Audience Scoping & Terminated Employee Exclusion in Campaigns', async () => {
  const app = await startTestInstance();
  try {
    const list = await app.admin.listPolicies();
    const engPolicy = list.policies.find((p) => p.slug === 'secure-sdlc-change-policy');
    const launched = await app.admin.createCampaign({
      name: 'Engineering SDLC Spot Check',
      type: 'AD_HOC',
      policyIds: [engPolicy.id]
    });
    const asgs = await app.admin.listAssignments({ campaignId: launched.campaign.id });
    assert.ok(asgs.assignments.length >= 3);
    // Only Engineering & Security staff included; Sales/Finance/Terminated excluded
    for (const a of asgs.assignments) {
      assert.ok(['Engineering', 'Security'].includes(a.department));
      assert.notEqual(a.employeeEmail, 'jordan.ex@acmecloud.io');
      assert.notEqual(a.employeeEmail, 'liam.brooks@acmecloud.io');
    }
  } finally {
    await app.close();
  }
});

test('06. Campaign Receipt Reuse Avoids Redundant Sign-Offs for Unchanged Versions', async () => {
  const app = await startTestInstance();
  try {
    const list = await app.admin.listPolicies();
    const infosec = list.policies.find((p) => p.slug === 'information-security-policy');
    const launched = await app.admin.createCampaign({
      name: 'Reuse Check Campaign',
      type: 'AD_HOC',
      policyIds: [infosec.id],
      employeeEmails: ['elena.vance@acmecloud.io', 'liam.brooks@acmecloud.io'],
      reuseValidReceipts: true
    });
    const asgs = await app.admin.listAssignments({ campaignId: launched.campaign.id });
    const elenaAsg = asgs.assignments.find((a) => a.employeeEmail === 'elena.vance@acmecloud.io');
    const liamAsg = asgs.assignments.find((a) => a.employeeEmail === 'liam.brooks@acmecloud.io');
    assert.equal(elenaAsg.status, 'ACKNOWLEDGED');
    assert.equal(elenaAsg.reusedReceipt, true);
    assert.equal(liamAsg.status, 'PENDING');
  } finally {
    await app.close();
  }
});

test('07. Comprehension Quiz Gate Rejects Wrong Answers & Passes Correct Answers', async () => {
  const app = await startTestInstance();
  try {
    const asgs = await app.admin.listAssignments({
      employeeEmail: 'priya.nair@acmecloud.io',
      policyId: 'acceptable-use-genai-policy',
      status: 'PENDING'
    });
    assert.equal(asgs.assignments.length, 1);
    const target = asgs.assignments[0];

    await assert.rejects(
      () => app.admin.acknowledgeAssignment(target.id, {
        signerName: 'Priya Nair',
        contentSha256: target.contentSha256,
        readSeconds: 30,
        quizAnswers: { ai_q1: 0 }
      }),
      (err) => err.statusCode === 422 && err.code === 'QUIZ_FAILED'
    );

    const ok = await app.admin.acknowledgeAssignment(target.id, {
      signerName: 'Priya Nair',
      contentSha256: target.contentSha256,
      readSeconds: 30,
      quizAnswers: { ai_q1: 1 }
    });
    assert.equal(ok.assignment.status, 'ACKNOWLEDGED');
    assert.equal(ok.receipt.quizScorePct, 100);
    assert.ok(ok.receipt.certificate.split('.').length === 3);
  } finally {
    await app.close();
  }
});

test('08. Anti-Rubber-Stamp Timer: Soft Flag vs Strict Read Timer Hard Block', async () => {
  const app = await startTestInstance();
  try {
    const strictPol = await app.admin.createPolicy({
      title: 'Strict HIPAA PHI Access Policy',
      category: 'PRIVACY',
      frameworks: ['HIPAA'],
      minReadSeconds: 30,
      strictReadTimer: true,
      publishNow: true,
      contentMarkdown: '# HIPAA Policy\nRead carefully before signing.'
    });
    const cmp = await app.admin.createCampaign({
      name: 'HIPAA Strict Campaign',
      type: 'AD_HOC',
      policyIds: [strictPol.policy.id],
      employeeEmails: ['tomas.silva@acmecloud.io']
    });
    const asg = (await app.admin.listAssignments({ campaignId: cmp.campaign.id })).assignments[0];

    await assert.rejects(
      () => app.admin.acknowledgeAssignment(asg.id, {
        signerName: 'Tomas Silva',
        contentSha256: asg.contentSha256,
        readSeconds: 4
      }),
      (err) => err.statusCode === 422 && err.code === 'READ_TIMER_NOT_MET'
    );

    const passed = await app.admin.acknowledgeAssignment(asg.id, {
      signerName: 'Tomas Silva',
      contentSha256: asg.contentSha256,
      readSeconds: 35
    });
    assert.equal(passed.assignment.rubberStampFlag, false);

    // Soft flag on seeded policy with strictReadTimer=false
    const softAsg = (await app.admin.listAssignments({
      employeeEmail: 'tomas.silva@acmecloud.io',
      policyId: 'data-classification-privacy-policy',
      status: 'PENDING'
    })).assignments[0];
    const flagged = await app.admin.acknowledgeAssignment(softAsg.id, {
      signerName: 'Tomas Silva',
      contentSha256: softAsg.contentSha256,
      readSeconds: 2
    });
    assert.equal(flagged.assignment.rubberStampFlag, true);
  } finally {
    await app.close();
  }
});

test('09. Content SHA-256 Mismatch Guard Prevents Signing Stale Policy Text', async () => {
  const app = await startTestInstance();
  try {
    const asg = (await app.admin.listAssignments({
      employeeEmail: 'liam.brooks@acmecloud.io',
      policyId: 'data-classification-privacy-policy',
      status: 'PENDING'
    })).assignments[0];

    await assert.rejects(
      () => app.admin.acknowledgeAssignment(asg.id, {
        signerName: 'Liam Brooks',
        contentSha256: 'deadbeef00000000000000000000000000000000000000000000000000000000',
        readSeconds: 20
      }),
      (err) => err.statusCode === 409 && err.code === 'CONTENT_HASH_MISMATCH'
    );
  } finally {
    await app.close();
  }
});

test('10. Ed25519 PFPA1 Receipt Offline Verification & Dual-Key JWKS Rotation', async () => {
  const app = await startTestInstance();
  try {
    const receiptsBefore = await app.admin.listReceipts({ employeeEmail: 'elena.vance@acmecloud.io' });
    const oldCert = receiptsBefore.receipts[0].certificate;
    const jwks1 = await app.admin.getJwks();
    const v1 = verifyPolicyReceiptOffline(oldCert, jwks1);
    assert.equal(v1.valid, true);
    assert.equal(v1.payload.employeeEmail, 'elena.vance@acmecloud.io');

    // Rotate Ed25519 signing key
    const rot = await app.admin.rotateSigningKey();
    assert.notEqual(rot.activeSigningKid, rot.previousKid);
    assert.equal(rot.totalVerifyKeys, 2);

    // Sign a new assignment under rotated key
    const pendingAsg = (await app.admin.listAssignments({
      employeeEmail: 'tomas.silva@acmecloud.io',
      policyId: 'data-classification-privacy-policy',
      status: 'PENDING'
    })).assignments[0];
    const ack = await app.admin.acknowledgeAssignment(pendingAsg.id, {
      signerName: 'Tomas Silva',
      contentSha256: pendingAsg.contentSha256,
      readSeconds: 25
    });
    assert.equal(ack.receipt.kid, rot.activeSigningKid);

    // Both old and new receipts verify offline against rotated JWKS
    const jwks2 = await app.admin.getJwks();
    assert.equal(jwks2.keys.length, 2);
    assert.equal(verifyPolicyReceiptOffline(oldCert, jwks2).valid, true);
    assert.equal(verifyPolicyReceiptOffline(ack.receipt.certificate, jwks2).valid, true);

    // Tampered certificate must fail
    const tampered = `${ack.receipt.certificate.slice(0, -4)}AAAA`;
    assert.equal(verifyPolicyReceiptOffline(tampered, jwks2).valid, false);
  } finally {
    await app.close();
  }
});

test('11. Campaign Close & Ed25519 PFCP1 Campaign Certificate Offline Verification', async () => {
  const app = await startTestInstance();
  try {
    const campaigns = await app.admin.listCampaigns();
    const annual = campaigns.campaigns[0];
    const closed = await app.admin.closeCampaign(annual.id);
    assert.equal(closed.campaign.status, 'CLOSED');
    assert.ok(closed.certificate.certificate);

    const jwks = await app.admin.getJwks();
    const v = verifyCampaignCertificateOffline(closed.certificate.certificate, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.campaignId, annual.id);
    assert.equal(v.typ, 'PFCP1');
  } finally {
    await app.close();
  }
});

test('12. Policy Exception Waiver: Strict SoD Blocks Self-Approval', async () => {
  const app = await startTestInstance();
  try {
    const pol = (await app.admin.listPolicies()).policies[0];
    const created = await app.admin.requestWaiver({
      policyId: pol.id,
      requesterEmail: 'elena.vance@acmecloud.io',
      riskLevel: 'MEDIUM',
      durationDays: 30,
      justification: 'Testing hardware HSM migration requiring temporary bastion exception.',
      compensatingControls: ['Dedicated audit logging enabled']
    });
    await assert.rejects(
      () => app.admin.decideWaiver(created.waiver.id, {
        decision: 'APPROVE',
        approverEmail: 'elena.vance@acmecloud.io'
      }),
      (err) => err.statusCode === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );
  } finally {
    await app.close();
  }
});

test('13. Exception Waiver: Dual-Control HIGH Risk Approval, Duplicate Approver Block & PFEX1 Cert', async () => {
  const app = await startTestInstance();
  try {
    const waivers = await app.admin.listWaivers();
    const pendingHigh = waivers.waivers.find((w) => w.status === 'PENDING_SECOND_APPROVAL');
    assert.ok(pendingHigh);
    assert.equal(pendingHigh.approvals.length, 1);

    // Same first approver (elena.vance) cannot provide second approval
    await assert.rejects(
      () => app.admin.decideWaiver(pendingHigh.id, {
        decision: 'APPROVE',
        approverEmail: 'elena.vance@acmecloud.io'
      }),
      (err) => err.statusCode === 409 && err.code === 'DUPLICATE_APPROVER_FORBIDDEN'
    );

    // Distinct second approver (claire.dubois) completes dual control & seals PFEX1
    const approved = await app.admin.decideWaiver(pendingHigh.id, {
      decision: 'APPROVE',
      approverEmail: 'claire.dubois@acmecloud.io',
      note: 'Second approval verified compensating controls'
    });
    assert.equal(approved.waiver.status, 'APPROVED');
    assert.equal(approved.waiver.approvals.length, 2);
    assert.ok(approved.waiver.certificate);

    const jwks = await app.admin.getJwks();
    const verified = verifyWaiverCertificateOffline(approved.waiver.certificate, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.waiverId, pendingHigh.id);
    assert.equal(verified.payload.approvals.length, 2);
  } finally {
    await app.close();
  }
});

test('14. Exception Waiver TTL Cap Guard & Revocation', async () => {
  const app = await startTestInstance();
  try {
    const pol = (await app.admin.listPolicies()).policies[0];
    // CRITICAL max TTL is 90 days -> 120 days must fail 422
    await assert.rejects(
      () => app.admin.requestWaiver({
        policyId: pol.id,
        requesterEmail: 'priya.nair@acmecloud.io',
        riskLevel: 'CRITICAL',
        durationDays: 120,
        justification: 'Overlong critical waiver should be rejected by policy guardrail.',
        compensatingControls: ['Compensating control']
      }),
      (err) => err.statusCode === 422 && err.code === 'WAIVER_TTL_EXCEEDED'
    );

    const activeW = (await app.admin.listWaivers()).waivers.find((w) => w.status === 'APPROVED');
    const rev = await app.admin.revokeWaiver(activeW.id, 'Benchmark finished early');
    assert.equal(rev.waiver.status, 'REVOKED');
    assert.equal(rev.waiver.revocationReason, 'Benchmark finished early');
  } finally {
    await app.close();
  }
});

test('15. Zero-Leakage PIN-Gated Staff Portal (PFSP1): PIN Gate, Quiz Answer Stripping & Cross-Employee Isolation', async () => {
  const app = await startTestInstance();
  try {
    const link = await app.admin.issuePortalLink({
      employeeEmail: 'priya.nair@acmecloud.io',
      pin: '9482'
    });
    assert.equal(link.pinRequired, true);

    // Without PIN -> 401 PIN_REQUIRED
    const noPin = await rawFetch(`${app.baseUrl}/api/portal/session`, {
      headers: { Authorization: `Bearer ${link.token}` }
    });
    assert.equal(noPin.status, 401);
    assert.equal(noPin.json.error, 'PIN_REQUIRED');

    // Wrong PIN -> 403 INVALID_PIN
    const badPin = await rawFetch(`${app.baseUrl}/api/portal/session`, {
      headers: { Authorization: `Bearer ${link.token}`, 'X-Portal-Pin': '0000' }
    });
    assert.equal(badPin.status, 403);

    // Correct PIN -> 200 zero-leakage session
    const ok = await rawFetch(`${app.baseUrl}/api/portal/session`, {
      headers: { Authorization: `Bearer ${link.token}`, 'X-Portal-Pin': '9482' }
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.employee.email, 'priya.nair@acmecloud.io');
    // Must not expose correctIndex, internalRiskNotes, or other employees
    assert.ok(!ok.text.includes('correctIndex'));
    assert.ok(!ok.text.includes('internalRiskNotes'));
    assert.ok(!ok.text.includes('liam.brooks@acmecloud.io'));

    // Cross-employee signing attempt must be blocked 403
    const liamAsg = (await app.admin.listAssignments({ employeeEmail: 'liam.brooks@acmecloud.io', status: 'PENDING' })).assignments[0];
    const cross = await rawFetch(`${app.baseUrl}/api/portal/assignments/${liamAsg.id}/acknowledge`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${link.token}`,
        'X-Portal-Pin': '9482',
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ signerName: 'Priya Nair', readSeconds: 20 })
    });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.error, 'CROSS_EMPLOYEE_ACCESS_DENIED');

    // Legitimate portal sign-off works
    const priyaAsg = ok.json.assignments.find((a) => a.policySlug === 'data-classification-privacy-policy');
    const signed = await rawFetch(`${app.baseUrl}/api/portal/assignments/${priyaAsg.id}/acknowledge`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${link.token}`,
        'X-Portal-Pin': '9482',
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ signerName: 'Priya Nair', contentSha256: priyaAsg.contentSha256, readSeconds: 22 })
    });
    assert.equal(signed.status, 200);
    assert.equal(signed.json.assignment.status, 'ACKNOWLEDGED');
    assert.equal(signed.json.receipt.channel, 'STAFF_PORTAL');
  } finally {
    await app.close();
  }
});

test('16. Staff Portal Instant JTI Revocation & Portal Waiver Submission', async () => {
  const app = await startTestInstance();
  try {
    const link = await app.admin.issuePortalLink({ employeeEmail: 'liam.brooks@acmecloud.io' });
    const session1 = await rawFetch(`${app.baseUrl}/api/portal/session`, {
      headers: { Authorization: `Bearer ${link.token}` }
    });
    assert.equal(session1.status, 200);

    // Submit personal waiver via portal
    const polId = session1.json.assignments[0].policyId;
    const wRes = await rawFetch(`${app.baseUrl}/api/portal/waivers`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${link.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        policyId: polId,
        riskLevel: 'LOW',
        durationDays: 14,
        justification: 'Traveling internationally with loaner Chromebook for trade show.',
        compensatingControls: ['Temporary read-only CRM role enforced']
      })
    });
    assert.equal(wRes.status, 201);
    assert.equal(wRes.json.waiver.requesterEmail, 'liam.brooks@acmecloud.io');

    // Revoke JTI -> immediate 401 TOKEN_REVOKED
    await app.admin.revokePortalLink(link.jti);
    const session2 = await rawFetch(`${app.baseUrl}/api/portal/session`, {
      headers: { Authorization: `Bearer ${link.token}` }
    });
    assert.equal(session2.status, 401);
    assert.equal(session2.json.error, 'TOKEN_REVOKED');
  } finally {
    await app.close();
  }
});

test('17. AES-256-GCM Confidential Annex Vault, AAD Tamper Detection & Zero-Downtime Key Rotation', async () => {
  const app = await startTestInstance();
  try {
    // Unit-level AAD binding verification
    const vk = generateVaultKey('pfv_unit');
    const env = encryptVaultBlob('Top secret board approval', vk, 'aad:doc1');
    assert.equal(decryptVaultBlob(env, [vk], 'aad:doc1'), 'Top secret board approval');
    assert.throws(() => decryptVaultBlob(env, [vk], 'aad:wrong_doc'));

    // HTTP upload + rotate + decrypt
    const pol = (await app.admin.listPolicies()).policies[0];
    const uploaded = await app.admin.uploadAnnex({
      policyId: pol.id,
      title: 'Signed HIPAA BAA Annex',
      content: 'CONFIDENTIAL_BAA_CONTENT_2026'
    });
    const oldKid = uploaded.annex.vaultKid;

    // Metadata listing never exposes plaintext
    const list = await app.admin.listAnnexes();
    assert.ok(!JSON.stringify(list).includes('CONFIDENTIAL_BAA_CONTENT_2026'));

    const rot = await app.admin.rotateVaultKey();
    assert.notEqual(rot.activeVaultKid, oldKid);
    assert.ok(rot.rewrapped >= 2);

    const dec = await app.admin.decryptAnnex(uploaded.annex.id);
    assert.equal(dec.content, 'CONFIDENTIAL_BAA_CONTENT_2026');
    assert.equal(dec.vaultKid, rot.activeVaultKid);
  } finally {
    await app.close();
  }
});

test('18. Governance Sweep: Overdue Alerts, Waiver Auto-Expiry & 24h Cooldown Idempotency', async () => {
  const app = await startTestInstance();
  try {
    // First sweep detects overdue assignment + policy review due soon
    const s1 = await app.admin.runSweep({});
    assert.ok(s1.alertsCount >= 2);
    assert.ok(s1.alerts.some((a) => a.type === 'ASSIGNMENT_OVERDUE'));
    assert.ok(s1.alerts.some((a) => a.type === 'POLICY_REVIEW_DUE_SOON'));

    // Immediate second sweep within 24h cooldown produces 0 duplicate alerts
    const s2 = await app.admin.runSweep({});
    assert.equal(s2.alertsCount, 0);

    // Future sweep (+120 days) expires active 90-day waiver automatically
    const futureMs = Date.now() + 120 * 86400000;
    const s3 = await app.admin.runSweep({ nowMs: futureMs, force: true });
    assert.ok(s3.expiredWaiverIds.length >= 1);
    assert.ok(s3.alerts.some((a) => a.type === 'WAIVER_EXPIRED'));
  } finally {
    await app.close();
  }
});

test('19. SSRF Guard Blocks Cloud Metadata, Private IPv4 & IPv6-Mapped Loopback URLs', async () => {
  const app = await startTestInstance({ allowLoopbackWebhooks: false });
  try {
    const badUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://127.0.0.1:8080/hook',
      'http://10.0.0.5/internal',
      'http://192.168.1.10/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://[::ffff:7f00:1]/hook',
      'http://metadata.google.internal/computeMetadata/v1/',
      'file:///etc/passwd'
    ];
    for (const url of badUrls) {
      const res = await rawFetch(`${app.baseUrl}/api/webhooks`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${ADMIN_KEY}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
      });
      assert.equal(res.status, 400, `Expected SSRF block for ${url}`);
      assert.equal(res.json.error, 'SSRF_BLOCKED');
    }
  } finally {
    await app.close();
  }
});

test('20. Live Outbound Webhooks, Dual-Secret HMAC Rotation & Express Middleware Verification', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const app = await startTestInstance({ allowLoopbackWebhooks: true });
  try {
    const reg = await rawFetch(`${app.baseUrl}/api/webhooks`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: sinkUrl, events: ['*'] })
    });
    assert.equal(reg.status, 201);
    const oldSecret = reg.json.webhook.secret;
    const whId = reg.json.webhook.id;

    // Rotate secret (dual-secret mode keeps oldSecret as secondary)
    const rot = await rawFetch(`${app.baseUrl}/api/webhooks/${whId}/rotate-secret`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    assert.equal(rot.status, 200);
    const newSecret = rot.json.secret;

    const ping = await rawFetch(`${app.baseUrl}/api/webhooks/${whId}/test`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    assert.equal(ping.status, 200);
    assert.equal(ping.json.delivery.ok, true);
    assert.equal(received.length, 1);

    // Verify with both new primary secret AND legacy secondary secret
    const checkNew = verifyWebhookSignature(received[0].body, received[0].headers, newSecret);
    const checkOld = verifyWebhookSignature(received[0].body, received[0].headers, oldSecret);
    assert.equal(checkNew.valid, true);
    assert.equal(checkNew.matched, 'primary');
    assert.equal(checkOld.valid, true);
    assert.equal(checkOld.matched, 'secondary');

    // Verify Express webhook middleware passes valid & rejects invalid
    const mw = policyForgeWebhookMiddleware({ secret: newSecret });
    let nextCalled = false;
    mw({ rawBody: received[0].body, headers: received[0].headers }, {}, () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    let errStatus = 0;
    mw({ rawBody: 'tampered', headers: received[0].headers }, {
      setHeader() {},
      end() {},
      set statusCode(v) { errStatus = v; }
    }, () => { assert.fail('Should not call next on invalid signature'); });
    assert.equal(errStatus, 401);
  } finally {
    await app.close();
    await new Promise((r) => sink.close(r));
  }
});

test('21. Scoped RBAC API Key Enforcement & Key Revocation', async () => {
  const app = await startTestInstance();
  try {
    const observer = new PolicyForgeClient({ baseUrl: app.baseUrl, apiKey: OBSERVER_KEY });
    const hr = new PolicyForgeClient({ baseUrl: app.baseUrl, apiKey: HR_KEY });
    const cmp = new PolicyForgeClient({ baseUrl: app.baseUrl, apiKey: COMPLIANCE_KEY });

    // Observer can read overview & exports, cannot create policies or rotate keys
    const ov = await observer.getOverview();
    assert.equal(ov.role, 'observer');
    await assert.rejects(() => observer.createPolicy({ title: 'Denied', contentMarkdown: 'x' }), (e) => e.statusCode === 403);
    await assert.rejects(() => observer.rotateSigningKey(), (e) => e.statusCode === 403);

    // HR can upsert employees & issue portal links, cannot rotate signing keys or decide waivers
    const emp = await hr.upsertEmployee({ email: 'dev.new@acmecloud.io', fullName: 'Dev New', department: 'Engineering' });
    assert.equal(emp.created, true);
    await assert.rejects(() => hr.rotateVaultKey(), (e) => e.statusCode === 403);

    // Compliance lead can run sweep, cannot create API keys (admin only)
    const sw = await cmp.runSweep({ force: true });
    assert.ok(sw.sweptAt);
    const badKeyCreate = await rawFetch(`${app.baseUrl}/api/keys`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${COMPLIANCE_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Sneaky', role: 'admin' })
    });
    assert.equal(badKeyCreate.status, 403);

    // Admin creates & revokes a scoped key
    const createdKey = await rawFetch(`${app.baseUrl}/api/keys`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Temp Auditor', role: 'observer' })
    });
    assert.equal(createdKey.status, 201);
    assert.ok(createdKey.json.apiKey.startsWith('pf_obs_'));

    const tempClient = new PolicyForgeClient({ baseUrl: app.baseUrl, apiKey: createdKey.json.apiKey });
    assert.equal((await tempClient.getOverview()).role, 'observer');

    const revRes = await rawFetch(`${app.baseUrl}/api/keys/${createdKey.json.id}/revoke`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, 'Content-Type': 'application/json' },
      body: '{}'
    });
    assert.equal(revRes.status, 200);
    await assert.rejects(() => tempClient.getOverview(), (e) => e.statusCode === 401);
  } finally {
    await app.close();
  }
});

test('22. Formula-Safe UTF-8 BOM CSV Exports Neutralize Spreadsheet Injection', async () => {
  const app = await startTestInstance();
  try {
    await app.admin.upsertEmployee({
      email: 'formula.user@acmecloud.io',
      fullName: '=HYPERLINK("http://evil.test","Click")',
      department: '+SUM(A1:A5)'
    });
    const pol = (await app.admin.listPolicies()).policies[0];
    await app.admin.createCampaign({
      name: '@MALICIOUS_CAMPAIGN',
      type: 'AD_HOC',
      policyIds: [pol.id],
      employeeEmails: ['formula.user@acmecloud.io']
    });

    const csv = await app.admin.exportAcknowledgementsCsv();
    assert.equal(csv.charCodeAt(0), 0xFEFF, 'SDK raw CSV must preserve UTF-8 BOM');
    assert.ok(csv.includes('"\'=HYPERLINK(""http://evil.test"",""Click"")"'));
    assert.ok(csv.includes('"\'+SUM(A1:A5)"'));

    // Also verify exact wire bytes EF BB BF directly over HTTP
    const wireRes = await fetch(`${app.baseUrl}/api/exports/waivers.csv`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    const wireBuf = Buffer.from(await wireRes.arrayBuffer());
    assert.deepEqual([...wireBuf.subarray(0, 3)], [0xEF, 0xBB, 0xBF]);
  } finally {
    await app.close();
  }
});

test('23. Printable A4 SOC2 CC1.4 Evidence Pack HTML & Receipt HTML XSS Escaping', async () => {
  const app = await startTestInstance();
  try {
    await app.admin.createPolicy({
      title: '<script>alert("xss")</script> Policy',
      category: 'SECURITY',
      publishNow: true,
      contentMarkdown: '# Safe Policy'
    });
    const html = await app.admin.exportEvidencePackHtml();
    assert.ok(html.includes('SOC2 CC1.4 / ISO 27001 A.5.1 Evidence Pack'));
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; Policy'));
    assert.ok(!html.includes('<script>alert("xss")</script>'));

    const receipt = (await app.admin.listReceipts()).receipts[0];
    const rHtml = await rawFetch(`${app.baseUrl}/api/receipts/${receipt.id}/html`, {
      headers: { Authorization: `Bearer ${ADMIN_KEY}` }
    });
    assert.equal(rHtml.status, 200);
    assert.ok(rHtml.text.includes(receipt.fingerprint));
  } finally {
    await app.close();
  }
});

test('24. Prometheus /metrics & Forensic Compliance JSON Bundle', async () => {
  const app = await startTestInstance();
  try {
    const metrics = await app.admin.getMetrics();
    assert.ok(metrics.includes('policyforge_policies_total{status="published"}'));
    assert.ok(metrics.includes('policyforge_compliance_rate_pct'));
    assert.ok(metrics.includes('policyforge_audit_chain_valid 1'));

    const bundle = await app.admin.exportForensicBundle();
    assert.equal(bundle.schema, 'policyforge.forensic.v1');
    assert.equal(bundle.auditChainVerification.valid, true);
    assert.ok(bundle.jwks.keys.length >= 1);
    assert.ok(bundle.receipts.length >= 1);
  } finally {
    await app.close();
  }
});

test('25. Tamper-Evident SHA-256 Audit Chain Detects Retroactive Modification', async () => {
  const app = await startTestInstance();
  try {
    const auditBefore = await app.admin.getAudit();
    assert.equal(auditBefore.verification.valid, true);

    // Deep-clone and tamper one field in entry #1
    const tamperedLog = JSON.parse(JSON.stringify(app.state.auditLog));
    tamperedLog[0].actor = 'attacker@evil.io';
    const check = verifyAuditChain(tamperedLog);
    assert.equal(check.valid, false);
    assert.equal(check.brokenAtSeq, 1);
  } finally {
    await app.close();
  }
});

test('26. Atomic Disk Persistence Survives Full Server Restart', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'policyforge-persist-'));
  const dataFile = path.join(tmpDir, 'state.json');
  try {
    const inst1 = createPolicyForgeServer({ dataFile });
    await new Promise((r) => inst1.server.listen(0, '127.0.0.1', r));
    const url1 = `http://127.0.0.1:${inst1.server.address().port}`;
    const c1 = new PolicyForgeClient({ baseUrl: url1, apiKey: ADMIN_KEY });
    await c1.createPolicy({
      slug: 'persistent-policy-check',
      title: 'Persistent Policy Check',
      contentMarkdown: '# Persisted across restart',
      publishNow: true
    });
    await new Promise((r) => inst1.server.close(r));

    const inst2 = createPolicyForgeServer({ dataFile });
    await new Promise((r) => inst2.server.listen(0, '127.0.0.1', r));
    const url2 = `http://127.0.0.1:${inst2.server.address().port}`;
    const c2 = new PolicyForgeClient({ baseUrl: url2, apiKey: ADMIN_KEY });
    const pol = await c2.getPolicy('persistent-policy-check');
    assert.equal(pol.policy.title, 'Persistent Policy Check');
    const aud = await c2.getAudit();
    assert.equal(aud.verification.valid, true);
    await new Promise((r) => inst2.server.close(r));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('27. Real-Time SSE Stream Receives Live Policy Acknowledgement Events', async () => {
  const app = await startTestInstance();
  try {
    const controller = new AbortController();
    const res = await fetch(`${app.baseUrl}/api/events?apiKey=${encodeURIComponent(ADMIN_KEY)}`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    // Read initial connected chunk
    const first = await reader.read();
    const firstText = decoder.decode(first.value);
    assert.ok(firstText.includes('event: connected'));

    // Trigger an event (remind assignment)
    const pendingAsg = (await app.admin.listAssignments({ status: 'PENDING' })).assignments[0];
    await app.admin.remindAssignment(pendingAsg.id);

    const second = await reader.read();
    const secondText = decoder.decode(second.value);
    assert.ok(secondText.includes('event: assignment.reminded'));
    controller.abort();
  } finally {
    await app.close();
  }
});

test('28. SDK Express Middleware requirePolicyAcknowledged Enforces Offline PFPA1 Gate', async () => {
  const app = await startTestInstance();
  try {
    const jwks = await app.admin.getJwks();
    const receipts = await app.admin.listReceipts({ employeeEmail: 'elena.vance@acmecloud.io', policySlug: 'acceptable-use-genai-policy' });
    const validCert = receipts.receipts[0].certificate;

    const mw = requirePolicyAcknowledged({
      policySlug: 'acceptable-use-genai-policy',
      minVersion: '2.0.0',
      jwks
    });

    // Missing header -> 403
    let status = 0;
    mw({ headers: {} }, { setHeader() {}, end() {}, set statusCode(v) { status = v; } }, () => assert.fail('Should block'));
    assert.equal(status, 403);

    // Valid Ed25519 PFPA1 receipt -> calls next & attaches req.policyReceipt
    const reqObj = { headers: { 'x-policyforge-receipt': validCert } };
    let passed = false;
    mw(reqObj, {}, () => { passed = true; });
    assert.equal(passed, true);
    assert.equal(reqObj.policyReceipt.employeeEmail, 'elena.vance@acmecloud.io');
    assert.equal(reqObj.policyReceipt.policyVersion, '2.0.0');

    // Wrong version requirement -> 403 POLICY_VERSION_OUTDATED
    const mwV3 = requirePolicyAcknowledged({ policySlug: 'acceptable-use-genai-policy', minVersion: '3.0.0', jwks });
    let outdatedStatus = 0;
    mwV3({ headers: { 'x-policyforge-receipt': validCert } }, { setHeader() {}, end() {}, set statusCode(v) { outdatedStatus = v; } }, () => assert.fail('Should reject outdated version'));
    assert.equal(outdatedStatus, 403);
  } finally {
    await app.close();
  }
});

test('29. Official Async CLI Commands (status, policies, verify-receipt, export)', async () => {
  const app = await startTestInstance();
  try {
    const cliPath = path.join(__dirname, '..', 'bin', 'policyforge.js');

    const { stdout: statusOut } = await execFileAsync(process.execPath, [
      cliPath, 'status', '--url', app.baseUrl, '--key', ADMIN_KEY
    ]);
    const parsedStatus = JSON.parse(statusOut);
    assert.equal(parsedStatus.auditChainValid, true);
    assert.ok(parsedStatus.publishedPolicies >= 4);

    const receipt = (await app.admin.listReceipts()).receipts[0];
    const { stdout: verifyOut } = await execFileAsync(process.execPath, [
      cliPath, 'verify-receipt', receipt.certificate, '--url', app.baseUrl, '--key', ADMIN_KEY
    ]);
    const parsedVerify = JSON.parse(verifyOut);
    assert.equal(parsedVerify.valid, true);
    assert.equal(parsedVerify.typ, 'PFPA1');
  } finally {
    await app.close();
  }
});

test('30. Static Assets, Strict CSP Headers & Zero Inline Event Handler Hygiene', async () => {
  const app = await startTestInstance();
  try {
    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const r = await rawFetch(`${app.baseUrl}${asset}`);
      assert.equal(r.status, 200, `Asset ${asset} should return 200`);
    }
    const home = await rawFetch(`${app.baseUrl}/`);
    assert.ok(home.headers.get('content-security-policy').includes("script-src 'self'"));
    assert.equal(home.headers.get('x-frame-options'), 'DENY');
    // Verify zero inline event handlers in HTML/JS bundles
    const htmlFiles = ['index.html', 'portal.html', 'app.js', 'portal.js'];
    for (const f of htmlFiles) {
      const src = fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
      assert.ok(!/\son(click|submit|change|input|load)=/i.test(src), `Inline handler detected in public/${f}`);
    }
  } finally {
    await app.close();
  }
});
